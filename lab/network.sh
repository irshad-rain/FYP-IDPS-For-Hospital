#!/bin/bash
set -euo pipefail
if ip netns list | grep -q '^fyp-router '; then exit 0; fi
ip netns add fyp-router
ip -n fyp-router link set lo up
for n in 1 2 3 4 5; do
 ip netns add fyp-z$n
 ip link add r-z$n type veth peer name z$n-net
 ip link set r-z$n netns fyp-router
 ip link set z$n-net netns fyp-z$n
 ip -n fyp-router addr add 10.10.$((n*10)).1/24 dev r-z$n
 ip -n fyp-router link set r-z$n up
 ip -n fyp-z$n link set lo up
 ip -n fyp-z$n link set z$n-net name eth0
 ip -n fyp-z$n addr add 10.10.$((n*10)).10/24 dev eth0
 ip -n fyp-z$n link set eth0 up
 ip -n fyp-z$n route add default via 10.10.$((n*10)).1
 ip netns exec fyp-z$n sysctl -q -w net.ipv4.ip_unprivileged_port_start=0
done
ip -n fyp-z2 addr add 10.10.20.20/24 dev eth0
ip -n fyp-z2 addr add 10.10.20.30/24 dev eth0
ip -n fyp-z3 addr add 10.10.30.99/24 dev eth0
ip link add fyp-mgmt type veth peer name r-mgmt
ip link set r-mgmt netns fyp-router
ip addr add 10.255.250.1/30 dev fyp-mgmt
ip link set fyp-mgmt up
ip -n fyp-router addr add 10.255.250.2/30 dev r-mgmt
ip -n fyp-router link set r-mgmt up
ip route add 10.10.0.0/16 via 10.255.250.2 dev fyp-mgmt
ip netns exec fyp-router sysctl -q -w net.ipv4.ip_forward=1
# Router has no default route, no physical NIC and no NAT. Forwarding is lab-only.
ip netns exec fyp-router nft -f - <<'NFT'
table inet fyp {
 chain forward {
  type filter hook forward priority 0; policy drop;
  ct state established,related accept
  ip saddr 10.255.250.1 ip daddr 10.10.0.0/16 accept
  ip saddr 10.10.0.0/16 ip daddr 10.10.0.0/16 accept
 }
}
NFT
# Inter-zone observation mode permits lab traffic so policy violations can be detected.
# No forwarding path exists from these namespaces to the external network.
