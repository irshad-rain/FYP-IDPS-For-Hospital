# Five-zone lab plan v0.1 — proposal-derived, not yet isolated

Do not apply these networks directly to the current SSH NIC: its management address is 192.168.1.64. Build them as VirtualBox internal networks or a dedicated virtual router after taking a VM snapshot. Never bridge test/attack traffic to campus, home, or public networks.

| Zone | Purpose | Proposed subnet | Example asset | Safety |
|---|---|---|---|---|
| Z1 | Clinical workstations | 10.10.10.0/24 | WS-01 .10 | B |
| Z2 | HIS/EHR, PACS, laboratory | 10.10.20.0/24 | HIS-01 .10; PACS-01 .20 | B |
| Z3 | Simulated IoMT devices | 10.10.30.0/24 | IOMT-01 .10 | A |
| Z4 | Administration and guest | 10.10.40.0/24 | ADMIN-01 .10 | C |
| Z5 | Security management | 10.10.50.0/24 | SENSOR-01 .10 | C |

Draft policy: deny inter-zone by default; explicitly allow only documented test flows. Sensors observe mirrored/host-only lab traffic. Keep SSH management reachable from the host on its current interface. Tier A is alert-only; Tier B response requires analyst approval; Tier C may receive a temporary source block only for critical corroborated events with logging and rollback.

Address conflicts, VirtualBox adapter design, gateway ACLs and passive sensor visibility still need validation before declaring O2 complete.
