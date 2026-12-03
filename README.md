# Clinical IDPS — supervisor milestone

A working local hospital lab, seven first-draft Suricata candidates, live Zeek/Suricata collection, PostgreSQL storage and an operational dashboard.

Read `docs/FYP-MEETING-GUIDE.txt` first. Architecture, exact detector limitations and the development plan are in `docs/`. The current smoke-test reports are local under `data/reports/` (excluded from Git).

## Access

From Windows, keep an SSH tunnel running:

```powershell
ssh -N -L 5000:127.0.0.1:5000 -L 8081:10.10.20.10:8080 -L 8042:10.10.20.20:8042 fyp-vm
```

- IDPS dashboard: http://127.0.0.1:5000/
- HMS: http://127.0.0.1:8081/
- PACS: http://127.0.0.1:8042/

Dashboard → Lab → Show lab login provides the generated HMS/PACS login.

Services are managed by systemd (`fyp-network`, `fyp-dashboard`, `fyp-hms`, `fyp-clinical`, `fyp-suricata`, `fyp-zeek`, `fyp-collector`, `fyp-mqtt`, `fyp-pacs`, and constrained `fyp-runner-z*` services).

## Implementation boundaries

The HMS is a minimal synthetic workflow prototype. Five Linux network namespaces plus a router isolate lab traffic; they share the VM's filesystem. Sensors observe the central clinical link. Inter-zone traffic is in observation mode; there is no route to the outside network. All demonstrations use fixed lab targets and synthetic data.

S1/S2/S4 have implemented Zeek corroboration. S3 is a port-level precursor, S4 a volume-policy candidate, S5 a reserved unknown-address case and S7 a fixed-rate threshold. See the rule draft for the exact conditions and limits. Recorded response approvals do not execute firewall changes. Full proposal evaluation and advanced detectors remain future work.

`app/app.py` is retained for the seed inventory and original historical scaffold; the running application is `app/operational.py`. Active sensor rules are `lab/local.rules`; the earlier unvalidated `config/suricata/local.rules` is archival and must not be deployed.

## Reproduction

The deployment code assumes the existing Ubuntu dependencies, a PostgreSQL `fyp_idps` database owned by `vboxuser`, the Zeek Docker image and the `/home/vboxuser/fyp-idps` path. `lab/install.py` installs the namespace and systemd configuration. This is a snapshot of this VM's local deployment, not a portable one-command installer for arbitrary machines. Credentials, logs and runtime data are intentionally excluded from source exports.
