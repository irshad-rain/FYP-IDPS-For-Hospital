# IDPS for Hospital Management System

Final Year Project: a hospital-style security monitoring prototype with synthetic clinical workflows, Suricata alerts, Zeek evidence, PostgreSQL storage and a Flask dashboard.

The source comes from the Ubuntu VM at `/home/vboxuser/fyp-idps`. Read `docs/FYP-MEETING-GUIDE.txt` for the supervisor demonstration, `docs/ARCHITECTURE-AND-PLAN.txt` for the lab design and `docs/DETECTION-RULES-DRAFT.txt` for detector boundaries. The browser guide is `docs/FYP_Project_Explained.html`.

## Academic documents and project tracking

The [academic document index](docs/academic/README.md) contains the refined proposal, the broader literature review and matrix, and the detailed review and separate summary of five selected papers.

Work is tracked in the [GitHub project board](https://github.com/users/irshad-rain/projects/2/views/1) and [repository issues](https://github.com/irshad-rain/FYP-IDPS-For-Hospital/issues). Completed authentication work does not imply that tiered network enforcement or formal detection evaluation is complete; the response remains a simulation.

## Development login

For the isolated synthetic development lab, the initial **dashboard administrator**, HMS and Orthanc use:

- Username: `admin`
- Password: `admin`

The dashboard now requires sign-in at `/login`. Administrators can use **Users** to create Admin, Analyst, Approver and Viewer accounts. Permissions are enforced by the API; approval requires a different account from the requester. The admin-only **Lab → Show lab login** button reads the HMS/Orthanc credentials.

See [Authentication and authorization](docs/AUTHENTICATION-AND-AUTHORIZATION.md) for the permission matrix, session behavior and test command. Dashboard accounts are separate from the HMS/Orthanc accounts.

On first start, `lab/hms.py` creates `data/hms-credentials.json` with these development defaults and a random session secret. An existing credentials file is preserved. `lab/install.py` uses that file to configure Orthanc. Live credential files, generated Orthanc configuration, session keys, backups and lab data are excluded from Git.

The HMS uses its own `hms_session` cookie, so visiting the dashboard does not overwrite its login session.

## Browser addresses

Choose the column for the computer running your browser:

| Service | Windows browser, with SSH tunnel | Browser inside Ubuntu VM |
|---|---|---|
| Dashboard | http://127.0.0.1:5000/ | http://127.0.0.1:5000/ |
| HMS | http://127.0.0.1:8081/login | http://10.10.20.10:8080/login |
| Orthanc PACS | http://127.0.0.1:8043/ | http://10.10.20.20:8042/ |

The dashboard's **Lab** page has a **Where is this browser running?** selector. It initially chooses Ubuntu VM links for a Linux browser and Windows links otherwise; select the correct location if the default does not match your setup. Refresh an older dashboard tab with **Ctrl+Shift+R** after updating the source.

### From Windows

Start **Ubuntu Server** in VirtualBox and wait for Ubuntu to boot. The existing `fyp-vm` SSH alias connects through VirtualBox NAT at `127.0.0.1:2222` to Ubuntu SSH port 22. Keep the existing SSH user, key and trusted host-key settings. This connection does not depend on the Wi-Fi address.

Run one command in each of three Windows PowerShell terminals and keep them open.

Dashboard:

```powershell
ssh -N -L 5000:127.0.0.1:5000 fyp-vm
```

HMS:

```powershell
ssh -N -L 8081:10.10.20.10:8080 fyp-vm
```

Orthanc:

```powershell
ssh -N -L 8043:10.10.20.20:8042 fyp-vm
```

A blank terminal after connecting is normal. Press Ctrl+C or close that terminal to stop its tunnel. If the page already works, use the existing tunnel instead of opening a duplicate. Orthanc's internal port remains 8042; its Windows browser port is 8043 because VirtualBox already reserves Windows port 8042.

### Inside Ubuntu

Open Firefox inside the VM and use the addresses in the Ubuntu column above. No SSH tunnels are required. For a separate Ubuntu command-line session from Windows, use `ssh fyp-vm`, then `cd ~/fyp-idps`.

## Running implementation

- `app/operational.py`: active dashboard API and PostgreSQL decision/audit storage.
- `app/dashboard.html`: incident, asset, lab, audit and status interface.
- `app/lab_engine.py`: active clinical-context risk enrichment.
- `app/lab_routes.py`: lab status, credential display and constrained scenario controls.
- `lab/hms.py`: minimal synthetic patient, appointment and encounter workflows.
- `lab/collector.py`: sensor-event ingestion and selected Zeek corroboration.
- `lab/local.rules`: active draft Suricata candidates.
- `lab/network.sh` and `lab/install.py`: namespace and service deployment for this VM.

`app/app.py` retains the seed inventory and delegates its command-line entry point to the authenticated dashboard. The earlier `config/suricata/local.rules` is archival and must not be deployed.

Services are managed by systemd: `fyp-network`, `fyp-dashboard`, `fyp-hms`, `fyp-clinical`, `fyp-suricata`, `fyp-zeek`, `fyp-collector`, `fyp-mqtt`, `fyp-pacs` and constrained `fyp-runner-z*` services.

## Implementation boundaries

Five Linux network namespaces plus a router represent the hospital zones inside one VM; they share its kernel and filesystem. Sensors observe the central clinical link. Inter-zone traffic is in observation mode and the lab router has no external route. All demonstrations use fixed lab targets and synthetic data.

S1/S2/S4 have separately implemented Zeek corroboration, which is not statistical independence or proof of malicious activity. S3 is a port-level precursor, S4 a volume-policy candidate, S5 a reserved unknown-address case and S7 a fixed-rate threshold. Stream-aware clinical-protocol detection, broader visibility, further application hardening and formal evaluation remain work in progress.

Recorded response approvals are simulations and do not execute firewall changes. Saved smoke reports under `data/reports/` are local evidence, not formal precision/recall measurements or proof of clinical safety.

## Reproduction assumptions

The deployment assumes existing Ubuntu dependencies, a PostgreSQL `fyp_idps` database owned by `vboxuser`, the Zeek Docker image and the `/home/vboxuser/fyp-idps` path. `lab/install.py` installs the namespace and systemd configuration. This repository is a snapshot of that VM deployment; it is not a portable one-command installer for arbitrary machines. Runtime data and installed package state are not included.
