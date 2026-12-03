# Clinical IDPS FYP lab — development baseline

Prototype for the approved, isolated lab in the proposal. No real patient data or hospital networks. Automated blocking is intentionally not implemented in this first dashboard.

## Start

```bash
cd ~/fyp-idps
python3 app/app.py
```

Keep it running in the SSH session, then from Windows open a second PowerShell window and run `ssh -L 5000:127.0.0.1:5000 fyp-vm`; browse to http://127.0.0.1:5000. Stop Flask with Ctrl+C.

## Current scaffold

- Flask dashboard with a clearly marked synthetic asset register and illustrative incidents.
- Proposal risk formula and three safety response tiers; Tier A is always alert-only and Tier B always requires analyst approval.
- API routes `/api/assets` and `/api/incidents`.
- Draft zone plan and Suricata local rules in `docs/` and `config/suricata/`.

Demo incidents are not sensor events. Zeek/Suricata ingestion, persistence, baselines, five isolated networks, and the response controller remain future increments. Keep scans and replays inside authorized lab hosts only.
