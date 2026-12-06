# Cybersecurity stack

Self-contained security stack for one client site on a single Debian 13 host. **All data stays on site; only alerts and status messages leave it.**

- **New site:** [FIRST_INSTALL_CHECKLIST.md](FIRST_INSTALL_CHECKLIST.md) – every step in order, linked to the guides.
- **Operating a site:** [ADMIN_HANDBOOK.md](ADMIN_HANDBOOK.md) – deployment, daily tasks, alerts, procedures, updates.
- **Enrolling hosts:** [CLIENT_ENROLLMENT_HANDBOOK.md](CLIENT_ENROLLMENT_HANDBOOK.md) – Windows (GPO or one command), Linux, macOS.

| Folder | What |
|---|---|
| [`elk/`](elk/README.md) | SIEM – Elasticsearch, Kibana, Logstash, Fleet; detection rules and site settings in `elk/detection_rules/` |
| [`glpi/`](glpi/README.md) | asset inventory (GLPI + agent), BitLocker key escrow, enrollment bundle server |
| [`velociraptor/`](velociraptor/README.md) | forensics / incident response on endpoints |
| `gvm/` | vulnerability scans (Greenbone): weekly scans of all site networks, created automatically – [README](gvm/README.md) |
| `scripts/` | daily hunts and exports (run at 03:00 automatically) |
| [`enrollment/`](CLIENT_ENROLLMENT_HANDBOOK.md) | endpoint enrollment bundle (all agents, Sysmon, hardening, baseline) |
| [`endpoint_security/`](endpoint_security/README.md) | hardening, Sysmon, security baseline, AD group policies |
| [`pfsense/`](pfsense/README.md), [`true_nas/`](true_nas/README.md), `host_hardening/` | firewall baseline, backups, stack host SSH MFA |
| [`o365_security/`](o365_security/README.md) | Microsoft 365 client onboarding: admin accounts, MFA / Conditional Access, Exchange, SharePoint / Teams hardening, audit log to the SIEM |
| [`cloud_security/`](cloud_security/README.md) | Azure, AWS, Google Cloud client onboarding and security baselines, cloud logs to the SIEM |
| `domain_security/`, `compliance_docs/` | e-mail / domain guides, client policy templates (de / en) |
| [`script_samples/`](script_samples/README.md) | templates for client-specific scripts (web log download, heartbeat) |

**Every component works the same way** – each component folder has exactly three scripts:

```bash
./initial_setup.sh   # install (asks for the site values)
./restart.sh         # restart and apply every change - idempotent, no data loss
./hard_reset.sh      # delete and reinstall (asks you to type DELETE)
```

Helpers live in `<component>/lib/` and are run by `restart.sh` and cron. The whole host: `sudo ./setup_on_debian_13.sh` once (packages, firewall, all scheduled jobs), `./update_stack.sh` for updates.
