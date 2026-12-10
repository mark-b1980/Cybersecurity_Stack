# Admin Handbook – Cybersecurity Stack

Operations guide for the stack host (Debian 13) at a site: what runs where, what to do daily / monthly, how to handle alerts, and the commands for common tasks. Details are in the component READMEs linked in each section – this handbook is the entry point.

## Contents

- [1. Overview](#1-overview)
- [2. Where things are](#2-where-things-are)
- [3. Deploying a new site](#3-deploying-a-new-site)
- [4. Daily operations](#4-daily-operations)
- [5. Weekly and monthly tasks](#5-weekly-and-monthly-tasks)
- [6. Handling alerts](#6-handling-alerts)
  - [6.1 Severity](#61-severity)
  - [6.2 Alerts from stack messages (port 5142)](#62-alerts-from-stack-messages-port-5142)
  - [6.3 Investigating an alert](#63-investigating-an-alert)
  - [6.4 Excluding IPs, hosts and other false positives](#64-excluding-ips-hosts-and-other-false-positives)
- [7. Common procedures](#7-common-procedures)
- [8. Operational tasks](#8-operational-tasks)
  - [8.1 Endpoints (enrolling hosts)](#81-endpoints-enrolling-hosts)
  - [8.2 Network and pfSense](#82-network-and-pfsense)
  - [8.3 Detection rules and hunts](#83-detection-rules-and-hunts)
  - [8.4 Web host logs (websites at a hosting provider)](#84-web-host-logs-websites-at-a-hosting-provider)
  - [8.5 Stack host and ELK](#85-stack-host-and-elk)
  - [8.6 Adding other log sources](#86-adding-other-log-sources)
  - [8.7 Velociraptor (forensics on endpoints)](#87-velociraptor-forensics-on-endpoints)
  - [8.8 GLPI (inventory) and vulnerable software](#88-glpi-inventory-and-vulnerable-software)
  - [8.9 Endpoint baseline, inventory and VPN alerts](#89-endpoint-baseline-inventory-and-vpn-alerts)
  - [8.10 Expiry alerts (certificates, domains, secrets)](#810-expiry-alerts-certificates-domains-secrets)
- [9. Troubleshooting](#9-troubleshooting)
- [10. Security of the stack host](#10-security-of-the-stack-host)
- [11. Updating the stack and client customizations](#11-updating-the-stack-and-client-customizations)
  - [11.1 Component outdated or affected by a CVE](#111-component-outdated-or-affected-by-a-cve)

## 1. Overview

One host per site runs the whole stack in Docker. **All data stays on site; only alerts and status messages leave it.**

| Component | Purpose | Folder | Access |
|---|---|---|---|
| ELK (Elasticsearch, Kibana, Logstash, Fleet) | SIEM: logs, detection rules, alerts | [`elk/`](elk/README.md) | `http://<stack-IP>:5601`, user `elastic` |
| GVM | vulnerability scans | `gvm/` | `https://<stack-IP>:9392` |
| Velociraptor | DFIR / endpoint forensics | [`velociraptor/`](velociraptor/README.md) | `https://<stack-IP>:8889`, user `admin` |
| GLPI + GLPI Agent | asset inventory, software → SIEM, vulnerable-software alerts | [`glpi/`](glpi/README.md) | `https://<stack-IP>:8443`, user `glpi` |
| Hunt scripts | daily retro-hunts (03:00) | `scripts/` | – |
| Enrollment bundle | one script per OS installs all agents, Sysmon, hardening, baseline; hosts update themselves daily | `enrollment/`, [CLIENT_ENROLLMENT_HANDBOOK.md](CLIENT_ENROLLMENT_HANDBOOK.md) | `https://<stack-IP>:8443/enroll/` |
| pfSense | firewall, DNSBL, Suricata, NetFlow | [`pfsense/`](pfsense/README.md) | baseline config + guide |
| TrueNAS / UrBackup | backups (3-2-1-1-0); restore: [`true_nas/urbackup_restore.md`](true_nas/urbackup_restore.md) | [`true_nas/`](true_nas/README.md) | – |
| Endpoints | hardening, security baseline (screen lock, passwords, BitLocker, USB, LAPS) | [`endpoint_security/`](endpoint_security/README.md) | – |
| Microsoft 365 (client tenant) | onboarding: admin / break-glass accounts, MFA, Exchange / SharePoint / Teams hardening; audit log to the SIEM (not automated yet) | [`o365_security/`](o365_security/README.md) | M365 / Entra / Defender portals |
| Public cloud (client accounts) | onboarding and baselines for Azure, AWS, Google Cloud: SOC read-only access, guardrails, audit logs, backups, Prowler check; logs to the SIEM not automated yet | [`cloud_security/`](cloud_security/README.md) | provider consoles |

**Log sources and ports** (details: [ELK README 2](elk/README.md#2-logging-sources)):

| Port | Source |
|---|---|
| 5141/udp | pfSense (firewall, DNS, Suricata, DHCP, VPN) |
| 5142/udp+tcp | stack messages – scripts report **problems** here; every message = high alert |
| 5143/udp, 514/udp | access points and switches (Omada, Cisco); ESXi, iDRAC / iLO, UPS network cards ([ELK README 2.10](elk/README.md#210-hypervisors-and-ups-proxmox-ve-esxi-ups)) |
| 5144/udp+tcp | TrueNAS backup / file servers (disk / ZFS errors, logins, audit log) |
| 2055/udp | NetFlow from the pfSense |
| 8220/tcp | Elastic Agents (Windows, Linux, macOS) via Fleet |
| 8000/tcp | Velociraptor clients (not a log source – forensic connection) |
| 8443/tcp | GLPI web UI + GLPI Agent inventory (exported to the SIEM daily), enrollment bundle `/enroll/`, BitLocker key escrow `/soc-escrow` |

## 2. Where things are

| What | Where | In git? |
|---|---|---|
| ELK passwords, encryption key, threat intel keys | `elk/.env` | no – store in the password manager |
| **All site values** – detection rules and hunts (DNS servers, allowed scanners, guest networks, admin hosts, work hours, exclusions) | `elk/detection_rules/custom_vars.conf` (template `.sample`; kept on reinstalls) | no |
| ELK log retention (days, default 90) | `LOG_RETENTION_DAYS` in `elk/.env` ([ELK README 1.1](elk/README.md#11-log-retention)) | no |
| **Client-specific detection rules** | `elk/detection_rules/custom/site-*.ndjson` (section 11) | no |
| Rule tuning (disabled prebuilt rules) | `elk/detection_rules/disabled_rules.conf` (all sites) · `disabled_rules.site.conf` (this client) | yes · no |
| Enabled data sources for prebuilt rules | `elk/detection_rules/enabled_tags.conf` | yes |
| Own detection rules | `elk/detection_rules/custom/*.ndjson` | yes |
| Active site scripts (web log download, hunts, MFA check) | `scripts/` – only `hunt-*.py`, `glpi-siem-export.py`, `gvm-export.py` and `check_ssh_mfa.sh` are in git; client scripts are extra files there (section 11) | partly |
| Templates (cron, heartbeat, web log download) | `script_samples/` | yes |
| ELK data | `elk/data/live` (databases – never copy), `elk/data/backup` (snapshots – back up), `elk/data/certs` | no |
| Hunt state (what was already seen) | `elk/data/hunts/<hunt>/` | no |
| Velociraptor admin password, server address | `velociraptor/.env` | no – store in the password manager |
| Velociraptor keys (CA, server key) | `velociraptor/data/config/` – back up, losing them means reinstalling all clients | no |
| Velociraptor data | `velociraptor/data/live` (datastore – never copy), `velociraptor/data/enrollment` (client installers) | no |
| Pinned Velociraptor release (URL + SHA-256) | `velociraptor/version.conf` | yes |
| GLPI passwords (admin `glpi`, agent inventory, database), address, time zone | `glpi/.env` | no – store in the password manager |
| GLPI data | `glpi/data/glpi` (config + `glpicrypt.key`, documents), `glpi/data/certs` (CA), `glpi/data/backup/db` (daily dumps) – back up; `glpi/data/live` (database – never copy) | no |
| Pinned GLPI / MariaDB / agent versions | `glpi/version.conf` | yes |
| Pinned Elastic Stack version | `elk/version.conf` | yes |
| NVD feed + reported findings of the vulnerable-software hunt | `elk/data/hunts/vulnerable-software/` | no |
| state of the unknown-device and support-end hunts, endoflife.date cache | `elk/data/hunts/unknown-devices/`, `elk/data/hunts/support-end/` | no |
| BitLocker key escrow: private key / received keys | `glpi/data/keys/escrow.key` (secret – back up + password manager), `glpi/data/escrow/` | no |
| Enrollment site files: pfSense / internal CAs, settings (`LAPS_EXCEPTION`, `ASR_MODE`, `APPLOCKER_MODE`, `BITLOCKER_PIN`, `UPDATE_MAX_DAYS`, `REBOOT_MAX_DAYS`), AppLocker site paths | `enrollment/site/ca/*.crt`, `enrollment/site/enroll.conf` (template `enrollment/enroll.conf.sample`), `enrollment/site/applocker-allow.conf` | no |
| Enrollment bundle (served at `/enroll/`) and the enrollment commands | `glpi/data/bundle/`, `glpi/data/enrollment/ENROLL-COMMANDS.txt` (secret) | no |

## 3. Deploying a new site

The complete order for a new site (firewall, TrueNAS, stack, enrollment, cloud, documentation, handover): [FIRST_INSTALL_CHECKLIST.md](FIRST_INSTALL_CHECKLIST.md). The stack part:

1. Size the host: [ELK README 0.1](elk/README.md#01-host-sizing-single-host).
2. `sudo ./setup_on_debian_13.sh` – packages, ufw ports, sudo and **all scheduled jobs** (`/etc/cron.d/soc-stack`, section 4).
3. SSH with key + TOTP: `sudo ./host_hardening/ssh_mfa.sh` ([guide](host_hardening/README.md)).
4. `cd elk && ./initial_setup.sh` – asks for the log retention (default 90 days), guest networks, DNS servers, allowed scanners, the **home countries** of the site (`AT`, `DE`, `CH` …: VPN logins from other countries alert) and the optional threat intel keys, then installs and configures ELK completely (takes 10–15 min). The password is printed at the end.
5. Continue with the deployment playbook: [ELK README 0](elk/README.md#0-deployment-playbook-new-client-site) (pfSense logging, switches, agents, backup).
6. `cd velociraptor && ./initial_setup.sh <stack-IP or DNS name>` – the address is embedded in all client installers. Then [Velociraptor README 0](velociraptor/README.md#0-deployment-playbook-new-client-site) (backup, pfSense rules, clients).
7. `cd glpi && ./initial_setup.sh <stack-IP or DNS name>` – then [GLPI README 0](glpi/README.md#0-deployment-playbook-new-client-site) (backup cron, pfSense rule).
8. Enroll the hosts (all agents, Sysmon, hardening, baseline): pfSense CA into `enrollment/site/ca/`, `enrollment/site/enroll.conf`, then GPO (AD) or one command per PC – [CLIENT_ENROLLMENT_HANDBOOK.md](CLIENT_ENROLLMENT_HANDBOOK.md).

## 4. Daily operations

**Automatic (no action needed):**

| Time | What |
|---|---|
| every 5 min – 1 h | detection rules (~320 enabled) |
| hourly (:15) | GVM: weekly scans for new site networks created (`gvm/lib/configure_scans.sh`; on a new installation a background job of `restart.sh` creates them as soon as the feed is loaded) |
| Saturday from 20:00 | GVM vulnerability scans, one network after the other every 3 h – only one scan runs at a time, the others queue (`GVM_SCAN_*` in `gvm/.env`, [GVM README 2](gvm/README.md#2-scans)) |
| hourly | heartbeat to the SOC – once activated (`scripts/heartbeat.sh`, finishing step) |
| 00:30 UTC | Elasticsearch snapshot (`daily-snapshots`) |
| 01:00 | GLPI database dump (`glpi/lib/backup_db.sh`, 14 days) |
| 03:00 | all scripts in `scripts/`, in this order: `glpi-siem-export.py` (inventory → SIEM, BitLocker keys → GLPI), `hunt-vulnerable-software.py` (also builds the NVD / KEV cache), `gvm-export.py` (GVM scan results → SIEM alerts + OS / services into GLPI), then alphabetically: `check_ssh_mfa.sh`, web log download, `hunt-accessed-before-blocked.py`, `hunt-endpoint-compliance.py`, `hunt-expiry.py`, `hunt-new-admin-conn.py`, `hunt-new-devices.py`, `hunt-support-end.py`, `hunt-unknown-devices.py` and client scripts |
| on the hosts: daily + at startup | `SOC Enrollment` / `soc-enroll.timer` (install / update agents from the bundle), `SOC Baseline` / `soc-baseline.timer` (baseline check) – alert only on changes, plus a status event per run for the compliance hunt |
| 07:00 | snapshot check (`elk/lib/snapshot_status.sh`) |
| 1st of month | detection rules re-applied (prebuilt rule updates, summer / winter time for work hours) |

All jobs are in one cron file, `/etc/cron.d/soc-stack`, written by `setup_on_debian_13.sh`; jobs of components that are not installed are skipped.

**Manual, daily (5–10 min):** Kibana → `Security` → `Alerts` → work through new alerts (section 6), then mark them `Acknowledged` / `Closed`.

## 5. Weekly and monthly tasks

| Interval | Task | How |
|---|---|---|
| weekly | rule health | `Security` → `Rules` → `Rule monitoring`: failed rules, rules without data |
| weekly | noisy rules | Alerts grouped by rule name → tune (section 6.3) |
| monthly | stack update | Debian `apt upgrade`, then `./update_stack.sh` – new rules, hunts and the versions of ELK, GLPI and Velociraptor pinned by the SOC (section 11) |
| weekly | vulnerability scans | alerts "found by the scan" handled; data view `Vulnerabilities` (`logs-gvm.*`, newest report): high / medium findings planned with the site within the patch management deadlines, false positives marked as override in GVM ([GVM README 2.5](gvm/README.md#25-results-in-the-siem-and-in-glpi)) |
| monthly | vulnerable software | data view `Vulnerabilities`, newest day: hosts with open findings – follow up on old ones with the site |
| monthly | support end | data view `Support end (OS, software, hardware)`, newest day: plan replacements / upgrades with the site |
| monthly | endpoint baseline | Discover: `winlog.provider_name : "SOC-Baseline"` / `process.name : "soc-baseline"` – hosts still not compliant (BitLocker, LAPS) |
| monthly | Elastic integrations | Kibana → `Integrations` → `Installed` → upgrade available |
| monthly | backup | `elk/lib/snapshot_status.sh`, UrBackup / TrueNAS reports |
| quarterly | restore test | [ELK README 4](elk/README.md#4-restore) – restore a snapshot to a test system |
| quarterly | review site values | `custom_vars.conf`, `ADMIN_SOURCES`, excluded destinations, `HOME_COUNTRIES`, `INVENTORY_EXCLUDED`, `LAPS_EXCEPTION`, `applocker-allow.conf`, hosts with `-Skip applocker` – still valid? |
| weekly | endpoint compliance | data view `Endpoint compliance`, newest `@timestamp`: every listed computer fixed or excluded (`COMPLIANCE_EXCLUDED`, with reason); hosts with skipped components / encryption (Discover, last 24 h: `message:"skipped"`) – skip still needed? |
| quarterly | inventory reconciliation | data view `Devices not in the inventory` + GLPI: every device known, decommissioned ones removed |

## 6. Handling alerts

### 6.1 Severity

| Severity | Meaning | Reaction |
|---|---|---|
| critical / high | likely attack, failure or data loss | same day – investigate, contact the site if needed |
| medium | suspicious, needs context | within 1–2 working days |
| low | information / audit | review weekly |

### 6.2 Alerts from stack messages (port 5142)

Rule "SOC - Stack message received" fires for **every** message on port 5142. The field `process.name` shows the sender:

| `process.name` | Meaning | First step |
|---|---|---|
| `heartbeat` | a container / check failed | `docker compose ps` in the component folder |
| `fetch_webhost_logs` | web log download failed | run `scripts/fetch_webhost_logs.sh` manually, check SSH key / path |
| `hunt-accessed-before-blocked` | a client reached an IP / domain before it was blocked | check the client (AV scan, Velociraptor); phishing domain → ask the user, reset password |
| `hunt-new-devices` | unknown device on the network | identify (MAC manufacturer, host name, switch port), confirm with the site |
| `hunt-new-admin-conn` | new admin connection between hosts | expected admin work? otherwise isolate and investigate the source |
| `ssh-mfa` | SSH MFA not active on the stack host | `sudo ./host_hardening/ssh_mfa.sh` |
| `glpi-netdiscovery` | the nightly network discovery failed or GLPI did not accept results | `glpi/data/netdiscovery/last_*.log`, `docker compose logs netdiscovery` in `glpi/`; run again: `docker compose exec netdiscovery soc-netdiscovery once` ([GLPI README 5.5](glpi/README.md#55-network-discovery-devices-without-an-agent)) |
| `gvm-scans` | creating the weekly GVM scans failed, or the feed of a new installation was not loaded after 12 h | `gvm/data/configure_scans.log`, `gvm/lib/configure_scans.sh` and read the error; `docker compose logs gvmd` in `gvm/` |
| `gvm-export` | a weekly GVM scan has had no finished report for 9 days | GVM web UI `Scans` → `Tasks`; [GVM README 5](gvm/README.md#5-troubleshooting) |
| `backup-check` | TrueNAS: a client has no file backup within 26 h, the backup folder is missing / empty, a replication / cloud sync task failed, or a pool is not ONLINE / not scrubbed for 35 days / scrub errors (the same text also goes by e-mail) | TrueNAS → UrBackup web UI (client offline? disk full?); failed task: `Data Protection` → task → logs; pool: `Storage` → `ZFS Health` (scrub schedule, `zpool status`) ([TrueNAS README 10.5](true_nas/README.md#105-daily-backup-check-cron-job)) |
| `soc-security-updates` | `host_hardening/security_updates.sh` failed, or security updates were installed and the host needs a reboot | read `/var/log/soc-security-updates.log`; reboot in a planned window |
| `glpi-backup` | GLPI database dump failed | `glpi/lib/backup_db.sh` and read the error (container `glpi-db` running? disk full?) |
| `soc-run-scripts` | a daily script failed | run it manually (path is in the message) |
| `update-stack` | `update_stack.sh` stopped (local change of a tracked file, `git pull` failed) or a component restart failed | read the message; section 11 |
| anything else | a host forwards its whole syslog to 5142 | remove the forward on that host (e.g. old rsyslog config) |

### 6.3 Investigating an alert

1. Open the alert → `Investigate in timeline` or check the fields `source.ip`, `destination.ip`, `host.name`, `user.name`, `process.name`.
2. Context in `Discover` (data view by source, time range ± 1 hour around the alert), e.g. everything of one host:
   ```
   source.ip : "192.168.2.5" or destination.ip : "192.168.2.5" or host.ip : "192.168.2.5"
   ```
3. DNS queries of a client: data view `pfSense`, query `process.name : "unbound" and source.ip : "<IP>"`.
4. Connections of a client (who talks to whom, how much) – ES|QL in `Discover`:
   ```
   FROM logs-netflow.pfsense-*
   | WHERE source.ip == TO_IP("<IP>")
   | STATS flows = COUNT(*), bytes = SUM(netflow.in_bytes) BY destination.ip, netflow.l4_dst_port
   | SORT bytes DESC
   ```
   Avoid reserved words as column names in ES|QL (`first`, `last`, `minute`, …).
5. Which program on a Windows PC uses a connection (PowerShell as admin):
   ```powershell
   Get-NetTCPConnection -RemoteAddress <IP> | Select LocalPort,RemotePort,State,OwningProcess
   Get-CimInstance Win32_Process -Filter "ProcessId=<PID>" | Select Name,ExecutablePath,CommandLine
   ```
   Linux: `sudo ss -tunp | grep <IP>`.
6. Owner of an external IP (whois uses port 43 – often blocked; RDAP works over HTTPS):
   `curl -s https://rdap.arin.net/registry/ip/<IP>` (redirects to the right registry).
7. Deeper look at an endpoint (running processes, autoruns, event logs, files): Velociraptor GUI → search the host → `Collected` → `+` → artifact, e.g. `Windows.System.Pslist`, `Windows.Sys.StartupItems`, `Windows.EventLogs.Evtx`, `Generic.Client.Info`. Export collections that are evidence (section 8.7).
8. Close the alert with a short note (`Mark as closed`); for a false positive also add an exclusion (6.4).

### 6.4 Excluding IPs, hosts and other false positives

Choose the narrowest exclusion that fixes the false positive and write a comment with **reason and date** next to every exclusion in the config files.

| Situation | Where | Effect | Survives |
|---|---|---|---|
| one IP / host / user / process for **one rule** | Kibana rule exception (below) | only this rule | restarts, rule updates – **not** `hard_reset.sh` |
| host that may scan / reach odd ports (pentest PC, scanner) | `EXCLUDED_HOSTS` in `elk/detection_rules/custom_vars.conf` | all own network rules + hunts | everything (site file) |
| additional allowed DNS server (new VLAN, domain controller) | `DNS_SERVERS` (same file) | rule "DNS bypassing the pfSense resolver" | everything |
| checked keep-alive / licence service (beaconing alert) | `BEACON_EXCLUDED_DESTINATIONS` (same file) | rule "Possible malware beaconing" | everything |
| CDN / cloud domain in the DNS tunneling alert | `DNS_TUNNEL_EXCLUDED_DOMAINS` (same file) | rule "Possible DNS tunneling" | everything |
| drive full by design (backup disk) | `DISK_EXCLUDED_MOUNTS` (same file) | disk-full health rules | everything |
| PC that must be monitored like a server | `MONITORED_SERVERS` (same file) | "Server stopped reporting" | everything |
| admin PC / RMM / backup server (admin connection hunt) | `ADMIN_SOURCES` (same file) | `hunt-new-admin-conn.py` | everything |
| guest Wi-Fi / visitor network | `GUEST_NETWORKS` (same file) | device and admin-connection hunts | everything |
| network outside the SOC (freelancer / tenant network on its own pfSense interface) | `EXCLUDED_NETWORKS` (same file), then `elk/restart.sh` + `glpi/restart.sh`; delete its GVM task `SOC - weekly scan <network>` in GVM (never deleted automatically); isolate it on the pfSense | pfSense / NetFlow events from / to it are dropped before storage (no data, no alerts), not scanned, ignored by the hunts – host logs of your own systems are kept | everything |
| vulnerable-software false positive: wrong product / version scheme, or software that must stay | `VULN_EXCLUDED_SOFTWARE` (word of the name) or `VULN_ALIASES` (correct product) (same file) | vulnerable-software hunt | everything |
| CVE checked: not applicable / mitigated / accepted | `VULN_EXCLUDED_CVES` (same file) | vulnerable-software hunt, GVM export | everything |
| GVM finding is a false positive | GVM web UI: result → `Add override` → `False Positive` (reason in the comment) | GVM reports, GVM alerts in the SIEM | everything (in the GVM database) |
| VPN users who travel / work from another country | `HOME_COUNTRIES` (same file, e.g. `HOME_COUNTRIES=AT IT`) – add the country temporarily, with reason and date | "VPN login from outside the home countries" | everything |
| technical local account with admin rights that logs on automatically (GVM scan account) | `LOCAL_ADMIN_EXCLUDED_USERS` (same file, lower case) | "Local administrator logon" – never for accounts used by people | everything |
| admin workstation / lab PC where local admin use is approved | `LOCAL_ADMIN_ALLOWED_HOSTS` (same file, computer names) – documented exception: reason, approver, date as comment, yearly review | "Local administrator logon" on these computers only | everything |
| test PC / host without TPM yet: no BitLocker, or leave a component out | enrollment option `-Skip encryption` (Windows) / `--skip encryption,sysmon` (Linux) on that host, stored there; `none` removes it ([enrollment handbook 9](CLIENT_ENROLLMENT_HANDBOOK.md#9-skipping-components-or-disk-encryption-on-one-host)) | the baseline's BitLocker / LUKS step, the component – the compliance hunt **still** reports the missing encryption | that host – temporary |
| host approved to run without disk encryption (documented exception) | `COMPLIANCE_ENCRYPTION_EXCLUDED` in `custom_vars.conf` (computer names; reason, approver, date as comment, yearly review) – the only way to silence the encryption finding | `hunt-endpoint-compliance.py` check `encryption` only | everything |
| computer that cannot have the SOC agents / baseline (kiosk, special device) | `COMPLIANCE_EXCLUDED` (same file, computer names, with reason) | `hunt-endpoint-compliance.py` | everything |
| device that may be on the network without a GLPI entry | `INVENTORY_EXCLUDED` (same file: MAC, IP or CIDR) | `hunt-unknown-devices.py` | everything |
| certificates, domains, app secrets to watch / accepted expired item | `EXPIRY_TLS_HOSTS`, `EXPIRY_DOMAINS`, `EXPIRY_DATES` (`name=YYYY-MM-DD`) / `EXPIRY_EXCLUDED` (same file) | `hunt-expiry.py` | everything |
| accepted support-end exception / wrong product match | `EOL_EXCLUDED` (word of the name) / `EOL_ALIASES` (same file) | `hunt-support-end.py` | everything |
| AppLocker blocks a legitimate program / script of the site | its folder (admin-writable only) into `enrollment/site/applocker-allow.conf`, then `enrollment/build_bundle.sh`; urgent on one PC: `enroll.ps1 -Skip applocker` (removes the policy there – undo with `-Skip none`). Whole site: `APPLOCKER_MODE=Audit` / `Off` in `enroll.conf` ([baseline README 2.4](endpoint_security/baseline/README.md#24-windows-applocker)) | PCs take it at their next enrollment run (daily / startup, or run `enroll.ps1` as admin) | everyone, for that path |
| other limits for Windows updates / pending restart (e.g. a site that patches every 6 weeks) | `UPDATE_MAX_DAYS` / `REBOOT_MAX_DAYS` in `enrollment/site/enroll.conf`, then `enrollment/build_bundle.sh` | the "Windows updates" / "Pending restart" checks | everything else – document it (patch management 5) |
| laptops / tablets of a site should stay TPM only (no BitLocker start-up PIN) | `BITLOCKER_PIN=off` in `enrollment/site/enroll.conf`, then `enrollment/build_bundle.sh` ([baseline README](endpoint_security/baseline/README.md)) | the "BitLocker PIN" check | everything else – document the decision (IT security policy 3.1 requires the PIN) |
| site without AD (no LAPS possible) | `LAPS_EXCEPTION` in `enrollment/site/enroll.conf` ([enrollment handbook 6](CLIENT_ENROLLMENT_HANDBOOK.md#6-local-administrator-passwords-laps-or-documented-exception)) | baseline reports LAPS as compliant | everything |
| prebuilt rule useless at this site | exact rule name in `elk/detection_rules/disabled_rules.site.conf` (client file, section 11) | rule stays disabled | everything |
| Linux program that floods the kernel audit log (backup agent, monitoring) | `-a never,exit -F arch=b64 -S execve,connect -F exe=<path>` in `elk/detection_rules/auditd_rules.site.conf` (client file, section 11) | its process starts / connections are not recorded on the Linux hosts | everything |

**Apply changes:** after editing `elk/detection_rules/custom_vars.conf` or `disabled_rules.site.conf` restart ELK: `cd ~/Cybersecurity_Stack/elk && ./restart.sh`. The hunts read the same file on their next run – nothing to apply for them. Values are space-separated; a `#` starts a comment.

**Kibana rule exception (one rule only):**

1. `Security` → `Rules` → open the rule → tab `Rule exceptions` → `Add rule exception` (or from an alert: `…` → `Add rule exception` – the fields are pre-filled).
2. Name it with reason and date, e.g. `DeepSpar licence check 192.168.2.5 - 2026-12-05`.
3. Condition, e.g. `source.ip` `is` `192.168.2.5` – also for NetFlow rules use `source.ip` / `destination.ip` (the `netflow.ipv4_*` fields are text – ranges don't match them). Several values: operator `is one of`.
4. Optional: `Close all alerts that match this exception` → `Add rule exception`.

Exceptions on own rules are kept when `restart.sh` re-imports the rules. A `hard_reset.sh` deletes them – permanent site exclusions therefore belong in the config files above.

**Never** only disable a rule in the UI – the next restart enables it again.

## 7. Common procedures

**Every component works the same way.** Each folder (`elk/`, `glpi/`, `velociraptor/`, `gvm/`) has exactly three scripts – run them inside the folder as the uid 1000 user:

| Script | What it does |
|---|---|
| `./initial_setup.sh` | first installation: asks for the site values, writes `.env`, runs `restart.sh`. Refuses to run over an existing installation. |
| `./restart.sh` | restart **and** apply everything: changed settings (`.env`, `custom_vars.conf`, `disabled_rules.site.conf`, `enrollment/site/`), rules, Kibana setup, installers, enrollment bundle. Idempotent, no data loss. **After any change: restart the component.** |
| `./hard_reset.sh` | delete the component completely and install it again – asks you to type `DELETE`. Agents / clients of it must be re-enrolled. |

The whole stack: `cd ~/Cybersecurity_Stack && ./update_stack.sh` – pulls the newest version and restarts what changed (section 11).

Helpers in `<component>/lib/` are run by `restart.sh` and cron – not needed day to day. The few you may need by hand:

| Rare task | Command |
|---|---|
| restore an ELK snapshot | `elk/lib/restore_snapshot.sh [<snapshot>]` ([ELK README 4](elk/README.md#4-restore)) |
| check the last ELK snapshot | `elk/lib/snapshot_status.sh` (cron does it daily at 07:00) |
| GLPI database dump before a risky change | `glpi/lib/backup_db.sh before-change` (`restart.sh` dumps anyway) |
| restore the GLPI database | [GLPI README 4](glpi/README.md#4-restore) |
| BitLocker recovery key of a PC (sites without AD) or FileVault key of a Mac | `glpi/lib/bitlocker_keys.py show <computer>` · list: `glpi/lib/bitlocker_keys.py list` ([GLPI README 5.4](glpi/README.md#54-bitlocker-key-escrow-computers-without-ad)) |
| passwords | `grep PASSWORD <component>/.env` (stored in the password manager) |
| container status / logs | `docker compose ps` · `docker compose logs <service> --tail 50` in the folder (GLPI / Velociraptor: `set -a; . ./version.conf; set +a` first) |
| rule status from the shell | see below |

New versions of GLPI, the GLPI Agent and Velociraptor are pinned by the SOC in the repository (`lib/update_version.sh` in the development repository, `version.conf` committed) and arrive at the sites with `update_stack.sh`.

```bash
P=$(grep ^ELASTIC_PASSWORD= .env | cut -d= -f2-)
curl -s -u elastic:$P -H 'elastic-api-version: 2023-10-31' \
  http://localhost:5601/api/detection_engine/rules/prepackaged/_status; echo
```

## 8. Operational tasks

### 8.1 Endpoints (enrolling hosts)

**Standard: the enrollment bundle** – installs the site CAs, Elastic Agent, Velociraptor, GLPI Agent, Sysmon, hardening and the baseline in one run and keeps them up to date: Windows via GPO (AD) or one command per PC, Linux, macOS – [CLIENT_ENROLLMENT_HANDBOOK.md](CLIENT_ENROLLMENT_HANDBOOK.md). The commands for this site: `glpi/data/enrollment/ENROLL-COMMANDS.txt`.

The rest of this section is the Elastic Agent alone (e.g. a server where only logs are wanted). Every installation writes ready-to-run enrollment scripts with the current CA and tokens to `elk/data/enrollment/` (re-created on every `./restart.sh`, so after a reinstall they are automatically up to date):

| Host | Script | Run on the host |
|---|---|---|
| Windows x64 | `enroll-windows.ps1` | PowerShell **as administrator**: `powershell -ExecutionPolicy Bypass -File enroll-windows.ps1` |
| Linux (x86_64 / ARM) | `enroll-linux.sh` | `sudo bash enroll-linux.sh` |
| macOS (Apple Silicon / Intel) | `enroll-macos.sh` | `sudo bash enroll-macos.sh` |

**Enroll a new host:**

1. Windows: install Sysmon first (`endpoint_security/Sysmon/Windows/install.ps1`) – without it the Sysmon rules have no data (the enrollment bundle does this).
2. Copy the script to the host, e.g. `scp pk@<stack-IP>:Cybersecurity_Stack/elk/data/enrollment/enroll-linux.sh .` (Windows: `scp` in PowerShell, USB stick or admin share).
3. Run it as shown above. It stops if an agent is already installed (uninstall the old one first: `elastic-agent uninstall`; tamper-protected agents need the uninstall token of the old Kibana).
4. macOS: grant **Full Disk Access** to `/Library/Elastic/Agent/elastic-agent` (System Settings → Privacy & Security).
5. Delete the script on the host – it contains the enrollment token.
6. Check: Kibana → `Fleet` → `Agents` → host `Healthy`; data in Discover (`Windows endpoints` / `Linux / macOS endpoints`) after 1–2 minutes.
7. Notebooks: set up the home office WireGuard tunnel as **always-on** (Windows tunnel service, macOS On-Demand, Linux `wg-quick@` unit – [pfSense README 4](pfsense/README.md#4-wireguard-vpn-admin-access--home-office), IT security policy 15). Without it the agents report nothing while the notebook is out of the office. The pfSense needs alias `HOST_SOC` + rules "SOC agents" / "WireGuard from inside" ([pfSense README 5](pfsense/README.md#5-firewall-rules-minimum-baseline)).

Details, prerequisites (ports 8220 / 9200, `artifacts.elastic.co`) and mass deployment (GPO, Intune, RMM): [ELK README 6](elk/README.md#6-endpoint-enrollment-elastic-agent).

| Task | How |
|---|---|
| re-create the scripts | `cd elk && ./restart.sh` (print one: `lib/agent_enrollment.sh windows`) |
| remove / replace a host | Kibana → `Fleet` → `Agents` → agent → `Unenroll`; on the host `elastic-agent uninstall` |
| enrollment token leaked | Kibana → `Fleet` → `Enrollment tokens` → revoke + create a new one for the policy → `cd elk && ./restart.sh` |
| Sysmon data missing | Sysmon not installed on the host – the agent only reads its log |
| enable prebuilt rules for a new data source (AD, M365, Elastic Defend, …) | remove the `#` in `elk/detection_rules/enabled_tags.conf` → restart ELK |

### 8.2 Network and pfSense

| Task | How |
|---|---|
| new VLAN / network | allow DNS to its pfSense IP: add it to `DNS_SERVERS`; guest network → `GUEST_NETWORKS`; network outside the SOC (freelancers, tenants) → `EXCLUDED_NETWORKS`, not `DNS_SERVERS` ([6.4](#64-excluding-ips-hosts-and-other-false-positives)); pfSense remote syslog / NetFlow already cover all interfaces |
| device bypasses the pfSense DNS | check the pfSense firewall log for the pair (block = attempt only); configure the device to use the pfSense; enforce with a pfSense rule per network: block TCP/UDP 53 and 853 to anything but the pfSense. One alert per host + server per 24 h |
| new switch / AP sends logs | syslog to `<stack-IP>:5143` (or 514) – [README 2.5](elk/README.md#25-access-points-and-switches-port-5143--514) |
| new TrueNAS (backup / file server) sends logs | syslog to `<stack-IP>:5144` with audit logs – [TrueNAS README 16](true_nas/README.md#16-sending-logs-to-the-siem-syslog), [ELK README 2.9](elk/README.md#29-truenas-port-5144) |
| internal DNS names | [pfsense/custom_dns_records.md](pfsense/custom_dns_records.md) |
| host floods port 5142 | find it: `sudo tcpdump -ni any port 5142 -c 20` → on that host remove the forward (`grep -rn 5142 /etc/rsyslog*`); temporary: `sudo ufw insert 1 deny from <IP> to any port 5142 proto udp` |

### 8.3 Detection rules and hunts

| Task | How |
|---|---|
| add an own rule | build + test in Kibana → `Export rule` → line into `elk/detection_rules/custom/*.ndjson` (`rule_id` prefix `pentest-experts-com-`, tag `SOC Custom`, site values as `{{NAME}}` + entry in `custom_vars.conf.sample`) → restart ELK ([README 7](elk/README.md#7-detection-rules)) |
| add a rule for **this client only** | same, but into `elk/detection_rules/custom/site-<name>.ndjson` (`rule_id` prefix `site-`) – never into the `pentest-experts-com-*` files (section 11) |
| remove an own rule | delete its line from the `.ndjson` → restart ELK (deletes it in Kibana) |
| change work hours (VPN off-hours rule) | `WORK_DAYS`, `WORK_START`, `WORK_END`, `TIMEZONE` in `elk/detection_rules/custom_vars.conf` → restart ELK; 24/7 site: `WORK_DAYS=none` |
| run a hunt manually / over more days | `~/Cybersecurity_Stack/scripts/hunt-<name>.py --dry-run` (no alerts, no state change); `hunt-accessed-before-blocked.py --dry-run --days 14` |
| re-learn a hunt baseline | delete `elk/data/hunts/<hunt>/` (state) – the next run learns again without alerts |
| add / remove a daily script | copy it into `scripts/` and make it executable (`chmod +x`) – runs at 03:00; remove it or `chmod -x` to stop |
| threat intel keys | `ABUSECH_AUTH_KEY` / `OTX_API_KEY` in `elk/.env` → restart ELK ([README 7.2](elk/README.md#72-threat-intelligence-abusech-alienvault-otx)) – check the providers' terms for commercial use |

### 8.4 Web host logs (websites at a hosting provider)

Access logs of websites hosted externally (e.g. All-Inkl) are downloaded daily at 03:00 and checked by the web attack rules ([ELK README 7.1](elk/README.md#71-web-attack-detection)). One hosting account can contain many domains – all are fetched.

**Set up (once per site):**

1. Copy script and configuration into the active scripts folder:
   ```bash
   cd ~/Cybersecurity_Stack
   cp script_samples/fetch_webhost_logs.sh script_samples/stack_event.sh scripts/
   cp script_samples/webhosts.conf.sample scripts/webhosts.conf
   chmod +x scripts/fetch_webhost_logs.sh scripts/stack_event.sh
   ```
2. SSH key of the stack user (`pk`): create once if missing (`ssh-keygen -t ed25519`), add `~/.ssh/id_ed25519.pub` to the hosting account (All-Inkl: KAS → SSH access, or `ssh-copy-id`).
3. Find the log folder and test the login (also stores the host key):
   ```bash
   ssh <ssh-user>@<host> 'pwd; ls -d /www/htdocs/*/logs 2>/dev/null; ls <log-folder> | head'
   ```
4. Edit `scripts/webhosts.conf` – one line per hosting account (label must be unique, absolute log folder, file pattern):
   ```
   kas-1   ssh-w0123456   w0123456.kasserver.com   /www/htdocs/w0123456/logs   access_log_*
   ```
5. First run manually: `scripts/fetch_webhost_logs.sh` → `OK: kas-1: <n> new file(s)`. The first run downloads the whole history – expect a burst of "Web attack attempts" alerts from past weeks.
6. Check: Discover, data view `Web server` – field `url.domain` lists the websites.

From then on it runs daily with all scripts in `scripts/`. Already downloaded files are never fetched again (`elk/data/ingest/filebeat/.fetched_<label>`).

| Task | How |
|---|---|
| add another hosting account | new line in `scripts/webhosts.conf` + steps 2–3 |
| re-import all logs of an account | delete its indexed data first (otherwise duplicates), then the file `.fetched_<label>` |
| download fails (high alert `fetch_webhost_logs`) | `scripts/fetch_webhost_logs.sh <label>` manually – SSH key, host key, path |

### 8.5 Stack host and ELK

| Task | How |
|---|---|
| ELK version | pinned in `elk/version.conf` by the SOC – arrives with `./update_stack.sh` (section 11) |
| change the log retention | `LOG_RETENTION_DAYS` in `elk/.env` → `./restart.sh` – applies to all existing logs ([README 1.1](elk/README.md#11-log-retention)) |
| more memory for Elasticsearch / Kibana | `ES_MEM_LIMIT` / `KB_MEM_LIMIT` in `elk/.env` → `./restart.sh` ([sizing](elk/README.md#01-host-sizing-single-host)) |
| stack host disk filling up | check `df -h`, `du -sh elk/data/*`; snapshots are kept 7 days; old Docker images: `docker image prune -af` |
| new admin with SSH access | their public key into `~/.ssh/authorized_keys`, then in their session `sudo ./host_hardening/ssh_mfa.sh enroll` |
| new phone for TOTP | log in with a scratch code → `sudo ./host_hardening/ssh_mfa.sh enroll` |
| stack host gets a new IP | certificates and agents use the IP – plan a `hard_reset.sh` and re-enroll the agents |

### 8.6 Adding other log sources

| Source | Way | Guide |
|---|---|---|
| log files (application, export, one-off import) | Filebeat input with its own data stream in `elk/filebeat.yml`, files into `elk/data/ingest/filebeat/` | [ELK README 2.6 A](elk/README.md#26-adding-a-log-source) |
| quick one-off file import | drop the file into `elk/data/ingest/logstash/` → `logs-ingest.file-default` | same |
| device that only speaks syslog | existing port if the class fits (switch / AP → 5143), otherwise a new port in `logstash.conf`, `docker-compose.yml` and ufw | [ELK README 2.6 B](elk/README.md#26-adding-a-log-source) |
| server with Elastic Agent (IIS, SQL Server, …) | add the integration to the agent policy in `elk/lib/kibana_setup.sh` | [ELK README 2.6 C](elk/README.md#26-adding-a-log-source) |

After adding a source: data view in `elk/lib/kibana_setup.sh`, row in the source table ([ELK README 2.1](elk/README.md#21-overview)) and this handbook if operators need to know it.

### 8.7 Velociraptor (forensics on endpoints)

Every `./restart.sh` writes installers with this server's address and CA to `velociraptor/data/enrollment/` ([README 5](velociraptor/README.md#5-clients)):

| Host | File | Install (as administrator / root) |
|---|---|---|
| Windows x64 | `velociraptor-client-windows-amd64.msi` | `msiexec /i velociraptor-client-windows-amd64.msi /qn` (or GPO / RMM) |
| Debian / Ubuntu | `velociraptor_client_<version>_amd64.deb` | `sudo apt install ./<file>` |
| RHEL / Fedora | `velociraptor_client_<version>_x86_64.rpm` | `sudo dnf install ./<file>` |
| macOS, ARM | `client.config.yaml` + release binary | [README 5.1](velociraptor/README.md#51-installing) |

| Task | How |
|---|---|
| check a client | GUI → search box: `all` (every client) or `host:<name>` → green dot = connected; Windows: `Get-Service Velociraptor`, Linux: `systemctl status velociraptor_client` |
| collect from one host | client → `Collected` → `+` → artifact → `Launch` |
| collect from all hosts (hunt) | `Hunt Manager` → `+` → artifact, optional label / OS filter → start; results in `Notebook` |
| keep evidence | collection → `Download Results` (ZIP) → store with the incident documentation – the datastore is **not** backed up |
| remove a client | uninstall on the host, then GUI → client → `Delete client` |
| new admin for the GUI | GUI → `Users` → `+` (role `administrator` or `investigator`); only `admin` is managed by `.env` |
| stack host gets a new IP | `SERVER_ADDRESS` in `velociraptor/.env` → `./restart.sh` → reinstall all clients ([README 5.2](velociraptor/README.md#52-upgrading-removing-moving)) |

### 8.8 GLPI (inventory) and vulnerable software

Every `./restart.sh` writes agent installers with this server's address, CA and inventory password to `glpi/data/enrollment/` ([README 5](glpi/README.md#5-agents)):

| Host | Files (copy both into one folder) | Install |
|---|---|---|
| Windows x64 | `windows/GLPI-Agent-<v>-x64.msi` + `install-glpi-agent-windows.ps1` | PowerShell **as administrator**: `powershell -ExecutionPolicy Bypass -File install-glpi-agent-windows.ps1` |
| Linux | `linux/glpi-agent-<v>-linux-installer.pl` + `install-glpi-agent-linux.sh` | `sudo bash install-glpi-agent-linux.sh` |
| macOS | `macos/*.pkg` + `glpi-agent-soc.cfg` + `glpi-ca.crt` | [README 5.1](glpi/README.md#51-installing) |

Delete the scripts on the host afterwards – they contain the inventory password.

| Task | How |
|---|---|
| check a host | GLPI → `Assets` → `Computers` → host → `Last inventory`; on the host: `glpi-agent --force` (Windows: `C:\Program Files\GLPI-Agent\glpi-agent.bat --force`) |
| inventory in the SIEM | Kibana data view `GLPI inventory` (newest `glpi.snapshot`); manual export: `scripts/glpi-siem-export.py` |
| vulnerable-software alert | message lists software, version, host and CVEs (KEV = actively exploited → same day). Update / remove the software on the host, the next nightly run no longer finds it. Details: [ELK README 7.6](elk/README.md#76-hunt-vulnerable-software-glpi-inventory--nvd--kev) |
| check the hunt by hand | `scripts/hunt-vulnerable-software.py --dry-run` (current findings, `NEW` = would alert); `--explain <name>` (which product a software name matches) |
| software not checked / wrong product | `--explain <name>` → `VULN_ALIASES` in `custom_vars.conf` (6.4) |
| faster NVD updates | free API key from nvd.nist.gov → `NVD_API_KEY=<key>` in `elk/.env` |
| personal GLPI accounts | `Administration` → `Users` → `Add`, enable 2FA (TOTP) per user; `glpi` = break-glass |

Linux packages are not checked by the hunt (distributions backport fixes, version comparison gives false positives) – Linux hosts rely on automatic security updates.

| Task | How |
|---|---|
| support-end alert | OS / software / hardware whose vendor support ended or ends within 180 days – plan the upgrade / replacement with the site; hardware: enter the vendor support end in GLPI (`Management` tab). [ELK README 7.8](elk/README.md#78-hunt-vendor-support-end-glpi-inventory--endoflifedate) |
| unknown-device alert | device active on the network but not in GLPI – identify (MAC manufacturer, DHCP name, switch port), then enroll it / enter it in GLPI or add it to `INVENTORY_EXCLUDED`. [ELK README 7.7](elk/README.md#77-hunt-devices-not-in-the-inventory) |
| unencrypted computers | data view `GLPI inventory`, newest snapshot, `glpi.computer.system_disk_encryption : "not encrypted"` |

### 8.9 Endpoint baseline, inventory and VPN alerts

| Alert | Meaning | First step |
|---|---|---|
| **SOC - Local administrator logon** (high) | a LOCAL account with admin rights logged on (event 4672) – required by the IT security policy at every site (except approved admin workstations, `LOCAL_ADMIN_ALLOWED_HOSTS`) | ask the site / IT who it was. Expected (installation by IT) → close with a note; unknown → incident: isolate the PC (Velociraptor), reset the password (with AD: LAPS rotates it after 8 h) |
| SOC - AppLocker blocked a program or script (medium) | a normal user started something outside Windows / Program Files that is not signed (download, attachment, USB, script) | path in the alert: malware / phishing payload → isolate the PC, Velociraptor; a legitimate site tool → add its folder to `applocker-allow.conf` (section 6.4) |
| SOC - USB storage device connected (low) | USB disk / phone / CD on a host (logged, not blocked) | weekly review; many files copied before an employee leaves → follow up with the site |
| SOC - Endpoint baseline not met or enrollment incomplete (low) | message names the failed check (BitLocker, BitLocker PIN on laptops, screen lock, LAPS, audit policy, Windows updates > 30 days, pending restart > 7 days) or the failed component; BitLocker PIN: as admin on the laptop `C:\ProgramData\SOC\Baseline\soc-baseline-windows.ps1 -SetBitLockerPin` | fix on the host – [enrollment handbook 7](CLIENT_ENROLLMENT_HANDBOOK.md#7-checking-and-troubleshooting); the host reports "compliant" / "complete" on its next run |
| **SOC - VPN login from outside the home countries** (high) | a VPN login from a country not in `HOME_COUNTRIES` | ask the user (travel?). Not the user → disable the VPN account, reset the password, check what the session accessed (NetFlow). Travel → `HOME_COUNTRIES` temporarily (6.4) |
| SOC - Endpoint not compliant (medium) | daily hunt: a computer got a new failed check – agent not reporting, baseline / enrollment missing or failed, disk not encrypted (check ids in `glpi.compliance.failed`) | fix on the host ([enrollment handbook 7](CLIENT_ENROLLMENT_HANDBOOK.md#7-checking-and-troubleshooting)); not enrolled → enroll it; may not have agents → `COMPLIANCE_EXCLUDED` (6.4) |
| SOC - Device on the network not in the inventory (medium) | see 8.8 | 8.8 |
| SOC - Vendor support ended / ends soon (medium / low) | see 8.8 | 8.8 |
| **SOC Health - TrueNAS drive / ZFS pool error** (high) | disk I/O errors, ZFS checksum / I/O errors or a degraded / faulted vdev on a TrueNAS backup or file server | TrueNAS `Storage` → pool status and `Alerts`; replace the drive (`zpool status`), run a scrub, check that the backups are complete – [ELK README 2.9](elk/README.md#29-truenas-port-5144) |
| **SOC - TrueNAS snapshot, dataset or protection task deleted** (high) | snapshots, a dataset or a snapshot / replication / cloud sync task were deleted or changed (TrueNAS audit log) | ask the admin who did it (`System` → `Audit`: user, IP); not planned → treat as ransomware on the backup server: disconnect it from the network, check the off-site copy – [emergency plan](compliance_docs/en/emergency_plan.md) |
| SOC - TrueNAS failed logins (medium) | 5 failed SSH / Web UI / SMB logins on a TrueNAS within 10 minutes | source in the messages: old password on a client (mapped drive) → fix; unknown source → block it on the pfSense, check the TrueNAS users |

### 8.10 Expiry alerts (certificates, domains, secrets)

Daily hunt `scripts/hunt-expiry.py` ([ELK README 7.11](elk/README.md#711-hunt-expiry-dates-certificates-domains-secrets)), data view `Expiry dates`. Add what the site depends on to `elk/detection_rules/custom_vars.conf` (6.4): `EXPIRY_TLS_HOSTS` (pfSense GUI, NAS, public web sites), `EXPIRY_DOMAINS`, `EXPIRY_DATES` (app secrets, licences – instead of a calendar entry). The stack's own certificates are always checked.

| Alert | Meaning | First step |
|---|---|---|
| SOC - Certificate, domain or secret expires soon (medium) | an item reached 30 / 14 / 7 days before expiry (one alert per stage) | renew: stack certificate → component README (ELK `data/certs` + `./restart.sh`, GLPI keeps `server.key`, Velociraptor `restart.sh`); TLS host → its admin UI / pfSense CA ([pfSense README 8.7](pfsense/README.md#87-renewal)); domain → registrar (auto-renew on?); secret → create the new secret, update `.env`, then the date in `EXPIRY_DATES` |
| **SOC - Certificate, domain or secret expired** (high) | it has expired | same as above, now; Fleet Server / ELK CA expired → agents are offline until renewed, re-enroll if the CA changed ([enrollment handbook](CLIENT_ENROLLMENT_HANDBOOK.md)) |
| (no alert) stage `error` | a TLS host in `EXPIRY_TLS_HOSTS` was not reachable | host renamed / removed → update the list |

## 9. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| no prebuilt rules after install | the `restart.sh` output shows an `ERROR` at the detection rules – check Kibana internet access (`epr.elastic.co`), restart ELK again |
| Kibana container exits (code 134) | out of memory – `KB_MEM_LIMIT` in `.env` at least `2g`, `./restart.sh` |
| many rules with "Unable to find matching indices" | the data source is not connected yet (e.g. no agents) – expected |
| no pfSense data | pfSense remote syslog to `<stack-IP>:5141`, contents `Everything` ([README 2.3](elk/README.md#23-pfsense--step-by-step)) |
| flood of "Stack message received" | a host forwards its whole syslog to 5142 – `sudo tcpdump -ni any port 5142` shows the sender |
| enrollment fails: "Installed as a system package" / `/usr/bin/elastic-agent: no such file` | old elastic-agent `.deb` / `.rpm` still registered: `sudo apt purge elastic-agent` (or `rpm -e`), remove `/etc/elastic-agent /var/lib/elastic-agent /usr/share/elastic-agent /opt/Elastic/Agent`, run the enrollment script again |
| no agent data at all (Fleet shows 0 agents, compliance "agents not reporting") | `cd elk && docker compose ps -a` – `fleet-server` exited (e.g. timed out waiting for Elasticsearch at start): `./restart.sh`. The long-running ELK containers have `restart: unless-stopped`, so Docker restarts them after a crash or reboot |
| agent does not connect | from the client: `curl -k https://<stack-IP>:8220/api/status`; ufw / pfSense rules between VLANs |
| `401 Unauthorized` on API calls | wrong folder (no `.env`) or old password after a reset |
| ES\|QL error "no viable alternative" | reserved word as column name (`first`, `last`, `minute`, …) – rename it |
| `initial_setup.sh` aborts: `.env` exists | ELK is already installed – use `./restart.sh`, or `./hard_reset.sh` to start over |
| Velociraptor client not in the GUI | from the client `curl -k https://<stack-IP>:8000/server.pem`; pfSense rules for TCP 8000; reinstalled stack → client still has the old CA, reinstall it ([README 8](velociraptor/README.md#8-troubleshooting)) |
| Linux Velociraptor client: `GLIBC_2.38 not found` | old installer – `cd velociraptor && ./restart.sh`, on the host `sudo apt install --reinstall ./velociraptor_client_<version>_amd64.deb` |
| GLPI agent: `authentication required, wrong credentials` / certificate error | agent from an older installation (other password / CA) – run the current installer again ([GLPI README 9](glpi/README.md#9-troubleshooting)) |
| no `GLPI inventory` data in Kibana | GLPI not running at 03:00, or no agents yet – `scripts/glpi-siem-export.py --dry-run` |
| `hunt-vulnerable-software.py` fails (`soc-run-scripts` alert) | NVD API not reachable / rate limit – run it manually; it retries 5 × and keeps the cached feed |
| Velociraptor `docker compose` error "run ./restart.sh (reads version.conf)" | use `./restart.sh`, or `set -a; . ./version.conf; set +a` before `docker compose` |
| `update_stack.sh`: "tracked files were changed on this host" | someone edited a repository file at the site – move the change into a client file (section 11), then `git checkout -- <file>` and run the update again (`git diff <file>` shows the change) |
| host enrollment fails / incomplete | [CLIENT_ENROLLMENT_HANDBOOK.md 7](CLIENT_ENROLLMENT_HANDBOOK.md#7-checking-and-troubleshooting) |
| host enrolled but not in the SIEM / unclear what is missing on a host | read-only check on the host: `check_baseline_<os>` from the bundle ([baseline README 2.5](endpoint_security/baseline/README.md#25-read-only-check-scripts-check_baseline_)) – shows baseline, enrollment, agents, Fleet certificate and ports |

## 10. Security of the stack host

- SSH only with key + TOTP ([host_hardening](host_hardening/README.md)); the daily `scripts/check_ssh_mfa.sh` (03:00) alerts if MFA is missing.
- Local console login (keyboard / hypervisor) is the break-glass access – protect physical / hypervisor access.
- Security updates of the host OS: `sudo host_hardening/security_updates.sh` – security updates only (Debian / Ubuntu security archive, RHEL `--security` advisories), as a cron job set by the admin ([host_hardening](host_hardening/README.md#security-updates-debian--ubuntu-red-hat-family)); failures / reboot needed → 5142 with `--siem 127.0.0.1`.
- Secrets: `elk/.env`, `velociraptor/.env`, `velociraptor/data/config/` (CA and server keys), `glpi/.env`, `glpi/data/certs/`, `glpi/data/keys/` (decrypts the escrowed BitLocker keys), the GLPI agent install scripts, `glpi/data/enrollment/ENROLL-COMMANDS.txt`, `enrollment/site/` and all `custom_vars.conf` are git-ignored – never commit them; the repository is public.
- Velociraptor GUI (8889) only from the admin network – enforce on the pfSense, Docker ports bypass ufw ([README 2](velociraptor/README.md#2-ports-and-network)).
- Only outbound connections leave the site: alerts / status (SOC), Elastic package registry, threat intel feeds, block lists, NVD API (generic queries only – no inventory data), GitHub / Docker Hub for pinned releases. No inbound ports from the internet.
- Enrollment tokens (in `elk/data/enrollment/` and the enrollment bundle) are secrets – delete copies after use.

## 11. Updating the stack and client customizations

Every site runs the same repository. Updates come with `git pull` – so **nothing a client needs may be changed in a tracked file**; client changes live in separate, git-ignored files, which an update never touches.

**Update procedure** (monthly, or when the SOC announces new rules / fixes), as the uid 1000 user:

```bash
cd ~/Cybersecurity_Stack
./update_stack.sh
```

1. Stops if a tracked file was changed on this host (names the file, reports to the SIEM) – nothing is overwritten.
2. `git pull --ff-only`, shows the new commits.
3. Restarts each **installed component whose folder changed** – usually only ELK (rules, data views, settings); the other components change rarely. New hunts and daily scripts in `scripts/` need nothing – cron runs them.
4. A **new component** is only listed – an admin installs it (`cd <folder> && ./initial_setup.sh`).
5. Enrollment changes rebuild the bundle – enrolled hosts update their agents within a day.
6. Errors are reported to the SIEM (`process.name` `update-stack`).

**Where client customizations go:**

| What | Client file (git-ignored) | Example / template in the repository |
|---|---|---|
| site values for rules and hunts (networks, exclusions, countries, work hours) | `elk/detection_rules/custom_vars.conf` | `custom_vars.conf.sample` – new variables of an update appear there; copy them with a value if the default does not fit |
| client-specific detection rules | `elk/detection_rules/custom/site-<name>.ndjson`, `rule_id` prefix `site-`, tag `SOC Custom` | export format of the `pentest-experts-com-*.ndjson` files |
| client-specific scripts (daily at 03:00) | `scripts/<name>.sh` / `.py` – a **new file**, never a changed copy of a repository script; name it e.g. `site-<name>.sh` | `script_samples/` (`fetch_webhost_logs.sh`, `webhosts.conf.sample`, `heartbeat.sh`) |
| passwords, addresses, versions per component | `<component>/.env` | written by `initial_setup.sh` |
| enrollment: CAs, components, ASR mode, LAPS exception | `enrollment/site/` | `enrollment/enroll.conf.sample` |
| kernel audit rules / exclusions for this client (Linux) | `elk/detection_rules/auditd_rules.site.conf` – placed before the defaults | `elk/detection_rules/auditd_rules.conf` |
| prebuilt rules disabled for this client | `elk/detection_rules/disabled_rules.site.conf` (same format; rules useless at **all** sites go into the tracked `disabled_rules.conf` in the repository) | `disabled_rules.conf` |

A repository script needs a client change? Ask the SOC for an option in the script (setting in `custom_vars.conf` / `.env`) instead of editing it – that's how all settings above came about.

### 11.1 Component outdated or affected by a CVE

Every component version is **pinned in git** (`<component>/version.conf`, helper image in `versions.conf`) – a site never updates on its own. So a fix always goes the same way: the SOC pins the new version in the repository, tests it, pushes it, and every site gets it with `./update_stack.sh`. Deadlines follow the patch management policy (emergency 48 h, critical 7 days, high 14 days, medium 30 days).

**1. Notice it** – watch (e-mail / RSS / GitHub "Watch → Releases + Security advisories"):

| Component | Pinned in | Where advisories appear |
|---|---|---|
| Elasticsearch, Kibana, Logstash, Fleet Server, Elastic Agent | `elk/version.conf` (`STACK_VERSION`) | Elastic security announcements (discuss.elastic.co → Announcements → Security) |
| Velociraptor (server + clients) | `velociraptor/version.conf` | github.com/Velocidex/velociraptor releases / advisories |
| GLPI, GLPI Agent, MariaDB, nginx | `glpi/version.conf` | github.com/glpi-project/glpi and glpi-agent security advisories; MariaDB / nginx security pages |
| Greenbone (GVM) containers | `gvm/version.conf` | greenbone.net community forum / GitHub |
| busybox helper image | `versions.conf` | Docker Hub |
| Sysmon, endpoint installers | `enrollment/build_bundle.sh` (download) | Microsoft Sysinternals |
| Debian host, Docker Engine | the host (`apt`) | debian-security-announce, Docker release notes |

Also: the weekly GVM scan covers the stack host (findings in data view `Vulnerabilities`), and `<component>/lib/update_version.sh` without arguments shows the newest release. Current versions on a site: `grep -h VERSION */version.conf; docker compose -f elk/docker-compose.yml images`.

**2. Assess** – write it down (patch log / ticket): affected version range vs. the pinned version; which service and port (agent ports `8220` / `9200` / `8000` / `8443` are reachable from all client networks, the web UIs `5601` / `8889` / `9392` should only be reachable from MGMT / `WG_ADMIN`); is it exploited (CISA KEV)? → priority and deadline.

**3. Mitigate until the update is out** (patch management 6): restrict the port on the pfSense / `ufw` to the MGMT network, stop a component that is not needed right now (`cd gvm && docker compose stop` – GVM / Velociraptor can be off for days, ELK and GLPI not), switch off the affected feature. Document it.

**4. Build the update** (SOC maintainer, in the own repository, tested on the lab / own site first):

1. Backups first: ELK snapshot now (`curl --cacert elk/data/certs/ca/ca.crt -u elastic:<password> -X POST https://localhost:9200/_slm/policy/daily/_execute`, check `elk/lib/snapshot_status.sh`), GLPI dump (`glpi/lib/backup_db.sh` – `restart.sh` dumps too), copy of `velociraptor/data/config`.
2. `cd <component> && lib/update_version.sh [version]` – writes `version.conf` (checks that all images / files exist, pins digests / SHA-256). MariaDB / nginx / busybox: edit the line by hand (stay on the same LTS / stable line).
3. Read the release notes – breaking changes, config changes. **ELK:** only minor / patch updates with the script; a major version needs the upgrade path (latest minor of the old major first, Kibana `Upgrade Assistant` without critical issues).
4. `./restart.sh` of the component, then test:

   | Component | Test |
   |---|---|
   | ELK | Kibana login, `Fleet` → Fleet Server and agents `Healthy`, new documents in pfSense / NetFlow / endpoint data views, `lib/detection_rules.sh` ends with "Detection rules OK" |
   | GLPI | web UI login, an agent inventory arrives (`glpi-agent --force` on a client), enrollment bundle `/enroll/` reachable |
   | Velociraptor | GUI login (8889), clients online, a small hunt |
   | GVM | web UI (9392), feed status, a scan task starts |

5. Commit `version.conf` with the reason (`Elastic 9.5.8 – CVE-2026-xxxxx`), push.

**5. Roll out** on every site within the deadline: `./update_stack.sh` (restarts only the changed components, rebuilds the enrollment bundle), then the tests above. Endpoint parts: Velociraptor client, GLPI Agent and Sysmon update themselves with the daily enrollment run; **Elastic Agents** are updated in Kibana `Fleet` → `Agents` → select all → `Upgrade agents` (agents can't be newer than the Fleet Server).

**Host OS:** security updates with `sudo host_hardening/security_updates.sh` (cron, [host_hardening](host_hardening/README.md#security-updates-debian--ubuntu-red-hat-family)); all other updates (point release, Docker Engine) planned: `sudo apt update && sudo apt full-upgrade`, reboot after a kernel / libc / systemd update (`sudo needrestart -k` shows it – package `needrestart`) – the containers come back by themselves (`restart: unless-stopped`); then the ELK test above.

**Rollback** if the new version breaks: `git revert <commit>` in the repository, push, `./update_stack.sh`. That works for Velociraptor and patch updates without data changes. **Not** for data that was migrated: Elasticsearch can't go back to an older version (reinstall the old version and restore the snapshot taken *before* the update – newer logs are lost), GLPI after a schema update (import the dump from before), GVM (`hard_reset.sh`, scans run again). So: snapshot / dump before every update, and lab first.

**6. Close:** note the version, date and sites in the patch log; if a client was exposed (e.g. exploited before the fix), check the SIEM for signs of exploitation and inform the client.
