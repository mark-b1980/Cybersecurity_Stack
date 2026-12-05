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
  - [8.1 Endpoints](#81-endpoints)
  - [8.2 Network and pfSense](#82-network-and-pfsense)
  - [8.3 Detection rules and hunts](#83-detection-rules-and-hunts)
  - [8.4 Web host logs](#84-web-host-logs)
  - [8.5 Stack host and ELK](#85-stack-host-and-elk)
- [9. Troubleshooting](#9-troubleshooting)
- [10. Security of the stack host](#10-security-of-the-stack-host)

## 1. Overview

One host per site runs the whole stack in Docker. **All data stays on site; only alerts and status messages leave it.**

| Component | Purpose | Folder | Access |
|---|---|---|---|
| ELK (Elasticsearch, Kibana, Logstash, Fleet) | SIEM: logs, detection rules, alerts | [`elk/`](elk/README.md) | `http://<stack-IP>:5601`, user `elastic` |
| GVM | vulnerability scans | `gvm/` | `https://<stack-IP>:9392` |
| Velociraptor | DFIR / endpoint forensics | `velociraptor/` | `https://<stack-IP>:8889` |
| Hunt scripts | daily retro-hunts (03:00) | `scripts/` | – |
| pfSense | firewall, DNSBL, Suricata, NetFlow | [`pfsense/`](pfsense/README.md) | baseline config + guide |
| TrueNAS / UrBackup | backups (3-2-1-1-0) | [`true_nas/`](true_nas/README.md) | – |
| Endpoints | hardening baseline | [`endpoint_security/`](endpoint_security/README.md) | – |

**Log sources and ports** (details: [ELK README 2](elk/README.md#2-logging-sources)):

| Port | Source |
|---|---|
| 5141/udp | pfSense (firewall, DNS, Suricata, DHCP, VPN) |
| 5142/udp+tcp | stack messages – scripts report **problems** here; every message = high alert |
| 5143/udp, 514/udp | access points and switches (Omada, Cisco) |
| 2055/udp | NetFlow from the pfSense |
| 8220/tcp | Elastic Agents (Windows, Linux, macOS) via Fleet |

## 2. Where things are

| What | Where | In git? |
|---|---|---|
| ELK passwords, encryption key, threat intel keys | `elk/.env` | no – store in the password manager |
| Site values for detection rules (DNS servers, allowed scanners, work hours, exclusions) | `elk/detection_rules/custom_vars.conf` (template `.sample`) | no |
| Rule tuning (disabled prebuilt rules) | `elk/detection_rules/disabled_rules.conf` | yes |
| Enabled data sources for prebuilt rules | `elk/detection_rules/enabled_tags.conf` | yes |
| Own detection rules | `elk/detection_rules/custom/*.ndjson` | yes |
| Site values for hunts (guest networks, admin hosts) | `scripts/custom_vars.conf` | no |
| Active site scripts (web log download, …) | `scripts/` – only `hunt-*.py` are in git | partly |
| Templates (cron, heartbeat, web log download) | `script_samples/` | yes |
| ELK data | `elk/data/live` (databases – never copy), `elk/data/backup` (snapshots – back up), `elk/data/certs` | no |
| Hunt state (what was already seen) | `elk/data/hunts/<hunt>/` | no |

## 3. Deploying a new site

1. Size the host: [ELK README 0.1](elk/README.md#01-host-sizing-single-host).
2. `sudo ./setup_on_debian_13.sh` – packages, ufw ports, sudo, daily script cron (`/etc/cron.d/soc-scripts`).
3. SSH with key + TOTP: `sudo ./host_hardening/ssh_mfa.sh` ([guide](host_hardening/README.md)).
4. `cd elk && ./initial_setup.sh` – asks for guest networks, DNS servers, allowed scanners and the optional threat intel keys, then installs and configures ELK completely (takes 10–15 min). The password is printed at the end.
5. Continue with the deployment playbook: [ELK README 0](elk/README.md#0-deployment-playbook-new-client-site) (pfSense logging, switches, agents, backup).

## 4. Daily operations

**Automatic (no action needed):**

| Time | What |
|---|---|
| every 5 min – 1 h | detection rules (~320 enabled) |
| hourly ¹ | heartbeat to the SOC (`script_samples/heartbeat.sh`) |
| 00:30 UTC | Elasticsearch snapshot (`daily-snapshots`) |
| 03:00 | all scripts in `scripts/`: web log download, `hunt-accessed-before-blocked.py`, `hunt-new-devices.py`, `hunt-new-admin-conn.py` |
| 07:00 ¹ | snapshot check (`elk/snapshot_status.sh`) |
| 08:00 ¹ | SSH MFA check (`host_hardening/check_ssh_mfa.sh`) |
| 1st of month ¹ | `detection_rules.sh` (rule updates, summer / winter time for work hours) |

¹ needs the cron file from `script_samples/crontab.sample` in `/etc/cron.d/` (adjust user and path).

**Manual, daily (5–10 min):** Kibana → `Security` → `Alerts` → work through new alerts (section 6), then mark them `Acknowledged` / `Closed`.

## 5. Weekly and monthly tasks

| Interval | Task | How |
|---|---|---|
| weekly | rule health | `Security` → `Rules` → `Rule monitoring`: failed rules, rules without data |
| weekly | noisy rules | Alerts grouped by rule name → tune (section 6.3) |
| monthly | updates | Debian `apt upgrade`; ELK version: `STACK_VERSION` in `elk/initial_setup.sh` / `.env` → `./restart.sh` (check that all images exist first) |
| monthly | Elastic integrations | Kibana → `Integrations` → `Installed` → upgrade available |
| monthly | backup | `elk/snapshot_status.sh`, UrBackup / TrueNAS reports |
| quarterly | restore test | [ELK README 4](elk/README.md#4-restore) – restore a snapshot to a test system |
| quarterly | review site values | `custom_vars.conf` files, `ADMIN_SOURCES`, excluded destinations – still valid? |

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
| `soc-run-scripts` | a daily script failed | run it manually (path is in the message) |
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
   | WHERE netflow.ipv4_src_addr == TO_IP("<IP>")
   | STATS flows = COUNT(*), bytes = SUM(netflow.in_bytes) BY netflow.ipv4_dst_addr, netflow.l4_dst_port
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
7. Close the alert with a short note (`Mark as closed`); for a false positive also add an exclusion (6.4).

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
| admin PC / RMM / backup server (admin connection hunt) | `ADMIN_SOURCES` in `scripts/custom_vars.conf` | `hunt-new-admin-conn.py` | everything |
| guest Wi-Fi / visitor network | `GUEST_NETWORKS` in `scripts/custom_vars.conf` | device and admin-connection hunts | everything |
| prebuilt rule useless at this site | exact rule name in `elk/detection_rules/disabled_rules.conf` | rule stays disabled | everything |

**Apply changes:** after editing `elk/detection_rules/custom_vars.conf` or `disabled_rules.conf` run `cd ~/Cybersecurity_Stack/elk && ./detection_rules.sh`. `scripts/custom_vars.conf` is read by the hunts on their next run – nothing to apply. Values are space-separated; a `#` starts a comment.

**Kibana rule exception (one rule only):**

1. `Security` → `Rules` → open the rule → tab `Rule exceptions` → `Add rule exception` (or from an alert: `…` → `Add rule exception` – the fields are pre-filled).
2. Name it with reason and date, e.g. `DeepSpar licence check 192.168.2.5 - 2026-12-05`.
3. Condition, e.g. `source.ip` `is` `192.168.2.5` – for NetFlow rules use `netflow.ipv4_src_addr` / `netflow.ipv4_dst_addr`. Several values: operator `is one of`.
4. Optional: `Close all alerts that match this exception` → `Add rule exception`.

Exceptions on own rules are kept when `detection_rules.sh` re-imports the rules (restart). A `hard_reset.sh` deletes them – permanent site exclusions therefore belong in the config files above.

**Never** only disable a rule in the UI – the next restart enables it again.

## 7. Common procedures

All ELK commands run in `~/Cybersecurity_Stack/elk` as the uid 1000 user.

| Task | Command |
|---|---|
| restart ELK (maintenance, config change) | `./restart.sh` – also re-applies Kibana setup and rules, no data loss |
| start from scratch (deletes **all** ELK data incl. snapshots) | `./hard_reset.sh` |
| restore a snapshot | `./restore_snapshot.sh` ([README 4](elk/README.md#4-restore)) |
| check the last snapshot | `./snapshot_status.sh` |
| re-apply detection rules only | `./detection_rules.sh` |
| re-apply integrations, agent policies, data views only | `./kibana_setup.sh` |
| ELK password | `grep ELASTIC_PASSWORD .env` |
| container status / logs | `docker compose ps` · `docker compose logs <service> --tail 50` |
| rule status from the shell | see below |

```bash
P=$(grep ^ELASTIC_PASSWORD= .env | cut -d= -f2-)
curl -s -u elastic:$P -H 'elastic-api-version: 2023-10-31' \
  http://localhost:5601/api/detection_engine/rules/prepackaged/_status; echo
```

## 8. Operational tasks

### 8.1 Endpoints

| Task | How |
|---|---|
| enroll a Windows / Linux / macOS host | `./agent_enrollment.sh windows` (or `linux`, `macos`) → paste the output on the host as admin / root ([README 6](elk/README.md#6-endpoint-enrollment-elastic-agent)); check `elastic-agent status` = HEALTHY |
| host already has an agent of another stack | uninstall it first (`elastic-agent uninstall`, tamper-protected agents need the uninstall token) |
| remove / replace a host | Kibana → `Fleet` → `Agents` → agent → `Unenroll`; on the host `elastic-agent uninstall` |
| Sysmon data missing | Sysmon must be installed on the Windows host – the agent only reads its log |
| more Windows logs (Defender, AppLocker) | already enabled in the policy "Windows Endpoints" (`kibana_setup.sh`) |
| enable prebuilt rules for a new data source (AD, M365, Elastic Defend, …) | remove the `#` in `elk/detection_rules/enabled_tags.conf` → `./detection_rules.sh` |

### 8.2 Network and pfSense

| Task | How |
|---|---|
| new VLAN / network | allow DNS to its pfSense IP: add it to `DNS_SERVERS`; guest network → `GUEST_NETWORKS`; pfSense remote syslog / NetFlow already cover all interfaces |
| device bypasses the pfSense DNS | configure the device to use the pfSense; enforce with a pfSense rule per network: block TCP/UDP 53 and 853 to anything but the pfSense |
| new switch / AP sends logs | syslog to `<stack-IP>:5143` (or 514) – [README 2.5](elk/README.md#25-access-points-and-switches-port-5143--514) |
| internal DNS names | [pfsense/custom_dns_records.md](pfsense/custom_dns_records.md) |
| host floods port 5142 | find it: `sudo tcpdump -ni any port 5142 -c 20` → on that host remove the forward (`grep -rn 5142 /etc/rsyslog*`); temporary: `sudo ufw insert 1 deny from <IP> to any port 5142 proto udp` |

### 8.3 Detection rules and hunts

| Task | How |
|---|---|
| add an own rule | build + test in Kibana → `Export rule` → line into `elk/detection_rules/custom/*.ndjson` (`rule_id` prefix `pentest-experts-com-`, tag `SOC Custom`, site values as `{{NAME}}` + entry in `custom_vars.conf.sample`) → `./detection_rules.sh` ([README 7](elk/README.md#7-detection-rules)) |
| remove an own rule | delete its line from the `.ndjson` → `./detection_rules.sh` deletes it in Kibana |
| change work hours (VPN off-hours rule) | `WORK_DAYS`, `WORK_START`, `WORK_END`, `TIMEZONE` in `elk/detection_rules/custom_vars.conf` → `./detection_rules.sh`; 24/7 site: `WORK_DAYS=none` |
| run a hunt manually / over more days | `~/Cybersecurity_Stack/scripts/hunt-<name>.py --dry-run` (no alerts, no state change); `hunt-accessed-before-blocked.py --dry-run --days 14` |
| re-learn a hunt baseline | delete `elk/data/hunts/<hunt>/` (state) – the next run learns again without alerts |
| add / remove a daily script | copy it into `scripts/` and make it executable (`chmod +x`) – runs at 03:00; remove it or `chmod -x` to stop |
| threat intel keys | `ABUSECH_AUTH_KEY` / `OTX_API_KEY` in `elk/.env` → `./kibana_setup.sh && ./detection_rules.sh` ([README 7.2](elk/README.md#72-threat-intelligence-abusech-alienvault-otx)) – check the providers' terms for commercial use |

### 8.4 Web host logs

| Task | How |
|---|---|
| add a hosting account | new line in `scripts/webhosts.conf` (unique label, absolute log path, e.g. `/www/htdocs/<account>/logs`), public SSH key of the stack user on the web host, test `ssh <user>@<host> 'ls <path>'` once |
| re-import all logs of an account | delete its indexed data first (otherwise duplicates), then `elk/data/ingest/filebeat/.fetched_<account>` → next run downloads everything |
| download fails | run `scripts/fetch_webhost_logs.sh <account>` manually – SSH key, host key, path |

### 8.5 Stack host and ELK

| Task | How |
|---|---|
| ELK update | set `STACK_VERSION` in `elk/initial_setup.sh` and `elk/.env` (check that all images exist: `docker manifest inspect docker.elastic.co/beats/filebeat:<version>`) → `./restart.sh` |
| more memory for Elasticsearch / Kibana | `ES_MEM_LIMIT` / `KB_MEM_LIMIT` in `elk/.env` → `./restart.sh` ([sizing](elk/README.md#01-host-sizing-single-host)) |
| stack host disk filling up | check `df -h`, `du -sh elk/data/*`; snapshots are kept 7 days; old Docker images: `docker image prune -af` |
| new admin with SSH access | their public key into `~/.ssh/authorized_keys`, then in their session `sudo ./host_hardening/ssh_mfa.sh enroll` |
| new phone for TOTP | log in with a scratch code → `sudo ./host_hardening/ssh_mfa.sh enroll` |
| stack host gets a new IP | certificates and agents use the IP – plan a `hard_reset.sh` and re-enroll the agents |

## 9. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| no prebuilt rules after install | `detection_rules.sh` output shows an `ERROR` – check Kibana internet access (`epr.elastic.co`), run `./detection_rules.sh` again |
| Kibana container exits (code 134) | out of memory – `KB_MEM_LIMIT` in `.env` at least `2g`, `./restart.sh` |
| many rules with "Unable to find matching indices" | the data source is not connected yet (e.g. no agents) – expected |
| no pfSense data | pfSense remote syslog to `<stack-IP>:5141`, contents `Everything` ([README 2.3](elk/README.md#23-pfsense--step-by-step)) |
| flood of "Stack message received" | a host forwards its whole syslog to 5142 – `sudo tcpdump -ni any port 5142` shows the sender |
| agent does not connect | from the client: `curl -k https://<stack-IP>:8220/api/status`; ufw / pfSense rules between VLANs |
| `401 Unauthorized` on API calls | wrong folder (no `.env`) or old password after a reset |
| ES\|QL error "no viable alternative" | reserved word as column name (`first`, `last`, `minute`, …) – rename it |
| `initial_setup.sh` aborts: `.env` exists | ELK is already installed – use `./restart.sh`, or `./hard_reset.sh` to start over |

## 10. Security of the stack host

- SSH only with key + TOTP ([host_hardening](host_hardening/README.md)); the daily `check_ssh_mfa.sh` alerts if MFA is missing.
- Local console login (keyboard / hypervisor) is the break-glass access – protect physical / hypervisor access.
- Secrets: `elk/.env` and all `custom_vars.conf` files are git-ignored – never commit them; the repository is public.
- Only outbound connections leave the site: alerts / status (SOC), Elastic package registry, threat intel feeds, block lists. No inbound ports from the internet.
- Enrollment tokens (output of `agent_enrollment.sh`) are secrets – delete copies after use.
