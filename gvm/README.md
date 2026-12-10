# GVM – vulnerability scans (Greenbone Community Edition)

GVM scans every network of the site weekly for vulnerabilities (open services, missing patches, weak configuration). It runs as Docker containers on the stack host; the web UI is `https://<stack-IP>:9392` (user `admin`, password in `gvm/.env`).

Status: installation, weekly scans and the export of the results to the SIEM (alerts) and to GLPI (OS / services of devices) are automated. Authenticated scans are set up by hand ([2.4](#24-changing-or-adding-scans)).

## Contents

- [0. Deployment playbook (new client site)](#0-deployment-playbook-new-client-site)
- [1. Layout](#1-layout)
- [2. Scans](#2-scans)
  - [2.1 What is created](#21-what-is-created)
  - [2.2 Settings](#22-settings)
  - [2.3 Firewall rules for the scans](#23-firewall-rules-for-the-scans)
  - [2.4 Changing or adding scans](#24-changing-or-adding-scans)
  - [2.5 Results in the SIEM and in GLPI](#25-results-in-the-siem-and-in-glpi)
- [3. Backup](#3-backup)
- [4. Updating the images](#4-updating-the-images)
- [5. Troubleshooting](#5-troubleshooting)

## 0. Deployment playbook (new client site)

1. ELK is installed and `DNS_SERVERS` / `GUEST_NETWORKS` are set in `elk/detection_rules/custom_vars.conf` ([ELK README 7](../elk/README.md#7-detection-rules)) – they define the site's networks.
2. `cd gvm && ./initial_setup.sh` – asks for the networks to scan (Enter = all site networks), writes `.env`, pulls the pinned images and starts GVM. Store the printed admin password (`.env`) in the password manager.
3. Nothing to wait for: the first start loads the vulnerability tests and the SCAP / CERT data (about 1 hour). The scan tasks need the scan config "Full and fast" from that feed, so `initial_setup.sh` starts a background job that waits for it and creates the weekly scans ([section 2](#2-scans)) – it raises a `gvm-scans` stack message (alert) if that fails or the feed is not there after 12 h. Progress: `gvm/data/configure_scans.log`. The web UI works right away.
4. pfSense: allow the stack host into every scanned network ([section 2.3](#23-firewall-rules-for-the-scans)).
5. Check in the web UI: `Scans` → `Tasks` lists one `SOC - weekly scan <network>` per network with a schedule. To scan once right away: start the task with ▶.
6. Exclude the scanner from the network alerts: the stack host IP in `EXCLUDED_HOSTS` of `custom_vars.conf` ([ADMIN_HANDBOOK 6.4](../ADMIN_HANDBOOK.md#64-excluding-ips-hosts-and-other-false-positives)) – otherwise the weekly scan triggers port-scan alerts.

## 1. Layout

| Path | What |
|---|---|
| `docker-compose.yml` | the Greenbone Community containers (based on the official compose file), images from `version.conf` |
| `version.conf` | pinned images (tag + digest, in git) – `lib/update_version.sh` |
| `.env` | admin password, data folder, scan settings (generated, git-ignored) |
| `data/` | all persistent data (bind mounts): `psql_data_vol` (database: tasks, reports – back up), the feed folders (`vt_data_vol`, `scap_data_vol`, `cert_data_vol`, `notus_data_vol`, … – downloaded again, no backup needed) |
| `lib/configure_scans.sh` + `configure_scans.gmp.py` | creates the weekly scans (run by `restart.sh` and hourly by cron) |
| `lib/export_results.sh` + `export_results.gmp.py` | reads finished reports as JSON – used by `scripts/gvm-export.py` ([2.5](#25-results-in-the-siem-and-in-glpi)) |
| `lib/update_version.sh` | SOC maintainer tool: pins newer images |

The three operator scripts work as in every component: `initial_setup.sh` (first install), `restart.sh` (restart and re-apply the admin password and the scans – after any change to `.env`), `hard_reset.sh` (deletes everything, asks for `DELETE`).

## 2. Scans

### 2.1 What is created

For every network, `lib/configure_scans.sh` creates (via the GMP API, as user `admin`):

| Object | Name | Content |
|---|---|---|
| target | `SOC - <network>` | the network, port list `All IANA assigned TCP` (or `All TCP and Nmap top 100 UDP`), alive test ICMP + TCP-ACK + ARP (also finds hosts that block ping) |
| schedule | `SOC - weekly <network>` | weekly, first network `GVM_SCAN_DAY` at `GVM_SCAN_HOUR`, each further network `GVM_SCAN_SPACING` hours later (default Saturday 20:00, 23:00, Sunday 02:00, …) |
| task | `SOC - weekly scan <network>` | scan config `Full and fast`, OpenVAS scanner |

The networks are by default **all site networks**: the /24 of every IP in `DNS_SERVERS` (the pfSense IP of each network / VLAN) plus the stack host's own networks, without `GUEST_NETWORKS` and `EXCLUDED_NETWORKS` – the same list as the GLPI network discovery (`elk/lib/site_networks.py`). A network that is not a /24 must be set in `GVM_SCAN_RANGES`.

When the feed is not loaded yet (new installation), `restart.sh` runs the script with `--background`: a detached job checks every 5 minutes for up to 12 hours, creates the scans as soon as possible and reports a failure or timeout to port 5142 (`gvm-scans`), log `data/configure_scans.log`. Only one run at a time (lock file `data/.configure_scans.lock`); the hourly cron job is the safety net.

The script is idempotent: it only creates what is missing and never changes or deletes existing objects. A new VLAN (new IP in `DNS_SERVERS`) gets its scan with the next hourly run; a network that is no longer configured is only reported (`NOTE: task … is no longer in the configured ranges`) – delete its task in the web UI.

### 2.2 Settings

In `gvm/.env` (asked / written by `initial_setup.sh`), then `./restart.sh`:

| Setting | Default | Meaning |
|---|---|---|
| `GVM_SCAN_RANGES` | empty = all site networks | CIDR or `first-last`, space-separated; `off` = no scans created |
| `GVM_SCAN_DAY` | `SA` | weekday of the first scan (`MO` … `SU`) |
| `GVM_SCAN_HOUR` | `20` | start hour of the first scan (local time) |
| `GVM_SCAN_SPACING` | `3` | hours between two networks |
| `GVM_SCAN_PORTS` | `iana-tcp` | `iana-tcp` (all IANA assigned TCP ports) or `tcp-udp100` (all TCP + top 100 UDP – slower, finds SNMP, DNS, NTP …) |
| `GVM_MAX_SCANS` | `1` | scans running at the same time (scanner `ospd-openvas --max-scans`); further scans wait as "Queued" and start when the running one is done. A running scan may show "Queued" in the web UI until its first results arrive |
| `GVM_SCAN_MAX_HOSTS` | `5` | hosts scanned at the same time within one scan (GVM default 20) |
| `GVM_SCAN_MAX_CHECKS` | `3` | tests per host at the same time (GVM default 4) |

The day / time / ports only apply to scans created afterwards – change existing schedules and targets in the web UI (`Configuration` → `Schedules` / `Targets`). The load limits are applied to every `SOC - ` task on each run of the script (not while it runs) – these are the stack's protection against an overloaded host ([ELK README 0.1](../elk/README.md#01-host-sizing-single-host)). A scheduled scan that starts while another one runs simply waits in the queue, so a scan longer than `GVM_SCAN_SPACING` does no harm.

### 2.3 Firewall rules for the scans

Networks other than the stack host's own pass the pfSense. Allow on each of these interfaces: source = stack host, destination = that network, **any protocol** (a vulnerability scan tests all ports – a port-limited rule makes the results incomplete). Pin the rule to the stack host IP only.

### 2.4 Changing or adding scans

- Own scans (other networks, single servers, authenticated scans with an SSH / SMB scan account) are created in the web UI. Give them names without the `SOC - ` prefix – the script only manages its own objects.
- Authenticated scans find far more (missing patches inside the OS). The scan account needs local admin rights on Windows → exclude it from the local-admin alert (`LOCAL_ADMIN_EXCLUDED_USERS`, [ADMIN_HANDBOOK 6.4](../ADMIN_HANDBOOK.md#64-excluding-ips-hosts-and-other-false-positives)).
- Every change made in the web UI is not reproducible on a new site – document it in the client documentation.

### 2.5 Results in the SIEM and in GLPI

`scripts/gvm-export.py` runs daily at 03:00 with the other stack scripts and exports every newly **finished** report once ([ELK README 7.10](../elk/README.md#710-gvm-scan-results-vulnerability-scans)):

- **SIEM:** each finding (QoD ≥ 70, overrides applied) → `logs-gvm.vulnerability-default`, data view `Vulnerabilities`. Alerts for new critical / KEV findings (high) and new high findings (medium).
- **GLPI:** devices without the GLPI Agent (unmanaged devices from the network discovery, network devices, printers) get the scan's view of them in their comment, e.g.

  ```
  [GVM 2026-12-12, SOC - weekly scan 192.168.2.0/24]
  OS: Home Assistant OS (cpe:/o:...)
  Host name: homeassistant.local
  Open ports: 22/tcp, 8123/tcp
  Findings: 1 high, 2 medium (SIEM data view Vulnerabilities)
  [/GVM]
  ```

  The block is replaced on every export; text written outside it stays. Hosts GLPI does not know yet are added as unmanaged devices (needs the `glpi-netdiscovery` container). Computers with the agent are not changed.
- **Stale scans:** a `SOC - weekly scan` task without a finished report for 9 days (`GVM_SCAN_STALE_DAYS`) raises a `gvm-export` stack message.

**False positive:** web UI → `Scans` → `Results` → the result → `Add override` → `New severity: False Positive`, with the reason in the comment. GVM keeps it for all later scans (back it up – it is in the database); the SIEM shows it as `gvm.vulnerability.false_positive: true` without an alert. To re-export a report after adding overrides: `scripts/gvm-export.py --report <id>`.

By hand: `gvm/lib/export_results.sh reports` (newest finished report per task), `… results <report id>` (JSON).

## 3. Backup

Back up `gvm/.env` and `gvm/data/psql_data_vol` (tasks, schedules, reports) – for a consistent copy stop GVM first or accept that a running scan's report may be lost. The feed folders are not needed: they are downloaded again on the next start. Without a backup, `./initial_setup.sh` on a fresh host recreates the scans; only old reports are lost.

## 4. Updating the images

Greenbone publishes the containers only as `stable` / `latest`. `lib/update_version.sh` (SOC maintainer) pulls them and pins tag + digest in `version.conf`; after a test, commit `version.conf` – sites get it with `update_stack.sh`, which runs `restart.sh`. The vulnerability tests themselves are updated by the feed containers on every start, independent of the image versions.

## 5. Troubleshooting

| Problem | Check |
|---|---|
| no `SOC - weekly scan` tasks | `data/configure_scans.log` (background job of a new installation); `lib/configure_scans.sh` prints the state ("a background job is waiting", "feed is still loading" or the error). `docker compose logs gvmd` |
| scan finds no hosts in another network | pfSense rule ([2.3](#23-firewall-rules-for-the-scans)); `GVM_SCAN_RANGES` / `elk/lib/site_networks.py` |
| scan alerts in the SIEM (port scan from the stack host) | stack host IP in `EXCLUDED_HOSTS` ([ADMIN_HANDBOOK 6.4](../ADMIN_HANDBOOK.md#64-excluding-ips-hosts-and-other-false-positives)) |
| host overloaded during scans (load far above the core count, Kibana slow) | `GVM_MAX_SCANS=1`, lower `GVM_SCAN_MAX_HOSTS` in `.env` → `./restart.sh` (stop running scans first – the scanner restarts); host sizing [ELK README 0.1](../elk/README.md#01-host-sizing-single-host) |
| web UI not reachable | `docker compose ps` – `nginx`, `gsad`, `gvmd` running? port 9392 open in ufw. The UI is available a few minutes after the start – it does not wait for the feed (only scans do) |
| browser: `SSL_ERROR_RX_RECORD_TOO_LONG` / "secure connection failed" without "accept the risk" | nginx serves plain HTTP on 9392: `grep listen data/nginx_config_vol/default.conf` must show `listen 9392 ssl` – set by `NGINX_HTTPS_PORT: 9392` of `gvm-config` in `docker-compose.yml`; then `./restart.sh` |
| browser warns about the certificate | expected: self-signed certificate of GVM (`CN=localhost`, issuer "ACME Test CA", 825 days) – accept it once per browser |
| `gvm-scans` stack message | `lib/configure_scans.sh` and read the error |
| `gvm-export` stack message "no finished scan for 9 days" | web UI `Scans` → `Tasks`: task stuck "Queued" / "Interrupted"? `docker compose logs ospd-openvas gvmd`; a scan that takes longer than a week blocks the queue – lower the scope or raise `GVM_MAX_SCANS` |
| no GVM data in the SIEM | `scripts/gvm-export.py --dry-run`; only finished reports are exported, the morning after the scan |
