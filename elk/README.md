# ELK – SIEM of the stack

Elasticsearch, Kibana, Fleet Server, Logstash, Filebeat and Metricbeat as Docker Compose stack.

## Contents

- [0. Deployment playbook (new client site)](#0-deployment-playbook-new-client-site)
- [1. Folder layout – all data in `elk/data/`](#1-folder-layout--all-data-in-elkdata)
  - [1.1 Log retention](#11-log-retention)
- [2. Logging sources](#2-logging-sources)
- [3. Backup – daily snapshots](#3-backup--daily-snapshots)
- [4. Restore](#4-restore)
- [6. Endpoint enrollment (Elastic Agent)](#6-endpoint-enrollment-elastic-agent)
- [7. Detection rules](#7-detection-rules)
- [5. Scripts](#5-scripts)

## 0. Deployment playbook (new client site)

Work through these steps in order. Everything that can be automated runs in the scripts – the remaining manual steps are listed here with a link to the details.

| # | Step | How |
|---|---|---|
| 1 | Host prepared (Debian 13, Docker, ufw ports) – size it per [0.1](#01-host-sizing-single-host) | `sudo ./setup_on_debian_13.sh` (repo root), then SSH MFA: `sudo ./host_hardening/ssh_mfa.sh` ([guide](../host_hardening/README.md)) |
| 2 | Install ELK, get the `elastic` password | `./initial_setup.sh` as the uid 1000 user (asks for the log retention – [1.1](#11-log-retention), DNS servers, scanners, guest networks, the home countries for VPN logins and the optional threat intel keys – [7.2](#72-threat-intelligence-abusech-alienvault-otx)) → note the password, store `elk/.env` in the password manager |
| 3 | Automatic Kibana configuration (runs in step 2 and on every `./restart.sh`) | `lib/kibana_setup.sh`: integrations (system, windows, pfSense assets), agent policies, data views · `lib/detection_rules.sh`: prebuilt + own rules ([7](#7-detection-rules)) |
| 4 | Log in to Kibana | `http://<ELK_IP>:5601`, user `elastic` |
| 5 | pfSense sends logs, NetFlow | [2.3](#23-pfsense--step-by-step) a–g |
| 6 | Access points / switches send logs | [2.5](#25-access-points-and-switches-port-5143--514) (Omada or Cisco) |
| 6b | TrueNAS backup / file server sends logs | [2.9](#29-truenas-port-5144) |
| 6c | Hypervisors (Proxmox VE, ESXi), server management boards and UPS send logs | [2.10](#210-hypervisors-and-ups-proxmox-ve-esxi-ups) |
| 6d | macOS XProtect messages (after the first Mac is enrolled – verify, then enable the rule) | [2.11](#211-macos-xprotect-unified-log) |
| 7 | Stack scripts report errors | [2.4](#24-stack-messages-port-5142); all scheduled jobs are installed by `setup_on_debian_13.sh` (`/etc/cron.d/soc-stack`) |
| 8 | Enroll Windows / Linux / macOS hosts | all agents at once with the enrollment bundle: [CLIENT_ENROLLMENT_HANDBOOK.md](../CLIENT_ENROLLMENT_HANDBOOK.md) (Elastic Agent alone: [6](#6-endpoint-enrollment-elastic-agent), scripts in `elk/data/enrollment/`) |
| 9 | Check data arrives | [2.1](#21-overview) "Test whether data arrives", Kibana Discover with the data views |
| 10 | Client-specific rule tuning (after 1–2 weeks) | [7](#7-detection-rules) – `detection_rules/disabled_rules.site.conf`, exceptions |
| 10b | Threat intel keys, web hosts | abuse.ch / OTX keys (asked by `initial_setup.sh`, else `.env` – [7.2](#72-threat-intelligence-abusech-alienvault-otx)) · `script_samples/webhosts.conf` ([2.1](#21-overview)) · `detection_rules/custom_vars.conf` (DNS servers, scanners, work hours – [7](#7-detection-rules)) |
| 11 | Backup | UrBackup include/exclude ([3](#3-backup--daily-snapshots)), `lib/snapshot_status.sh` next day |

### 0.1 Host sizing (single host)

The whole stack (ELK, GVM, Velociraptor, GLPI) runs on one host. Sizing per number of **endpoints** with the Elastic Agent (Windows with Sysmon, Security and PowerShell logs), plus pfSense logs, NetFlow (DNSBL noise filtered) and APs / switches:

| Endpoints | CPU cores | RAM (host) | `ES_MEM_LIMIT` / `KB_MEM_LIMIT` | Disk (SSD) | Ingest / day (approx.) |
|---|---|---|---|---|---|
| up to 10 | 8 | 24 GB | 4g / 2g | 1 TB | 2–3 GB |
| up to 25 | 10 | 32 GB | 6g / 2g | 1 TB | 3–4 GB |
| up to 50 | 12 | 48 GB | 8g / 2g | 2 TB | 4–5 GB |
| up to 100 | 16 | 64 GB | 16g / 3g | 4 TB | 6–8 GB |

**Assumptions:**
- About 50 MB per endpoint per day (indexed), plus about 2 GB per day for the network sources.
- **90 days** of online data.
- About the same amount again for the snapshots in `data/backup`.
- About 100 GB for the OS, Docker images, GVM and Velociraptor.

**Notes:**
- **CPU** is planned for a large rule set plus the weekly GVM scans: detection rules run every 5 minutes as searches, so each enabled data source adds load; a running vulnerability scan takes 2–4 cores of its own. Below 8 cores the host is overloaded during scans (measured: load 32 on 4 cores with two parallel scans).
- **GVM load limits** (`gvm/.env`, [GVM README 2.2](../gvm/README.md#22-settings)): one scan at a time (`GVM_MAX_SCANS=1`, the others wait as "Queued"), 5 hosts per scan at the same time, 3 tests per host. Raise them only on a host above the table – more parallelism shortens the scan window but competes with Elasticsearch.
- **SSD/NVMe only.** Elasticsearch on HDD is too slow for detection rules and searches.
- RAM: Elasticsearch takes half of `ES_MEM_LIMIT` as heap and uses the rest of the host RAM as file cache. GVM needs about 4 GB during scans, GLPI about 1 GB.
- Set `ES_MEM_LIMIT` / `KB_MEM_LIMIT` in `elk/.env`, then run `./restart.sh`. Kibana needs at least 2g, because 1g crashes while it handles the prebuilt rules.
- Check the real volume after 1–2 weeks: Kibana → `Stack Management` → `Index Management` → `Data Streams` (storage size ÷ days). Noisy sources are mostly Windows Security logs from servers and DNS logs from the pfSense.
- Above about 100 endpoints, or with Elastic Defend on all hosts, plan more disk and RAM, or shorten retention.

## 1. Folder layout – all data in `elk/data/`

Everything the stack stores lives in the `data` subdirectory of this folder (bind mounts, no Docker volumes). The paths are fixed in `docker-compose.yml`; `restart.sh` creates the directories and migrates the old flat layout automatically.

```
elk/data/
├── certs/              CA + certificates                         -> BACK UP
├── backup/
│   └── snapshots/      Elasticsearch snapshot repository         -> BACK UP (consistent export)
├── live/               running databases and state               -> EXCLUDE from file backups
│   ├── esdata01/       Elasticsearch data
│   ├── kibana/         Kibana runtime data
│   ├── fleet-server/   Fleet Server enrollment state
│   ├── logstash/       Logstash runtime data
│   ├── metricbeat/     Beats registry
│   └── filebeat/       Beats registry
└── ingest/
    ├── logstash/       drop-in folder for log files to import    -> only if used
    └── filebeat/       drop-in folder for log files to import    -> only if used
```

Nothing under `data/live/` is needed for a restore: Elasticsearch data comes back from the snapshots, Kibana objects and Fleet data are part of the snapshot, and the Beats/Logstash state is rebuilt on start.

Also back up `elk/.env` (passwords, `ENCRYPTION_KEY` – without the same key Kibana can't decrypt its saved secrets after a restore). Keep a copy in the password manager as well. `data/` and `.env` are excluded from git.

### 1.1 Log retention

Logs and metrics are deleted automatically after **`LOG_RETENTION_DAYS`** days (`elk/.env`, default **90**). `initial_setup.sh` asks for the value; existing installs get `90` added by `restart.sh`.

| What | Policy | Retention |
|---|---|---|
| All `logs-*` and `metrics-*` data streams (pfSense, endpoints, stack messages, network devices, web logs, GLPI, hunts …) | ILM `soc-retention` | `LOG_RETENTION_DAYS` |
| NetFlow `logs-netflow.pfsense-default` (high volume) | ILM `netflow-30d` | 30 days |
| Snapshots | SLM `daily-snapshots` | 7 days ([3](#3-backup--daily-snapshots)) |

How it works: the `setup` container writes the ILM policy `soc-retention` (weekly rollover, delete `LOG_RETENTION_DAYS` days after the rollover – so a document lives up to about 7 days longer) and the component templates `logs@custom` / `metrics@custom`. These are part of every built-in and Fleet integration template and override the integration's own policy, so new integrations are covered without extra work. Existing indices are switched to the policy on every start.

Change the period: set `LOG_RETENTION_DAYS` in `elk/.env`, then `./restart.sh`. A shorter period deletes older data within the next ILM run (about 10 minutes). Keep the period the same as in the client's privacy notice / record of processing activities (IT security policy 16.5). Never edit `logs@custom` / `metrics@custom` in Kibana – the setup container overwrites them.

Check: Kibana -> `Stack Management` -> `Index Lifecycle Policies` -> `soc-retention`, or in Dev Tools `GET logs-*/_ilm/explain?only_managed=true&filter_path=indices.*.policy`.

## 2. Logging sources

> **Rule for this repository:** every component of the stack that sends logs to ELK is documented in this section – port, data stream and step-by-step setup. Add new sources here when they are connected.

### 2.1 Overview

| Port | Source | Data stream | Parsing |
|---|---|---|---|
| `5141/udp` | pfSense remote syslog (firewall, pfBlockerNG, DNS resolver, Suricata, DHCP, VPN, auth, system) | `logs-pfsense.log-default` | Kibana **pfSense integration** (ingest pipeline) |
| `5142/udp`, `5142/tcp` | **Stack messages** – backup, cron and other scripts report failures | `logs-stack.syslog-default` | Logstash (RFC 5424 / RFC 3164) |
| `5143/udp`, `514/udp` | **APs and switches** – Omada or Cisco, depending on the client. `514` is the standard syslog port for devices without a port setting (Cisco Catalyst 1200/1300, CBW150AX); both ports go to the same input. Also ESXi, Proxmox VE without an agent, iDRAC / iLO and UPS network cards ([2.10](#210-hypervisors-and-ups-proxmox-ve-esxi-ups)) | `logs-network.syslog-default` | Logstash (syslog; Cisco `%FAC-SEV-MNEMONIC` detected automatically) |
| `5144/udp`, `5144/tcp` | **TrueNAS** backup / file servers – kernel and ZFS (`zed`) messages, SSH / SMB / Web UI logins, audit log (snapshot / dataset / task changes), see [2.9](#29-truenas-port-5144) | `logs-truenas.syslog-default` | Logstash (RFC 5424 / RFC 3164), `observer.vendor: TrueNAS` |
| `2055/udp` | NetFlow v9 / IPFIX from pfSense softflowd | `logs-netflow.pfsense-default` (30 days) | Logstash `netflow` codec |
| `5044/tcp` | Beats (reserved, currently unused) | `logs-beats.generic-default` | – |
| `8220/tcp` | Fleet Server – Elastic Agents (Windows / Linux / macOS, see [6](#6-endpoint-enrollment-elastic-agent)) | `logs-windows.*`, `logs-system.*`, `logs-unifiedlogs.xprotect-*` (macOS XProtect, [2.11](#211-macos-xprotect-unified-log)) | Fleet integrations |
| – | **Web host access logs** `data/ingest/filebeat/webhost_*.log` – downloaded daily by `script_samples/fetch_webhost_logs.sh` (all domains of one or more hosting accounts, `webhosts.conf`; domain → `url.domain`) | `logs-apache.access-default` | Kibana **Apache integration** pipeline (Apache / Nginx combined format) + `logs-apache.access@custom` (keeps invalid attack URLs, sets `url.domain` from the file name) |
| – | Other files dropped into `data/ingest/filebeat/*.log` | Filebeat default | – |
| – | Files dropped into `data/ingest/logstash/` | `logs-ingest.file-default` | – |
| – | **GLPI inventory** (computers, installed software) – daily export from the GLPI database by `scripts/glpi-siem-export.py`, see [2.7](#27-glpi-inventory-and-vulnerable-software) | `logs-glpi.computer-default`, `logs-glpi.software-default` | script (ECS fields) |
| – | **Vulnerable software** – findings of `scripts/hunt-vulnerable-software.py` (GLPI inventory × NVD / CISA KEV), [7.6](#76-hunt-vulnerable-software-glpi-inventory--nvd--kev) | `logs-glpi.vulnerability-default` | script (ECS `vulnerability.*`) |
| – | **GVM scan results** – findings of the weekly vulnerability scans, exported daily by `scripts/gvm-export.py`, [7.10](#710-gvm-scan-results-vulnerability-scans) | `logs-gvm.vulnerability-default` | script (ECS `vulnerability.*`) |
| – | **GLPI devices** (network devices, printers, phones, peripherals) – same export, [2.7](#27-glpi-inventory-and-vulnerable-software) | `logs-glpi.device-default` | script |
| – | **Devices not in the inventory** – findings of `scripts/hunt-unknown-devices.py`, [7.7](#77-hunt-devices-not-in-the-inventory) | `logs-glpi.unknown_device-default` | script |
| – | **Vendor support end** – findings of `scripts/hunt-support-end.py`, [7.8](#78-hunt-vendor-support-end-glpi-inventory--endoflifedate) | `logs-glpi.support_end-default` | script |
| – | **Endpoint compliance** – non-compliant computers found by `scripts/hunt-endpoint-compliance.py`, [7.9](#79-hunt-non-compliant-endpoints) | `logs-glpi.compliance-default` | script |
| – | **Expiry dates** – certificates of the stack, TLS endpoints, domains and manual dates checked by `scripts/hunt-expiry.py`, [7.11](#711-hunt-expiry-dates-certificates-domains-secrets) | `logs-soc.expiry-default` | script |

All ports are opened in ufw by `setup_on_debian_13.sh`. Timestamps without a time zone (RFC 3164) are interpreted as `Europe/Vienna` (`logstash.conf`).

The Kibana side (pfSense integration, data views) is set up automatically, see [2.2](#22-kibana--automatic-setup-integrations-data-views).

**Test whether data arrives** (on the stack host):

```sh
sudo tcpdump -ni any udp port 5141 or udp port 5143 or udp port 514 or port 5142 or port 5144 or udp port 2055 -c 20
```

In Kibana `Discover`, select the data view and check the newest documents. For pfSense, documents with an `error.message` field were not parsed by the integration – check the pfSense log format (step 2.3 a) and that the integration is installed (2.2).

### 2.2 Kibana – automatic setup (integrations, data views)

`lib/kibana_setup.sh` runs automatically on every `./restart.sh` (and therefore also in `initial_setup.sh`). It is idempotent – it only creates what is missing. Kibana needs outbound internet access to the Elastic Package Registry (`epr.elastic.co`); if the script hangs at the package installation, check DNS / HTTPS from the stack host.

| What | Details |
|---|---|
| Integration **pfSense** | only the assets: ingest pipeline that parses the pfSense syslog lines (firewall, Unbound, DHCP, VPN …), index template, dashboards. **No agent** – Logstash delivers the data. Never use `Add pfSense` in the UI (creates an unneeded agent policy). |
| Integrations **system**, **windows** | used by the endpoint agent policies ([6](#6-endpoint-enrollment-elastic-agent)) |
| Agent policies | `Windows Endpoints`, `Linux Endpoints`, `macOS Endpoints` ([6](#6-endpoint-enrollment-elastic-agent)) |
| Data views | `pfSense`, `NetFlow`, `Stack messages`, `Network devices`, `TrueNAS`, `Windows endpoints`, `Linux / macOS endpoints`, `Web server`, `GLPI inventory`, `Vulnerabilities`, `Devices not in the inventory`, `Support end (OS, software, hardware)`, `Endpoint compliance` – existing ones are updated when the index pattern changes |

Re-applied by every `./restart.sh`. Updating integrations: Kibana -> `Integrations` -> `Installed integrations` -> integration -> `Settings` -> `Upgrade` (Logstash needs no change – the index template points to the current pipeline).

**If pfSense logs arrived before the integration was installed**, the data stream was created without the integration's template and pipeline. Roll it over once so new data is parsed: Kibana -> `Management` -> `Dev Tools`:

```
POST logs-pfsense.log-default/_rollover
```

pfSense dashboards: Kibana -> `Analytics` -> `Dashboards` -> search `pfSense`.

**NetFlow – no integration needed.** NetFlow is decoded by Logstash itself (`netflow` codec) and written to `logs-netflow.pfsense-default`; template and ILM policy come from the `setup` container. The Kibana *NetFlow Records* integration is **not** used – it expects agent-collected data with different field names. Useful fields: `source.ip`, `destination.ip` (copied by Logstash, type IP – use these for queries, CIDR ranges and exceptions; `netflow.ipv4_src_addr` / `ipv4_dst_addr` are plain text, so `192.168.0.0/16` does not match them), `netflow.l4_src_port`, `netflow.l4_dst_port`, `netflow.protocol` (6 = TCP, 17 = UDP), `netflow.in_bytes`, `netflow.in_pkts`. Example: `source.ip: 192.168.10.0/24 and netflow.l4_dst_port: 443`. Own charts (e.g. top talkers) with `Lens`.

### 2.3 pfSense – step by step

Replace `<ELK_IP>` with the IP of the stack host. The pfSense must reach it on the management / server network.

**a) Remote logging (all pfSense logs)**

`Status` -> `System Logs` -> `Settings`

| Setting | Value |
|---|---|
| `Log Message Format` | **syslog (RFC 5424, with RFC 3339 microsecond-precision timestamps)** |
| `Log firewall default blocks` | ✓ `Log packets matched from the default block rules in the ruleset`<br>✓ `Log packets matched from the default pass rules` only if outbound traffic should be logged (high volume – NetFlow usually suffices) |
| `Enable Remote Logging` | ✓ |
| `Source Address` | the interface in the stack's network (e.g. `LAN` or `MGMT`) |
| `IP Protocol` | IPv4 |
| `Remote log servers` | `<ELK_IP>:5141` |
| `Remote Syslog Contents` | ✓ **Everything** |

`Everything` includes firewall, DNS resolver (Unbound), DHCP, VPN (WireGuard / OpenVPN / IPsec), authentication, gateway monitor, NTP and package logs (pfBlockerNG, Suricata). **Save**.

**b) Firewall rules**

- Block rules you want to see in the SIEM: edit the rule -> ✓ `Log packets that are handled by this rule`. The default block rule is already covered by a).
- Important pass rules (e.g. MGMT access, VPN to internal networks, egress exceptions): enable logging as well – these are the rules an attacker would use.
- **All pass rules on the WAN interface** (port forwards / NAT rules, VPN ports): ✓ `Log packets that are handled by this rule`. Required for the rules "Blocked Internet source later allowed" and "Internet connection to an admin port allowed" ([7](#7-detection-rules)). Volume is small – only inbound connections that are allowed.

**c) pfBlockerNG – IP blocking**

`Firewall` -> `pfBlockerNG` -> `IP` -> edit each IPv4 / IPv6 group (e.g. the alias groups from `pfsense/README.md`) -> `Logging` = **Enable**. Blocked connections then appear as firewall log entries with the rule label `pfB_<group>`.

**d) pfBlockerNG – DNSBL and DNS queries**

- The DNS resolver logs every query and answer (custom options `log-queries: yes`, `log-replies: yes`, see `pfsense/README.md`). These lines are forwarded by a).
- A domain blocked by DNSBL is answered with the DNSBL virtual IP – **`10.0.0.1`** in the baseline (`pfsense/README.md`). In Kibana, search the resolver replies for this IP to find blocked lookups and the requesting client.
- pfBlockerNG's own DNSBL log (`/var/log/pfblockerng/dnsbl.log`, with feed name) stays local on the pfSense; view it under `Firewall` -> `pfBlockerNG` -> `Reports`.

**e) Suricata alerts**

`Services` -> `Suricata` -> `Interfaces` -> edit each WAN interface -> tab `WAN Settings` -> section `Logging Settings`:

| Setting | Value |
|---|---|
| `Send Alerts to System Log` | ✓ |
| `System Log Facility` | `LOCAL1` |
| `System Log Priority` | `NOTICE` |

**Save** and restart the interface. Alerts arrive with program `suricata` in `logs-pfsense.log-*` (signature ID, message, classification, priority, source / destination). Blocked offenders appear in `Services` -> `Suricata` -> `Blocks` on the pfSense.

**f) NetFlow (softflowd)**

`System` -> `Package Manager` -> install **softflowd**, then `Services` -> `softflowd`:

| Setting | Value |
|---|---|
| `Enable` | ✓ |
| `Interface` | all **internal** interfaces (LAN, VLANs, WireGuard) – not WAN, otherwise every flow is counted twice |
| `Host` | `<ELK_IP>` |
| `Port` | `2055` |
| `Netflow Version` | `9` (or `10` = IPFIX) |
| `Flow Tracking Level` | `Full` |

Noise filter: flows to / from the DNSBL virtual IP `10.0.0.1` are dropped by Logstash before they are stored – these are clients connecting to blocked domains (ads, trackers, telemetry), which can be over 90 % of all flows; the domain and client are already in the DNS resolver logs.

Excluded networks: pfSense and NetFlow events from or to `EXCLUDED_NETWORKS` (`detection_rules/custom_vars.conf`, [7](#7-detection-rules)) are dropped by the ingest pipeline `logs@custom` (managed by `lib/kibana_setup.sh`) – nothing is stored for networks outside the SOC.

Retention: the setup container creates the ILM policy `netflow-30d` (daily rollover, delete after 30 days) – independent of `LOG_RETENTION_DAYS` ([1.1](#11-log-retention)). Change `min_age` in `docker-compose.yml` if a longer history is needed and disk space allows.

**g) Check on the pfSense**

`Status` -> `System Logs` shows what is generated locally. If entries are visible there but not in Kibana: check `Remote log servers`, the `Source Address` and a firewall rule from the pfSense to `<ELK_IP>` (5141/udp, 2055/udp).

### 2.4 Stack messages (port 5142)

Scripts on the stack host (backup, cron jobs, heartbeat) and on other managed hosts report events and failures to `logs-stack.syslog-default`. Use TCP so a failed delivery is noticed:

```sh
logger --tcp --rfc5424 --server <ELK_IP> --port 5142 -p user.err -t urbackup "file backup of host x failed"
```

or the helper [`script_samples/stack_event.sh`](../script_samples/stack_event.sh), which also writes a local syslog copy:

```sh
script_samples/stack_event.sh err urbackup "file backup of host x failed"
# inside scripts:
source "$STACK/script_samples/stack_event.sh"; stack_event err mybackup "something failed"
```

| Field in Kibana | Content |
|---|---|
| `log.syslog.severity.name` | `error`, `warning`, `notice`, … |
| `process.name` | tag (`-t`), e.g. `urbackup`, `heartbeat`, `fetch_webhost_logs` |
| `host.hostname` | sending host |
| `message` | the text |

The TrueNAS backup check (`true_nas/backup-check.sh`, `SIEM_HOST`) also reports here (`process.name: backup-check`) – [TrueNAS README 10.5](../true_nas/README.md#105-daily-backup-check-cron-job).

**Alerting (automatic):** **every** message on this port creates a **high** alert "SOC - Stack message received" (custom rule `pentest-experts-com-stack-message` in `detection_rules/custom/pentest-experts-com.ndjson`, imported by `lib/detection_rules.sh`). So only send problems here – never routine "OK" messages, and never forward a host's whole syslog to 5142 (e.g. an old rsyslog `*.* @<ELK_IP>:5142` line in `/etc/rsyslog.d/`).

Already reporting to this port: `script_samples/heartbeat.sh` (failed checks), `script_samples/fetch_webhost_logs.sh` (failed downloads), `scripts/check_ssh_mfa.sh` (SSH MFA not active), the hunts `scripts/hunt-*.py` (findings).

### 2.5 Access points and switches (port 5143 / 514)

One input for all network devices; depending on the client they are **Omada** or **Cisco**. Devices that allow a port setting send to `5143`; devices without a port field (Cisco Catalyst 1200/1300, CBW150AX) send to the standard port `514`, which the stack host forwards to the same input. Use the matching procedure. In Kibana, filter `logs-network.syslog-*` by `host.ip` / `host.hostname`; Cisco messages additionally get `observer.vendor: Cisco` and `cisco.facility`, `cisco.severity`, `cisco.mnemonic` (e.g. `LINK` / `3` / `UPDOWN`).

**Procedure A – TP-Link Omada**

Omada devices are configured centrally in the Omada controller (software controller, OC hardware controller or cloud):

1. Omada controller -> select the site -> `Settings` -> `Services` -> **`Remote Logging`** (in older controller versions: `Settings` -> `Site` -> `Remote Logging`).
2. **Enable**, `Server IP` = `<ELK_IP>`, `Port` = `5143`.
3. Enable `Client Detail Log` if client connect / disconnect / roaming events of the APs should be logged.
4. **Apply** – the controller pushes the setting to all adopted APs and switches of the site.
5. Make sure the devices can reach `<ELK_IP>` on 5143/udp (firewall rule from the network management VLAN to the stack host).
6. Set the correct time zone in the controller (`Settings` -> `Site` -> `Time Zone`), as Omada sends local time without time zone.

Menu names differ slightly between controller versions – look for "Remote Logging" or "Syslog" in the site settings.

**Procedure B – Cisco**

*Cisco IOS / IOS-XE (Catalyst switches, IOS-based APs)* – in configuration mode:

```
clock timezone CET 1 0
clock summer-time CEST recurring last Sun Mar 2:00 last Sun Oct 3:00
service timestamps log datetime msec localtime show-timezone
logging source-interface Vlan<MGMT_VLAN>
logging host <ELK_IP> transport udp port 5143
logging trap informational
end
write memory
```

Verify with `show logging` (the host must show as active, message counters increasing).

**Cisco Catalyst 1300 switches (web UI)** – same menus on Catalyst 1200 and the older CBS250/350:

1. Log in to the switch web UI (`https://<switch-IP>`); if the menu is reduced, switch the display mode at the top right from `Basic` to **`Advanced`**.
2. **Time first** – otherwise the timestamps are wrong:
   `Administration` -> `Time Settings` -> `System Time`: `Main Clock Source` = **SNTP**, time zone `UTC+01:00`, **Daylight Savings Settings** enabled with type `European`. Under `SNTP Unicast` add the pfSense (or `pool.ntp.org`) as SNTP server. **Apply**.
3. `Administration` -> `System Log` -> **`Log Settings`**: `Logging` = **Enable**, `Syslog Aggregator` disabled (otherwise messages are delayed and combined). **Apply**.
4. `Administration` -> `System Log` -> **`Remote Log Servers`** -> **`+` (Add)**:

   | Field | Value |
   |---|---|
   | `Server Definition` | By IP address |
   | `IP Version` | Version 4 |
   | `Log Server IP Address` | `<ELK_IP>` |
   | `UDP Port` | `514` (default – the field is not editable on most firmware; the stack accepts 514) |
   | `Facility` | `Local 7` |
   | `Description` | `SIEM` |
   | `Minimum Severity` | **`Informational`** |

   **Apply**.
5. **Save the configuration permanently**: click the blinking **save icon** at the top (copies the running to the startup configuration) – otherwise the setting is lost on reboot.
6. Test: unplug and replug a cable on an unused port – a `%LINK-3-UPDOWN` / `%LINK-I-Up` message should appear in Kibana within seconds.

**Cisco Business Wireless 150AX APs (CBW150AX, web UI)** – all APs of the mesh / network are configured on the **primary AP**:

1. Log in to the primary AP (`https://<primary-AP-IP>` or `https://ciscobusiness.cisco`).
2. Switch to **`Expert View`** (toggle / arrow icon at the top right) – the logging settings are hidden in the basic view.
3. **Time first**: `Management` -> **`Time`**: set the time zone (`(GMT +1:00) Amsterdam, Berlin, Rome, Vienna …`), enable daylight saving and add an NTP server (the pfSense or `pool.ntp.org`). **Apply**.
4. `Advanced` -> **`Logging`**:

   | Field | Value |
   |---|---|
   | `Syslog Server IP Address` | `<ELK_IP>` – click `Add` |
   | `Syslog Server Port` | none – the AP sends to the standard port `514`, the stack accepts it |
   | `Syslog Level` | **`Informational`** (`Notifications` if it is too verbose) |
   | `Syslog Facility` | `Local Use 7` (or leave the default) |

   **Apply**.
5. **Save**: click the **save icon** at the top right – otherwise the configuration is lost on reboot.

*Menu names can differ slightly between firmware versions – look for "System Log" / "Remote Log Servers" on the switch and "Logging" / "Syslog" on the AP.*

### 2.6 Adding a log source

Every new source must end up in its **own data stream** `logs-<dataset>-default` (own retention, own data view, rules can target it) and be documented in [2.1](#21-overview). Three ways, from the simplest:

**A) Log files (one-off or regularly copied)**

1. Add a Filebeat input in `elk/filebeat.yml` (before the generic `default-filestream` input) – example for an application log:
   ```yaml
     - type: filestream
       id: erp-app
       paths:
         - ingest_data/erp_*.log
       index: "logs-erp.app-default"        # own data stream: logs-<dataset>-default
   ```
   and exclude the pattern in the generic input: `prospector.scanner.exclude_files: ['webhost_.*\.log$', 'erp_.*\.log$']`.
2. `docker compose restart filebeat01`, then copy the files to `elk/data/ingest/filebeat/` (name `erp_<anything>.log`; write under another name and rename when complete, see `script_samples/fetch_webhost_logs.sh`). Regularly fetched files: script in `scripts/` (runs daily at 03:00).
3. Known format (Apache / Nginx, IIS, …): install the matching Kibana integration in `lib/kibana_setup.sh` and use its data stream name as `index` (e.g. `logs-apache.access-default`) – its ingest pipeline parses the lines. Otherwise the line is stored unparsed in `message` (searchable).
4. Data view: add an `ensure_data_view` line in `lib/kibana_setup.sh`, then `./restart.sh`.

Files dropped into `elk/data/ingest/logstash/` without any configuration go to `logs-ingest.file-default` (quick one-off imports).

**B) Additional syslog port (devices that only speak syslog)**

Example: a NAS on port `5144/udp`.

1. `elk/logstash.conf` – input, generic syslog parsing, routing:
   ```
   input  { udp { host => "0.0.0.0" port => 5144 type => "nas" } }
   # filter: add "nas" to the generic syslog parsing:
   if [type] in ["stack", "network", "nas"] { ... }
   # routing to data streams:
   } else if [type] == "nas" {
       mutate { add_field => { "[data_stream][dataset]" => "nas.syslog" } }
   ```
   and the port list in the header comment.
2. `elk/docker-compose.yml`, service `logstash01`, `ports:` → `- "5144:5144/udp" # Syslog from NAS`.
3. Firewall: `setup_on_debian_13.sh` → `ufw allow 5144/udp # Syslog from NAS`, and on the running host `sudo ufw allow 5144/udp`.
4. `./restart.sh`, test: `logger -n <ELK_IP> -P 5144 -d "test nas"` → Discover `logs-nas.syslog-*`.
5. Data view in `lib/kibana_setup.sh`, row in [2.1](#21-overview), rules if needed ([7](#7-detection-rules)).

Prefer an existing port when the device class fits (switches / APs → 5143, scripts → 5142) – a new port is only worth it for a source that needs its own retention, parsing or rules.

**C) Hosts with an Elastic Agent** – add the matching Kibana integration to the agent policy in `lib/kibana_setup.sh` (`ensure_policy … <package>`), e.g. `iis`, `microsoft_sqlserver`, `nginx`; then `./restart.sh`. The agents pick up the new policy within a minute.

### 2.7 GLPI inventory and vulnerable software

GLPI ([`glpi/`](../glpi/README.md)) collects the hardware and software inventory of all hosts with the GLPI Agent. The SIEM gets a daily copy – no port, no agent change:

| Step | What happens |
|---|---|
| 03:00 `scripts/glpi-siem-export.py` | reads computers and installed software from the GLPI database (container `glpi-db`) and writes one snapshot (field `glpi.snapshot`, same `@timestamp` for all documents of a run) to `logs-glpi.computer-default` (one document per computer: OS, IPs, model, serial, logged-in user, agent version, last inventory, link to GLPI) , `logs-glpi.device-default` (network devices, printers, phones, peripherals) and `logs-glpi.software-default` (one document per installed software: `host.name`, `package.name`, `package.version`, `glpi.software.manufacturer`). Computers also carry `host.mac`, `glpi.computer.system_disk_encryption` (`encrypted` / `not encrypted` / `partially encrypted` – BitLocker / LUKS / FileVault as seen by the agent) and `glpi.computer.warranty_end` |
| 03:00, after it | `scripts/hunt-support-end.py` (vendor support ended / ending, [7.8](#78-hunt-vendor-support-end-glpi-inventory--endoflifedate)), `scripts/hunt-endpoint-compliance.py` (non-compliant computers, [7.9](#79-hunt-non-compliant-endpoints)), `scripts/hunt-unknown-devices.py` (devices on the network not in GLPI, [7.7](#77-hunt-devices-not-in-the-inventory)), `scripts/hunt-vulnerable-software.py` (NVD / CISA KEV, [7.6](#76-hunt-vulnerable-software-glpi-inventory--nvd--kev)) – each writes its findings to its own data stream → alerts |

**Setup:** nothing in ELK – install GLPI and the agents ([GLPI README 0](../glpi/README.md#0-deployment-playbook-new-client-site)); the scripts are in `scripts/` and run with all daily scripts. At sites without GLPI the export exits without error. Data views `GLPI inventory`, `Vulnerabilities`, `Devices not in the inventory`, `Support end (OS, software, hardware)` and `Endpoint compliance` come from `lib/kibana_setup.sh`. Unencrypted computers: data view `GLPI inventory`, newest snapshot, filter `glpi.computer.system_disk_encryption : "not encrypted"`.

**Check:** `scripts/glpi-siem-export.py --dry-run` (prints the counts and two sample documents); in Discover, data view `GLPI inventory`, filter `glpi.snapshot` on the newest value. The current inventory is always the newest snapshot – older ones show the history (e.g. when a software appeared).

### 2.8 Planned sources

Not connected yet – document them here once added: Velociraptor, TrueNAS alerts via the API (SMART / pool alerts of the TrueNAS middleware are not in its syslog), UrBackup server, Microsoft 365 audit logs.

### 2.9 TrueNAS (port 5144)

Backup and file servers on TrueNAS send their syslog to `5144` (UDP or TCP) → `logs-truenas.syslog-default`, data view `TrueNAS`. Setup on the TrueNAS: [TrueNAS README 16](../true_nas/README.md#16-sending-logs-to-the-siem-syslog). pfSense: allow the TrueNAS to `<ELK_IP>` TCP/UDP 5144.

What arrives and what the rules ([7](#7-detection-rules), `pentest-experts-com-truenas.ndjson`) look for:

| Content | Rule (severity) |
|---|---|
| kernel disk I/O errors, ZFS event daemon `zed` (checksum / I/O errors, vdev DEGRADED / FAULTED / REMOVED / UNAVAIL), `smartd` if running | TrueNAS drive / ZFS pool error (high, once per host and 24 h) |
| audit log (option `Include Audit Logs`): API / UI calls such as snapshot, dataset, snapshot task, replication or cloud sync task deleted | TrueNAS snapshot, dataset or protection task deleted (high) – ransomware usually deletes the snapshots first |
| SSH, Web UI / API and SMB logins | TrueNAS failed logins – 5 within 10 minutes per host (medium) |

**Not in the syslog:** the alerts of the TrueNAS middleware itself (`SMART error`, `Pool … is DEGRADED`, scrub errors, failed replication) – they go to the TrueNAS alert services. Keep the e-mail alert service of the TrueNAS working ([TrueNAS README 11](../true_nas/README.md#11-hardening)); an API import is planned ([2.8](#28-planned-sources)). The message texts of the rules are taken from the TrueNAS / ZFS / sshd log formats and not yet verified against every TrueNAS version – after connecting a TrueNAS, check in Discover that disk, login and audit messages arrive and match (e.g. a failed SSH login as test).

**Test** from any Linux host: `logger -n <ELK_IP> -P 5144 -d -t zed "class=checksum pool=test TEST"` → Discover, data view `TrueNAS` (raises a test alert "TrueNAS drive / ZFS pool error" – close it).

### 2.10 Hypervisors and UPS (Proxmox VE, ESXi, UPS)

Hypervisors, the management boards of physical servers and UPS units have no SOC agent of their own. They send syslog to the network device port `5143/udp` (`logs-network.syslog-default`, data view `Network devices`) – except Proxmox VE, which gets the normal Linux enrollment. pfSense: allow each device to the stack host, UDP `5143` (`Firewall` → `Rules` → interface of the device, usually MGMT). There are no detection rules for these messages yet; look at them in Discover (queries below) until rules are added.

**Proxmox VE (Debian based) – preferred: Elastic Agent**

1. Enroll the host like any Linux server ([CLIENT_ENROLLMENT_HANDBOOK.md](../CLIENT_ENROLLMENT_HANDBOOK.md)), with `--skip encryption` (`sudo bash /tmp/soc-enroll.sh --skip encryption`) if the system disk is not LUKS encrypted (Proxmox installer default – document the exception, `COMPLIANCE_ENCRYPTION_EXCLUDED`).
2. The agent collects the journal / system logs (logins to the web UI `pvedaemon` / `pveproxy`, `zed`, `smartd`, cluster and HA messages) and the host metrics; Proxmox VE counts as a server for "server stopped reporting" ([7](#7-detection-rules)).
3. Proxmox notifications (backup job failed, replication, fencing, updates available): `Datacenter` → `Notifications` → keep an e-mail target for the operator.

**Proxmox VE – without an agent (syslog only)**

Proxmox VE only writes the journal; rsyslog forwards it:

```sh
apt install rsyslog
cat > /etc/rsyslog.d/90-soc.conf <<'EOF2'
# SOC SIEM - notices and above (logins, errors, ZFS, SMART, HA); not the whole syslog
*.notice @<ELK_IP>:5143
EOF2
systemctl restart rsyslog
logger -p user.warning "SOC syslog test from $(hostname)"
```

**VMware ESXi (7 / 8)**

1. Host client → `Manage` → `System` → `Advanced settings` → `Syslog.global.logHost` = `udp://<ELK_IP>:5143` (vCenter: host → `Configure` → `System` → `Advanced System Settings`).
2. Open the outgoing syslog port: `Networking` → `Firewall rules` → `syslog` → `Enable`.
3. Or in the ESXi shell (SSH): 
   ```sh
   esxcli system syslog config set --loghost='udp://<ELK_IP>:5143'
   esxcli network firewall ruleset set -r syslog -e true
   esxcli system syslog reload
   esxcli system syslog mark --message="SOC syslog test"
   ```
4. Hardware health (RAID controller, disks, power supplies, fans) only shows up when the vendor's add-on / CIM provider is installed (vendor custom ISO of Dell, HPE, Lenovo) – otherwise use the management board below.

**Server management boards (iDRAC, iLO, XClarity) – hardware RAID, disks, power supplies**

The board watches the hardware independently of the OS – the place to see a degraded hardware RAID. Dell iDRAC: `iDRAC Settings` → `Services` → `Remote Syslog` → enable, server `<ELK_IP>`, port `5143`. HPE iLO: `Management` → `Remote Syslog` → enable, server `<ELK_IP>`, port `5143`. Also keep the board's own e-mail alerts and put it in the MGMT network ([pfSense README 5](../pfsense/README.md#5-firewall-rules-minimum-baseline)).

**UPS**

| UPS connection | Setup |
|---|---|
| network card (APC NMC, Eaton Network-M2, CyberPower RMCARD) | web UI of the card → syslog: server `<ELK_IP>`, port `5143`, all event levels except debug (APC: `Configuration` → `Logs` → `Syslog`; Eaton: `Settings` → `General` → `System logs` → remote syslog). Also enable the card's e-mail alerts. |
| USB to a TrueNAS | `System` → `Services` → `UPS` (built-in NUT): driver, shutdown on low battery → its messages (`upsmon`: on battery, on line power, battery low) reach the SIEM through the TrueNAS syslog ([2.9](#29-truenas-port-5144)) |
| USB to a Linux host (Proxmox VE, stack host) | NUT, see below. With an Elastic Agent on the host the `upsmon` messages arrive with its system logs; without one forward them with the rsyslog line above. |

NUT on Debian / Proxmox VE (UPS on USB, this host shuts down on low battery):

```sh
apt install nut
nut-scanner -U                       # shows the driver section for the UPS
cat >> /etc/nut/ups.conf <<'EOF2'
[ups]
  driver = usbhid-ups
  port = auto
EOF2
sed -i 's/^MODE=.*/MODE=standalone/' /etc/nut/nut.conf
cat >> /etc/nut/upsd.users <<'EOF2'
[upsmon]
  password = <random password>
  upsmon primary
EOF2
echo 'MONITOR ups@localhost 1 upsmon <random password> primary' >> /etc/nut/upsmon.conf
systemctl restart nut-server nut-monitor
upsc ups@localhost ups.status        # OL = on line power, OB = on battery, LB = battery low
```

Other hosts on the same UPS: set `MODE=netserver` and `LISTEN <host IP>` (`upsd.conf`) on this host, `MODE=netclient` and `MONITOR ups@<host IP> 1 upsmon <password> secondary` on the others (allow TCP `3493` on the pfSense / ufw).

**Test:** Discover, data view `Network devices` (Proxmox VE with agent: `Linux / macOS endpoints`), filter `host.hostname` = the device. UPS: pull the mains plug of the UPS for a few seconds → `on battery` / `on line power` appear.

**Useful queries until rules exist:** `message : (*"on battery"* or *"battery low"* or *"low battery"* or *"replace battery"*)` (UPS) · `message : (*degraded* or *"predictive failure"* or *"virtual disk"* or *"power supply"* or *"fan"*) and host.hostname : <board>` (iDRAC / iLO) · `message : (*"authentication failure"* or *"Lost access to volume"* or *"APD"* or *"PDL"*)` (Proxmox / ESXi logins and storage).

### 2.11 macOS XProtect (unified log)

macOS has built-in malware protection: **XProtect** (signature check when a downloaded file is opened, signatures updated silently by Apple), **XProtect Remediator** (background scans that remove known malware) and Gatekeeper (checked by the baseline). They log only to the **unified log** (binary, read with `log`), not to a text file. The Kibana integration **Custom macOS Unified Logs** (`unifiedlogs`, **beta**) runs in the Elastic Agent and streams matching messages live (`log stream` with an NSPredicate filter) – no extra software on the Mac.

| Part | Where |
|---|---|
| integration `unifiedlogs-xprotect-macos-endpoints` on the agent policy `macOS Endpoints`, dataset `unifiedlogs.xprotect`, tag `soc-xprotect` | `lib/kibana_setup.sh` `macos_xprotect` (run by `./restart.sh`) |
| filter `MACOS_XPROTECT_PREDICATES`: subsystem `com.apple.XProtectFramework.PluginAPI`, processes `XProtect` / `XprotectService` – updated on every run | `lib/kibana_setup.sh` |
| rule "SOC - macOS XProtect detected malware" (high) – **disabled** until the test below | `detection_rules/custom/pentest-experts-com.ndjson` |

Apple doesn't document these log messages; the filter comes from public research and **must be verified on a Mac** before the rule is enabled.

**Test on a Mac** (enrolled, agent with Full Disk Access):

1. On the Mac – what XProtect really logs (last 7 days):
   ```sh
   log show --last 7d --info --predicate 'subsystem == "com.apple.XProtectFramework.PluginAPI"' | tail -50
   log show --last 7d --info --predicate 'process == "XProtect" OR process == "XprotectService"' | tail -50
   log show --last 7d --info --predicate 'subsystem BEGINSWITH "com.apple.XProtect" OR process BEGINSWITH "XProtect"' --style compact \
     | awk '{print $4, $5}' | sort | uniq -c | sort -rn | head -30      # which processes / subsystems log how much
   ```
   Note how a scan and a result look (`XPEvent.structured` lines name the remediator and the outcome).
2. Generate messages: download any app with a browser and open it (the scanner checks it on first open); XProtect Remediator scans run in the background when the Mac is idle – leave it switched on for a few hours.
3. Apply and look: `./restart.sh` on the stack, then Kibana → Discover → `logs-unifiedlogs.xprotect-*` – the Mac's messages arrive within a minute. Too many → narrow `MACOS_XPROTECT_PREDICATES`; nothing → widen it (e.g. `subsystem BEGINSWITH "com.apple.XProtect"`), `./restart.sh` again.
4. Rule: the EICAR test file is **not** detected by XProtect (Apple signatures only), so a real detection can't be triggered safely. Tighten the rule query to the result messages seen in step 1 (the current query only matches likely words), set `"enabled": true`, `lib/detection_rules.sh`.

Until then the Mac's XProtect messages are only visible in Discover.

## 3. Backup – daily snapshots

**Why snapshots and not copying `data/live/esdata01`:** Elasticsearch constantly writes and merges its files. A file backup taken while it runs captures files from different points in time – the copy may not start at all, or start with missing / corrupt shards. A snapshot is a consistent, point-in-time export made by Elasticsearch itself, and it can always be restored.

**What is set up automatically** (by the `setup` container on every `restart.sh`):

| Item | Value |
|---|---|
| Snapshot repository | `daily`, type `fs`, path `data/backup/snapshots/` (`path.repo` in `es01`) |
| Snapshot policy (SLM) | `daily-snapshots`, every day **00:30 UTC** |
| Content | all data streams + indices, cluster state (templates, ILM, ingest pipelines), all feature states (Kibana objects, Fleet, users / roles) |
| Retention | 7 days, at least 3, at most 14 snapshots |

Snapshots are incremental: each one only stores segments that are new since the last one, so 7 snapshots need little more space than the data itself.

**File backup (UrBackup → TrueNAS):** back up the repository folder and exclude **only** `elk/data/live/`. The repository is in the home directory of the uid 1000 user, e.g. `/home/<user>/Cybersecurity_Stack`.

| Include | Exclude |
|---|---|
| the whole repository, in particular `elk/data/backup/`, `elk/data/certs/`, `elk/.env` | `elk/data/live/` |

In UrBackup (client settings → *File Backups* → *Excluded files (with wildcards)*), add for example:

```
/home/<user>/Cybersecurity_Stack/elk/data/live/*
```

or, independent of the user name: `*/elk/data/live/*`. Also exclude `*/velociraptor/data/live/*` (Velociraptor datastore, see [Velociraptor README 3](../velociraptor/README.md#3-backup)) and `*/glpi/data/live/*` (running GLPI database – the daily dumps in `glpi/data/backup/` are backed up, see [GLPI README 3](../glpi/README.md#3-backup)). If the whole host is backed up, also exclude `/var/lib/docker/*` (images and container logs; nothing there needs to be restored).

Schedule the file backup **after 01:30 UTC** so it does not copy a snapshot that is still running. Even if it does, the older snapshots in the copy stay restorable – a snapshot only becomes visible once it is complete. Long-term history (60 days) comes from the ZFS snapshots on TrueNAS.

**Check the snapshots:**

```sh
lib/snapshot_status.sh
```

Lists all snapshots and exits with code `1` if the last successful one is older than 26 hours (`2` if Elasticsearch is not reachable) – usable from cron / monitoring.

**Take a snapshot right now** (e.g. before an upgrade):

```sh
curl -s --cacert data/certs/ca/ca.crt -u "elastic:<ELASTIC_PASSWORD>" \
  -X POST https://localhost:9200/_slm/policy/daily-snapshots/_execute
```

## 4. Restore

```sh
lib/restore_snapshot.sh            # newest successful snapshot
lib/restore_snapshot.sh <name>     # a specific one, names via lib/snapshot_status.sh
```

The script stops the stack, **deletes** `data/live/esdata01`, starts only Elasticsearch, restores the snapshot (data, cluster state, Kibana, Fleet, users) and then starts the whole stack with `restart.sh`.

**On a new host** (old one lost):

 1. Set up the host with `setup_on_debian_13.sh` and copy the repo.
 2. Restore from the backup: `elk/.env`, `elk/data/certs/`, `elk/data/backup/snapshots/` – files owned by uid 1000.
 3. Run `elk/lib/restore_snapshot.sh` as the uid 1000 user.
 4. Check Kibana (dashboards, alerts) and `Fleet` -> `Agents` – the agents reconnect because CA and Fleet data are the same.

**Test the restore** every few months on a spare VM. A backup that was never restored is not a backup.

## 6. Endpoint enrollment (Elastic Agent)

Windows, Linux and macOS hosts send their logs via the **Elastic Agent** to the Fleet Server of the stack (`https://<ELK_IP>:8220`). The agent policies are created automatically by `lib/kibana_setup.sh`:

| Policy | Integrations | Collected |
|---|---|---|
| `Windows Endpoints` | System, Windows | Security, System, Application log · **Sysmon** · PowerShell / PowerShell Operational · **Windows Defender** · **AppLocker** · forwarded events · metrics |
| `Linux Endpoints` | System, **Auditd Manager** | auth log, syslog / journald, metrics · **kernel audit**: every process start, kernel modules, RWX memory, successful outgoing connections, changes to accounts / sudoers / SSH / cron / systemd (rules: `detection_rules/auditd_rules.conf`) |
| `macOS Endpoints` | System | system logs, metrics |

**Prerequisites on the host:** outbound HTTPS to `artifacts.elastic.co` (agent download), TCP **8220** and **9200** to `<ELK_IP>`. On Windows: install **Sysmon** first (`endpoint_security/Sysmon/Windows/install.ps1`) – without it the Sysmon rules have no data.

**Step by step**

1. **Already enrolled somewhere else?** Check on the host:
   - Windows (admin PowerShell): `& 'C:\Program Files\Elastic\Agent\elastic-agent.exe' status`
   - Linux / macOS: `sudo elastic-agent status`

   If an agent is installed and connected to another Fleet (or an old installation of this stack), remove it first:
   - Windows: `& 'C:\Program Files\Elastic\Agent\elastic-agent.exe' uninstall --force`
   - Linux / macOS: `sudo elastic-agent uninstall --force`

   If the old agent has tamper protection, `uninstall` needs the uninstall token from the old Kibana (`Fleet` -> `Uninstall tokens`): `… uninstall --uninstall-token <token>`.
   Also check for old standalone Beats (Winlogbeat / Filebeat services) shipping elsewhere and remove them.
2. **Take the enrollment script** for the operating system from the stack host. `restart.sh` (and therefore every installation / reinstallation) writes them to `elk/data/enrollment/` – always with the current CA and enrollment tokens:

   | Script | Host | Run |
   |---|---|---|
   | `enroll-windows.ps1` | Windows x64 | PowerShell **as administrator**: `powershell -ExecutionPolicy Bypass -File enroll-windows.ps1` |
   | `enroll-linux.sh` | Linux (x86_64 / ARM detected) | `sudo bash enroll-linux.sh` |
   | `enroll-macos.sh` | macOS (Apple Silicon / Intel detected) | `sudo bash enroll-macos.sh` |

   Copy the file to the host, e.g. `scp pk@<ELK_IP>:Cybersecurity_Stack/elk/data/enrollment/enroll-linux.sh .` (Windows: `scp` in PowerShell, or a USB stick / admin share). The scripts contain the enrollment token and the stack CA – treat them as secrets and delete the copy on the host afterwards. Re-create them manually with `lib/agent_enrollment.sh`; print one to the terminal with `lib/agent_enrollment.sh windows` (or `linux`, `macos`).
3. **Run the script** on the host. It stops if an agent is already installed (step 1), writes the CA, downloads the agent, enrolls it and prints `elastic-agent status`.
4. **macOS only:** grant the agent **Full Disk Access** (System Settings -> Privacy & Security -> Full Disk Access -> add `/Library/Elastic/Agent/elastic-agent`), otherwise many logs cannot be read. With MDM, deploy a PPPC profile instead.
5. **Check:** Kibana -> `Management` -> `Fleet` -> `Agents` – the host shows `Healthy` within a minute. Data: Discover with the data views `Windows endpoints` or `Linux / macOS endpoints`.

**Many Windows hosts:** deploy `enroll-windows.ps1` via GPO startup script, Intune (platform script) or the RMM tool; the enrollment token stays valid until it is revoked in `Fleet` -> `Enrollment tokens`.

**Remove a host:** Kibana `Fleet` -> `Agents` -> host -> `Unenroll`, then `uninstall` on the host (step 1).

## 7. Detection rules

`lib/detection_rules.sh` runs automatically on every `./restart.sh` (idempotent). It

1. installs / updates the **Elastic prebuilt rules** (the open-source "community" rules from Elastic's `detection-rules` repository; ~2 300 rules, installed **disabled**),
2. enables the **baseline**: for every data source in `detection_rules/enabled_tags.conf` the rules with severity **medium, high or critical**, **without building-block rules** (`Rule Type: BBR` – they create no visible alerts and only cost resources),
3. disables every rule listed in `detection_rules/disabled_rules.conf` (all sites) and `disabled_rules.site.conf` (this client, git-ignored),
4. imports all own rules from `detection_rules/custom/*.ndjson`, with the client-specific values from `detection_rules/custom_vars.conf` filled in (the repository version overwrites changes made in the UI; own rules that were removed from the repository are deleted in Kibana).

**Baseline – why this selection**

| Excluded | Reason |
|---|---|
| Data sources that are not ingested (AWS, CrowdStrike, Okta, …) | no data – they only run and cost resources (every rule runs every 5 minutes) |
| Severity `low` | mostly hunting signals – many alerts, little value for a small SOC |
| Building-block rules | no own alerts |
| Elastic Defend rules (~1 000) | only when Elastic Defend is deployed – enable the tag in `enabled_tags.conf` and watch the cluster load |

Default `enabled_tags.conf`: `Sysmon`, `Windows Security Event Logs`, `PowerShell Logs`, `Auditd Manager` (≈ 330 rules). When a source is connected, remove the `#` in front of its tag (Active Directory, Microsoft 365, Entra ID, Elastic Defend) and run `./restart.sh`.

**LLM rules** (ES|QL `COMPLETION`, e.g. "LLM-Based Curl Activity Triage") need an inference endpoint of Elastic Cloud and fail on a self-hosted stack – `lib/detection_rules.sh` disables all of them on every run, also new ones from rule updates.

**Kernel audit rules (Linux, `auditd_manager`):** `detection_rules/auditd_rules.conf` (all sites) is written into the integration of the `Linux Endpoints` policy by `lib/kibana_setup.sh`; the agents load it within minutes. Client additions go into `detection_rules/auditd_rules.site.conf` (git-ignored), which is placed **before** the defaults – the first matching rule wins, so a noisy program is excluded with e.g. `-a never,exit -F arch=b64 -S connect -F exe=/usr/bin/backup-tool`. Process starts and outgoing connections are the largest volume; check the size of `logs-auditd_manager.auditd-*` after a week. The enrollment switches off a running `auditd` daemon (default on RHEL / Rocky / Alma) – only one program can receive the kernel audit events. Fields that multi-source rules query but auditd does not deliver (`process.parent.*`, `process.command_line`, `process.args_count`, capabilities, `file.name`) are mapped by `lib/kibana_setup.sh` (`logs-auditd_manager.auditd@custom`), so these ES|QL rules do not fail.

**Tuning (per client, after 1–2 weeks of operation)**

1. Kibana -> `Security` -> `Alerts` -> group by `Rule name` – which rules create most alerts?
2. For each noisy rule decide:
   - **false positive for one host / user / process** → add an **exception** on the rule (Alerts -> alert -> `Add rule exception`). Exceptions are kept on rule updates and restarts – also on own rules (`lib/detection_rules.sh` carries them over on re-import); a `hard_reset.sh` deletes them, so permanent site exclusions belong in `custom_vars.conf` (see [ADMIN_HANDBOOK 6.4](../ADMIN_HANDBOOK.md#64-excluding-ips-hosts-and-other-false-positives)).
   - **rule is useless at this client** → add the exact rule name to `detection_rules/disabled_rules.site.conf` (client file; useless at all sites: `disabled_rules.conf` in the repository) and run `./restart.sh`. Do **not** only disable it in the UI – the next restart would enable it again.
3. Document the decisions (date, reason) as comments in the file.

**Own rules**

Own rules live in `detection_rules/custom/` as NDJSON (one rule per line, Kibana export format) and are versioned with the repository. All have the `rule_id` prefix `pentest-experts-com-` and the tag `SOC Custom`. Eight files, 59 rules (client rules: see "Client-specific rules" below):

**`pentest-experts-com.ndjson` – internal / infrastructure (17):**

| Source | Rules (severity) |
|---|---|
| Stack (5142) | every stack message (high) |
| pfSense / Suricata | Suricata priority 1 (high) · priority-2 burst ≥ 10 / 15 min (medium) · web GUI brute force ≥ 5 / 10 min (high) · configuration change (medium) · web GUI login (low) |
| NetFlow | internal port scan > 50 ports / 5 min (high) · SMB/RPC/RDP/Telnet/VNC/SQL from LAN to Internet (high) · DNS to other servers than `DNS_SERVERS` (medium, one alert per host + server per 24 h; also flows the pfSense blocked) · > 2 GB upload to one external IP / hour (medium, ES\|QL) |
| Windows | Defender malware detected (high) · Defender protection disabled / exclusion added (high) · AppLocker block (medium) · user added to Administrators / Domain Admins / … (high, EN + DE group names) · Elastic Agent stopped (high, also Linux) |
| macOS | XProtect detected malware (high) – **disabled** until verified on a Mac ([2.11](#211-macos-xprotect-unified-log)) |
| Linux | SSH brute force ≥ 10 / 5 min per source (high) |
| Switches / APs | Cisco / Omada login failure, config change, err-disable, port-security violation (medium) |

**`pentest-experts-com-external.ndjson` – external threats (15):**

| Source | Rules (severity) |
|---|---|
| pfSense firewall | blocked Internet source later allowed – EQL sequence (high) · Internet connection to an admin port allowed (high) · internal host → pfBlockerNG threat list IP (high) |
| pfSense VPN | VPN brute force ≥ 5 / 10 min (high) · VPN login from a new country per user – new terms, 30 days (high) · **VPN login from outside the home countries** `HOME_COUNTRIES` (high) · VPN login outside work hours (medium) |
| Suricata | malware / trojan / C2 / exploit / phishing / ThreatFox signature, any priority (high) |
| DNS (unbound) | suspicious TLD (low) · DNS tunneling: > 200 names under one domain / h or names > 150 chars (high) |
| NetFlow | C2 / Tor ports outbound (medium) · beaconing: ≥ 50 connections / h, constant size (medium) |
| Windows | logon from a public IP (high) · password spraying ≥ 10 users / source / 10 min (high) · risky downloaded file with Mark-of-the-Web: ISO, LNK, JS, HTA, OneNote … (medium) |

**`pentest-experts-com-web.ndjson` – website attacks (3)**, see [7.1](#71-web-attack-detection).

**`pentest-experts-com-health.ndjson` – server / endpoint health (10)**, to catch the common causes of downtime early:

| Source | Rules (severity) |
|---|---|
| Agent metrics | disk > 90 % (medium, hourly) · disk > 97 % (high) · **server stopped reporting** > 30 min – host down, network or agent stopped (high; only Windows Server, Linux and `MONITORED_SERVERS`, clients are switched off at night) |
| Windows System log | drive / storage controller / NTFS error (high) · hardware error WHEA – CPU, RAM, mainboard (high) · crash / unexpected shutdown / power loss (medium) · service terminated unexpectedly (medium) |
| Linux syslog | disk I/O / filesystem error or smartd SMART warning (high) · out of memory, process killed (medium) · systemd service failed (medium) |

**`pentest-experts-com-inventory.ndjson` – inventory hunts (6)**, from the GLPI inventory (hourly, alert on `new: true`):

| Source | Rules (severity) |
|---|---|
| `logs-glpi.vulnerability-*` ([7.6](#76-hunt-vulnerable-software-glpi-inventory--nvd--kev)) | known exploited vulnerability (CISA KEV) installed (high) · critical vulnerability CVSS ≥ 9 installed (medium) |
| `logs-glpi.unknown_device-*` ([7.7](#77-hunt-devices-not-in-the-inventory)) | device on the network not in the inventory (medium) |
| `logs-glpi.support_end-*` ([7.8](#78-hunt-vendor-support-end-glpi-inventory--endoflifedate)) | vendor support ended (medium) · vendor support ends within `EOL_WARN_DAYS` (low) |
| `logs-glpi.compliance-*` ([7.9](#79-hunt-non-compliant-endpoints)) | endpoint not compliant (medium) |

**`pentest-experts-com-gvm.ndjson` – vulnerability scans (2)**, from the GVM results ([7.10](#710-gvm-scan-results-vulnerability-scans), hourly, alert on `new: true`): critical vulnerability (CVSS ≥ 9) or known exploited CVE (KEV) found by the scan (high) · high vulnerability (CVSS 7.0–8.9) found by the scan (medium).

**`pentest-experts-com-expiry.ndjson` – expiry dates (2)**, from `scripts/hunt-expiry.py` ([7.11](#711-hunt-expiry-dates-certificates-domains-secrets), hourly, alert on `soc.expiry.new: true`): certificate, domain or secret expired (high) · expires soon – once per stage `EXPIRY_STAGES` 30 / 14 / 7 days (medium).

**`pentest-experts-com-truenas.ndjson` – TrueNAS backup / file servers (3)**, from the TrueNAS syslog ([2.9](#29-truenas-port-5144)): drive / ZFS pool error (high) · snapshot, dataset or protection task deleted – audit log (high) · 5 failed logins in 10 minutes (medium).

**`pentest-experts-com-baseline.ndjson` – endpoint baseline (3)**, set up by the enrollment ([CLIENT_ENROLLMENT_HANDBOOK.md](../CLIENT_ENROLLMENT_HANDBOOK.md)):

| Source | Rules (severity) |
|---|---|
| Windows Security log | **local administrator logon** – every logon of a LOCAL account with admin rights (event 4672, account domain = computer name; ES\|QL), except `LOCAL_ADMIN_EXCLUDED_USERS` and computers in `LOCAL_ADMIN_ALLOWED_HOSTS` (high) · USB storage device connected – event 6416, disk / phone / CD (low, 1 h per host) |
| Linux syslog | USB storage connected – udev rule of the baseline, tag `soc-usb` (low) |
| Windows Application log / Linux syslog | endpoint baseline not met or enrollment incomplete – `SOC-Baseline` 1001, `SOC-Enrollment` 2001, `soc-baseline` / `soc-enroll` (low; the scripts report only changes) |

Repeated alerts for the same host / drive are suppressed for 6–24 h. Needs enrolled agents ([6](#6-endpoint-enrollment-elastic-agent)); SMART warnings on Linux need `smartmontools` (`smartd`) on the host. The stack host itself is covered by `script_samples/heartbeat.sh` (disk) until it is enrolled.

**Per site – `detection_rules/custom_vars.conf`** (git-ignored; created from `custom_vars.conf.sample` by `initial_setup.sh`, which asks for `DNS_SERVERS`, `EXCLUDED_HOSTS` and `GUEST_NETWORKS` and keeps existing values on reinstalls). The same file holds the settings of the hunt scripts:

| Value | Meaning |
|---|---|
| `DNS_SERVERS` | DNS servers clients may use: the pfSense IP in **every** network / VLAN + AD domain controllers – all others alert |
| `EXCLUDED_HOSTS` | allowed scanners (pentest workstation); the stack host (GVM) is added automatically |
| `WORK_DAYS`, `WORK_START`, `WORK_END`, `TIMEZONE` | work hours for "VPN login outside work hours" (default Mon-Fri 06:00–20:00 Europe/Vienna; `WORK_DAYS=none` for 24/7). Converted to UTC on every run – the monthly cron entry keeps summer / winter time right |
| `SUSPICIOUS_TLDS` | TLD list for the suspicious-TLD rule |
| `DNS_TUNNEL_EXCLUDED_DOMAINS` | CDNs / clouds with many host names |
| `BEACON_EXCLUDED_DESTINATIONS` | checked keep-alive services (external IPs) |
| `MONITORED_SERVERS` | extra host names treated as servers by "server stopped reporting" (e.g. a Windows 11 PC running the ERP database) |
| `DISK_EXCLUDED_MOUNTS` | mount points / drive letters excluded from the disk-full rules |
| `GUEST_NETWORKS` | guest / visitor networks (CIDR) – ignored by the device and admin-connection hunts |
| `EXCLUDED_NETWORKS` | networks outside the SOC (CIDR, e.g. a freelancer network) – pfSense / NetFlow events from or to them are dropped by the ingest pipeline `logs@custom` (written by `lib/kibana_setup.sh` → `./restart.sh`), not scanned (GVM, GLPI discovery), ignored by the hunts. Host logs are kept |
| `ADMIN_SOURCES` | admin PC, RMM / backup server – ignored as source by the admin-connection hunt |
| `VULN_EXCLUDED_SOFTWARE`, `VULN_EXCLUDED_CVES` | software name words / CVE IDs ignored by the vulnerable-software hunt (checked: not applicable, mitigated, accepted risk) |
| `GVM_SCAN_STALE_DAYS` | days without a finished GVM scan before a SOC scan task is reported as stale (9, [7.10](#710-gvm-scan-results-vulnerability-scans)) |
| `VULN_MIN_CVSS`, `VULN_SCAN_LINUX`, `VULN_ALIASES` | vulnerable-software hunt: CVSS threshold for non-KEV findings (9.0), also check Linux packages (`no`), name → CPE corrections ([7.6](#76-hunt-vulnerable-software-glpi-inventory--nvd--kev)) |
| `HOME_COUNTRIES` | ISO country codes where VPN logins are normal (e.g. `AT` or `AT DE`). Asked by `initial_setup.sh`. **No default** – while empty, the rule "VPN login from outside the home countries" is not loaded (`lib/detection_rules.sh` warns). Travelling staff: add the country temporarily with date / reason |
| `LOCAL_ADMIN_EXCLUDED_USERS` | local accounts whose admin logons do not alert (any computer) – only technical accounts such as the GVM scan account |
| `LOCAL_ADMIN_ALLOWED_HOSTS` | computers where local admin use is approved (admin workstations, lab PCs) – their local admin logons do not alert; a documented exception (reason, approver, date as comment, yearly review) |
| `INVENTORY_EXCLUDED` | MACs, IPs or CIDRs allowed on the network without a GLPI entry ([7.7](#77-hunt-devices-not-in-the-inventory)) |
| `EOL_WARN_DAYS`, `EOL_EXCLUDED`, `EOL_ALIASES` | support-end hunt: warning period (180 days), name words not reported, name → endoflife.date product corrections ([7.8](#78-hunt-vendor-support-end-glpi-inventory--endoflifedate)) |
| `COMPLIANCE_EXCLUDED`, `COMPLIANCE_STALE_DAYS`, `COMPLIANCE_ENCRYPTION_EXCLUDED` | endpoint compliance hunt: computer names not checked (`COMPLIANCE_ENCRYPTION_EXCLUDED`: only the disk encryption check – approved exceptions), days without inventory / logs until a computer counts as offline (7) ([7.9](#79-hunt-non-compliant-endpoints)) |

Rules use them as `{{NAME}}` placeholders, filled in by `lib/detection_rules.sh` on every import. After a change: `./restart.sh`.

**Client-specific rules** go into their own file `detection_rules/custom/site-<name>.ndjson` (git-ignored – a stack update never touches it), `rule_id` prefix `site-`, tag `SOC Custom`. They are loaded with the repo rules and deleted from Kibana when removed from the file. Never edit the `pentest-experts-com-*.ndjson` files on a client stack – `update_stack.sh` refuses to update while a tracked file is changed ([ADMIN_HANDBOOK 11](../ADMIN_HANDBOOK.md#11-updating-the-stack-and-client-customizations)).

**Prerequisites:** pfSense Remote Syslog Contents = `Everything` and logging on the WAN pass rules ([2.3](#23-pfsense--step-by-step) a, b); pfBlockerNG IP lists with logging (2.3 c); Windows / Linux rules need enrolled agents ([6](#6-endpoint-enrollment-elastic-agent)); the phishing-file rule needs Sysmon event 15 in the Sysmon config. Rules without data show "Unable to find matching indices" in the rule monitor – expected until the source is connected.

To add a rule:
1. Build and test it in Kibana (`Security` -> `Rules` -> `Create new rule`).
2. Export it: rule -> `…` -> `Export rule` → an `.ndjson` file.
3. Copy the line(s) into a file in `detection_rules/custom/`: a rule for all sites into a `pentest-experts-com-*.ndjson` file in the repository (stable `rule_id` starting with `pentest-experts-com-`, tag `SOC Custom`, client values as `{{NAME}}` placeholder + entry in `custom_vars.conf.sample`); a rule for one client only into `site-<name>.ndjson` on that stack.
4. Run `./restart.sh` – the rule is imported on every stack, now and after reinstalls.

### 7.1 Web attack detection

Website access logs (web host, via `script_samples/fetch_webhost_logs.sh`, see [2.1](#21-overview)) are checked by three ES|QL rules every hour on the **newly ingested** lines (the logs arrive once a day, so the rules use `event.ingested`, not the request time):

| Rule | Detects | Severity |
|---|---|---|
| Web attack attempts | per source IP and category: **SQL injection, XSS, path traversal / file inclusion, command injection, Log4Shell / template injection, SSRF, sensitive file probes** (`.env`, `.git`, `wp-config.php`, backups), **attack tools** (sqlmap, nikto, nuclei, wpscan, …) | medium |
| Web attack with successful response | traversal / file inclusion, sensitive file, command or SQL injection answered with **HTTP 200** and a body – possible data disclosure | high |
| Web login brute force | ≥ 20 requests from one IP to `wp-login.php`, `xmlrpc.php`, `/administrator`, `/user/login`, `/admin` | medium |

**OWASP Top 10 coverage from access logs:** A01 broken access control (traversal, sensitive files), A03 injection (SQLi, XSS, command, template), A05 misconfiguration probes, A06 vulnerable components (Log4Shell, scanner fingerprints), A07 authentication failures (login brute force), A10 SSRF. **Not visible in access logs:** POST bodies (most login / form attacks), A02 cryptographic failures, A04 insecure design, A08 integrity failures, A09 logging failures – these need a WAF (e.g. the web host's ModSecurity, Cloudflare) or application logs. Detection is after the fact (next day) – blocking needs a WAF.

### 7.2 Threat intelligence (abuse.ch, AlienVault OTX)

Indicator feeds are pulled by the agent in the Fleet Server container (no extra host), and Elastic's prebuilt **Threat Intel Indicator Match** rules (IP, URL, hash, registry) compare all logs against them – pfSense firewall / DNS, NetFlow (Logstash copies the NetFlow IPs to `source.ip` / `destination.ip`), web logs, endpoints.

| Feed | Content | Key (free, one per SOC) | `.env` |
|---|---|---|---|
| **abuse.ch** | URLhaus (malware URLs), ThreatFox (IOCs), Feodo / SSL blacklist (botnet C2), MalwareBazaar (hashes) | <https://auth.abuse.ch> – log in (Microsoft / Google / GitHub), copy the **Auth-Key** | `ABUSECH_AUTH_KEY` |
| **AlienVault OTX** | community pulses: phishing domains, C2 IPs, APT indicators (subscribed pulses, refreshed hourly, indicators expire after 90 days) | <https://otx.alienvault.com> – sign up → `Settings` → **OTX Key**. New accounts are subscribed to AlienVault's own pulses; subscribe to more (users / groups) for more coverage | `OTX_API_KEY` |

**Terms of use:** both feeds are free only under the provider's terms. Before use, check whether protecting a company network counts as commercial use and needs a paid license ([abuse.ch terms](https://abuse.ch/terms-of-use/), [OTX end user agreement](https://www.levelblue.com/legal/otx-eula-terms)). The account and API key should belong to the organisation whose network is protected.

**Setup:** `initial_setup.sh` asks for both keys (Enter = skip). To add or change a key later: edit `elk/.env`, then `./restart.sh`. Check after ~1 hour: Discover, index pattern `logs-ti_*` has documents; Kibana → `Fleet` → agent `fleet-server` → no errors on the `ti_*` integrations.

Not included on purpose: Spamhaus DROP / Emerging Threats (already **blocked** on the pfSense by pfBlockerNG), MISP / OpenCTI (need an own threat intel platform), commercial feeds.

### 7.3 Retro-hunt – accessed before it was blocked

New entries on a block list are often added hours or days **after** the first clients reached the phishing site or C2 server. `scripts/hunt-accessed-before-blocked.py` runs daily (03:00, all scripts in `scripts/`, see below) and closes this gap:

1. downloads the security feeds of the pfBlockerNG baseline itself (read from `pfsense/pfblock_feeds_snippet.xml`): IP groups `PRI1`, `PRI2`, `PRI4`; DNSBL groups `Malicious`, `Malicious2`, `Phishing`, `Compilation`, `Firebog_Malicious`, `Cryptojackers` (ads, trackers, scanners are not hunted),
2. compares each feed with the previous day's copy (`elk/data/hunts/accessed-before-blocked/`) → **new entries only**,
3. searches them in the last 7 days of pfSense DNS queries (unbound) and NetFlow (only connections with ≥ 1000 bytes – not mere blocked attempts),
4. every hit → message to port 5142 → **high alert** "SOC - Stack message received" within ≤ 5 minutes, e.g. `Retro-hunt: 192.168.2.4 resolved evil-login.example (4x, …) - now blocked by feed PhishTank`.

The first run only stores the baseline. Platforms that host user content (Google, Microsoft, Dropbox, GitHub, …) and the pfSense DNSBL whitelist are ignored for domains; `EXCLUDED_HOSTS` from `custom_vars.conf` and the stack host are ignored as clients. Manual run: `scripts/hunt-accessed-before-blocked.py --dry-run [--days 14]` (prints hits, no alerts, no state change). Response to a hit: check the client (Velociraptor / AV scan), for phishing domains ask the user whether credentials were entered → reset password, revoke sessions.

### 7.4 Hunt: new devices on the network

`scripts/hunt-new-devices.py` (daily, 03:00) keeps an inventory of every device seen (`elk/data/hunts/new-devices/state.json`) and reports via port 5142 (**high alert**):

| Finding | Source |
|---|---|
| **new MAC address** – with manufacturer (MAC prefix, package `ieee-data`) or "randomized MAC" (phones) | pfSense DHCP server log (ISC dhcpd or Kea) |
| **known device on a new interface / network** (e.g. a client in the server VLAN) | DHCP log (ISC dhcpd only – Kea does not log the interface) |
| **new active IP without DHCP lease** – manually configured device, rogue device | NetFlow |

- **Guest networks** are ignored: `initial_setup.sh` asks for them (subnet of the guest Wi-Fi – the SSID is not in the logs) and writes `GUEST_NETWORKS` to `elk/detection_rules/custom_vars.conf` (the one site settings file). Change it there any time.
- **DHCP logs:** pfSense `Status` -> `System Logs` -> `Settings` -> Remote Syslog Contents must include **DHCP events** (part of `Everything`, [2.3](#23-pfsense--step-by-step) a). Without DHCP logs only the NetFlow part works (no MAC / manufacturer).
- First run learns all devices of the last 7 days (no alerts). Re-learn: delete `state.json`. Manual check: `scripts/hunt-new-devices.py --dry-run`.
- Response: identify the device (MAC manufacturer, host name, switch port / AP), confirm with the customer contact, block the MAC on the switch / in the pfSense if unknown.

### 7.5 Hunt: new admin connections (lateral movement)

`scripts/hunt-new-admin-conn.py` (daily, 03:00) remembers every internal connection over an admin protocol – **SMB / RPC** (445, 139, 135), **RDP** (3389), **WinRM** (5985/5986), **SSH** (22), **VNC** (5900) – and reports a source → destination pair that was **not seen in the last 30 days** (high alert), e.g. `New admin connection 192.168.2.4 -> 192.168.2.5 via SMB`. Attackers spread from the first infected PC exactly like this; clients normally talk to servers, not to each other.

| Source | Sees |
|---|---|
| NetFlow | connections **between** networks / VLANs (routed via the pfSense) – traffic inside one subnet goes over the switch and is not visible |
| Windows Security log (agents) | RDP logons (4624, type 10) incl. source IP – also inside one subnet |

**Noise control:** a destination + protocol already used by ≥ 3 different sources is an established service (file server on SMB, terminal server on RDP) – new clients using it are not reported. Ignored: `EXCLUDED_HOSTS` (`detection_rules/custom_vars.conf`: pentest workstation; the stack host = GVM is added automatically) and **`ADMIN_SOURCES`** in `elk/detection_rules/custom_vars.conf` (admin PC, RMM / backup / management server – enter them per site), guest networks, NetFlow sessions < 2 kB (scans are covered by the rule "Internal port scan"). First run learns 30 days (no alerts) – the first days after a new installation can be noisier, add legitimate admin hosts to `ADMIN_SOURCES`. Manual check: `scripts/hunt-new-admin-conn.py --dry-run`.

### 7.6 Hunt: vulnerable software (GLPI inventory × NVD / KEV)

`scripts/hunt-vulnerable-software.py` (daily, 03:00, after `glpi-siem-export.py`) checks every installed software of the newest GLPI snapshot ([2.7](#27-glpi-inventory-and-vulnerable-software)) against two lists:

| List | Alert (rule) |
|---|---|
| **CISA KEV** – vulnerabilities that are actively exploited | "SOC - Known exploited vulnerability installed (KEV)" – **high** |
| **Critical CVEs** – CVSS v3 / v4 ≥ 9.0 (`VULN_MIN_CVSS`) | "SOC - Critical vulnerability installed (CVSS >= 9)" – medium |

**How it works:** the version data comes from the NVD CVE API (CPE vendor:product with exact versions or version ranges). Only generic queries leave the site ("all KEV CVEs", "all critical CVEs", changes since the last run) – **never inventory data**. The feed is cached in `elk/data/hunts/vulnerable-software/` (≈ 2 MB; first run ≈ 3–5 min, then ≈ 30 s). An optional free NVD API key (`NVD_API_KEY=` in `elk/.env`, request at nvd.nist.gov) makes updates faster. Software names are matched to CPE products by their words and publisher (e.g. `WinRAR 6.22 (64-Bit)` / `win.rar GmbH` → `rarlab:winrar`), the installed version is compared with the vulnerable range.

**One alert per host + software + version** with all its CVEs (`vulnerability.id`, `glpi.vulnerability.kev_ids`, highest CVSS in `vulnerability.score.base`, message e.g. `WinRAR 6.22 (64-Bit) 6.22.0 on PC01: 3 vulnerabilities, 3 known exploited (KEV): CVE-2023-38831, …`). The same installation alerts again only when a new KEV CVE appears for it; once updated, it drops out. Every run writes all current findings (`glpi.vulnerability.new: false` for known ones) – data view `Vulnerabilities` shows the current state per host.

**Limits – read before trusting a clean result:**

- **Linux packages are skipped** by default (`VULN_SCAN_LINUX=no`): distributions backport fixes without changing the upstream version (`2.41.5-0+deb13u1`), so a version comparison gives false positives. Linux hosts: automatic security updates + GVM authenticated scans.
- Software whose name does not match a CPE product is not checked (e.g. Oracle Java: GLPI `8.0.3610` vs. CPE `jre 1.8.0`). Check a name with `--explain` and add a correction to `VULN_ALIASES`, e.g. `Notepad++=notepad-plus-plus:notepad++` (`_` for spaces in the name).
- Different version schemes (Citrix `23.9` vs. `1904`, Office `16.0` vs. `2019`) are not compared – no alert.
- CVEs that NVD has not analysed yet (no CPE data) cannot be matched. Windows itself (patch level) is not covered – use Windows Update / WSUS reports and GVM.

**Tuning:** false positive → name word in `VULN_EXCLUDED_SOFTWARE` (all CVEs of that software) or the CVE in `VULN_EXCLUDED_CVES` (checked, not applicable), both in `custom_vars.conf` with reason and date. Manual run: `scripts/hunt-vulnerable-software.py --dry-run` (lists findings, `NEW` = would alert); `--explain <name>` shows which CPE product a software name matches. Reported state: `elk/data/hunts/vulnerable-software/state.json` – delete it to alert all current findings again.

### 7.7 Hunt: devices not in the inventory

`scripts/hunt-unknown-devices.py` (daily, 03:00, after `glpi-siem-export.py`) automates the reconciliation of the asset inventory (asset inventory 6, IT security policy 3): every device that was **active on the network in the last 25 hours** – pfSense DHCP leases (MAC, IP, host name) and NetFlow (internal IPs, also manually configured ones) – is compared with the newest GLPI snapshot (computers + network devices, printers, phones, peripherals). A device is known when its MAC, its host name (DHCP) or – for NetFlow-only devices – its IP is in GLPI.

- Unknown devices → `logs-glpi.unknown_device-default` (one document per device and run: IPs, MAC, manufacturer from the MAC prefix, DHCP host name, interface, source) → data view `Devices not in the inventory` = the list for the quarterly reconciliation.
- **Alert once per device** (`glpi.unknown_device.new: true` → "SOC - Device on the network not in the inventory", medium). Once it is in GLPI it drops out; if it shows up unknown again, it alerts again.
- **First run** only records the current state (no alerts) – work through the list in the data view, add the devices to GLPI (agent, or enter network devices / printers by hand: `Assets` → `Network devices` / `Printers`, with MAC and IP on the network port) or add them to `INVENTORY_EXCLUDED`.
- Ignored: `GUEST_NETWORKS`, `DNS_SERVERS`, `EXCLUDED_HOSTS`, the stack host, `INVENTORY_EXCLUDED`. Phones with private Wi-Fi addresses ("randomized MAC") on the staff Wi-Fi alert too – inventory them or move them to the guest Wi-Fi.
- Needs pfSense DHCP logs ([7.4](#74-hunt-new-devices-on-the-network)) and NetFlow. Difference to [7.4](#74-hunt-new-devices-on-the-network): 7.4 reports devices that are *new on the network*, this hunt devices that are *missing in the inventory*, however long they have been there.
- Manual run: `scripts/hunt-unknown-devices.py --dry-run`. State: `elk/data/hunts/unknown-devices/state.json`. Without GLPI the hunt exits without error.

### 7.8 Hunt: vendor support end (GLPI inventory × endoflife.date)

`scripts/hunt-support-end.py` (daily, 03:00, after `glpi-siem-export.py`) fills the column "Support / updates until" of the asset inventory automatically (patch management 7: no systems without security updates):

| What | Source |
|---|---|
| operating systems of all computers – Windows 10 / 11 per version (`24H2`) or build, Enterprise / LTSC lifecycles, Windows Server, macOS, Debian, Ubuntu, RHEL, Rocky, Alma, SUSE, Mint, Fedora | [endoflife.date](https://endoflife.date) |
| server and platform software – Microsoft Office (not Microsoft 365), SQL Server, Exchange, SharePoint, .NET, Java (Oracle, Temurin, Corretto, Zulu, Microsoft), Python, Node.js, PHP, PostgreSQL, MySQL, MariaDB, Tomcat, PowerShell 7, Veeam B&R, FileMaker + `EOL_ALIASES` | endoflife.date |
| hardware: computers, network devices, printers, phones | warranty start + duration in GLPI (`Management` tab) – enter the **vendor support end** there |

- Everything that **has ended** or **ends within `EOL_WARN_DAYS`** (180) → `logs-glpi.support_end-default` (data view `Support end (OS, software, hardware)`): host, item, version, lifecycle (`glpi.support_end.cycle`), end date, days left, link to endoflife.date.
- Alerts: "SOC - Vendor support ends soon" (low) when an item enters the warning period, "SOC - Vendor support ended" (medium) when it has ended – once each per host + item.
- **Privacy:** the whole endoflife.date catalogue (about 3 MB) is downloaded at most once a day – no inventory data leaves the site. Cache: `elk/data/hunts/support-end/eol.json` (used when the download fails).
- Browsers (Chrome, Firefox, Edge) are left out on purpose: their 4-week releases are covered by the vulnerable-software hunt.
- Tuning: `EOL_EXCLUDED` (name words, e.g. an accepted exception with date / reason), `EOL_ALIASES` (`<words in the name>=<endoflife.date product>`, `_` for spaces). Manual run: `scripts/hunt-support-end.py --dry-run`.

### 7.9 Hunt: non-compliant endpoints

`scripts/hunt-endpoint-compliance.py` (daily, 03:00, after `glpi-siem-export.py`) gives the **current list of computers that do not meet the endpoint requirements** (IT security policy, [enrollment handbook](../CLIENT_ENROLLMENT_HANDBOOK.md)). The rule "Endpoint baseline not met or enrollment incomplete" only fires when a host *changes* its state; this hunt also finds hosts that never reported, stopped reporting or were never enrolled.

Population: every computer of the newest GLPI snapshot that was online in the last `COMPLIANCE_STALE_DAYS` (7) days – GLPI inventory or logs in the SIEM. Computers without either are counted as offline, not reported.

| Check id | Not compliant when | Source |
|---|---|---|
| `elastic-agent` | no logs in the SIEM for `COMPLIANCE_STALE_DAYS` (but a GLPI inventory) | `logs-system.*`, `logs-windows.*` by `host.name` |
| `glpi-agent` | logs arrive, but no GLPI inventory for `COMPLIANCE_STALE_DAYS` | GLPI `last_inventory` |
| `baseline`, `baseline:<check>` | Windows / Linux: no baseline status at all, or the newest one is NOT COMPLIANT (one id per failed check, e.g. `baseline:BitLocker`) | `SOC-Baseline` 1000 / 1001 / 1002, syslog `soc-baseline` / `soc-baseline-status` |
| `enrollment`, `enrollment:<component>` | Windows / Linux: no enrollment status (not enrolled), or the newest one names a failed component | `SOC-Enrollment` 2000 / 2001 / 2002, syslog `soc-enroll` / `soc-enroll-status` |
| `encryption` | system disk not or only partially encrypted (all OS, also macOS FileVault) | GLPI disk encryption |

The baseline and enrollment scripts write a status event on **every** run (Windows 1002 / 2002, Linux / macOS tags `soc-baseline-status` / `soc-enroll-status`, information, no alert; macOS writes them to `/var/log/soc-status.log`, read by the macOS Endpoints policy) – that is how the hunt knows the current state. Windows, Linux and macOS are checked the same way.

- Non-compliant computers → `logs-glpi.compliance-default` (one document per computer and run: failed check ids, details, OS, user, last inventory / log, GLPI link) → data view `Endpoint compliance`, filter on the newest `@timestamp` = today's list.
- **Alert** "SOC - Endpoint not compliant" (medium) when a computer gets a failed check it did not have at the last run. Computers that become compliant are forgotten – a relapse alerts again. The **first run** only records (no alerts): work through the list in the data view.
- Tuning: `COMPLIANCE_EXCLUDED` (computer names, e.g. a kiosk PC without the SOC agents – document why), `COMPLIANCE_STALE_DAYS`, `COMPLIANCE_ENCRYPTION_EXCLUDED` (computer names approved without disk encryption). The enrollment option `-Skip encryption` on a host does **not** silence the hunt: it reports "disk encryption skipped on the host" until the computer is in `COMPLIANCE_ENCRYPTION_EXCLUDED`. Manual run: `scripts/hunt-endpoint-compliance.py --dry-run`. State: `elk/data/hunts/endpoint-compliance/state.json`. Without GLPI the hunt exits without error.

### 7.10 GVM scan results (vulnerability scans)

`scripts/gvm-export.py` (daily, 03:00) exports the newest **finished** report of every GVM task ([GVM README 2](../gvm/README.md#2-scans)) once – a weekly scan is in the SIEM the morning after it finished:

| Output | What |
|---|---|
| `logs-gvm.vulnerability-default` | one document per finding (host + port + vulnerability test): `host.ip` / `host.name` / `host.os.full`, `vulnerability.id` (CVEs), `vulnerability.score.base` / `.severity`, `gvm.vulnerability.{name, port, qod, solution, solution_type, kev, kev_ids, false_positive, new}`, `gvm.task`, `vulnerability.report_id` → data view `Vulnerabilities` (together with the GLPI hunt, [7.6](#76-hunt-vulnerable-software-glpi-inventory--nvd--kev)) |
| alerts | "SOC - Critical vulnerability found by the scan" (**high**): CVSS ≥ 9 or a CVE in CISA KEV (cache of the GLPI hunt) · "SOC - High vulnerability found by the scan" (medium): CVSS 7.0–8.9. Once per host + port + test; again when its severity rises or a new KEV CVE appears. Medium / low findings: data view only (monthly review, patch management deadlines) |
| GLPI | unmanaged devices, network devices and printers get a `[GVM …] … [/GVM]` block in their comment: OS, host name, open ports, number of findings (replaced on each export – own text outside the block stays). Hosts the scan found that GLPI does not know are added as unmanaged devices. Computers with the GLPI Agent are not touched. Details: [GVM README 2.5](../gvm/README.md#25-results-in-the-siem-and-in-glpi) |
| health | a `SOC - weekly scan` task without a finished report for `GVM_SCAN_STALE_DAYS` (9) → stack message `gvm-export` (alert) |

**False positives** are marked where the scanner can use them, in GVM: web UI → `Scans` → `Results` → result → `Add override` → new severity `False Positive` (comment: reason, date). Later reports carry `gvm.vulnerability.false_positive: true` and never alert; GVM itself hides them in its reports. A checked CVE (not applicable, mitigated) can also go into `VULN_EXCLUDED_CVES` (`custom_vars.conf`, shared with the GLPI hunt). To export a report again after adding overrides: `scripts/gvm-export.py --report <report id>`.

**Check:** `scripts/gvm-export.py --dry-run` (what would be written, `NEW` = would alert); `--running` also takes a running scan (test only – it marks findings as reported).

**Daily scripts:** `setup_on_debian_13.sh` installs `/etc/cron.d/soc-stack` – every executable `*.sh` / `*.py` in `scripts/` runs at 03:00 as the uid 1000 user (helpers `stack_event.sh` and `heartbeat.sh` are skipped); a script that fails is reported to port 5142. To activate a template, copy it from `script_samples/` to `scripts/` (e.g. `fetch_webhost_logs.sh` + `webhosts.conf`). `scripts/` is git-ignored except the hunt scripts `hunt-*.py` and `glpi-siem-export.py`; site settings for the hunts are in `elk/detection_rules/custom_vars.conf`, like those of the rules.

**Alerts** appear in Kibana -> `Security` -> `Alerts`. Forwarding alerts to the SOC is not implemented yet (Basic license has no e-mail / webhook actions) – see `TODO.md`.

### 7.11 Hunt: expiry dates (certificates, domains, secrets)

`scripts/hunt-expiry.py` (daily, 03:00) warns before something the site depends on expires:

| What | Source | Setting |
|---|---|---|
| certificates of the stack – ELK CA, Elasticsearch, Kibana, **Fleet Server**, GLPI CA + server, Velociraptor CA + frontend, site CAs in `enrollment/site/ca` (expired = agents and enrollment stop silently) | PEM certificates in `<component>/data/certs` and `<component>/data/config` (also inside `server.config.yaml`), read on disk | automatic |
| TLS endpoints – pfSense GUI, NAS, Omada controller, iDRAC / iLO, public web sites | the certificate the server presents (not verified – internal CAs are fine) | `EXPIRY_TLS_HOSTS` (`host:port`) |
| domains | registration expiry from the registry's RDAP service (IANA bootstrap list, cached 7 days) – only the domain name is sent. `.de` and `.at` publish no expiry date: listed as `no date`, never alert (renewal = auto-renew at the registrar) | `EXPIRY_DOMAINS` |
| everything else with a date – app secrets (Microsoft 365 app registration, [o365_security 7](../o365_security/README.md)), licences, support contracts | manual | `EXPIRY_DATES` (`name=YYYY-MM-DD`) |

- Every item and run → `logs-soc.expiry-default` (data view `Expiry dates`): `soc.expiry.stage` (`expired`, `7`, `14`, `30`, `ok`, `no date`, `error` = TLS host not reachable), `not_after`, `days_left`, subject / issuer / SHA-256 fingerprint for certificates. Filter on the newest `@timestamp` = today's list.
- **Alerts:** "SOC - Certificate, domain or secret expires soon" (medium) once per stage (`EXPIRY_STAGES`, default `30 14 7` days), "… expired" (high). A renewed certificate (new fingerprint) or domain (new date) is a new item – the alerts stop by themselves.
- Tuning: `EXPIRY_EXCLUDED` (words of the name or source). Manual run: `scripts/hunt-expiry.py --dry-run`. State: `elk/data/hunts/expiry/state.json`.
- Renewal of the stack's own certificates: ELK `./restart.sh` after replacing the certificates in `data/certs` ([1](#1-folder-layout--all-data-in-elkdata)); GLPI [README](../glpi/README.md) (`server.key` is kept – the enrollment pin stays valid).

## 5. Scripts

Like every component: three scripts, run in this folder as the uid 1000 user ([ADMIN_HANDBOOK 7](../ADMIN_HANDBOOK.md#7-common-procedures)). Helpers in `lib/` are run by `restart.sh` and cron.

| Script | Purpose |
|---|---|
| `initial_setup.sh` | first installation: asks for the site values (retention, networks, home countries, threat intel keys), writes `.env`, runs `restart.sh`. Aborts if `.env` exists |
| `restart.sh` | restart **and apply everything**: data layout, version from `version.conf`, Kibana setup, detection rules, enrollment scripts, enrollment bundle. Run it after every settings change. Idempotent, no data loss |
| `hard_reset.sh` | **start from scratch** (asks to type `DELETE`): deletes **all** of `data/` (incl. snapshots) and `.env`, then `initial_setup.sh` |

| `lib/` helper | Run by | Purpose |
|---|---|---|
| `kibana_setup.sh` | `restart.sh` | integrations, agent policies, data views – [2.2](#22-kibana--automatic-setup-integrations-data-views) |
| `detection_rules.sh` | `restart.sh`, cron monthly | prebuilt rule baseline, tuning lists, own rules with the site values – [7](#7-detection-rules) |
| `agent_enrollment.sh` | `restart.sh` | Elastic Agent enrollment scripts in `data/enrollment/` (`lib/agent_enrollment.sh windows` prints one) – [6](#6-endpoint-enrollment-elastic-agent) |
| `snapshot_status.sh` | cron daily 07:00 | lists snapshots, checks the last one is recent |
| `restore_snapshot.sh` | **you**, for a restore | restore Elasticsearch from a snapshot – [4](#4-restore) |
| `update_version.sh [<version>]` | SOC maintainer | pin a new Elastic Stack version in `version.conf` after checking all images exist |

Daily jobs (`../scripts/`, 03:00 – [7](#7-detection-rules)): `glpi-siem-export.py` ([2.7](#27-glpi-inventory-and-vulnerable-software)), `hunt-accessed-before-blocked.py` ([7.3](#73-retro-hunt--accessed-before-it-was-blocked)), `hunt-new-devices.py` ([7.4](#74-hunt-new-devices-on-the-network)), `hunt-new-admin-conn.py` ([7.5](#75-hunt-new-admin-connections-lateral-movement)), `hunt-vulnerable-software.py` ([7.6](#76-hunt-vulnerable-software-glpi-inventory--nvd--kev)), `hunt-unknown-devices.py` ([7.7](#77-hunt-devices-not-in-the-inventory)), `hunt-support-end.py` ([7.8](#78-hunt-vendor-support-end-glpi-inventory--endoflifedate)), `hunt-endpoint-compliance.py` ([7.9](#79-hunt-non-compliant-endpoints)), `hunt-expiry.py` ([7.11](#711-hunt-expiry-dates-certificates-domains-secrets)).

**Elastic Stack version:** pinned in `version.conf` (in git). The SOC runs `lib/update_version.sh` (checks that every image exists), tests with `./restart.sh` and commits `version.conf`; sites get it with `update_stack.sh`, which restarts ELK. For `docker compose` commands by hand: `set -a; . ./version.conf; set +a` first.
