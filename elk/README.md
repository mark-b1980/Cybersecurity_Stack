# ELK – SIEM of the stack

Elasticsearch, Kibana, Fleet Server, Logstash, Filebeat and Metricbeat as Docker Compose stack.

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

## 2. Logging sources

> **Rule for this repository:** every component of the stack that sends logs to ELK is documented in this section – port, data stream and step-by-step setup. Add new sources here when they are connected.

### 2.1 Overview

| Port | Source | Data stream | Parsing |
|---|---|---|---|
| `5141/udp` | pfSense remote syslog (firewall, pfBlockerNG, DNS resolver, Suricata, DHCP, VPN, auth, system) | `logs-pfsense.log-default` | Kibana **pfSense integration** (ingest pipeline) |
| `5142/udp`, `5142/tcp` | **Stack messages** – backup, cron and other scripts report failures | `logs-stack.syslog-default` | Logstash (RFC 5424 / RFC 3164) |
| `5143/udp`, `514/udp` | **APs and switches** – Omada or Cisco, depending on the client. `514` is the standard syslog port for devices without a port setting (Cisco Catalyst 1200/1300, CBW150AX); both ports go to the same input | `logs-network.syslog-default` | Logstash (syslog; Cisco `%FAC-SEV-MNEMONIC` detected automatically) |
| `2055/udp` | NetFlow v9 / IPFIX from pfSense softflowd | `logs-netflow.pfsense-default` (30 days) | Logstash `netflow` codec |
| `5044/tcp` | Beats (reserved, currently unused) | `logs-beats.generic-default` | – |
| `8220/tcp` | Fleet Server – Elastic Agents (Windows / Sysmon, Linux) | per integration | Fleet integrations |
| – | Files dropped into `data/ingest/filebeat/*.log` (e.g. web host logs, see `script_samples/fetch_webhost_logs.sh`) | Filebeat default | – |
| – | Files dropped into `data/ingest/logstash/` | `logs-ingest.file-default` | – |

All ports are opened in ufw by `setup_on_debian_13.sh`. Timestamps without a time zone (RFC 3164) are interpreted as `Europe/Vienna` (`logstash.conf`).

The one-time Kibana setup (pfSense integration, data views) is described in [2.2](#22-kibana--one-time-setup-pfsense-integration-and-data-views).

**Test whether data arrives** (on the stack host):

```sh
sudo tcpdump -ni any udp port 5141 or udp port 5143 or udp port 514 or port 5142 or udp port 2055 -c 20
```

In Kibana `Discover`, select the data view and check the newest documents. For pfSense, documents with an `error.message` field were not parsed by the integration – check the pfSense log format (step 2.3 a) and that the integration is installed (2.2).

### 2.2 Kibana – one-time setup (pfSense integration and data views)

Do this once after the first start (and again after `hard_reset.sh` / `initial_setup.sh --new`). Kibana needs outbound internet access to the Elastic Package Registry (`epr.elastic.co`) – if the integrations catalog is empty, check DNS / HTTPS from the stack host.

**a) Install the pfSense integration (parsing + dashboards)**

The integration provides the ingest pipeline that parses the pfSense syslog lines (firewall, Unbound, DHCP, VPN, Suricata …) into fields, the index template and dashboards. **No Elastic Agent is installed** – Logstash delivers the data, only the integration's assets are used.

1. Kibana -> ☰ -> `Management` -> **`Integrations`**.
2. Search **`pfSense`** and open it.
3. Tab **`Settings`** -> **`Install pfSense assets`** -> confirm. Do **not** click `Add pfSense` (that would create an agent policy, which is not needed).
4. Check:
   - ☰ -> `Stack Management` -> `Ingest Pipelines` -> search `pfsense` -> `logs-pfsense.log-<version>` exists.
   - `Stack Management` -> `Index Management` -> `Index Templates` -> `logs-pfsense.log` exists.
5. **If pfSense logs arrived before the integration was installed**, the data stream was created without the integration's template and pipeline. Roll it over once so new data is parsed: ☰ -> `Management` -> `Dev Tools` -> run
   ```
   POST logs-pfsense.log-default/_rollover
   ```
   Already stored documents stay unparsed; new ones are parsed.
6. Dashboards: ☰ -> `Analytics` -> `Dashboards` -> search `pfSense`.

**Updating the integration:** `Integrations` -> `Installed integrations` -> `pfSense` -> `Settings` -> `Upgrade`. The pipeline name changes with the version; Logstash does not need to be changed because the index template points to the current pipeline.

**b) NetFlow – no integration needed**

NetFlow is decoded by Logstash itself (`netflow` codec) and written to `logs-netflow.pfsense-default`; the index template and the 30-day ILM policy are created automatically by the `setup` container. The Kibana *NetFlow Records* integration is **not** used – it expects data collected by an Elastic Agent with different field names, its dashboards would stay empty.

To work with NetFlow, only a data view is needed (step c). Useful fields: `netflow.ipv4_src_addr`, `netflow.ipv4_dst_addr`, `netflow.l4_src_port`, `netflow.l4_dst_port`, `netflow.protocol` (6 = TCP, 17 = UDP), `netflow.in_bytes`, `netflow.in_pkts`. Example in Discover: all connections of one client to the internet on port 443 – `netflow.ipv4_src_addr: 192.168.10.50 and netflow.l4_dst_port: 443`. Own visualisations (e.g. top talkers by bytes) can be built with `Lens`.

**c) Create data views**

☰ -> `Stack Management` -> `Data Views` -> `Create data view` – one per source:

| Name | Index pattern | Timestamp field |
|---|---|---|
| pfSense | `logs-pfsense.log-*` | `@timestamp` |
| NetFlow | `logs-netflow.pfsense-*` | `@timestamp` |
| Stack messages | `logs-stack.syslog-*` | `@timestamp` |
| Network devices | `logs-network.syslog-*` | `@timestamp` |

The pfSense integration may already have created a data view `logs-*`; the specific views above are easier to work with.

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

Retention: the setup container creates the ILM policy `netflow-30d` (daily rollover, delete after 30 days). Change `min_age` in `docker-compose.yml` if a longer history is needed and disk space allows.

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

**Alerting:** create a Kibana rule (`Stack Management` -> `Rules` -> `Elasticsearch query`) on `logs-stack.syslog-*` with `log.syslog.severity.code <= 3` (error and worse) to be notified about failing scripts.

Already reporting to this port: `script_samples/heartbeat.sh` (failed checks), `script_samples/fetch_webhost_logs.sh` (failed downloads).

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

### 2.6 Planned sources

Not connected yet – document them here once added: GVM (scan results / service logs), Velociraptor, Elastic Agents with Sysmon on Windows clients, TrueNAS, UrBackup server, Microsoft 365 audit logs.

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

or, independent of the user name: `*/elk/data/live/*`. If the whole host is backed up, also exclude `/var/lib/docker/*` (images and container logs; nothing there needs to be restored).

Schedule the file backup **after 01:30 UTC** so it does not copy a snapshot that is still running. Even if it does, the older snapshots in the copy stay restorable – a snapshot only becomes visible once it is complete. Long-term history (60 days) comes from the ZFS snapshots on TrueNAS.

**Check the snapshots:**

```sh
./snapshot_status.sh
```

Lists all snapshots and exits with code `1` if the last successful one is older than 26 hours (`2` if Elasticsearch is not reachable) – usable from cron / monitoring.

**Take a snapshot right now** (e.g. before an upgrade):

```sh
curl -s --cacert data/certs/ca/ca.crt -u "elastic:<ELASTIC_PASSWORD>" \
  -X POST https://localhost:9200/_slm/policy/daily-snapshots/_execute
```

## 4. Restore

```sh
./restore_snapshot.sh            # newest successful snapshot
./restore_snapshot.sh <name>     # a specific one, names via ./snapshot_status.sh
```

The script stops the stack, **deletes** `data/live/esdata01`, starts only Elasticsearch, restores the snapshot (data, cluster state, Kibana, Fleet, users) and then starts the whole stack with `restart.sh`.

**On a new host** (old one lost):

 1. Set up the host with `setup_on_debian_13.sh` and copy the repo.
 2. Restore from the backup: `elk/.env`, `elk/data/certs/`, `elk/data/backup/snapshots/` – files owned by uid 1000.
 3. Run `elk/restore_snapshot.sh` as the uid 1000 user.
 4. Check Kibana (dashboards, alerts) and `Fleet` -> `Agents` – the agents reconnect because CA and Fleet data are the same.

**Test the restore** every few months on a spare VM. A backup that was never restored is not a backup.

## 5. Scripts

| Script | Purpose |
|---|---|
| `initial_setup.sh` | First installation: create `.env` with new passwords and start the stack. `--new` starts over (new passwords + CA, deletes all data except `data/backup/`) |
| `restart.sh` | Create the `data/` directories (migrates the old flat layout), restart the stack |
| `hard_reset.sh` | Delete all data in `data/` **except** `data/backup/`, start from scratch |
| `snapshot_status.sh` | List snapshots, check the last one is recent |
| `restore_snapshot.sh` | Restore Elasticsearch from a snapshot |
