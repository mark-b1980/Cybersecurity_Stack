# GLPI – asset inventory and IT management

GLPI holds the inventory of all hosts (hardware, operating system, installed software, users) and can be used for tickets, licences and contracts. The **GLPI Agent** on every Windows, Linux and macOS host sends its inventory daily. The inventory is copied to the SIEM every night, and installed software with known vulnerabilities raises alerts ([ELK README 7.6](../elk/README.md#76-hunt-vulnerable-software-glpi-inventory--nvd--kev)).

Three containers: `glpi` (official image `glpi/glpi`, Apache + PHP), `glpi-db` (MariaDB LTS), `glpi-proxy` (nginx, HTTPS on port 8443 with an own CA).

## Contents

- [0. Deployment playbook (new client site)](#0-deployment-playbook-new-client-site)
- [1. Folder layout – all data in `glpi/data/`](#1-folder-layout--all-data-in-glpidata)
- [2. Ports, accounts and security](#2-ports-accounts-and-security)
- [3. Backup](#3-backup)
- [4. Restore](#4-restore)
- [5. Agents](#5-agents)
  - [5.1 Installing](#51-installing)
  - [5.2 Upgrading, removing, moving](#52-upgrading-removing-moving)
  - [5.3 Enrollment bundle (all agents)](#53-enrollment-bundle-all-agents)
  - [5.4 BitLocker key escrow (computers without AD)](#54-bitlocker-key-escrow-computers-without-ad)
  - [5.5 Network discovery (devices without an agent)](#55-network-discovery-devices-without-an-agent)
- [6. SIEM export and vulnerability alerts](#6-siem-export-and-vulnerability-alerts)
- [7. Updates](#7-updates)
- [8. Scripts](#8-scripts)
- [9. Troubleshooting](#9-troubleshooting)

## 0. Deployment playbook (new client site)

Prerequisites: `setup_on_debian_13.sh` has run (Docker, ufw port 8443), ELK is installed (for the SIEM export).

1. Decide the **server address** agents and browsers use: the stack host IP or an internal DNS name (pfSense host override, [custom_dns_records.md](../pfsense/custom_dns_records.md)). It is in the TLS certificate and in all agent installers.
2. Install (as the uid 1000 user):
   ```bash
   cd ~/Cybersecurity_Stack/glpi
   ./initial_setup.sh <server address>
   ```
   Writes `.env` (passwords, address, time zone of the host), starts the containers – GLPI installs its database on the first start (≈ 1 min) – applies the configuration (section 2) and writes the agent installers to `data/enrollment/`. The admin password is printed at the end.
3. Store the content of `.env` in the password manager.
4. Daily database dump (01:00): runs automatically (`/etc/cron.d/soc-stack` from `setup_on_debian_13.sh`). Add `*/glpi/data/live/*` to the UrBackup exclusions (section 3).
5. Import the CA into the admin browsers (optional, avoids the certificate warning): `data/certs/ca.crt`.
6. Log in: `https://<server address>:8443/`, user `glpi`. GLPI shows a setup checklist – the security items (default passwords, install folder) are already handled; optionally set the e-mail settings (`Setup` → `Notifications`).
7. pfSense: allow TCP 8443 from all client networks to the stack host (agents); the web UI is protected by its login.
8. Install the agent on all hosts (section 5.1). The computers appear under `Assets` → `Computers`.
8b. Network discovery: networks to scan (asked by `initial_setup.sh`; default = all networks from the ELK `DNS_SERVERS`, so install ELK first), site SNMP credentials in `.env`, pfSense rules for other VLANs – section 5.5. Devices without an agent appear the next morning.
9. Next night (03:00) the inventory is in the SIEM (data view `GLPI inventory`) and the vulnerable-software hunt runs; check with `scripts/glpi-siem-export.py --dry-run` the same day.

## 1. Folder layout – all data in `glpi/data/`

```
glpi/data/
├── glpi/              /var/glpi: config (DB access, glpicrypt.key), documents, logs     -> BACK UP
├── certs/             own CA + server certificate (key files are secret)               -> BACK UP
├── keys/              escrow key pair - escrow.key decrypts the BitLocker keys (secret) -> BACK UP
├── escrow/            escrow.log: BitLocker keys received from computers (encrypted)  -> BACK UP
├── proxy/             escrow.htpasswd for nginx (re-created by every restart.sh)
├── bundle/            endpoint enrollment bundle served at /enroll/ (../enrollment/build_bundle.sh)
├── backup/db/         daily database dumps (lib/backup_db.sh, 14 days)                     -> BACK UP
├── live/db/           running MariaDB                                                   -> EXCLUDE from file backups
├── enrollment/        agent installers (re-created by every restart.sh)
├── netdiscovery/      network discovery: settings.env (restart.sh, contains the inventory login), last_run + logs
└── cache/             downloaded agent packages
```

`data/glpi` belongs to uid 33 (`www-data` in the container), the rest to uid 1000. Files outside `data/` (in git): `docker-compose.yml`, `nginx.conf` (TLS proxy), `apache-proxy.conf` (tells GLPI it runs behind HTTPS), `php-soc.ini` (secure session cookies), `netdiscovery/` (Dockerfile + entry script of the discovery container), `version.conf` (pinned versions + SHA-256 of the agent packages), scripts (section 8).

**Configuration as code** – `restart.sh` applies on every run: GLPI URL (`url_base`), time zone (`TIMEZONE` in `.env`), password of the super-admin `glpi`, default accounts `tech`, `normal`, `post-only` disabled, native inventory enabled with **basic authentication** for the agents (`INVENTORY_USER` / `INVENTORY_PASSWORD`). Everything else (entities, users, rules, dictionaries) is GLPI content in the database and covered by the dumps.

## 2. Ports, accounts and security

| Port | Direction | Purpose | Allow from |
|---|---|---|---|
| 8443/tcp | agent / browser → stack host | GLPI web UI and agent inventory (HTTPS, own CA); `/enroll/` enrollment bundle (5.3) and `/soc-escrow` BitLocker key escrow (5.4), both with the inventory login | all client networks (agents), admins |

GLPI itself (port 80) and MariaDB are only reachable inside the Docker network.

| Account | Use | Where |
|---|---|---|
| `glpi` | super-admin, web UI | `ADMIN_PASSWORD` in `.env` – `restart.sh` resets it to this value |
| `tech`, `normal`, `post-only` | GLPI defaults with well-known passwords | disabled by `restart.sh` |
| `inventory` | agents (HTTP basic authentication on the inventory endpoint) | `INVENTORY_USER` / `INVENTORY_PASSWORD` in `.env`, embedded in the installers |
| MariaDB `glpi` / `root` | database | `DB_PASSWORD` / `DB_ROOT_PASSWORD` in `.env` |

Personal accounts for admins / technicians: `Administration` → `Users` → `Add` (profile `Super-Admin` or `Technician`); GLPI supports TOTP two-factor authentication per user (`My settings` → `Two-factor authentication`) – enable it for every personal account. `glpi` is the break-glass account.

**Without inventory authentication** anyone in the network could send fake inventories. If the inventory password leaks: new `INVENTORY_PASSWORD` in `.env` → `./restart.sh` → redeploy the agents (5.2).

## 3. Backup

| What | How |
|---|---|
| `data/backup/db/` – daily dumps (01:00, `mariadb-dump --single-transaction`, 14 days) | UrBackup file backup (whole repository folder) |
| `data/glpi/` – config with `glpicrypt.key` (without it stored passwords, e.g. the inventory password and mail settings, can't be decrypted), uploaded documents | file backup |
| `data/certs/`, `.env` | file backup + `.env` in the password manager |
| `data/keys/` (`escrow.key`) and `data/escrow/` | file backup – **without `escrow.key` the escrowed BitLocker keys can't be decrypted**; keep a second copy of `escrow.key` in the password manager |
| `data/live/db/` | **exclude**: `*/glpi/data/live/*` in UrBackup → *Excluded files* (next to `*/elk/data/live/*`) |

A failed dump is reported to the SIEM (port 5142, `process.name` `glpi-backup` → high alert). Take a dump manually before risky changes: `lib/backup_db.sh before-change`.

## 4. Restore

1. Fresh stack host: clone the repository, `setup_on_debian_13.sh`.
2. Restore `glpi/.env`, `glpi/data/glpi/`, `glpi/data/certs/`, `glpi/data/keys/`, `glpi/data/escrow/` and `glpi/data/backup/db/` from the backup (`data/glpi` owner uid 33).
3. Start only the database and import the newest dump (GLPI itself must not start before – with its config but an empty database its auto-install fails):
   ```bash
   cd ~/Cybersecurity_Stack/glpi
   set -a; . ./version.conf; . ./.env; set +a
   mkdir -p data/live/db && docker compose up -d --wait db
   zcat data/backup/db/glpi-<date>.sql.gz | docker compose exec -T -e MYSQL_PWD="$DB_ROOT_PASSWORD" db mariadb -uroot glpi
   ```
4. `./restart.sh` – starts GLPI and the proxy, applies the configuration, writes the installers.
5. Log in and check `Assets` → `Computers`. Agents keep working (same address, CA and password).

## 5. Agents

### 5.1 Installing

`restart.sh` writes the installers with server URL, CA and inventory password to `data/enrollment/` (`lib/agent_installers.sh`):

| Platform | Files | Install |
|---|---|---|
| Windows x64 | `windows/GLPI-Agent-<v>-x64.msi` + `install-glpi-agent-windows.ps1` | copy **both** files into one folder, PowerShell **as administrator**: `powershell -ExecutionPolicy Bypass -File install-glpi-agent-windows.ps1` |
| Linux (Debian / Ubuntu / RHEL / SUSE, x86_64 / arm64) | `linux/glpi-agent-<v>-linux-installer.pl` + `install-glpi-agent-linux.sh` | both files into one folder: `sudo bash install-glpi-agent-linux.sh` |
| Linux where the distribution packages can't be installed (derivatives such as Parrot / Kali, broken apt / dnf sources; x86_64) | `linux/glpi-agent-<v>-x86_64.AppImage` + `install-glpi-agent-linux.sh` | self-contained (own Perl and libraries): both files into one folder, `sudo bash install-glpi-agent-linux.sh --appimage`. Runs without FUSE (`APPIMAGE_EXTRACT_AND_RUN=1` in the service and wrappers). The enrollment uses it automatically when the package install fails |
| macOS | `macos/GLPI-Agent-<v>_arm64.pkg` (Apple Silicon) / `_x86_64.pkg` (Intel), `glpi-agent-soc.cfg`, `glpi-ca.crt` | see below |

Copy them from the stack host, e.g. `scp -r pk@<stack-IP>:Cybersecurity_Stack/glpi/data/enrollment/windows .`. The scripts contain the inventory password – **delete them on the host afterwards**. The agent runs as a service, sends a full inventory at installation and then once a day; the computer appears in GLPI within minutes.

**Mass deployment (GPO / Intune / RMM):** use the MSI with the same properties as the PowerShell script: `msiexec /i GLPI-Agent-<v>-x64.msi /quiet SERVER=https://<address>:8443/ CA_CERT_FILE=<path to ca.crt> USER=inventory PASSWORD=<INVENTORY_PASSWORD> EXECMODE=1 NO_HTTPD=1 RUNNOW=1` – copy `ca.crt` to the path first. Don't write an MSI log (`/l*v`): it would contain the password.

**macOS** (not tested on hardware yet):

```bash
sudo installer -pkg GLPI-Agent-<v>_arm64.pkg -target /
sudo cp glpi-ca.crt /Applications/GLPI-Agent/etc/
sudo cp glpi-agent-soc.cfg /Applications/GLPI-Agent/etc/conf.d/
sudo launchctl kickstart -k system/$(sudo launchctl list | awk '/glpi/ {print $3}')
```

`NO_HTTPD` / `no-httpd`: the agent opens no listening port; "run now" from the GLPI web UI is therefore not available – trigger an inventory on the host instead (Windows: `"C:\Program Files\GLPI-Agent\glpi-agent.bat" --force`, Linux / macOS: `sudo glpi-agent --force`).

### 5.2 Upgrading, removing, moving

| Task | How |
|---|---|
| new agent version | arrives with `update_stack.sh` (section 7); enrolled hosts update themselves, otherwise deploy the new installers (they upgrade in place, configuration is kept) |
| remove an agent | Windows: Apps → `GLPI Agent` → uninstall; Linux: `sudo perl glpi-agent-<v>-linux-installer.pl --uninstall` (AppImage install: `sudo glpi-agent-uninstall`); then in GLPI: computer → `Delete permanently` (or keep it as history) |
| after `hard_reset.sh` / new CA / new inventory password | run the new installer on every host (it overwrites the configuration) |
| server address changed | `SERVER_ADDRESS` in `.env` → `./restart.sh` (new server certificate, same CA) → deploy the new installers |

### 5.3 Enrollment bundle (all agents)

Instead of installing the GLPI Agent alone, enroll hosts with the **SOC enrollment bundle**: one script per OS installs the Elastic Agent, Velociraptor, the GLPI Agent, Sysmon, hardening and the baseline, and keeps them up to date. `../enrollment/build_bundle.sh` (run by `restart.sh`) publishes it at `https://<server address>:8443/enroll/{windows,linux,macos}/` – same login as the inventory. Procedure: [CLIENT_ENROLLMENT_HANDBOOK.md](../CLIENT_ENROLLMENT_HANDBOOK.md).

### 5.4 BitLocker key escrow (computers without AD)

With AD the baseline stores BitLocker recovery keys in AD. Without AD `soc-baseline-windows.ps1` sends them here **before** encryption starts. **macOS:** `soc-baseline-macos.sh` sends the FileVault recovery key the same way (type `filevault`, volume `/`) right after FileVault was switched on at the user's login – the key file on the Mac is deleted once the stack accepted it:

1. The computer encrypts the 48-digit recovery password with the stack's public key (`data/keys/escrow.pub.pem`, RSA-OAEP – in `soc-baseline.json` from `lib/agent_installers.sh`) and posts it with the inventory login to `https://<server address>:8443/soc-escrow` (the computer trusts only this server's CA).
2. nginx writes the request to `data/escrow/escrow.log` – the key stays encrypted.
3. `lib/bitlocker_keys.py import` (daily, run by `scripts/glpi-siem-export.py`) stores it as a **note on the computer** in GLPI (`Assets` → computer → `Notes`), still encrypted. Keys of computers that are not in GLPI yet are retried.
4. Recovery – on the stack host only (`data/keys/escrow.key`):
   ```bash
   cd ~/Cybersecurity_Stack/glpi
   lib/bitlocker_keys.py show <computer name>     # decrypts and prints the recovery key(s) - BitLocker or FileVault
   lib/bitlocker_keys.py list                     # which computers have keys (nothing decrypted)
   ```

A leaked inventory login or GLPI account reveals no key – only `escrow.key` can decrypt them. After `hard_reset.sh` (new key pair) keys escrowed before can only be read with the old `escrow.key` from the backup.

### 5.5 Network discovery (devices without an agent)

Switches, printers, APs, phones, NAS, IoT – everything without a GLPI Agent – is found by the container **`glpi-netdiscovery`** (GLPI Agent tasks *netdiscovery* + *netinventory*, from the pinned AppImage, image built by `restart.sh`). It runs daily at `NETDISCOVERY_HOUR` (default 02:00, before the SIEM export at 03:00) on the host network:

1. every address of `NETDISCOVERY_RANGES`: ping, ARP table (MAC address – only for networks the stack host is in), SNMP with the `NETDISCOVERY_SNMP` credentials;
2. SNMP devices are inventoried: model, serial, firmware, ports and the MAC addresses seen on switch ports;
3. the results go to GLPI with the inventory login. GLPI creates **network devices / printers** (SNMP answered) or **Unmanaged** devices (only ping / ARP) – `Assets` → `Network devices`, `Printers`, `Unmanaged devices`.

Settings in `.env` (then `./restart.sh`):

| Value | Default | Meaning |
|---|---|---|
| `NETDISCOVERY_RANGES` | empty = **all site networks**: the /24 of every pfSense IP in `DNS_SERVERS` (ELK `custom_vars.conf` – one per network / VLAN) + the stack host's networks, without `GUEST_NETWORKS` and `EXCLUDED_NETWORKS` | CIDR or `first-last`, space-separated, e.g. `"192.168.10.0/24 192.168.20.0/23 10.0.30.1-10.0.30.50"` – needed when a network is not a /24; `off` = no discovery. Asked by `initial_setup.sh`; the networks used are printed by `restart.sh` |
| `NETDISCOVERY_SNMP` | `"version:2c,community:public version:1,community:public"` | SNMP credentials, space-separated: `version:2c,community:<community>` or SNMPv3 `version:3,username:<user>,authprotocol:sha,authpassword:<pw>,privprotocol:aes,privpassword:<pw>`. Use the site's read-only community / v3 user of the switches and printers |
| `NETDISCOVERY_HOUR` | `2` | start hour (local time) |
| `NETDISCOVERY_THREADS` | `20` | addresses scanned in parallel (a /24 takes about 1 minute; the SNMP timeout is 1 s per credential) |

- **Other networks / VLANs:** allow the stack host on the pfSense to every network in the list: ICMP and UDP 161 (SNMP). MAC addresses are only known for the stack host's own networks; devices in other VLANs get theirs from the switch inventory (SNMP) or stay IP-only.
- **Run now:** `docker compose exec netdiscovery soc-netdiscovery once`. Result: `data/netdiscovery/last_run` (devices found, SNMP inventories, not accepted), logs `last_discovery.log`, `last_inject.log`. A failed run is reported to port 5142 (`process.name: glpi-netdiscovery`).
- **Unknown devices stay visible:** Unmanaged devices are *not* exported to the SIEM as known devices – the hunt "device on the network not in the inventory" ([6](#6-siem-export-and-vulnerability-alerts)) keeps alerting until the device is converted (`Unmanaged devices` → device → `Convert` to a network device / printer / computer) or excluded. A device that answers SNMP with the site's community becomes a network device / printer – keep the community secret, never `public` on devices in production (set an own read-only community or SNMPv3 and put it in `NETDISCOVERY_SNMP`).
- **IDS:** the sweep crosses the pfSense for other VLANs; if Suricata alerts on it (SNMP signatures), suppress the stack host for those signatures in [pfsense/suricata_suppress.conf](../pfsense/suricata_suppress.conf).

## 6. SIEM export and vulnerability alerts

Daily at 03:00 (with all scripts in `scripts/`): `glpi-siem-export.py` copies the inventory to `logs-glpi.computer` (incl. MAC addresses, disk encryption, warranty end), `logs-glpi.device` (network devices, printers, phones, peripherals) and `logs-glpi.software`. Then the hunts run:

| Hunt | Alerts |
|---|---|
| `hunt-support-end.py` | OS / software / hardware whose vendor support has ended or ends within 180 days (endoflife.date + warranty in GLPI) – [ELK README 7.8](../elk/README.md#78-hunt-vendor-support-end-glpi-inventory--endoflifedate) |
| `hunt-unknown-devices.py` | devices active on the network that are not in GLPI – [ELK README 7.7](../elk/README.md#77-hunt-devices-not-in-the-inventory) |
| `hunt-vulnerable-software.py` | installed software with CISA KEV / critical CVEs – [ELK README 7.6](../elk/README.md#76-hunt-vulnerable-software-glpi-inventory--nvd--kev) |

Overview: [ELK README 2.7](../elk/README.md#27-glpi-inventory-and-vulnerable-software). **Support end of hardware:** enter it in GLPI – computer / device → `Management` → warranty start date + warranty duration (months) – the vendor support end, not only the purchase warranty.

## 7. Updates

Versions are pinned in `version.conf` (in git). **Sites:** nothing to do – `update_stack.sh` restarts GLPI when `version.conf` changed (`restart.sh` dumps the database first, GLPI updates its schema on start). **SOC maintainer**, in the development repository:

```bash
cd ~/Cybersecurity_Stack/glpi
lib/update_version.sh            # latest GLPI + agent (or: lib/update_version.sh 12.0.3 1.21)
./restart.sh                     # test
git add version.conf && git commit -m "GLPI <version>"
```

Read the GLPI release notes before a **major** version (11 → 12): plugins may not be compatible. MariaDB stays on the LTS line in `lib/update_version.sh` (change it there; a major MariaDB upgrade is done by the image on start, take a dump first). Old images: `docker image prune -f`.

## 8. Scripts

Like every component: three scripts, run in this folder as the uid 1000 user ([ADMIN_HANDBOOK 7](../ADMIN_HANDBOOK.md#7-common-procedures)). Helpers in `lib/` are run by `restart.sh` and cron.

| Script | Purpose |
|---|---|
| `initial_setup.sh [<server address>]` | first installation: writes `.env`, runs `restart.sh`. Refuses to run over an existing installation. |
| `restart.sh` | restart **and apply everything**: certificates, dump, start, configuration as code (section 1), agent installers, enrollment bundle. Run it after every settings change. Idempotent, no data loss. |
| `hard_reset.sh [<server address>]` | delete **everything** (database, documents, dumps, CA, keys, `.env`) and install again – asks for `DELETE`. All agents must be reinstalled. |

| `lib/` helper | Run by | Purpose |
|---|---|---|
| `agent_installers.sh` | `restart.sh` | installers in `data/enrollment/` (incl. `baseline/soc-baseline.json` with the key escrow settings) |
| `backup_db.sh [<label>]` | cron 01:00, `restart.sh` | database dump to `data/backup/db/`; by hand before a risky change: `lib/backup_db.sh before-change` |
| `bitlocker_keys.py import \| list \| show <computer>` | `glpi-siem-export.py` daily; **you** for a recovery key | BitLocker key escrow (5.4) |
| `update_version.sh [<glpi> [<agent>]]` | SOC maintainer | pin new versions in `version.conf` (section 7) |

Always use `restart.sh` instead of plain `docker compose up`: compose needs the versions from `version.conf`. For other compose commands: `set -a; . ./version.conf; set +a` first.

## 9. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `restart.sh`: "GLPI is not healthy" | `docker compose logs glpi --tail 50` – database not reachable, or the first installation still running (wait, run `./restart.sh` again) |
| agent: `authentication required, wrong credentials` | agent has an old inventory password – reinstall with the current installer |
| agent: certificate error | agent has an old CA (after `hard_reset.sh`) or the address is not in the certificate – reinstall; check with `curl --cacert ca.crt https://<address>:8443/` from the host |
| agent installed, computer not in GLPI | on the host: `glpi-agent --force` (Windows: `glpi-agent.bat --force` in `C:\Program Files\GLPI-Agent`) and read the output; pfSense rules for TCP 8443 |
| browser certificate warning | import `data/certs/ca.crt` as trusted root in the browser / via GPO |
| GLPI shows "database is not up to date" | `./restart.sh` (runs the schema update) |
| high alert `glpi-backup` | `lib/backup_db.sh` manually and read the error; container `glpi-db` running? disk full? |
| `initial_setup.sh` aborts: already installed | use `./restart.sh`, or `./hard_reset.sh` to start over |
