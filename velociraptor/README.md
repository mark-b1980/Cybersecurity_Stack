# Velociraptor – DFIR / endpoint forensics

Velociraptor is the forensic and incident response tool of the stack: it collects artifacts (files, registry, event logs, process lists, memory) from endpoints on demand and runs hunts across all of them. The server runs in Docker on the stack host; every endpoint runs a small client service that keeps a connection to the server (port 8000).

## Contents

- [0. Deployment playbook (new client site)](#0-deployment-playbook-new-client-site)
- [1. Folder layout – all data in `velociraptor/data/`](#1-folder-layout--all-data-in-velociraptordata)
- [2. Ports and network](#2-ports-and-network)
- [3. Backup](#3-backup)
- [4. Restore](#4-restore)
- [5. Clients](#5-clients)
  - [5.1 Installing](#51-installing)
  - [5.2 Upgrading, removing, moving](#52-upgrading-removing-moving)
- [6. Server updates](#6-server-updates)
- [7. Scripts](#7-scripts)
- [8. Troubleshooting](#8-troubleshooting)

## 0. Deployment playbook (new client site)

Prerequisites: `setup_on_debian_13.sh` has run (Docker, ufw ports 8000 + 8889), the user with uid 1000 is in the `docker` group.

1. Decide the **server address** the clients use: the stack host IP, or an internal DNS name (pfSense host override, see [custom_dns_records.md](../pfsense/custom_dns_records.md)). It is embedded in every client installer – changing it later means reinstalling all clients, so prefer a DNS name if the IP may change.
2. Install (as the uid 1000 user):
   ```bash
   cd ~/Cybersecurity_Stack/velociraptor
   ./initial_setup.sh <server address>
   ```
   This writes `.env` (admin password, server address), builds the image from the pinned release in `version.conf`, generates the keys, starts the server and writes the client installers to `data/enrollment/`. The admin password is printed at the end.
3. Store the content of `.env` in the password manager.
4. Log in: `https://<server address>:8889/` with user `admin` (self-signed certificate – accept it in the browser).
5. Add `data/config/` and `.env` to the file backup and exclude `data/live/` (section 3).
6. pfSense: allow TCP 8000 from all client networks to the stack host; allow 8889 only from the admin / MGMT network (section 2).
7. Install the client on the endpoints (section 5.1) and check them in the GUI (search box at the top: `all` lists every client, `host:<name>` one host – an empty search shows nothing).

## 1. Folder layout – all data in `velociraptor/data/`

Everything lives in the `data` subdirectory of this folder (bind mounts, no Docker volumes). `restart.sh` creates the directories and migrates the old layout of the former `wlambert/velociraptor` image (config and datastore directly in `data/`) automatically – the keys are kept, so installed clients keep working.

```
velociraptor/data/
├── config/              server.config.yaml (CA + server keys), client.config.yaml  -> BACK UP (secret)
├── live/
│   ├── datastore/       clients, collections, hunts, notebooks, users             -> EXCLUDE from file backups
│   └── logs/            server logs
├── enrollment/          client installers (re-created by every restart.sh)
└── cache/               downloaded Windows MSI + static Linux client binary, build log of the installers
```

Files outside `data/` (all in git): `Dockerfile` (image from the official release binary), `docker-compose.yml`, `version.conf` (pinned release: server binary, Windows MSI, static Linux client – with SHA-256 digests), scripts (section 7). `.env` and `data/` are git-ignored.

**Configuration as code:** `restart.sh` re-applies the stack settings to `server.config.yaml` on every run (datastore and log paths, bind addresses, ports, server address from `.env`) and resets the password of the admin user to the one in `.env`. Only the keys are generated once. Changes made by hand in `server.config.yaml` to these settings are overwritten; other settings are kept.

## 2. Ports and network

| Port | Direction | Purpose | Allow from |
|---|---|---|---|
| 8000/tcp | client → stack host | client connections (frontend, TLS with the own CA) | all networks with endpoints, VPN |
| 8889/tcp | admin → stack host | web GUI (basic auth, self-signed certificate) | admin / MGMT network only |

The API (8001) and the monitoring port (8003) only listen inside the container and are not published.

Docker publishes ports past the ufw rules of the host, so the restriction of 8889 to the admin network belongs on the pfSense (rule on each client VLAN: block TCP 8889 to the stack host). Clients need **no** internet access for Velociraptor.

## 3. Backup

| What | Why | How |
|---|---|---|
| `data/config/` | CA and server keys. Without them every client has to be reinstalled. | UrBackup file backup (whole repository folder) |
| `.env` | admin password, server address | file backup + password manager |
| `data/live/` | running datastore, files change constantly | **exclude** – see below |

UrBackup → client settings → *File Backups* → *Excluded files (with wildcards)*: add `*/velociraptor/data/live/*` (next to `*/elk/data/live/*`, see [ELK README 3](../elk/README.md#3-backup--daily-snapshots)).

The datastore is not backed up: after a restore the clients reconnect and re-enroll on their own, only the history of earlier collections and hunts is missing. **Collections that are evidence of an incident** are exported to the case: GUI → client → `Collected` → collection → `Download Results` (ZIP), and stored with the incident documentation (emergency log of the compliance docs).

## 4. Restore

1. Fresh stack host: clone the repository, `setup_on_debian_13.sh`.
2. Restore `velociraptor/.env` and `velociraptor/data/config/` from the backup (owner uid 1000, `data/config` mode 700).
3. `cd ~/Cybersecurity_Stack/velociraptor && ./restart.sh` – **not** `initial_setup.sh` (it refuses to run when `.env` exists and would create new keys).
4. The server must be reachable under the same server address. The clients reconnect within a few minutes; check them in the GUI.

## 5. Clients

### 5.1 Installing

`restart.sh` writes the installers with the client config of this server embedded to `data/enrollment/`:

| Platform | File | Install (as administrator / root) |
|---|---|---|
| Windows x64 | `velociraptor-client-windows-amd64.msi` | `msiexec /i velociraptor-client-windows-amd64.msi /qn` – or GPO / Intune / RMM |
| Debian / Ubuntu x64 | `velociraptor_client_<version>_amd64.deb` | `sudo apt install ./velociraptor_client_<version>_amd64.deb` |
| RHEL / Fedora / SUSE x64 | `velociraptor_client_<version>_x86_64.rpm` | `sudo dnf install ./velociraptor_client_<version>_x86_64.rpm` (SUSE: `zypper install`) |
| macOS, ARM Linux, others | `client.config.yaml` | see below |

Copy the file to the host, e.g. `scp pk@<stack-IP>:Cybersecurity_Stack/velociraptor/data/enrollment/<file> .`. The installers contain no private key, but keep them internal – the nonce in them lets any device enroll.

The deb / rpm contain the statically linked (musl) client, so they run on any distribution regardless of the glibc version (the standard build needs glibc 2.38+ and fails on Debian 12, Ubuntu 22.04, RHEL 8/9).

Result: Windows service `Velociraptor` (`C:\Program Files\Velociraptor\`), Linux service `velociraptor_client`. The client appears in the GUI after 1–2 minutes.

**macOS / ARM Linux:** download the matching binary of the **same version** as `version.conf` from the [release page](https://github.com/Velocidex/velociraptor/releases) (`velociraptor-v<version>-darwin-arm64.gz` / `-darwin-amd64.gz` / `-linux-arm64.gz`), unpack it (`gunzip`), copy `client.config.yaml` next to it and run:

```bash
chmod +x velociraptor-v<version>-darwin-arm64
sudo ./velociraptor-v<version>-darwin-arm64 --config client.config.yaml service install
```

macOS: grant **Full Disk Access** to `/usr/local/bin/velociraptor` (System Settings → Privacy & Security). ARM Linux: install as a systemd service – `sudo ./velociraptor-v<version>-linux-arm64 --config client.config.yaml client` runs it in the foreground for a test.

### 5.2 Upgrading, removing, moving

| Task | How |
|---|---|
| upgrade clients after a server update | deploy the new installers like the first time – the MSI and the packages upgrade in place and keep the client ID |
| re-install the same version (rebuilt installer) | Linux: `sudo apt install --reinstall ./<deb>` / `sudo dnf reinstall ./<rpm>` – a plain install skips it as "already the newest version"; Windows: uninstall first |
| remove a client | Windows: uninstall `Velociraptor` in Apps (or `msiexec /x <msi> /qn`); Linux: `sudo apt remove velociraptor-client` / `sudo dnf remove velociraptor-client`; then in the GUI: client → `Delete client` |
| client moved to a new server (after `hard_reset.sh`) | uninstall, then install the new installer – the old client only trusts the old CA |
| server address changed | change `SERVER_ADDRESS` in `.env` → `./restart.sh` (warns) → deploy the new installers to **all** clients before the old address stops working |

## 6. Server updates

The release is pinned in `version.conf` (URL + SHA-256 of the Linux server binary and the Windows MSI). The Docker build and `lib/client_installers.sh` refuse files with other digests.

**Sites:** nothing to do – `update_stack.sh` restarts Velociraptor when `version.conf` changed (`restart.sh` builds the new image, keeps keys and datastore, writes new installers; enrolled hosts update themselves). **SOC maintainer**, in the development repository:

```bash
cd ~/Cybersecurity_Stack/velociraptor
lib/update_version.sh            # latest release (or: lib/update_version.sh v0.77.4)
./restart.sh                     # test
git add version.conf && git commit -m "Velociraptor <version>"
```

Then upgrade the clients (5.2). Older clients keep working with a newer server; read the release notes for breaking changes before major jumps. Remove old images afterwards: `docker image prune -f`.

## 7. Scripts

Like every component: three scripts, run in this folder as the uid 1000 user ([ADMIN_HANDBOOK 7](../ADMIN_HANDBOOK.md#7-common-procedures)). Helpers in `lib/` are run by `restart.sh` and cron.

| Script | Purpose |
|---|---|
| `initial_setup.sh [<server address>]` | first installation: writes `.env`, runs `restart.sh`. Refuses to run over an existing installation. |
| `restart.sh` | restart **and apply everything**: build image, data layout, server config (keys only on the first run), admin password, client installers, enrollment bundle. Run it after every settings change. Idempotent, no data loss. |
| `hard_reset.sh [<server address>]` | delete **everything** (keys, datastore, `.env`) and install again – asks for `DELETE`. All clients must be reinstalled afterwards. |

| `lib/` helper | Run by | Purpose |
|---|---|---|
| `client_installers.sh` | `restart.sh` | installers in `data/enrollment/` |
| `update_version.sh [<tag>]` | SOC maintainer | pin a new release in `version.conf` (section 6) |

Always use `restart.sh` instead of plain `docker compose up`: compose needs the release values from `version.conf`, which the scripts export.

## 8. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `restart.sh`: "Velociraptor is not healthy" | `docker compose logs velociraptor --tail 50`; port 8000 / 8889 already used (`sudo ss -ltnp \| grep -E ':8000\|:8889'`) |
| `docker compose ...` fails with "run ./restart.sh (reads version.conf)" | compose was called directly – export the release first: `set -a; . ./version.conf; set +a` |
| build fails with `sha256sum: WARNING` | download does not match `version.conf` – re-run `lib/update_version.sh` for the intended release, never edit the digest by hand |
| no client in the GUI after install | search for `all` (an empty search lists nothing); if the client is missing there: next row |
| client does not appear in the GUI | from the client: `curl -k https://<server address>:8000/server.pem` must return a certificate; pfSense rules between VLANs; on Windows: `Get-Service Velociraptor` |
| Linux client: `GLIBC_2.38 not found` in `journalctl -u velociraptor_client` | package from an older installation with the glibc build – `./restart.sh`, then on the host `sudo apt install --reinstall ./velociraptor_client_<version>_amd64.deb` |
| client connects but is rejected (logs: certificate / nonce errors) | client from an older installation (other CA) – reinstall with the current installer |
| installers missing / old | `./restart.sh`, build log: `data/cache/client_installers.log` |
| forgot the admin password | `grep ADMIN_PASSWORD .env` – `restart.sh` resets the GUI password to this value |
| `initial_setup.sh` aborts: already installed | use `./restart.sh`, or `./hard_reset.sh` to start over |
