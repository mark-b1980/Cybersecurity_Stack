# UrBackup restore procedures (Windows, macOS, Linux)

Step-by-step restore from the UrBackup server on the TrueNAS backup box ([README 9–10](README.md#9-deploying-urbackup)). Each operating system has a **data restore** (single files, folders, a user's data) and – where possible – a **full / image restore** (the whole computer after a disk failure, theft or ransomware):

| | Data restore | Full / image restore |
|---|---|---|
| Windows | UrBackup file backup | UrBackup **image** backup + restore stick |
| macOS | UrBackup file backup | UrBackup has **no image backup for macOS** – Time Machine on the TrueNAS (or reinstall + data restore) |
| Linux | UrBackup file backup | – (reinstall + data restore, [3.2](#32-rebuild-a-linux-box-reinstall--data-restore)) |

Restore tests (backup concept 7: files quarterly, a complete system every six months) follow the same steps – note the time needed.

## Contents

- [0. Before any restore](#0-before-any-restore)
- [1. Windows](#1-windows)
  - [1.1 Data restore](#11-data-restore)
  - [1.2 Image restore (whole PC)](#12-image-restore-whole-pc)
- [2. macOS](#2-macos)
  - [2.1 Data restore](#21-data-restore)
  - [2.2 Full restore (Time Machine)](#22-full-restore-time-machine)
- [3. Linux](#3-linux)
  - [3.1 Data restore](#31-data-restore)
  - [3.2 Rebuild a Linux box (reinstall + data restore)](#32-rebuild-a-linux-box-reinstall--data-restore)
- [4. After every full restore](#4-after-every-full-restore)
- [5. UrBackup server itself lost](#5-urbackup-server-itself-lost)

## 0. Before any restore

1. **Ransomware / compromise?** Don't restore onto an infected computer and don't connect a compromised PC to the backup server. Isolate it first ([emergency plan](../compliance_docs/en/emergency_plan.md), Velociraptor), find out **when** the infection started (SIEM alerts, Sysmon) and pick a backup **from before** that time. Wipe or replace the disk before an image restore.
2. Pick the backup: UrBackup web UI `http://<TrueNAS-IP>:55414` (admin login, README 10.1) → `Backups` → client → list with date / time, file or image. Backups older than the UrBackup retention are only on the ZFS snapshots of the TrueNAS (README 6 – 30 days) or the off-site copy (README 12).
3. Older backup from a ZFS snapshot: TrueNAS `Datasets` → `Backup/backup` → `Snapshots` → snapshot → `Clone to New Dataset` (read-only check), or browse `/mnt/Backup/backup/.zfs/snapshot/<name>/` in the shell. Never roll back the whole dataset – that deletes all newer backups.
4. The user's computer must be online (and the UrBackup client running) for a **restore to the client**; otherwise download the files as ZIP and copy them over.

## 1. Windows

### 1.1 Data restore

**Single files / folders – from the web UI (admin):**

1. `Backups` → client → **file backup** of the wanted date → browse to the folder (`C/Users/<user>/…`).
2. Either
   - **`Restore`** next to the folder / file: the UrBackup client writes it back to its **original place** on the PC (existing files are overwritten). Depending on the server setting, the logged-in user is asked to confirm on the PC. Or
   - **`Download folder as ZIP`** / click the file: download, then copy it to the PC (or a different PC) – safest for a single document or when the original should be kept (rename the restored copy).
3. Check with the user that the file opens.

**Self-service by the user** (if allowed): tray icon of the UrBackup client → `Access/restore backups` – the web UI opens with only this PC's backups; same steps as above.

**A whole user profile / data drive** (e.g. `D:\`): restore the folder from the newest good file backup to the original place, or as ZIP to a new disk. Large restores: run them in the evening; the PC must stay switched on.

### 1.2 Image restore (whole PC)

Use it when the disk failed, Windows doesn't boot, or after ransomware (on a wiped / new disk). The image contains the volumes of the image backup (`C` incl. the EFI / boot partition, or `ALL_NONUSB` – README 10.1). It is usually older than the newest file backup – restore newer files afterwards (step 9).

You need: the **UrBackup restore stick**, a wired LAN connection in the same network as the PC normally uses (the restore stick talks to the UrBackup server like a normal client – ports 35621–35623; across VLANs the same pfSense rules as for the client apply), a target disk at least as large as the original.

1. Make the stick once (any PC): download the restore ISO from <https://www.urbackup.org/download.html> → `Restore` (the version should match the server), write it to a USB stick with Rufus (`DD image` mode) or balenaEtcher. Label the stick and keep it with the emergency documents.
2. Replace / wipe the disk if needed. **The whole target disk is overwritten.**
3. Boot the PC from the stick (boot menu: F12 / F11 / F8 / Esc depending on the vendor). If it doesn't start, switch **Secure Boot** off temporarily in the firmware (switch it on again after the restore).
4. Choose the language and keyboard, `Restore image`.
5. The stick searches the UrBackup server in the network; if it isn't found, enter the TrueNAS IP. Log in with a UrBackup web UI user if asked.
6. Select the **client**, then the **image** (date – before the incident), then the **target disk** – check the size and model so you don't overwrite the stick or another disk.
7. Start; the duration depends on the image size (about 1 h per 100–200 GB over 1 Gbit/s). Write down the time (restore test).
8. Remove the stick, boot Windows. If it doesn't boot on UEFI hardware: firmware boot entry "Windows Boot Manager" first.
9. Restore the files that changed after the image date from the newest **file** backup ([1.1](#11-data-restore)).
10. Follow [4. After every full restore](#4-after-every-full-restore) – BitLocker in particular.

**Different hardware** (the old PC is gone): an image restore to a different model often fails (drivers, boot mode). Prefer a fresh Windows installation on the new PC, the SOC enrollment and a **data restore** of the user's folders.

## 2. macOS

The UrBackup macOS client makes **file backups** only (set up: [README 10.3a](README.md#103a-adding-macos-clients)). A full restore of a Mac uses **Time Machine** to an SMB share on the TrueNAS (same README section) – or, without Time Machine, a reinstall of macOS plus a data restore.

### 2.1 Data restore

**From UrBackup** (web UI, admin) – same as Windows:

1. `Backups` → client → file backup of the wanted date → browse (`Users/<user>/…`).
2. `Restore` (back to the original place on the Mac, client must be online) or `Download folder as ZIP` → copy to the Mac (Finder, AirDrop, USB).
3. Restored files from a ZIP may be quarantined by Gatekeeper ("downloaded from the internet") – that is normal for documents; don't remove the quarantine flag from programs.

**From Time Machine** (if set up): Finder → the folder → menu bar Time Machine icon → `Browse Time Machine Backups` → go back to the date → select → `Restore`. Or open the backup in Finder (the TrueNAS share mounts by itself) and copy single files.

### 2.2 Full restore (Time Machine)

Use it for a new / wiped Mac or after a failed system disk. Needs the Time Machine backup of this Mac on the TrueNAS.

1. **Apple silicon / T2 Macs:** a wiped or new Mac first needs the **Activation Lock** released – the user's Apple ID (or the company Apple Business Manager / MDM). Without it the Mac can't be set up.
2. Start macOS Recovery: Apple silicon – hold the power button until "Loading startup options" → `Options`; Intel – hold `Cmd`+`R` at start.
3. If the disk is new or the system is damaged: `Disk Utility` → erase the internal disk (APFS), then `Reinstall macOS` (needs internet) – or directly:
4. On a freshly installed macOS: the setup assistant offers **Migration Assistant** → `From a Mac, Time Machine backup or startup disk` → connect to the TrueNAS share (`smb://<TrueNAS-IP>/<timemachine share>`, Time Machine user and password) → select the backup and date → transfer users, apps, settings, files.
   (Recovery also offers `Restore from Time Machine`, which restores the whole system in one step.)
5. Log in, check the user data, then [4. After every full restore](#4-after-every-full-restore) (FileVault, enrollment).

**Without Time Machine:** reinstall macOS (Recovery), set up the user, run the SOC enrollment, then restore the user's folders from UrBackup ([2.1](#21-data-restore)); reinstall the apps.

## 3. Linux

UrBackup takes **file backups** only on Linux (image backups are off – README 10.3). The file backup includes `/etc`, `/home`, `/root`, `/opt`, `/srv`, `/var/www`, `/usr/local` and the package lists / database dumps written by the `prefilebackup` script.

### 3.1 Data restore

**From the web UI (admin):** `Backups` → client → file backup → browse (`home/<user>/…`, `etc/…`) → `Restore` (back to the original path, client must be online – existing files are overwritten) or `Download folder as ZIP` and copy it with `scp`.

**On the client** (root): `urbackupclientctl browse` lists the backups and their content; `urbackupclientctl restore-start` restores a backup or a path (`urbackupclientctl restore-start --help` shows the options).

**Database:** restore the dump file (`/root/mysql-dump.sql`, `/root/postgres-dump.sql`) to a temporary path and import it: `mysql < mysql-dump.sql`, `sudo -u postgres psql -f postgres-dump.sql`. Stop the application first.

Configuration files (`/etc/...`): restore to a temporary folder (ZIP) and compare (`diff -r`) before copying over – don't overwrite a working configuration blindly.

### 3.2 Rebuild a Linux box (reinstall + data restore)

1. Reinstall the same distribution and version (installer option "encrypted LVM" for LUKS – IT security policy), same **host name** and IP.
2. Install the UrBackup client with the same client name (README 10.3) – the server then shows the old backups for it. Allow the restore (client online, `urbackupclientctl status`).
3. Packages: restore `/root/packages-manual.list` and reinstall: `xargs -a /root/packages-manual.list sudo apt-get install -y` (Debian / Ubuntu).
4. Restore the data folders (`/home`, `/opt`, `/srv`, `/var/www`, `/usr/local`, Docker volumes) – [3.1](#31-data-restore).
5. `/etc`: restore to `/root/etc-restore/` and copy back only what the box needs (application configs, `/etc/ssh/sshd_config`, cron, users / groups if not managed elsewhere). **Not** blindly: `/etc/fstab` (new disk UUIDs), `/etc/machine-id`, `/etc/crypttab`, network config of a different NIC.
6. Import the database dumps, start the services, check them.
7. [4. After every full restore](#4-after-every-full-restore).

## 4. After every full restore

| Step | Why |
|---|---|
| **SOC enrollment** once (command from `glpi/data/enrollment/ENROLL-COMMANDS.txt`) – Windows / macOS / Linux | installs / repairs Elastic Agent, Sysmon, Velociraptor, GLPI Agent, baseline; a restored old agent may be bound to an old stack CA ([enrollment handbook](../CLIENT_ENROLLMENT_HANDBOOK.md)) |
| **Disk encryption**: Windows – BitLocker is normally **off** after an image restore (UrBackup images the volume as Windows sees it, decrypted) – check `manage-bde -status C:`; the baseline switches it on again and stores the **new** recovery key in GLPI / AD. Laptop: set the start-up PIN again (`-SetBitLockerPin`). macOS – FileVault after a new install: enrollment / baseline; Linux – LUKS from the installer | IT security policy 3.1 |
| Windows in an AD domain: if the image is older than ~30 days, the computer account password no longer matches → "trust relationship failed": log in locally, `Test-ComputerSecureChannel -Repair -Credential <domain admin>` or rejoin the domain | domain logon |
| Updates: Windows Update / `apt upgrade` / Software Update right away | the backup can be weeks old |
| Passwords: after ransomware / compromise change the user's passwords (from a clean device) | stolen credentials |
| Check in Kibana: Fleet agent `Healthy`, data arrives; GLPI shows a new inventory; the next UrBackup run finishes | monitoring and backup work again |
| Note date, system, backup used, duration, problems in the emergency log / restore test record | backup concept 7, emergency log |

## 5. UrBackup server itself lost

The backups live on the TrueNAS pool, not in the UrBackup app:

1. TrueNAS boots but the app is gone / broken: redeploy UrBackup (README 9) with the **same** storage path `/mnt/Backup/backup` (`/backups` in the container) – the server finds the existing backups and clients.
2. TrueNAS hardware lost: new TrueNAS, import the pool from the old disks (`Storage` → `Import Pool`, encryption key from README 2) – or restore from the off-site copy (README 12 / F8) – then step 1.
3. Ransomware on the TrueNAS: don't use it; restore from the off-site / offline copy ([emergency plan](../compliance_docs/en/emergency_plan.md)).
