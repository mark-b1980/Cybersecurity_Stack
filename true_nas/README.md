# TrueNAS ransomware resiliant backup server

 - Setup requires at least 3 data-disks in a RAID5 (RAIDZ1) confuguration and at least 1 system-drive.
 - Optionally a hotspare-drive in the same size as the data-disks.

## 1. Setup the server

 - Download TrueNAS community edition: https://www.truenas.com/download/
 - Extract ISO file to USB pendrive 
 - Boot TrueNAS server from Pendrive and follow the installation guide
   - Select the system disk for the installation and none of the 3+ data disks
   - Select setup truenas_admin via web interface when asked

## 2. Setup user and truenas_admin 

 - Reboot after installation and select `Linux shell`
   - Type `ip addr` to see the IP of the system
   - Type `exit` to return to the previos dialog
   - Access `http://<IP>/` from a browser and set a password for `truenas_admin`
 - Setup a local admin with a different name then `root`

## 3. Run deploy script

Alternatively you may run the manual cration steps.

 - Login via WebUI (`http://<IP>/`) as `truenas_admin`
 - Click on `System` -> `Shell`
 - Run `lsblk -a` and note down the disk names you want to use - e.g.:
   ```
   truenas_admin@backup-pedd[~]$ lsblk -a
   NAME   MAJ:MIN RM   SIZE RO TYPE MOUNTPOINTS
   loop0    7:0    0     0B  0 loop 
   loop1    7:1    0     0B  0 loop 
   loop2    7:2    0     0B  0 loop 
   loop3    7:3    0     0B  0 loop 
   loop4    7:4    0     0B  0 loop 
   loop5    7:5    0     0B  0 loop 
   loop6    7:6    0     0B  0 loop 
   loop7    7:7    0     0B  0 loop
   sda      8:48   0 223.6G  0 disk 
   ├─sda1   8:49   0     1M  0 part 
   ├─sda2   8:50   0   512M  0 part 
   └─sda3   8:51   0 223.1G  0 part 
   sdb      8:0    0   1.8T  0 disk 
   sdc      8:32   0   1.8T  0 disk 
   sdd      8:16   0   1.8T  0 disk 
   ```  
   The disks `sdb`, `sdc` and `sdd` with each 1.8TB are unused and free to form a pool. `sda` contains the TrueNAS installation and cant be used.
 - Run `nano setup.conf`, copy the conetents of the example file into nano and change as needed.  
   Especially fill in the correct disk-names in this line:  `DATA_DISKS="sdb sdc sdd"`  
   Press `Ctrl`+`X`, then `Y` to confirm saving and `ENTER` to confirm the filename.
 - Run `nano truenas_deploy.sh`, copy the conetents of the rescective file.  
   Press `Ctrl`+`X`, then `Y` to confirm saving and `ENTER` to confirm the filename.
 - Run `sudo bash truenas_deploy.sh setup.conf`
 - Continue with the manual steps from #10 onward.

---

## Manual creation steps

### 1. Creating the pool

 - Login via Web UI as `truenas_admin`
 - Click on `Storage`
 - Click on `Create pool` 
   - General Info:
     - Name: Backup
     - Encryption: On
   - Data:
     - Layout: RAIDZ1
     - Disk-Size: autoselected (size of 1 data-disk)
     - Width: autoselected (number of data-disks or one less then present in case a hotspare is configured)
     - Number of VDEVs: 1
   - Log:
     - Not needed
   - Spare:
     - Here one can configure a hotspare-drive - if you wish select the left-over drive as hotspare
   - Cache:
     - Not needed
   - Metadata:
     - Not needed
   - Dedup:
     - Not needed (will be handled by UrBackup)
   - Create pool

### 2. Saving the encryption key

 - After the pool is created, TrueNAS shows a dialog to download the encryption key
   - Click on `Download Encryption Key`
   - Store the key file outside the server (password manager, USB stick in a safe)
   - Without this key the data is lost if the boot drive fails
 - If the dialog was closed by accident:
   - Click on `Datasets`
   - Select the pool `Backup`
   - In the box `ZFS Encryption` click on `Export Key`

### 3. Basic system settings

 - Click on `Network`
   - Global Configuration: click on `Settings`
     - Hostname: backup-<client>
     - Save
 - Click on `System` → `General Settings`
   - Localization: click on `Settings`
     - Timezone: Europe/Prague
     - Save
   - NTP Servers:
     - Add the local pfSense as NTP server

### 4. Creating the datasets

 - Click on `Datasets`
 - Select the pool `Backup` and click on `Add Dataset`
   - Name: backup
   - Dataset Preset: Generic
   - Compression: LZ4 (inherited)
   - Deduplication: Off
   - Save
 - Repeat for the following datasets:
   - `Backup/backup/pcs` (parent: backup) - UrBackup data
   - `Backup/backup/configs` (parent: backup) - pfSense, switch and AP configs
   - `Backup/apps` (parent: Backup)
   - `Backup/apps/urbackup-db` (parent: apps) - UrBackup database

### 5. Setting permissions for UrBackup

 - Click on `Datasets`
 - Select `Backup/backup/pcs` and click on `Edit` in the box `Permissions`
   - Owner: apps (UID 568) - Apply User
   - Owner Group: apps (GID 568) - Apply Group
   - Apply permissions recursively: On
   - Save
 - Repeat for `Backup/apps/urbackup-db`

### 6. Creating the snapshot task (ransomware protection)

 - Click on `Data Protection`
 - In the box `Periodic Snapshot Tasks` click on `Add`
   - Dataset: Backup/backup
   - Recursive: On
   - Snapshot Lifetime: 60 Days
   - Naming Schema: auto-%Y-%m-%d_%H-%M (default)
   - Schedule: Daily, 01:00
   - Enabled: On
   - Save

### 7. Checking the scrub schedule

Current TrueNAS versions no longer have `Scrub Tasks` or `S.M.A.R.T. Tests` under `Data Protection`.
Scrubs are configured per pool on the storage page, and there is no S.M.A.R.T. test scheduling in the Web UI.

 - Click on `Storage`
 - In the box `ZFS Health` of pool `Backup` check the scrub schedule, change it if needed
   - Threshold Days: 25
   - Schedule: Monthly, 1st day, 03:00
   - Save
 - Disk health: make sure the e-mail alert service from step 11 works, TrueNAS raises disk errors as alerts

### 8. Enabling apps

 - Click on `Apps`
 - Click on `Configuration` → `Choose Pool`
   - Pool: Backup
   - Choose

### 9. Deploying UrBackup

 - Click on `Apps` → `Discover Apps`
 - Click on the menu (`⋮`) → `Install via YAML`
   - Name: urbackup
   - Custom Config:
     ```yaml
         services:
           urbackup:
             # UrBackup server 2.5.38
             image: uroni/urbackup-server@sha256:3abc48685f96d8265c25f31de54ac1cf5e4fe15936f6508efe18701c1c435711
             container_name: urbackup
             restart: unless-stopped
             network_mode: host
             environment:
               - TZ=Europe/Prague
               - PUID=568
               - PGID=568
             volumes:
               - /mnt/Backup/apps/urbackup-db:/var/urbackup
               - /mnt/Backup/backup/pcs:/backups
     ```
   - Save
 - Wait until the app status shows `Running`
 - The image is pinned by its digest (`@sha256:...`) to the tested UrBackup server 2.5.38. This exact image is used on every install, no matter what `latest` points to on Docker Hub. UrBackup publishes no exact version tags for 2.5 (no `2.5.38` tag), so the digest is the only way to pin it
 - Upgrading:
   - Read the UrBackup release notes and test the new version first
   - In the TrueNAS shell run `sudo docker pull uroni/urbackup-server:latest`
   - Get the new digest: `sudo docker image inspect --format '{{index .RepoDigests 0}}' uroni/urbackup-server:latest`
   - Replace the digest in the app YAML, update the version in the comment above it and save the app

### 10. Configuring UrBackup

#### 10.1 Basic server setup

 - Open the UrBackup Web UI: `http://<IP>:55414`
 - Click on `Settings` → `Users`
   - Create an admin user with a strong password
 - Click on `Settings` → `General` → `Server`
   - Backup storage path: /backups
 - Click on `Settings` → `General` → `File Backups`
   - Default directories to backup (Windows default): `C:\Users;D:\`
 - Click on `Settings` → `General` → `Image Backups`
   - Volumes to backup (Windows default): `C` or `ALL_NONUSB`
 - Set the backup intervals and the number of kept backups (retention) under `File Backups` and `Image Backups`
 - Save

#### 10.2 Adding Windows clients

 - Download the Windows client from `https://www.urbackup.org/download.html` → `Client` → `Windows`
 - Install the client on each Windows PC
 - The client shows up under `Status` automatically (same network) or add it via `Add new client`
 - Start the first backups in the Web UI: `Status` → select the client → `Full image backup` and `Full file backup`

#### 10.3 Adding Linux clients

 - Download the Linux client installer on each Linux box:
   - Go to `https://www.urbackup.org/download.html` → `Client` → `Linux`
   - Copy the shown install command (download + run of `UrBackup Client Linux <version>.sh`)
 - Run the installer as root:
   - `sudo sh ./UrBackup\ Client\ Linux\ <version>.sh`
   - Snapshot mechanism: select `None`
 - Check the client status:
   - `sudo urbackupclientctl status`
 - In the Web UI click on `Settings` and select the Linux client
   - Separate settings for this client: On
   - `File Backups`:
     - Default directories to backup: `/etc|etc/optional;/home|home/optional;/root|root/optional;/opt|opt/optional;/srv|srv/optional;/var/www|www/optional;/usr/local|usr_local/optional`
     - Add application data if present, e.g. `/var/lib/docker/volumes;/var/backups`
     - Excluded files (with wildcards): `/tmp/*;/var/tmp/*;/var/cache/*;*.iso`
   - `Image Backups`:
     - Disable image backups for this client (interval: 0)
   - Save
 - Create the pre-backup script on each Linux box (package lists + database dumps):
   - `sudo nano /usr/local/etc/urbackup/prefilebackup`
   - Content:

         #!/bin/sh
         dpkg --get-selections > /root/packages.list
         apt-mark showmanual > /root/packages-manual.list
         # optional database dumps, e.g.:
         # mysqldump --all-databases > /root/mysql-dump.sql
         # sudo -u postgres pg_dumpall > /root/postgres-dump.sql
         exit 0

   - Make it executable: `sudo chmod +x /usr/local/etc/urbackup/prefilebackup`
 - Start the first backup: `sudo urbackupclientctl start -f`

#### 10.4 Restoring

 - Single files (Windows and Linux):
   - Web UI: `Backups` → client → backup → browse files → download as ZIP or restore to the client
 - Complete Windows PC:
   - Download the UrBackup restore ISO from `https://www.urbackup.org/download.html` → `Restore`
   - Boot the PC from the restore stick, select the server, the client and the image, restore
 - Complete Linux box:
   - Reinstall the Linux distribution
   - Run the install script for this box
   - Restore `/etc`, `/home`, application data and database dumps from UrBackup
 - Test one complete restore per system type at least once a quarter

#### 10.5 Daily backup check (cron job)

`backup-check.sh` sends an alert e-mail if a client has no file backup newer than 26 hours, or if the backup folder is missing or empty.

 - Requirements:
   - E-mail sending works: `System` → `General Settings` → box `Email` → `Settings` (SMTP server, send a test mail)
   - `truenas_admin` has an e-mail address: `Credentials` → `Users` → `truenas_admin` → `Edit` → Email
 - Copy the script to the server (in a dataset, so it survives TrueNAS updates):
   - Click on `System` → `Shell`
   - `sudo mkdir -p /mnt/Backup/apps/scripts`
   - `sudo nano /mnt/Backup/apps/scripts/backup-check.sh`, copy the contents of `backup-check.sh` into nano  
     Press `Ctrl`+`X`, then `Y` to confirm saving and `ENTER` to confirm the filename.
   - Adjust the settings at the top if needed (`MAX_HOURS`, `MAIL_TO`, `EXCLUDE`)
   - Only root may change it: `sudo chown root:root /mnt/Backup/apps/scripts/backup-check.sh && sudo chmod 700 /mnt/Backup/apps/scripts/backup-check.sh`
 - Test it by hand: `sudo bash /mnt/Backup/apps/scripts/backup-check.sh`
   - Prints `OK: ...` if all clients are fine, otherwise the problems (and sends the e-mail)
 - Click on `System` → `Advanced Settings`
 - In the box `Cron Jobs` click on `Add`
   - Description: Daily UrBackup check
   - Command: `bash /mnt/Backup/apps/scripts/backup-check.sh`
   - Run As User: root
   - Schedule: Daily, 08:00 (after the nightly backups)
   - Hide Standard Output: On (the script sends its own alert mail)
   - Hide Standard Error: Off (errors are mailed by cron as a second warning)
   - Enabled: On
   - Save
 - Test the cron job and the alert mail:
   - Temporarily set `MAX_HOURS=-1` in the script (every client then counts as too old)
   - In the box `Cron Jobs` click on the job → `Run Now` and check that the `BACKUP ALERT` e-mail arrives
   - Set `MAX_HOURS` back to `26`

### 11. Hardening

 - Two-factor authentication (MFA) - in newer TrueNAS versions it is turned on globally first, then set up by each user:
   - Make sure the TrueNAS time is correct (NTP from step 3), the codes are time based
   - Click on `System` → `Advanced Settings`
   - In the box `Global Two Factor Authentication` click on `Configure`
     - Enable Two-Factor Authentication Globally: On
     - Tolerance Window: 1 (recommended - also accepts the code of the previous and next 30-second interval, so a slightly wrong clock or a slow login does not lock you out; higher values make codes easier to guess)
     - Enable Two-Factor Auth for SSH: On, if SSH is enabled
     - Save
   - Stay logged in and set up the secret right away:
     - Click on the user icon (top right) → `Two-Factor Authentication`
     - Click on `Configure 2FA Secret`
     - Scan the QR code with an authenticator app (e.g. Aegis, Microsoft Authenticator, password manager with TOTP)
     - Store the secret/QR code in the password manager as a backup - TrueNAS has no recovery codes
     - Enter a code to check that it works
   - Repeat the secret setup for every admin user (log in as that user)
   - Log out and log in again with password + code to test before closing the browser
 - Click on `System` → `Alert Settings`
   - Add an e-mail alert service and send a test mail
 - In pfSense:
   - Allow only the UrBackup ports between server and clients
   - Allow the TrueNAS Web UI only from the admin PC

### 12. Offsite copy

 - Click on `Data Protection`
 - In the box `Cloud Sync Tasks` click on `Add`
   - Provider: e.g. Backblaze B2 (bucket with Object Lock) or Hetzner Storage Box
   - Direction: Push
   - Source: Backup/backup/configs (plus other important data)
   - Schedule: Daily
   - Save
 - Alternative: weekly copy to an external USB drive that is stored offline

### 13. Exporting the configuration

 - Click on `System` → `General Settings`
 - Click on `Manage Configuration` → `Download File`
   - Export Password Secret Seed: On
   - Save
 - Store the file outside the server together with the encryption key
 - Repeat after every bigger change

### 14. Testing the restore

 - Restore a single file from UrBackup
 - Restore one PC image to a spare drive using the UrBackup restore ISO
 - Repeat the restore test quarterly

---

## Fileserver pool (optional)

A second pool with SMB shares for the office. Daily snapshots with 30 days retention protect against ransomware: snapshots are read-only and cannot be changed or deleted over SMB, so encrypted files can be restored from the last clean snapshot.

 - Requires at least 3 additional data-disks (RAIDZ1), separate from the `Backup` pool
 - Ransomware has to be noticed within 30 days, older clean versions are gone after that
 - F1 and F9 are done once, F2 explains how to split the data, F3 - F7 and F8.3 are repeated for every share (F8.1 / F8.2 only once)

### F1. Creating the pool (once)

 - Click on `Storage`
 - Click on `Create pool`
   - General Info:
     - Name: Fileserver
     - Encryption: On
   - Data:
     - Layout: RAIDZ1
     - Select only the new fileserver disks
     - Number of VDEVs: 1
   - Spare:
     - Optional hotspare-drive
   - Log, Cache, Metadata, Dedup:
     - Not needed
   - Create pool
 - Download the encryption key and store it together with the key of the `Backup` pool (see Manual step 2)
 - Check the scrub schedule of pool `Fileserver` in the box `ZFS Health` (see Manual step 7)

### F2. Planning the shares

Create one share per type of data / security group (e.g. `Accounting`, `Sales`, `Management`, `Office`) instead of one big share for everything. Every share gets its own dataset, its own SMB user and its own snapshot task:

 - Ransomware or a leaked password only reaches the shares this PC / person has the credentials for
 - Permissions stay simple: one share = one user = one ACL entry, no nested folder permissions
 - Snapshots and restores work per share - a rollback of `Sales` does not touch `Accounting`
 - Retention can differ per share (e.g. longer for `Accounting`)

All following steps (F3 - F8) use the dummy share `Fileserver`:

| What          | Dummy share `Fileserver`        | For another share, e.g. `Accounting` |
|---------------|---------------------------------|--------------------------------------|
| Dataset       | `Fileserver/Fileserver`         | `Fileserver/Accounting`              |
| Path          | `/mnt/Fileserver/Fileserver`    | `/mnt/Fileserver/Accounting`         |
| SMB user      | `fileserver`                    | `accounting`                         |
| SMB share     | `Fileserver`                    | `Accounting`                         |
| Off-site      | `Offsite/<client>/Fileserver`   | `Offsite/<client>/Accounting`        |

 - Windows can only use one user per server at the same time (error 1219 "Multiple connections ... by the same user"). If one PC needs two shares, connect the second one via a different name of the server, e.g. `\\backup-<client>\Fileserver` and `\\<IP>\Accounting`

### F3. Creating the dataset

 - Click on `Datasets`
 - Select the pool `Fileserver` and click on `Add Dataset`
   - Name: Fileserver
   - Dataset Preset: SMB
   - Compression: LZ4 (inherited)
   - Deduplication: Off
   - Save

### F4. Creating the user

 - Click on `Credentials` → `Users` → `Add`
   - Full Name: Fileserver share
   - Username: fileserver
   - Password: long random password, store it in the password manager
   - Create New Primary Group: On
   - SMB User: On
   - Shell: nologin
   - Home Directory: none
   - Save
 - This user is only used for the SMB share, never for the Web UI or SSH
 - Never use `truenas_admin` or the local admin for SMB access

### F5. Setting permissions

Only the share user gets access - no entries for `owner@`, `group@` or `truenas_admin`. Root and the TrueNAS Web UI (snapshots, replication, permissions) do not need an ACL entry.

 - Click on `Datasets`
 - Select `Fileserver/Fileserver` and click on `Edit` in the box `Permissions`
   - Owner: root - Apply Owner
   - Owner Group: root - Apply Group
   - Remove all existing entries (`owner@`, `group@`, `builtin_administrators`, `truenas_admin`, ...)
   - Add an entry:
     - Who: User
     - User: fileserver
     - Permissions Type: Basic
     - Permissions: Modify (not Full Control, so the user cannot change permissions or take ownership)
     - Flags Type: Basic
     - Flags: Inherit
   - Apply permissions recursively: On
   - Save Access Control List
 - Why no `owner@`: `owner@` means the owner of each file, which is the user that created it - with `owner@` Full Control every user could change the permissions of their own files

### F6. Creating the snapshot task

 - Click on `Data Protection`
 - In the box `Periodic Snapshot Tasks` click on `Add`
   - Dataset: Fileserver/Fileserver
   - Recursive: On
   - Snapshot Lifetime: 30 Days
   - Naming Schema: auto-%Y-%m-%d_%H-%M (default)
   - Schedule: Daily, 00:00
   - Allow Taking Empty Snapshots: On
   - Enabled: On
   - Save

### F7. Creating the SMB share

 - Click on `Shares`
 - In the box `Windows (SMB) Shares` click on `Add`
   - Path: /mnt/Fileserver/Fileserver
   - Name: Fileserver
   - Purpose: Default share parameters
   - Advanced Options:
     - Enable Shadow Copies: On (shows the snapshots as `Previous Versions` in Windows)
     - Access Based Share Enumeration: On
   - Save
 - Enable the SMB service when asked (first share only)
 - Connect on Windows: `\\backup-<client>\Fileserver`
   - User: `backup-<client>\fileserver`
   - Remember my credentials: On

### F8. Off-site replication

Snapshots live on the same disks and in the same building - fire, theft, a failed pool or an attacker with admin access to this TrueNAS destroys them together with the data. Replicate them to a second TrueNAS at another location (other branch, home of the client owner, ...):

 - **Pull, not push:** the off-site TrueNAS logs in to this TrueNAS and fetches the snapshots. This TrueNAS has no login to the off-site system, so an attacker here cannot delete the off-site copies
 - **Stays encrypted:** the data is sent raw with the encryption of pool `Fileserver` - the off-site system never gets the key and cannot read the files
 - Requirements:
   - Second TrueNAS with a pool named `Offsite` and enough space for all shares
   - Site-to-site VPN between both pfSense (WireGuard or IPsec) - SSH is never exposed to the internet
   - Different admin password and its own 2FA on the off-site TrueNAS

#### F8.1 On this TrueNAS (once)

 - Click on `Credentials` → `Users` → `Add`
   - Full Name: Off-site replication
   - Username: replication
   - Disable Password: On (key login only)
   - Shell: bash (SSH needs a shell)
   - Allowed sudo commands with no password: /usr/sbin/zfs
   - SMB User: Off
   - SSH Public Key: paste the public key from F8.2
   - Save
 - Click on `System` → `Services` → `SSH` → `Edit`
   - Allow Password Authentication: Off
   - Save, then enable `SSH` and `Start Automatically`
 - If `Two-Factor Auth for SSH` is On (Manual step 11), check that the key login of `replication` still works with the first replication run
 - In pfSense: allow TCP 22 to this TrueNAS only from the IP of the off-site TrueNAS (VPN), nothing else

#### F8.2 On the off-site TrueNAS (once per client)

 - Click on `Datasets` → select pool `Offsite` → `Add Dataset`
   - Name: `<client>`
   - Save
 - Click on `Credentials` → `Backup Credentials`
   - Box `SSH Keypairs` → `Add`
     - Name: `<client>-pull`
     - Click on `Generate Keypair`, copy the public key into the user `replication` from F8.1
     - Save
   - Box `SSH Connections` → `Add`
     - Name: `<client>`
     - Setup Method: Manual
     - Host: IP of the client TrueNAS (via VPN)
     - Port: 22
     - Username: replication
     - Private Key: `<client>-pull`
     - Click on `Discover Remote Host Key`
     - Save

#### F8.3 On the off-site TrueNAS (for every share)

 - Click on `Data Protection`
 - In the box `Replication Tasks` click on `Add` → `Advanced Replication Creation`
   - Name: `<client>-Fileserver`
   - Direction: Pull
   - Transport: SSH
   - SSH Connection: `<client>`
   - Use Sudo For ZFS Commands: On
   - Source: Fileserver/Fileserver
   - Destination: Offsite/<client>/Fileserver
   - Destination Dataset Read-only Policy: SET
   - Encryption: Off (do not re-encrypt - the data arrives encrypted with the client key)
   - Include Dataset Properties: On
   - Recursive: On
   - Also include Naming Schema: auto-%Y-%m-%d_%H-%M (same as F6)
   - Schedule: Daily, 02:00 (after the snapshot task from F6)
   - Snapshot Retention Policy: Custom, 60 Days (keeps clean versions longer than on the source)
   - Save
 - Click on `Run Now` and wait until the state is `FINISHED`
 - Click on `Datasets` → `Offsite/<client>/Fileserver` must be shown as `Locked` - if it is readable, the data was not sent raw: delete the dataset and check the task
 - Make sure e-mail alerts work on the off-site TrueNAS - a failed replication is only reported there

### F9. Hardening (once)

 - SMB users cannot delete snapshots, only TrueNAS admins can - keep 2FA on `truenas_admin` (see Manual step 11)
 - In pfSense:
   - Allow SMB (TCP 445) to TrueNAS only from the client LAN
   - Allow the TrueNAS Web UI only from the admin PC
 - Click on `System` → `Alert Settings`
   - Make sure e-mail alerts work, a sudden jump in used space can be a sign of encryption

### F10. Restoring

 - Single files or folders (users can do this themselves):
   - Windows Explorer: right-click the file or folder → `Properties` → `Previous Versions` → select a date → `Restore` or `Open`
 - Whole share after a ransomware attack:
   - Disconnect the infected PCs from the network first
   - Click on `Datasets` → select `Fileserver/Fileserver` → box `Data Protection` → `Manage Snapshots`
   - Find the last snapshot before the attack
   - Option 1: Click on `Clone To New Dataset` and check the files first
   - Option 2: Click on `Rollback` - this deletes all changes and newer snapshots after that snapshot
 - Pool `Fileserver` lost (fire, theft, broken disks):
   - Create the pool again (F1), then on the off-site TrueNAS replicate `Offsite/<client>/Fileserver` back (Push to the new pool)
   - Or bring the off-site TrueNAS on site and replicate locally
   - Unlock the restored dataset with the encryption key from F1
 - Test a restore via `Previous Versions` at least once a quarter
