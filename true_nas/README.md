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

### 7. Creating scrub and S.M.A.R.T. tasks

 - Click on `Data Protection`
 - In the box `Scrub Tasks` check the existing task for pool `Backup`, otherwise click on `Add`
   - Pool: Backup
   - Threshold Days: 25
   - Schedule: Monthly, 1st day, 03:00
   - Save
 - In the box `S.M.A.R.T. Tests` click on `Add`
   - All Disks: On
   - Type: SHORT
   - Schedule: Weekly, Sunday, 04:00
   - Save
 - Optional: add a second test with Type: LONG, monthly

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
             image: uroni/urbackup-server:latest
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

### 11. Hardening

 - Click on `Credentials` → `Users`
   - Edit `truenas_admin` and enable `Two-Factor Authentication`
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