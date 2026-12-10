# Client enrollment handbook

How a Windows, Linux or macOS host of a client site gets fully enrolled into the SOC stack: trusted certificates, all agents, Sysmon, hardening and the security baseline. One script per operating system does everything and keeps the host up to date afterwards ("bundle + pull"). For the stack itself see [ADMIN_HANDBOOK.md](ADMIN_HANDBOOK.md).

## Contents

- [1. What gets installed](#1-what-gets-installed)
- [2. Preparing the stack (once per site)](#2-preparing-the-stack-once-per-site)
  - [2.1 Site files: CA certificates and settings](#21-site-files-ca-certificates-and-settings)
  - [2.2 Network rules on the pfSense](#22-network-rules-on-the-pfsense)
  - [2.3 Building the bundle and the enrollment commands](#23-building-the-bundle-and-the-enrollment-commands)
- [3. Windows](#3-windows)
  - [3.1 Sites with Active Directory: group policy](#31-sites-with-active-directory-group-policy)
  - [3.2 Sites without Active Directory: one command per PC](#32-sites-without-active-directory-one-command-per-pc)
  - [3.3 What the script does on the PC](#33-what-the-script-does-on-the-pc)
- [4. Linux](#4-linux)
- [5. macOS](#5-macos)
- [6. Local administrator passwords: LAPS or documented exception](#6-local-administrator-passwords-laps-or-documented-exception)
- [7. Checking and troubleshooting](#7-checking-and-troubleshooting)
- [8. Updates, re-enrollment and removing a host](#8-updates-re-enrollment-and-removing-a-host)
- [9. Skipping components or disk encryption on one host](#9-skipping-components-or-disk-encryption-on-one-host)

## 1. What gets installed

| Component | Windows | Linux | macOS | Purpose |
|---|---|---|---|---|
| Site CA certificates (pfSense CA …) | ✓ | ✓ | ✓ | the host trusts the client's own certificates (pfSense GUI / VPN, internal services) |
| Elastic Agent (Fleet policy per OS) | ✓ | ✓ | ✓ | logs to the SIEM ([ELK README 6](elk/README.md#6-endpoint-enrollment-elastic-agent)) |
| Velociraptor client | ✓ | ✓ (deb / rpm) | – (not yet) | forensics / incident response ([Velociraptor README](velociraptor/README.md)) |
| GLPI Agent | ✓ | ✓ | ✓ | inventory, vulnerable software, support end ([GLPI README](glpi/README.md)) |
| Sysmon (+ repo config) | ✓ | ✓ (Sysmon for Linux) | – | detailed process / network events for the detection rules |
| Hardening | ✓ ASR rules + `additional_hardening.ps1` | – | – | [endpoint_security](endpoint_security/README.md) |
| Baseline | ✓ `soc-baseline-windows.ps1` | ✓ `soc-baseline-linux.sh` | ✓ `soc-baseline-macos.sh` | screen lock 15 min, password rules, disk encryption (+ BitLocker / FileVault key backup), USB storage logging, admin logon auditing, LAPS check, **AppLocker** (Windows, enforced by default); macOS also firewall and automatic updates ([baseline README](endpoint_security/baseline/README.md)) |

After the first run the host checks the stack **daily and at every start** (Windows task `SOC Enrollment`, Linux timer `soc-enroll.timer`, macOS launchd `com.soc.enroll`): it downloads the newest script, installs what is missing (e.g. an uninstalled agent) and updates what changed (new Velociraptor / GLPI Agent version, new Sysmon config, new hardening). The Elastic Agent is updated from Kibana Fleet (`Fleet` → `Agents` → `Upgrade`).

**BitLocker start-up PIN** (Windows laptops / tablets, `BITLOCKER_PIN=laptops` by default): when you run the enrollment command in an admin console on a laptop, the baseline asks for a PIN (6–20 digits, twice) – agree it with the user beforehand, or let the user type it. Enter skips it; the host then reports "BitLocker PIN" as not met until a PIN is set. Desktops are not asked ([baseline README](endpoint_security/baseline/README.md)).

**AppLocker** (Windows, part of the baseline) is **enforced from the first run**: normal users run only Windows, Program Files, signed programs / scripts / installers, NETLOGON / SYSVOL and the site paths. Before enrolling a site, ask the client where their own scripts and tools live (file share, `D:\Tools` …) and put those paths into `enrollment/site/applocker-allow.conf`; unsure → `APPLOCKER_MODE=Audit` for a week first ([baseline README 2.4](endpoint_security/baseline/README.md#24-windows-applocker)).

Not automated (manual, per site): fapolicyd on Linux, Windows Update / WSUS settings.

## 2. Preparing the stack (once per site)

Prerequisites: ELK, Velociraptor and GLPI are installed ([ADMIN_HANDBOOK 3](ADMIN_HANDBOOK.md#3-deploying-a-new-site)). The bundle is served by the GLPI proxy, so **GLPI is required** for the enrollment.

### 2.1 Site files: CA certificates and settings

Site files live in `enrollment/site/` (git-ignored – updates never touch them):

1. **pfSense CA** (and any other internal CA the hosts must trust): pfSense → `System` → `Certificates` → `Authorities` → the CA → export icon **Export CA** (the certificate, never the key) → save as `enrollment/site/ca/pfsense-ca.crt` on the stack host. Every `*.crt` in that folder is installed on all hosts.
2. **Settings:** `cp enrollment/enroll.conf.sample enrollment/site/enroll.conf` and adjust:

| Setting | Default | Meaning |
|---|---|---|
| `COMPONENTS` | `elastic velociraptor glpi sysmon hardening baseline` | remove one to skip it at this site |
| `ASR_MODE` | `Audit` | Defender ASR rules: start with `Audit`, check events 1122 for 2–4 weeks, then `Enforce` |
| `SYSMON_LINUX` | `yes` | Sysmon for Linux (needs the Microsoft package repository) |
| `LAPS_EXCEPTION` | empty | **only sites without AD**: the documented exception (section 6) |

### 2.2 Network rules on the pfSense

From all client networks to the stack host (`setup_on_debian_13.sh` opens them in ufw):

| Port | Used by |
|---|---|
| TCP 8443 | enrollment bundle, GLPI inventory, BitLocker key escrow |
| TCP 8220, 9200 | Elastic Agent (Fleet Server, Elasticsearch) |
| TCP 8000 | Velociraptor client |

Plus outbound HTTPS for the hosts: `artifacts.elastic.co` (Elastic Agent download), `packages.microsoft.com` (Sysmon for Linux).

### 2.3 Building the bundle and the enrollment commands

The bundle is rebuilt automatically by `glpi/restart.sh`, `elk/restart.sh`, `velociraptor/restart.sh` and `update_stack.sh`. After changing a site file:

```bash
cd ~/Cybersecurity_Stack
enrollment/build_bundle.sh
```

It collects the installers of all components, fills in the stack address, the inventory login and the GLPI CA and publishes them at `https://<GLPI address>:8443/enroll/windows/`, `/linux/`, `/macos/` (login: GLPI inventory user). The ready-to-paste commands for this site are written to **`glpi/data/enrollment/ENROLL-COMMANDS.txt`** – they contain the inventory login, so keep them in the password manager, not in e-mails or tickets.

The commands use `curl --pinnedpubkey`: the very first download already checks that it talks to this stack (the stack uses its own CA, which the host does not know yet). The pin stays valid until GLPI's server key changes (only after `glpi/hard_reset.sh`). After that, all further downloads check the GLPI CA.

## 3. Windows

Supported: Windows 10 / 11 Pro, Enterprise, Education; Windows Server 2016+. Windows **Home** has no BitLocker and can't join a domain – the baseline reports it as not compliant (replace or upgrade to Pro).

### 3.1 Sites with Active Directory: group policy

On a domain controller (or admin PC with RSAT) as Domain Admin + Schema Admin:

1. Copy `glpi/data/bundle/windows/enroll.ps1` and the folder `endpoint_security/baseline/` from the stack host to the DC (`scp`).
2. Create the group policies:
   ```powershell
   .\New-SocBaselineGpo.ps1 -TargetOU "OU=Computers,OU=Company,DC=corp,DC=local" -EnrollScript .\enroll.ps1
   ```
   - **SOC Baseline - Domain account policy** (domain root, link order 1): passwords ≥ 12 characters, no forced change, lockout after 10 failures for 15 min.
   - **SOC Baseline - Computers** (target OU): screen lock 15 min, BitLocker XTS-AES 256 with the recovery key stored in AD before encryption, **Windows LAPS** (local admin password in AD, 30 days, reset after use), startup script = the enrollment script.
   - Windows LAPS: extends the AD schema and gives the computers in the OU the right to write their password (once per domain; `-SkipLapsSchema` if done).
3. Restart the computers (or `gpupdate /force` + restart). At startup each computer runs the enrollment, then the scheduled task keeps it up to date.
4. Re-run the script after a stack update that changed `enroll.ps1`? Not needed – the computers download the newest version themselves. Only after `glpi/hard_reset.sh` (new login / CA): copy the new `enroll.ps1` and run `New-SocBaselineGpo.ps1` again.

Notes: SYSVOL is readable by all domain users – `enroll.ps1` contains the GLPI inventory login (it allows sending inventory, escrowing keys and downloading the installers, nothing else). Recovery: BitLocker key in `Active Directory Users and Computers` → computer → tab `BitLocker Recovery`; LAPS password: `Get-LapsADPassword -Identity <computer> -AsPlainText`.

### 3.2 Sites without Active Directory: one command per PC

For small sites (a few PCs, no domain), on each PC once – **PowerShell as administrator** (Start → right-click `Windows PowerShell` / `Terminal` → `Run as administrator`), the Windows line from `ENROLL-COMMANDS.txt`:

```powershell
curl.exe -fsSk --pinnedpubkey "sha256//<pin>" -u "inventory:<password>" -o "$env:TEMP\soc-enroll.ps1" https://<stack>:8443/enroll/windows/enroll.ps1; if ($?) { powershell -ExecutionPolicy Bypass -File "$env:TEMP\soc-enroll.ps1" }
```

Works in Windows PowerShell 5.1 and PowerShell 7 (`;` + `if ($?)` instead of `&&`, which 5.1 doesn't know). Options go at the end, e.g. `… -File "$env:TEMP\soc-enroll.ps1" -Skip encryption }` (section 9).

Alternative (e.g. if `curl.exe` refuses the pin, or no network to the stack yet): copy `glpi/data/bundle/windows/enroll.ps1` to the PC (USB stick, admin share) and run `powershell -ExecutionPolicy Bypass -File enroll.ps1` as administrator. Delete the copy afterwards.

Takes 2–5 minutes. From then on the PC behaves like a domain PC: the scheduled task `SOC Enrollment` (SYSTEM, at startup + daily) keeps it complete and current. Differences without AD:

- **BitLocker recovery key → GLPI** (encrypted, only the stack host can read it): [GLPI README 5.4](glpi/README.md#54-bitlocker-key-escrow-computers-without-ad).
- **Password rules** are set in the local security policy of each PC.
- **No LAPS** – documented exception, section 6.

### 3.3 What the script does on the PC

In this order, each step only if needed (log: `C:\ProgramData\SOC\Enrollment\enroll.log`):

1. Installs itself to `C:\ProgramData\SOC\Enrollment\` (SYSTEM + Administrators only) and runs the newest version from the stack.
2. Site CA certificates → `Local Computer` → `Trusted Root Certification Authorities`.
3. Elastic Agent (`elastic-enroll.ps1` from `elk/lib/agent_enrollment.sh`) – only if not installed.
4. Velociraptor MSI, GLPI Agent MSI – installed, or updated when the stack has a new version.
5. Sysmon64 (signature must be Microsoft's) with the repo config; config updates are applied.
6. Hardening: ASR rules in `ASR_MODE`, `additional_hardening.ps1` (every run).
7. Baseline `soc-baseline-windows.ps1` (own task `SOC Baseline`, own report).
8. Scheduled task `SOC Enrollment`; event 2000 (complete) / 2001 (failed component) in the Application log when the state changes, and status event 2002 on every run (read by the endpoint compliance hunt).

## 4. Linux

Debian / Ubuntu, RHEL / Rocky / Alma, SUSE (x86_64). As root, the Linux line from `ENROLL-COMMANDS.txt`:

```bash
curl -fsSk --pinnedpubkey "sha256//<pin>" -u "inventory:<password>" -o /tmp/soc-enroll.sh https://<stack>:8443/enroll/linux/enroll.sh && sudo bash /tmp/soc-enroll.sh
```

Installs: site CAs (`update-ca-certificates` / `update-ca-trust`), Elastic Agent, Velociraptor (deb / rpm), GLPI Agent, Sysmon for Linux (Microsoft repository, repo config), baseline `soc-baseline-linux.sh` (screen lock, `pam_pwquality` ≥ 12 characters, USB logging via udev, LUKS check). A running `auditd` daemon (default on RHEL / Rocky / Alma) is switched off: the Elastic Agent receives the kernel audit events itself (integration Auditd Manager, rules from the stack) – only one program can. Installs itself to `/usr/local/sbin/soc-enroll` with `soc-enroll.timer` (daily). Log: `/var/log/soc-enroll.log`; syslog tag `soc-enroll`.

**Derivatives** (Parrot, Kali, Mint …): the GLPI Agent is installed from its self-contained AppImage when the distribution package fails (missing dependencies), and Sysmon uses the Microsoft repository of the Debian / Ubuntu base release (detected from the C library version). If the log shows `E: Paket … kann nicht gefunden werden` / `Unable to locate package` for common packages (`libpam-pwquality`, Perl modules), the host's package lists are out of date or its sources are broken: `sudo apt update` (check `/etc/apt/sources.list*`) and run `sudo /usr/local/sbin/soc-enroll` again.

Options: `--skip elastic,sysmon` (components for this host only, stored – section 9). **Disk encryption** can't be added to an installed Linux – the baseline reports hosts without LUKS; encrypt at the next reinstall (installer option "encrypted LVM").

Many Linux servers at once: run the command over SSH, e.g. `for h in srv1 srv2; do ssh -t admin@$h '<command>'; done`.

## 5. macOS

As an admin user in Terminal, the macOS line from `ENROLL-COMMANDS.txt` (same as Linux with `/enroll/macos/`). Installs the site CAs (System keychain), the Elastic Agent and the GLPI Agent with the server config, the baseline `soc-baseline-macos.sh` ([baseline README 2.3](endpoint_security/baseline/README.md#23-macos-soc-baseline-macossh)) and the daily launchd job `com.soc.enroll`. **Not tested on Mac hardware yet** (the scripts were tested with stand-ins for the macOS tools, the key escrow against the stack).

What the user notices: **FileVault** is switched on at the next logout / login – macOS asks for the user's password once, then encrypts in the background; the recovery key goes encrypted to GLPI ([GLPI README 5.4](glpi/README.md#54-bitlocker-key-escrow-computers-without-ad)), the user doesn't need to note it. **Password after screen lock** ("immediately") can't be set by a script – if the baseline reports it, set it once in `System Settings` → `Lock Screen`, or with an MDM profile. After the first run, grant the Elastic Agent **Full Disk Access** ([ELK README 6](elk/README.md#6-endpoint-enrollment-elastic-agent)). Still by hand: standard user accounts for daily work. Velociraptor and Sysmon have no macOS installer in the stack.

## 6. Local administrator passwords: LAPS or documented exception

IT security policy 4.2 requires separate admin accounts; every computer has a local administrator account whose password must be unique and known only to IT.

| Site | Solution |
|---|---|
| **with AD** | **Windows LAPS** (section 3.1): unique random password per computer, stored in AD, changed every 30 days and 8 hours after every use |
| **without AD** | LAPS is not possible (it needs AD or Entra ID). **Documented exception** – the baseline finds it: without `LAPS_EXCEPTION` every PC reports "LAPS: no AD – document the exception" (alert "Endpoint baseline not met") |

**Documenting the exception (sites without AD):**

1. Set a unique, random local admin password (≥ 20 characters) on every PC and store it in the password manager, one entry per PC.
2. Record the exception in the client's documentation (asset inventory / IT security policy exceptions): reason ("no Active Directory"), compensating measures (unique passwords in the password manager, alert on every local admin logon), responsible person, date, next review (yearly).
3. Enter the short form in `enrollment/site/enroll.conf`, e.g. `LAPS_EXCEPTION=2026-12-06 J. Doe: no AD, unique admin password per PC in Vaultwarden, reviewed yearly`, then `enrollment/build_bundle.sh`. All PCs report the exception as compliant at their next run.

**Every local admin logon raises an alarm** – at every site, with or without AD: rule "SOC - Local administrator logon" (high, Windows event 4672 with a local account). Expected logons (IT staff installing software) are confirmed and closed; unexpected ones are an incident. Technical accounts that log on automatically (e.g. the GVM scan account) go into `LOCAL_ADMIN_EXCLUDED_USERS` in `elk/detection_rules/custom_vars.conf`.

**Approved local admin use on specific computers** (admin workstations, lab / test PCs): put the computer names into `LOCAL_ADMIN_ALLOWED_HOSTS` in the same file, with reason, approver and date as a comment (documented exception, reviewed yearly), then restart ELK. Local admin logons on these computers no longer alert; all other monitoring stays, and every other computer still alerts.

## 7. Checking and troubleshooting

**Is a host complete?**

| Where | What |
|---|---|
| Kibana → `Fleet` → `Agents` | Elastic Agent `Healthy` |
| Velociraptor GUI → search `all` | client connected |
| GLPI → `Assets` → `Computers` | inventory of today; `Notes` tab: BitLocker key (sites without AD) |
| Kibana → Discover, data view `Windows endpoints` | `winlog.provider_name : "SOC-Enrollment"` (2000 / 2001, status 2002) and `"SOC-Baseline"` (1000 / 1001, status 1002) |
| Kibana → Discover, data view `Endpoint compliance` | all non-compliant computers of the newest run ([ELK README 7.9](elk/README.md#79-hunt-non-compliant-endpoints)) |
| On the host | Windows: `C:\ProgramData\SOC\Enrollment\enroll.log`, `C:\ProgramData\SOC\Baseline\status.json`; Linux: `/var/log/soc-enroll.log`, `/var/lib/soc-baseline/status.json` |

| Symptom | Cause / fix |
|---|---|
| `curl: (90) SSL: public key does not match pinned` | the GLPI server key changed (`glpi/hard_reset.sh`) – use the new `ENROLL-COMMANDS.txt` |
| `401` / "stack not reachable" | wrong login (new inventory password → new commands), port 8443 blocked by the pfSense, wrong stack address |
| `curl.exe` on Windows refuses `--pinnedpubkey` | use the file method (section 3.2) |
| Elastic Agent fails | needs `artifacts.elastic.co` and ports 8220 / 9200; details in `enroll.log`, [ELK README 6](elk/README.md#6-endpoint-enrollment-elastic-agent) |
| Sysmon exit 1242 / 13 (older enrollment) | Windows 11 with Sysmon built in. The enrollment now uses the **Windows feature first**: running → SOC config only (`sysmon.exe -c`); available → enabled + installed with the SOC config (`sysmon.exe -i`, after a restart if Windows asks for one – the startup task finishes it); not available or failed → Sysmon64 from Sysinternals. A host that already runs Sysmon64 keeps it. Sysmon's own error text is in `enroll.log` |
| Sysmon "not signed by Microsoft" | the downloaded Sysmon is damaged – `rm -r glpi/data/cache/sysmon` on the stack, `enrollment/build_bundle.sh` |
| `FAILED baseline - soc-baseline-windows.ps1 exit 2 - line …` / check: "Baseline crashed" | the baseline stopped with an error before it finished (later checks, the `SOC Baseline` task and the status events are missing). The message names the line; the same text is in `C:\ProgramData\SOC\Baseline\last-error.txt`. Reproduce in an admin console: `powershell -ExecutionPolicy Bypass -File C:\ProgramData\SOC\Enrollment\files\soc-baseline-windows.ps1 -ConfigFile C:\ProgramData\SOC\Enrollment\files\soc-baseline.json` |
| Fleet: agent **degraded**, `winlog-default FAILED Permanent: Failed to open Microsoft-Windows-Sysmon/Operational` | (a) the agent started before Sysmon created its event log and doesn't retry, or (b) Sysmon runs but its event log is broken (`wevtutil gl Microsoft-Windows-Sysmon/Operational` fails the same way – seen with the built-in Sysmon on Windows 11 build 26300; `sysmon -m` refuses while running). The enrollment checks the log on every run, reinstalls Sysmon with the SOC config if needed (`sysmon -u force`, `sysmon -accepteula -i <config>`) and restarts the agent. By hand: these two commands as admin, then `Restart-Service 'Elastic Agent'` |
| BitLocker PIN FAIL (laptop / tablet) | no start-up PIN yet – as admin: `C:\ProgramData\SOC\Baseline\soc-baseline-windows.ps1 -SetBitLockerPin` (or run the enrollment command again in an admin console – it asks). Wrongly detected as laptop: `check_baseline_windows.ps1` shows why; site-wide off: `BITLOCKER_PIN=off` |
| Windows updates FAIL | newest installed update older than 30 days – open `Settings` → `Windows Update` (errors, paused, metered connection), service `wuauserv` not disabled, free disk space, WSUS / GPO reachable; after updating, the next baseline run (daily 12:00 or at start) reports OK |
| Pending restart FAIL | a restart needed by updates is pending for more than 7 days – restart the PC (agree with the user); still pending after the restart: `Settings` → `Windows Update` shows what failed |
| BitLocker not enabled | TPM missing / disabled in the UEFI, Windows Home, or no key backup possible (AD unreachable at startup / GLPI not configured) – see `status.json` |
| alert "Endpoint baseline not met or enrollment incomplete" | message names the failed check / component; fix on the host, the next run reports "complete" |

**Full check of one host (read-only):** `check_baseline_windows.ps1` / `check_baseline_linux.sh` / `check_baseline_macos.sh` from the bundle – baseline settings, enrollment state, agents (including the Fleet Server certificate against the agent's CA) and the ports to the stack in one list ([baseline README 2.5](endpoint_security/baseline/README.md#25-read-only-check-scripts-check_baseline_)).

Run by hand on the host: Windows `powershell -ExecutionPolicy Bypass -File C:\ProgramData\SOC\Enrollment\enroll.ps1`, Linux / macOS `sudo /usr/local/sbin/soc-enroll`. Baseline check only: `soc-baseline-windows.ps1 -CheckOnly`, `soc-baseline-linux.sh --check`, `sudo /usr/local/sbin/soc-baseline --check` (Linux / macOS after the first run). macOS status lines: `/var/log/soc-status.log`.

## 8. Updates, re-enrollment and removing a host

- **Stack updates** (`update_stack.sh`) rebuild the bundle; hosts update themselves within a day.
- **After a stack reinstall** (`hard_reset.sh` of ELK, Velociraptor or GLPI: new CA, tokens, login): the scheduled job on the hosts can no longer reach the new stack (new pin / CA / password). Run the new enrollment command on every host once (with AD: new `enroll.ps1` into the GPO, section 3.1). Agents that are bound to the old CA must be removed first: Elastic Agent (`elastic-agent.exe uninstall --force --skip-fleet-audit` – without `--skip-fleet-audit` it retries for minutes to report the uninstall to the new Fleet Server, which it does not trust: `x509: certificate signed by unknown authority`), Velociraptor ([README](velociraptor/README.md)).
- **Removing a host** (sold, scrapped): Windows: delete the tasks `SOC Enrollment` and `SOC Baseline`, uninstall Elastic Agent, Velociraptor, GLPI Agent, `Sysmon64 -u`; Linux: `systemctl disable --now soc-enroll.timer soc-baseline.timer`, remove the packages; then remove it in Fleet, Velociraptor and GLPI (or mark it "decommissioned" in GLPI). Disposal: IT security policy 18.

## 9. Skipping components or disk encryption on one host

For test PCs, a host waiting for a hardware change (no TPM yet) or a pilot: leave components out on **this host only** (for the whole site: `COMPONENTS` in `enroll.conf`, section 2.1). Add the option to the enrollment command:

| OS | Option | Example |
|---|---|---|
| Windows | `-Skip <list>` | `powershell -ExecutionPolicy Bypass -File "%TEMP%\soc-enroll.ps1" -Skip encryption` |
| Linux / macOS | `--skip <list>` | `sudo bash /tmp/soc-enroll.sh --skip encryption,sysmon` |

- Names: `elastic`, `velociraptor`, `glpi`, `sysmon`, `hardening` (Windows), `baseline`, and `encryption` = the baseline runs, but without disk encryption (Windows: BitLocker is not switched on and not checked; Linux: no LUKS check), `applocker` (Windows) = the baseline runs, but the SOC AppLocker policy is **removed** from this host and not checked – e.g. while a blocked program is sorted out (better: add its folder to `applocker-allow.conf`). An unknown name stops the script.
- The list is **stored on the host** (Windows registry `HKLM\SOFTWARE\SOC\Enrollment` value `skip`, Linux `/var/lib/soc-enroll/skip`, macOS `/var/db/soc-enroll/skip`) and used by every later run, also the daily job. A new `-Skip` / `--skip` replaces it; **`-Skip none` / `--skip none` removes it** – the next run installs everything (and switches BitLocker on).
- Nothing is removed: skipping a component that is already installed only stops updating it. Uninstall it by hand if needed (section 8).
- It stays visible: the log, the enrollment status (`… - skipped on this host: encryption`) and the baseline status (`[skipped: encryption] COMPLIANT`). Treat it as temporary: the weekly review lists these hosts (Discover `message:"skipped"`, [ADMIN_HANDBOOK 5](ADMIN_HANDBOOK.md#5-weekly-and-monthly-tasks)).
- **The SIEM still reports it.** The compliance hunt flags every host without disk encryption – also one with `-Skip encryption` (alert "SOC - Endpoint not compliant"). A host option alone must never hide an installation that doesn't follow the baseline. If the exception is really approved, configure it on the stack: computer name in `COMPLIANCE_ENCRYPTION_EXCLUDED` in `elk/detection_rules/custom_vars.conf`, with reason, approver and date as comment ([ADMIN_HANDBOOK 6.4](ADMIN_HANDBOOK.md#64-excluding-ips-hosts-and-other-false-positives)).
