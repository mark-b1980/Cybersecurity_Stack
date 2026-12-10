# Endpoint security baseline

Scripts that apply and check the minimum endpoint settings of the IT security policy, and report every host that does not meet them to the SIEM. Normally they are installed by the enrollment bundle ([CLIENT_ENROLLMENT_HANDBOOK.md](../../CLIENT_ENROLLMENT_HANDBOOK.md)); this README describes them in detail and for standalone use.

## Contents

- [1. What the baseline covers](#1-what-the-baseline-covers)
- [2. Scripts](#2-scripts)
  - [2.1 Windows: soc-baseline-windows.ps1](#21-windows-soc-baseline-windowsps1)
  - [2.2 Linux: soc-baseline-linux.sh](#22-linux-soc-baseline-linuxsh)
  - [2.3 macOS: soc-baseline-macos.sh](#23-macos-soc-baseline-macossh)
  - [2.4 Windows: AppLocker](#24-windows-applocker)
  - [2.5 Read-only check scripts: check_baseline_*](#25-read-only-check-scripts-check_baseline_)
- [3. Group policies for Active Directory: New-SocBaselineGpo.ps1](#3-group-policies-for-active-directory-new-socbaselinegpops1)
- [4. LAPS exception for sites without AD](#4-laps-exception-for-sites-without-ad)
- [5. Alerts in the SIEM](#5-alerts-in-the-siem)

## 1. What the baseline covers

| Requirement | Windows | Linux | macOS |
|---|---|---|---|
| Screen lock after 15 minutes | `InactivityTimeoutSecs = 900` | GNOME, Cinnamon, MATE (dconf), XFCE (xfconf), KDE – locked against user changes; shell `TMOUT=900` | screen saver 15 min (all users), display sleep ≤ 15 min; "password after lock" checked only (needs the user's password – set by hand / MDM) |
| Passwords: ≥ 12 characters, no forced change, lockout after 10 failures / 15 min | local security policy (no AD) or the domain GPO (AD) – checked either way | `pam_pwquality` (`minlen 12`), `PASS_MAX_DAYS 99999`; lockout (`pam_faillock`) is reported, not changed | `pwpolicy` global: `minChars=12`, `maxFailedLoginAttempts=10` |
| Disk encryption | BitLocker (TPM, XTS-AES 256) – enabled only **after** the recovery key is stored: AD (domain) or encrypted in GLPI (no AD). **Laptops / tablets: start-up PIN required** (TPM + PIN, 6–20 digits, `BITLOCKER_PIN`, see below) | LUKS – checked only (can't be added to an installed system) | FileVault – deferred enablement (password prompt at the next login), the recovery key goes encrypted to GLPI; not switched on without escrow config |
| USB storage | logged (event 6416, audit Plug and Play) – not blocked | logged (udev rule → syslog tag `soc-usb`) – not blocked | logged (launchd watches `/Volumes`, tag `soc-usb`) – not blocked |
| Firewall / malware protection | Defender + ASR (hardening) | – | application firewall on; Gatekeeper checked |
| Application whitelisting | AppLocker, enforced by default (section 2.4) | – | Gatekeeper (above) |
| Automatic updates | Windows Update (GPO / default); **reported:** newest installed update older than 30 days (`UPDATE_MAX_DAYS`), a restart required by updates pending longer than 7 days (`REBOOT_MAX_DAYS`) – see below | – | automatic check, download, security updates |
| Admin logon auditing | audit policy Logon / Special Logon (4672), user / group management | – | – |
| Local admin password | Windows LAPS (AD) or documented exception (section 4) | – | – |

The scripts are idempotent, install themselves with a daily re-check and write a status file. They **alert only when the state changes** (compliant ↔ not compliant), so drift is noticed without daily noise; every run also writes a status event (no alert) from which the daily hunt `scripts/hunt-endpoint-compliance.py` builds the list of all non-compliant computers ([ELK README 7.9](../../elk/README.md#79-hunt-non-compliant-endpoints)).

## 2. Scripts

### 2.1 Windows: soc-baseline-windows.ps1

PowerShell as administrator (or SYSTEM via GPO / scheduled task):

```powershell
powershell -ExecutionPolicy Bypass -File soc-baseline-windows.ps1                 # apply + check
powershell -ExecutionPolicy Bypass -File soc-baseline-windows.ps1 -CheckOnly      # check only
powershell -ExecutionPolicy Bypass -File soc-baseline-windows.ps1 -LapsException "2026-12-06 J. Doe: no AD, unique admin password per PC in the password manager"
```

| Parameter | Meaning |
|---|---|
| `-CheckOnly` | change nothing, only check and report |
| `-ConfigFile <path>` | `soc-baseline.json` (written by `glpi/lib/agent_installers.sh`): GLPI key escrow URL, login, CA, public key, `LapsException`. Without it, BitLocker on a PC without AD is not enabled (no place for the recovery key) |
| `-LapsException <text>` | documented LAPS exception (section 4) |
| `-NoScheduledTask` | don't register the task |
| `-AppLockerMode Enforce\|Audit\|Off` | AppLocker mode of this PC (normally per site from `enroll.conf`, section 2.4) – stored in the config |
| `-ExportAppLockerPolicy <file>` | only write the AppLocker policy this PC would get (review, import by hand) – changes nothing |
| `-SetBitLockerPin` | interactive admin console only: on a laptop / tablet without a start-up PIN, ask for it (twice) and add it (TPM + PIN replaces TPM only); Enter = later. The interactive enrollment passes it. Change later: `manage-bde -changepin C:` |
| `-Skip encryption,applocker` / `-Skip none` | `encryption`: don't switch on / check BitLocker on this PC; `applocker`: remove the SOC AppLocker policy from this PC and don't check it. Temporary – stored in the config, reported as `[skipped: …]`; `none` removes it. The enrollment sets it from its own `-Skip` list ([enrollment handbook 9](../../CLIENT_ENROLLMENT_HANDBOOK.md#9-skipping-components-or-disk-encryption-on-one-host)). The compliance hunt still reports the PC until it is in `COMPLIANCE_ENCRYPTION_EXCLUDED` (ELK) |

**BitLocker start-up PIN on laptops / tablets** (`BITLOCKER_PIN=laptops` in `enrollment/site/enroll.conf`, default; `off` = TPM only everywhere): a PC counts as mobile if **any** of these says so – SMBIOS chassis type (8–11, 14, 30–32: portable, laptop, notebook, handheld, sub-notebook, tablet, convertible, detachable), the firmware power profile (`PCSystemType` 2 = mobile, `PCSystemTypeEx` 8 = slate) or an internal battery (`ACPI\PNP0C0A`; a USB UPS is a HID battery and doesn't count); VMs never. On a mobile PC the baseline sets the BitLocker policy (`HKLM\SOFTWARE\Policies\Microsoft\FVE`: advanced startup, TPM only and TPM + PIN allowed, minimum 6 digits, pre-boot input on tablets – stricter values, e.g. from a GPO, are kept) and reports a missing PIN as **BitLocker PIN** FAIL (alert "SOC - Endpoint baseline not met"). The PIN can't be set silently: the admin types it when running the enrollment interactively (or `soc-baseline-windows.ps1 -SetBitLockerPin`), then hands it to the user. Desktops stay TPM only. `-Skip encryption` also skips the PIN.

**Windows updates and pending restart** (checks `Windows updates` / `Pending restart`, alert "SOC - Endpoint baseline not met"): the baseline installs nothing – it reports PCs that stopped updating (service disabled, metered connection, full disk, broken WSUS / GPO) or are never restarted. *Newest update* = the newest install date of `Get-HotFix` (cumulative / security updates; Defender definitions don't count) or the last feature update / installation (`Win32_OperatingSystem.InstallDate`, a feature update resets the hotfix list), FAIL when older than `UPDATE_MAX_DAYS` (30). *Pending restart* = `…\WindowsUpdate\Auto Update\RebootRequired` or `…\Component Based Servicing\RebootPending`; the first time the baseline sees it is stored (`HKLM\SOFTWARE\SOC\Baseline` `RebootPendingSince`), FAIL when older than `REBOOT_MAX_DAYS` (7). Both limits per site in `enrollment/site/enroll.conf` (→ `soc-baseline.json` `UpdateMaxDays` / `RebootMaxDays`).

Installs to `C:\ProgramData\SOC\Baseline\` with the scheduled task **SOC Baseline** (at startup + daily 12:00). Result: `C:\ProgramData\SOC\Baseline\status.json`; Application event log source `SOC-Baseline`, event 1000 (compliant) / 1001 (not compliant, message lists the failed checks) when the state changes, event 1002 (status, every run). BitLocker recovery: with AD in `Active Directory Users and Computers` → computer → `BitLocker Recovery`; without AD `glpi/lib/bitlocker_keys.py show <computer>` on the stack host ([GLPI README 5.4](../../glpi/README.md#54-bitlocker-key-escrow-computers-without-ad)).

### 2.2 Linux: soc-baseline-linux.sh

```bash
sudo bash soc-baseline-linux.sh            # apply + check
sudo bash soc-baseline-linux.sh --check    # check only
sudo bash soc-baseline-linux.sh --skip encryption   # no LUKS check on this host (stored; --skip none removes it)
```

Installs to `/usr/local/sbin/soc-baseline` with `soc-baseline.timer` (daily). Result: `/var/lib/soc-baseline/status.json`; syslog tag `soc-baseline` ("COMPLIANT" / "NOT COMPLIANT: …", on change) and `soc-baseline-status` (every run) – collected by the Elastic Agent. USB storage: `/etc/udev/rules.d/90-soc-usb.rules` → syslog tag `soc-usb`.

**Screen lock per desktop** (15 minutes, locked so the user can't change it; desktops that aren't installed are skipped):

| Desktop | How |
|---|---|
| GNOME, Cinnamon, MATE | dconf system database `local`: `/etc/dconf/db/local.d/00-soc-screenlock` + `locks/soc-screenlock` (each desktop has its own keys; MATE counts minutes), compiled with `dconf update` – needs `dconf-cli`, otherwise reported |
| XFCE | xfconf system defaults in `/etc/xdg/xfce4/xfconf/xfce-perchannel-xml/`: `xfce4-screensaver.xml`, or with light-locker `xfce4-power-manager.xml` (blank after 15 min, light-locker locks at once – dconf `apps/light-locker`). xfconf locks a value only for listed user names (`*` / `@group` have no effect), so the script lists all users with UID ≥ 1000 and the owners of `/home/*`; the daily run adds new users, `--check` reports users not yet listed. A file of the same name from the distribution is not overwritten – reported instead. XFCE without a screen locker: reported (install `xfce4-screensaver`) |
| KDE Plasma | `/etc/xdg/kscreenlockerrc` |

Tested on Debian 13 with the real schemas and xfconf 4.20 (values read and locked per user); not yet on a running desktop session.

### 2.3 macOS: soc-baseline-macos.sh

```bash
sudo bash soc-baseline-macos.sh --config soc-baseline.json   # apply + check (config: FileVault key escrow)
sudo bash soc-baseline-macos.sh --check                      # check only
sudo bash soc-baseline-macos.sh --skip encryption            # don't switch on / check FileVault (stored; --skip none removes it)
```

`soc-baseline.json` (macOS variant, in the enrollment bundle `macos/`) holds the escrow URL, inventory login, stack CA and public key; it is kept in `/var/db/soc-baseline/` for the daily runs. Without it FileVault is **not** switched on – there would be no place for the recovery key (same rule as BitLocker without AD).

**FileVault flow:** FileVault off → `fdesetup enable -defer` for the logged-in user → at the next logout / login macOS asks for the password and switches FileVault on → the next run (at the latest the daily one) encrypts the recovery key with the stack's public key, posts it to GLPI ([GLPI README 5.4](../../glpi/README.md#54-bitlocker-key-escrow-computers-without-ad)) and deletes the key file. Until the key is stored the check stays FAIL. FileVault switched on before the baseline: OK, but the key is not in GLPI – keep it in the password manager.

Installs to `/usr/local/sbin/soc-baseline` with the launchd jobs `com.soc.baseline` (at boot + daily 12:15) and `com.soc.usb` (USB volumes). Result: `/var/db/soc-baseline/status.json`; **status lines** in syslog format in `/var/log/soc-status.log` (tags `soc-baseline` on a change of state, `soc-baseline-status` every run, `soc-usb`) – the macOS Endpoints policy of the Elastic Agent reads that file (`elk/lib/kibana_setup.sh`; `logger` alone only reaches the macOS unified log). Written for the bash 3.2 of macOS (13 Ventura or newer). **Not tested on Mac hardware yet** – tested with stand-ins for the macOS tools; the key escrow was tested against the stack.

### 2.4 Windows: AppLocker

Part of `soc-baseline-windows.ps1` (check `AppLocker`), so it is applied by the enrollment, re-checked daily and at startup, and also by the GPO startup script. The policy is built by the script – no extra file. It is the **local** policy of the PC; AppLocker rules from domain GPOs are merged by Windows and stay.

| Collection | Allowed for everyone | Allowed for administrators |
|---|---|---|
| Programs (`.exe`, `.com`) | Windows folder **without** the 20 folders under it that normal users can write to (`Windows\Temp`, `Tasks`, `System32\spool\drivers\color` …), Program Files (both), **every signed program** (any publisher, any folder), NETLOGON / SYSVOL of the domain, site paths | everything |
| Scripts (`.ps1`, `.bat`, `.cmd`, `.vbs`, `.js`) | the same | everything |
| Installers (`.msi`, `.msp`) | Windows Installer cache, every signed installer, site paths | everything |
| Packaged apps (Store / MSIX) | every signed app | – |
| DLLs | not used (performance, stability; DLL audit floods the SIEM) | |

What this means:

- Normal users can run only installed software (Windows, Program Files), signed programs, and scripts / tools from the site paths. Unsigned `.exe`, `.scr`, `.js`, `.vbs`, `.bat`, `.ps1` from Downloads, e-mail attachments, USB sticks or `%APPDATA%` are **blocked** – the usual phishing payloads.
- **PowerShell** runs in **Constrained Language Mode** for normal users (no .NET / COM / Add-Type – most attack tooling fails). Administrators in an elevated window ("Run as administrator") keep full PowerShell.
- **Administrators** run everything, but only **elevated**: with UAC a non-elevated admin is a normal user. The enrollment one-liner runs elevated, scheduled tasks as SYSTEM (member of Administrators) – both work.
- Signed tools still run, also remote-control tools like AnyDesk – those are left to the SIEM (prebuilt Elastic rules for remote-access tools).
- **Servers:** services under their own accounts (not SYSTEM) that run programs outside Program Files are blocked – add those folders as site paths.

**Modes and exceptions:**

| Where | Setting |
|---|---|
| Site | `enrollment/site/enroll.conf` → `APPLOCKER_MODE=Enforce` (default) \| `Audit` (nothing blocked, "would have been blocked" events) \| `Off` (SOC policy removed) |
| Site paths | `enrollment/site/applocker-allow.conf` – one path per line, `#` comments: `\\fileserver\scripts\*`, `D:\Tools\*`, `%OSDRIVE%\ERP\Client\*`. Allowed for programs, scripts and installers. **Only paths normal users can't write to** – anything a user copies there runs. `build_bundle.sh` refuses whole drives and variables AppLocker doesn't resolve (`%USERPROFILE%`, `%APPDATA%` …, `%REMOVABLE%` = USB) and warns on `Users`, `Temp`, `AppData`, `ProgramData` |
| One PC | `enroll.ps1 -Skip applocker` (stored; `-Skip none` undoes it) – removes the SOC policy, reported as `[skipped: applocker]` |
| AD without enrollment (GPO startup script = baseline only) | `Enforce`, no site paths – use the enrollment for site paths |

Apply: `enrollment/build_bundle.sh` (or `update_stack.sh`); PCs take it at their next enrollment run (daily, at startup) – right away with `C:\ProgramData\SOC\Enrollment\enroll.ps1` as administrator.

**Check (every run):** the effective policy (`Get-AppLockerPolicy -Effective`) contains every SOC rule in the expected mode, and the **Application Identity** service (`AppIDSvc`, without it AppLocker does nothing) runs with start type automatic. Drift (a rule deleted, service stopped) is repaired and reported; a domain GPO that sets another mode is reported (`Exe mode AuditOnly instead of Enabled (domain GPO?)`). Windows Home has no AppLocker → reported.

**In the SIEM:** every block → alert `SOC - AppLocker blocked a program or script` (events 8004, 8007, 8022, 8025) – a breakage at the client shows up there before the phone rings. Audit mode: Discover, data view `Windows endpoints`, `event.code:(8003 or 8006 or 8021 or 8024)` – group by `file.path` / host, then add site paths.

**Test on a new site (one PC, as a normal user):**

1. `Get-AppLockerPolicy -Effective -Xml` shows the SOC rules; `Get-Service AppIDSvc` → Running.
2. Copy an unsigned program and a `test.bat` to Downloads and start them → both blocked ("This app has been blocked by your system administrator"), alert in the SIEM.
3. A program from Program Files, Office, the browser, a logon script and a site path → run.
4. `powershell` → `$ExecutionContext.SessionState.LanguageMode` → `ConstrainedLanguage`; as administrator (elevated) → `FullLanguage`.

Review the policy without applying it: `soc-baseline-windows.ps1 -ExportAppLockerPolicy C:\Temp\applocker.xml` (also importable by hand in `secpol.msc` → Application Control Policies → AppLocker → Import Policy).

**Status:** the policy builder and the apply / check / remove logic were tested with PowerShell 7 against stand-ins for the AppLocker cmdlets; **not yet tested on Windows** – do the test above on the first site.

### 2.5 Read-only check scripts: check_baseline_*

`check_baseline_windows.ps1`, `check_baseline_linux.sh` and `check_baseline_macos.sh` check a host and print every setting as `OK` / `WARN` / `FAIL` / `SKIP` / `INFO`. They **change nothing** and write no event or syslog line, so they can run at any time, also on a host that is not (yet) enrolled. Exit code 1 if at least one `FAIL`.

| Part | What is checked |
|---|---|
| Baseline | the same settings and limits as the `soc-baseline-*` script of the OS (screen lock, passwords, audit / USB logging, encryption + key escrow, LAPS, AppLocker; macOS firewall + updates). The Windows screen lock is the inactivity limit (`InactivityTimeoutSecs`): Windows locks the session itself, a screen saver is not needed and not checked |
| Enrollment | stored `-Skip` / `--skip`, scheduled tasks / timers / launchd jobs, errors in the enrollment log, the last baseline result |
| Agents | Elastic Agent (version, install date, Fleet status), **Fleet Server certificate against the CA the agent trusts** (fails after an ELK reinstall – the agent must be uninstalled and enrolled again, [CLIENT_ENROLLMENT_HANDBOOK 8](../../CLIENT_ENROLLMENT_HANDBOOK.md#8-updates-re-enrollment-and-removing-a-host)), Sysmon (Sysmon64 or the Sysmon built into Windows 11, + newest event), Velociraptor, GLPI Agent |
| Network | TCP to the stack: 8220 (Fleet), 9200 (agent data), 8000 (Velociraptor), 8443 (GLPI / enrollment) |

Run as administrator / root. The stack address is read from the installed enrollment script; otherwise pass it:

```
powershell -ExecutionPolicy Bypass -File check_baseline_windows.ps1 [-Stack 192.168.2.15]
sudo bash check_baseline_linux.sh [--stack 192.168.2.15]
sudo bash check_baseline_macos.sh [--stack 192.168.2.15]
```

The scripts are in the enrollment bundle (`https://<stack>:8443/enroll/<windows|linux|macos>/check_baseline_<os>…`, inventory login) – download them with the curl command of `ENROLL-COMMANDS.txt`, only the file name changes. When a limit changes in a `soc-baseline-*` script, change it in the check script of the same OS too.

## 3. Group policies for Active Directory: New-SocBaselineGpo.ps1

On a domain controller or admin PC with RSAT, as Domain Admin (+ Schema Admin for the first LAPS run):

```powershell
.\New-SocBaselineGpo.ps1 -TargetOU "OU=Computers,OU=Company,DC=corp,DC=local" -EnrollScript .\enroll.ps1
```

| GPO | Linked to | Settings |
|---|---|---|
| SOC Baseline - Domain account policy | domain root, link order 1 | passwords ≥ 12 characters, no expiry, history 10, lockout after 10 failures for 15 minutes |
| SOC Baseline - Computers | `-TargetOU` | screen lock 15 min · BitLocker XTS-AES 256, recovery password in AD before encryption · Windows LAPS (AD, 30 days, 20 characters, reset + logoff 8 h after use, encrypted from domain level 2016) · subcategory audit policy wins · wait for the network at startup · startup script |

| Parameter | Meaning |
|---|---|
| `-EnrollScript <enroll.ps1>` | startup script = the full SOC enrollment (all agents, Sysmon, hardening and this baseline) – the site's `glpi/data/bundle/windows/enroll.ps1`. **Recommended** |
| without `-EnrollScript` | startup script = only `soc-baseline-windows.ps1` |
| `-SkipLapsSchema` | skip the LAPS schema extension / permission step (already done) |

Idempotent – re-run after changes. Existing GPOs are updated, links are kept. Check on a client: `gpresult /r /scope computer`.

## 4. LAPS exception for sites without AD

Windows LAPS needs AD (or Entra ID). Without AD every PC reports "LAPS: no AD – document the exception" until the exception is documented:

1. Unique random local admin password per PC, stored in the password manager.
2. Exception in the client documentation: reason, compensating measures (unique passwords, alert on every local admin logon), responsible person, date, yearly review.
3. Short form in `enrollment/site/enroll.conf` → `LAPS_EXCEPTION=…` → `enrollment/build_bundle.sh` (standalone: `-LapsException`).

Details: [enrollment handbook 6](../../CLIENT_ENROLLMENT_HANDBOOK.md#6-local-administrator-passwords-laps-or-documented-exception).

## 5. Alerts in the SIEM

Rules in `elk/detection_rules/custom/pentest-experts-com-baseline.ndjson` ([ELK README 7](../../elk/README.md#7-detection-rules)):

| Rule | Severity | Source |
|---|---|---|
| SOC - Local administrator logon | high | event 4672 of a local account (account domain = computer name), except `LOCAL_ADMIN_EXCLUDED_USERS` (technical accounts) and `LOCAL_ADMIN_ALLOWED_HOSTS` (approved admin workstations) |
| SOC - USB storage device connected | low | event 6416 (disk, phone, CD) / Linux `soc-usb` |
| SOC - AppLocker blocked a program or script | medium | AppLocker events 8004 / 8007 / 8022 / 8025 (section 2.4); rule in `pentest-experts-com.ndjson` |
| SOC - Endpoint baseline not met or enrollment incomplete | low | `SOC-Baseline` 1001, `SOC-Enrollment` 2001, Linux `soc-baseline` / `soc-enroll` |
| SOC - Endpoint not compliant | medium | daily hunt over all inventoried computers: agents, baseline, enrollment, disk encryption ([ELK README 7.9](../../elk/README.md#79-hunt-non-compliant-endpoints)) |

Handling: [ADMIN_HANDBOOK 8.9](../../ADMIN_HANDBOOK.md#89-endpoint-baseline-inventory-and-vpn-alerts).
