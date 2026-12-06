# Endpoint security baseline

Scripts that apply and check the minimum endpoint settings of the IT security policy, and report every host that does not meet them to the SIEM. Normally they are installed by the enrollment bundle ([CLIENT_ENROLLMENT_HANDBOOK.md](../../CLIENT_ENROLLMENT_HANDBOOK.md)); this README describes them in detail and for standalone use.

## Contents

- [1. What the baseline covers](#1-what-the-baseline-covers)
- [2. Scripts](#2-scripts)
  - [2.1 Windows: soc-baseline-windows.ps1](#21-windows-soc-baseline-windowsps1)
  - [2.2 Linux: soc-baseline-linux.sh](#22-linux-soc-baseline-linuxsh)
  - [2.3 macOS](#23-macos)
- [3. Group policies for Active Directory: New-SocBaselineGpo.ps1](#3-group-policies-for-active-directory-new-socbaselinegpops1)
- [4. LAPS exception for sites without AD](#4-laps-exception-for-sites-without-ad)
- [5. Alerts in the SIEM](#5-alerts-in-the-siem)

## 1. What the baseline covers

| Requirement | Windows | Linux |
|---|---|---|
| Screen lock after 15 minutes | `InactivityTimeoutSecs = 900` | GNOME (dconf, locked), KDE, shell `TMOUT=900` |
| Passwords: ≥ 12 characters, no forced change, lockout after 10 failures / 15 min | local security policy (no AD) or the domain GPO (AD) – checked either way | `pam_pwquality` (`minlen 12`), `PASS_MAX_DAYS 99999`; lockout (`pam_faillock`) is reported, not changed |
| Disk encryption | BitLocker (TPM, XTS-AES 256) – enabled only **after** the recovery key is stored: AD (domain) or encrypted in GLPI (no AD) | LUKS – checked only (can't be added to an installed system) |
| USB storage | logged (event 6416, audit Plug and Play) – not blocked | logged (udev rule → syslog tag `soc-usb`) – not blocked |
| Admin logon auditing | audit policy Logon / Special Logon (4672), user / group management | – |
| Local admin password | Windows LAPS (AD) or documented exception (section 4) | – |

Both scripts are idempotent, install themselves with a daily re-check and write a status file. They **alert only when the state changes** (compliant ↔ not compliant), so drift is noticed without daily noise; every run also writes a status event (no alert) from which the daily hunt `scripts/hunt-endpoint-compliance.py` builds the list of all non-compliant computers ([ELK README 7.9](../../elk/README.md#79-hunt-non-compliant-endpoints)).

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
| `-Skip encryption` / `-Skip none` | don't switch on / check BitLocker on this PC (temporary – stored in the config, reported as `[skipped: encryption]`); `none` removes it. The enrollment sets it from its own `-Skip` list ([enrollment handbook 9](../../CLIENT_ENROLLMENT_HANDBOOK.md#9-skipping-components-or-disk-encryption-on-one-host)). The compliance hunt still reports the PC until it is in `COMPLIANCE_ENCRYPTION_EXCLUDED` (ELK) |

Installs to `C:\ProgramData\SOC\Baseline\` with the scheduled task **SOC Baseline** (at startup + daily 12:00). Result: `C:\ProgramData\SOC\Baseline\status.json`; Application event log source `SOC-Baseline`, event 1000 (compliant) / 1001 (not compliant, message lists the failed checks) when the state changes, event 1002 (status, every run). BitLocker recovery: with AD in `Active Directory Users and Computers` → computer → `BitLocker Recovery`; without AD `glpi/lib/bitlocker_keys.py show <computer>` on the stack host ([GLPI README 5.4](../../glpi/README.md#54-bitlocker-key-escrow-computers-without-ad)).

### 2.2 Linux: soc-baseline-linux.sh

```bash
sudo bash soc-baseline-linux.sh            # apply + check
sudo bash soc-baseline-linux.sh --check    # check only
sudo bash soc-baseline-linux.sh --skip encryption   # no LUKS check on this host (stored; --skip none removes it)
```

Installs to `/usr/local/sbin/soc-baseline` with `soc-baseline.timer` (daily). Result: `/var/lib/soc-baseline/status.json`; syslog tag `soc-baseline` ("COMPLIANT" / "NOT COMPLIANT: …", on change) and `soc-baseline-status` (every run) – collected by the Elastic Agent. USB storage: `/etc/udev/rules.d/90-soc-usb.rules` → syslog tag `soc-usb`.

### 2.3 macOS

No script yet – set by hand or with an MDM: FileVault on (recovery key in the password manager), screen lock after ≤ 15 minutes with password, standard user accounts for daily work ([enrollment handbook 5](../../CLIENT_ENROLLMENT_HANDBOOK.md#5-macos)).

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
| SOC - Endpoint baseline not met or enrollment incomplete | low | `SOC-Baseline` 1001, `SOC-Enrollment` 2001, Linux `soc-baseline` / `soc-enroll` |
| SOC - Endpoint not compliant | medium | daily hunt over all inventoried computers: agents, baseline, enrollment, disk encryption ([ELK README 7.9](../../elk/README.md#79-hunt-non-compliant-endpoints)) |

Handling: [ADMIN_HANDBOOK 8.9](../../ADMIN_HANDBOOK.md#89-endpoint-baseline-inventory-and-vpn-alerts).
