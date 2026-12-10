<#
.SYNOPSIS
  SOC endpoint baseline for Windows 10/11 Pro/Enterprise and Windows Server 2016+ - apply and check.

.DESCRIPTION
  Applies (or with -CheckOnly only checks) the settings the IT security policy requires and
  reports the result to the SIEM (Application event log, source SOC-Baseline):

    Screen lock       lock after 15 minutes of inactivity (InactivityTimeoutSecs = 900)
    Password rules    local accounts: at least 12 characters, no forced change, lockout after
                      10 failed logons for 15 minutes (only without AD - with AD the domain GPO
                      from New-SocBaselineGpo.ps1 sets them; checked either way)
    Audit / USB log   Plug and Play (event 6416 = USB storage connected), logon, special logon
                      (4672 = admin logon), user / group management - nothing is blocked
    BitLocker         system drive encrypted (TPM, XTS-AES 256); the recovery key is stored
                      in AD (domain member) or encrypted in GLPI (soc-baseline.json from
                      glpi/agent_installers.sh) BEFORE encryption starts
    BitLocker PIN     laptops / tablets (chassis type, firmware power profile or internal ACPI
                      battery - a USB UPS doesn't count; never VMs): pre-boot PIN (TPM + PIN,
                      6-20 digits) required. The baseline allows it by policy (FVE: advanced
                      startup, TPM + PIN allowed, min. 6 digits, pre-boot input on tablets) and
                      reports a missing PIN; the PIN itself is typed by an admin / the user:
                      -SetBitLockerPin (the enrollment does that when run interactively).
                      Site: BITLOCKER_PIN = laptops (default) | off (soc-baseline.json BitLockerPin)
    LAPS              domain member: Windows LAPS policy present (GPO); no AD: LAPS is not
                      possible -> a documented exception is required (-LapsException)
    Windows updates   newest installed update (Get-HotFix, or the last feature update / installation)
                      at most 30 days old - nothing is installed by the baseline, Windows Update / WSUS
                      does that. Site: UPDATE_MAX_DAYS (soc-baseline.json UpdateMaxDays)
    Pending restart   a restart required by Windows Update / component servicing is done within
                      7 days (first seen is stored in HKLM\SOFTWARE\SOC\Baseline RebootPendingSince).
                      Site: REBOOT_MAX_DAYS (soc-baseline.json RebootMaxDays)
    AppLocker         whitelist (README 2.4): Windows + Program Files (without the folders users can
                      write to), every signed program / installer / script / app, administrators
                      everything, NETLOGON / SYSVOL of the domain, site paths (enroll.conf
                      APPLOCKER_ALLOW). Exe, Script, Msi, packaged apps; no DLL rules. Mode Enforce
                      (default) | Audit | Off. Application Identity service set to automatic.
                      With script rules enforced, PowerShell runs in Constrained Language Mode for
                      normal users.

  Installs itself to C:\ProgramData\SOC\Baseline and registers the scheduled task
  "SOC Baseline" (at startup + daily) so the state is re-checked and drift is reported.
  Event IDs: 1000 compliant, 1001 NOT compliant (only written when the state changes ->
  SIEM rule "SOC - Endpoint baseline not met").

.PARAMETER CheckOnly
  Change nothing, only check and report.

.PARAMETER LapsException
  Only for computers without AD: who documented the exception, when and how the local admin
  password is handled, e.g. "2026-12-06 J. Doe: no AD, unique admin password in Vaultwarden".
  Stored in the config and reported with every run (endpoint_security/baseline/README.md 4).

.PARAMETER Skip
  'encryption': don't enable or check BitLocker on this computer (temporary, e.g. test PCs or a
  pending hardware change). 'applocker': remove the SOC AppLocker policy from this computer and
  don't check it (e.g. while a blocked program is sorted out). Comma-separated list. Stored in the
  config, so the daily task keeps it; 'none' removes it. Every status shows "[skipped: ...]".
  The enrollment passes its own -Skip list.

.PARAMETER SetBitLockerPin
  Interactive only (admin console): on a laptop / tablet without a pre-boot PIN, ask for the PIN
  (twice, digits) and add it (TPM + PIN replaces TPM only). Empty input = later. Change an existing
  PIN with: manage-bde -changepin C:

.PARAMETER AppLockerMode
  Enforce (default) | Audit | Off for this computer - normally set per site in the enrollment
  (enroll.conf APPLOCKER_MODE, in soc-baseline.json). Stored in the config.

.PARAMETER ExportAppLockerPolicy
  Only write the AppLocker policy this computer would get to the given file (for review or an
  import by hand) and exit. Changes nothing, needs no admin rights.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File soc-baseline-windows.ps1
  powershell -ExecutionPolicy Bypass -File soc-baseline-windows.ps1 -LapsException "2026-12-06 J. Doe: no AD, password in Vaultwarden"
  powershell -ExecutionPolicy Bypass -File soc-baseline-windows.ps1 -CheckOnly
  powershell -ExecutionPolicy Bypass -File soc-baseline-windows.ps1 -Skip encryption
  powershell -ExecutionPolicy Bypass -File soc-baseline-windows.ps1 -SetBitLockerPin
  powershell -ExecutionPolicy Bypass -File soc-baseline-windows.ps1 -ExportAppLockerPolicy C:\Temp\applocker.xml
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [string]$LapsException = '',
    [string]$ConfigFile = '',
    [string[]]$Skip = @(),
    [ValidateSet('', 'Enforce', 'Audit', 'Off')][string]$AppLockerMode = '',
    [string]$ExportAppLockerPolicy = '',
    [switch]$SetBitLockerPin,
    [switch]$NoScheduledTask
)
$ErrorActionPreference = 'Stop'
# a crash must not look like "not compliant" (exit 1): exit 2 + the error in last-error.txt (read by the
# enrollment -> enroll.log, "FAILED baseline" -> SIEM)
$ErrFile = Join-Path $env:ProgramData 'SOC\Baseline\last-error.txt'
trap {
    $msg = "$(Get-Date -Format s) line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message)"
    Write-Host "ERROR $msg" -ForegroundColor Red
    try { New-Item -ItemType Directory -Force -Path (Split-Path $ErrFile) | Out-Null; Set-Content -Path $ErrFile -Value $msg -Encoding UTF8 } catch { }
    exit 2
}
Remove-Item $ErrFile -Force -ErrorAction SilentlyContinue
Set-StrictMode -Version 2

$InstallDir   = Join-Path $env:ProgramData 'SOC\Baseline'
$RegKey       = 'HKLM:\SOFTWARE\SOC\Baseline'
$EventSource  = 'SOC-Baseline'
$LockSeconds  = 900
$MinPwLength  = 12
$LockoutCount = 10
$LockoutMin   = 15

if (-not $ConfigFile) {
    $ConfigFile = Join-Path $PSScriptRoot 'soc-baseline.json'
    if (-not (Test-Path $ConfigFile)) { $ConfigFile = Join-Path $InstallDir 'soc-baseline.json' }
}

# --- configuration (written by glpi/agent_installers.sh; optional with AD) -----------------
$Config = [pscustomobject]@{ EscrowUrl = ''; EscrowUser = ''; EscrowPassword = ''; EscrowCaPem = '';
                             EscrowPublicKeyXml = ''; LapsException = ''; Skip = @();
                             AppLockerMode = ''; AppLockerAllow = @(); BitLockerPin = '';
                             UpdateMaxDays = 0; RebootMaxDays = 0 }
if (Test-Path $ConfigFile) {
    $json = Get-Content -Raw $ConfigFile | ConvertFrom-Json
    foreach ($p in $json.PSObject.Properties) { $Config | Add-Member -Force -NotePropertyName $p.Name -NotePropertyValue $p.Value }
}
if ($LapsException) { $Config.LapsException = $LapsException }
if ($AppLockerMode) { $Config.AppLockerMode = $AppLockerMode }
if ($PSBoundParameters.ContainsKey('Skip')) {
    $Skip = @($Skip | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToLower() } | Where-Object { $_ -and $_ -ne 'none' })
    foreach ($s in $Skip) { if (@('encryption', 'applocker') -notcontains $s) { throw "-Skip: only 'encryption', 'applocker' or 'none' (got '$s')" } }
    $Config.Skip = $Skip
}
$Skipped = @($Config.Skip | Where-Object { $_ })
$PinMode = if ($Config.BitLockerPin) { "$($Config.BitLockerPin)".ToLower() } else { 'laptops' }
if (@('laptops', 'off') -notcontains $PinMode) { throw "BitLockerPin: laptops or off (got '$PinMode')" }
$ALMode = if ($Config.AppLockerMode) { $Config.AppLockerMode } else { 'Enforce' }
if (@('Enforce', 'Audit', 'Off') -notcontains $ALMode) { throw "AppLockerMode: Enforce, Audit or Off (got '$ALMode')" }
$UpdateMaxDays = if ([int]$Config.UpdateMaxDays -gt 0) { [int]$Config.UpdateMaxDays } else { 30 }
$RebootMaxDays = if ([int]$Config.RebootMaxDays -gt 0) { [int]$Config.RebootMaxDays } else { 7 }

# --- AppLocker policy (built here: the baseline needs no extra file, also as GPO startup script) ---
# Rule ids are derived from the rule content, so the same input gives the same policy (and the
# check can tell SOC rules from rules a client added). Path variables AppLocker knows: %WINDIR%,
# %SYSTEM32%, %OSDRIVE%, %PROGRAMFILES% (= Program Files and Program Files (x86)).
$ALEveryone = 'S-1-1-0'; $ALAdmins = 'S-1-5-32-544'    # SYSTEM has the Administrators group too
# folders under Windows that normal users can write to - excepted from the Windows rule
$ALWritable = @('%WINDIR%\Tasks\*', '%WINDIR%\Temp\*', '%WINDIR%\Tracing\*', '%WINDIR%\Registration\CRMLog\*',
    '%WINDIR%\debug\WIA\*', '%WINDIR%\PLA\Reports\*', '%WINDIR%\PLA\Rules\*', '%WINDIR%\PLA\Templates\*',
    '%WINDIR%\ServiceProfiles\LocalService\AppData\Local\Temp\*',
    '%WINDIR%\System32\Tasks\*', '%WINDIR%\System32\Tasks_Migrated\*', '%WINDIR%\System32\FxsTmp\*',
    '%WINDIR%\System32\com\dmp\*', '%WINDIR%\System32\Microsoft\Crypto\RSA\MachineKeys\*',
    '%WINDIR%\System32\spool\PRINTERS\*', '%WINDIR%\System32\spool\SERVERS\*', '%WINDIR%\System32\spool\drivers\color\*',
    '%WINDIR%\SysWOW64\Tasks\*', '%WINDIR%\SysWOW64\FxsTmp\*', '%WINDIR%\SysWOW64\com\dmp\*')
function New-SocRuleId([string]$Seed) {
    $b = [Security.Cryptography.MD5]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes("soc-applocker|$Seed"))
    return (New-Object Guid -ArgumentList (, [byte[]]$b)).ToString()
}
function ConvertTo-XmlText([string]$s) { [Security.SecurityElement]::Escape($s) }
function New-SocPathRule([string]$Type, [string]$Name, [string]$Sid, [string]$Path, [string[]]$Except = @()) {
    $x = "<FilePathRule Id=`"$(New-SocRuleId "$Type|path|$Sid|$Path")`" Name=`"$(ConvertTo-XmlText $Name)`" Description=`"SOC baseline`" UserOrGroupSid=`"$Sid`" Action=`"Allow`"><Conditions><FilePathCondition Path=`"$(ConvertTo-XmlText $Path)`" /></Conditions>"
    if ($Except.Count) { $x += '<Exceptions>' + (($Except | ForEach-Object { "<FilePathCondition Path=`"$(ConvertTo-XmlText $_)`" />" }) -join '') + '</Exceptions>' }
    return $x + '</FilePathRule>'
}
function New-SocPublisherRule([string]$Type, [string]$Name, [string]$Low) {
    "<FilePublisherRule Id=`"$(New-SocRuleId "$Type|signed")`" Name=`"$Name`" Description=`"SOC baseline`" UserOrGroupSid=`"$ALEveryone`" Action=`"Allow`"><Conditions><FilePublisherCondition PublisherName=`"*`" ProductName=`"*`" BinaryName=`"*`"><BinaryVersionRange LowSection=`"$Low`" HighSection=`"*`" /></FilePublisherCondition></Conditions></FilePublisherRule>"
}
function Get-SocAppLockerPolicy([string]$Mode, [string[]]$Allow, [string[]]$LogonHosts) {
    $em = if ($Mode -eq 'Audit') { 'AuditOnly' } else { 'Enabled' }
    $site  = @($Allow | Where-Object { $_ } | Sort-Object -Unique)
    $logon = @($LogonHosts | Where-Object { $_ } | Sort-Object -Unique | ForEach-Object { "\\$_\NETLOGON\*"; "\\$_\SYSVOL\*" })
    $c = [ordered]@{}
    $c.Appx = @(New-SocPublisherRule 'Appx' 'SOC: all signed packaged apps' '0.0.0.0')
    foreach ($t in 'Exe', 'Script') {
        $what = if ($t -eq 'Exe') { 'programs' } else { 'scripts' }
        $c[$t] = @(
            New-SocPathRule $t "SOC: administrators - all $what" $ALAdmins '*'
            New-SocPathRule $t "SOC: $what in the Windows folder (without folders users can write to)" $ALEveryone '%WINDIR%\*' $ALWritable
            New-SocPathRule $t "SOC: $what in Program Files" $ALEveryone '%PROGRAMFILES%\*'
            New-SocPublisherRule $t "SOC: all signed $what" '*'
        ) + @($logon | ForEach-Object { New-SocPathRule $t "SOC: logon / GPO scripts $_" $ALEveryone $_ }) `
          + @($site  | ForEach-Object { New-SocPathRule $t "SOC site: $_" $ALEveryone $_ })
    }
    $c.Msi = @(
        New-SocPathRule 'Msi' 'SOC: administrators - all installers' $ALAdmins '*'
        New-SocPathRule 'Msi' 'SOC: Windows Installer cache' $ALEveryone '%WINDIR%\Installer\*'
        New-SocPublisherRule 'Msi' 'SOC: all signed installers' '0.0.0.0'
    ) + @($site | ForEach-Object { New-SocPathRule 'Msi' "SOC site: $_" $ALEveryone $_ })
    $body = foreach ($t in $c.Keys) { "<RuleCollection Type=`"$t`" EnforcementMode=`"$em`">$($c[$t] -join '')</RuleCollection>" }
    return "<AppLockerPolicy Version=`"1`">$($body -join '')</AppLockerPolicy>"
}
$ALAdminRuleId = New-SocRuleId "Exe|path|$ALAdmins|*"      # marker: the local policy is the SOC policy
$ALEmpty = '<AppLockerPolicy Version="1"><RuleCollection Type="Appx" EnforcementMode="NotConfigured" /><RuleCollection Type="Exe" EnforcementMode="NotConfigured" /><RuleCollection Type="Msi" EnforcementMode="NotConfigured" /><RuleCollection Type="Script" EnforcementMode="NotConfigured" /><RuleCollection Type="Dll" EnforcementMode="NotConfigured" /></AppLockerPolicy>'

if ($ExportAppLockerPolicy) {
    $h = @(); if ($env:USERDNSDOMAIN) { $h = @($env:USERDNSDOMAIN, $env:USERDOMAIN) }
    ([xml](Get-SocAppLockerPolicy $ALMode $Config.AppLockerAllow $h)).Save($ExportAppLockerPolicy)
    Write-Host "AppLocker policy ($ALMode) written to $ExportAppLockerPolicy (NETLOGON / SYSVOL: $(if ($h) { $h -join ', ' } else { 'no domain' }))"
    exit 0
}
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run as administrator (or as SYSTEM via GPO startup script / scheduled task).'
}

$Results = New-Object System.Collections.Generic.List[object]
function Add-Result([string]$Check, [bool]$Ok, [string]$Detail) {
    $Results.Add([pscustomobject]@{ Check = $Check; Ok = $Ok; Detail = $Detail })
}

$cs       = Get-CimInstance Win32_ComputerSystem
$IsDomain = [bool]$cs.PartOfDomain
$Serial   = (Get-CimInstance Win32_BIOS).SerialNumber

# --- 1. Screen lock ----------------------------------------------------------------------
$sysPol = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$cur = (Get-ItemProperty -Path $sysPol -Name InactivityTimeoutSecs -ErrorAction SilentlyContinue)
$cur = if ($cur) { [int]$cur.InactivityTimeoutSecs } else { 0 }
if (($cur -le 0 -or $cur -gt $LockSeconds) -and -not $CheckOnly) {
    Set-ItemProperty -Path $sysPol -Name InactivityTimeoutSecs -Value $LockSeconds -Type DWord
    $cur = $LockSeconds
}
Add-Result 'Screen lock' ($cur -gt 0 -and $cur -le $LockSeconds) "locks after $cur s of inactivity (max $LockSeconds)"

# --- 2. Password rules (effective policy via secedit) ------------------------------------
function Get-AccountPolicy {
    $tmp = Join-Path $env:TEMP "soc-secedit-$PID.inf"
    secedit /export /cfg $tmp /areas SECURITYPOLICY /quiet | Out-Null
    $h = @{}
    foreach ($l in Get-Content $tmp) { if ($l -match '^\s*(\w+)\s*=\s*(-?\d+)\s*$') { $h[$Matches[1]] = [int]$Matches[2] } }
    Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    return $h
}
function Test-AccountPolicy($p) {
    $bad = @()
    if ($p['MinimumPasswordLength'] -lt $MinPwLength) { $bad += "minimum length $($p['MinimumPasswordLength']) < $MinPwLength" }
    if ($p['LockoutBadCount'] -eq 0 -or $p['LockoutBadCount'] -gt $LockoutCount) { $bad += "lockout threshold $($p['LockoutBadCount']) (0 = never, max $LockoutCount)" }
    if ($p['MaximumPasswordAge'] -ne -1 -and $p['MaximumPasswordAge'] -ne 0) { $bad += "passwords expire after $($p['MaximumPasswordAge']) days (policy: no forced change)" }
    return $bad
}
$pol = Get-AccountPolicy
$bad = @(Test-AccountPolicy $pol)
if ($bad.Count -and -not $IsDomain -and -not $CheckOnly) {
    $inf = Join-Path $env:TEMP "soc-baseline-$PID.inf"; $db = Join-Path $env:TEMP "soc-baseline-$PID.sdb"
    @"
[Unicode]
Unicode=yes
[System Access]
MinimumPasswordLength = $MinPwLength
MaximumPasswordAge = -1
PasswordHistorySize = 10
LockoutBadCount = $LockoutCount
ResetLockoutCount = $LockoutMin
LockoutDuration = $LockoutMin
[Version]
signature="`$CHICAGO`$"
Revision=1
"@ | Set-Content -Encoding Unicode $inf
    secedit /configure /db $db /cfg $inf /areas SECURITYPOLICY /quiet | Out-Null
    Remove-Item $inf, $db -Force -ErrorAction SilentlyContinue
    $bad = @(Test-AccountPolicy (Get-AccountPolicy))
}
$scope = if ($IsDomain) { 'domain policy (GPO "SOC Baseline - Domain account policy")' } else { 'local accounts' }
Add-Result 'Password rules' ($bad.Count -eq 0) $(if ($bad.Count) { "$scope - " + ($bad -join '; ') } else { "$scope - min $MinPwLength chars, no expiry, lockout after $LockoutCount failures" })

# --- 3. Audit policy: USB storage (PnP 6416), admin logons (4672), account changes -------
# Subcategory GUIDs (language independent)
$audit = [ordered]@{
    'Plug and Play Events'      = @('{0CCE9248-69AE-11D9-BED3-505054503030}', '/success:enable')
    'Logon'                     = @('{0CCE9215-69AE-11D9-BED3-505054503030}', '/success:enable /failure:enable')
    'Special Logon'             = @('{0CCE921B-69AE-11D9-BED3-505054503030}', '/success:enable')
    'User Account Management'   = @('{0CCE9235-69AE-11D9-BED3-505054503030}', '/success:enable /failure:enable')
    'Security Group Management' = @('{0CCE9237-69AE-11D9-BED3-505054503030}', '/success:enable')
}
function Get-SocAuditValues {   # subcategory GUID -> 0 none, 1 success, 2 failure, 3 both
    # "auditpol /get /r" has no numeric column and its texts are translated; the backup CSV has the
    # number ("Setting Value", 7th column) - read by position and GUID, so the language doesn't matter
    $f = Join-Path $env:TEMP "soc-auditpol-$PID.csv"; $map = @{}
    try {
        & auditpol.exe /backup "/file:$f" | Out-Null
        if (Test-Path $f) {
            Get-Content $f | Select-Object -Skip 1 | ConvertFrom-Csv -Header 'm', 't', 's', 'g', 'i', 'e', 'v' | ForEach-Object {
                if ("$($_.g)" -match '^\{[0-9A-Fa-f-]{36}\}$' -and "$($_.v)" -match '^\d+$') { $map["$($_.g)".ToUpper()] = [int]"$($_.v)" }
            }
        }
    } finally { Remove-Item $f -Force -ErrorAction SilentlyContinue }
    return $map
}
$auditBad = @()
if (-not $CheckOnly) {
    # subcategory settings win over legacy category settings
    Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name SCENoApplyLegacyAuditPolicy -Value 1 -Type DWord
}
foreach ($name in $audit.Keys) {
    $guid, $flags = $audit[$name]
    if (-not $CheckOnly) {
        $apArgs = @("/set", "/subcategory:$guid") + $flags.Split(" ")
        $out = & auditpol.exe @apArgs 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) { Write-Warning "auditpol $name exit $LASTEXITCODE - $($out.Trim())" }
    }
}
$auditNow = Get-SocAuditValues
foreach ($name in $audit.Keys) {
    $guid, $flags = $audit[$name]
    $val = $auditNow[$guid.ToUpper()]
    $need = if ($flags -match 'failure') { 3 } else { 1 }
    if ($null -eq $val -or ($val -band $need) -ne $need) { $auditBad += $name }
}
Add-Result 'Audit / USB logging' ($auditBad.Count -eq 0) $(if ($auditBad.Count) { 'not audited: ' + ($auditBad -join ', ') } else { 'PnP (USB storage), logon, special logon, account and group changes audited' })

# --- 4. BitLocker ------------------------------------------------------------------------
function Get-EscrowedIds {
    $v = (Get-ItemProperty -Path $RegKey -Name EscrowedProtectors -ErrorAction SilentlyContinue)
    if ($v) { return @($v.EscrowedProtectors) } else { return @() }
}
function Add-EscrowedId([string]$Id) {
    if (-not (Test-Path $RegKey)) { New-Item -Path $RegKey -Force | Out-Null }
    $ids = @(Get-EscrowedIds) + $Id | Select-Object -Unique
    New-ItemProperty -Path $RegKey -Name EscrowedProtectors -Value ([string[]]$ids) -PropertyType MultiString -Force | Out-Null
}
function Send-KeyToGlpi([string]$ProtectorId, [string]$RecoveryPassword, [string]$Volume) {
    # The key is encrypted with the stack's public key (RSA-OAEP) - only the stack host can read it.
    $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider
    $rsa.FromXmlString($Config.EscrowPublicKeyXml)
    $enc = [Convert]::ToBase64String($rsa.Encrypt([Text.Encoding]::UTF8.GetBytes($RecoveryPassword), $true))
    $body = [ordered]@{ type = 'bitlocker'; host = $env:COMPUTERNAME; serial = $Serial; volume = $Volume;
                        protector = $ProtectorId; time = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); key = $enc } |
            ConvertTo-Json -Compress
    # Trust only the GLPI CA from the config (not the Windows store). The check is compiled C#:
    # a PowerShell scriptblock cannot run on the thread that validates the certificate.
    if (-not ('SocEscrowTls' -as [type])) {
        Add-Type -TypeDefinition @'
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class SocEscrowTls {
    public static X509Certificate2 Ca;
    public static bool Validate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
        if (cert == null || (errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0) return false;
        X509Chain ch = new X509Chain();
        ch.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        ch.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
        ch.ChainPolicy.ExtraStore.Add(Ca);
        if (!ch.Build(new X509Certificate2(cert))) return false;
        return ch.ChainElements[ch.ChainElements.Count - 1].Certificate.Thumbprint == Ca.Thumbprint;
    }
}
'@
    }
    $der = [Convert]::FromBase64String(($Config.EscrowCaPem -replace '-----[^-]+-----', '' -replace '\s', ''))
    [SocEscrowTls]::Ca = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, $der)
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $req = [Net.HttpWebRequest]::Create($Config.EscrowUrl)
    $req.Method = 'POST'; $req.ContentType = 'application/json'; $req.Timeout = 30000
    $req.Headers['Authorization'] = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("$($Config.EscrowUser):$($Config.EscrowPassword)"))
    $req.ServerCertificateValidationCallback = [Delegate]::CreateDelegate([Net.Security.RemoteCertificateValidationCallback], [SocEscrowTls].GetMethod('Validate'))
    $bytes = [Text.Encoding]::UTF8.GetBytes($body)
    $req.ContentLength = $bytes.Length
    $st = $req.GetRequestStream(); $st.Write($bytes, 0, $bytes.Length); $st.Close()
    $resp = $req.GetResponse(); $code = [int]$resp.StatusCode; $resp.Close()
    if ($code -ne 204 -and $code -ne 200) { throw "escrow server answered HTTP $code" }
}
function Save-RecoveryKey($Vol, $Protector) {
    # -> $true when the key is stored outside the computer (AD or GLPI)
    if ((Get-EscrowedIds) -contains $Protector.KeyProtectorId) { return $true }
    if ($CheckOnly) { return $false }
    try {
        if ($IsDomain) {
            Backup-BitLockerKeyProtector -MountPoint $Vol.MountPoint -KeyProtectorId $Protector.KeyProtectorId | Out-Null
        } elseif ($Config.EscrowUrl -and $Config.EscrowPublicKeyXml) {
            Send-KeyToGlpi $Protector.KeyProtectorId $Protector.RecoveryPassword $Vol.MountPoint
        } else { return $false }
        Add-EscrowedId $Protector.KeyProtectorId
        return $true
    } catch {
        Write-Warning "Recovery key of $($Vol.MountPoint) could not be stored: $($_.Exception.Message)"
        return $false
    }
}
$escrowTarget = if ($IsDomain) { 'AD' } elseif ($Config.EscrowUrl) { 'GLPI' } else { $null }
if ($Skipped -contains 'encryption') {
    $st = if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) { (Get-BitLockerVolume -MountPoint $env:SystemDrive).VolumeStatus } else { 'BitLocker not available' }
    Add-Result 'BitLocker' $true "SKIPPED on this computer (-Skip encryption) - $($env:SystemDrive) $st"
} elseif (-not (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue)) {
    Add-Result 'BitLocker' $false 'BitLocker not available (Windows Home edition?) - upgrade to Pro, IT security policy 3.1'
} else {
    $os = Get-BitLockerVolume -MountPoint $env:SystemDrive
    $rp = @($os.KeyProtector | Where-Object { $_.KeyProtectorType -eq 'RecoveryPassword' })
    if ($os.VolumeStatus -eq 'FullyDecrypted' -and -not $CheckOnly) {
        $tpm = Get-Tpm -ErrorAction SilentlyContinue
        if (-not $escrowTarget) {
            Write-Warning 'BitLocker not enabled: no place for the recovery key (no AD and no soc-baseline.json from GLPI).'
        } elseif (-not ($tpm -and $tpm.TpmReady)) {
            Write-Warning 'BitLocker not enabled: TPM missing or not ready (BIOS/UEFI settings).'
        } else {
            if (-not $rp.Count) { Add-BitLockerKeyProtector -MountPoint $env:SystemDrive -RecoveryPasswordProtector -WarningAction SilentlyContinue | Out-Null }
            $os = Get-BitLockerVolume -MountPoint $env:SystemDrive
            $rp = @($os.KeyProtector | Where-Object { $_.KeyProtectorType -eq 'RecoveryPassword' })
            if (Save-RecoveryKey $os $rp[0]) {          # key stored BEFORE encryption starts
                Enable-BitLocker -MountPoint $env:SystemDrive -TpmProtector -EncryptionMethod XtsAes256 `
                                 -UsedSpaceOnly -SkipHardwareTest -WarningAction SilentlyContinue | Out-Null
                $os = Get-BitLockerVolume -MountPoint $env:SystemDrive
                $rp = @($os.KeyProtector | Where-Object { $_.KeyProtectorType -eq 'RecoveryPassword' })
            }
        }
    }
    $encrypted = $os.VolumeStatus -ne 'FullyDecrypted'
    $notSaved = @($rp | Where-Object { -not (Save-RecoveryKey $os $_) })
    $ok = $encrypted -and $rp.Count -gt 0 -and $notSaved.Count -eq 0
    $detail = "$($env:SystemDrive) $($os.VolumeStatus) ($($os.EncryptionPercentage) %), protection $($os.ProtectionStatus)"
    if ($encrypted -and -not $rp.Count) { $detail += ', no recovery password protector' }
    if ($notSaved.Count) { $detail += ", recovery key NOT stored in $(if ($escrowTarget) { $escrowTarget } else { 'AD / GLPI (not configured)' })" }
    elseif ($rp.Count) { $detail += ", recovery key in $escrowTarget" }
    # fixed data drives: report only (encrypt by hand with auto-unlock)
    $data = @(Get-BitLockerVolume | Where-Object { $_.VolumeType -eq 'FixedData' -and $_.VolumeStatus -eq 'FullyDecrypted' -and $_.CapacityGB -gt 1 })
    if ($data.Count) { $ok = $false; $detail += '; unencrypted fixed data drives: ' + (($data | ForEach-Object { $_.MountPoint }) -join ', ') }
    Add-Result 'BitLocker' $ok $detail
}

# --- 4b. BitLocker pre-boot PIN on laptops / tablets ---------------------------------------
function Get-SocDeviceClass {   # mobile = any of: chassis type, firmware power profile, internal battery
    if ("$($cs.Manufacturer) $($cs.Model)" -match 'Virtual|VMware|KVM|QEMU|Xen|innotek|Parallels') {
        return [pscustomobject]@{ Mobile = $false; Why = 'virtual machine' }
    }
    $why = @()
    $ch = @(Get-CimInstance Win32_SystemEnclosure -ErrorAction SilentlyContinue | ForEach-Object { $_.ChassisTypes } |
            Where-Object { @(8, 9, 10, 11, 14, 30, 31, 32) -contains $_ })   # portable .. tablet, convertible, detachable
    if ($ch.Count) { $why += "chassis type $($ch -join ',')" }
    if ($cs.PCSystemType -eq 2 -or $cs.PCSystemTypeEx -eq 8) { $why += 'firmware profile mobile' }
    # internal battery = ACPI control method battery; a UPS on USB is a HID battery and doesn't count
    $bat = @(Get-PnpDevice -Class Battery -PresentOnly -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -like 'ACPI\PNP0C0A*' })
    if ($bat.Count) { $why += 'internal battery' }
    if ($why.Count) { return [pscustomobject]@{ Mobile = $true; Why = $why -join ', ' } }
    return [pscustomobject]@{ Mobile = $false; Why = 'desktop' }
}
function Set-FveValue([string]$Name, [int]$Value, [int[]]$Accept) {   # keeps stricter values (e.g. from a GPO)
    $key = 'HKLM:\SOFTWARE\Policies\Microsoft\FVE'
    $c = Get-ItemProperty -Path $key -Name $Name -ErrorAction SilentlyContinue
    if ($c -and $Accept -contains [int]$c.$Name) { return }
    if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }
    Set-ItemProperty -Path $key -Name $Name -Value $Value -Type DWord
}
function Read-SocPin {          # $null = skipped
    for ($i = 0; $i -lt 3; $i++) {
        $a = Read-Host -AsSecureString "BitLocker start-up PIN for this laptop (6-20 digits, typed at every start; Enter = later)"
        $plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($a))
        if (-not $plain) { return $null }
        if ($plain -notmatch '^\d{6,20}$') { Write-Host 'Only digits, 6 to 20 of them.' -ForegroundColor Yellow; continue }
        $b = Read-Host -AsSecureString 'Repeat the PIN'
        $plain2 = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($b))
        if ($plain -ne $plain2) { Write-Host 'The PINs differ.' -ForegroundColor Yellow; continue }
        return $a
    }
    return $null
}
if ($PinMode -eq 'laptops' -and $Skipped -notcontains 'encryption' -and (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue)) {
    $dev = Get-SocDeviceClass
    if ($dev.Mobile) {
        if (-not $CheckOnly) {     # allow TPM + PIN (TPM only stays allowed: BitLocker is enabled with it first)
            Set-FveValue 'UseAdvancedStartup' 1 @(1)
            Set-FveValue 'EnableBDEWithNoTPM' 0 @(0, 1)
            Set-FveValue 'UseTPM' 2 @(2)
            Set-FveValue 'UseTPMPIN' 2 @(1, 2)
            Set-FveValue 'UseTPMKey' 2 @(0, 2)
            Set-FveValue 'UseTPMKeyPIN' 2 @(0, 2)
            Set-FveValue 'MinimumPIN' 6 (6..20)
            Set-FveValue 'OSEnablePrebootInputProtectorsOnSlates' 1 @(1)   # tablets: PIN via touch keyboard
        }
        $os = Get-BitLockerVolume -MountPoint $env:SystemDrive
        $pinTypes = @('TpmPin', 'TpmPinStartupKey')
        $hasPin = @($os.KeyProtector | Where-Object { $pinTypes -contains "$($_.KeyProtectorType)" }).Count -gt 0
        $hasTpm = @($os.KeyProtector | Where-Object { "$($_.KeyProtectorType)" -like 'Tpm*' }).Count -gt 0
        $isSystem = ([Security.Principal.WindowsIdentity]::GetCurrent()).IsSystem
        if (-not $hasPin -and $hasTpm -and $SetBitLockerPin -and -not $CheckOnly -and -not $isSystem -and [Environment]::UserInteractive) {
            Write-Host ''
            Write-Host "This computer is a laptop / tablet ($($dev.Why)): BitLocker needs a start-up PIN." -ForegroundColor Cyan
            Write-Host 'Without it, a stolen laptop unlocks its disk by itself up to the Windows login.' -ForegroundColor Cyan
            $pin = Read-SocPin
            if ($pin) {
                try {
                    Add-BitLockerKeyProtector -MountPoint $env:SystemDrive -TpmAndPinProtector -Pin $pin -WarningAction SilentlyContinue | Out-Null
                    $os = Get-BitLockerVolume -MountPoint $env:SystemDrive
                    $hasPin = @($os.KeyProtector | Where-Object { $pinTypes -contains "$($_.KeyProtectorType)" }).Count -gt 0
                    if ($hasPin) { Write-Host 'PIN set - it is asked at the next start. Change it later: manage-bde -changepin C:' -ForegroundColor Green }
                } catch { Write-Warning "PIN could not be set: $($_.Exception.Message)" }
            } else { Write-Host 'No PIN set - the baseline reports it until one is set (-SetBitLockerPin).' -ForegroundColor Yellow }
        }
        $detail = "laptop / tablet ($($dev.Why)): "
        if ($hasPin) { $detail += 'pre-boot PIN set (TPM + PIN)' }
        elseif (-not $hasTpm) { $detail += 'no pre-boot PIN - BitLocker first (see BitLocker)' }
        else { $detail += 'NO pre-boot PIN - set it as admin: soc-baseline-windows.ps1 -SetBitLockerPin (or manage-bde -protectors -add C: -TPMAndPIN)' }
        Add-Result 'BitLocker PIN' $hasPin $detail
    }
}

# --- 5. Local administrator password: Windows LAPS or documented exception ---------------
$laps = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS' -Name BackupDirectory -ErrorAction SilentlyContinue
$admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) -join ', '
if ($laps -and @(1, 2) -contains [int]$laps.BackupDirectory) {
    $where = if ([int]$laps.BackupDirectory -eq 2) { 'AD' } else { 'Entra ID' }
    Add-Result 'Local admin password (LAPS)' $true "Windows LAPS active, password in $where. Local admins: $admins"
} elseif ($IsDomain) {
    Add-Result 'Local admin password (LAPS)' $false "domain member without Windows LAPS policy - run New-SocBaselineGpo.ps1 (README 3). Local admins: $admins"
} elseif ($Config.LapsException) {
    Add-Result 'Local admin password (LAPS)' $true "EXCEPTION (no AD): $($Config.LapsException). Local admins: $admins"
} else {
    Add-Result 'Local admin password (LAPS)' $false "no AD - LAPS not possible: document the exception (README 4) and run again with -LapsException. Local admins: $admins"
}

# --- 6. AppLocker ------------------------------------------------------------------------
function Get-SocLogonHosts {
    # NETLOGON / SYSVOL are reached by the domain name and by the name of the logon DC
    # (%LOGONSERVER%) - all of them, short and full. Offline: the list of the last run.
    if (-not $IsDomain) { return @() }
    $n = @($cs.Domain)
    $nb = Get-CimInstance Win32_NTDomain -ErrorAction SilentlyContinue | Where-Object { $_.DnsForestName -and $_.DomainName } | Select-Object -First 1
    if ($nb) { $n += $nb.DomainName }
    try {
        $dcs = @([DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain().DomainControllers | ForEach-Object { $_.Name })
        if ($dcs.Count) {
            if (-not (Test-Path $RegKey)) { New-Item -Path $RegKey -Force | Out-Null }
            New-ItemProperty -Path $RegKey -Name AppLockerDCs -Value ([string[]]$dcs) -PropertyType MultiString -Force | Out-Null
        }
    } catch { $dcs = @((Get-ItemProperty -Path $RegKey -Name AppLockerDCs -ErrorAction SilentlyContinue).AppLockerDCs) }
    foreach ($d in $dcs) { if ($d) { $n += $d; $n += ($d -split '\.')[0] } }
    return @($n | Where-Object { $_ } | ForEach-Object { $_.ToLower() } | Sort-Object -Unique)
}
function Test-SocAppLocker([xml]$Want, [string]$Mode) {
    $bad = @()
    $em = if ($Mode -eq 'Audit') { 'AuditOnly' } else { 'Enabled' }
    try { $eff = [xml](Get-AppLockerPolicy -Effective -Xml) } catch { return @("effective policy not readable: $($_.Exception.Message)") }
    # XPath + GetAttribute: a PC without any AppLocker policy has no RuleCollection at all (StrictMode)
    foreach ($rc in @($Want.SelectNodes('/AppLockerPolicy/RuleCollection'))) {
        $type = $rc.GetAttribute('Type')
        $e = @($eff.SelectNodes('/AppLockerPolicy/RuleCollection') | Where-Object { $_.GetAttribute('Type') -eq $type }) | Select-Object -First 1
        if (-not $e) { $bad += "$type rules missing"; continue }
        $mode = $e.GetAttribute('EnforcementMode')
        if ($mode -ne $em) { $bad += "$type mode $mode instead of $em (domain GPO?)" }
        $have = @($e.SelectNodes('*') | ForEach-Object { $_.GetAttribute('Id') })
        $miss = @($rc.SelectNodes('*') | Where-Object { $have -notcontains $_.GetAttribute('Id') })
        if ($miss.Count) { $bad += "${type}: $($miss.Count) SOC rule(s) missing" }
    }
    $svc = Get-CimInstance Win32_Service -Filter "Name='AppIDSvc'" -ErrorAction SilentlyContinue
    if (-not $svc) { $bad += 'Application Identity service missing' }
    else {
        if ($svc.State -ne 'Running') { $bad += "Application Identity service $($svc.State) (no AppLocker without it)" }
        if ($svc.StartMode -ne 'Auto') { $bad += "Application Identity service start $($svc.StartMode)" }
    }
    return $bad
}
if (-not (Get-Command Set-AppLockerPolicy -ErrorAction SilentlyContinue)) {
    Add-Result 'AppLocker' $false 'AppLocker not available (Windows Home edition?) - upgrade to Pro, IT security policy'
} else {
    $local = ''; try { $local = Get-AppLockerPolicy -Local -Xml } catch { }
    $ours = $local -match $ALAdminRuleId
    if ($Skipped -contains 'applocker' -or $ALMode -eq 'Off') {
        $why = if ($Skipped -contains 'applocker') { 'SKIPPED on this computer (-Skip applocker)' } else { 'off for this site (APPLOCKER_MODE=Off)' }
        if ($ours -and -not $CheckOnly) {
            $tmp = Join-Path $env:TEMP "soc-applocker-$PID.xml"; [IO.File]::WriteAllText($tmp, $ALEmpty)
            Set-AppLockerPolicy -XmlPolicy $tmp; Remove-Item $tmp -Force
            & gpupdate.exe /target:computer /force | Out-Null
            $ours = $false
        }
        Add-Result 'AppLocker' $true "$why$(if ($ours) { ' - SOC policy still applied (run without -CheckOnly)' } else { ' - no SOC policy' })"
    } else {
        $want = Get-SocAppLockerPolicy $ALMode $Config.AppLockerAllow (Get-SocLogonHosts)
        $bad = @(Test-SocAppLocker ([xml]$want) $ALMode)
        if (-not $CheckOnly -and ($bad.Count -or -not $ours)) {
            # replaces the LOCAL policy only (rules of domain GPOs stay and are merged by Windows)
            $tmp = Join-Path $env:TEMP "soc-applocker-$PID.xml"; [IO.File]::WriteAllText($tmp, $want)
            Set-AppLockerPolicy -XmlPolicy $tmp; Remove-Item $tmp -Force
            & sc.exe config AppIDSvc start= auto | Out-Null       # Set-Service is refused for this service
            Start-Service AppIDSvc -ErrorAction SilentlyContinue
            & gpupdate.exe /target:computer /force | Out-Null
            $bad = @(Test-SocAppLocker ([xml]$want) $ALMode)
        }
        $site = @($Config.AppLockerAllow | Where-Object { $_ }).Count
        Add-Result 'AppLocker' ($bad.Count -eq 0) $(if ($bad.Count) { $bad -join '; ' } else {
            "$ALMode - Windows / Program Files / signed / admins$(if ($IsDomain) { ' / NETLOGON + SYSVOL' }), $site site path(s)" })
    }
}

# --- 7. Windows updates: newest installed update, pending restart ------------------------
# The baseline does not install updates (Windows Update / WSUS / Intune do) - it reports hosts that
# stopped updating (service disabled, metered connection, full disk, broken WSUS) or never restart.
$osInfo = Get-CimInstance Win32_OperatingSystem
$lastUpd = $null; $lastWhat = ''
try {
    foreach ($h in @(Get-HotFix -ErrorAction Stop)) {
        $d = $null; try { $d = [datetime]$h.InstalledOn } catch { }      # empty / unreadable dates are skipped
        if ($d -and (-not $lastUpd -or $d -gt $lastUpd)) { $lastUpd = $d; $lastWhat = "$($h.HotFixID)" }
    }
} catch { }
if ($osInfo.InstallDate -and (-not $lastUpd -or $osInfo.InstallDate -gt $lastUpd)) {
    $lastUpd = $osInfo.InstallDate; $lastWhat = "feature update / installation (build $($osInfo.BuildNumber))"   # resets the hotfix list
}
if ($lastUpd) {
    $age = [int][math]::Floor(((Get-Date) - $lastUpd).TotalDays)
    Add-Result 'Windows updates' ($age -le $UpdateMaxDays) ("newest update $lastWhat installed $($lastUpd.ToString('yyyy-MM-dd')) ($age days ago, max $UpdateMaxDays)" +
        $(if ($age -gt $UpdateMaxDays) { ' - check Windows Update (Settings > Windows Update, service wuauserv, WSUS / GPO, metered connection, free disk space)' } else { '' }))
} else {
    Add-Result 'Windows updates' $false 'no installed update found (Get-HotFix) - check Windows Update'
}
$pending = @()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending += 'Windows Update' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending += 'component servicing' }
$boot = $osInfo.LastBootUpTime
$prev = Get-ItemProperty -Path $RegKey -Name RebootPendingSince -ErrorAction SilentlyContinue
if ($pending.Count) {
    $since = $null
    if ($prev) { try { $since = [datetime]::ParseExact($prev.RebootPendingSince, 'o', [Globalization.CultureInfo]::InvariantCulture) } catch { } }
    if (-not $since -or ($boot -and $since -lt $boot)) {      # first seen now (or again after a restart that did not finish it)
        $since = Get-Date
        if (-not $CheckOnly) {
            if (-not (Test-Path $RegKey)) { New-Item -Path $RegKey -Force | Out-Null }
            Set-ItemProperty -Path $RegKey -Name RebootPendingSince -Value $since.ToString('o')
        }
    }
    $pdays = [int][math]::Floor(((Get-Date) - $since).TotalDays)
    Add-Result 'Pending restart' ($pdays -le $RebootMaxDays) ("restart needed by $($pending -join ' + ') since $($since.ToString('yyyy-MM-dd')) ($pdays days, max $RebootMaxDays)" +
        $(if ($pdays -gt $RebootMaxDays) { ' - restart the computer (updates are only active after the restart)' } else { '' }))
} else {
    if ($prev -and -not $CheckOnly) { Remove-ItemProperty -Path $RegKey -Name RebootPendingSince -ErrorAction SilentlyContinue }
    Add-Result 'Pending restart' $true "no restart pending (last start $(if ($boot) { $boot.ToString('yyyy-MM-dd') } else { '?' }))"
}

# --- install + scheduled task (re-check at startup and daily) ----------------------------
if (-not $CheckOnly -and -not $NoScheduledTask) {
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    & icacls.exe $InstallDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    $self = $MyInvocation.MyCommand.Path
    if ($self -and ((Split-Path $self) -ne $InstallDir)) { Copy-Item $self (Join-Path $InstallDir 'soc-baseline-windows.ps1') -Force }
    $Config | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $InstallDir 'soc-baseline.json')   # keeps LapsException and Skip
    $action  = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$InstallDir\soc-baseline-windows.ps1`" -NoScheduledTask"
    $startup = New-ScheduledTaskTrigger -AtStartup; $startup.Delay = 'PT10M'
    $daily   = New-ScheduledTaskTrigger -Daily -At '12:00'
    $princ   = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $set     = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
    Register-ScheduledTask -TaskName 'SOC Baseline' -Action $action -Trigger $startup, $daily -Principal $princ `
                           -Settings $set -Force | Out-Null
}

# --- report: console, status file, event log (only on change) ----------------------------
$failed = @($Results | Where-Object { -not $_.Ok })
$Results | Format-Table -AutoSize -Wrap
$summary = if ($failed.Count) { 'NOT COMPLIANT: ' + (($failed | ForEach-Object { "$($_.Check): $($_.Detail)" }) -join ' | ') } else { 'COMPLIANT' }
if ($Skipped.Count) { $summary = "[skipped: $($Skipped -join ',')] $summary" }   # read by hunt-endpoint-compliance.py
$full = $summary + "`r`n`r`n" + (($Results | ForEach-Object { "[$(if ($_.Ok) { 'OK' } else { 'FAIL' })] $($_.Check): $($_.Detail)" }) -join "`r`n")
if (Test-Path $InstallDir) {
    [pscustomobject]@{ time = (Get-Date).ToUniversalTime().ToString('o'); host = $env:COMPUTERNAME; domain = $IsDomain
                       compliant = ($failed.Count -eq 0); results = $Results } |
        ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 (Join-Path $InstallDir 'status.json')
}
if (-not [Diagnostics.EventLog]::SourceExists($EventSource)) { New-EventLog -LogName Application -Source $EventSource }
$state = ($failed | ForEach-Object { $_.Check }) -join ','
$last  = (Get-ItemProperty -Path $RegKey -Name LastState -ErrorAction SilentlyContinue)
if (-not $last -or $last.LastState -ne $state) {
    if ($failed.Count) { Write-EventLog -LogName Application -Source $EventSource -EventId 1001 -EntryType Warning -Message $full }
    else               { Write-EventLog -LogName Application -Source $EventSource -EventId 1000 -EntryType Information -Message $full }
    if (-not (Test-Path $RegKey)) { New-Item -Path $RegKey -Force | Out-Null }
    Set-ItemProperty -Path $RegKey -Name LastState -Value $state
}
# status of every run (event 1002, information - no alert): scripts/hunt-endpoint-compliance.py reads the
# newest one per host, so it sees the current state and hosts that stopped reporting
Write-EventLog -LogName Application -Source $EventSource -EventId 1002 -EntryType Information -Message "SOC baseline status: $full"
Write-Host $summary
if ($failed.Count) { exit 1 } else { exit 0 }
