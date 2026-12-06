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
    LAPS              domain member: Windows LAPS policy present (GPO); no AD: LAPS is not
                      possible -> a documented exception is required (-LapsException)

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
  pending hardware change). Stored in the config, so the daily task keeps it; 'none' removes it.
  Every status shows "[skipped: encryption]". The enrollment passes its own -Skip list.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File soc-baseline-windows.ps1
  powershell -ExecutionPolicy Bypass -File soc-baseline-windows.ps1 -LapsException "2026-12-06 J. Doe: no AD, password in Vaultwarden"
  powershell -ExecutionPolicy Bypass -File soc-baseline-windows.ps1 -CheckOnly
  powershell -ExecutionPolicy Bypass -File soc-baseline-windows.ps1 -Skip encryption
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [string]$LapsException = '',
    [string]$ConfigFile = '',
    [string[]]$Skip = @(),
    [switch]$NoScheduledTask
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

$InstallDir   = Join-Path $env:ProgramData 'SOC\Baseline'
$RegKey       = 'HKLM:\SOFTWARE\SOC\Baseline'
$EventSource  = 'SOC-Baseline'
$LockSeconds  = 900
$MinPwLength  = 12
$LockoutCount = 10
$LockoutMin   = 15

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run as administrator (or as SYSTEM via GPO startup script / scheduled task).'
}
if (-not $ConfigFile) {
    $ConfigFile = Join-Path $PSScriptRoot 'soc-baseline.json'
    if (-not (Test-Path $ConfigFile)) { $ConfigFile = Join-Path $InstallDir 'soc-baseline.json' }
}

# --- configuration (written by glpi/agent_installers.sh; optional with AD) -----------------
$Config = [pscustomobject]@{ EscrowUrl = ''; EscrowUser = ''; EscrowPassword = ''; EscrowCaPem = '';
                             EscrowPublicKeyXml = ''; LapsException = ''; Skip = @() }
if (Test-Path $ConfigFile) {
    $json = Get-Content -Raw $ConfigFile | ConvertFrom-Json
    foreach ($p in $json.PSObject.Properties) { $Config | Add-Member -Force -NotePropertyName $p.Name -NotePropertyValue $p.Value }
}
if ($LapsException) { $Config.LapsException = $LapsException }
if ($PSBoundParameters.ContainsKey('Skip')) {
    $Skip = @($Skip | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToLower() } | Where-Object { $_ -and $_ -ne 'none' })
    foreach ($s in $Skip) { if ($s -ne 'encryption') { throw "-Skip: only 'encryption' or 'none' (got '$s')" } }
    $Config.Skip = $Skip
}
$Skipped = @($Config.Skip | Where-Object { $_ })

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
$auditBad = @()
if (-not $CheckOnly) {
    # subcategory settings win over legacy category settings
    Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name SCENoApplyLegacyAuditPolicy -Value 1 -Type DWord
}
foreach ($name in $audit.Keys) {
    $guid, $flags = $audit[$name]
    if (-not $CheckOnly) {
        $apArgs = @("/set", "/subcategory:$guid") + $flags.Split(" ")
        & auditpol.exe @apArgs | Out-Null
    }
    # /r = CSV; "Setting Value" is 0 none, 1 success, 2 failure, 3 both (language independent)
    $row = (& auditpol.exe /get "/subcategory:$guid" /r) | Where-Object { $_ } | ConvertFrom-Csv | Select-Object -First 1
    $val = $null
    if ($row -and $row.PSObject.Properties['Setting Value']) { $val = [int]$row.'Setting Value' }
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
