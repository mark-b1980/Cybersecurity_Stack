<#
.SYNOPSIS
  Creates / updates the SOC baseline group policies in Active Directory (idempotent).

.DESCRIPTION
  Run on a domain controller or an admin PC with RSAT (modules GroupPolicy, ActiveDirectory,
  LAPS) as Domain Admin. Re-run after changes - existing settings are overwritten.

  GPO "SOC Baseline - Domain account policy"   linked to the DOMAIN ROOT with link order 1
      (wins over "Default Domain Policy"): passwords at least 12 characters, no forced change,
      history 10, lockout after 10 failures for 15 minutes (IT security policy 5)

  GPO "SOC Baseline - Computers"                linked to -TargetOU (default: domain root)
      - screen lock after 15 minutes (InactivityTimeoutSecs)
      - BitLocker: XTS-AES 256, recovery password stored in AD BEFORE encryption starts
      - Windows LAPS: local admin password in AD (encrypted if the domain level is 2016+),
        30 days, 20 characters, reset + logoff 8 h after use
      - subcategory audit policy wins over legacy settings; wait for the network at startup
      - startup script soc-baseline-windows.ps1 (copied into the GPO): enables BitLocker,
        sets the audit policy (USB storage 6416, admin logon 4672), registers the daily
        re-check and reports to the SIEM

  Also (unless -SkipLapsSchema): extends the AD schema for Windows LAPS and lets computers in
  -TargetOU write their own password (Update-LapsADSchema, Set-LapsADComputerSelfPermission).

.PARAMETER EnrollScript
  Path to this site's enroll.ps1 (glpi/data/bundle/windows/enroll.ps1 on the stack, copied to the DC).
  Then the startup script is the full SOC enrollment (all agents, Sysmon, hardening AND the baseline)
  instead of only the baseline. Note: SYSVOL is readable by all domain users and computers - the
  script contains the GLPI inventory login (it only allows sending inventory, escrowing keys and
  downloading the installers).

.PARAMETER TargetOU
  Distinguished name of the OU with the computers, e.g. "OU=Computers,OU=Company,DC=corp,DC=local".

.EXAMPLE
  .\New-SocBaselineGpo.ps1 -TargetOU "OU=Computers,OU=Company,DC=corp,DC=local"
#>
[CmdletBinding()]
param(
    [string]$TargetOU = '',
    [string]$BaselineScript = (Join-Path $PSScriptRoot 'soc-baseline-windows.ps1'),
    [string]$EnrollScript = '',
    [switch]$SkipLapsSchema
)
$ErrorActionPreference = 'Stop'
Import-Module GroupPolicy, ActiveDirectory

$Domain = Get-ADDomain
$DomainDN = $Domain.DistinguishedName
$Fqdn = $Domain.DNSRoot
if (-not $TargetOU) { $TargetOU = $DomainDN; Write-Warning "No -TargetOU: the computer GPO is linked to the domain root (also applies to servers and DCs)." }
if (-not (Test-Path $BaselineScript)) { throw "soc-baseline-windows.ps1 not found: $BaselineScript" }

# Client-side extensions (GUID of the extension + GUID of the editor tool)
$CseSecurity = '[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'
$CseScripts  = '[{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B6664F-4972-11D1-A7CA-0000F87571E3}]'

function Get-SocGpo([string]$Name, [string]$Comment) {
    $g = Get-GPO -Name $Name -ErrorAction SilentlyContinue
    if (-not $g) { $g = New-GPO -Name $Name -Comment $Comment; Write-Host "Created GPO '$Name'" }
    return $g
}
function Set-SocLink($Gpo, [string]$Target, [int]$Order) {
    $have = (Get-GPInheritance -Target $Target).GpoLinks | Where-Object { $_.GpoId -eq $Gpo.Id }
    if (-not $have) { New-GPLink -Guid $Gpo.Id -Target $Target -LinkEnabled Yes | Out-Null }
    if ($Order -gt 0) { Set-GPLink -Guid $Gpo.Id -Target $Target -Order $Order | Out-Null }
}
function Get-GpoPath($Gpo) { "\\$Fqdn\SYSVOL\$Fqdn\Policies\{$($Gpo.Id)}" }
function Register-SocCse($Gpo, [string[]]$Cse) {
    # Files written directly into SYSVOL: register the extension and raise the computer version,
    # otherwise clients ignore them (Set-GPRegistryValue does this by itself)
    $obj = Get-ADObject -Identity "CN={$($Gpo.Id)},CN=Policies,CN=System,$DomainDN" -Properties gPCMachineExtensionNames, versionNumber
    $have = @([regex]::Matches([string]$obj.gPCMachineExtensionNames, '\[[^\]]+\]') | ForEach-Object { $_.Value })
    $all = (@($have + $Cse) | Sort-Object -Unique) -join ''
    $ver = [int]$obj.versionNumber + 1
    Set-ADObject -Identity $obj.DistinguishedName -Replace @{ gPCMachineExtensionNames = $all; versionNumber = $ver }
    Set-Content -Path (Join-Path (Get-GpoPath $Gpo) 'GPT.INI') -Encoding ASCII -Value "[General]`r`nVersion=$ver`r`ndisplayName=$($Gpo.DisplayName)"
}
function Set-Reg($Gpo, [string]$Key, [string]$Name, $Value, [string]$Type = 'DWord') {
    Set-GPRegistryValue -Guid $Gpo.Id -Key $Key -ValueName $Name -Value $Value -Type $Type | Out-Null
}

# --- 1. Domain account policy -------------------------------------------------------------
$acct = Get-SocGpo 'SOC Baseline - Domain account policy' 'Password and lockout rules (IT security policy 5). Managed by New-SocBaselineGpo.ps1 - do not edit by hand.'
$secDir = Join-Path (Get-GpoPath $acct) 'Machine\Microsoft\Windows NT\SecEdit'
New-Item -ItemType Directory -Force -Path $secDir | Out-Null
@'
[Unicode]
Unicode=yes
[System Access]
MinimumPasswordLength = 12
MaximumPasswordAge = -1
MinimumPasswordAge = 0
PasswordHistorySize = 10
LockoutBadCount = 10
ResetLockoutCount = 15
LockoutDuration = 15
[Version]
signature="$CHICAGO$"
Revision=1
'@ | Set-Content -Encoding Unicode (Join-Path $secDir 'GptTmpl.inf')
Register-SocCse $acct @($CseSecurity)
Set-SocLink $acct $DomainDN 1

# --- 2. Computer baseline -------------------------------------------------------------------
$comp = Get-SocGpo 'SOC Baseline - Computers' 'Screen lock, BitLocker with AD backup, Windows LAPS, startup script soc-baseline-windows.ps1. Managed by New-SocBaselineGpo.ps1 - do not edit by hand.'

# screen lock after 15 minutes
Set-Reg $comp 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs' 900
# subcategory audit policy (set by the startup script) wins over legacy category settings
Set-Reg $comp 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy' 1
# wait for the network at startup (AD backup of the BitLocker key needs a DC)
Set-Reg $comp 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\CurrentVersion\Winlogon' 'SyncForegroundPolicy' 1

# BitLocker: XTS-AES 256; recovery password + key package to AD, encryption only after the backup
$fve = 'HKLM\SOFTWARE\Policies\Microsoft\FVE'
Set-Reg $comp $fve 'EncryptionMethodWithXtsOs' 7
Set-Reg $comp $fve 'EncryptionMethodWithXtsFdv' 7
Set-Reg $comp $fve 'EncryptionMethodWithXtsRdv' 4
foreach ($p in 'OS', 'FDV') {
    Set-Reg $comp $fve "${p}Recovery" 1
    Set-Reg $comp $fve "${p}ManageDRA" 1
    Set-Reg $comp $fve "${p}RecoveryPassword" 2
    Set-Reg $comp $fve "${p}RecoveryKey" 2
    Set-Reg $comp $fve "${p}HideRecoveryPage" 0
    Set-Reg $comp $fve "${p}ActiveDirectoryBackup" 1
    Set-Reg $comp $fve "${p}ActiveDirectoryInfoToStore" 1
    Set-Reg $comp $fve "${p}RequireActiveDirectoryBackup" 1
}

# Windows LAPS (built-in since the April 2023 updates)
$lapsKey = 'HKLM\SOFTWARE\Microsoft\Policies\LAPS'
Set-Reg $comp $lapsKey 'BackupDirectory' 2                  # Active Directory
Set-Reg $comp $lapsKey 'PasswordAgeDays' 30
Set-Reg $comp $lapsKey 'PasswordLength' 20
Set-Reg $comp $lapsKey 'PasswordComplexity' 4               # upper, lower, digits, special
Set-Reg $comp $lapsKey 'PostAuthenticationResetDelay' 8     # hours after use ...
Set-Reg $comp $lapsKey 'PostAuthenticationActions' 3        # ... reset password + log off
$encrypt = [int]($Domain.DomainMode -ge [Microsoft.ActiveDirectory.Management.ADDomainMode]::Windows2016Domain)
Set-Reg $comp $lapsKey 'ADPasswordEncryptionEnabled' $encrypt
if (-not $encrypt) { Write-Warning "Domain functional level $($Domain.DomainMode) < 2016: LAPS passwords are stored unencrypted (readable by everyone with the read right)." }

# startup script: copy into the GPO and register it (powershell.exe with -ExecutionPolicy Bypass)
#   -EnrollScript: full SOC enrollment (runs the baseline too), otherwise only the baseline
$scriptDir = Join-Path (Get-GpoPath $comp) 'Machine\Scripts\Startup'
New-Item -ItemType Directory -Force -Path $scriptDir | Out-Null
Get-ChildItem $scriptDir -Filter *.ps1 | Remove-Item -Force
if ($EnrollScript) {
    if (-not (Test-Path $EnrollScript)) { throw "enroll.ps1 not found: $EnrollScript" }
    $unc = Join-Path $scriptDir 'soc-enroll.ps1'; Copy-Item $EnrollScript $unc -Force
} else {
    $unc = Join-Path $scriptDir 'soc-baseline-windows.ps1'; Copy-Item $BaselineScript $unc -Force
}
@"
[Startup]
0CmdLine=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe
0Parameters=-NoProfile -ExecutionPolicy Bypass -File "$unc"
"@ | Set-Content -Encoding Unicode (Join-Path (Get-GpoPath $comp) 'Machine\Scripts\scripts.ini')
Register-SocCse $comp @($CseScripts)
Set-SocLink $comp $TargetOU 0

# --- 3. LAPS schema + permissions -----------------------------------------------------------
if (-not $SkipLapsSchema) {
    try {
        Import-Module LAPS
        Update-LapsADSchema -Confirm:$false            # idempotent, needs Schema Admins
        Set-LapsADComputerSelfPermission -Identity $TargetOU | Out-Null
        Write-Host "Windows LAPS: schema extended, computers in $TargetOU may write their password."
    } catch {
        Write-Warning "Windows LAPS schema / permission step failed: $($_.Exception.Message) - run as Schema + Domain Admin, or rerun with -SkipLapsSchema if done."
    }
}

Write-Host ''
Write-Host "Done. Clients apply it at the next restart (gpupdate /force + restart)."
Write-Host "Check on a client:  gpresult /r /scope computer   and   C:\ProgramData\SOC\Baseline\status.json"
Write-Host "LAPS password:      Get-LapsADPassword -Identity <computer> -AsPlainText"
Write-Host "BitLocker key:      AD Users and Computers -> computer -> tab 'BitLocker Recovery'"
