<#
.SYNOPSIS
  check_baseline_windows.ps1 - READ-ONLY check of a Windows host against the SOC baseline and the
  SOC enrollment: prints every setting with OK / WARN / FAIL. Changes nothing, writes no event.

.DESCRIPTION
  Baseline (same limits as soc-baseline-windows.ps1 - keep them in sync):
    screen lock (InactivityTimeoutSecs <= 900 - Windows locks the session itself, no screen saver needed),
    password rules, audit policy (USB / logons / account changes), BitLocker + key escrow, BitLocker PIN (laptops),
    LAPS, AppLocker (SOC policy, mode, Application Identity service), Windows updates (newest update
    <= 30 days) and pending restart (<= 7 days)
  Enrollment / SOC agents:
    stored -Skip list, enrollment log, scheduled tasks "SOC Enrollment" / "SOC Baseline",
    last baseline result, Elastic Agent (Fleet connection, certificate of the Fleet Server against
    the CA the agent trusts), Sysmon, Velociraptor, GLPI Agent, ports of the stack

  Run in PowerShell as administrator:
    powershell -ExecutionPolicy Bypass -File check_baseline_windows.ps1 [-Stack 192.168.2.15]
  -Stack: address of the SOC stack (default: read from the installed enrollment script).
  Exit code: 0 = no FAIL, 1 = at least one FAIL.
#>
[CmdletBinding()]
param([string]$Stack = '')
$ErrorActionPreference = 'Continue'
Set-StrictMode -Off   # missing registry values and XML attributes are normal on a host

# limits of soc-baseline-windows.ps1
$LockSeconds = 900; $MinPwLength = 12; $LockoutCount = 10

$Results = New-Object System.Collections.Generic.List[object]
function Add-Check([string]$Area, [string]$Check, [string]$State, [string]$Detail) {
    $Results.Add([pscustomobject]@{ Area = $Area; Check = $Check; State = $State; Detail = $Detail })
}
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Run as administrator - several settings can only be read with admin rights.' -ForegroundColor Red; exit 2
}
$cs = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
$IsDomain = [bool]$cs.PartOfDomain
$EnrollDir = Join-Path $env:ProgramData 'SOC\Enrollment'
$BaseDir   = Join-Path $env:ProgramData 'SOC\Baseline'
$Skip = @()
$sk = Get-ItemProperty 'HKLM:\SOFTWARE\SOC\Enrollment' -Name skip -ErrorAction SilentlyContinue
if ($sk) { $Skip = @("$($sk.skip)" -split '[, ]+' | Where-Object { $_ }) }
$Config = $null
if (Test-Path "$BaseDir\soc-baseline.json") { try { $Config = Get-Content -Raw "$BaseDir\soc-baseline.json" | ConvertFrom-Json } catch { } }
function Cfg([string]$n) { if ($Config -and $Config.PSObject.Properties[$n]) { $Config.$n } else { $null } }
$BSkip = @(@(Cfg 'Skip') | Where-Object { $_ })

# ============================== Baseline ===============================================
# --- screen lock ---
$v = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name InactivityTimeoutSecs -ErrorAction SilentlyContinue
$t = if ($v) { [int]$v.InactivityTimeoutSecs } else { 0 }
if ($t -gt 0 -and $t -le $LockSeconds) {
    $boot = $os.LastBootUpTime
    Add-Check 'Baseline' 'Screen lock (inactivity limit)' 'OK' "locks after $t s (max $LockSeconds) - takes effect after a restart; last boot $($boot.ToString('yyyy-MM-dd HH:mm'))"
} else { Add-Check 'Baseline' 'Screen lock (inactivity limit)' 'FAIL' "InactivityTimeoutSecs = $t (needed 1..$LockSeconds)" }
# --- password rules ---
$tmp = Join-Path $env:TEMP "soc-check-$PID.inf"
secedit /export /cfg $tmp /areas SECURITYPOLICY /quiet | Out-Null
$pol = @{}; foreach ($l in (Get-Content $tmp -ErrorAction SilentlyContinue)) { if ($l -match '^\s*(\w+)\s*=\s*(-?\d+)\s*$') { $pol[$Matches[1]] = [int]$Matches[2] } }
Remove-Item $tmp -Force -ErrorAction SilentlyContinue
$bad = @()
if ($pol['MinimumPasswordLength'] -lt $MinPwLength) { $bad += "min length $($pol['MinimumPasswordLength']) < $MinPwLength" }
if ($pol['LockoutBadCount'] -eq 0 -or $pol['LockoutBadCount'] -gt $LockoutCount) { $bad += "lockout threshold $($pol['LockoutBadCount']) (0 = never, max $LockoutCount)" }
if ($pol['MaximumPasswordAge'] -ne -1 -and $pol['MaximumPasswordAge'] -ne 0) { $bad += "passwords expire after $($pol['MaximumPasswordAge']) days" }
Add-Check 'Baseline' 'Password rules' $(if ($bad.Count) { 'FAIL' } else { 'OK' }) $(if ($bad.Count) { $bad -join '; ' } else { "min $($pol['MinimumPasswordLength']) chars, lockout after $($pol['LockoutBadCount']), no expiry" })
# --- audit policy ---
$audit = [ordered]@{ 'Plug and Play (USB)' = @('{0CCE9248-69AE-11D9-BED3-505054503030}', 1); 'Logon' = @('{0CCE9215-69AE-11D9-BED3-505054503030}', 3)
    'Special Logon' = @('{0CCE921B-69AE-11D9-BED3-505054503030}', 1); 'User Account Management' = @('{0CCE9235-69AE-11D9-BED3-505054503030}', 3)
    'Security Group Management' = @('{0CCE9237-69AE-11D9-BED3-505054503030}', 1) }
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
$miss = @()
$auditNow = Get-SocAuditValues
foreach ($n in $audit.Keys) {
    $val = $auditNow[$audit[$n][0].ToUpper()]
    if ($null -eq $val -or ($val -band $audit[$n][1]) -ne $audit[$n][1]) { $miss += $n }
}
Add-Check 'Baseline' 'Audit / USB logging' $(if ($miss.Count) { 'FAIL' } else { 'OK' }) $(if ($miss.Count) { 'not audited: ' + ($miss -join ', ') } else { 'USB, logons, admin logons, account / group changes' })
# --- BitLocker ---
$encSkipped = ($Skip -contains 'encryption') -or ($BSkip -contains 'encryption')
if (-not (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue)) {
    Add-Check 'Baseline' 'BitLocker' $(if ($encSkipped) { 'SKIP' } else { 'FAIL' }) 'BitLocker not available (Home edition?)'
} else {
    $bv = Get-BitLockerVolume -MountPoint $env:SystemDrive
    $rp = @($bv.KeyProtector | Where-Object { $_.KeyProtectorType -eq 'RecoveryPassword' })
    $escP = Get-ItemProperty 'HKLM:\SOFTWARE\SOC\Baseline' -Name EscrowedProtectors -ErrorAction SilentlyContinue
    $esc = if ($escP) { @($escP.EscrowedProtectors) } else { @() }
    $notEsc = @($rp | Where-Object { $esc -notcontains $_.KeyProtectorId })
    $d = "$($env:SystemDrive) $($bv.VolumeStatus) ($($bv.EncryptionPercentage) %), protection $($bv.ProtectionStatus), recovery passwords $($rp.Count), not escrowed $($notEsc.Count)"
    if ($encSkipped) { Add-Check 'Baseline' 'BitLocker' 'SKIP' "skipped on this host (-Skip encryption) - $d" }
    elseif ($bv.VolumeStatus -ne 'FullyDecrypted' -and $rp.Count -and -not $notEsc.Count) { Add-Check 'Baseline' 'BitLocker' 'OK' $d }
    else { Add-Check 'Baseline' 'BitLocker' 'FAIL' $d }
}
# --- BitLocker PIN on laptops / tablets (same detection as the baseline) ---
$pinMode = if (Cfg 'BitLockerPin') { "$(Cfg 'BitLockerPin')".ToLower() } else { 'laptops' }
$csx = Get-CimInstance Win32_ComputerSystem
$why = @()
if ("$($csx.Manufacturer) $($csx.Model)" -notmatch 'Virtual|VMware|KVM|QEMU|Xen|innotek|Parallels') {
    $ch = @(Get-CimInstance Win32_SystemEnclosure -ErrorAction SilentlyContinue | ForEach-Object { $_.ChassisTypes } |
            Where-Object { @(8, 9, 10, 11, 14, 30, 31, 32) -contains $_ })
    if ($ch.Count) { $why += "chassis type $($ch -join ',')" }
    if ($csx.PCSystemType -eq 2 -or $csx.PCSystemTypeEx -eq 8) { $why += 'firmware profile mobile' }
    if (@(Get-PnpDevice -Class Battery -PresentOnly -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -like 'ACPI\PNP0C0A*' }).Count) { $why += 'internal battery' }
}
$devTxt = if ($why.Count) { "laptop / tablet ($($why -join ', '))" } else { 'desktop / VM' }
if (-not $why.Count) { Add-Check 'Baseline' 'BitLocker PIN' 'OK' "$devTxt - TPM only is enough" }
elseif ($pinMode -eq 'off') { Add-Check 'Baseline' 'BitLocker PIN' 'SKIP' "$devTxt - off for this site (BITLOCKER_PIN=off)" }
elseif ($encSkipped) { Add-Check 'Baseline' 'BitLocker PIN' 'SKIP' "$devTxt - skipped on this host (-Skip encryption)" }
elseif (-not (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue)) { Add-Check 'Baseline' 'BitLocker PIN' 'FAIL' "$devTxt - BitLocker not available" }
else {
    $kpt = @((Get-BitLockerVolume -MountPoint $env:SystemDrive).KeyProtector | ForEach-Object { "$($_.KeyProtectorType)" })
    if ($kpt -contains 'TpmPin' -or $kpt -contains 'TpmPinStartupKey') { Add-Check 'Baseline' 'BitLocker PIN' 'OK' "$devTxt - pre-boot PIN set" }
    else { Add-Check 'Baseline' 'BitLocker PIN' 'FAIL' "$devTxt - no pre-boot PIN (protectors: $($kpt -join ', ')) - as admin: C:\ProgramData\SOC\Baseline\soc-baseline-windows.ps1 -SetBitLockerPin" }
}
# --- LAPS ---
$laps = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS' -Name BackupDirectory -ErrorAction SilentlyContinue
$admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) -join ', '
if ($laps -and @(1, 2) -contains [int]$laps.BackupDirectory) { Add-Check 'Baseline' 'Local admin password (LAPS)' 'OK' "Windows LAPS -> $(if ([int]$laps.BackupDirectory -eq 2) { 'AD' } else { 'Entra ID' }); admins: $admins" }
elseif (-not $IsDomain -and (Cfg 'LapsException')) { Add-Check 'Baseline' 'Local admin password (LAPS)' 'OK' "exception: $(Cfg 'LapsException'); admins: $admins" }
else { Add-Check 'Baseline' 'Local admin password (LAPS)' 'FAIL' "no LAPS policy$(if (-not $IsDomain) { ' and no documented exception' }); admins: $admins" }
# --- AppLocker ---
$alSkipped = ($Skip -contains 'applocker') -or ($BSkip -contains 'applocker')
$alMode = if (Cfg 'AppLockerMode') { Cfg 'AppLockerMode' } else { 'Enforce' }
if (-not (Get-Command Get-AppLockerPolicy -ErrorAction SilentlyContinue)) {
    Add-Check 'Baseline' 'AppLocker' $(if ($alSkipped) { 'SKIP' } else { 'FAIL' }) 'AppLocker not available (Home edition?)'
} else {
    $eff = $null; try { $eff = [xml](Get-AppLockerPolicy -Effective -Xml) } catch { }
    $soc = 0; $modes = @()
    if ($eff) { foreach ($rc in @($eff.SelectNodes('//RuleCollection'))) {
        $modes += "$($rc.GetAttribute('Type'))=$($rc.GetAttribute('EnforcementMode'))"
        $soc += @($rc.ChildNodes | Where-Object { $_ -is [Xml.XmlElement] -and $_.GetAttribute('Description') -eq 'SOC baseline' }).Count } }
    $svc = Get-CimInstance Win32_Service -Filter "Name='AppIDSvc'" -ErrorAction SilentlyContinue
    $svcTxt = if ($svc) { "AppIDSvc $($svc.State)/$($svc.StartMode)" } else { 'AppIDSvc missing' }
    $d = "$soc SOC rules; $($modes -join ', '); $svcTxt"
    if ($alSkipped -or $alMode -eq 'Off') { Add-Check 'Baseline' 'AppLocker' 'SKIP' "skipped on this host / off for the site$(if ($soc) { ' - but SOC rules still active!' }) - $d" }
    else {
        $want = if ($alMode -eq 'Audit') { 'AuditOnly' } else { 'Enabled' }
        $ok = $soc -gt 0 -and $svc -and $svc.State -eq 'Running' -and @($modes | Where-Object { $_ -match '^(Exe|Script|Msi|Appx)=' -and $_ -notmatch "=$want$" }).Count -eq 0
        Add-Check 'Baseline' 'AppLocker' $(if ($ok) { 'OK' } else { 'FAIL' }) "mode $alMode - $d"
    }
}

# --- Windows updates + pending restart (same limits as the baseline) ---
$updMax = if ([int](Cfg 'UpdateMaxDays') -gt 0) { [int](Cfg 'UpdateMaxDays') } else { 30 }
$rbMax  = if ([int](Cfg 'RebootMaxDays') -gt 0) { [int](Cfg 'RebootMaxDays') } else { 7 }
$lastUpd = $null; $lastWhat = ''
foreach ($h in @(Get-HotFix -ErrorAction SilentlyContinue)) {
    $d = $null; try { $d = [datetime]$h.InstalledOn } catch { }
    if ($d -and (-not $lastUpd -or $d -gt $lastUpd)) { $lastUpd = $d; $lastWhat = "$($h.HotFixID)" }
}
if ($os.InstallDate -and (-not $lastUpd -or $os.InstallDate -gt $lastUpd)) { $lastUpd = $os.InstallDate; $lastWhat = "feature update / installation (build $($os.BuildNumber))" }
if ($lastUpd) {
    $age = [int][math]::Floor(((Get-Date) - $lastUpd).TotalDays)
    Add-Check 'Baseline' 'Windows updates' $(if ($age -le $updMax) { 'OK' } else { 'FAIL' }) "newest $lastWhat on $($lastUpd.ToString('yyyy-MM-dd')) ($age days, max $updMax)"
} else { Add-Check 'Baseline' 'Windows updates' 'FAIL' 'no installed update found (Get-HotFix)' }
$pending = @()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending += 'Windows Update' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending += 'component servicing' }
if ($pending.Count) {
    $since = $null
    $p = Get-ItemProperty 'HKLM:\SOFTWARE\SOC\Baseline' -Name RebootPendingSince -ErrorAction SilentlyContinue
    if ($p) { try { $since = [datetime]::ParseExact($p.RebootPendingSince, 'o', [Globalization.CultureInfo]::InvariantCulture) } catch { } }
    if ($since -and $since -ge $os.LastBootUpTime) {
        $pd = [int][math]::Floor(((Get-Date) - $since).TotalDays)
        Add-Check 'Baseline' 'Pending restart' $(if ($pd -le $rbMax) { 'WARN' } else { 'FAIL' }) "needed by $($pending -join ' + ') since $($since.ToString('yyyy-MM-dd')) ($pd days, max $rbMax)"
    } else { Add-Check 'Baseline' 'Pending restart' 'WARN' "needed by $($pending -join ' + ') (first seen by the next baseline run)" }
} else { Add-Check 'Baseline' 'Pending restart' 'OK' "none (last start $($os.LastBootUpTime.ToString('yyyy-MM-dd')))" }

# ============================== Enrollment / agents ====================================
Add-Check 'Enrollment' 'Stored -Skip' 'INFO' $(if ($Skip.Count) { $Skip -join ',' } else { 'none' })
foreach ($tn in 'SOC Enrollment', 'SOC Baseline') {
    $task = Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue
    if (-not $task) { Add-Check 'Enrollment' "Task '$tn'" 'FAIL' 'not registered'; continue }
    $i = $task | Get-ScheduledTaskInfo
    $rc = '0x{0:X}' -f $i.LastTaskResult
    $st = if (@(0, 1) -contains $i.LastTaskResult -or $i.LastTaskResult -eq 0x41303) { 'OK' } else { 'WARN' }   # 1 = baseline not compliant, 0x41303 = not run yet
    Add-Check 'Enrollment' "Task '$tn'" $st "last run $($i.LastRunTime), result $rc, next $($i.NextRunTime)"
}
$log = Join-Path $EnrollDir 'enroll.log'
if (Test-Path $log) {
    $last = @(Get-Content $log -Tail 400)
    $err = @($last | Where-Object { $_ -match 'FAIL|ERROR|error|exit [1-9]' } | Select-Object -Last 3)
    $tail = @($last | Select-Object -Last 1)
    Add-Check 'Enrollment' 'enroll.log' $(if ($err.Count) { 'WARN' } else { 'OK' }) ("last: $($tail -join '')" + $(if ($err.Count) { ' | errors: ' + ($err -join ' | ') } else { '' }))
} else { Add-Check 'Enrollment' 'enroll.log' 'FAIL' "$log missing - host never enrolled?" }
$ev = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SOC-Baseline'; Id = 1002 } -MaxEvents 1 -ErrorAction SilentlyContinue
if ($ev) { Add-Check 'Enrollment' 'Last baseline run' $(if ($ev.Message -match 'NOT COMPLIANT') { 'WARN' } else { 'OK' }) "$($ev.TimeCreated): $(($ev.Message -split "`r?`n")[0])" }
else { Add-Check 'Enrollment' 'Last baseline run' 'FAIL' 'no SOC-Baseline event 1002 - baseline never ran' }
$blErr = Get-Content (Join-Path $env:ProgramData 'SOC\Baseline\last-error.txt') -Raw -ErrorAction SilentlyContinue
if ($blErr) { Add-Check 'Enrollment' 'Baseline crashed' 'FAIL' "$("$blErr".Trim())" }

function Svc([string]$Name, [string]$Label) {
    $s = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
    if (-not $s) { Add-Check 'Agents' $Label 'FAIL' "service $Name not installed"; return $null }
    Add-Check 'Agents' $Label $(if ($s.State -eq 'Running') { 'OK' } else { 'FAIL' }) "service $Name $($s.State) / $($s.StartMode) - $($s.PathName)"
    return $s
}
# stack address: parameter, else from the installed enrollment script
if (-not $Stack -and (Test-Path "$EnrollDir\enroll.ps1")) {
    $m = Select-String -Path "$EnrollDir\enroll.ps1" -Pattern "^\`$BaseUrl\s*=\s*'https://([^/:']+):8443" | Select-Object -First 1
    if ($m) { $Stack = $m.Matches[0].Groups[1].Value }
}
# --- Elastic Agent ---
$ea = 'C:\Program Files\Elastic\Agent\elastic-agent.exe'
$null = Svc 'Elastic Agent' 'Elastic Agent'
if (Test-Path $ea) {
    $ver = (Get-Item $ea).VersionInfo.ProductVersion
    $inst = (Get-Item $ea).CreationTime
    $out = (& $ea status 2>&1 | Out-String)
    $fleet = ($out -split "`r?`n" | Where-Object { $_ -match 'fleet' -or $_ -match 'status:' } | Select-Object -First 4) -join ' / '
    $bad = $out -match 'FAILED|DEGRADED|x509|certificate|unknown authority|connection refused|timeout'
    Add-Check 'Agents' 'Elastic Agent status' $(if ($bad) { 'FAIL' } else { 'OK' }) "version $ver, installed $($inst.ToString('yyyy-MM-dd')) - $($fleet -replace '\s+', ' ')"
}
# --- Fleet Server certificate against the CA the agent trusts (fails after an ELK reinstall) ---
$caFile = 'C:\ProgramData\ElasticStackCA\ca.crt'
if ($Stack -and (Test-Path $caFile)) {
    if (-not ('SocCheckTls' -as [type])) {
        Add-Type -TypeDefinition @'
using System.Net.Security; using System.Security.Cryptography.X509Certificates;
public static class SocCheckTls {
    public static X509Certificate2 Leaf;
    public static bool Keep(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) { Leaf = new X509Certificate2(c); return true; }
}
'@
    }
    try {
        $tcp = New-Object Net.Sockets.TcpClient; $iar = $tcp.BeginConnect($Stack, 8220, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne(5000)) { throw 'TCP 8220 not reachable' }
        $tcp.EndConnect($iar)
        $ssl = New-Object Net.Security.SslStream($tcp.GetStream(), $false, [Delegate]::CreateDelegate([Net.Security.RemoteCertificateValidationCallback], [SocCheckTls].GetMethod('Keep')))
        $ssl.AuthenticateAsClient($Stack); $ssl.Close(); $tcp.Close()
        $ca = New-Object Security.Cryptography.X509Certificates.X509Certificate2($caFile)
        $ch = New-Object Security.Cryptography.X509Certificates.X509Chain
        $ch.ChainPolicy.RevocationMode = 'NoCheck'; $ch.ChainPolicy.VerificationFlags = 'AllowUnknownCertificateAuthority'
        $null = $ch.ChainPolicy.ExtraStore.Add($ca)
        $okChain = $ch.Build([SocCheckTls]::Leaf) -and $ch.ChainElements[$ch.ChainElements.Count - 1].Certificate.Thumbprint -eq $ca.Thumbprint
        Add-Check 'Agents' 'Fleet Server certificate' $(if ($okChain) { 'OK' } else { 'FAIL' }) $(if ($okChain) { "signed by the CA the agent trusts (CA from $($ca.NotBefore.ToString('yyyy-MM-dd')))" } else {
            "NOT signed by the agent's CA (agent CA from $($ca.NotBefore.ToString('yyyy-MM-dd')), server cert from $(([SocCheckTls]::Leaf).NotBefore.ToString('yyyy-MM-dd'))) - stack was reinstalled: elastic-agent.exe uninstall --force --skip-fleet-audit, then enroll again" })
    } catch { Add-Check 'Agents' 'Fleet Server certificate' 'FAIL' "$Stack`:8220 - $($_.Exception.Message)" }
} elseif (-not (Test-Path $caFile)) { Add-Check 'Agents' 'Fleet Server certificate' 'WARN' "$caFile missing (agent not installed by the SOC enrollment?)" }
# --- Sysmon, Velociraptor, GLPI ---
# Sysmon: Sysmon64 from Sysinternals, or on newer Windows 11 builds the built-in Sysmon (service "Sysmon",
# System32\sysmon.exe) - the enrollment configures either one
$sms = @(Get-CimInstance Win32_Service -Filter "Name LIKE 'Sysmon%'" -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike '*Drv' })
$sm = $null
if (-not $sms.Count) { Add-Check 'Agents' 'Sysmon' 'FAIL' 'no Sysmon service (Sysmon64 / Sysmon) installed' }
foreach ($x in $sms) {
    Add-Check 'Agents' 'Sysmon' $(if ($x.State -eq 'Running') { 'OK' } else { 'FAIL' }) "service $($x.Name) $($x.State) / $($x.StartMode) - $($x.PathName)$(if ($x.PathName -match '\\system32\\sysmon\.exe') { ' (built into Windows - preferred by the enrollment)' })"
    if ($x.State -eq 'Running') { $sm = $x }
}
if ($sm) {
    $n = @(Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 1 -ErrorAction SilentlyContinue)
    Add-Check 'Agents' 'Sysmon events' $(if ($n.Count) { 'OK' } else { 'WARN' }) $(if ($n.Count) { "newest event $($n[0].TimeCreated)" } else { 'no events in Microsoft-Windows-Sysmon/Operational' })
}
$null = Svc 'Velociraptor' 'Velociraptor'
$null = Svc 'glpi-agent' 'GLPI Agent'
# --- network to the stack ---
if ($Stack) {
    foreach ($p in @(@(8220, 'Fleet Server'), @(9200, 'Elasticsearch (agent data)'), @(8000, 'Velociraptor frontend'), @(8443, 'GLPI / enrollment'))) {
        $c = New-Object Net.Sockets.TcpClient; $ok = $false
        try { $iar = $c.BeginConnect($Stack, $p[0], $null, $null); $ok = $iar.AsyncWaitHandle.WaitOne(3000) -and $c.Connected } catch { }
        $c.Close()
        Add-Check 'Network' "$Stack`:$($p[0])" $(if ($ok) { 'OK' } else { 'FAIL' }) $p[1]
    }
} else { Add-Check 'Network' 'Stack address' 'WARN' 'unknown - run with -Stack <IP of the SOC stack>' }

# ============================== Report =================================================
Write-Host "`nSOC baseline check - $env:COMPUTERNAME ($($os.Caption) $($os.Version)) - $(Get-Date -Format 'yyyy-MM-dd HH:mm')$(if ($IsDomain) { " - domain $($cs.Domain)" })`n"
$color = @{ OK = 'Green'; FAIL = 'Red'; WARN = 'Yellow'; SKIP = 'Cyan'; INFO = 'Gray' }
foreach ($r in $Results) {
    Write-Host ('[{0,-4}] ' -f $r.State) -ForegroundColor $color[$r.State] -NoNewline
    Write-Host ('{0,-11} {1,-34} {2}' -f $r.Area, $r.Check, $r.Detail)
}
$f = @($Results | Where-Object { $_.State -eq 'FAIL' }).Count; $w = @($Results | Where-Object { $_.State -eq 'WARN' }).Count
Write-Host "`n$f FAIL, $w WARN"
if ($f) { exit 1 } else { exit 0 }
