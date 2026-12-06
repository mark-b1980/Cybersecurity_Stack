<#
  SOC endpoint enrollment - Windows 10/11, Windows Server 2016+   (CLIENT_ENROLLMENT_HANDBOOK.md)

  TEMPLATE: build_bundle.sh fills in the stack address, login and CA and serves the result at
  https://<stack>:8443/enroll/windows/enroll.ps1 (GLPI proxy, inventory login).

  Installs what is missing and updates what changed (idempotent):
    site CA certificates (pfSense CA ...) -> Elastic Agent (Fleet) -> Velociraptor -> GLPI Agent
    -> Sysmon (+ config) -> hardening (ASR, additional_hardening.ps1) -> baseline (soc-baseline-windows.ps1)
  and registers the scheduled task "SOC Enrollment" (at startup + daily), which downloads the newest
  version of this script from the stack and runs it again -> new hosts, removed agents, new versions
  and config changes are handled without any action.

  Run once as administrator (no AD), or as GPO startup script (AD, New-SocBaselineGpo.ps1 -EnrollScript):
    powershell -ExecutionPolicy Bypass -File enroll.ps1 [-Skip elastic,velociraptor,glpi,sysmon,hardening,baseline,encryption]
  -Skip leaves components out on this host ('encryption' = baseline without BitLocker). It is stored
  (registry) and used by every later run, also the daily task; -Skip none removes it.
  Contains the inventory login - keep it to administrators, delete copies after the run.
  Log: C:\ProgramData\SOC\Enrollment\enroll.log   Event log: Application, source SOC-Enrollment
  (2000 = OK, 2001 = a component failed -> SIEM rule "SOC - Endpoint baseline not met").
#>
[CmdletBinding()]
param([string[]]$Skip = @(), [switch]$NoSelfUpdate)
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'

$BaseUrl  = '__BASE_URL__'          # https://<stack>:8443/enroll/windows/
$User     = '__USER__'
$Password = '__PASSWORD__'
$CaPem    = @'
__CA_PEM__
'@
$Built    = '__BUILT__'

$Dir   = Join-Path $env:ProgramData 'SOC\Enrollment'
$Files = Join-Path $Dir 'files'
$Reg   = 'HKLM:\SOFTWARE\SOC\Enrollment'
$Src   = 'SOC-Enrollment'

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run as administrator.' }
New-Item -ItemType Directory -Force -Path $Files | Out-Null
& icacls.exe $Dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
$log = Join-Path $Dir 'enroll.log'
if ((Test-Path $log) -and (Get-Item $log).Length -gt 2MB) { Move-Item $log "$log.old" -Force }
function Log([string]$m) { $l = "$(Get-Date -Format 's') $m"; Write-Host $l; Add-Content -Path $log -Value $l }

# --- HTTPS to the stack: trust only the stack CA (compiled check - see soc-baseline-windows.ps1) ---
if (-not ('SocEnrollTls' -as [type])) {
    Add-Type -TypeDefinition @'
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class SocEnrollTls {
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
[SocEnrollTls]::Ca = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, [Convert]::FromBase64String(($CaPem -replace '-----[^-]+-----', '' -replace '\s', '')))
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
function Get-Url([string]$Name, [string]$OutFile) {
    $req = [Net.HttpWebRequest]::Create($BaseUrl + $Name)
    $req.Timeout = 600000
    $req.Headers['Authorization'] = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("${User}:${Password}"))
    $req.ServerCertificateValidationCallback = [Delegate]::CreateDelegate([Net.Security.RemoteCertificateValidationCallback], [SocEnrollTls].GetMethod('Validate'))
    $resp = $req.GetResponse()
    try {
        $in = $resp.GetResponseStream()
        if ($OutFile) { $out = [IO.File]::Create($OutFile); try { $in.CopyTo($out) } finally { $out.Close() }; return $OutFile }
        $sr = New-Object IO.StreamReader($in); return $sr.ReadToEnd()
    } finally { $resp.Close() }
}
function Get-Sha([string]$Path) { (Get-FileHash -Algorithm SHA256 $Path).Hash.ToLower() }
function Get-File([string]$Name) {   # download into files\ unless the local copy already matches the manifest
    $sha = $Manifest.files.$Name
    if (-not $sha) { throw "$Name is not in the bundle (component not installed on the stack?)" }
    $path = Join-Path $Files $Name
    if ((Test-Path $path) -and (Get-Sha $path) -eq $sha) { return $path }
    New-Item -ItemType Directory -Force -Path (Split-Path $path) | Out-Null
    Get-Url $Name "$path.part" | Out-Null
    if ((Get-Sha "$path.part") -ne $sha) { Remove-Item "$path.part" -Force; throw "SHA-256 of $Name does not match the manifest" }
    Move-Item "$path.part" $path -Force
    return $path
}
function Get-Done([string]$C) { (Get-ItemProperty -Path $Reg -Name $C -ErrorAction SilentlyContinue).$C }
function Set-Done([string]$C, [string]$V) {
    if (-not (Test-Path $Reg)) { New-Item -Path $Reg -Force | Out-Null }
    Set-ItemProperty -Path $Reg -Name $C -Value $V
}

Log "=== SOC enrollment (bundle $Built) on $env:COMPUTERNAME"
$Manifest = Get-Url 'manifest.json' $null | ConvertFrom-Json

# --- self-update: always run the newest enroll.ps1 from the stack (installed copy in ProgramData) ---
$installed = Join-Path $Dir 'enroll.ps1'
# -Skip is stored for the later runs (scheduled task); without -Skip the stored list applies
$Skip = @($Skip | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToLower() } | Where-Object { $_ })
if ($PSBoundParameters.ContainsKey('Skip')) {
    $Skip = @($Skip | Where-Object { $_ -ne 'none' })
    $valid = @($Manifest.site.components -split '\s+') + 'encryption'
    foreach ($s in $Skip) { if ($valid -notcontains $s) { throw "-Skip: unknown component '$s' (valid: $($valid -join ', '), none)" } }
    Set-Done 'skip' ($Skip -join ',')
} else {
    $Skip = @("$(Get-Done 'skip')" -split ',' | Where-Object { $_ })
}
if ($Skip.Count) { Log "Skipped on this host: $($Skip -join ', ')  (change: -Skip ... / -Skip none)" }
if (-not $NoSelfUpdate) {
    $new = Get-File 'enroll.ps1'
    $self = $MyInvocation.MyCommand.Path
    $updated = $false
    if (-not (Test-Path $installed) -or (Get-Sha $installed) -ne (Get-Sha $new)) { Copy-Item $new $installed -Force; $updated = $true }
    if ($self -ne $installed -or $updated) {          # started from another copy, or this copy was just replaced
        $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $installed, '-NoSelfUpdate')   # stored -Skip applies
        & powershell.exe @a
        exit $LASTEXITCODE
    }
}

$Components = @($Manifest.site.components -split '\s+' | Where-Object { $_ -and $Skip -notcontains $_ })
$Failed = @()
function Step([string]$Name, [scriptblock]$Body) {
    if ($Components -notcontains $Name) { return }
    try { & $Body } catch { $script:Failed += $Name; Log "FAILED $Name - $($_.Exception.Message)" }
}

# --- site CA certificates (pfSense CA ...) -------------------------------------------------------
foreach ($ca in @($Manifest.site_ca)) {
    if (-not $ca) { continue }
    try {
        $p = Get-File $ca
        $c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($p)
        if (-not (Get-ChildItem Cert:\LocalMachine\Root | Where-Object Thumbprint -eq $c.Thumbprint)) {
            Import-Certificate -FilePath $p -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
            Log "CA certificate trusted: $($c.Subject)"
        }
    } catch { $Failed += 'ca'; Log "FAILED ca $ca - $($_.Exception.Message)" }
}

# --- Elastic Agent (updates afterwards from Kibana Fleet) --------------------------------------
Step 'elastic' {
    if (Test-Path 'C:\Program Files\Elastic\Agent\elastic-agent.exe') { return }
    Log 'Installing Elastic Agent ...'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Get-File 'elastic-enroll.ps1')
    if ($LASTEXITCODE -ne 0) { throw "elastic-enroll.ps1 exit $LASTEXITCODE" }
}

# --- Velociraptor (MSI with the server config; new MSI = update) --------------------------------
Step 'velociraptor' {
    $msi = Get-File 'velociraptor.msi'; $sha = Get-Sha $msi
    if ((Get-Service Velociraptor -ErrorAction SilentlyContinue) -and (Get-Done 'velociraptor') -eq $sha) { return }
    Log 'Installing / updating Velociraptor ...'
    $p = Start-Process msiexec.exe -ArgumentList @('/i', "`"$msi`"", '/quiet', '/norestart') -Wait -PassThru
    if ($p.ExitCode -notin 0, 3010) { throw "msiexec exit $($p.ExitCode)" }
    Set-Done 'velociraptor' $sha
}

# --- GLPI Agent ----------------------------------------------------------------------------------
Step 'glpi' {
    $msi = Get-File $Manifest.site.glpi_msi; $script = Get-File 'install-glpi-agent-windows.ps1'; $sha = Get-Sha $msi
    if ((Get-Service glpi-agent -ErrorAction SilentlyContinue) -and (Get-Done 'glpi') -eq $sha) { return }
    Log 'Installing / updating GLPI Agent ...'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script
    if ($LASTEXITCODE -ne 0) { throw "install-glpi-agent-windows.ps1 exit $LASTEXITCODE" }
    Set-Done 'glpi' $sha
}

# --- Sysmon (binary from Microsoft - signature checked; config from the repo) ----------------------
Step 'sysmon' {
    $exe = Get-File 'Sysmon64.exe'; $cfg = Get-File 'sysmon-config.xml'
    $sig = Get-AuthenticodeSignature $exe
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw 'Sysmon64.exe is not signed by Microsoft' }
    $state = "$(Get-Sha $exe)|$(Get-Sha $cfg)"
    $svc = Get-Service Sysmon64 -ErrorAction SilentlyContinue
    if ($svc -and (Get-Done 'sysmon') -eq $state) { return }
    $exeSha = (Get-Done 'sysmon') -replace '\|.*', ''
    if ($svc -and $exeSha -and $exeSha -ne (Get-Sha $exe)) { Log 'Updating Sysmon binary ...'; & $exe -u force | Out-Null; $svc = $null }
    if ($svc) { Log 'Updating Sysmon config ...'; & $exe -c $cfg | Out-Null }
    else      { Log 'Installing Sysmon ...';     & $exe -accepteula -i $cfg | Out-Null }
    if ($LASTEXITCODE -ne 0) { throw "Sysmon64.exe exit $LASTEXITCODE" }
    Set-Done 'sysmon' $state
}

# --- Hardening: ASR rules + additional hardening (idempotent, every run) ---------------------------
Step 'hardening' {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Get-File 'Activate_top_ASR_rules.ps1') -Mode $Manifest.site.asr_mode | Out-Null
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Get-File 'additional_hardening.ps1') | Out-Null
    if ((Get-Done 'hardening') -ne $Manifest.site.asr_mode) { Log "Hardening applied (ASR $($Manifest.site.asr_mode))"; Set-Done 'hardening' $Manifest.site.asr_mode }
}

# --- Baseline (screen lock, passwords, BitLocker + key escrow, USB / admin logon audit, LAPS) ------
Step 'baseline' {
    $bl = Get-File 'soc-baseline-windows.ps1'; $cfg = Get-File 'soc-baseline.json'
    $bskip = if ($Skip -contains 'encryption') { 'encryption' } else { 'none' }
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $bl -ConfigFile $cfg -Skip $bskip | Out-Null
    # exit 1 = not compliant: reported by the baseline itself (event 1001), not an enrollment failure
}

# --- scheduled task: at startup + daily -----------------------------------------------------------
$action  = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$installed`""
$startup = New-ScheduledTaskTrigger -AtStartup; $startup.Delay = 'PT5M'
$daily   = New-ScheduledTaskTrigger -Daily -At '11:00'
Register-ScheduledTask -TaskName 'SOC Enrollment' -Action $action -Trigger $startup, $daily -Force `
    -Principal (New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest) `
    -Settings (New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 1)) | Out-Null

# --- report (event only when the state changes) ----------------------------------------------------
if (-not [Diagnostics.EventLog]::SourceExists($Src)) { New-EventLog -LogName Application -Source $Src }
$state = ($Failed | Sort-Object -Unique) -join ','
if ((Get-Done 'last_state') -ne $state -or -not (Test-Path $Reg)) {
    if ($Failed.Count) { Write-EventLog -LogName Application -Source $Src -EventId 2001 -EntryType Warning -Message "SOC enrollment NOT COMPLETE: failed $state - see $log" }
    else               { Write-EventLog -LogName Application -Source $Src -EventId 2000 -EntryType Information -Message "SOC enrollment complete (bundle $Built): $($Components -join ', ')" }
    Set-Done 'last_state' $state
}
# status of every run (event 2002, information - no alert): read by scripts/hunt-endpoint-compliance.py
$status = if ($Failed.Count) { "NOT COMPLETE: failed $state" } else { "complete (bundle $Built)" }
if ($Skip.Count) { $status += " - skipped on this host: $($Skip -join ',')" }
Write-EventLog -LogName Application -Source $Src -EventId 2002 -EntryType Information -Message "SOC enrollment status: $status"
if ($Failed.Count) { Log "Done with errors: $state"; exit 1 }
Log 'Done - all components installed and up to date.'
exit 0
