#!/bin/bash
# ---------------------------------------------------------------
# agent_enrollment.sh - enrollment scripts for the Elastic Agent on Windows,
# Linux and macOS hosts (policies from kibana_setup.sh).
#
# Usage: lib/agent_enrollment.sh            -> (re)write the enrollment scripts to
#                                            data/enrollment/ (run by restart.sh)
#        lib/agent_enrollment.sh windows    -> print one script to the terminal
#                                            (windows | linux | macos)
#
# data/enrollment/enroll-windows.ps1   PowerShell as administrator:
#                                      powershell -ExecutionPolicy Bypass -File enroll-windows.ps1
# data/enrollment/enroll-linux.sh      sudo bash enroll-linux.sh   (x86_64 / arm64 detected)
# data/enrollment/enroll-macos.sh      sudo bash enroll-macos.sh   (Apple Silicon / Intel detected)
#
# The scripts contain the enrollment token and the stack CA - treat them as secrets
# (git-ignored, mode 600). They are re-created on every restart, so after a reinstall
# (new CA, new tokens) always use the new files.
# ---------------------------------------------------------------
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # component folder (this script is in lib/)
cd "$SCRIPT_DIR"

env_get() { grep -s "^$1=" .env | cut -d= -f2-; }
ELASTIC_PASSWORD="$(env_get ELASTIC_PASSWORD)"
VERSION="$(grep -s "^STACK_VERSION=" version.conf | cut -d= -f2-)"
FLEET_URL="https://$(env_get ELASTIC_IP):8220"
KB="http://localhost:$(env_get KIBANA_PORT)"
CA_PEM="$(cat data/certs/ca/ca.crt)"
OUT_DIR="data/enrollment"
ARTIFACTS="https://artifacts.elastic.co/downloads/beats/elastic-agent"

token() {  # token <policy name> -> active enrollment token of the policy
  curl -s -u "elastic:${ELASTIC_PASSWORD}" "$KB/api/fleet/agent_policies?perPage=100" \
    | python3 -c "import sys,json; print(next(p['id'] for p in json.load(sys.stdin)['items'] if p['name']=='$1'))" \
    | xargs -I{} curl -s -u "elastic:${ELASTIC_PASSWORD}" "$KB/api/fleet/enrollment_api_keys?perPage=100&kuery=policy_id:{}" \
    | python3 -c "import sys,json; print(next(k['api_key'] for k in json.load(sys.stdin)['items'] if k['active']))"
}

windows_script() {
cat <<EOF
# Elastic Agent enrollment - Windows (policy "Windows Endpoints")
# Stack: ${FLEET_URL}   created: $(date '+%Y-%m-%d %H:%M')   agent ${VERSION}
# Run in PowerShell as administrator:
#   powershell -ExecutionPolicy Bypass -File enroll-windows.ps1
\$ErrorActionPreference = 'Stop'; \$ProgressPreference = 'SilentlyContinue'
if (Test-Path 'C:\\Program Files\\Elastic\\Agent\\elastic-agent.exe') {
  Write-Host 'Elastic Agent is already installed. Check: & "C:\\Program Files\\Elastic\\Agent\\elastic-agent.exe" status'
  Write-Host 'To move it to this stack: uninstall it first (elastic-agent.exe uninstall), then run this script again.'
  exit 1
}
Set-Location \$env:TEMP
New-Item -ItemType Directory -Force 'C:\\ProgramData\\ElasticStackCA' | Out-Null
@'
${CA_PEM}
'@ | Set-Content -Encoding ascii 'C:\\ProgramData\\ElasticStackCA\\ca.crt'
Invoke-WebRequest -Uri ${ARTIFACTS}/elastic-agent-${VERSION}-windows-x86_64.zip -OutFile elastic-agent.zip
Expand-Archive .\\elastic-agent.zip -DestinationPath . -Force
.\\elastic-agent-${VERSION}-windows-x86_64\\elastic-agent.exe install --non-interactive \`
  --url=${FLEET_URL} --enrollment-token=$(token "Windows Endpoints") \`
  --certificate-authorities='C:\\ProgramData\\ElasticStackCA\\ca.crt'
\$rc = \$LASTEXITCODE
Remove-Item -Recurse -Force .\\elastic-agent.zip, .\\elastic-agent-${VERSION}-windows-x86_64
if (\$rc -ne 0) { Write-Host "elastic-agent install failed (exit \$rc)"; exit \$rc }
# the agent restarts after the enrollment - its status pipe needs a few seconds (else: "pipe ... not found")
for (\$i = 0; \$i -lt 12; \$i++) {
  Start-Sleep -Seconds 5
  & 'C:\\Program Files\\Elastic\\Agent\\elastic-agent.exe' status 2>\$null
  if (\$LASTEXITCODE -eq 0) { break }
}
exit 0   # installed and enrolled - the status above is information only
EOF
}

unix_script() {  # unix_script <linux|macos>
  local os="$1" policy ca_dir
  if [[ "$os" == linux ]]; then policy="Linux Endpoints"; ca_dir="/etc/elastic-stack-ca"
  else policy="macOS Endpoints"; ca_dir="/Library/Application Support/ElasticStackCA"; fi
cat <<EOF
#!/bin/bash
# Elastic Agent enrollment - ${os} (policy "${policy}")
# Stack: ${FLEET_URL}   created: $(date '+%Y-%m-%d %H:%M')   agent ${VERSION}
# Run as root:  sudo bash enroll-${os}.sh
set -euo pipefail
[[ \$EUID -eq 0 ]] || { echo "Run as root: sudo bash \$0"; exit 1; }
if command -v elastic-agent >/dev/null 2>&1 || [[ -e /opt/Elastic/Agent/elastic-agent || -e "/Library/Elastic/Agent/elastic-agent" ]]; then
  echo "Elastic Agent is already installed - check: sudo elastic-agent status"
  echo "To move it to this stack: sudo elastic-agent uninstall, then run this script again."
  exit 1
fi
# Leftover .deb / .rpm package (also half-removed, dpkg state "rc"): the installer then tries to
# use /usr/bin/elastic-agent of the package and fails with "Installed as a system package".
if { command -v dpkg >/dev/null && dpkg -l elastic-agent 2>/dev/null | grep -qE '^(ii|rc|iU|iF)'; } \
   || { command -v rpm >/dev/null && rpm -q elastic-agent >/dev/null 2>&1; }; then
  echo "An old elastic-agent package is registered on this host. Remove it completely, then run this script again:"
  echo "  sudo apt purge elastic-agent     (or: sudo rpm -e elastic-agent)"
  echo "  sudo rm -rf /etc/elastic-agent /var/lib/elastic-agent /usr/share/elastic-agent /var/log/elastic-agent /opt/Elastic/Agent"
  exit 1
fi
EOF
if [[ "$os" == linux ]]; then
cat <<'EOF'
case "$(uname -m)" in x86_64) ARCH=x86_64 ;; aarch64|arm64) ARCH=arm64 ;; *) echo "unsupported CPU $(uname -m)"; exit 1 ;; esac
PKG="elastic-agent-VERSION-linux-${ARCH}"
EOF
else
cat <<'EOF'
case "$(uname -m)" in arm64) ARCH=aarch64 ;; x86_64) ARCH=x86_64 ;; *) echo "unsupported CPU $(uname -m)"; exit 1 ;; esac
PKG="elastic-agent-VERSION-darwin-${ARCH}"
EOF
fi
cat <<EOF
cd /tmp
mkdir -p "${ca_dir}"
cat > "${ca_dir}/ca.crt" <<'CA'
${CA_PEM}
CA
curl -fsSLO "${ARTIFACTS}/\${PKG}.tar.gz"
tar xzf "\${PKG}.tar.gz"
"./\${PKG}/elastic-agent" install --non-interactive \\
  --url=${FLEET_URL} --enrollment-token=$(token "$policy") \\
  --certificate-authorities="${ca_dir}/ca.crt"
rm -rf "\${PKG}" "\${PKG}.tar.gz"
elastic-agent status || true
EOF
}

render() {  # render <os> -> script text
  case "$1" in
    windows) windows_script ;;
    linux|macos) unix_script "$1" | sed "s/VERSION/${VERSION}/" ;;
    *) echo "Usage: $0 [windows|linux|macos]" >&2; exit 1 ;;
  esac
}

if [[ $# -ge 1 ]]; then
  render "$1"
  exit 0
fi

mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"
umask 077
render windows > "$OUT_DIR/enroll-windows.ps1"
render linux   > "$OUT_DIR/enroll-linux.sh"
render macos   > "$OUT_DIR/enroll-macos.sh"
echo "Enrollment scripts written to $SCRIPT_DIR/$OUT_DIR (enroll-windows.ps1, enroll-linux.sh, enroll-macos.sh)"
