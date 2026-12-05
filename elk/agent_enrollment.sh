#!/bin/bash
# ---------------------------------------------------------------
# agent_enrollment.sh - print ready-to-paste commands to install the
# Elastic Agent on Windows, Linux and macOS hosts and enroll them into
# this stack (policies from kibana_setup.sh).
#
# Usage: ./agent_enrollment.sh            -> all operating systems
#        ./agent_enrollment.sh windows    -> only one (windows|linux|macos)
#
# The output contains the enrollment token - treat it as a secret.
# The stack CA (public certificate) is embedded in the commands.
# ---------------------------------------------------------------
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

env_get() { grep -s "^$1=" .env | cut -d= -f2-; }
ELASTIC_PASSWORD="$(env_get ELASTIC_PASSWORD)"
VERSION="$(env_get STACK_VERSION)"
FLEET_URL="https://$(env_get ELASTIC_IP):8220"
KB="http://localhost:$(env_get KIBANA_PORT)"
CA_PEM="$(cat data/certs/ca/ca.crt)"
ONLY="${1:-all}"

token() {  # token <policy name>
  curl -s -u "elastic:${ELASTIC_PASSWORD}" "$KB/api/fleet/agent_policies?perPage=100" \
    | python3 -c "import sys,json; print(next(p['id'] for p in json.load(sys.stdin)['items'] if p['name']=='$1'))" \
    | xargs -I{} curl -s -u "elastic:${ELASTIC_PASSWORD}" "$KB/api/fleet/enrollment_api_keys?perPage=100&kuery=policy_id:{}" \
    | python3 -c "import sys,json; print(next(k['api_key'] for k in json.load(sys.stdin)['items'] if k['active']))"
}

if [[ "$ONLY" == all || "$ONLY" == windows ]]; then
cat <<EOF
==========================================================================
WINDOWS  (policy "Windows Endpoints") - PowerShell as Administrator
==========================================================================
\$ErrorActionPreference = 'Stop'; \$ProgressPreference = 'SilentlyContinue'
Set-Location \$env:TEMP
@'
${CA_PEM}
'@ | Set-Content -Encoding ascii .\\stack-ca.crt
New-Item -ItemType Directory -Force 'C:\\ProgramData\\ElasticStackCA' | Out-Null
Copy-Item .\\stack-ca.crt 'C:\\ProgramData\\ElasticStackCA\\ca.crt' -Force
Invoke-WebRequest -Uri https://artifacts.elastic.co/downloads/beats/elastic-agent/elastic-agent-${VERSION}-windows-x86_64.zip -OutFile elastic-agent.zip
Expand-Archive .\\elastic-agent.zip -DestinationPath . -Force
.\\elastic-agent-${VERSION}-windows-x86_64\\elastic-agent.exe install --non-interactive \`
  --url=${FLEET_URL} --enrollment-token=$(token "Windows Endpoints") \`
  --certificate-authorities='C:\\ProgramData\\ElasticStackCA\\ca.crt'

EOF
fi

if [[ "$ONLY" == all || "$ONLY" == linux ]]; then
cat <<EOF
==========================================================================
LINUX  (policy "Linux Endpoints") - as root / with sudo, x86_64
(ARM: replace x86_64 with arm64)
==========================================================================
set -e; cd /tmp
sudo mkdir -p /etc/elastic-stack-ca
sudo tee /etc/elastic-stack-ca/ca.crt >/dev/null <<'CA'
${CA_PEM}
CA
curl -fsSLO https://artifacts.elastic.co/downloads/beats/elastic-agent/elastic-agent-${VERSION}-linux-x86_64.tar.gz
tar xzf elastic-agent-${VERSION}-linux-x86_64.tar.gz
sudo ./elastic-agent-${VERSION}-linux-x86_64/elastic-agent install --non-interactive \\
  --url=${FLEET_URL} --enrollment-token=$(token "Linux Endpoints") \\
  --certificate-authorities=/etc/elastic-stack-ca/ca.crt

EOF
fi

if [[ "$ONLY" == all || "$ONLY" == macos ]]; then
cat <<EOF
==========================================================================
macOS  (policy "macOS Endpoints") - Terminal with an admin account
(Intel: replace aarch64 with x86_64)
==========================================================================
set -e; cd /tmp
sudo mkdir -p /Library/Application\\ Support/ElasticStackCA
sudo tee "/Library/Application Support/ElasticStackCA/ca.crt" >/dev/null <<'CA'
${CA_PEM}
CA
curl -fsSLO https://artifacts.elastic.co/downloads/beats/elastic-agent/elastic-agent-${VERSION}-darwin-aarch64.tar.gz
tar xzf elastic-agent-${VERSION}-darwin-aarch64.tar.gz
sudo ./elastic-agent-${VERSION}-darwin-aarch64/elastic-agent install --non-interactive \\
  --url=${FLEET_URL} --enrollment-token=$(token "macOS Endpoints") \\
  --certificate-authorities="/Library/Application Support/ElasticStackCA/ca.crt"

EOF
fi
