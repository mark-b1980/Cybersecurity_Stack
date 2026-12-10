#!/bin/bash
# ---------------------------------------------------------------
# agent_installers.sh - GLPI Agent installers for this GLPI server. Run by restart.sh.
#
# Usage: lib/agent_installers.sh
#
# data/enrollment/windows/  GLPI-Agent-<v>-x64.msi + install-glpi-agent-windows.ps1
#                           PowerShell as administrator, in that folder:
#                           powershell -ExecutionPolicy Bypass -File install-glpi-agent-windows.ps1
# data/enrollment/linux/    glpi-agent-<v>-linux-installer.pl + install-glpi-agent-linux.sh
#                           sudo bash install-glpi-agent-linux.sh   (Debian/Ubuntu/RHEL/SUSE, x86_64/arm64)
#                           + glpi-agent-<v>-x86_64.AppImage: self-contained fallback when the distribution
#                           packages can't be installed (derivatives, broken apt sources):
#                           sudo bash install-glpi-agent-linux.sh --appimage
# data/enrollment/macos/    GLPI-Agent-<v>_<arch>.pkg + glpi-agent-soc.cfg   (README 5.1)
# data/enrollment/baseline/ endpoint baseline (../endpoint_security/baseline) for this site:
#                           soc-baseline-windows.ps1 + soc-baseline.json (key escrow to this
#                           server for computers without AD / FileVault keys), soc-baseline-linux.sh,
#                           soc-baseline-macos.sh
#
# The scripts contain the server URL, the CA certificate and the inventory password
# (INVENTORY_USER / INVENTORY_PASSWORD from .env) - treat them as secrets (mode 600),
# delete copies on the hosts after the installation.
# Packages come from GitHub with the SHA-256 digests pinned in version.conf.
# ---------------------------------------------------------------
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # component folder (this script is in lib/)
cd "$SCRIPT_DIR"

set -a; . ./version.conf; . ./.env; set +a
URL="https://${SERVER_ADDRESS}:8443/"
CA_PEM="$(cat data/certs/ca.crt)"
OUT=data/enrollment
V="$GLPI_AGENT_VERSION"

fetch() {  # fetch <url> <sha256> -> data/cache/<file> (verified, downloaded once per version)
  local f="data/cache/$(basename "$1")"
  if ! echo "$2  $f" | sha256sum -c --status - 2>/dev/null; then
    echo "Downloading $(basename "$f") ..." >&2
    curl -fsSL -o "$f.part" "$1"
    echo "$2  $f.part" | sha256sum -c --status - \
      || { rm -f "$f.part"; echo "ERROR: SHA-256 of $(basename "$f") does not match version.conf" >&2; exit 1; }
    mv "$f.part" "$f"
  fi
  echo "$f"
}
MSI="$(fetch "$GLPI_AGENT_MSI_URL" "$GLPI_AGENT_MSI_SHA256")"
LIN="$(fetch "$GLPI_AGENT_LINUX_URL" "$GLPI_AGENT_LINUX_SHA256")"
APPIMG="$(fetch "$GLPI_AGENT_APPIMAGE_URL" "$GLPI_AGENT_APPIMAGE_SHA256")"
MAC_ARM="$(fetch "$GLPI_AGENT_MACOS_ARM64_URL" "$GLPI_AGENT_MACOS_ARM64_SHA256")"
MAC_X86="$(fetch "$GLPI_AGENT_MACOS_X86_64_URL" "$GLPI_AGENT_MACOS_X86_64_SHA256")"
# remove downloads of older versions
find data/cache -type f ! -name "$(basename "$MSI")" ! -name "$(basename "$LIN")" ! -name "$(basename "$APPIMG")" \
  ! -name "$(basename "$MAC_ARM")" ! -name "$(basename "$MAC_X86")" -delete

rm -rf "$OUT"/windows "$OUT"/linux "$OUT"/macos "$OUT"/baseline
mkdir -p "$OUT"/windows "$OUT"/linux "$OUT"/macos "$OUT"/baseline
cp "$MSI" "$OUT/windows/"; cp "$LIN" "$APPIMG" "$OUT/linux/"; cp "$MAC_ARM" "$MAC_X86" "$OUT/macos/"
cp data/certs/ca.crt "$OUT/macos/glpi-ca.crt"

# --- Windows -------------------------------------------------------------------
cat > "$OUT/windows/install-glpi-agent-windows.ps1" <<EOF
# GLPI Agent ${V} - Windows x64   server: ${URL}   created: $(date '+%Y-%m-%d %H:%M')
# PowerShell as administrator, in the folder that also contains $(basename "$MSI"):
#   powershell -ExecutionPolicy Bypass -File install-glpi-agent-windows.ps1
# Contains the inventory password - delete this file after the installation.
\$ErrorActionPreference = 'Stop'
\$msi = Join-Path \$PSScriptRoot '$(basename "$MSI")'
if (-not (Test-Path \$msi)) { throw "MSI not found next to this script: \$msi" }
\$caDir = 'C:\\ProgramData\\GLPI-Agent-CA'
New-Item -ItemType Directory -Force \$caDir | Out-Null
@'
${CA_PEM}
'@ | Set-Content -Encoding ascii "\$caDir\\ca.crt"
# no MSI log: PASSWORD is not a hidden MSI property and would be logged in clear text
\$msiArgs = @('/i', "\`"\$msi\`"", '/quiet', '/norestart',
  'SERVER=${URL}', "CA_CERT_FILE=\`"\$caDir\\ca.crt\`"",
  'USER=${INVENTORY_USER}', 'PASSWORD=${INVENTORY_PASSWORD}',
  'EXECMODE=1', 'NO_HTTPD=1', 'RUNNOW=1')
\$p = Start-Process msiexec.exe -ArgumentList \$msiArgs -Wait -PassThru
if (\$p.ExitCode -notin 0, 3010) { throw "msiexec failed with exit code \$(\$p.ExitCode)" }
Get-Service *glpi* | Format-Table Name, Status
Write-Host 'Done - the computer appears in GLPI (Assets -> Computers) within a few minutes.'
EOF

# --- Linux ---------------------------------------------------------------------
cat > "$OUT/linux/install-glpi-agent-linux.sh" <<EOF
#!/bin/bash
# GLPI Agent ${V} - Linux   server: ${URL}   created: $(date '+%Y-%m-%d %H:%M')
# Run as root in the folder that also contains $(basename "$LIN"):
#   sudo bash install-glpi-agent-linux.sh
# Without usable distribution packages (derivatives, broken apt sources), with $(basename "$APPIMG")
# in the same folder (self-contained: own Perl and libraries, x86_64):
#   sudo bash install-glpi-agent-linux.sh --appimage
# Contains the inventory password - delete this file after the installation.
set -euo pipefail
cd "\$(dirname "\$0")"
[ "\$(id -u)" -eq 0 ] || { echo "Run as root (sudo)."; exit 1; }
OPTS=(--server='${URL}' --ca-cert-file=/etc/glpi-agent-ca/ca.crt
      --user='${INVENTORY_USER}' --password='${INVENTORY_PASSWORD}' --no-httpd --service --runnow)
install -d -m 755 /etc/glpi-agent-ca
cat > /etc/glpi-agent-ca/ca.crt <<'CA'
${CA_PEM}
CA

if [ "\${1:-}" = --appimage ]; then
  # runs without FUSE: the AppImage extracts itself (service drop-in + wrappers below)
  export APPIMAGE_EXTRACT_AND_RUN=1
  chmod +x ./$(basename "$APPIMG")
  ./$(basename "$APPIMG") --install --silent "\${OPTS[@]}"
  for w in /usr/local/bin/glpi-agent /usr/local/bin/glpi-inventory /usr/local/bin/glpi-injector /usr/local/bin/glpi-netdiscovery /usr/local/bin/glpi-esx; do
    [ -f "\$w" ] && ! grep -q APPIMAGE_EXTRACT_AND_RUN "\$w" && sed -i '2i export APPIMAGE_EXTRACT_AND_RUN=1' "\$w"
  done
  install -d /etc/systemd/system/glpi-agent.service.d
  printf '[Service]\\nEnvironment=APPIMAGE_EXTRACT_AND_RUN=1\\n' > /etc/systemd/system/glpi-agent.service.d/soc-appimage.conf
  systemctl daemon-reload; systemctl restart glpi-agent || true
  systemctl --no-pager --lines=0 status glpi-agent || true
  echo "Done (AppImage) - the computer appears in GLPI (Assets -> Computers) within a few minutes."
  exit 0
fi

if ! command -v perl >/dev/null; then
  if command -v apt-get >/dev/null; then apt-get install -y perl; else dnf install -y perl || zypper -n install perl; fi
fi
# derivatives (Parrot, Kali, Mint ...): the installer only knows NAME debian / ubuntu / rpm distros
. /etc/os-release
FORCE=()
if ! [[ "\${NAME:-}" =~ [Dd]ebian|[Uu]buntu|[Rr]ed|[Cc]ent|[Ff]edora|[Ss][Uu][Ss][Ee]|[Aa]lma|[Rr]ocky|[Oo]racle ]]; then
  case " \${ID_LIKE:-} " in
    *" debian "*|*" ubuntu "*) FORCE=(--force --distro=debian) ;;
    *" rhel "*|*" fedora "*)   FORCE=(--force --distro=redhat) ;;
  esac
fi
perl ./$(basename "$LIN") --install --silent --no-question "\${FORCE[@]}" "\${OPTS[@]}"
systemctl --no-pager --lines=0 status glpi-agent || true
echo "Done - the computer appears in GLPI (Assets -> Computers) within a few minutes."
EOF

# --- macOS (config snippet, README 5.1) -----------------------------------------
cat > "$OUT/macos/glpi-agent-soc.cfg" <<EOF
# GLPI Agent configuration for this server - copy to /Applications/GLPI-Agent/etc/conf.d/
# and glpi-ca.crt to /Applications/GLPI-Agent/etc/ (README 5.1). Contains the inventory password.
server = ${URL}
ca-cert-file = /Applications/GLPI-Agent/etc/glpi-ca.crt
user = ${INVENTORY_USER}
password = ${INVENTORY_PASSWORD}
no-httpd = 1
EOF

# --- Endpoint baseline + key escrow config (README 5.4) ----------------------------
BL="$SCRIPT_DIR/../endpoint_security/baseline"
cp "$BL/soc-baseline-windows.ps1" "$BL/soc-baseline-linux.sh" "$BL/soc-baseline-macos.sh" "$OUT/baseline/"
python3 - "$OUT/baseline/soc-baseline.json" "${URL}soc-escrow" "$INVENTORY_USER" "$INVENTORY_PASSWORD" \
          data/certs/ca.crt data/keys/escrow.pub.pem <<'PYEOF'
import base64, json, subprocess, sys
out, url, user, pw, ca, pub = sys.argv[1:]
# public key as .NET XML (RSACryptoServiceProvider.FromXmlString works in Windows PowerShell 5.1)
run = lambda *a: subprocess.run(["openssl", "rsa", "-pubin", "-in", pub, "-noout", *a],
                                capture_output=True, text=True, check=True).stdout
mod = int(run("-modulus").split("=", 1)[1].strip(), 16)
exp = int(run("-text").split("Exponent:")[1].split()[0])
b64 = lambda n: base64.b64encode(n.to_bytes((n.bit_length() + 7) // 8, "big")).decode()
xml = f"<RSAKeyValue><Modulus>{b64(mod)}</Modulus><Exponent>{b64(exp)}</Exponent></RSAKeyValue>"
json.dump({"EscrowUrl": url, "EscrowUser": user, "EscrowPassword": pw, "EscrowCaPem": open(ca).read(),
           "EscrowPublicKeyXml": xml, "EscrowPublicKeyPem": open(pub).read(),   # PEM: macOS (openssl)
           "LapsException": ""}, open(out, "w"), indent=1)
PYEOF

find "$OUT" -type f -exec chmod 600 {} +
echo "GLPI Agent ${V} installers in $SCRIPT_DIR/$OUT:"
(cd "$OUT" && find . -type f | sort | sed 's|^\./|  |')
