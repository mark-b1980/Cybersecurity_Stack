#!/bin/bash
# ---------------------------------------------------------------
# build_bundle.sh - builds the endpoint enrollment bundle of this site and publishes it at
#   https://<stack>:8443/enroll/{windows,linux,macos}/   (GLPI proxy, login = GLPI inventory user)
#
# Collects the installers the components already create, plus the repo's endpoint files:
#   elk/data/enrollment/            Elastic Agent enrollment scripts (token + CA)
#   velociraptor/data/enrollment/   repacked MSI, deb, rpm
#   glpi/data/enrollment/           GLPI Agent installers, baseline config (BitLocker key escrow)
#   endpoint_security/              Sysmon configs, ASR + hardening scripts, baseline scripts
#   enrollment/site/                site files (git-ignored): enroll.conf, ca/*.crt (pfSense CA ...)
#   Sysmon64.exe                    downloaded from Microsoft (cached 7 days, signature checked by the client)
# and fills the orchestrators enroll-{windows.ps1,linux.sh,macos.sh} with the stack address, login and CA.
#
# Run by glpi/restart.sh, elk/restart.sh, velociraptor/restart.sh and update_stack.sh - enrolled hosts
# pick up the changes at their next daily run. Prints the enrollment commands (CLIENT_ENROLLMENT_HANDBOOK.md 2).
# Usage: enrollment/build_bundle.sh [--quiet]
# ---------------------------------------------------------------
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(dirname "$SCRIPT_DIR")"
QUIET=0; [[ "${1:-}" == "--quiet" ]] && QUIET=1
GLPI="$REPO/glpi"
if [[ ! -f "$GLPI/.env" || ! -f "$GLPI/data/certs/ca.crt" ]]; then
  echo "Enrollment bundle: GLPI is not installed - the bundle is served by the GLPI proxy, nothing built."
  exit 0
fi
env_get() { { grep -s "^$2=" "$1" || true; } | tail -n1 | cut -d= -f2-; }
SERVER="$(env_get "$GLPI/.env" SERVER_ADDRESS)"
USER_="$(env_get "$GLPI/.env" INVENTORY_USER)"
PASS="$(env_get "$GLPI/.env" INVENTORY_PASSWORD)"
# site settings: enrollment/site/enroll.conf (git-ignored), defaults from enroll.conf.sample
CONF="$SCRIPT_DIR/site/enroll.conf"; [[ -f "$CONF" ]] || CONF="$SCRIPT_DIR/enroll.conf.sample"
conf() { local v; v="$(env_get "$CONF" "$1")"; v="${v%\"}"; v="${v#\"}"; echo "${v:-$2}"; }
COMPONENTS="$(conf COMPONENTS "elastic velociraptor glpi sysmon hardening baseline")"
ASR_MODE="$(conf ASR_MODE Audit)"
SYSMON_LINUX="$(conf SYSMON_LINUX yes)"
LAPS_EXCEPTION="$(conf LAPS_EXCEPTION "")"
APPLOCKER_MODE="$(conf APPLOCKER_MODE Enforce)"
BITLOCKER_PIN="$(conf BITLOCKER_PIN laptops)"
UPDATE_MAX_DAYS="$(conf UPDATE_MAX_DAYS 30)"
REBOOT_MAX_DAYS="$(conf REBOOT_MAX_DAYS 7)"
[[ "$ASR_MODE" =~ ^(Audit|Enforce|Disable)$ ]] || { echo "ERROR: ASR_MODE must be Audit, Enforce or Disable"; exit 1; }
[[ "$APPLOCKER_MODE" =~ ^(Enforce|Audit|Off)$ ]] || { echo "ERROR: APPLOCKER_MODE must be Enforce, Audit or Off"; exit 1; }
[[ "$BITLOCKER_PIN" =~ ^(laptops|off)$ ]] || { echo "ERROR: BITLOCKER_PIN must be laptops or off"; exit 1; }
[[ "$UPDATE_MAX_DAYS" =~ ^[1-9][0-9]{0,2}$ ]] || { echo "ERROR: UPDATE_MAX_DAYS must be a number of days (1-999)"; exit 1; }
[[ "$REBOOT_MAX_DAYS" =~ ^[1-9][0-9]{0,2}$ ]] || { echo "ERROR: REBOOT_MAX_DAYS must be a number of days (1-999)"; exit 1; }
# AppLocker: site paths where everyone may run programs / scripts / installers (one per line)
APPLOCKER_ALLOW="$SCRIPT_DIR/site/applocker-allow.conf"

OUT="$GLPI/data/bundle"; NEW="$OUT.new"
rm -rf "$NEW"; mkdir -p "$NEW"/windows "$NEW"/linux "$NEW"/macos
BUILT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
warn() { echo "WARNING: $*" >&2; }
put() {  # put <src> <os> [name] - copy into the bundle if it exists
  if [[ -f "$1" ]]; then cp "$1" "$NEW/$2/${3:-$(basename "$1")}"; return 0; fi
  warn "$1 missing - not in the $2 bundle"; return 1
}

# --- site CA certificates (enrollment/site/ca/*.crt) - flat names "ca-<file>" ----------------------
SITE_CA=""
for c in "$SCRIPT_DIR"/site/ca/*.crt; do
  [[ -f "$c" ]] || continue
  openssl x509 -in "$c" -noout 2>/dev/null || { warn "$c is not a PEM certificate - skipped"; continue; }
  n="ca-$(basename "$c")"; SITE_CA="$SITE_CA $n"
  for os in windows linux macos; do cp "$c" "$NEW/$os/$n"; done
done
SITE_CA="${SITE_CA# }"

# --- component files --------------------------------------------------------------------------------
E="$REPO/elk/data/enrollment"; V="$REPO/velociraptor/data/enrollment"; G="$GLPI/data/enrollment"; ES="$REPO/endpoint_security"
put "$E/enroll-windows.ps1" windows elastic-enroll.ps1 || true
put "$E/enroll-linux.sh" linux elastic-enroll.sh || true
put "$E/enroll-macos.sh" macos elastic-enroll.sh || true
put "$V/velociraptor-client-windows-amd64.msi" windows velociraptor.msi || true
VDEB="$(cd "$V" 2>/dev/null && ls velociraptor_client_*_amd64.deb 2>/dev/null | tail -1 || true)"
VRPM="$(cd "$V" 2>/dev/null && ls velociraptor_client_*_x86_64.rpm 2>/dev/null | tail -1 || true)"
[[ -n "$VDEB" ]] && put "$V/$VDEB" linux; [[ -n "$VRPM" ]] && put "$V/$VRPM" linux
GMSI="$(cd "$G/windows" && ls GLPI-Agent-*-x64.msi | tail -1)"
put "$G/windows/$GMSI" windows; put "$G/windows/install-glpi-agent-windows.ps1" windows
GINST="$(cd "$G/linux" && ls glpi-agent-*-linux-installer.pl | tail -1)"
put "$G/linux/$GINST" linux; put "$G/linux/install-glpi-agent-linux.sh" linux
GAPPIMG="$(cd "$G/linux" && ls glpi-agent-*-x86_64.AppImage 2>/dev/null | tail -1 || true)"
[[ -n "$GAPPIMG" ]] && put "$G/linux/$GAPPIMG" linux     # fallback, downloaded by a host only when needed
GMAC_ARM="$(cd "$G/macos" && ls GLPI-Agent-*_arm64.pkg | tail -1)"; GMAC_X86="$(cd "$G/macos" && ls GLPI-Agent-*_x86_64.pkg | tail -1)"
put "$G/macos/$GMAC_ARM" macos; put "$G/macos/$GMAC_X86" macos
put "$G/macos/glpi-agent-soc.cfg" macos; put "$G/macos/glpi-ca.crt" macos
put "$ES/Sysmon/Windows/config.xml" windows sysmon-config.xml
put "$ES/Sysmon/Linux/config.xml" linux sysmon-linux-config.xml
put "$ES/Sysmon/Linux/install.sh" linux sysmon-linux-install.sh
put "$ES/Windows_10_Pro_and_above/Activate_top_ASR_rules.ps1" windows
put "$ES/Windows_10_Pro_and_above/additional_hardening.ps1" windows
put "$ES/baseline/soc-baseline-windows.ps1" windows
put "$ES/baseline/soc-baseline-linux.sh" linux
put "$ES/baseline/soc-baseline-macos.sh" macos
# read-only check scripts (admin download for troubleshooting - not run by the enrollment)
put "$ES/baseline/check_baseline_windows.ps1" windows
put "$ES/baseline/check_baseline_linux.sh" linux
put "$ES/baseline/check_baseline_macos.sh" macos
# baseline config with the key escrow of this server + the site's LAPS exception + AppLocker + BitLocker PIN
# + Windows update / restart limits
python3 - "$G/baseline/soc-baseline.json" "$NEW/windows/soc-baseline.json" "$LAPS_EXCEPTION" "$NEW/macos/soc-baseline.json" \
          "$APPLOCKER_MODE" "$APPLOCKER_ALLOW" "$BITLOCKER_PIN" "$UPDATE_MAX_DAYS" "$REBOOT_MAX_DAYS" <<'PY' || exit 1
import json, os, re, sys
c = json.load(open(sys.argv[1])); c["LapsException"] = sys.argv[3]
c["AppLockerMode"], allow = sys.argv[5], []
c["BitLockerPin"] = sys.argv[7]
c["UpdateMaxDays"], c["RebootMaxDays"] = int(sys.argv[8]), int(sys.argv[9])
if os.path.isfile(sys.argv[6]):
    for n, line in enumerate(open(sys.argv[6], encoding="utf-8-sig"), 1):
        p = line.split("#", 1)[0].strip()
        if not p:
            continue
        where = f"{sys.argv[6]} line {n}: {p}"
        bad_var = [v for v in re.findall(r"%[^%\\]+%", p) if v.upper() not in ("%WINDIR%", "%SYSTEM32%", "%OSDRIVE%", "%PROGRAMFILES%")]
        if bad_var:     # %USERPROFILE%, %APPDATA% ... are not resolved by AppLocker; %REMOVABLE% / %HOT% = USB
            sys.exit(f"ERROR {where} - {bad_var[0]} not allowed (AppLocker does not resolve user variables; %REMOVABLE% / %HOT% = USB drives) - use %WINDIR%, %SYSTEM32%, %OSDRIVE%, %PROGRAMFILES% or a full path")
        if not re.match(r"^(\\\\[^\\]+\\[^\\]+|[A-Za-z]:|%[A-Z0-9]+%)(\\|$)", p):
            sys.exit(f"ERROR {where} - must start with a drive (D:\\...), a share (\\\\server\\share\\...) or %OSDRIVE% / %PROGRAMFILES% ...")
        if re.fullmatch(r"([A-Za-z]:|%OSDRIVE%)\\?\*?", p, re.I) or p == "*":
            sys.exit(f"ERROR {where} - a whole drive would allow everything")
        if re.search(r"\\(users|temp|tmp|appdata|programdata)(\\|$)", p, re.I):
            print(f"WARNING {where} - users can usually write there: anything they put there runs", file=sys.stderr)
        if not p.endswith("*"):
            print(f"NOTE {where} - no '\\*' at the end: only this one file is allowed", file=sys.stderr)
        allow.append(p)
c["AppLockerAllow"] = sorted(set(allow))
json.dump(c, open(sys.argv[2], "w"), indent=1)
mac = {k: v for k, v in c.items() if k in ("EscrowUrl", "EscrowUser", "EscrowPassword", "EscrowCaPem", "EscrowPublicKeyPem")}
json.dump(mac, open(sys.argv[4], "w"), indent=1)          # FileVault key escrow (soc-baseline-macos.sh)
PY

# --- Sysmon64.exe from Microsoft (cached, refreshed weekly) -------------------------------------------
SC="$GLPI/data/cache/sysmon"; mkdir -p "$SC"
if [[ ! -s "$SC/Sysmon.zip" ]] || [[ -n "$(find "$SC/Sysmon.zip" -mtime +7)" ]]; then
  curl -fsSL -o "$SC/Sysmon.zip.part" https://download.sysinternals.com/files/Sysmon.zip \
    && mv "$SC/Sysmon.zip.part" "$SC/Sysmon.zip" || warn "Sysmon download failed - using the cached copy"
fi
if [[ -s "$SC/Sysmon.zip" ]]; then
  python3 -c "import zipfile,sys; open(sys.argv[2],'wb').write(zipfile.ZipFile(sys.argv[1]).read('Sysmon64.exe'))" \
    "$SC/Sysmon.zip" "$NEW/windows/Sysmon64.exe"
else warn "no Sysmon64.exe - Windows hosts skip Sysmon until the download works"; fi

# --- orchestrators with the site values -------------------------------------------------------------
fill() {  # fill <template> <out> <base url>
  python3 - "$1" "$2" "$3" "$USER_" "$PASS" "$GLPI/data/certs/ca.crt" "$BUILT" <<'PY'
import sys
tpl, out, base, user, pw, ca, built = sys.argv[1:]
s = open(tpl).read()
for k, v in (("__BASE_URL__", base), ("__USER__", user), ("__PASSWORD__", pw),
             ("__CA_PEM__", open(ca).read().strip()), ("__BUILT__", built)):
    s = s.replace(k, v)
open(out, "w").write(s)
PY
}
BASE="https://${SERVER}:8443/enroll"
fill "$SCRIPT_DIR/enroll-windows.ps1" "$NEW/windows/enroll.ps1" "$BASE/windows/"
fill "$SCRIPT_DIR/enroll-linux.sh" "$NEW/linux/enroll.sh" "$BASE/linux/"
fill "$SCRIPT_DIR/enroll-macos.sh" "$NEW/macos/enroll.sh" "$BASE/macos/"

# --- manifests ----------------------------------------------------------------------------------------
cat > "$NEW/linux/site.env" <<EOF
COMPONENTS="$COMPONENTS"
SYSMON_LINUX="$SYSMON_LINUX"
SITE_CA="$SITE_CA"
VELOCIRAPTOR_DEB="$VDEB"
VELOCIRAPTOR_RPM="$VRPM"
GLPI_INSTALLER="$GINST"
GLPI_APPIMAGE="$GAPPIMG"
EOF
cat > "$NEW/macos/site.env" <<EOF
COMPONENTS="$COMPONENTS"
SITE_CA="$SITE_CA"
GLPI_MAC_ARM64="$GMAC_ARM"
GLPI_MAC_X86_64="$GMAC_X86"
EOF
for os in linux macos; do (cd "$NEW/$os" && sha256sum -- * | grep -v ' SHA256SUMS$' > SHA256SUMS); done
python3 - "$NEW/windows" "$BUILT" "$COMPONENTS" "$ASR_MODE" "$GMSI" "$SITE_CA" <<'PY'
import hashlib, json, os, sys
d, built, comps, asr, gmsi, cas = sys.argv[1:]
files = {f: hashlib.sha256(open(os.path.join(d, f), "rb").read()).hexdigest() for f in sorted(os.listdir(d))}
json.dump({"built": built, "files": files, "site_ca": cas.split(),
           "site": {"components": comps, "asr_mode": asr, "glpi_msi": gmsi}}, open(os.path.join(d, "manifest.json"), "w"), indent=1)
PY

# --- publish (nginx workers read the files) --------------------------------------------------------------
find "$NEW" -type d -exec chmod 755 {} +; find "$NEW" -type f -exec chmod 644 {} +
# replace the CONTENT: the directory itself is bind-mounted into the proxy (a renamed directory would not be seen)
mkdir -p "$OUT"
find "$OUT" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
mv "$NEW"/* "$OUT"/
rmdir "$NEW"
chmod 755 "$OUT"
docker exec glpi-proxy nginx -s reload >/dev/null 2>&1 || true

# --- enrollment commands (pinned server key: valid until glpi/data/certs/server.key changes) ---------------
PIN="$(openssl pkey -in "$GLPI/data/certs/server.key" -pubout -outform der 2>/dev/null | openssl dgst -sha256 -binary | base64)"
CMDS="$GLPI/data/enrollment/ENROLL-COMMANDS.txt"
cat > "$CMDS" <<EOF
SOC enrollment commands for this site (bundle $BUILT) - contain the inventory login, keep them secret.
Details: CLIENT_ENROLLMENT_HANDBOOK.md. The key pin checks the stack's certificate on the very first download.

Windows (PowerShell as administrator - Windows PowerShell 5.1 or PowerShell 7):
  curl.exe -fsSk --pinnedpubkey "sha256//${PIN}" -u "${USER_}:${PASS}" -o "\$env:TEMP\\soc-enroll.ps1" ${BASE}/windows/enroll.ps1; if (\$?) { powershell -ExecutionPolicy Bypass -File "\$env:TEMP\\soc-enroll.ps1" }
  or copy glpi/data/bundle/windows/enroll.ps1 to the PC and run:  powershell -ExecutionPolicy Bypass -File enroll.ps1
  Options at the end of the command, e.g. -Skip encryption (CLIENT_ENROLLMENT_HANDBOOK.md 9)

Linux (root):
  curl -fsSk --pinnedpubkey "sha256//${PIN}" -u "${USER_}:${PASS}" -o /tmp/soc-enroll.sh ${BASE}/linux/enroll.sh && sudo bash /tmp/soc-enroll.sh

macOS (admin):
  curl -fsSk --pinnedpubkey "sha256//${PIN}" -u "${USER_}:${PASS}" -o /tmp/soc-enroll.sh ${BASE}/macos/enroll.sh && sudo bash /tmp/soc-enroll.sh

Active Directory: New-SocBaselineGpo.ps1 -EnrollScript <copy of glpi/data/bundle/windows/enroll.ps1>
EOF
chmod 600 "$CMDS"
if [[ $QUIET -eq 0 ]]; then
  echo "Enrollment bundle $BUILT published at ${BASE}/  (components: $COMPONENTS; site CAs: ${SITE_CA:-none})"
  echo "Enrollment commands: $CMDS"
fi
