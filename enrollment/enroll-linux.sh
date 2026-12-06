#!/bin/bash
# ---------------------------------------------------------------
# SOC endpoint enrollment - Linux (Debian/Ubuntu, RHEL family, SUSE; x86_64)   (CLIENT_ENROLLMENT_HANDBOOK.md)
#
# TEMPLATE: build_bundle.sh fills in the stack address, login and CA and serves the result at
# https://<stack>:8443/enroll/linux/enroll.sh (GLPI proxy, inventory login).
#
# Installs what is missing and updates what changed (idempotent):
#   site CA certificates -> Elastic Agent (Fleet) -> Velociraptor -> GLPI Agent -> Sysmon for Linux
#   -> baseline (soc-baseline-linux.sh)
# and a daily systemd timer (soc-enroll.timer) that downloads the newest version of this script
# from the stack and runs it again.
#
# Run once as root:   sudo bash enroll.sh  [--skip elastic,velociraptor,glpi,sysmon,baseline,encryption]
#   --skip leaves components out on this host ("encryption" = baseline without the disk encryption
#   check). Stored in /var/lib/soc-enroll/skip and used by every later run (daily timer);
#   --skip none removes it.
# Contains the inventory login - delete copies after the run (installed copy: /usr/local/sbin/soc-enroll, mode 700).
# Log: /var/log/soc-enroll.log   syslog tag soc-enroll ("NOT COMPLETE" -> SIEM rule "SOC - Endpoint baseline not met")
# ---------------------------------------------------------------
set -uo pipefail
BASE_URL='__BASE_URL__'
AUTH_USER='__USER__'
AUTH_PASS='__PASSWORD__'
BUILT='__BUILT__'
read -r -d '' CA_PEM <<'CA'
__CA_PEM__
CA

SKIP_ARG=""; SELF_UPDATE=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip) SKIP_ARG="${2:-}"; [[ -n "$SKIP_ARG" ]] || { echo "--skip needs a list or 'none'"; exit 2; }; shift 2 ;;
    --no-self-update) SELF_UPDATE=0; shift ;;
    *) echo "usage: $0 [--skip comp1,comp2] [--no-self-update]"; exit 2 ;;
  esac
done
[[ "$(id -u)" -eq 0 ]] || { echo "Run as root (sudo)."; exit 1; }
DIR=/var/lib/soc-enroll; FILES=$DIR/files; LOG=/var/log/soc-enroll.log
install -d -m 700 "$DIR" "$FILES" /etc/soc
printf '%s\n' "$CA_PEM" > /etc/soc/stack-ca.crt
log() { echo "$(date -Is) $*" | tee -a "$LOG" >&2; }

get() {  # get <name> <outfile>
  curl -fsS --retry 3 --cacert /etc/soc/stack-ca.crt -u "${AUTH_USER}:${AUTH_PASS}" -o "$2" "${BASE_URL}$1"
}
log "=== SOC enrollment (bundle $BUILT) on $(hostname)"
get SHA256SUMS "$DIR/SHA256SUMS.new" && get site.env "$DIR/site.env.new" || { log "ERROR: stack not reachable"; exit 1; }
mv "$DIR/SHA256SUMS.new" "$DIR/SHA256SUMS"; mv "$DIR/site.env.new" "$DIR/site.env"
# shellcheck disable=SC1091
. "$DIR/site.env"           # COMPONENTS, SYSMON_LINUX, SITE_CA, VELOCIRAPTOR_*, GLPI_*

# --- components skipped on this host (stored for the later runs) ----------------------------------
if [[ -n "$SKIP_ARG" ]]; then
  list="$(tr ',' ' ' <<<"$SKIP_ARG")"
  if [[ " $list " == *" none "* ]]; then rm -f "$DIR/skip"
  else
    for c in $list; do
      [[ " $COMPONENTS encryption " == *" $c "* ]] || { log "ERROR: --skip: unknown component '$c' (valid: $COMPONENTS encryption none)"; exit 2; }
    done
    echo "$list" > "$DIR/skip"
  fi
fi
SKIP=" $(cat "$DIR/skip" 2>/dev/null) "
[[ -n "${SKIP// }" ]] && log "Skipped on this host:${SKIP%% }  (change: --skip ... / --skip none)"

fetch() {  # fetch <name> -> path in $FILES, downloaded unless the local copy matches SHA256SUMS
  local sha; sha="$(awk -v n="$1" '$2 == n {print $1}' "$DIR/SHA256SUMS")"
  [[ -n "$sha" ]] || { log "ERROR: $1 is not in the bundle"; return 1; }
  if ! echo "$sha  $FILES/$1" | sha256sum -c --status - 2>/dev/null; then
    get "$1" "$FILES/$1.part" || return 1
    echo "$sha  $FILES/$1.part" | sha256sum -c --status - || { rm -f "$FILES/$1.part"; log "ERROR: SHA-256 of $1"; return 1; }
    mv "$FILES/$1.part" "$FILES/$1"
  fi
  echo "$FILES/$1"
}
done_get() { cat "$DIR/state.$1" 2>/dev/null; }
done_set() { echo "$2" > "$DIR/state.$1"; }

# --- self-update ---------------------------------------------------------------------------------
if [[ $SELF_UPDATE -eq 1 ]]; then
  new="$(fetch enroll.sh)" || exit 1
  if ! cmp -s "$new" /usr/local/sbin/soc-enroll || [[ "$(readlink -f "$0")" != /usr/local/sbin/soc-enroll ]]; then
    install -m 700 "$new" /usr/local/sbin/soc-enroll
    exec /usr/local/sbin/soc-enroll --no-self-update     # the stored skip list applies
  fi
fi

FAILED=()
want() { [[ " $COMPONENTS " == *" $1 "* && "$SKIP" != *" $1 "* ]]; }
fail() { FAILED+=("$1"); log "FAILED $1 - $2"; }
pkgtype() { if command -v dpkg >/dev/null; then echo deb; elif command -v rpm >/dev/null; then echo rpm; fi; }

# --- site CA certificates ------------------------------------------------------------------------
for ca in $SITE_CA; do
  p="$(fetch "$ca")" || { fail ca "$ca"; continue; }
  if [[ -d /usr/local/share/ca-certificates ]]; then dst=/usr/local/share/ca-certificates/soc-$(basename "$ca")
  else dst=/etc/pki/ca-trust/source/anchors/soc-$(basename "$ca"); fi
  if ! cmp -s "$p" "$dst"; then
    install -m 644 "$p" "$dst"
    { command -v update-ca-certificates >/dev/null && update-ca-certificates >/dev/null; } || update-ca-trust 2>/dev/null
    log "CA certificate trusted: $ca"
  fi
done

# --- Elastic Agent (updates afterwards from Kibana Fleet) ----------------------------------------
if want elastic && [[ ! -x /opt/Elastic/Agent/elastic-agent ]]; then
  log "Installing Elastic Agent ..."
  s="$(fetch elastic-enroll.sh)" && bash "$s" >>"$LOG" 2>&1 || fail elastic "elastic-enroll.sh"
fi
# The agent's auditd_manager integration receives the kernel audit events itself (only one receiver
# is possible). A running auditd daemon (default on RHEL / Rocky / Alma) blocks it - switch it off;
# the audit events go to the SIEM instead of /var/log/audit.
if want elastic && systemctl is-enabled auditd >/dev/null 2>&1; then
  systemctl disable auditd >/dev/null 2>&1
  service auditd stop >/dev/null 2>&1 || systemctl stop auditd >/dev/null 2>&1   # RHEL refuses "systemctl stop"
  log "auditd daemon disabled - kernel audit events go to the Elastic Agent (auditd_manager)"
fi

# --- Velociraptor (deb / rpm with the server config; new package = update) -----------------------
if want velociraptor; then
  t="$(pkgtype)"; pkg="VELOCIRAPTOR_${t^^}"; pkg="${!pkg:-}"
  if [[ -z "$pkg" ]]; then fail velociraptor "no deb/rpm package manager"
  elif p="$(fetch "$pkg")"; then
    sha="$(sha256sum "$p" | cut -d' ' -f1)"
    if [[ "$(done_get velociraptor)" != "$sha" ]] || ! systemctl is-active -q velociraptor_client; then
      log "Installing / updating Velociraptor ..."
      if [[ $t == deb ]]; then dpkg -i "$p" >>"$LOG" 2>&1; else rpm -U --replacepkgs "$p" >>"$LOG" 2>&1; fi \
        && done_set velociraptor "$sha" || fail velociraptor "package install"
    fi
  else fail velociraptor "download"; fi
fi

# --- GLPI Agent ----------------------------------------------------------------------------------
if want glpi; then
  if inst="$(fetch "$GLPI_INSTALLER")" && s="$(fetch install-glpi-agent-linux.sh)"; then
    sha="$(sha256sum "$inst" "$s" | sha256sum | cut -d' ' -f1)"
    if [[ "$(done_get glpi)" != "$sha" ]] || ! command -v glpi-agent >/dev/null; then
      log "Installing / updating GLPI Agent ..."
      if (cd "$FILES" && bash install-glpi-agent-linux.sh) >>"$LOG" 2>&1; then done_set glpi "$sha"
      # distribution packages not installable (derivative, broken apt / dnf sources): self-contained AppImage
      elif [[ -n "${GLPI_APPIMAGE:-}" && "$(uname -m)" == x86_64 ]] && log "GLPI Agent package failed - installing the AppImage (no distribution packages needed) ..." \
           && fetch "$GLPI_APPIMAGE" >/dev/null && (cd "$FILES" && bash install-glpi-agent-linux.sh --appimage) >>"$LOG" 2>&1; then
        done_set glpi "$sha"
      else fail glpi "installer - see the log"; fi
    fi
  else fail glpi "download"; fi
fi

# --- Sysmon for Linux (Microsoft repository; config from the bundle) -----------------------------
if want sysmon && [[ "${SYSMON_LINUX:-yes}" == yes ]]; then
  if cfg="$(fetch sysmon-linux-config.xml)" && inst="$(fetch sysmon-linux-install.sh)"; then
    sha="$(sha256sum "$cfg" | cut -d' ' -f1)"
    if [[ "$(done_get sysmon)" != "$sha" ]] || ! command -v sysmon >/dev/null; then
      log "Installing / updating Sysmon for Linux ..."
      SYSMON_CONFIG="$cfg" bash "$inst" >>"$LOG" 2>&1 && done_set sysmon "$sha" || fail sysmon "install - see the log (needs packages.microsoft.com, systemd, eBPF)"
    fi
  else fail sysmon "download"; fi
fi

# --- baseline (exit 1 = not compliant: reported by the baseline itself) --------------------------
if want baseline; then
  bskip=none; [[ "$SKIP" == *" encryption "* ]] && bskip=encryption
  b="$(fetch soc-baseline-linux.sh)" && { bash "$b" --skip "$bskip" >>"$LOG" 2>&1; true; } || fail baseline "download"
fi

# --- daily timer -----------------------------------------------------------------------------------
if [[ ! -f /etc/systemd/system/soc-enroll.timer ]]; then
  printf '[Unit]\nDescription=SOC enrollment (install / update stack agents)\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=oneshot\nExecStart=/usr/local/sbin/soc-enroll\n' \
    > /etc/systemd/system/soc-enroll.service
  printf '[Unit]\nDescription=SOC enrollment - daily\n\n[Timer]\nOnBootSec=15min\nOnCalendar=daily\nRandomizedDelaySec=2h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n' \
    > /etc/systemd/system/soc-enroll.timer
  { systemctl daemon-reload && systemctl enable --now soc-enroll.timer; } >/dev/null 2>&1 || true
fi

# --- report (syslog only when the state changes) ----------------------------------------------------
state="$(printf '%s\n' "${FAILED[@]}" | sort -u | paste -sd,)"
if [[ ! -f "$DIR/last_state" || "$(cat "$DIR/last_state")" != "$state" ]]; then
  if [[ ${#FAILED[@]} -gt 0 ]]; then logger -t soc-enroll -p auth.warning "SOC enrollment NOT COMPLETE: failed $state - see $LOG"
  else logger -t soc-enroll -p auth.notice "SOC enrollment complete (bundle $BUILT): $COMPONENTS"; fi
  echo "$state" > "$DIR/last_state"
fi
# status of every run (no alert, tag soc-enroll-status): read by scripts/hunt-endpoint-compliance.py
skipped=""; [[ -n "${SKIP// }" ]] && skipped=" - skipped on this host: $(echo $SKIP | tr ' ' ',')"
if [[ ${#FAILED[@]} -gt 0 ]]; then logger -t soc-enroll-status -p auth.info "SOC enrollment status: NOT COMPLETE: failed $state$skipped"
else logger -t soc-enroll-status -p auth.info "SOC enrollment status: complete (bundle $BUILT)$skipped"; fi
if [[ ${#FAILED[@]} -gt 0 ]]; then log "Done with errors: $state"; exit 1; fi
log "Done - all components installed and up to date."
