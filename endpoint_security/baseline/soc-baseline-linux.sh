#!/bin/bash
# ---------------------------------------------------------------
# soc-baseline-linux.sh - SOC endpoint baseline for Linux (Debian/Ubuntu, RHEL family, SUSE):
# apply and check the settings of the IT security policy, report to the SIEM.
#
# Usage (root):  sudo bash soc-baseline-linux.sh            apply + check
#                sudo bash soc-baseline-linux.sh --check    only check, change nothing
#                sudo bash soc-baseline-linux.sh --skip encryption   don't check disk encryption on
#                     this host (stored, also used by the daily timer; --skip none removes it).
#                     Reported in every status as "[skipped: encryption]" - temporary only.
#
#   Screen lock      GNOME (dconf, locked) and KDE: lock after 15 minutes; shells: TMOUT=900
#   Password rules   pam_pwquality: at least 12 characters (length only - passphrases allowed),
#                    no forced change (PASS_MAX_DAYS); lockout is reported, not changed
#   USB logging      udev rule: every USB storage / MTP device -> syslog tag "soc-usb"
#                    (SIEM rule "SOC - USB storage device connected") - nothing is blocked
#   Disk encryption  checked only (root file system on LUKS) - encrypting needs a reinstall
#
# Installs itself to /usr/local/sbin/soc-baseline with a daily systemd timer. The result goes
# to syslog (tag soc-baseline, only when the state changes -> SIEM rule "SOC - Endpoint baseline
# not met") and to /var/lib/soc-baseline/status.json.
# ---------------------------------------------------------------
set -uo pipefail
CHECK=0; SKIP_ARG=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --check) CHECK=1; shift ;;
    --skip) SKIP_ARG="${2:-}"; shift 2 ;;
    *) echo "usage: $0 [--check] [--skip encryption|none]"; exit 2 ;;
  esac
done
[[ "$(id -u)" -eq 0 ]] || { echo "Run as root (sudo)."; exit 1; }
LOCK_SECONDS=900
MIN_PW_LENGTH=12
STATE_DIR=/var/lib/soc-baseline
install -d -m 700 "$STATE_DIR"
case "$SKIP_ARG" in
  "") ;;
  none) rm -f "$STATE_DIR/skip" ;;
  encryption) echo encryption > "$STATE_DIR/skip" ;;
  *) echo "--skip: only 'encryption' or 'none'"; exit 2 ;;
esac
SKIPPED="$(cat "$STATE_DIR/skip" 2>/dev/null)"
declare -a NAMES=() OKS=() DETAILS=()
result() { NAMES+=("$1"); OKS+=("$2"); DETAILS+=("$3"); }
apply() { [[ $CHECK -eq 0 ]]; }

# --- 1. Disk encryption (check only) -------------------------------------------------------
crypt_of() {  # crypt_of <mountpoint> -> 0 if the file system sits on a dm-crypt (LUKS) device
  local src; src="$(findmnt -no SOURCE "$1" 2>/dev/null)" || return 1
  lsblk -s -no TYPE "$src" 2>/dev/null | grep -qx crypt
}
enc_bad=()
for m in / /home; do
  mountpoint -q "$m" || [[ "$m" == / ]] || continue
  crypt_of "$m" || enc_bad+=("$m")
done
if [[ " $SKIPPED " == *" encryption "* ]]; then
  result "Disk encryption" 1 "SKIPPED on this host (--skip encryption)${enc_bad:+ - not encrypted: ${enc_bad[*]}}"
elif [[ ${#enc_bad[@]} -eq 0 ]]; then
  result "Disk encryption" 1 "root (and /home) on LUKS"
else
  result "Disk encryption" 0 "not encrypted: ${enc_bad[*]} - reinstall with LUKS (README 2.2)"
fi

# --- 2. Screen lock ------------------------------------------------------------------------
lock_bad=()
if command -v dconf >/dev/null || [[ -d /etc/dconf ]]; then          # GNOME / Cinnamon / MATE (dconf)
  if apply; then
    install -d /etc/dconf/profile /etc/dconf/db/local.d/locks
    grep -qs '^system-db:local' /etc/dconf/profile/user || printf 'user-db:user\nsystem-db:local\n' > /etc/dconf/profile/user
    cat > /etc/dconf/db/local.d/00-soc-screenlock <<EOF
[org/gnome/desktop/session]
idle-delay=uint32 ${LOCK_SECONDS}

[org/gnome/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 0
EOF
    printf '/org/gnome/desktop/session/idle-delay\n/org/gnome/desktop/screensaver/lock-enabled\n/org/gnome/desktop/screensaver/lock-delay\n' \
      > /etc/dconf/db/local.d/locks/soc-screenlock
    command -v dconf >/dev/null && dconf update
  fi
  grep -qs "idle-delay=uint32 ${LOCK_SECONDS}" /etc/dconf/db/local.d/00-soc-screenlock || lock_bad+=("GNOME (dconf)")
fi
if command -v plasmashell >/dev/null || command -v kwin_x11 >/dev/null || command -v kwin_wayland >/dev/null; then   # KDE
  if apply; then
    install -d /etc/xdg
    printf '[Daemon]\nAutolock[$i]=true\nTimeout[$i]=%d\nLockOnResume[$i]=true\nLockGrace[$i]=0\n' $((LOCK_SECONDS / 60)) > /etc/xdg/kscreenlockerrc
  fi
  grep -qs "Timeout\[\$i\]=$((LOCK_SECONDS / 60))" /etc/xdg/kscreenlockerrc || lock_bad+=("KDE")
fi
if apply; then                                                         # text consoles / SSH shells
  printf '# SOC baseline: log out idle shells after %d s (IT security policy 3.1)\nTMOUT=%d\nreadonly TMOUT\nexport TMOUT\n' \
    "$LOCK_SECONDS" "$LOCK_SECONDS" > /etc/profile.d/soc-tmout.sh
fi
grep -qs "^TMOUT=${LOCK_SECONDS}" /etc/profile.d/soc-tmout.sh || lock_bad+=("shell TMOUT")
if [[ ${#lock_bad[@]} -eq 0 ]]; then
  result "Screen lock" 1 "15 min: desktop (if installed) + shell TMOUT"
else
  result "Screen lock" 0 "missing: ${lock_bad[*]}"
fi

# --- 3. Password rules ---------------------------------------------------------------------
pw_bad=()
if apply; then
  if ! ls /lib*/security/pam_pwquality.so /usr/lib*/security/pam_pwquality.so /usr/lib/*/security/pam_pwquality.so >/dev/null 2>&1; then
    if command -v apt-get >/dev/null; then DEBIAN_FRONTEND=noninteractive apt-get install -y -q libpam-pwquality >/dev/null
    elif command -v dnf >/dev/null; then dnf install -y -q libpwquality >/dev/null
    elif command -v zypper >/dev/null; then zypper -n -q install pam_pwquality >/dev/null; fi
  fi
  install -d /etc/security/pwquality.conf.d
  # length only: credits 0 = special characters are not required (passphrases, policy 5)
  printf '# SOC baseline (IT security policy 5)\nminlen = %d\ndcredit = 0\nucredit = 0\nlcredit = 0\nocredit = 0\nminclass = 0\nenforce_for_root\n' \
    "$MIN_PW_LENGTH" > /etc/security/pwquality.conf.d/50-soc.conf
  sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS\t99999/' /etc/login.defs
fi
grep -qs "^minlen = ${MIN_PW_LENGTH}" /etc/security/pwquality.conf.d/50-soc.conf || pw_bad+=("pwquality minlen")
grep -rqs pam_pwquality /etc/pam.d/ || pw_bad+=("pam_pwquality not active in /etc/pam.d")
[[ "$(awk '/^PASS_MAX_DAYS/{print $2}' /etc/login.defs)" -ge 99999 ]] 2>/dev/null || pw_bad+=("PASS_MAX_DAYS forces password changes")
lockout="no account lockout (pam_faillock) - not changed automatically, README 2.2"
grep -rqs pam_faillock /etc/pam.d/ && lockout="pam_faillock active"
if [[ ${#pw_bad[@]} -eq 0 ]]; then
  result "Password rules" 1 "min ${MIN_PW_LENGTH} chars, no expiry; ${lockout}"
else
  result "Password rules" 0 "${pw_bad[*]}; ${lockout}"
fi

# --- 4. USB storage logging ----------------------------------------------------------------
RULE=/etc/udev/rules.d/90-soc-usb.rules
if apply; then
  cat > "$RULE" <<'EOF'
# SOC baseline: log every USB storage / MTP device (nothing is blocked) -> syslog tag soc-usb
ACTION=="add", SUBSYSTEM=="block", ENV{DEVTYPE}=="disk", ENV{ID_BUS}=="usb", RUN+="/usr/bin/logger -t soc-usb -p auth.notice USB storage connected: vendor=$env{ID_VENDOR} model=$env{ID_MODEL} serial=$env{ID_SERIAL_SHORT} device=$kernel"
ACTION=="add", SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device", ENV{ID_MTP_DEVICE}=="1", RUN+="/usr/bin/logger -t soc-usb -p auth.notice USB phone/camera (MTP) connected: vendor=$env{ID_VENDOR} model=$env{ID_MODEL} serial=$env{ID_SERIAL_SHORT}"
EOF
  udevadm control --reload-rules 2>/dev/null || true
fi
if [[ -s "$RULE" ]]; then result "USB logging" 1 "udev rule $RULE (syslog tag soc-usb)"
else result "USB logging" 0 "udev rule missing"; fi

# --- install + daily timer -----------------------------------------------------------------
if apply; then
  self="$(readlink -f "$0")"
  [[ "$self" == /usr/local/sbin/soc-baseline ]] || install -m 700 "$self" /usr/local/sbin/soc-baseline
  cat > /etc/systemd/system/soc-baseline.service <<'EOF'
[Unit]
Description=SOC endpoint baseline (apply + check)
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/soc-baseline
SuccessExitStatus=1
EOF
  cat > /etc/systemd/system/soc-baseline.timer <<'EOF'
[Unit]
Description=SOC endpoint baseline - daily check

[Timer]
OnBootSec=10min
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF
  { systemctl daemon-reload && systemctl enable --now soc-baseline.timer; } >/dev/null 2>&1 || true
fi

# --- report ---------------------------------------------------------------------------------
failed=(); lines=()
for i in "${!NAMES[@]}"; do
  if [[ "${OKS[$i]}" == 1 ]]; then tag=OK; else tag=FAIL; failed+=("${NAMES[$i]}: ${DETAILS[$i]}"); fi
  lines+=("[$tag] ${NAMES[$i]}: ${DETAILS[$i]}")
done
printf '%s\n' "${lines[@]}"
if [[ ${#failed[@]} -eq 0 ]]; then summary="COMPLIANT"; else summary="NOT COMPLIANT: $(IFS='|'; echo "${failed[*]}")"; fi
[[ -n "$SKIPPED" ]] && summary="[skipped: $SKIPPED] $summary"   # read by hunt-endpoint-compliance.py
echo "$summary"
python3 - "$STATE_DIR/status.json" "$(hostname)" "$summary" "${lines[@]}" <<'PY' 2>/dev/null || true
import json, sys, datetime
out, host, summary, lines = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
json.dump({"time": datetime.datetime.now(datetime.timezone.utc).isoformat(), "host": host,
           "compliant": "NOT COMPLIANT" not in summary, "results": lines}, open(out, "w"), indent=1)
PY
state="$(printf '%s\n' "${failed[@]%%:*}" | paste -sd,)"
if [[ "$(cat "$STATE_DIR/last_state" 2>/dev/null)" != "$state" || ! -f "$STATE_DIR/last_state" ]]; then
  logger -t soc-baseline -p auth.warning "$summary"
  echo "$state" > "$STATE_DIR/last_state"
fi
# status of every run (no alert, tag soc-baseline-status): read by scripts/hunt-endpoint-compliance.py
logger -t soc-baseline-status -p auth.info "SOC baseline status: $summary"
[[ ${#failed[@]} -eq 0 ]]
