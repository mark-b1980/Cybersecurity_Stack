#!/bin/bash
# ---------------------------------------------------------------
# security_updates.sh - install ONLY security updates (no feature / normal bug-fix updates)
# on Debian / Ubuntu and Red Hat based systems (RHEL, Rocky, AlmaLinux, Oracle, Fedora;
# also SUSE via zypper). Nothing is scheduled by this script - the admin adds a cron job.
#
# How "security only" is decided:
#   Debian / Ubuntu  packages whose new version comes from the security archive
#                    (Debian-Security / <codename>-security, as shown by "apt-get -s upgrade");
#                    only those are upgraded (their new dependencies are installed).
#   RHEL family      dnf / yum advisories of type "security" (updateinfo), with the minimal
#                    version that fixes them: dnf upgrade-minimal --security
#                    (CentOS Stream publishes no security advisories -> nothing is installed, warning)
#   SUSE             zypper patch --category security
# Existing configuration files are kept (Debian: --force-confold). Kernel updates are installed;
# the new kernel is used after a reboot (reported, or --reboot).
#
# Usage (as root):
#   security_updates.sh                 install security updates now
#   security_updates.sh --dry-run       only list what would be installed
#   security_updates.sh --reboot        reboot afterwards if the system needs it (kernel, libc, systemd)
#   security_updates.sh --siem <host>   report failures and a pending reboot to the SOC stack (5142, alert)
#
# Cron example (/etc/cron.d/soc-security-updates, daily 04:30):
#   30 4 * * * root /home/<user>/Cybersecurity_Stack/host_hardening/security_updates.sh --siem 127.0.0.1 >/dev/null 2>&1
# Every run writes its result to the local syslog (tag soc-security-updates) - hosts with an
# Elastic Agent send it to the SIEM. Log: /var/log/soc-security-updates.log
# Exit: 0 ok (also: nothing to do), 1 error, 2 updates installed and a reboot is needed.
# ---------------------------------------------------------------
set -uo pipefail
DRY=0; REBOOT=0; SIEM=""; SIEM_PORT=5142
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY=1 ;;
    --reboot) REBOOT=1 ;;
    --siem) SIEM="${2:-}"; shift ;;
    --siem-port) SIEM_PORT="${2:-5142}"; shift ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
  shift
done
[[ $EUID -eq 0 ]] || { echo "Run as root (sudo)." >&2; exit 1; }
LOG=/var/log/soc-security-updates.log
TAG=soc-security-updates
exec > >(tee -a "$LOG") 2>&1
echo "=== $(date '+%F %T') security updates on $(hostname)$( ((DRY)) && echo ' (dry run)')"

report() {   # report <severity> <message>  - local syslog always, SIEM (alert) for problems only
  logger -p "user.$1" -t "$TAG" -- "$2"
  echo "$2"
  if [[ -n "$SIEM" && "$1" != info ]]; then
    logger --tcp --rfc5424 --server "$SIEM" --port "$SIEM_PORT" -p "user.$1" -t "$TAG" -- "$2" 2>/dev/null \
      || logger --udp --rfc5424 --server "$SIEM" --port "$SIEM_PORT" -p "user.$1" -t "$TAG" -- "$2" 2>/dev/null \
      || logger -p user.err -t "$TAG" "could not send to the SIEM ${SIEM}:${SIEM_PORT}"
  fi
}

reboot_needed() {   # 0 = a reboot is needed
  if [[ -f /run/reboot-required || -f /var/run/reboot-required ]]; then return 0; fi
  local rc
  for cmd in "needs-restarting -r" "dnf needs-restarting -r"; do   # RHEL: exit 1 = reboot needed, 0 = not
    command -v "${cmd%% *}" >/dev/null 2>&1 || continue
    $cmd >/dev/null 2>&1; rc=$?
    (( rc == 1 )) && return 0
    (( rc == 0 )) && return 1
  done
  # Debian / fallback: newest installed kernel differs from the running one
  local newest
  newest=$(ls -1 /boot/vmlinuz-* 2>/dev/null | sed 's#.*/vmlinuz-##' | sort -V | tail -1)
  [[ -n "$newest" && "$newest" != "$(uname -r)" ]]
}

finish() {   # finish <installed count>
  if (( $1 > 0 )) && ! ((DRY)) && reboot_needed; then
    if ((REBOOT)); then
      report notice "$1 security update(s) installed - rebooting now"
      sleep 5; systemctl reboot; exit 0
    fi
    report warning "$1 security update(s) installed - REBOOT NEEDED to activate them (kernel / libraries)"
    exit 2
  fi
  exit 0
}

# ------------------------------------------------------------------ Debian / Ubuntu
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  APT=(apt-get -q -y -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)
  if ! apt-get -q -o DPkg::Lock::Timeout=600 update >/dev/null 2>&1; then
    report err "apt-get update failed - no security updates installed (network / repository?)"; exit 1
  fi
  # "Inst <pkg> [<old>] (<new> <archive list> [<arch>])" - keep packages whose new version is in a security archive
  mapfile -t PKGS < <(LC_ALL=C apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null \
                      | awk '/^Inst / && /\(.*[Ss]ecurity.*\)/ {print $2}' | sort -u)
  if (( ${#PKGS[@]} == 0 )); then
    report info "no security updates pending"; finish 0
  fi
  echo "Security updates (${#PKGS[@]}): ${PKGS[*]}"
  if ((DRY)); then
    LC_ALL=C apt-get -s -o Debug::NoLocking=1 install --only-upgrade "${PKGS[@]}" | grep -E '^(Inst|Remv)' || true
    report info "dry run: ${#PKGS[@]} security update(s) pending: ${PKGS[*]}"; finish 0
  fi
  if "${APT[@]}" install --only-upgrade "${PKGS[@]}"; then
    report info "${#PKGS[@]} security update(s) installed: ${PKGS[*]}"
    finish "${#PKGS[@]}"
  fi
  report err "apt-get install of the security updates failed (${PKGS[*]}) - see $LOG"; exit 1
fi

# ------------------------------------------------------------------ RHEL family (dnf / yum)
if command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
  PM=$(command -v dnf >/dev/null 2>&1 && echo dnf || echo yum)
  if ! $PM -q makecache >/dev/null 2>&1; then
    report err "$PM makecache failed - no security updates installed (network / repository / subscription?)"; exit 1
  fi
  # pending security advisories (dnf4 / yum: updateinfo list, dnf5: advisory list); header lines dropped
  adv() { { $PM -q updateinfo list --security "$@" 2>/dev/null || $PM -q advisory list --security "$@" 2>/dev/null; } \
          | grep -vE '^(Name|Last metadata|Updating|Repositories|$)' ; }
  LIST=$(adv)
  if [[ -z "$LIST" ]]; then
    if [[ -z "$(adv --all | head -1)" ]]; then     # not even installed advisories: no security metadata at all
      report warning "$PM: the repositories publish no security advisories (e.g. CentOS Stream) - nothing installed; patch this host manually"
      exit 1
    fi
    report info "no security updates pending"; finish 0
  fi
  N=$(grep -c . <<< "$LIST")
  echo "Security advisories / packages:"; echo "$LIST"
  if ((DRY)); then report info "dry run: $N package(s) with security advisories pending"; finish 0; fi
  if $PM upgrade-minimal --help >/dev/null 2>&1; then
    CMD=("$PM" -y upgrade-minimal --security)                 # dnf4
  elif [[ $PM == dnf ]]; then
    CMD=(dnf -y upgrade --minimal --security)                 # dnf5
  else
    CMD=(yum -y update-minimal --security)                    # yum (RHEL 7)
  fi
  if "${CMD[@]}"; then
    report info "$N security update(s) installed (${CMD[*]})"
    finish "$N"
  fi
  report err "${CMD[*]} failed - see $LOG"; exit 1
fi

# ------------------------------------------------------------------ SUSE
if command -v zypper >/dev/null 2>&1; then
  zypper -q --non-interactive refresh >/dev/null 2>&1 || { report err "zypper refresh failed"; exit 1; }
  LIST=$(zypper -q --non-interactive list-patches --category security 2>/dev/null | grep -E '^\S+ +\|' | grep -v '^Repository' || true)
  N=$(grep -c . <<< "$LIST")
  (( N == 0 )) && { report info "no security updates pending"; finish 0; }
  echo "$LIST"
  ((DRY)) && { report info "dry run: $N security patch(es) pending"; finish 0; }
  zypper --non-interactive patch --category security --auto-agree-with-licenses
  rc=$?
  # 0 ok, 102 = ok + reboot needed, 103 = zypper updated itself (run again)
  if (( rc == 0 || rc == 102 || rc == 103 )); then
    report info "$N security patch(es) installed"
    (( rc == 102 )) && touch /run/reboot-required
    finish "$N"
  fi
  report err "zypper patch failed (exit $rc) - see $LOG"; exit 1
fi

report err "no supported package manager (apt-get, dnf, yum, zypper) found"
exit 1
