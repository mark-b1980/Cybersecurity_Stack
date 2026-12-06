#!/usr/bin/env bash
set -euo pipefail
CFG=/etc/sysmon/config.xml
. /etc/os-release

if ! command -v sysmon >/dev/null; then
  case " $ID ${ID_LIKE:-} " in
    *" ubuntu "*|*" debian "*)
      # Microsoft repository of the Debian / Ubuntu base release. Derivatives (Parrot, Kali, Mint ...)
      # report their own version (Parrot even "ID=debian VERSION_ID=6.4") -> Ubuntu codename, else
      # the Debian release that matches the C library (2.31 = 11, 2.36 = 12, 2.41 = 13).
      if [ "$ID" = ubuntu ]; then base=ubuntu; ver=$VERSION_ID
      elif [ -n "${UBUNTU_CODENAME:-}" ]; then
        base=ubuntu; ver=$(case $UBUNTU_CODENAME in focal) echo 20.04;; jammy) echo 22.04;; *) echo 24.04;; esac)
      elif [ "$ID" = debian ] && [[ "${NAME:-}" == Debian* ]] && [[ "$VERSION_ID" =~ ^1[1-9]$ ]]; then
        base=debian; ver=$VERSION_ID
      else
        base=debian
        ver=$(case "$(ldd --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+$')" in 2.31) echo 11;; 2.36) echo 12;; 2.4[1-9]) echo 13;; *) echo 12;; esac)
      fi
      echo "Microsoft repository: $base $ver"
      curl -fsSLo /tmp/ms.deb "https://packages.microsoft.com/config/$base/$ver/packages-microsoft-prod.deb"
      dpkg -i /tmp/ms.deb && apt-get update -qq && apt-get install -y sysmonforlinux ;;
    *" rhel "*|*" centos "*|*" ol "*)
      rpm -Uvh "https://packages.microsoft.com/config/rhel/${VERSION_ID%%.*}/packages-microsoft-prod.rpm" || true
      dnf install -y sysmonforlinux ;;
    *) echo "Unsupported distribution: $ID" >&2; exit 1 ;;
  esac
fi

mkdir -p /etc/sysmon
# config: SYSMON_CONFIG (enrollment bundle) > config.xml next to this script > repository on GitHub
if [ -n "${SYSMON_CONFIG:-}" ]; then cp "$SYSMON_CONFIG" "$CFG"
elif [ -f "$(dirname "$0")/config.xml" ]; then cp "$(dirname "$0")/config.xml" "$CFG"
else curl -fsSLo "$CFG" https://raw.githubusercontent.com/mark-b1980/Cybersecurity_Stack/refs/heads/main/endpoint_security/Sysmon/Linux/config.xml
fi
if systemctl is-active -q sysmon; then sysmon -c "$CFG"; else sysmon -accepteula -i "$CFG"; fi

# allow large events in rsyslog
if [ -f /etc/rsyslog.conf ] && ! grep -q MaxMessageSize /etc/rsyslog.conf; then
  sed -i '1i $MaxMessageSize 64k' /etc/rsyslog.conf && systemctl restart rsyslog
fi
