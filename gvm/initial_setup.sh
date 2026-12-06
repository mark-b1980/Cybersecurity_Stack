#!/bin/bash
# ---------------------------------------------------------------
# initial_setup.sh - first installation of GVM (Greenbone Community Edition) at a site.
#
# Usage: ./initial_setup.sh
# Writes .env (data directory, admin password) and runs restart.sh, which starts GVM and
# sets the admin password. Refuses to run over an existing installation - ./hard_reset.sh
# to start over.
# ---------------------------------------------------------------
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [ -f .env ]; then
  echo "ERROR: GVM is already installed here (.env exists)."
  echo "       ./restart.sh to restart, ./hard_reset.sh to start over."
  exit 1
fi

echo "GVM scans every site network weekly (vulnerability scan, Saturday evening, one network after the other)."
echo "Default (Enter): $(../elk/lib/site_networks.py)"
echo "  = the /24 of every DNS_SERVERS IP (ELK custom_vars.conf) + this host's networks, without GUEST_NETWORKS."
echo "Or enter the networks (CIDR or first-last, space-separated), 'off' = no scheduled scans."
read -r -p "Networks to scan [Enter = default]: " SCAN_RANGES

umask 077
cat > .env <<ENV
# GVM - written by initial_setup.sh. Keep it: PASSWORD is applied to the user "admin" by every restart.sh
DATA_ROOT_DIR=./data
PASSWORD=$(tr -dc A-Za-z0-9 </dev/urandom | head -c 24)
# Weekly scans (lib/configure_scans.sh, README "Scans"): networks - CIDR or first-last, space-separated,
# off = none; empty = all site networks (the /24 of every ELK DNS_SERVERS IP + this host's networks,
# without GUEST_NETWORKS). First scan GVM_SCAN_DAY (MO..SU) at GVM_SCAN_HOUR, next network GVM_SCAN_SPACING h later.
GVM_SCAN_RANGES="${SCAN_RANGES}"
GVM_SCAN_DAY=SA
GVM_SCAN_HOUR=20
GVM_SCAN_SPACING=3
GVM_SCAN_PORTS=iana-tcp
# Load limits: scans at the same time (others wait as "Queued"), hosts per scan at the same time, tests per host
GVM_MAX_SCANS=1
GVM_SCAN_MAX_HOSTS=5
GVM_SCAN_MAX_CHECKS=3
ENV
umask 022

./restart.sh
. ./.env
echo "--------------------------------------------------------"
echo "GVM admin password (user admin): $PASSWORD"
echo "Store .env in the password manager."
echo "--------------------------------------------------------"
echo "The feed sync runs in the background after the first start."
echo "The web UI works now. The feed loads in the background (about 1 h); the weekly scans are created"
echo "automatically as soon as it is ready (alert if not) - later: Scans -> Tasks, 'SOC - weekly scan <network>'."
