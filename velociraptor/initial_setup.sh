#!/bin/bash
# ---------------------------------------------------------------
# initial_setup.sh - first installation of Velociraptor at a site.
#
# Usage: ./initial_setup.sh [<server address>]
#
# <server address> = IP or DNS name the clients use to reach this host (port 8000);
# it is embedded in every client installer. Asked for if not given.
# Writes .env (admin password, server address) and runs restart.sh, which generates
# the keys, starts the server and writes the client installers.
# Refuses to run over an existing installation - use ./hard_reset.sh to start over.
# ---------------------------------------------------------------
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [ -f .env ] || [ -s data/config/server.config.yaml ] || [ -f data/server.config.yaml ]; then
  echo "ERROR: Velociraptor is already installed here (.env / data/ exist)."
  echo "       ./restart.sh to restart or update, ./hard_reset.sh to start over (new keys -> reinstall all clients)."
  exit 1
fi

SERVER_ADDRESS="${1:-}"
if [ -z "$SERVER_ADDRESS" ]; then
  DEFAULT="$(hostname -I | awk '{print $1}')"
  read -r -p "IP or DNS name the clients use to reach this host [${DEFAULT}]: " SERVER_ADDRESS
  SERVER_ADDRESS="${SERVER_ADDRESS:-$DEFAULT}"
fi

umask 077
cat > .env <<ENV
# Velociraptor site values (git-ignored) - keep a copy in the password manager
ADMIN_USER=admin
ADMIN_PASSWORD=$(tr -dc A-Za-z0-9 </dev/urandom | head -c 24)
SERVER_ADDRESS=${SERVER_ADDRESS}
ENV

./restart.sh

echo "--------------------------------------------------------"
echo "Velociraptor GUI: https://${SERVER_ADDRESS}:8889/"
echo "User: admin   Password: $(grep ^ADMIN_PASSWORD= .env | cut -d= -f2-)"
echo "--------------------------------------------------------"
echo "Next: back up data/config + .env (README 3), deploy the client installers (README 5)."
