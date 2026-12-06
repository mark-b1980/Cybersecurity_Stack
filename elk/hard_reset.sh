#!/bin/bash
# Determine script path and cd to the script directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "This deletes ALL ELK data: logs, alerts, snapshots, certificates, passwords (.env)."
echo "Enrolled Elastic Agents must be re-enrolled afterwards."
read -r -p "Type DELETE to continue: " confirm
if [ "$confirm" != "DELETE" ]; then
    echo "Aborted."
    exit 1
fi

echo "Stopping and removing Docker containers, volumes, and orphans..."
set -a; . ./version.conf; set +a
docker compose down -v --remove-orphans
sudo rm -rf data .env .env.bak-*

echo "Running initial setup..."
./initial_setup.sh

echo "Running fetch_*.sh to fetch additional logs..."
cd ../scripts/
bash fetch_*.sh 

