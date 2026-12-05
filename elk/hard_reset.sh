#!/bin/bash
# Determine script path and cd to the script directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "Deleting all data - are you sure?"
read -r -p "Enter y to confirm or anything else to quit: " confirm
if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
    echo "Cancelled."
    exit 0
fi

echo "Stopping and removing Docker containers, volumes, and orphans..."
docker compose down -v --remove-orphans
sudo rm -rf data .env .env.bak-*

echo "Running initial setup..."
./initial_setup.sh

echo "Running fetch_webhost_logs.sh to fetch logs..."
cd ../scripts/
bash fetch_webhost_logs.sh 

