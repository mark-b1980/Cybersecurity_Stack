#!/bin/bash
# Determine script path and cd to the script directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

docker compose down -v --remove-orphans

# Delete all data in ./data EXCEPT ./data/backup (the snapshots are the backup).
# Done inside a container because filebeat's registry is owned by root.
if [ -d ./data ]; then
  docker run --rm -v "$(realpath ./data)":/data_root busybox sh -c \
    'for d in /data_root/* /data_root/.[!.]*; do
       [ -e "$d" ] && [ "$d" != /data_root/backup ] && rm -rf "$d"
     done; true'
  echo "Kept ./data/backup - delete it manually if the snapshots should go as well."
fi

bash restart.sh
