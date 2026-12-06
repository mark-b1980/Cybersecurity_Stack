#!/bin/bash
# ---------------------------------------------------------------
# client_installers.sh - Velociraptor client installers with the client config of
# this server embedded (server address, CA, nonce). Run by restart.sh.
#
# Usage: ./client_installers.sh
#
# data/enrollment/velociraptor-client-windows-amd64.msi   msiexec /i <file> /qn   (or GPO / RMM)
# data/enrollment/velociraptor_client_<ver>_amd64.deb     sudo apt install ./<file>
# data/enrollment/velociraptor_client_<ver>_x86_64.rpm    sudo dnf install ./<file>
# data/enrollment/client.config.yaml                      macOS / other platforms (README 5)
#
# The installers are tied to this server's CA: after a hard_reset.sh all clients
# need the new installers. They contain no private key, but keep them internal
# (the nonce lets a client enroll).
# ---------------------------------------------------------------
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

set -a; . ./version.conf; set +a
[ -s data/config/client.config.yaml ] || { echo "ERROR: no client config - run ./restart.sh first"; exit 1; }

OUT=data/enrollment
MSI="data/cache/$(basename "$VELOCIRAPTOR_MSI_URL")"

# Official Windows MSI (pinned digest), downloaded once per version
if ! echo "$VELOCIRAPTOR_MSI_SHA256  $MSI" | sha256sum -c --status - 2>/dev/null; then
  echo "Downloading $(basename "$MSI") ..."
  curl -fsSL -o "$MSI.part" "$VELOCIRAPTOR_MSI_URL"
  echo "$VELOCIRAPTOR_MSI_SHA256  $MSI.part" | sha256sum -c --status - \
    || { rm -f "$MSI.part"; echo "ERROR: SHA-256 of the MSI does not match version.conf"; exit 1; }
  mv "$MSI.part" "$MSI"
  find data/cache -name '*.msi' ! -name "$(basename "$MSI")" -delete   # older versions
fi

rm -f "$OUT"/velociraptor[-_]client*
LOG=data/cache/client_installers.log
docker compose run --rm --no-deps -T \
  -v "$(realpath data/cache)":/cache:ro -v "$(realpath "$OUT")":/out \
  --entrypoint /bin/sh velociraptor -c '
    set -e
    C=/velociraptor/config/client.config.yaml
    velociraptor --nobanner config repack --msi "/cache/'"$(basename "$MSI")"'" "$C" /out/velociraptor-client-windows-amd64.msi
    velociraptor --nobanner --config "$C" debian client --output /out/
    velociraptor --nobanner --config "$C" rpm client --output /out/
  ' >"$LOG" 2>&1 || { echo "ERROR: building the client installers failed:"; tail -n 20 "$LOG"; exit 1; }
cp data/config/client.config.yaml "$OUT/client.config.yaml"
chmod 600 "$OUT"/*

echo "Client installers (Velociraptor ${VELOCIRAPTOR_VERSION}) in $SCRIPT_DIR/$OUT:"
ls -1 "$OUT" | sed 's/^/  /'
