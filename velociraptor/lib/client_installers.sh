#!/bin/bash
# ---------------------------------------------------------------
# client_installers.sh - Velociraptor client installers with the client config of
# this server embedded (server address, CA, nonce). Run by restart.sh.
#
# Usage: lib/client_installers.sh
#
# data/enrollment/velociraptor-client-windows-amd64.msi   msiexec /i <file> /qn   (or GPO / RMM)
# data/enrollment/velociraptor_client_<ver>_amd64.deb     sudo apt install ./<file>   (static musl build:
#                                                         runs on any glibc version)
# data/enrollment/velociraptor_client_<ver>_x86_64.rpm    sudo dnf install ./<file>
# data/enrollment/client.config.yaml                      macOS / other platforms (README 5)
#
# The installers are tied to this server's CA: after a hard_reset.sh all clients
# need the new installers. They contain no private key, but keep them internal
# (the nonce lets a client enroll).
# ---------------------------------------------------------------
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # component folder (this script is in lib/)
cd "$SCRIPT_DIR"

set -a; . ./version.conf; set +a
[ -s data/config/client.config.yaml ] || { echo "ERROR: no client config - run ./restart.sh first"; exit 1; }

OUT=data/enrollment

fetch() {  # fetch <url> <sha256> -> data/cache/<file name> (pinned digest), downloaded once per version
  local f="data/cache/$(basename "$1")"
  if ! echo "$2  $f" | sha256sum -c --status - 2>/dev/null; then
    echo "Downloading $(basename "$f") ..." >&2
    curl -fsSL -o "$f.part" "$1"
    echo "$2  $f.part" | sha256sum -c --status - \
      || { rm -f "$f.part"; echo "ERROR: SHA-256 of $(basename "$f") does not match version.conf" >&2; exit 1; }
    mv "$f.part" "$f"
  fi
  echo "$f"
}
MSI="$(fetch "$VELOCIRAPTOR_MSI_URL" "$VELOCIRAPTOR_MSI_SHA256")"
# Linux packages use the static musl build: the standard build needs glibc >= 2.38
# (fails on Debian 12, Ubuntu 22.04, RHEL 8/9 with "GLIBC_2.38 not found")
LINUX_GZ="$(fetch "$VELOCIRAPTOR_LINUX_CLIENT_URL" "$VELOCIRAPTOR_LINUX_CLIENT_SHA256")"
LINUX_BIN="${LINUX_GZ%.gz}"
gunzip -c "$LINUX_GZ" > "$LINUX_BIN" && chmod 755 "$LINUX_BIN"
# remove downloads of older versions
find data/cache -type f ! -name "$(basename "$MSI")" ! -name "$(basename "$LINUX_GZ")" \
  ! -name "$(basename "$LINUX_BIN")" ! -name '*.log' -delete

rm -f "$OUT"/velociraptor[-_]client*
LOG=data/cache/client_installers.log
docker compose run --rm --no-deps -T \
  -v "$(realpath data/cache)":/cache:ro -v "$(realpath "$OUT")":/out \
  --entrypoint /bin/sh velociraptor -c '
    set -e
    C=/velociraptor/config/client.config.yaml
    velociraptor --nobanner config repack --msi "/cache/'"$(basename "$MSI")"'" "$C" /out/velociraptor-client-windows-amd64.msi
    L="/cache/'"$(basename "$LINUX_BIN")"'"
    velociraptor --nobanner --config "$C" debian client --binary "$L" --output /out/
    velociraptor --nobanner --config "$C" rpm client --binary "$L" --output /out/
  ' >"$LOG" 2>&1 || { echo "ERROR: building the client installers failed:"; tail -n 20 "$LOG"; exit 1; }
cp data/config/client.config.yaml "$OUT/client.config.yaml"
chmod 600 "$OUT"/*

echo "Client installers (Velociraptor ${VELOCIRAPTOR_VERSION}) in $SCRIPT_DIR/$OUT:"
ls -1 "$OUT" | sed 's/^/  /'
