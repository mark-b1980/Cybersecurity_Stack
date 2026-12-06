#!/bin/bash
# ---------------------------------------------------------------
# update_version.sh - pin a Velociraptor release in version.conf (in git).
#
# Usage: lib/update_version.sh            -> latest release
#        lib/update_version.sh v0.77.4    -> a given release tag
#
# Reads the release from the GitHub API and writes the download URLs and the
# SHA-256 digests of the Linux server binary, the Windows MSI and the static (musl)
# Linux client binary to version.conf.
# The Docker build and client_installers.sh only accept files with these digests.
# Then: ./restart.sh (builds the new image), test, commit version.conf.
# ---------------------------------------------------------------
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # component folder (this script is in lib/)
cd "$SCRIPT_DIR"

API="https://api.github.com/repos/Velocidex/velociraptor/releases"
if [ $# -ge 1 ]; then URL="$API/tags/$1"; else URL="$API/latest"; fi

curl -fsSL "$URL" | python3 -c '
import json, re, sys
rel = json.load(sys.stdin)
def asset(pattern):
    tag = rel["tag_name"]
    for a in rel["assets"]:
        name, digest = a["name"], a.get("digest") or ""
        if re.search(pattern, name):
            if not digest.startswith("sha256:"):
                sys.exit(f"ERROR: no sha256 digest for {name} in the GitHub API")
            return a["browser_download_url"], digest.split(":", 1)[1]
    sys.exit(f"ERROR: no asset matching {pattern} in release {tag}")
srv_url, srv_sha = asset(r"-linux-amd64\.gz$")
msi_url, msi_sha = asset(r"-windows-amd64\.msi$")
lin_url, lin_sha = asset(r"-linux-amd64-musl\.gz$")
print(f"""# Pinned Velociraptor release - written by lib/update_version.sh, commit after a change.
VELOCIRAPTOR_VERSION={rel["tag_name"].lstrip("v")}
VELOCIRAPTOR_SERVER_URL={srv_url}
VELOCIRAPTOR_SERVER_SHA256={srv_sha}
VELOCIRAPTOR_MSI_URL={msi_url}
VELOCIRAPTOR_MSI_SHA256={msi_sha}
VELOCIRAPTOR_LINUX_CLIENT_URL={lin_url}
VELOCIRAPTOR_LINUX_CLIENT_SHA256={lin_sha}""")
' > version.conf.new

mv version.conf.new version.conf
cat version.conf
echo
echo "Next: ./restart.sh (rebuilds the server image and the client installers), then commit version.conf."
echo "Existing clients keep their version until the new installers are deployed (README 5)."
