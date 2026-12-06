#!/bin/bash
# ---------------------------------------------------------------
# update_version.sh - pin GLPI and GLPI Agent releases in version.conf (in git).
#
# Usage: lib/update_version.sh                 -> latest GLPI + latest agent
#        lib/update_version.sh 12.0.3 1.21     -> given versions
#
# GLPI:  official image glpi/glpi:<version> (Docker Hub)
# Agent: Windows MSI, Linux installer and macOS packages from GitHub, with the SHA-256
#        digests from the GitHub API - agent_installers.sh refuses other files.
# MariaDB / nginx stay on the LTS / stable line set below - change them here by hand.
# Then: ./restart.sh (dumps the database first, GLPI updates its schema on start), commit version.conf.
# ---------------------------------------------------------------
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # component folder (this script is in lib/)
cd "$SCRIPT_DIR"

MARIADB_VERSION=11.4        # LTS line
NGINX_VERSION=1.28-alpine   # stable line

GH=https://api.github.com/repos/glpi-project
if [ $# -ge 1 ]; then GLPI_VERSION="$1"; else
  GLPI_VERSION="$(curl -fsSL "$GH/glpi/releases/latest" | python3 -c 'import sys,json; print(json.load(sys.stdin)["tag_name"])')"
fi
curl -fsSL -o /dev/null "https://hub.docker.com/v2/repositories/glpi/glpi/tags/${GLPI_VERSION}" \
  || { echo "ERROR: image glpi/glpi:${GLPI_VERSION} not found on Docker Hub"; exit 1; }
if [ $# -ge 2 ]; then AURL="$GH/glpi-agent/releases/tags/$2"; else AURL="$GH/glpi-agent/releases/latest"; fi

curl -fsSL "$AURL" | python3 -c '
import json, re, sys
rel = json.load(sys.stdin)
tag = rel["tag_name"]
def asset(key, pattern):
    for a in rel["assets"]:
        name, digest = a["name"], a.get("digest") or ""
        if re.search(pattern, name):
            if not digest.startswith("sha256:"):
                sys.exit(f"ERROR: no sha256 digest for {name} in the GitHub API")
            print(f"{key}_URL=" + a["browser_download_url"])
            print(f"{key}_SHA256=" + digest.split(":", 1)[1])
            return
    sys.exit(f"ERROR: no asset matching {pattern} in agent release {tag}")
print("GLPI_AGENT_VERSION=" + tag)
asset("GLPI_AGENT_MSI", r"^GLPI-Agent-[\d.]+-x64\.msi$")
asset("GLPI_AGENT_LINUX", r"^glpi-agent-[\d.]+-linux-installer\.pl$")
asset("GLPI_AGENT_APPIMAGE", r"^glpi-agent-[\d.]+-x86_64\.AppImage$")
asset("GLPI_AGENT_MACOS_ARM64", r"^GLPI-Agent-[\d.]+_arm64\.pkg$")
asset("GLPI_AGENT_MACOS_X86_64", r"^GLPI-Agent-[\d.]+_x86_64\.pkg$")
' > agent.part

{
  echo "# Pinned versions - written by lib/update_version.sh, commit after a change."
  echo "GLPI_VERSION=${GLPI_VERSION}"
  echo "MARIADB_VERSION=${MARIADB_VERSION}"
  echo "NGINX_VERSION=${NGINX_VERSION}"
  cat agent.part
} > version.conf.new
rm -f agent.part
mv version.conf.new version.conf
cat version.conf
echo
echo "Next: ./restart.sh (database dump first, then GLPI updates its schema), commit version.conf."
