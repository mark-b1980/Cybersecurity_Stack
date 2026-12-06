#!/bin/bash
# ---------------------------------------------------------------
# update_version.sh - pin the Greenbone Community images in version.conf (in git, SOC maintainer tool).
#
# Usage: lib/update_version.sh
#
# Pulls every image of docker-compose.yml at its release tag (TAGS below: Greenbone publishes
# the containers as "stable" / "latest" only) and writes tag + digest to version.conf, so every
# site runs the same, known images. Then: ./restart.sh, test, commit version.conf.
# The feed data containers (vulnerability-tests, notus-data, scap-data, ...) are pinned too;
# the feed content itself is updated by the data sync, not by the image.
# ---------------------------------------------------------------
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # component folder (this script is in lib/)
cd "$SCRIPT_DIR"

REG=registry.community.greenbone.net/community
# variable in version.conf -> image:tag
TAGS=(
  GVM_VULNERABILITY_TESTS_IMAGE=vulnerability-tests:latest
  GVM_NOTUS_DATA_IMAGE=notus-data:latest
  GVM_SCAP_DATA_IMAGE=scap-data:latest
  GVM_CERT_BUND_DATA_IMAGE=cert-bund-data:latest
  GVM_DFN_CERT_DATA_IMAGE=dfn-cert-data:latest
  GVM_DATA_OBJECTS_IMAGE=data-objects:latest
  GVM_REPORT_FORMATS_IMAGE=report-formats:latest
  GVM_GPG_DATA_IMAGE=gpg-data:latest
  GVM_REDIS_SERVER_IMAGE=redis-server:latest
  GVM_PG_GVM_IMAGE=pg-gvm:stable
  GVM_PG_GVM_MIGRATOR_IMAGE=pg-gvm-migrator:stable
  GVM_GVMD_IMAGE=gvmd:stable
  GVM_GSA_IMAGE=gsa:stable-slim
  GVM_GSAD_IMAGE=gsad:stable
  GVM_CONFIG_IMAGE=gvm-config:latest
  GVM_NGINX_IMAGE=nginx:latest
  GVM_OPENVAS_SCANNER_IMAGE=openvas-scanner:stable
  GVM_OSPD_OPENVAS_IMAGE=ospd-openvas:stable
  GVM_TOOLS_IMAGE=gvm-tools:latest
)
tmp="$(mktemp)"
echo "# Pinned Greenbone Community images - written by lib/update_version.sh $(date +%F), commit after a change." > "$tmp"
for t in "${TAGS[@]}"; do
  var="${t%%=*}"; img="$REG/${t#*=}"
  docker pull -q "$img" >/dev/null || { echo "ERROR: could not pull $img"; rm -f "$tmp"; exit 1; }
  digest="$(docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$img" | grep -m1 "^${img%:*}@" | cut -d@ -f2)"
  [ -n "$digest" ] || { echo "ERROR: no digest for $img"; rm -f "$tmp"; exit 1; }
  echo "$var=$img@$digest" >> "$tmp"
  echo "$var=$img@${digest:0:19}..."
done
mv "$tmp" version.conf
echo "version.conf written - ./restart.sh, check, commit."
