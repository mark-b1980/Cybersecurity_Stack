#!/bin/bash
# ---------------------------------------------------------------
# update_version.sh - pin an Elastic Stack version in version.conf (in git).   SOC maintainer task.
#
# Usage: lib/update_version.sh            -> latest release (GitHub API, elastic/elasticsearch)
#        lib/update_version.sh 9.5.8      -> a given version
#
# Checks that EVERY image of docker-compose.yml exists for that version before writing it
# (Elastic sometimes publishes images days apart). Then: ./restart.sh, test, commit version.conf
# - the sites get it with update_stack.sh.
# Only minor / patch updates this way; read the upgrade notes before a major version.
# ---------------------------------------------------------------
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # component folder (this script is in lib/)
cd "$SCRIPT_DIR"

V="${1:-}"
if [[ -z "$V" ]]; then
  V="$(curl -fsSL https://api.github.com/repos/elastic/elasticsearch/releases/latest \
       | python3 -c 'import json,sys; print(json.load(sys.stdin)["tag_name"].lstrip("v"))')"
fi
[[ "$V" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "ERROR: invalid version '$V'"; exit 1; }
CUR="$(grep -s '^STACK_VERSION=' version.conf | cut -d= -f2-)"
[[ "${CUR%%.*}" == "${V%%.*}" ]] || echo "WARNING: major version change ${CUR} -> ${V} - read the Elastic upgrade notes first."

missing=0
for img in $(grep -o 'docker.elastic.co/[^:]*:${STACK_VERSION}' docker-compose.yml | sort -u); do
  ref="${img%:*}:${V}"
  if docker manifest inspect "$ref" >/dev/null 2>&1; then echo "  ok       $ref"; else echo "  MISSING  $ref"; missing=1; fi
done
[[ $missing -eq 0 ]] || { echo "ERROR: not all images exist for $V yet - try again later."; exit 1; }

printf '# Pinned Elastic Stack version - written by lib/update_version.sh, commit after a change.\nSTACK_VERSION=%s\n' "$V" > version.conf
echo "version.conf: STACK_VERSION=$V (was ${CUR:-none})"
echo "Next: ./restart.sh, test, commit version.conf."
