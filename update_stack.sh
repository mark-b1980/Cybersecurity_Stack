#!/bin/bash
# ---------------------------------------------------------------
# update_stack.sh - update this site to the newest pentest-experts stack version.
#
#   1. git pull (fast-forward only). Client customizations live ONLY in git-ignored files
#      (ADMIN_HANDBOOK.md 11) - a pull never overwrites them. If a tracked file was changed
#      locally the update stops and names the file.
#   2. restarts every INSTALLED component: every folder with a docker-compose.yml and an .env
#      is found automatically (new components need no list). ELK first (SIEM, rules, data views),
#      then the others in alphabetical order. Each runs its own restart.sh (else the generic
#      management_scripts/restart.sh) - they migrate data, re-apply configuration, pull pinned
#      versions and rebuild installers. Folders without .env are reported as "not installed".
#   3. rebuilds the endpoint enrollment bundle (enrolled hosts update themselves within a day).
#
# Run as the uid 1000 user:  ./update_stack.sh [--no-pull] [--only <component>]
# Failures are reported to the SIEM (stack message, process update-stack).
# ---------------------------------------------------------------
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
PULL=1; ONLY=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-pull) PULL=0; shift ;;
    --only) ONLY="$2"; shift 2 ;;
    *) echo "usage: $0 [--no-pull] [--only <component folder>]"; exit 2 ;;
  esac
done
[[ "$(id -u)" -eq 1000 ]] || echo "WARNING: run as the user with uid 1000 (data directories are owned by uid 1000)"
FAILED=()
report() { "$SCRIPT_DIR/script_samples/stack_event.sh" err update-stack "$1" 2>/dev/null || logger -p user.err -t update-stack "$1"; }

# --- 1. git pull ---------------------------------------------------------------------------------------
if [[ $PULL -eq 1 ]]; then
  changed="$(git status --porcelain --untracked-files=no)"
  if [[ -n "$changed" ]]; then
    echo "ERROR: tracked files were changed on this host - an update would overwrite them:"
    echo "$changed" | sed 's/^/  /'
    echo "Move client changes into the client files (ADMIN_HANDBOOK.md 11), then: git checkout -- <file>"
    report "update stopped: tracked files changed locally ($(echo "$changed" | awk '{print $2}' | paste -sd' '))"
    exit 1
  fi
  before="$(git rev-parse --short HEAD)"
  if ! git pull --ff-only; then
    report "git pull failed - check network / repository access on the stack host"
    exit 1
  fi
  after="$(git rev-parse --short HEAD)"
  echo "Repository: $before -> $after"
  [[ "$before" != "$after" ]] && git log --oneline "$before..$after" | sed 's/^/  /'
  # the pull may have changed this script: continue with the new version
  if [[ "$before" != "$after" ]] && ! git diff --quiet "$before" "$after" -- update_stack.sh; then
    exec "$SCRIPT_DIR/update_stack.sh" --no-pull ${ONLY:+--only "$ONLY"}
  fi
fi

# --- 2. restart all installed components (auto-discovered) ---------------------------------------
mapfile -t comps < <(find . -mindepth 2 -maxdepth 2 -name docker-compose.yml -printf '%h\n' | sed 's|^\./||' | sort)
ordered=(); for c in "${comps[@]}"; do [[ "$c" == elk ]] && ordered=(elk "${ordered[@]}") || ordered+=("$c"); done
for c in "${ordered[@]}"; do
  [[ -n "$ONLY" && "$c" != "$ONLY" ]] && continue
  if [[ ! -f "$c/.env" ]]; then
    echo "--- $c: not installed (no .env) - skipped. Install: cd $c && ./initial_setup.sh"
    continue
  fi
  echo "=== $c"
  if [[ -x "$c/restart.sh" ]]; then
    (cd "$c" && ./restart.sh) || { FAILED+=("$c"); echo "ERROR: $c/restart.sh failed"; }
  else
    (cd "$c" && bash ../management_scripts/restart.sh) || { FAILED+=("$c"); echo "ERROR: restart of $c failed"; }
  fi
done

# --- 3. enrollment bundle --------------------------------------------------------------------------
if [[ -z "$ONLY" ]]; then
  echo "=== enrollment bundle"
  enrollment/build_bundle.sh || FAILED+=("enrollment bundle")
fi

if [[ ${#FAILED[@]} -gt 0 ]]; then
  report "update finished with errors: ${FAILED[*]} - run the restart.sh of the component manually"
  echo "Update finished with ERRORS: ${FAILED[*]}"
  exit 1
fi
logger -t update-stack "update finished ($(git rev-parse --short HEAD))"
echo "Update finished - all installed components restarted."
