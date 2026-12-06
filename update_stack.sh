#!/bin/bash
# ---------------------------------------------------------------
# update_stack.sh - update this site to the newest pentest-experts stack version.
#
#   1. Stops if a tracked file was changed on this host (client changes belong in git-ignored
#      client files - ADMIN_HANDBOOK.md 11 - so a pull never overwrites them).
#   2. git pull (fast-forward only).
#   3. Restarts every INSTALLED component (folder with docker-compose.yml + .env) whose folder
#      changed in the pull - usually only ELK (rules, data views, settings). New hunts / daily
#      scripts in scripts/ need nothing: cron runs them. A new component is only listed - an
#      admin installs it with its initial_setup.sh.
#   4. Rebuilds the enrollment bundle when enrollment/ or endpoint_security/ changed and no
#      component restart did it already (enrolled hosts update themselves within a day).
#
# Run as the uid 1000 user:  ./update_stack.sh
# Failures are reported to the SIEM (stack message, process.name update-stack).
# ---------------------------------------------------------------
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
[[ "$(id -u)" -eq 1000 ]] || echo "WARNING: run as the user with uid 1000 (data directories are owned by uid 1000)"
report() { "$SCRIPT_DIR/script_samples/stack_event.sh" err update-stack "$1" 2>/dev/null || logger -p user.err -t update-stack "$1"; }

# --- 1. no local changes in tracked files -------------------------------------------------------
changed="$(git status --porcelain --untracked-files=no)"
if [[ -n "$changed" ]]; then
  echo "ERROR: tracked files were changed on this host - an update would overwrite them:"
  echo "$changed" | sed 's/^/  /'
  echo "Move client changes into the client files (ADMIN_HANDBOOK.md 11), then: git checkout -- <file>"
  report "update stopped: tracked files changed locally ($(echo "$changed" | awk '{print $2}' | paste -sd' '))"
  exit 1
fi

# --- 2. pull (skipped when the new version of this script continues an update) ---------------------
if [[ -n "${UPDATE_BEFORE:-}" ]]; then
  before="$UPDATE_BEFORE"; after="$(git rev-parse HEAD)"
else
  before="$(git rev-parse HEAD)"
  if ! git pull --ff-only; then
    report "git pull failed - check network / repository access on the stack host"
    exit 1
  fi
  after="$(git rev-parse HEAD)"
  if [[ "$before" == "$after" ]]; then echo "Already up to date - nothing to restart."; exit 0; fi
  git log --oneline "$before..$after" | sed 's/^/  /'
  # the pull changed this script: continue with the new version
  if ! git diff --quiet "$before" "$after" -- update_stack.sh; then
    exec env UPDATE_BEFORE="$before" "$SCRIPT_DIR/update_stack.sh"
  fi
fi
files="$(git diff --name-only "$before" "$after")"

# --- 3. restart changed, installed components (ELK first) ------------------------------------------
FAILED=(); RESTARTED=()
mapfile -t comps < <(find . -mindepth 2 -maxdepth 2 -name docker-compose.yml -printf '%h\n' | sed 's|^\./||' | sort)
ordered=(); for c in "${comps[@]}"; do [[ "$c" == elk ]] && ordered=(elk "${ordered[@]}") || ordered+=("$c"); done
for c in "${ordered[@]}"; do
  if [[ ! -f "$c/.env" ]]; then
    grep -q "^$c/" <<<"$files" && echo "NEW / not installed: $c - an admin installs it: cd $c && ./initial_setup.sh"
    continue
  fi
  grep -q "^$c/" <<<"$files" || continue
  echo "=== $c changed - restarting"
  if (cd "$c" && ./restart.sh); then RESTARTED+=("$c"); else FAILED+=("$c"); echo "ERROR: $c/restart.sh failed"; fi
done

# --- 4. enrollment bundle (glpi / elk / velociraptor restart.sh rebuild it anyway) ------------------
if grep -qE '^(enrollment|endpoint_security)/' <<<"$files" && [[ -f glpi/.env ]] \
   && [[ " ${RESTARTED[*]} " != *" glpi "* && " ${RESTARTED[*]} " != *" elk "* && " ${RESTARTED[*]} " != *" velociraptor "* ]]; then
  echo "=== enrollment bundle"
  enrollment/build_bundle.sh || FAILED+=("enrollment bundle")
fi

if [[ ${#FAILED[@]} -gt 0 ]]; then
  report "update finished with errors: ${FAILED[*]} - run ./restart.sh of the component manually"
  echo "Update finished with ERRORS: ${FAILED[*]}"
  exit 1
fi
logger -t update-stack "update finished ($(git rev-parse --short HEAD), restarted: ${RESTARTED[*]:-none})"
echo "Update finished - restarted: ${RESTARTED[*]:-nothing (no installed component changed)}"
