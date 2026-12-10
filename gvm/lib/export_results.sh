#!/bin/bash
# ---------------------------------------------------------------
# export_results.sh - GVM scan results as JSON lines on stdout (lib/export_results.gmp.py).
# Used by scripts/gvm-export.py (results -> SIEM and GLPI); for a look by hand:
#
#   gvm/lib/export_results.sh reports [running]      newest finished report per task
#   gvm/lib/export_results.sh results <report_id>...   hosts + results of these reports
# ---------------------------------------------------------------
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$SCRIPT_DIR"
[ -f .env ] || { echo "ERROR: GVM not installed (no gvm/.env)" >&2; exit 1; }
set -a; . ./version.conf; . ./.env; set +a
docker compose run --rm -T --no-deps -v "$SCRIPT_DIR/lib/export_results.gmp.py:/soc/export_results.gmp.py:ro" \
  gvm-tools gvm-script --gmp-username admin --gmp-password "$PASSWORD" socket /soc/export_results.gmp.py "$@" \
  2> >(grep -v -E "^ *(Container|Network) " >&2)
