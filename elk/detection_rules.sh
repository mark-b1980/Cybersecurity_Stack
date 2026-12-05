#!/bin/bash
# ---------------------------------------------------------------
# detection_rules.sh - install / update the Elastic prebuilt detection
# rules, enable the baseline, keep tuned-out rules disabled and import
# the own (custom) rules. Idempotent, run by restart.sh / initial_setup.sh.
#
# Config (per client, see README "Detection rules"):
#   detection_rules/enabled_tags.conf    data sources whose rules are enabled
#   detection_rules/disabled_rules.conf  rule names that always stay disabled
#   detection_rules/custom/*.ndjson      own rules (Kibana rule export format)
# ---------------------------------------------------------------
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

ELASTIC_PASSWORD="$(grep -s '^ELASTIC_PASSWORD=' .env | cut -d= -f2-)"
KB="http://localhost:$(grep -s '^KIBANA_PORT=' .env | cut -d= -f2- || echo 5601)"
CONF=detection_rules
kb() {  # kb <METHOD> <path> [json]
  curl -s -u "elastic:${ELASTIC_PASSWORD}" -H 'kbn-xsrf: 1' -H 'Content-Type: application/json' \
       -H 'elastic-api-version: 2023-10-31' -X "$1" "$KB$2" ${3:+-d "$3"}
}
conf_lines() { grep -v '^\s*#' "$1" 2>/dev/null | sed 's/\s*#.*//; s/\s*$//' | grep -v '^$'; }
bulk() {  # bulk <enable|disable> <KQL filter>
  local q; q=$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$2")
  kb POST /api/detection_engine/rules/_bulk_action "{\"action\":\"$1\",\"query\":$q}" \
    | python3 -c "import sys,json; d=json.load(sys.stdin); s=d.get('attributes',{}).get('summary',d); print('   ', s)"
}

echo "Waiting for Kibana ..."
for i in $(seq 1 60); do
  kb GET /api/detection_engine/rules/prepackaged/_status | grep -q rules_installed && break
  sleep 10
done

# 1. Install / update Elastic prebuilt rules (new rules are installed disabled)
#    a) install the rule package (security_detection_engine) via Fleet,
#    b) wait until Kibana lists its rules (installed + not_installed > 0),
#    c) install / update the rules, retry on errors.
count() { python3 -c "import sys,json
try: d=json.load(sys.stdin); print(d.get('rules_installed',0)+d.get('rules_not_installed',0) if '$1'=='total' else d.get('$1',0))
except Exception: print(0)"; }
#    Kibana does NOT load the package by itself (only when the Security app is opened in
#    the browser) - so install it explicitly via Fleet (latest version, idempotent).
pkg_status() { kb GET /api/fleet/epm/packages/security_detection_engine | python3 -c "import sys,json
try: print(json.load(sys.stdin)['item'].get('status',''))
except Exception: print('')"; }
for try in 1 2 3; do
  [[ "$(pkg_status)" == installed ]] && break
  echo "Installing the prebuilt rule package security_detection_engine (try $try, ~1 min) ..."
  curl -s -m 600 -u "elastic:${ELASTIC_PASSWORD}" -H 'kbn-xsrf: 1' -H 'Content-Type: application/json' \
       -H 'elastic-api-version: 2023-10-31' -X POST "$KB/api/fleet/epm/packages/security_detection_engine" \
       -d '{"force":true}' | head -c 200; echo
  sleep 10
done
[[ "$(pkg_status)" == installed ]] || echo "ERROR: rule package security_detection_engine not installed - check Kibana internet access (epr.elastic.co)"
echo "Waiting for the prebuilt rule package ..."
for i in $(seq 1 40); do
  status=$(kb GET /api/detection_engine/rules/prepackaged/_status)
  (( $(count total <<<"$status") > 0 )) && break
  sleep 15
done
for try in 1 2 3 4 5; do
  status=$(kb GET /api/detection_engine/rules/prepackaged/_status)
  (( $(count rules_not_installed <<<"$status") + $(count rules_not_updated <<<"$status") > 0 )) || break
  echo "Installing / updating Elastic prebuilt rules (try $try, takes a few minutes) ..."
  echo "   $(curl -s -m 900 -u "elastic:${ELASTIC_PASSWORD}" -H 'kbn-xsrf: 1' \
        -H 'elastic-api-version: 2023-10-31' -X PUT "$KB/api/detection_engine/rules/prepackaged" | head -c 300)"
  sleep 30
done
status=$(kb GET /api/detection_engine/rules/prepackaged/_status)
MIN_PREBUILT=500   # plausibility check - Elastic ships ~2000+ rules, the exact number changes with every release
if (( $(count rules_installed <<<"$status") < MIN_PREBUILT || $(count rules_not_installed <<<"$status") > 0 )); then
  echo "ERROR: prebuilt rules not (fully) installed (expected at least $MIN_PREBUILT): $status - run ./detection_rules.sh again"
fi

# 2. Enable the baseline: per data source, severity medium+, no building-block rules
echo "Enabling baseline rules:"
while IFS= read -r tag; do
  echo "  $tag"
  bulk enable "alert.attributes.tags:\"$tag\" AND alert.attributes.params.immutable:true AND alert.attributes.params.severity:(medium OR high OR critical) AND NOT alert.attributes.tags:\"Rule Type: BBR\" AND alert.attributes.enabled:false"
done < <(conf_lines "$CONF/enabled_tags.conf")

# 2b. Threat intel indicator match rules (abuse.ch / OTX feeds, see kibana_setup.sh) - only with a key
if grep -qsE '^(ABUSECH_AUTH_KEY|OTX_API_KEY)=.' .env; then
  echo "Enabling threat intel indicator match rules"
  bulk enable 'alert.attributes.params.type:threat_match AND alert.attributes.params.immutable:true AND alert.attributes.name:("Threat Intel IP Address Indicator Match" OR "Threat Intel URL Indicator Match" OR "Threat Intel Hash Indicator Match" OR "Threat Intel Windows Registry Indicator Match") AND alert.attributes.enabled:false'
fi

# 3. Keep tuned-out rules disabled
while IFS= read -r name; do
  echo "Disabling (tuned out): $name"
  bulk disable "alert.attributes.name:\"$name\" AND alert.attributes.enabled:true"
done < <(conf_lines "$CONF/disabled_rules.conf")

# 4. Import own rules (overwrite = the repository version wins).
#    {{NAME}} placeholders are filled from custom_vars.conf by render_custom.py.
if [[ ! -f "$CONF/custom_vars.conf" ]]; then
  cp "$CONF/custom_vars.conf.sample" "$CONF/custom_vars.conf"
  echo "WARNING: $CONF/custom_vars.conf was missing - created from the template. Set DNS_SERVERS"
  echo "         (pfSense IP of every network) and EXCLUDED_HOSTS there, then run ./detection_rules.sh again."
fi
files=("$CONF"/custom/*.ndjson)
if [[ -e "${files[0]}" ]]; then
  echo "Importing custom rules: ${files[*]##*/}"
  python3 "$CONF/render_custom.py" "$CONF/custom_vars.conf" "$(grep -s '^ELASTIC_IP=' .env | cut -d= -f2-)" \
    "${files[@]}" > /tmp/custom_rules.$$.ndjson
  # Keep rule exceptions added in Kibana: the overwrite import would detach them, so copy
  # the current exceptions_list of each existing rule into the import file.
  EP="$ELASTIC_PASSWORD" KB="$KB" python3 - /tmp/custom_rules.$$.ndjson <<'PY'
import json, sys, os, base64, urllib.request, urllib.error
h = {'Authorization': 'Basic ' + base64.b64encode(('elastic:' + os.environ['EP']).encode()).decode(),
     'elastic-api-version': '2023-10-31'}
rules = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
for r in rules:
    try:
        cur = json.load(urllib.request.urlopen(urllib.request.Request(
            os.environ['KB'] + '/api/detection_engine/rules?rule_id=' + r['rule_id'], headers=h)))
        if cur.get('exceptions_list'):
            r['exceptions_list'] = cur['exceptions_list']
    except urllib.error.HTTPError:
        pass                                   # new rule - nothing to keep
open(sys.argv[1], 'w').write(''.join(json.dumps(r) + '\n' for r in rules))
PY
  # Delete own rules (tag "SOC Custom") that are no longer in the repository
  EP="$ELASTIC_PASSWORD" KB="$KB" python3 - /tmp/custom_rules.$$.ndjson <<'PY' | while read -r old; do echo "Deleting removed custom rule: $old"; kb DELETE "/api/detection_engine/rules?rule_id=$old" >/dev/null; done
import json,sys,os,base64,urllib.request
keep={json.loads(l)['rule_id'] for l in open(sys.argv[1]) if l.strip()}
h={'Authorization':'Basic '+base64.b64encode(('elastic:'+os.environ['EP']).encode()).decode(),'elastic-api-version':'2023-10-31'}
u=os.environ['KB']+'/api/detection_engine/rules/_find?per_page=100&filter=alert.attributes.tags:%22SOC%20Custom%22'
for r in json.load(urllib.request.urlopen(urllib.request.Request(u,headers=h)))['data']:
    if not r['immutable'] and r['rule_id'] not in keep: print(r['rule_id'])
PY
  curl -s -u "elastic:${ELASTIC_PASSWORD}" -H 'kbn-xsrf: 1' -H 'elastic-api-version: 2023-10-31' \
       -X POST "$KB/api/detection_engine/rules/_import?overwrite=true" \
       -F "file=@/tmp/custom_rules.$$.ndjson" \
    | python3 -c "import sys,json; d=json.load(sys.stdin); print('   success:', d.get('success_count'), 'errors:', [e.get('error',{}).get('message') for e in d.get('errors',[])])"
  rm -f /tmp/custom_rules.$$.ndjson
fi

enabled=$(kb GET "/api/detection_engine/rules/_find?per_page=1&filter=alert.attributes.enabled:true" | python3 -c "import sys,json; print(json.load(sys.stdin).get('total'))")
MIN_ENABLED=100    # plausibility check for the baseline (~280 with the default enabled_tags.conf)
if [[ "$enabled" =~ ^[0-9]+$ ]] && (( enabled >= MIN_ENABLED )); then
  echo "Detection rules OK - ${enabled} rules enabled"
else
  echo "ERROR: only '${enabled}' rules enabled (expected at least $MIN_ENABLED) - check the output above, run ./detection_rules.sh again"
fi
