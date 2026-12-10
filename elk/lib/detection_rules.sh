#!/bin/bash
# ---------------------------------------------------------------
# detection_rules.sh - install / update the Elastic prebuilt detection
# rules, enable the baseline, keep tuned-out rules disabled and import
# the own (custom) rules. Idempotent, run by restart.sh / initial_setup.sh.
#
# Config (per client, see README "Detection rules"):
#   detection_rules/enabled_tags.conf    data sources whose rules are enabled
#   detection_rules/disabled_rules.conf  rule names that always stay disabled
#   detection_rules/disabled_rules.site.conf  same, for this client only (git-ignored)
#   detection_rules/custom/*.ndjson      own rules (Kibana rule export format)
# ---------------------------------------------------------------
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # component folder (this script is in lib/)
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
  echo "ERROR: prebuilt rules not (fully) installed (expected at least $MIN_PREBUILT): $status - run ./restart.sh again"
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
done < <(conf_lines "$CONF/disabled_rules.conf"; conf_lines "$CONF/disabled_rules.site.conf")

# 3b. LLM rules (ES|QL COMPLETION) need an inference endpoint of Elastic Cloud (EIS) - they FAIL on
#     every run on a self-hosted stack. Disable all of them, also ones added by future rule updates.
llm_ids=$(kb GET "/api/detection_engine/rules/_find?per_page=1000&filter=alert.attributes.params.type:esql%20AND%20alert.attributes.enabled:true" \
  | python3 -c 'import sys,json,re
print(" ".join(r["id"] for r in json.load(sys.stdin).get("data",[]) if re.search(r"\|\s*COMPLETION\b", r.get("query",""))))')
if [[ -n "$llm_ids" ]]; then
  echo "Disabling LLM rules (need Elastic Cloud inference): $(wc -w <<<"$llm_ids")"
  kb POST /api/detection_engine/rules/_bulk_action \
    "{\"action\":\"disable\",\"ids\":$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1].split()))' "$llm_ids")}" >/dev/null
fi

# 4. Import own rules (overwrite = the repository version wins).
#    {{NAME}} placeholders are filled from custom_vars.conf (below).
if [[ ! -f "$CONF/custom_vars.conf" ]]; then
  cp "$CONF/custom_vars.conf.sample" "$CONF/custom_vars.conf"
  echo "WARNING: $CONF/custom_vars.conf was missing - created from the template. Set DNS_SERVERS"
  echo "         (pfSense IP of every network) and EXCLUDED_HOSTS there, then run ./restart.sh again."
fi
files=("$CONF"/custom/*.ndjson)
if [[ -e "${files[0]}" ]]; then
  echo "Importing custom rules: ${files[*]##*/}"
  # Fill the {{NAME}} placeholders with the values of custom_vars.conf:
  #   {{NAME}} KQL list (a or b), empty -> (0.0.0.0) · {{NAME:esql}} ES|QL IPs TO_IP("a") · {{NAME:esqlstr}} ES|QL strings "a"
  #   {{NAME:esqllower}} ES|QL strings in lower case · {{NAME:esqlcidr}} ES|QL CIDR strings for CIDR_MATCH (IP -> /32)
  #   {{NAME:raw}} as is · computed: WORK_HOURS_ESQL (inside work hours, local time - recomputed on every run
  #   for summer / winter time), TZ_OFFSET_MIN. The stack IP is added to EXCLUDED_HOSTS.
  #   Values in REQUIRED have no default: a rule using one of them is skipped with a warning while it is empty.
  python3 - "$CONF/custom_vars.conf" "$(grep -s '^ELASTIC_IP=' .env | cut -d= -f2-)" "${files[@]}" \
    > /tmp/custom_rules.$$.ndjson <<'PY'
import re, sys, subprocess

conf, extra_excl, files = sys.argv[1], sys.argv[2], sys.argv[3:]   # custom_vars.conf, stack IP, rule files
v = {}
for line in open(conf):
    line = line.split('#', 1)[0].strip()
    if '=' in line:
        k, val = line.split('=', 1)
        v[k.strip()] = val.strip()
v['EXCLUDED_HOSTS'] = (v.get('EXCLUDED_HOSTS', '') + ' ' + extra_excl).strip()
# Values without a default: a rule that uses one of them is NOT loaded while it is empty
# (warning instead of a guessed value). Asked by initial_setup.sh.
REQUIRED = {'HOME_COUNTRIES': 'ISO country codes of the site, e.g. HOME_COUNTRIES=AT DE'}
v['HOME_COUNTRIES'] = v.get('HOME_COUNTRIES', '').upper()

# Work hours -> ES|QL condition on local time (lt = @timestamp + offset)
off = subprocess.run(['date', '+%z'], env={'TZ': v.get('TIMEZONE', 'Europe/Vienna')},
                     capture_output=True, text=True).stdout.strip()          # +0100
off_min = (1 if off[0] == '+' else -1) * (int(off[1:3]) * 60 + int(off[3:5]))
v['TZ_OFFSET_MIN'] = str(off_min)
days = v.get('WORK_DAYS', 'Mon-Fri')
names = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun']
if days.lower() == 'none':
    v['WORK_HOURS_ESQL'] = 'true'          # 24/7: never "off hours"
else:
    a, _, b = days.lower().partition('-')
    d = list(range(names.index(a[:3]) + 1, names.index((b or a)[:3]) + 2))
    m = lambda t: int(t.split(':')[0]) * 60 + int(t.split(':')[1])
    v['WORK_HOURS_ESQL'] = (f"(DATE_EXTRACT(\\\"DAY_OF_WEEK\\\", lt) IN ({', '.join(map(str, d))}) AND "
        f"DATE_EXTRACT(\\\"HOUR_OF_DAY\\\", lt) * 60 + DATE_EXTRACT(\\\"MINUTE_OF_HOUR\\\", lt) >= {m(v.get('WORK_START', '06:00'))} AND "
        f"DATE_EXTRACT(\\\"HOUR_OF_DAY\\\", lt) * 60 + DATE_EXTRACT(\\\"MINUTE_OF_HOUR\\\", lt) < {m(v.get('WORK_END', '20:00'))})")

def sub(mo):
    name, fmt = mo.group(1), mo.group(2) or ''
    if name not in v:
        sys.stderr.write(f'ERROR: placeholder {{{{{name}}}}} not defined in {conf}\n')
        return mo.group(0)
    items = v[name].split()
    if fmt == ':raw' or name in ('WORK_HOURS_ESQL', 'TZ_OFFSET_MIN'):
        return v[name]
    if fmt == ':esql':
        return ', '.join(f'TO_IP(\\"{i}\\")' for i in items or ['0.0.0.0'])
    if fmt == ':esqlstr':
        return ', '.join(f'\\"{i}\\"' for i in items or ['-'])
    if fmt == ':esqlcidr':                  # IPs and networks for CIDR_MATCH(field, ...)
        return ', '.join(f'\\"{i if "/" in i else i + ("/128" if ":" in i else "/32")}\\"' for i in items or ['0.0.0.0/32'])
    if fmt == ':esqllower':                 # strings, lower case (compare with TO_LOWER(field))
        return ', '.join(f'\\"{i.lower()}\\"' for i in items or ['-'])
    return '(' + ' or '.join(items or ['0.0.0.0']) + ')'

PH = re.compile(r'\{\{([A-Z_]+)(:[a-z]+)?\}\}')
for f in files:
    for line in open(f):
        if not line.strip():
            continue
        missing = [n for n in REQUIRED if not v.get(n, '').strip() and n in {m.group(1) for m in PH.finditer(line)}]
        if missing:
            rid = re.search(r'"rule_id":\s*"([^"]+)"', line)
            for n in missing:
                sys.stderr.write(f'WARNING: {n} is not set - rule {rid.group(1) if rid else "?"} is not loaded. '
                                 f'Set it in detection_rules/custom_vars.conf ({REQUIRED[n]}), then ./restart.sh (elk)\n')
            continue
        sys.stdout.write(PH.sub(sub, line))
PY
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
  echo "ERROR: only '${enabled}' rules enabled (expected at least $MIN_ENABLED) - check the output above, run ./restart.sh again"
fi
