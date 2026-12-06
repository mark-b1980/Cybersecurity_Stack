#!/bin/bash
# ---------------------------------------------------------------
# kibana_setup.sh - Kibana configuration as code (idempotent, run by
# restart.sh / initial_setup.sh, safe to re-run):
#   - integration packages: system, windows, pfsense, apache (pfSense + apache: assets only -
#     their ingest pipelines parse the pfSense syslog and the web host logs)
#   - Elastic Agent policies for endpoints:
#   Windows Endpoints : System (incl. Windows Security log) + Windows (Sysmon, PowerShell, …)
#   Linux Endpoints   : System (auth, syslog, metrics) + Auditd Manager (kernel audit, rules in
#                       detection_rules/auditd_rules.conf)
#   macOS Endpoints   : System
#
# Enrollment commands for each policy: lib/agent_enrollment.sh
# ---------------------------------------------------------------
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # component folder (this script is in lib/)
cd "$SCRIPT_DIR"

ELASTIC_PASSWORD="$(grep -s '^ELASTIC_PASSWORD=' .env | cut -d= -f2-)"
KB="http://localhost:$(grep -s '^KIBANA_PORT=' .env | cut -d= -f2- || echo 5601)"
kb() {  # kb <METHOD> <path> [json]
  curl -s -u "elastic:${ELASTIC_PASSWORD}" -H 'kbn-xsrf: 1' -H 'Content-Type: application/json' \
       -H 'elastic-api-version: 2023-10-31' -X "$1" "$KB$2" ${3:+-d "$3"}
}
json() { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }

echo "Waiting for Kibana / Fleet ..."
for i in $(seq 1 60); do
  kb GET /api/fleet/agent_policies?perPage=1 | grep -q '"items"' && break
  sleep 10
done

# Install the integration packages (latest version) once.
# pfsense: only the assets (ingest pipeline, template, dashboards) - Logstash delivers the data.
for pkg in system windows pfsense apache; do
  if ! kb GET "/api/fleet/epm/packages/$pkg" | grep -q '"status":"installed"'; then
    echo "Installing integration package: $pkg"
    kb POST "/api/fleet/epm/packages/$pkg" '{"force":true}' >/dev/null
  fi
done
pkg_version() { kb GET "/api/fleet/epm/packages/$1" | json "d['item']['version']"; }

# ensure_policy <name> <description> <package ...>
ensure_policy() {
  local name="$1" desc="$2"; shift 2
  local id
  id=$(kb GET "/api/fleet/agent_policies?perPage=100" | json "next((p['id'] for p in d['items'] if p['name']=='$name'), '')")
  if [[ -z "$id" ]]; then
    echo "Creating agent policy: $name"
    id=$(kb POST "/api/fleet/agent_policies?sys_monitoring=false" \
          "{\"name\":\"$name\",\"description\":\"$desc\",\"namespace\":\"default\",\"monitoring_enabled\":[\"logs\",\"metrics\"]}" \
          | json "d['item']['id']")
  fi
  local existing
  existing=$(kb GET "/api/fleet/agent_policies/$id" | json "' '.join(p['package']['name'] for p in d['item'].get('package_policies',[]))")
  for pkg in "$@"; do
    [[ " $existing " == *" $pkg "* ]] && continue
    echo "  adding integration $pkg to $name"
    kb POST /api/fleet/package_policies \
      "{\"policy_ids\":[\"$id\"],\"name\":\"$pkg-$(tr ' A-Z' '-a-z' <<<"$name")\",\"namespace\":\"default\",\"package\":{\"name\":\"$pkg\",\"version\":\"$(pkg_version "$pkg")\"}}" \
      | grep -q '"item"' || echo "  WARNING: could not add $pkg to $name"
  done
}

# Windows integration: additionally enable Defender and AppLocker events (endpoint baseline).
# Read the package policy, switch the streams on, write it back (idempotent).
enable_windows_streams() {
  local pp body
  pp=$(kb GET "/api/fleet/package_policies?perPage=100" | json "next((p['id'] for p in d['items'] if p['name']=='windows-windows-endpoints'), '')")
  [[ -n "$pp" ]] || return 0
  body=$(kb GET "/api/fleet/package_policies/$pp?format=simplified" | python3 -c '
import sys, json
d = json.load(sys.stdin)["item"]
for s, cfg in d["inputs"]["windows-winlog"]["streams"].items():
    if s == "windows.windows_defender" or s.startswith("windows.applocker"):
        cfg["enabled"] = True
keep = ("name", "namespace", "description", "policy_ids", "package", "inputs", "vars")
print(json.dumps({k: v for k, v in d.items() if k in keep}))')
  kb PUT "/api/fleet/package_policies/$pp?format=simplified" "$body" | grep -q '"item"' \
    || echo "  WARNING: could not enable Defender / AppLocker streams"
}

# auditd_manager integration (Linux Endpoints): write the kernel audit rules from
# detection_rules/auditd_rules.site.conf (first - exclusions) + auditd_rules.conf (idempotent).
apply_auditd_rules() {
  local pp body
  pp=$(kb GET "/api/fleet/package_policies?perPage=100" | json "next((p['id'] for p in d['items'] if p['name']=='auditd_manager-linux-endpoints'), '')")
  [[ -n "$pp" ]] || return 0
  body=$(kb GET "/api/fleet/package_policies/$pp?format=simplified" | python3 -c '
import sys, json, os
rules = []
for f in ("detection_rules/auditd_rules.site.conf", "detection_rules/auditd_rules.conf"):
    if os.path.exists(f):
        rules += [l.strip() for l in open(f) if l.strip() and not l.lstrip().startswith("#")]
d = json.load(sys.stdin)["item"]
v = d["inputs"]["auditd-audit/auditd"]["streams"]["auditd_manager.auditd"]["vars"]
new = "\n".join(rules)
if v.get("audit_rules") == new:
    sys.exit(0)                      # unchanged - no new policy revision
v["audit_rules"] = new
keep = ("name", "namespace", "description", "policy_ids", "package", "inputs", "vars")
print(json.dumps({k: v for k, v in d.items() if k in keep}))')
  [[ -n "$body" ]] || return 0
  echo "  applying kernel audit rules ($(grep -cvE '^\s*(#|$)' detection_rules/auditd_rules.conf) default + site) to Linux Endpoints"
  kb PUT "/api/fleet/package_policies/$pp?format=simplified" "$body" | grep -q '"item"' \
    || echo "  WARNING: could not apply the auditd rules (detection_rules/auditd_rules*.conf)"
}

ensure_policy "Windows Endpoints" "Windows clients and servers: Security log, Sysmon, PowerShell" system windows
ensure_policy "Linux Endpoints"   "Linux servers and clients: syslog, auth, kernel audit"         system auditd_manager
ensure_policy "macOS Endpoints"   "macOS clients"                                                 system
enable_windows_streams
apply_auditd_rules

# Prepare the data streams of the endpoint integrations, so the detection rules can run before the
# first event arrives (EQL / ES|QL rules FAIL on unknown fields - after a new install every rule that
# needs e.g. Sysmon fields failed until the first Sysmon event created its data stream):
#  1. create every logs-system.* / logs-windows.* / logs-auditd_manager.* data stream (namespace default) empty - the
#     integration template maps its ECS fields
#  2. map the fields that prebuilt Windows Security log rules query but that appear only with rare
#     events (scheduled task / RPC / NTLM relay events) - component template logs-system.security@custom
#     (official hook, kept by Fleet) + mapping of the existing data stream; the same for the
#     auditd data stream: fields the multi-source EQL / ES|QL rules query but auditd_manager does not
#     map (process.parent.*, process.command_line, args_count, capabilities, file.name)
#     -> logs-auditd_manager.auditd@custom
ES="https://localhost:$(grep -s '^ES_PORT=' .env | cut -d= -f2- || echo 9200)"
es() { curl -s --cacert data/certs/ca/ca.crt -u "elastic:${ELASTIC_PASSWORD}" -H 'Content-Type: application/json' -X "$1" "$ES/$2" ${3:+-d "$3"}; }
SEC_FIELDS='{"properties": {
  "winlog": {"properties": {"event_data": {"properties": {
    "TaskName": {"type": "keyword"}, "RpcCallClientLocality": {"type": "keyword"},
    "ClientProcessId": {"type": "keyword"}, "AuthenticationPackageName": {"type": "keyword"}}}}},
  "process": {"properties": {"command_line": {"type": "wildcard"}}},
  "source": {"properties": {"ip": {"type": "ip"}, "domain": {"type": "keyword"}}},
  "destination": {"properties": {"ip": {"type": "ip"}, "port": {"type": "long"}}},
  "file": {"properties": {"name": {"type": "keyword"}}}}}'
es PUT _component_template/logs-system.security@custom "{\"template\": {\"mappings\": $SEC_FIELDS},
  \"_meta\": {\"managed_by\": \"kibana_setup.sh\", \"description\": \"fields of rare events used by prebuilt rules\"}}" \
  | grep -q acknowledged || echo "WARNING: could not write component template logs-system.security@custom"
AUDITD_FIELDS='{"properties": {
  "process": {"properties": {"command_line": {"type": "wildcard"}, "args_count": {"type": "long"},
    "thread": {"properties": {"capabilities": {"properties": {"effective": {"type": "keyword"}, "permitted": {"type": "keyword"}}}}},
    "parent": {"properties": {"name": {"type": "keyword"}, "executable": {"type": "keyword"},
      "args": {"type": "keyword"}, "command_line": {"type": "wildcard"}}}}},
  "file": {"properties": {"name": {"type": "keyword"}, "extension": {"type": "keyword"}}}}}'
es PUT _component_template/logs-auditd_manager.auditd@custom "{\"template\": {\"mappings\": $AUDITD_FIELDS},
  \"_meta\": {\"managed_by\": \"kibana_setup.sh\", \"description\": \"fields queried by multi-source prebuilt rules\"}}" \
  | grep -q acknowledged || echo "WARNING: could not write component template logs-auditd_manager.auditd@custom"
created=0
for t in $(for pat in logs-system.* logs-windows.* logs-auditd_manager.*; do es GET "_index_template/$pat" | json "' '.join(t['name'] for t in d.get('index_templates', []))"; done); do
  ds="$t-default"
  if ! es GET "_data_stream/$ds" | grep -q '"name"'; then
    es PUT "_data_stream/$ds" | grep -q acknowledged && created=$((created+1))
  fi
done
[[ $created -gt 0 ]] && echo "Created $created empty endpoint data streams (rules can run before the first event)"
es PUT "logs-system.security-default/_mapping" "$SEC_FIELDS" | grep -q acknowledged \
  || echo "WARNING: could not map the rare Windows Security fields on logs-system.security-default"
es PUT "logs-auditd_manager.auditd-default/_mapping" "$AUDITD_FIELDS" | grep -q acknowledged \
  || echo "WARNING: could not map the rule fields on logs-auditd_manager.auditd-default"

# Threat intelligence feeds, run by the agent of the Fleet Server container (no extra host).
# Each feed needs a free API key in .env (asked by initial_setup.sh); without key: skipped.
# The prebuilt "Threat Intel ... Indicator Match" rules are enabled by detection_rules.sh.
#   ABUSECH_AUTH_KEY  abuse.ch: URLhaus, ThreatFox, Feodo / SSL blacklist, MalwareBazaar  (https://auth.abuse.ch)
#   OTX_API_KEY       AlienVault OTX: subscribed pulses                                  (https://otx.alienvault.com)
# ensure_ti <package policy name> <package> <.env key> <python that prints the simplified inputs>
ensure_ti() {
  local name="$1" pkg="$2" envkey="$3" inputs_py="$4" key
  key="$(grep -s "^$envkey=" .env | cut -d= -f2-)"
  if [[ -z "$key" ]]; then
    echo "Threat intel $pkg: $envkey not set in .env - skipped (README 7.2)"; return 0
  fi
  kb GET "/api/fleet/package_policies?perPage=100" | grep -q "\"name\":\"$name\"" && return 0
  echo "Adding threat intel integration $pkg to the Fleet Server policy"
  kb POST "/api/fleet/epm/packages/$pkg" '{"force":true}' >/dev/null
  kb POST "/api/fleet/package_policies?format=simplified" "$(python3 - "$name" "$pkg" "$(pkg_version "$pkg")" "$key" <<PY
import json, sys
name, pkg, ver, key = sys.argv[1:5]
$inputs_py
print(json.dumps({"name": name, "namespace": "default", "policy_ids": ["fleet-server-policy"],
                  "package": {"name": pkg, "version": ver}, "inputs": inputs}))
PY
)" | grep -q '"item"' || echo "  WARNING: could not add $pkg"
}
ensure_ti ti_abusech-soc ti_abusech ABUSECH_AUTH_KEY '
on = ["url", "malware", "threatfox", "sslblacklist", "malwarebazaar"]
streams = {f"ti_abusech.{s}": {"enabled": True} for s in on}
streams.update({f"ti_abusech.{s}": {"enabled": False} for s in ["ja3_fingerprints", "yaraify"]})
inputs = {"ti_abusech-cel": {"enabled": True, "vars": {"auth_key": key}, "streams": streams}}'
ensure_ti ti_otx-soc ti_otx OTX_API_KEY '
inputs = {"ti_otx-cel": {"enabled": True, "streams": {"ti_otx.pulses_subscribed": {"enabled": True,
              "vars": {"api_key": key, "interval": "1h"}}}},
          "ti_otx-httpjson": {"enabled": False}}'

# Data views (Discover) - one per data source
ensure_data_view() {  # ensure_data_view <id> <name> <pattern>   (creates it, or updates name / pattern)
  local cur; cur="$(kb GET "/api/data_views/data_view/$1")"
  if grep -q '"data_view"' <<<"$cur"; then
    grep -qF "\"title\":\"$3\"" <<<"$cur" && grep -qF "\"name\":\"$2\"" <<<"$cur" && return 0
    echo "Updating data view: $2 ($3)"
    kb POST "/api/data_views/data_view/$1" "{\"data_view\":{\"name\":\"$2\",\"title\":\"$3\"}}" >/dev/null
    return 0
  fi
  echo "Creating data view: $2"
  kb POST /api/data_views/data_view "{\"data_view\":{\"id\":\"$1\",\"name\":\"$2\",\"title\":\"$3\",\"timeFieldName\":\"@timestamp\"}}" >/dev/null
}
ensure_data_view soc-pfsense  "pfSense"                 "logs-pfsense.log-*"
ensure_data_view soc-netflow  "NetFlow"                 "logs-netflow.pfsense-*"
ensure_data_view soc-stack    "Stack messages"          "logs-stack.syslog-*"
ensure_data_view soc-network  "Network devices"         "logs-network.syslog-*"
ensure_data_view soc-truenas  "TrueNAS"                 "logs-truenas.syslog-*"
ensure_data_view soc-windows  "Windows endpoints"       "logs-windows.*,logs-system.security-*,logs-system.system-*,logs-system.application-*"
ensure_data_view soc-linux    "Linux / macOS endpoints" "logs-system.auth-*,logs-system.syslog-*"
ensure_data_view soc-web      "Web server"              "logs-apache.access-*"
ensure_data_view soc-glpi     "GLPI inventory"          "logs-glpi.computer-*,logs-glpi.device-*,logs-glpi.software-*"
ensure_data_view soc-vulns    "Vulnerabilities"         "logs-glpi.vulnerability-*"
ensure_data_view soc-unknown-devices "Devices not in the inventory" "logs-glpi.unknown_device-*"
ensure_data_view soc-support-end     "Support end (OS, software, hardware)" "logs-glpi.support_end-*"
ensure_data_view soc-compliance      "Endpoint compliance"                  "logs-glpi.compliance-*"
# Web host logs: keep the raw request URL when the Apache pipeline cannot parse it
# (attack payloads such as ${jndi:...} are often invalid URLs and would be lost),
# and take the website (url.domain) from the file name of fetch_webhost_logs.sh.
# logs-apache.access@custom is the official hook called by the Apache integration pipeline.
curl -s --cacert data/certs/ca/ca.crt -u "elastic:${ELASTIC_PASSWORD}" -H 'Content-Type: application/json' \
  -X PUT "$ES/_ingest/pipeline/logs-apache.access@custom" -d '{
  "description": "SOC: keep the raw request URL when uri_parts fails - managed by kibana_setup.sh",
  "processors": [
    {"grok": {
      "if": "ctx.url?.original == null && ctx.event?.original != null",
      "field": "event.original",
      "patterns": ["\\] \"%{WORD} %{NOTSPACE:url.original}( HTTP/%{NUMBER})?\""],
      "ignore_failure": true}},
    {"grok": {
      "description": "domain from the file name written by fetch_webhost_logs.sh: webhost_<account>__<domain>__<date>.log",
      "if": "ctx.url?.domain == null",
      "field": "log.file.path",
      "patterns": ["webhost_%{DATA:labels.webhost_account}__%{DATA:url.domain}__"],
      "ignore_missing": true, "ignore_failure": true}}]}' | grep -q acknowledged || echo "WARNING: could not create pipeline logs-apache.access@custom"

echo "Kibana setup OK"
