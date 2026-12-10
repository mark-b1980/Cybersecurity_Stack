#!/usr/bin/env python3
"""hunt-endpoint-compliance.py - daily: which inventoried computers do NOT meet the endpoint requirements?

Population: every computer of the newest GLPI snapshot (glpi-siem-export.py runs before this script).
Checks per computer (only while it is online - GLPI inventory or logs within COMPLIANCE_STALE_DAYS;
computers switched off for longer are counted as "offline", not as non-compliant):

  elastic-agent   no logs in the SIEM for COMPLIANCE_STALE_DAYS (agent missing / broken)
  glpi-agent      logs arrive, but no GLPI inventory for COMPLIANCE_STALE_DAYS
  baseline        Windows / Linux / macOS: newest baseline status NOT COMPLIANT (one check id per failed item,
                  e.g. baseline:BitLocker) or no baseline status at all (baseline not installed)
  enrollment      Windows / Linux / macOS: newest enrollment status NOT COMPLETE (per component) or no status
                  (host not enrolled with the SOC enrollment bundle)
  encryption      GLPI: system disk not / only partially encrypted (all OS incl. macOS FileVault), or the
                  newest baseline status says "[skipped: encryption]" (enrollment -Skip encryption).
                  Only an approved exception in COMPLIANCE_ENCRYPTION_EXCLUDED (ELK side) silences it.

Status sources: Windows Application log SOC-Baseline 1000/1001/1002 and SOC-Enrollment 2000/2001/2002,
Linux syslog / macOS /var/log/soc-status.log tags soc-baseline(-status) / soc-enroll(-status) - written by
every run of the scripts.

Writes one document per NON-compliant computer and run to logs-glpi.compliance-default (data view
"Endpoint compliance" = the current list). glpi.compliance.new = true when a computer gets a failed check
it did not have at the last run -> rule "SOC - Endpoint not compliant" (medium). The first run only
records (no alert flood at a new site). Compliant computers are forgotten -> alert again on a relapse.

Settings (elk/detection_rules/custom_vars.conf): COMPLIANCE_EXCLUDED (computer names), COMPLIANCE_STALE_DAYS (7),
COMPLIANCE_ENCRYPTION_EXCLUDED (computer names allowed without disk encryption).
State: elk/data/hunts/endpoint-compliance/state.json
Usage: scripts/hunt-endpoint-compliance.py [--dry-run]     (runs daily at 03:00 with all scripts in scripts/)
"""
import argparse, importlib.util, json, os, re, sys, urllib.error
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod
nd = _load("newdev", "hunt-new-devices.py")          # es(), env(), hunt_conf(), ELK
ud = _load("unknowndev", "hunt-unknown-devices.py")  # bulk()

STATE_DIR = os.path.join(nd.ELK, "data", "hunts", "endpoint-compliance")
STATE = os.path.join(STATE_DIR, "state.json")
SIEM_LOGS = "logs-system.*,logs-windows.*"
STATUS_LOGS = "logs-system.application-*,logs-system.auth-*,logs-system.syslog-*"


def short(name):
    return (name or "").split(".")[0].lower()


def glpi_computers():
    """-> (snapshot, [computer docs]) of the newest GLPI snapshot."""
    try:
        r = nd.es("logs-glpi.computer-*/_search", {"size": 0, "query": {"range": {"@timestamp": {"gte": "now-3d"}}},
                                                   "aggs": {"s": {"max": {"field": "@timestamp"}}}})
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None, []
        raise
    snap = r.get("aggregations", {}).get("s", {}).get("value_as_string")   # no GLPI index -> no aggregations
    if not snap:
        return None, []
    body = {"size": 10000, "_source": ["host", "user", "glpi.computer"], "query": {"term": {"@timestamp": snap}}}
    return snap, [h["_source"] for h in nd.es("logs-glpi.computer-*/_search", body)["hits"]["hits"]]


def last_seen(days):
    """-> {short host name: newest log timestamp} of all endpoint logs in the window."""
    body = {"size": 0, "query": {"range": {"@timestamp": {"gte": f"now-{days}d"}}},
            "aggs": {"h": {"terms": {"field": "host.name", "size": 10000}, "aggs": {"t": {"max": {"field": "@timestamp"}}}}}}
    out = {}
    for b in nd.es(f"{SIEM_LOGS}/_search?ignore_unavailable=true", body)["aggregations"]["h"]["buckets"]:
        k = short(b["key"]); t = b["t"]["value_as_string"]
        out[k] = max(out.get(k, ""), t)
    return out


def newest_status(days, providers, codes, tags):
    """-> {short host name: newest status message} from the Windows Application log / Linux syslog."""
    body = {"size": 0, "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": f"now-{days}d"}}}],
            "should": [{"bool": {"filter": [{"terms": {"winlog.provider_name": providers}}, {"terms": {"event.code": codes}}]}},
                       {"terms": {"process.name": tags}}], "minimum_should_match": 1}},
            "aggs": {"h": {"terms": {"field": "host.name", "size": 10000},
                           "aggs": {"last": {"top_hits": {"size": 1, "sort": [{"@timestamp": "desc"}], "_source": ["message", "@timestamp"]}}}}}}
    out = {}
    for b in nd.es(f"{STATUS_LOGS}/_search?ignore_unavailable=true", body)["aggregations"]["h"]["buckets"]:
        src = b["last"]["hits"]["hits"][0]["_source"]
        k = short(b["key"])
        if src["@timestamp"] > out.get(k, ("", ""))[0]:
            out[k] = (src["@timestamp"], src.get("message") or "")
    return {k: v[1] for k, v in out.items()}


def baseline_failures(msg):
    """'... NOT COMPLIANT: BitLocker: off | LAPS: no AD ...' -> {'BitLocker': 'off', 'LAPS': 'no AD ...'}"""
    m = re.search(r"NOT COMPLIANT:\s*(.*)", msg.split("\n")[0].replace("\r", ""))
    if not m:
        return {}
    out = {}
    for item in m.group(1).split("|"):
        name, _, detail = item.strip().partition(":")
        if name:
            out[name.strip()] = detail.strip()
    return out or {"unknown": m.group(1)[:200]}


def enrollment_failures(msg):
    m = re.search(r"NOT COMPLETE: failed ([\w,.-]+)", msg)
    return [c for c in m.group(1).split(",") if c] if m else []


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="print the non-compliant computers, write nothing")
    a = ap.parse_args()
    snap, computers = glpi_computers()
    if not snap:
        print("No GLPI inventory in the SIEM (GLPI not installed / export not running) - nothing to check.")
        return 0
    stale = int((nd.hunt_conf("COMPLIANCE_STALE_DAYS") or ["7"])[0])
    excluded = {short(x) for x in nd.hunt_conf("COMPLIANCE_EXCLUDED")}
    enc_excluded = {short(x) for x in nd.hunt_conf("COMPLIANCE_ENCRYPTION_EXCLUDED")}
    now = datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=stale)).isoformat()

    seen = last_seen(stale)
    baseline = newest_status(stale, ["SOC-Baseline"], ["1000", "1001", "1002"], ["soc-baseline", "soc-baseline-status"])
    enroll = newest_status(stale, ["SOC-Enrollment"], ["2000", "2001", "2002"], ["soc-enroll", "soc-enroll-status"])

    os.makedirs(STATE_DIR, exist_ok=True)
    first = not os.path.exists(STATE)
    st = {"reported": {}} if first else json.load(open(STATE))
    lines, bad, offline, new, skips = [], {}, 0, 0, {}
    for c in sorted(computers, key=lambda x: short(x["host"].get("name"))):
        name = short(c["host"].get("name"))
        if not name or name in excluded:
            continue
        gc = c.get("glpi", {}).get("computer", {})
        osname = (c["host"].get("os") or {}).get("name") or ""
        family = "windows" if "windows" in osname.lower() else "macos" if re.search(r"mac ?os|darwin", osname, re.I) else "linux"
        inv_ok = (gc.get("last_inventory") or "") >= cutoff
        log_ok = name in seen
        if not inv_ok and not log_ok:
            offline += 1                                    # switched off / gone - not a compliance finding
            continue
        failed = {}                                         # check id -> text
        if not log_ok:
            failed["elastic-agent"] = f"no logs in the SIEM for {stale} days (Elastic Agent missing or broken)"
        if not inv_ok:
            failed["glpi-agent"] = f"no GLPI inventory for {stale} days (GLPI Agent missing or broken)"
        if name not in baseline:                            # Windows, Linux and macOS
            failed["baseline"] = "no baseline status (baseline not installed / not running)"
        else:
            for chk, detail in baseline_failures(baseline[name]).items():
                failed[f"baseline:{chk}"] = f"baseline {chk}: {detail}" if detail else f"baseline {chk}"
        if name not in enroll:
            failed["enrollment"] = "no enrollment status (not enrolled with the SOC enrollment bundle)"
        else:
            for comp in enrollment_failures(enroll[name]):
                failed[f"enrollment:{comp}"] = f"enrollment: {comp} failed"
        enc = gc.get("system_disk_encryption")
        skipped = re.search(r"\[skipped: ([\w,]+)\]", baseline.get(name, ""))   # enrollment -Skip encryption
        enc_skipped = bool(skipped and "encryption" in skipped.group(1).split(","))
        if name not in enc_excluded:                   # approved exception: only on the ELK side
            if enc in ("not encrypted", "partially encrypted"):
                failed["encryption"] = f"system disk {enc} (GLPI)"
            elif enc_skipped:
                failed["encryption"] = "disk encryption skipped on the host (enrollment -Skip encryption) without an exception in COMPLIANCE_ENCRYPTION_EXCLUDED"
        if skipped:
            skips[c["host"].get("name")] = skipped.group(1)
        if not failed:
            continue
        before = set(st["reported"].get(name, []))
        is_new = not first and not set(failed) <= before
        new += is_new
        bad[name] = sorted(failed)
        print(f"{'NEW ' if is_new else '    '}{c['host'].get('name')} ({osname or '?'}): " + "; ".join(failed.values()))
        doc = {"@timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
               "event": {"kind": "state", "module": "glpi", "dataset": "glpi.compliance"},
               "data_stream": {"type": "logs", "dataset": "glpi.compliance", "namespace": "default"},
               "host": {"name": c["host"].get("name"), "os": c["host"].get("os"), "ip": c["host"].get("ip")},
               "user": c.get("user") or {},
               "message": f"Endpoint not compliant: {c['host'].get('name')} - " + "; ".join(failed.values()),
               "glpi": {"snapshot": snap, "compliance": {
                   "new": is_new, "failed": sorted(failed), "details": list(failed.values()), "os_family": family,
                   "last_inventory": gc.get("last_inventory"), "last_log": seen.get(name), "url": gc.get("url")}}}
        lines += [json.dumps({"create": {"_index": "logs-glpi.compliance-default"}}), json.dumps(doc)]
    st["reported"] = {k: v for k, v in bad.items()}      # compliant / offline computers are forgotten
    if not a.dry_run:
        if lines:
            ud.bulk(lines)
        tmp = STATE + ".tmp"
        json.dump(st, open(tmp, "w"), indent=1, sort_keys=True)
        os.replace(tmp, STATE)
    print(f"Endpoint compliance hunt done - GLPI snapshot {snap}: {len(computers)} computers, {offline} offline "
          f"> {stale} days, {len(bad)} not compliant, {new} new"
          + (" (first run: recorded, no alerts)" if first else "") + (" (dry run)" if a.dry_run else ""))
    if skips:
        print("Checks skipped on hosts (enrollment --skip - temporary, remove with --skip none): "
              + ", ".join(f"{h} ({v})" for h, v in sorted(skips.items())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
