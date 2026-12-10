#!/usr/bin/env python3
"""gvm-export.py - daily: GVM scan results -> SIEM (alerts) and GLPI (OS / services of devices).

Input:  the newest finished report of every GVM task (gvm/lib/export_results.sh). Each report is
        exported once (state file elk/data/hunts/gvm/state.json).
SIEM:   one document per finding (host + port + vulnerability test) in logs-gvm.vulnerability-default,
        ECS vulnerability.* fields. gvm.vulnerability.new = true the first time a finding is seen,
        when its severity rises or a known exploited CVE (CISA KEV) appears for it -> detection rules
        "SOC - Critical vulnerability found by the scan" (high) and
        "SOC - High vulnerability found by the scan" (medium). Medium / low findings are only in the
        data view "Vulnerabilities".
        False positives: mark them in the GVM web UI (result -> "Add override" -> new severity
        "False Positive"). The next report carries gvm.vulnerability.false_positive = true and no alert.
        Checked CVEs can also be listed in VULN_EXCLUDED_CVES (custom_vars.conf, shared with the GLPI hunt).
GLPI:   for every scanned host that is in GLPI as an unmanaged device, network device or printer, a
        "[GVM ...] ... [/GVM]" block in its comment: OS, host name, open ports, number of findings
        (replaced on every export, text outside the block is kept). Hosts GVM found that GLPI does not
        know yet are added as unmanaged devices (network discovery format, via the glpi-netdiscovery
        container). Computers with the GLPI Agent are left alone - the agent knows more.
Health: a SOC task ("SOC - weekly scan ...") without a finished report for GVM_SCAN_STALE_DAYS
        (default 9) is reported to the stack message port 5142 (gvm-export).

Site settings (elk/detection_rules/custom_vars.conf, optional): VULN_EXCLUDED_CVES, GVM_SCAN_STALE_DAYS.
KEV marking uses the NVD / KEV cache of hunt-vulnerable-software.py (elk/data/hunts/vulnerable-software).

Usage: scripts/gvm-export.py [--dry-run] [--report ID] [--running]
  --dry-run    print what would be written, change nothing (state, SIEM, GLPI)
  --report ID  export this report (again), e.g. after an override was added
  --running    also export running / stopped reports (test only)
"""
import argparse, base64, json, lzma, os, re, ssl, subprocess, sys, urllib.request
from datetime import datetime, timedelta, timezone
from xml.sax.saxutils import escape

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
ELK, GVM, GLPI = (os.path.join(REPO, d) for d in ("elk", "gvm", "glpi"))
DIR = os.path.join(ELK, "data", "hunts", "gvm")
STATE = os.path.join(DIR, "state.json")
NVD = os.path.join(ELK, "data", "hunts", "vulnerable-software", "nvd-index.json.xz")
DATASET = "gvm.vulnerability"
DEVICE_TYPES = ("Unmanaged", "NetworkEquipment", "Printer")
TABLES = {"Unmanaged": "glpi_unmanageds", "NetworkEquipment": "glpi_networkequipments", "Printer": "glpi_printers"}
BLOCK = re.compile(r"\n*\[GVM [^\]]*\].*?\[/GVM\]\n*", re.S)


# --- helpers -------------------------------------------------------------------------------
def env(path, key, default=""):
    for line in open(path) if os.path.exists(path) else []:
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip().strip('"')
    return default


def site(key):
    path = os.path.join(ELK, "detection_rules", "custom_vars.conf")
    for line in open(path) if os.path.exists(path) else []:
        line = line.split("#", 1)[0].strip()
        if line.startswith(key + "="):
            return line.split("=", 1)[1].split()
    return []


def es(path, ndjson):
    ctx = ssl.create_default_context(cafile=os.path.join(ELK, "data", "certs", "ca", "ca.crt"))
    auth = base64.b64encode(f"elastic:{env(os.path.join(ELK, '.env'), 'ELASTIC_PASSWORD')}".encode()).decode()
    req = urllib.request.Request(f"https://localhost:{env(os.path.join(ELK, '.env'), 'ES_PORT', '9200')}/{path}",
                                 data=ndjson.encode(), method="POST",
                                 headers={"Content-Type": "application/x-ndjson", "Authorization": "Basic " + auth})
    r = json.load(urllib.request.urlopen(req, context=ctx, timeout=300))
    if r.get("errors"):
        err = next(i for i in r["items"] if "error" in list(i.values())[0])
        sys.exit(f"ERROR: bulk indexing failed: {json.dumps(err)[:500]}")


def gvm(*args):
    out = subprocess.run([os.path.join(GVM, "lib", "export_results.sh"), *args], capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(f"ERROR: reading from GVM failed: {out.stderr.strip()[-500:]}")
    return [json.loads(l) for l in out.stdout.splitlines() if l.startswith("{")]


def sql(query):
    pw = env(os.path.join(GLPI, ".env"), "DB_PASSWORD")
    out = subprocess.run(["docker", "exec", "-i", "-e", f"MYSQL_PWD={pw}", "glpi-db", "mariadb", "-uglpi", "glpi",
                          "-N", "-B", "--raw"], input=query, capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(f"ERROR: GLPI database query failed: {out.stderr.strip()[:300]}")
    return [l.split("\t") for l in out.stdout.splitlines() if l.strip()]


def q(v):   # SQL string literal (values come from scan results - strip control characters)
    v = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", v)
    return "'" + v.replace("\\", "\\\\").replace("'", "''") + "'"


def level(sev):
    return "Critical" if sev >= 9 else "High" if sev >= 7 else "Medium" if sev >= 4 else "Low" if sev > 0 else "None"


def stack_event(msg):
    subprocess.run([os.path.join(REPO, "script_samples", "stack_event.sh"), "err", "gvm-export", msg],
                   capture_output=True)


# --- SIEM ----------------------------------------------------------------------------------
def kev_index():
    if not os.path.exists(NVD):
        return {}
    db = json.load(lzma.open(NVD, "rt"))
    return {c: v for c, v in db.items() if v.get("kev")}


def to_siem(rep, results, hosts, st, kev, excl_cve, now, dry):
    lines, new = [], 0
    for r in results:
        fid = f"{r['ip']}|{r['port']}|{r['oid']}"
        cves = [c for c in r["cves"] if c not in excl_cve]
        excluded = bool(r["cves"]) and not cves                     # all CVEs of it checked by the site
        kevs = sorted(c for c in cves if c in kev)
        prev = st["reported"].get(fid)
        fp = r["false_positive"]
        sev = r["original_severity"] if fp else r["severity"]
        is_new = not fp and not excluded and (prev is None or sev > prev["severity"]
                                              or bool(set(kevs) - set(prev.get("kev", []))))
        if not fp and not excluded:
            st["reported"][fid] = {"severity": max(sev, prev["severity"] if prev else 0), "kev": kevs,
                                   "last": rep["end"]}
        new += is_new
        h = hosts.get(r["ip"], {})
        msg = (f"{r['ip']}{' (' + r['hostname'] + ')' if r['hostname'] else ''} {r['port']}: {r['name']} - "
               f"{level(sev)} {sev}{' KEV ' + ','.join(kevs) if kevs else ''}{' [false positive]' if fp else ''}")
        if dry:
            print(f"{'NEW ' if is_new else '    '}{msg}")
            continue
        doc = {"@timestamp": now, "message": msg,
               "data_stream": {"type": "logs", "dataset": DATASET, "namespace": "default"},
               "event": {"kind": "state", "module": "gvm", "dataset": DATASET, "category": ["vulnerability"],
                         "type": ["info"]},
               "observer": {"vendor": "Greenbone", "product": "GVM", "type": "vulnerability-scanner"},
               "host": {"ip": [r["ip"]], "name": r["hostname"] or h.get("hostname") or r["ip"],
                        **({"os": {"full": h["os"]}} if h.get("os") else {}),
                        **({"mac": [h["mac"].upper().replace(":", "-")]} if h.get("mac") else {})},
               "vulnerability": {"id": r["cves"], "reference": r["oid"], "description": r["summary"],
                                 "category": [r["family"]] if r["family"] else [],
                                 "severity": level(sev), "score": {"base": sev},
                                 "classification": "CVSS", "scanner": {"vendor": "Greenbone"},
                                 "report_id": rep["id"]},
               "gvm": {"task": rep["task"], "report_end": rep["end"], "vulnerability": {
                   "name": r["name"], "oid": r["oid"], "port": r["port"], "qod": r["qod"],
                   "severity": sev, "level": level(sev), "solution_type": r["solution_type"],
                   "solution": r["solution"], "new": is_new, "false_positive": fp, "excluded": excluded,
                   "kev": bool(kevs), "kev_ids": kevs, "cve_count": len(r["cves"])}}}
        lines += [json.dumps({"create": {}}), json.dumps(doc)]
    for i in range(0, len(lines), 4000):
        es(f"logs-{DATASET}-default/_bulk", "\n".join(lines[i:i + 4000]) + "\n")
    return new


# --- GLPI ----------------------------------------------------------------------------------
def glpi_items():
    """-> {ip: (itemtype, id)} of all GLPI items with an IPv4 address"""
    rows = sql("SELECT name, mainitemtype, mainitems_id FROM glpi_ipaddresses WHERE is_deleted=0 AND version=4")
    return {ip: (t, i) for ip, t, i in rows}


def discovery_xml(ip, h):
    dev = f"<IP>{escape(ip)}</IP>"
    if h.get("mac"):
        dev += f"<MAC>{escape(h['mac'].lower())}</MAC>"
    dev += f"<DNSHOSTNAME>{escape(h.get('hostname') or ip)}</DNSHOSTNAME>"
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<REQUEST><CONTENT><DEVICE>' + dev +
            "</DEVICE><MODULEVERSION>8.1</MODULEVERSION><PROCESSNUMBER>1</PROCESSNUMBER></CONTENT>"
            "<DEVICEID>soc-gvm-export</DEVICEID><QUERY>NETDISCOVERY</QUERY></REQUEST>\n")


def add_unknown(hosts, items, dry):
    """hosts GVM found that GLPI does not know -> unmanaged devices (via the netdiscovery container)"""
    unknown = {ip: h for ip, h in hosts.items() if ip not in items}
    if not unknown or dry:
        return len(unknown)
    running = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", "glpi-netdiscovery"],
                             capture_output=True, text=True).stdout.strip() == "true"
    if not running:
        print(f"NOTE: {len(unknown)} host(s) not in GLPI, container glpi-netdiscovery not running - not added")
        return 0
    script = "set -e; . /soc/settings.env; W=$(mktemp -d); mkdir $W/netdiscovery; cd $W/netdiscovery; "
    for ip, h in unknown.items():
        script += f"printf '%s' {sh(discovery_xml(ip, h))} > {ip}.xml; "
    script += ('GLPIAGENT_SCRIPT=glpi-injector /opt/glpi-agent/AppRun -R -r -d $W --ca-cert-file /soc/ca.crt '
               '--url "$URL" >/dev/null 2>&1; left=$(find $W -name "*.xml" | wc -l); rm -rf $W; echo $left')
    out = subprocess.run(["docker", "exec", "glpi-netdiscovery", "bash", "-c", script], capture_output=True, text=True)
    if out.returncode != 0 or out.stdout.strip() != "0":
        print(f"WARNING: adding {len(unknown)} host(s) to GLPI failed: {out.stderr.strip()[:200]}")
    return len(unknown)


def sh(s):
    return "'" + s.replace("'", "'\\''") + "'"


def to_glpi(rep, hosts, results, dry):
    if not os.path.exists(os.path.join(GLPI, ".env")):
        return "GLPI not installed"
    items = glpi_items()
    added = add_unknown(hosts, items, dry)
    if added and not dry:
        items = glpi_items()
    count = {}
    for r in results:
        if not r["false_positive"]:
            c = count.setdefault(r["ip"], {})
            c[level(r["severity"])] = c.get(level(r["severity"]), 0) + 1
    for r in results:                                  # host name from the results if the details have none
        if r["hostname"] and r["ip"] in hosts and not hosts[r["ip"]].get("hostname"):
            hosts[r["ip"]]["hostname"] = r["hostname"]
    day = (rep["end"] or "")[:10]
    updated = 0
    for ip, h in hosts.items():
        t, i = items.get(ip, (None, None))
        if t not in DEVICE_TYPES:
            continue                                   # computers (agent) / not in GLPI
        ports = sorted(set(h.get("ports", [])) | {r["port"] for r in results
                                                    if r["ip"] == ip and not r["port"].startswith("general/")})
        found = ", ".join(f"{n} {k.lower()}" for k in ("Critical", "High", "Medium", "Low")
                          for n in [count.get(ip, {}).get(k)] if n) or "none"
        block = (f"[GVM {day}, {rep['task']}]\n"
                 f"OS: {h.get('os') or 'not detected'}{' (' + h['os_cpe'] + ')' if h.get('os_cpe') else ''}\n"
                 f"Host name: {h.get('hostname') or '-'}\n"
                 f"Open ports: {', '.join(ports) or 'none found'}\n"
                 f"Findings: {found} (SIEM data view Vulnerabilities)\n[/GVM]")
        if dry:
            print(f"GLPI {t} {i} {ip}:\n  " + block.replace("\n", "\n  "))
            continue
        table = TABLES[t]
        cur = sql(f"SELECT HEX(IFNULL(comment, '')) FROM {table} WHERE id={int(i)}")   # hex: keeps line breaks
        old = bytes.fromhex(cur[0][0]).decode("utf-8", "replace") if cur and cur[0] else ""
        new = (BLOCK.sub("\n", old).strip() + "\n\n" + block).strip()
        if new != old:
            sql(f"UPDATE {table} SET comment={q(new)}, date_mod=NOW() WHERE id={int(i)}")
            updated += 1
    return f"{updated} device(s) updated, {added} new host(s) added"


# --- main ----------------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--report", metavar="ID")
    ap.add_argument("--running", action="store_true")
    a = ap.parse_args()
    if not os.path.exists(os.path.join(GVM, ".env")):
        print("GVM not installed (no gvm/.env) - nothing to export.")
        return 0

    os.makedirs(DIR, exist_ok=True)
    st = json.load(open(STATE)) if os.path.exists(STATE) else {"exported": [], "reported": {}}
    listing = gvm("reports", *(["running"] if a.running else []))
    reps = [r for r in listing if r["type"] == "report"]

    # health: SOC tasks without a finished report for too long
    stale_days = int((site("GVM_SCAN_STALE_DAYS") or ["9"])[0])
    limit = datetime.now(timezone.utc) - timedelta(days=stale_days)
    stale = []
    for t in listing:
        if not t["task"].startswith("SOC - weekly scan") or not t.get("created"):
            continue
        created = datetime.fromisoformat(t["created"].replace("Z", "+00:00"))
        last = t.get("end") if t["type"] == "report" and t.get("status") == "Done" else None
        last = datetime.fromisoformat(last.replace("Z", "+00:00")) if last else None
        if created < limit and (last is None or last < limit):
            stale.append(t["task"])
    if stale and not a.dry_run:
        stack_event(f"GVM: no finished scan for {stale_days} days: {', '.join(stale)} - check the GVM web UI "
                    "(Scans -> Tasks) and docker compose logs in gvm/")
    for s in stale:
        print(f"WARNING: no finished scan for {stale_days} days: {s}")

    todo = [r for r in reps if r["id"] == a.report] if a.report else \
        [r for r in reps if r["id"] not in st["exported"] and (r["status"] == "Done" or a.running)]
    if a.report and not todo:
        todo = [{"id": a.report, "task": "?", "status": "?", "end": None}]
    if not todo:
        print(f"No new finished GVM report ({len(reps)} task(s) with reports).")
        return 0

    kev = kev_index()
    excl_cve = {c.upper() for c in site("VULN_EXCLUDED_CVES")}
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for rep in todo:
        data = gvm("results", rep["id"])
        hosts = {d["ip"]: d for d in data if d["type"] == "host"}
        results = [d for d in data if d["type"] == "result"]
        rep["end"] = rep["end"] or now
        new = to_siem(rep, results, hosts, st, kev, excl_cve, now, a.dry_run)
        glpi = to_glpi(rep, hosts, results, a.dry_run)
        print(f"{rep['task']} ({rep['end'][:10]}): {len(hosts)} host(s), {len(results)} finding(s), {new} new"
              f"{'' if kev else ' (no KEV cache yet)'}; GLPI: {glpi}{' (dry run)' if a.dry_run else ''}")
        if not a.dry_run and rep["status"] == "Done" and rep["id"] not in st["exported"]:
            st["exported"] = (st["exported"] + [rep["id"]])[-500:]
    if not a.dry_run:
        tmp = STATE + ".tmp"
        json.dump(st, open(tmp, "w"))
        os.replace(tmp, STATE)
    return 0


if __name__ == "__main__":
    sys.exit(main())
