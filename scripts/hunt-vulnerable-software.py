#!/usr/bin/env python3
"""hunt-vulnerable-software.py - daily hunt: installed software with a known vulnerability.

Input:  the newest GLPI inventory snapshot in the SIEM (logs-glpi.software-*, written by
        glpi-siem-export.py, which runs before this script).
Feeds:  NVD CVE API 2.0 - all CVEs in the CISA KEV catalog (known exploited) and all CVEs with
        CVSS v3/v4 severity CRITICAL. Only these generic queries leave the site, never inventory
        data. Cached in elk/data/hunts/vulnerable-software/, updated incrementally every run.
Match:  software name + manufacturer -> CPE vendor:product (token match, see README), installed
        version against the CPE version / version range of the CVE.
Output: one document per vulnerable installation (host + software + version, with all its CVEs)
        and run in logs-glpi.vulnerability-default. glpi.vulnerability.new = true the first time and
        when a new known exploited CVE appears for it -> detection rules
        "SOC - Known exploited vulnerability installed (KEV)" (high) and
        "SOC - Critical vulnerability installed (CVSS >= 9)" (medium).

Site settings (elk/detection_rules/custom_vars.conf, all optional):
  VULN_EXCLUDED_SOFTWARE   words; software whose name contains one of them is ignored
  VULN_EXCLUDED_CVES       CVE IDs that were checked (not applicable / mitigated)
  VULN_SCAN_LINUX          yes = also check Linux packages (default no - distributions backport
                           fixes without changing the upstream version -> false positives)
  VULN_MIN_CVSS            minimum CVSS for non-KEV findings (default 9.0)
  VULN_ALIASES             name=vendor:product pairs for software the token match misses,
                           e.g. "Notepad++=notepad-plus-plus:notepad++" (use _ for spaces in names)
Optional NVD_API_KEY in elk/.env (free, faster updates). Without it the first run takes ~5 min.

Usage: scripts/hunt-vulnerable-software.py [--dry-run] [--explain NAME]
  --dry-run       print findings, write nothing, do not change the reported state
  --explain NAME  show which CPE products match software names containing NAME
"""
import argparse, base64, json, lzma, os, re, ssl, sys, time, urllib.parse, urllib.request
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
ELK = os.path.join(REPO, "elk")
DIR = os.path.join(ELK, "data", "hunts", "vulnerable-software")
FEED = os.path.join(DIR, "nvd-index.json.xz")
STATE = os.path.join(DIR, "state.json")
META = os.path.join(DIR, "nvd-meta.json")
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
QUERIES = ["hasKev", "cvssV3Severity=CRITICAL", "cvssV4Severity=CRITICAL"]
NOISE = {"x64", "x86", "64", "32", "bit", "amd64", "arm64", "win64", "win32", "the", "for", "and", "of", "version",
         "edition", "update", "setup", "installer", "inc", "ltd", "gmbh", "corporation", "corp", "llc", "co"}


# --- helpers -------------------------------------------------------------------------------
def env(key, default=""):
    p = os.path.join(ELK, ".env")
    for line in open(p) if os.path.exists(p) else []:
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip()
    return default


def hunt_conf(key):
    path = os.path.join(ELK, "detection_rules", "custom_vars.conf")
    for line in open(path) if os.path.exists(path) else []:
        line = line.split("#", 1)[0].strip()
        if line.startswith(key + "="):
            return line.split("=", 1)[1].split()
    return []


def es(path, body=None, method="POST", ndjson=None):
    ctx = ssl.create_default_context(cafile=os.path.join(ELK, "data", "certs", "ca", "ca.crt"))
    data = ndjson.encode() if ndjson is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(f"https://localhost:{env('ES_PORT', '9200')}/{path}", data=data, method=method,
                                 headers={"Content-Type": "application/x-ndjson" if ndjson else "application/json",
                                          "Authorization": "Basic " + base64.b64encode(
                                              f"elastic:{env('ELASTIC_PASSWORD')}".encode()).decode()})
    return json.load(urllib.request.urlopen(req, context=ctx, timeout=300))


def tokens(s):
    return re.findall(r"[a-z0-9]+", (s or "").lower().replace("++", "pp"))


def vkey(v):
    """version -> comparable tuple: numbers as ints, words as strings ('1.2b3' -> (1,2,'b',3))."""
    out = []
    for t in re.findall(r"\d+|[a-z]+", (v or "").lower()):
        out.append((0, int(t), "") if t.isdigit() else (-1, 0, t))   # 1.0rc1 < 1.0
    while out and out[-1] == (0, 0, ""):
        out.pop()                                                    # 1.0 == 1.0.0
    return tuple(out)


# --- NVD feed ------------------------------------------------------------------------------
def nvd_get(query, start=None, end=None):
    """-> list of CVE dicts for one query (all pages), optionally modified between start and end."""
    out, idx, key = [], 0, env("NVD_API_KEY")
    while True:
        q = f"{query}&resultsPerPage=2000&startIndex={idx}"
        if start:
            q += "&lastModStartDate=" + urllib.parse.quote(start) + "&lastModEndDate=" + urllib.parse.quote(end)
        req = urllib.request.Request(f"{NVD}?{q}", headers={"apiKey": key} if key else {})
        for attempt in range(5):
            try:
                d = json.load(urllib.request.urlopen(req, timeout=180))
                break
            except Exception as e:                       # rate limit (403/503) or network -> wait, retry
                if attempt == 4:
                    raise
                time.sleep(30)
        out += [v["cve"] for v in d.get("vulnerabilities", [])]
        idx += d.get("resultsPerPage", 0)
        time.sleep(1 if key else 6)                      # NVD: 5 requests / 30 s without key
        if idx >= d.get("totalResults", 0) or not d.get("resultsPerPage"):
            return out


def compact(cve):
    """CVE -> {score, kev, ..., cpes: [[part, vendor, product, version, si, se, ei, ee], ...]}"""
    score, sev = 0.0, ""
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in cve.get("metrics", {}).get(k, []):
            s = m.get("cvssData", {}).get("baseScore", 0)
            if s > score:
                score, sev = s, m.get("cvssData", {}).get("baseSeverity", m.get("baseSeverity", ""))
    cpes = []
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                p = m["criteria"].split(":")              # cpe:2.3:a:vendor:product:version:update:...
                if len(p) < 7 or p[2] not in ("a", "o") or p[6] not in ("*", "-"):
                    continue                              # skip hardware and update-specific (sp1, ...) entries
                cpes.append([p[2], p[3], p[4], p[5], m.get("versionStartIncluding"), m.get("versionStartExcluding"),
                             m.get("versionEndIncluding"), m.get("versionEndExcluding")])
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    return {"score": score, "severity": sev, "kev": bool(cve.get("cisaExploitAdd")),
            "kev_added": cve.get("cisaExploitAdd"), "kev_due": cve.get("cisaActionDue"),
            "kev_name": cve.get("cisaVulnerabilityName"), "desc": desc[:500], "cpes": cpes}


def update_feed():
    os.makedirs(DIR, exist_ok=True)
    db = json.load(lzma.open(FEED, "rt")) if os.path.exists(FEED) else {}
    now = datetime.now(timezone.utc)
    last = json.load(open(META)).get("updated") if os.path.exists(META) and os.path.exists(FEED) else None
    full = not db or not last or now - datetime.fromisoformat(last) > timedelta(days=100)  # NVD: max 120 days per query
    start = None if full else (datetime.fromisoformat(last) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    end = now.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    if full:
        db = {}
        print("Loading the NVD feed (KEV + critical CVEs) - first run takes a few minutes ...")
    n = 0
    for q in QUERIES:
        for cve in nvd_get(q, start, end):
            db[cve["id"]] = compact(cve)
            n += 1
    tmp = FEED + ".tmp"
    with lzma.open(tmp, "wt") as f:
        json.dump(db, f)
    os.replace(tmp, FEED)
    json.dump({"updated": now.isoformat(), "cves": len(db)}, open(META, "w"))
    print(f"NVD feed: {len(db)} CVEs ({n} new / changed)")
    return db


# --- matching ------------------------------------------------------------------------------
def build_index(db):
    """-> {product: [(vendor, product tokens, vendor tokens, part)]}, {(vendor, product): [cve ids]}"""
    by_prod, cves = {}, {}
    for cid, c in db.items():
        for cp in c["cpes"]:
            k = (cp[1], cp[2])
            cves.setdefault(k, set()).add(cid)
            by_prod.setdefault(cp[2], set()).add((cp[1], cp[0]))
    prods = []
    for prod, vendors in by_prod.items():
        for vendor, part in vendors:
            prods.append((vendor, prod, set(tokens(prod.replace("\\", ""))), set(tokens(vendor)), part, len(vendors)))
    return prods, cves


def candidates(name, manufacturer, prods, aliases):
    """software -> list of (vendor, product) it most likely is."""
    for pat, vp in aliases:
        if pat in name.lower():
            return [tuple(vp.split(":", 1))]
    nt = set(tokens(name))
    core = {t for t in nt if len(t) > 2 and not t.isdigit() and t not in NOISE}
    if not core:
        return []
    mt = set(tokens(manufacturer))
    best, score = [], 0.0
    for vendor, prod, pt, vt, part, n_vendors in prods:
        if not pt or not pt <= nt:
            continue
        cov = len(core & (pt | vt)) / len(core)
        vendor_ok = bool(vt) and vt <= (nt | mt)
        # vendor not named: accept a similar publisher (rarlab ~ "win.rar GmbH"), or a unique
        # product when GLPI knows no publisher at all
        similar = any(len(a) > 2 and len(b) > 2 and (a in b or b in a) for a in vt for b in mt)
        if (vendor_ok and cov >= 0.6) or (cov == 1.0 and (similar or (not mt and n_vendors == 1))):
            s = cov + len(pt) / 10 + (0.5 if vendor_ok else 0)
            if s > score:
                best, score = [(vendor, prod)], s
            elif s == score:
                best.append((vendor, prod))
    return best


def same_scheme(a, b):
    """False if the major versions are of different kinds (23.9 vs 1904, 16.0 vs 2019) -> not comparable."""
    return bool(a and b) and a[0][0] == b[0][0] == 0 and abs(len(str(a[0][1])) - len(str(b[0][1]))) < 2


def affected(version, cpe):
    v = vkey(version)
    if not v:
        return False
    _, _, _, cv, si, se, ei, ee = cpe
    if cv not in ("*", "-", ""):
        return vkey(cv) == v
    bounds = [vkey(b) for b in (si, se, ei, ee) if b]
    if not bounds or not all(same_scheme(v, b) for b in bounds):
        return False                                     # no range ("all versions") or other version scheme
    return ((not si or v >= vkey(si)) and (not se or v > vkey(se)) and
            (not ei or v <= vkey(ei)) and (not ee or v < vkey(ee)))


# --- inventory -----------------------------------------------------------------------------
def inventory():
    """-> (snapshot, [software docs]) of the newest GLPI snapshot in the SIEM."""
    try:
        r = es("logs-glpi.software-*/_search", {"size": 0, "query": {"range": {"@timestamp": {"gte": "now-3d"}}},
                                               "aggs": {"s": {"max": {"field": "@timestamp"}}}})
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None, []
        raise
    snap = r.get("aggregations", {}).get("s", {}).get("value_as_string")   # no GLPI index -> no aggregations
    if not snap:
        return None, []
    out, after = [], None
    while True:
        body = {"size": 5000, "sort": [{"_doc": "asc"}], "_source": ["host", "package", "glpi.software"],
                "query": {"term": {"@timestamp": snap}}}
        if after:
            body["search_after"] = after
        hits = es("logs-glpi.software-*/_search", body)["hits"]["hits"]
        out += [h["_source"] for h in hits]
        if len(hits) < 5000:
            return snap, out
        after = hits[-1]["sort"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="print findings, write nothing")
    ap.add_argument("--explain", metavar="NAME", help="show the CPE match for software names containing NAME")
    a = ap.parse_args()

    snap, sw = inventory()
    if not sw:
        print("No GLPI inventory in the SIEM (logs-glpi.software-*, last 3 days) - nothing to check.")
        return 0
    os.makedirs(DIR, exist_ok=True)
    st = json.load(open(STATE)) if os.path.exists(STATE) else {"reported": {}}
    db = update_feed()
    prods, cves = build_index(db)

    excl_sw = [w.lower() for w in hunt_conf("VULN_EXCLUDED_SOFTWARE")]
    excl_cve = {c.upper() for c in hunt_conf("VULN_EXCLUDED_CVES")}
    linux = (hunt_conf("VULN_SCAN_LINUX") or ["no"])[0].lower() in ("yes", "true", "1")
    min_cvss = float((hunt_conf("VULN_MIN_CVSS") or ["9.0"])[0])
    aliases = [(p.split("=", 1)[0].replace("_", " ").lower(), p.split("=", 1)[1])
               for p in hunt_conf("VULN_ALIASES") if "=" in p and ":" in p.split("=", 1)[1]]

    findings, cache = {}, {}
    for d in sw:
        name, ver = d["package"]["name"], d["package"].get("version", "")
        man = (d.get("glpi", {}).get("software") or {}).get("manufacturer") or ""
        osname = (d["host"].get("os") or {}).get("name", "").lower()
        if not linux and not re.search(r"windows|mac|darwin", osname):
            continue
        if any(w in name.lower() for w in excl_sw):
            continue
        key = (name, man)
        if key not in cache:
            cache[key] = candidates(name, man, prods, aliases)
        if a.explain and a.explain.lower() in name.lower():
            print(f"{name!r} ({man or '-'}) {ver} -> {cache[key] or 'no CPE match'}")
        for vp in cache[key]:
            for cid in cves.get(vp, ()):
                c = db[cid]
                if cid in excl_cve or (not c["kev"] and c["score"] < min_cvss):
                    continue
                if any(cp[1:3] == list(vp) and affected(ver, cp) for cp in c["cpes"]):
                    f = findings.setdefault((d["host"]["name"], name, ver), {"doc": d, "vp": vp, "cves": {}})
                    f["cves"][cid] = c
    if a.explain:
        return 0

    # one finding = one host + software + version with all its CVEs. It is "new" (-> alert) the first
    # time, and again when a known exploited CVE is added for the same installed version.
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines, new, reported = [], 0, {}
    for (host, name, ver), f in sorted(findings.items()):
        fid = f"{host}|{name}|{ver}"
        cv = f["cves"]
        kev = sorted(i for i, c in cv.items() if c["kev"])
        seen = set(st["reported"].get(fid, {}).get("kev", []))
        is_new = fid not in st["reported"] or bool(set(kev) - seen)
        new += is_new
        reported[fid] = {"first": st["reported"].get(fid, {}).get("first", now), "kev": kev}
        top = max(cv.values(), key=lambda c: (c["kev"], c["score"]))
        top_id = next(i for i, c in cv.items() if c is top)
        maxs = max(c["score"] for c in cv.values())
        cpe = f"{f['vp'][0]}:{f['vp'][1]}".replace("\\", "")
        msg = (f"{name} {ver} on {host}: {len(cv)} vulnerabilit{'y' if len(cv) == 1 else 'ies'}"
               f"{f', {len(kev)} known exploited (KEV): ' + ', '.join(kev[:5]) if kev else ''}; highest CVSS {maxs} - update the software")
        if a.dry_run:
            print(f"{'NEW ' if is_new else '    '}{'KEV ' if kev else '    '}{msg}  [{cpe}]")
            continue
        ids = sorted(cv, key=lambda i: (not cv[i]["kev"], -cv[i]["score"]))
        doc = {"@timestamp": now, "data_stream": {"type": "logs", "dataset": "glpi.vulnerability", "namespace": "default"},
               "event": {"kind": "state", "module": "glpi", "dataset": "glpi.vulnerability", "category": ["vulnerability"]},
               "message": msg, "host": f["doc"]["host"], "package": f["doc"]["package"],
               "vulnerability": {"id": ids[:100], "enumeration": "CVE", "severity": top["severity"],
                                 "score": {"base": maxs}, "description": f"{top_id}: {top['desc']}",
                                 "reference": f"https://nvd.nist.gov/vuln/detail/{top_id}",
                                 "scanner": {"vendor": "SOC hunt-vulnerable-software (NVD/KEV + GLPI)"}},
               "glpi": {"snapshot": snap, "vulnerability": {
                   "new": is_new, "kev": bool(kev), "kev_ids": kev, "kev_count": len(kev), "cve_count": len(cv),
                   "kev_due": min((cv[i]["kev_due"] for i in kev if cv[i]["kev_due"]), default=None),
                   "cpe": cpe, "first_seen": reported[fid]["first"]}}}
        lines += [json.dumps({"create": {"_index": "logs-glpi.vulnerability-default"}}), json.dumps(doc)]
    for i in range(0, len(lines), 4000):
        r = es("_bulk", ndjson="\n".join(lines[i:i + 4000]) + "\n")
        if r.get("errors"):
            sys.exit("ERROR: bulk indexing of findings failed")
    if not a.dry_run:
        st["reported"] = reported                         # patched software drops out -> reported again if it returns
        tmp = STATE + ".tmp"
        json.dump(st, open(tmp, "w"), indent=1, sort_keys=True)
        os.replace(tmp, STATE)
    hosts = len({d["host"]["name"] for d in sw})
    print(f"Vulnerable-software hunt done - inventory {snap}: {hosts} hosts, {len(sw)} software; "
          f"{len(findings)} vulnerable software installation(s), {new} new{' (dry run)' if a.dry_run else ''}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
