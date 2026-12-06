#!/usr/bin/env python3
"""hunt-support-end.py - daily hunt: operating systems, software and hardware whose vendor support
has ended or ends soon (asset inventory "Support / updates until", patch management 7).

Sources (newest GLPI snapshot in the SIEM, written by glpi-siem-export.py before this script):
  - operating systems of all computers  -> endoflife.date (Windows by version / build, Windows Server,
    macOS, Debian, Ubuntu, RHEL family, SUSE, Mint, Fedora)
  - installed server / platform software -> endoflife.date (Office, SQL Server, Exchange, SharePoint,
    .NET, Java, Python, Node.js, PHP, PostgreSQL, MySQL, MariaDB, Tomcat, PowerShell, Veeam, FileMaker,
    + EOL_ALIASES). Browsers are left out (4-week cycles - covered by hunt-vulnerable-software.py).
  - hardware: warranty / support end entered in GLPI (computer or device -> "Management" tab:
    warranty start date + duration) for computers, network devices, printers, phones

endoflife.date: the whole catalogue is downloaded (about 3 MB, at most once a day) - no inventory data
leaves the site. Cache: elk/data/hunts/support-end/eol.json (used when the download fails).

Writes every item that has ended or ends within EOL_WARN_DAYS (default 180) to
logs-glpi.support_end-default (one document per host + item and run). glpi.support_end.new = true
when an item first enters "ending" or "ended" -> rules "SOC - Vendor support ended" (medium) and
"SOC - Vendor support ends soon" (low). Exclusions: EOL_EXCLUDED (words, case-insensitive) in
elk/detection_rules/custom_vars.conf. Skipped without error if there is no GLPI snapshot.
Usage: scripts/hunt-support-end.py [--dry-run]     (runs daily at 03:00 with all scripts in scripts/)
"""
import argparse, base64, json, os, re, ssl, sys, time, urllib.error, urllib.request
from datetime import date, datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
ELK = os.path.join(REPO, "elk")
DIR = os.path.join(ELK, "data", "hunts", "support-end")
CACHE = os.path.join(DIR, "eol.json")
STATE = os.path.join(DIR, "state.json")
EOL_URL = "https://endoflife.date/api/v1/products/full"


def env(key, default=""):
    p = os.path.join(ELK, ".env")
    for line in open(p) if os.path.exists(p) else []:
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip()
    return default


def hunt_conf(key, default=""):
    path = os.path.join(ELK, "detection_rules", "custom_vars.conf")
    for line in open(path) if os.path.exists(path) else []:
        line = line.split("#", 1)[0].strip()
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip()
    return default


def es(path, body=None, ndjson=None):
    ctx = ssl.create_default_context(cafile=os.path.join(ELK, "data", "certs", "ca", "ca.crt"))
    data = ndjson.encode() if ndjson is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(f"https://localhost:{env('ES_PORT', '9200')}/{path}", data=data, method="POST",
                                 headers={"Content-Type": "application/x-ndjson" if ndjson else "application/json",
                                          "Authorization": "Basic " + base64.b64encode(
                                              f"elastic:{env('ELASTIC_PASSWORD')}".encode()).decode()})
    return json.load(urllib.request.urlopen(req, context=ctx, timeout=300))


def catalogue():
    """-> {product: {cycle name: release}} from endoflife.date (cached, refreshed daily)."""
    os.makedirs(DIR, exist_ok=True)
    if not os.path.exists(CACHE) or time.time() - os.path.getmtime(CACHE) > 20 * 3600:
        try:
            req = urllib.request.Request(EOL_URL, headers={"User-Agent": "soc-stack-support-end-hunt"})
            data = urllib.request.urlopen(req, timeout=120).read()
            json.loads(data)["result"]
            with open(CACHE + ".tmp", "wb") as f:
                f.write(data)
            os.replace(CACHE + ".tmp", CACHE)
        except Exception as e:  # noqa: BLE001 - any download problem: use the cache
            print(f"WARNING: endoflife.date download failed ({e}) - using the cached catalogue")
    if not os.path.exists(CACHE):
        return {}
    return {p["name"]: {r["name"]: r for r in p.get("releases", [])} for p in json.load(open(CACHE))["result"]}


def pick(cat, product, *names):
    """first release of <product> whose cycle name matches one of <names> (exact)."""
    rel = cat.get(product, {})
    for n in names:
        if n and n.lower() in rel:
            return rel[n.lower()]
    return None


def by_version(cat, product, version):
    """cycle by version: exact, major.minor, major."""
    if not version:
        return None
    parts = re.findall(r"\d+", version)
    return pick(cat, product, version, ".".join(parts[:2]), parts[0] if parts else None)


def os_release(cat, os_):
    name, ver, kernel = os_.get("name", ""), os_.get("version", "") or "", os_.get("kernel", "") or ""
    n = name.lower()
    if "windows" in n and "server" in n:
        m = re.search(r"server (\d{4})( r2)?", n)
        return ("windows-server", pick(cat, "windows-server", m.group(1) + ("-r2" if m.group(2) else ""))) if m else (None, None)
    if "windows" in n:
        m = re.search(r"windows (1[01])", n)
        if not m:
            return None, None
        major = m.group(1)
        suffix = "e" if re.search(r"enterprise|education", n) else "w"
        lts = "ltsc" in n
        cands = []
        for v in re.findall(r"\b\d\d[hH]\d\b", ver + " " + name):
            v = v.lower()
            cands += ([f"{major}-{v}-{suffix}-lts", f"{major}-{v}-iot-lts"] if lts else []) + [f"{major}-{v}-{suffix}", f"{major}-{v}"]
        r = pick(cat, "windows", *cands)
        if not r:                               # no version string: match the build number
            b = re.search(r"10\.0\.(\d{5})", kernel + " " + ver)
            if b:
                for cyc, rel in cat.get("windows", {}).items():
                    if cyc.startswith(major + "-") and ((rel.get("latest") or {}).get("name") or "").startswith(f"10.0.{b.group(1)}") \
                            and (cyc.endswith("-" + suffix) or cyc.count("-") == 1):
                        r = rel
                        break
        return "windows", r
    if "macos" in n or "mac os" in n or "os x" in n:
        parts = re.findall(r"\d+", ver)
        if parts:
            return "macos", pick(cat, "macos", parts[0] if int(parts[0]) >= 11 else ".".join(parts[:2]))
        return None, None
    for word, product in (("ubuntu", "ubuntu"), ("debian", "debian"), ("red hat", "rhel"), ("rocky", "rocky-linux"),
                          ("almalinux", "almalinux"), ("centos", "centos"), ("suse linux enterprise", "sles"),
                          ("opensuse", "opensuse"), ("linux mint", "linuxmint"), ("fedora", "fedora")):
        if word in n:
            v = ver
            if product == "ubuntu":
                m = re.search(r"\d\d\.\d\d", ver + " " + name)
                v = m.group(0) if m else ver
            return product, by_version(cat, product, v)
    return None, None


SQL_YEARS = {"2012": "11.0", "2014": "12.0", "2016": "13.0", "2017": "14.0", "2019": "15.0", "2022": "16.0", "2025": "17.0"}


def sw_release(cat, name, version, aliases):
    """-> (product, release) for an installed software, or (None, None)."""
    n = name.lower()
    for words, product in aliases:
        if words in n:
            return product, by_version(cat, product, version)
    m = re.match(r"microsoft office.*\b(2007|2010|2013|2016|2019|2021|2024)\b", n)
    if m and "365" not in n:
        return "office", pick(cat, "office", m.group(1) + ("-ltsc" if "ltsc" in n else ""), m.group(1))
    m = re.match(r"microsoft sql server (\d{4})\b", n)
    if m and m.group(1) in SQL_YEARS and not re.search(r"management studio|native client|odbc|oledb|tools|compact|express localdb", n):
        major = SQL_YEARS[m.group(1)]
        rel = [r for c, r in cat.get("mssqlserver", {}).items() if c.split("-")[0] == major]
        rel.sort(key=lambda r: r.get("eolFrom") or "9999", reverse=True)       # latest service pack = most generous
        return "mssqlserver", rel[0] if rel else None
    m = re.match(r"microsoft exchange server (\d{4})", n)
    if m:
        return "msexchange", pick(cat, "msexchange", m.group(1))
    m = re.match(r"microsoft sharepoint server (\d{4})", n)
    if m:
        return "sharepoint", pick(cat, "sharepoint", m.group(1))
    if re.match(r"microsoft (\.net|asp\.net core|windows desktop runtime)", n) and "framework" not in n:
        m = re.search(r"\b(\d+)\.(\d+)", name + " " + version)
        if m:
            major = int(m.group(1))
            return "dotnet", pick(cat, "dotnet", str(major) if major >= 5 else f"{major}.{m.group(2)}")
    m = re.match(r"java (\d+) update", n) or re.match(r"java\(tm\) se (?:development kit|runtime environment) (\d+)", n) \
        or re.match(r"jdk (\d+)", n)
    if m:
        return "oracle-jdk", pick(cat, "oracle-jdk", m.group(1))
    for word, product in (("eclipse temurin", "eclipse-temurin"), ("amazon corretto", "amazon-corretto"), ("zulu", "azul-zulu"),
                          ("microsoft build of openjdk", "microsoft-build-of-openjdk")):
        if word in n:
            m = re.search(r"\b(\d+)(?:\.\d+)*", re.sub(r"^\D+", "", name) + " " + version)
            return product, pick(cat, product, m.group(1)) if m else None
    m = re.match(r"python (\d+\.\d+)", n)
    if m and "launcher" not in n:
        return "python", pick(cat, "python", m.group(1))
    simple = {"node.js": "nodejs", "php": "php", "apache tomcat": "tomcat", "powershell 7": "powershell",
              "veeam backup & replication": "veeam-backup-and-replication", "filemaker pro": "filemaker",
              "filemaker server": "filemaker"}
    for word, product in simple.items():
        if n.startswith(word):
            return product, by_version(cat, product, version)
    m = re.match(r"postgresql (\d+)", n)
    if m:
        return "postgresql", pick(cat, "postgresql", m.group(1))
    m = re.match(r"mysql server (\d+\.\d+)", n)
    if m:
        return "mysql", pick(cat, "mysql", m.group(1))
    m = re.match(r"mariadb (\d+\.\d+)", n)
    if m:
        return "mariadb", pick(cat, "mariadb", m.group(1))
    return None, None


def eol_date(rel):
    """-> (date or None, ended bool) of a release."""
    d = rel.get("eolFrom")
    if d:
        return date.fromisoformat(d), date.fromisoformat(d) <= date.today()
    return None, bool(rel.get("isEol"))


def snapshot():
    try:
        r = es("logs-glpi.computer-*/_search", {"size": 0, "query": {"range": {"@timestamp": {"gte": "now-3d"}}},
                                                "aggs": {"s": {"max": {"field": "@timestamp"}}}})
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None, [], []
        raise
    snap = r.get("aggregations", {}).get("s", {}).get("value_as_string")   # no GLPI index -> no aggregations
    if not snap:
        return None, [], []
    def fetch(index, src):
        out, after = [], None
        while True:
            body = {"size": 5000, "sort": [{"_doc": "asc"}], "_source": src, "query": {"term": {"@timestamp": snap}}}
            if after:
                body["search_after"] = after
            hits = es(f"{index}/_search?ignore_unavailable=true", body)["hits"]["hits"]
            out += [h["_source"] for h in hits]
            if len(hits) < 5000:
                return out
            after = hits[-1]["sort"]
    assets = fetch("logs-glpi.computer-*,logs-glpi.device-*", ["host", "glpi.computer.warranty_end", "glpi.computer.url",
                                                                 "glpi.device", "data_stream"])
    software = fetch("logs-glpi.software-*", ["host.name", "host.id", "package.name", "package.version"])
    return snap, assets, software


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="print findings, write nothing")
    a = ap.parse_args()
    snap, assets, software = snapshot()
    if not snap:
        print("No GLPI inventory in the SIEM (GLPI not installed / export not running) - nothing to check.")
        return 0
    warn = int(hunt_conf("EOL_WARN_DAYS", "180") or 180)
    excluded = [w.lower() for w in hunt_conf("EOL_EXCLUDED").split()]
    aliases = []
    for x in hunt_conf("EOL_ALIASES").split():
        if "=" in x:
            k, v = x.split("=", 1)
            aliases.append((k.replace("_", " ").lower(), v))
    cat = catalogue()
    today = date.today()
    findings = []        # (host, host_id, kind, item, version, product, cycle, end, ended, link)

    def add(host, hid, kind, item, version, product, rel, end=None, ended=None):
        if any(w in item.lower() for w in excluded):
            return
        if rel is not None:
            end, ended = eol_date(rel)
        if end is None and not ended:
            return
        if not ended and (end - today).days > warn:
            return
        findings.append({"host": host, "hid": hid, "kind": kind, "item": item, "version": version, "product": product,
                         "cycle": rel["name"] if rel else None, "end": end.isoformat() if end else None, "ended": ended,
                         "link": (f"https://endoflife.date/{product}" if rel else None)})

    for d in assets:
        h = d.get("host", {})
        if (d.get("data_stream") or {}).get("dataset") == "glpi.computer" or "computer" in d.get("glpi", {}):
            o = h.get("os") or {}
            if o.get("name") and cat:
                product, rel = os_release(cat, o)
                if rel:
                    add(h.get("name"), h.get("id"), "os", f"{o['name']} {o.get('version', '')}".strip(), o.get("version", ""), product, rel)
            we = (d.get("glpi", {}).get("computer") or {}).get("warranty_end")
            kind = "hardware"
        else:
            we = (d.get("glpi", {}).get("device") or {}).get("warranty_end")
            kind = "hardware (" + ((d.get("glpi", {}).get("device") or {}).get("type") or "device") + ")"
        if we and not we.startswith("9999"):
            end = date.fromisoformat(we[:10])
            add(h.get("name"), h.get("id"), kind, "warranty / support (GLPI)", "", None, None, end, end <= today)
    if cat:
        done = set()
        for s in software:
            p = s.get("package", {})
            key = (s["host"].get("id"), p.get("name"), p.get("version"))
            if key in done or not p.get("name"):
                continue
            done.add(key)
            product, rel = sw_release(cat, p["name"], p.get("version", ""), aliases)
            if rel:
                add(s["host"].get("name"), s["host"].get("id"), "software", p["name"], p.get("version", ""), product, rel)

    os.makedirs(DIR, exist_ok=True)
    st = json.load(open(STATE)) if os.path.exists(STATE) else {"reported": {}}
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines, new, keep = [], 0, {}
    for f in sorted(findings, key=lambda x: (x["host"] or "", x["kind"], x["item"])):
        status = "ended" if f["ended"] else "ending"
        fid = f"{f['hid']}|{f['kind']}|{f['item']}|{f['cycle'] or f['end']}"
        is_new = st["reported"].get(fid) != status
        new += is_new
        keep[fid] = status
        days = (date.fromisoformat(f["end"]) - today).days if f["end"] else None
        when = f"since {f['end']}" if f["ended"] else f"on {f['end']} (in {days} days)"
        msg = f"{f['host']}: {f['item']}{' ' + f['version'] if f['version'] and f['version'] not in f['item'] else ''} - vendor support {'ENDED' if f['ended'] else 'ends'} {when if f['end'] else ''}".rstrip()
        print(f"{'NEW ' if is_new else '    '}{msg}")
        lines += [json.dumps({"create": {"_index": "logs-glpi.support_end-default"}}), json.dumps({
            "@timestamp": now, "message": msg,
            "event": {"kind": "state", "module": "glpi", "dataset": "glpi.support_end"},
            "data_stream": {"type": "logs", "dataset": "glpi.support_end", "namespace": "default"},
            "host": {"name": f["host"], "id": f["hid"]},
            "glpi": {"snapshot": snap, "support_end": {
                "new": is_new, "status": status, "kind": f["kind"], "item": f["item"], "version": f["version"] or None,
                "product": f["product"], "cycle": f["cycle"], "end": f["end"], "days_left": days,
                "source": "endoflife.date" if f["product"] else "glpi", "link": f["link"]}}})]
    if not a.dry_run:
        for i in range(0, len(lines), 4000):
            r = es("_bulk", ndjson="\n".join(lines[i:i + 4000]) + "\n")
            if r.get("errors"):
                sys.exit("ERROR: bulk indexing failed: " + json.dumps(next(x for x in r["items"] if "error" in x["create"]))[:400])
        json.dump({"reported": keep}, open(STATE + ".tmp", "w"), indent=1, sort_keys=True)
        os.replace(STATE + ".tmp", STATE)
    print(f"Support-end hunt done - GLPI snapshot {snap}: {len(findings)} item(s) ended or ending within {warn} days, "
          f"{new} new{' (dry run)' if a.dry_run else ''}" + ("" if cat else " - WARNING: no endoflife.date catalogue, hardware only"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
