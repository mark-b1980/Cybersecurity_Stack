#!/usr/bin/env python3
"""hunt-accessed-before-blocked.py - daily retro-hunt: was a now-blocked IP / domain accessed BEFORE it was blocked?

1. Downloads the security feeds of the pfBlockerNG baseline (pfsense/pfblock_feeds_snippet.xml,
   groups below) - the same lists the pfSense blocks with.
2. Compares each feed with yesterday's copy (elk/data/hunts/accessed-before-blocked/) -> NEW entries.
3. Searches the new entries in the last LOOKBACK_DAYS days of pfSense DNS (unbound), NetFlow
   and firewall logs.
4. Every client that resolved a new domain or exchanged data with a new IP -> message to the
   stack syslog port 5142 -> high alert "SOC - Stack message received".

First run (no state yet): stores the baseline only, no hunt.
Usage: scripts/hunt-accessed-before-blocked.py [--days N] [--dry-run]      (cron: daily, see script_samples/crontab.sample)
State (yesterday's lists): elk/data/hunts/accessed-before-blocked/
Allowed scanners (EXCLUDED_HOSTS in detection_rules/custom_vars.conf) and the stack host are ignored.
"""
import argparse, base64, bz2, gzip, io, ipaddress, json, os, re, ssl, subprocess, sys, urllib.request, zipfile
import xml.etree.ElementTree as ET

IP_GROUPS = ["PRI1", "PRI2", "PRI4"]                       # C2 / botnet / known-bad IPs
DNS_GROUPS = ["Malicious", "Malicious2", "Phishing", "Compilation", "Firebog_Malicious", "Cryptojackers"]
LOOKBACK_DAYS = 7
MIN_BYTES = 1000           # NetFlow: report an IP only if data was exchanged (not just blocked SYNs)
MAX_MESSAGES = 25          # max. single alert messages per run (rest summarised)

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
ELK = os.path.join(REPO, "elk")                      # .env, CA, custom_vars.conf, state
STATE = os.path.join(ELK, "data", "hunts", "accessed-before-blocked")
SNIPPET = os.path.join(REPO, "pfsense", "pfblock_feeds_snippet.xml")
WHITELIST = os.path.join(REPO, "pfsense", "dnsbl_whitelist.conf")
# Platforms that host user content - phishing URL feeds list them, but a DNS hit says nothing
PLATFORMS = {"google.com", "googleapis.com", "googleusercontent.com", "gstatic.com", "microsoft.com",
             "office.com", "live.com", "sharepoint.com", "onedrive.com", "windows.net", "azurewebsites.net",
             "dropbox.com", "github.com", "githubusercontent.com", "github.io", "amazonaws.com", "cloudfront.net",
             "apple.com", "icloud.com", "facebook.com", "instagram.com", "linkedin.com", "twitter.com", "x.com",
             "youtube.com", "wordpress.com", "blogspot.com", "weebly.com", "wixsite.com", "webflow.io",
             "netlify.app", "vercel.app", "pages.dev", "workers.dev", "r2.dev", "firebaseapp.com", "web.app",
             "appspot.com", "box.com", "wetransfer.com", "notion.site", "canva.com", "telegram.org", "t.me",
             "discord.com", "discordapp.com", "cdn.discordapp.com", "ipfs.io", "cloudflare.com", "akamaihd.net"}

RE_IP = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)(?![\d.])")
RE_DOM = re.compile(r"^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")


def env(key, default=""):
    for line in open(os.path.join(ELK, ".env")):
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip()
    return default


def conf_value(key):
    path = os.path.join(ELK, "detection_rules", "custom_vars.conf")
    for line in open(path):
        line = line.split("#", 1)[0].strip()
        if line.startswith(key + "="):
            return line.split("=", 1)[1].split()
    return []


def feeds():
    """{header: (kind, url)} for the selected groups from the pfBlockerNG snippet."""
    xml = re.sub(r"<\?xml[^>]*\?>", "", open(SNIPPET).read())
    out = {}
    for cfg in ET.fromstring("<r>" + xml + "</r>").iter("config"):
        group = cfg.findtext("aliasname")
        kind = "ip" if group in IP_GROUPS else "dns" if group in DNS_GROUPS else None
        if not kind:
            continue
        for row in cfg.iter("row"):
            if (row.findtext("state") or "").strip() == "Enabled" and row.findtext("url"):
                out[row.findtext("header").strip()] = (kind, row.findtext("url").strip())
    return out


def download(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (retro-hunt)"})
    data = urllib.request.urlopen(req, timeout=90).read()
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    elif data[:3] == b"BZh":
        data = bz2.decompress(data)
    elif data[:2] == b"PK":
        z = zipfile.ZipFile(io.BytesIO(data))
        data = b"\n".join(z.read(n) for n in z.namelist())
    return data.decode("utf-8", "replace")


def parse(kind, text, skip_domains):
    out = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#;!":
            continue
        if kind == "ip":
            for m in RE_IP.findall(line):
                try:
                    net = ipaddress.ip_network(m, strict=False)
                except ValueError:
                    continue
                if net.is_global and net.prefixlen >= 8:
                    out.add(str(net) if net.prefixlen < 32 else str(net.network_address))
            continue
        # domains: hosts files, plain lists, adblock (||dom^), URLs, CSV (PhishTank)
        for tok in re.split(r"[\s,\"]+", line):
            tok = tok.lower().strip("|^.")
            if "://" in tok:
                tok = tok.split("://", 1)[1]
            tok = tok.split("/")[0].split(":")[0].split("?")[0]
            if tok in ("0.0.0.0", "127.0.0.1", "localhost") or RE_IP.fullmatch(tok) or not RE_DOM.match(tok):
                continue
            if any(tok == d or tok.endswith("." + d) for d in skip_domains):
                continue
            out.add(tok)
    return out


def es_search(index, body):
    ctx = ssl.create_default_context(cafile=os.path.join(ELK, "data", "certs", "ca", "ca.crt"))
    req = urllib.request.Request(f"https://localhost:{env('ES_PORT', '9200')}/{index}/_search",
                                 data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": "Basic " +
                                          base64.b64encode(f"elastic:{env('ELASTIC_PASSWORD')}".encode()).decode()})
    return json.load(urllib.request.urlopen(req, context=ctx, timeout=300))


def hunt(field, values, index, extra_filter, excluded, days, sum_bytes=False, client="source.ip"):
    """-> list of (indicator, client, first, last, count, bytes)"""
    hits = []
    values = sorted(values)
    for i in range(0, len(values), 5000):
        body = {"size": 0, "query": {"bool": {
            "filter": [{"range": {"@timestamp": {"gte": f"now-{days}d"}}},
                       {"terms": {field: values[i:i + 5000]}}] + extra_filter,
            "must_not": [{"terms": {client: excluded}}]}},
            "aggs": {"ind": {"terms": {"field": field, "size": 1000}, "aggs": {
                "cl": {"terms": {"field": client, "size": 50}, "aggs": {
                    "first": {"min": {"field": "@timestamp"}}, "last": {"max": {"field": "@timestamp"}},
                    "bytes": {"sum": {"field": "netflow.in_bytes"}}}}}}}}
        for b in es_search(index, body)["aggregations"]["ind"]["buckets"]:
            for c in b["cl"]["buckets"]:
                if sum_bytes and c["bytes"]["value"] < MIN_BYTES:
                    continue
                hits.append((b["key"], c["key"], c["first"]["value_as_string"][:16],
                             c["last"]["value_as_string"][:16], c["doc_count"], int(c["bytes"]["value"])))
    return hits


def stack_event(msg, dry):
    print("ALERT:", msg)
    if not dry:
        helper = os.path.join(HERE, "stack_event.sh")
        if not os.path.exists(helper):
            helper = os.path.join(REPO, "script_samples", "stack_event.sh")
        subprocess.run([helper, "err", "hunt-accessed-before-blocked", msg])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--days", type=int, default=LOOKBACK_DAYS)
    ap.add_argument("--dry-run", action="store_true", help="hunt and print, but do not save state or alert")
    a = ap.parse_args()
    os.makedirs(STATE, exist_ok=True)
    skip = set(PLATFORMS)
    if os.path.exists(WHITELIST):
        skip |= {l.split("#")[0].strip().lstrip(".").lower() for l in open(WHITELIST) if l.split("#")[0].strip()}
    excluded = conf_value("EXCLUDED_HOSTS") + [env("ELASTIC_IP")]

    new = {"ip": {}, "dns": {}}          # indicator -> feed
    first_run, failed = True, []
    for header, (kind, url) in sorted(feeds().items()):
        path = os.path.join(STATE, f"{kind}_{header}.txt")
        try:
            cur = parse(kind, download(url), skip)
        except Exception as e:                       # keep yesterday's state -> no false "new" tomorrow
            failed.append(f"{header} ({e.__class__.__name__})")
            continue
        if not cur:
            failed.append(f"{header} (empty)")
            continue
        if os.path.exists(path):
            first_run = False
            old = set(open(path).read().split())
            for x in cur - old:
                new[kind][x] = header
        if not a.dry_run:
            with open(path + ".tmp", "w") as f:
                f.write("\n".join(sorted(cur)) + "\n")
            os.replace(path + ".tmp", path)
    print(f"Feeds: {len(feeds())}, failed: {len(failed)} {failed if failed else ''}")
    if first_run:
        print("First run - baseline stored, hunting starts with the next run.")
        return 0
    print(f"New since last run: {len(new['ip'])} IPs / networks, {len(new['dns'])} domains")

    hits = []
    if new["dns"]:
        for ind, cl, fst, lst, n, _ in hunt("dns.question.name", new["dns"], "logs-pfsense.log-*",
                                             [{"term": {"process.name": "unbound"}}], excluded, a.days):
            hits.append(f"{cl} resolved {ind} ({n}x, {fst} - {lst} UTC) - now blocked by feed {new['dns'][ind]}")
    if new["ip"]:
        ips = [x for x in new["ip"] if "/" not in x]
        nets = [x for x in new["ip"] if "/" in x]          # CIDR: terms query on ip fields matches ranges
        for ind, cl, fst, lst, n, by in hunt("netflow.ipv4_dst_addr", ips + nets, "logs-netflow.pfsense-*",
                                             [], excluded, a.days, sum_bytes=True, client="netflow.ipv4_src_addr"):
            feed = new["ip"].get(ind) or next((f for k, f in new["ip"].items()
                                               if "/" in k and ipaddress.ip_address(ind) in ipaddress.ip_network(k)), "?")
            hits.append(f"{cl} exchanged {by} bytes with {ind} ({n} flows, {fst} - {lst} UTC) - now blocked by feed {feed}")
    for h in hits[:MAX_MESSAGES]:
        stack_event("Retro-hunt: " + h, a.dry_run)
    if len(hits) > MAX_MESSAGES:
        stack_event(f"Retro-hunt: {len(hits) - MAX_MESSAGES} more hits - run scripts/hunt-accessed-before-blocked.py --dry-run for the full list", a.dry_run)
    if failed and not a.dry_run and len(failed) > len(feeds()) // 2:
        stack_event(f"Retro-hunt: {len(failed)} of {len(feeds())} feeds failed to download: {', '.join(failed[:5])}", a.dry_run)
    print(f"Retro-hunt done - {len(hits)} hit(s) in the last {a.days} days")
    return 0


if __name__ == "__main__":
    sys.exit(main())
