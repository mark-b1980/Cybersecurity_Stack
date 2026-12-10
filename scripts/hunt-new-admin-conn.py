#!/usr/bin/env python3
"""hunt-new-admin-conn.py - daily hunt: new admin connections between internal hosts (lateral movement).

Reports a connection source -> destination over an admin / remote-access protocol (SMB, RPC, RDP,
WinRM, SSH, VNC) that was NOT seen in the last 30 days - typical for an attacker moving from the
first infected PC to the next one. Message to port 5142 -> high alert "SOC - Stack message received".

Sources:
  - NetFlow (pfSense): only traffic BETWEEN networks / VLANs (routed via the pfSense). Traffic inside
    one subnet goes directly over the switch and is not visible here.
  - Windows Security log (Elastic Agent): RDP logons (4624, logon type 10) incl. source IP - also covers
    connections inside one subnet. Used automatically once agents send data.

Noise control:
  - Established services are skipped: a destination + port already used by >= SERVICE_MIN_SOURCES
    different sources (file server on SMB, terminal server on RDP) - new clients using it are normal.
  - Ignored sources: EXCLUDED_HOSTS (elk/detection_rules/custom_vars.conf: pentest workstation,
    stack host = GVM scans) and ADMIN_SOURCES (same file: admin PCs, RMM / backup server).
  - Guest networks (GUEST_NETWORKS) and EXCLUDED_NETWORKS are ignored. NetFlow: only flows with >= MIN_BYTES (real sessions,
    not blocked attempts / scans - scans are covered by the rule "Internal port scan").

First run: learns the last 30 days (baseline), no alerts. State: elk/data/hunts/new-admin-conn/state.json
Usage: scripts/hunt-new-admin-conn.py [--dry-run]     (runs daily at 03:00 with all scripts in scripts/)
"""
import argparse, base64, ipaddress, json, os, ssl, subprocess, sys, urllib.request
from datetime import datetime, timedelta, timezone

ADMIN_PORTS = {22: "SSH", 135: "RPC", 139: "SMB", 445: "SMB", 3389: "RDP", 5900: "VNC", 5985: "WinRM", 5986: "WinRM"}
MEMORY_DAYS = 30           # a pair counts as "known" if seen within this many days
SERVICE_MIN_SOURCES = 3    # destination+port with this many sources = established service
MIN_BYTES = 2000           # NetFlow: minimum bytes per pair and day (real session)
MAX_MESSAGES = 25

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
ELK = os.path.join(REPO, "elk")
STATE_DIR = os.path.join(ELK, "data", "hunts", "new-admin-conn")
STATE = os.path.join(STATE_DIR, "state.json")
PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]


def read_conf(path, key):
    if not os.path.exists(path):
        return []
    for line in open(path):
        line = line.split("#", 1)[0].strip()
        if line.startswith(key + "="):
            return line.split("=", 1)[1].split()
    return []


def env(key, default=""):
    for line in open(os.path.join(ELK, ".env")):
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip()
    return default


def es(path, body):
    ctx = ssl.create_default_context(cafile=os.path.join(ELK, "data", "certs", "ca", "ca.crt"))
    req = urllib.request.Request(f"https://localhost:{env('ES_PORT', '9200')}/{path}", data=json.dumps(body).encode(),
                                 method="POST", headers={"Content-Type": "application/json", "Authorization": "Basic " +
                                 base64.b64encode(f"elastic:{env('ELASTIC_PASSWORD')}".encode()).decode()})
    try:
        return json.load(urllib.request.urlopen(req, context=ctx, timeout=300))
    except urllib.error.HTTPError as e:
        if e.code == 404:                       # data stream does not exist (e.g. no agents yet)
            return None
        raise


def composite(index, query, sources, metric=None):
    """All buckets of a composite aggregation -> list of (key dict, doc_count, metric value)."""
    out, after = [], None
    while True:
        comp = {"size": 1000, "sources": [{k: {"terms": {"field": f}}} for k, f in sources]}
        if after:
            comp["after"] = after
        agg = {"c": {"composite": comp}}
        if metric:
            agg["c"]["aggs"] = {"m": metric}
        r = es(f"{index}/_search?ignore_unavailable=true&allow_no_indices=true",
               {"size": 0, "query": query, "aggs": agg})
        if not r or "aggregations" not in r:
            return out
        c = r["aggregations"]["c"]
        for b in c["buckets"]:
            out.append((b["key"], b["doc_count"], b.get("m", {}).get("value")))
        if not c.get("after_key") or not c["buckets"]:
            return out
        after = c["after_key"]


def netflow_pairs(since):
    q = {"bool": {"filter": [
        {"range": {"@timestamp": {"gte": since}}},
        {"terms": {"netflow.ipv4_src_addr": PRIVATE}},
        {"terms": {"netflow.ipv4_dst_addr": PRIVATE}},
        {"terms": {"netflow.l4_dst_port": list(ADMIN_PORTS)}}]}}
    rows = composite("logs-netflow.pfsense-*", q, [("src", "netflow.ipv4_src_addr"), ("dst", "netflow.ipv4_dst_addr"),
                                                  ("port", "netflow.l4_dst_port")], {"sum": {"field": "netflow.in_bytes"}})
    return [(k["src"], k["dst"], ADMIN_PORTS.get(int(k["port"]), str(k["port"])), "NetFlow")
            for k, n, b in rows if (b or 0) >= MIN_BYTES]


def rdp_logons(since):
    q = {"bool": {"filter": [
        {"range": {"@timestamp": {"gte": since}}},
        {"term": {"event.code": "4624"}},
        {"terms": {"winlog.logon.type": ["RemoteInteractive", "10"]}},
        {"terms": {"source.ip": PRIVATE}}]}}
    rows = composite("logs-system.security-*,logs-windows.forwarded-*", q,
                     [("src", "source.ip"), ("dst", "host.name")])
    return [(k["src"], k["dst"], "RDP logon", "Windows 4624") for k, n, _ in rows]


def stack_event(msg, dry):
    print("ALERT:", msg)
    if not dry:
        helper = os.path.join(HERE, "stack_event.sh")
        if not os.path.exists(helper):
            helper = os.path.join(REPO, "script_samples", "stack_event.sh")
        subprocess.run([helper, "err", "hunt-new-admin-conn", msg])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="print findings, do not alert or save state")
    a = ap.parse_args()
    hunt_conf = os.path.join(ELK, "detection_rules", "custom_vars.conf")
    ignored = set(read_conf(os.path.join(ELK, "detection_rules", "custom_vars.conf"), "EXCLUDED_HOSTS")
                  + read_conf(hunt_conf, "ADMIN_SOURCES") + [env("ELASTIC_IP")])
    guests = [ipaddress.ip_network(n, strict=False) for n in read_conf(hunt_conf, "GUEST_NETWORKS")
              + read_conf(hunt_conf, "EXCLUDED_NETWORKS")]
    in_guest = lambda ip: any(ipaddress.ip_address(ip) in g for g in guests) if ip[0].isdigit() else False

    os.makedirs(STATE_DIR, exist_ok=True)
    first = not os.path.exists(STATE)
    st = {"pairs": {}, "last_run": None} if first else json.load(open(STATE))
    now = datetime.now(timezone.utc)
    since = (now - timedelta(days=MEMORY_DAYS)).isoformat() if first else \
        (datetime.fromisoformat(st["last_run"]) - timedelta(hours=1)).isoformat()
    today = now.isoformat()[:10]

    # established services: destination|protocol with >= SERVICE_MIN_SOURCES known sources
    def services():
        cnt = {}
        for key in st["pairs"]:
            src, dst, proto = key.split("|")
            cnt[f"{dst}|{proto}"] = cnt.get(f"{dst}|{proto}", 0) + 1
        return {k for k, v in cnt.items() if v >= SERVICE_MIN_SOURCES}

    findings = []
    for src, dst, proto, source in netflow_pairs(since) + rdp_logons(since):
        if src in ignored or src == dst or in_guest(src) or in_guest(dst):
            continue
        key = f"{src}|{dst}|{proto}"
        known = key in st["pairs"]
        if not first and not known and f"{dst}|{proto}" not in services():
            findings.append(f"New admin connection {src} -> {dst} via {proto} (first time in {MEMORY_DAYS} days, source: {source})")
        st["pairs"][key] = today

    # forget pairs not seen for MEMORY_DAYS -> they count as new again
    cutoff = (now - timedelta(days=MEMORY_DAYS)).isoformat()[:10]
    st["pairs"] = {k: v for k, v in st["pairs"].items() if v >= cutoff}
    st["last_run"] = now.isoformat()

    if first:
        print(f"First run - baseline learned: {len(st['pairs'])} admin connections of the last {MEMORY_DAYS} days. "
              f"Hunting starts with the next run.")
    else:
        for f in findings[:MAX_MESSAGES]:
            stack_event("Admin-connection hunt: " + f, a.dry_run)
        if len(findings) > MAX_MESSAGES:
            stack_event(f"Admin-connection hunt: {len(findings) - MAX_MESSAGES} more findings - run scripts/hunt-new-admin-conn.py --dry-run", a.dry_run)
        print(f"Admin-connection hunt done - {len(findings)} finding(s) since {since[:16]} UTC; known pairs: {len(st['pairs'])}")
    if not a.dry_run:
        json.dump(st, open(STATE + ".tmp", "w"), indent=1, sort_keys=True)
        os.replace(STATE + ".tmp", STATE)
    return 0


if __name__ == "__main__":
    sys.exit(main())
