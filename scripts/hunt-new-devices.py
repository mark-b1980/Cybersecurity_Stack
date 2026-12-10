#!/usr/bin/env python3
"""hunt-new-devices.py - daily hunt: which devices appeared on the network since the last run?

Sources (both optional, the more the better):
  - pfSense DHCP server logs (ISC dhcpd or Kea): MAC, IP, host name, interface
    -> needs pfSense Remote Syslog Contents incl. DHCP events (elk/README.md 2.3)
  - NetFlow: internal IPs that are active (also catches devices with a manually set IP)

Reports (message to the stack syslog port 5142 -> high alert "SOC - Stack message received"):
  - new MAC address (with manufacturer from the MAC prefix, or "randomized MAC")
  - known MAC on a new interface / network (e.g. a client in the server VLAN)
  - new active internal IP that never got a DHCP lease (manually configured device)

Guest networks (GUEST_NETWORKS in elk/detection_rules/custom_vars.conf, asked by elk/initial_setup.sh) and EXCLUDED_NETWORKS are ignored.
First run: learns all devices of the last 7 days (baseline), no alerts.
State: elk/data/hunts/new-devices/state.json - delete it to re-learn.
Usage: scripts/hunt-new-devices.py [--dry-run]     (runs daily at 03:00 with all scripts in scripts/)
"""
import argparse, base64, ipaddress, json, os, re, ssl, subprocess, sys, urllib.request
from datetime import datetime, timedelta, timezone

BASELINE_DAYS = 7          # first run: learn this many days
MIN_FLOWS = 3              # NetFlow: an IP counts as active with at least n flows
MAX_MESSAGES = 25

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
ELK = os.path.join(REPO, "elk")
STATE_DIR = os.path.join(ELK, "data", "hunts", "new-devices")
STATE = os.path.join(STATE_DIR, "state.json")
OUI = "/usr/share/ieee-data/oui.txt"           # Debian package ieee-data (setup_on_debian_13.sh)
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
RE_MAC = re.compile(r"\b([0-9a-f]{2}(?::[0-9a-f]{2}){5})\b", re.I)
RE_IP = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def env(key, default=""):
    for line in open(os.path.join(ELK, ".env")):
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip()
    return default


def hunt_conf(key):
    path = os.path.join(ELK, "detection_rules", "custom_vars.conf")
    if not os.path.exists(path):
        return []
    for line in open(path):
        line = line.split("#", 1)[0].strip()
        if line.startswith(key + "="):
            return line.split("=", 1)[1].split()
    return []


def es(path, body):
    ctx = ssl.create_default_context(cafile=os.path.join(ELK, "data", "certs", "ca", "ca.crt"))
    req = urllib.request.Request(f"https://localhost:{env('ES_PORT', '9200')}/{path}", data=json.dumps(body).encode(),
                                 method="POST", headers={"Content-Type": "application/json", "Authorization": "Basic " +
                                 base64.b64encode(f"elastic:{env('ELASTIC_PASSWORD')}".encode()).decode()})
    return json.load(urllib.request.urlopen(req, context=ctx, timeout=300))


def vendor_db():
    db = {}
    if os.path.exists(OUI):
        for line in open(OUI, encoding="utf-8", errors="replace"):
            if "(hex)" in line:
                prefix, name = line.split("(hex)")
                db[prefix.strip().replace("-", ":").lower()] = name.strip()
    return db


def vendor(mac, db):
    if int(mac[1], 16) & 2:                    # locally administered bit -> randomized / private address
        return "randomized MAC (phone / private Wi-Fi address)"
    return db.get(mac[:8], "unknown manufacturer")


def is_internal(ip, guests):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in PRIVATE) and not any(a in g for g in guests)


def dhcp_leases(since):
    """-> list of (ts, mac, ip, hostname, interface) from pfSense DHCP server logs."""
    out, after = [], None
    while True:
        body = {"size": 2000, "sort": [{"@timestamp": "asc"}, {"_doc": "asc"}],
                "_source": ["@timestamp", "message", "client", "pfsense.dhcp.hostname", "observer.ingress.interface.name"],
                "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": since}}},
                                              {"terms": {"process.name": ["dhcpd", "kea-dhcp4"]}}]}}}
        if after:
            body["search_after"] = after
        hits = es("logs-pfsense.log-*/_search", body)["hits"]["hits"]
        for h in hits:
            s, msg = h["_source"], h["_source"].get("message", "")
            if not re.search(r"DHCPACK|LEASE_ALLOC|LEASE_RENEW", msg):
                continue
            c = s.get("client", {})
            mac = (c.get("mac") or (RE_MAC.findall(msg) or [""])[0]).lower().replace("-", ":")
            ip = c.get("ip") or (re.findall(r"(?:on|lease) (\d{1,3}(?:\.\d{1,3}){3})", msg) or [""])[0]
            host = s.get("pfsense", {}).get("dhcp", {}).get("hostname", "")
            iface = s.get("observer", {}).get("ingress", {}).get("interface", {}).get("name", "")
            if not iface:
                m = re.search(r" via (\S+)", msg)
                iface = m.group(1) if m else ""
            if mac and ip:
                out.append((s["@timestamp"], mac, ip, host, iface))
        if len(hits) < 2000:
            return out
        after = hits[-1]["sort"]


def active_ips(since):
    """-> {ip: last_seen} internal source IPs in NetFlow (composite aggregation, all pages)."""
    out, after = {}, None
    while True:
        comp = {"size": 1000, "sources": [{"ip": {"terms": {"field": "netflow.ipv4_src_addr"}}}]}
        if after:
            comp["after"] = after
        r = es("logs-netflow.pfsense-*/_search", {"size": 0, "query": {"bool": {"filter": [
            {"range": {"@timestamp": {"gte": since}}},
            {"terms": {"netflow.ipv4_src_addr": [str(n) for n in PRIVATE]}}]}},
            "aggs": {"ips": {"composite": comp, "aggs": {"last": {"max": {"field": "@timestamp"}}}}}})
        agg = r["aggregations"]["ips"]
        for b in agg["buckets"]:
            if b["doc_count"] >= MIN_FLOWS:
                out[b["key"]["ip"]] = b["last"]["value_as_string"]
        if not agg.get("after_key") or not agg["buckets"]:
            return out
        after = agg["after_key"]


def stack_event(msg, dry):
    print("ALERT:", msg)
    if not dry:
        helper = os.path.join(HERE, "stack_event.sh")
        if not os.path.exists(helper):
            helper = os.path.join(REPO, "script_samples", "stack_event.sh")
        subprocess.run([helper, "err", "hunt-new-devices", msg])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="print findings, do not alert or save state")
    a = ap.parse_args()
    guests = []
    for n in hunt_conf("GUEST_NETWORKS") + hunt_conf("EXCLUDED_NETWORKS"):
        try:
            guests.append(ipaddress.ip_network(n, strict=False))
        except ValueError:
            print(f"WARNING: invalid GUEST_NETWORKS / EXCLUDED_NETWORKS entry {n} - ignored")
    os.makedirs(STATE_DIR, exist_ok=True)
    first = not os.path.exists(STATE)
    st = {"macs": {}, "ips": {}, "last_run": None} if first else json.load(open(STATE))
    now = datetime.now(timezone.utc)
    since = (now - timedelta(days=BASELINE_DAYS)).isoformat() if first else \
        (datetime.fromisoformat(st["last_run"]) - timedelta(hours=1)).isoformat()
    db, findings = vendor_db(), []

    for ts, mac, ip, host, iface in dhcp_leases(since):
        if not is_internal(ip, guests):
            continue
        d = st["macs"].get(mac)
        if d is None:
            st["macs"][mac] = {"first": ts, "last": ts, "ips": [ip], "hosts": [host] if host else [], "ifaces": [iface]}
            findings.append(f"New device: MAC {mac} ({vendor(mac, db)}), host '{host or '-'}', IP {ip}, interface {iface or '?'}, first seen {ts[:16]} UTC")
        else:
            if iface and iface not in d["ifaces"]:
                findings.append(f"Device moved to another network: MAC {mac} ({vendor(mac, db)}), host '{host or '-'}' now on interface {iface} (before: {', '.join(d['ifaces'])}), IP {ip}")
                d["ifaces"].append(iface)
            d["last"] = ts
            for k, v in (("ips", ip), ("hosts", host)):
                if v and v not in d[k]:
                    d[k].append(v)
        st["ips"].setdefault(ip, {"first": ts, "dhcp": True})["dhcp"] = True

    for ip, last in sorted(active_ips(since).items()):
        if not is_internal(ip, guests) or ip in st["ips"]:
            continue
        st["ips"][ip] = {"first": last, "dhcp": False}
        findings.append(f"New active IP without DHCP lease (manually configured device?): {ip}, seen in NetFlow until {last[:16]} UTC")

    st["last_run"] = now.isoformat()
    if first:
        print(f"First run - baseline learned: {len(st['macs'])} MACs (DHCP), {len(st['ips'])} IPs. Hunting starts with the next run.")
    else:
        for f in findings[:MAX_MESSAGES]:
            stack_event("New-devices hunt: " + f, a.dry_run)
        if len(findings) > MAX_MESSAGES:
            stack_event(f"New-devices hunt: {len(findings) - MAX_MESSAGES} more findings - run scripts/hunt-new-devices.py --dry-run", a.dry_run)
        print(f"New-devices hunt done - {len(findings)} finding(s) since {since[:16]} UTC; known: {len(st['macs'])} MACs, {len(st['ips'])} IPs")
    if not a.dry_run:
        tmp = STATE + ".tmp"
        json.dump(st, open(tmp, "w"), indent=1, sort_keys=True)
        os.replace(tmp, STATE)
    return 0


if __name__ == "__main__":
    sys.exit(main())
