#!/usr/bin/env python3
"""hunt-unknown-devices.py - daily reconciliation: devices active on the network that are NOT in GLPI.

Asset inventory 6 / IT security policy 3: only approved, inventoried devices may run on the network.
Compares the devices seen in the last 25 hours
  - pfSense DHCP leases (MAC, IP, host name) and
  - NetFlow (active internal IPs, also devices with a manually set IP)
with the newest GLPI snapshot in the SIEM (computers + network devices, printers, phones, peripherals:
MAC addresses, IPs, names - written by glpi-siem-export.py, which runs before this script).

Writes every unknown device to logs-glpi.unknown_device-default (one document per device and run -> the
list for the quarterly reconciliation). glpi.unknown_device.new = true the first time a device is
reported -> rule "SOC - Device on the network not in the inventory" (medium). The first run only
records the current state (new = false, no alert flood at a new site).

Ignored: GUEST_NETWORKS, EXCLUDED_NETWORKS, DNS_SERVERS (pfSense / DCs), EXCLUDED_HOSTS, the stack host and
INVENTORY_EXCLUDED (MACs, IPs or CIDRs) from elk/detection_rules/custom_vars.conf.
Skipped without error if there is no GLPI snapshot (GLPI not used at this site).
State: elk/data/hunts/unknown-devices/state.json
Usage: scripts/hunt-unknown-devices.py [--dry-run]     (runs daily at 03:00 with all scripts in scripts/)
"""
import argparse, base64, importlib.util, ipaddress, json, os, ssl, sys, urllib.error, urllib.request
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("newdev", os.path.join(HERE, "hunt-new-devices.py"))
nd = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(nd)          # reuse: es(), env(), hunt_conf(), dhcp_leases(), active_ips(), vendor*()

STATE_DIR = os.path.join(nd.ELK, "data", "hunts", "unknown-devices")
STATE = os.path.join(STATE_DIR, "state.json")
WINDOW_H = 25


def bulk(lines):
    ctx = ssl.create_default_context(cafile=os.path.join(nd.ELK, "data", "certs", "ca", "ca.crt"))
    req = urllib.request.Request(f"https://localhost:{nd.env('ES_PORT', '9200')}/_bulk",
                                 data=("\n".join(lines) + "\n").encode(), method="POST",
                                 headers={"Content-Type": "application/x-ndjson", "Authorization": "Basic " +
                                          base64.b64encode(f"elastic:{nd.env('ELASTIC_PASSWORD')}".encode()).decode()})
    r = json.load(urllib.request.urlopen(req, context=ctx, timeout=300))
    if r.get("errors"):
        sys.exit("ERROR: bulk indexing failed: " + json.dumps(next(i for i in r["items"] if "error" in i["create"]))[:400])


def glpi_snapshot():
    """-> (snapshot, macs, ips, names) of the newest GLPI computers + devices snapshot."""
    try:
        r = nd.es("logs-glpi.computer-*/_search", {"size": 0, "query": {"range": {"@timestamp": {"gte": "now-3d"}}},
                                                   "aggs": {"s": {"max": {"field": "@timestamp"}}}})
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None, set(), set(), set()
        raise
    snap = r.get("aggregations", {}).get("s", {}).get("value_as_string")   # no GLPI index -> no aggregations
    if not snap:
        return None, set(), set(), set()
    macs, ips, names = set(), set(), set()
    body = {"size": 10000, "_source": ["host"], "query": {"term": {"@timestamp": snap}}}
    for h in nd.es("logs-glpi.computer-*,logs-glpi.device-*/_search?ignore_unavailable=true", body)["hits"]["hits"]:
        host = h["_source"].get("host", {})
        macs |= {m.lower() for m in host.get("mac") or []}
        ips |= set(host.get("ip") or [])
        if host.get("name"):
            names.add(host["name"].split(".")[0].lower())
    return snap, macs, ips, names


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="print the unknown devices, write nothing")
    a = ap.parse_args()
    snap, gmacs, gips, gnames = glpi_snapshot()
    if not snap:
        print("No GLPI inventory in the SIEM (GLPI not installed / export not running) - nothing to compare.")
        return 0

    nets, macs_excl = [], set()
    for x in (nd.hunt_conf("GUEST_NETWORKS") + nd.hunt_conf("EXCLUDED_NETWORKS") + nd.hunt_conf("DNS_SERVERS") + nd.hunt_conf("EXCLUDED_HOSTS")
              + nd.hunt_conf("INVENTORY_EXCLUDED") + [nd.env("ELASTIC_IP")]):
        if not x:
            continue
        if ":" in x and len(x) == 17:
            macs_excl.add(x.lower())
            continue
        try:
            nets.append(ipaddress.ip_network(x, strict=False))
        except ValueError:
            print(f"WARNING: invalid exclusion {x} - ignored")
    def excluded_ip(ip):
        try:
            return any(ipaddress.ip_address(ip) in n for n in nets)
        except ValueError:
            return True

    now = datetime.now(timezone.utc)
    since = (now - timedelta(hours=WINDOW_H)).isoformat()
    db = nd.vendor_db()
    seen = {}                                   # key (mac or ip) -> device info
    ip_mac = {}
    for ts, mac, ip, host, iface in nd.dhcp_leases(since):
        if not nd.is_internal(ip, []) or excluded_ip(ip) or mac in macs_excl:
            continue
        ip_mac[ip] = mac
        d = seen.setdefault(mac, {"mac": mac, "ips": set(), "hostname": "", "iface": iface, "first": ts, "last": ts, "source": "dhcp"})
        d["ips"].add(ip); d["last"] = ts
        d["hostname"] = host or d["hostname"]
    for ip, last in nd.active_ips(since).items():
        if not nd.is_internal(ip, []) or excluded_ip(ip) or ip in ip_mac:
            continue
        seen.setdefault(ip, {"mac": "", "ips": {ip}, "hostname": "", "iface": "", "first": last, "last": last, "source": "netflow"})

    unknown = []
    for key, d in seen.items():
        if d["mac"] and d["mac"] in gmacs:
            continue
        if d["hostname"] and d["hostname"].split(".")[0].lower() in gnames:
            continue
        if d["ips"] & gips and not d["mac"]:     # IP match only for devices without MAC info (NetFlow)
            continue
        unknown.append(d)

    os.makedirs(STATE_DIR, exist_ok=True)
    first = not os.path.exists(STATE)
    st = {"reported": {}} if first else json.load(open(STATE))
    lines, new = [], 0
    for d in sorted(unknown, key=lambda x: sorted(x["ips"])[0]):
        key = d["mac"] or sorted(d["ips"])[0]
        is_new = not first and key not in st["reported"]
        new += is_new
        st["reported"].setdefault(key, now.isoformat())
        vend = nd.vendor(d["mac"], db) if d["mac"] else "unknown (no DHCP lease - manually configured IP?)"
        msg = (f"{'NEW ' if is_new else '    '}{', '.join(sorted(d['ips']))}  MAC {d['mac'] or '-'} ({vend})  "
               f"host '{d['hostname'] or '-'}'  interface {d['iface'] or '?'}  source {d['source']}")
        print(msg)
        doc = {"@timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
               "event": {"kind": "state", "module": "glpi", "dataset": "glpi.unknown_device"},
               "data_stream": {"type": "logs", "dataset": "glpi.unknown_device", "namespace": "default"},
               "host": {"ip": sorted(d["ips"]), "mac": [d["mac"]] if d["mac"] else [], "hostname": d["hostname"] or None},
               "message": f"Device not in the GLPI inventory: {', '.join(sorted(d['ips']))} MAC {d['mac'] or '-'} ({vend}), "
                          f"host '{d['hostname'] or '-'}'",
               "glpi": {"snapshot": snap, "unknown_device": {
                   "new": is_new, "first_reported": st["reported"][key], "last_seen": d["last"], "source": d["source"],
                   "vendor": vend, "interface": d["iface"] or None}}}
        lines += [json.dumps({"create": {"_index": "logs-glpi.unknown_device-default"}}), json.dumps(doc)]
    # devices that are in GLPI now (or gone) are forgotten -> alert again if they reappear unknown
    st["reported"] = {k: v for k, v in st["reported"].items()
                      if any(k == (d["mac"] or sorted(d["ips"])[0]) for d in unknown)}
    if not a.dry_run:
        if lines:
            bulk(lines)
        tmp = STATE + ".tmp"
        json.dump(st, open(tmp, "w"), indent=1, sort_keys=True)
        os.replace(tmp, STATE)
    print(f"Unknown-devices hunt done - GLPI snapshot {snap}: {len(gmacs)} MACs / {len(gips)} IPs known, "
          f"{len(seen)} devices active in {WINDOW_H} h, {len(unknown)} not in GLPI, {new} new"
          + (" (first run: recorded, no alerts)" if first else "") + (" (dry run)" if a.dry_run else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
