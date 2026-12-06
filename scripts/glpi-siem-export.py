#!/usr/bin/env python3
"""glpi-siem-export.py - daily export of the GLPI inventory to the SIEM (Elasticsearch).

Reads the inventory from the GLPI database (container glpi-db) and writes a snapshot to:
  logs-glpi.computer-default   one document per computer (OS, IPs, MACs, model, agent, last inventory,
                               disk encryption, warranty end)
  logs-glpi.device-default     network devices, printers, phones, peripherals (IPs, MACs, warranty end)
  logs-glpi.software-default   one document per installed software per computer
All documents of one run share the field glpi.snapshot (run time, UTC) - the newest snapshot
is the current inventory. The hunts read it (they run after this script, alphabetical order):
hunt-support-end.py, hunt-unknown-devices.py, hunt-vulnerable-software.py.
Also stores new escrowed BitLocker keys in GLPI first (glpi/lib/bitlocker_keys.py import).

Skipped without error if GLPI is not installed / not running at this site.
Usage: scripts/glpi-siem-export.py [--dry-run]   (runs daily at 03:00 with all scripts in scripts/)
"""
import argparse, base64, json, os, ssl, subprocess, sys, urllib.request
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
ELK = os.path.join(REPO, "elk")
GLPI = os.path.join(REPO, "glpi")
BULK = 2000


def env(path, key, default=""):
    if not os.path.exists(path):
        return default
    for line in open(path):
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip()
    return default


def es(path, ndjson_lines=None):
    """POST to Elasticsearch; with ndjson_lines as a bulk request."""
    ctx = ssl.create_default_context(cafile=os.path.join(ELK, "data", "certs", "ca", "ca.crt"))
    auth = base64.b64encode(f"elastic:{env(os.path.join(ELK, '.env'), 'ELASTIC_PASSWORD')}".encode()).decode()
    data = ("\n".join(ndjson_lines) + "\n").encode() if ndjson_lines else None
    req = urllib.request.Request(f"https://localhost:{env(os.path.join(ELK, '.env'), 'ES_PORT', '9200')}/{path}",
                                 data=data, method="POST", headers={"Content-Type": "application/x-ndjson",
                                                                    "Authorization": "Basic " + auth})
    r = json.load(urllib.request.urlopen(req, context=ctx, timeout=300))
    if r.get("errors"):
        err = next(i for i in r["items"] if "error" in list(i.values())[0])
        sys.exit(f"ERROR: bulk indexing failed: {json.dumps(err)[:500]}")
    return r


def sql(query):
    """-> list of dicts; each row is returned by MariaDB as one JSON object."""
    pw = env(os.path.join(GLPI, ".env"), "DB_PASSWORD")
    out = subprocess.run(["docker", "exec", "-i", "-e", f"MYSQL_PWD={pw}", "glpi-db", "mariadb", "-uglpi", "glpi",
                          "-N", "-B", "--raw"], input="SET time_zone='+00:00';\n" + query, capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(f"ERROR: GLPI database query failed: {out.stderr.strip()[:300]}")
    return [json.loads(l) for l in out.stdout.splitlines() if l.strip()]


def ts(v):  # MariaDB 'YYYY-MM-DD hh:mm:ss' (UTC session) -> ISO 8601
    return v.replace(" ", "T") + "Z" if v else None


COMPUTERS = """
SELECT JSON_OBJECT(
  'id', c.id, 'name', c.name, 'serial', c.serial, 'uuid', c.uuid, 'contact', c.contact,
  'last_inventory', c.last_inventory_update, 'last_boot', c.last_boot,
  'manufacturer', m.name, 'model', cm.name, 'type', ct.name,
  'os', os.name, 'os_version', osv.name, 'kernel', osk.name, 'os_arch', osa.name,
  'agent_version', a.version, 'agent_last_contact', a.last_contact,
  'ips', (SELECT JSON_ARRAYAGG(ip.name) FROM glpi_ipaddresses ip
          WHERE ip.mainitemtype = 'Computer' AND ip.mainitems_id = c.id AND ip.is_deleted = 0
            AND ip.name NOT LIKE 'fe80:%' AND ip.name NOT LIKE '127.%' AND ip.name <> '::1'),
  'macs', (SELECT JSON_ARRAYAGG(DISTINCT LOWER(np.mac)) FROM glpi_networkports np
           WHERE np.itemtype = 'Computer' AND np.items_id = c.id AND np.is_deleted = 0
             AND np.mac <> '' AND np.mac <> '00:00:00:00:00:00'),
  'disks', (SELECT JSON_ARRAYAGG(JSON_OBJECT('mount', d.mountpoint, 'status', d.encryption_status,
                                             'tool', d.encryption_tool))
            FROM glpi_items_disks d WHERE d.itemtype = 'Computer' AND d.items_id = c.id AND d.is_deleted = 0),
  'warranty_end', (SELECT IF(i.warranty_duration < 0, '9999-12-31', DATE_ADD(i.warranty_date, INTERVAL i.warranty_duration MONTH))
                   FROM glpi_infocoms i WHERE i.itemtype = 'Computer' AND i.items_id = c.id
                     AND i.warranty_date IS NOT NULL AND i.warranty_duration <> 0 LIMIT 1))
FROM glpi_computers c
LEFT JOIN glpi_manufacturers m ON m.id = c.manufacturers_id
LEFT JOIN glpi_computermodels cm ON cm.id = c.computermodels_id
LEFT JOIN glpi_computertypes ct ON ct.id = c.computertypes_id
LEFT JOIN glpi_items_operatingsystems io ON io.itemtype = 'Computer' AND io.items_id = c.id AND io.is_deleted = 0
LEFT JOIN glpi_operatingsystems os ON os.id = io.operatingsystems_id
LEFT JOIN glpi_operatingsystemversions osv ON osv.id = io.operatingsystemversions_id
LEFT JOIN glpi_operatingsystemkernelversions osk ON osk.id = io.operatingsystemkernelversions_id
LEFT JOIN glpi_operatingsystemarchitectures osa ON osa.id = io.operatingsystemarchitectures_id
LEFT JOIN glpi_agents a ON a.itemtype = 'Computer' AND a.items_id = c.id
WHERE c.is_deleted = 0 AND c.is_template = 0;
"""

DEVICE_TYPES = {"NetworkEquipment": ("glpi_networkequipments", "network device"), "Printer": ("glpi_printers", "printer"),
                "Phone": ("glpi_phones", "phone"), "Peripheral": ("glpi_peripherals", "peripheral")}
DEVICES = "\nUNION ALL\n".join(f"""
SELECT JSON_OBJECT('itemtype', '{t}', 'kind', '{kind}', 'id', x.id, 'name', x.name, 'serial', x.serial,
  'manufacturer', m.name,
  'ips', (SELECT JSON_ARRAYAGG(ip.name) FROM glpi_ipaddresses ip WHERE ip.mainitemtype = '{t}'
          AND ip.mainitems_id = x.id AND ip.is_deleted = 0 AND ip.name NOT LIKE 'fe80:%' AND ip.name <> '::1'),
  'macs', (SELECT JSON_ARRAYAGG(DISTINCT LOWER(np.mac)) FROM glpi_networkports np WHERE np.itemtype = '{t}'
           AND np.items_id = x.id AND np.is_deleted = 0 AND np.mac <> '' AND np.mac <> '00:00:00:00:00:00'),
  'warranty_end', (SELECT IF(i.warranty_duration < 0, '9999-12-31', DATE_ADD(i.warranty_date, INTERVAL i.warranty_duration MONTH))
                   FROM glpi_infocoms i WHERE i.itemtype = '{t}' AND i.items_id = x.id
                     AND i.warranty_date IS NOT NULL AND i.warranty_duration <> 0 LIMIT 1))
FROM {table} x LEFT JOIN glpi_manufacturers m ON m.id = x.manufacturers_id
WHERE x.is_deleted = 0 AND x.is_template = 0""" for t, (table, kind) in DEVICE_TYPES.items()) + ";"

# GLPI encryption_status: 0 not encrypted, 1 encrypted, 2 partially encrypted
ENC = {0: "not encrypted", 1: "encrypted", 2: "partially encrypted"}

SOFTWARE = """
SELECT JSON_OBJECT('computer_id', i.items_id, 'name', s.name, 'version', v.name, 'arch', v.arch,
                   'manufacturer', m.name, 'installed', i.date_install)
FROM glpi_items_softwareversions i
JOIN glpi_softwareversions v ON v.id = i.softwareversions_id
JOIN glpi_softwares s ON s.id = v.softwares_id
LEFT JOIN glpi_manufacturers m ON m.id = s.manufacturers_id
WHERE i.itemtype = 'Computer' AND i.is_deleted = 0 AND i.is_deleted_item = 0 AND i.is_template_item = 0
  AND s.is_deleted = 0;
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="print a summary and two sample documents, write nothing")
    a = ap.parse_args()
    running = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", "glpi-db"],
                             capture_output=True, text=True).stdout.strip()
    if not os.path.exists(os.path.join(GLPI, ".env")) or running != "true":
        print("GLPI is not installed / not running at this site - nothing to export.")
        return 0

    if not a.dry_run:      # escrowed BitLocker keys -> GLPI notes (README 5.4 of glpi)
        subprocess.run([os.path.join(GLPI, "lib", "bitlocker_keys.py"), "import"])
    snap = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    url = env(os.path.join(GLPI, ".env"), "SERVER_ADDRESS")
    base = {"@timestamp": snap, "event": {"kind": "state", "module": "glpi"}, "glpi": {"snapshot": snap}}

    hosts, docs = {}, []
    for c in sql(COMPUTERS):
        host = {"name": c["name"], "id": str(c["id"]), "hostname": c["name"], "ip": c.get("ips") or [],
                "os": {k: v for k, v in (("name", c["os"]), ("version", c["os_version"]),
                                          ("kernel", c["kernel"])) if v},
                "architecture": c.get("os_arch"), "mac": c.get("macs") or []}
        hosts[c["id"]] = host
        disks = [{"mount": d.get("mount"), "encryption": ENC.get(d.get("status"), "unknown"), "tool": d.get("tool")}
                 for d in (c.get("disks") or [])]
        sysdisk = next((d for d in disks if (d["mount"] or "").rstrip("\\/").upper() in ("C:", "")), None)
        docs.append(("glpi.computer", {**base, "host": host,
            "device": {"manufacturer": c.get("manufacturer"), "model": {"name": c.get("model")}},
            "user": {"name": c.get("contact")} if c.get("contact") else {},
            "glpi": {**base["glpi"], "computer": {
                "serial": c.get("serial"), "uuid": c.get("uuid"), "type": c.get("type"),
                "last_inventory": ts(c.get("last_inventory")), "last_boot": ts(c.get("last_boot")),
                "disks": disks, "system_disk_encryption": sysdisk["encryption"] if sysdisk else "unknown",
                "warranty_end": c.get("warranty_end"),
                "url": f"https://{url}:8443/front/computer.form.php?id={c['id']}"},
                "agent": {"version": c.get("agent_version"), "last_contact": ts(c.get("agent_last_contact"))}}}))
    for d in sql(DEVICES):
        docs.append(("glpi.device", {**base,
            "host": {"name": d["name"], "id": f"{d['itemtype']}-{d['id']}", "ip": d.get("ips") or [], "mac": d.get("macs") or []},
            "device": {"manufacturer": d.get("manufacturer")},
            "glpi": {**base["glpi"], "device": {"type": d["kind"], "itemtype": d["itemtype"], "serial": d.get("serial"),
                     "warranty_end": d.get("warranty_end"),
                     "url": f"https://{url}:8443/front/{d['itemtype'].lower()}.form.php?id={d['id']}"}}}))
    for s in sql(SOFTWARE):
        h = hosts.get(s["computer_id"])
        if not h:
            continue
        docs.append(("glpi.software", {**base, "host": {"name": h["name"], "id": h["id"], "os": h["os"]},
            "package": {"name": s["name"], "version": s.get("version") or "", "architecture": s.get("arch"),
                        "installed": ts(s.get("installed"))},
            "glpi": {**base["glpi"], "software": {"manufacturer": s.get("manufacturer")}}}))

    n_sw = sum(1 for d, _ in docs if d == "glpi.software")
    n_dev = sum(1 for d, _ in docs if d == "glpi.device")
    if a.dry_run:
        print(f"Dry run - snapshot {snap}: {len(hosts)} computers, {n_dev} other devices, {n_sw} installed software")
        for d, doc in docs[:1] + docs[-1:]:
            print(d, json.dumps(doc, indent=1)[:1500])
        return 0
    lines = []
    for ds, doc in docs:
        doc["data_stream"] = {"type": "logs", "dataset": ds, "namespace": "default"}
        doc["event"] = {**doc["event"], "dataset": ds}
        lines += [json.dumps({"create": {"_index": f"logs-{ds}-default"}}), json.dumps(doc)]
        if len(lines) >= 2 * BULK:
            es("_bulk", lines)
            lines = []
    if lines:
        es("_bulk", lines)
    es("logs-glpi.*/_refresh")          # the hunt reads the snapshot right after this script
    print(f"GLPI export done - snapshot {snap}: {len(hosts)} computers, {n_dev} other devices, {n_sw} installed software")
    return 0


if __name__ == "__main__":
    sys.exit(main())
