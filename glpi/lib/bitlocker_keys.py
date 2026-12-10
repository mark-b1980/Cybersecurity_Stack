#!/usr/bin/env python3
"""bitlocker_keys.py - BitLocker (Windows without AD) and FileVault (macOS) recovery keys (README 5.4).

soc-baseline-windows.ps1 / soc-baseline-macos.sh encrypt the recovery password / key with the stack's public key
(data/keys/escrow.pub.pem, RSA-OAEP) and posts it to https://<server>:8443/soc-escrow.
nginx logs the request to data/escrow/escrow.log. This script

  import            stores new keys as a note on the computer in GLPI (still encrypted; matched
                    by serial number, then name). Keys of computers that are not in GLPI yet stay
                    pending and are retried. Runs daily from scripts/glpi-siem-export.py.
  list              computers with escrowed keys (nothing is decrypted)
  show <computer>   decrypt and print the recovery key(s) of one computer (needs data/keys/escrow.key)

Usage: ./bitlocker_keys.py import | list | show <computer name>
"""
import json, os, re, subprocess, sys, tempfile, base64

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # glpi/ (this script is in glpi/lib/)
LOG = os.path.join(HERE, "data", "escrow", "escrow.log")
KEY = os.path.join(HERE, "data", "keys", "escrow.key")
MARK = "SOC-ESCROW:"
# fields come from the network -> strict formats (also keeps them safe inside SQL / HTML)
VALID = {"host": r"[A-Za-z0-9._-]{1,64}", "serial": r"[A-Za-z0-9 ._/-]{0,64}", "volume": r"[A-Z]:|/",
         "protector": r"\{[0-9A-Fa-f-]{36}\}", "time": r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ",
         "key": r"[A-Za-z0-9+/=]{100,2000}", "type": r"bitlocker|filevault"}
VALID_VOLUME = {"bitlocker": r"[A-Z]:", "filevault": r"/"}
NAMES = {"bitlocker": ("BitLocker", "soc-baseline-windows.ps1"), "filevault": ("FileVault", "soc-baseline-macos.sh")}


def env(key):
    for line in open(os.path.join(HERE, ".env")):
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip()
    return ""


def sql(query):
    out = subprocess.run(["docker", "exec", "-i", "-e", f"MYSQL_PWD={env('DB_PASSWORD')}", "glpi-db", "mariadb",
                          "-uglpi", "glpi", "-N", "-B", "--raw"], input=query, capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(f"ERROR: GLPI database query failed: {out.stderr.strip()[:300]}")
    return [l.split("\t") for l in out.stdout.splitlines() if l.strip()]


def q(v):
    return "'" + v.replace("\\", "\\\\").replace("'", "''") + "'"


def received():
    """-> list of valid escrow records (dicts) from the nginx log, oldest first."""
    recs = []
    if not os.path.exists(LOG):
        return recs
    for line in open(LOG, encoding="utf-8", errors="replace"):
        try:
            entry = json.loads(line)
            if entry.get("status") not in ("200", "204"):
                continue
            body = json.loads(entry["body"])
        except (ValueError, KeyError, TypeError):
            continue
        if all(re.fullmatch(p, str(body.get(k, ""))) for k, p in VALID.items()) \
                and re.fullmatch(VALID_VOLUME[body["type"]], body["volume"]):
            body["ip"] = entry.get("ip", "")
            recs.append(body)
        else:
            print(f"WARNING: invalid escrow record from {entry.get('ip')} at {entry.get('time')} - ignored")
    return recs


def stored():
    """-> {protector id: computer id} of keys already stored as GLPI notes."""
    rows = sql(f"SELECT items_id, content FROM glpi_notepads WHERE itemtype='Computer' AND content LIKE '%{MARK}%';")
    out = {}
    for cid, content in rows:
        m = re.search(r"protector (\{[0-9A-Fa-f-]{36}\})", content)
        if m:
            out[m.group(1).upper()] = cid
    return out


def find_computer(r):
    if r["serial"].strip():
        rows = sql(f"SELECT id FROM glpi_computers WHERE is_deleted=0 AND is_template=0 AND serial={q(r['serial'].strip())};")
        if len(rows) == 1:
            return rows[0][0]
    rows = sql(f"SELECT id FROM glpi_computers WHERE is_deleted=0 AND is_template=0 AND LOWER(name)=LOWER({q(r['host'])});")
    return rows[0][0] if len(rows) == 1 else None


def do_import(quiet=False):
    have, new, pending = stored(), 0, []
    for r in received():
        pid = r["protector"].upper()
        if pid in have:
            continue
        cid = find_computer(r)
        if not cid:
            pending.append(r["host"])
            continue
        kind, script = NAMES[r["type"]]
        content = (f"<p><strong>{kind} recovery key (encrypted)</strong> - volume {r['volume']}, protector {pid}</p>"
                   f"<p>Received {r['time']} from {r['ip']} ({script}). Decrypt on the stack host: "
                   f"<code>glpi/lib/bitlocker_keys.py show {r['host']}</code></p><p>{MARK}{r['key']}</p>")
        sql("INSERT INTO glpi_notepads (itemtype, items_id, date_creation, date_mod, users_id, users_id_lastupdater, "
            f"content, visible_from_ticket) VALUES ('Computer', {int(cid)}, NOW(), NOW(), 0, 0, {q(content)}, 0);")
        have[pid] = cid
        new += 1
    pend = sorted(set(pending))
    if new or not quiet:
        print(f"Recovery key escrow (BitLocker / FileVault): {new} new key(s) stored in GLPI, {len(have)} in total"
              + (f"; waiting for the GLPI inventory of: {', '.join(pend)}" if pend else ""))
    return 0


def do_list():
    rows = sql(f"SELECT c.name, c.serial, n.date_creation, n.content FROM glpi_notepads n "
               f"JOIN glpi_computers c ON c.id = n.items_id WHERE n.itemtype='Computer' AND n.content LIKE '%{MARK}%' "
               f"ORDER BY c.name, n.date_creation;")
    for name, serial, date, content in rows:
        m = re.search(r"volume ([A-Z]:|/), protector (\{[0-9A-Fa-f-]{36}\})", content)
        print(f"{name:20} {serial:20} {date}  {m.group(1) if m else '?'} {m.group(2) if m else '?'}")
    if not rows:
        print("No escrowed recovery keys in GLPI.")


def decrypt(b64):
    with tempfile.NamedTemporaryFile() as f:
        f.write(base64.b64decode(b64))
        f.flush()
        out = subprocess.run(["openssl", "pkeyutl", "-decrypt", "-inkey", KEY, "-in", f.name,
                              "-pkeyopt", "rsa_padding_mode:oaep"], capture_output=True)
    if out.returncode != 0:
        return f"(cannot decrypt: {out.stderr.decode().strip()[:120]})"
    return out.stdout.decode()


def do_show(name):
    do_import(quiet=True)
    if not os.path.exists(KEY):
        sys.exit(f"ERROR: {KEY} missing - restore data/keys from the backup")
    rows = sql(f"SELECT c.name, n.date_creation, n.content FROM glpi_notepads n JOIN glpi_computers c ON c.id = n.items_id "
               f"WHERE n.itemtype='Computer' AND LOWER(c.name)=LOWER({q(name)}) AND n.content LIKE '%{MARK}%' "
               f"ORDER BY n.date_creation;")
    found = [(n, d, c) for n, d, c in rows]
    if not found:      # computer not (yet) in GLPI: look in the escrow log
        found = [(r["host"], r["time"], f"volume {r['volume']}, protector {r['protector']} {MARK}{r['key']}")
                 for r in received() if r["host"].lower() == name.lower()]
    if not found:
        sys.exit(f"No escrowed recovery key for '{name}'.")
    for n, d, content in found:
        m = re.search(r"volume ([A-Z]:|/), protector (\{[0-9A-Fa-f-]{36}\})", content)
        k = re.search(re.escape(MARK) + r"([A-Za-z0-9+/=]+)", content)
        print(f"{n}  {m.group(1)}  protector {m.group(2)}  stored {d}")
        print(f"  recovery key: {decrypt(k.group(1))}")


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ("import", "list", "show") or (sys.argv[1] == "show" and len(sys.argv) != 3):
        sys.exit(__doc__)
    running = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", "glpi-db"], capture_output=True, text=True).stdout.strip()
    if not os.path.exists(os.path.join(HERE, ".env")) or running != "true":
        print("GLPI is not installed / not running - nothing to do.")
        return 0
    if sys.argv[1] == "import":
        return do_import()
    if sys.argv[1] == "list":
        return do_list()
    return do_show(sys.argv[2])


if __name__ == "__main__":
    sys.exit(main())
