#!/usr/bin/env python3
"""hunt-expiry.py - daily hunt: certificates, domains and secrets that expire soon or have expired.

Sources:
  - certificate files of the stack (automatic): every PEM certificate in <component>/data/certs and
    <component>/data/config of the repository (ELK CA / Elasticsearch / Kibana / Fleet Server, GLPI CA +
    server, Velociraptor CA + frontend in server.config.yaml, ...) and the site CAs in enrollment/site/ca.
    An expired stack certificate stops the agents / enrollment silently.
  - TLS endpoints (EXPIRY_TLS_HOSTS, host:port): the certificate the server presents - pfSense GUI, NAS,
    controllers, public web sites. Not verified (internal CAs are fine), only the expiry date is read.
  - domains (EXPIRY_DOMAINS): expiry date from the registry's RDAP service (IANA bootstrap file, cached a
    week). Only the domain name is sent to the registry. Some registries (e.g. .de, .at) publish no
    expiry date - those domains are listed as "no date" and never alert.
  - manual dates (EXPIRY_DATES, name=YYYY-MM-DD): app secrets, licences, contracts (e.g. the Microsoft
    365 app secret of o365_security 7).
All settings in elk/detection_rules/custom_vars.conf. Nothing about the site except the domain names
(RDAP) leaves the host.

Writes one document per item and run to logs-soc.expiry-default (data view "Expiry dates").
soc.expiry.stage: expired | 7 | 14 | 30 (days, EXPIRY_STAGES) | ok | no date | error.
soc.expiry.new = true when an item first reaches a worse stage -> rules "SOC - Certificate, domain or
secret expired" (high) and "... expires soon" (medium). Renewed certificates / domains are new items
(fingerprint / date in the id), so a renewal ends the alerts. Exclusions: EXPIRY_EXCLUDED (words in
the item name or source, case-insensitive).
Usage: scripts/hunt-expiry.py [--dry-run]     (runs daily at 03:00 with all scripts in scripts/)
"""
import argparse, base64, glob, json, os, re, socket, ssl, subprocess, sys, time, urllib.error, urllib.request
from datetime import date, datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
ELK = os.path.join(REPO, "elk")
DIR = os.path.join(ELK, "data", "hunts", "expiry")
STATE = os.path.join(DIR, "state.json")
BOOTSTRAP = os.path.join(DIR, "rdap-dns.json")
BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
UA = {"User-Agent": "soc-stack-expiry-hunt", "Accept": "application/rdap+json, application/json"}
PEM = re.compile(rb"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s\\n]+?-----END CERTIFICATE-----")
RANK = {"ok": 0, "no date": 0, "error": 0, "30": 1, "14": 2, "7": 3, "expired": 4}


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
            return line.split("=", 1)[1].strip().strip('"')
    return default


def es(path, body=None, ndjson=None):
    ctx = ssl.create_default_context(cafile=os.path.join(ELK, "data", "certs", "ca", "ca.crt"))
    data = ndjson.encode() if ndjson is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(f"https://localhost:{env('ES_PORT', '9200')}/{path}", data=data, method="POST",
                                 headers={"Content-Type": "application/x-ndjson" if ndjson else "application/json",
                                          "Authorization": "Basic " + base64.b64encode(
                                              f"elastic:{env('ELASTIC_PASSWORD')}".encode()).decode()})
    return json.load(urllib.request.urlopen(req, context=ctx, timeout=300))


def cert_info(data, der=False):
    """PEM / DER certificate -> {not_after, subject, issuer, fingerprint} via openssl, or None."""
    cmd = ["openssl", "x509", "-noout", "-enddate", "-subject", "-issuer", "-fingerprint", "-sha256",
           "-nameopt", "RFC2253"] + (["-inform", "DER"] if der else [])
    r = subprocess.run(cmd, input=data, capture_output=True, timeout=30)
    if r.returncode:
        return None
    out = {}
    for line in r.stdout.decode(errors="replace").splitlines():
        k, _, v = line.partition("=")
        k = k.strip().lower()
        if k == "notafter":
            out["not_after"] = datetime.strptime(v.strip().replace("  ", " "), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        elif k in ("subject", "issuer"):
            out[k] = v.strip()
        elif "fingerprint" in k:
            out["fingerprint"] = v.strip().replace(":", "").lower()
    return out if "not_after" in out else None


def cn(dn):
    m = re.search(r"(?:^|,)CN=([^,]+)", dn or "")
    return m.group(1) if m else (dn or "?")


def local_certs():
    """-> [(path, info)] for every certificate in the stack's certificate / config folders."""
    files = []
    for comp in sorted(os.listdir(REPO)):
        for sub in ("certs", "config"):
            base = os.path.join(REPO, comp, "data", sub)
            if os.path.isdir(base):
                files += glob.glob(os.path.join(base, "**", "*"), recursive=True)
    files += glob.glob(os.path.join(REPO, "enrollment", "site", "ca", "*"))
    seen, out = set(), []
    for f in sorted(files):
        if not os.path.isfile(f) or os.path.getsize(f) > 1_000_000 or not re.search(r"\.(crt|pem|cer|ya?ml)$", f):
            continue
        try:
            raw = open(f, "rb").read()
        except OSError as e:
            print(f"WARNING: cannot read {f}: {e}")
            continue
        for block in PEM.findall(raw.replace(b"\\n", b"\n")):
            info = cert_info(b"\n".join(l.strip() for l in block.splitlines()) + b"\n")   # YAML: indented
            if info and info["fingerprint"] not in seen:     # the same CA is in several files - list it once
                seen.add(info["fingerprint"])
                out.append((os.path.relpath(f, REPO), info))
    return out


def tls_cert(target):
    host, _, port = target.rpartition(":")
    if not host:
        host, port = target, "443"
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE                          # internal CAs / self-signed: only the date matters
    with socket.create_connection((host.strip("[]"), int(port)), timeout=10) as s:
        with ctx.wrap_socket(s, server_hostname=host.strip("[]")) as t:
            der = t.getpeercert(binary_form=True)
    return cert_info(der, der=True)


def rdap_base(domain):
    os.makedirs(DIR, exist_ok=True)
    if not os.path.exists(BOOTSTRAP) or time.time() - os.path.getmtime(BOOTSTRAP) > 7 * 86400:
        try:
            data = urllib.request.urlopen(urllib.request.Request(BOOTSTRAP_URL, headers=UA), timeout=60).read()
            json.loads(data)["services"]
            open(BOOTSTRAP + ".tmp", "wb").write(data)
            os.replace(BOOTSTRAP + ".tmp", BOOTSTRAP)
        except Exception as e:  # noqa: BLE001 - download problem: use the cache
            print(f"WARNING: IANA RDAP bootstrap download failed ({e}) - using the cache")
    if not os.path.exists(BOOTSTRAP):
        return None
    labels = domain.lower().split(".")
    best = None
    for tlds, urls in json.load(open(BOOTSTRAP))["services"]:
        for t in tlds:
            if labels[-len(t.split(".")):] == t.split(".") and (not best or len(t) > len(best[0])):
                best = (t, next((u for u in urls if u.startswith("https")), urls[0]))
    return best[1] if best else None


def domain_expiry(domain):
    """-> (datetime or None, note)."""
    base = rdap_base(domain)
    if not base:
        return None, "no RDAP service for this top-level domain"
    url = base.rstrip("/") + "/domain/" + domain
    try:
        d = json.load(urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=30))
    except urllib.error.HTTPError as e:
        return None, f"RDAP {e.code}" + (" - domain not registered?" if e.code == 404 else "")
    for ev in d.get("events", []):
        if ev.get("eventAction") == "expiration" and ev.get("eventDate"):
            return datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00")), "RDAP " + base
    return None, "the registry publishes no expiry date"


def stage(days, stages):
    if days is None:
        return "no date"
    if days < 0:
        return "expired"
    for s in sorted(stages):
        if days <= s:
            return str(s)
    return "ok"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="print findings, write nothing")
    a = ap.parse_args()
    stages = sorted({int(x) for x in (hunt_conf("EXPIRY_STAGES", "30 14 7") or "30 14 7").split() if x.isdigit()} or {30, 14, 7})
    RANK.update({str(s): i + 1 for i, s in enumerate(sorted(stages, reverse=True))})
    RANK["expired"] = len(stages) + 1
    excluded = [w.lower() for w in hunt_conf("EXPIRY_EXCLUDED").split()]
    now = datetime.now(timezone.utc)
    items = []        # {id, kind, item, source, not_after, note, subject, issuer, fingerprint}

    for path, i in local_certs():
        items.append({"id": f"file|{i['fingerprint']}", "kind": "certificate (stack)", "item": cn(i["subject"]),
                      "source": path, "not_after": i["not_after"], "subject": i["subject"], "issuer": i["issuer"],
                      "fingerprint": i["fingerprint"]})
    for t in hunt_conf("EXPIRY_TLS_HOSTS").split():
        t = t if ":" in t.strip("[]").split("]")[-1] else t + ":443"
        try:
            i = tls_cert(t)
            if not i:
                raise ValueError("no certificate")
            items.append({"id": f"tls|{t}|{i['fingerprint']}", "kind": "certificate (TLS)", "item": t, "source": t,
                          "not_after": i["not_after"], "subject": i["subject"], "issuer": i["issuer"],
                          "fingerprint": i["fingerprint"]})
        except Exception as e:  # noqa: BLE001 - unreachable host: listed as error, no alert
            items.append({"id": f"tls|{t}|error", "kind": "certificate (TLS)", "item": t, "source": t,
                          "not_after": None, "note": f"not reachable: {e}"[:200], "error": True})
    for d in hunt_conf("EXPIRY_DOMAINS").split():
        d = d.lower().strip(".")
        try:
            exp, note = domain_expiry(d)
        except Exception as e:  # noqa: BLE001
            exp, note = None, f"RDAP query failed: {e}"[:200]
        items.append({"id": f"domain|{d}|{exp.date() if exp else 'none'}", "kind": "domain", "item": d,
                      "source": "RDAP", "not_after": exp, "note": note, "error": note.startswith("RDAP query failed")})
    for x in hunt_conf("EXPIRY_DATES").split():
        name, _, day = x.partition("=")
        try:
            exp = datetime.fromisoformat(day).replace(tzinfo=timezone.utc)
        except ValueError:
            print(f"WARNING: EXPIRY_DATES entry '{x}' is not name=YYYY-MM-DD - skipped")
            continue
        items.append({"id": f"manual|{name}|{day}", "kind": "manual date", "item": name, "source": "EXPIRY_DATES",
                      "not_after": exp})

    os.makedirs(DIR, exist_ok=True)
    st = json.load(open(STATE)) if os.path.exists(STATE) else {"stage": {}}
    ts = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    lines, keep, alerts = [], {}, 0
    for it in sorted(items, key=lambda x: (x["not_after"] or datetime.max.replace(tzinfo=timezone.utc), x["item"])):
        if any(w in (it["item"] + " " + it["source"]).lower() for w in excluded):
            continue
        days = (it["not_after"].date() - now.date()).days if it["not_after"] else None
        stg = "error" if it.get("error") else stage(days, stages)
        prev = st["stage"].get(it["id"], "ok")
        is_new = RANK.get(stg, 0) > RANK.get(prev, 0)
        alerts += is_new
        keep[it["id"]] = stg if RANK.get(stg, 0) >= RANK.get(prev, 0) else prev
        when = (f"EXPIRED on {it['not_after']:%Y-%m-%d}" if stg == "expired" else
                f"expires on {it['not_after']:%Y-%m-%d} (in {days} days)" if it["not_after"] else it.get("note", "no date"))
        msg = f"{it['kind']}: {it['item']} ({it['source']}) - {when}"
        print(f"{'NEW ' if is_new else '    '}{stg:>8}  {msg}")
        lines += [json.dumps({"create": {"_index": "logs-soc.expiry-default"}}), json.dumps({
            "@timestamp": ts, "message": msg,
            "event": {"kind": "state", "module": "soc", "dataset": "soc.expiry"},
            "data_stream": {"type": "logs", "dataset": "soc.expiry", "namespace": "default"},
            "soc": {"expiry": {
                "new": is_new, "stage": stg, "kind": it["kind"], "item": it["item"], "source": it["source"],
                "not_after": it["not_after"].strftime("%Y-%m-%dT%H:%M:%SZ") if it["not_after"] else None,
                "days_left": days, "note": it.get("note"), "subject": it.get("subject"), "issuer": it.get("issuer"),
                "fingerprint": it.get("fingerprint")}}})]
    if not a.dry_run and lines:
        r = es("_bulk", ndjson="\n".join(lines) + "\n")
        if r.get("errors"):
            sys.exit("ERROR: bulk indexing failed: " + json.dumps(next(x for x in r["items"] if "error" in x["create"]))[:400])
        json.dump({"stage": keep}, open(STATE + ".tmp", "w"), indent=1, sort_keys=True)
        os.replace(STATE + ".tmp", STATE)
    print(f"Expiry hunt done: {len(lines) // 2} item(s), {alerts} new alert(s){' (dry run)' if a.dry_run else ''}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
