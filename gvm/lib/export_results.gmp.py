# ---------------------------------------------------------------
# export_results.gmp.py - read scan results from gvmd as JSON (one object per line).
# Run by lib/export_results.sh with gvm-script in the gvm-tools container - never by hand.
#
#   ... export_results.gmp.py reports [running]   newest finished report of every task:
#        {"type": "report", "id", "task", "status", "end", "created", "schedule"}
#        {"type": "task", "task", "created", "schedule", "status"}   task without a (finished) report
#        (running: also a running / stopped report, for tests)
#   ... export_results.gmp.py results <report_id>...  per report its hosts and results:
#        {"type": "host", "report", "ip", "hostname", "os", "os_cpe", "mac", "ports": [...]}
#        {"type": "result", "report", "ip", "hostname", "port", "oid", "name", "family", "severity",
#         "original_severity", "qod", "cves": [...], "solution_type", "solution", "summary",
#         "false_positive"}
# Results: overrides applied (an override to "False Positive" -> false_positive true, severity -1),
# QoD >= 70 (GVM default), log-level results (severity 0) left out.
# ---------------------------------------------------------------
import json
import re

DONE = ("Done",)
OTHER = ("Running", "Stopped", "Interrupted", "Requested", "Queued", "Stop Requested")


def out(**kw):
    print(json.dumps(kw, ensure_ascii=False))


def reports(running):
    for t in gmp.get_tasks(filter_string="rows=-1").xpath("task"):
        rid, status, end = None, None, None
        last = t.find("last_report/report")              # last finished report
        if last is not None:
            rid, status, end = last.get("id"), "Done", last.findtext("scan_end") or last.findtext("timestamp")
        elif running:
            cur = t.find("current_report/report")
            if cur is not None:
                rid, status, end = cur.get("id"), t.findtext("status"), cur.findtext("timestamp")
        if rid:
            out(type="report", id=rid, task=t.findtext("name"), status=status, end=end,
                created=t.findtext("creation_time"), schedule=t.findtext("schedule/name") or "")
        else:
            out(type="task", task=t.findtext("name"), created=t.findtext("creation_time"),
                schedule=t.findtext("schedule/name") or "", status=t.findtext("status"))


def text(el, path, default=""):
    v = el.findtext(path) if el is not None else None
    return (v or default).strip()


def tag(tags, name):
    m = re.search(rf"(?:^|\|){name}=([^|]*)", tags or "")
    return m.group(1).strip() if m else ""


def results(report_ids):
    for rid in report_ids:
        rep = gmp.get_report(rid, filter_string="apply_overrides=1 min_qod=70 levels=chmlf rows=-1 first=1",
                             details=True, ignore_pagination=True)
        r = rep.find("report/report")
        hosts = {}
        for h in r.xpath("host"):
            ip = text(h, "ip")
            det = {d.findtext("name"): d.findtext("value") for d in h.xpath("detail")}
            hosts[ip] = {"hostname": det.get("hostname") or text(h, "hostname"),
                         "os": det.get("best_os_txt", ""), "os_cpe": det.get("best_os_cpe", ""),
                         "mac": det.get("MAC", "")}
        ports = {}
        for p in r.xpath("ports/port"):
            ports.setdefault(text(p, "host"), set()).add(p.text.strip() if p.text else "")
        for ip, h in hosts.items():
            out(type="host", report=rid, ip=ip, ports=sorted(x for x in ports.get(ip, ()) if x and "general/" not in x), **h)
        for res in r.xpath("results/result"):
            nvt = res.find("nvt")
            sev = float(text(res, "severity", "0") or 0)
            orig = float(text(res, "original_severity", str(sev)) or sev)
            if sev == 0 and orig <= 0:
                continue                                  # log level
            ip = text(res, "host")
            tags = text(nvt, "tags")
            out(type="result", report=rid, ip=ip, hostname=text(res, "host/hostname") or hosts.get(ip, {}).get("hostname", ""),
                port=text(res, "port"), oid=nvt.get("oid") if nvt is not None else "", name=text(nvt, "name"),
                family=text(nvt, "family"), severity=sev, original_severity=orig,
                qod=int(text(res, "qod/value", "0") or 0),
                cves=sorted({x.get("id") for x in nvt.xpath("refs/ref[@type='cve']")}) if nvt is not None else [],
                solution_type=nvt.find("solution").get("type", "") if nvt is not None and nvt.find("solution") is not None else "",
                solution=text(nvt, "solution")[:1000], summary=tag(tags, "summary")[:1000],
                false_positive=sev < 0)


cmd = args.script[1:]                                     # noqa: F821 - "args" and "gmp" come from gvm-script
if cmd and cmd[0] == "reports":
    reports("running" in cmd)
elif cmd and cmd[0] == "results":
    results(cmd[1:])
else:
    raise SystemExit("usage: export_results.gmp.py reports [running] | results <report_id>...")
