# ---------------------------------------------------------------
# configure_scans.gmp.py - scans as code for GVM (README "Scans"). Run by lib/configure_scans.sh
# with gvm-script in the gvm-tools container (connected to the gvmd socket), never by hand.
#
#   gvm-script ... socket configure_scans.gmp.py <timezone> <weekday> <hour> <spacing_h> <port_list> \
#                  <max_hosts> <max_checks> <range>...
#
# Per range (CIDR or first-last, as GVM takes them): target "SOC - <range>", schedule "SOC - weekly <range>" and task
# "SOC - weekly scan <range>" (scan config "Full and fast", OpenVAS scanner). The tasks start
# weekly on <weekday> at <hour>, each one <spacing_h> hours after the previous one.
# Idempotent: existing objects (by name) are kept and reused, nothing is deleted - SOC tasks for
# ranges that are no longer configured are only reported. Exception, the load limits: max_hosts
# (hosts scanned at the same time) and max_checks (tests per host at the same time) are set on
# every SOC task that is not running.
# Exit codes: 0 ok, 3 the feed is not loaded yet ("Full and fast" missing) - try again later.
# ---------------------------------------------------------------
import sys
from datetime import datetime, timedelta, timezone

FULL_AND_FAST = "daba56c8-73ec-11df-a475-002264764cea"
OPENVAS_SCANNER = "08b69003-5fc2-4037-a479-93b440211c73"
PORT_LISTS = {   # feed port lists
    "iana-tcp": "33d0cd82-57c6-11e1-8ed1-406186ea4fc5",       # All IANA assigned TCP (GVM default)
    "tcp-udp100": "730ef368-57e2-11e1-a90f-406186ea4fc5",     # All TCP and Nmap top 100 UDP
}
DAYS = ["MO", "TU", "WE", "TH", "FR", "SA", "SU"]
PREFIX = "SOC - "


def find(kind, name):
    """id of the object of <kind> (target, schedule, task) with exactly this name, or None"""
    resp = getattr(gmp, f"get_{kind}s")(filter_string=f'name="{name}" rows=-1')
    for el in resp.xpath(kind):
        if el.findtext("name") == name:
            return el.get("id")
    return None


def ical(weekday, hour, minute, tz):
    """weekly iCalendar event starting at the next <weekday> <hour>:<minute> (local time of tz)"""
    now = datetime.now()
    day = now + timedelta(days=(DAYS.index(weekday) - now.weekday()) % 7)
    start = day.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if start <= now:
        start += timedelta(days=7)
    return ("BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//SOC Stack//GVM scans//EN\nBEGIN:VEVENT\n"
            f"DTSTART;TZID={tz}:{start:%Y%m%dT%H%M%S}\nRRULE:FREQ=WEEKLY;BYDAY={weekday}\n"
            f"DTSTAMP:{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}\nUID:soc-{start:%Y%m%d%H%M%S}\n"
            "END:VEVENT\nEND:VCALENDAR\n")


def main(argv):
    tz, weekday, hour, spacing, ports = argv[0], argv[1].upper()[:2], int(argv[2]), int(argv[3]), argv[4]
    prefs = {"max_hosts": int(argv[5]), "max_checks": int(argv[6])}
    ranges = argv[7:]
    if weekday not in DAYS:
        sys.exit(f"ERROR: weekday {argv[1]} - use MO TU WE TH FR SA SU")
    port_list = PORT_LISTS.get(ports, ports)

    cfg = gmp.get_scan_configs(filter_string=f"uuid={FULL_AND_FAST}")
    pl = gmp.get_port_lists(filter_string=f"uuid={port_list}")
    if not cfg.xpath(f'config[@id="{FULL_AND_FAST}"]') or not pl.xpath(f'port_list[@id="{port_list}"]'):
        print("Feed not loaded yet: scan config 'Full and fast' / port list missing - try again later")
        sys.exit(3)

    for i, r in enumerate(ranges):
        t_name, s_name, k_name = f"{PREFIX}{r}", f"{PREFIX}weekly {r}", f"{PREFIX}weekly scan {r}"
        target = find("target", t_name)
        if not target:
            target = gmp.create_target(t_name, hosts=[r], port_list_id=port_list,
                                       alive_test=ALIVE_TEST,
                                       comment="created by gvm/lib/configure_scans.sh").get("id")
            print(f"created target   {t_name}")
        start = datetime(2000, 1, 1, hour) + timedelta(hours=i * spacing)
        day = DAYS[(DAYS.index(weekday) + (start.day - 1)) % 7]
        schedule = find("schedule", s_name)
        if not schedule:
            schedule = gmp.create_schedule(s_name, icalendar=ical(day, start.hour, 0, tz), timezone=tz,
                                           comment="created by gvm/lib/configure_scans.sh").get("id")
            print(f"created schedule {s_name}: weekly {day} {start.hour:02d}:00 ({tz})")
        task = find("task", k_name)
        if not task:
            gmp.create_task(k_name, config_id=FULL_AND_FAST, target_id=target, scanner_id=OPENVAS_SCANNER,
                            schedule_id=schedule, preferences=prefs, comment="created by gvm/lib/configure_scans.sh")
            print(f"created task     {k_name} (max_hosts {prefs['max_hosts']}, max_checks {prefs['max_checks']})")
            continue
        t = gmp.get_task(task).find("task")
        have = {p.findtext("scanner_name"): p.findtext("value") for p in t.xpath("preferences/preference")}
        if all(have.get(k) == str(v) for k, v in prefs.items()):
            print(f"ok               {k_name}")
        elif t.findtext("status") in ("Running", "Requested", "Queued", "Stop Requested"):
            print(f"NOTE: {k_name} is {t.findtext('status').lower()} - load limits are set on the next run of this script")
        else:
            gmp.modify_task(task, preferences=prefs)
            print(f"updated task     {k_name}: max_hosts {prefs['max_hosts']}, max_checks {prefs['max_checks']}")

    wanted = {f"{PREFIX}weekly scan {r}" for r in ranges}
    for el in gmp.get_tasks(filter_string=f'name~"{PREFIX}weekly scan" rows=-1').xpath("task"):
        if el.findtext("name") not in wanted:
            print(f"NOTE: task '{el.findtext('name')}' is no longer in the configured ranges - "
                  "delete it in the web UI if the network is gone")


try:                                           # python-gvm >= 24
    from gvm.protocols.gmp.requests.v224 import AliveTest
except ImportError:                            # older python-gvm
    from gvm.protocols.gmpv208 import AliveTest
ALIVE_TEST = AliveTest.ICMP_TCP_ACK_SERVICE_AND_ARP_PING   # also finds hosts that block ping

main(args.script[1:])                          # noqa: F821 - "args" and "gmp" come from gvm-script
