#!/usr/bin/env python3
"""Render detection_rules/custom/*.ndjson with the client values from custom_vars.conf.

Placeholders in rules:
  {{NAME}}          space-separated list as KQL:  (a or b)        - empty list -> (0.0.0.0)
  {{NAME:esql}}     list as ES|QL IPs:  TO_IP("a"), TO_IP("b")
  {{NAME:esqlstr}}  list as ES|QL strings:  "a", "b"
  {{NAME:raw}}      value as is
Computed: WORK_HOURS_ESQL (condition that is TRUE inside work hours, local time
via TZ_OFFSET minutes, recomputed on every run -> DST), TZ_OFFSET_MIN.
Usage: render_custom.py <custom_vars.conf> <extra EXCLUDED_HOSTS> <ndjson files...>  -> stdout
"""
import re, sys, subprocess

conf, extra_excl, files = sys.argv[1], sys.argv[2], sys.argv[3:]
v = {}
for line in open(conf):
    line = line.split('#', 1)[0].strip()
    if '=' in line:
        k, val = line.split('=', 1)
        v[k.strip()] = val.strip()
v['EXCLUDED_HOSTS'] = (v.get('EXCLUDED_HOSTS', '') + ' ' + extra_excl).strip()

# Work hours -> ES|QL condition on local time (lt = @timestamp + offset)
off = subprocess.run(['date', '+%z'], env={'TZ': v.get('TIMEZONE', 'Europe/Vienna')},
                     capture_output=True, text=True).stdout.strip()          # +0100
off_min = (1 if off[0] == '+' else -1) * (int(off[1:3]) * 60 + int(off[3:5]))
v['TZ_OFFSET_MIN'] = str(off_min)
days = v.get('WORK_DAYS', 'Mon-Fri')
names = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun']
if days.lower() == 'none':
    v['WORK_HOURS_ESQL'] = 'true'          # 24/7: never "off hours"
else:
    a, _, b = days.lower().partition('-')
    d = list(range(names.index(a[:3]) + 1, names.index((b or a)[:3]) + 2))
    m = lambda t: int(t.split(':')[0]) * 60 + int(t.split(':')[1])
    v['WORK_HOURS_ESQL'] = (f"(DATE_EXTRACT(\\\"DAY_OF_WEEK\\\", lt) IN ({', '.join(map(str, d))}) AND "
        f"DATE_EXTRACT(\\\"HOUR_OF_DAY\\\", lt) * 60 + DATE_EXTRACT(\\\"MINUTE_OF_HOUR\\\", lt) >= {m(v.get('WORK_START', '06:00'))} AND "
        f"DATE_EXTRACT(\\\"HOUR_OF_DAY\\\", lt) * 60 + DATE_EXTRACT(\\\"MINUTE_OF_HOUR\\\", lt) < {m(v.get('WORK_END', '20:00'))})")

def sub(mo):
    name, fmt = mo.group(1), mo.group(2) or ''
    if name not in v:
        sys.stderr.write(f'ERROR: placeholder {{{{{name}}}}} not defined in {conf}\n')
        return mo.group(0)
    items = v[name].split()
    if fmt == ':raw' or name in ('WORK_HOURS_ESQL', 'TZ_OFFSET_MIN'):
        return v[name]
    if fmt == ':esql':
        return ', '.join(f'TO_IP(\\"{i}\\")' for i in items or ['0.0.0.0'])
    if fmt == ':esqlstr':
        return ', '.join(f'\\"{i}\\"' for i in items or ['-'])
    return '(' + ' or '.join(items or ['0.0.0.0']) + ')'

for f in files:
    for line in open(f):
        if line.strip():
            sys.stdout.write(re.sub(r'\{\{([A-Z_]+)(:[a-z]+)?\}\}', sub, line))
