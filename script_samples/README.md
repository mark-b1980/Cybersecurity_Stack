# Script Samples

Templates to copy and adapt per client. They are not run automatically.

| File | Purpose |
|---|---|
| [`crontab.sample`](crontab.sample) | Cron file for `/etc/cron.d/` on Debian 13: daily log download, snapshot check, Docker cleanup |
| [`heartbeat.sh`](heartbeat.sh) | Hourly check of all services; sends a sign of life with a short status report to the SOC |
| [`fetch_webhost_logs.sh`](fetch_webhost_logs.sh) | Downloads yesterday's web server log from a web host via `scp` into the Filebeat ingest folder (`elk/data/ingest/filebeat/`), so it is indexed into Elasticsearch |

## fetch_webhost_logs.sh

1. Adjust the configuration block at the top (SSH user, host, key, remote log directory and file name pattern).
2. Test the SSH key once interactively, so the host key ends up in `~/.ssh/known_hosts`:
   ```bash
   ssh -i ~/.ssh/id_ed25519_webhost ssh-w0123456@w0123456.kasserver.com ls logs
   ```
3. Run the script manually and check the result:
   ```bash
   ./fetch_webhost_logs.sh            # yesterday
   ./fetch_webhost_logs.sh 2026-12-01 # a specific day
   ```
4. Add it to cron (see `crontab.sample`).

The local file is named `webhost_<site>_<YYYY-MM-DD>.log`, is written under a temporary name first, and only then renamed – Filebeat never reads a half-written file. Already downloaded days are skipped; files older than `KEEP_DAYS` are deleted.

Use a dedicated SSH key for the web host, without other access. If the host supports it, restrict the key on the server side (`~/.ssh/authorized_keys`: `restrict,from="<stack host IP>"`).

## heartbeat.sh – sign of life to the SOC

The SOC runs a **push monitor** ("dead man's switch") per client – recommended: self-hosted [Healthchecks](https://github.com/healthchecks/healthchecks), alternatively Uptime Kuma push monitors. Each client host pings it every hour:

- all checks OK → ping to the check URL, the status report is stored in the check's log,
- a check fails → ping to `<URL>/fail` with the list of failures → SOC is alerted immediately,
- **no ping arrives** (host, internet or cron down) → SOC is alerted after the grace time.

Only an outbound HTTPS request with the status text leaves the site – no inbound port, no log data.

**Checks:** Docker daemon; every service of the compose projects running and healthy (one-shot containers that exited with code 0 count as OK); last Elasticsearch snapshot (via `elk/snapshot_status.sh`, also proves ES is reachable); disk usage; ufw active.

**Setup per client:**

1. At the SOC: create a check named after the client, period **1 hour**, grace time **15 minutes**, and attach the SOC's notification channel.
2. On the client host: set `CLIENT`, `HB_TYPE`, `HB_URL` and `COMPOSE_PROJECTS` in the configuration block.
3. Test manually: `./heartbeat.sh` prints the report and exits with `0` if everything is OK.
4. Add it to cron (see `crontab.sample`, minute 5 of every hour).

Example report:

```
client-name stack01 2026-12-04T16:05:00+01:00 - FAIL (1)
OK    docker daemon
OK    elk: all services running
FAIL  gvm/gvmd: exited (exit 1)
OK    elk snapshot: last successful snapshot is 15h old
OK    disk /: 41% used
OK    ufw service active
```
