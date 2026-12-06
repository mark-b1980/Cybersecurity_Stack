# Script Samples

Templates to copy into `scripts/` and adapt per client. They are not run until copied. Scheduled jobs of the stack itself are installed by `setup_on_debian_13.sh` (`/etc/cron.d/soc-stack`).

| File | Purpose |
|---|---|
| [`heartbeat.sh`](heartbeat.sh) | Hourly check of all services; sends a sign of life with a short status report to the SOC |
| [`fetch_webhost_logs.sh`](fetch_webhost_logs.sh) + [`webhosts.conf.sample`](webhosts.conf.sample) | Downloads all new web server access logs from **one or more** web hosting accounts (each with any number of domains)## fetch_webhost_logs.sh

Downloads **all new** access log files of every configured hosting account (an account may host several domains, e.g. All-Inkl: `logs/access_log_<domain>_<date>.gz`), unpacks them into the Filebeat ingest folder, and Filebeat indexes them as Apache / Nginx logs (`logs-apache.access-default`). The domain and the account are taken from the file name → fields `url.domain` and `labels.webhost_account` in Kibana.

1. Copy the account list and add one line per **hosting account** (label, SSH user, host, remote log directory, file glob):
   ```bash
   cp webhosts.conf.sample webhosts.conf     # git-ignored, client-specific
   ```
2. Per account: add the **public** key of the user running the script (`~/.ssh/id_ed25519.pub`; create it once with `ssh-keygen -t ed25519` if missing) to the web host (All-Inkl: KAS → SSH-Zugang → public key, or `ssh-copy-id`). SSH offers the default key automatically. Test once interactively, so the host key ends up in `~/.ssh/known_hosts`, and check the file names:
   ```bash
   ssh ssh-w0123456@w0123456.kasserver.com 'ls logs/access_log_*'
   ```
3. Run the script manually:
   ```bash
   ./fetch_webhost_logs.sh             # all accounts
   ./fetch_webhost_logs.sh kas-main    # one account
   ```
4. Copy it to `scripts/` (`chmod +x`) – every executable script there runs daily at 03:00 (`/etc/cron.d/soc-stack`).
5. Check in Kibana: data view **Web server** (`logs-apache.access-*`), field `url.domain` lists all websites.

**No double indexing:** every downloaded remote file name is recorded in `elk/data/ingest/filebeat/.fetched_<account>`. The **first run downloads the whole history** on the web host, every later run only files that are not in the list. Files changed within the last 60 minutes (today's log that is still written) are skipped until the next run. To re-import an account from scratch, delete its `.fetched_<account>` file (and the indexed data in Kibana first, otherwise it is indexed twice).

**First run:** the web attack rules check *newly indexed* lines, so the history of all websites is checked once – expect a burst of "Web attack attempts" alerts (internet background noise of past weeks); close them after a look.

Local copies are written under a temporary name and renamed at the end (Filebeat never reads half-written files) and deleted after `KEEP_DAYS`. A failing account or file does not stop the others; every failure is reported to ELK (port 5142 → high alert) and the script exits with code 1. The remote side needs `find` (standard on Linux web hosts).

If the host supports it, restrict the key on the server side (`~/.ssh/authorized_keys`: `restrict,from="<stack host IP>"`).

s`: `restrict,from="<stack host IP>"`).

## Contents

- [heartbeat.sh – sign of life to the SOC](#heartbeatsh--sign-of-life-to-the-soc)

## heartbeat.sh – sign of life to the SOC

The SOC runs a **push monitor** ("dead man's switch") per client – recommended: self-hosted [Healthchecks](https://github.com/healthchecks/healthchecks), alternatively Uptime Kuma push monitors. Each client host pings it every hour:

- all checks OK → ping to the check URL, the status report is stored in the check's log,
- a check fails → ping to `<URL>/fail` with the list of failures → SOC is alerted immediately,
- **no ping arrives** (host, internet or cron down) → SOC is alerted after the grace time.

Only an outbound HTTPS request with the status text leaves the site – no inbound port, no log data.

**Checks:** Docker daemon; every service of the compose projects running and healthy (one-shot containers that exited with code 0 count as OK); last Elasticsearch snapshot (via `elk/lib/snapshot_status.sh`, also proves ES is reachable); disk usage; ufw active.

**Setup per client:**

1. At the SOC: create a check named after the client, period **1 hour**, grace time **15 minutes**, and attach the SOC's notification channel.
2. On the client host: set `CLIENT`, `HB_TYPE`, `HB_URL` and `COMPOSE_PROJECTS` in the configuration block.
3. Test manually: `./heartbeat.sh` prints the report and exits with `0` if everything is OK.
4. Copy it to `scripts/heartbeat.sh` (`chmod +x`) – `/etc/cron.d/soc-stack` runs it at minute 5 of every hour once it is there.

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
