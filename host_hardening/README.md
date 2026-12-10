# Stack host hardening

## Contents

- [SSH login with MFA (key + TOTP code)](#ssh-login-with-mfa-key--totp-code)
- [Daily check](#daily-check)
- [Security updates (Debian / Ubuntu, Red Hat family)](#security-updates-debian--ubuntu-red-hat-family)

## SSH login with MFA (key + TOTP code)

Nobody can log in via SSH with a password alone: login requires the **SSH key AND a 6-digit code** from an authenticator app (Microsoft Authenticator, 2FAS, Aegis, …). The codes are generated offline, so nothing leaves the site. Root login via SSH is disabled.

**Step by step (once per stack host, after `setup_on_debian_13.sh`):**

1. From your admin PC, copy your SSH key to the host (with password login, one last time):
   `ssh-copy-id <user>@<host>`, then check that `ssh <user>@<host>` works without a password.
2. On the host, in the repo:
   `sudo ./host_hardening/ssh_mfa.sh`
   - scan the QR code with the authenticator app,
   - store the **5 emergency scratch codes** in the password manager (each works once instead of a code).
3. **Keep the session open**, open a new terminal: `ssh <user>@<host>` → key is used automatically → `Verification code:` → enter the code from the app.
4. Only when step 3 works, close the old session.

| Situation | What to do |
|---|---|
| New / lost phone | Log in with a scratch code, then `sudo ./host_hardening/ssh_mfa.sh enroll` |
| Another admin | They copy their key (step 1), then run `sudo ./host_hardening/ssh_mfa.sh enroll` in their own session |
| Locked out completely | Log in at the **local console** (keyboard / hypervisor console – password only, break-glass), then `sudo ./host_hardening/ssh_mfa.sh disable` |
| "Verification code" always wrong | Clock is off: `timedatectl` must show `System clock synchronized: yes` |

**What the script changes:** installs `libpam-google-authenticator`, enables time sync, writes `/etc/ssh/sshd_config.d/05-soc-mfa.conf` (`AuthenticationMethods publickey,keyboard-interactive`, no password login, no root login) and replaces the password step in `/etc/pam.d/sshd` with the TOTP check (backup: `/etc/pam.d/sshd.soc-mfa.bak`).

**Notes:**
- `sudo` still asks for the user password. That protects against a hijacked session, not against a stolen password – with MFA on SSH the password alone is useless remotely.
- Scripts and cron jobs on the host are not affected (no SSH login). For automated SSH from outside (e.g. backup pulls), use a separate user with a key restricted in `authorized_keys` (`from="…",command="…"`) and add it to `AuthenticationMethods` via a `Match User` block.

## Daily check

`scripts/check_ssh_mfa.sh` runs daily at 03:00 with all scripts in `scripts/` (no root needed – it reads the SSH and PAM configuration files). If SSH MFA is not active, it sends a message to the stack syslog port 5142 → **high alert** "SOC - Stack message received" in Kibana. Run it manually: `scripts/check_ssh_mfa.sh`.

## Security updates (Debian / Ubuntu, Red Hat family)

`host_hardening/security_updates.sh` installs **only security updates** – no feature updates, no normal bug-fix or point-release updates, no new major versions. It schedules nothing itself: the admin decides whether and when it runs (cron job). It works on the stack host and on any other Linux server (copy the script).

| System | What counts as a security update |
|---|---|
| Debian, Ubuntu | packages whose new version is in the **security archive** (`Debian-Security` / `<codename>-security`) – only those are upgraded (`apt-get install --only-upgrade`, new dependencies included); existing configuration files are kept |
| RHEL, Rocky, AlmaLinux, Oracle Linux, Fedora | packages with a **security advisory** (updateinfo), upgraded to the minimal version that fixes it: `dnf upgrade-minimal --security` (RHEL 7: `yum update-minimal --security`). CentOS Stream publishes no advisories → the script installs nothing and warns – patch it by hand |
| SUSE / openSUSE | `zypper patch --category security` |

```sh
sudo host_hardening/security_updates.sh --dry-run     # list only
sudo host_hardening/security_updates.sh               # install now
```

| Option | Effect |
|---|---|
| `--dry-run` | show what would be installed, change nothing |
| `--reboot` | reboot automatically when the updates need it (new kernel, libc, systemd). Without it the run ends with exit code `2` and a warning |
| `--siem <host>` | send failures and "reboot needed" to the stack port 5142 → alert "SOC - Stack message received" (`process.name: soc-security-updates`); on the stack host `127.0.0.1` |

Every run is logged to `/var/log/soc-security-updates.log` and the local syslog (tag `soc-security-updates`; hosts with an Elastic Agent send it to the SIEM). Exit codes: `0` ok / nothing to do, `1` error, `2` installed, reboot needed.

**Cron job** (admin decision – e.g. daily 04:30, after the nightly jobs of the stack; on the stack host without `--reboot`, reboot it in a planned window):

```sh
sudo tee /etc/cron.d/soc-security-updates >/dev/null <<'EOF2'
# security updates only - host_hardening/README.md
30 4 * * * root /home/<user>/Cybersecurity_Stack/host_hardening/security_updates.sh --siem 127.0.0.1 >/dev/null 2>&1
EOF2
```

Other servers: copy the script to `/usr/local/sbin/`, `--siem <stack-IP>` (pfSense: allow TCP 5142 to the stack host). A server with `--reboot` in the cron line reboots without warning – only for servers that may restart at that time. Feature updates (new Debian point release packages, `-updates`, dnf non-security updates) stay a planned task (patch management 5, ADMIN_HANDBOOK 11.1).

