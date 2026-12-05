# Stack host hardening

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
