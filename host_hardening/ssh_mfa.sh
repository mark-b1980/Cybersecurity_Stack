#!/bin/bash
# ---------------------------------------------------------------
# ssh_mfa.sh - SSH login to the stack host only with SSH key + TOTP code
# (authenticator app). Passwords alone are never accepted. Offline, no cloud.
# Idempotent.
#
# Usage (as the admin user, via sudo):
#   sudo ./ssh_mfa.sh            enroll TOTP for the calling user (if needed) and enable MFA
#   sudo ./ssh_mfa.sh enroll     only (re-)enroll TOTP for the calling user (new phone)
#   sudo ./ssh_mfa.sh disable    roll back to the Debian default (emergency, from the console)
#
# Keep your current SSH session open until a NEW session with key + code works.
# Local console login (keyboard / hypervisor) keeps the password = break-glass.
# ---------------------------------------------------------------
set -euo pipefail
[ "$EUID" -eq 0 ] || { echo "Run with sudo"; exit 1; }
USER_NAME="${SUDO_USER:-$(id -nu 1000)}"
USER_HOME="$(getent passwd "$USER_NAME" | cut -d: -f6)"
SSHD_DROPIN=/etc/ssh/sshd_config.d/05-soc-mfa.conf   # low number: first value wins in sshd
PAM=/etc/pam.d/sshd
MARK="# soc-mfa"

reload_sshd() { sshd -t && systemctl reload ssh; }

enroll() {
  echo "== TOTP enrollment for $USER_NAME: scan the QR code with the authenticator app,"
  echo "   store the emergency scratch codes in the password manager."
  sudo -u "$USER_NAME" google-authenticator -t -d -f -r 3 -R 30 -w 3 -e 5 -Q UTF8 \
       -l "${USER_NAME}@$(hostname)" -s "$USER_HOME/.google_authenticator"
}

if [ "${1:-}" = disable ]; then
  rm -f "$SSHD_DROPIN"
  [ -f "$PAM.soc-mfa.bak" ] && cp "$PAM.soc-mfa.bak" "$PAM"
  reload_sshd
  echo "MFA disabled - SSH is back to the Debian default."
  exit 0
fi

# 1. Packages + time sync (TOTP fails if the clock is off by more than ~90 s)
apt-get install -y -qq libpam-google-authenticator systemd-timesyncd >/dev/null
timedatectl set-ntp true

# 2. Preconditions: key login works, user has TOTP
if [ ! -s "$USER_HOME/.ssh/authorized_keys" ]; then
  echo "ERROR: $USER_HOME/.ssh/authorized_keys is missing - copy your key first (ssh-copy-id $USER_NAME@<host>)"
  exit 1
fi
if [ "${1:-}" = enroll ] || [ ! -s "$USER_HOME/.google_authenticator" ]; then
  enroll
  [ "${1:-}" = enroll ] && exit 0
fi

# 3. PAM: TOTP only (no password prompt - the SSH key is the first factor)
[ -f "$PAM.soc-mfa.bak" ] || cp "$PAM" "$PAM.soc-mfa.bak"
if ! grep -q "$MARK" "$PAM"; then
  sed -i "s|^@include common-auth|#@include common-auth $MARK (replaced by TOTP)\nauth required pam_google_authenticator.so $MARK|" "$PAM"
fi

# 4. sshd: key AND code, no passwords, no root login
cat > "$SSHD_DROPIN" <<'EOF'
# Managed by host_hardening/ssh_mfa.sh - SSH key + TOTP code
UsePAM yes
PubkeyAuthentication yes
KbdInteractiveAuthentication yes
AuthenticationMethods publickey,keyboard-interactive
PasswordAuthentication no
PermitRootLogin no
EOF
reload_sshd

# 5. Warn about admins in the sudo group without TOTP (they are locked out of SSH)
for u in $(getent group sudo | cut -d: -f4 | tr , ' '); do
  h="$(getent passwd "$u" | cut -d: -f6)"
  [ -s "$h/.google_authenticator" ] || echo "WARNING: $u has no TOTP - no SSH login until they run (from a sudo session): sudo ./ssh_mfa.sh enroll"
done

echo
echo "SSH MFA active. Test NOW in a new terminal (keep this session open):"
echo "  ssh $USER_NAME@$(hostname -I | awk '{print $1}')   -> key, then 'Verification code'"
