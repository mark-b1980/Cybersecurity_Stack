#!/bin/bash
# ---------------------------------------------------------------
# check_ssh_mfa.sh - daily check that SSH requires key + TOTP (ssh_mfa.sh).
# If not, sends an error to the ELK stack syslog port (5142) -> high alert
# "SOC - Stack message received". Run as root from cron (sshd -T needs root).
# Exit code: 0 = MFA active, 1 = MFA missing.
# ---------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../script_samples/stack_event.sh"

cfg="$(sshd -T 2>/dev/null)"
problems=()
grep -qi '^authenticationmethods publickey,keyboard-interactive' <<<"$cfg" || problems+=("AuthenticationMethods is not publickey,keyboard-interactive")
grep -qi '^passwordauthentication no'  <<<"$cfg" || problems+=("password login allowed")
grep -qi '^permitrootlogin no'         <<<"$cfg" || problems+=("root login allowed")
grep -q  '^auth required pam_google_authenticator.so' /etc/pam.d/sshd 2>/dev/null || problems+=("TOTP not in /etc/pam.d/sshd")

if (( ${#problems[@]} )); then
  stack_event err ssh-mfa "SSH MFA missing on $(hostname): $(IFS='; '; echo "${problems[*]}") - run: sudo ./host_hardening/ssh_mfa.sh"
  exit 1
fi
echo "SSH MFA OK"
