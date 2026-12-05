#!/bin/bash
# ---------------------------------------------------------------
# check_ssh_mfa.sh - daily check that SSH on the stack host requires key + TOTP
# (host_hardening/ssh_mfa.sh). If not: message to the ELK stack syslog port 5142
# -> high alert "SOC - Stack message received" (process.name ssh-mfa).
#
# Runs daily at 03:00 with all scripts in scripts/ (as the uid 1000 user, no root
# needed): as root it asks sshd for the effective config (sshd -T), otherwise it
# reads the config files (first value wins, sshd_config.d/*.conf before sshd_config).
# Exit code 0 also when MFA is missing (the alert is the report); 1 only if the check
# itself cannot run.
# ---------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "$SCRIPT_DIR/stack_event.sh" ]]; then source "$SCRIPT_DIR/stack_event.sh"
else source "$SCRIPT_DIR/../script_samples/stack_event.sh"; fi

effective_config() {
  if [[ $EUID -eq 0 ]] && cfg="$(sshd -T 2>/dev/null)"; then echo "$cfg"; return; fi
  # Without root: sshd semantics - the first occurrence of a keyword wins; Debian includes
  # sshd_config.d/*.conf at the top of sshd_config. Match blocks are ignored.
  local files=(/etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config)
  for f in "${files[@]}"; do [[ -r "$f" ]] && awk 'tolower($1)=="match"{exit} {print}' "$f"; done \
    | sed 's/#.*//' | awk 'NF>=2 {k=tolower($1); if (!(k in seen)) {seen[k]=1; $1=k; print}}'
}

[[ -r /etc/ssh/sshd_config ]] || { echo "ERROR: cannot read /etc/ssh/sshd_config"; exit 1; }
cfg="$(effective_config)"
problems=()
grep -qi '^authenticationmethods publickey,keyboard-interactive' <<<"$cfg" || problems+=("AuthenticationMethods is not publickey,keyboard-interactive")
grep -qi '^passwordauthentication no'  <<<"$cfg" || problems+=("password login allowed")
grep -qi '^permitrootlogin no'         <<<"$cfg" || problems+=("root login allowed")
grep -q  '^auth required pam_google_authenticator.so' /etc/pam.d/sshd 2>/dev/null || problems+=("TOTP not in /etc/pam.d/sshd")

if (( ${#problems[@]} )); then
  echo "SSH MFA MISSING: ${problems[*]}"
  stack_event err ssh-mfa "SSH MFA missing on $(hostname): $(IFS='; '; echo "${problems[*]}") - run: sudo ./host_hardening/ssh_mfa.sh"
  exit 0
fi
echo "SSH MFA OK"
