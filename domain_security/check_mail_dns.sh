#!/usr/bin/env bash
# Check SPF, DKIM, DMARC, MTA-STS and TLS-RPT of a domain.
# Usage: ./check_mail_dns.sh <domain>
#
# DKIM selectors cannot be listed via DNS. The script probes a list of common
# selector names (major providers + year-based patterns). A selector that is
# not in the list is not found – the authoritative source is the s= tag of the
# DKIM-Signature header in a mail sent from the domain.

d="${1:?Usage: $0 <domain>}"

txt() { dig +short +time=3 +tries=1 TXT "$1" | tr -d '"'; }
ok()  { printf '  \e[32mOK\e[0m    %s\n' "$*"; }
bad() { printf '  \e[31mFAIL\e[0m  %s\n' "$*"; rc=1; }
warn(){ printf '  \e[33mWARN\e[0m  %s\n' "$*"; }
rc=0

# --- candidate DKIM selectors ---------------------------------------------
selectors=(
  default dkim dkim1 dkim2 mail email smtp key key1 key2 s s1 s2 s3 sel1 sel2
  selector selector1 selector2 selector3                # Microsoft 365, generic
  google google2048 googleapps                          # Google Workspace
  k1 k2 k3                                              # Mailchimp / Mandrill
  mandrill mte1 mte2 mailjet mj sendgrid smtpapi em1 em2 em3   # SendGrid, Mailjet
  hs1 hs2 hubspot cm sig1 fm1 fm2 fm3                   # HubSpot, Campaign Monitor, iCloud, Fastmail
  zoho zmail protonmail protonmail2 protonmail3         # Zoho, Proton
  mxvault mx kas dkim-kas allinkl strato ionos 1und1 hetzner mailbox postmark pm brevo sib sendinblue
  amazonses ses zendesk1 zendesk2 mailgun mg krs pic everlytickey1 everlytickey2 dk turbo-smtp
  scph0122 scph0920 sm1 sm2 newsletter news marketing crm shop
)
for y in $(seq 2015 "$(date +%Y)"); do
  selectors+=("$y" "dkim$y" "s$y" "mail$y" "key$y" "k$y" "selector$y" "${y}01" "${y}a" "${y}b")
done

# --- SPF --------------------------------------------------------------------
echo "SPF"
spf=$(txt "$d" | grep '^v=spf1')
case $(grep -c . <<<"$spf") in
  0) bad "no SPF record" ;;
  1) ok "$spf"
     case "$spf" in *-all) ;; *~all) warn "ends with ~all (use -all once all senders are known)";; *) bad "does not end with -all";; esac ;;
  *) bad "multiple SPF records (permerror):"; sed 's/^/        /' <<<"$spf" ;;
esac

# --- DKIM -------------------------------------------------------------------
echo "DKIM (probing ${#selectors[@]} common selectors)"
if [ -n "$(txt "nonexistent-$RANDOM-$RANDOM._domainkey.$d")" ]; then
  warn "wildcard record under _domainkey – results are not meaningful"
fi
found=$(printf '%s\n' "${selectors[@]}" | sort -u | xargs -P 20 -I{} sh -c '
  n="{}._domainkey.'"$d"'"
  c=$(dig +short +time=3 +tries=1 CNAME "$n" | tail -1)
  r=$(dig +short +time=3 +tries=1 TXT "${c:-$n}" | grep -v "\.$" | tr -d "\"\n")
  [ -n "$c$r" ] && printf "%s|%s|%s\n" "{}" "$c" "$r"' | sort)
if [ -z "$found" ]; then
  bad "no selector found – DKIM may be disabled or uses an uncommon selector name;"
  echo "        check the s= tag of the DKIM-Signature header in a sent mail"
else
  while IFS="|" read -r s c r; do
    via=""; [ -n "$c" ] && via=" (CNAME -> $c)"
    case "$r" in
      "")          warn "$s$via: no key at target (inactive rotation selector?)" ;;
      *p=\;*|*p=)  warn "$s$via: revoked key (empty p=)" ;;
      *)           ok "$s$via: ${r:0:60}..." ;;
    esac
  done <<<"$found"
fi

# --- DMARC ------------------------------------------------------------------
echo "DMARC"
dmarc=$(txt "_dmarc.$d" | grep '^v=DMARC1')
if [ -z "$dmarc" ]; then bad "no DMARC record"; else
  ok "$dmarc"
  case "$dmarc" in *p=reject*) ;; *p=quarantine*) warn "policy is quarantine (target: reject)";; *) warn "policy is none (no protection)";; esac
  [[ "$dmarc" == *rua=* ]] || warn "no rua (no reports)"
fi

# --- MTA-STS / TLS-RPT --------------------------------------------------------
echo "MTA-STS / TLS-RPT"
sts=$(txt "_mta-sts.$d")
if [ -n "$sts" ]; then
  ok "$sts"
  curl -sf --max-time 10 "https://mta-sts.$d/.well-known/mta-sts.txt" | sed 's/^/        /' || bad "policy file not reachable"
else warn "no MTA-STS record"; fi
tls=$(txt "_smtp._tls.$d")
[ -n "$tls" ] && ok "$tls" || warn "no TLS-RPT record"

exit $rc
