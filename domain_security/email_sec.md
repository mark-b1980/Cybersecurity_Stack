# Email Security – Quick Guide

How to protect a client's domains against email spoofing with SPF, DKIM and DMARC, plus transport encryption with MTA-STS and TLS-RPT. Domain and web settings (DNSSEC, CAA, HSTS) are covered in [domain_sec.md](domain_sec.md).

Examples use `pentest-experts.com` and documentation addresses (`192.0.2.0/24`).

---

## Contents

- [1 The Problem](#1-the-problem)
- [2 SPF – Which servers may send?](#2-spf--which-servers-may-send)
- [3 DKIM – Is the message genuine and unaltered?](#3-dkim--is-the-message-genuine-and-unaltered)
- [4 DMARC – What happens if the check fails?](#4-dmarc--what-happens-if-the-check-fails)
- [5 MTA-STS and TLS-RPT – Encrypted delivery to the client](#5-mta-sts-and-tls-rpt--encrypted-delivery-to-the-client)
- [6 Domains Not Used for Email](#6-domains-not-used-for-email)
- [7 Inbound Protection](#7-inbound-protection)
- [8 Verification](#8-verification)
- [9 Checklist](#9-checklist)

## 1 The Problem

Every email has two sender addresses, and SMTP verifies neither:

| Address | Seen by | Checked by |
|---|---|---|
| Envelope sender (`MAIL FROM` / `Return-Path`) | servers only | SPF |
| Header sender (`From:`) | the user | **only DMARC** |

SPF and DKIM are building blocks; DMARC ties them to the address the user sees. All three are needed.

## 2 SPF – Which servers may send?

One TXT record on the domain:

```
pentest-experts.com.  TXT  "v=spf1 a mx include:spf.kasserver.com -all"
```

- List **every** sending service: mail platform, newsletter, shop, accounting/invoicing, ticket system, web forms, scan-to-mail relays.
- **Exactly one** SPF record per domain – two records = `permerror` = no SPF.
- **Max. 10 DNS lookups** (`include`, `a`, `mx`, `redirect`, counted recursively). Remove unused includes; move third-party senders to a subdomain if needed.
- The final `all` decides what happens to mail from servers **not** listed:

  | Ending | Result | Effect at the receiver | Use |
  |---|---|---|---|
  | `-all` | fail | unlisted servers are not authorised; mail is rejected or heavily penalised | **target state** |
  | `~all` | softfail | mail is accepted but marked as suspicious | only temporarily, while not all senders are known yet – a forgotten service is not blocked |
  | `+all` | pass | **every server on the internet** is authorised | **never** – makes SPF useless and helps spoofers |

  Once DMARC is at `p=reject`, receivers decide mainly by DMARC, but `-all` still protects against receivers that only evaluate SPF.
- SPF checks only the envelope sender and fails on forwarding – that is why DKIM is required too.

## 3 DKIM – Is the message genuine and unaltered?

### How it works

DKIM works like a signature on a letter, using a key pair:

- a **private key** that only the sending mail service knows, and
- a **public key** that anyone can look up in the domain's DNS.

1. When an email leaves the sending service (e.g. the mail server at the hosting provider, the newsletter tool), the service calculates a checksum of the message (body and important headers such as `From`, `Subject`, `Date`) and encrypts it with the **private key**. The result is added to the email as a `DKIM-Signature` header.
2. The signature header names the **domain** that signed (`d=pentest-experts.com`) and the **selector** (`s=selector1`) – i.e. which key to look up.
3. The receiving server fetches the public key from DNS at `<selector>._domainkey.<domain>` (here: `selector1._domainkey.pentest-experts.com`) and checks the signature.
4. If it matches, the receiver knows: the message was signed by someone holding the private key for `pentest-experts.com`, and **nothing was changed** on the way. If someone altered the text or a link, the check fails.

A shortened signature header in a received email looks like this:

```
DKIM-Signature: v=1; a=rsa-sha256; d=pentest-experts.com; s=selector1; h=from:to:subject:date; bh=...; b=...
```

When an email is forwarded (e.g. from an employee's mailbox to a private address), the forwarding server sends it on from its own IP address – so **SPF fails** at the final receiver. The DKIM signature, however, travels inside the message and stays valid as long as the content is not changed. Without DKIM, forwarded mail fails DMARC and would be rejected once the domain is at `p=reject`.

## 4 DMARC – What happens if the check fails?

A message passes DMARC if SPF **or** DKIM passes **and** that domain matches the `From:` domain (*alignment*; relaxed mode also accepts subdomains).

```
_dmarc.pentest-experts.com.  TXT  "v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc-reports@pentest-experts.com; adkim=r; aspf=r"
```

| Tag | Meaning |
|---|---|
| `p` | policy: `none` (monitor only), `quarantine` (spam folder), `reject` |
| `sp` | policy for subdomains (defaults to `p`) |
| `rua` | address for daily aggregate reports (XML) |
| `adkim` / `aspf` | alignment: `r` relaxed (recommended) or `s` strict |
| `pct` | percentage the policy applies to (for gradual rollout) |

- Do **not** set `ruf` (forensic reports may contain message content / personal data).
- If `rua` points to another domain, that domain must publish `pentest-experts.com._report._dmarc.<other-domain> TXT "v=DMARC1"`.
- Analyse reports with a DMARC parser or service (EU-hosted or self-hosted); ideally feed them into the client's ELK so unknown senders raise an alarm.

**Rollout**

| Phase | Policy | Duration | Goal |
|---|---|---|---|
| 1 | `p=none` + `rua` | 2–4 weeks | find all legitimate senders, fix SPF/DKIM until ~100 % pass |
| 2 | `p=quarantine` | 2–4 weeks | confirm no legitimate mail lands in spam |
| 3 | `p=reject` + `sp=reject` | permanent | review reports monthly |

Ask explicitly about monthly/quarterly senders (invoicing runs, payroll, newsletters) – they are easy to miss in phase 1. **Never leave `p=none` permanently**; it protects nothing.

## 5 MTA-STS and TLS-RPT – Encrypted delivery to the client

When one mail server delivers to another, encryption is optional: the receiving server offers it with the `STARTTLS` command, and the sender only uses it if offered. An attacker positioned between the two servers can simply remove that offer, or present a fake certificate, and most sending servers will then deliver the message unencrypted or without checking the certificate – so the attacker can read or alter it unnoticed. MTA-STS closes this gap: the domain publishes a policy stating that its mail servers always support TLS with a valid certificate, and senders that know the policy refuse to deliver mail **to** the domain if they cannot establish such a connection, instead of silently falling back to plaintext.

```
_mta-sts.pentest-experts.com.   TXT  "v=STSv1; id=20261204T120000"
_smtp._tls.pentest-experts.com. TXT  "v=TLSRPTv1; rua=mailto:tls-reports@pentest-experts.com"
```

Policy file at `https://mta-sts.pentest-experts.com/.well-known/mta-sts.txt` (valid certificate required):

```
version: STSv1
mode: testing
mx: w01db180.kasserver.com
max_age: 604800
```

- Start with `mode: testing`, check TLS reports for 2–4 weeks, then `enforce`.
- Change the `id` every time the policy file changes.
- Update the policy **before** changing MX records, otherwise mail is lost in `enforce` mode.
- Self-hosted MX with DNSSEC: DANE (`TLSA` records) is the stronger alternative and can be combined with MTA-STS.

## 6 Domains Not Used for Email

Lock down every registered domain that does not send mail (typo variants, old brand names):

```
example.net.               TXT  "v=spf1 -all"
_dmarc.example.net.        TXT  "v=DMARC1; p=reject; sp=reject;"
*._domainkey.example.net.  TXT  "v=DKIM1; p="        # optional
example.net.               MX   0 .                  # null MX
```

## 7 Inbound Protection

The DNS records protect others. The client's own mail system must also:

- honour DMARC (do not weaken `p=reject` locally),
- enable anti-spoofing / impersonation protection for the own domain and management names,
- tag external mail visibly,
- block dangerous attachments (executables, scripts, macros, `.iso`/`.img`),
- provide a "Report phishing" button,
- block automatic forwarding to external addresses and alert on new forwarding rules.

Microsoft 365 specifics: see [`o365_security`](../o365_security/README.md).

### Tagging external mail

Tagging is best done centrally, so it works on every device without user setup:

- **Microsoft 365** (Exchange Online PowerShell; adds a native "External" label in Outlook, takes up to 48 h):
  ```powershell
  Connect-ExchangeOnline; Set-ExternalInOutlook -Enabled $true
  ```
  Exclude trusted partner domains with `Set-ExternalInOutlook -AllowList @{Add="partner.test"}`.
- **Google Workspace** (no PowerShell equivalent; one setting in the Admin console): **Apps → Google Workspace → Gmail → Safety → Spoofing and authentication / "Identify external recipients"** → enable → **Save**. External senders are then flagged with a warning banner.
- **Self-hosted / mail gateway:** header or banner via rspamd, a milter or the gateway's policy; on simple hosting, a server-side Sieve filter if the provider supports it.

If none of these is available (e.g. simple web hosting mailboxes), set up a colour tag in the mail client on every device. Replace `@pentest-experts.com` with the client's domain.

**Thunderbird**

1. ☰ menu → **Settings** → **General** → section **Tags** → **Add**: name `External`, colour red → **OK**.
2. ☰ menu → **Tools** → **Message Filters** → select the account → **New**.
3. Filter name: `Tag external mail`. Tick **Getting New Mail** and **Manually Run**.
4. Condition: **From** – **doesn't contain** – `@pentest-experts.com`.
5. Action: **Tag Message** – `External` → **OK**.
6. Select the filter and click **Run Now** to tag existing mail in the inbox.

**Outlook (classic, Windows)**

1. Create the category: **Home** → **Categorize** → **All Categories** → **New**: name `External`, colour red → **OK**.
2. **File** → **Manage Rules & Alerts** → **New Rule** → **Apply rule on messages I receive** → **Next**.
3. Select no condition → **Next** → confirm "This rule will be applied to every message you receive" with **Yes**.
4. Action: **assign it to the category** → `External` → **Next**.
5. Exception: **except with specific words in the sender's address** → add `@pentest-experts.com` → **Next**.
6. Name the rule, tick **Run this rule now on messages already in "Inbox"** → **Finish**.

**New Outlook / Outlook on the web**

1. **Settings** → **Mail** → **Rules** → **Add new rule**, name `Tag external mail`.
2. Condition: **Apply to all messages**.
3. Action: **Categorize** → `External` (create the category if it does not exist).
4. Exception: **Sender address includes** → `pentest-experts.com` → **Save**.

Note: client-side tags are based only on the sender address. A forged mail claiming to come from the client's own domain is **not** tagged – only DMARC at `p=reject` stops that. Look-alike domains (e.g. `pentest-expert.com`) are tagged correctly as external, which is one of the main benefits.

### "Report phishing" button

Users should report suspicious mail with one click, and the report should reach the IT staff with full headers (see [Information Security Policy, Section 16.3](../compliance_docs/en/it_sec_policy.md#163-email-use)). Create a dedicated mailbox or alias first, e.g. `phishing@pentest-experts.com`.

- **Microsoft 365:** the built-in **Report** button is available in all Outlook versions. Configure it in the Microsoft Defender portal: **Settings → Email & collaboration → User reported settings** → enable reporting and set the reporting mailbox to `phishing@…` (optionally also to Microsoft). No add-in needs to be deployed.
- **Google Workspace:** built in, no setup needed: **⋮ (More) → Report phishing** in Gmail. Admins see reports in the Admin console (security / alert center).
- **Outlook with IMAP (e.g. simple hosting):** create a Quick Step: **Home → Quick Steps → Create New** → action **Forward message as an attachment** → To: `phishing@pentest-experts.com`, subject `Phishing report` → optionally add **Delete message** → name it `Report phishing` and pick an icon. It then appears as a button in the ribbon.
- **Thunderbird:** no native button. Make forwarding as attachment the default (**Settings → Composition → Forward messages: As Attachment**) and instruct users to forward suspicious mail to `phishing@…`. A mail filter cannot do this, as it would forward every message.

Forwarding **as an attachment** is essential: a normal forward drops the original headers needed to analyse the sender and route of the mail.

## 8 Verification

Run all checks at once with [`check_mail_dns.sh`](check_mail_dns.sh):

```bash
./check_mail_dns.sh pentest-experts.com
```

DNS cannot list a domain's DKIM selectors. The script therefore probes about 200 common selector names (Microsoft 365, Google, Mailchimp, SendGrid, Zendesk, year-based names etc.) and lists every one it finds. If none is found, DKIM is either disabled or uses an uncommon name – check the `s=` tag of the `DKIM-Signature` header in a mail sent from the domain (message source). No `DKIM-Signature` header means the mail was not signed.

Send a test mail **from every sending service** to an external mailbox and check the `Authentication-Results` header:

```
dkim=pass header.i=@pentest-experts.com; spf=pass smtp.mailfrom=pentest-experts.com; dmarc=pass (p=REJECT)
```

| Symptom | Cause | Fix |
|---|---|---|
| `spf=permerror` | two SPF records or > 10 lookups | merge records, remove includes |
| `spf=pass` but `dmarc=fail` | envelope uses provider's domain, DKIM missing | enable DKIM with own domain / custom return-path |
| `dkim=pass header.i=@provider.test` | provider signs with its own domain | enable custom DKIM at the provider |
| `dkim=fail (body hash)` | message modified after signing (gateway footer) | sign after the last modification |
| no DMARC reports | `rua` mailbox missing or external domain not authorised | fix mailbox / add `_report._dmarc` record |

## 9 Checklist

- [ ] All client domains listed: sends mail / receives mail / unused
- [ ] All sending services identified
- [ ] One SPF record, ≤ 10 lookups, `-all`
- [ ] DKIM (own domain, ≥ 2048 bit) at every sending service
- [ ] DMARC rollout started, target `p=reject` + `sp=reject`, reports analysed
- [ ] MTA-STS + TLS-RPT (testing → enforce)
- [ ] Unused domains locked down
- [ ] Inbound protection enabled
- [ ] Test mail from every service: `spf=pass`, `dkim=pass`, `dmarc=pass`
- [ ] Ongoing: reports monthly, DKIM rotation yearly, update SPF/DKIM **before** a new service goes live

**References:** SPF [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208) · DKIM [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376) · DMARC [RFC 7489](https://www.rfc-editor.org/rfc/rfc7489) · MTA-STS [RFC 8461](https://www.rfc-editor.org/rfc/rfc8461) · TLS-RPT [RFC 8460](https://www.rfc-editor.org/rfc/rfc8460) · Null MX [RFC 7505](https://www.rfc-editor.org/rfc/rfc7505)
