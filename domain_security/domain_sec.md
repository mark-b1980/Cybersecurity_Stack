# Domain Security – Quick Guide

How to protect a client's domains against hijacking, expiry and redirection, and how to enforce encrypted access to the website with HSTS. Email-related DNS records (SPF, DKIM, DMARC, MTA-STS) are covered in [email_sec.md](email_sec.md).

Examples use `pentest-experts.com`.

---

## Contents

- [1 Why It Matters](#1-why-it-matters)
- [2 Registrar Account and Ownership](#2-registrar-account-and-ownership)
- [3 DNSSEC](#3-dnssec)
- [4 CAA](#4-caa)
- [5 HSTS](#5-hsts)
- [6 Checklist](#6-checklist)

## 1 Why It Matters

A hijacked or expired domain is often worse than a hacked website: website **and** email stop working or are taken over by a third party, who can then receive password-reset mails for every account registered with the domain.

## 2 Registrar Account and Ownership

- Domain registered to the **client company** – not to an agency, a web designer or an employee personally.
- Registrar account owned by the client, credentials in the client's password manager, **MFA enabled**.
- Contact email at the registrar: a company address that is read regularly (not a personal mailbox, and ideally not on the domain itself, so expiry notices still arrive if the domain fails).
- **Auto-renewal** enabled, payment details valid; check expiry dates yearly.
- **Transfer lock** (registrar lock, `clientTransferProhibited`) enabled. For critical domains, ask whether the registry offers a registry lock (changes only after manual verification).
- Auth/EPP code only requested when a transfer is actually planned.
- DNS changes only by named responsible persons; document who has access to the registrar and DNS provider.

## 3 DNSSEC

DNSSEC signs DNS records cryptographically. Validating resolvers reject forged answers, so visitors and mail servers cannot be redirected to an attacker's server by DNS spoofing or cache poisoning.

- Enable DNSSEC at the DNS provider (signs the zone) and make sure the **DS record** is published at the registrar. Many providers do both automatically if registrar and DNS are with the same company.
- When moving DNS to another provider: disable DNSSEC (remove DS) first, wait for the TTL to expire, move, then re-enable. Otherwise the domain becomes unreachable for validating resolvers.
- Prerequisite for DANE (see [email_sec.md](email_sec.md#5-mta-sts-and-tls-rpt--encrypted-delivery-to-the-client)).

Check:

```bash
dig +dnssec pentest-experts.com SOA     # "ad" flag = validated
dig +short DS pentest-experts.com       # DS record present at parent zone
```

## 4 CAA

A CAA record restricts which certificate authorities may issue TLS certificates for the domain. It reduces the risk of a mis-issued certificate.

```
pentest-experts.com.  CAA  0 issue "letsencrypt.org"
pentest-experts.com.  CAA  0 issuewild ";"                              # no wildcard certificates
pentest-experts.com.  CAA  0 iodef "mailto:security@pentest-experts.com"        # optional violation reports
```

- List every CA actually used (hosting provider, Microsoft/other SaaS on custom domains, internal services). Check existing certificates before publishing CAA, otherwise renewals fail.
- CAA applies to subdomains unless they have their own CAA record.

## 5 HSTS

### What it does

HTTP Strict Transport Security tells the browser: "Only ever contact this site via HTTPS." Once a browser has seen the header, it

- automatically converts every `http://` request to `https://` **before** sending it, and
- refuses to let the user click through certificate warnings.

Without HSTS, the first request (typed address, old bookmark, link) often goes out unencrypted and is only then redirected to HTTPS. An attacker on the same network (public Wi-Fi, hotel) can intercept exactly this request and keep the victim on an unencrypted, manipulated copy of the site (*SSL stripping*). HSTS closes this gap.

### The header

Sent by the web server on HTTPS responses:

```
Strict-Transport-Security: max-age=31536000; includeSubDomains
```

| Directive | Meaning |
|---|---|
| `max-age` | how long (seconds) the browser enforces HTTPS; `31536000` = 1 year |
| `includeSubDomains` | applies to all subdomains as well |
| `preload` | consent to inclusion in the browsers' built-in preload list (see below) |

- The header is only honoured over HTTPS; on plain HTTP, redirect with `301` to HTTPS.
- HTTPS must work with a valid certificate for the full `max-age` – with HSTS active, an expired certificate makes the site **unreachable**, not just show a warning. Automate certificate renewal and monitor expiry.

### Rollout

| Step | Header | Duration | Check |
|---|---|---|---|
| 1 | `max-age=300` | a few days | site and all links work over HTTPS |
| 2 | `max-age=604800` (1 week) | 1–2 weeks | no mixed content, no HTTP-only subdomains |
| 3 | `max-age=31536000; includeSubDomains` | permanent | target state |

Before adding `includeSubDomains`, list all subdomains (intranet, devices, old services, `mta-sts`, `autodiscover` etc.) and make sure every one of them supports HTTPS – otherwise they become unreachable in browsers.

### Preload

Browsers ship a built-in list of HSTS domains (hstspreload.org), so even the very first visit is protected. Requirements: `max-age` ≥ 1 year, `includeSubDomains`, `preload`, valid HTTPS on the domain and all subdomains.

Removal from the list takes months. **Only preload when you are sure every current and future subdomain will support HTTPS** – for most SME clients, the standard header without `preload` is sufficient.

### Configuration examples

```nginx
# nginx (in the HTTPS server block)
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
```

```apache
# Apache (mod_headers, in the HTTPS virtual host)
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
```

On shared hosting or a CMS, set it via the hosting control panel, `.htaccess` (Apache) or a security plug-in; with a CDN/proxy in front, set it there.

Check:

```bash
curl -sI https://pentest-experts.com | grep -i strict-transport-security
curl -sI http://pentest-experts.com  | grep -i -E '^(HTTP|location)'     # must redirect to https
```

## 6 Checklist

- [ ] Domains registered to the client; registrar account with MFA; credentials in password manager
- [ ] Auto-renewal on, payment valid, expiry dates documented
- [ ] Transfer lock enabled; registry lock for critical domains if available
- [ ] DNSSEC enabled and DS record published
- [ ] CAA record lists all CAs in use
- [ ] HTTP redirects to HTTPS; certificate renewal automated and monitored
- [ ] HSTS `max-age=31536000; includeSubDomains` after staged rollout
- [ ] Email records configured per [email_sec.md](email_sec.md)

**References:** DNSSEC [RFC 4033](https://www.rfc-editor.org/rfc/rfc4033) · CAA [RFC 8659](https://www.rfc-editor.org/rfc/rfc8659) · HSTS [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797)
