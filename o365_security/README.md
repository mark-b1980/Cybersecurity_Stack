# Microsoft 365 security – client onboarding

How the SOC onboards a client's Microsoft 365 tenant: secure the admin access, harden identity, mail, file sharing and Teams to the IT security policy, and copy the M365 audit log into the on-site SIEM. The tenant itself stays at Microsoft. The stack only **pulls** the audit log (outbound HTTPS) – nothing from the site is sent to Microsoft.

All settings are in the client's tenant and cannot be applied from the stack. Every setting is therefore a numbered step in this README; where a PowerShell command exists it is given, so the change can be repeated and checked. Menu names in the Microsoft portals change often – if a path does not match, search for the setting name in the portal.

**Status:** the hardening steps (sections 2–6) are complete. Collecting the logs (section 7) is not automated in `elk/lib/kibana_setup.sh` yet – see `TODO.md`. Until it is, onboarding ends with the app registration in 7.1.

## Contents

- [0. Onboarding playbook](#0-onboarding-playbook)
- [1. Prerequisites](#1-prerequisites)
  - [1.1 Licences decide the method](#11-licences-decide-the-method)
  - [1.2 What to ask the client](#12-what-to-ask-the-client)
  - [1.3 Tools](#13-tools)
- [2. Admin accounts and break-glass](#2-admin-accounts-and-break-glass)
- [3. Identity: MFA and sign-in](#3-identity-mfa-and-sign-in)
  - [3.1 Authentication methods](#31-authentication-methods)
  - [3.2 Without Entra ID P1: Security Defaults](#32-without-entra-id-p1-security-defaults)
  - [3.3 With Entra ID P1: Conditional Access baseline](#33-with-entra-id-p1-conditional-access-baseline)
  - [3.4 Apps, guests and passwords](#34-apps-guests-and-passwords)
- [4. Exchange Online](#4-exchange-online)
- [5. SharePoint, OneDrive and Teams](#5-sharepoint-onedrive-and-teams)
- [6. Devices (Intune, Business Premium)](#6-devices-intune-business-premium)
- [7. Audit log to the SIEM](#7-audit-log-to-the-siem)
  - [7.1 App registration in the client tenant](#71-app-registration-in-the-client-tenant)
  - [7.2 Stack side](#72-stack-side)
  - [7.3 Client secret renewal](#73-client-secret-renewal)
- [8. Verification](#8-verification)
- [9. Offboarding](#9-offboarding)

## 0. Onboarding playbook

Work in this order. Announce the MFA change to the users at least a week before step 4 and give them the Authenticator setup guide.

| # | Step | Section |
|---|---|---|
| 1 | Collect the client data, check the licences | [1](#1-prerequisites) |
| 2 | SOC admin account, two break-glass accounts, clean up the admin roles | [2](#2-admin-accounts-and-break-glass) |
| 3 | Authentication methods: Microsoft Authenticator, no SMS / voice | [3.1](#31-authentication-methods) |
| 4 | MFA for everyone: Security Defaults **or** Conditional Access (report-only for 7 days first) | [3.2](#32-without-entra-id-p1-security-defaults) / [3.3](#33-with-entra-id-p1-conditional-access-baseline) |
| 5 | App consent, guest invitations, password expiry | [3.4](#34-apps-guests-and-passwords) |
| 6 | Exchange Online: audit log, forwarding, external tag, attachments, DKIM / DMARC, Report button | [4](#4-exchange-online) |
| 7 | SharePoint / OneDrive sharing, Teams external access | [5](#5-sharepoint-onedrive-and-teams) |
| 8 | Optional with Business Premium: Intune, LAPS, BitLocker | [6](#6-devices-intune-business-premium) |
| 9 | App registration for the audit log, credentials to the stack | [7](#7-audit-log-to-the-siem) |
| 10 | Check everything, record the result in the client documentation (asset inventory: cloud services, MFA, admin accounts) | [8](#8-verification) |

## 1. Prerequisites

### 1.1 Licences decide the method

| Licence | Identity protection | Mail protection | Devices |
|---|---|---|---|
| Business Basic / Standard (Entra ID Free) | **Security Defaults** – MFA for all, legacy auth blocked; no exceptions possible | Exchange Online Protection (EOP) | – |
| **Business Premium** (Entra ID P1) – recommended | **Conditional Access** – MFA, country block, device rules, break-glass exclusions | EOP + Defender for Office 365 Plan 1 (Safe Links, Safe Attachments, impersonation protection) | Intune, Windows LAPS, BitLocker key in Entra |
| E3 / E5 | like Business Premium (E5: P2, Defender for Office 365 Plan 2) | | |

Mixed licences: Conditional Access applies to users with a P1 licence. If only some users have Business Premium, buy Entra ID P1 for the rest, or stay with Security Defaults. Never run a tenant with neither – it would have no MFA.

### 1.2 What to ask the client

- Tenant name (`*.onmicrosoft.com`) and all mail domains.
- Licences (Microsoft 365 admin center → `Billing` → `Your products`).
- Current Global Administrators – who they are, and whether an external IT provider (CSP partner) has access (`Settings` → `Partner relationships`).
- Home countries for sign-ins – the same as `HOME_COUNTRIES` in `elk/detection_rules/custom_vars.conf`.
- Partner domains that send mail regularly (allow list for the external tag) and are allowed in Teams.
- Devices that send mail by SMTP (scanners, printers, ERP) – they need an SMTP AUTH exception or a connector ([4](#4-exchange-online)).
- Mailbox / alias for phishing reports, e.g. `phishing@pentest-experts.com`.
- Who approves exceptions (forwarding, guest access, travel countries).

### 1.3 Tools

On an admin PC (not on the stack host), PowerShell 7:

```powershell
Install-Module ExchangeOnlineManagement, Microsoft.Graph -Scope CurrentUser
Install-Module Microsoft.Online.SharePoint.PowerShell -Scope CurrentUser   # Windows PowerShell 5.1 or -UseWindowsPowerShell
Connect-ExchangeOnline -UserPrincipalName [admin@tenant.onmicrosoft.com]
Connect-MgGraph -Scopes "Policy.Read.All","Directory.Read.All"
```

Portals: Microsoft 365 admin center (`admin.microsoft.com`), Entra admin center (`entra.microsoft.com`), Defender portal (`security.microsoft.com`), Exchange admin center (`admin.exchange.microsoft.com`), SharePoint admin center, Teams admin center.

## 2. Admin accounts and break-glass

Rules: [IAM checklist](../compliance_docs/en/iam_checklist.md) – separate admin accounts, few administrators, MFA mandatory, emergency accounts ([8](../compliance_docs/en/iam_checklist.md#8-emergency-administrator-accounts-break-glass)).

1. **SOC account:** a named, cloud-only account for the SOC operator, e.g. `soc-admin@[tenant].onmicrosoft.com`. No licence, no mailbox. Use the least role that is enough (Security Administrator, Exchange Administrator, Conditional Access Administrator). Assign Global Administrator only for the onboarding and remove it afterwards. If the SOC is the client's CSP partner, use GDAP with time-limited roles instead of an account.
2. **Daily work vs. admin:** every person with an admin role has a separate cloud-only admin account (`admin-[name]@…onmicrosoft.com`) without a mailbox. Their normal account has no admin role.
3. **Global Administrators:** at most 2–4 named admin accounts plus the break-glass accounts. Check in Entra → `Roles & admins` → `Global Administrator`; remove everything else, including old accounts of former providers.
4. **Two break-glass accounts** (`breakglass1@…onmicrosoft.com`, `breakglass2@…`): cloud-only, Global Administrator, no licence, excluded from **all** Conditional Access policies, long random password. Microsoft enforces MFA for the admin portals, so give each account a **FIDO2 security key** (one key per account, kept in the safe, password in the sealed emergency envelope). Not assigned to a person, never used for daily work, tested yearly.
5. Every sign-in of a break-glass account must raise an alert ([IAM 8](../compliance_docs/en/iam_checklist.md#8-emergency-administrator-accounts-break-glass)). The SIEM does this once the audit log is connected ([7](#7-audit-log-to-the-siem)). Until then, use Entra → `Monitoring` → `Alerts` / a sign-in log alert, if the licence offers one.

## 3. Identity: MFA and sign-in

Policy: [IT security policy 16.2](../compliance_docs/en/it_sec_policy.md#162-multi-factor-authentication-mfa) – MFA for all accounts, SMS only if nothing else works.

### 3.1 Authentication methods

Entra → `Protection` → `Authentication methods` → `Policies`:

1. **Microsoft Authenticator:** enabled for all users (push with number matching and app / location context is the default).
2. **FIDO2 security key / passkeys:** enabled (break-glass accounts, admins who want it).
3. **SMS** and **Voice call:** disabled. Exception only for single users who cannot use the app – put them in a group and enable SMS only for that group.
4. **Email OTP:** only for guests (B2B), if guests are used.
5. `Registration campaign` (in `Settings`): on, Microsoft Authenticator, so users without the app are asked to set it up.

User guide: install Microsoft Authenticator → `https://aka.ms/mysecurityinfo` → `Add sign-in method` → `Microsoft Authenticator`.

### 3.2 Without Entra ID P1: Security Defaults

Entra → `Overview` → `Properties` → `Manage security defaults` → **Enabled**.

This gives MFA registration within 14 days and MFA for all users when needed (always for admins), and blocks legacy authentication. Exceptions are not possible: break-glass accounts need MFA too (FIDO2 key, [2](#2-admin-accounts-and-break-glass)), and devices that use SMTP AUTH need a connector or a third-party relay ([4](#4-exchange-online)).

Check: `Get-MgPolicyIdentitySecurityDefaultEnforcementPolicy | Select-Object IsEnabled`.

### 3.3 With Entra ID P1: Conditional Access baseline

Turn Security Defaults **off** first – they cannot run together with Conditional Access. Create the policies in Entra → `Protection` → `Conditional Access` → `Policies`. Every policy **excludes the group `CA-Exclude-BreakGlass`**, which holds the two break-glass accounts. Start each policy in **Report-only** mode, check the sign-in logs for 7 days (column `Conditional Access` → `Report-only`), then switch it to **On**.

| Name | Users | Target resources | Conditions | Grant / session |
|---|---|---|---|---|
| CA01 - All users - Require MFA | all users | all resources | – | require MFA (authentication strength "Multifactor authentication") |
| CA02 - All users - Block legacy authentication | all users | all resources | client apps: Exchange ActiveSync, other clients | block |
| CA03 - Admins - Phishing-resistant MFA | directory roles: Global, Security, Exchange, SharePoint, User, Conditional Access, Privileged Role Administrator | all resources | – | authentication strength "Phishing-resistant MFA" (or "Multifactor" until the admins have keys) · sign-in frequency 8 h |
| CA04 - All users - Block outside home countries | all users, **excluding** group `CA-Travel` | all resources | locations: any, except the named location `Home countries` (countries = `HOME_COUNTRIES`, "include unknown" off) | block |
| CA05 - All users - Block device code flow | all users | all resources | authentication flows: device code flow, authentication transfer | block |
| CA06 - All users - Secure MFA registration | all users | user action "Register security information" | locations: any, except the named location `Home countries` | block |
| CA07 - Guests - Require MFA | guest / external users | all resources | – | require MFA |

- **Travel:** add the user to `CA-Travel` with an end date in the description, and remove them after the trip. This is the same exception as `HOME_COUNTRIES` for the VPN ([ADMIN_HANDBOOK 6.4](../ADMIN_HANDBOOK.md#64-excluding-ips-hosts-and-other-false-positives)).
- **Device code flow:** if Teams Rooms or other devices that sign in by code are used, exclude their accounts from CA05.
- **Devices with SMTP AUTH:** they are legacy authentication. Use a connector or a dedicated account excluded from CA02 only ([4](#4-exchange-online)).
- With Intune ([6](#6-devices-intune-business-premium)), add later: "Require compliant or hybrid-joined device" for admins and for access from desktop clients.

### 3.4 Apps, guests and passwords

1. **User consent to apps:** Entra → `Enterprise apps` → `Consent and permissions` → `User consent settings` → **Do not allow user consent**. `Admin consent settings` → users can request admin consent → **Yes**, reviewer: the SOC admin / the client's IT. This blocks "consent phishing" (malicious apps that read the mailbox).
2. **App registrations:** Entra → `Users` → `User settings` → `Users can register applications` → **No**. `Restrict access to Microsoft Entra admin center` → **Yes**.
3. **Guest invitations:** Entra → `External Identities` → `External collaboration settings` → `Guest invite settings` → **Only users assigned to specific admin roles can invite guest users** (or "Member users and users assigned to specific admin roles", if the client works with many partners). Guest user access → **most restrictive**.
4. **Password expiry:** Microsoft 365 admin center → `Settings` → `Org settings` → `Security & privacy` → `Password expiration policy` → **never expire** (no forced change – IT security policy 5; MFA protects the account).
5. **Self-service password reset:** Entra → `Password reset` → `Properties` → **All** (methods: Authenticator, plus phone or email). The reset is logged in the audit log.
6. **Review existing apps:** Entra → `Enterprise apps` → filter `Application type: All` → check the apps with permissions such as `Mail.Read`, `Mail.ReadWrite`, `Files.ReadWrite.All`. Remove apps nobody can explain.

## 4. Exchange Online

Policy: [IT security policy 9](../compliance_docs/en/it_sec_policy.md#9-internet-applications-email-web) and [16.3](../compliance_docs/en/it_sec_policy.md#163-email-use). Background and other mail systems: [email security guide 7](../domain_security/email_sec.md#7-inbound-protection).

| # | Setting | How |
|---|---|---|
| 1 | Unified audit log on (needed for section 7 and for every investigation) | `Get-AdminAuditLogConfig \| Format-List UnifiedAuditLogIngestionEnabled` → if `False`: `Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true` (takes up to 60 min). Mailbox auditing: `Get-OrganizationConfig \| Format-List AuditDisabled` must be `False` |
| 2 | **Block automatic forwarding to external addresses** | `Set-HostedOutboundSpamFilterPolicy -Identity Default -AutoForwardingMode Off`. Approved exception: a separate outbound policy with `On` for that one mailbox, documented |
| 3 | Tag external mail | `Set-ExternalInOutlook -Enabled $true`, partners: `Set-ExternalInOutlook -AllowList @{Add="partner.test"}` ([guide](../domain_security/email_sec.md#tagging-external-mail)) |
| 4 | SMTP AUTH off (legacy password login for sending) | `Set-TransportConfig -SmtpClientAuthenticationDisabled $true`. Scanner / ERP mailbox that must still use it: `Set-CASMailbox -Identity scanner@pentest-experts.com -SmtpClientAuthenticationDisabled $false` (and exclude it from CA02). Better: a connector with the site's public IP, or Direct Send |
| 5 | **Preset security policies** – EOP and, with Business Premium, Defender for Office 365 (Safe Links, Safe Attachments, impersonation protection) | Defender portal → `Email & collaboration` → `Policies & rules` → `Threat policies` → `Preset security policies` → **Standard protection** → apply to all recipients. Impersonation protection: add the managing directors as protected users and the own domains as protected domains |
| 6 | Block dangerous attachments | anti-malware policy: common attachments filter on (part of the preset). Add: `Set-MalwareFilterPolicy -Identity Default -EnableFileFilter $true -FileTypes @{Add="iso","img","vhd","vhdx","one","js","vbs","wsf","hta","lnk"}`. Macro files (`docm`, `xlsm`, `pptm`) only with the client's agreement – Office already blocks macros in files from the internet |
| 7 | "Report" button to the phishing mailbox | Defender portal → `Settings` → `Email & collaboration` → `User reported settings` ([guide](../domain_security/email_sec.md#report-phishing-button)) |
| 8 | DKIM for every mail domain | `New-DkimSigningConfig -DomainName pentest-experts.com -Enabled $false` → `Get-DkimSigningConfig -Identity pentest-experts.com \| Format-List Selector1CNAME,Selector2CNAME` → create both CNAMEs (`selector1._domainkey`, `selector2._domainkey`) at the DNS provider → `Set-DkimSigningConfig -Identity pentest-experts.com -Enabled $true` |
| 9 | SPF, DMARC, MTA-STS | [email security guide](../domain_security/email_sec.md) – check with `domain_security/check_mail_dns.sh pentest-experts.com` |
| 10 | Shared mailboxes cannot sign in | Microsoft 365 admin center → `Users` → each shared mailbox account → `Block sign-in` |

Existing forwarding rules from before the change: `Get-Mailbox -ResultSize Unlimited | Where-Object { $_.ForwardingSmtpAddress -or $_.ForwardingAddress } | Format-Table Name,ForwardingSmtpAddress,ForwardingAddress` and inbox rules per mailbox: `Get-InboxRule -Mailbox <user> | Where-Object { $_.ForwardTo -or $_.RedirectTo -or $_.ForwardAsAttachmentTo }`. Ask the client about each one – an unknown forwarding rule is a sign of a compromised mailbox.

## 5. SharePoint, OneDrive and Teams

Policy: [IT security policy 11](../compliance_docs/en/it_sec_policy.md#11-messengers-video-conferencing-and-file-sharing) – links only to specific people, no "anyone with the link" for confidential data.

**SharePoint / OneDrive** – SharePoint admin center → `Policies` → `Sharing`:

1. External sharing: SharePoint **New and existing guests** (or **Only people in your organization** if the client never shares externally); OneDrive at the same level or lower.
2. Default link type **Specific people**, default permission **View**.
3. "Anyone" links: off. If the client needs them: expire after at most 30 days, permission View.
4. Guests must sign in with the account the invitation was sent to; guest access expires after 90 days.

```powershell
Connect-SPOService -Url https://[tenant]-admin.sharepoint.com
Set-SPOTenant -SharingCapability ExternalUserSharingOnly -DefaultSharingLinkType Direct -DefaultLinkPermission View `
              -RequireAcceptingAccountMatchInvitedAccount $true -ExternalUserExpireInDays 90
Get-SPOTenant | Select-Object SharingCapability,DefaultSharingLinkType,DefaultLinkPermission,RequireAnonymousLinksExpireInDays
```

**Teams** – Teams admin center:

1. `Users` → `External access`: **allow only specific external domains** (the partner list), or block all.
2. Same page: **People in my organization can communicate with unmanaged Teams accounts** → **Off**. Phishing via Teams chat from private accounts is a common attack.
3. `Meetings` → `Meeting policies` → `Global` → **Who can bypass the lobby**: people in my org; **Anonymous users can join a meeting**: as needed by the client.
4. Guest access (`Users` → `Guest access`): on only if the client works with guests in teams.

## 6. Devices (Intune, Business Premium)

Optional – only if the client has Business Premium and the PCs are Entra-joined (no on-premises AD). This also solves two gaps of AD-less sites in the endpoint baseline:

- **Windows LAPS with Entra ID:** Intune → `Endpoint security` → `Account protection` → LAPS policy, backup directory Entra ID. The password is then in Entra (device → `Local administrator password recovery`), and the `LAPS_EXCEPTION` of the enrollment is no longer needed ([enrollment handbook 6](../CLIENT_ENROLLMENT_HANDBOOK.md#6-local-administrator-passwords-laps-or-documented-exception)).
- **BitLocker recovery key in Entra ID:** Entra-joined devices store the key in Entra automatically when BitLocker is enabled by Intune policy (`Endpoint security` → `Disk encryption`).

Further Intune baselines (compliance policy, Defender, updates) are client projects and are not part of the standard onboarding. The SOC enrollment ([CLIENT_ENROLLMENT_HANDBOOK.md](../CLIENT_ENROLLMENT_HANDBOOK.md)) stays as it is – the agents and the baseline run on Entra-joined PCs as well.

## 7. Audit log to the SIEM

The Elastic integration **Microsoft Office 365** (package `o365`, CEL input) reads the Office 365 Management Activity API: Entra sign-ins and admin actions (`Audit.AzureActiveDirectory`), Exchange (mailbox access, inbox rules, forwarding), SharePoint / OneDrive (sharing, downloads) and Teams / general (`Audit.General`). The agent on the stack host polls the API every few minutes over outbound HTTPS. The logs are stored on site in the data stream `logs-o365.audit-default` and are kept for `LOG_RETENTION_DAYS`, like all other logs.

Full Entra sign-in logs (with Conditional Access details, non-interactive sign-ins) need an Azure Event Hub (Azure costs, Entra ID P1) and are not part of the standard. The audit log contains the interactive sign-ins (`UserLoggedIn`, `UserLoginFailed`), which is enough for the detection rules.

### 7.1 App registration in the client tenant

In the client's tenant, as Global Administrator (or Application Administrator + Privileged Role Administrator for the consent):

1. Entra → `App registrations` → `New registration`: name `SOC SIEM - audit log reader`, **Accounts in this organizational directory only**, no redirect URI → `Register`.
2. `Overview`: note the **Application (client) ID** and the **Directory (tenant) ID**.
3. `Certificates & secrets` → `New client secret`: description `SOC SIEM`, expiry **24 months**. Copy the **value** right away – it is shown only once. Enter the expiry date in `EXPIRY_DATES` of `elk/detection_rules/custom_vars.conf` (e.g. `m365-<client>-secret=2028-12-01`) – the expiry hunt alerts 30 / 14 / 7 days before ([ELK README 7.11](../elk/README.md#711-hunt-expiry-dates-certificates-domains-secrets), renewal: [7.3](#73-client-secret-renewal)).
4. `API permissions` → `Add a permission` → **Office 365 Management APIs** → **Application permissions** → `ActivityFeed.Read` (and `ActivityFeed.ReadDlp` if the client uses DLP policies). Keep the default Microsoft Graph permission `User.Read`.
5. `Grant admin consent for [tenant]` → **Yes**. The status column must show green ticks.
6. Check that the unified audit log is on ([4](#4-exchange-online), step 1). The integration subscribes to the content types by itself on its first run.

Pass the three values to the stack host over a secure channel (the password manager, never by e-mail). They belong in `elk/.env` only – never in the repository.

### 7.2 Stack side

**Not automated yet** (`TODO.md`). Target design, so that the setup is code like all other Kibana configuration:

- `elk/.env`: `O365_TENANT_ID`, `O365_CLIENT_ID`, `O365_CLIENT_SECRET` (empty = M365 not used at this site). `elk/initial_setup.sh` asks for them, and they can be added later.
- `elk/lib/kibana_setup.sh`: if they are set, add the integration `o365` (CEL input, content types `Audit.AzureActiveDirectory`, `Audit.Exchange`, `Audit.SharePoint`, `Audit.General`, plus `DLP.All` if used) to the **Fleet Server policy**, whose agent already runs on the stack host. Also create the data view `Microsoft 365`. When the secret changes, `./restart.sh` updates it.
- `elk/detection_rules/enabled_tags.conf`: enable `Data Source: Microsoft 365` and `Data Source: Microsoft 365 Audit Logs` once data arrives (prebuilt rules: new inbox forwarding rule, mailbox permission changes, MFA disabled, suspicious OAuth consent, impossible travel, mass download …).
- Own rules (`pentest-experts-com-m365.ndjson`): break-glass sign-in (site value `M365_BREAKGLASS_ACCOUNTS`), sign-in from outside `HOME_COUNTRIES`, new external forwarding, Conditional Access / Security Defaults changed.
- `elk/README.md` "Logging sources" and `ADMIN_HANDBOOK.md` get the new source when this is built.

### 7.3 Client secret renewal

The secret expires after 24 months, and then log collection stops. The integration shows `Degraded` in Fleet. About a month before expiry:

1. Create a new secret in the same app registration ([7.1](#71-app-registration-in-the-client-tenant), step 3).
2. Put it into `elk/.env` (`O365_CLIENT_SECRET`) → `cd elk && ./restart.sh`.
3. Check that new events arrive (data view `Microsoft 365`), then delete the old secret in the app registration.

## 8. Verification

Run this after the onboarding, and yearly with the access review.

| Check | Expected |
|---|---|
| Entra → `Roles & admins` → Global Administrator | 2–4 named admin accounts + 2 break-glass, no former providers |
| Entra → `Users` → `Per-user MFA` | all **Disabled** (MFA comes from Security Defaults / Conditional Access; per-user MFA conflicts with it) |
| Entra → `Authentication methods` → `User registration details` | every active user has Microsoft Authenticator (or a key) registered |
| Conditional Access (P1) | CA01–CA07 **On**, break-glass group excluded everywhere; sign-in logs show no unexpected `Failure` |
| `Get-MgPolicyIdentitySecurityDefaultEnforcementPolicy` (no P1) | `IsEnabled: True` |
| `Get-AdminAuditLogConfig` / `Get-OrganizationConfig` | `UnifiedAuditLogIngestionEnabled: True` / `AuditDisabled: False` |
| `Get-HostedOutboundSpamFilterPolicy Default \| Format-List AutoForwardingMode` | `Off` |
| `Get-TransportConfig \| Format-List SmtpClientAuthenticationDisabled` | `True` |
| `Get-DkimSigningConfig` | `Enabled: True` for every mail domain |
| `domain_security/check_mail_dns.sh <domain>` | SPF, DKIM, DMARC `p=reject` (or the agreed step towards it) |
| Defender portal → `Secure Score` | record the score in the client documentation; open items are either fixed or accepted with a reason |
| Fleet → agent on the stack host → integration `o365` (after 7.2) | `Healthy`, events in `logs-o365.audit-default` within 30 minutes |

Record the result in the client's asset inventory (cloud services table: service, administrator accounts, MFA enabled) and in the exceptions list (forwarding, SMTP AUTH, SMS, travel).

## 9. Offboarding

When the SOC contract ends or the tenant is no longer used:

1. Delete the app registration `SOC SIEM - audit log reader` (this also removes its secret and consent).
2. Delete or disable the SOC admin account; end GDAP relationships.
3. Hand the break-glass keys and envelopes to the client and change the passwords together.
4. On the stack: remove `O365_*` from `elk/.env` → `./restart.sh` (removes the integration). The collected logs expire with `LOG_RETENTION_DAYS`.
