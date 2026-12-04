# Protecting Your Own Website

| Item | Value |
|---|---|
| Version | [1.0] |
| Effective from | [DD.MM.YYYY] |
| Approved by | [Name, Management] |
| Next review | [DD.MM.YYYY] |

This guide supplements the [Information Security Policy](it_sec_policy.md) and is intended for everyone responsible for the company website – internal employees as well as commissioned agencies or IT service providers.

The technically necessary steps for a sustainable and secure web presence with a CMS (content management system) can be summarised as follows:

- clear responsibilities
- choosing the right hosting product
- a well-protected domain including email protection
- user rights and password security
- automated and tested backups
- number and quality of installed themes and plug-ins
- regular updates
- monitoring for malware, file changes and availability
- an emergency plan in case of an attack

---

## Contents

1. [Responsibilities](#1-responsibilities)
2. [Choosing the Right Hosting Product](#2-choosing-the-right-hosting-product)
3. [Protecting the Domain](#3-protecting-the-domain)
4. [User Rights and Password Security](#4-user-rights-and-password-security)
   - [4.1 Securing the Login](#41-securing-the-login)
5. [Backup](#5-backup)
6. [Number and Quality of Installed Themes and Plug-ins](#6-number-and-quality-of-installed-themes-and-plug-ins)
   - [6.1 How Do I Recognise a Trustworthy Plug-in?](#61-how-do-i-recognise-a-trustworthy-plug-in)
   - [6.2 Paid Plug-ins](#62-paid-plug-ins)
7. [Regular Updates](#7-regular-updates)
8. [Monitoring](#8-monitoring)
9. [Emergency Plan in Case of an Attack](#9-emergency-plan-in-case-of-an-attack)

---

## 1 Responsibilities

Websites usually get hacked because nobody feels responsible and they are therefore not maintained. The following points should therefore be clarified:

- It is defined who maintains the website (internal employee or external service provider) and who deputises for them.
- In the case of external support, there is a maintenance contract covering updates, backups and response times in an emergency.
- All credentials (hosting, domain, CMS, database) belong to the company and are stored in the company's password manager. The company has access itself at all times – even without the agency.
- There is up-to-date documentation: CMS version, installed themes and plug-ins, licences and their expiry dates.
- Access for agencies and service providers is removed after the end of the project or contract.
- When changing agencies or at the end of the contract, the previous service provider hands over all data, backups, licences and credentials in full. This obligation is already set out in the maintenance contract.

## 2 Choosing the Right Hosting Product

There are many hosting providers and hosting products, with widely varying prices and guaranteed services. For laypeople, it is usually not easy to find the right hosting product, as the prominently displayed figures often say little about the actual services. The following points should be considered when choosing a hosting product:

- How many visitors per day/hour are expected and what data volumes are planned (e.g. download of large files)?
- What type of application is it (small website, online shop, platform etc.)?
- How much storage space is needed (SSDs also differ in performance)?
- Server location in the EU or EEA (GDPR)
- Support: caution, there are huge differences in availability and response times.
- Guaranteed resources (traffic, CPU, RAM etc.), DDoS protection and virus scanning
- TLS certificates (HTTPS), ideally with automatic renewal; unencrypted requests are automatically redirected to HTTPS
- HSTS (HTTP Strict Transport Security) is enabled (see [Domain Security](../../domain_security/domain_sec.md#5-hsts)). Further security headers and a web application firewall (WAF) are used as needed, e.g. for online shops or customer portals.
- a PHP version still supported by the vendor and an up-to-date database, each with regular updates
- File access only via encrypted connections (SFTP or SSH); unencrypted FTP is disabled
- Automatic backups by the host including easy restoration
- A test system (staging) for checking updates and changes in advance
- The test system is password-protected, blocked for search engines and kept just as up to date as the website. Test systems that are no longer needed are deleted.
- Contracts: data processing agreement (DPA) and service level agreement (SLA)

## 3 Protecting the Domain

A hijacked or expired domain is often more serious than a hacked website: the website and email are then no longer reachable or are taken over by third parties. Without protection of the email domain, fraudsters can also send emails that appear to come from the company – a typical basis for CEO fraud and phishing.

**Domain**

- The domain is registered to the company – not to an agency or an individual employee.
- The account with the domain registrar is protected with multi-factor authentication (MFA); the credentials are stored in the company's password manager.
- Automatic renewal is enabled, the payment details are up to date and the contact address is a company address that is read regularly.
- The transfer lock (domain lock) is enabled.
- DNSSEC and a CAA record are set up.
- Changes to the DNS settings are only made by the responsible persons.

**Email**

- SPF, DKIM and DMARC are set up for every domain that sends email. DMARC is tightened step by step up to "reject"; the DMARC reports are reviewed regularly.
- MTA-STS and TLS-RPT are set up so that emails to the company are only delivered in encrypted form.
- Domains that are not used for email (e.g. additionally registered spelling variants) are configured so that no emails can be sent on their behalf.

The technical implementation is described in the guides [Domain Security](../../domain_security/domain_sec.md) and [Email Security](../../domain_security/email_sec.md).

## 4 User Rights and Password Security

Criminals frequently gain access through weak or reused passwords. The following checklist helps secure user accounts:

- use long passwords: at least 12, preferably 16 characters, or a passphrase made up of several words. Length is more important than special characters; regular changes are only necessary if misuse is suspected.
- use a different password for every user account
- every person receives their own user account; shared accounts (e.g. a shared "admin" account) are not permitted
- multi-factor authentication (MFA) is mandatory for all accounts with administrator or editor rights
- grant only the minimum necessary user rights (e.g. editor instead of administrator)
- check the list of user accounts regularly, adjust user rights if necessary and delete user accounts that are no longer needed
- manage passwords exclusively in the company's password manager

### 4.1 Securing the Login

- The number of failed login attempts is limited.
- The administration area is – where possible – only reachable from specific IP addresses or via the company VPN.
- Default user names such as "admin" are not used.
- Interfaces and features that are not needed are disabled (e.g. XML-RPC in WordPress).

## 5 Backup

Backups are an essential part of keeping damage as low as possible in the event of incidents. The following points are important for backups:

- Backups are automated and include files and database.
- The frequency may vary per web project. A daily backup at night is recommended.
- Backups are retained for at least 30 days, as attacks are often noticed late.
- Backups exist in multiple copies: at the host and additionally at least one copy independent of the host, with separate credentials.
- Automated backups are monitored (log files, error messages).
- Restoration is tested regularly, at least every six months (e.g. in the test system). A backup that has never been restored does not provide reliable security.
- A backup is created before every update.

## 6 Number and Quality of Installed Themes and Plug-ins

Plug-ins are the biggest security risk for CMS websites. People with little experience of CMS websites are often overwhelmed by the countless plug-ins and themes available. The following checklist helps with selection and quality checks:

- First and foremost, the required functionality should be provided.
- Descriptions usually provide information about the range of functions.
- Is documentation available and how detailed is it?
- Is support offered?
- Install as little as possible and only as much as absolutely necessary; deactivate and delete anything not needed.
- Obtain plug-ins and themes only from official sources (official CMS directory or the vendor's website).
- Never install "nulled" or cracked versions of paid plug-ins and themes – these very often contain malicious code.
- Check the date of the last update and compatibility with the current CMS version. Avoid plug-ins that have not been updated for a long time.
- Try out plug-ins in a test system beforehand (if possible) and observe the licence terms.

### 6.1 How Do I Recognise a Trustworthy Plug-in?

- The overall rating is good and based on many recent reviews.
- The plug-in has many active installations.
- The developer responds to criticism and bug reports.
- The developer is a company or a developer with other well-rated plug-ins or themes.
- Installation does not lead to noticeably longer loading times of the website.

### 6.2 Paid Plug-ins

- Paid plug-ins and themes usually cannot be tried out, so the points mentioned above must be checked thoroughly.
- Often (only) 12 months of updates and support are included. Licences must be renewed in good time, as expired licences usually no longer receive updates.
- Vendors are generally obliged to work according to the current state of the art and to provide functioning software.
- When plug-ins and themes are commissioned from IT companies or agencies, care should also be taken to ensure that regular maintenance is possible.

## 7 Regular Updates

CMS websites are usually hacked because they are poorly maintained or not maintained at all. A distinction must be made between security updates and feature updates.

**Security updates**

- Security updates are applied as quickly as possible, and on the same day for critical vulnerabilities.
- Automatic installation of security updates for the CMS core remains enabled.

**Checking for new updates**

Pending updates should be noticed daily. So that you don't have to check manually every day, set up notifications (e.g. via the CMS, the host or an external service). Note the following:

- Not all plug-ins and themes can be updated via the CMS backend (some developers offer updates only via their website or via GitHub, for example).
- Plug-ins and themes whose licence has expired usually receive no updates and often no update notifications either.
- Plug-ins and themes only receive updates as long as they are maintained by the developer. They must therefore be checked regularly against the criteria in [Section 6](#6-number-and-quality-of-installed-themes-and-plug-ins) – not just before installation.
- The PHP version and database must also be kept up to date. A switch to a new PHP version must be tested in the test system beforehand.

**Feature updates**

Feature updates should not be installed automatically: if an update causes an error, it is usually only noticed much later with automatic updates. Before feature updates, note the following:

- check the changelog (what changes with the update?)
- check compatibility notes
- carry out updates in a test system first (if possible)
- create a backup before the update
- carry out updates one at a time and check the website's functionality immediately
- carry out updates at a time when few visitors are using the website
- check the website in the browser's guest or private mode (caching)
- For larger feature updates, it can make sense to wait a few days, as possible bugs will have become known by then and may already have been fixed.

## 8 Monitoring

Regular scans for malware and file changes help to detect compromised websites quickly and take action. If these services are not provided by the hosting provider, the following measures can be taken:

- server-side scripts (if possible)
- external scanning services
- security plug-ins for the CMS

> **Caution:** Security plug-ins only work as long as the CMS website is technically "running". They should therefore be combined with an external service.

In addition:

- An external service monitors the website's availability (uptime monitoring) and warns in good time before the TLS certificate expires.
- All alerts go to a company address that is read regularly.

## 9 Emergency Plan in Case of an Attack

**Emergency contacts**

| Role | Name / company | Phone | Email / customer number |
|---|---|---|---|
| Responsible for the website | [Name] | [Phone] | [Email] |
| Agency / IT service provider | [Company] | [Phone] | [Email] |
| Hosting provider (support) | [Company] | [Phone] | [Customer number] |
| Domain registrar | [Company] | [Phone] | [Customer number] |
| Data protection supervisory authority | [Authority] | [Phone] | [Email / web form] |

**Procedure**

If the website has been hacked or this is suspected, proceed in the following order:

1. Inform the IT staff in charge and the person responsible for the website (contact details see above and [Information Security Policy, "Important Contacts"](it_sec_policy.md#important-contacts)).
2. Take the website offline or put it into maintenance mode.
3. Inform the hosting provider.
4. Secure log files before making any changes.
5. Identify and eliminate the cause (e.g. vulnerability in a plug-in, compromised user account).
6. Restore a clean backup from before the attack.
7. Change all passwords: CMS, hosting, database, SFTP/SSH and domain registrar. Check MFA settings.
8. Apply all updates and remove unknown user accounts, plug-ins and files.
9. Check whether personal data is affected (e.g. contact forms, customer accounts in the online shop). In this case, the personal data breach must be reported to the competent data protection supervisory authority within 72 hours; where necessary, the data subjects must also be informed.
10. Monitor the website more closely after it is back online and document the incident.
