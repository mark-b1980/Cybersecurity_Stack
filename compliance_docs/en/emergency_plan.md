# Emergency Plan

| Item | Value |
|---|---|
| Version | [1.0] |
| As of | [DD.MM.YYYY] |
| Approved by | [Name, Management] |
| Next review | [DD.MM.YYYY] |

This emergency plan supplements the [Information Security Policy](it_sec_policy.md). Terms such as "IT staff in charge" are defined there. The [Emergency Log](emergency_log.md) is used to document an emergency.

> **Important:** This emergency plan must be kept in **printed** form – by every member of the emergency team and at the emergency site. In the event of a cyber attack or IT outage, the electronic version may not be accessible. After every change, the printed copies must be replaced.

---

## Contents

1. [Objective](#1-objective)
2. [Scope](#2-scope)
3. [Emergency Team](#3-emergency-team)
4. [Alerting and Communication](#4-alerting-and-communication)
5. [Resources](#5-resources)
   - [5.1 Systems and Applications](#51-systems-and-applications)
   - [5.2 Documents](#52-documents)
   - [5.3 Special Resources](#53-special-resources)
   - [5.4 Passwords and Tokens](#54-passwords-and-tokens)
   - [5.5 Supplier Services](#55-supplier-services)
6. [Emergency Measures](#6-emergency-measures)
   - [6.1 Measures in Case of (Temporary) Unavailability of IT Systems](#61-measures-in-case-of-temporary-unavailability-of-it-systems)
   - [6.2 Measures in Case of Data Loss](#62-measures-in-case-of-data-loss)
   - [6.3 Measures in Case of Complete Loss of the Site](#63-measures-in-case-of-complete-loss-of-the-site)
   - [6.4 Measures in Case of Other Incidents](#64-measures-in-case-of-other-incidents)
   - [6.5 Measures in Case of a Cyber Attack](#65-measures-in-case-of-a-cyber-attack)
7. [Important Contact Details](#7-important-contact-details)
   - [7.1 IT and Security](#71-it-and-security)
   - [7.2 Authorities](#72-authorities)
   - [7.3 Customers](#73-customers)
   - [7.4 Suppliers](#74-suppliers)
   - [7.5 Partners](#75-partners)

---

## 1 Objective

The objective of this emergency plan is to create the necessary conditions for restoring all of the company's essential, critical business activities. With the help of this emergency plan, all members of the emergency team should be able to resume business operations after an emergency or, using workarounds, carry out the necessary activities in such a way that the minimum operational requirements are met.

This emergency plan must be updated at least once a year and then checked for suitability and feasibility in a practical test.

**Conducting the practical test**

The practical test can be carried out as a tabletop exercise: the emergency team works through a realistic scenario together, e.g. "On Monday morning all files are encrypted and a ransom note is displayed". The following are checked in particular:

- Are all contact details up to date and reachable?
- Is the emergency plan available in printed form, and does everyone know where?
- Does every member of the emergency team know what to do?
- Does restoring from the backup work within the intended time?
- Do the communication channels work if email and the telephone system fail?

Results and identified improvements are documented and incorporated into the emergency plan.

In addition, a debriefing is held after every actual emergency and the emergency plan is amended if necessary.

## 2 Scope

*Brief description of the company's essential business activities to which this emergency plan applies (concise and in bullet points, no description of detailed activities).*

For example:

- Customer support
- Sales
- Accounting
- Reporting
- …

## 3 Emergency Team

| Role | Name | Task in an emergency | Mobile phone | Second phone number |
|---|---|---|---|---|
| Crisis manager | [Name] | declares the emergency, makes decisions, external communication | [Phone] | [Phone] |
| Deputy crisis manager | [Name] | deputises for the crisis manager | [Phone] | [Phone] |
| IT staff in charge | [Name] | technical coordination, contact with IT and DFIR service providers | [Phone] | [Phone] |
| Communication | [Name] | informs employees, customers and partners as directed by the crisis manager | [Phone] | [Phone] |
| Emergency team member | [Name] | [Task] | [Phone] | [Phone] |

## 4 Alerting and Communication

**Declaring an emergency**

The crisis manager or, in their absence, their deputy decides whether an emergency exists. If in doubt, it is better to declare an emergency too early than too late. Every employee reports anything unusual to the IT staff in charge without delay (see [Information Security Policy, Section 23](it_sec_policy.md#23-reporting-security-incidents-and-error-culture)).

**Reporting chain**

1. Whoever notices an incident immediately informs the IT staff in charge or their line manager by phone.
2. The IT staff in charge inform the crisis manager.
3. The crisis manager declares an emergency if appropriate and alerts the emergency team and – depending on the incident – the DFIR service provider and the cyber insurer.
4. The emergency team informs the employees about the next steps.
5. The crisis manager decides whether and when customers, partners and authorities are informed.

From the moment the emergency is declared, an [Emergency Log](emergency_log.md) is kept.

**Communication channels during an IT outage**

- Alerting is done by phone via mobile phones – not by email, as the email system may be down or compromised.
- The contact details from [Section 3](#3-emergency-team) and [Section 7](#7-important-contact-details) are available in printed form.
- Fallback channel if telephony does not work: [e.g. SMS or an approved messenger group on the company phones].
- Meeting point for the emergency team if no connection is possible: [Location].

**External communication**

- Information to customers, partners, the media and authorities is provided exclusively by the crisis manager or a person appointed by them.
- Employees do not provide any information about the incident and do not publish anything about it, including on social networks.
- Message templates for informing employees and customers should be prepared in advance so that information can be provided quickly and consistently in an emergency.

**Ending the emergency and returning to normal operations**

Only the crisis manager or, in their absence, their deputy declares the end of the emergency. Prerequisites are:

- The critical systems from [Section 5.1](#51-systems-and-applications) have been restored and are working.
- The restored data has been checked for completeness; missing data has been recorded and its re-entry organised.
- In the case of a cyber attack: the cause has been found and eliminated, and the DFIR service provider has approved the systems.

The following applies to the return to normal operations:

1. The crisis manager declares the end of the emergency and records the time and justification in the emergency log.
2. The emergency team informs the employees and, where applicable, customers and partners.
3. Bridging emergency activities (e.g. paper forms) are ended and the data recorded during them is entered into the systems.
4. The IT staff in charge monitor the systems more closely in the following weeks.
5. A debriefing takes place at the latest two weeks after the end of the emergency: what went well, what did not? The results are incorporated into this emergency plan.

## 5 Resources

### 5.1 Systems and Applications

*List all systems that are absolutely required even in emergency operation:*

- *Recovery order: In which order are the systems restored? Take dependencies into account (e.g. the point-of-sale system requires internet access).*
- *Required availability after: What is the maximum time the system may be down?*
- *Maximum tolerable data loss: What is the maximum amount of data that may be lost? This determines how often the backup must run – with "1 day", at least daily.*

| Order | System / application | Required availability after | Maximum tolerable data loss |
|---|---|---|---|
| 1 | *Example:* Internet access and telephone | 1 hour | – |
| 2 | *Example:* Point-of-sale system / card terminal | 1 hour | 1 day |
| 3 | *Example:* Email | 4 hours | 1 day |
| 4 | *Example:* Order management / ERP | 4 hours | 1 day |
| 5 | *Example:* File storage (network drive or company cloud) | 8 hours | 1 day |
| 6 | *Example:* Website / online shop | 24 hours | 1 week |
| 7 | *Example:* Accounting and payroll | 3 days (or before the next payroll run) | 1 day |
| [No.] | [System] | [Time] | [Time] |

*Adjust the example values to your own needs or delete them. The maximum tolerable data loss must match the backup frequency in the [Backup Concept](backup_concept.md).*

### 5.2 Documents

*List in bullet points all documents required for day-to-day business or in the longer term. If these are stored at the main site, a total loss of the paper documents must be assumed in the worst case. All documents listed here must therefore be scanned and accessible electronically at the alternative site.*

For example:

- Rental, leasing and insurance contracts (including the cyber insurance policy document)
- Important customer and supplier contracts
- Articles of association, commercial register extract (AT: Firmenbuchauszug; DE: Handelsregisterauszug), trade licence (AT: Gewerbeberechtigung; DE: Gewerbeanmeldung)
- Employment contracts and personnel records
- Accounting and tax records that must be retained
- Software contracts and licence keys
- IT documentation (e.g. network diagram, list of devices and accounts)
- Certificates, inspection reports and official permits

### 5.3 Special Resources

*List in bullet points all other resources that are indispensable for business processes. All resources listed here must be stored at the alternative site or be easy to replace.*

For example:

- Company stamp, forms, delivery note and invoice pads for paper-based processing
- Spare notebook or spare PC
- Mobile internet access (e.g. LTE/5G router or hotspot via the company phone)
- Bank cards and devices for authorising payments
- Signature card for the cash register (AT) or TSE of the cash register (DE)
- Keys and access cards
- Special machines, tools or label printers

### 5.4 Passwords and Tokens

*Ensure that all passwords required for the systems are stored in a secure place (e.g. in the password manager). List any special requirements here.*

For example:

- Emergency access to the password manager
- Administrator access to servers, routers, firewall and Wi-Fi
- Recovery keys for disk encryption
- Recovery codes and hardware tokens for multi-factor authentication
- Access to online banking and government portals – Austria: FinanzOnline, Unternehmensserviceportal (USP), ELDA; Germany: ELSTER, sv.net
- Access to domain, hosting and website
- Access to cloud services (e.g. email, company cloud, backup)

**Emergency envelope**

In case the password manager is not accessible or the responsible persons are unavailable, the most important credentials are deposited in a sealed emergency envelope:

- Contents: in particular the emergency access to the password manager, the credentials of the emergency administrator accounts (see [Identity and Access Management, Section 8](iam_checklist.md#8-emergency-administrator-accounts-break-glass)), the recovery keys for disk encryption and the recovery codes for multi-factor authentication of the most important accounts.
- Storage: in a safe or bank safe deposit box, separate from the main site or fire-protected.
- Access: only by the crisis manager or management. Every opening is documented; afterwards the affected credentials are changed and the envelope is renewed.
- Currency: The envelope is renewed whenever any of the credentials it contains changes.

### 5.5 Supplier Services

*Describe here which supplier services are absolutely required even in an emergency. These can be internal or external suppliers.*

For example:

- Internet and telephone provider
- Power supply
- IT service provider
- Cloud and hosting providers (e.g. for email, website, backup)
- Tax advisor or payroll service
- Bank and payment service providers (e.g. card terminal)
- Parcel and logistics services
- Suppliers of important raw materials or goods

## 6 Emergency Measures

### 6.1 Measures in Case of (Temporary) Unavailability of IT Systems

*Describe here the possible problems caused by a temporary unavailability of the IT systems.*

Furthermore, describe the technical measures used to restore IT systems after a partial or total loss:

- procurement of hardware, if necessary
- installation and configuration of the operating systems
- installation of the application software
- restoration of data from the backup (see [Backup Concept](backup_concept.md))

Until all systems are available again, bridging emergency activities must be carried out to cover the most important day-to-day tasks – e.g. processing by phone, falling back on paper forms or similar. These emergency activities must cover all systems listed in [Section 5.1](#51-systems-and-applications).

| Problem caused by business interruption | Cause | Impact | Measures / workarounds | Time requirement |
|---|---|---|---|---|
| *Example:* Payments cannot be booked electronically | Payment system not available | Customer orders cannot be processed | Record on paper and enter later once the system is available again | Start within 2 hours of the start of the emergency |
| [Problem] | [Cause] | [Impact] | [Measures] | [Time] |
| [Problem] | [Cause] | [Impact] | [Measures] | [Time] |

*Delete the example and record your own problems and workarounds.*

### 6.2 Measures in Case of Data Loss

*Describe here the technical measures used to restore data after a partial or total loss (e.g. after a ransomware attack).* The following applies:

- If a cyber attack is the cause, restoration only takes place after approval by the DFIR service provider (see [Section 6.5](#65-measures-in-case-of-a-cyber-attack)).
- Rebuild the systems (if necessary).
- Before restoring, check whether the backup is complete and free of malware. Attackers are often in the system for weeks before the actual attack; use an older backup if necessary.
- Restore the data from the backup (tapes, hard drives, cloud storage etc.) in the order given in [Section 5.1](#51-systems-and-applications).
- After restoration, check the functionality and completeness of the data.
- Record which data has been missing since the last backup and organise its re-entry (e.g. from emails, paper receipts or by asking customers and suppliers).

### 6.3 Measures in Case of Complete Loss of the Site

If the main site is unavailable (e.g. due to a fire), the emergency site must be visited without delay on the decision of the crisis manager (address: [Address]). This only applies to the designated members of the emergency team. All other employees are asked to go home and remain available by phone for further instructions.

The emergency workstations are located on [floor], room [room], at the emergency site (address: [Address]).

If there is no dedicated emergency site, the emergency team works – as far as possible – from home using company devices (see [Information Security Policy, Section 15](it_sec_policy.md#15-working-from-home-and-remote-access-vpn)).

*Describe here all activities to be carried out immediately after moving into the emergency site.*

For example: informing customers and business partners

### 6.4 Measures in Case of Other Incidents

*Describe here other emergencies that could be relevant for the company and how to proceed in each case.*

For example: data theft, burglary, fire, prolonged power outage, absence of key employees, …

[Section 6.5](#65-measures-in-case-of-a-cyber-attack) applies to cyber attacks.

### 6.5 Measures in Case of a Cyber Attack

In a cyber attack, every minute counts. At the same time, hasty measures can destroy evidence or increase the damage. Therefore, proceed in the following order.

**Immediate measures**

1. Stay calm and do not delete anything.
2. Disconnect affected devices from the network (unplug the network cable, switch off Wi-Fi), but do not shut them down – this preserves important evidence.
3. Inform the IT staff in charge and the crisis manager immediately by phone – not by email, as the email system may be affected.
4. Inform the DFIR service provider (digital forensics and incident response) immediately by phone so that they can carry out the forensic investigation and support the further steps (contact see [Section 7.1](#71-it-and-security)). Until then, do not clean up, delete or rebuild any systems, as evidence would otherwise be lost.
5. If there is a cyber insurance policy, inform the insurer before taking further measures. Many insurers require early involvement.
6. Start the [Emergency Log](emergency_log.md): what was noticed when, who did what? Photograph ransom notes and error messages.

**Further procedure**

- Determine the extent together with the DFIR service provider: which devices, user accounts and data are affected, and how did the attackers get in?
- Change all affected passwords from a secure, unaffected device – starting with email, administrator accounts and online banking.
- Only restore systems once the DFIR service provider has found the cause and it has been eliminated. Only restore verified, clean backups (see [Section 6.2](#62-measures-in-case-of-data-loss)).
- Check reporting obligations:
  - If personal data is affected, the incident must be reported to the competent data protection supervisory authority without undue delay and at the latest within 72 hours (Austria: Datenschutzbehörde; Germany: the data protection supervisory authority of the respective federal state).
  - If the personal data breach is likely to result in a high risk to the data subjects (e.g. stolen credentials, bank or health data), the data subjects must also be informed without undue delay (Art. 34 GDPR). The notification describes in clear and plain language what happened, the likely consequences, the measures taken and what the data subjects can do themselves (e.g. change passwords).
  - If the company falls under the NIS 2 implementation (Austria: NISG 2026; Germany: NIS 2 Implementation Act or BSI Act), significant security incidents must be reported in stages: early warning within 24 hours at the latest, incident notification within 72 hours, final report after one month. In Austria, the report goes to the competent computer security incident response team (CSIRT); in Germany, to the BSI.
- File a report with the police:
  - Austria: any police station or the reporting office against-cybercrime@bmi.gv.at
  - Germany: any police station or the Central Cybercrime Contact Point (ZAC) for businesses at the State Criminal Police Office (LKA) of the respective federal state
- Inform affected customers and partners. External communication is handled exclusively by the crisis manager (see [Section 4](#4-alerting-and-communication)).
- After completion, debrief the incident and amend this emergency plan if necessary.

**Typical cases and additional measures**

*Ransomware* – files can no longer be opened, a ransom note is displayed:

- Disconnect all devices from the network, not just the first affected one.
- Disconnect backups from the network immediately so that they are not encrypted as well.
- Do not pay a ransom or contact the extortionists without first consulting the DFIR service provider, the insurer and the police.

*Compromised email account* – contacts receive strange emails, there are unknown forwarding rules or sent messages:

- Change the password, sign out all active sessions and check multi-factor authentication.
- Check forwarding and inbox rules and delete unknown entries.
- Warn contacts not to open any links or attachments from the suspicious emails.

*Fraudulent bank transfer (CEO fraud, fake invoice)* – a payment was made to the wrong account:

- Call the bank immediately and have the transfer recalled. The faster you act, the greater the chance of getting the money back.
- File a report with the police.
- Inform the real supplier or business partner via a known phone number.

*Phishing link clicked or credentials entered:*

- Change the affected password immediately.
- Inform the IT staff in charge and have the device checked.

*Hacked website:*

- Proceed according to the emergency plan in the guide [Protecting Your Own Website](web_sec_checklist.md#9-emergency-plan-in-case-of-an-attack).

## 7 Important Contact Details

*Record here all important contact details (name, phone number, email address, postal address) needed in an emergency and for business operations. It must be assumed that this data will be available neither on paper nor electronically in the event of a total loss of the main site or a cyber attack. It must therefore be printed and kept available at all times by the members of the emergency team and at the emergency site. The internal contacts are also listed in the [Information Security Policy under "Important Contacts"](it_sec_policy.md#important-contacts).*

### 7.1 IT and Security

| Role | Company / name | Phone (including outside business hours) | Email | Customer / contract number |
|---|---|---|---|---|
| DFIR service provider | [Company] | [Phone] | [Email] | [Number] |
| IT service provider / IT staff in charge | [Company] | [Phone] | [Email] | [Number] |
| Cyber insurance (claims notification) | [Company] | [Phone] | [Email] | [Policy number] |
| Bank (emergency and card blocking number) | [Bank] | [Phone] | [Email] | [Customer number] |
| Hosting provider | [Company] | [Phone] | [Email] | [Customer number] |
| Domain registrar | [Company] | [Phone] | [Email] | [Customer number] |
| Internet and telephone provider | [Company] | [Phone] | [Email] | [Customer number] |

### 7.2 Authorities

*Delete the country that does not apply and fill in the placeholders for your own federal state.*

| Authority | Country | Phone | Email / website | Note |
|---|---|---|---|---|
| Police emergency number | Austria | 133 | – | in case of acute danger |
| Police emergency number | Germany | 110 | – | in case of acute danger |
| Cybercrime reporting office of the Federal Ministry of the Interior | Austria | – | against-cybercrime@bmi.gv.at | criminal complaint |
| Central Cybercrime Contact Point (ZAC), LKA [federal state] | Germany | [Phone] | [Email] | criminal complaint and advice for businesses |
| Datenschutzbehörde (data protection authority) | Austria | [Phone] | www.dsb.gv.at | reporting of personal data breaches |
| Data protection supervisory authority [federal state] | Germany | [Phone] | [Website] | reporting of personal data breaches |
| Competent CSIRT | Austria | [Phone] | [Email] | only for entities under NISG 2026 |
| Federal Office for Information Security (BSI) | Germany | [Phone] | [Reporting portal] | only for entities under the NIS 2 Implementation Act |
| [Authority] | | | | |

### 7.3 Customers

| Company | Name | Phone | Email | Address | Note |
|---|---|---|---|---|---|
| [Company] | | | | | |
| | | | | | |
| | | | | | |

### 7.4 Suppliers

| Company | Name | Phone | Email | Address | Note |
|---|---|---|---|---|---|
| [Company] | | | | | |
| | | | | | |
| | | | | | |

### 7.5 Partners

| Company | Name | Phone | Email | Address | Note |
|---|---|---|---|---|---|
| [Company] | | | | | |
| | | | | | |
| | | | | | |
