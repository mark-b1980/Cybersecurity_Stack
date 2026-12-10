# Information Security Policy

| Item | Value |
|---|---|
| Version | [1.0] |
| Effective from | [DD.MM.YYYY] |
| Approved by | [Name, Management] |
| Next review | [DD.MM.YYYY] |

This policy is reviewed at least once a year and amended as required.

This policy constitutes binding instructions for all employees of **[COMPANY NAME]** (hereinafter "the company") and its affiliated companies who, in the course of their employment, use the IT infrastructure and IT systems to carry out business processes.

For the purposes of this policy, the IT staff in charge are the persons commissioned by the company to manage its IT – internal employees or an external IT service provider.

**Mistakes can happen to anyone.** What matters is reporting them immediately – anyone who does so has nothing to fear (see [Section 23](#23-reporting-security-incidents-and-error-culture)).

## Important Contacts

Security incidents and suspected incidents should be reported by phone wherever possible.

| Role | Name | Phone | Email |
|---|---|---|---|
| IT staff in charge | [Name] | [Phone] | [Email] |
| Deputy / emergencies outside business hours | [Name] | [Phone] | [Email] |
| Management | [Name] | [Phone] | [Email] |
| Data protection contact | [Name] | [Phone] | [Email] |

## Related Documents

This policy is supplemented by the following documents:

| Document | Content | Audience |
|---|---|---|
| [Emergency Plan](emergency_plan.md) | Procedure for outages, data loss and cyber attacks | Emergency team, management |
| [Emergency Log](emergency_log.md) | Template for documenting an emergency | Emergency team |
| [Identity and Access Management](iam_checklist.md) | Granting, reviewing and revoking access rights | IT staff in charge, line managers |
| [Backup Concept](backup_concept.md) | Scope, procedure and testing of backups | IT staff in charge |
| [Asset Inventory](asset_inventory.md) | Register of all IT devices, software and online services | IT staff in charge |
| [Vulnerability and Patch Management](patch_management.md) | Detecting and fixing security vulnerabilities | IT staff in charge |
| [Protecting Your Own Website](web_sec_checklist.md) | Securing the website, domain and email domain | Persons responsible for the website |

---

## Contents

1. [Classification of Information](#1-classification-of-information)
2. [Secure Handling of Personal Data](#2-secure-handling-of-personal-data)
3. [Hardware](#3-hardware)
   - [3.1 Computers and Mobile Devices](#31-computers-and-mobile-devices)
   - [3.2 Network Connection](#32-network-connection)
4. [Software](#4-software)
   - [4.1 Software Procurement](#41-software-procurement)
   - [4.2 Software Installation](#42-software-installation)
   - [4.3 Updates](#43-updates)
5. [Passwords and User Accounts](#5-passwords-and-user-accounts)
6. [Joiners, Movers and Leavers](#6-joiners-movers-and-leavers)
7. [Leaving the Workplace and Clean Desk](#7-leaving-the-workplace-and-clean-desk)
8. [Access and Visitors](#8-access-and-visitors)
9. [Internet Applications (Email, Web)](#9-internet-applications-email-web)
   - [9.1 Malware Protection (Firewall/Antivirus)](#91-malware-protection-firewallantivirus)
   - [9.2 Acceptable Use](#92-acceptable-use)
10. [Artificial Intelligence (AI)](#10-artificial-intelligence-ai)
11. [Messengers, Video Conferencing and File Sharing](#11-messengers-video-conferencing-and-file-sharing)
12. [Storage/Transfer Media](#12-storagetransfer-media)
13. [Data Storage/Backup](#13-data-storagebackup)
14. [Email Archiving](#14-email-archiving)
15. [Working from Home and Remote Access (VPN)](#15-working-from-home-and-remote-access-vpn)
16. [Protective Measures](#16-protective-measures)
    - [16.1 Video Surveillance](#161-video-surveillance)
    - [16.2 Multi-Factor Authentication (MFA)](#162-multi-factor-authentication-mfa)
    - [16.3 Email Use](#163-email-use)
    - [16.4 Social Engineering/CEO Fraud](#164-social-engineeringceo-fraud)
    - [16.5 Logging and Vulnerability Scans](#165-logging-and-vulnerability-scans)
17. [Printing and Scanning Documents](#17-printing-and-scanning-documents)
18. [Disposal of Documents and Storage Media](#18-disposal-of-documents-and-storage-media)
19. [Production Records](#19-production-records)
20. [Auditing/Review](#20-auditingreview)
21. [Application to Mobile Phones](#21-application-to-mobile-phones)
22. [Training and Awareness](#22-training-and-awareness)
23. [Reporting Security Incidents and Error Culture](#23-reporting-security-incidents-and-error-culture)
24. [Consequences of Non-Compliance](#24-consequences-of-non-compliance)

---

## 1 Classification of Information

All information in the company is assigned to one of three protection levels. If in doubt, choose the higher level.

| Level | Meaning | Examples |
|---|---|---|
| Public | May be viewed by anyone. | Website, brochures, published price lists |
| Internal | Intended for employees only; disclosure causes minor damage. | Internal procedures, phone lists, duty rosters |
| Confidential | For authorised persons only; disclosure can cause considerable damage. | Personal data, customer data, contracts, cost calculations, salaries, credentials |

Where this policy refers to confidential information, the "Confidential" level is meant. Personal data is always confidential (see [Section 2](#2-secure-handling-of-personal-data)).

## 2 Secure Handling of Personal Data

Personal data is any information relating to an identified or identifiable natural person – e.g. name, address, email address, phone number, date of birth, personnel number or IP address.

**Special categories of personal data** are information about:

- racial or ethnic origin
- political opinions
- religious or philosophical beliefs
- trade union membership
- health (e.g. sick notes, diagnoses, disabilities)
- sex life and sexual orientation
- genetic data
- biometric data for the purpose of uniquely identifying a person (e.g. fingerprint, facial recognition)
- criminal convictions and offences (e.g. criminal record certificates)

This data may only be processed or disclosed to third parties with the explicit written consent of the data subject or where permitted by law.

**Also to be treated as strictly confidential** is data whose misuse could cause considerable harm to the data subject:

- financial data (e.g. account number/IBAN, credit card data, salary, wage garnishments)
- ID and identification numbers (e.g. social security number, ID card or passport number, tax number)
- credentials (e.g. user names and passwords)
- location and movement data (e.g. GPS data from company vehicles)
- personnel records (e.g. appraisals, warnings)

This data may only be made accessible to persons who need it for their work. It may only be stored and transmitted in encrypted form (see [Section 12](#12-storagetransfer-media)).

## 3 Hardware

Without exception, only IT systems that have been procured by the company's IT staff in charge, or whose commissioning has been approved in writing in advance by the IT staff in charge, may be operated on the company network. The operation of non-company hardware is expressly prohibited without exception. Hardware may only be handed over or redistributed among employees by, or after written approval from, the IT staff in charge. This also includes re-plugging and unplugging network cables. The IT staff in charge must document such measures in a traceable manner in the [Asset Inventory](asset_inventory.md) (e.g. device, employee, date). Disconnecting a device from the network when malware is suspected is exempt from this (see [Section 23](#23-reporting-security-incidents-and-error-culture)).

### 3.1 Computers and Mobile Devices

For all computers (notebooks and desktop PCs) and mobile devices, employees must exercise due care to ensure that the device – in the office, when working from home and when travelling – is stored securely, protected against theft and cannot be used by unauthorised persons. At trade fairs, events and similar publicly accessible places, notebooks must be secured with a notebook lock. Devices must not be left visible in a car or lying unattended in a hotel room.

All computers (notebooks and desktop PCs) and all mobile devices (e.g. smartphones, tablets) must be fully encrypted. Encryption is set up by the IT staff in charge and must not be disabled.

Notebooks and tablets are additionally protected by a **start-up PIN** (pre-boot authentication, at least 6 digits) that must be entered before the operating system starts. Without this PIN the disk of a stolen device unlocks itself up to the login screen. The start-up PIN is set during setup, must be kept secret, must not be written down on the device or in its bag, and must differ from the login PIN or password. Desktop PCs in locked offices do not need a start-up PIN. The recovery keys are kept by the IT staff in charge (see [Emergency Plan](emergency_plan.md)); they are only handed out after a call-back.

All computers – notebooks as well as desktop PCs – must lock automatically after no more than 15 minutes of inactivity and may only be unlocked by entering the password. Smartphones and tablets must be protected by a lock code (PIN or password) and must also lock automatically. Tools that prevent automatic locking are expressly prohibited. These include in particular so-called mouse jigglers as well as programs or settings with the same effect.

Theft, loss or damage of a device must be reported to the IT staff in charge by phone without delay.

The use of private cloud storage for company data is prohibited. The use of private mobile devices for business purposes (also known as BYOD – *bring your own device*) is prohibited in principle. To ensure compliance, the company carries out regular network scans/inventories.

### 3.2 Network Connection

Connecting hardware to the network is only permitted with the prior express approval of the IT staff in charge. Connecting or disconnecting hardware to or from the network on one's own is strictly prohibited. This also and in particular applies to guests' notebooks, which must use the guest Wi-Fi where available.

## 4 Software

### 4.1 Software Procurement

All software is procured exclusively by the IT staff in charge after approval by the line manager. Appropriate software licences are required for the use of software in all areas of the company. The company prohibits in all cases the use of software not acquired through the above procurement process and of software without a valid licence.

### 4.2 Software Installation

Employees are not given system privileges to install software on the devices they use. In exceptional cases, the IT staff in charge may grant such a privilege after approval by the line manager. In any case, software may only be installed with express approval.

Employees with local administrator rights receive two separate user accounts: an administrator account, which may only be used for administrative tasks (e.g. software installations), and a standard account without administrator rights for day-to-day work. Performing day-to-day work – in particular email and internet use – with the administrator account is prohibited.

The use of software (including running applications without installation) that has not been reviewed and approved by the IT staff in charge is prohibited.

### 4.3 Updates

Operating systems, programs and apps are updated regularly, as updates close security vulnerabilities. Updates are installed automatically or by the IT staff in charge. Employees must not permanently postpone or block updates. If a device requests a restart, the restart must be carried out promptly, at the latest at the end of the working day.

Devices and software for which the manufacturer no longer provides security updates (e.g. outdated operating systems) must no longer be used.

The handling of security vulnerabilities and updates is set out in the document [Vulnerability and Patch Management](patch_management.md).

## 5 Passwords and User Accounts

**Personal user accounts**

Access to all of the company's IT systems and online services is protected by user accounts with passwords. Every employee receives their own personal user account and is responsible for using it with due care.

Sharing credentials among several people is prohibited. This also applies to websites, online shops, portals and other external services: every employee who needs access there receives their own account. For example, the administrator account of a website must not be shared by several employees. If a service technically only allows a single account, the IT staff in charge decide on an exception and document it. IT service providers, technical accounts and emergency administrator accounts are subject to the rules in the [Identity and Access Management](iam_checklist.md) guide.

Using another person's user account is prohibited. Whoever uses another person's account without authorisation is primarily responsible for any resulting damage. The account holder shares responsibility if they disclosed their password or made it accessible through gross negligence.

Anyone who discovers or suspects that their password is no longer secure – e.g. because another person knows it or has used their account – changes the password immediately and informs the IT staff in charge. Reporting this without delay will not result in any disadvantage.

**Company email address and private accounts**

The company email address may only be used for business accounts. Private registrations and orders using the company email address – e.g. on eBay, for private online shopping, on social networks or streaming services – are prohibited. Conversely, business accounts must not be created with a private email address.

**Password requirements**

- Passwords are at least 12 characters long. A passphrase made up of several random words is recommended (e.g. "cloud-mug-bicycle-compass"). Length is more important than special characters.
- A separate password is used for every account and every service. A password must not be used for several services or for private accounts.
- Passwords must not consist of easily guessable components (e.g. name, date of birth, company name, "Summer2026") and must not be created by simply incrementing an old password.
- Passwords are not changed on a regular schedule, but only if there is a suspicion that they have become known. In that case, the change must be made immediately.
- For all accounts whose password does not need to be memorised, the password manager generates long random passwords.

**Handling passwords**

Passwords must be kept secret. They must not be disclosed to other people or written down where others can see them (e.g. notes on the screen, email, text file). Passwords and other credentials may only be stored in the password manager specified by the IT staff in charge.

When entering a password, make sure that nobody can watch. Likewise, pay attention to who can see the screen when working on confidential information – in the company and especially when travelling (at customers' premises, at workshops, conferences, in public places etc.).

## 6 Joiners, Movers and Leavers

**Joining**

- User accounts and devices are set up by the IT staff in charge after approval by the line manager.
- Every employee only receives the access rights they need for their tasks.
- New employees are briefed on this policy before starting work (see [Section 22](#22-training-and-awareness)).

**Change of duties**

If an employee's duties change, their access rights are adjusted. Rights that are no longer needed are revoked.

**Annual review of access rights**

At least once a year, the IT staff in charge review all user accounts and access rights together with the line managers, including those for external services. Rights that are no longer needed are revoked and accounts that are no longer needed are deleted. This prevents rights from accumulating unnoticed over the years (so-called privilege creep). The review is documented.

**Leaving**

- The line manager informs the IT staff in charge in good time when an employee is leaving.
- All user accounts are disabled at the latest on the last working day, including those for external services.
- Devices, storage media, keys, access cards and security tokens must be returned; the return is documented.
- Credentials that the employee knew under an approved exception (see [Section 5](#5-passwords-and-user-accounts)) are changed.
- Business data remains with the company and must not be taken away.

## 7 Leaving the Workplace and Clean Desk

**Locking the screen**

Always lock the screen when leaving the workplace – even for short absences (e.g. Windows: Windows key + L, macOS: Control + Command + Q).

Computers in the office – desktop PCs as well as notebooks that stay in the office – are not shut down at the end of the working day or during longer absences, but merely locked and left switched on, so that backups and updates can run outside working hours, unless the IT staff in charge specify otherwise.

Notebooks that are transported (e.g. for working from home or business trips) must be shut down or put into hibernation beforehand. A device that is merely locked or in sleep mode is less well protected in case of loss or theft, because disk encryption is then already unlocked.

**Clean desk**

Unauthorised persons (e.g. cleaning staff, visitors or unauthorised employees) must not gain access to printed documents or other confidential information. At the end of the working day and during longer absences, the workplace must therefore be left in such a way that no confidential information is openly accessible. In particular, this means:

- Printed documents, notes and files with confidential content are kept in a lockable cabinet or desk.
- Storage media (e.g. USB sticks, external hard drives) and mobile devices are locked away or taken along.
- Keys, access cards and security tokens (e.g. for multi-factor authentication) must not be left lying around.
- Confidential information on whiteboards and flipcharts is removed after use.
- Confidential documents that are no longer needed are disposed of securely (see [Section 18](#18-disposal-of-documents-and-storage-media)).

These rules also apply accordingly when working from home.

**Other**

Network printers and scanners must not be switched off. [Section 9](#9-internet-applications-email-web) applies to out-of-office messages.

## 8 Access and Visitors

- Offices must be locked outside business hours.
- Visitors, tradespeople and external service providers must not be left unsupervised in areas with IT equipment or confidential documents.
- Unknown persons on company premises are to be addressed politely.
- External technicians (e.g. for servicing printers or telephone systems) are only given access to devices after notice and confirmation by the IT staff in charge.
- Network cabinets, servers and routers must be kept locked. Only the IT staff in charge and expressly authorised persons have access.
- Keys and access cards must not be passed on. Loss must be reported without delay.

## 9 Internet Applications (Email, Web)

Internet access and the email system may only be used for business purposes; any private use is prohibited.

Nevertheless, private emails may be sent to the company address (e.g. by acquaintances). Such emails are to be treated like private letters: if an email turns out to be private when read by colleagues or a deputy, it must not be read further and must be passed on exclusively to the recipient. The recipient deletes private emails without delay and asks the sender to use their private address in future.

**Programs, scripts and email attachments**

Downloading and running programs, scripts and macros from the internet or from email attachments is prohibited. This includes in particular files with extensions such as .exe, .msi, .bat, .cmd, .ps1, .vbs, .js, .jar, .scr and .lnk.

Office documents (e.g. Word, Excel, PowerPoint) and PDF files can also contain malware. If such documents from emails or the internet are opened in Protected View, the "Enable Editing" or "Enable Content" buttons may only be clicked after confirming with the sender by phone. The same applies to prompts in PDF files to enable content or to open embedded files and links.

Email attachments of an unknown or unexpected file type must not be opened. Particular caution is required with archives (e.g. .zip, .rar, .iso) and double file extensions (e.g. "Invoice.pdf.exe"). If there is any doubt whether an attachment is genuine, check with the sender by phone – using a known phone number, not one given in the email. Never reply to the email to check. [Section 16.3](#163-email-use) applies in addition.

**Sending confidential documents**

Documents with confidential content may only be sent by email in encrypted form (e.g. as an encrypted email or as an encrypted, password-protected archive). The password must be communicated to the recipient through a different channel, e.g. by phone or text message – never in the same email.

Emails that are subject to statutory retention periods because of their content must be stored for exactly that period (see [Section 14](#14-email-archiving)).

**Out-of-office message**

An out-of-office message in the email application is mandatory for every absence of more than one working day (e.g. holiday, illness, business trip). If the employee cannot set it up themselves (e.g. in the case of sudden illness), the line manager arranges for the IT staff in charge to set it up. The out-of-office message states the period of absence and a deputy or a general company contact address. Further details such as the reason for or place of absence and private contact details are not given.

 During longer absences and when an employee leaves, the company is entitled to set up forwarding of emails and/or access to received or sent business emails if this is necessary for business purposes and an out-of-office message is not sufficient. Employees must expect that private emails may also be read inadvertently as a result. Upon termination of employment, the employee's email address is no longer available to them for further use. Employees are asked to inform their external communication partners of this.

### 9.1 Malware Protection (Firewall/Antivirus)

Protection against malware (e.g. by firewall and/or antivirus software) must be ensured on every device. Disabling or uninstalling installed protection tools is prohibited. The IT staff in charge must be notified immediately of any suspected virus in the data. Do not attempt to remove the virus yourself. Creating viruses or knowingly forwarding them is strictly prohibited.

Employees expressly consent to the operation of firewalls, antivirus programs and filters to block spam and other unwanted content on the IT systems. They further consent to the review of log files by the IT staff in charge where this is necessary for technical reasons. Employees are expressly informed and agree that, in the event of misuse of the telecommunications infrastructure provided by the company, the identity of the responsible employee can be determined from records of data traffic.

### 9.2 Acceptable Use

All IT systems (including computers and software) are the property of the company and are to be used for business purposes. Employees also represent the company on the internet; responsible and professional conduct is expected.

Access via the company network can be attributed to the company. No illegal material may be accessed, stored or forwarded. Disreputable websites must be avoided, as they are frequently used to spread malware.

Posts on social networks, forums, review portals and online communities are public and permanently retrievable. Internal or confidential information about the company, customers, projects or procedures must not be published there. Only authorised persons may act on behalf of the company.

Copyright and licence terms must be observed when using content from the internet (e.g. texts, images, software).

## 10 Artificial Intelligence (AI)

AI applications (e.g. chatbots, text generators, translation or transcription services) can make work easier. However, data entered is often stored by the provider and may be used to train the AI. Therefore:

- Only AI applications approved by the IT staff in charge may be used, and only with a company account.
- Confidential information must not be entered into or uploaded to AI applications unless the application has been expressly approved for this by the IT staff in charge.
- AI results can be wrong or made up. They must be checked before use; the employee is responsible for the result.
- AI tools that automatically read or record emails, documents or meetings (e.g. browser extensions or meeting assistants) may only be used after approval by the IT staff in charge.

## 11 Messengers, Video Conferencing and File Sharing

- Only applications approved by the IT staff in charge may be used for business communication and file exchange.
- Confidential information must not be exchanged via private messenger accounts or private groups.
- File sharing links must be restricted to specific people and should be time-limited where possible. Sharing with "anyone with the link" is not permitted for confidential information.
- In video conferences, make sure that no confidential information is visible in the background. When sharing your screen, share only the window needed where possible.
- Meetings may only be recorded with the consent of all participants.
- Meeting invitations from unknown senders are to be treated like suspicious emails (see [Section 16.3](#163-email-use)).

## 12 Storage/Transfer Media

Only storage and transfer media approved by the IT staff in charge may be used for exchanging data. External physical storage media and transfer mechanisms (such as Bluetooth, Wi-Fi etc.) must be used with the utmost care. Storage media that have been found, sent or given as gifts (e.g. USB sticks, memory cards, external hard drives) must never be connected to a company device before they have been checked by the IT staff in charge – not even "just to have a quick look". Confidential information may only be stored and transmitted in encrypted form. The employee is solely responsible for the security of this data. The company reserves the right to block storage and/or transfer media. Transferring and storing company-relevant information on non-company hardware – including private PCs or notebooks – is prohibited. This also applies to sending company-relevant information to one's own private email account.

## 13 Data Storage/Backup

Company-relevant information must only be stored in the locations specified by the IT staff in charge. Depending on the company's equipment and backup strategy, these are:

- **Network drive:** Files are stored on the assigned network drive and backed up there automatically.
- **Company cloud:** Files are stored in the cloud storage provided by the company and backed up there automatically.
- **Local storage with central backup:** Files may be stored locally on the device, provided the device is included in the automatic backup by the IT staff in charge. For this purpose, notebooks must be connected to the company network regularly.

The security of data cannot be guaranteed for any other storage location (e.g. local hard drives without backup, USB sticks); they must not be used for company-relevant information. Temporary copies, e.g. for a presentation at a customer's premises, are exempt.

The automatic backup must not be disabled or obstructed. Private information must not be stored on company hardware or storage locations.

Backups follow the **3-2-1-1-0 rule**:

- **3** copies of the data (the original data and two backups),
- on **2** different storage media or systems,
- of which **1** copy at a different location (e.g. data centre or cloud storage),
- of which **1** copy offline or immutable (e.g. a disconnected storage medium or storage with deletion protection), so that it cannot be encrypted or deleted even in a cyber attack,
- **0** errors on verification: backups are monitored and restoration is tested regularly.

At least every six months, the IT staff in charge test whether data can be fully restored from the backup. The test is documented. A backup whose restoration has never been tested does not provide reliable security.

The scope, frequency and procedure of backups are set out in the [Backup Concept](backup_concept.md).

## 14 Email Archiving

Where an email archiving system is used, emails in the mailbox are automatically transferred to the archive system after reaching a defined age, for technical and legal reasons.

Business letters, invoices and other documents subject to retention requirements that are received or sent by email must be retained unaltered for the duration of the statutory retention periods. The IT staff in charge, together with management or the tax advisor, ensure that the applicable periods are observed. Once the periods have expired, the data is deleted unless there are other reasons for retaining it.

## 15 Working from Home and Remote Access (VPN)

Working from home and on the move is only permitted with company devices. Private devices must not be used for this (see [Section 3.1](#31-computers-and-mobile-devices)).

The company network may only be accessed from outside via a VPN (Virtual Private Network) or an equivalent technology approved by the IT staff in charge (e.g. zero-trust access). A VPN establishes an encrypted connection between the device and the company network. As a result, transmitted data can neither be read nor modified – not even on insecure networks such as home Wi-Fi, hotel Wi-Fi or public hotspots. At the same time, it ensures that only authorised users and devices can access internal systems without these having to be openly reachable from the internet.

Remote access is set up by the IT staff in charge after approval by the line manager and must not be bypassed or disabled.

**Always-on VPN on notebooks:** on company notebooks the VPN is set up to connect automatically when the device starts and to stay connected at all times – in the office, when working from home and on the move. Only this way do the device's security messages (monitoring, malware protection, inventory) reach the company's security monitoring at any time; a notebook without VPN is invisible to the monitoring outside the office, precisely when it is most exposed. Employees must not disconnect or switch off the connection. If the VPN cannot connect (e.g. on hotel Wi-Fi with a login page), the notebook may only be used without VPN for as long as needed to log in to the Wi-Fi; if the VPN stays disconnected for longer, the IT staff in charge must be informed. Notebooks that send no messages for a longer period are checked by the IT staff in charge.

## 16 Protective Measures

### 16.1 Video Surveillance

Where the company uses a video surveillance system in defined areas to better protect its infrastructure, technical and infrastructural precautions are taken for evaluating the data. Camera locations are chosen in accordance with the data protection policy. In this case, employees expressly consent to the video surveillance.

### 16.2 Multi-Factor Authentication (MFA)

Multi-factor authentication requires a second proof in addition to the password, e.g. a code from an authenticator app or a security key. Even if a password is stolen, nobody can log in with it alone.

MFA is mandatory for:

- all remote access to the company network (e.g. VPN, zero-trust access, remote maintenance)
- all administrator accounts
- all employee accounts for the company's online and cloud services (e.g. email, company cloud)
- the password manager
- online banking and payment services
- the administration of the website, domain and online shop
- all services containing special categories of data (see [Section 2](#2-secure-handling-of-personal-data))

In addition, MFA must be enabled on every service used for business purposes that offers it. SMS codes are only permitted if the service does not support any other method.

MFA requests that you did not trigger yourself must always be denied and reported to the IT staff in charge – they indicate that someone knows the password.

### 16.3 Email Use

Employees are obliged to check incoming emails with the utmost care. Emails that appear suspicious with regard to sender, subject line and/or attachment must be reported to the IT staff in charge without delay and then deleted. They are reported:

- preferably via the report button in the email program (e.g. "Report phishing"), if the IT staff in charge have set it up,
- otherwise by forwarding them **as an attachment** to the IT staff in charge, marked as spam/phishing/virus. Normal forwarding loses technical information needed for the analysis.

Under no circumstances may an employee open a suspicious attachment or link themselves.

### 16.4 Social Engineering/CEO Fraud

In social engineering, fraudsters use deception to get employees to take actions – such as making payments or disclosing confidential information or credentials. In CEO fraud, they pose as management, line managers, colleagues, suppliers, banks or IT service providers. Contact is made by email, phone, text message or messenger; increasingly, fake voices and videos that appear deceptively real are also used.

**Typical warning signs**

- time pressure or urgency ("this has to go out today")
- requests for secrecy ("don't talk to anyone about this")
- unusual payments, new or changed bank details
- appeals to authority ("instruction from management")
- requests for passwords, MFA codes or remote access to the computer
- unusual sender addresses, phone numbers or wording

**Call-back before payments and sensitive transactions**

Payments, changes to bank details, the disclosure of confidential information and comparable transactions based on a request by email, phone, text message or messenger may only be carried out or approved after a call-back. The following applies:

- The employee places the call themselves – using a known phone number (e.g. from the internal phone directory, the contract or master data), never a number from the request.
- The call-back is not made by email – including not by replying to the original message.
- An offered call-back or being transferred by the caller is not a valid call-back.
- If the request is made by phone, end the call and carry out the call-back yourself as described.

With artificial intelligence, voices and even video calls can now be imitated deceptively well with little effort – often a short audio recording, e.g. from a video on the internet, is enough. A call or video call in which management appears to be speaking is therefore no longer proof that it really is them. Sender addresses and displayed phone numbers can also be spoofed. Only a call that the employee places themselves to a known number is reliable: this way they reach the real person and not the fraudster.

This rule applies without exception – even if the request appears to come from management or is presented as particularly urgent. Nobody will be criticised for holding back a payment for verification.

**Further rules**

- Internal company processes (e.g. approvals based on the four-eyes principle) must not be bypassed, not even on the instruction of line managers or colleagues.
- Passwords and MFA codes are never disclosed – not even to the IT staff in charge. Reputable IT service providers never ask for them.
- Remote access to your own computer may only be granted to the known IT staff in charge, and only if you initiated the contact yourself.
- Information about the company (e.g. responsibilities, internal procedures, reasons for absences) should be shared with restraint, including on social networks and by phone. Stating the period of absence in the out-of-office message is permitted (see [Section 9](#9-internet-applications-email-web)).

Suspicious requests must be reported to the line manager and the IT staff in charge without delay (see [Section 23](#23-reporting-security-incidents-and-error-culture)).

### 16.5 Logging and Vulnerability Scans

In order to detect attacks and technical faults at an early stage, the company uses the following measures. Employees are hereby informed about them.

**Central logging**

- Security-relevant events of the IT systems are stored centrally and evaluated automatically. These include, for example, logons and logoffs, failed logon attempts, changes to user accounts and permissions, firewall and antivirus alerts, and access from the internet.
- The sole purpose is to ensure information security: detecting and investigating attacks, misuse and faults. Employees' performance or behaviour is not monitored.
- Only the IT staff in charge have access to the log data. The log data remains within the company; only alerts are transmitted to external parties.
- Log data is only evaluated in relation to individual employees if there is a specific suspicion of a security incident or misuse, and only to the extent necessary.
- Log data is only stored for as long as is necessary for this purpose and is then deleted automatically.

**Vulnerability scans**

- The IT staff in charge regularly check the company's IT systems and network devices automatically for known security vulnerabilities and misconfigurations.
- The scans record technical characteristics of the devices (e.g. operating system, installed software, open network services), but not content or employees' activities.
- Scans and security software must not be obstructed or bypassed.

Details are set out in the document [Vulnerability and Patch Management](patch_management.md).

## 17 Printing and Scanning Documents

Employees are obliged to use the correct printer at all times and to remove printed confidential information from the printer immediately. In addition, printing should be done sparingly and conscientiously.

## 18 Disposal of Documents and Storage Media

Documents with business or personal information that are no longer needed must be shredded with a document shredder or disposed of in a designated confidential waste container. Disposal in the paper waste is not permitted.

Storage media (e.g. USB sticks, hard drives, SD cards, CDs/DVDs) and decommissioned devices (e.g. computers, smartphones, printers and copiers with internal storage) must be handed over to the IT staff in charge, who ensure secure erasure or destruction. Disposing of them yourself is prohibited.

## 19 Production Records

Employees at the development and production sites are informed and hereby expressly agree that various digital evaluations, e.g. measurement data from production machines, are carried out regularly, in particular for the purposes of quality assurance and the technological and innovative development of the company.

## 20 Auditing/Review

All employees are informed and agree that all systems may be checked electronically for compliance with the rules set out above. Random checks may be carried out without notice on behalf of management.

## 21 Application to Mobile Phones

The provisions of this policy also apply – where applicable – to mobile devices provided to the employee by the company, in particular mobile phones. When travelling abroad, employees are obliged to have suitable packages activated by the IT staff in charge in good time before departure. In the event of loss or theft of the mobile phone, the IT staff in charge must be notified without delay so that the phone can be blocked. Private use of company mobile phones is prohibited. Employees expressly consent to the regular logging of call lists.

## 22 Training and Awareness

- New employees are briefed on this policy before starting work.
- All employees take part in information security training at least once a year (e.g. on phishing, social engineering and current fraud schemes). Participation is mandatory and counts as working time.
- The company may carry out unannounced exercises, e.g. simulated phishing emails. They serve learning purposes; individual employees will not suffer any disadvantage as a result.
- Questions about information security can be addressed to the IT staff in charge at any time.

## 23 Reporting Security Incidents and Error Culture

Mistakes can happen to anyone – even with the greatest care. Clicking the wrong link, opening an attachment or losing a device is nothing to be ashamed of. What matters is that such incidents are reported immediately: the sooner the IT staff in charge know, the sooner damage can be prevented or limited.

Reports should be made by phone wherever possible; contact details are listed under [Important Contacts](#important-contacts) at the beginning of this policy.

The following in particular must be reported to the IT staff in charge without delay:

- a suspicious link that was clicked or a suspicious attachment that was opened
- credentials entered on a suspicious website
- unusual device behaviour (e.g. unexpected warning messages, missing or unreadable files)
- loss or theft of devices or storage media
- emails or documents sent to the wrong recipients by mistake
- suspicion that another person knows a password
- observed security vulnerabilities or violations of this policy

If malware is suspected, disconnect the affected device from the network immediately (unplug the network cable, switch off Wi-Fi), but do not shut it down. Do not take any further steps yourself; leave them to the IT staff in charge. Serious incidents are handled in accordance with the [Emergency Plan](emergency_plan.md).

Anyone who reports a mistake or incident promptly and honestly has nothing to fear – this expressly also applies to one's own mistakes. Reported incidents are used to learn from them and improve security, not to find someone to blame.

When in doubt: better to report once too often than once too little. Nobody has to judge for themselves whether an incident is "bad enough" to report.

## 24 Consequences of Non-Compliance

Compliance with this policy is reviewed and monitored in order to protect the company from criminal prosecution and damage. If an employee is found to have violated this policy, the IT staff in charge may block access to the systems provided without prior notice. Both the employee and their line manager are informed immediately of this measure. A block can only be lifted in consultation with the line manager. In the case of intentional or grossly negligent violations, the employee must also expect corresponding disciplinary consequences. Unintentional mistakes that are reported without delay are exempt from this (see [Section 23](#23-reporting-security-incidents-and-error-culture)).

---

## Acknowledgement

I have read and understood the Information Security Policy and undertake to comply with it.

Name: ______________________________

Date: ______________________________

Signature: ______________________________
