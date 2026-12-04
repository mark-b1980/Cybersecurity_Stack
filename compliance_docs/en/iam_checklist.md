# Identity and Access Management

| Item | Value |
|---|---|
| Version | [1.0] |
| Effective from | [DD.MM.YYYY] |
| Approved by | [Name, Management] |
| Next review | [DD.MM.YYYY] |

This guide supplements the [Information Security Policy](it_sec_policy.md) and is intended for the IT staff in charge, management and all line managers who decide on access rights.

The aim is to limit access to files and programs to the extent required. Access rights to applications and file systems are regulated. The permissions granted ensure that only persons who need access for their work can gain it, and they are limited to the necessary extent.

**Principles**

- **Need-to-know principle:** Everyone only receives access to the information they need for their tasks.
- **Least-privilege principle:** Everyone only receives the rights they need for their tasks – e.g. read instead of modify, user instead of administrator.
- **One person, one account:** Every user account is assigned to exactly one person. Shared accounts are not permitted. Exceptions apply only to IT service providers ([Section 5](#5-external-persons-and-service-providers)), technical accounts ([Section 7](#7-technical-accounts-service-accounts)) and emergency administrator accounts ([Section 8](#8-emergency-administrator-accounts-break-glass)).
- **Separation of administration and day-to-day work:** Administrative tasks are carried out exclusively with dedicated administrator accounts.
- **Regular review:** Permissions are reviewed regularly and rights that are no longer needed are revoked.

---

## Contents

1. [User Management](#1-user-management)
2. [Creating and Deleting User Accounts](#2-creating-and-deleting-user-accounts)
3. [Granting, Changing and Revoking Permissions](#3-granting-changing-and-revoking-permissions)
4. [Documentation and Regular Review](#4-documentation-and-regular-review)
5. [External Persons and Service Providers](#5-external-persons-and-service-providers)
6. [Personnel Changes](#6-personnel-changes)
7. [Technical Accounts (Service Accounts)](#7-technical-accounts-service-accounts)
8. [Emergency Administrator Accounts (Break-Glass)](#8-emergency-administrator-accounts-break-glass)

---

## 1 User Management

User management is a critical area. It must be clearly defined who may access which data and who is authorised to modify or delete it.

- User accounts and permissions are created, changed and deleted exclusively by the IT staff in charge.
- The persons who manage user accounts are trained for this and demonstrably comply with the defined rules.
- The creation, modification and deletion of user accounts and permissions is logged in a traceable and tamper-proof manner.
- Only authorised persons may access personal data.

## 2 Creating and Deleting User Accounts

- There is a written procedure for how user accounts and user groups are created and deleted (who requests, who approves, who sets up).
- Every user account is uniquely assigned to one person. Shared accounts are not permitted; technically unavoidable exceptions are approved and documented by the IT staff in charge (see [Information Security Policy, Section 5](it_sec_policy.md#5-passwords-and-user-accounts)).
- User accounts that have not been used for a longer period (e.g. 90 days) are disabled.
- User accounts and user groups are created and deleted exclusively via dedicated administrator accounts.
- Employees with administrator rights receive a separate administrator account and use a standard account for day-to-day work (see [Information Security Policy, Section 4.2](it_sec_policy.md#42-software-installation)).
- User accounts that are not needed – e.g. default guest accounts or default administrator accounts of devices and programs – are deleted where possible, otherwise disabled. If a default account can technically be neither deleted nor disabled, at least the default password is replaced with a strong, unique password.

## 3 Granting, Changing and Revoking Permissions

- User accounts and permissions are granted exclusively according to actual need for performing tasks (need-to-know and least-privilege principles).
- It is defined which access rights each function or role in the company receives. Wherever possible, permissions are granted via roles or groups rather than individually per person.
- Permissions are requested or approved by the line manager and set up by the IT staff in charge.
- Permissions that go beyond the standard for a role are only granted after written justification and review.
- Administrator rights are granted to only a few people. Multi-factor authentication is mandatory for administrator accounts (see [Information Security Policy, Section 16.2](it_sec_policy.md#162-multi-factor-authentication-mfa)).
- Access rights to system directories and system files are tightly restricted.
- In the event of personnel changes, user accounts and permissions that are no longer needed are removed (see [Section 6](#6-personnel-changes)).
- During longer absences (e.g. parental leave or prolonged sick leave), user accounts are temporarily disabled.
- If smart cards, keys or security tokens are used for access control, their issue and return are documented. Employees are trained in handling them correctly.

## 4 Documentation and Regular Review

- It is documented which user accounts, user groups and roles or permission profiles exist, to whom they are assigned and who approved them. Technical accounts and emergency administrator accounts are also recorded.
- At least once a year, the IT staff in charge, together with the line managers, review whether the documentation reflects the actual state and whether the rights granted still correspond to current tasks and security requirements. This prevents rights from accumulating unnoticed over the years (so-called privilege creep).
- Rights that are no longer needed are revoked and user accounts that are no longer needed are deleted. The review is documented.
- The documentation is protected against unauthorised access and included in the backup.

## 5 External Persons and Service Providers

Non-employees – e.g. cleaning staff, tradespeople or IT service providers – can easily gain access to confidential company data and may pose a considerable threat. In addition to the rules in the [Information Security Policy, Section 8](it_sec_policy.md#8-access-and-visitors), the following applies:

- External persons who work in the company for a longer period and may gain access to confidential documents or data are obliged in writing, before starting their work, to maintain confidentiality and to comply with applicable laws, regulations and internal rules.
- If a service provider processes personal data on behalf of the company, a data processing agreement (DPA) is concluded.
- External staff deployed only briefly or once are subject to the same rules as visitors: they may only stay in security-relevant areas when accompanied by company employees.
- If constant supervision is not possible, at least personal work areas are secured (lock desk and cabinet, lock computer).
- Access for external persons is time-limited and removed at the latest when the contract ends.

**IT service providers**

For a small or medium-sized enterprise, it is not practical to create and continuously maintain separate accounts for each individual employee of an IT service provider. IT service providers therefore receive accounts for the service provider as a whole; managing its staff is the service provider's responsibility. This requires a contract in which the service provider:

- takes responsibility for all access via its accounts, including the selection, confidentiality obligations and training of its staff,
- manages the credentials securely and changes them as soon as an employee of the service provider who knew them leaves,
- protects the accounts with multi-factor authentication,
- reports security incidents affecting the company without delay.

The following applies to remote maintenance access:

- Remote maintenance access is protected with multi-factor authentication.
- Permanent remote maintenance access (e.g. for monitoring, updates and backup) is permitted if it takes place via a secured platform of the service provider.
- Remote maintenance access that is only needed occasionally is enabled only when required.
- A computer on which an employee is currently working is only accessed after notice or with their consent.
- When the contract ends, all of the service provider's access is removed and all credentials known to it are changed.

## 6 Personnel Changes

In the event of personnel changes, the following items must be completed. This checklist supplements the rules in the [Information Security Policy, Section 6](it_sec_policy.md#6-joiners-movers-and-leavers).

**Joining**

- The line manager requests the required user accounts, permissions and devices from the IT staff in charge in good time before the first working day.
- Permissions are granted based on the role or function; the rights of a predecessor or colleague are not simply copied.
- Every new employee receives their own new user account. Existing accounts of former employees are not passed on.
- The initial password is valid once only and must be changed at first logon. It is handed over in person or via a separate channel.
- Multi-factor authentication is set up together with the employee.
- Devices, keys, access cards and security tokens issued are documented (see [Asset Inventory](asset_inventory.md)).
- The employee is briefed on the Information Security Policy before starting work and confirms this in writing.

**Change of duties**

- Permissions are adjusted to the new duties; rights that are no longer needed are revoked rather than just adding new ones.

**Leaving**

- The IT staff in charge are informed in good time before the last working day.
- All documents, keys, access cards, security tokens and IT devices provided (e.g. notebook, mobile phone, storage media) are reclaimed; the return is documented.
- At the latest on the last working day, all access authorisations and access rights are revoked or the user accounts disabled – including remote access (VPN), cloud services and external portals.
- Devices and authenticator apps registered for MFA are removed from all accounts.
- Credentials known to the person under an approved exception are changed immediately.
- If administrators or other key persons leave, all passwords known to them are changed – including technical accounts, emergency and device access (e.g. router, firewall, Wi-Fi). The emergency envelope is renewed.
- Existing user accounts are not passed on to new employees. Every new employee receives their own new account.
- The email mailbox (out-of-office message, forwarding, access) is handled in accordance with the [Information Security Policy, Section 9](it_sec_policy.md#9-internet-applications-email-web).

## 7 Technical Accounts (Service Accounts)

**What are technical accounts?**

Technical accounts (also called service accounts) are not used by a person but by programs and devices to log on to other systems automatically. Examples:

- the backup software that accesses servers and network drives
- a multifunction device that saves scanned documents to a network folder
- a monitoring or logging system that collects data from servers and network devices
- an application that accesses a database or a cloud service via an interface (API)

**When should they be used?**

A technical account is used whenever a program or device needs to access another system permanently and without a person's involvement. Personal user accounts must not be used for this: otherwise the process stops working as soon as the employee changes their password or leaves the company, and access can no longer be clearly attributed. Conversely, technical accounts must never be used by people for their day-to-day work.

**Rules**

- Every technical account has a named responsible person (usually the IT staff in charge) and a documented purpose.
- A separate technical account is created for each purpose or system; an account is not reused for several purposes.
- The account only receives the rights required for its purpose (e.g. write access only to the scan folder, not to the entire network drive). Administrator rights are only granted if technically unavoidable.
- Interactive logon (at the console, via remote desktop or in the web portal) is blocked as far as technically possible. Access is also restricted to the systems and network segments from which the account is actually used.
- Technical accounts do not receive a mailbox or internet access unless their purpose requires it.
- The password is randomly generated, at least 24 characters long and stored in the password manager. Where possible, certificates, keys or service accounts managed automatically by the system are used instead of passwords.
- Since multi-factor authentication is usually not possible for technical accounts, this is compensated for by the restrictions above and by monitoring.
- The password is changed when a person who knew it leaves or if there is a suspicion that it has become known.
- Logons by technical accounts are logged. Unusual logons (e.g. interactive, from unknown devices or at unusual times) trigger an alert.
- Technical accounts are included in the annual review ([Section 4](#4-documentation-and-regular-review)) and deleted as soon as the associated system or program is decommissioned.

## 8 Emergency Administrator Accounts (Break-Glass)

**Purpose**

An emergency administrator account enables administrative access to critical systems when the regular administrator accounts do not work – e.g. if the multi-factor authentication service fails, administrator accounts are locked or compromised, or the responsible persons cannot be reached. The name "break-glass" refers to the emergency switch behind glass that is only smashed in an emergency.

**Rules**

- For every critical system where a failure of the regular administrator accounts would jeopardise business operations (e.g. cloud platform or email service, firewall, password manager, virtualisation, storage system), an emergency administrator account is set up – no more than two per system.
- Emergency administrator accounts are not assigned to any person and are never used for day-to-day work or planned maintenance.
- They do not depend on the same components as the regular administrator accounts (e.g. not on the same MFA service or directory service), so that they still work if these fail.
- The password is randomly generated and at least 24 characters long. If MFA is used, a hardware security key is used, which is also stored securely.
- The credentials are stored exclusively in the emergency envelope (see [Emergency Plan, Section 5.4](emergency_plan.md#54-passwords-and-tokens)), not in the password manager used day to day. Hardware security keys are kept together with the emergency envelope.
- Every logon with an emergency administrator account immediately triggers an alert to the IT staff in charge and management.
- After every use, the use is documented in the [Emergency Log](emergency_log.md), the password is changed and the emergency envelope is renewed.
- The emergency administrator accounts are tested at least once a year, e.g. as part of the emergency plan's practical test. The test is also documented and triggers a password change.
