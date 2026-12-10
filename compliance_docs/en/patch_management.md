# Vulnerability and Patch Management

| Item | Value |
|---|---|
| Version | [1.0] |
| Effective from | [DD.MM.YYYY] |
| Approved by | [Name, Management] |
| Next review | [DD.MM.YYYY] |

This document supplements the [Information Security Policy, Sections 4.3 and 16.5](it_sec_policy.md#43-updates) and is intended for the IT staff in charge. It defines how security vulnerabilities are detected and assessed, and within which deadlines they are fixed. Most successful attacks exploit vulnerabilities for which an update had long been available.

---

## Contents

1. [Scope](#1-scope)
2. [Information Sources](#2-information-sources)
3. [Vulnerability Scans](#3-vulnerability-scans)
4. [Assessment and Deadlines](#4-assessment-and-deadlines)
5. [Applying Updates](#5-applying-updates)
6. [When No Update Is Available](#6-when-no-update-is-available)
7. [Outdated Systems](#7-outdated-systems)
8. [Documentation and Responsibilities](#8-documentation-and-responsibilities)

---

## 1 Scope

This document applies to all devices, programs and services in the [Asset Inventory](asset_inventory.md), in particular:

- operating systems of computers, notebooks, servers, smartphones and tablets
- application programs, browsers and browser extensions
- firmware of network devices (routers, firewall, switches, Wi-Fi access points), storage systems (NAS), printers, telephone systems and cameras
- virtualisation and server services
- website and CMS ([Protecting Your Own Website, Section 7](web_sec_checklist.md#7-regular-updates) applies in addition)
- configuration of cloud services (e.g. insecure sharing, disabled MFA)

## 2 Information Sources

The IT staff in charge continuously follow:

- security advisories and update notifications from the vendors of all products in use (subscribe to newsletters or RSS)
- warnings from national bodies: CERT.at in Austria, the BSI (warning and information service) in Germany
- catalogues of actively exploited vulnerabilities (e.g. CISA Known Exploited Vulnerabilities)
- results of their own vulnerability scans ([Section 3](#3-vulnerability-scans))

## 3 Vulnerability Scans

| Scan | Scope | Frequency |
|---|---|---|
| Internal scan | all devices on the company network, authenticated where possible so that installed software is also checked | at least monthly |
| External scan | all addresses and services reachable from the internet (e.g. firewall, VPN, website, mail server) | at least quarterly |
| Event-driven scan | affected systems | after major changes, after commissioning new systems and in response to current warnings |

- Scans are carried out with a dedicated tool (e.g. Greenbone/OpenVAS) and scheduled so that operations are not disrupted.
- The results are evaluated promptly by the IT staff in charge.
- False positives are checked, documented with a justification and marked as such in the tool so that they do not have to be assessed repeatedly.
- Unknown devices or services found are reconciled with the inventory (see [Asset Inventory, Section 6](asset_inventory.md#6-reconciliation-and-review)).

## 4 Assessment and Deadlines

Urgency depends on the severity of the vulnerability (CVSS score from the vendor or scanner) and on whether it is already being actively exploited or the system is reachable from the internet.

| Priority | Criterion | Deadline for fixing |
|---|---|---|
| Emergency | Vulnerability is actively exploited **and** the system is reachable from the internet | immediately, at the latest within 48 hours |
| Critical | CVSS 9.0–10.0 or actively exploited | 7 days |
| High | CVSS 7.0–8.9 | 14 days |
| Medium | CVSS 4.0–6.9 | 30 days |
| Low | CVSS below 4.0 | in the next regular maintenance window |

- Within the same priority, systems that are reachable from the internet or process special categories of data are dealt with first.
- If a deadline cannot be met, [Section 6](#6-when-no-update-is-available) applies.

## 5 Applying Updates

- **Workstations and notebooks:** Updates for the operating system, browser and standard programs are distributed and installed automatically. A restart required by updates takes place within 7 days at the latest – only then are the updates effective. The security monitoring automatically reports Windows devices whose newest update is older than 30 days or whose restart has been pending for more than 7 days. In addition, the IT staff in charge check at least monthly whether all devices are up to date.
- **Servers and network devices:** Updates are applied in a defined maintenance window ([e.g. every second Wednesday of the month from 18:00]). Emergency and critical updates are applied outside the maintenance window.
- Before updating servers and network devices, a backup or snapshot is created and the configuration is exported.
- Where possible, an update is first applied to a single device or a test system before it is rolled out to all devices.
- Functionality is checked after the update. If there are problems, the previous state is restored and the vulnerability is mitigated in accordance with [Section 6](#6-when-no-update-is-available).
- After applying the update, a new scan confirms that the vulnerability has been fixed.

## 6 When No Update Is Available

If no update is available or it cannot be applied by the deadline, the risk is reduced by temporary measures, e.g.:

- disable the affected function or service
- restrict access via the firewall to specific addresses or block it from the internet entirely
- move the system to a separate network segment
- implement configuration changes recommended by the vendor
- increase monitoring of the system

If this is not possible either, management decides in writing whether to accept the risk. The decision is time-limited (no more than [3] months) and is reassessed when it expires.

| Vulnerability / system | Temporary measure | Risk accepted by | Date | Valid until |
|---|---|---|---|---|
| | | | | |

## 7 Outdated Systems

Devices and software for which the vendor no longer provides security updates must no longer be used (see [Information Security Policy, Section 4.3](it_sec_policy.md#43-updates)). Their replacement is planned in good time based on the "support / updates until" entry in the inventory.

If continued operation is unavoidable (e.g. control of a machine that only works with an old operating system), the following applies:

- The system is operated in its own network segment, without internet access and with connections only to the systems that are absolutely necessary.
- It is not used for email, internet or exchanging files via removable media.
- The exception is approved in writing by management, together with a replacement plan.

## 8 Documentation and Responsibilities

**Update log**

| Date | System / device | Update or vulnerability | Priority | Carried out by | Result |
|---|---|---|---|---|---|
| | | | | | ☐ successful ☐ rolled back |
| | | | | | ☐ successful ☐ rolled back |

---

| Task | Responsible | Deputy |
|---|---|---|
| Following information sources | [Name] | [Name] |
| Carrying out and evaluating scans | [Name] | [Name] |
| Applying updates | [Name] | [Name] |
| Risk acceptance | [Name, Management] | – |

This document is reviewed and adjusted at least once a year.
