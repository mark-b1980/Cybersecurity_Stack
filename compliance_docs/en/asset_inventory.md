# Asset Inventory

| Item | Value |
|---|---|
| Version | [1.0] |
| As of | [DD.MM.YYYY] |
| Maintained by | [Name, IT staff in charge] |
| Next review | [DD.MM.YYYY] |

This inventory supplements the [Information Security Policy, Sections 3 and 4](it_sec_policy.md#3-hardware) and is intended for the IT staff in charge. Only what is known can be protected: devices and programs that nobody knows about are not updated, not backed up and not monitored.

*The tables can also be kept in a spreadsheet or an inventory tool. What matters is that the information listed here is recorded.*

---

## Contents

1. [Principles](#1-principles)
2. [Hardware](#2-hardware)
3. [Software](#3-software)
4. [Online Services and Contracts](#4-online-services-and-contracts)
5. [Device Lifecycle](#5-device-lifecycle)
6. [Reconciliation and Review](#6-reconciliation-and-review)

---

## 1 Principles

- The inventory is maintained exclusively by the IT staff in charge.
- Every device is recorded before commissioning. Devices that are not in the inventory must not be operated on the network (see Information Security Policy, Section 3).
- All software and every online service is recorded and approved before use (see Information Security Policy, Section 4).
- Handovers, relocations, returns and disposals are documented with the date.
- The inventory is confidential, protected against unauthorised access and included in the backup. An up-to-date copy is attached to the emergency plan (see [Emergency Plan, Section 5.2](emergency_plan.md#52-documents)).

## 2 Hardware

All devices with a network connection or data storage must be recorded: computers, notebooks, servers, smartphones, tablets, printers and multifunction devices, routers, firewalls, switches, Wi-Fi access points, storage systems (NAS), telephone systems, cameras, point-of-sale systems, networked machines and external storage media for backups.

| Asset no. | Device type | Manufacturer / model | Serial number | Device name | MAC address | Location | User / responsible | Operating system / firmware | Encrypted | Purchased on | Support / updates until | Status |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| *Example:* IT-001 | Notebook | [Manufacturer, model] | [No.] | NB-EXAMPLE | [MAC] | Office / mobile | [Name] | Windows 11 | yes | [Date] | [Date] | in use |
| *Example:* IT-002 | Firewall | [Manufacturer, model] | [No.] | FW-01 | [MAC] | Server room | IT staff in charge | [Version] | – | [Date] | [Date] | in use |
| [No.] | | | | | | | | | ☐ yes ☐ no | | | |

**Status:** in use, stock/spare, under repair, disposed of (with date and proof of erasure).

**Keys, access cards and security tokens issued**

| Type | Identifier / number | Issued to | Issued on | Returned on |
|---|---|---|---|---|
| | | | | |

## 3 Software

All programs installed or used beyond the components of the operating system must be recorded, including browser extensions and apps on smartphones.

| Software | Vendor | Version | Purpose | Licence type / quantity | Licence valid until | Installed on / used by | Vendor support until | Approved on / by |
|---|---|---|---|---|---|---|---|---|
| *Example:* Office suite | [Vendor] | [Version] | Office applications | Subscription / 10 | [Date] | all workstations | ongoing | [Date, name] |
| [Software] | | | | | | | | |

**Vendor support until:** the date from which no more security updates are provided. Software must no longer be used after this date (see [Vulnerability and Patch Management](patch_management.md)).

## 4 Online Services and Contracts

All external services in which company data is processed or that are necessary for operations must be recorded (e.g. email, cloud storage, accounting, domain, hosting, online banking, industry portals).

| Service | Provider | Purpose | Administrator account | MFA enabled | Data processing agreement | Data location | Contract end / notice period | Responsible |
|---|---|---|---|---|---|---|---|---|
| *Example:* Email and calendar | [Provider] | Communication | [Account] | yes | yes | EU | [Date] | [Name] |
| [Service] | | | | ☐ yes ☐ no | ☐ yes ☐ no ☐ not required | | | |

## 5 Device Lifecycle

1. **Procurement:** exclusively by the IT staff in charge after approval by the line manager.
2. **Commissioning:** recorded in the inventory, set up according to the standard (updates, encryption – with a start-up PIN on notebooks and tablets –, antivirus, inclusion in backup and monitoring, always-on VPN on notebooks), default passwords changed.
3. **Handover:** recipient and date are documented. The recipient confirms receipt.
4. **Operation:** regular updates in accordance with [Vulnerability and Patch Management](patch_management.md).
5. **Return:** when leaving or replacing a device; checked for completeness and condition.
6. **Disposal:** secure erasure or destruction of the storage media by the IT staff in charge or a certified disposal company (see [Information Security Policy, Section 18](it_sec_policy.md#18-disposal-of-documents-and-storage-media)). Proof of erasure or destruction is kept; the device is marked as "disposed of" in the inventory.

## 6 Reconciliation and Review

- At least quarterly, the inventory is reconciled with the results of the automatic network scan. Unknown devices are identified immediately and – if not approved – removed from the network (see [Information Security Policy, Section 3.2](it_sec_policy.md#32-network-connection)).
- Software and licence status is checked at least every six months. Software that is no longer needed is uninstalled; licences and services that are no longer needed are cancelled.
- At least once a year, together with the review of access rights (see [Identity and Access Management, Section 4](iam_checklist.md#4-documentation-and-regular-review)), the entire inventory is checked for completeness and accuracy. In particular, devices and software whose vendor support ends within the next twelve months are identified so that their replacement can be planned in good time.

| Date of review | Type | Result / deviations | Reviewed by |
|---|---|---|---|
| | ☐ Network reconciliation ☐ Software/licences ☐ Annual review | | |
