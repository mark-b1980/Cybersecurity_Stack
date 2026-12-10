# Backup Concept

| Item | Value |
|---|---|
| Version | [1.0] |
| Effective from | [DD.MM.YYYY] |
| Approved by | [Name, Management] |
| Next review | [DD.MM.YYYY] |

This concept supplements the [Information Security Policy, Section 13](it_sec_policy.md#13-data-storagebackup) and is intended for the IT staff in charge. It defines which data is backed up, how often, where to and for how long, and how restoration is tested. The requirements for recovery time and tolerable data loss are derived from the [Emergency Plan, Section 5.1](emergency_plan.md#51-systems-and-applications).

---

## Contents

1. [Principle: the 3-2-1-1-0 Rule](#1-principle-the-3-2-1-1-0-rule)
2. [Systems and Data to Be Backed Up](#2-systems-and-data-to-be-backed-up)
3. [Backup Targets](#3-backup-targets)
4. [Retention and Rotation](#4-retention-and-rotation)
5. [Protecting the Backup](#5-protecting-the-backup)
6. [Monitoring](#6-monitoring)
7. [Restore Tests](#7-restore-tests)
8. [Responsibilities and Review](#8-responsibilities-and-review)

---

## 1 Principle: the 3-2-1-1-0 Rule

| Digit | Requirement | Purpose |
|---|---|---|
| **3** | Three copies of the data: the original data and two backups | If one copy fails, two are still available. |
| **2** | On two different storage media or systems | A fault in one system or media type does not affect all copies. |
| **1** | One copy at a different location | Protection against fire, water damage or theft at the main site. |
| **1** | One copy offline or immutable | Attackers with access to the network can neither encrypt nor delete this copy. |
| **0** | Zero errors: backups are monitored and restoration is tested | Only a verified backup provides reliable security. |

**Immutable** means that backed-up data technically cannot be deleted or overwritten for a defined period – not even with administrator rights (e.g. object storage with deletion protection, read-only snapshots with a lock period). **Offline** means that the storage medium is physically disconnected from the network and power outside the backup process (e.g. rotating external hard drives).

## 2 Systems and Data to Be Backed Up

*Record all systems from the emergency plan, Section 5.1. The backup frequency must match the maximum tolerable data loss defined there.*

| System / data | Storage location | Backup type | Frequency | Maximum tolerable data loss | Responsible |
|---|---|---|---|---|---|
| *Example:* File storage | Network drive / company cloud | Snapshot and file backup | daily, 22:00 | 1 day | [Name] |
| *Example:* Order management / ERP | Server [name] | Database backup and system image | daily | 1 day | [Name] |
| *Example:* Email | Cloud service | Backup via third-party tool | daily | 1 day | [Name] |
| *Example:* Website | Hosting provider | Files and database | daily | 1 week | [Name / agency] |
| *Example:* Configuration of firewall, switches, Wi-Fi | Network devices | Configuration export | after every change, at least monthly | last change | [Name] |
| [System] | [Location] | [Type] | [Frequency] | [Time] | [Name] |

**Notes**

- Cloud services (e.g. email, file storage in the cloud) must also be backed up. The provider usually only protects against the failure of its own systems, not against accidental deletion, encryption by malware or a hijacked account.
- Data stored locally on notebooks is only backed up if the device is included in the central backup (see Information Security Policy, Section 13).
- For databases, a method that produces consistent backups must be used (e.g. database export or application-consistent snapshot); simply copying database files during operation is not sufficient.

## 3 Backup Targets

*Enter the copies actually in use here. At least one row must meet "different location" and at least one row "offline" or "immutable".*

| Copy | Storage location / medium | Site | Offline or immutable? | Encrypted? | Separate credentials? |
|---|---|---|---|---|---|
| Original | Server / network drive / cloud service | Main site | – | – | – |
| Backup 1 | *Example:* storage system (NAS) with snapshots | Main site, separate room | ☐ offline ☐ immutable ☐ no | ☐ yes ☐ no | ☐ yes ☐ no |
| Backup 2 | *Example:* cloud storage with deletion protection | Data centre in the EU | ☐ offline ☐ immutable ☐ no | ☐ yes ☐ no | ☐ yes ☐ no |
| Backup 3 (optional) | *Example:* rotating external hard drives | Safe / bank safe deposit box | ☐ offline ☐ immutable ☐ no | ☐ yes ☐ no | ☐ yes ☐ no |

## 4 Retention and Rotation

Attacks are often only noticed weeks later, so older versions must also be available. A tiered retention scheme is recommended:

| Tier | Number of versions retained | Resulting period |
|---|---|---|
| Daily backup | [14] | 2 weeks |
| Weekly backup | [8] | 2 months |
| Monthly backup | [12] | 1 year |

- Adjust the values to your own needs. The immutable copy must go back at least [30] days.
- For rotating offline media: at least one medium is always off-site or disconnected from the network. The media are swapped [weekly] by [name].
- Statutory retention periods are met by archiving (see Information Security Policy, Section 14), not by backups. In the case of erasure requests under the GDPR, data may remain in backups until they expire regularly, provided it is deleted again if a restore is carried out.

## 5 Protecting the Backup

Attackers specifically try to delete or encrypt backups before attacking the original data. Therefore:

- Backup systems are not members of the Windows domain or central directory service and use their own credentials that are not used anywhere else.
- Access to backup administration is restricted to the IT staff in charge and protected with multi-factor authentication.
- The backup software accesses systems with its own technical account with minimal rights (see [Identity and Access Management, Section 7](iam_checklist.md#7-technical-accounts-service-accounts)).
- The backup target is not reachable as a network drive from the normal network.
- Backups outside the company are encrypted. The key is stored in the password manager and additionally in the emergency envelope (see [Emergency Plan, Section 5.4](emergency_plan.md#54-passwords-and-tokens)) – without the key, the backup is worthless.
- Deletions or changes to retention periods require a deliberate action by the IT staff in charge and are logged.

## 6 Monitoring

- Every backup job reports its result automatically. Failed or missing backups trigger an alert to the IT staff in charge.
- A missing report is treated as an error.
- Failed backups are fixed and repeated at the latest on the next working day.
- At least monthly, the IT staff in charge check whether all systems from [Section 2](#2-systems-and-data-to-be-backed-up) are covered and whether the storage space is sufficient.

## 7 Restore Tests

Restoration is tested at least every six months. Tests rotate between systems and backup targets so that every system and every copy from [Section 3](#3-backup-targets) is tested at least once within a year.

| Test type | Content | Frequency |
|---|---|---|
| Individual files | Restore and open a sample of individual files and emails | quarterly |
| Complete system | Fully restore a critical system in a test environment and check functionality; measure the time required | at least every six months |
| Offline or immutable copy | Restore from the copy that would be used in a cyber attack | at least annually |

Measured recovery times are compared with the targets in the emergency plan. If they are not met, the concept must be adjusted.

The technical restore steps (data and complete systems for Windows, macOS and Linux) are described in the guide [UrBackup restore procedures](../../true_nas/urbackup_restore.md).

**Test log**

| Date | System / data | Backup target | Test type | Duration | Result | Tested by |
|---|---|---|---|---|---|---|
| | | | | | ☐ successful ☐ failed | |
| | | | | | ☐ successful ☐ failed | |
| | | | | | ☐ successful ☐ failed | |

## 8 Responsibilities and Review

| Task | Responsible | Deputy |
|---|---|---|
| Operating and monitoring backups | [Name] | [Name] |
| Swapping offline media | [Name] | [Name] |
| Restore tests | [Name] | [Name] |
| Approval of this concept | [Name, Management] | – |

This concept is reviewed and adjusted at least once a year and after every significant change to the IT systems.
