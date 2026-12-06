# Cloud security – client onboarding (Azure, AWS, GCP)

How the SOC onboards a client's public cloud environment: get secure, read-only access for the SOC, apply a minimum security baseline, and bring the cloud audit logs into the on-site SIEM. One guide per provider:

| Provider | Guide |
|---|---|
| Microsoft Azure | [azure.md](azure.md) – identity is shared with Microsoft 365, see also [`o365_security/`](../o365_security/README.md) |
| Amazon Web Services | [aws.md](aws.md) |
| Google Cloud | [gcp.md](gcp.md) |

The cloud environment stays with the provider. The stack only **pulls** logs and findings over outbound HTTPS – nothing from the site is sent to the cloud. Like the Microsoft 365 guide, every setting lives in the client's cloud and is a numbered step here, with CLI commands where possible so it can be repeated and checked. Console menu names change often – if a path does not match, search for the setting name.

**Status:** the onboarding and baseline steps are complete. Collecting the cloud logs into ELK is not automated yet ([4](#4-cloud-logs-to-the-siem), `TODO.md`).

## Contents

- [1. Principles](#1-principles)
- [2. Onboarding playbook](#2-onboarding-playbook)
- [3. Baseline at a glance](#3-baseline-at-a-glance)
- [4. Cloud logs to the SIEM](#4-cloud-logs-to-the-siem)
- [5. Verification with Prowler](#5-verification-with-prowler)
- [6. Offboarding](#6-offboarding)

## 1. Principles

- **Shared responsibility:** the provider secures the platform. Identities, configuration, network exposure, data and backups are the client's job, and these are what this baseline covers.
- **Guardrails at the top:** settings are enforced at the highest level (AWS Organizations SCPs, Azure management group policies, GCP organization policies), so new accounts, subscriptions and projects are covered automatically.
- **Identity first:** no daily work with the root / owner / super admin account; MFA for every human (phishing-resistant for admins); two break-glass accounts ([IAM checklist 8](../compliance_docs/en/iam_checklist.md#8-emergency-administrator-accounts-break-glass)); no long-lived keys for people.
- **SOC access is read-only:** a named SOC identity with security-reader roles. Write access only for the onboarding, time-limited and removed afterwards.
- **Data in the EU:** resources only in EU regions (GDPR; Germany / Austria where available), enforced by policy.
- **Nothing public by default:** no public buckets / blobs, no RDP / SSH from the internet (use the provider's bastion / session service), encryption at rest everywhere.
- **Logs are kept:** the provider's audit log is on, protected against deletion and copied to the SIEM.
- **Backups follow 3-2-1-1-0** ([backup concept](../compliance_docs/en/backup_concept.md#1-principle-the-3-2-1-1-0-rule)): immutable (vault lock / immutability), one copy outside the production account or subscription, restore tested.
- **Cost alarms:** a budget alert catches crypto mining on a hijacked account early.

## 2. Onboarding playbook

| # | Step | AWS | Azure | GCP |
|---|---|---|---|---|
| 1 | Collect client data: accounts / subscriptions / projects, owners, licences / support plan, regions in use, workloads, who approves changes | [aws 1](aws.md#1-prerequisites) | [azure 1](azure.md#1-prerequisites) | [gcp 1](gcp.md#1-prerequisites) |
| 2 | Secure the top-level identities (root / Global Admin / super admin), break-glass, SOC read-only access | [aws 2](aws.md#2-root-user-and-identities) | [azure 2](azure.md#2-identities-and-access) | [gcp 2](gcp.md#2-identities-and-access) |
| 3 | Structure and guardrails (organization / management groups / folders, region restriction, deny policies) | [aws 3](aws.md#3-organization-and-guardrails-scps) | [azure 3](azure.md#3-management-groups-and-azure-policy) | [gcp 3](gcp.md#3-organization-policies) |
| 4 | Audit logging on and protected | [aws 4](aws.md#4-logging-and-threat-detection) | [azure 4](azure.md#4-logging-and-defender-for-cloud) | [gcp 4](gcp.md#4-logging-and-security-command-center) |
| 5 | Threat detection / posture service on | GuardDuty, Security Hub | Defender for Cloud | Security Command Center |
| 6 | Network, data, compute baseline | [aws 5](aws.md#5-network-data-and-compute) | [azure 5](azure.md#5-network-data-and-compute) | [gcp 5](gcp.md#5-network-data-and-compute) |
| 7 | Backups (immutable, separate copy) and budget alerts | [aws 6](aws.md#6-backup-and-cost) | [azure 6](azure.md#6-backup-and-cost) | [gcp 6](gcp.md#6-backup-and-cost) |
| 8 | Read-only credentials for the SIEM | [aws 7](aws.md#7-logs-to-the-siem) | [azure 7](azure.md#7-logs-to-the-siem) | [gcp 7](gcp.md#7-logs-to-the-siem) |
| 9 | Prowler scan, fix or accept the findings, record in the client documentation | [5](#5-verification-with-prowler) | | |

Record every cloud environment in the client's asset inventory ([online services and contracts](../compliance_docs/en/asset_inventory.md#4-online-services-and-contracts): provider, administrator accounts, MFA, data location, contract), and every accepted deviation in the exceptions list with reason, approver and date.

## 3. Baseline at a glance

| Control | AWS | Azure | GCP |
|---|---|---|---|
| Top-level account protected | root: MFA (security key), no access keys, centralized root access | Global Admin / Owner: few, phishing-resistant MFA, PIM where licensed | super admin: 2SV with security keys, not used for GCP work |
| Human access | IAM Identity Center, MFA, permission sets | Entra ID + Conditional Access, Azure RBAC | Cloud Identity / Workspace + 2SV, IAM groups |
| No long-lived keys | no IAM users with access keys | no service principal secrets without expiry, managed identities | org policy `iam.disableServiceAccountKeyCreation` |
| Region restriction | SCP deny outside EU (global services exempt) | Azure Policy "Allowed locations" | org policy `gcp.resourceLocations` = `in:eu-locations` |
| Audit log | CloudTrail organization trail, all regions, log file validation | Activity log diagnostic setting, Entra sign-in / audit logs | Admin Activity (always on), org-level log sink |
| Threat detection / posture | GuardDuty, Security Hub (FSBP + CIS), Config, IAM Access Analyzer | Defender for Cloud (CSPM; plans for servers / storage as needed) | Security Command Center (Standard) |
| Public storage blocked | S3 Block Public Access (account level) | storage accounts: `allowBlobPublicAccess=false` | org policy `storage.publicAccessPrevention` |
| Encryption at rest | EBS default encryption per region, S3 default (on) | on by default (platform keys) | on by default (Google keys) |
| No RDP / SSH from the internet | Systems Manager Session Manager, security groups without `0.0.0.0/0` on 22 / 3389 | Azure Bastion or JIT access, NSGs | IAP TCP forwarding, OS Login, no external IPs |
| Instance metadata | IMDSv2 required (account default) | – | – |
| Immutable backups | AWS Backup + vault lock (compliance mode), copy to a backup account | Recovery Services vault: immutability locked, soft delete | Backup and DR / bucket retention lock |
| Cost alarm | AWS Budgets + Cost Anomaly Detection | Cost Management budget | Billing budget alerts |

## 4. Cloud logs to the SIEM

The Elastic Agent on the stack host pulls the cloud logs with the official Elastic integrations. The data is stored on site and kept for `LOG_RETENTION_DAYS`, like all other logs.

| Provider | Elastic integration | Transport | Credentials on the stack |
|---|---|---|---|
| AWS | `aws` – CloudTrail, GuardDuty, Security Hub findings | CloudTrail → S3 → SQS notification, the agent reads the queue | IAM user with read-only permissions on the bucket / queue (or IAM Roles Anywhere) |
| Azure | `azure` (Azure Logs) – activity log, Entra sign-in / audit logs | diagnostic settings → Event Hub, the agent reads it (checkpoints in a storage account) | Event Hub connection string (listen only) + storage account key |
| GCP | `gcp` – audit logs, firewall / VPC flow logs | org log sink → Pub/Sub topic, the agent pulls the subscription | service account key with `roles/pubsub.subscriber` on that subscription only |

The stack is on premises and cannot use a cloud-native identity, so each provider needs one narrowly scoped credential. That credential is a documented exception to "no long-lived keys": read-only on exactly the log transport, rotated yearly, stored only in `elk/.env`.

**Not automated yet** – target design (`TODO.md`), the same as for Microsoft 365 ([o365 7.2](../o365_security/README.md#72-stack-side)):

- `elk/.env`: `AWS_*`, `AZURE_*`, `GCP_*` values (empty = provider not used), asked by `elk/initial_setup.sh`.
- `elk/lib/kibana_setup.sh` adds the integration to the Fleet Server policy and creates the data views `AWS`, `Azure`, `Google Cloud`.
- `elk/detection_rules/enabled_tags.conf`: enable the provider tags (`Data Source: AWS`, `Data Source: Azure`, `Data Source: GCP`) once data arrives.
- `elk/README.md` "Logging sources" and `ADMIN_HANDBOOK.md` are updated when it is built.

## 5. Verification with Prowler

[Prowler](https://github.com/prowler-cloud/prowler) (open source, Apache 2.0) checks AWS, Azure, GCP and Microsoft 365 against the CIS benchmarks and the provider's best practices. Run it on the admin PC or the stack host with the SOC's **read-only** identity. The results stay local – nothing is uploaded.

```bash
pipx install prowler
prowler aws --profile soc-readonly --compliance cis_3.0_aws -M html csv          # AWS
prowler azure --az-cli-auth --compliance cis_2.1_azure -M html csv                # Azure (after az login)
prowler gcp --organization-id [ORG-ID] --compliance cis_3.0_gcp -M html csv       # GCP (after gcloud auth application-default login)
prowler <provider> --list-compliance                                              # available frameworks / versions
```

Run it after the onboarding and yearly with the access review. Fix every `FAIL` of severity high / critical, or accept it in the exceptions list with a reason. Keep the HTML report in the client documentation (it contains resource names – store it like other client data, not in this repository).

## 6. Offboarding

When the SOC contract ends or a cloud environment is shut down:

1. Remove the SOC identities and roles (AWS Identity Center assignment / cross-account role, Azure role assignments, GCP IAM bindings).
2. Delete the SIEM credentials (IAM user, Event Hub authorization rule, service account key) and the log transport, if the client does not need it (SQS queue, Event Hub, Pub/Sub topic and sink).
3. Hand over the break-glass credentials to the client and change them together.
4. On the stack: remove the provider values from `elk/.env` → `./restart.sh`. The collected logs expire with `LOG_RETENTION_DAYS`.
