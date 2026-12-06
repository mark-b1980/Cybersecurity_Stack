# Google Cloud – onboarding and security baseline

Onboarding steps and minimum security settings for a client's Google Cloud environment. Overview, principles and the comparison with AWS / Azure: [cloud security README](README.md). CLI: Google Cloud CLI (`gcloud auth login`) on the admin PC. Replace `[ORG-ID]`, `[PROJECT]` and `[BILLING-ACCOUNT]`.

## Contents

- [1. Prerequisites](#1-prerequisites)
- [2. Identities and access](#2-identities-and-access)
- [3. Organization policies](#3-organization-policies)
- [4. Logging and Security Command Center](#4-logging-and-security-command-center)
- [5. Network, data and compute](#5-network-data-and-compute)
- [6. Backup and cost](#6-backup-and-cost)
- [7. Logs to the SIEM](#7-logs-to-the-siem)
- [8. Verification](#8-verification)

## 1. Prerequisites

Ask the client for:

- the **organization** (`gcloud organizations list`) – it exists only with Google Workspace or Cloud Identity for the client's domain. Projects without an organization (created with private Gmail accounts) are moved into it first;
- all projects and billing accounts (`gcloud projects list`, `gcloud billing accounts list`);
- who is super admin (Workspace / Cloud Identity) and who has `Owner` / `Organization Administrator`;
- regions in use and workloads (Compute Engine, Cloud Run, Cloud SQL, GKE, buckets with customer data);
- external providers with access (other domains in IAM, service account keys given away).

Target structure: organization → folders `Production`, `Test` (and `Sandbox`) → projects. A project `[client]-security` holds the log sink, the Pub/Sub topic of the SIEM and the backup vaults.

## 2. Identities and access

1. **Super admins** (Workspace / Cloud Identity): 2–4 named accounts plus a break-glass account, **2-step verification enforced with security keys** (Admin console → `Security` → `Authentication` → `2-step verification` → allowed methods: only security key, for the super admin group). Super admin accounts are not used for daily Google Cloud work.
2. **2-step verification for all users:** enforced for the whole domain (authenticator app / passkey; no SMS). Same rule as [IT security policy 16.2](../compliance_docs/en/it_sec_policy.md#162-multi-factor-authentication-mfa).
3. **IAM by groups:** `gcp-org-admins@` (Organization Administrator), `gcp-billing-admins@`, `gcp-security@` (Security Admin), `gcp-devops@` (per folder). Assign roles to groups, not to single users. No basic roles (`Owner`, `Editor`) for people on the organization or folders; on projects only where no predefined role is enough.
4. **Domain-restricted sharing** (org policy `iam.allowedPolicyMemberDomains`, [3](#3-organization-policies)): IAM bindings only for the client's Cloud Identity customer ID – blocks access for private Gmail accounts and unknown domains.
5. **Service accounts:** no keys ([3](#3-organization-policies)); workloads use attached service accounts, external CI uses **Workload Identity Federation**. Default compute / App Engine service accounts get no automatic `Editor` (org policy `iam.automaticIamGrantsForDefaultServiceAccounts`).
6. **SOC access:** group `soc@` with the SOC's Cloud Identity account, roles on the organization: `roles/iam.securityReviewer`, `roles/securitycenter.findingsViewer`, `roles/viewer` (or `roles/browser` + `roles/cloudasset.viewer` if the client does not want the SOC to see data in resources). For the onboarding, `roles/resourcemanager.organizationAdmin` for a limited time (IAM conditions with an expiry date).
7. Review: `gcloud organizations get-iam-policy [ORG-ID]`, and IAM → `Recommender` (excess permissions) per project.

## 3. Organization policies

Set on the organization (folders inherit). Check every one with the client – some block existing workloads. Since 2024, new organizations have several of them enforced by default ("secure by default"); check and set them on older organizations.

| Constraint | Setting | Effect |
|---|---|---|
| `iam.disableServiceAccountKeyCreation` | enforced | no new service account keys (exception for the SIEM project only, [7](#7-logs-to-the-siem)) |
| `iam.disableServiceAccountKeyUpload` | enforced | no uploaded keys |
| `iam.allowedPolicyMemberDomains` | allow the client's customer ID(s) | domain-restricted sharing |
| `iam.automaticIamGrantsForDefaultServiceAccounts` | enforced | default service accounts without `Editor` |
| `gcp.resourceLocations` | `in:eu-locations` | resources only in EU regions |
| `storage.publicAccessPrevention` | enforced | no public buckets (a public website goes through a load balancer / CDN) |
| `storage.uniformBucketLevelAccess` | enforced | IAM only, no object ACLs |
| `compute.skipDefaultNetworkCreation` | enforced | no default network with open firewall rules in new projects |
| `compute.vmExternalIpAccess` | deny all (list exceptions) | no public IPs on VMs |
| `compute.requireOsLogin` | enforced | SSH via IAM (OS Login), no project-wide SSH keys |
| `compute.disableSerialPortAccess` | enforced | no serial console |
| `sql.restrictPublicIp` | enforced | Cloud SQL without public IP |
| `essentialcontacts.allowedContactDomains` | client + SOC domain | security notifications only to known addresses |

```bash
gcloud resource-manager org-policies enable-enforce iam.disableServiceAccountKeyCreation --organization=[ORG-ID]
gcloud resource-manager org-policies allow gcp.resourceLocations in:eu-locations --organization=[ORG-ID]
gcloud resource-manager org-policies list --organization=[ORG-ID]
```

**Essential contacts:** IAM → `Essential contacts` on the organization → category `Security` and `Technical` → the SOC and the client's IT.

## 4. Logging and Security Command Center

1. **Admin Activity** audit logs are always on (kept 400 days in the `_Required` bucket). **Data Access** logs are off by default and cost money: enable them (`Admin read`, `Data read`, `Data write`) for IAM, Cloud Storage buckets with customer data, Cloud SQL and Secret Manager (IAM → `Audit logs`).
2. **Organization log sink** to the Pub/Sub topic of the SIEM ([7](#7-logs-to-the-siem)) and to a locked log bucket (retention ≥ 400 days, `--locked`) in the security project:
   ```bash
   gcloud logging sinks create soc-siem pubsub.googleapis.com/projects/[client]-security/topics/soc-siem \
      --organization=[ORG-ID] --include-children \
      --log-filter='logName:"cloudaudit.googleapis.com" OR logName:"compute.googleapis.com%2Ffirewall" OR log_id("compute.googleapis.com/vpc_flows")'
   ```
   Grant the writer identity the sink prints `roles/pubsub.publisher` on the topic.
3. **Security Command Center Standard** (free) on the organization: Security Health Analytics (misconfigurations), Web Security Scanner for App Engine / Cloud Run sites. Premium / Enterprise (paid) adds Event Threat Detection – agree with the client. Notifications for high / critical findings: SCC → `Settings` → continuous export to Pub/Sub, or SCC notifications.
4. **VPC flow logs** and **firewall rules logging** on subnets / rules with workloads (sampling 0.5, aggregation 5 s – watch the cost).

## 5. Network, data and compute

| # | Setting | How |
|---|---|---|
| 1 | Default network | delete it in existing projects (`gcloud compute networks delete default`) once nothing uses it; new projects get none ([3](#3-organization-policies)) |
| 2 | No RDP / SSH from the internet | firewall rules without `0.0.0.0/0` on 22, 3389, database ports; SSH / RDP only through **IAP TCP forwarding** (allow `35.235.240.0/20` on 22 / 3389, role `roles/iap.tunnelResourceAccessor`); outbound internet via Cloud NAT |
| 3 | Buckets | uniform access, public access prevention, versioning for customer data, `gcloud storage buckets list --format="table(name,iamConfiguration.publicAccessPrevention)"` |
| 4 | Cloud SQL | no public IP (private IP / Cloud SQL Auth Proxy), automated backups + point-in-time recovery, deletion protection, `require SSL` |
| 5 | VMs | Shielded VM (secure boot, vTPM), OS Login, no default service account with the `cloud-platform` scope; patching via **VM Manager** (OS patch management) or the SOC enrollment bundle for servers of the site ([CLIENT_ENROLLMENT_HANDBOOK.md](../CLIENT_ENROLLMENT_HANDBOOK.md)) |
| 6 | Secrets | Secret Manager, never in metadata, startup scripts or code |
| 7 | Public endpoints | list external IPs / load balancers (`gcloud compute addresses list`, `gcloud compute forwarding-rules list`) and add them to the vulnerability scan (GVM) |

## 6. Backup and cost

1. **Backup and DR Service** with a **backup vault** (enforced minimum retention – immutable) for Compute Engine and Cloud SQL, in the security project; or snapshot schedules + Cloud SQL backups as a minimum. Buckets with customer data: object versioning + bucket **retention policy, locked** (`gcloud storage buckets update gs://[bucket] --retention-period=30d` then `--lock-retention-period`).
2. **Copy outside the project / provider:** for 3-2-1-1-0, a second copy of the critical data to the site's TrueNAS or another provider ([backup concept](../compliance_docs/en/backup_concept.md#3-backup-targets)). Restore test at least yearly.
3. **Budget alerts:** Billing → `Budgets & alerts` per billing account / project, alerts at 50 / 90 / 100 % actual and 100 % forecast to the billing admins, the client and the SOC.

## 7. Logs to the SIEM

Transport for the Elastic `gcp` integration ([README 4](README.md#4-cloud-logs-to-the-siem) – stack side not automated yet):

1. Security project: Pub/Sub topic `soc-siem` (the sink of [4](#4-logging-and-security-command-center)), pull subscription `soc-siem-elastic` (ack deadline 60 s, retention 7 days, so data survives a stack outage).
2. Service account `soc-siem-reader@[client]-security.iam.gserviceaccount.com` with **only** `roles/pubsub.subscriber` on that subscription (and `roles/pubsub.viewer` on the subscription if the integration checks it).
3. The stack is on premises and needs a **service account key** (JSON) – the one documented exception to `iam.disableServiceAccountKeyCreation`: override the policy on the security project only (`gcloud resource-manager org-policies disable-enforce iam.disableServiceAccountKeyCreation --project=[client]-security`), create the key, then enforce it again. The key goes only to `elk/.env`, is rotated yearly, and the old key is deleted.
4. Detection rules to plan (with the stack side): super admin / break-glass sign-in (Workspace login audit – Workspace integration), IAM binding with `Owner` or an external domain, org policy changed, sink or audit config deleted, firewall rule opened to `0.0.0.0/0`, service account key created.

## 8. Verification

| Check | Expected |
|---|---|
| Admin console → `Security` → `2-step verification` | enforced for all, security keys only for super admins |
| `gcloud organizations get-iam-policy [ORG-ID]` | roles only for groups, no `Owner` / `Editor` for people, no foreign domains |
| `gcloud resource-manager org-policies list --organization=[ORG-ID]` | the constraints of [3](#3-organization-policies) |
| `gcloud logging sinks list --organization=[ORG-ID]` | `soc-siem` with `--include-children`, writer identity has publisher on the topic |
| `gcloud iam service-accounts keys list --iam-account=[sa] --managed-by=user` (every project) | no user-managed keys except the SIEM reader |
| Security Command Center → `Findings` | high / critical fixed or accepted |
| `gcloud compute firewall-rules list --filter="sourceRanges:0.0.0.0/0"` | none on 22, 3389 or database ports |
| Billing → `Budgets & alerts` | budget with alert recipients for every billing account |
| Prowler ([README 5](README.md#5-verification-with-prowler)) | no open high / critical findings without an exception |
