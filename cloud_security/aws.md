# AWS – onboarding and security baseline

Onboarding steps and minimum security settings for a client's Amazon Web Services environment. Overview, principles and the comparison with Azure / GCP: [cloud security README](README.md). CLI: AWS CLI v2 on the admin PC, signed in with the onboarding identity (`aws configure sso`). Replace `[ACCOUNT-ID]`, `[ORG-ID]` and `[REGION]`.

## Contents

- [1. Prerequisites](#1-prerequisites)
- [2. Root user and identities](#2-root-user-and-identities)
- [3. Organization and guardrails (SCPs)](#3-organization-and-guardrails-scps)
- [4. Logging and threat detection](#4-logging-and-threat-detection)
- [5. Network, data and compute](#5-network-data-and-compute)
- [6. Backup and cost](#6-backup-and-cost)
- [7. Logs to the SIEM](#7-logs-to-the-siem)
- [8. Verification](#8-verification)

## 1. Prerequisites

Ask the client for:

- all AWS accounts (account IDs), and whether AWS Organizations is used (management account?);
- who has root access (e-mail address of the root user, MFA device), and which IAM users / access keys exist;
- regions in use and workloads (EC2, RDS, S3 with customer data, Lambda …);
- external providers with access (cross-account roles, IAM users of a former provider);
- billing contact and support plan.

Target structure for an SME: the **management account** only for billing and Organizations (no workloads), one **workload account** (or prod / test), optionally a **log archive / backup account**. For a client with a single standalone account, create an organization with that account as management account first, and move workloads into a new member account when it is practical.

## 2. Root user and identities

1. **Root user** of every account: MFA with a **security key / passkey** (two keys, one in the safe), no access keys (`aws iam get-account-summary` → `AccountAccessKeysPresent: 0`), a strong password in the sealed emergency envelope. Set the security contact: `Account` → `Alternate contacts` → security = the SOC / the client's IT.
2. **Centralized root access** (Organizations): IAM → `Root access management` → enable. Then remove the root credentials of the member accounts – root actions there are done from the management account when needed.
3. **IAM Identity Center** (in the management account, home region in the EU) for all people: users or the Entra ID / Google identity as source (SCIM), **MFA required** (`Settings` → `Authentication` → MFA every sign-in, security keys / authenticator apps). Permission sets: `AdministratorAccess` (2–4 admins, session 4 h), `PowerUserAccess` or narrower for developers, `ReadOnlyAccess`.
4. **No IAM users for people.** Existing IAM users: create the person in Identity Center, then delete the IAM user and its keys. Workloads use IAM roles (instance profiles, task roles), never access keys.
5. **Break-glass:** the root user of the management account (step 1), plus one IAM user `breakglass` with `AdministratorAccess`, security key MFA, no access keys, password in the emergency envelope. Every sign-in raises an alert (SIEM rule on CloudTrail `ConsoleLogin` of root / `breakglass`, [7](#7-logs-to-the-siem)).
6. **SOC access:** permission set `SOC-ReadOnly` with the AWS managed policies `SecurityAudit` and `ViewOnlyAccess`, assigned to the SOC user in every account. For the onboarding, `AdministratorAccess` for a limited time – remove it afterwards.
7. **IAM Access Analyzer:** create an organization analyzer for external access (`aws accessanalyzer create-analyzer --analyzer-name org --type ORGANIZATION`). Review the findings: roles / buckets shared with unknown accounts.

```bash
aws iam get-account-summary --query 'SummaryMap.[AccountMFAEnabled,AccountAccessKeysPresent]'   # expect [1, 0]
aws iam generate-credential-report && aws iam get-credential-report --query Content --output text | base64 -d | cut -d, -f1,4,8,9,10,14
```

## 3. Organization and guardrails (SCPs)

Organizations → `Policies` → `Service control policies` → enable, then attach to the root (or the workload OU). Test on a test OU first – an SCP also blocks admins.

| SCP | Effect |
|---|---|
| Deny leaving the organization | `organizations:LeaveOrganization` |
| Protect the security services | deny `cloudtrail:StopLogging`, `cloudtrail:DeleteTrail`, `cloudtrail:UpdateTrail`, `guardduty:DeleteDetector`, `guardduty:DisassociateFromMasterAccount`, `config:StopConfigurationRecorder`, `config:DeleteConfigurationRecorder`, `securityhub:DisableSecurityHub`, `access-analyzer:DeleteAnalyzer` |
| Regions: EU only | the AWS example SCP "Deny access to AWS based on the requested Region" with `aws:RequestedRegion` not in e.g. `eu-central-1` (Frankfurt), `eu-central-2` (Zurich), `eu-west-1` and the global services exempted (IAM, Organizations, CloudFront, Route 53, Support, `us-east-1` for global endpoints) |
| Deny root in member accounts | deny `*` for `arn:aws:iam::*:root` (not needed with centralized root access, harmless as a second line) |
| Protect S3 Block Public Access | deny `s3:PutAccountPublicAccessBlock` |

Keep the SCP JSON files in the client documentation, so they can be re-applied and reviewed.

## 4. Logging and threat detection

Use the management account (or a security account as delegated administrator) and enable every service **for the whole organization and all used regions**:

1. **CloudTrail organization trail:** all regions, management events (read + write), log file validation, S3 bucket in the log archive account with versioning and **Object Lock** (compliance mode, e.g. 400 days), SSE-KMS. Optional (cost): S3 data events for buckets with customer data.
   ```bash
   aws cloudtrail create-trail --name org-trail --s3-bucket-name [bucket] --is-multi-region-trail \
       --is-organization-trail --enable-log-file-validation --kms-key-id [key-arn]
   aws cloudtrail start-logging --name org-trail
   ```
2. **GuardDuty:** delegated administrator → auto-enable for all accounts, every region in use (`aws guardduty create-detector --enable` per region for a standalone account). Protection plans: S3, EKS / runtime only if used, Malware Protection for EC2 when there are EC2 instances.
3. **AWS Config:** recorder in every used region (all resources, global resources in one region only), delivery to the log archive bucket. Needed for Security Hub.
4. **Security Hub:** standards **AWS Foundational Security Best Practices** and **CIS AWS Foundations Benchmark**, central configuration for the organization, cross-region aggregation into the home region.
5. **IAM Access Analyzer:** see [2](#2-root-user-and-identities).
6. **VPC flow logs** for VPCs with workloads (to CloudWatch Logs or S3, reject + accept).

## 5. Network, data and compute

| # | Setting | How |
|---|---|---|
| 1 | S3 Block Public Access on account level (every account) | `aws s3control put-public-access-block --account-id [ACCOUNT-ID] --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true` – a public website goes through CloudFront with origin access control instead |
| 2 | EBS encryption by default (every region) | `aws ec2 enable-ebs-encryption-by-default --region [REGION]` |
| 3 | IMDSv2 required for new instances (every region) | `aws ec2 modify-instance-metadata-defaults --http-tokens required --http-put-response-hop-limit 2 --region [REGION]`; existing instances: `aws ec2 modify-instance-metadata-options --instance-id [id] --http-tokens required` |
| 4 | No RDP / SSH from the internet | security groups without `0.0.0.0/0` / `::/0` on 22, 3389 and database ports; admin access via **Systems Manager Session Manager** (SSM agent + instance role `AmazonSSMManagedInstanceCore`) or a VPN to the site |
| 5 | Default VPCs | delete them in unused regions (or rely on the region SCP); do not run workloads in a default VPC |
| 6 | Databases (RDS) not public | `PubliclyAccessible=false`, encryption on, automated backups ≥ 7 days, deletion protection |
| 7 | Patching | Systems Manager Patch Manager (patch baseline + maintenance window) for EC2 – or the enrollment bundle, if the instance is a normal server of the site ([CLIENT_ENROLLMENT_HANDBOOK.md](../CLIENT_ENROLLMENT_HANDBOOK.md)) |
| 8 | Secrets | Secrets Manager / Parameter Store (SecureString), never in user data, AMIs or code |
| 9 | Public endpoints | list them (`aws ec2 describe-addresses`, load balancers, API Gateway, Lambda function URLs) and add them to the vulnerability scan (GVM) |

## 6. Backup and cost

1. **AWS Backup:** backup plan (daily, 35 days + monthly, 12 months) for EC2 / EBS, RDS, EFS, S3 with customer data. Vault with **Vault Lock in compliance mode** (immutable). Copy to a vault in a separate backup account (and second EU region) – that is the copy outside the production account (3-2-1-1-0). Restore test at least yearly ([backup concept 7](../compliance_docs/en/backup_concept.md#7-restore-tests)).
2. **Budgets:** `Billing` → `Budgets` → monthly cost budget with alerts at 80 % / 100 % (actual) and 100 % (forecast) to the client and the SOC.
3. **Cost Anomaly Detection:** monitor for AWS services, daily alert e-mail – an unexpected jump is often a compromised account (crypto mining).

## 7. Logs to the SIEM

Transport for the Elastic `aws` integration ([README 4](README.md#4-cloud-logs-to-the-siem) – stack side not automated yet):

1. In the log archive account: SQS queue `soc-siem-cloudtrail` (same region as the bucket). S3 event notification on the CloudTrail bucket: `s3:ObjectCreated:*` → the queue. The queue policy allows `s3.amazonaws.com` from that bucket.
2. GuardDuty / Security Hub findings: EventBridge rule (findings) → Firehose → S3 bucket with a second SQS notification, or the integration's API-based data streams if they are offered for the package version in use.
3. **SIEM credential:** IAM user `soc-siem-reader` in the log archive account, no console access, inline policy only: `sqs:ReceiveMessage`, `sqs:DeleteMessage`, `sqs:ChangeMessageVisibility`, `sqs:GetQueueAttributes` on the queue; `s3:GetObject` on the log bucket; `kms:Decrypt` on the trail key. One access key, rotated yearly, stored only in `elk/.env` – documented exception to "no access keys". More secure but more work: IAM Roles Anywhere with a certificate from the stack CA.
4. Detection rules to plan (with the stack side): root / break-glass `ConsoleLogin`, console login without MFA, CloudTrail / GuardDuty changes, new IAM user or access key, security group opened to `0.0.0.0/0`, GuardDuty findings high.

## 8. Verification

| Check | Expected |
|---|---|
| `aws iam get-account-summary` (every account) | `AccountMFAEnabled: 1`, `AccountAccessKeysPresent: 0` |
| credential report | no IAM users for people; no access key older than 1 year; break-glass with MFA |
| `aws organizations list-policies --filter SERVICE_CONTROL_POLICY` | the SCPs of [3](#3-organization-and-guardrails-scps), attached |
| `aws cloudtrail get-trail-status --name org-trail` | `IsLogging: true` |
| `aws guardduty list-detectors` (every used region) | one detector, enabled for all accounts |
| Security Hub → `Security standards` | FSBP + CIS enabled, score recorded, high / critical findings fixed or accepted |
| `aws s3control get-public-access-block --account-id [ACCOUNT-ID]` | all four `true` |
| `aws ec2 get-ebs-encryption-by-default`, `aws ec2 get-instance-metadata-defaults` | `true` / `HttpTokens: required` |
| AWS Backup → vault | Vault Lock compliance mode, copy job to the backup account succeeds |
| Prowler ([README 5](README.md#5-verification-with-prowler)) | no open high / critical findings without an exception |
