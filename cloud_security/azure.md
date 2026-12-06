# Azure – onboarding and security baseline

Onboarding steps and minimum security settings for a client's Microsoft Azure environment. Overview, principles and the comparison with AWS / GCP: [cloud security README](README.md). Azure uses the same Entra ID tenant as Microsoft 365: identity settings (break-glass, MFA, Conditional Access, app consent) are in the [Microsoft 365 guide](../o365_security/README.md) and are done **first**. CLI: Azure CLI (`az login`) on the admin PC. Replace `[SUB-ID]` and `[TENANT-ID]`.

## Contents

- [1. Prerequisites](#1-prerequisites)
- [2. Identities and access](#2-identities-and-access)
- [3. Management groups and Azure Policy](#3-management-groups-and-azure-policy)
- [4. Logging and Defender for Cloud](#4-logging-and-defender-for-cloud)
- [5. Network, data and compute](#5-network-data-and-compute)
- [6. Backup and cost](#6-backup-and-cost)
- [7. Logs to the SIEM](#7-logs-to-the-siem)
- [8. Verification](#8-verification)

## 1. Prerequisites

Ask the client for:

- all subscriptions (`az account list -o table`), who pays for them (CSP partner, Enterprise Agreement, pay-as-you-go);
- who has Owner / User Access Administrator, and which external providers (Azure Lighthouse, guest accounts, service principals) have access;
- Entra ID licence (P1 for Conditional Access, P2 for PIM) – see [o365 1.1](../o365_security/README.md#11-licences-decide-the-method);
- regions in use and workloads (VMs, App Service, SQL, storage with customer data, AVD);
- whether the Microsoft 365 onboarding is already done (break-glass accounts, Conditional Access).

## 2. Identities and access

1. **Entra ID** baseline from the [Microsoft 365 guide 2–3](../o365_security/README.md#2-admin-accounts-and-break-glass): separate admin accounts, two break-glass accounts, MFA / Conditional Access. Microsoft enforces MFA for the Azure portal, CLI and PowerShell – service accounts that sign in interactively stop working; replace them with managed identities or service principals.
2. **Conditional Access** (P1): add a policy "Admins - Azure management - Phishing-resistant MFA": target resource **Windows Azure Service Management API**, all users with Azure roles → authentication strength phishing-resistant.
3. **Owner role:** at most 2–3 people per subscription, plus the break-glass accounts on the root management group. Check: `az role assignment list --all --include-inherited --role Owner -o table` (and `User Access Administrator`, `Contributor`). Remove assignments of former providers and of single users that should be groups.
4. **PIM** (Entra ID P2): Owner / Contributor only as *eligible* with activation (MFA, reason, max 4 h). Without P2: permanent assignments, reviewed quarterly.
5. **Service principals:** no secrets without expiry (max 12 months), prefer **managed identities** and federated credentials (GitHub Actions / DevOps). List: Entra → `App registrations` → `All applications` → `Certificates & secrets`.
6. **SOC access:** a group `SOC-Readers` with the SOC admin account; roles **Reader** and **Security Reader** on the root management group (Tenant Root Group). To assign at the root, a Global Administrator turns on Entra → `Properties` → `Access management for Azure resources` temporarily, assigns the roles, and turns it off again.
7. **Resource locks** (`CanNotDelete`) on critical resources: backup vaults, the log storage account, the Event Hub of the SIEM, production databases.

## 3. Management groups and Azure Policy

1. **Management groups:** Tenant Root Group → `[Client]` → `Production`, `Test` (and `Sandbox` if developers experiment). Move all subscriptions under them – policies and roles are assigned to the management group, not to each subscription.
2. **Azure Policy assignments** on `[Client]` (built-in policies, search by name):

| Policy | Effect | Parameter |
|---|---|---|
| Allowed locations | Deny | EU regions in use, e.g. `germanywestcentral`, `westeurope`, `northeurope` |
| Allowed locations for resource groups | Deny | the same list |
| Storage accounts should prevent shared key access / public access should be disallowed | Audit → Deny after cleanup | – |
| Storage accounts should have the minimal TLS version 1.2 | Deny (if available) or Audit | – |
| Key vaults should have deletion protection enabled | Audit | – |
| Management ports should be closed on your virtual machines | Audit | – |
| Configure backup on virtual machines without a given tag to a Recovery Services vault | DeployIfNotExists | vault of [6](#6-backup-and-cost) |
| Microsoft cloud security benchmark (initiative) | Audit (assigned by Defender for Cloud) | – |

```bash
az policy assignment create --name allowed-locations --scope /providers/Microsoft.Management/managementGroups/[mg] \
   --policy e56962a6-4747-49cd-b67b-bf8b01975c4c \
   --params '{"listOfAllowedLocations":{"value":["germanywestcentral","westeurope","northeurope"]}}'
```

Global resources (Entra, Front Door, DNS) use the location `global` – include it in the list if they are used.

## 4. Logging and Defender for Cloud

1. **Activity log** of every subscription: diagnostic setting "SOC" → all categories → to the **Event Hub** of the SIEM ([7](#7-logs-to-the-siem)) and to a storage account with immutability (time-based retention policy, e.g. 400 days) in the security subscription. The activity log itself is kept by Azure for 90 days only.
   ```bash
   az monitor diagnostic-settings subscription create --name SOC --location germanywestcentral \
      --event-hub-name [hub] --event-hub-auth-rule [namespace-rule-id] \
      --logs '[{"category":"Administrative","enabled":true},{"category":"Security","enabled":true},{"category":"Policy","enabled":true},{"category":"Alert","enabled":true}]'
   ```
2. **Entra ID logs** (P1 needed): Entra → `Monitoring` → `Diagnostic settings` → `SignInLogs`, `NonInteractiveUserSignInLogs`, `ServicePrincipalSignInLogs`, `AuditLogs`, `RiskyUsers` → the same Event Hub. This also gives the full sign-in logs the Microsoft 365 audit log lacks ([o365 7](../o365_security/README.md#7-audit-log-to-the-siem)).
3. **Defender for Cloud:** `Environment settings` → every subscription → **Foundational CSPM** (free) on, the Microsoft cloud security benchmark assigned. Paid plans by need: **Defender for Servers Plan 1** for VMs (Defender for Endpoint, vulnerability assessment; Plan 2 adds just-in-time VM access and file integrity monitoring), **Defender for Storage** for storage with uploads from outside, Defender for SQL / Key Vault / App Service for those workloads. `Email notifications`: the SOC and the client's IT, severity high.
4. **Resource logs** for Key Vault (`AuditEvent`), storage accounts with customer data, SQL (auditing), and **VNet flow logs** (Network Watcher – the successor of NSG flow logs) → storage / Event Hub.

## 5. Network, data and compute

| # | Setting | How |
|---|---|---|
| 1 | No RDP / SSH from the internet | no public IP on VMs, NSGs without `Any`/`Internet` on 22, 3389, database ports; admin access via **Azure Bastion** (Basic / Developer SKU) or just-in-time access (Defender for Servers Plan 2), or a VPN to the site |
| 2 | Storage accounts | `az storage account update -n [name] -g [rg] --allow-blob-public-access false --min-tls-version TLS1_2 --https-only true`; shared key access off where the applications support Entra authentication; private endpoints or firewall for data with personal information |
| 3 | Key Vault | RBAC permission model, soft delete + **purge protection**, firewall / private endpoint |
| 4 | Databases (Azure SQL, PostgreSQL, MySQL) | no "Allow Azure services" / public access to `0.0.0.0`, Entra authentication, auditing on, private endpoint |
| 5 | VMs | Azure Monitor agent or the SOC enrollment bundle for VMs that are servers of the site ([CLIENT_ENROLLMENT_HANDBOOK.md](../CLIENT_ENROLLMENT_HANDBOOK.md)); update management via **Azure Update Manager** (periodic assessment + maintenance configuration); disk encryption at host or Azure Disk Encryption for sensitive data |
| 6 | App Service / Functions | HTTPS only, TLS 1.2+, FTP disabled (`FTPS only` or off), managed identity instead of connection strings |
| 7 | Public endpoints | list public IPs / app URLs (`az network public-ip list -o table`) and add them to the vulnerability scan (GVM) |

## 6. Backup and cost

1. **Recovery Services vault** (or Backup vault) per region: soft delete always on, **immutability enabled and locked**, Multi-user authorization (Resource Guard in the security subscription) for critical operations. Backup policy: daily, 30 days + monthly, 12 months for VMs, SQL in VM, Azure Files; blob storage with operational backup / versioning.
2. **Copy outside the subscription:** cross-region restore (GRS vault) and, for 3-2-1-1-0, an export / second backup to the site's TrueNAS or another provider for the critical data ([backup concept](../compliance_docs/en/backup_concept.md#3-backup-targets)). Restore test at least yearly.
3. **Budgets:** Cost Management → `Budgets` per subscription, alerts at 80 % / 100 % actual and 100 % forecast to the client and the SOC. `Cost alerts` → anomaly alerts on.

## 7. Logs to the SIEM

Transport for the Elastic `azure` integration ([README 4](README.md#4-cloud-logs-to-the-siem) – stack side not automated yet):

1. In the security subscription: **Event Hub namespace** (Standard tier – Basic allows only one consumer group), one Event Hub `soc-siem` (1 partition per 1 MB/s, retention 1–7 days), consumer group `elastic`.
2. Shared access policy on the Event Hub: `soc-siem-listen` with **Listen** only → its connection string goes to `elk/.env`.
3. Storage account `[client]socsiemckpt` for the integration's checkpoints (no public access, TLS 1.2); its access key also goes to `elk/.env`. Rotate both keys yearly.
4. Point all diagnostic settings of [4](#4-logging-and-defender-for-cloud) to this Event Hub. Costs: Event Hub Standard with one throughput unit is in the range of a few tens of euros per month – agree with the client.
5. Detection rules to plan (with the stack side): break-glass sign-in, role assignment Owner / User Access Administrator, policy assignment deleted, diagnostic setting deleted, NSG rule opened to the internet, Defender for Cloud alerts high.

## 8. Verification

| Check | Expected |
|---|---|
| `az role assignment list --all --include-inherited --role Owner -o table` | 2–3 named admins (or PIM-eligible), break-glass on the root |
| `az account management-group list -o table` | all subscriptions under `[Client]` |
| `az policy assignment list --scope /providers/Microsoft.Management/managementGroups/[mg] -o table` | the assignments of [3](#3-management-groups-and-azure-policy) |
| `az monitor diagnostic-settings subscription list` (every subscription) | setting `SOC` with all categories |
| Defender for Cloud → `Environment settings` | CSPM on for every subscription, plans as agreed, e-mail notifications set |
| Defender for Cloud → `Regulatory compliance` / `Secure score` | score recorded, high findings fixed or accepted |
| `az storage account list --query "[].{n:name,public:allowBlobPublicAccess,tls:minimumTlsVersion}" -o table` | `public: false`, `TLS1_2` |
| Recovery Services vault → `Properties` | immutability locked, soft delete on, last backup jobs succeeded |
| Prowler ([README 5](README.md#5-verification-with-prowler)) | no open high / critical findings without an exception |
