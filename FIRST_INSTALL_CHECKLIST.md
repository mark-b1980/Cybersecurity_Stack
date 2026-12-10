# First install checklist – new client site

All steps for a new site, in order. Each one links to the documentation where the work is described. Tick them off in a copy kept in the client documentation, not in the repository.

## Contents

- [1. Preparation](#1-preparation)
- [2. Firewall (pfSense)](#2-firewall-pfsense)
- [3. Backup server (TrueNAS)](#3-backup-server-truenas)
- [4. Stack host](#4-stack-host)
- [5. SIEM (ELK) and log sources](#5-siem-elk-and-log-sources)
- [6. Velociraptor and GLPI](#6-velociraptor-and-glpi)
- [7. Endpoint enrollment](#7-endpoint-enrollment)
- [8. Backup of the stack](#8-backup-of-the-stack)
- [9. Cloud, Microsoft 365, domains and e-mail](#9-cloud-microsoft-365-domains-and-e-mail)
- [10. Tuning after 1–2 weeks](#10-tuning-after-12-weeks)
- [11. Client documentation](#11-client-documentation)
- [12. Finishing steps and handover](#12-finishing-steps-and-handover)

## 1. Preparation

- [ ] Collect devices, software and online services of the site – [asset inventory](compliance_docs/en/asset_inventory.md)
- [ ] Size the stack host – [ELK README 0.1](elk/README.md#01-host-sizing-single-host)
- [ ] Overview of the stack and the operator tasks – [ADMIN_HANDBOOK 1](ADMIN_HANDBOOK.md#1-overview)

## 2. Firewall (pfSense)

- [ ] System basics and aliases – [pfSense 1](pfsense/README.md#1-system-basics--aliases)
- [ ] Internal CA (needed for TrueNAS, switches and the enrollment) – [pfSense 8](pfsense/README.md#8-internal-ca-certificates-for-internal-services)
- [ ] Firewall rules baseline – [pfSense 5](pfsense/README.md#5-firewall-rules-minimum-baseline)
- [ ] Suricata – [pfSense 2](pfsense/README.md#2-suricata)
- [ ] pfBlockerNG – [pfSense 3](pfsense/README.md#3-pfblockerng-setup)
- [ ] WireGuard VPN (admin access, home office – always-on for notebooks) – [pfSense 4](pfsense/README.md#4-wireguard-vpn-admin-access--home-office); alias `HOST_SOC` + SOC agent rules – [pfSense 5](pfsense/README.md#5-firewall-rules-minimum-baseline)
- [ ] Internal DNS names (stack host, TrueNAS) – [custom_dns_records.md](pfsense/custom_dns_records.md)
- [ ] Hardening and maintenance – [pfSense 7](pfsense/README.md#7-hardening--maintenance)

## 3. Backup server (TrueNAS)

- [ ] Install TrueNAS, admin user – [TrueNAS 1](true_nas/README.md#1-setup-the-server), [2](true_nas/README.md#2-setup-user-and-truenas_admin)
- [ ] Pool, datasets, snapshot task, UrBackup – deploy script [TrueNAS 3](true_nas/README.md#3-run-deploy-script) or by hand [steps 1–10](true_nas/README.md#manual-creation-steps)
- [ ] Hardening, MFA, e-mail alerts – [TrueNAS 11](true_nas/README.md#11-hardening)
- [ ] Off-site copy – [TrueNAS 12](true_nas/README.md#12-offsite-copy)
- [ ] Export the configuration – [TrueNAS 13](true_nas/README.md#13-exporting-the-configuration)
- [ ] HTTPS certificate from the internal CA – [TrueNAS 15](true_nas/README.md#15-https-certificate-from-the-pfsense-internal-ca)
- [ ] Optional file server pool – [TrueNAS F1–F10](true_nas/README.md#fileserver-pool-optional)

## 4. Stack host

- [ ] Install Debian 13, clone the repository, run `sudo ./setup_on_debian_13.sh` – [ADMIN_HANDBOOK 3](ADMIN_HANDBOOK.md#3-deploying-a-new-site)
- [ ] SSH with key + TOTP – [host_hardening](host_hardening/README.md)
- [ ] Security updates as cron job (security only) – [host_hardening](host_hardening/README.md#security-updates-debian--ubuntu-red-hat-family)
- [ ] Security of the stack host (secrets, admin access) – [ADMIN_HANDBOOK 10](ADMIN_HANDBOOK.md#10-security-of-the-stack-host)

## 5. SIEM (ELK) and log sources

- [ ] Install ELK (`elk/initial_setup.sh`), store `elk/.env` in the password manager – [ELK README 0](elk/README.md#0-deployment-playbook-new-client-site)
- [ ] Site values: DNS servers, scanners, guest networks, home countries – [ELK README 7](elk/README.md#7-detection-rules) (`custom_vars.conf`)
- [ ] pfSense syslog and NetFlow – [ELK README 2.3](elk/README.md#23-pfsense--step-by-step), [pfSense 6](pfsense/README.md#6-logging--monitoring)
- [ ] Access points and switches – [ELK README 2.5](elk/README.md#25-access-points-and-switches-port-5143--514)
- [ ] TrueNAS syslog – [TrueNAS 16](true_nas/README.md#16-sending-logs-to-the-siem-syslog), [ELK README 2.9](elk/README.md#29-truenas-port-5144); backup check to the SIEM (`SIEM_HOST`) – [TrueNAS 10.5](true_nas/README.md#105-daily-backup-check-cron-job)
- [ ] Hypervisors (Proxmox VE / ESXi), iDRAC / iLO, UPS – [ELK README 2.10](elk/README.md#210-hypervisors-and-ups-proxmox-ve-esxi-ups)
- [ ] Stack messages from scripts – [ELK README 2.4](elk/README.md#24-stack-messages-port-5142)
- [ ] Web host logs (if the client has websites at a hosting provider) – [ADMIN_HANDBOOK 8.4](ADMIN_HANDBOOK.md#84-web-host-logs-websites-at-a-hosting-provider)
- [ ] Check that data arrives – [ELK README 2.1](elk/README.md#21-overview)

## 6. Velociraptor and GLPI

- [ ] Velociraptor – [Velociraptor README 0](velociraptor/README.md#0-deployment-playbook-new-client-site)
- [ ] GLPI – [GLPI README 0](glpi/README.md#0-deployment-playbook-new-client-site)
- [ ] Network discovery: ranges, SNMP credentials, pfSense rules for other VLANs – [GLPI README 5.5](glpi/README.md#55-network-discovery-devices-without-an-agent)
- [ ] GVM: install, wait for the feed, weekly scans of all networks, pfSense rules – [GVM README 0](gvm/README.md#0-deployment-playbook-new-client-site)

## 7. Endpoint enrollment

- [ ] Site files: CA certificates, `enroll.conf` – [enrollment 2.1](CLIENT_ENROLLMENT_HANDBOOK.md#21-site-files-ca-certificates-and-settings)
- [ ] pfSense rules for the agents – [enrollment 2.2](CLIENT_ENROLLMENT_HANDBOOK.md#22-network-rules-on-the-pfsense)
- [ ] AppLocker site paths: ask the client where own scripts / tools live → `enrollment/site/applocker-allow.conf` (unsure: `APPLOCKER_MODE=Audit` first) – [baseline README 2.4](endpoint_security/baseline/README.md#24-windows-applocker)
- [ ] Build the bundle and the enrollment commands – [enrollment 2.3](CLIENT_ENROLLMENT_HANDBOOK.md#23-building-the-bundle-and-the-enrollment-commands)
- [ ] Without AD: document the LAPS exception – [enrollment 6](CLIENT_ENROLLMENT_HANDBOOK.md#6-local-administrator-passwords-laps-or-documented-exception)
- [ ] Windows with AD (group policy) – [enrollment 3.1](CLIENT_ENROLLMENT_HANDBOOK.md#31-sites-with-active-directory-group-policy)
- [ ] Windows without AD (one command per PC) – [enrollment 3.2](CLIENT_ENROLLMENT_HANDBOOK.md#32-sites-without-active-directory-one-command-per-pc)
- [ ] Linux – [enrollment 4](CLIENT_ENROLLMENT_HANDBOOK.md#4-linux)
- [ ] macOS – [enrollment 5](CLIENT_ENROLLMENT_HANDBOOK.md#5-macos)
- [ ] Trust the internal CA on the clients – [pfSense 8.6](pfsense/README.md#86-trust-the-ca-on-clients)
- [ ] Check every host: agents, baseline, BitLocker keys; AppLocker test on one PC ([baseline README 2.4](endpoint_security/baseline/README.md#24-windows-applocker)) – [enrollment 7](CLIENT_ENROLLMENT_HANDBOOK.md#7-checking-and-troubleshooting)

## 8. Backup of the stack

- [ ] ELK snapshots and the UrBackup include / exclude list – [ELK README 3](elk/README.md#3-backup--daily-snapshots)
- [ ] Velociraptor backup – [Velociraptor README 3](velociraptor/README.md#3-backup)
- [ ] GLPI backup – [GLPI README 3](glpi/README.md#3-backup)
- [ ] Restore test – [TrueNAS 14](true_nas/README.md#14-testing-the-restore) with the [restore procedures](true_nas/urbackup_restore.md), [ELK README 4](elk/README.md#4-restore)

## 9. Cloud, Microsoft 365, domains and e-mail

- [ ] Microsoft 365 (if used) – [M365 playbook](o365_security/README.md#0-onboarding-playbook)
- [ ] Azure / AWS / Google Cloud (if used) – [cloud playbook](cloud_security/README.md#2-onboarding-playbook)
- [ ] E-mail domains: SPF, DKIM, DMARC, MTA-STS (`domain_security/check_mail_dns.sh <domain>`) – [e-mail checklist](domain_security/email_sec.md#9-checklist)
- [ ] Domains: registrar, DNSSEC, CAA, HSTS – [domain checklist](domain_security/domain_sec.md#6-checklist)

## 10. Tuning after 1–2 weeks

- [ ] Disable useless prebuilt rules, add exceptions – [ELK README 7](elk/README.md#7-detection-rules)
- [ ] Exclusions (admin PCs, scanners, devices, encryption exceptions) – [ADMIN_HANDBOOK 6.4](ADMIN_HANDBOOK.md#64-excluding-ips-hosts-and-other-false-positives)
- [ ] Rule health: no failed rules – [ADMIN_HANDBOOK 5](ADMIN_HANDBOOK.md#5-weekly-and-monthly-tasks)
- [ ] Hunts deliver data: inventory, vulnerabilities, compliance – [ADMIN_HANDBOOK 8.8](ADMIN_HANDBOOK.md#88-glpi-inventory-and-vulnerable-software), [8.9](ADMIN_HANDBOOK.md#89-endpoint-baseline-inventory-and-vpn-alerts)
- [ ] Endpoint hardening beyond the baseline (ASR mode) – [endpoint_security](endpoint_security/README.md)

## 11. Client documentation

- [ ] IT security policy – [template](compliance_docs/en/it_sec_policy.md)
- [ ] Emergency plan and log – [plan](compliance_docs/en/emergency_plan.md), [log](compliance_docs/en/emergency_log.md)
- [ ] Backup concept – [template](compliance_docs/en/backup_concept.md)
- [ ] Identity and access management – [checklist](compliance_docs/en/iam_checklist.md)
- [ ] Patch management – [template](compliance_docs/en/patch_management.md)
- [ ] Website security (if the client has one) – [checklist](compliance_docs/en/web_sec_checklist.md)
- [ ] German versions for the client – [compliance_docs/de](compliance_docs/de/README.md)

## 12. Finishing steps and handover

- [ ] MFA on every admin interface (VPN, Kibana, Velociraptor, GVM, GLPI, pfSense, TrueNAS) – planned, not built yet
- [ ] Sign of life to the SOC (heartbeat) – [script_samples](script_samples/README.md#heartbeatsh--sign-of-life-to-the-soc)
- [ ] Alert delivery to the SOC – planned, not built yet
- [ ] Hand over the regular tasks – [ADMIN_HANDBOOK 4](ADMIN_HANDBOOK.md#4-daily-operations), [5](ADMIN_HANDBOOK.md#5-weekly-and-monthly-tasks)
- [ ] All passwords and keys in the password manager, encryption keys and configuration exports stored off the servers – [ADMIN_HANDBOOK 10](ADMIN_HANDBOOK.md#10-security-of-the-stack-host)
