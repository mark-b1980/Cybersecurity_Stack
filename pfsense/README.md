# PfSense configuration outline

## Contents

- [1. System basics & aliases](#1-system-basics--aliases)
- [2. Suricata](#2-suricata)
- [3. pfBlockerNG setup](#3-pfblockerng-setup)
- [4. WireGuard VPN (admin access + home office)](#4-wireguard-vpn-admin-access--home-office)
- [5. Firewall rules minimum baseline](#5-firewall-rules-minimum-baseline)
- [Firewall Rules – Baseline](#firewall-rules--baseline)
- [6. Logging & monitoring](#6-logging--monitoring)
- [7. Hardening & maintenance](#7-hardening--maintenance)
- [8. Internal CA (certificates for internal services)](#8-internal-ca-certificates-for-internal-services)

## 1. System basics & aliases

**Disable hardware checksum offload:**

`System` -> `Advanced` -> `Networking` -> check 

 - `Disable hardware checksum offload` 
 - `Disable hardware TCP segmentation offload` 
 - `Disable hardware large receive offload`

Then click `Save` -> `Reboot`

**WAN reserved networks:**

Do that for all WAN interfaces:

`Interfaces` -> `WAN` -> `Reserved Networks` -> check `Block private networks and loopback addresses` and `Block bogon networks`

**DNS Resolver:**

`Services` -> `DNS Resolver`

 - `Enable DNS Resolver`
 - `Enable DNSSEC Support`
 - `Outgoing Network Interfaces`: Select all WAN interfaces
 - `Custom Options`:  
   ```yaml
   server:
     log-queries: yes
     log-replies: yes
     include: /var/unbound/pfb_dnsbl.*conf
   ```
 - Internal DNS names (Host Overrides, automatic names for DHCP clients, static mappings) – see [custom_dns_records.md](custom_dns_records.md).

**Add aliases:**

The file `aliases_config_pfSense.xml` contains some useful Aliases for easier rule creation. 

Import it by using  `Diagnostics` -> `Backup & Restore` and then select `Aliases` in `Restore Backup` and upload the file.

Then add the site-specific host alias **`HOST_SOC`** (type Host(s)): the IP of the SOC stack host (ELK / Fleet, Velociraptor, GLPI). Together with `PORTS_SOC_AGENT` (from the file: `8220` Fleet Server, `9200` Elasticsearch – the agents' output –, `8000` Velociraptor frontend, `8443` GLPI inventory + enrollment) it lets endpoints reach the SOC agents' servers – and nothing else on that host (rule "SOC agents" in section 5).

---

## 2. Suricata

**Installation:**

`System` -> `Package Manager` -> `Available Packages` and install Suricata

**Global Settings:** 

Open `Services` -> `Suricata` -> `Global Settings` and 

 - Set `Update Interval` to `12 hours`
 - Check `Live Rule Swap on Update`
 - Set `Remove Blocked Hosts Interval` to `30 mins`

**Setup Suricata rules:**

`Services` -> `Suricata` -> `Global Settings` and check

 - Install ETOpen Emerging Threats rules
 - Install Snort GPLv2 Community rules
 - Install Feodo Tracker Botnet C2 IP rules
 - Install ABUSE.ch SSL Blacklist rules

**Setup Suricata on WAN interface(s):**

 1. `Services` -> `Suricata` -> `Interfaces` -> `Add` -> Check `Block Offenders`, select `LEGACY MODE` and check `Block On DROP Only`

 2. `Services` -> `Suricata` -> `Interfaces` -> edit WAN -> `WAN Categories`
    - Click on `Check all`
    - **Uncheck** (already covered by pfBlockerNG):
      - `emerging-ciarmy`
      - `emerging-compromised`
      - `emerging-drop`
      - `emerging-dshield`
    - Save

 3. `Services` -> `Suricata` -> `SID Mgmt`
    - Check `Enable automatic SID State Management`
    - Click `Add`, name it `drop_real_attacks.conf` and paste the contents of the file `drop_real_attacks.conf`
    - In the interface table select `drop_real_attacks.conf` as `Drop SID List` for each WAN interface and check `Rebuild`
    - Save

 4. `Services` -> `Suricata` -> `Suppress` -> `Add` and add the contents of the file `suricata_suppress.conf` to the textbox
    - Edit each WAN interface and select in `Alert Suppression and Filtering` the `suricata_suppress.conf` in the `Settings` tab.

**Add ET false-positive SIDs to the suppress list if needed:**

Run on the pfSense (`Diagnostics` -> `Command Prompt` or SSH) and append the output to `suricata_suppress.conf`:

```sh
grep -hiE 'msg:.(ET VOIP (Multiple ?Unauthorized SIP Responses|REGISTER Message Flood|INVITE Message Flood)|ET SCAN Behavioral Unusual Port|ET SCAN [^;]*OUTBOUND|GPL ATTACK_RESPONSE (id check returned root|directory listing))' /usr/local/share/suricata/rules/*.rules | awk 'match($0,/msg:"[^"]*"/){m=substr($0,RSTART+5,RLENGTH-6)} match($0,/[ ;]sid:[0-9]+/){s=substr($0,RSTART+5,RLENGTH-5); if (d[s]++ == 0) {print "#" m; print "suppress gen_id 1, sig_id " s; print ""}}'
```

---

## 3. pfBlockerNG setup

**Installation:**

`System` -> `Package Manager` -> `Available Packages` and install `pfBlockerNG` (on older pfSense versions `pfBlockerNG-devel`)

**Set max. table entries:**

`System` -> `Advanced` -> `Firewall & NAT` -> Set `Firewall Maximum Table Entries` to `2000000`

**General** (`Firewall` -> `pfBlockerNG` -> `General`):

| Setting | Value |
|---|---|
| Enable | ✓ |
| Keep Settings | ✓ |
| CRON Settings | Every hour |

**IP** (`Firewall` -> `pfBlockerNG` -> `IP`):

| Setting | Value |
|---|---|
| De-Duplication | ✓ |
| CIDR Aggregation | ✓ |
| Suppression | ✓ |
| Kill States | ✓ |
| Inbound Firewall Rules | WAN interface(s) |
| Outbound Firewall Rules | all internal interfaces that should be protected |

**Action per IPv4/IPv6 group** (`Firewall` -> `pfBlockerNG` -> `IP` -> `IPv4` / `IPv6` -> edit group):

| Group | Action | Update Frequency |
|---|---|---|
| PRI1 | Deny Both | Every hour |
| PRI2 | Deny Both | Every 4 hours |
| PRI3 | Deny Inbound | Every 4 hours |
| PRI4 | Deny Both | Every 4 hours |
| SCANNERS | Deny Inbound | Once a day |
| TOR | Deny Both | Every 4 hours |
| BlockListDE | Deny Inbound | Every 4 hours |

**Setup DNSBL:**

 - `Firewall` -> `pfBlockerNG` -> `DNSBL` and activate `Enable DNSBL` and select `Unbound python mode` in `DNSBL Mode`.
 - `Firewall` -> `pfBlockerNG` -> `DNSBL` -> `DNSBL Configuration` -> `Virtual IP Address`: **`10.0.0.1`** (baseline for all clients). Blocked domains resolve to this IP, and the SIEM drops NetFlow to / from it (`elk/logstash.conf`). **10.0.0.1 must not be part of any network used at the client** – if the client uses `10.0.0.0/x`, change the client network or use a different VIP and adjust `elk/logstash.conf` for that client.
 - `Firewall` -> `pfBlockerNG` -> `DNSBL` -> `DNSBL SafeSearch` -> `DoH/DoT/DoQ Blocking`: **Enable**, select all providers
 - Scroll down and open `DNSBL Whitelist`, paste the contents of `dnsbl_whitelist.conf` into the whitelist.
 - Open `TOP1M Whitelist`, check `Enable`, select `Tranco TOP1M` in `Type` and `Top 10k` in `Domain Count`.

**Select Feeds:**

# pfBlockerNG – Active Feeds

| Category | Alias/Group | Feed/Website | Header |
|---|---|---|---|
| IPv4 | PRI1 | Abuse Feodo Tracker | Abuse_Feodo_C2 |
| IPv4 | PRI1 | CINS Army | CINS_army |
| IPv4 | PRI1 | Emerging Threats | ET_Block |
| IPv4 | PRI1 | Emerging Threats | ET_Comp |
| IPv4 | PRI1 | Internet Storm Center | ISC_Block |
| IPv4 | PRI1 | Spamhaus | Spamhaus_Drop |
| IPv4 | PRI2 | Alienvault | Alienvault |
| IPv4 | PRI3 | BlockList DE | BlockListDE_All |
| IPv4 | PRI4 | Binary Defense | BDS_Ban |
| IPv4 | PRI4 | Botvrij | Botvrij_IP |
| IPv4 | SCANNERS | ISC – Errata Security Masscan | ISC_Errata |
| IPv4 | SCANNERS | ISC – Shodan | ISC_Shodan |
| IPv4 | SCANNERS | ISC – Rapid7 Sonar | ISC_Rapid7Sonar |
| IPv4 | SCANNERS | ISC – ShadowServer | ISC_Shadowserver |
| IPv4 | SCANNERS | ISC – Onyphe | ISC_Onyphe |
| IPv4 | SCANNERS | Maltrail | Maltrail_Scanners_All |
| IPv4 | TOR | Binary Defense | BDS_TOR |
| IPv4 | TOR | Dan.me | DMe_TOR_EN |
| IPv4 | TOR | Rueckgr Tor | RUECKGR_TOR_All |
| IPv4 | TOR | Emerging Threats | ET_TOR_All |
| IPv4 | TOR | Tor Project Bulk Exit List | PROJECT_TOR_EN |
| IPv4 | TOR | Internet Storm Center | ISC_TOR |
| IPv4 | BlockListDE | BlockList DE | BlockListDE_Apache |
| IPv4 | BlockListDE | BlockList DE | BlockListDE_Asterisk |
| IPv4 | BlockListDE | BlockList DE | BlockListDE_Bots |
| IPv4 | BlockListDE | BlockList DE | BlockListDE_Brute |
| IPv4 | BlockListDE | BlockList DE | BlockListDE_Email |
| IPv4 | BlockListDE | BlockList DE | BlockListDE_FTP |
| IPv4 | BlockListDE | BlockList DE | BlockListDE_FTPD |
| IPv4 | BlockListDE | BlockList DE | BlockListDE_IRC |
| IPv4 | BlockListDE | BlockList DE | BlockListDE_IMAP |
| IPv4 | BlockListDE | BlockList DE | BlockListDE_Mail |
| IPv4 | BlockListDE | BlockList DE | BlockListDE_POP3 |
| IPv4 | BlockListDE | BlockList DE | BlockListDE_Postfix |
| IPv4 | BlockListDE | BlockList DE | BlockListDE_SIP |
| IPv4 | BlockListDE | BlockList DE | BlockListDE_SSH |
| IPv4 | BlockListDE | BlockList DE | BlockListDE_Strong |
| IPv6 | PRI1_6 | Spamhaus | Spamhaus_Drop6 |
| IPv6 | SFS_6 | Stop Forum Spam | SFS6_30d |
| DNSBL | EasyList | EasyList | EasyList |
| DNSBL | EasyList | EasyPrivacy | EasyPrivacy |
| DNSBL | EasyList | EasyList German | EasyList_German |
| DNSBL | ADs | Adaway | Adaway |
| DNSBL | ADs | Disconnect.Me | D_Me_ADs |
| DNSBL | ADs | Disconnect.Me | D_Me_Tracking |
| DNSBL | ADs | Yoyo | Yoyo |
| DNSBL | ADs_Basic | Steven Black | StevenBlack_ADs |
| DNSBL | Malicious | Dan Pollock | SWC |
| DNSBL | Malicious | Disconnect.Me | D_Me_Malv |
| DNSBL | Malicious | Disconnect.Me | D_Me_Malw |
| DNSBL | Malicious | MVPS Hosts | MVPS |
| DNSBL | Malicious | Spam404 | Spam404 |
| DNSBL | Malicious | Stop Forum Spam | SFS_Toxic_BD |
| DNSBL | Phishing | OpenPhish | OpenPhish |
| DNSBL | Phishing | PhishTank | PhishTank |
| DNSBL | Malicious2 | AZORult Tracker | AZORult_BD |
| DNSBL | Malicious2 | Botvrij | Botvrij_Dom |
| DNSBL | Malicious2 | Cyber Crime WHQ | CCT_BD |
| DNSBL | Malicious2 | Gwillem | Magento |
| DNSBL | Malicious2 | Maltrail | Maltrail_Blackbook |
| DNSBL | Malicious2 | Steven Black | StevenBlack_BD |
| DNSBL | Malicious2 | VXVault | VXVault |
| DNSBL | Malicious2 | Mitchell Krog | Krog_BD |
| DNSBL | Malicious2 | KAD | KAD_BD |
| DNSBL | Malicious2 | Kowabit | Kowabit |
| DNSBL | Malicious2 | Joewein | Joewein_base |
| DNSBL | Malicious2 | Joewein | Joewein_new |
| DNSBL | Malicious2 | Piwik | Piwik_Spam |
| DNSBL | Malicious2 | Quidsup | Quidsup_Trackers |
| DNSBL | Malicious2 | Quidsup | Quidsup_Mal |
| DNSBL | Malicious2 | Yhonay | Yhonay_BD |
| DNSBL | Cryptojackers | Monero Miner | MoneroMiner |
| DNSBL | Cryptojackers | NoCoin | NoCoin |
| DNSBL | Compilation | Phishing Army | PhishingArmy |
| DNSBL | Firebog_Advertising | Adguard DNS | Adguard_DNS |
| DNSBL | Firebog_Advertising | LanikSJ's Admiral Anti-Adblock | LanikSJ |
| DNSBL | Firebog_Advertising | Anudeep ND's Blacklist | Anudeep_BL |
| DNSBL | Firebog_Advertising | Easylist | Easylist_FB |
| DNSBL | Firebog_Advertising | Peter Lowe's Adservers | PL_Adservers |
| DNSBL | Firebog_Advertising | Fademind's Unchecky Ads | Fademinds |
| DNSBL | Firebog_Advertising | hostsVN | hostsVN |
| DNSBL | Firebog_Advertising | Jdlingyu's Ad-wars | Ad_Wars |
| DNSBL | Firebog_Trackers | Easyprivacy | Easyprivacy |
| DNSBL | Firebog_Trackers | Fabrice Prigent's Ads | Prigent_Ads |
| DNSBL | Firebog_Trackers | Fademind's 2o7 Network Trackers | Fademind_2o7 |
| DNSBL | Firebog_Trackers | Crazy Max's Microsoft Telemetry | Max_MS |
| DNSBL | Firebog_Trackers | Geoffrey Frogeye's First-Party Trackers | Frogeye_First |
| DNSBL | Firebog_Trackers | Geoffrey Frogeye's Multi-Party Trackers | Frogeye_Multi |
| DNSBL | Firebog_Trackers | Perflyst's Android Trackers | Perflyst_Android |
| DNSBL | Firebog_Trackers | Perflyst's SmartTV Domains | Perflyst_TV |
| DNSBL | Firebog_Trackers | Perflyst's Amazon FireTV Domains | Perflyst_FireTV |
| DNSBL | Firebog_Malicious | DandelionSprout's Anti Malware Filter | DandelionSprouts |
| DNSBL | Firebog_Malicious | Fabrice Prigent's Cryptojacking | Prigent_Crypto |
| DNSBL | Firebog_Malicious | Mandiant APT1 Report | APT1_Report |
| DNSBL | Firebog_Malicious | Phishing Army's Extended Blocklist | Phishing_Army |
| DNSBL | Firebog_Malicious | Fademind's Risky Hosts | Risky_Hosts |
| DNSBL | Firebog_Malicious | Fabrice Prigent's Malware | Prigent_Malware |

Alternative create a backup XML file and copy the contents of `pfblock_feeds_snippet.xml` into that file. Then use `Diagnostics` -> `Backup & Restore` to restore that edited backup.

---

## 4. WireGuard VPN (admin access + home office)

WireGuard is the only service exposed on WAN. Two **separate tunnels** are used, each assigned as its own interface with its own rule set:

| Tunnel | Interface | Used by | Access |
|---|---|---|---|
| `tun_wg0` | `WG_ADMIN` | you (operator) | Firewall GUI/SSH, MGMT network, switches / APs / servers |
| `tun_wg1` | `WG_HOME` | employees in home office | Only the internal services they need (alias `HOSTS_HOMEOFFICE` / `PORTS_HOMEOFFICE`), never the MGMT network or the firewall GUI |

Why two tunnels instead of one: a stolen or infected home office laptop must not give admin access, and separate interfaces make it impossible to mix up the rules. Home office peers can be added or revoked without touching the admin tunnel.

Clients exist for Windows (wireguard.com/install), macOS (Mac App Store "WireGuard") and Linux (`apt install wireguard-tools`). All use the same `.conf` format, see `wireguard_client_template.conf`.

**Plan the addressing first:**

| Item | Admin tunnel | Home office tunnel |
|---|---|---|
| Tunnel subnet | `10.99.0.0/24` | `10.98.0.0/24` |
| Firewall tunnel IP | `10.99.0.1` | `10.98.0.1` |
| Peer IPs | `10.99.0.2`, `.3`, … | `10.98.0.2`, `.3`, … |
| Listen port | `51820` | `51821` |

 - Tunnel subnets must not overlap any LAN/VLAN of this site, nor typical home networks (`192.168.0.0/24`, `192.168.1.0/24`, `192.168.178.0/24` …).
 - Use a different admin tunnel subnet per client site (e.g. `10.99.<n>.0/24`). Many clients use the same LAN subnets, so only have **one** admin tunnel active at a time.
 - Both ports are in the alias `PORTS_VPN`.

**Installation:**

`System` -> `Package Manager` -> `Available Packages` and install `WireGuard`

**Settings:**

`VPN` -> `WireGuard` -> `Settings`

| Setting | Value |
|---|---|
| Enable WireGuard | ✓ |
| Interface Group Membership | Only Unassigned Tunnels |

**Tunnels** (create both):

`VPN` -> `WireGuard` -> `Tunnels` -> `Add Tunnel`

| Setting | Admin tunnel | Home office tunnel |
|---|---|---|
| Enable | ✓ | ✓ |
| Description | `Admin VPN` | `Home office VPN` |
| Listen Port | `51820` | `51821` |
| Interface Keys | Click `Generate` – copy the **public key**, the clients need it | same |
| Interface Addresses | leave empty (set on the assigned interface below) | same |

Save -> `Apply Changes`.

**Assign the tunnels as interfaces** (needed for own firewall rules and automatic DNS resolver ACLs):

`Interfaces` -> `Assignments` -> select `tun_wg0` -> `Add`, then `tun_wg1` -> `Add`, then edit the new interfaces:

| Setting | `tun_wg0` | `tun_wg1` |
|---|---|---|
| Enable | ✓ | ✓ |
| Description | `WG_ADMIN` | `WG_HOME` |
| IPv4 Configuration Type | Static IPv4 | Static IPv4 |
| IPv4 Address | `10.99.0.1/24` | `10.98.0.1/24` |
| IPv4 Upstream Gateway | None | None |
| MTU | `1420` | `1420` |
| MSS | `1380` | `1380` |

Save -> `Apply Changes`.

If `Services` -> `DNS Resolver` -> `Network Interfaces` is not set to `All`, add `WG_ADMIN` and `WG_HOME` there.

**Home office aliases** (site specific, `Firewall` -> `Aliases`):

| Alias | Type | Content | Example |
|---|---|---|---|
| `HOSTS_HOMEOFFICE` | Host(s) | internal servers / workstations home office users may reach | file server, terminal server, own office PC |
| `PORTS_HOMEOFFICE` | Port(s) | the ports of these services | `445` (SMB), `3389` (RDP) |

Keep these lists minimal. Do **not** add the MGMT network, domain controllers' admin ports or the ELK / Velociraptor servers – the SOC agents get their own rule (`HOST_SOC` / `PORTS_SOC_AGENT`, rule 4a).

**Generate the client keys** (the private key never leaves the client):

 - Windows / macOS: in the WireGuard app `Add Tunnel` -> `Add empty tunnel…` – a key pair is generated, the public key is shown at the top
 - Linux:
   ```sh
   umask 077
   wg genkey | tee /etc/wireguard/client.key | wg pubkey > /etc/wireguard/client.pub
   ```

**Add a peer per device:**

`VPN` -> `WireGuard` -> `Peers` -> `Add Peer`

| Setting | Value |
|---|---|
| Enable | ✓ |
| Tunnel | `tun_wg0` (admin) or `tun_wg1` (home office) |
| Description | `<user>-<device>`, e.g. `pk-laptop`, `mmueller-notebook` |
| Dynamic Endpoint | ✓ (road warrior) |
| Keep Alive | empty (the client sends keepalives) |
| Public Key | public key of the client |
| Pre-shared Key | Click `Generate` (store it, the client needs it) |
| Allowed IPs | the peer IP as `/32`, e.g. `10.99.0.2/32` or `10.98.0.2/32` |

Save -> `Apply Changes`.

One peer = one device. Never share a config between users or devices – otherwise you can neither tell them apart in the logs nor revoke a single device.

**Client config:**

Copy `wireguard_client_template.conf`, fill in the values (the template shows both variants) and import it in the client (Windows/macOS: paste into the empty tunnel; Linux: save as `/etc/wireguard/<site>.conf`, then `wg-quick up <site>`).

| | Admin | Home office |
|---|---|---|
| `AllowedIPs` | split tunnel: `10.99.0.0/24, <MGMT_SUBNET>` | split tunnel: `10.98.0.0/24, <subnets of HOSTS_HOMEOFFICE>` – or full tunnel `0.0.0.0/0` |
| `DNS` | optional `10.99.0.1` | `10.98.0.1` (internal names + DNSBL protection) |

**Home office: split or full tunnel?**

 - **Split tunnel** (default): only company traffic goes through the VPN. Low load on the site's upload.
 - **Full tunnel** (`AllowedIPs = 0.0.0.0/0`): all internet traffic of the laptop passes pfBlockerNG / Suricata / the egress rules of the site, also at home. Better protection, but the site's upload bandwidth is shared by all home office users. On Windows the client then offers `Block untunneled traffic (kill-switch)` – enable it.
   For full tunnel check `Firewall` -> `NAT` -> `Outbound`: the `WG_HOME` subnet must be covered by an outbound NAT rule for each WAN (automatic mode includes assigned interfaces; in hybrid / manual mode add the rule).

**Home office devices must be company managed** (Sysmon, EDR / Velociraptor agent, disk encryption). WireGuard has no user login or MFA – whoever has the device (and its key) has the access.

**Always-on for company notebooks (required, IT security policy 15):** the Elastic Agent, Velociraptor and the GLPI Agent only reach the SOC through the tunnel. A notebook outside the office without the tunnel sends nothing – the SOC is blind exactly when the device is most exposed. So the home office tunnel of every company notebook is connected permanently, starting at boot, not only when the user needs a file share:

| OS | Always-on setup |
|---|---|
| Windows | install the tunnel as a service (admin PowerShell): `& "C:\Program Files\WireGuard\wireguard.exe" /installtunnelservice "C:\Program Files\WireGuard\Data\Configurations\<site>.conf.dpapi"` (or the plain `.conf`, then delete the file). The service `WireGuardTunnel$<site>` starts at boot, before login; standard users cannot stop it. |
| macOS | WireGuard app → tunnel → `Edit` → `On-Demand`: `Ethernet` + `Wi-Fi` (`Any SSID`). |
| Linux | `systemctl enable --now wg-quick@<site>` |

 - `AllowedIPs` must contain `HOST_SOC` (as `/32`). List single hosts (`/32`) rather than whole subnets – the tunnel also stays up in the office, and a subnet route there would shadow the local LAN.
 - **In the office** the tunnel connects to the site's own WAN address from the LAN: add the hairpin rule "WireGuard from inside" on the internal interfaces (section 5). Agent traffic then runs through the tunnel in the office too – no difference for the SOC.
 - Full tunnel with kill-switch blocks hotel / train captive portals until the tunnel is up. If users travel a lot, use split tunnel for always-on (the agents only need `HOST_SOC`).
 - Check: `Status` -> `WireGuard` – every company notebook that is switched on has a `Latest Handshake` younger than ~2 minutes; in Fleet the notebooks are online also when they are out of the office.

**Firewall rules:** see section 5 (WAN rule, `WG_ADMIN` and `WG_HOME` interface rules). Put the rules on the `WG_ADMIN` / `WG_HOME` tabs, **not** on the `WireGuard` group tab.

**Check:** `Status` -> `WireGuard` shows a recent `Latest Handshake` per connected peer.

**Revoke a device:** delete (or disable) its peer. Lost device or employee leaves = delete peer immediately.

---

## 5. Firewall rules minimum baseline

## Firewall Rules – Baseline

### Internal interfaces (repeat per LAN / VLAN)

| # | Action | Proto | Source | Destination | Dest. Port | Log | Description |
|---|---|---|---|---|---|---|---|
| 1 | Pass | TCP/UDP | `<IF>` subnets | This Firewall (self) | `PORTS_FW_SVC` | – | DNS + NTP to firewall |
| 2 | Pass | ICMP (echo request) | `<IF>` subnets | This Firewall (self) | – | – | Ping firewall (troubleshooting) |
| 3 | Pass | UDP | `<IF>` subnets | WAN address | `PORTS_VPN` | – | WireGuard from inside (always-on notebooks in the office) |
| 4 | Block | any | `<IF>` subnets | This Firewall (self) | any | ✓ | No GUI/SSH from user VLANs (all FW IPs incl. WAN IP) |
| 5 | Pass | TCP | `<IF>` subnets | `HOST_SOC` | `PORTS_SOC_AGENT` | – | SOC agents (Fleet, Elasticsearch, Velociraptor, GLPI) |
| 6 | Block | any | `<IF>` subnets | `NET_RFC1918` | any | ✓ | No inter-VLAN / private networks |
| 7 | Pass | TCP | `<IF>` subnets | any | `PORTS_INET_TCP` | – | Internet TCP (HTTP/S, SMTPS, Submission, IMAPS) |
| 8 | Pass | UDP | `<IF>` subnets | any | `PORTS_INET_UDP` | – | Internet QUIC |
| 9 | Block | any | any | any | any | ✓ | Explicit default deny (logged) |

`PORTS_INET_TCP` deliberately contains **no** SSH (22, common tunnel / exfiltration path) and **no** plaintext IMAP (143). If a host really needs outbound SSH (e.g. git over SSH), add a specific pass rule above rule 7 with a host alias as source and a fixed destination.

Rule 5 is left out on networks without managed endpoints (guest Wi-Fi, IoT, cameras). Rule 3 is only needed where company notebooks connect.

### MGMT VLAN and `WG_ADMIN` interface (admin access only)

Create this rule set on the `MGMT` tab and on the `WG_ADMIN` tab (`<IF>` = `MGMT` resp. `WG_ADMIN`).

| # | Action | Proto | Source | Destination | Dest. Port | Log | Description |
|---|---|---|---|---|---|---|---|
| 1 | Pass | TCP | `<IF>` subnets | This Firewall (self) | `PORTS_MGMT` | ✓ | Admin GUI + SSH |
| 2 | Pass | TCP | `<IF>` subnets | `NET_RFC1918` | `PORTS_MGMT` | ✓ | Admin access to switches / APs / servers |
| 3 | Pass | TCP/UDP | `<IF>` subnets | This Firewall (self) | `PORTS_FW_SVC` | – | DNS + NTP |
| 4 | Pass | ICMP (echo request) | `<IF>` subnets | any | – | – | Ping |
| 5 | Block | any | any | any | any | ✓ | Default deny |

Notes for `WG_ADMIN`:

 - Source must be `WG_ADMIN subnets`, never `any` – a peer can only send from its Allowed IP anyway, this is defense in depth.
 - Split tunnel: there is no internet rule on `WG_ADMIN`.
 - Add further admin ports (e.g. Kibana `5601`, Omada controller `8043`) to `PORTS_MGMT` instead of adding rules.

### `WG_HOME` interface (home office)

| # | Action | Proto | Source | Destination | Dest. Port | Log | Description |
|---|---|---|---|---|---|---|---|
| 1 | Pass | TCP/UDP | `WG_HOME` subnets | This Firewall (self) | `PORTS_FW_SVC` | – | DNS + NTP to firewall |
| 2 | Pass | ICMP (echo request) | `WG_HOME` subnets | This Firewall (self) | – | – | Ping firewall (troubleshooting) |
| 3 | Block | any | `WG_HOME` subnets | This Firewall (self) | any | ✓ | No GUI/SSH from home office |
| 4 | Pass | TCP/UDP | `WG_HOME` subnets | `HOSTS_HOMEOFFICE` | `PORTS_HOMEOFFICE` | ✓ | Company services |
| 4a | Pass | TCP | `WG_HOME` subnets | `HOST_SOC` | `PORTS_SOC_AGENT` | – | SOC agents – always-on notebooks keep reporting outside the office |
| 5 | Block | any | `WG_HOME` subnets | `NET_RFC1918` | any | ✓ | Nothing else internal (MGMT, other VLANs) |
| 6 | Pass | TCP | `WG_HOME` subnets | any | `PORTS_INET_TCP` | – | Internet TCP (full tunnel only) |
| 7 | Pass | UDP | `WG_HOME` subnets | any | `PORTS_INET_UDP` | – | Internet QUIC (full tunnel only) |
| 8 | Block | any | any | any | any | ✓ | Explicit default deny (logged) |

 - Rules 6 + 7 are only needed for full tunnel clients. With split tunnel only, leave them out.
 - Home office users must not reach the MGMT network – rule 5 blocks it, and `HOSTS_HOMEOFFICE` must never contain MGMT hosts.

### WAN

| # | Action | Proto | Source | Destination | Dest. Port | Log | Description |
|---|---|---|---|---|---|---|---|
| – | (auto) | – | pfBlockerNG aliases | WAN address | any | ✓ | pfBlockerNG deny rules (auto-created on top) |
| 1 | Pass | UDP | any | WAN address | `PORTS_VPN` | – | WireGuard admin + home office – the only open ports |
| 2 | Block | any | any | any | any | – | Default deny (implicit) |

 - Repeat rule 1 on each WAN interface (multi-WAN).
 - Do **not** add a port forward – WireGuard runs on the firewall itself.
 - Optional: restrict `Source` to a pfBlockerNG GeoIP alias of the countries where admins and home office users connect from.

---

## 6. Logging & monitoring

**Logging – alerts only** (`Services` -> `Suricata` -> `Interfaces` -> edit WAN -> `Logging Settings`):

| Setting | Value |
|---|---|
| EVE JSON Log | ✓ |
| EVE Output Type | SYSLOG (forwarded to ELK via remote logging) |
| EVE Logged Info: Alerts | ✓ |
| EVE Logged Info: Anomalies | **off** |
| EVE Logged Info: Flow / NetFlow | **off** |
| EVE Logged Info: Stats | **off** |
| EVE Logged Info: HTTP / DNS / TLS / Files / SMTP / … | **off** |

**Log management** (`Services` -> `Suricata` -> `Logs Mgmt`):

 - Check `Auto Log Management`
 - `Log Directory Size Limit`: 20 % of disk
 - Retention for alerts / block logs: 7 days

Logging to ELK

`Status` -> `System Logs` -> `Settings` -> `Remote Logging Options`

| Setting | Value |
|---|---|
| Enable Remote Logging | ✓ |
| Source Address | MGMT / LAN interface (reachable via VPN) |
| IP Protocol | IPv4 |
| Remote log servers | `<ELK-IP>:5141` (Logstash syslog input, see `elk/logstash.conf`) |
| Remote Syslog Contents | System Events, Firewall Events, General Authentication Events |

**Network flows – softflowd:**

Flows answer "which internal host talked to that IP, when, how much" after an alert. Use **softflowd** on the internal interfaces, keep Suricata's EVE flow logging **off**:

 - Suricata runs on WAN, it sees traffic **after NAT** – all flows show the WAN IP, not the internal host.
 - EVE flow records are large JSON, they would flood the syslog pipeline and are not parsed by the pfSense ingest pipeline.
 - softflowd sends compact NetFlow v9 records with the real internal IPs, CPU and bandwidth impact is negligible.

Installation: `System` -> `Package Manager` -> `Available Packages` and install `softflowd`

`Services` -> `softflowd`

| Setting | Value |
|---|---|
| Enable | ✓ |
| Interface | all internal interfaces (LAN, VLANs, MGMT, `WG_ADMIN`, `WG_HOME`) – **not** WAN |
| Host | `<ELK-IP>` |
| Port | `2055` |
| Netflow Version | 9 |
| Flow Tracking Level | Full |
| Maximum Lifetime | `300` (seconds) – default is one week, long-lived C2 sessions would not show up until they end |
| Expire Interval | `60` |

Notes:

 - Traffic between two internal VLANs is exported twice (once per interface), that is expected.
 - ELK receives the flows with Logstash on UDP `2055` and stores them in `logs-netflow.pfsense-default` with 30 days retention (see `elk/README.md`).
 - No firewall rule needed, the export is sent by the firewall itself.

**New / changed devices – arpwatch:**

arpwatch learns which MAC uses which IP and sends an e-mail when a new device shows up or a known IP suddenly answers from another MAC (possible ARP spoofing / rogue device).

Installation: `System` -> `Package Manager` -> `Available Packages` and install `arpwatch`

`Services` -> `arpwatch`

| Setting | Value |
|---|---|
| Enable | ✓ |
| Listening Interface(s) | LAN, server and MGMT VLANs – **not** WAN, `WG_ADMIN` / `WG_HOME` (no ARP) or guest / BYOD VLANs |
| Enable Notifications | ✓ |
| Notifications Recipient | your monitoring mailbox (uses the SMTP settings from section 7 `Notifications`) |
| Disable Bogon Notifications | ✓ |
| Disable Zero IP Notifications | ✓ (DHCP clients probe with `0.0.0.0`) |
| Update Vendors | ✓ (shows the vendor of new MACs in the mail) |

What the mails mean:

| Subject | Meaning | Action |
|---|---|---|
| `new station` | MAC never seen before | Expected during the first days (learning). Afterwards: who plugged in a new device? |
| `changed ethernet address` | Known IP now used by another MAC | Device replaced? Otherwise check for spoofing / IP conflict |
| `flip flop` | IP alternates between two MACs | Classic ARP spoofing sign – unless the host has two NICs / dock + Wi-Fi |

> Why no guest / BYOD VLANs: phones and laptops use random Wi-Fi MAC addresses, every reconnect would be a `new station` mail.

**WAN / multi-WAN gateway monitoring:**

pfSense checks every gateway with `dpinger`. With multi-WAN a dead WAN goes unnoticed for days – traffic fails over silently. Two things are needed: monitor a host **behind** the uplink, and get an e-mail when a WAN goes down.

*Monitor IP* – `System` -> `Routing` -> `Gateways` -> edit each WAN gateway:

| Setting | Value |
|---|---|
| Disable Gateway Monitoring | unchecked |
| Disable Gateway Monitoring Action | unchecked |
| Monitor IP | public host, **unique per WAN** – e.g. WAN1 `1.1.1.1`, WAN2 `9.9.9.9` |
| Advanced -> Latency / Packet Loss thresholds | defaults; on LTE / radio links raise the high thresholds a bit to avoid flapping |

 - By default pfSense pings the gateway IP – usually the modem / radio in front of it. With LTE, WISP or a router-mode modem the modem stays reachable while its uplink is dead, so the gateway shows `Online` although nothing gets through.
 - Unique per WAN: pfSense adds a static route for each monitor IP via its gateway. Do not use the same IPs as the DNS upstream servers – they would then only be reachable via one WAN.

*Gateway group* – `System` -> `Routing` -> `Gateway Groups` -> add `WAN_FAILOVER`:

| Setting | Value |
|---|---|
| WAN1 | Tier 1 |
| WAN2 | Tier 2 (failover) – or Tier 1 for load balancing |
| Trigger Level | `Packet Loss or High Latency` – also catches a degraded link, not only a dead one |

 - `System` -> `Routing` -> `Gateways` -> `Default gateway IPv4`: `WAN_FAILOVER`
 - Firewall rules with a policy route (`Advanced` -> `Gateway`) pointing at a single WAN: switch them to the group, or traffic just fails while that WAN is down.
 - pfSense sends a notification (SMTP settings from section 7) when a member of a gateway group changes state, e.g. `MONITOR: WAN1_GW is down, omitting from routing group WAN_FAILOVER`.

*Reminder while a WAN is down* – the state-change mail is sent **once**. If it is missed (spam filter, holiday) nobody notices again. A cron job repeats the alert while any gateway is not online.

Installation: `System` -> `Package Manager` -> `Available Packages` and install `Cron`

`Services` -> `Cron` -> `Add`:

| Setting | Value |
|---|---|
| Minute / Hour | `0` / `*/4` (every 4 hours) |
| Day of month / Month / Day of week | `*` |
| User | `root` |
| Command | see below |

```
/usr/local/sbin/pfSsh.php playback gatewaystatus | grep -viE '^Name|online' >/dev/null && /usr/local/sbin/pfSsh.php playback gatewaystatus | /usr/local/bin/mail.php -s"pfSense: gateway not online"
```

 - `gatewaystatus` prints one line per gateway (status, loss, latency). If any line is not `online`, the full table is mailed via the pfSense notification settings.
 - Keep it as a one-liner in the cron entry: cron entries are part of `config.xml` (and Auto Config Backup), a script under `/root` is not.

*Test* (on every new site and after changes):

 1. Unplug WAN1 (or disconnect the antenna / modem uplink – not only the cable to pfSense, that is the case the monitor IP fix is about).
 2. `Status` -> `Gateways`: WAN1 turns `Offline` within ~1 minute, clients still have internet via WAN2.
 3. The `MONITOR: ... is down` mail arrives.
 4. While WAN1 is still down: run the cron command in `Diagnostics` -> `Command Prompt` -> `Execute Shell Command` -> the reminder mail arrives.
 5. Reconnect WAN1, check it returns to `Online` and traffic fails back.

Optional: gateway events are in the system log (`dpinger: WAN1_GW 1.1.1.1: Alarm latency ... loss 100%`) and reach ELK via remote logging – search for `dpinger` and `Alarm` to see how often a link flaps.

---

## 7. Hardening & maintenance

**Admin accounts:**

`System` -> `User Manager`

 - Create a personal admin user (group `admins`), strong password
 - Disable the default `admin` user

**SSH:**

`System` -> `Advanced` -> `Admin Access` -> `Secure Shell`

| Setting | Value |
|---|---|
| Enable Secure Shell | ✓ |
| SSHd Key Only | Public Key Only |

**webGUI:**

`System` -> `Advanced` -> `Admin Access` -> Protocol `HTTPS`, `WebGUI redirect` disabled

**Backups:**

`Services` -> `Auto Config Backup` -> Enable, set encryption password (store it in the password manager)

**Notifications:**

`System` -> `Advanced` -> `Notifications` -> SMTP to your monitoring mailbox

**Security patches – System Patches:**

Netgate publishes fixes for security issues and bugs as small patches before the next pfSense release. The `System Patches` package ships the list of recommended patches for the installed pfSense version and applies them with one click.

Installation: `System` -> `Package Manager` -> `Available Packages` and install `System_Patches`

`System` -> `Patches`:

 - `Recommended Patches`: list of official Netgate patches for **this** pfSense version. Read the descriptions, then click `Apply All Recommended`. Some patches name a service restart or reboot – do that.
 - `Custom Patches`: own or third-party diffs. Leave empty – only apply patches from Netgate.

**Enable auto-apply** (recommended):

`System` -> `Patches` -> click `Enable Auto-Apply` below the `Recommended Patches` list.

The package then applies all recommended patches during package installation and at **every boot**. This is worth it because:

 - recommended patches are small, curated by Netgate and only target the installed version – the risk is low, the benefit (security fixes) high
 - after a package reinstall, config restore or a firmware upgrade nothing is forgotten – the current recommended patches are always active

What auto-apply does **not** do:

 - It does not fetch new patches. New recommended patches only arrive with a new version of the `System_Patches` package, and the package is **not** updated automatically – see maintenance below.
 - It does not restart services or reboot. If a patch description names a manual action, do it yourself.

Exclude a single patch (e.g. one that causes problems on this site): check `Ignore Auto-Apply` next to the entry and click `Save` (the checkboxes are only active while auto-apply is enabled). Revert the patch manually and note the reason in the client documentation.

Maintenance (monthly, or after a Netgate security advisory):

 1. `System` -> `Update` -> `Update Settings`: make sure `Branch` is the **current** version. Otherwise the package manager offers packages for the next release.
 2. `System` -> `Package Manager` -> `Installed Packages` -> update `System_Patches` – new recommended patches only arrive with a new package version.
 3. `System` -> `Patches`: new entries are applied at the next boot, apply them now with `Apply All Recommended` and do any manual action from the descriptions.
 4. After a pfSense **upgrade** nothing needs to be done: the new release already contains the old patches, and auto-apply applies the new list at boot.

> Patches do not replace upgrades. When a new pfSense release is available, upgrade (after `Auto Config Backup` has a current backup).


---

## 8. Internal CA (certificates for internal services)

pfSense acts as the internal certificate authority of the site. Internal web interfaces (pfSense, TrueNAS, switches, Omada controller, printers …) get certificates signed by this CA. Once the CA is trusted on the client devices, browser warnings disappear – and a real warning becomes a meaningful signal again (possible man-in-the-middle) instead of something users learned to click away.

> The ELK stack keeps its own CA (`elk/data/certs`, created by the setup container). Do not replace it – the Elastic Agents pin that CA.

### 8.1 Naming

Certificates are bound to names. Decide on the internal domain first and use it everywhere:

 - Preferred: a subdomain of the client's real domain, e.g. `int.client.de` – unique and owned by the client
 - Alternative: `home.arpa` (reserved for local networks). Do **not** invent TLDs like `.lan` / `.local` (`.local` is mDNS)
 - Create a DNS record per device: `Services` -> `DNS Resolver` -> `Host Overrides` -> `Add`, e.g. `nas01.int.client.de` -> `192.168.10.20`
 - Access the devices by name, not by IP

### 8.2 Create the CA

`System` -> `Certificates` -> `Authorities` -> `Add`

| Setting | Value |
|---|---|
| Descriptive name | `<Client> Internal CA` |
| Method | Create an internal Certificate Authority |
| Trust Store | ✓ Add this Certificate Authority to the Operating System Trust Store |
| Randomize Serial | ✓ |
| Key type | RSA, `4096` |
| Digest Algorithm | `sha256` |
| Lifetime (days) | `3650` |
| Common Name | `<Client> Internal CA` |
| Country Code / State / City / Organization | client data |

Save.

**Protect the CA key:** the private key of the CA is stored in the pfSense configuration. Whoever has the key can issue certificates the whole site trusts.

 - Never export the CA **key**, only the CA **certificate**
 - `Auto Config Backup` is encrypted (section 7) – keep it that way, and encrypt manual config downloads (`Diagnostics` -> `Backup & Restore` -> `Encrypt this configuration file`)

**Export the CA certificate** (needed on all clients, see 8.6):

`System` -> `Cert. Manager` -> `Authorities` -> in the row of the CA click `Export CA` (star / certificate icon) -> `<Client>_Internal_CA.crt`

### 8.3 Certificate for the pfSense web GUI

`System` -> `Cert. Manager` -> `Certificates` -> `Add/Sign`

| Setting | Value |
|---|---|
| Method | Create an internal Certificate |
| Descriptive name | `fw01.int.client.de` |
| Certificate authority | `<Client> Internal CA` |
| Key type | RSA, `2048` (best compatibility) |
| Digest Algorithm | `sha256` |
| Lifetime (days) | `398` (longer server certificates are rejected by Apple devices and some browsers) |
| Common Name | `fw01.int.client.de` |
| Certificate Type | Server Certificate |
| Alternative Names | `FQDN or Hostname`: `fw01.int.client.de`, add `IP address`: MGMT IP of the firewall |

Save, then `System` -> `Advanced` -> `Admin Access` -> `SSL/TLS Certificate`: select `fw01.int.client.de` -> Save. The GUI restarts with the new certificate.

> Browsers ignore the Common Name – the name you type in the address bar **must** be in `Alternative Names`.

### 8.4 Certificates for other devices

Two ways, depending on the device:

| Method | When | Private key |
|---|---|---|
| **A – CSR on the device** (preferred) | Device can create a Certificate Signing Request (TrueNAS, Cisco, most servers) | Stays on the device |
| **B – create on pfSense, export** | Device can only import certificate + key (Omada controller, printers, cameras …) | Created on pfSense and copied to the device |

**Method A – sign a CSR:**

 1. Create the CSR on the device (RSA 2048, SHA256, CN and SAN = the FQDN of the device, optionally its IP) and copy the PEM text (`-----BEGIN CERTIFICATE REQUEST-----` …)
 2. `System` -> `Cert. Manager` -> `Certificates` -> `Add/Sign`

    | Setting | Value |
    |---|---|
    | Method | Sign a Certificate Signing Request |
    | Descriptive name | FQDN of the device, e.g. `nas01.int.client.de` |
    | Certificate authority | `<Client> Internal CA` |
    | CSR data | paste the CSR |
    | Certificate Type | Server Certificate |
    | Lifetime (days) | `398` |
    | Digest Algorithm | `sha256` |
    | Alternative Names | add the FQDN (and IP) again |

 3. Save, then in the row of the new certificate click `Export Certificate` -> `.crt` file
 4. Import the `.crt` on the device (plus the CA certificate if the device asks for the chain)

Check that the names are in the certificate:

```sh
openssl x509 -in nas01.int.client.de.crt -noout -subject -enddate -ext subjectAltName
```

**Method B – create and export:**

 1. `System` -> `Cert. Manager` -> `Certificates` -> `Add/Sign`, same values as in 8.3 with the FQDN / IP of the device
 2. In the row of the certificate click `Export PKCS#12` (certificate + key in one password protected file, for devices that accept `.p12` / `.pfx`) – or `Export Certificate` + `Export Key` for devices that want PEM files
 3. Import on the device, then delete the exported files from the admin PC. Transfer the `.p12` password separately.

### 8.5 Cisco devices

**IOS / IOS-XE (Catalyst switches, routers) – Method A via CLI:**

```
conf t
 ip domain name int.client.de
 crypto key generate rsa label SW01-HTTPS modulus 2048
 crypto pki trustpoint INTERNAL-CA
  enrollment terminal pem
  subject-name CN=sw01.int.client.de,O=<Client>
  subject-alt-name sw01.int.client.de
  rsakeypair SW01-HTTPS
  revocation-check none
 exit
 ! paste the CA certificate (PEM) when asked, finish with "quit" on an empty line
 crypto pki authenticate INTERNAL-CA
 ! answer: serial number no, IP address no, display request yes -> copy the CSR
 crypto pki enroll INTERNAL-CA
end
```

Sign the CSR on pfSense (8.4 Method A), then import the signed certificate:

```
conf t
 ! paste the signed certificate (PEM), finish with "quit" on an empty line
 crypto pki import INTERNAL-CA certificate
 ip http secure-server
 ip http secure-trustpoint INTERNAL-CA
 no ip http server
end
write memory
```

Check with `show crypto pki certificates INTERNAL-CA`. `revocation-check none` is needed because pfSense does not publish a CRL the switch could reach.

**Cisco Business / Small Business switches (CBS, SG – web GUI):**

 - `Security` -> `SSL Server` -> `SSL Server Authentication Settings` -> generate a new certificate request (CN = FQDN of the switch) and copy the CSR
 - Sign it on pfSense (8.4 Method A)
 - Same page -> `Import Certificate` -> paste the signed certificate -> make it the active certificate

### 8.6 Trust the CA on clients

Distribute only the CA **certificate** (`<Client>_Internal_CA.crt`). Install it in the **machine** store, so it applies to all users.

**Windows:**

 - Domain: Group Policy `Computer Configuration` -> `Policies` -> `Windows Settings` -> `Security Settings` -> `Public Key Policies` -> `Trusted Root Certification Authorities` -> right-click `Import` -> select the `.crt`
 - Single PC (PowerShell as administrator):
   ```powershell
   Import-Certificate -FilePath .\<Client>_Internal_CA.crt -CertStoreLocation Cert:\LocalMachine\Root
   ```
 - Check: `certlm.msc` -> `Trusted Root Certification Authorities` -> `Certificates`

**macOS** (Terminal):

```sh
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain <Client>_Internal_CA.crt
```

Or in `Keychain Access`: drag the file into the `System` keychain, double-click it -> `Trust` -> `When using this certificate`: `Always Trust`.

**Linux:**

 - Debian / Ubuntu:
   ```sh
   sudo cp <Client>_Internal_CA.crt /usr/local/share/ca-certificates/<client>-internal-ca.crt
   sudo update-ca-certificates
   ```
   (the file must end in `.crt` and be PEM)
 - RHEL / Fedora:
   ```sh
   sudo cp <Client>_Internal_CA.crt /etc/pki/ca-trust/source/anchors/
   sudo update-ca-trust
   ```
 - Chrome / Chromium on Linux additionally uses the NSS database of the user:
   ```sh
   sudo apt install libnss3-tools
   certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n "<Client> Internal CA" -i <Client>_Internal_CA.crt
   ```

**Firefox** (all systems) has its own certificate store:

 - Windows / macOS: `Settings` -> `Privacy & Security` -> `Certificates` -> enable `Allow Firefox to automatically trust third-party root certificates you install` (policy `security.enterprise_roots.enabled`)
 - Linux: `Settings` -> `Privacy & Security` -> `View Certificates` -> `Authorities` -> `Import` -> check `Trust this CA to identify websites`

### 8.7 Renewal

 - `System` -> `Advanced` -> `Notifications` -> `Certificate Expiration`: enable, threshold `30` days – pfSense mails before a certificate (or the CA) expires
 - Method B / pfSense GUI certificate: `System` -> `Cert. Manager` -> `Certificates` -> `Renew/Reissue` in the row of the certificate, then re-export and import on the device
 - Method A: create a new CSR on the device and sign it again
 - Keep a list of issued certificates and their devices in the client documentation
 - Revoke a certificate of a lost / replaced device: `System` -> `Cert. Manager` -> `Revocation` -> CRL of the CA -> add the certificate
