# PfSense configuration outline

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

**Add aliases:**

The file `aliases_config_pfSense.xml` contains some useful Aliases for easier rule creation. 

Import it by using  `Diagnostics` -> `Backup & Restore` and then select `Aliases` in `Restore Backup` and upload the file.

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

Keep these lists minimal. Do **not** add the MGMT network, domain controllers' admin ports or the ELK / Velociraptor servers.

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
| 3 | Block | any | `<IF>` subnets | This Firewall (self) | any | ✓ | No GUI/SSH from user VLANs (all FW IPs incl. WAN IP) |
| 4 | Block | any | `<IF>` subnets | `NET_RFC1918` | any | ✓ | No inter-VLAN / private networks |
| 5 | Pass | TCP | `<IF>` subnets | any | `PORTS_INET_TCP` | – | Internet TCP (HTTP/S, SMTPS, Submission, IMAPS) |
| 6 | Pass | UDP | `<IF>` subnets | any | `PORTS_INET_UDP` | – | Internet QUIC |
| 7 | Block | any | any | any | any | ✓ | Explicit default deny (logged) |

`PORTS_INET_TCP` deliberately contains **no** SSH (22, common tunnel / exfiltration path) and **no** plaintext IMAP (143). If a host really needs outbound SSH (e.g. git over SSH), add a specific pass rule above rule 5 with a host alias as source and a fixed destination.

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
 - ELK needs a NetFlow listener on UDP `2055`: add the **NetFlow Records** integration to an Elastic Agent policy (Fleet) on the ELK host, and set a retention (ILM) of e.g. 30 days for `logs-netflow.*`.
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

 - `Recommended Patches`: list of official Netgate patches for **this** pfSense version. Read the description, then click `Apply` per patch. Some patches name a service restart or reboot – do that.
 - `Custom Patches`: own or third-party diffs. Leave empty – only apply patches from Netgate.

Maintenance (monthly, or after a Netgate security advisory):

 1. `System` -> `Package Manager` -> `Installed Packages` -> update `System_Patches` first – new recommended patches only arrive with a new package version.
 2. `System` -> `Patches` -> apply all newly listed recommended patches.
 3. After a pfSense **upgrade**, the list is reset for the new version – patches of the old version are already included in the release, apply the new recommended ones.

> Patches do not replace upgrades. When a new pfSense release is available, upgrade (after `Auto Config Backup` has a current backup).

