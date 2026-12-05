# Internal DNS Names

Internal names (servers, printers, clients) are served by the pfSense DNS Resolver (Unbound). Everything below is stored in `config.xml` and is part of every pfSense backup.

| Need | Procedure |
|---|---|
| Fixed records for servers, printers, network devices | [1. Host Overrides](#1-host-overrides-static-records-in-the-ui) (UI) |
| Clients get a name automatically from their DHCP lease (`pc1234.clients.lan`) | [2. Register DHCP leases](#2-dynamic-records-from-dhcp-leases) |
| Device with a fixed IP **and** automatic name | [3. DHCP static mappings](#3-dhcp-static-mappings) |

**Domain names:** use the client's internal domain, e.g. `int.<company-domain>` (a subdomain of a domain the client owns) or `home.arpa` (reserved for internal use). `.lan` works, but is not reserved. One domain per network is possible (e.g. `servers.int.example.com`, `clients.int.example.com`).

---

## Contents

- [1. Host Overrides (static records in the UI)](#1-host-overrides-static-records-in-the-ui)
- [2. Dynamic records from DHCP leases](#2-dynamic-records-from-dhcp-leases)
- [3. DHCP static mappings](#3-dhcp-static-mappings)

## 1. Host Overrides (static records in the UI)

`Services` -> `DNS Resolver` -> `General Settings` -> scroll down to **`Host Overrides`** -> **`Add`**

| Field | Example | Meaning |
|---|---|---|
| `Host` | `nas` | host name without domain |
| `Domain` | `servers.lan` | domain |
| `IP Addresses` | `192.168.10.5` | IPv4 and/or IPv6 (comma-separated) |
| `Description` | `File server` | free text |
| `Additional Names for this Host` | Host `files`, Domain `servers.lan` | further names for the same IP |

**Save** -> **Apply Changes**.

- pfSense creates the A/AAAA record **and the PTR record** (reverse lookup) automatically – IP addresses then resolve to names in the SIEM.
- `Additional Names for this Host` act like aliases, but are created as **A records** (not CNAMEs). For internal aliases this is usually sufficient.
- Do not use `Domain Overrides` for this – they forward a whole domain to another DNS server (e.g. the Active Directory DNS).

## 2. Dynamic records from DHCP leases

Clients send their host name with the DHCP request (Windows: computer name, e.g. `PC1234`). pfSense can register it automatically as `pc1234.<domain>`.

**a) Set the domain per network**

`Services` -> `DHCP Server` -> select the interface (e.g. `CLIENTS`) -> **`Domain name`**: `clients.lan` -> **Save**.
Without an entry, the system domain (`System` -> `General Setup` -> `Domain`) is used.

**b) Enable registration**

`Services` -> `DNS Resolver` -> `General Settings`:

| Setting | Value |
|---|---|
| `DHCP Registration` – **Register DHCP leases in the DNS Resolver** | ✓ |
| `Static DHCP` – **Register DHCP static mappings in the DNS Resolver** | ✓ |

**Save** -> **Apply Changes**.

**c) Test**

Restart the network on a client (or `ipconfig /renew`), then on another PC:

```
nslookup pc1234.clients.lan <pfSense-IP>
nslookup <IP of pc1234> <pfSense-IP>
```

`Status` -> `DHCP Leases` shows the host name each client sent.

**Notes**

- **DHCP backend:** pfSense CE 2.7 introduced the Kea DHCP server; lease registration with Kea is only supported in newer releases. Check `System` -> `Advanced` -> `Networking` -> `DHCP Options` -> `Server Backend`. If the registration options are missing or have no effect with Kea, update pfSense or switch the backend to ISC DHCP.
- **ISC DHCP restarts the resolver** on every lease change. In networks with many clients this causes short DNS interruptions – then prefer static mappings (3) for important devices, or Kea.
- Only clients that send a host name are registered (most phones and IoT devices send none or a generic one).
- Names follow the lease: when a lease expires, the record disappears.

## 3. DHCP static mappings

For devices that need a fixed IP **and** a name (printers, APs, cameras):

`Services` -> `DHCP Server` -> interface -> section `DHCP Static Mappings` -> **`Add`**: `MAC Address`, `IP Address` (outside the dynamic range), `Hostname` (e.g. `printer-og`), `Description` -> **Save**.

With `Register DHCP static mappings in the DNS Resolver` (2 b) the record `printer-og.<domain>` including PTR is created automatically – no separate Host Override needed. Do not create the same name additionally as Host Override.

---

**Rule:** one name – one place. Do not define the same name as Host Override and static mapping at the same time, otherwise the answers are inconsistent.
