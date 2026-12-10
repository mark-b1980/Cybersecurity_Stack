#!/usr/bin/env python3
# ---------------------------------------------------------------
# site_networks.py - the networks of the site, for scanners (GLPI network discovery, GVM scans).
#
#   elk/lib/site_networks.py        prints the networks as CIDRs, space-separated
#
# = the /24 of every IP in DNS_SERVERS (custom_vars.conf: the pfSense IP of each network / VLAN)
#   + the IPv4 networks of this host (not Docker), without GUEST_NETWORKS and EXCLUDED_NETWORKS.
# A network that is not a /24 must be set explicitly in the component (NETDISCOVERY_RANGES,
# GVM_SCAN_RANGES).
# ---------------------------------------------------------------
import ipaddress
import os
import subprocess

CONF = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "detection_rules", "custom_vars.conf")


def site_var(name):   # "NAME=a b c   # comment"
    try:
        with open(CONF) as f:
            for line in f:
                if line.startswith(name + "="):
                    return line.split("=", 1)[1].split("#", 1)[0].split()
    except OSError:
        pass
    return []


nets = []
for ip in site_var("DNS_SERVERS"):
    try:
        net = ipaddress.ip_network(ip + "/24", strict=False)
        if net.version == 4 and net.is_private:
            nets.append(net)
    except ValueError:
        pass
out = subprocess.run(["ip", "-4", "-o", "addr", "show", "scope", "global"], capture_output=True, text=True).stdout
nets += [ipaddress.ip_interface(l.split()[3]).network for l in out.splitlines()
         if not l.split()[1].startswith(("docker", "br-", "veth"))]
guests = []
for g in site_var("GUEST_NETWORKS") + site_var("EXCLUDED_NETWORKS"):
    try:
        guests.append(ipaddress.ip_network(g, strict=False))
    except ValueError:
        pass
print(" ".join(str(n) for n in sorted({n for n in nets if not any(n.overlaps(g) for g in guests)})))
