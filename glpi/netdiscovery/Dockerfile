# Network discovery for GLPI (README 5.5): GLPI Agent tasks netdiscovery + netinventory, results
# injected into GLPI with the inventory login. Built by restart.sh - versions from version.conf:
# base = the pinned GLPI image (Debian, already on the host), agent = the pinned GLPI Agent AppImage
# (copied into this folder by restart.sh, git-ignored).
ARG GLPI_VERSION
FROM glpi/glpi:${GLPI_VERSION}
USER root
# iproute2: "ip neighbor" -> MAC addresses from the ARP table (local networks)
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 \
 && rm -rf /var/lib/apt/lists/*
COPY glpi-agent.AppImage /tmp/glpi-agent.AppImage
RUN cd /opt && chmod +x /tmp/glpi-agent.AppImage && /tmp/glpi-agent.AppImage --appimage-extract >/dev/null \
 && mv squashfs-root glpi-agent && rm /tmp/glpi-agent.AppImage \
 && mkdir -p /etc/glpi-agent && touch /etc/glpi-agent/agent.cfg
COPY netdiscovery.sh /usr/local/bin/soc-netdiscovery
RUN chmod 755 /usr/local/bin/soc-netdiscovery
ENTRYPOINT ["/usr/local/bin/soc-netdiscovery"]
