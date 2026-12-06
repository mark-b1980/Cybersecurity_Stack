# Velociraptor server image built from the official release binary.
# URL and SHA-256 come from version.conf (passed as build args by restart.sh);
# the build fails if the download does not match the pinned digest.
FROM debian:trixie-slim

ARG VELOCIRAPTOR_SERVER_URL
ARG VELOCIRAPTOR_SERVER_SHA256

RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates curl; \
    rm -rf /var/lib/apt/lists/*; \
    curl -fsSL -o /tmp/velociraptor.gz "$VELOCIRAPTOR_SERVER_URL"; \
    echo "$VELOCIRAPTOR_SERVER_SHA256  /tmp/velociraptor.gz" | sha256sum -c -; \
    gunzip -c /tmp/velociraptor.gz > /usr/local/bin/velociraptor; \
    chmod 755 /usr/local/bin/velociraptor; \
    rm /tmp/velociraptor.gz

WORKDIR /velociraptor
ENTRYPOINT ["/usr/local/bin/velociraptor", "--nobanner"]
CMD ["--config", "/velociraptor/config/server.config.yaml", "frontend"]
