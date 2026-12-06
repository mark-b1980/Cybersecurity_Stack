#!/bin/bash
# ---------------------------------------------------------------
# restart.sh - (re)start GLPI and apply its configuration. Idempotent, no data loss.
#
#  1. reads the pinned versions (version.conf) and the site values (.env)
#  2. creates the data layout, TLS certificates (own CA; server certificate renewed
#     when the address changes or it expires within 30 days)
#  3. dumps the database (if it runs) - GLPI updates its schema on start after a version change
#  4. starts db, glpi, proxy and waits until healthy (first start installs GLPI)
#  5. configuration as code: URL, time zone, admin password, default accounts disabled,
#     native inventory with basic authentication for the agents
#  6. writes the agent installers to data/enrollment/ (agent_installers.sh)
#  network discovery container: settings from .env (NETDISCOVERY_*), image built before the start
#
# Run as the user with uid 1000. Data layout and backup: README 1 + 3.
# ---------------------------------------------------------------
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/../versions.conf"   # BUSYBOX_IMAGE (pinned helper image)
cd "$SCRIPT_DIR"

if [ "$(id -u)" -ne 1000 ]; then
  echo "WARNING: run this script as the user with uid 1000 (data directories must be owned by uid 1000)"
fi
[ -f .env ] || { echo "ERROR: no .env - run ./initial_setup.sh first"; exit 1; }
set -a; . ./version.conf; . ./.env; set +a
for v in DB_ROOT_PASSWORD DB_PASSWORD ADMIN_PASSWORD INVENTORY_USER INVENTORY_PASSWORD SERVER_ADDRESS TIMEZONE; do
  [ -n "${!v:-}" ] || { echo "ERROR: $v missing in .env"; exit 1; }
done
URL="https://${SERVER_ADDRESS}:8443"

# --- data layout ---------------------------------------------------------------
#   data/glpi/          GLPI config (DB access, glpicrypt.key), documents, logs   -> BACK UP
#   data/certs/         own CA + server certificate                              -> BACK UP (secret)
#   data/backup/db/     daily database dumps (backup_db.sh)                       -> BACK UP
#   data/live/db/       running MariaDB                                          -> EXCLUDE from file backups
#   data/keys/          escrow key pair (private key decrypts the escrowed keys)    -> BACK UP (secret)
#   data/escrow/        BitLocker recovery keys from computers without AD (encrypted) -> BACK UP
#   data/proxy/         nginx basic-auth file for the escrow endpoint (re-created on every run)
#   data/enrollment/    agent installers (re-created on every run)
#   data/bundle/        endpoint enrollment bundle served at /enroll/ (../enrollment/build_bundle.sh)
#   data/cache/         downloaded agent packages
mkdir -p data/glpi data/certs data/keys data/backup/db data/live/db data/escrow data/proxy data/enrollment data/cache data/bundle
chmod 700 data/certs data/keys data/backup data/escrow
# GLPI runs as www-data (uid 33) and must own its directory
if [ "$(stat -c %u data/glpi)" != 33 ]; then
  docker run --rm -v "$SCRIPT_DIR/data/glpi":/g "$BUSYBOX_IMAGE" chown -R 33:33 /g
fi

# --- TLS certificates (own CA) -------------------------------------------------
C=data/certs
if [ ! -s $C/ca.key ]; then
  echo "Creating the GLPI CA ..."
  (umask 077; openssl genrsa -out $C/ca.key 4096 2>/dev/null)
  openssl req -x509 -new -key $C/ca.key -sha256 -days 3650 -subj "/CN=GLPI SOC CA" -out $C/ca.crt
fi
if [[ "$SERVER_ADDRESS" =~ ^[0-9.]+$ ]]; then SAN="IP:${SERVER_ADDRESS}"; else SAN="DNS:${SERVER_ADDRESS}"; fi
if [ ! -s $C/server.crt ] || ! openssl x509 -in $C/server.crt -noout -checkend 2592000 >/dev/null \
   || ! openssl x509 -in $C/server.crt -noout -ext subjectAltName 2>/dev/null | grep -q "${SAN/IP:/IP Address:}"; then
  echo "Creating the server certificate for ${SAN} ..."
  # the key is kept on renewals: enrollment one-liners pin it (enrollment/build_bundle.sh)
  [ -s $C/server.key ] || (umask 077; openssl genrsa -out $C/server.key 2048 2>/dev/null)
  openssl req -new -key $C/server.key -subj "/CN=${SERVER_ADDRESS}" -out $C/server.csr
  printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' "$SAN" > $C/server.ext
  openssl x509 -req -in $C/server.csr -CA $C/ca.crt -CAkey $C/ca.key -CAcreateserial \
    -days 825 -sha256 -extfile $C/server.ext -out $C/server.crt 2>/dev/null
  rm -f $C/server.csr $C/server.ext
fi
chmod 644 $C/ca.crt $C/server.crt; chmod 600 $C/ca.key $C/server.key

# --- key escrow (BitLocker recovery keys of computers without AD, README 5.4) ---------------
# Clients encrypt with escrow.pub.pem; only escrow.key on this host can decrypt (not mounted into
# any container) -> BACK UP data/keys, losing it makes the escrowed keys unreadable.
K=data/keys
if [ ! -s $K/escrow.key ]; then
  echo "Creating the escrow key pair ..."
  (umask 077; openssl genrsa -out $K/escrow.key 3072 2>/dev/null)
fi
openssl rsa -in $K/escrow.key -pubout -out $K/escrow.pub.pem 2>/dev/null
chmod 600 $K/escrow.key; chmod 644 $K/escrow.pub.pem
# endpoint login = inventory user (the agents' credentials); nginx workers must read it
printf '%s:%s\n' "$INVENTORY_USER" "$(openssl passwd -apr1 "$INVENTORY_PASSWORD")" > data/proxy/escrow.htpasswd
chmod 755 data/proxy; chmod 644 data/proxy/escrow.htpasswd

# --- database dump before (re)start / update -----------------------------------
if [ "$(docker inspect -f '{{.State.Running}}' glpi-db 2>/dev/null)" = true ]; then
  lib/backup_db.sh pre-restart
fi

# --- network discovery (README 5.5): settings + agent AppImage for the image build ----------------
#   NETDISCOVERY_RANGES  CIDR or first-last, space-separated; off = disabled; empty = all site networks:
#                        the /24 of every DNS_SERVERS IP (ELK custom_vars.conf) + this host's networks,
#                        without GUEST_NETWORKS
#   NETDISCOVERY_SNMP    SNMP credentials (glpi-netdiscovery --credentials), space-separated
#   NETDISCOVERY_HOUR    daily start hour (local time), NETDISCOVERY_THREADS parallel addresses
mkdir -p data/netdiscovery
(umask 077; python3 - "$SERVER_ADDRESS" "$INVENTORY_USER" "$INVENTORY_PASSWORD" > data/netdiscovery/settings.env <<'PY2'
import ipaddress, os, subprocess, sys, urllib.parse
addr, user, pw = sys.argv[1:4]
def site_var(name):   # ELK site values (custom_vars.conf): "NAME=a b c   # comment"
    try:
        for line in open("../elk/detection_rules/custom_vars.conf"):
            if line.startswith(name + "="):
                return line.split("=", 1)[1].split("#", 1)[0].split()
    except OSError:
        pass
    return []
spec = os.environ.get("NETDISCOVERY_RANGES", "").strip()
if not spec:
    # default: every network of the site = the /24 of each pfSense IP in DNS_SERVERS (one per network /
    # VLAN, ELK custom_vars.conf) + the networks of this host (not Docker); guest networks are left out
    nets = []
    for ip in site_var("DNS_SERVERS"):
        try: nets.append(ipaddress.ip_network(ip + "/24", strict=False))
        except ValueError: pass
    out = subprocess.run(["ip", "-4", "-o", "addr", "show", "scope", "global"], capture_output=True, text=True).stdout
    nets += [ipaddress.ip_interface(l.split()[3]).network for l in out.splitlines()
             if not l.split()[1].startswith(("docker", "br-", "veth"))]
    guests = [ipaddress.ip_network(g, strict=False) for g in site_var("GUEST_NETWORKS")]
    nets = sorted({n for n in nets if not any(n.overlaps(g) for g in guests)})
    spec = " ".join(str(n) for n in nets)
ranges = []
for item in ([] if spec == "off" else spec.split()):
    if "-" in item:
        a, b = (ipaddress.ip_address(x) for x in item.split("-", 1))
    else:
        n = ipaddress.ip_network(item, strict=False)
        a, b = (n[1], n[-2]) if n.num_addresses > 2 else (n[0], n[-1])
    if int(b) - int(a) > 4096:
        print(f"WARNING: NETDISCOVERY_RANGES {item} has {int(b) - int(a) + 1} addresses - the daily run takes hours", file=sys.stderr)
    ranges.append(f"{a}-{b}")
q = lambda x: urllib.parse.quote(x, safe="")
print(f'RANGES="{" ".join(ranges)}"')
print(f'SNMP_CREDENTIALS="{os.environ.get("NETDISCOVERY_SNMP") or "version:2c,community:public version:1,community:public"}"')
print(f'HOUR={int(os.environ.get("NETDISCOVERY_HOUR") or 2)}')
print(f'THREADS={int(os.environ.get("NETDISCOVERY_THREADS") or 20)}')
print(f'URL="https://{q(user)}:{q(pw)}@{addr}:8443/"')
PY2
)
echo "Network discovery: $(grep ^RANGES= data/netdiscovery/settings.env | cut -d'"' -f2) (daily $(grep ^HOUR= data/netdiscovery/settings.env | cut -d= -f2):00)"
AI="data/cache/$(basename "$GLPI_AGENT_APPIMAGE_URL")"
if ! echo "$GLPI_AGENT_APPIMAGE_SHA256  $AI" | sha256sum -c --status - 2>/dev/null; then
  echo "Downloading $(basename "$AI") ..."
  curl -fsSL -o "$AI.part" "$GLPI_AGENT_APPIMAGE_URL"
  echo "$GLPI_AGENT_APPIMAGE_SHA256  $AI.part" | sha256sum -c --status - \
    || { rm -f "$AI.part"; echo "ERROR: SHA-256 of $(basename "$AI") does not match version.conf"; exit 1; }
  mv "$AI.part" "$AI"
fi
cmp -s "$AI" netdiscovery/glpi-agent.AppImage || cp "$AI" netdiscovery/glpi-agent.AppImage
docker compose build -q netdiscovery

# --- start ---------------------------------------------------------------------
docker compose up -d --remove-orphans
docker compose exec -T proxy nginx -s reload >/dev/null 2>&1 || true     # new escrow.htpasswd
echo "Waiting for GLPI (first start installs the database, up to 5 minutes) ..."
for _ in $(seq 1 60); do
  [ "$(docker inspect -f '{{.State.Health.Status}}' glpi 2>/dev/null)" = healthy ] && break
  sleep 5
done
[ "$(docker inspect -f '{{.State.Health.Status}}' glpi 2>/dev/null)" = healthy ] \
  || { echo "ERROR: GLPI is not healthy - docker compose logs glpi --tail 50"; exit 1; }

# --- configuration as code -------------------------------------------------------
console() { docker compose exec -T glpi php bin/console --no-interaction "$@"; }
dbroot()  { docker compose exec -T -e MYSQL_PWD="$DB_ROOT_PASSWORD" db mariadb -uroot "$@"; }

console config:set url_base "$URL" >/dev/null
console config:set url_base_api "$URL/api.php" >/dev/null

# Time zones (MariaDB image loads the zone tables; GLPI needs read access)
dbroot -e "GRANT SELECT ON mysql.time_zone_name TO 'glpi'@'%'; FLUSH PRIVILEGES;"
console database:enable_timezones >/dev/null 2>&1 || true
console config:set timezone "$TIMEZONE" >/dev/null

# Accounts: super-admin "glpi" gets the password from .env, the other default accounts
# (tech, normal, post-only with well-known passwords) are disabled
# (only when it differs: GLPI refuses to set a recently used password again)
HASH="$(dbroot -N -e "SELECT password FROM glpi.glpi_users WHERE name='glpi'")"
if ! docker compose exec -T -e H="$HASH" -e P="$ADMIN_PASSWORD" glpi \
     php -r 'exit(password_verify(getenv("P"), getenv("H")) ? 0 : 1);'; then
  console user:reset_password glpi --password="$ADMIN_PASSWORD" >/dev/null \
    || echo "WARNING: GLPI refused the ADMIN_PASSWORD from .env (password history?) - set a new one in .env"
fi
for u in tech normal post-only; do console user:disable "$u" >/dev/null 2>&1 || true; done

# Native inventory with basic authentication (the password is stored encrypted with glpicrypt.key)
ENC="$(docker compose exec -T -e P="$INVENTORY_PASSWORD" glpi php -r '
  require "/var/www/glpi/vendor/autoload.php";
  (new Glpi\Kernel\Kernel())->boot();
  echo (new GLPIKey())->encrypt(getenv("P"));')"
[ -n "$ENC" ] || { echo "ERROR: could not encrypt the inventory password"; exit 1; }
console config:set --context=inventory enabled_inventory 1 >/dev/null
console config:set --context=inventory auth_required basic_auth >/dev/null
console config:set --context=inventory basic_auth_login "$INVENTORY_USER" >/dev/null
console config:set --context=inventory basic_auth_password "$ENC" >/dev/null
console cache:clear >/dev/null

docker compose ps
lib/agent_installers.sh
../enrollment/build_bundle.sh || echo "WARNING: enrollment bundle not built - run ../enrollment/build_bundle.sh"
echo
echo "GLPI ${GLPI_VERSION}: ${URL}/  (user glpi, password: grep ADMIN_PASSWORD .env)"
