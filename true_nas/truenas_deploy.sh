  #!/usr/bin/env bash
  # ---------------------------------------------------------------
  # truenas-deploy.sh - standard backup-server setup for TrueNAS
  # Community Edition
  #
  # Creates: pool, datasets, snapshot task, scrub + SMART schedules,
  #          UrBackup server as a custom app.
  #
  # Usage (TrueNAS shell, as root):
  #   ./truenas-deploy.sh setup.conf
  # ---------------------------------------------------------------

  set -euo pipefail

  CONF="${1:?Usage: $0 client.conf}"
  # shellcheck disable=SC1090
  source "$CONF"

  log()  { echo -e "\n==> $*" | tee -a setup.log; }
  api()  { midclt call "$@"; }
  job()  { midclt call -j "$@"; }

  # refuse to use the boot disk(s) as data disks
  BOOT_DISKS=$(midclt call boot.get_disks | jq -r '.[]')
  for d in $DATA_DISKS; do
    if grep -qx "$d" <<<"$BOOT_DISKS"; then
      echo "ERROR: $d is a boot disk (boot disks: $BOOT_DISKS). Fix DATA_DISKS in $CONF." >&2
      exit 1
    fi
  done

  # build JSON array from space-separated disk list
  DISKS_JSON=$(printf '%s\n' $DATA_DISKS | jq -R . | jq -sc .)

  # ---------------------------------------------------------------
  log "Basic settings: hostname + timezone"
  api network.configuration.update "{\"hostname\": \"$HOSTNAME\"}" >/dev/null
  api system.general.update "{\"timezone\": \"$TIMEZONE\"}" >/dev/null

  # ---------------------------------------------------------------
  log "Creating pool '$POOL' ($VDEV_TYPE on: $DATA_DISKS)"
  if api pool.query "[[\"name\",\"=\",\"$POOL\"]]" | jq -e 'length > 0' >/dev/null; then
    echo "Pool $POOL already exists - skipping."
  else
    if [[ "$ENCRYPT_POOL" == "yes" ]]; then
      ENC='"encryption": true, "encryption_options": {"generate_key": true},'
    else
      ENC='"encryption": false,'
    fi
    job pool.create "{
      \"name\": \"$POOL\",
      $ENC
      \"topology\": {\"data\": [{\"type\": \"$VDEV_TYPE\", \"disks\": $DISKS_JSON}]}
    }" >/dev/null
    echo "Pool created."
    [[ "$ENCRYPT_POOL" == "yes" ]] && echo "!!! Download the pool key NOW (Storage > $POOL > Export Key) and store it outside the server."
  fi

  # ---------------------------------------------------------------
  log "Creating datasets"
  for DS in backup backup/pcs backup/configs apps apps/urbackup-db; do
    if ! api pool.dataset.query "[[\"id\",\"=\",\"$POOL/$DS\"]]" | jq -e 'length > 0' >/dev/null; then
      api pool.dataset.create "{\"name\": \"$POOL/$DS\", \"compression\": \"LZ4\"}" >/dev/null
      echo "  $POOL/$DS"
    fi
  done

  # UrBackup container runs as the apps user
  chown -R "$APPS_UID:$APPS_GID" "/mnt/$POOL/backup/pcs" "/mnt/$POOL/apps/urbackup-db"

  # ---------------------------------------------------------------
  log "Snapshot task: daily at ${SNAP_HOUR}:00, keep ${SNAP_RETENTION_DAYS} days"
  api pool.snapshottask.create "{
    \"dataset\": \"$POOL/backup\",
    \"recursive\": true,
    \"lifetime_value\": $SNAP_RETENTION_DAYS,
    \"lifetime_unit\": \"DAY\",
    \"naming_schema\": \"auto-%Y-%m-%d_%H-%M\",
    \"schedule\": {\"minute\": \"0\", \"hour\": \"$SNAP_HOUR\", \"dom\": \"*\", \"month\": \"*\", \"dow\": \"*\"}
  }" >/dev/null

  # ---------------------------------------------------------------
  log "Monthly scrub + weekly SMART short test"
  POOL_ID=$(api pool.query "[[\"name\",\"=\",\"$POOL\"]]" | jq '.[0].id')
  api pool.scrub.create "{
    \"pool\": $POOL_ID, \"threshold\": 25,
    \"schedule\": {\"minute\": \"0\", \"hour\": \"3\", \"dom\": \"$SCRUB_DAY_OF_MONTH\", \"month\": \"*\", \"dow\": \"*\"}
  }" >/dev/null || echo "  (scrub task may already exist - check Data Protection)"

  api smart.test.create "{
    \"type\": \"SHORT\", \"all_disks\": true,
    \"schedule\": {\"hour\": \"4\", \"dom\": \"*\", \"month\": \"*\", \"dow\": \"$SMART_SHORT_DOW\"}
  }" >/dev/null || echo "  (SMART task may already exist - check Data Protection)"

  # ---------------------------------------------------------------
  log "Enabling apps on pool '$POOL'"
  job docker.update "{\"pool\": \"$POOL\"}" >/dev/null

  log "Deploying UrBackup server (custom app)"
  COMPOSE=$(cat <<EOF
  services:
    urbackup:
      image: $URBACKUP_IMAGE
      container_name: urbackup
      restart: unless-stopped
      network_mode: host
      environment:
        - TZ=$TIMEZONE
        - PUID=$APPS_UID
        - PGID=$APPS_GID
      volumes:
        - /mnt/$POOL/apps/urbackup-db:/var/urbackup
        - /mnt/$POOL/backup/pcs:/backups
  EOF
  )
  if api app.query '[["name","=","urbackup"]]' | jq -e 'length > 0' >/dev/null; then
    echo "App urbackup already exists - skipping."
  else
    job app.create "$(jq -n --arg c "$COMPOSE" \
      '{app_name: "urbackup", custom_app: true, custom_compose_config_string: $c}')" >/dev/null
    echo "UrBackup running: http://$HOSTNAME:55414  (set an admin password immediately)"
  fi

  # ---------------------------------------------------------------
  log "Done for client '$CLIENT_NAME'. Remaining manual steps:"
  cat <<EOF
    1. Enable 2FA for truenas_admin (Credentials > Users)
    2. Set alert e-mail (System > Alert Settings)
    3. UrBackup web UI: admin password, backup path /backups, retention,
      image volumes (C;D or ALL_NONUSB), file backup paths
    4. Cloud Sync / offline copy for offsite backup
    5. Download config: System > General > Manage Configuration (with secret seed)
  EOF