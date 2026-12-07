#!/usr/bin/env bash
# Phase 4b - Encrypted off-server backups with restic
#   - first run: creates /etc/restic/restic.env + a random password, then stops
#   - fill restic.env, run again: initializes the repo and installs a daily timer
#
# Best practice: the backup target should be APPEND-ONLY from this server
# (restic rest-server --append-only, or S3 with Object Lock / no delete permission),
# so an attacker with root here cannot wipe your backups. In that case keep
# RESTIC_PRUNE="false" and prune from a trusted machine.
#
# Usage: sudo bash 05-backup-restic.sh
set -euo pipefail

log()  { printf '\e[1;32m[+]\e[0m %s\n' "$*"; }
warn() { printf '\e[1;33m[!]\e[0m %s\n' "$*"; }
die()  { printf '\e[1;31m[x]\e[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Run with sudo."
export DEBIAN_FRONTEND=noninteractive

apt-get -y -q install restic openssl
install -d -m 700 /etc/restic
ENV_FILE=/etc/restic/restic.env
PW_FILE=/etc/restic/password

if [[ ! -f "$PW_FILE" ]]; then
  openssl rand -base64 48 > "$PW_FILE"
  chmod 600 "$PW_FILE"
  warn "Generated $PW_FILE. COPY IT TO YOUR PASSWORD MANAGER NOW: without it, backups are unreadable."
fi

if [[ ! -f "$ENV_FILE" ]]; then
  cat > "$ENV_FILE" <<'EOF'
# Restic configuration (sourced by /usr/local/sbin/restic-backup.sh)
# Pick ONE repository type:
#   SFTP (Hetzner Storage Box, another server...): sftp:user@host:/path/repo
#        -> root needs an SSH key accepted by that host
#   REST server (append-only recommended):         rest:https://user:pass@host:8000/repo
#   S3-compatible (OVH, Scaleway, Backblaze...):   s3:https://s3.gra.io.cloud.ovh.net/bucket/repo
RESTIC_REPOSITORY="REPLACE_ME"
RESTIC_PASSWORD_FILE="/etc/restic/password"

# For S3-compatible storage:
#AWS_ACCESS_KEY_ID=""
#AWS_SECRET_ACCESS_KEY=""

# What to back up (space separated)
BACKUP_PATHS="/etc /home /root /srv /opt /var/www /var/backups /var/lib/docker/volumes"

# Delete old snapshots from this server? Set to "false" if the repo is append-only.
RESTIC_PRUNE="true"
EOF
  chmod 600 "$ENV_FILE"
  warn "Edit $ENV_FILE (RESTIC_REPOSITORY, credentials), then run this script again."
  exit 0
fi

grep -q 'REPLACE_ME' "$ENV_FILE" && die "Set RESTIC_REPOSITORY in $ENV_FILE first."

cat > /usr/local/sbin/restic-backup.sh <<'EOF'
#!/usr/bin/env bash
# Daily encrypted backup. Logs: journalctl -u restic-backup
set -euo pipefail
set -a; . /etc/restic/restic.env; set +a

# ---- Optional database dumps (uncomment what you use) ----
install -d -m 700 /var/backups/db
# sudo -u postgres pg_dumpall | gzip > /var/backups/db/postgres.sql.gz
# mysqldump --all-databases --single-transaction --routines | gzip > /var/backups/db/mysql.sql.gz

paths=()
for p in $BACKUP_PATHS; do [[ -e "$p" ]] && paths+=("$p"); done

restic backup --one-file-system --exclude-caches --tag auto \
  --exclude '/home/*/.cache' "${paths[@]}"

if [[ "${RESTIC_PRUNE:-false}" == "true" ]]; then
  restic forget --prune --tag auto --keep-daily 7 --keep-weekly 4 --keep-monthly 6
fi

# Verify a small random part of the data every Sunday
if [[ "$(date +%u)" == "7" ]]; then
  restic check --read-data-subset=5%
fi
EOF
chmod 700 /usr/local/sbin/restic-backup.sh

set -a; . "$ENV_FILE"; set +a
if restic cat config >/dev/null 2>&1; then
  log "Repository already initialized."
else
  log "Initializing repository $RESTIC_REPOSITORY"
  restic init
fi

cat > /etc/systemd/system/restic-backup.service <<'EOF'
[Unit]
Description=Restic encrypted backup
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/restic-backup.sh
Nice=10
IOSchedulingClass=idle
EOF
cat > /etc/systemd/system/restic-backup.timer <<'EOF'
[Unit]
Description=Daily restic backup

[Timer]
OnCalendar=*-*-* 03:00:00
RandomizedDelaySec=30min
Persistent=true

[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now restic-backup.timer

log "Running a first backup now..."
systemctl start restic-backup.service && log "First backup OK." \
  || warn "First backup failed: journalctl -u restic-backup -n 50"

cat <<'EOF'

Test a restore regularly (a backup never restored is not a backup):
  sudo bash -c 'set -a; . /etc/restic/restic.env; restic snapshots'
  sudo bash -c 'set -a; . /etc/restic/restic.env; restic restore latest --target /tmp/restore-test --include /etc/hostname'
EOF
log "Phase 4b done."
