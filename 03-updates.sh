#!/usr/bin/env bash
# Phase 3 - Patching
#   - time zone + time sync
#   - unattended security upgrades (+ optional automatic reboot)
#   - needrestart in automatic mode (restarts services using patched libraries)
#
# Usage: sudo bash 03-updates.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=00-config.env
source "$SCRIPT_DIR/00-config.env"

log()  { printf '\e[1;32m[+]\e[0m %s\n' "$*"; }
warn() { printf '\e[1;33m[!]\e[0m %s\n' "$*"; }
die()  { printf '\e[1;31m[x]\e[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Run with sudo."
export DEBIAN_FRONTEND=noninteractive

log "Time zone: $TIMEZONE"
timedatectl set-timezone "$TIMEZONE"
timedatectl set-ntp true || warn "Could not enable NTP (install chrony or systemd-timesyncd)."

log "Installing unattended-upgrades and needrestart"
apt-get -y -q install unattended-upgrades apt-listchanges needrestart

cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF

# Local overrides; the distro's 50unattended-upgrades already targets security updates.
{
  echo '// Managed by 03-updates.sh'
  echo 'Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";'
  echo 'Unattended-Upgrade::Remove-New-Unused-Dependencies "true";'
  echo 'Unattended-Upgrade::Remove-Unused-Dependencies "true";'
  echo "Unattended-Upgrade::Automatic-Reboot \"${AUTO_REBOOT}\";"
  echo 'Unattended-Upgrade::Automatic-Reboot-WithUsers "true";'
  echo "Unattended-Upgrade::Automatic-Reboot-Time \"${AUTO_REBOOT_TIME}\";"
  if [[ -n "$ADMIN_EMAIL" ]]; then
    echo "Unattended-Upgrade::Mail \"${ADMIN_EMAIL}\";"
    echo 'Unattended-Upgrade::MailReport "only-on-error";'
  fi
} > /etc/apt/apt.conf.d/52unattended-upgrades-local

mkdir -p /etc/needrestart/conf.d
cat > /etc/needrestart/conf.d/50-autorestart.conf <<'EOF'
# Restart services automatically after library upgrades
$nrconf{restart} = 'a';
EOF

systemctl enable --now unattended-upgrades
log "Dry run (last lines):"
unattended-upgrade --dry-run 2>&1 | tail -n 5 || warn "Dry run reported an issue, check /var/log/unattended-upgrades/"

if [[ -f /var/run/reboot-required ]]; then
  warn "A reboot is required now (kernel/libc updated during phase 1): sudo reboot"
fi
log "Phase 3 done."
