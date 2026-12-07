#!/usr/bin/env bash
# Phase 1 - Immediate lock-down
#   - full system upgrade
#   - non-root sudo user with SSH key
#   - sshd hardening (keys only, no root, optional port change)
#   - ufw default-deny firewall
#   - automatic ROLLBACK after 10 minutes unless you confirm you can still log in
#
# Usage (as root, from the folder containing 00-config.env):
#   bash 01-lockdown.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=00-config.env
source "$SCRIPT_DIR/00-config.env"

log()  { printf '\e[1;32m[+]\e[0m %s\n' "$*"; }
warn() { printf '\e[1;33m[!]\e[0m %s\n' "$*"; }
die()  { printf '\e[1;31m[x]\e[0m %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------- pre-checks
[[ $EUID -eq 0 ]] || die "Run as root (sudo -i)."
. /etc/os-release
[[ "$ID" == "debian" || "$ID" == "ubuntu" || "${ID_LIKE:-}" == *debian* ]] \
  || die "This script supports Debian/Ubuntu only."
[[ "$SSH_PUBKEY" != *REPLACE_ME* ]] || die "Set SSH_PUBKEY in 00-config.env first."
[[ "$SSH_PORT" =~ ^[0-9]+$ ]] && (( SSH_PORT > 0 && SSH_PORT < 65536 )) \
  || die "SSH_PORT is invalid."

TMPKEY="$(mktemp)"
printf '%s\n' "$SSH_PUBKEY" > "$TMPKEY"
ssh-keygen -lf "$TMPKEY" >/dev/null 2>&1 || { rm -f "$TMPKEY"; die "SSH_PUBKEY is not a valid public key."; }
rm -f "$TMPKEY"

# ---------------------------------------------------------------- packages
log "Upgrading the system..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get -y -q -o Dpkg::Options::="--force-confold" full-upgrade
apt-get -y -q install sudo ufw openssh-server ca-certificates curl

# ---------------------------------------------------------------- admin user
if ! id "$NEW_USER" &>/dev/null; then
  log "Creating user $NEW_USER"
  adduser --disabled-password --gecos "" "$NEW_USER"
fi
usermod -aG sudo "$NEW_USER"

# sudo must ask for a password: SSH is key-only, sudo is the second factor.
if [[ "$(passwd -S "$NEW_USER" | awk '{print $2}')" != "P" ]]; then
  log "Set a strong password for $NEW_USER (used by sudo, never by SSH):"
  passwd "$NEW_USER"
fi

USER_HOME="$(getent passwd "$NEW_USER" | cut -d: -f6)"
install -d -m 700 -o "$NEW_USER" -g "$NEW_USER" "$USER_HOME/.ssh"
AK="$USER_HOME/.ssh/authorized_keys"
touch "$AK"
grep -qxF "$SSH_PUBKEY" "$AK" || printf '%s\n' "$SSH_PUBKEY" >> "$AK"
chown "$NEW_USER:$NEW_USER" "$AK"
chmod 600 "$AK"
log "Public key installed for $NEW_USER"

# ---------------------------------------------------------------- rollback safety net
ROLLBACK=/root/harden-rollback.sh
cat > "$ROLLBACK" <<'EOF'
#!/bin/sh
# Restores SSH access if the hardening locked you out.
rm -f /etc/ssh/sshd_config.d/00-hardening.conf
ufw --force disable
systemctl daemon-reload
systemctl restart ssh.socket 2>/dev/null
systemctl restart ssh 2>/dev/null || systemctl restart sshd
logger "harden-rollback: SSH hardening and firewall reverted"
EOF
chmod 700 "$ROLLBACK"
systemctl stop harden-rollback.timer 2>/dev/null || true
systemctl reset-failed harden-rollback.service 2>/dev/null || true
systemd-run --quiet --unit=harden-rollback --on-active=10min /bin/sh "$ROLLBACK"
warn "Safety net armed: everything is reverted in 10 minutes unless you confirm."

# ---------------------------------------------------------------- firewall
log "Configuring ufw (default deny incoming)"
sed -i 's/^IPV6=.*/IPV6=yes/' /etc/default/ufw
ufw --force reset >/dev/null
ufw default deny incoming
ufw default allow outgoing
ufw default deny routed
if [[ -n "$SSH_ALLOW_FROM" ]]; then
  for cidr in $SSH_ALLOW_FROM; do
    ufw allow from "$cidr" to any port "$SSH_PORT" proto tcp comment 'SSH (restricted)'
  done
else
  ufw limit "$SSH_PORT"/tcp comment 'SSH (rate-limited)'
fi
for p in $PUBLIC_TCP_PORTS; do
  ufw allow "$p"/tcp comment 'public'
done
ufw logging low
ufw --force enable

# ---------------------------------------------------------------- sshd
grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config \
  || die "sshd_config does not include sshd_config.d/*.conf; aborting to avoid a broken config."

# "00-" so it is read first: sshd keeps the FIRST value it sees,
# which overrides e.g. 50-cloud-init.conf (PasswordAuthentication yes).
cat > /etc/ssh/sshd_config.d/00-hardening.conf <<EOF
# Managed by 01-lockdown.sh
Port $SSH_PORT
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
AuthenticationMethods publickey
AllowUsers $NEW_USER
MaxAuthTries 3
MaxSessions 4
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
X11Forwarding no
AllowAgentForwarding no
# "local" keeps ssh -L tunnels (e.g. reaching a DB bound to 127.0.0.1)
AllowTcpForwarding local
PermitTunnel no
UsePAM yes
EOF
chmod 600 /etc/ssh/sshd_config.d/00-hardening.conf

if ! sshd -t; then
  rm -f /etc/ssh/sshd_config.d/00-hardening.conf
  die "sshd config test failed; hardening file removed."
fi

log "Restarting SSH (your current session stays open)"
systemctl daemon-reload
if systemctl is-active --quiet ssh.socket; then
  # Ubuntu 22.10+ socket activation: the port comes from a generated socket unit
  systemctl restart ssh.socket
fi
systemctl restart ssh 2>/dev/null || systemctl restart sshd

# ---------------------------------------------------------------- report
echo
warn "Other accounts with a login shell (consider locking them, e.g. the default 'debian'/'ubuntu' user):"
awk -F: -v u="$NEW_USER" '$7 !~ /(nologin|false|sync)$/ && $1 != "root" && $1 != u {print "    " $1}' /etc/passwd
if grep -rqs 'NOPASSWD' /etc/sudoers.d/; then
  warn "NOPASSWD sudo rules found (often left by cloud-init):"
  grep -rs 'NOPASSWD' /etc/sudoers.d/ | sed 's/^/    /'
fi

IP="$(hostname -I | awk '{print $1}')"
cat <<EOF

=====================================================================
 DO NOT CLOSE THIS SESSION.
 From a NEW terminal on your laptop, test:
     ssh -p $SSH_PORT $NEW_USER@$IP
     sudo -v
 If both work, come back here and type CONFIRM.
 If you do nothing, everything is reverted in 10 minutes.
=====================================================================
EOF
read -r -p "Type CONFIRM once the new login works: " answer
if [[ "$answer" == "CONFIRM" ]]; then
  systemctl stop harden-rollback.timer 2>/dev/null || true
  rm -f "$ROLLBACK"
  log "Confirmed. Rollback cancelled. Phase 1 done."
  log "From now on, log in as $NEW_USER and use sudo."
else
  warn "Not confirmed: rollback will fire automatically."
fi
