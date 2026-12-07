#!/usr/bin/env bash
# Phase 5 - Put SSH behind WireGuard
#
# Modes:
#   sudo bash 06-wireguard.sh                 # 1) install WireGuard + first client "laptop"
#                                             #    (public SSH stays open, nothing can break)
#   sudo bash 06-wireguard.sh add-peer phone  # add another device
#   sudo bash 06-wireguard.sh close-ssh       # 2) once SSH via the tunnel works:
#                                             #    remove public SSH (10 min auto-rollback)
#
# The tunnel is "split": only traffic to the server's VPN IP (10.8.0.1) goes
# through it. Your normal Internet traffic is not affected.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=00-config.env
source "$SCRIPT_DIR/00-config.env"

WG_IF="wg0"
WG_PORT="51820"
WG_NET="10.8.0"            # server = 10.8.0.1, clients = 10.8.0.2, .3, ...
WG_CONF="/etc/wireguard/${WG_IF}.conf"
CLIENT_DIR="/root/wireguard-clients"

log()  { printf '\e[1;32m[+]\e[0m %s\n' "$*"; }
warn() { printf '\e[1;33m[!]\e[0m %s\n' "$*"; }
die()  { printf '\e[1;31m[x]\e[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Run with sudo."
umask 077

public_ip() {
  ip -4 route get 1.1.1.1 | grep -oP 'src \K\S+'
}

# Creates a client config and registers it on the server.
add_peer() {
  local name="$1"
  [[ "$name" =~ ^[a-zA-Z0-9_-]+$ ]] || die "Peer name must be alphanumeric (got: $name)."
  [[ -f "$CLIENT_DIR/$name.conf" ]] && die "Peer '$name' already exists."
  [[ -f "$WG_CONF" ]] || die "WireGuard is not set up yet. Run without arguments first."

  # Next free host number
  local last n
  last="$(grep -oP "AllowedIPs = ${WG_NET//./\\.}\.\K[0-9]+" "$WG_CONF" | sort -n | tail -1 || true)"
  n=$(( ${last:-1} + 1 ))
  (( n < 255 )) || die "No free address left."

  local priv pub srv_pub
  priv="$(wg genkey)"
  pub="$(printf '%s' "$priv" | wg pubkey)"
  srv_pub="$(cat /etc/wireguard/server.pub)"

  cat >> "$WG_CONF" <<EOF

[Peer]
# $name
PublicKey = $pub
AllowedIPs = ${WG_NET}.${n}/32
EOF
  wg syncconf "$WG_IF" <(wg-quick strip "$WG_IF")

  mkdir -p "$CLIENT_DIR"
  cat > "$CLIENT_DIR/$name.conf" <<EOF
[Interface]
PrivateKey = $priv
Address = ${WG_NET}.${n}/32

[Peer]
PublicKey = $srv_pub
Endpoint = $(public_ip):${WG_PORT}
AllowedIPs = ${WG_NET}.1/32
PersistentKeepalive = 25
EOF

  log "Client '$name' -> ${WG_NET}.${n}. Config: $CLIENT_DIR/$name.conf"
  echo "----------------------------------------------------------------"
  cat "$CLIENT_DIR/$name.conf"
  echo "----------------------------------------------------------------"
  if command -v qrencode >/dev/null; then
    log "QR code for the mobile app:"
    qrencode -t ansiutf8 < "$CLIENT_DIR/$name.conf"
  fi
  warn "This file contains the client's private key: delete it once imported:"
  warn "  sudo rm $CLIENT_DIR/$name.conf"
}

setup() {
  [[ -f "$WG_CONF" ]] && die "$WG_CONF already exists. Use 'add-peer NAME' to add a device."
  export DEBIAN_FRONTEND=noninteractive
  log "Installing WireGuard"
  apt-get -y -q install wireguard wireguard-tools qrencode

  wg genkey > /etc/wireguard/server.key
  wg pubkey < /etc/wireguard/server.key > /etc/wireguard/server.pub
  chmod 600 /etc/wireguard/server.key

  cat > "$WG_CONF" <<EOF
# Managed by 06-wireguard.sh
[Interface]
Address = ${WG_NET}.1/24
ListenPort = ${WG_PORT}
PrivateKey = $(cat /etc/wireguard/server.key)
EOF
  chmod 600 "$WG_CONF"
  systemctl enable --now "wg-quick@${WG_IF}"

  log "Opening the firewall"
  ufw allow "${WG_PORT}/udp" comment 'WireGuard'
  ufw allow in on "$WG_IF" to any port "$SSH_PORT" proto tcp comment 'SSH via WireGuard'

  # Never let fail2ban ban your own VPN clients
  if [[ -f /etc/fail2ban/jail.local ]] && ! grep -q "${WG_NET}.0/24" /etc/fail2ban/jail.local; then
    sed -i "s|^ignoreip = .*|& ${WG_NET}.0/24|" /etc/fail2ban/jail.local
    systemctl restart fail2ban
  fi

  add_peer laptop

  cat <<EOF

Next steps:
  1. Install WireGuard on your computer: https://www.wireguard.com/install/
     (Windows/macOS: app -> "Import tunnel from file" ; Linux: save as
      /etc/wireguard/vps.conf then: sudo wg-quick up vps)
  2. Activate the tunnel, then test:   ssh -p $SSH_PORT $NEW_USER@${WG_NET}.1
  3. If that works, close public SSH:  sudo bash 06-wireguard.sh close-ssh
  If your provider has its own firewall (OVH Network Firewall...), allow UDP $WG_PORT there.
EOF
}

delete_public_ssh_rules() {
  local n
  while n="$(ufw status numbered | grep -E '# SSH \((rate-limited|restricted)\)' | head -1 \
             | sed -E 's/^\[ *([0-9]+)\].*/\1/')"; [[ -n "$n" ]]; do
    ufw --force delete "$n" >/dev/null
  done
}

close_ssh() {
  ufw status | grep -q 'SSH via WireGuard' || die "No 'SSH via WireGuard' rule found. Run setup first."
  wg show "$WG_IF" latest-handshakes | awk '$2 > 0' | grep -q . \
    || die "No client has connected through the tunnel yet. Test it first."

  # Safety net: restore public SSH in 10 minutes unless confirmed
  local rb=/root/wg-close-ssh-rollback.sh
  cat > "$rb" <<EOF
#!/bin/sh
ufw limit ${SSH_PORT}/tcp comment 'SSH (rate-limited)'
logger "wg-close-ssh rollback: public SSH re-opened"
EOF
  chmod 700 "$rb"
  systemctl stop wg-rollback.timer 2>/dev/null || true
  systemctl reset-failed wg-rollback.service 2>/dev/null || true
  systemd-run --quiet --unit=wg-rollback --on-active=10min /bin/sh "$rb"

  delete_public_ssh_rules
  log "Public SSH closed. Current rules:"
  ufw status verbose

  cat <<EOF

=====================================================================
 Keep this session open. From a NEW terminal, with the tunnel up:
     ssh -p $SSH_PORT $NEW_USER@${WG_NET}.1
 If it works, type CONFIRM. Otherwise public SSH re-opens in 10 min.
 Emergency access if WireGuard ever breaks: your provider's KVM/web console.
=====================================================================
EOF
  local answer
  read -r -p "Type CONFIRM once SSH via WireGuard works: " answer
  if [[ "$answer" == "CONFIRM" ]]; then
    systemctl stop wg-rollback.timer 2>/dev/null || true
    rm -f "$rb"
    log "Done. SSH is now only reachable through WireGuard."
  else
    warn "Not confirmed: public SSH will be restored automatically."
  fi
}

case "${1:-setup}" in
  setup)     setup ;;
  add-peer)  [[ -n "${2:-}" ]] || die "Usage: $0 add-peer NAME"; add_peer "$2" ;;
  close-ssh) close_ssh ;;
  *)         die "Usage: $0 [setup | add-peer NAME | close-ssh]" ;;
esac
