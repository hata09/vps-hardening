#!/usr/bin/env bash
# Phase 2 - Access & service hardening
#   - fail2ban (systemd backend, bans through ufw, incremental ban time)
#   - kernel/network sysctl hardening, no core dumps
#   - disables a few services that are rarely needed on a server
#   - Docker daemon defaults (if Docker is installed)
#   - audit of listening ports, flags databases exposed on 0.0.0.0
#
# Usage: sudo bash 02-services.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=00-config.env
source "$SCRIPT_DIR/00-config.env"

log()  { printf '\e[1;32m[+]\e[0m %s\n' "$*"; }
warn() { printf '\e[1;33m[!]\e[0m %s\n' "$*"; }
die()  { printf '\e[1;31m[x]\e[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Run with sudo."
export DEBIAN_FRONTEND=noninteractive

# ---------------------------------------------------------------- fail2ban
log "Installing fail2ban"
apt-get -y -q install fail2ban python3-systemd

cat > /etc/fail2ban/jail.local <<EOF
# Managed by 02-services.sh
[DEFAULT]
bantime  = 1h
bantime.increment = true
bantime.maxtime   = 1w
findtime = 10m
maxretry = 5
backend  = systemd
banaction = ufw
banaction_allports = ufw
ignoreip = 127.0.0.1/8 ::1 ${SSH_ALLOW_FROM}

[sshd]
enabled = true
port    = ${SSH_PORT}
mode    = aggressive
EOF
systemctl enable --now fail2ban
systemctl restart fail2ban
sleep 2
fail2ban-client status sshd || warn "fail2ban sshd jail not running, check: journalctl -u fail2ban"

# ---------------------------------------------------------------- sysctl
log "Applying kernel/network hardening"
cat > /etc/sysctl.d/99-hardening.conf <<'EOF'
# Managed by 02-services.sh
# Anti-spoofing / no ICMP redirects / no source routing
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.tcp_syncookies = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.log_martians = 1
# Kernel info leaks and attack surface
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
kernel.yama.ptrace_scope = 1
kernel.sysrq = 0
# Filesystem protections
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
fs.suid_dumpable = 0
EOF
sysctl --system >/dev/null || warn "Some sysctl keys were rejected by this kernel (harmless)."

cat > /etc/security/limits.d/99-no-core.conf <<'EOF'
* hard core 0
EOF

# ---------------------------------------------------------------- services
log "Disabling services rarely needed on a server (if present)"
for svc in rpcbind.socket rpcbind avahi-daemon cups cups-browsed bluetooth ModemManager; do
  if systemctl list-unit-files "$svc"* --no-legend 2>/dev/null | grep -q .; then
    systemctl disable --now "$svc" 2>/dev/null && log "  disabled $svc" || true
  fi
done

if command -v aa-status >/dev/null; then
  aa-status --enabled 2>/dev/null && log "AppArmor is enabled" || warn "AppArmor is NOT enabled"
fi

# ---------------------------------------------------------------- Docker
if command -v docker >/dev/null; then
  warn "Docker detected. Published ports (-p 8080:80) BYPASS ufw by default."
  warn "Always publish internal services as -p 127.0.0.1:8080:80 and put a reverse proxy in front."
  if [[ ! -f /etc/docker/daemon.json ]]; then
    log "Writing safer Docker defaults to /etc/docker/daemon.json"
    mkdir -p /etc/docker
    cat > /etc/docker/daemon.json <<'EOF'
{
  "ip": "127.0.0.1",
  "no-new-privileges": true,
  "live-restore": true,
  "userland-proxy": false,
  "log-driver": "json-file",
  "log-opts": { "max-size": "10m", "max-file": "3" }
}
EOF
    systemctl restart docker
  else
    warn "/etc/docker/daemon.json already exists; review it manually (ip, no-new-privileges, log-opts)."
  fi
  if [[ -n "$(getent group docker | cut -d: -f4)" ]]; then
    warn "Members of the 'docker' group are effectively root: $(getent group docker | cut -d: -f4)"
  fi
fi

# ---------------------------------------------------------------- port audit
echo
log "Listening sockets (proto, address, process):"
ss -tulpnH | awk '{printf "    %-5s %-28s %s\n", $1, $5, $7}'

RISKY_PORTS='(3306|5432|6379|27017|9200|9300|11211|5984|8086|2375|2376)'
exposed="$(ss -tlnH | awk '{print $4}' | grep -E "^(0\.0\.0\.0|\*|\[::\]):${RISKY_PORTS}\$" || true)"
if [[ -n "$exposed" ]]; then
  warn "Databases / Docker API listening on ALL interfaces, bind them to 127.0.0.1:"
  printf '    %s\n' $exposed
  cat <<'EOF'
    MySQL/MariaDB : bind-address = 127.0.0.1        (mysqld.cnf / 50-server.cnf)
    PostgreSQL    : listen_addresses = 'localhost'  (postgresql.conf)
    Redis         : bind 127.0.0.1 ::1 + requirepass/ACL (redis.conf)
    MongoDB       : net.bindIp: 127.0.0.1 + authorization: enabled
EOF
else
  log "No well-known database port exposed on all interfaces."
fi
log "Phase 2 done."
