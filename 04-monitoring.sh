#!/usr/bin/env bash
# Phase 4a - Logging, auditing and monthly checks
#   - persistent journald with a size cap
#   - auditd with rules on identity, sudo, SSH, cron, systemd and root commands
#   - Lynis baseline audit
#   - monthly security check (systemd timer) -> /var/log/security-check/
#
# Usage: sudo bash 04-monitoring.sh
set -euo pipefail

log()  { printf '\e[1;32m[+]\e[0m %s\n' "$*"; }
warn() { printf '\e[1;33m[!]\e[0m %s\n' "$*"; }
die()  { printf '\e[1;31m[x]\e[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Run with sudo."
export DEBIAN_FRONTEND=noninteractive

# ---------------------------------------------------------------- journald
log "Making journald persistent (500 MB cap)"
mkdir -p /var/log/journal /etc/systemd/journald.conf.d
cat > /etc/systemd/journald.conf.d/50-persistent.conf <<'EOF'
[Journal]
Storage=persistent
SystemMaxUse=500M
MaxRetentionSec=3month
EOF
systemctl restart systemd-journald

# ---------------------------------------------------------------- auditd
log "Installing auditd"
apt-get -y -q install auditd audispd-plugins
cat > /etc/audit/rules.d/50-hardening.rules <<'EOF'
## Managed by 04-monitoring.sh
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers
-w /etc/ssh/sshd_config -p wa -k sshd
-w /etc/ssh/sshd_config.d/ -p wa -k sshd
-w /root/.ssh/ -p wa -k ssh_keys
-w /home/ -p wa -k home_changes
-w /etc/crontab -p wa -k cron
-w /etc/cron.d/ -p wa -k cron
-w /var/spool/cron/ -p wa -k cron
-w /etc/systemd/system/ -p wa -k systemd
-w /etc/ld.so.preload -p wa -k preload
## Commands run as root by a real logged-in user (sudo, su)
-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=4294967295 -k root_cmd
EOF
# /home watch is broad; drop it if too noisy
augenrules --load >/dev/null || warn "augenrules failed, check: auditctl -l"
systemctl enable --now auditd
log "Search later with: sudo ausearch -k sshd -i   |   sudo aureport -k"

# ---------------------------------------------------------------- Lynis
log "Installing Lynis and running a baseline audit (takes ~1 min)"
apt-get -y -q install lynis
lynis audit system --quick --quiet --no-colors > /root/lynis-baseline.txt 2>&1 || true
idx="$(grep -oP '^hardening_index=\K[0-9]+' /var/log/lynis-report.dat 2>/dev/null || echo '?')"
log "Lynis hardening index: $idx  (details: /root/lynis-baseline.txt, suggestions: grep suggestion /var/log/lynis-report.dat)"

# ---------------------------------------------------------------- monthly check
log "Installing monthly security check"
cat > /usr/local/sbin/monthly-security-check.sh <<'EOF'
#!/usr/bin/env bash
# Monthly security report. Output: /var/log/security-check/YYYY-MM.log
set -uo pipefail
OUT_DIR=/var/log/security-check
mkdir -p "$OUT_DIR"; chmod 700 "$OUT_DIR"
OUT="$OUT_DIR/$(date +%Y-%m).log"
section() { printf '\n===== %s =====\n' "$*"; }
{
  echo "Security check on $(hostname) - $(date -Is)"

  section "Listening sockets"
  ss -tulpnH

  section "Firewall"
  ufw status verbose

  section "fail2ban"
  fail2ban-client status sshd 2>/dev/null

  section "SSH failures (last 30 days)"
  journalctl _COMM=sshd --since "30 days ago" --no-pager 2>/dev/null \
    | grep -cE 'Failed|Invalid user' || true

  section "Successful SSH logins (last 30 days)"
  journalctl _COMM=sshd --since "30 days ago" --no-pager 2>/dev/null \
    | grep 'Accepted' | awk '{print $1,$2,$3,$9,$11}' | sort | uniq -c | tail -n 50

  section "Pending updates"
  apt-get -s upgrade 2>/dev/null | grep -E '^Inst' || echo "none"

  section "Kernel / services needing restart"
  needrestart -b -k 2>/dev/null

  section "Users with a login shell / UID 0"
  awk -F: '$7 !~ /(nologin|false|sync)$/ {print $1, $3, $7}' /etc/passwd
  awk -F: '$3 == 0 {print "UID0:", $1}' /etc/passwd

  section "SUID/SGID files changed in the last 31 days"
  find / -xdev \( -perm -4000 -o -perm -2000 \) -type f -mtime -31 2>/dev/null

  section "Executable files in world-writable dirs"
  find /tmp /var/tmp /dev/shm -xdev -type f \( -perm -u+x -o -name '*.sh' \) 2>/dev/null

  section "Recently modified files in system binaries (31 days)"
  find /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin -xdev -type f -mtime -31 2>/dev/null | head -n 100

  section "Cron entries"
  ls -la /etc/cron.d /var/spool/cron/crontabs 2>/dev/null

  section "Disk usage"
  df -hT -x tmpfs -x devtmpfs

  section "Audit events: identity / sudoers / sshd changes"
  aureport -k --summary -ts this-month 2>/dev/null

  section "Lynis"
  lynis audit system --cronjob --quiet >/dev/null 2>&1
  grep -E '^(hardening_index|warning\[\])=' /var/log/lynis-report.dat 2>/dev/null
} > "$OUT" 2>&1
chmod 600 "$OUT"
EOF
chmod 750 /usr/local/sbin/monthly-security-check.sh

cat > /etc/systemd/system/monthly-security-check.service <<'EOF'
[Unit]
Description=Monthly security check report

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/monthly-security-check.sh
Nice=10
EOF
cat > /etc/systemd/system/monthly-security-check.timer <<'EOF'
[Unit]
Description=Run the monthly security check

[Timer]
OnCalendar=monthly
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now monthly-security-check.timer
log "Run it now with: sudo systemctl start monthly-security-check && sudo less /var/log/security-check/\$(date +%Y-%m).log"

warn "Uptime check must run from OUTSIDE this server (UptimeRobot, Uptime Kuma on another host, etc.)."
log "Phase 4a done."
