# VPS hardening kit

Bash scripts to secure a **brand-new, empty** Debian/Ubuntu VPS
(Debian 12/13, Ubuntu 22.04/24.04).

| File | Phase | What it does |
|------|-------|--------------|
| `00-config.env` | Config | Shared settings: admin user, SSH public key, SSH port, open ports, time zone, auto-reboot |
| `01-lockdown.sh` | 1. Lock-down | System upgrade, sudo user, SSH keys only, no root login, `ufw` default-deny. **10-min auto-rollback** unless you confirm |
| `02-services.sh` | 2. Services | `fail2ban`, kernel/network `sysctl` hardening, disables useless services, listening-port audit (flags exposed databases) |
| `03-updates.sh` | 3. Patching | Unattended security upgrades, optional automatic reboot, `needrestart`, time sync |
| `04-monitoring.sh` | 4a. Monitoring | Persistent `journald`, `auditd` rules, Lynis baseline, monthly security report (systemd timer) |
| `05-backup-restic.sh` | 4b. Backups | Encrypted off-server backups with `restic`, daily timer, weekly integrity check |
| `06-wireguard.sh` | 5. VPN | WireGuard tunnel, then SSH reachable **only** through it (10-min auto-rollback) |

## Before you start

- On your laptop, create an SSH key if you don't have one:
  `ssh-keygen -t ed25519 -C "you@laptop"` and copy the content of `~/.ssh/id_ed25519.pub`.
- Make sure your provider's **web/KVM console** works: it is your emergency access.
- Enable **2FA** on your hosting account.

## Usage

```bash
# 1. As root on the new server
mkdir ~/harden && cd ~/harden
# copy or paste all files here (nano, scp...), then:
nano 00-config.env          # set NEW_USER, SSH_PUBKEY, SSH_PORT...
chmod 600 00-config.env

# 2. Phase 1 (keep this session open until you type CONFIRM)
bash 01-lockdown.sh

# 3. Log in again as the new user, then run the rest with sudo
sudo cp -r /root/harden ~/harden && sudo chown -R "$USER": ~/harden && cd ~/harden
sudo bash 02-services.sh
sudo bash 03-updates.sh
sudo bash 04-monitoring.sh
sudo bash 05-backup-restic.sh   # 1st run creates /etc/restic/restic.env -> fill it
sudo bash 05-backup-restic.sh   # 2nd run initializes the repo + daily timer

# 4. WireGuard
sudo bash 06-wireguard.sh            # installs WireGuard, prints the client config
#   -> import it in the WireGuard app on your laptop, enable the tunnel, test:
#      ssh -p <SSH_PORT> <NEW_USER>@10.8.0.1
sudo bash 06-wireguard.sh close-ssh  # removes public SSH (type CONFIRM after testing)
sudo bash 06-wireguard.sh add-peer phone   # extra devices later
```

Reboot once at the end if `/var/run/reboot-required` exists.

## Safety nets

- `01-lockdown.sh` and `06-wireguard.sh close-ssh` schedule an **automatic rollback in 10 minutes**.
  Test the new login from a **new terminal** and type `CONFIRM`; if you get locked out,
  just wait 10 minutes.
- `sshd` settings live in `/etc/ssh/sshd_config.d/00-hardening.conf` (read first, so it
  overrides cloud-init's `50-cloud-init.conf`).

## After running

- Lock the image's default account if there is one (`debian`, `ubuntu`): `sudo usermod -L -s /usr/sbin/nologin debian`
  and remove its `NOPASSWD` sudo rule in `/etc/sudoers.d/` (01 lists them).
- Save the restic password (`/etc/restic/password`) and your WireGuard client config
  in your password manager, then delete `/root/wireguard-clients/*.conf`.
- Prefer an **append-only** backup target (restic rest-server `--append-only`, S3 Object Lock)
  so a compromised server cannot delete backups; then set `RESTIC_PRUNE="false"`.
- Set up an **external** uptime check (UptimeRobot, Uptime Kuma on another host).
- Verify from outside: `nmap -p- -sV <server-ip>` (only UDP 51820 + your web ports should be open)
  and `ssh-audit 10.8.0.1`.

## Useful commands

```bash
sudo ufw status verbose                     # firewall rules
sudo fail2ban-client status sshd            # bans
sudo wg show                                # VPN peers and last handshakes
sudo ausearch -k sshd -i                    # who touched the SSH config
sudo systemctl start monthly-security-check # report in /var/log/security-check/
sudo systemctl list-timers                  # backups, checks, upgrades
```

## Not covered (by design)

Docker, web server / TLS (Let's Encrypt), application hardening, and centralized logging:
add them when the server actually runs something. If you install Docker later, re-run
`02-services.sh` and publish container ports on `127.0.0.1` only, since Docker bypasses `ufw`.
