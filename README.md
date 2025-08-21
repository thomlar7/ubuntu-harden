# ubuntu-harden

Automated setup & system hardening for Ubuntu Server/Desktop (20.04/22.04/24.04).

This project provides a production-ready, idempotent Bash script (`ubuntu-harden.sh`) that applies a strong, *sane-by-default* security baseline aligned with widely accepted guidance (CIS Ubuntu Linux Benchmark Level 1, Canonical’s Ubuntu Security Guide, and modern OpenSSH recommendations). It is intended for fresh servers and existing hosts alike.

> **Important:** Always review changes before running on remote systems. The script backs up every file it edits to `/root/hardening-backups/<timestamp>/` and logs actions to `/var/log/ubuntu_harden.log`.

---

## What it does (at a glance)

* **Packages & updates**: Updates APT metadata, optionally upgrades the system; installs security tooling (`ufw`, `fail2ban`, `unattended-upgrades`, `auditd`, `aide`, AppArmor utils, `rsyslog`, `libpam-pwquality`).
* **Firewall (UFW)**: Default **deny inbound**, **allow outbound**, **deny routed**, allow + rate-limit the SSH port, and allow any additional ports/services you pass.
* **SSH hardening**: Drops a managed drop‑in at `/etc/ssh/sshd_config.d/50-hardening.conf` that disables root login & password auth, limits brute‑force surfaces, and pins modern KEX/Ciphers/MACs.
* **Unattended security updates**: Enables `unattended-upgrades` and daily timers; configures safe auto‑reboots at 03:30 when needed.
* **Kernel & network sysctls**: Applies a hardened baseline at `/etc/sysctl.d/99-hardening.conf` (ASLR, ptrace scope, BPF disablement, ICMP/redirect handling, SYN cookies, martian logging, etc.).
* **Logging**: Makes `systemd-journald` persistent with size caps; ensures `rsyslog` is active; **enables sudo command logging** to `/var/log/sudo.log`.
* **Limits & umask**: Disables core dumps and sets a conservative system‑wide `umask 027`.
* **fail2ban**: Enables an SSH jail bound to your chosen port with sensible thresholds and `ufw` actions.
* **auditd**: Installs a minimal, high‑signal rule set loaded via `augenrules`, including watches for identity files, sudoers, sudo log, network config, and module operations.
* **AppArmor**: Verifies AppArmor is enabled, enforces available profiles, and ensures GRUB is set to keep it on.
* **AIDE** (optional init): Initializes the file‑integrity DB if missing.
* **Accounts**: (Optional) Creates an admin user, adds to sudoers, and installs an SSH public key.
* **Debloating** (optional): Removes legacy/insecure network utilities (telnet, rsh, tftp, etc.).

---

## Requirements

* Ubuntu 20.04/22.04/24.04.
* Root privileges: run with `sudo` or as `root`.
* Internet access for APT.

> The script detects WSL and skips systemd operations where appropriate.

---

## Usage

```bash
# 1) clone or copy ubuntu-harden.sh to a host and review
# 2) run with sudo/root
sudo bash ubuntu-harden.sh \
  --ssh-port 22 \
  --create-admin alice \
  --admin-pubkey /home/alice/.ssh/id_rsa.pub \
  --allow-port 80 --allow-port 443 \
  --remove-legacy --yes

# Optional: reboot automatically when finished
sudo bash ubuntu-harden.sh --reboot --yes
```

> **Remote servers:** ensure your SSH key works (and you’re allowing the right `--ssh-port`) before hardening disables password auth.

---

## Flags

| Flag                          | Description                                     |
| ----------------------------- | ----------------------------------------------- |
| `--ssh-port <port>`           | SSH port to allow/configure (default: 22)       |
| `--create-admin <user>`       | Create a new sudo-capable admin user            |
| `--admin-pubkey <path>`       | Public key to install for that user             |
| `--allow-port <port[/proto]>` | Additional firewall ports to allow (repeatable) |
| `--allow-service <ufw-app>`   | Allow a UFW app profile (repeatable)            |
| `--skip-upgrade`              | Skip APT dist‑upgrade (not recommended)         |
| `--remove-legacy`             | Purge legacy/insecure network tools             |
| `--no-ufw`                    | Do not configure UFW                            |
| `--no-fail2ban`               | Do not install/configure fail2ban               |
| `--no-unattended`             | Do not enable unattended upgrades               |
| `--reboot`                    | Reboot automatically at the end                 |
| `--yes`                       | Assume “yes” for APT (non‑interactive)          |

---

## Files & configuration touched

* **Backups**: `/root/hardening-backups/<timestamp>/` contains pre‑change copies of files the script modifies.
* **Logs**: `/var/log/ubuntu_harden.log` (script activity), `/var/log/sudo.log` (sudo command log).
* **SSH**: `/etc/ssh/sshd_config.d/50-hardening.conf` (drop‑in), service reload.
* **Firewall**: UFW defaults/policies and allows.
* **Updates**: `/etc/apt/apt.conf.d/20auto-upgrades`, `/etc/apt/apt.conf.d/50unattended-upgrades`.
* **Sysctl**: `/etc/sysctl.d/99-hardening.conf`.
* **Journald**: `/etc/systemd/journald.conf.d/99-persistent.conf`.
* **Limits**: `/etc/security/limits.d/10-hardening.conf`; **umask** via `/etc/profile.d/99-umask-hardening.sh`.
* **fail2ban**: `/etc/fail2ban/jail.local`.
* **auditd**: `/etc/audit/rules.d/50-hardening.rules` (loaded via `augenrules`).
* **AppArmor**: GRUB `apparmor=1 security=apparmor` ensured.
* **Password policy**: `/etc/security/pwquality.conf`, `/etc/login.defs`; PAM changes in `common-auth`/`common-account` to enable `pam_faillock`.
* **AIDE**: `/var/lib/aide/aide.db.gz` initialized if missing.

---

## Compatibility & caveats

* **OpenSSH crypto policy**: Very old OpenSSH servers may not support the pinned KEX/Ciphers/MACs. If `sshd` fails to restart, comment out those three lines in the drop‑in.
* **Service availability**: Don’t forget to explicitly allow any needed service ports with `--allow-port` or `--allow-service`.
* **Reboot recommended**: For kernel parameters and GRUB changes to fully apply.

---

## Uninstall / rollback

* Restore files from `/root/hardening-backups/<timestamp>/` to their original paths and reload/restart relevant services (e.g., `systemctl restart ssh`, `sysctl --system`).
* Revert UFW rules with `ufw reset` (will disable the firewall and clear rules; re‑enable with `ufw enable`).

---

## Security posture & references

* CIS Ubuntu Linux Benchmark (Level 1 server recommendations)
* Canonical **Ubuntu Security Guide (USG)** hardening concepts
* Mozilla OpenSSH security guidelines

This script aims for a strong baseline without breaking common workloads. For strict CIS Level 1/2 parity (e.g., `tmpfs` mount options, additional kernel module blacklists, chrony/ntp opinions), open an issue or PR.

---

## Contributing

Issues and PRs are welcome. Please describe the security rationale, potential impact, and include testing notes (Ubuntu release, cloud/VM/bare‑metal).

---

## License

MIT (recommended for broad reuse). Add a `LICENSE` file with the MIT text if desired.
