#!/usr/bin/env bash
# ubuntu-harden.sh — Automated setup & system hardening for Ubuntu Server/Desktop
# Tested on Ubuntu 20.04/22.04/24.04. Run as root.
#
# Usage examples:
#   sudo bash ubuntu-harden.sh --ssh-port 22 --create-admin alice --admin-pubkey /home/alice/.ssh/id_rsa.pub \
#     --allow-port 80 --allow-port 443 --remove-legacy
#
# Flags (all optional):
#   --ssh-port <port>         : SSH port to allow/configure (default: 22)
#   --create-admin <user>     : Create a new sudo-capable admin user (no spaces)
#   --admin-pubkey <path>     : Path to a public key file for that user (authorized_keys)
#   --allow-port <port[/proto]> : Additional firewall port(s) to allow, can repeat (e.g., 80, 443/tcp)
#   --allow-service <name>    : UFW application profile to allow (e.g., OpenSSH, Nginx Full)
#   --skip-upgrade            : Skip apt upgrade/dist-upgrade (not recommended)
#   --remove-legacy           : Purge legacy/insecure network utilities (telnet, rsh, etc.)
#   --no-ufw                  : Do not configure UFW (firewall)
#   --no-fail2ban             : Do not install/configure fail2ban
#   --no-unattended           : Do not enable unattended upgrades
#   --harden-ssh-passwords    : Keep SSH password auth *disabled by default*; this flag has no effect (kept for clarity)
#   --reboot                  : Reboot automatically at the end if required
#   --yes                     : Assume 'yes' for apt (non-interactive)
#   --help                    : Show help
#
# What this script does (idempotent where practical):
#   • Updates packages and installs: ufw, fail2ban, unattended-upgrades, auditd, aide, apparmor utils, etc.
#   • Configures UFW: default deny inbound/allow outbound, allows SSH port, optional extra ports & services, rate-limits SSH.
#   • Hardens SSH via /etc/ssh/sshd_config.d/50-hardening.conf (no root login, no password auth by default, etc.).
#   • Enables unattended security updates.
#   • Applies kernel/network sysctl hardening via /etc/sysctl.d/99-hardening.conf.
#   • Makes systemd-journal persistent with sane limits.
#   • Enforces safer limits (no core dumps), sets conservative system umask.
#   • Installs & configures fail2ban for SSH (if enabled).
#   • Installs & configures auditd with essential rules, enables on boot.
#   • Ensures AppArmor is enabled and profiles enforced.
#   • (Optional) Creates an admin user with provided SSH public key.
#   • (Optional) Removes outdated/legacy network tools.
#
# **IMPORTANT**: This script backs up any file it changes into /root/hardening-backups/<timestamp>/
# Review changes before rebooting, especially on remote hosts.

set -euo pipefail
IFS=$'\n\t'

# ----------------------------- Globals & Defaults -----------------------------
LOG_FILE=/var/log/ubuntu_harden.log
BACKUP_ROOT=/root/hardening-backups
TIMESTAMP=$(date +%Y%m%d-%H%M%S)
BACKUP_DIR="$BACKUP_ROOT/$TIMESTAMP"
mkdir -p "$BACKUP_DIR"

SSH_PORT=22
ADMIN_USER=""
ADMIN_PUBKEY=""
ALLOW_PORTS=()
ALLOW_SERVICES=()
SKIP_UPGRADE=0
ENABLE_UFW=1
ENABLE_FAIL2BAN=1
ENABLE_UNATTENDED=1
AUTO_REBOOT=0
ASSUME_YES=0

# Detect WSL (skip certain systemd actions)
IS_WSL=0
if grep -qiE "microsoft|wsl" /proc/version 2>/dev/null; then
  IS_WSL=1
fi

# ----------------------------- Helper Functions ------------------------------
log() {
  echo -e "[+] $*" | tee -a "$LOG_FILE"
}

warn() {
  echo -e "[!] $*" | tee -a "$LOG_FILE" >&2
}

err() {
  echo -e "[x] $*" | tee -a "$LOG_FILE" >&2
}

backup_file() {
  local f="$1"
  if [[ -f "$f" || -d "$f" ]]; then
    local dest="$BACKUP_DIR$(echo "$f" | sed 's#/#_#g')"
    cp -a "$f" "$dest"
    log "Backed up $f -> $dest"
  fi
}

require_root() {
  if [[ $EUID -ne 0 ]]; then
    err "This script must be run as root (e.g., sudo bash $0)."
    exit 1
  fi
}

ubuntu_version() {
  if command -v lsb_release >/dev/null 2>&1; then
    lsb_release -rs
  elif [[ -f /etc/os-release ]]; then
    . /etc/os-release; echo "$VERSION_ID"
  else
    echo "unknown"
  fi
}

svc_enable() {
  local unit="$1"
  if [[ $IS_WSL -eq 1 ]]; then
    warn "WSL detected; skipping systemctl enable for $unit"
    return 0
  fi
  systemctl enable "$unit" >/dev/null 2>&1 || true
}

svc_restart() {
  local unit="$1"
  if [[ $IS_WSL -eq 1 ]]; then
    warn "WSL detected; skipping systemctl restart for $unit"
    return 0
  fi
  systemctl restart "$unit" >/dev/null 2>&1 || true
}

# ----------------------------- Argument Parsing ------------------------------
show_help() {
  grep -E "^#( |$)" "$0" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --ssh-port) SSH_PORT="${2:-}"; shift 2;;
    --create-admin) ADMIN_USER="${2:-}"; shift 2;;
    --admin-pubkey) ADMIN_PUBKEY="${2:-}"; shift 2;;
    --allow-port) ALLOW_PORTS+=("${2:-}"); shift 2;;
    --allow-service) ALLOW_SERVICES+=("${2:-}"); shift 2;;
    --skip-upgrade) SKIP_UPGRADE=1; shift;;
    --remove-legacy) REMOVE_LEGACY=1; shift;;
    --no-ufw) ENABLE_UFW=0; shift;;
    --no-fail2ban) ENABLE_FAIL2BAN=0; shift;;
    --no-unattended) ENABLE_UNATTENDED=0; shift;;
    --reboot) AUTO_REBOOT=1; shift;;
    --yes|-y) ASSUME_YES=1; shift;;
    --help|-h) show_help; exit 0;;
    *) err "Unknown option: $1"; show_help; exit 1;;
  esac
done

# ----------------------------- Core Tasks ------------------------------------
update_and_install() {
  log "Updating APT package lists..."
  export DEBIAN_FRONTEND=noninteractive
  if [[ $ASSUME_YES -eq 1 ]]; then
    apt-get update -y | tee -a "$LOG_FILE"
  else
    apt-get update | tee -a "$LOG_FILE"
  fi

  if [[ $SKIP_UPGRADE -eq 0 ]]; then
    log "Upgrading packages..."
    if [[ $ASSUME_YES -eq 1 ]]; then
      apt-get -y dist-upgrade | tee -a "$LOG_FILE"
    else
      apt-get dist-upgrade | tee -a "$LOG_FILE"
    fi
  else
    warn "Skipping package upgrade as requested."
  fi

  local pkgs=(ufw fail2ban unattended-upgrades apparmor apparmor-utils auditd audispd-plugins aide aide-common needrestart vim curl software-properties-common rsyslog libpam-pwquality)

  # Filter packages based on flags / environment
  if [[ $ENABLE_UFW -eq 0 ]]; then
    pkgs=(${pkgs[@]//ufw/})
  fi
  if [[ $ENABLE_FAIL2BAN -eq 0 ]]; then
    pkgs=(${pkgs[@]//fail2ban/})
  fi
  if [[ $ENABLE_UNATTENDED -eq 0 ]]; then
    pkgs=(${pkgs[@]//unattended-upgrades/})
  fi

  log "Installing baseline packages: ${pkgs[*]}"
  if [[ $ASSUME_YES -eq 1 ]]; then
    apt-get install -y "${pkgs[@]}" | tee -a "$LOG_FILE"
  else
    apt-get install "${pkgs[@]}" | tee -a "$LOG_FILE"
  fi
}

configure_ufw() {
  [[ $ENABLE_UFW -eq 1 ]] || { warn "UFW disabled by flag --no-ufw"; return; }

  log "Configuring UFW (firewall)..."
  ufw --force disable || true
  ufw default deny incoming
  ufw default allow outgoing
  ufw default deny routed || true

  ufw allow "${SSH_PORT}/tcp"
  ufw limit "${SSH_PORT}/tcp" || true

  for p in "${ALLOW_PORTS[@]:-}"; do
    [[ -n "$p" ]] && ufw allow "$p"
  done
  for s in "${ALLOW_SERVICES[@]:-}"; do
    [[ -n "$s" ]] && ufw allow "$s" || true
  done

  ufw logging medium || true
  echo "y" | ufw enable
  ufw status verbose | tee -a "$LOG_FILE"
}

configure_ssh() {
  log "Hardening SSH..."
  local dropin_dir=/etc/ssh/sshd_config.d
  local harden_file="$dropin_dir/50-hardening.conf"
  mkdir -p "$dropin_dir"

  backup_file "$harden_file"

  cat > "$harden_file" <<EOF
# Managed by ubuntu-harden.sh — hardening profile
Port ${SSH_PORT}
Protocol 2
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
PubkeyAuthentication yes
PermitEmptyPasswords no
UsePAM yes
X11Forwarding no
AllowTcpForwarding no
ClientAliveInterval 300
ClientAliveCountMax 2
LoginGraceTime 20
MaxAuthTries 3
MaxSessions 2
Compression no
DebianBanner no
PrintMotd no
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
EOF

  # Ensure correct permissions
  chmod 0644 "$harden_file"

  # Make sure SSH directory permissions for root are sane (in case of keys)
  chmod 700 /root/.ssh 2>/dev/null || true
  chmod 600 /root/.ssh/authorized_keys 2>/dev/null || true

  # Reload/restart SSH safely
  if command -v sshd >/dev/null 2>&1 || systemctl list-unit-files | grep -q '^ssh\.service'; then
    log "Reloading SSH daemon..."
    if [[ $IS_WSL -eq 1 ]]; then
      warn "WSL detected; skipping ssh service reload"
    else
      systemctl reload ssh || systemctl restart ssh || true
    fi
  else
    warn "SSH service not found; skipping restart"
  fi
}

maybe_create_admin() {
  [[ -n "$ADMIN_USER" ]] || return 0
  log "Ensuring admin user '$ADMIN_USER' exists..."

  if id "$ADMIN_USER" >/dev/null 2>&1; then
    log "User '$ADMIN_USER' already exists. Ensuring sudo + SSH key setup."
  else
    adduser --disabled-password --gecos "" "$ADMIN_USER"
  fi

  usermod -aG sudo "$ADMIN_USER"

  if [[ -n "$ADMIN_PUBKEY" ]]; then
    local su_home
    su_home=$(eval echo ~"$ADMIN_USER")
    mkdir -p "$su_home/.ssh"
    chmod 700 "$su_home/.ssh"
    backup_file "$su_home/.ssh/authorized_keys"
    cat "$ADMIN_PUBKEY" | sort -u >> "$su_home/.ssh/authorized_keys"
    chmod 600 "$su_home/.ssh/authorized_keys"
    chown -R "$ADMIN_USER:$ADMIN_USER" "$su_home/.ssh"
    log "Installed SSH public key for $ADMIN_USER"
  else
    warn "No --admin-pubkey provided; you will not be able to SSH as '$ADMIN_USER' unless you add a key later."
  fi
}

configure_unattended() {
  [[ $ENABLE_UNATTENDED -eq 1 ]] || { warn "Unattended upgrades disabled by flag --no-unattended"; return; }
  log "Configuring unattended-upgrades..."

  backup_file /etc/apt/apt.conf.d/20auto-upgrades
  cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
EOF

  backup_file /etc/apt/apt.conf.d/50unattended-upgrades
  sed -i 's#^//\s*\"origin=Ubuntu,\ label=Ubuntu,\ suite=${distro_codename}-security\";#\"origin=Ubuntu, label=Ubuntu, suite=${distro_codename}-security\";#' \
      /etc/apt/apt.conf.d/50unattended-upgrades || true
  # Enable automatic removal of unused deps and auto-reboot if needed at 03:30
  sed -i 's#^//Unattended-Upgrade::Remove-Unused-Dependencies\s\+\"false\";#Unattended-Upgrade::Remove-Unused-Dependencies \"true\";#' \
      /etc/apt/apt.conf.d/50unattended-upgrades || true
  sed -i 's#^//Unattended-Upgrade::Automatic-Reboot\s\+\"false\";#Unattended-Upgrade::Automatic-Reboot \"true\";#' \
      /etc/apt/apt.conf.d/50unattended-upgrades || true
  sed -i 's#^//Unattended-Upgrade::Automatic-Reboot-Time\s\+\"02:00\";#Unattended-Upgrade::Automatic-Reboot-Time \"03:30\";#' \
      /etc/apt/apt.conf.d/50unattended-upgrades || true

  svc_enable unattended-upgrades.service
  svc_enable apt-daily.timer
  svc_enable apt-daily-upgrade.timer
}

configure_sysctl() {
  log "Applying kernel & network sysctl hardening..."
  local f=/etc/sysctl.d/99-hardening.conf
  backup_file "$f"
  cat > "$f" <<'EOF'
# Managed by ubuntu-harden.sh — kernel/network hardening
# General protections
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
kernel.unprivileged_bpf_disabled = 1
kernel.kexec_load_disabled = 1
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.suid_dumpable = 0

# Networking — IPv4
net.ipv4.ip_forward = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_rfc1337 = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1

# Networking — IPv6
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0

# TCP hardening
net.core.somaxconn = 1024
net.ipv4.tcp_max_syn_backlog = 20480
EOF

  sysctl --system | tee -a "$LOG_FILE"
}

configure_journald() {
  log "Configuring persistent systemd-journald with sane limits..."
  mkdir -p /etc/systemd/journald.conf.d
  local f=/etc/systemd/journald.conf.d/99-persistent.conf
  backup_file "$f"
  cat > "$f" <<'EOF'
[Journal]
# Keep logs across reboots; cap disk use
Storage=persistent
SystemMaxUse=250M
RuntimeMaxUse=200M
Compress=yes
Seal=yes
EOF
  svc_restart systemd-journald.service
}

configure_limits_umask() {
  log "Setting safer defaults (limits & umask)..."
  local lf=/etc/security/limits.d/10-hardening.conf
  backup_file "$lf"
  cat > "$lf" <<'EOF'
# Managed by ubuntu-harden.sh — disable core dumps
* hard core 0
EOF

  local pf=/etc/profile.d/99-umask-hardening.sh
  backup_file "$pf"
  echo "umask 027" > "$pf"
  chmod 0644 "$pf"
}

configure_auth_policy() {
  log "Configuring password policy (pwquality) & account lockout (pam_faillock)..."
  backup_file /etc/security/pwquality.conf
  cat > /etc/security/pwquality.conf <<'EOF'
minlen = 14
minclass = 4
dcredit = -1
ucredit = -1
lcredit = -1
ocredit = -1
maxrepeat = 3
retry = 3
dictcheck = 1
EOF
  backup_file /etc/login.defs
  sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   365/' /etc/login.defs
  sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS   7/' /etc/login.defs
  sed -i 's/^PASS_WARN_AGE.*/PASS_WARN_AGE   14/' /etc/login.defs
  for f in /etc/pam.d/common-auth /etc/pam.d/common-account; do
    backup_file "$f"
  done
  if ! grep -q '^auth.*pam_faillock.so' /etc/pam.d/common-auth; then
    sed -i '1 i auth required pam_faillock.so preauth silent deny=5 unlock_time=900 fail_interval=600' /etc/pam.d/common-auth
    echo 'auth [default=die] pam_faillock.so authfail deny=5 unlock_time=900 fail_interval=600' >> /etc/pam.d/common-auth
    echo 'account required pam_faillock.so' >> /etc/pam.d/common-account
  fi
}

configure_fail2ban() {
  [[ $ENABLE_FAIL2BAN -eq 1 ]] || { warn "fail2ban disabled by flag --no-fail2ban"; return; }
  log "Configuring fail2ban..."
  local jf=/etc/fail2ban/jail.local
  backup_file "$jf"
  cat > "$jf" <<EOF
[DEFAULT]
bantime = 1h
findtime = 10m
maxretry = 5
backend = systemd
banaction = ufw

[sshd]
enabled = true
port = ${SSH_PORT}
logpath = %(sshd_log)s
maxretry = 5
EOF
  svc_enable fail2ban
  svc_restart fail2ban
}

configure_auditd() {
  log "Configuring auditd..."
  local rf=/etc/audit/rules.d/50-hardening.rules
  backup_file "$rf"
  cat > "$rf" <<'EOF'
-D
-b 8192
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time-change
-w /etc/localtime -p wa -k time-change
-w /etc/group -p wa -k identity
-w /etc/passwd -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/security/opasswd -p wa -k identity
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d/ -p wa -k scope
-w /var/log/sudo.log -p wa -k sudo_log
-w /etc/hosts -p wa -k network-mods
-w /etc/network/ -p wa -k network-mods
-w /sbin/insmod -p x -k modules
-w /sbin/rmmod -p x -k modules
-w /sbin/modprobe -p x -k modules
-a always,exit -F arch=b64 -S init_module,delete_module -k modules
-w /var/log/faillog -p wa -k logins
-w /var/log/lastlog -p wa -k logins
-w /var/lib/aide/ -p wa -k aide
-e 2
EOF
  if command -v augenrules >/dev/null 2>&1; then
    augenrules --load || true
  fi
  svc_enable auditd
  svc_restart auditd
}

configure_sudo_logging() {
  log "Enabling sudo command logging..."
  backup_file /etc/sudoers
  echo "Defaults logfile=/var/log/sudo.log" > /etc/sudoers.d/10-sudolog || true
  chmod 0440 /etc/sudoers.d/10-sudolog
  touch /var/log/sudo.log
  chmod 0600 /var/log/sudo.log
  chown root:root /var/log/sudo.log
  svc_enable rsyslog.service
  svc_restart rsyslog.service
}

configure_apparmor() {
  log "Ensuring AppArmor is enabled and profiles enforced..."
  if command -v aa-status >/dev/null 2>&1; then
    # Attempt to enforce all loaded profiles
    aa-status || true
    if compgen -G "/etc/apparmor.d/*" > /dev/null; then
      aa-enforce /etc/apparmor.d/* >/dev/null 2>&1 || true
    fi
  fi
  # Ensure kernel param (for next boot). Ubuntu defaults to AppArmor; just ensure GRUB has it.
  if [[ -f /etc/default/grub ]]; then
    backup_file /etc/default/grub
    if ! grep -q "apparmor=1 security=apparmor" /etc/default/grub; then
      sed -i 's/^GRUB_CMDLINE_LINUX="\(.*\)"/GRUB_CMDLINE_LINUX="\1 apparmor=1 security=apparmor"/' /etc/default/grub || true
      update-grub || true
    fi
  fi
}

configure_aide() {
  log "Initializing AIDE (file integrity)... this can take a while on large systems."
  if ! command -v aide >/dev/null 2>&1; then
    warn "AIDE is not installed; skipping."
    return
  fi
  backup_file /etc/aide/aide.conf
  # Use default config; initialize database if not present
  if [[ ! -f /var/lib/aide/aide.db.gz ]]; then
    aideinit || aide --init || true
    if [[ -f /var/lib/aide/aide.db.new.gz ]]; then
      mv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz
      log "AIDE database initialized."
    fi
  else
    log "AIDE database already exists; skipping init."
  fi
}

remove_legacy() {
  [[ ${REMOVE_LEGACY:-0} -eq 1 ]] || return 0
  log "Removing legacy/insecure network utilities..."
  local bad=(telnet telnetd rsh-client rsh-redone-client rsh-server talk talkd tftp tftpd-hpa xinetd avahi-daemon)
  apt-get purge -y "${bad[@]}" 2>/dev/null || true
  apt-get autoremove -y || true
}

# ----------------------------- Main ------------------------------------------
main() {
  require_root
  log "ubuntu-harden.sh starting at $TIMESTAMP on Ubuntu $(ubuntu_version)"

  update_and_install
  maybe_create_admin
  configure_ssh
  configure_ufw
  configure_unattended
  configure_sysctl
  configure_journald
  configure_limits_umask
  configure_fail2ban
  configure_auditd
  configure_sudo_logging
  configure_apparmor
  configure_aide
  configure_auth_policy
  remove_legacy

  log "Hardening complete. Review logs at $LOG_FILE and backups at $BACKUP_DIR"
  if [[ $AUTO_REBOOT -eq 1 ]]; then
    log "Rebooting now as requested..."
    reboot
  else
    warn "A reboot is recommended to apply all changes (especially kernel params)."
  fi
}

main "$@"
