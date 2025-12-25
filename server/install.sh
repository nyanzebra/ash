#!/bin/bash
set -euo pipefail

# Setup script for ash daemon

echo "Setting up ash daemon..."

# Create system user and group
if ! id -u ash >/dev/null 2>&1; then
    echo "Creating ash user..."
    useradd --system --no-create-home --shell /usr/sbin/nologin ash
fi

# Add ash user to bpf group (if it exists)
if getent group bpf >/dev/null; then
    usermod -aG bpf ash
else
    echo "Creating bpf group..."
    groupadd bpf
    usermod -aG bpf ash
fi

# Create directories
echo "Creating directories..."
mkdir -p /etc/ash
mkdir -p /var/lib/ash
mkdir -p /var/log/ash
mkdir -p /usr/local/bin

# Set permissions
chown ash:ash /var/lib/ash
chown ash:ash /var/log/ash
chmod 750 /var/lib/ash
chmod 750 /var/log/ash
chmod 755 /etc/ash

# Copy binary (assumes you've built it)
echo "Installing binary..."
if [ -f "./target/release/ashd" ]; then
    cp ./target/release/ashd /usr/local/bin/ash-server
    chmod 755 /usr/local/bin/ash-server
else
    echo "Warning: Binary not found at ./target/release/ashd"
    echo "Build with: cargo build --release -p ashd"
fi

# Install systemd service
echo "Installing systemd service..."
cp ash.service /etc/systemd/system/
chmod 644 /etc/systemd/system/ash.service

# Create default config if it doesn't exist
if [ ! -f /etc/ash/config.toml ]; then
    echo "Creating default config..."
    cat > /etc/ash/config.toml <<'EOF'
# ash Server Configuration

[server]
bind_address = "0.0.0.0"
port = 2222
max_connections = 100

[auth]
authorized_keys_dir = "/etc/ash/authorized_keys"
require_mfa = false

[security]
require_client_cert = true
verify_client_cert = true

[ebpf]
programs_path = "/var/lib/ash/ebpf"
programs = []

[cgroups]
base_path = "/sys/fs/cgroup"
session_prefix = "ash.session"

[logging]
level = "info"
output = "journald"
audit_log = "/var/log/ash/audit.log"
EOF
    chmod 644 /etc/ash/config.toml
fi

# Create example role policy
if [ ! -d /etc/ash/roles ]; then
    mkdir -p /etc/ash/roles
    cat > /etc/ash/roles/developer.toml <<'EOF'
[role]
name = "developer"
description = "Standard developer access"

[resources]
cpu_max = "400000 100000"  # 4 cores
memory_max = "8G"
pids_max = 1000

[filesystem]
read_write = ["/home/developer", "/tmp"]
read_only = ["/opt/code", "/var/log/app"]
deny = ["/etc/shadow", "/root"]

[network]
allow_connect = ["10.0.0.0/8:*", "github.com:443"]
deny_connect = ["*:22"]

[syscalls]
allow = ["open", "read", "write", "stat", "execve", "socket", "fork", "clone"]
deny = ["mount", "umount", "ptrace", "bpf", "reboot"]
EOF
    chmod 644 /etc/ash/roles/developer.toml
fi

# Create authorized_keys directory
mkdir -p /etc/ash/authorized_keys
chmod 755 /etc/ash/authorized_keys

# Enable BPF for unprivileged users (if needed)
if [ -f /proc/sys/kernel/unprivileged_bpf_disabled ]; then
    echo "Checking BPF settings..."
    if [ "$(cat /proc/sys/kernel/unprivileged_bpf_disabled)" = "1" ]; then
        echo "Note: unprivileged BPF is disabled. ash runs as privileged service."
    fi
fi

# Reload systemd
echo "Reloading systemd..."
systemctl daemon-reload

# Enable but don't start yet
echo "Enabling ash service..."
systemctl enable ash.service

echo ""
echo "Setup complete! Next steps:"
echo ""
echo "1. Add user public keys to /etc/ash/authorized_keys/<username>"
echo "2. Review and adjust /etc/ash/config.toml"
echo "3. Create role policies in /etc/ash/roles/"
echo "4. Start the service: sudo systemctl start ash"
echo "5. Check status: sudo systemctl status ash"
echo "6. View logs: sudo journalctl -u ash -f"
echo ""
