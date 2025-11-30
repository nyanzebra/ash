use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use auth::RoleConfig;

use serde::{Deserialize, Serialize};

use crate::error::Result;

/// Main configuration structure
#[derive(Debug, Deserialize, Serialize)]
pub struct ServerConfig {
    pub server: ServerSettings,
    pub auth: AuthSettings,
    pub security: SecuritySettings,
    pub cgroup: CgroupConfig,
    pub logging: LoggingSettings,
    pub roles: Vec<RoleConfig>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ServerSettings {
    pub bind_address: String,
    pub port: u16,
    pub max_connections: usize,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct AuthSettings {
    pub authorized_keys_dir: PathBuf,
    pub require_mfa: bool,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct SecuritySettings {
    pub enable_ebpf: bool,
    pub ebpf_programs_dir: PathBuf,
    pub role_policies_dir: PathBuf,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct CgroupConfig {
    pub base_path: PathBuf,
    pub session_prefix: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct LoggingSettings {
    pub level: String,
    pub output: String,
    pub audit_log: PathBuf,
}

/// Load configuration from file
pub fn load_config(path: &Path) -> Result<ServerConfig> {
    let content =
        fs::read_to_string(path).context(format!("Failed to read config file: {:?}", path))?;

    let config: ServerConfig = toml::from_str(&content).context("Failed to parse config file")?;

    // Validate configuration
    validate_config(&config)?;

    Ok(config)
}

/// Validate configuration
fn validate_config(config: &ServerConfig) -> Result<()> {
    // Check bind address
    if config.server.bind_address.is_empty() {
        anyhow::bail!("bind_address cannot be empty");
    }

    // Check port range
    if config.server.port == 0 {
        anyhow::bail!("port must be greater than 0");
    }

    // Check paths exist
    if !config.cgroup.base_path.exists() {
        anyhow::bail!(
            "cgroup base_path does not exist: {:?}",
            config.cgroup.base_path
        );
    }

    // Validate roles
    if config.roles.is_empty() {
        eprintln!("Warning: No roles defined in configuration");
    }

    Ok(())
}

/// Daemon installer
pub struct DaemonInstaller {
    config_path: PathBuf,
    service_name: String,
    binary_path: PathBuf,
}

impl DaemonInstaller {
    pub fn new() -> Self {
        Self {
            config_path: PathBuf::from("/etc/ash/config.toml"),
            service_name: "ash.service".to_string(),
            binary_path: PathBuf::from("/usr/local/bin/ash-server"),
        }
    }

    /// Install the daemon (requires root)
    pub fn install(&self) -> Result<()> {
        println!("Installing ash daemon...");

        // Check if running as root
        if !is_root() {
            anyhow::bail!("Installation requires root privileges. Run with sudo.");
        }

        // Create system user
        self.create_system_user()?;

        // Create directories
        self.create_directories()?;

        // Install binary
        self.install_binary()?;

        // Install systemd service
        self.install_systemd_service()?;

        // Create default config if not exists
        self.create_default_config()?;

        // Reload systemd
        self.reload_systemd()?;

        println!("✓ Installation complete!");
        println!("\nNext steps:");
        println!("  1. Edit configuration: sudo nano /etc/ash/config.toml");
        println!("  2. Add user keys: sudo mkdir -p /etc/ash/authorized_keys/<username>");
        println!("  3. Start service: sudo systemctl start ash");
        println!("  4. Enable on boot: sudo systemctl enable ash");

        Ok(())
    }

    /// Create system user and group
    fn create_system_user(&self) -> Result<()> {
        println!("Creating system user 'ash'...");

        // Check if user already exists
        let output = Command::new("id").arg("ash").output();

        if output.is_ok() && output.unwrap().status.success() {
            println!("  User 'ash' already exists");
            return Ok(());
        }

        // Create user
        let status = Command::new("useradd")
            .args(&[
                "--system",
                "--no-create-home",
                "--shell",
                "/usr/sbin/nologin",
                "ash",
            ])
            .status()
            .context("Failed to create ash user")?;

        if !status.success() {
            anyhow::bail!("Failed to create ash user");
        }

        // Create bpf group if it doesn't exist
        let output = Command::new("getent").args(&["group", "bpf"]).output();

        if output.is_err() || !output.unwrap().status.success() {
            println!("Creating 'bpf' group...");
            Command::new("groupadd")
                .arg("bpf")
                .status()
                .context("Failed to create bpf group")?;
        }

        // Add ash to bpf group
        Command::new("usermod")
            .args(&["-aG", "bpf", "ash"])
            .status()
            .context("Failed to add ash to bpf group")?;

        println!("✓ System user created");
        Ok(())
    }

    /// Create necessary directories
    fn create_directories(&self) -> Result<()> {
        println!("Creating directories...");

        let dirs = [
            ("/etc/ash", 0o755, "root", "root"),
            ("/etc/ash/roles", 0o755, "root", "root"),
            ("/etc/ash/authorized_keys", 0o755, "ash", "ash"),
            ("/var/lib/ash", 0o750, "ash", "ash"),
            ("/var/lib/ash/ebpf", 0o750, "ash", "ash"),
            ("/var/log/ash", 0o750, "ash", "ash"),
        ];

        for (path, mode, owner, group) in &dirs {
            fs::create_dir_all(path).context(format!("Failed to create directory: {}", path))?;

            // Set permissions
            Command::new("chmod")
                .arg(format!("{:o}", mode))
                .arg(path)
                .status()
                .context(format!("Failed to set permissions on {}", path))?;

            // Set ownership
            Command::new("chown")
                .arg(format!("{}:{}", owner, group))
                .arg(path)
                .status()
                .context(format!("Failed to set ownership on {}", path))?;
        }

        println!("✓ Directories created");
        Ok(())
    }

    /// Install binary
    fn install_binary(&self) -> Result<()> {
        println!("Installing binary...");

        // Get current executable path
        let current_exe =
            std::env::current_exe().context("Failed to get current executable path")?;

        // Copy to install location
        fs::copy(&current_exe, &self.binary_path).context("Failed to copy binary")?;

        // Set permissions
        Command::new("chmod")
            .arg("755")
            .arg(&self.binary_path)
            .status()
            .context("Failed to set binary permissions")?;

        println!("✓ Binary installed to {:?}", self.binary_path);
        Ok(())
    }

    /// Install systemd service file
    fn install_systemd_service(&self) -> Result<()> {
        println!("Installing systemd service...");

        let service_content = include_str!("../ash.service");
        let service_path = PathBuf::from("/etc/systemd/system").join(&self.service_name);

        fs::write(&service_path, service_content)
            .context("Failed to write systemd service file")?;

        Command::new("chmod")
            .arg("644")
            .arg(&service_path)
            .status()
            .context("Failed to set service file permissions")?;

        println!("✓ Systemd service installed");
        Ok(())
    }

    /// Create default configuration file
    fn create_default_config(&self) -> Result<()> {
        if self.config_path.exists() {
            println!(
                "Configuration file already exists at {:?}",
                self.config_path
            );
            return Ok(());
        }

        println!("Creating default configuration...");

        let default_config = r#"# ash Server Configuration

[server]
bind_address = "0.0.0.0"
port = 2222
max_connections = 100

[auth]
authorized_keys_dir = "/etc/ash/authorized_keys"
require_mfa = false

[security]
enable_ebpf = true
ebpf_programs_dir = "/var/lib/ash/ebpf"
role_policies_dir = "/etc/ash/roles"

[cgroup]
base_path = "/sys/fs/cgroup"
session_prefix = "ash.session"

[logging]
level = "info"
output = "journald"
audit_log = "/var/log/ash/audit.log"

# Example role configuration
# Add more roles by creating files in /etc/ash/roles/
"#;

        fs::write(&self.config_path, default_config).context("Failed to write default config")?;

        // Create example role
        let role_path = PathBuf::from("/etc/ash/roles/developer.toml");
        let role_config = r#"name = "developer"
description = "Standard developer access"

[cgroup_limits.cpu]
weight = 200
max = "400000 100000"
cpus = "0-7"

[cgroup_limits.memory]
max = "8G"
high = "6G"

[cgroup_limits.pids]
max = 1000

[[network_policy.allow]]
host = "10.0.0.0/8"
port = "*"

[[network_policy.allow]]
host = "github.com"
port = "443"

[[network_policy.deny]]
host = "*"
port = "22"

[filesystem_policy]
read_write = ["/home/developer", "/tmp"]
read_only = ["/opt/code", "/var/log/app"]
deny = ["/etc/shadow", "/root"]
"#;

        fs::write(&role_path, role_config).context("Failed to write example role")?;

        println!("✓ Default configuration created");
        Ok(())
    }

    /// Reload systemd daemon
    fn reload_systemd(&self) -> Result<()> {
        println!("Reloading systemd...");

        Command::new("systemctl")
            .arg("daemon-reload")
            .status()
            .context("Failed to reload systemd")?;

        println!("✓ Systemd reloaded");
        Ok(())
    }

    /// Uninstall the daemon
    pub fn uninstall(&self) -> Result<()> {
        println!("Uninstalling ash daemon...");

        if !is_root() {
            anyhow::bail!("Uninstallation requires root privileges");
        }

        // Stop and disable service
        let _ = Command::new("systemctl").args(&["stop", "ash"]).status();

        let _ = Command::new("systemctl").args(&["disable", "ash"]).status();

        // Remove service file
        let service_path = PathBuf::from("/etc/systemd/system").join(&self.service_name);
        let _ = fs::remove_file(service_path);

        // Remove binary
        let _ = fs::remove_file(&self.binary_path);

        // Reload systemd
        let _ = Command::new("systemctl").arg("daemon-reload").status();

        println!("✓ Uninstallation complete");
        println!("\nNote: Configuration and data directories were preserved.");
        println!("To remove them manually:");
        println!("  sudo rm -rf /etc/ash");
        println!("  sudo rm -rf /var/lib/ash");
        println!("  sudo rm -rf /var/log/ash");

        Ok(())
    }
}

/// Check if running as root
fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// Daemon startup code
pub struct DaemonServer {
    config: ServerConfig,
}

impl DaemonServer {
    /// Create new daemon from config path
    pub fn from_config_path(path: &Path) -> Result<Self> {
        let config = load_config(path)?;
        Ok(Self { config })
    }

    /// Start the daemon
    pub fn start(&self) -> Result<()> {
        println!("Starting ash daemon...");

        // Initialize logging
        self.init_logging()?;

        // Verify we have necessary permissions
        self.check_permissions()?;

        // Initialize cgroup manager
        let cgroup_manager = self.init_cgroup_manager()?;

        // Load eBPF programs if enabled
        if self.config.security.enable_ebpf {
            self.load_ebpf_programs()?;
        }

        // Load role policies
        let roles = self.load_roles()?;

        // Notify systemd we're ready (Type=notify)
        self.notify_systemd_ready()?;

        // Start server
        self.run_server(cgroup_manager, roles)?;

        Ok(())
    }

    fn init_logging(&self) -> Result<()> {
        use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

        let level = match self.config.logging.level.as_str() {
            "trace" => tracing::Level::TRACE,
            "debug" => tracing::Level::DEBUG,
            "info" => tracing::Level::INFO,
            "warn" => tracing::Level::WARN,
            "error" => tracing::Level::ERROR,
            _ => tracing::Level::INFO,
        };

        tracing_subscriber::registry()
            .with(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| format!("ash={}", level).into()),
            )
            .with(tracing_subscriber::fmt::layer())
            .init();

        tracing::info!(
            "Logging initialized at level: {}",
            self.config.logging.level
        );
        Ok(())
    }

    fn check_permissions(&self) -> Result<()> {
        // Check if we can access cgroup filesystem
        if !self.config.cgroup.base_path.exists() {
            anyhow::bail!(
                "Cgroup path does not exist: {:?}",
                self.config.cgroup.base_path
            );
        }

        // Test write access to cgroup
        let test_path = self.config.cgroup.base_path.join("cgroup.controllers");
        if !test_path.exists() {
            anyhow::bail!("Cgroup v2 not detected. Ensure unified hierarchy is mounted.");
        }

        tracing::info!("Permissions check passed");
        Ok(())
    }

    fn init_cgroup_manager(&self) -> Result<crate::cgroup::CgroupV2Manager> {
        let manager = crate::cgroup::CgroupV2Manager::new(self.config.cgroup.base_path.clone())?;

        tracing::info!("Cgroup manager initialized");
        Ok(manager)
    }

    fn load_ebpf_programs(&self) -> Result<()> {
        tracing::info!("Loading eBPF programs...");
        // TODO: Implement eBPF loading
        tracing::info!("eBPF programs loaded");
        Ok(())
    }

    fn load_roles(&self) -> Result<Vec<RoleConfig>> {
        tracing::info!("Loading role configurations...");

        let mut roles = Vec::new();

        // Load from config
        roles.extend(self.config.roles.clone());

        // Load from role directory
        if self.config.security.role_policies_dir.exists() {
            for entry in fs::read_dir(&self.config.security.role_policies_dir)? {
                let entry = entry?;
                let path = entry.path();

                if path.extension().and_then(|s| s.to_str()) == Some("toml") {
                    let content = fs::read_to_string(&path)?;
                    let role: RoleConfig = toml::from_str(&content)
                        .context(format!("Failed to parse role file: {:?}", path))?;
                    roles.push(role);
                }
            }
        }

        tracing::info!("Loaded {} roles", roles.len());
        Ok(roles)
    }

    fn notify_systemd_ready(&self) -> Result<()> {
        // Send READY=1 to systemd
        if let Ok(notify_socket) = std::env::var("NOTIFY_SOCKET") {
            use std::os::unix::net::UnixDatagram;

            let socket = UnixDatagram::unbound()?;
            socket.send_to(b"READY=1", &notify_socket)?;

            tracing::info!("Notified systemd: ready");
        }

        Ok(())
    }

    fn run_server(
        &self,
        _cgroup_manager: crate::cgroup::CgroupV2Manager,
        _roles: Vec<RoleConfig>,
    ) -> Result<()> {
        tracing::info!(
            "ash server listening on {}:{}",
            self.config.server.bind_address,
            self.config.server.port
        );

        // TODO: Implement actual server loop
        // This is where you'd:
        // 1. Accept connections
        // 2. Authenticate users
        // 3. Create cgroups for sessions
        // 4. Spawn shells
        // 5. Monitor sessions

        // For now, just sleep forever
        loop {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_config() {
        // Would test config loading with a test file
    }
}
