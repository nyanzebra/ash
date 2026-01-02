use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use config::{CgroupConfig as ConfigCgroupConfig, CgroupDefaultConfig, RoleConfig};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig as RustlsServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer},
    },
};
use tracing::info;

use crate::{
    cgroup::Cgroups,
    config as daemon_config,
    ebpf::Ebpfs,
    error::{Error, Result},
    server,
};

/// Load configuration from file
pub(crate) fn load_config(path: &Path) -> Result<daemon_config::ServerConfig> {
    let content = fs::read_to_string(path)
        .map_err(|e| Error::Config(format!("Failed to read config file {:?}: {}", path, e)))?;
    let config: daemon_config::ServerConfig = toml::from_str(&content)
        .map_err(|e| Error::Config(format!("Failed to parse config file: {}", e)))?;

    // Validate configuration
    validate_config(&config)?;

    Ok(config)
}

/// Validate configuration
fn validate_config(config: &daemon_config::ServerConfig) -> Result<()> {
    // Check bind address
    if config.server.bind_address.is_empty() {
        return Err(Error::Config("bind_address cannot be empty".to_string()));
    }

    // Check port range
    if config.server.port == 0 {
        return Err(Error::Config("port must be greater than 0".to_string()));
    }

    // Check max connections
    if config.server.max_connections == 0 {
        return Err(Error::Config(
            "max_connections must be greater than 0".to_string(),
        ));
    }

    // Check paths exist
    if !config.cgroup.base_path.exists() {
        return Err(Error::Config(format!(
            "cgroup base_path does not exist: {:?}",
            config.cgroup.base_path
        )));
    }

    // Validate roles
    if config.roles.is_empty() {
        eprintln!("Warning: No roles defined in configuration");
    }

    Ok(())
}

/// Daemon installer
pub(crate) struct DaemonInstaller {
    config_path: PathBuf,
    service_name: String,
    binary_path: PathBuf,
}

impl Default for DaemonInstaller {
    fn default() -> Self {
        Self::new()
    }
}

impl DaemonInstaller {
    pub(crate) fn new() -> Self {
        Self {
            config_path: PathBuf::from("/etc/ash/config.toml"),
            service_name: "ash.service".to_string(),
            binary_path: PathBuf::from("/usr/local/bin/ash-server"),
        }
    }

    /// Install the daemon (requires root)
    pub(crate) fn install(&self) -> Result<()> {
        info!("Installing ash daemon...");

        // Check if running as root
        if !is_root() {
            return Err(Error::Daemon(
                "Installation requires root privileges. Run with sudo.".to_string(),
            ));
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
        info!("Creating system user 'ash'...");

        // Check if user already exists
        let output = Command::new("id").arg("ash").output();

        if output.is_ok() && output.unwrap().status.success() {
            info!("  User 'ash' already exists");
            return Ok(());
        }

        // Create user
        let status = Command::new("useradd")
            .args([
                "--system",
                "--no-create-home",
                "--shell",
                "/usr/sbin/nologin",
                "ash",
            ])
            .status()
            .map_err(|e| Error::Daemon(format!("Failed to execute useradd: {}", e)))?;

        if !status.success() {
            return Err(Error::Daemon("Failed to create ash user".to_string()));
        }

        // Create bpf group if it doesn't exist
        let output = Command::new("getent").args(["group", "bpf"]).output();

        if output.is_err() || !output.unwrap().status.success() {
            info!("Creating 'bpf' group...");
            let status = Command::new("groupadd")
                .arg("bpf")
                .status()
                .map_err(|e| Error::Daemon(format!("Failed to execute groupadd: {}", e)))?;

            if !status.success() {
                return Err(Error::Daemon("Failed to create bpf group".to_string()));
            }
        }

        // Add ash to bpf group
        let status = Command::new("usermod")
            .args(["-aG", "bpf", "ash"])
            .status()
            .map_err(|e| Error::Daemon(format!("Failed to execute usermod: {}", e)))?;

        if !status.success() {
            return Err(Error::Daemon("Failed to add ash to bpf group".to_string()));
        }

        info!("✓ System user created");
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
            fs::create_dir_all(path).map_err(|e| {
                Error::Daemon(format!("Failed to create directory {}: {}", path, e))
            })?;

            // Set permissions
            let status = Command::new("chmod")
                .arg(format!("{:o}", mode))
                .arg(path)
                .status()
                .map_err(|e| {
                    Error::Daemon(format!("Failed to execute chmod on {}: {}", path, e))
                })?;

            if !status.success() {
                return Err(Error::Daemon(format!(
                    "Failed to set permissions on {}",
                    path
                )));
            }

            // Set ownership
            let status = Command::new("chown")
                .arg(format!("{}:{}", owner, group))
                .arg(path)
                .status()
                .map_err(|e| {
                    Error::Daemon(format!("Failed to execute chown on {}: {}", path, e))
                })?;

            if !status.success() {
                return Err(Error::Daemon(format!(
                    "Failed to set ownership on {}",
                    path
                )));
            }
        }

        println!("✓ Directories created");
        Ok(())
    }

    /// Install binary
    fn install_binary(&self) -> Result<()> {
        info!("Installing binary...");

        // Get current executable path
        let current_exe = std::env::current_exe()
            .map_err(|e| Error::Daemon(format!("Failed to get current executable path: {}", e)))?;

        // Copy to install location
        fs::copy(&current_exe, &self.binary_path)
            .map_err(|e| Error::Daemon(format!("Failed to copy binary: {}", e)))?;

        // Set permissions
        let status = Command::new("chmod")
            .arg("755")
            .arg(&self.binary_path)
            .status()
            .map_err(|e| Error::Daemon(format!("Failed to execute chmod: {}", e)))?;

        if !status.success() {
            return Err(Error::Daemon(
                "Failed to set binary permissions".to_string(),
            ));
        }

        println!("✓ Binary installed to {:?}", self.binary_path);
        Ok(())
    }

    /// Install systemd service file
    fn install_systemd_service(&self) -> Result<()> {
        info!("Installing systemd service...");

        let service_content = include_str!("../ashd.service");
        let service_path = PathBuf::from("/etc/systemd/system").join(&self.service_name);

        fs::write(&service_path, service_content)
            .map_err(|e| Error::Daemon(format!("Failed to write systemd service file: {}", e)))?;

        let status = Command::new("chmod")
            .arg("644")
            .arg(&service_path)
            .status()
            .map_err(|e| Error::Daemon(format!("Failed to execute chmod: {}", e)))?;

        if !status.success() {
            return Err(Error::Daemon(
                "Failed to set service file permissions".to_string(),
            ));
        }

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
require_client_cert = true
verify_client_cert = true

[ebpf]
programs_path = "/var/lib/ash/ebpf"
programs = []

[cgroup]
base_path = "/sys/fs/cgroup"
session_prefix = "ash.session"

[logging]
level = "info"
output = "journald"
audit_log = "/var/log/ash/audit.log"

# Example roles configuration with certificate paths
[[roles]]
role = "developer"
cert_path = "/etc/ash/certs/developer.crt"

[roles.cgroup]
enabled = true

[roles.cgroup.limits.cpu]
weight = 200

[roles.file_system]
enabled = false

[roles.network]
# Deny all network access by default - explicitly allow what's needed
allow_all = false

[roles.syscalls]
# Deny all syscalls by default - explicitly allow what's needed
allow_all = false
allowed = ["read", "write", "open", "close", "stat", "exit", "brk", "mmap"]
denied = []

[[roles]]
role = "admin" 
cert_path = "/etc/ash/certs/admin.crt"

[roles.cgroup]
enabled = true

[roles.cgroup.limits.cpu]
weight = 1000

[roles.file_system]
enabled = false

[roles.network]
# Admin can access internal networks but not all
[[roles.network.allow]]
host = "10.0.0.0/8"
port = "*"
[[roles.network.allow]]
host = "192.168.0.0/16"
port = "*"

[roles.syscalls]
# Admin gets broader syscall access but not unrestricted
allow_all = false
allowed = ["*"]
denied = ["ptrace", "kexec_load", "delete_module"]
"#;

        fs::write(&self.config_path, default_config)
            .map_err(|e| Error::Daemon(format!("Failed to write default config: {}", e)))?;

        println!("✓ Default configuration created");
        Ok(())
    }

    /// Reload systemd daemon
    fn reload_systemd(&self) -> Result<()> {
        info!("Reloading systemd...");

        let status = Command::new("systemctl")
            .arg("daemon-reload")
            .status()
            .map_err(|e| Error::Daemon(format!("Failed to execute systemctl: {}", e)))?;

        if !status.success() {
            return Err(Error::Daemon("Failed to reload systemd".to_string()));
        }

        info!("✓ Systemd reloaded");
        Ok(())
    }

    /// Uninstall the daemon
    pub(crate) fn uninstall(&self) -> Result<()> {
        info!("Uninstalling ash daemon...");

        if !is_root() {
            return Err(Error::Daemon(
                "Uninstallation requires root privileges".to_string(),
            ));
        }

        // Stop and disable service
        let _ = Command::new("systemctl").args(["stop", "ash"]).status();

        let _ = Command::new("systemctl").args(["disable", "ash"]).status();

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

#[cfg(test)]
mod tests {
    use crate::config::{
        AuthSettings, DaemonCgroupConfig as CgroupConfig, LoggingSettings, SecuritySettings,
        ServerConfig, ServerSettings,
    };

    use super::*;
    use std::path::PathBuf;
    use tempfile::tempdir;

    fn create_test_config() -> ServerConfig {
        ServerConfig {
            server: ServerSettings {
                bind_address: "127.0.0.1".to_string(),
                port: 8080,
                max_connections: 100,
                tls_cert_path: PathBuf::from("/tmp/certs/server.crt"),
                tls_key_path: PathBuf::from("/tmp/certs/server.key"),
                ca_cert_path: PathBuf::from("/tmp/certs/ca.crt"),
            },
            auth: AuthSettings {
                authorized_keys_dir: PathBuf::from("/tmp/keys"),
                require_mfa: false,
            },
            security: SecuritySettings {
                require_client_cert: true,
                verify_client_cert: true,
            },
            cgroup: CgroupConfig {
                base_path: PathBuf::from("/sys/fs/cgroup"),
                session_prefix: "ash".to_string(),
            },
            logging: LoggingSettings {
                level: "info".to_string(),
                output: "stdout".to_string(),
                audit_log: PathBuf::from("/var/log/ash/audit.log"),
            },
            roles: vec![],
            ebpf: None,
        }
    }

    #[test]
    fn test_daemon_installer_creation() {
        let installer = DaemonInstaller::new();
        assert_eq!(installer.service_name, "ash.service");
        assert_eq!(installer.config_path, PathBuf::from("/etc/ash/config.toml"));
        assert_eq!(
            installer.binary_path,
            PathBuf::from("/usr/local/bin/ash-server")
        );
    }

    #[test]
    fn test_config_validation() {
        let config = create_test_config();

        // Valid config should pass
        assert!(validate_config(&config).is_ok());

        // Test invalid port
        let mut invalid_config = config.clone();
        invalid_config.server.port = 0;
        assert!(validate_config(&invalid_config).is_err());

        // Test invalid max_connections
        let mut invalid_config = config.clone();
        invalid_config.server.max_connections = 0;
        assert!(validate_config(&invalid_config).is_err());
    }

    #[test]
    fn test_daemon_server_creation() {
        let temp_dir = tempdir().unwrap();
        let config_path = temp_dir.path().join("config.toml");

        let config = create_test_config();
        let toml_content = toml::to_string(&config).unwrap();
        std::fs::write(&config_path, toml_content).unwrap();

        let result = DaemonServer::from_config_path(&config_path);
        assert!(result.is_ok());

        let daemon = result.unwrap();
        assert_eq!(daemon.config.server.port, 8080);
    }

    #[test]
    fn test_is_root_function() {
        // This test will depend on the environment
        // In a container, we might be root
        let root = is_root();
        assert!(root == true || root == false); // Just check it returns a boolean
    }

    #[test]
    fn test_load_config_with_invalid_path() {
        let result = load_config(Path::new("/nonexistent/config.toml"));
        assert!(result.is_err());
    }
}

/// Check if running as root
fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// Daemon startup code
pub(crate) struct DaemonServer {
    config: daemon_config::ServerConfig,
}

impl DaemonServer {
    /// Create new daemon from config path
    pub(crate) fn from_config_path(path: &Path) -> Result<Self> {
        let config = load_config(path)?;
        Ok(Self { config })
    }

    /// Start the daemon
    pub(crate) async fn start(&self) -> Result<()> {
        println!("Starting ash daemon...");

        // Initialize logging
        self.init_logging()?;

        // Verify we have necessary permissions
        self.check_permissions()?;

        // Initialize cgroup manager
        let cgroup_manager = self.init_cgroup_manager()?;

        // Initialize eBPF manager if configured
        let _ebpfs = if let Some(ebpf_config) = &self.config.ebpf {
            let mut ebpf_manager = Ebpfs::new(ebpf_config.clone());
            self.load_ebpf_programs(&mut ebpf_manager)?;
            Some(ebpf_manager)
        } else {
            None
        };

        // Load role policies
        let roles = self.load_roles()?;

        // Setup TLS acceptor
        let tls_acceptor = self.setup_tls()?;

        // Convert roles to HashMap for server
        let role_configs = self.convert_roles_to_config_map(&roles)?;

        // Notify systemd we're ready (Type=notify)
        self.notify_systemd_ready()?;

        // Start server
        self.run_server(tls_acceptor, cgroup_manager, role_configs)
            .await?;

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
            return Err(Error::Config(format!(
                "Cgroup path does not exist: {:?}",
                self.config.cgroup.base_path
            )));
        }

        // Test write access to cgroup
        let test_path = self.config.cgroup.base_path.join("cgroup.controllers");
        if !test_path.exists() {
            return Err(Error::Daemon(
                "Cgroup v2 not detected. Ensure unified hierarchy is mounted.".to_string(),
            ));
        }

        info!("Permissions check passed");
        Ok(())
    }

    fn init_cgroup_manager(&self) -> Result<Cgroups> {
        info!("Initializing cgroup manager...");

        let cgroup_default_config = CgroupDefaultConfig {
            base_path: self.config.cgroup.base_path.clone(),
            session_prefix: self.config.cgroup.session_prefix.clone(),
            default_limits: Default::default(), // Use default limits for now
        };

        let cgroup_manager = Cgroups::new(cgroup_default_config);

        info!("Cgroup manager initialized");
        Ok(cgroup_manager)
    }

    fn load_ebpf_programs(&self, ebpfs: &mut Ebpfs) -> Result<()> {
        info!("Loading eBPF programs...");
        ebpfs
            .load_programs()
            .map_err(|e| Error::Ebpf(format!("Failed to load eBPF programs: {}", e)))?;
        info!("eBPF programs loaded");
        Ok(())
    }

    fn load_roles(&self) -> Result<Vec<RoleConfig>> {
        info!("Loading role configurations...");

        // Load roles directly from config - they now include cert_path for TLS
        // verification
        let roles = self.config.roles.clone();

        info!("Loaded {} roles", roles.len());
        Ok(roles)
    }

    fn setup_tls(&self) -> Result<TlsAcceptor> {
        info!("Setting up mTLS configuration...");

        use std::sync::Arc;
        use tokio_rustls::rustls::RootCertStore;
        use tokio_rustls::rustls::crypto::CryptoProvider;
        use tokio_rustls::rustls::crypto::aws_lc_rs::default_provider;
        use tokio_rustls::rustls::server::WebPkiClientVerifier;

        // Install the default crypto provider
        let _ = CryptoProvider::install_default(default_provider());

        let config = if self.config.server.tls_cert_path.exists()
            && self.config.server.tls_key_path.exists()
            && self.config.server.ca_cert_path.exists()
        {
            // Production: Load certificates from files
            info!("Loading TLS certificates from files for production mTLS");
            let cert_chain = self.load_cert_chain(&self.config.server.tls_cert_path)?;
            let private_key = self.load_private_key(&self.config.server.tls_key_path)?;
            let ca_cert = self.load_ca_cert(&self.config.server.ca_cert_path)?;

            // Set up client certificate verification
            let mut root_store = RootCertStore::empty();
            root_store
                .add(ca_cert)
                .map_err(|e| Error::Config(format!("Failed to add CA certificate: {}", e)))?;

            let client_cert_verifier = WebPkiClientVerifier::builder(Arc::new(root_store))
                .build()
                .map_err(|e| {
                    Error::Config(format!("Failed to create client cert verifier: {}", e))
                })?;

            RustlsServerConfig::builder()
                .with_client_cert_verifier(client_cert_verifier)
                .with_single_cert(cert_chain, private_key)
                .map_err(|e| Error::Config(format!("TLS configuration error: {}", e)))?
        } else {
            // Development: Generate self-signed certificates
            info!("Generating self-signed certificates for development mTLS");
            let (server_cert, server_key) = self.generate_self_signed_cert()?;
            let ca_cert = server_cert[0].clone(); // Use server cert as CA for development

            let mut root_store = RootCertStore::empty();
            root_store
                .add(ca_cert)
                .map_err(|e| Error::Config(format!("Failed to add CA certificate: {}", e)))?;

            let client_cert_verifier = WebPkiClientVerifier::builder(Arc::new(root_store))
                .build()
                .map_err(|e| {
                    Error::Config(format!("Failed to create client cert verifier: {}", e))
                })?;

            RustlsServerConfig::builder()
                .with_client_cert_verifier(client_cert_verifier)
                .with_single_cert(server_cert, server_key)
                .map_err(|e| Error::Config(format!("TLS configuration error: {}", e)))?
        };

        let acceptor = TlsAcceptor::from(Arc::new(config));

        info!("mTLS configuration ready - client certificates required");
        Ok(acceptor)
    }

    fn load_cert_chain(&self, cert_path: &Path) -> Result<Vec<CertificateDer<'static>>> {
        use rustls_pemfile;
        use std::io::BufReader;

        let cert_file = fs::File::open(cert_path).map_err(|e| {
            Error::Config(format!(
                "Failed to open certificate file {:?}: {}",
                cert_path, e
            ))
        })?;

        let mut cert_reader = BufReader::new(cert_file);
        let cert_chain = rustls_pemfile::certs(&mut cert_reader)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| Error::Config(format!("Failed to parse certificate: {}", e)))?;

        if cert_chain.is_empty() {
            return Err(Error::Config(
                "No certificates found in cert file".to_string(),
            ));
        }

        Ok(cert_chain)
    }

    fn load_private_key(&self, key_path: &Path) -> Result<PrivateKeyDer<'static>> {
        use rustls_pemfile;
        use std::io::BufReader;

        let key_file = fs::File::open(key_path).map_err(|e| {
            Error::Config(format!(
                "Failed to open private key file {:?}: {}",
                key_path, e
            ))
        })?;

        let mut key_reader = BufReader::new(key_file);
        let key = rustls_pemfile::private_key(&mut key_reader)
            .map_err(|e| Error::Config(format!("Failed to parse private key: {}", e)))?;

        match key {
            Some(k) => Ok(k),
            None => Err(Error::Config(
                "No private keys found in key file".to_string(),
            )),
        }
    }

    fn load_ca_cert(&self, ca_path: &Path) -> Result<CertificateDer<'static>> {
        use rustls_pemfile;
        use std::io::BufReader;

        let ca_file = fs::File::open(ca_path).map_err(|e| {
            Error::Config(format!(
                "Failed to open CA certificate file {:?}: {}",
                ca_path, e
            ))
        })?;

        let mut ca_reader = BufReader::new(ca_file);
        let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut ca_reader)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| Error::Config(format!("Failed to parse CA certificate: {}", e)))?;

        if ca_certs.is_empty() {
            return Err(Error::Config(
                "No CA certificates found in CA file".to_string(),
            ));
        }

        Ok(ca_certs.into_iter().next().unwrap())
    }

    fn generate_self_signed_cert(
        &self,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
        use rcgen::{Certificate, CertificateParams, DistinguishedName};

        // Generate a self-signed certificate for testing
        let mut params = CertificateParams::new(vec!["localhost".to_string()]);
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "ASH Server");

        let cert = Certificate::from_params(params)
            .map_err(|e| Error::Config(format!("Failed to generate certificate: {}", e)))?;

        let cert_der = CertificateDer::from(
            cert.serialize_der()
                .map_err(|e| Error::Config(format!("Failed to serialize certificate: {}", e)))?,
        );

        let key_der = PrivateKeyDer::try_from(cert.serialize_private_key_der())
            .map_err(|e| Error::Config(format!("Failed to serialize private key: {}", e)))?;

        Ok((vec![cert_der], key_der))
    }

    fn convert_roles_to_config_map(
        &self,
        role_configs: &[RoleConfig],
    ) -> Result<HashMap<String, ConfigCgroupConfig>> {
        let mut config_map = HashMap::new();

        // Extract roles from each RoleConfig and convert to HashMap
        for config in role_configs {
            for role in &config.roles {
                config_map.insert(role.role.clone(), role.cgroup.clone());
            }
        }

        info!("Converted {} role configurations", config_map.len());
        Ok(config_map)
    }

    fn notify_systemd_ready(&self) -> Result<()> {
        // Send READY=1 to systemd
        if let Ok(notify_socket) = std::env::var("NOTIFY_SOCKET") {
            use std::os::unix::net::UnixDatagram;

            let socket = UnixDatagram::unbound()?;
            socket.send_to(b"READY=1", &notify_socket)?;

            info!("Notified systemd: ready");
        }

        Ok(())
    }

    async fn run_server(
        &self,
        tls_acceptor: TlsAcceptor,
        cgroup_manager: Cgroups,
        role_configs: HashMap<String, ConfigCgroupConfig>,
    ) -> Result<()> {
        info!(
            "ash server listening on {}:{}",
            self.config.server.bind_address, self.config.server.port
        );

        let addr = format!(
            "{}:{}",
            self.config.server.bind_address, self.config.server.port
        );

        // Call the actual server implementation
        server::run(addr, tls_acceptor, cgroup_manager, role_configs).await
    }
}
