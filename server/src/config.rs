use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Config {
    pub cgroup: cgroups::Config,
    pub roles: Vec<Role>,
    pub acl: access_control::config::Config,
    pub ebpf: ebpf::Config,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Role {
    pub role: String,
    pub cgroup: cgroups::Config,
    pub ebpf: ebpf::Config,
}

/// Main daemon configuration structure
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct ServerConfig {
    pub server: ServerSettings,
    pub auth: AuthSettings,
    pub security: SecuritySettings,
    pub cgroup: DaemonCgroupConfig,
    pub logging: LoggingSettings,
    pub roles: Vec<RoleConfig>,
    pub ebpf: Option<ebpf::Config>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct RoleConfig {
    pub name: String,
    pub cgroup: cgroups::Config,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct ServerSettings {
    pub bind_address: String,
    pub port: u16,
    pub max_connections: usize,
    pub tls_cert_path: PathBuf,
    pub tls_key_path: PathBuf,
    pub ca_cert_path: PathBuf,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct AuthSettings {
    pub authorized_keys_dir: PathBuf,
    pub require_mfa: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct SecuritySettings {
    pub require_client_cert: bool,
    pub verify_client_cert: bool,
}

/// Daemon-specific cgroup config (different from the role-based CgroupConfig in
/// config crate)
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct DaemonCgroupConfig {
    pub base_path: PathBuf,
    pub session_prefix: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct LoggingSettings {
    pub level: String,
    pub output: String,
    pub audit_log: PathBuf,
}

#[cfg(test)]
mod config_tests {
    use super::*;

    #[test]
    fn test_minimal_working_config() {
        let toml_content = r#"
roles = []

[server]
bind_address = "127.0.0.1"
port = 8443
max_connections = 100
tls_cert_path = "/workspaces/ash/certs/root/ca/certs/localhost.cert.pem"
tls_key_path = "/workspaces/ash/certs/root/ca/intermediate/private/localhost.key.pem"
ca_cert_path = "/workspaces/ash/certs/root/ca/intermediate/certs/ca-chain.cert.pem"

[auth]
authorized_keys_dir = "/tmp/ash/keys"
require_mfa = false

[security]
require_client_cert = true
verify_client_cert = true

[cgroup]
base_path = "/tmp/ash/cgroups"
session_prefix = "ash-session"

[logging]
level = "info"
output = "stdout"
audit_log = "/tmp/ash/audit.log"
"#;

        let config: ServerConfig =
            toml::from_str(toml_content).expect("Failed to parse minimal config");
        assert_eq!(config.server.port, 8443);
        assert_eq!(config.roles.len(), 0);
    }

    #[test]
    fn test_server_config_serde_roundtrip() {
        let original = ServerConfig {
            server: ServerSettings {
                bind_address: "127.0.0.1".to_string(),
                port: 8443,
                max_connections: 100,
                tls_cert_path: PathBuf::from(
                    "/workspaces/ash/certs/root/ca/certs/localhost.cert.pem",
                ),
                tls_key_path: PathBuf::from(
                    "/workspaces/ash/certs/root/ca/intermediate/private/localhost.key.pem",
                ),
                ca_cert_path: PathBuf::from(
                    "/workspaces/ash/certs/root/ca/intermediate/certs/ca-chain.cert.pem",
                ),
            },
            auth: AuthSettings {
                authorized_keys_dir: PathBuf::from("/tmp/ash/keys"),
                require_mfa: false,
            },
            security: SecuritySettings {
                require_client_cert: true,
                verify_client_cert: true,
            },
            cgroup: DaemonCgroupConfig {
                base_path: PathBuf::from("/tmp/ash/cgroups"),
                session_prefix: "ash-session".to_string(),
            },
            logging: LoggingSettings {
                level: "debug".to_string(),
                output: "stdout".to_string(),
                audit_log: PathBuf::from("/tmp/ash/audit.log"),
            },
            roles: vec![],
            ebpf: None,
        };

        // Serialize to TOML
        let toml_str = toml::to_string(&original).unwrap();
        println!("Generated TOML:\n{}", toml_str);

        // Deserialize back
        let deserialized: ServerConfig = toml::from_str(&toml_str).unwrap();

        // Basic validation
        assert_eq!(
            original.server.bind_address,
            deserialized.server.bind_address
        );
        assert_eq!(original.server.port, deserialized.server.port);
    }
}
