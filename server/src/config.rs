use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Role {
    pub role: String,
    pub acl: access_control::config::Config,
    pub cgroup: cgroups::Config,
    pub ebpf: ebpf::Config,
}

/// Main daemon configuration structure.
///
/// Unknown keys are rejected so that a stale config (for example one that
/// still has the removed `auth_server` block) fails loudly instead of being
/// silently ignored.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(PartialEq, Eq))]
#[serde(deny_unknown_fields)]
pub(crate) struct ServerConfig {
    pub session_server: ServerSettings,
    #[serde(default)]
    pub logging: LoggingSettings,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(PartialEq, Eq))]
#[serde(deny_unknown_fields)]
pub(crate) struct ServerSettings {
    pub bind_address: String,
    pub port: u16,
    pub max_connections: usize,
    /// The server certificate (chain).
    pub tls_cert_path: PathBuf,
    pub tls_key_path: PathBuf,
    /// The ASH root CA that client certificates must chain to.
    pub ca_cert_path: PathBuf,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(PartialEq, Eq))]
#[serde(deny_unknown_fields)]
pub(crate) struct LoggingSettings {
    /// A `log` filter, `RUST_LOG` takes precedence.
    pub level: String,
}

impl Default for LoggingSettings {
    fn default() -> Self {
        Self {
            level: "info".to_owned(),
        }
    }
}

#[cfg(test)]
mod config_tests {
    use super::*;

    const CONFIG: &str = r#"
[session_server]
bind_address = "127.0.0.1"
port = 8443
max_connections = 100
tls_cert_path = "/etc/ash/server.crt"
tls_key_path = "/etc/ash/server.key"
ca_cert_path = "/etc/ash/root.crt"

[logging]
level = "debug"
"#;

    #[test]
    fn parses_config() {
        let config: ServerConfig = toml::from_str(CONFIG).expect("config must parse");
        assert_eq!(config.session_server.port, 8443);
        assert_eq!(config.logging.level, "debug");
    }

    #[test]
    fn logging_is_optional() {
        let config: ServerConfig =
            toml::from_str(CONFIG.split("[logging]").next().unwrap()).unwrap();
        assert_eq!(config.logging, LoggingSettings::default());
    }

    #[test]
    fn rejects_removed_auth_server_block() {
        let stale = format!("{CONFIG}\n[auth_server]\nbind_address = \"0.0.0.0\"\n");
        assert!(toml::from_str::<ServerConfig>(&stale).is_err());
    }

    #[test]
    fn serde_roundtrip() {
        let original: ServerConfig = toml::from_str(CONFIG).unwrap();
        let text = toml::to_string(&original).unwrap();
        assert_eq!(original, toml::from_str(&text).unwrap());
    }
}
