use std::path::PathBuf;

use serde::{Deserialize, Serialize};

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
    pub backends: Backends,
    #[serde(default)]
    pub logging: LoggingSettings,
}

/// The two daemons `ashd` relies on.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(PartialEq, Eq))]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Backends {
    /// authd's Unix socket, asked whether a certificate is still good.
    pub authd_socket: PathBuf,
    /// ash-priv's Unix socket, asked to open the shell.
    pub priv_socket: PathBuf,
    /// How often a running session's certificate is checked.
    pub recheck_secs: u64,
    /// How long a session survives authd being unreachable.
    pub outage_grace_secs: u64,
}

impl Default for Backends {
    fn default() -> Self {
        Self {
            authd_socket: "/run/ash-auth/authd.sock".into(),
            priv_socket: "/run/ash-priv/priv.sock".into(),
            recheck_secs: 30,
            outage_grace_secs: 300,
        }
    }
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
#[serde(deny_unknown_fields, default)]
pub(crate) struct LoggingSettings {
    /// A `log` filter, `RUST_LOG` takes precedence.
    pub level: String,
    /// The tamper-evident audit log.
    pub audit_log: PathBuf,
    /// Start a new audit file after this many bytes (0 = never).
    pub audit_max_bytes: u64,
    /// How many rotated audit files to keep (0 = all).
    pub audit_keep: usize,
}

impl Default for LoggingSettings {
    fn default() -> Self {
        Self {
            level: "info".to_owned(),
            audit_log: "/var/log/ash/audit.jsonl".into(),
            audit_max_bytes: 64 * 1024 * 1024,
            audit_keep: 50,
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

[backends]
recheck_secs = 10

[logging]
level = "debug"
"#;

    #[test]
    fn parses_config() {
        let config: ServerConfig = toml::from_str(CONFIG).expect("config must parse");
        assert_eq!(config.session_server.port, 8443);
        assert_eq!(config.logging.level, "debug");
        assert_eq!(config.backends.recheck_secs, 10);
        assert_eq!(config.backends.outage_grace_secs, 300);
    }

    #[test]
    fn backends_and_logging_are_optional() {
        let config: ServerConfig =
            toml::from_str(CONFIG.split("[backends]").next().unwrap()).unwrap();
        assert_eq!(config.logging, LoggingSettings::default());
        assert_eq!(config.backends, Backends::default());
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
