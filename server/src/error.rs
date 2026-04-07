use std::process::ExitStatus;
use x509_parser::{asn1_rs, error::X509Error};

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("aya btf err `{0}`")]
    AyaBtf(#[from] aya::BtfError),

    #[error("aya ebpf err `{0}`")]
    AyaEbpf(#[from] aya::EbpfError),

    #[error("io err `{0}`")]
    Io(#[from] std::io::Error),

    #[error("anyhow error: {0}")]
    Anyhow(#[from] anyhow::Error),

    #[error("toml parse error: {0}")]
    TomlParse(#[from] toml::de::Error),

    #[error("eBPF error: {0}")]
    Ebpf(#[from] ebpf::Error),

    #[error("cgroup error: {0}")]
    Cgroup(#[from] cgroups::Error),

    #[error("cgroup not found: {0}")]
    CgroupNotFound(String),

    #[error("cgroup operation failed: {0}")]
    CgroupOperation(String),

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("x509: {0}")]
    X509(asn1_rs::Err<X509Error>),

    #[error("No common name (CN) found in certificate")]
    MissingCommonName,

    #[error("configuration error: {0}")]
    Config(String),

    #[error("daemon error: {0}")]
    Daemon(#[from] daemon::Error),

    #[error("command failed for {thing} due to {reason}")]
    Command { thing: String, reason: ExitStatus },

    #[error("tokio: {0}")]
    Tokio(#[from] tokio::task::JoinError),
}

pub(crate) type Result<T> = std::result::Result<T, Error>;
