#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("Access control error: '{0}'")]
    AccessControl(#[from] access_control::Error),

    #[error("AddrParse: '{0}'")]
    AddrParse(#[from] std::net::AddrParseError),

    #[error("aya btf err '{0}'")]
    AyaBtf(#[from] aya::BtfError),

    #[error("aya ebpf err '{0}'")]
    AyaEbpf(#[from] aya::EbpfError),

    #[error("pem error: '{0}'")]
    Pem(#[from] rustls_pki_types::pem::Error),

    #[error("io err '{0}'")]
    Io(#[from] std::io::Error),

    #[error("toml parse error: '{0}'")]
    TomlParse(#[from] toml::de::Error),

    #[error("eBPF error: '{0}'")]
    Ebpf(#[from] ebpf::Error),

    #[error("cgroup error: '{0}'")]
    Cgroup(#[from] cgroups::Error),

    #[error("permission denied: '{0}'")]
    PermissionDenied(String),

    #[error("proto error: '{0}'")]
    Proto(#[from] proto::Error),

    #[error("x509: '{0}'")]
    X509(String),

    #[error("No common name (CN) found in certificate")]
    MissingCommonName,

    #[error("configuration error: '{0}'")]
    Config(String),

    #[error("daemon error: '{0}'")]
    Daemon(#[from] daemon::Error),

    #[error("tokio: '{0}'")]
    Tokio(#[from] tokio::task::JoinError),

    #[error("other: '{0}'")]
    Other(String),
}

pub(crate) type Result<T> = std::result::Result<T, Error>;
