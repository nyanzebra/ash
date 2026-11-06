#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("pem error: '{0}'")]
    Pem(#[from] rustls_pki_types::pem::Error),

    #[error("io err '{0}'")]
    Io(#[from] std::io::Error),

    #[error("permission denied: '{0}'")]
    PermissionDenied(String),

    #[error("configuration error: '{0}'")]
    Config(String),

    #[error("other: '{0}'")]
    Other(String),
}

pub(crate) type Result<T> = std::result::Result<T, Error>;
