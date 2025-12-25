use tokio_rustls::rustls::{self, pki_types};

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("anyhow error: `{0}`")]
    Anyhow(#[from] anyhow::Error),

    #[error("invalid dns name: `{0}`")]
    InvalidDnsName(#[from] pki_types::InvalidDnsNameError),

    #[error("io error: `{0}`")]
    Io(#[from] std::io::Error),

    #[error("no ca found in CA file")]
    NoCaFound,

    #[error("no certificate found in cert file")]
    NoCertificateFound,

    #[error("no private key found in key file")]
    NoPrivateKeyFound,

    #[error("rustls error: `{0}`")]
    Rustls(#[from] rustls::Error),
}

pub(crate) type Result<T> = std::result::Result<T, Error>;
