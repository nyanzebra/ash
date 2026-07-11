use tokio_rustls::rustls::{self, pki_types};

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("anyhow error: `{0}`")]
    Anyhow(#[from] anyhow::Error),

    #[error("invalid dns name: `{0}`")]
    InvalidDnsName(#[from] pki_types::InvalidDnsNameError),

    #[error("io error: `{0}`")]
    Io(#[from] std::io::Error),

    #[error("pem error: '{0}'")]
    Pem(#[from] rustls_pki_types::pem::Error),

    #[error("rustls error: `{0}`")]
    Rustls(#[from] rustls::Error),
}

pub(crate) type Result<T> = std::result::Result<T, Error>;
