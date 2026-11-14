#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The request is not allowed or not valid, the reason is safe to show
    /// to `ashd`.
    #[error("{0}")]
    Refused(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl From<nix::Error> for Error {
    fn from(err: nix::Error) -> Self {
        Error::Io(err.into())
    }
}
