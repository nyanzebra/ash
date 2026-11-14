#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Ipc(#[from] ipc::Error),
    #[error("ash-priv refused: {0}")]
    Refused(String),
    #[error("expected a file descriptor with the message")]
    MissingFd,
    #[error("unexpected answer from ash-priv: {0}")]
    Unexpected(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;
