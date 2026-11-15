#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("IO error: '{0}'")]
    Io(#[from] std::io::Error),

    #[error("invalid permissions '{0}'")]
    InvalidPermissions(String),
}

pub type Result<T> = std::result::Result<T, Error>;
