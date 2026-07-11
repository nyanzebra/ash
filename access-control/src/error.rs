#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("IO error: '{0}'")]
    Io(#[from] std::io::Error),

    #[error("exacl error: '{0}'")]
    Exacl(String),
}

pub type Result<T> = std::result::Result<T, Error>;
