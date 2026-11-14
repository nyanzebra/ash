use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("audit log io error on '{0}': {1}")]
    Io(PathBuf, std::io::Error),

    #[error("audit log '{0}' is corrupt at line {1}: {2}")]
    Corrupt(PathBuf, usize, &'static str),

    #[error("audit log is unavailable after an earlier write failure")]
    Poisoned,
}

pub type Result<T> = std::result::Result<T, Error>;
