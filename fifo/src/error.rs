use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
    #[error("rustix error: '{0}'")]
    Rustix(#[from] rustix::io::Errno),

    #[error("IO error: '{0}'")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
