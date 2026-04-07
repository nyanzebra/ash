#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("Daemon err: '{0}'")]
    Daemon(#[from] daemon::Error),

    #[error("IO err: '{0}'")]
    Io(#[from] std::io::Error),

    #[error("FIFO err: '{0}'")]
    Fifo(#[from] fifo::Error),
}

pub(crate) type Result<T> = std::result::Result<T, Error>;
