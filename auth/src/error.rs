#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("Account('{0:?}') already exists")]
    AccountExists(api::server::account::Account),

    #[error("Account('{0:?}') not found")]
    AccountNotFound(api::server::account::AccountId),

    #[error("Daemon err: '{0}'")]
    Daemon(#[from] daemon::Error),

    #[error("IO err: '{0}'")]
    Io(#[from] std::io::Error),

    #[error("FIFO err: '{0}'")]
    Fifo(#[from] fifo::Error),

    #[error("Proto err: '{0}'")]
    Proto(#[from] proto::Error),

    #[error("Ring err: '{0}'")]
    Ring(ring::error::Unspecified),

    #[error("Possible replay: '{0}'")]
    PossibleReplay(String),
}

pub(crate) type Result<T> = std::result::Result<T, Error>;
