use log::SetLoggerError;

#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error(
        "The chain audit files exist but no valid chained entry was found; refusing to start a new chain over them"
    )]
    ChainIsInvalid,

    #[error("IO {0}")]
    Io(#[from] std::io::Error),

    #[error("Log already initialized")]
    LogAlreadyInitialized,

    #[error("SerdeJson {0}")]
    SerdeJson(serde_json::Error),

    #[error("SetLoggerError {0}")]
    SetLoggerError(#[from] SetLoggerError),

    #[error("The audit key must be at least {0} bytes")]
    ShortKey(usize),

    #[error("Var {0}")]
    Var(#[from] std::env::VarError),

    #[error("An audit write failed, the audit log is unavailable")]
    Unhealthy,
}

pub type Result<T> = std::result::Result<T, Error>;
