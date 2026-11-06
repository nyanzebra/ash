use std::time::SystemTimeError;

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("Account('{0:?}') already exists")]
    AccountExists(api::account::Account),

    #[error("Account('{0:?}') not found")]
    AccountNotFound(api::AccountId),

    #[error("Account('{0:?}') does not have role '{1}'")]
    AccountNoRole(api::AccountId, api::Role),

    #[error("Daemon err: '{0}'")]
    Daemon(#[from] daemon::Error),

    #[error("IO err: '{0}'")]
    Io(#[from] std::io::Error),

    #[error("Proto err: '{0}'")]
    Proto(#[from] proto::Error),

    #[error("Possible replay: '{0}'")]
    PossibleReplay(String),

    #[error("Token clock skew due to: '{0}'")]
    TokenClockSkew(#[from] SystemTimeError),

    // Deliberately carries no token value, it would end up in logs.
    #[error("Invalid token")]
    InvalidToken,

    #[error("Invalid role: '{0}'")]
    InvalidRole(api::Role),

    #[error("RCGEN: '{0}'")]
    Rcgen(#[from] rcgen::Error),

    #[error("Deserialize Toml: '{0}'")]
    DeserializeToml(#[from] toml::de::Error),

    #[error("Fjall: '{0}'")]
    Fjall(#[from] fjall::Error),
}

pub(crate) type Result<T> = std::result::Result<T, Error>;
