use std::time::SystemTimeError;

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("Account('{0:?}') already exists")]
    AccountExists(api::server::account::Account),

    #[error("Account('{0:?}') not found")]
    AccountNotFound(api::server::account::AccountId),

    #[error("Account('{0:?}') does not have role '{1}'")]
    AccountNoRole(api::server::account::AccountId, api::Role),

    #[error("Daemon err: '{0}'")]
    Daemon(#[from] daemon::Error),

    #[error("IO err: '{0}'")]
    Io(#[from] std::io::Error),

    #[error("FIFO err: '{0}'")]
    Fifo(#[from] fifo::Error),

    #[error("Proto err: '{0}'")]
    Proto(#[from] proto::Error),

    #[error("Possible replay: '{0}'")]
    PossibleReplay(String),

    #[error("Token clock skew due to: '{0}'")]
    TokenClockSkew(#[from] SystemTimeError),

    #[error("Invalid token: '{0:?}'")]
    InvalidToken(api::Token),

    #[error("Invalid role: '{0}'")]
    InvalidRole(api::Role),

    #[error("RCGEN: '{0}'")]
    Rcgen(#[from] rcgen::Error),

    #[error("SecretParseError: '{0}'")]
    SecretParseError(#[from] totp_rs::SecretParseError),

    #[error("Totp: '{0}'")]
    Totp(#[from] totp_rs::TotpUrlError),

    #[error("Fjall: '{0}'")]
    Fjall(#[from] fjall::Error),
}

pub(crate) type Result<T> = std::result::Result<T, Error>;
