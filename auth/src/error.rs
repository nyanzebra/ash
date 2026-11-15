use std::time::SystemTimeError;

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("Account('{0:?}') not found")]
    AccountNotFound(api::AccountId),

    #[error("Account('{0:?}') does not have role '{1}'")]
    AccountNoRole(api::AccountId, api::Role),

    #[error("Daemon err: '{0}'")]
    Daemon(#[from] daemon::Error),

    #[error("IO err: '{0}'")]
    Io(#[from] std::io::Error),

    #[error("Proto err: '{0}'")]
    Proto(#[from] api::Error),

    #[error("Token clock skew due to: '{0}'")]
    TokenClockSkew(#[from] SystemTimeError),

    #[error("Admin('{0}') not found")]
    AdminNotFound(api::AdminId),

    #[error("The last active admin can not be revoked")]
    LastAdmin,

    #[error("Stored data is corrupt: {0}")]
    Corrupt(&'static str),

    #[error("Too many failed attempts, try again later")]
    RateLimited,

    #[error("TLS configuration: {0}")]
    Tls(String),

    #[error("Bootstrap: {0}")]
    Bootstrap(&'static str),

    #[error("Permission denied")]
    PermissionDenied,

    #[error("Invalid admin handle")]
    InvalidHandle,

    // Deliberately carries no token value, it would end up in logs.
    #[error("Invalid token")]
    InvalidToken,

    #[error("Invalid role: '{0}'")]
    InvalidRole(api::Role),

    #[error("Invalid certificate request: {0}")]
    InvalidCsr(&'static str),

    #[error("RCGEN: '{0}'")]
    Rcgen(#[from] rcgen::Error),

    #[error("Deserialize Toml: '{0}'")]
    DeserializeToml(#[from] toml::de::Error),

    #[error("Fjall: '{0}'")]
    Fjall(#[from] fjall::Error),
}

/// Why `ash-priv` could not take a removal into effect.
#[derive(Debug, thiserror::Error)]
pub(crate) enum RemovalError {
    #[error(transparent)]
    Ipc(#[from] ipc::Error),

    #[error("ash-priv refused: {0}")]
    Refused(api::privileged::Refusal),

    #[error("unexpected answer from ash-priv: {0:?}")]
    Unexpected(api::privileged::Response),
}

pub(crate) type Result<T> = std::result::Result<T, Error>;
