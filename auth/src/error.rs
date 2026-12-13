use std::{path::PathBuf, time::SystemTimeError};

use tokio_rustls::rustls;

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
    Corrupt(Stored),

    #[error("Too many failed attempts, try again later")]
    RateLimited,

    #[error("{what}: {source}")]
    Pem {
        what: TlsFile,
        source: rustls_pki_types::pem::Error,
    },

    #[error("root certificate: {0}")]
    RootCertificate(rustls::Error),

    #[error("client verifier: {0}")]
    ClientVerifier(rustls::server::VerifierBuilderError),

    #[error("server identity: {0}")]
    ServerIdentity(rustls::Error),

    #[error("{} is not a PEM certificate", .0.display())]
    NotPem(PathBuf),

    #[error("{} is not a certificate", .0.display())]
    NotCertificate(PathBuf),

    #[error("{}: odd IP address in the SAN", .0.display())]
    OddAddress(PathBuf),

    #[error("{}: no names in the certificate", .0.display())]
    NoNames(PathBuf),

    #[error("{} already exists, use --force to replace it", .0.display())]
    AlreadyExists(PathBuf),

    #[error("at least one server name is needed")]
    NoServerNames,

    #[error("already bootstrapped, an admin exists")]
    AlreadyBootstrapped,

    #[error("Permission denied")]
    PermissionDenied,

    #[error("Invalid admin handle")]
    InvalidHandle,

    // Deliberately carries no token value, it would end up in logs.
    #[error("Invalid token")]
    InvalidToken,

    #[error("Invalid role: '{0}'")]
    InvalidRole(api::Role),

    #[error("{0}")]
    InvalidProvider(#[from] api::provider::InvalidProvider),

    #[error("the account has no {0} provider")]
    NoProvider(api::provider::Kind),

    #[error("delivering invites is not set up (authd needs --public-authd)")]
    DeliveryNotConfigured,

    #[error("no such token (it may have been used or expired)")]
    NoSuchToken,

    #[error("a role definition needs ash-priv, and authd has none")]
    DefinitionNeedsPriv,

    #[error("{0}")]
    Priv(#[from] PrivError),

    #[error("ash-priv did not answer in time")]
    PrivTimeout,

    #[error("{0}")]
    Notify(#[from] crate::notify::NotifyError),

    #[error("Invalid certificate request: key must be ECDSA P-256")]
    CsrKey,

    #[error("Invalid certificate request: identity is not a valid URI")]
    CsrIdentity,

    #[error("RCGEN: '{0}'")]
    Rcgen(#[from] rcgen::Error),

    #[error("Deserialize Toml: '{0}'")]
    DeserializeToml(#[from] toml::de::Error),

    #[error("the database: {0}")]
    Db(#[from] redb::Error),
}

/// redb has one error type for each step; they all end up as the umbrella one.
macro_rules! from_redb {
    ($($error:ty),* $(,)?) => {
        $(impl From<$error> for Error {
            fn from(error: $error) -> Self {
                Error::Db(error.into())
            }
        })*
    };
}

from_redb!(
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError,
);

/// Why `ash-priv` could not take a removal into effect.
#[derive(Debug, thiserror::Error)]
pub(crate) enum PrivError {
    #[error("cannot talk to ash-priv: {0}")]
    Ipc(#[from] ipc::Error),

    #[error("ash-priv refused: {0}")]
    Refused(api::privileged::Refusal),

    #[error("unexpected answer from ash-priv: {0:?}")]
    Unexpected(api::privileged::Response),
}

/// What was found corrupt in storage.
#[derive(Copy, Clone, Debug, Eq, PartialEq, derive_more::Display)]
pub(crate) enum Stored {
    #[display("session record")]
    Session,
    #[display("root certificate")]
    RootCertificate,
    #[display("admin record")]
    Admin,
    #[display("account record")]
    Account,
}

/// A file of authd's TLS identity.
#[derive(Copy, Clone, Debug, Eq, PartialEq, derive_more::Display)]
pub(crate) enum TlsFile {
    #[display("server certificate")]
    ServerCertificate,
    #[display("server key")]
    ServerKey,
    #[display("root certificate")]
    RootCertificate,
}

pub(crate) type Result<T> = std::result::Result<T, Error>;

/// `items` as a bounded collection. What is stored or counted here is within
/// its limits by construction, so an error is a damaged database.
pub(crate) fn bounded<C, const N: usize>(items: C) -> Result<broto::Bounded<C, N>>
where
    broto::Bounded<C, N>: TryFrom<C, Error = broto::BoundExceeded>,
{
    broto::Bounded::try_from(items).map_err(|_| Error::Corrupt(Stored::Account))
}
