use x509_parser::{error::X509Error, nom};

use crate::Claim;

/// Why a certificate was refused.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("certificate chain must contain the issuing CA")]
    ChainTooShort,

    #[error("malformed certificate: {0}")]
    Malformed(nom::Err<X509Error>),

    #[error("malformed certificate extension: {0}")]
    Extension(#[from] X509Error),

    #[error("client certificate must not be a CA")]
    IsCa,

    #[error("certificate is not valid for client authentication")]
    NotForClients,

    #[error("certificate has no subject alternative names")]
    NoAlternativeNames,

    #[error("unknown ASH identity in certificate")]
    UnknownIdentity,

    #[error("duplicate ASH identity in certificate")]
    DuplicateIdentity,

    #[error("certificate has no valid {0}")]
    InvalidId(Claim),

    #[error("admin certificate was not issued by the Admin CA")]
    NotFromAdminCa,

    #[error("certificate has an invalid role")]
    InvalidRole,

    #[error("role does not match the issuing CA")]
    RoleMismatch,

    #[error("certificate has an incomplete or mixed identity")]
    IncompleteIdentity,

    #[error("certificate expires before 1970")]
    ExpiresBeforeEpoch,
}

pub type Result<T> = std::result::Result<T, Error>;
