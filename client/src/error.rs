use crate::invite::{PREFIX, VERSION};

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum InviteError {
    #[error("not an ash invite (it must start with `{PREFIX}`)")]
    Prefix,
    #[error("unsupported invite version `{0}` (this client understands `{VERSION}`)")]
    Version(String),
    #[error("invite is not valid base64")]
    Base64,
    #[error("invite content is malformed: {0}")]
    Json(String),
    #[error("invite is invalid: {0}")]
    Invalid(String),
    #[error("invite has expired, ask for a new one")]
    Expired,
}
