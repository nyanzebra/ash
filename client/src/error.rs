use api::invite::{PREFIX, VERSION};

#[derive(Debug, thiserror::Error)]
pub enum InviteError {
    #[error("not an ash invite (it must start with `{PREFIX}`)")]
    Prefix,
    #[error("unsupported invite version `{0}` (this client understands `{VERSION}`)")]
    Version(String),
    #[error("invite is not valid base64")]
    Base64,
    #[error("invite content is malformed: {0}")]
    Json(serde_json::Error),
    #[error("invite is invalid: authd is not a host:port address")]
    InvalidAuthd,
    #[error("invite is invalid: ashd is not a host:port address")]
    InvalidAshd,
    #[error("invite is invalid: token is empty")]
    EmptyToken,
    #[error("invite is invalid: root_ca holds no certificate")]
    NoRootCa,
    #[error("invite has expired, ask for a new one")]
    Expired,
}

/// Why a session ended without the shell exiting or the server saying why.
#[derive(Copy, Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Disconnect {
    #[error("connection error")]
    ConnectionError,
    #[error("end of input")]
    EndOfInput,
    #[error("cannot read from the terminal")]
    TerminalUnreadable,
    #[error("cannot write to the terminal")]
    TerminalUnwritable,
    #[error("protocol error")]
    ProtocolError,
    #[error("closed by the server")]
    ClosedByServer,
    #[error("internal error")]
    Internal,
}

impl From<api::invite::DecodeError> for InviteError {
    fn from(error: api::invite::DecodeError) -> Self {
        use api::invite::DecodeError;
        match error {
            DecodeError::Prefix => InviteError::Prefix,
            DecodeError::Version(version) => InviteError::Version(version),
            DecodeError::Base64 => InviteError::Base64,
            DecodeError::Json(error) => InviteError::Json(error),
        }
    }
}
