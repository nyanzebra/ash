use std::fmt::Display;

use crate::{Cert, CorrelationId, Id, PublicKey, Response, Role, TTL, Token};

#[derive(Debug)]
pub struct Add {
    pub correlation_id: CorrelationId,
    pub token: Token,
    pub public_key: PublicKey,
}

#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SessionId(Id);

impl SessionId {
    pub fn new() -> Self {
        Self(Id::new())
    }

    pub fn to_bytes(&self) -> [u8; size_of::<Self>()] {
        self.0.to_bytes()
    }
}

impl Display for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<Id> for SessionId {
    fn from(value: Id) -> Self {
        Self(value)
    }
}

impl From<SessionId> for Id {
    fn from(value: SessionId) -> Self {
        value.0
    }
}

#[derive(Debug)]
pub struct Session {
    pub id: SessionId,
    pub role: Role,
    pub cert: Cert,
    pub ttl: TTL,
}

#[derive(Debug)]
pub struct AddAck {
    pub correlation_id: CorrelationId,
    pub session: Response<Session>,
}

#[derive(Debug)]
pub struct Remove {
    pub correlation_id: CorrelationId,
    pub session_id: SessionId,
}

#[derive(Debug)]
pub struct RemoveAck {
    pub correlation_id: CorrelationId,
    pub response: Response<()>,
}

mod v1 {
    use proto::v1::server::session;

    use super::*;

    impl From<SessionId> for session::SessionId {
        fn from(value: SessionId) -> Self {
            Self::from(proto::v1::Id::from(value.0))
        }
    }

    impl From<session::SessionId> for SessionId {
        fn from(value: session::SessionId) -> Self {
            Self(Id::from(proto::v1::Id::from(value)))
        }
    }

    impl From<Session> for session::Session {
        fn from(value: Session) -> Self {
            Self {
                id: value.id.into(),
                role: value.role.into(),
                cert: value.cert.into(),
                ttl: value.ttl.into(),
            }
        }
    }

    impl From<session::Session> for Session {
        fn from(value: session::Session) -> Self {
            Self {
                id: value.id.into(),
                role: value.role.into(),
                cert: value.cert.into(),
                ttl: value.ttl.into(),
            }
        }
    }

    impl From<Add> for session::Add {
        fn from(value: Add) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                token: value.token.into(),
                public_key: value.public_key.into(),
            }
        }
    }

    impl From<session::Add> for Add {
        fn from(value: session::Add) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                token: value.token.into(),
                public_key: value.public_key.into(),
            }
        }
    }

    impl From<session::AddAck> for AddAck {
        fn from(value: session::AddAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                session: value
                    .session
                    .map(|info| info.into())
                    .map_err(|reason| reason.into()),
            }
        }
    }

    impl From<AddAck> for session::AddAck {
        fn from(value: AddAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                session: value
                    .session
                    .map(|info| info.into())
                    .map_err(|reason| reason.into()),
            }
        }
    }

    impl From<session::Remove> for Remove {
        fn from(value: session::Remove) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                session_id: value.session_id.into(),
            }
        }
    }

    impl From<Remove> for session::Remove {
        fn from(value: Remove) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                session_id: value.session_id.into(),
            }
        }
    }

    impl From<session::RemoveAck> for RemoveAck {
        fn from(value: session::RemoveAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                response: value
                    .response
                    .map(|info| info.into())
                    .map_err(|reason| reason.into()),
            }
        }
    }

    impl From<RemoveAck> for session::RemoveAck {
        fn from(value: RemoveAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                response: value
                    .response
                    .map(|info| info.into())
                    .map_err(|reason| reason.into()),
            }
        }
    }
}
