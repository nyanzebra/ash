use std::fmt::Display;

use derive_more::{Constructor, From, Into};

use crate::{AccountId, Cert, CorrelationId, Id, PublicKey, Role, Token, Ttl};

#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Constructor, From, Into)]
pub struct SessionId(Id);

impl SessionId {
    pub fn generate() -> Self {
        Self(Id::generate())
    }
}

impl From<SessionId> for [u8; size_of::<SessionId>()] {
    fn from(id: SessionId) -> Self {
        id.0.into()
    }
}

impl From<[u8; size_of::<SessionId>()]> for SessionId {
    fn from(bytes: [u8; size_of::<SessionId>()]) -> Self {
        Self(Id::from(bytes))
    }
}

impl Display for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Session {
    pub id: SessionId,
    pub role: Role,
    pub cert: Cert,
    pub ttl: Ttl,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Auth {
    pub correlation_id: CorrelationId,
    pub token: Token,
    pub public_key: PublicKey,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<Session>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Get {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<Vec<Session>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Revoke {
    pub correlation_id: CorrelationId,
    pub session_id: SessionId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RevokeAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<()>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Request {
    Auth(Auth),
    Get(Get),
    Revoke(Revoke),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Response {
    AuthAck(AuthAck),
    GetAck(GetAck),
    RevokeAck(RevokeAck),
}

mod v1 {
    use proto::v1::session;

    use super::*;

    impl From<SessionId> for session::SessionId {
        fn from(value: SessionId) -> Self {
            Self::from(proto::v1::Id::from(value.0))
        }
    }

    impl From<session::SessionId> for SessionId {
        fn from(value: session::SessionId) -> Self {
            Self(proto::v1::Id::from(value).into())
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

    impl From<Auth> for session::Auth {
        fn from(value: Auth) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                token: value.token.into(),
                public_key: value.public_key.into(),
            }
        }
    }

    impl From<session::Auth> for Auth {
        fn from(value: session::Auth) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                token: value.token.into(),
                public_key: value.public_key.into(),
            }
        }
    }

    impl From<session::AuthAck> for AuthAck {
        fn from(value: session::AuthAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value.result.map(|r| r.into()).map_err(|e| e.into()),
            }
        }
    }

    impl From<AuthAck> for session::AuthAck {
        fn from(value: AuthAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value.result.map(|r| r.into()).map_err(|e| e.into()),
            }
        }
    }

    impl From<session::Get> for Get {
        fn from(value: session::Get) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                account_id: value.account_id.into(),
            }
        }
    }

    impl From<Get> for session::Get {
        fn from(value: Get) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                account_id: value.account_id.into(),
            }
        }
    }

    impl From<session::GetAck> for GetAck {
        fn from(value: session::GetAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value
                    .result
                    .map(|r| r.into_iter().map(|s| s.into()).collect::<Vec<_>>())
                    .map_err(|e| e.into()),
            }
        }
    }

    impl From<GetAck> for session::GetAck {
        fn from(value: GetAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value
                    .result
                    .map(|r| r.into_iter().map(|s| s.into()).collect::<Vec<_>>())
                    .map_err(|e| e.into()),
            }
        }
    }

    impl From<session::Revoke> for Revoke {
        fn from(value: session::Revoke) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                session_id: value.session_id.into(),
            }
        }
    }

    impl From<Revoke> for session::Revoke {
        fn from(value: Revoke) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                session_id: value.session_id.into(),
            }
        }
    }

    impl From<session::RevokeAck> for RevokeAck {
        fn from(value: session::RevokeAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value.result.map_err(|e| e.into()),
            }
        }
    }

    impl From<RevokeAck> for session::RevokeAck {
        fn from(value: RevokeAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value.result.map_err(|e| e.into()),
            }
        }
    }

    impl From<session::Request> for Request {
        fn from(value: session::Request) -> Self {
            match value {
                session::Request::Auth(req) => Self::Auth(req.into()),
                session::Request::Get(req) => Self::Get(req.into()),
                session::Request::Revoke(req) => Self::Revoke(req.into()),
            }
        }
    }

    impl From<Request> for session::Request {
        fn from(value: Request) -> Self {
            match value {
                Request::Auth(req) => Self::Auth(req.into()),
                Request::Get(req) => Self::Get(req.into()),
                Request::Revoke(req) => Self::Revoke(req.into()),
            }
        }
    }

    impl From<session::Response> for Response {
        fn from(value: session::Response) -> Self {
            match value {
                session::Response::AuthAck(ack) => Self::AuthAck(ack.into()),
                session::Response::GetAck(ack) => Self::GetAck(ack.into()),
                session::Response::RevokeAck(ack) => Self::RevokeAck(ack.into()),
            }
        }
    }

    impl From<Response> for session::Response {
        fn from(value: Response) -> Self {
            match value {
                Response::AuthAck(ack) => Self::AuthAck(ack.into()),
                Response::GetAck(ack) => Self::GetAck(ack.into()),
                Response::RevokeAck(ack) => Self::RevokeAck(ack.into()),
            }
        }
    }
}
