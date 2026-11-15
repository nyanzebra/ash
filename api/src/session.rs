use std::fmt::Display;

use derive_more::{Constructor, From, Into};

use crate::{AccountId, Cert, CorrelationId, Id, PublicKey, Role, Token, Ttl};

#[derive(
    Copy,
    Clone,
    Debug,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    Constructor,
    From,
    Into,
    broto::Encode,
    broto::Decode,
)]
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

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Session {
    pub id: SessionId,
    pub role: Role,
    pub cert: Cert,
    pub ttl: Ttl,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Auth {
    pub correlation_id: CorrelationId,
    pub token: Token,
    pub public_key: PublicKey,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct AuthAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Session, crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Get {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct GetAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Vec<Session>, crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Revoke {
    pub correlation_id: CorrelationId,
    pub session_id: SessionId,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct RevokeAck {
    pub correlation_id: CorrelationId,
    pub result: Result<(), crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Request {
    Auth(Auth),
    Get(Get),
    Revoke(Revoke),
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Response {
    AuthAck(AuthAck),
    GetAck(GetAck),
    RevokeAck(RevokeAck),
}

impl Request {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Request::Auth(req) => req.correlation_id,
            Request::Get(req) => req.correlation_id,
            Request::Revoke(req) => req.correlation_id,
        }
    }
}

impl Response {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Response::AuthAck(resp) => resp.correlation_id,
            Response::GetAck(resp) => resp.correlation_id,
            Response::RevokeAck(resp) => resp.correlation_id,
        }
    }
}
