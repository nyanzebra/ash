use super::{AccountId, Cert, CorrelationId, Id, PublicKey, Role, Token, Ttl};

#[derive(Debug, derive_more::From, derive_more::Into, broto::Encode, broto::Decode)]
pub struct SessionId(Id);

#[derive(Debug, broto::Encode, broto::Decode)]
pub struct Session {
    pub id: SessionId,
    pub role: Role,
    pub cert: Cert,
    pub ttl: Ttl,
}

#[derive(Debug, broto::Encode, broto::Decode)]
pub struct Auth {
    pub correlation_id: CorrelationId,
    pub token: Token,
    pub public_key: PublicKey,
}

#[derive(Debug, broto::Encode, broto::Decode)]
pub struct AuthAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<Session>,
}

#[derive(Debug, broto::Encode, broto::Decode)]
pub struct Get {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
}

#[derive(Debug, broto::Encode, broto::Decode)]
pub struct GetAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<Vec<Session>>,
}

#[derive(Debug, broto::Encode, broto::Decode)]
pub struct Revoke {
    pub correlation_id: CorrelationId,
    pub session_id: SessionId,
}

#[derive(Debug, broto::Encode, broto::Decode)]
pub struct RevokeAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<()>,
}

#[derive(Debug, broto::Encode, broto::Decode)]
pub enum Request {
    Auth(Auth),
    Get(Get),
    Revoke(Revoke),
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

#[derive(Debug, broto::Encode, broto::Decode)]
pub enum Response {
    AuthAck(AuthAck),
    GetAck(GetAck),
    RevokeAck(RevokeAck),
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
