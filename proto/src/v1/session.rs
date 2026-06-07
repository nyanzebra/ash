use furl::Furl;

use crate::{Decode, Encode};

use super::{AccountId, Cert, CorrelationId, Id, PublicKey, Role, Token, Ttl};

#[derive(Debug, Furl, Encode, Decode)]
pub struct SessionId(Id);

#[derive(Debug, Encode, Decode)]
pub struct Session {
    pub id: SessionId,
    pub role: Role,
    pub cert: Cert,
    pub ttl: Ttl,
}

#[derive(Debug, Encode, Decode)]
pub struct Auth {
    pub correlation_id: CorrelationId,
    pub token: Token,
    pub public_key: PublicKey,
}

#[derive(Debug, Encode, Decode)]
pub struct AuthAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<Session>,
}

#[derive(Debug, Encode, Decode)]
pub struct Get {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
}

#[derive(Debug, Encode, Decode)]
pub struct GetAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<Vec<Session>>,
}

#[derive(Debug, Encode, Decode)]
pub struct Revoke {
    pub correlation_id: CorrelationId,
    pub session_id: SessionId,
}

#[derive(Debug, Encode, Decode)]
pub struct RevokeAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<()>,
}

#[derive(Debug, Encode, Decode)]
pub enum Request {
    Auth(Auth),
    Get(Get),
    Revoke(Revoke),
}

#[derive(Debug, Encode, Decode)]
pub enum Response {
    AuthAck(AuthAck),
    GetAck(GetAck),
    RevokeAck(RevokeAck),
}
