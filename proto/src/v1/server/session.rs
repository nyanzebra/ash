use crate::{
    Decode, Encode,
    v1::{Cert, CorrelationId, Id, PublicKey, Response, Role, TTL, Token},
};

#[derive(Debug, Encode, Decode)]
pub struct Add {
    pub correlation_id: CorrelationId,
    pub token: Token,
    pub public_key: PublicKey,
}

#[derive(Debug, Encode, Decode)]
pub struct SessionId(Id);

impl From<Id> for SessionId {
    fn from(id: Id) -> Self {
        Self(id)
    }
}

impl From<SessionId> for Id {
    fn from(id: SessionId) -> Self {
        id.0
    }
}

#[derive(Debug, Encode, Decode)]
pub struct Session {
    pub id: SessionId,
    pub role: Role,
    pub cert: Cert,
    pub ttl: TTL,
}

#[derive(Debug, Encode, Decode)]
pub struct AddAck {
    pub correlation_id: CorrelationId,
    pub session: Response<Session>,
}

#[derive(Debug, Encode, Decode)]
pub struct Remove {
    pub correlation_id: CorrelationId,
    pub session_id: SessionId,
}

#[derive(Debug, Encode, Decode)]
pub struct RemoveAck {
    pub correlation_id: CorrelationId,
    pub response: Response<()>,
}
