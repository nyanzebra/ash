use super::{AdminId, CorrelationId, Token};

#[derive(Debug, broto::Encode, broto::Decode)]
pub struct AdminInfo {
    pub id: AdminId,
    pub handle: String,
    pub not_after: u64,
    /// Boolean on the wire (0 = false, non-zero = true); `broto` has no `bool` support.
    pub revoked: u8,
}

#[derive(Debug, broto::Encode, broto::Decode)]
pub struct Invite {
    pub correlation_id: CorrelationId,
    pub handle: String,
}

#[derive(Debug, broto::Encode, broto::Decode)]
pub struct InviteAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<Token>,
}

#[derive(Debug, broto::Encode, broto::Decode)]
pub struct List {
    pub correlation_id: CorrelationId,
}

#[derive(Debug, broto::Encode, broto::Decode)]
pub struct ListAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<Vec<AdminInfo>>,
}

#[derive(Debug, broto::Encode, broto::Decode)]
pub struct Revoke {
    pub correlation_id: CorrelationId,
    pub id: AdminId,
}

#[derive(Debug, broto::Encode, broto::Decode)]
pub struct RevokeAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<()>,
}

#[derive(Debug, broto::Encode, broto::Decode)]
pub enum Request {
    Invite(Invite),
    List(List),
    Revoke(Revoke),
}

impl Request {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Request::Invite(req) => req.correlation_id,
            Request::List(req) => req.correlation_id,
            Request::Revoke(req) => req.correlation_id,
        }
    }
}

#[derive(Debug, broto::Encode, broto::Decode)]
pub enum Response {
    InviteAck(InviteAck),
    ListAck(ListAck),
    RevokeAck(RevokeAck),
}

impl Response {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Response::InviteAck(resp) => resp.correlation_id,
            Response::ListAck(resp) => resp.correlation_id,
            Response::RevokeAck(resp) => resp.correlation_id,
        }
    }
}
