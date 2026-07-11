use crate::{Decode, Encode};

use super::{CorrelationId, Role, session::SessionId};

#[derive(Debug, Encode, Decode)]
pub struct Add {
    pub correlation_id: CorrelationId,
    pub role: Role,
    pub template: Vec<u8>,
}

#[derive(Debug, Encode, Decode)]
pub struct AddAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<()>,
}

#[derive(Debug, Encode, Decode)]
pub struct Remove {
    pub correlation_id: CorrelationId,
    pub role: Role,
}

#[derive(Debug, Encode, Decode)]
pub struct RemoveAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<Vec<SessionId>>,
}

#[derive(Debug, Encode, Decode)]
pub enum Request {
    Add(Add),
    Remove(Remove),
}

impl Request {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Request::Add(req) => req.correlation_id,
            Request::Remove(req) => req.correlation_id,
        }
    }
}

#[derive(Debug, Encode, Decode)]
pub enum Response {
    AddAck(AddAck),
    RemoveAck(RemoveAck),
}

impl Response {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Response::AddAck(resp) => resp.correlation_id,
            Response::RemoveAck(resp) => resp.correlation_id,
        }
    }
}
