use super::{AccountId, CorrelationId, Flag, Role, Token, Ttl};

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Generate {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
    pub role: Role,
    pub ttl: Ttl,
    pub additional_device: Flag,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct GenerateAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Token, crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Request {
    Generate(Generate),
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Response {
    GenerateAck(GenerateAck),
}

impl Request {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Request::Generate(req) => req.correlation_id,
        }
    }
}

impl Response {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Response::GenerateAck(resp) => resp.correlation_id,
        }
    }
}
