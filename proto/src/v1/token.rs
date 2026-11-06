use super::{AccountId, CorrelationId, Role, Token, Ttl};

#[derive(Debug, broto::Encode, broto::Decode)]
pub struct Generate {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
    pub role: Role,
    pub ttl: Ttl,
    /// Boolean on the wire (0 = false, non-zero = true); `broto` has no `bool` support.
    pub additional_device: u8,
}

#[derive(Debug, broto::Encode, broto::Decode)]
pub struct GenerateAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<Token>,
}

#[derive(Debug, broto::Encode, broto::Decode)]
pub enum Request {
    Generate(Generate),
}

impl Request {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Request::Generate(req) => req.correlation_id,
        }
    }
}

#[derive(Debug, broto::Encode, broto::Decode)]
pub enum Response {
    GenerateAck(GenerateAck),
}

impl Response {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Response::GenerateAck(resp) => resp.correlation_id,
        }
    }
}
