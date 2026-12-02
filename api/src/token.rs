use super::{AccountId, CorrelationId, Role, Token, Ttl, provider::Kind};

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Generate {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
    pub role: Role,
    pub ttl: Ttl,
    pub additional_device: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct GenerateAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Token, crate::Reason>,
}

/// Makes a token like [`Generate`] and sends it, as an invite, to the person
/// through one of the account's providers. The admin never sees the token: the
/// ack says only whether it was delivered. If it could not be, the token is
/// revoked, nothing is left over.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Deliver {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
    pub role: Role,
    pub ttl: Ttl,
    pub additional_device: bool,
    /// Which of the account's providers to use.
    pub kind: Kind,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct DeliverAck {
    pub correlation_id: CorrelationId,
    pub result: Result<(), crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Request {
    Generate(Generate),
    Deliver(Deliver),
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Response {
    GenerateAck(GenerateAck),
    DeliverAck(DeliverAck),
}

impl Request {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Request::Generate(req) => req.correlation_id,
            Request::Deliver(req) => req.correlation_id,
        }
    }
}

impl Response {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Response::GenerateAck(resp) => resp.correlation_id,
            Response::DeliverAck(resp) => resp.correlation_id,
        }
    }
}
