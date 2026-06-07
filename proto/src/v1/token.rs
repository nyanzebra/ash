use crate::{Decode, Encode};

use super::{AccountId, CorrelationId, Role, Token, Ttl};

#[derive(Debug, Encode, Decode)]
pub struct Generate {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
    pub role: Role,
    pub ttl: Ttl,
}

#[derive(Debug, Encode, Decode)]
pub struct GenerateAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<Token>,
}

#[derive(Debug, Encode, Decode)]
pub enum Request {
    Generate(Generate),
}

#[derive(Debug, Encode, Decode)]
pub enum Response {
    GenerateAck(GenerateAck),
}
