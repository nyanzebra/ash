use crate::{Decode, Encode, v1::session::SessionId};

use super::{AccountId, CorrelationId, Role};

#[derive(Debug, Encode, Decode)]
pub struct Add {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
    pub roles: Vec<Role>,
}

#[derive(Debug, Encode, Decode)]
pub struct AddAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<()>,
}

#[derive(Debug, Encode, Decode)]
pub struct Remove {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
    pub roles: Vec<Role>,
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

#[derive(Debug, Encode, Decode)]
pub enum Response {
    AddAck(AddAck),
    RemoveAck(RemoveAck),
}
