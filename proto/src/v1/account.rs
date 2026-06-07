use crate::{Decode, Encode};

use super::{AccountId, CorrelationId, Role, session::SessionId};

#[derive(Debug, Encode, Decode)]
pub struct Account {
    pub email: String,
    pub roles: Vec<Role>,
}

#[derive(Debug, Encode, Decode)]
pub struct Add {
    pub correlation_id: CorrelationId,
    pub account: Account,
}

#[derive(Debug, Encode, Decode)]
pub struct AddAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<AccountId>,
}

#[derive(Debug, Encode, Decode)]
pub struct Get {
    pub correlation_id: CorrelationId,
    pub id: AccountId,
}

#[derive(Debug, Encode, Decode)]
pub struct GetAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<Account>,
}

#[derive(Debug, Encode, Decode)]
pub struct Remove {
    pub correlation_id: CorrelationId,
    pub id: AccountId,
}

#[derive(Debug, Encode, Decode)]
pub struct RemoveAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<Vec<SessionId>>,
}

#[derive(Debug, Encode, Decode)]
pub enum Request {
    Add(Add),
    Get(Get),
    Remove(Remove),
}

#[derive(Debug, Encode, Decode)]
pub enum Response {
    AddAck(AddAck),
    GetAck(GetAck),
    RemoveAck(RemoveAck),
}
