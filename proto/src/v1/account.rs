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
pub struct AddRoles {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
    pub roles: Vec<Role>,
}

#[derive(Debug, Encode, Decode)]
pub struct AddRolesAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<()>,
}

#[derive(Debug, Encode, Decode)]
pub struct RemoveRoles {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
    pub roles: Vec<Role>,
}

#[derive(Debug, Encode, Decode)]
pub struct RemoveRolesAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<Vec<SessionId>>,
}

#[derive(Debug, Encode, Decode)]
pub enum Request {
    Add(Add),
    AddRoles(AddRoles),
    Get(Get),
    Remove(Remove),
    RemoveRoles(RemoveRoles),
}

impl Request {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Request::Add(req) => req.correlation_id,
            Request::AddRoles(req) => req.correlation_id,
            Request::Get(req) => req.correlation_id,
            Request::Remove(req) => req.correlation_id,
            Request::RemoveRoles(req) => req.correlation_id,
        }
    }
}

#[derive(Debug, Encode, Decode)]
pub enum Response {
    AddAck(AddAck),
    AddRolesAck(AddRolesAck),
    GetAck(GetAck),
    RemoveAck(RemoveAck),
    RemoveRolesAck(RemoveRolesAck),
}

impl Response {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Response::AddAck(resp) => resp.correlation_id,
            Response::AddRolesAck(resp) => resp.correlation_id,
            Response::GetAck(resp) => resp.correlation_id,
            Response::RemoveAck(resp) => resp.correlation_id,
            Response::RemoveRolesAck(resp) => resp.correlation_id,
        }
    }
}
