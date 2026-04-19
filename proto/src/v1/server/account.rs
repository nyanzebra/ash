use crate::{
    Decode, Encode,
    v1::{CorrelationId, Id, Response, Role, Token},
};

#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Encode, Decode)]
pub struct AccountId(Id);

impl AccountId {
    pub fn new() -> Self {
        Self(Id::new())
    }
}

impl From<Id> for AccountId {
    fn from(value: Id) -> Self {
        Self(value)
    }
}

impl From<AccountId> for Id {
    fn from(value: AccountId) -> Self {
        value.0
    }
}

#[derive(Debug, Encode, Decode)]
pub struct Account {
    pub email: String,
    pub role: Role,
}

#[derive(Debug, Encode, Decode)]
pub struct Add {
    pub correlation_id: CorrelationId,
    pub account: Account,
}

#[derive(Debug, Encode, Decode)]
pub struct SavedInfo {
    pub id: AccountId,
    pub token: Token,
}

#[derive(Debug, Encode, Decode)]
pub struct AddAck {
    pub correlation_id: CorrelationId,
    pub response: Response<SavedInfo>,
}

#[derive(Debug, Encode, Decode)]
pub struct Remove {
    pub correlation_id: CorrelationId,
    pub id: AccountId,
}

#[derive(Debug, Encode, Decode)]
pub struct RemoveAck {
    pub correlation_id: CorrelationId,
    pub response: Response<()>,
}
