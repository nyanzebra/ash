use crate::{AccountId, CorrelationId, Role, session::SessionId};

#[derive(Clone, Debug, Eq, Hash, PartialEq, broto::Encode, broto::Decode)]
pub struct Account {
    pub email: String,
    /// At most 256 roles, checked before anything is allocated.
    #[bound(256)]
    pub roles: Vec<Role>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Add {
    pub correlation_id: CorrelationId,
    pub account: Account,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct AddAck {
    pub correlation_id: CorrelationId,
    pub result: Result<AccountId, crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Get {
    pub correlation_id: CorrelationId,
    pub id: AccountId,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct GetAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Account, crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Remove {
    pub correlation_id: CorrelationId,
    pub id: AccountId,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct RemoveAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Vec<SessionId>, crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct AddRoles {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
    /// At most 256 roles, checked before anything is allocated.
    #[bound(256)]
    pub roles: Vec<Role>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct AddRolesAck {
    pub correlation_id: CorrelationId,
    pub result: Result<(), crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct RemoveRoles {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
    /// At most 256 roles, checked before anything is allocated.
    #[bound(256)]
    pub roles: Vec<Role>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct RemoveRolesAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Vec<SessionId>, crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Request {
    Add(Add),
    AddRoles(AddRoles),
    Get(Get),
    Remove(Remove),
    RemoveRoles(RemoveRoles),
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Response {
    AddAck(AddAck),
    AddRolesAck(AddRolesAck),
    GetAck(GetAck),
    RemoveAck(RemoveAck),
    RemoveRolesAck(RemoveRolesAck),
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

#[cfg(test)]
mod tests {
    use broto::{Decode as _, Encode as _};
    use futures::{executor::block_on, io::Cursor};

    use super::Account;
    use crate::Role;

    fn account(roles: usize) -> Account {
        Account {
            email: "a@example.org".to_owned(),
            roles: (0..roles).map(|n| Role::from(format!("r{n}"))).collect(),
        }
    }

    fn encode(account: &Account) -> broto::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        block_on(account.encode(&mut bytes))?;
        Ok(bytes)
    }

    #[test]
    fn the_most_roles_allowed_round_trip() {
        let bytes = encode(&account(256)).unwrap();
        let decoded = block_on(Account::decode(&mut Cursor::new(bytes))).unwrap();
        assert_eq!(decoded, account(256));
    }

    #[test]
    fn too_many_roles_are_refused_both_ways() {
        assert!(encode(&account(257)).is_err());

        // A peer that does not use our encoder and claims far more than it sends.
        let mut bytes = encode(&account(0)).unwrap();
        let at = bytes.len() - 2;
        bytes[at..].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(block_on(Account::decode(&mut Cursor::new(bytes))).is_err());
    }
}
