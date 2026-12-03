use crate::{CorrelationId, Role, session::SessionId};

/// The most a role definition can be, in bytes. The `bound`s below must say
/// the same: attributes cannot name a constant.
pub const MAX_TEMPLATE_LEN: usize = 32768;

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Add {
    pub correlation_id: CorrelationId,
    pub role: Role,
    /// The role's definition (TOML), at most [`MAX_TEMPLATE_LEN`] bytes,
    /// checked before anything is allocated. Empty: the role's file is
    /// already on the server.
    #[bound(32768)]
    pub template: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct AddAck {
    pub correlation_id: CorrelationId,
    pub result: Result<(), crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Remove {
    pub correlation_id: CorrelationId,
    pub role: Role,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct RemoveAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Vec<SessionId>, crate::Reason>,
}

/// Lists the roles that exist, by name.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct List {
    pub correlation_id: CorrelationId,
}

/// The roles that exist.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Roles {
    /// In alphabetical order. A host has a handful of roles, not thousands.
    #[bound(1024)]
    pub roles: Vec<Role>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct ListAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Roles, crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Request {
    Add(Add),
    Remove(Remove),
    List(List),
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Response {
    AddAck(AddAck),
    RemoveAck(RemoveAck),
    ListAck(ListAck),
}

impl Request {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Request::Add(req) => req.correlation_id,
            Request::Remove(req) => req.correlation_id,
            Request::List(req) => req.correlation_id,
        }
    }
}

impl Response {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Response::AddAck(resp) => resp.correlation_id,
            Response::RemoveAck(resp) => resp.correlation_id,
            Response::ListAck(resp) => resp.correlation_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use broto::{Decode as _, Encode as _};
    use futures::{executor::block_on, io::Cursor};

    use super::Add;
    use crate::{CorrelationId, Role};

    fn add(len: usize) -> Add {
        Add {
            correlation_id: CorrelationId::from(1u128),
            role: Role::from("dev".to_owned()),
            template: vec![b'x'; len],
        }
    }

    #[test]
    fn a_template_of_32_kib_round_trips_and_one_byte_more_does_not() {
        let mut bytes = Vec::new();
        block_on(add(32 * 1024).encode(&mut bytes)).unwrap();
        let decoded = block_on(Add::decode(&mut Cursor::new(bytes))).unwrap();
        assert_eq!(decoded, add(32 * 1024));

        assert!(block_on(add(32 * 1024 + 1).encode(&mut Vec::new())).is_err());
    }
}
