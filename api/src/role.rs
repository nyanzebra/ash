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

/// Reads back the definition of a role: the text an admin sent, so it can be
/// edited and sent again. Empty if the role has none (its file was put on the
/// server by hand and authd cannot see it, or the role has no definition).
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Get {
    pub correlation_id: CorrelationId,
    pub role: Role,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct GetAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Definition, crate::Reason>,
}

/// A role's definition.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Definition {
    /// At most [`MAX_TEMPLATE_LEN`] bytes, checked before anything is allocated.
    #[bound(32768)]
    pub template: Vec<u8>,
}

/// Checks a definition exactly as the server would when it is defined, and
/// **changes nothing**: no file is written, no role is made.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Validate {
    pub correlation_id: CorrelationId,
    pub role: Role,
    /// At most [`MAX_TEMPLATE_LEN`] bytes, checked before anything is allocated.
    #[bound(32768)]
    pub template: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct ValidateAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Diagnostics, crate::Reason>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Severity {
    /// The server would refuse the definition.
    Error,
    /// It would be accepted, and something is probably not meant.
    Warning,
}

/// What is wrong with a definition, and where: a byte range of the text (UTF-8
/// offsets, `start <= end <= len`).
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Diagnostic {
    pub severity: Severity,
    pub start: u32,
    pub end: u32,
    pub message: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Diagnostics {
    /// At most [`MAX_DIAGNOSTICS`], checked before anything is allocated.
    #[bound(64)]
    pub items: Vec<Diagnostic>,
}

/// The most a [`Diagnostics`] holds: the first problems are the ones to fix.
pub const MAX_DIAGNOSTICS: usize = 64;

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
    Get(Get),
    Validate(Validate),
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Response {
    AddAck(AddAck),
    RemoveAck(RemoveAck),
    ListAck(ListAck),
    GetAck(GetAck),
    ValidateAck(ValidateAck),
}

impl Request {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Request::Add(req) => req.correlation_id,
            Request::Remove(req) => req.correlation_id,
            Request::List(req) => req.correlation_id,
            Request::Get(req) => req.correlation_id,
            Request::Validate(req) => req.correlation_id,
        }
    }
}

impl Response {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Response::AddAck(resp) => resp.correlation_id,
            Response::RemoveAck(resp) => resp.correlation_id,
            Response::ListAck(resp) => resp.correlation_id,
            Response::GetAck(resp) => resp.correlation_id,
            Response::ValidateAck(resp) => resp.correlation_id,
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
