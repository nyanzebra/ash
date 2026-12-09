//! The protocol between `ashd` / `authd` (unprivileged) and `ash-priv` (root).
//!
//! One connection is one request. For [`Request::Open`] it is also the session
//! lease: `ash-priv` answers [`Response::Opened`] together with the PTY master
//! file descriptor (`SCM_RIGHTS`), and the session lives as long as the
//! connection. If `ashd` closes it, or dies, `ash-priv` kills and removes the
//! session. When the shell exits, `ash-priv` sends [`Response::Exited`].
//!
//! Only identifiers cross this boundary, never paths, commands, or
//! environment: `ash-priv` decides all of those itself. The frames and the
//! descriptor passing are the `ipc` crate's.

use derive_more::{AsRef, Constructor, Display, From, Into};

use crate::{AccountId, Role, session::SessionId, term::Size};

/// The tags are the wire format: do not move them.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Request {
    /// From `ashd`, on its socket.
    #[tag(1)]
    Open(Open),
    /// From `authd`, on its own socket: the account no longer exists. Locks
    /// its users and kills their processes, homes are purged later.
    #[tag(2)]
    RemoveAccount(AccountId),
    /// From `authd`: the role no longer exists, same for all its users.
    #[tag(3)]
    RemoveRole(Role),
    /// From `authd`: the account lost one role.
    #[tag(4)]
    RemoveAccountRole(AccountRole),
    /// From `authd`: write the definition of a role, the TOML of
    /// `/etc/ash/roles/<role>.toml`. `ash-priv` checks it exactly as it checks
    /// a file when a session opens, and replaces the file only if it holds.
    #[tag(5)]
    DefineRole(DefineRole),
    /// From `authd`: the definition of a role, as it is on disk.
    #[tag(6)]
    ReadRole(Role),
    /// From `authd`: check a definition as `DefineRole` would, write nothing.
    #[tag(7)]
    CheckRole(DefineRole),
}

/// A role and its definition.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct DefineRole {
    pub role: Role,
    /// At most 32 KiB, checked before anything is allocated.
    #[bound(32768)]
    pub template: Vec<u8>,
}

/// Open a shell for (`account_id`, `role`).
///
/// `ash-priv` trusts nothing in here beyond it being what `ashd` verified from
/// the client certificate, and re-validates the role and clamps the size.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Open {
    pub account_id: AccountId,
    pub role: Role,
    pub session_id: SessionId,
    pub size: Size,
}

/// One role of one account.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct AccountRole {
    pub account_id: AccountId,
    pub role: Role,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Response {
    /// The shell is running, the PTY master is attached to this message.
    #[tag(1)]
    Opened { pid: Pid },
    /// The shell exited, `status` is its exit code or `128 + signal`.
    #[tag(2)]
    Exited { status: i32 },
    /// Answer to a removal: the Unix users that were locked.
    #[tag(3)]
    Removed { users: Vec<UnixUser> },
    #[tag(4)]
    Refused(Refusal),
    /// Answer to [`Request::DefineRole`]: the file is in place.
    #[tag(5)]
    Defined,
    /// Answer to [`Request::ReadRole`].
    #[tag(6)]
    RoleText(RoleText),
    /// Answer to [`Request::CheckRole`].
    #[tag(7)]
    Checked(crate::role::Diagnostics),
}

/// The text of a role's file.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct RoleText {
    /// At most 32 KiB, checked before anything is allocated.
    #[bound(32768)]
    pub template: Vec<u8>,
}

/// The id of the shell process, as `ash-priv` sees it.
#[derive(
    Copy,
    Clone,
    Debug,
    Eq,
    Hash,
    PartialEq,
    Display,
    Constructor,
    From,
    Into,
    broto::Encode,
    broto::Decode,
)]
pub struct Pid(i32);

/// The name of a Unix user `ash-priv` manages.
#[derive(
    Clone,
    Debug,
    Eq,
    Hash,
    PartialEq,
    Display,
    AsRef,
    Constructor,
    From,
    Into,
    broto::Encode,
    broto::Decode,
)]
#[from(String, &str)]
pub struct UnixUser(#[as_ref(str)] String);

/// Why `ash-priv` said no. These are the only reasons that cross the socket,
/// and their text is safe to show: anything else is [`Refusal::Internal`] and
/// stays in `ash-priv`'s log.
#[derive(
    Copy, Clone, Debug, Eq, Hash, PartialEq, thiserror::Error, broto::Encode, broto::Decode,
)]
pub enum Refusal {
    #[error("not allowed on this socket")]
    #[tag(1)]
    NotAllowed,
    #[error("invalid role")]
    #[tag(2)]
    InvalidRole,
    #[error("role is not defined")]
    #[tag(3)]
    UnknownRole,
    #[error("role file is not trusted")]
    #[tag(4)]
    UntrustedRoleFile,
    #[error("role file is not valid")]
    #[tag(5)]
    InvalidRoleFile,
    #[error("the Unix user of this account is not managed by ash")]
    #[tag(6)]
    UnmanagedUser,
    #[error("internal error")]
    #[tag(7)]
    Internal,
}

#[cfg(test)]
mod tests {
    use broto::Encode as _;

    use super::*;

    async fn roundtrip<T>(value: T) -> T
    where
        T: broto::Encode + broto::Decode,
    {
        let mut wire = Vec::new();
        value.encode(&mut wire).await.unwrap();
        T::decode(&mut wire.as_slice()).await.unwrap()
    }

    fn open() -> Open {
        Open {
            account_id: AccountId::from(7u128),
            role: "ro".into(),
            session_id: SessionId::from(9u128.to_be_bytes()),
            size: Size { rows: 24, cols: 80 },
        }
    }

    #[tokio::test]
    async fn requests_survive_the_wire() {
        for request in [
            Request::Open(open()),
            Request::RemoveAccount(AccountId::from(7u128)),
            Request::RemoveRole("ro".into()),
            Request::RemoveAccountRole(AccountRole {
                account_id: AccountId::from(7u128),
                role: "ro".into(),
            }),
            Request::DefineRole(DefineRole {
                role: "ro".into(),
                template: b"role = \"ro\"".to_vec(),
            }),
        ] {
            assert_eq!(roundtrip(request.clone()).await, request);
        }
    }

    #[tokio::test]
    async fn responses_survive_the_wire() {
        for response in [
            Response::Opened { pid: Pid::new(5) },
            Response::Exited { status: 137 },
            Response::Removed {
                users: vec!["ash-1".into(), "ash-2".into()],
            },
            Response::Refused(Refusal::UnknownRole),
            Response::Defined,
        ] {
            assert_eq!(roundtrip(response.clone()).await, response);
        }
    }

    #[tokio::test]
    async fn the_tags_are_the_wire_format() {
        let mut wire = Vec::new();
        Request::RemoveRole("ro".into())
            .encode(&mut wire)
            .await
            .unwrap();
        assert_eq!(wire, [3, 0, 2, b'r', b'o']);
    }
}
