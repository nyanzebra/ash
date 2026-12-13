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

use crate::{AccountId, RequestId, Role, session::SessionId, term::Size};

/// What `ashd` asks, and what `authd` asks about the Unix users and the role
/// files, are told apart by who is asking: see `ash-priv`'s sockets.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Request {
    /// From `ashd`, on its socket.
    #[tag(1)]
    Open(Open),
    /// From `authd`, on its own socket.
    #[tag(2)]
    Manage(manage::Request),
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Response {
    /// The shell runs; the PTY master comes with this message.
    #[tag(1)]
    Opened { pid: Pid },
    /// The shell is gone: the status it ended with.
    #[tag(2)]
    Exited { status: i32 },
    /// The request was refused.
    #[tag(3)]
    Refused(Refusal),
    /// The answer to a [`manage`] call.
    #[tag(4)]
    Manage(manage::Response),
}

/// What `ashd` asks for: a shell for an account in a role.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Open {
    /// Made up by `ashd` for this session, and written on the records that
    /// `ash-priv` makes of it.
    pub request_id: RequestId,
    pub account_id: AccountId,
    pub role: Role,
    pub session_id: SessionId,
    pub size: Size,
}

/// What `authd` asks: users and role files. Each call carries the id of the
/// request that `authd` is answering, for the records of `ash-priv`.
pub mod manage {
    use crate::{
        AccountId, RequestId, Role,
        privileged::{Refusal, UnixUser},
        role::{Diagnostics, Template},
        rpc::calls,
    };

    #[calls(Manage, error = Refusal, module = privileged)]
    pub enum Request {
        /// The account no longer exists: locks its users and kills their
        /// processes, homes are purged later.
        #[call(reply = Vec<UnixUser>, audit = Change, who = Server)]
        RemoveAccount {
            request_id: RequestId,
            account_id: AccountId,
        },

        /// The role no longer exists, same for all its users.
        #[call(reply = Vec<UnixUser>, audit = Change, who = Server)]
        RemoveRole { request_id: RequestId, role: Role },

        /// The account lost one role, same for the user of that role.
        #[call(reply = Vec<UnixUser>, audit = Change, who = Server)]
        RemoveAccountRole {
            request_id: RequestId,
            account_id: AccountId,
            role: Role,
        },

        /// Checks a definition and installs it as the file of the role.
        #[call(reply = (), audit = Change, who = Server)]
        DefineRole {
            request_id: RequestId,
            role: Role,
            template: Template,
        },

        /// The text of the file of a role, if it is a trusted one.
        #[call(reply = Template, audit = Read, who = Server)]
        ReadRole { request_id: RequestId, role: Role },

        /// What is wrong with a definition: nothing is stored.
        #[call(reply = Diagnostics, audit = Read, who = Server)]
        CheckRole {
            request_id: RequestId,
            role: Role,
            template: Template,
        },
    }
}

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
    use crate::rpc::Rpc as _;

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
            request_id: RequestId::from(1u128),
            account_id: AccountId::from(7u128),
            role: "ro".into(),
            session_id: SessionId::from(9u128.to_be_bytes()),
            size: Size { rows: 24, cols: 80 },
        }
    }

    #[tokio::test]
    async fn requests_survive_the_wire() {
        let id = RequestId::from(2u128);
        for request in [
            Request::Open(open()),
            manage::RemoveAccount {
                request_id: id,
                account_id: AccountId::from(7u128),
            }
            .request(),
            manage::RemoveRole {
                request_id: id,
                role: "ro".into(),
            }
            .request(),
            manage::DefineRole {
                request_id: id,
                role: "ro".into(),
                template: b"role = \"ro\"".to_vec().try_into().unwrap(),
            }
            .request(),
        ] {
            assert_eq!(roundtrip(request.clone()).await, request);
        }
    }

    #[tokio::test]
    async fn responses_survive_the_wire() {
        for response in [
            Response::Opened { pid: Pid::new(5) },
            Response::Exited { status: 137 },
            Response::Refused(Refusal::UnknownRole),
            manage::RemoveRole::respond(Ok(vec!["ash-1".into(), "ash-2".into()])),
            manage::DefineRole::respond(Ok(())),
            manage::ReadRole::respond(Err(Refusal::UntrustedRoleFile)),
        ] {
            assert_eq!(roundtrip(response.clone()).await, response);
        }
    }

    #[tokio::test]
    async fn the_tags_are_the_wire_format() {
        let mut wire = Vec::new();
        Response::Exited { status: 1 }
            .encode(&mut wire)
            .await
            .unwrap();
        assert_eq!(wire[0], 2);
        let mut wire = Vec::new();
        Request::Open(open()).encode(&mut wire).await.unwrap();
        assert_eq!(wire[0], 1);
    }

    #[test]
    fn a_call_is_found_again_in_its_answer_and_only_there() {
        let answer = manage::RemoveRole::respond(Ok(vec![]));
        assert!(manage::RemoveRole::reply(answer.clone()).is_some());
        assert!(manage::RemoveAccount::reply(answer).is_none());
        assert!(manage::RemoveRole::reply(Response::Exited { status: 0 }).is_none());
    }
}
