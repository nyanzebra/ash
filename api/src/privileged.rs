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

pub use crate::generated::privileged::*;

/// What `authd` asks: users and role files. Generated from `spec/manage.yaml`.
pub use crate::generated::manage;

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

#[cfg(test)]
mod tests {
    use broto::Encode as _;

    use super::*;
    use crate::rpc::Call as _;
    use crate::{AccountId, RequestId, session::SessionId, term::Size};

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
