//! `authd`'s side of `ash-priv`: telling it what a removal takes away, what a
//! role is allowed, and asking what a role file says.

use std::path::PathBuf;

use api::{
    AccountId, RequestId, Role,
    privileged::{Refusal, Request, Response, UnixUser, manage},
    rpc::Call,
};

use crate::error::PrivError;

/// What a successful request takes away from the host.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Removal {
    Account(AccountId),
    Role(Role),
    AccountRoles(AccountId, Vec<Role>),
}

/// The caller's end of a connection: it sends requests and receives responses.
type Calls = ipc::Channel<Request, Response>;

/// Talks to `ash-priv` on its `authd` socket.
#[derive(Clone, Debug)]
pub(crate) struct AshPriv {
    socket: PathBuf,
}

impl AshPriv {
    pub(crate) fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    /// Makes one call: one connection is one request.
    pub(crate) async fn call<T>(&self, call: T) -> Result<T::Reply, PrivError>
    where
        T: Call<Request = manage::Request, Response = manage::Response, Error = Refusal>,
    {
        let mut channel = Calls::connect(&self.socket).await?;
        channel.send(&Request::Manage(call.request()), None).await?;
        let (response, _) = channel.recv().await?;
        match response {
            Response::Manage(answer) => match T::reply(answer.clone()) {
                Some(done) => done.map_err(PrivError::Refused),
                None => Err(PrivError::Unexpected(Response::Manage(answer))),
            },
            Response::Refused(refusal) => Err(PrivError::Refused(refusal)),
            other => Err(PrivError::Unexpected(other)),
        }
    }

    /// Has `ash-priv` lock the Unix users that went with `removal`, and
    /// returns them.
    pub(crate) async fn remove(
        &self,
        removal: &Removal,
        request_id: RequestId,
    ) -> Result<Vec<UnixUser>, PrivError> {
        match removal {
            Removal::Account(account_id) => {
                self.call(manage::RemoveAccount {
                    request_id,
                    account_id: *account_id,
                })
                .await
            }
            Removal::Role(role) => {
                self.call(manage::RemoveRole {
                    request_id,
                    role: role.clone(),
                })
                .await
            }
            Removal::AccountRoles(account_id, roles) => {
                let mut users = vec![];
                for role in roles {
                    users.extend(
                        self.call(manage::RemoveAccountRole {
                            request_id,
                            account_id: *account_id,
                            role: role.clone(),
                        })
                        .await?,
                    );
                }
                Ok(users)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use api::role::Template;
    use tokio::{net::UnixListener, task::JoinHandle};

    use super::*;

    fn id() -> RequestId {
        RequestId::from(77u128)
    }

    /// A fake `ash-priv` that answers once with `answer`.
    fn serve(dir: &Path, answer: Response) -> (PathBuf, JoinHandle<Request>) {
        let socket = dir.join("priv.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut channel = ipc::Channel::<Response, Request>::new(stream);
            let (request, _) = channel.recv().await.unwrap();
            channel.send(&answer, None).await.unwrap();
            request
        });
        (socket, task)
    }

    fn removed(users: Vec<UnixUser>) -> Response {
        Response::Manage(manage::RemoveRole::respond(Ok(users)))
    }

    #[tokio::test]
    async fn removals_return_the_locked_users_and_carry_the_request_id() {
        let dir = tempfile::tempdir().unwrap();
        let users = vec![UnixUser::from("ash-1"), UnixUser::from("ash-2")];
        let (socket, task) = serve(dir.path(), removed(users.clone()));
        let removal = Removal::Role(Role::from("ro"));
        assert_eq!(
            AshPriv::new(socket).remove(&removal, id()).await.unwrap(),
            users
        );
        assert_eq!(
            task.await.unwrap(),
            Request::Manage(
                manage::RemoveRole {
                    request_id: id(),
                    role: "ro".into()
                }
                .request()
            )
        );
    }

    #[tokio::test]
    async fn refusals_are_errors() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, _task) = serve(dir.path(), Response::Refused(Refusal::InvalidRole));
        let removal = Removal::Role(Role::from("ro"));
        let err = AshPriv::new(socket)
            .remove(&removal, id())
            .await
            .unwrap_err();
        assert!(
            matches!(err, PrivError::Refused(Refusal::InvalidRole)),
            "{err}"
        );
    }

    #[tokio::test]
    async fn an_unexpected_answer_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, _task) = serve(dir.path(), Response::Exited { status: 0 });
        let removal = Removal::Account(AccountId::from(7u128));
        let err = AshPriv::new(socket)
            .remove(&removal, id())
            .await
            .unwrap_err();
        assert!(matches!(err, PrivError::Unexpected(_)), "{err}");
    }

    #[tokio::test]
    async fn the_answer_to_another_call_is_an_error_too() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, _task) = serve(
            dir.path(),
            Response::Manage(manage::DefineRole::respond(Ok(()))),
        );
        let removal = Removal::Role(Role::from("ro"));
        let err = AshPriv::new(socket)
            .remove(&removal, id())
            .await
            .unwrap_err();
        assert!(matches!(err, PrivError::Unexpected(_)), "{err}");
    }

    #[tokio::test]
    async fn a_definition_is_sent_and_confirmed() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, task) = serve(
            dir.path(),
            Response::Manage(manage::DefineRole::respond(Ok(()))),
        );
        let template: Template = b"role = \"ro\"".to_vec().try_into().unwrap();
        AshPriv::new(socket)
            .call(manage::DefineRole {
                request_id: id(),
                role: "ro".into(),
                template: template.clone(),
            })
            .await
            .unwrap();
        assert_eq!(
            task.await.unwrap(),
            Request::Manage(
                manage::DefineRole {
                    request_id: id(),
                    role: "ro".into(),
                    template,
                }
                .request()
            )
        );
    }

    #[tokio::test]
    async fn a_refused_definition_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, _task) = serve(
            dir.path(),
            Response::Manage(manage::DefineRole::respond(Err(Refusal::InvalidRoleFile))),
        );
        let err = AshPriv::new(socket)
            .call(manage::DefineRole {
                request_id: id(),
                role: "ro".into(),
                template: Template::default(),
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, PrivError::Refused(Refusal::InvalidRoleFile)),
            "{err}"
        );
    }

    #[tokio::test]
    async fn an_unreachable_ash_priv_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let ash_priv = AshPriv::new(dir.path().join("none.sock"));
        let removal = Removal::Account(AccountId::from(7u128));
        assert!(matches!(
            ash_priv.remove(&removal, id()).await,
            Err(PrivError::Ipc(_))
        ));
    }
}
