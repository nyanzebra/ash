//! `authd`'s side of `ash-priv`: telling it what a removal takes away.

use std::path::PathBuf;

use api::{
    AccountId, Role,
    privileged::{AccountRole, Request, Response, UnixUser},
};

use crate::error::RemovalError;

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

    /// Has `ash-priv` lock the Unix users that went with `removal`, and
    /// returns them.
    pub(crate) async fn remove(&self, removal: &Removal) -> Result<Vec<UnixUser>, RemovalError> {
        let requests = match removal {
            Removal::Account(id) => vec![Request::RemoveAccount(*id)],
            Removal::Role(role) => vec![Request::RemoveRole(role.clone())],
            Removal::AccountRoles(id, roles) => roles
                .iter()
                .map(|role| {
                    Request::RemoveAccountRole(AccountRole {
                        account_id: *id,
                        role: role.clone(),
                    })
                })
                .collect(),
        };
        let mut users = vec![];
        for request in requests {
            users.extend(self.call(request).await?);
        }
        Ok(users)
    }

    async fn call(&self, request: Request) -> Result<Vec<UnixUser>, RemovalError> {
        let mut channel = Calls::connect(&self.socket).await?;
        channel.send(&request, None).await?;
        match channel.recv().await? {
            (Response::Removed { users }, _) => Ok(users),
            (Response::Refused(refusal), _) => Err(RemovalError::Refused(refusal)),
            (other, _) => Err(RemovalError::Unexpected(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use api::privileged::Refusal;
    use tokio::{net::UnixListener, task::JoinHandle};

    use super::*;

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

    #[tokio::test]
    async fn removals_return_the_locked_users() {
        let dir = tempfile::tempdir().unwrap();
        let users = vec![UnixUser::from("ash-1"), UnixUser::from("ash-2")];
        let (socket, task) = serve(
            dir.path(),
            Response::Removed {
                users: users.clone(),
            },
        );
        let removal = Removal::Role(Role::from("ro"));
        assert_eq!(AshPriv::new(socket).remove(&removal).await.unwrap(), users);
        assert_eq!(task.await.unwrap(), Request::RemoveRole("ro".into()));
    }

    #[tokio::test]
    async fn refusals_are_errors() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, _task) = serve(dir.path(), Response::Refused(Refusal::InvalidRole));
        let removal = Removal::Role(Role::from("ro"));
        let err = AshPriv::new(socket).remove(&removal).await.unwrap_err();
        assert!(
            matches!(err, RemovalError::Refused(Refusal::InvalidRole)),
            "{err}"
        );
    }

    #[tokio::test]
    async fn an_unexpected_answer_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, _task) = serve(dir.path(), Response::Exited { status: 0 });
        let removal = Removal::Account(AccountId::from(7u128));
        let err = AshPriv::new(socket).remove(&removal).await.unwrap_err();
        assert!(matches!(err, RemovalError::Unexpected(_)), "{err}");
    }

    #[tokio::test]
    async fn an_unreachable_ash_priv_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let ash_priv = AshPriv::new(dir.path().join("none.sock"));
        let removal = Removal::Account(AccountId::from(7u128));
        assert!(matches!(
            ash_priv.remove(&removal).await,
            Err(RemovalError::Ipc(_))
        ));
    }
}
