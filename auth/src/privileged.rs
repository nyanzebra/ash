//! `authd`'s side of `ash-priv`: telling it what a removal takes away, and
//! what a role is allowed.

use std::path::PathBuf;

use api::{
    AccountId, Role,
    privileged::{AccountRole, DefineRole, Request, Response, UnixUser},
    role,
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

    /// Has `ash-priv` lock the Unix users that went with `removal`, and
    /// returns them.
    pub(crate) async fn remove(&self, removal: &Removal) -> Result<Vec<UnixUser>, PrivError> {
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

    /// Has `ash-priv` check and install the definition of `role`.
    pub(crate) async fn define(&self, role: Role, template: Vec<u8>) -> Result<(), PrivError> {
        let mut channel = Calls::connect(&self.socket).await?;
        let request = Request::DefineRole(DefineRole { role, template });
        channel.send(&request, None).await?;
        match channel.recv().await? {
            (Response::Defined, _) => Ok(()),
            (Response::Refused(refusal), _) => Err(PrivError::Refused(refusal)),
            (other, _) => Err(PrivError::Unexpected(other)),
        }
    }

    /// The stored definition of `role`.
    pub(crate) async fn read_role(&self, role: Role) -> Result<Vec<u8>, PrivError> {
        match self.ask(Request::ReadRole(role)).await? {
            Response::RoleText(text) => Ok(text.template),
            other => Err(PrivError::Unexpected(other)),
        }
    }

    /// What is wrong with a definition, without storing it.
    pub(crate) async fn check_role(
        &self,
        role: Role,
        template: Vec<u8>,
    ) -> Result<role::Diagnostics, PrivError> {
        match self
            .ask(Request::CheckRole(DefineRole { role, template }))
            .await?
        {
            Response::Checked(items) => Ok(items),
            other => Err(PrivError::Unexpected(other)),
        }
    }

    async fn ask(&self, request: Request) -> Result<Response, PrivError> {
        let mut channel = Calls::connect(&self.socket).await?;
        channel.send(&request, None).await?;
        match channel.recv().await? {
            (Response::Refused(refusal), _) => Err(PrivError::Refused(refusal)),
            (response, _) => Ok(response),
        }
    }

    async fn call(&self, request: Request) -> Result<Vec<UnixUser>, PrivError> {
        let mut channel = Calls::connect(&self.socket).await?;
        channel.send(&request, None).await?;
        match channel.recv().await? {
            (Response::Removed { users }, _) => Ok(users),
            (Response::Refused(refusal), _) => Err(PrivError::Refused(refusal)),
            (other, _) => Err(PrivError::Unexpected(other)),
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
            matches!(err, PrivError::Refused(Refusal::InvalidRole)),
            "{err}"
        );
    }

    #[tokio::test]
    async fn an_unexpected_answer_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, _task) = serve(dir.path(), Response::Exited { status: 0 });
        let removal = Removal::Account(AccountId::from(7u128));
        let err = AshPriv::new(socket).remove(&removal).await.unwrap_err();
        assert!(matches!(err, PrivError::Unexpected(_)), "{err}");
    }

    #[tokio::test]
    async fn a_definition_is_sent_and_confirmed() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, task) = serve(dir.path(), Response::Defined);
        let ash_priv = AshPriv::new(socket);
        ash_priv
            .define("ro".into(), b"role = \"ro\"".to_vec())
            .await
            .unwrap();
        assert_eq!(
            task.await.unwrap(),
            Request::DefineRole(DefineRole {
                role: "ro".into(),
                template: b"role = \"ro\"".to_vec(),
            })
        );
    }

    #[tokio::test]
    async fn a_refused_definition_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, _task) = serve(dir.path(), Response::Refused(Refusal::InvalidRoleFile));
        let err = AshPriv::new(socket)
            .define("ro".into(), vec![])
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
            ash_priv.remove(&removal).await,
            Err(PrivError::Ipc(_))
        ));
    }
}
