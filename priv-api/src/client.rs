use std::{
    os::fd::OwnedFd,
    path::{Path, PathBuf},
};

use crate::{Error, Open, Request, Response, Result};

/// The caller's end of a connection.
type Calls = ipc::Channel<Request, Response>;

/// `ash-priv`'s end of a connection: it receives requests and sends responses.
pub type PrivChannel = ipc::Channel<Response, Request>;

/// Talks to `ash-priv` on one of its sockets.
#[derive(Clone, Debug)]
pub struct Client {
    socket: PathBuf,
}

impl Client {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// The `ashd` side: asks `ash-priv` to open a session.
    ///
    /// Returns the PTY master and the lease. Keep the lease alive for as long
    /// as the session should run, dropping it ends the session.
    pub async fn open(&self, open: Open) -> Result<(OwnedFd, Lease)> {
        let mut channel = self.call(Request::Open(open)).await?;
        match channel.recv().await? {
            (Response::Opened { pid }, fd) => {
                Ok((fd.ok_or(Error::MissingFd)?, Lease { channel, pid }))
            }
            (Response::Error { reason }, _) => Err(Error::Refused(reason)),
            _ => Err(Error::Unexpected("to an open")),
        }
    }

    /// The `authd` side: the account was removed. Returns the locked users.
    pub async fn remove_account(&self, account_id: &str) -> Result<Vec<String>> {
        let account_id = account_id.to_owned();
        self.remove(Request::RemoveAccount { account_id }).await
    }

    /// The `authd` side: the account lost `role`. Returns the locked users.
    pub async fn remove_account_role(&self, account_id: &str, role: &str) -> Result<Vec<String>> {
        let (account_id, role) = (account_id.to_owned(), role.to_owned());
        self.remove(Request::RemoveAccountRole { account_id, role })
            .await
    }

    /// The `authd` side: the role was removed. Returns the locked users.
    pub async fn remove_role(&self, role: &str) -> Result<Vec<String>> {
        let role = role.to_owned();
        self.remove(Request::RemoveRole { role }).await
    }

    async fn remove(&self, request: Request) -> Result<Vec<String>> {
        let mut channel = self.call(request).await?;
        match channel.recv().await? {
            (Response::Removed { users }, _) => Ok(users),
            (Response::Error { reason }, _) => Err(Error::Refused(reason)),
            _ => Err(Error::Unexpected("to a removal")),
        }
    }

    async fn call(&self, request: Request) -> Result<Calls> {
        let mut channel = Calls::connect(&self.socket).await?;
        channel.send(&request, None).await?;
        Ok(channel)
    }
}

/// A running session. Dropping it closes the connection and with it the
/// session.
pub struct Lease {
    channel: Calls,
    pid: i32,
}

impl Lease {
    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Waits for the shell to exit and returns its status. Resolves to `None`
    /// if `ash-priv` went away without saying.
    pub async fn exited(&mut self) -> Option<i32> {
        match self.channel.recv().await {
            Ok((Response::Exited { status }, _)) => Some(status),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd as _;

    use tokio::net::UnixListener;

    use super::*;

    /// A fake `ash-priv` that answers once with `answers`.
    fn serve(dir: &Path, answers: Vec<Response>) -> (PathBuf, tokio::task::JoinHandle<Request>) {
        let socket = dir.join("priv.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut channel = PrivChannel::new(stream);
            let (request, _) = channel.recv().await.unwrap();
            let (read, _write) = std::os::unix::net::UnixStream::pair().unwrap();
            for answer in answers {
                let fd = matches!(answer, Response::Opened { .. }).then(|| read.as_fd());
                channel.send(&answer, fd).await.unwrap();
            }
            // hold the connection until the client lets go
            let _ = channel.recv().await;
            request
        });
        (socket, task)
    }

    fn open() -> Open {
        Open {
            account_id: "7".into(),
            role: "ro".into(),
            session_id: "9".into(),
            rows: 24,
            cols: 80,
        }
    }

    #[tokio::test]
    async fn open_returns_the_terminal_and_a_lease() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, task) = serve(
            dir.path(),
            vec![Response::Opened { pid: 5 }, Response::Exited { status: 3 }],
        );
        let (_master, mut lease) = Client::new(socket).open(open()).await.unwrap();
        assert_eq!(lease.pid(), 5);
        assert_eq!(lease.exited().await, Some(3));
        drop(lease);
        assert_eq!(task.await.unwrap(), Request::Open(open()));
    }

    #[tokio::test]
    async fn an_unexpected_answer_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, _task) = serve(dir.path(), vec![Response::Exited { status: 0 }]);
        let err = Client::new(socket).open(open()).await.err().unwrap();
        assert!(matches!(err, Error::Unexpected(_)), "{err}");
    }

    #[tokio::test]
    async fn refusals_carry_the_reason() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, _task) = serve(
            dir.path(),
            vec![Response::Error {
                reason: "invalid role".into(),
            }],
        );
        let err = Client::new(socket).open(open()).await.err().unwrap();
        assert!(matches!(err, Error::Refused(reason) if reason == "invalid role"));
    }

    #[tokio::test]
    async fn removals_return_the_locked_users() {
        let dir = tempfile::tempdir().unwrap();
        let users = vec!["ash-1".to_owned(), "ash-2".to_owned()];
        let (socket, task) = serve(
            dir.path(),
            vec![Response::Removed {
                users: users.clone(),
            }],
        );
        let got = Client::new(socket).remove_role("ro").await.unwrap();
        assert_eq!(got, users);
        assert_eq!(
            task.await.unwrap(),
            Request::RemoveRole { role: "ro".into() }
        );
    }

    #[tokio::test]
    async fn an_unreachable_ash_priv_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let client = Client::new(dir.path().join("none.sock"));
        assert!(client.open(open()).await.is_err());
    }
}
