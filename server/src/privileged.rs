//! `ashd`'s side of `ash-priv`: asking it to open a session.

use std::{os::fd::OwnedFd, path::PathBuf};

use api::privileged::{Open, Pid, Request, Response};

use crate::error::OpenError;

/// The caller's end of a connection: it sends requests and receives responses.
type Calls = ipc::Channel<Request, Response>;

/// Talks to `ash-priv` on its `ashd` socket.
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

    /// Asks `ash-priv` to open a session.
    ///
    /// Returns the PTY master and the lease. Keep the lease alive for as long
    /// as the session should run, dropping it ends the session.
    pub(crate) async fn open(&self, open: Open) -> Result<(OwnedFd, Lease), OpenError> {
        let mut channel = Calls::connect(&self.socket).await?;
        channel.send(&Request::Open(open), None).await?;
        match channel.recv().await? {
            (Response::Opened { pid }, Some(master)) => Ok((master, Lease { channel, pid })),
            (Response::Opened { .. }, None) => Err(OpenError::MissingTerminal),
            (Response::Refused(refusal), _) => Err(OpenError::Refused(refusal)),
            (other, _) => Err(OpenError::Unexpected(other)),
        }
    }
}

/// A running session. Dropping it closes the connection and with it the
/// session.
pub(crate) struct Lease {
    channel: Calls,
    pid: Pid,
}

impl Lease {
    pub(crate) fn pid(&self) -> Pid {
        self.pid
    }

    /// Waits for the shell to exit and returns its status. Resolves to `None`
    /// if `ash-priv` went away without saying.
    pub(crate) async fn exited(&mut self) -> Option<i32> {
        match self.channel.recv().await {
            Ok((Response::Exited { status }, _)) => Some(status),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{os::fd::AsFd as _, path::Path};

    use api::{AccountId, privileged::Refusal, session::SessionId, term::Size};
    use tokio::{net::UnixListener, task::JoinHandle};

    use super::*;

    /// A fake `ash-priv` that answers once with `answers`.
    fn serve(dir: &Path, answers: Vec<Response>) -> (PathBuf, JoinHandle<Request>) {
        let socket = dir.join("priv.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut channel = ipc::Channel::<Response, Request>::new(stream);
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
            account_id: AccountId::from(7u128),
            role: "ro".into(),
            session_id: SessionId::from(9u128.to_be_bytes()),
            size: Size { rows: 24, cols: 80 },
        }
    }

    #[tokio::test]
    async fn open_returns_the_terminal_and_a_lease() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, task) = serve(
            dir.path(),
            vec![
                Response::Opened { pid: Pid::new(5) },
                Response::Exited { status: 3 },
            ],
        );
        let (_master, mut lease) = AshPriv::new(socket).open(open()).await.unwrap();
        assert_eq!(lease.pid(), Pid::new(5));
        assert_eq!(lease.exited().await, Some(3));
        drop(lease);
        assert_eq!(task.await.unwrap(), Request::Open(open()));
    }

    #[tokio::test]
    async fn an_unexpected_answer_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, _task) = serve(dir.path(), vec![Response::Exited { status: 0 }]);
        let err = AshPriv::new(socket).open(open()).await.err().unwrap();
        assert!(matches!(err, OpenError::Unexpected(_)), "{err}");
    }

    #[tokio::test]
    async fn refusals_carry_the_reason() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, _task) = serve(dir.path(), vec![Response::Refused(Refusal::InvalidRole)]);
        let err = AshPriv::new(socket).open(open()).await.err().unwrap();
        assert!(
            matches!(err, OpenError::Refused(Refusal::InvalidRole)),
            "{err}"
        );
    }

    #[tokio::test]
    async fn an_unreachable_ash_priv_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let ash_priv = AshPriv::new(dir.path().join("none.sock"));
        assert!(matches!(
            ash_priv.open(open()).await,
            Err(OpenError::Ipc(_))
        ));
    }
}
