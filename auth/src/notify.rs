//! `authd`'s side of `ash-notify`: handing it an invite to send. `authd` has
//! the CA keys and stays offline, `ash-notify` has the network and the provider
//! secrets.

use std::{path::PathBuf, time::Duration};

use api::{
    CorrelationId, Secret,
    notify::{Deliver, Refusal, Request, Response},
    provider::Provider,
};

/// `ash-notify` gives a provider 10 seconds, this leaves room for it.
const TIMEOUT: Duration = Duration::from_secs(20);

/// Why an invite was not sent. The texts are shown to the admin, none of them
/// holds the invite or the address.
#[derive(Debug, thiserror::Error)]
pub(crate) enum NotifyError {
    #[error("ash-notify is not reachable")]
    Unreachable,

    #[error("ash-notify did not answer in time")]
    Timeout,

    #[error("{0}")]
    Refused(Refusal),

    #[error("ash-notify gave an unexpected answer")]
    Unexpected,
}

/// The caller's end of a connection: it sends requests and receives responses.
type Calls = ipc::Channel<Request, Response>;

#[derive(Clone, Debug)]
pub(crate) struct Notify {
    socket: PathBuf,
    timeout: Duration,
}

impl Notify {
    pub(crate) fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            timeout: TIMEOUT,
        }
    }

    /// Has `ash-notify` send `invite` to the person `provider` reaches. Once:
    /// a second try could put the token in front of its reader twice.
    pub(crate) async fn deliver(
        &self,
        provider: Provider,
        invite: Secret,
        expires_at: u64,
        fingerprint: String,
    ) -> Result<(), NotifyError> {
        let correlation_id = CorrelationId::generate();
        let request = Request::Deliver(Deliver {
            correlation_id,
            provider,
            invite,
            expires_at,
            fingerprint,
        });
        let exchange = async {
            let mut channel = Calls::connect(&self.socket)
                .await
                .map_err(|_| NotifyError::Unreachable)?;
            channel
                .send(&request, None)
                .await
                .map_err(|_| NotifyError::Unreachable)?;
            channel.recv().await.map_err(|_| NotifyError::Unexpected)
        };
        let (response, _) = tokio::time::timeout(self.timeout, exchange)
            .await
            .map_err(|_| NotifyError::Timeout)??;
        match response {
            Response::Delivered { correlation_id: id } if id == correlation_id => Ok(()),
            Response::Refused {
                correlation_id: id,
                refusal,
            } if id == correlation_id => Err(NotifyError::Refused(refusal)),
            _ => Err(NotifyError::Unexpected),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use api::provider::Kind;
    use tokio::{net::UnixListener, task::JoinHandle};

    use super::*;

    /// A fake `ash-notify` that answers once, with what `answer` makes of the
    /// request (so it can echo the correlation id), and returns the request.
    fn serve(
        dir: &Path,
        answer: impl FnOnce(&Request) -> Option<Response> + Send + 'static,
    ) -> (PathBuf, JoinHandle<Request>) {
        let socket = dir.join("notify.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut channel = ipc::Channel::<Response, Request>::new(stream);
            let (request, _) = channel.recv().await.unwrap();
            match answer(&request) {
                Some(response) => channel.send(&response, None).await.unwrap(),
                // never answers, until the caller gives up
                None => tokio::time::sleep(Duration::from_secs(30)).await,
            }
            request
        });
        (socket, task)
    }

    fn provider() -> Provider {
        Provider::new(Kind::Ntfy, "bob-topic-1").unwrap()
    }

    async fn deliver(notify: &Notify) -> Result<(), NotifyError> {
        notify
            .deliver(
                provider(),
                Secret::from("ash-invite:v1:canary"),
                1_700_000_600,
                "AB:CD".into(),
            )
            .await
    }

    mod answers {
        use super::*;

        #[tokio::test]
        async fn delivered() {
            let dir = tempfile::tempdir().unwrap();
            let (socket, task) = serve(dir.path(), |request| {
                Some(Response::Delivered {
                    correlation_id: request.correlation_id(),
                })
            });
            deliver(&Notify::new(socket)).await.unwrap();

            let Request::Deliver(sent) = task.await.unwrap() else {
                panic!("a delivery was asked for");
            };
            assert_eq!(sent.provider, provider());
            assert_eq!(sent.invite.expose(), "ash-invite:v1:canary");
            assert_eq!(
                (sent.expires_at, sent.fingerprint.as_str()),
                (1_700_000_600, "AB:CD")
            );
        }

        #[tokio::test]
        async fn refused_with_a_reason_that_is_safe_to_show() {
            let dir = tempfile::tempdir().unwrap();
            let (socket, _task) = serve(dir.path(), |request| {
                Some(Response::Refused {
                    correlation_id: request.correlation_id(),
                    refusal: Refusal::NotEnabled,
                })
            });
            let err = deliver(&Notify::new(socket)).await.unwrap_err();
            assert!(
                matches!(err, NotifyError::Refused(Refusal::NotEnabled)),
                "{err}"
            );
            let shown = err.to_string();
            assert!(
                !shown.contains("canary") && !shown.contains("bob-topic"),
                "{shown}"
            );
        }
    }

    mod errors {
        use super::*;

        #[tokio::test]
        async fn an_answer_to_another_request() {
            let dir = tempfile::tempdir().unwrap();
            let (socket, _task) = serve(dir.path(), |_| {
                Some(Response::Delivered {
                    correlation_id: CorrelationId::from(1),
                })
            });
            let err = deliver(&Notify::new(socket)).await.unwrap_err();
            assert!(matches!(err, NotifyError::Unexpected), "{err}");
        }

        #[tokio::test]
        async fn the_wrong_kind_of_answer() {
            let dir = tempfile::tempdir().unwrap();
            let (socket, _task) = serve(dir.path(), |request| {
                Some(Response::Enabled {
                    correlation_id: request.correlation_id(),
                    kinds: vec![],
                })
            });
            let err = deliver(&Notify::new(socket)).await.unwrap_err();
            assert!(matches!(err, NotifyError::Unexpected), "{err}");
        }

        #[tokio::test]
        async fn nobody_listening() {
            let dir = tempfile::tempdir().unwrap();
            let notify = Notify::new(dir.path().join("none.sock"));
            assert!(matches!(
                deliver(&notify).await,
                Err(NotifyError::Unreachable)
            ));
        }

        #[tokio::test]
        async fn an_answer_that_never_comes() {
            let dir = tempfile::tempdir().unwrap();
            let (socket, _task) = serve(dir.path(), |_| None);
            let notify = Notify {
                socket,
                timeout: Duration::from_millis(150),
            };
            assert!(matches!(deliver(&notify).await, Err(NotifyError::Timeout)));
        }
    }
}
