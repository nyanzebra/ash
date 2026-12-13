//! `ash-notify`: delivers invites to the people they are for.
//!
//! It is the only ash daemon with both network access and provider secrets, and
//! has no CA keys: `authd` (which has them) asks it, over a Unix socket, to send
//! an invite through one of an account's providers, and never goes online
//! itself. Only the providers configured in `config.toml` are enabled.
//!
//! The invite is a bearer secret. It is held in memory for the length of one
//! request, never written down, and neither it nor the address it goes to is in
//! a log or an error: the audit record names the kind and a short hash of the
//! recipient.

use std::{collections::BTreeMap, path::PathBuf, sync::Arc, time::Duration};

use api_notify::{Deliver, Enabled, Refusal, Request, Response};
use ash_types::{RequestId, provider::Kind, provider::Provider};
use aws_lc_rs::digest::{SHA256, digest};
use broto_buff::Call as _;
use log::{error, warn};
use tokio::net::{UnixListener, UnixStream};

mod config;
mod discord;
#[cfg(feature = "email")]
mod email;
mod http;
mod message;
mod ntfy;
mod slack;
#[cfg(test)]
mod testing;

pub use config::Config;
pub use discord::Discord;
#[cfg(feature = "email")]
pub use email::Email;
pub use message::Message;
pub use ntfy::Ntfy;
pub use slack::Slack;

/// How long a peer has to send its request.
const READ_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{}: {reason}", path.display())]
    Config { path: PathBuf, reason: String },

    #[error("{provider} server `{server}`: {reason}")]
    Server {
        provider: &'static str,
        server: String,
        reason: &'static str,
    },

    #[error("email: {reason}")]
    Email { reason: &'static str },

    #[error("`{0}` is configured, but this ash-notify was built without it")]
    NotBuilt(&'static str),

    #[error("`{0}` is not a usable credential name, or there is no such credential")]
    Credential(String),

    #[error("a credential is configured but systemd gave this service none (LoadCredential=)")]
    NoCredentials,
}

pub type Result<T> = std::result::Result<T, Error>;

/// One way of delivering, for one [`Kind`] of provider. Blocking: it runs on a
/// thread of its own.
pub trait Courier: Send + Sync {
    fn kind(&self) -> Kind;

    /// Sends `message` to `to`, once. Never retries, a second attempt could
    /// put the token in front of its reader twice.
    fn deliver(&self, to: &Provider, message: &Message<'_>) -> std::result::Result<(), Refusal>;
}

/// The enabled providers: those that have a table in the config.
pub struct Couriers {
    couriers: BTreeMap<Kind, Arc<dyn Courier>>,
}

impl Couriers {
    pub fn new(couriers: impl IntoIterator<Item = Arc<dyn Courier>>) -> Self {
        Self {
            couriers: couriers
                .into_iter()
                .map(|courier| (courier.kind(), courier))
                .collect(),
        }
    }

    pub fn from_config(config: &Config) -> Result<Self> {
        let mut couriers: Vec<Arc<dyn Courier>> = vec![];
        if let Some(ntfy) = &config.ntfy {
            couriers.push(Arc::new(Ntfy::new(
                &ntfy.server,
                ntfy.token_credential.as_deref(),
            )?));
        }
        if let Some(slack) = &config.slack {
            couriers.push(Arc::new(Slack::new(&slack.api, &slack.token_credential)?));
        }
        if let Some(discord) = &config.discord {
            couriers.push(Arc::new(Discord::new(
                &discord.api,
                &discord.token_credential,
            )?));
        }
        if let Some(email) = &config.email {
            #[cfg(feature = "email")]
            couriers.push(Arc::new(Email::new(email)?));
            #[cfg(not(feature = "email"))]
            {
                let _ = email;
                return Err(Error::NotBuilt("email"));
            }
        }
        Ok(Self::new(couriers))
    }

    fn kinds(&self) -> api_notify::Kinds {
        self.couriers
            .keys()
            .copied()
            .collect::<Vec<_>>()
            .try_into()
            .expect("there are fewer kinds of provider than the bound")
    }

    fn get(&self, kind: Kind) -> Option<Arc<dyn Courier>> {
        self.couriers.get(&kind).cloned()
    }
}

pub struct Server {
    couriers: Couriers,
    /// The Unix user `authd` runs as. It and root may connect.
    authd_uid: u32,
}

impl Server {
    pub fn new(couriers: Couriers, authd_uid: u32) -> Arc<Self> {
        Arc::new(Self {
            couriers,
            authd_uid,
        })
    }

    /// Serves `listener`, one request per connection.
    pub async fn serve(self: Arc<Self>, listener: UnixListener) -> anyhow::Result<()> {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(connection) => connection,
                Err(err) => {
                    error!("accept failed: {err}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            match stream.peer_cred() {
                Ok(cred) if allowed(cred.uid(), self.authd_uid) => {}
                Ok(cred) => {
                    warn!("refused peer with uid {}", cred.uid());
                    continue;
                }
                Err(err) => {
                    warn!("unable to read peer credentials: {err}");
                    continue;
                }
            }
            let server = self.clone();
            tokio::spawn(async move { server.connection(stream).await });
        }
    }

    async fn connection(self: Arc<Self>, stream: UnixStream) {
        let mut channel = ipc::Channel::<Response, Request>::new(stream);
        let request = match tokio::time::timeout(READ_TIMEOUT, channel.recv()).await {
            Ok(Ok((request, _))) => request,
            Ok(Err(err)) => return warn!("bad request: {err}"),
            Err(_) => return warn!("no request within {READ_TIMEOUT:?}"),
        };
        let response = self.handle(request).await;
        if let Err(err) = channel.send(&response, None).await {
            warn!("unable to answer: {err}");
        }
    }

    /// Answers one request.
    pub async fn handle(&self, request: Request) -> Response {
        match request {
            Request::Enabled(_) => Enabled::respond(Ok(self.couriers.kinds())),
            Request::Deliver(deliver) => Deliver::respond(self.deliver(deliver).await),
        }
    }

    async fn deliver(&self, deliver: Deliver) -> std::result::Result<(), Refusal> {
        let Deliver {
            request_id,
            provider,
            invite,
            expires_at,
            fingerprint,
        } = deliver;
        let refuse = Err;

        // Whatever the peer is, what it sent is checked again.
        if provider.validate().is_err() {
            return refuse(Refusal::InvalidProvider);
        }
        let kind = provider.kind();
        let Some(courier) = self.couriers.get(kind) else {
            return refuse(Refusal::NotEnabled);
        };

        let recipient = recipient_hash(provider.value());
        // On record before anything is sent, and nothing is sent if it cannot be.
        if audit(request_id, kind, &recipient, AttemptResult::Attempt).is_err() {
            return refuse(Refusal::Failed);
        }

        let sent = tokio::task::spawn_blocking(move || {
            let message = Message {
                invite: invite.expose(),
                expires_at,
                fingerprint: &fingerprint,
            };
            courier.deliver(&provider, &message)
        })
        .await
        .unwrap_or(Err(Refusal::Failed));

        let result = if sent.is_ok() {
            AttemptResult::Delivered
        } else {
            AttemptResult::Failed
        };
        // The record of the outcome is best effort: the message is out.
        let _ = audit(request_id, kind, &recipient, result);

        sent
    }
}

/// Root and the user of `authd`, nobody else.
pub fn allowed(uid: u32, authd_uid: u32) -> bool {
    uid == 0 || uid == authd_uid
}

/// A short hash of the address: enough to tell two recipients apart in the
/// audit log, not a way to read one out of it.
fn recipient_hash(value: &str) -> String {
    let hash = digest(&SHA256, value.as_bytes());
    hash.as_ref()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

enum AttemptResult {
    Attempt,
    Delivered,
    Failed,
}

fn audit(
    request_id: RequestId,
    kind: Kind,
    recipient: &str,
    result: AttemptResult,
) -> audit_log::Result<()> {
    let kind = kind.name();
    let correlation_id = request_id.to_string();
    match result {
        AttemptResult::Attempt => audit_log::audit!(
            MethodInvocation,
            NotApplicable,
            correlation_id = correlation_id.as_str(),
            principal = "authd",
            method = "notify.send";
            kind = kind,
            recipient = recipient
        ),
        AttemptResult::Delivered => audit_log::audit!(
            MethodInvocation,
            Success,
            correlation_id = correlation_id.as_str(),
            principal = "authd",
            method = "notify.send";
            kind = kind,
            recipient = recipient
        ),
        AttemptResult::Failed => audit_log::audit!(
            MethodInvocation,
            Failure,
            correlation_id = correlation_id.as_str(),
            principal = "authd",
            method = "notify.send";
            kind = kind,
            recipient = recipient
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use ash_types::Secret;

    use super::*;

    /// Records what it was asked and answers with `answer`.
    struct Fake {
        kind: Kind,
        answer: std::result::Result<(), Refusal>,
        sent: Mutex<Vec<(String, String)>>,
    }

    impl Fake {
        fn new(kind: Kind, answer: std::result::Result<(), Refusal>) -> Arc<Self> {
            Arc::new(Self {
                kind,
                answer,
                sent: Mutex::default(),
            })
        }
    }

    impl Courier for Fake {
        fn kind(&self) -> Kind {
            self.kind
        }

        fn deliver(
            &self,
            to: &Provider,
            message: &Message<'_>,
        ) -> std::result::Result<(), Refusal> {
            self.sent
                .lock()
                .unwrap()
                .push((to.value().to_owned(), message.invite.to_owned()));
            self.answer
        }
    }

    fn server(couriers: Vec<Arc<dyn Courier>>) -> Arc<Server> {
        audit_log::init(&Default::default()).unwrap();
        Server::new(Couriers::new(couriers), 1000)
    }

    fn deliver(provider: Provider, invite: &str) -> Request {
        Request::Deliver(Deliver {
            request_id: RequestId::from(7u128),
            provider,
            invite: Secret::from(invite),
            expires_at: 1_700_000_000,
            fingerprint: "AB:CD".into(),
        })
    }

    fn ntfy(topic: &str) -> Provider {
        Provider::new(Kind::Ntfy, topic).unwrap()
    }

    mod delivers {
        use super::*;

        #[tokio::test]
        async fn through_the_courier_of_the_kind() {
            let fake = Fake::new(Kind::Ntfy, Ok(()));
            let other = Fake::new(Kind::Email, Ok(()));
            let server = server(vec![fake.clone(), other.clone()]);

            let response = server.handle(deliver(ntfy("topic-1"), "invite-1")).await;
            assert_eq!(response, Response::Deliver(Ok(())));
            assert_eq!(
                *fake.sent.lock().unwrap(),
                [("topic-1".to_owned(), "invite-1".to_owned())]
            );
            assert!(other.sent.lock().unwrap().is_empty());
        }

        #[tokio::test]
        async fn and_says_why_when_it_could_not() {
            for refusal in [Refusal::TooLong, Refusal::Failed] {
                let server = server(vec![Fake::new(Kind::Ntfy, Err(refusal))]);
                let response = server.handle(deliver(ntfy("topic-1"), "invite-1")).await;
                assert_eq!(response, Response::Deliver(Err(refusal)));
            }
        }
    }

    mod refuses {
        use super::*;

        #[tokio::test]
        async fn a_kind_that_is_not_enabled_and_sends_nothing() {
            let fake = Fake::new(Kind::Email, Ok(()));
            let server = server(vec![fake.clone()]);
            let response = server.handle(deliver(ntfy("topic-1"), "invite-1")).await;
            assert_eq!(response, Response::Deliver(Err(Refusal::NotEnabled)));
            assert!(fake.sent.lock().unwrap().is_empty());
        }

        #[tokio::test]
        async fn a_provider_built_by_hand() {
            let fake = Fake::new(Kind::Ntfy, Ok(()));
            let server = server(vec![fake.clone()]);
            let sneaky = Provider::Ntfy {
                topic: "../admin".into(),
            };
            let response = server.handle(deliver(sneaky, "invite-1")).await;
            assert_eq!(response, Response::Deliver(Err(Refusal::InvalidProvider)));
            assert!(fake.sent.lock().unwrap().is_empty());
        }

        #[test]
        fn peers_other_than_root_and_authd() {
            assert!(allowed(0, 1000));
            assert!(allowed(1000, 1000));
            assert!(!allowed(1001, 1000));
            assert!(!allowed(65534, 1000));
        }
    }

    mod enabled {
        use super::*;

        #[tokio::test]
        async fn lists_the_kinds_that_have_a_courier() {
            let server = server(vec![
                Fake::new(Kind::Ntfy, Ok(())),
                Fake::new(Kind::Email, Ok(())),
            ]);
            let response = server
                .handle(Request::Enabled(Enabled {
                    request_id: RequestId::from(3u128),
                }))
                .await;
            assert_eq!(
                response,
                Response::Enabled(Ok(vec![Kind::Email, Kind::Ntfy].try_into().unwrap()))
            );
        }

        #[tokio::test]
        async fn nothing_when_nothing_is_configured() {
            let server = server(vec![]);
            let response = server
                .handle(Request::Enabled(Enabled {
                    request_id: RequestId::from(3u128),
                }))
                .await;
            assert!(matches!(response, Response::Enabled(Ok(kinds)) if kinds.is_empty()));
        }
    }

    mod audit {
        use super::*;

        #[tokio::test]
        async fn names_the_kind_and_a_hash_and_never_the_invite_or_the_address() {
            let server = server(vec![Fake::new(Kind::Ntfy, Ok(()))]);
            server
                .handle(deliver(
                    ntfy("audit-canary-topic-3d7a"),
                    "audit-canary-invite-3d7a",
                ))
                .await;

            let log = audit_log::read_for_tests();
            assert!(log.contains(r#""method":"notify.send""#));
            assert!(log.contains(r#""kind":"ntfy""#));
            assert!(log.contains(&format!(
                r#""recipient":"{}""#,
                recipient_hash("audit-canary-topic-3d7a")
            )));
            assert!(
                !log.contains("audit-canary"),
                "the invite or the address reached the audit log"
            );
        }

        #[tokio::test]
        async fn the_request_id_is_on_every_record_of_the_delivery() {
            let server = server(vec![Fake::new(Kind::Ntfy, Ok(()))]);
            server
                .handle(deliver(ntfy("rid-topic-4e2f"), "invite"))
                .await;
            let hash = recipient_hash("rid-topic-4e2f");
            let id = format!(r#""correlation_id":"{}""#, RequestId::from(7u128));
            let log = audit_log::read_for_tests();
            let lines = log
                .lines()
                .filter(|l| l.contains(&hash))
                .collect::<Vec<_>>();
            assert_eq!(lines.len(), 2, "{lines:?}");
            assert!(lines.iter().all(|l| l.contains(&id)), "{lines:?}");
        }

        #[tokio::test]
        async fn a_failure_is_recorded_as_one() {
            let server = server(vec![Fake::new(Kind::Ntfy, Err(Refusal::Failed))]);
            server
                .handle(deliver(ntfy("fail-topic-9b1c"), "invite"))
                .await;
            let hash = recipient_hash("fail-topic-9b1c");
            let log = audit_log::read_for_tests();
            let line = log
                .lines()
                .filter(|l| l.contains(&hash))
                .collect::<Vec<_>>();
            assert_eq!(line.len(), 2, "an attempt and its outcome: {line:?}");
            assert!(line[0].contains(r#""result":"not_applicable""#));
            assert!(line[1].contains(r#""result":"failure""#));
        }

        #[test]
        fn the_hash_tells_recipients_apart_and_is_short() {
            assert_ne!(recipient_hash("a"), recipient_hash("b"));
            assert_eq!(recipient_hash("a"), recipient_hash("a"));
            assert_eq!(recipient_hash("a").len(), 16);
        }
    }
}
