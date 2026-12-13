//! [ntfy](https://ntfy.sh): an HTTP POST of the message to `<server>/<topic>`.
//!
//! On a public server anyone who knows a topic can read it, so the topic is the
//! secret there; against a server with access control the token is. Either
//! way the invite goes to one person's topic.

use api_notify::Refusal;
use ash_types::{provider::Kind, provider::Provider};
use ureq::Agent;

use crate::{Courier, Result, config, message::Message};

/// What a ntfy server takes as a message (4096 bytes by default). Longer is
/// not sent: a truncated invite is worse than none.
const MAX_BODY: usize = 4096;

pub struct Ntfy {
    server: String,
    token: Option<String>,
    agent: Agent,
}

impl Ntfy {
    pub fn new(server: &str, token_credential: Option<&str>) -> Result<Self> {
        let token = token_credential.map(config::credential).transpose()?;
        Ok(Self::with_token(server, token))
    }

    fn with_token(server: &str, token: Option<String>) -> Self {
        let agent = crate::http::agent();
        Self {
            server: server.trim_end_matches('/').to_owned(),
            token,
            agent,
        }
    }
}

impl Courier for Ntfy {
    fn kind(&self) -> Kind {
        Kind::Ntfy
    }

    fn deliver(&self, to: &Provider, message: &Message<'_>) -> std::result::Result<(), Refusal> {
        let Provider::Ntfy { topic } = to else {
            return Err(Refusal::InvalidProvider);
        };
        // The topic is a URL path segment, `Provider::validate` limits it to
        // characters that cannot change the path.
        let url = format!("{}/{topic}", self.server);
        let body = message.body();
        if body.len() > MAX_BODY {
            return Err(Refusal::TooLong);
        }

        let mut request = self
            .agent
            .post(&url)
            .header("Title", message.title())
            .header("Priority", "high")
            .header("Tags", "key");
        if let Some(token) = &self.token {
            request = request.header("Authorization", format!("Bearer {token}"));
        }
        match request.send(body.as_str()) {
            Ok(response) if response.status().is_success() => Ok(()),
            Ok(response) => {
                log::warn!("ntfy answered {}", response.status());
                Err(Refusal::Failed)
            }
            Err(err) => {
                // The error names the host, never the body or the headers.
                log::warn!("ntfy request failed: {err}");
                Err(Refusal::Failed)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::testing::{self, Seen};

    /// Answers every request with `status` after recording it.
    async fn fake_server(status: u16) -> (String, Seen) {
        testing::always(status, "").await
    }

    fn requests(seen: &Seen) -> String {
        seen.lock().unwrap().join("\n")
    }

    fn message() -> Message<'static> {
        Message {
            invite: "ash-invite:v1:canary-invite",
            expires_at: 1_700_000_000,
            fingerprint: "AB:CD",
        }
    }

    fn topic(name: &str) -> Provider {
        Provider::new(Kind::Ntfy, name).unwrap()
    }

    async fn send(
        ntfy: Ntfy,
        to: Provider,
        message: Message<'static>,
    ) -> std::result::Result<(), Refusal> {
        tokio::task::spawn_blocking(move || ntfy.deliver(&to, &message))
            .await
            .unwrap()
    }

    mod posts {
        use super::*;

        #[tokio::test]
        async fn the_message_to_the_topic_with_the_token() {
            let (url, seen) = fake_server(200).await;
            let ntfy = Ntfy::with_token(&url, Some("tk_secret-1".into()));
            send(ntfy, topic("bob-topic-1"), message()).await.unwrap();

            let request = requests(&seen);
            assert!(
                request.starts_with("POST /bob-topic-1 HTTP/1.1"),
                "{request}"
            );
            let lower = request.to_ascii_lowercase();
            assert!(
                lower.contains("authorization: bearer tk_secret-1"),
                "{request}"
            );
            assert!(lower.contains("title: your ash invite"), "{request}");
            assert!(request.contains("ash-invite:v1:canary-invite"));
            assert!(request.contains("AB:CD"));
        }

        #[tokio::test]
        async fn without_a_token_when_none_is_configured() {
            let (url, seen) = fake_server(200).await;
            send(Ntfy::with_token(&url, None), topic("t-1"), message())
                .await
                .unwrap();
            assert!(
                !requests(&seen)
                    .to_ascii_lowercase()
                    .contains("authorization")
            );
        }

        #[tokio::test]
        async fn under_a_path_prefix() {
            let (url, seen) = fake_server(200).await;
            send(
                Ntfy::with_token(&format!("{url}/ntfy/"), None),
                topic("t-1"),
                message(),
            )
            .await
            .unwrap();
            assert!(requests(&seen).starts_with("POST /ntfy/t-1 "));
        }
    }

    mod fails_without_leaking {
        use super::*;

        #[tokio::test]
        async fn when_the_server_says_no() {
            for status in [401, 403, 404, 429, 500, 503] {
                let (url, _) = fake_server(status).await;
                let result = send(Ntfy::with_token(&url, None), topic("t-1"), message()).await;
                assert_eq!(result, Err(Refusal::Failed), "{status}");
            }
        }

        #[tokio::test]
        async fn when_it_redirects_nothing_is_followed() {
            // a redirect must not carry the token to another host
            let (url, seen) = fake_server(302).await;
            let result = send(
                Ntfy::with_token(&url, Some("tk".into())),
                topic("t-1"),
                message(),
            )
            .await;
            assert_eq!(result, Err(Refusal::Failed));
            assert_eq!(requests(&seen).matches("POST").count(), 1);
        }

        #[tokio::test]
        async fn when_nobody_listens() {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            drop(listener);
            let result = send(Ntfy::with_token(&url, None), topic("t-1"), message()).await;
            assert_eq!(result, Err(Refusal::Failed));
        }

        #[tokio::test]
        async fn a_message_that_does_not_fit_is_not_sent() {
            let (url, seen) = fake_server(200).await;
            let long = "x".repeat(5000);
            let message = Message {
                invite: Box::leak(long.into_boxed_str()),
                expires_at: 1,
                fingerprint: "AB",
            };
            let result = send(Ntfy::with_token(&url, None), topic("t-1"), message).await;
            assert_eq!(result, Err(Refusal::TooLong));
            assert!(requests(&seen).is_empty(), "nothing was sent");
        }

        #[tokio::test]
        async fn another_kind_of_provider_is_not_a_topic() {
            let (url, _) = fake_server(200).await;
            let email = Provider::new(Kind::Email, "a@example.com").unwrap();
            let result = send(Ntfy::with_token(&url, None), email, message()).await;
            assert_eq!(result, Err(Refusal::InvalidProvider));
        }
    }
}
