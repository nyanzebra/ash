//! Slack: a bot opens a direct message with the person and posts the invite in
//! it. Two calls, `conversations.open` (scope `im:write`) and
//! `chat.postMessage` (scope `chat:write`). The app needs a bot token
//! (`xoxb-...`) from a Slack app installed in the workspace.
//!
//! Slack answers `200` to a failed call too, with `{"ok": false, "error": ...}`:
//! only `ok` says whether it worked. The message stays in the workspace's
//! history and exports, which is harmless once the invite is used or expired.

use api_notify::Refusal;
use ash_types::{provider::Kind, provider::Provider};
use serde_json::json;
use ureq::Agent;

use crate::{
    Courier, Result, config,
    http::{self, error_code},
    message::Message,
};

/// Slack truncates a longer message, and a truncated invite is worse than none.
const MAX_TEXT: usize = 35_000;

pub struct Slack {
    api: String,
    token: String,
    agent: Agent,
}

impl Slack {
    pub fn new(api: &str, token_credential: &str) -> Result<Self> {
        Ok(Self::with_token(api, config::credential(token_credential)?))
    }

    pub(crate) fn with_token(api: &str, token: String) -> Self {
        Self {
            api: api.trim_end_matches('/').to_owned(),
            token,
            agent: http::agent(),
        }
    }

    /// Calls `method`, and returns what it answered if it worked.
    fn call(
        &self,
        method: &str,
        body: &serde_json::Value,
    ) -> std::result::Result<serde_json::Value, Refusal> {
        let url = format!("{}/{method}", self.api);
        let answer = http::post_json(
            &self.agent,
            &url,
            &format!("Bearer {}", self.token),
            None,
            body,
        )?;
        if answer.status == 200 && answer.json["ok"] == true {
            return Ok(answer.json);
        }
        log::warn!(
            "slack {method} failed: {} ({})",
            answer.status,
            error_code(&answer.json["error"])
        );
        Err(Refusal::Failed)
    }
}

impl Courier for Slack {
    fn kind(&self) -> Kind {
        Kind::Slack
    }

    fn deliver(&self, to: &Provider, message: &Message<'_>) -> std::result::Result<(), Refusal> {
        let Provider::Slack { user_id } = to else {
            return Err(Refusal::InvalidProvider);
        };
        let text = message.fenced_body();
        if text.len() > MAX_TEXT {
            return Err(Refusal::TooLong);
        }

        let opened = self.call("conversations.open", &json!({ "users": user_id }))?;
        // It goes into a request body, not a URL, but it is still only ever an id.
        let channel = opened["channel"]["id"]
            .as_str()
            .filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric()))
            .ok_or_else(|| {
                log::warn!("slack conversations.open gave no usable channel");
                Refusal::Failed
            })?;

        self.call(
            "chat.postMessage",
            &json!({
                "channel": channel,
                "text": text,
                // a link in the message is not fetched and shown by Slack
                "unfurl_links": false,
                "unfurl_media": false,
            }),
        )
        .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{self, body};

    const OPENED: &str = r#"{"ok":true,"channel":{"id":"D069C7QFK"}}"#;
    const POSTED: &str = r#"{"ok":true,"ts":"1.2"}"#;

    fn message() -> Message<'static> {
        Message {
            invite: "ash-invite:v1:canary_with_underscores",
            expires_at: 1_700_000_000,
            fingerprint: "AB:CD",
        }
    }

    fn user(id: &str) -> Provider {
        Provider::new(Kind::Slack, id).unwrap()
    }

    async fn send(slack: Slack, to: Provider) -> std::result::Result<(), Refusal> {
        tokio::task::spawn_blocking(move || slack.deliver(&to, &message()))
            .await
            .unwrap()
    }

    mod sends {
        use super::*;

        #[tokio::test]
        async fn opens_a_dm_then_posts_in_it_with_the_bot_token() {
            let (url, seen) = testing::server(vec![(200, OPENED), (200, POSTED)]).await;
            let slack = Slack::with_token(&url, "xoxb-secret-1".into());
            send(slack, user("U0123ABCD")).await.unwrap();

            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 2);
            assert!(seen[0].starts_with("POST /conversations.open HTTP/1.1"));
            assert!(seen[1].starts_with("POST /chat.postMessage HTTP/1.1"));
            for request in seen.iter() {
                assert!(
                    request
                        .to_ascii_lowercase()
                        .contains("authorization: bearer xoxb-secret-1")
                );
                assert!(request.to_ascii_lowercase().contains("application/json"));
            }
            assert_eq!(body(&seen[0])["users"], "U0123ABCD");
            let post = body(&seen[1]);
            assert_eq!(post["channel"], "D069C7QFK");
            assert_eq!(post["unfurl_links"], false);
            assert_eq!(post["unfurl_media"], false);
            let text = post["text"].as_str().unwrap();
            assert!(text.contains("```\nash-invite:v1:canary_with_underscores\n```"));
            assert!(text.contains("AB:CD"));
        }

        #[tokio::test]
        async fn under_a_path_prefix() {
            let (url, seen) = testing::server(vec![(200, OPENED), (200, POSTED)]).await;
            send(
                Slack::with_token(&format!("{url}/api/"), "t".into()),
                user("U0123ABCD"),
            )
            .await
            .unwrap();
            assert!(seen.lock().unwrap()[0].starts_with("POST /api/conversations.open "));
        }
    }

    mod fails_without_leaking {
        use super::*;

        #[tokio::test]
        async fn when_slack_says_not_ok_with_a_200() {
            for error in [
                "user_not_found",
                "missing_scope",
                "invalid_auth",
                "ratelimited",
            ] {
                let reply: &'static str =
                    Box::leak(format!(r#"{{"ok":false,"error":"{error}"}}"#).into_boxed_str());
                let (url, seen) = testing::always(200, reply).await;
                let result = send(Slack::with_token(&url, "t".into()), user("U0123ABCD")).await;
                assert_eq!(result, Err(Refusal::Failed), "{error}");
                assert_eq!(
                    seen.lock().unwrap().len(),
                    1,
                    "nothing is posted after {error}"
                );
            }
        }

        #[tokio::test]
        async fn when_the_post_fails_after_the_dm_opened() {
            let failed = r#"{"ok":false,"error":"channel_not_found"}"#;
            let (url, seen) = testing::server(vec![(200, OPENED), (200, failed)]).await;
            let result = send(Slack::with_token(&url, "t".into()), user("U0123ABCD")).await;
            assert_eq!(result, Err(Refusal::Failed));
            assert_eq!(seen.lock().unwrap().len(), 2);
        }

        #[tokio::test]
        async fn on_http_errors_and_garbage() {
            for (status, reply) in [(500, ""), (429, "{}"), (200, "not json"), (200, "{}")] {
                let (url, _) = testing::always(status, reply).await;
                let result = send(Slack::with_token(&url, "t".into()), user("U0123ABCD")).await;
                assert_eq!(result, Err(Refusal::Failed), "{status} {reply}");
            }
        }

        #[tokio::test]
        async fn when_it_gives_no_usable_channel() {
            for reply in [
                r#"{"ok":true}"#,
                r#"{"ok":true,"channel":{"id":""}}"#,
                r#"{"ok":true,"channel":{"id":"D1/../x"}}"#,
                r#"{"ok":true,"channel":{"id":7}}"#,
            ] {
                let (url, seen) = testing::always(200, reply).await;
                let result = send(Slack::with_token(&url, "t".into()), user("U0123ABCD")).await;
                assert_eq!(result, Err(Refusal::Failed), "{reply}");
                assert_eq!(seen.lock().unwrap().len(), 1, "{reply}");
            }
        }

        #[tokio::test]
        async fn when_it_redirects_nothing_is_followed() {
            let (url, seen) = testing::always(302, "").await;
            let result = send(Slack::with_token(&url, "xoxb-s".into()), user("U0123ABCD")).await;
            assert_eq!(result, Err(Refusal::Failed));
            assert_eq!(seen.lock().unwrap().len(), 1);
        }

        #[tokio::test]
        async fn when_nobody_listens() {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            drop(listener);
            let result = send(Slack::with_token(&url, "t".into()), user("U0123ABCD")).await;
            assert_eq!(result, Err(Refusal::Failed));
        }

        #[tokio::test]
        async fn a_message_that_does_not_fit_is_not_sent() {
            let (url, seen) = testing::always(200, OPENED).await;
            let long = "x".repeat(40_000);
            let result = tokio::task::spawn_blocking(move || {
                let message = Message {
                    invite: &long,
                    expires_at: 1,
                    fingerprint: "AB",
                };
                Slack::with_token(&url, "t".into()).deliver(&user("U0123ABCD"), &message)
            })
            .await
            .unwrap();
            assert_eq!(result, Err(Refusal::TooLong));
            assert!(seen.lock().unwrap().is_empty(), "nothing was sent");
        }

        #[tokio::test]
        async fn another_kind_of_provider_is_not_a_slack_user() {
            let (url, _) = testing::always(200, OPENED).await;
            let email = Provider::new(Kind::Email, "a@example.com").unwrap();
            let result = send(Slack::with_token(&url, "t".into()), email).await;
            assert_eq!(result, Err(Refusal::InvalidProvider));
        }
    }
}
