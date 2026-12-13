//! Discord: a bot opens a direct message with the person and posts the invite
//! in it. Two calls, `POST /users/@me/channels` and
//! `POST /channels/{id}/messages`. The bot needs a token from a Discord
//! application, and must share a server with the person, who must allow direct
//! messages from that server's members: otherwise Discord refuses (`403`).
//!
//! A message is at most 2000 characters. If the invite and its wording do not
//! fit in one, they are two messages: what to do, then the invite alone. If
//! the invite alone does not fit, nothing is sent.

use api_notify::Refusal;
use ash_types::{provider::Kind, provider::Provider};
use serde_json::{Value, json};
use ureq::Agent;

use crate::{Courier, Result, config, http, message::Message};

/// Discord counts characters, and everything here is ASCII.
const MAX_CONTENT: usize = 2000;

/// Discord wants a descriptive one, in this form, from bots.
const USER_AGENT: &str = "DiscordBot (https://github.com/nyanzebra/ash, 0.1)";

pub struct Discord {
    api: String,
    token: String,
    agent: Agent,
}

impl Discord {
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

    fn call(&self, path: &str, body: &Value) -> std::result::Result<Value, Refusal> {
        let url = format!("{}/{path}", self.api);
        let answer = http::post_json(
            &self.agent,
            &url,
            &format!("Bot {}", self.token),
            Some(USER_AGENT),
            body,
        )?;
        if (200..300).contains(&answer.status) {
            return Ok(answer.json);
        }
        // Discord's own error number (50007: the person does not take DMs) is
        // a number and safe to log, its message text is not needed.
        log::warn!(
            "discord {} failed: {} (code {})",
            path.split('/').next().unwrap_or("?"),
            answer.status,
            answer.json["code"].as_u64().unwrap_or(0)
        );
        Err(Refusal::Failed)
    }

    fn post(&self, channel: &str, content: &str) -> std::result::Result<(), Refusal> {
        self.call(
            &format!("channels/{channel}/messages"),
            &json!({
                "content": content,
                // nothing in the text may ping anybody
                "allowed_mentions": { "parse": [] },
            }),
        )
        .map(|_| ())
    }
}

impl Courier for Discord {
    fn kind(&self) -> Kind {
        Kind::Discord
    }

    fn deliver(&self, to: &Provider, message: &Message<'_>) -> std::result::Result<(), Refusal> {
        let Provider::Discord { user_id } = to else {
            return Err(Refusal::InvalidProvider);
        };

        let whole = message.fenced_body();
        let parts = (whole.len() > MAX_CONTENT).then(|| message.fenced_parts());
        if let Some([_, invite]) = &parts
            && invite.len() > MAX_CONTENT
        {
            return Err(Refusal::TooLong);
        }

        let dm = self.call("users/@me/channels", &json!({ "recipient_id": user_id }))?;
        // A snowflake: digits. It goes into a URL path.
        let channel = dm["id"]
            .as_str()
            .filter(|id| !id.is_empty() && id.len() <= 20 && id.bytes().all(|b| b.is_ascii_digit()))
            .ok_or_else(|| {
                log::warn!("discord gave no usable channel");
                Refusal::Failed
            })?;

        match parts {
            None => self.post(channel, &whole),
            Some(parts) => parts.iter().try_for_each(|part| self.post(channel, part)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{self, body};

    const DM: &str = r#"{"id":"1234567890123456","type":1}"#;
    const SENT: &str = r#"{"id":"1"}"#;

    fn message() -> Message<'static> {
        Message {
            invite: "ash-invite:v1:canary_with_underscores",
            expires_at: 1_700_000_000,
            fingerprint: "AB:CD",
        }
    }

    fn user(id: &str) -> Provider {
        Provider::new(Kind::Discord, id).unwrap()
    }

    async fn send_message(
        discord: Discord,
        to: Provider,
        invite: String,
    ) -> std::result::Result<(), Refusal> {
        tokio::task::spawn_blocking(move || {
            let message = Message {
                invite: &invite,
                ..message()
            };
            discord.deliver(&to, &message)
        })
        .await
        .unwrap()
    }

    async fn send(discord: Discord, to: Provider) -> std::result::Result<(), Refusal> {
        send_message(discord, to, message().invite.to_owned()).await
    }

    mod sends {
        use super::*;

        #[tokio::test]
        async fn opens_a_dm_then_posts_in_it_as_the_bot() {
            let (url, seen) = testing::server(vec![(200, DM), (200, SENT)]).await;
            let discord = Discord::with_token(&url, "bot-secret-1".into());
            send(discord, user("80351110224678912")).await.unwrap();

            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 2);
            assert!(seen[0].starts_with("POST /users/@me/channels HTTP/1.1"));
            assert!(seen[1].starts_with("POST /channels/1234567890123456/messages HTTP/1.1"));
            for request in seen.iter() {
                let lower = request.to_ascii_lowercase();
                assert!(lower.contains("authorization: bot bot-secret-1"));
                assert!(lower.contains("user-agent: discordbot ("), "{request}");
            }
            assert_eq!(body(&seen[0])["recipient_id"], "80351110224678912");
            let post = body(&seen[1]);
            // nothing in the text can ping anyone
            assert_eq!(post["allowed_mentions"]["parse"], json!([]));
            let content = post["content"].as_str().unwrap();
            assert!(content.contains("```\nash-invite:v1:canary_with_underscores\n```"));
            assert!(content.contains("AB:CD"));
        }

        #[tokio::test]
        async fn a_long_invite_goes_as_two_messages_the_invite_alone_in_the_second() {
            let (url, seen) = testing::server(vec![(200, DM), (200, SENT), (200, SENT)]).await;
            let invite = format!("ash-invite:v1:{}", "A".repeat(1700));
            send_message(
                Discord::with_token(&url, "t".into()),
                user("80351110224678912"),
                invite.clone(),
            )
            .await
            .unwrap();

            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 3);
            let (first, second) = (body(&seen[1]), body(&seen[2]));
            let (first, second) = (
                first["content"].as_str().unwrap(),
                second["content"].as_str().unwrap(),
            );
            assert!(!first.contains(&invite));
            assert!(first.contains("AB:CD"));
            assert_eq!(second, format!("```\n{invite}\n```\n"));
            assert!(first.len() <= MAX_CONTENT && second.len() <= MAX_CONTENT);
        }
    }

    mod fails_without_leaking {
        use super::*;

        #[tokio::test]
        async fn when_discord_says_no() {
            // 50007: cannot send messages to this user (DMs closed)
            for (status, reply) in [
                (
                    403,
                    r#"{"code":50007,"message":"Cannot send messages to this user"}"#,
                ),
                (401, r#"{"message":"401: Unauthorized","code":0}"#),
                (404, r#"{"code":10013,"message":"Unknown User"}"#),
                (429, r#"{"retry_after":1.0}"#),
                (500, ""),
            ] {
                let (url, seen) = testing::always(status, reply).await;
                let result = send(
                    Discord::with_token(&url, "t".into()),
                    user("80351110224678912"),
                )
                .await;
                assert_eq!(result, Err(Refusal::Failed), "{status}");
                assert_eq!(
                    seen.lock().unwrap().len(),
                    1,
                    "nothing is posted after {status}"
                );
            }
        }

        #[tokio::test]
        async fn when_the_post_fails_after_the_dm_opened() {
            let (url, seen) = testing::server(vec![(200, DM), (403, r#"{"code":50007}"#)]).await;
            let result = send(
                Discord::with_token(&url, "t".into()),
                user("80351110224678912"),
            )
            .await;
            assert_eq!(result, Err(Refusal::Failed));
            assert_eq!(seen.lock().unwrap().len(), 2);
        }

        #[tokio::test]
        async fn when_the_second_of_two_messages_fails() {
            let (url, seen) = testing::server(vec![(200, DM), (200, SENT), (500, "")]).await;
            let invite = format!("ash-invite:v1:{}", "A".repeat(1700));
            let result = send_message(
                Discord::with_token(&url, "t".into()),
                user("80351110224678912"),
                invite,
            )
            .await;
            assert_eq!(result, Err(Refusal::Failed));
            assert_eq!(seen.lock().unwrap().len(), 3);
        }

        #[tokio::test]
        async fn when_it_gives_no_usable_channel() {
            for reply in [
                r#"{}"#,
                r#"{"id":""}"#,
                r#"{"id":"12/../x"}"#,
                r#"{"id":12345}"#,
                r#"{"id":"123456789012345678901"}"#,
            ] {
                let (url, seen) = testing::always(200, reply).await;
                let result = send(
                    Discord::with_token(&url, "t".into()),
                    user("80351110224678912"),
                )
                .await;
                assert_eq!(result, Err(Refusal::Failed), "{reply}");
                assert_eq!(seen.lock().unwrap().len(), 1, "{reply}");
            }
        }

        #[tokio::test]
        async fn an_invite_that_does_not_fit_even_alone_is_not_sent() {
            let (url, seen) = testing::always(200, DM).await;
            let result = send_message(
                Discord::with_token(&url, "t".into()),
                user("80351110224678912"),
                "A".repeat(2000),
            )
            .await;
            assert_eq!(result, Err(Refusal::TooLong));
            assert!(seen.lock().unwrap().is_empty(), "nothing was sent");
        }

        #[tokio::test]
        async fn when_it_redirects_nothing_is_followed() {
            let (url, seen) = testing::always(302, "").await;
            let result = send(
                Discord::with_token(&url, "bot-s".into()),
                user("80351110224678912"),
            )
            .await;
            assert_eq!(result, Err(Refusal::Failed));
            assert_eq!(seen.lock().unwrap().len(), 1);
        }

        #[tokio::test]
        async fn when_nobody_listens() {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            drop(listener);
            let result = send(
                Discord::with_token(&url, "t".into()),
                user("80351110224678912"),
            )
            .await;
            assert_eq!(result, Err(Refusal::Failed));
        }

        #[tokio::test]
        async fn another_kind_of_provider_is_not_a_discord_user() {
            let (url, _) = testing::always(200, DM).await;
            let email = Provider::new(Kind::Email, "a@example.com").unwrap();
            let result = send(Discord::with_token(&url, "t".into()), email).await;
            assert_eq!(result, Err(Refusal::InvalidProvider));
        }
    }
}
