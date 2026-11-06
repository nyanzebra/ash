//! The invite: how an admin hands a new user (or admin) everything needed to
//! enrol, as one opaque string.
//!
//! `ash-invite:v1:<base64url-no-padding(json)>`. It carries the one-time token,
//! which is a bearer secret, so it is only ever read from a file, stdin or a
//! prompt, never from the command line.

use std::fmt;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};

use crate::tls;

const PREFIX: &str = "ash-invite:";
const VERSION: &str = "v1";

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct Invite {
    /// `host:port` of the authd TLS listener.
    pub authd: String,
    /// `host:port` of ashd, when the issuer knows it.
    pub ashd: Option<String>,
    pub token: String,
    /// Unix seconds, the token is useless afterwards.
    pub expires_at: u64,
    /// PEM text of the root CA, the only trust anchor for enrolment.
    pub root_ca: String,
}

// The token is a secret, keep it out of logs and panics.
impl fmt::Debug for Invite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invite")
            .field("authd", &self.authd)
            .field("ashd", &self.ashd)
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum InviteError {
    #[error("not an ash invite (it must start with `{PREFIX}`)")]
    Prefix,
    #[error("unsupported invite version `{0}` (this client understands `{VERSION}`)")]
    Version(String),
    #[error("invite is not valid base64")]
    Base64,
    #[error("invite content is malformed: {0}")]
    Json(String),
    #[error("invite is invalid: {0}")]
    Invalid(String),
    #[error("invite has expired, ask for a new one")]
    Expired,
}

impl Invite {
    /// Parses and validates `text` as of `now` (Unix seconds). Whitespace
    /// anywhere in the text (line wrapping from mail or chat) is ignored.
    pub fn parse(text: &str, now: u64) -> Result<Self, InviteError> {
        let text: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        let rest = text.strip_prefix(PREFIX).ok_or(InviteError::Prefix)?;
        let (version, payload) = rest.split_once(':').unwrap_or((rest, ""));
        if version != VERSION {
            return Err(InviteError::Version(version.chars().take(16).collect()));
        }
        let json = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| InviteError::Base64)?;
        let invite: Self =
            serde_json::from_slice(&json).map_err(|e| InviteError::Json(e.to_string()))?;
        invite.validate(now)?;
        Ok(invite)
    }

    fn validate(&self, now: u64) -> Result<(), InviteError> {
        let invalid = |why: &str| Err(InviteError::Invalid(why.to_owned()));
        if tls::split_host_port(&self.authd).is_err() {
            return invalid("authd is not a host:port address");
        }
        if self
            .ashd
            .as_deref()
            .is_some_and(|a| tls::split_host_port(a).is_err())
        {
            return invalid("ashd is not a host:port address");
        }
        if self.token.is_empty() {
            return invalid("token is empty");
        }
        if tls::certs_from_pem(self.root_ca.as_bytes()).is_err() {
            return invalid("root_ca holds no certificate");
        }
        if self.expires_at <= now {
            return Err(InviteError::Expired);
        }
        Ok(())
    }

    /// The single-string form that `parse` reads.
    pub fn format(&self) -> String {
        let json = serde_json::to_vec(self).expect("an invite always serialises");
        format!("{PREFIX}{VERSION}:{}", URL_SAFE_NO_PAD.encode(json))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use rcgen::{CertificateParams, KeyPair};

    use super::*;

    pub(crate) fn root_pem() -> String {
        let key = KeyPair::generate().unwrap();
        CertificateParams::new(vec![])
            .unwrap()
            .self_signed(&key)
            .unwrap()
            .pem()
    }

    pub(crate) fn invite(now: u64) -> Invite {
        Invite {
            authd: "authd.example.com:7000".to_owned(),
            ashd: Some("[::1]:2222".to_owned()),
            token: "s3cret".to_owned(),
            expires_at: now + 600,
            root_ca: root_pem(),
        }
    }

    fn encode(json: &str) -> String {
        format!("{PREFIX}{VERSION}:{}", URL_SAFE_NO_PAD.encode(json))
    }

    #[test]
    fn round_trip() {
        let invite = invite(1000);
        let text = invite.format();
        assert!(text.starts_with("ash-invite:v1:"));
        assert!(!text.contains('='), "no padding");
        assert_eq!(Invite::parse(&text, 1000).unwrap(), invite);
        // wrapped lines and surrounding whitespace are fine
        let wrapped = format!("  {}\n{}\n", &text[..40], &text[40..]);
        assert_eq!(Invite::parse(&wrapped, 1000).unwrap(), invite);
    }

    #[test]
    fn missing_ashd_is_allowed() {
        let mut with_null = invite(1000);
        with_null.ashd = None;
        assert!(with_null.format().len() > 20);
        assert_eq!(Invite::parse(&with_null.format(), 1000).unwrap().ashd, None);
        let json = serde_json::json!({
            "authd": "a:1", "token": "t", "expires_at": 2000, "root_ca": root_pem(),
        });
        assert_eq!(
            Invite::parse(&encode(&json.to_string()), 1000)
                .unwrap()
                .ashd,
            None
        );
    }

    #[test]
    fn rejects_bad_prefix() {
        let text = invite(1000).format();
        assert_eq!(Invite::parse("", 1), Err(InviteError::Prefix));
        assert_eq!(
            Invite::parse(&text.replace("ash-invite", "ssh-invite"), 1000),
            Err(InviteError::Prefix)
        );
    }

    #[test]
    fn rejects_unknown_version() {
        let text = invite(1000).format().replace(":v1:", ":v2:");
        assert_eq!(
            Invite::parse(&text, 1000),
            Err(InviteError::Version("v2".to_owned()))
        );
        assert!(matches!(
            Invite::parse("ash-invite:v1", 1000),
            Err(InviteError::Base64 | InviteError::Json(_))
        ));
        assert!(matches!(
            Invite::parse("ash-invite:", 1000),
            Err(InviteError::Version(_))
        ));
    }

    #[test]
    fn rejects_bad_base64() {
        assert_eq!(
            Invite::parse("ash-invite:v1:***not*base64***", 1000),
            Err(InviteError::Base64)
        );
        // padded or standard-alphabet input is not the documented encoding
        let padded = format!("{}=", invite(1000).format());
        assert!(Invite::parse(&padded, 1000).is_err());
    }

    #[test]
    fn rejects_bad_json() {
        assert!(matches!(
            Invite::parse(&encode("not json"), 1000),
            Err(InviteError::Json(_))
        ));
        assert!(matches!(
            Invite::parse(&encode(r#"{"authd":"a:1"}"#), 1000),
            Err(InviteError::Json(_))
        ));
    }

    #[test]
    fn rejects_expired() {
        let text = invite(1000).format();
        assert_eq!(Invite::parse(&text, 1600), Err(InviteError::Expired));
        assert_eq!(Invite::parse(&text, 5000), Err(InviteError::Expired));
        assert!(Invite::parse(&text, 1599).is_ok());
    }

    #[test]
    fn rejects_invalid_content() {
        let check = |edit: fn(&mut Invite)| {
            let mut invite = invite(1000);
            edit(&mut invite);
            assert!(
                matches!(
                    Invite::parse(&invite.format(), 1000),
                    Err(InviteError::Invalid(_))
                ),
                "{invite:?}"
            );
        };
        check(|i| i.authd = "no-port".to_owned());
        check(|i| i.authd = "host:99999".to_owned());
        check(|i| i.ashd = Some("::1:2222".to_owned()));
        check(|i| i.token.clear());
        check(|i| i.root_ca = "garbage".to_owned());
        check(|i| i.root_ca.clear());
    }

    #[test]
    fn debug_hides_the_token() {
        assert!(!format!("{:?}", invite(1000)).contains("s3cret"));
    }
}
