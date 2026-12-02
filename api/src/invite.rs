//! The invite: how an admin hands a new user (or admin) everything needed to
//! enrol, as one opaque string.
//!
//! `ash-invite:v1:<base64url-no-padding(json)>`. It carries the one-time token,
//! which is a bearer secret, so it is only ever read from a file, stdin or a
//! prompt, never from the command line. `authd` builds it, `ash` reads it, and
//! `ash-notify` carries it as an opaque [`Secret`](crate::Secret).
//!
//! This is the format only. What makes an invite acceptable (a reachable
//! `authd`, a real root CA, not expired) is for whoever is about to use it.

use std::fmt;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};

pub const PREFIX: &str = "ash-invite:";
pub const VERSION: &str = "v1";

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

/// Why a string is not an invite.
#[derive(Debug, thiserror::Error)]
pub enum DecodeError {
    #[error("not an ash invite (it must start with `{PREFIX}`)")]
    Prefix,
    #[error("unsupported invite version `{0}` (this build understands `{VERSION}`)")]
    Version(String),
    #[error("invite is not valid base64")]
    Base64,
    #[error("invite content is malformed: {0}")]
    Json(#[from] serde_json::Error),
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

impl Invite {
    /// Reads the single-string form. Whitespace anywhere in the text (line
    /// wrapping from mail or chat) is ignored.
    pub fn decode(text: &str) -> Result<Self, DecodeError> {
        let text: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        let rest = text.strip_prefix(PREFIX).ok_or(DecodeError::Prefix)?;
        let (version, payload) = rest.split_once(':').unwrap_or((rest, ""));
        if version != VERSION {
            return Err(DecodeError::Version(version.chars().take(16).collect()));
        }
        let json = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| DecodeError::Base64)?;
        Ok(serde_json::from_slice(&json)?)
    }

    /// The single-string form that [`Invite::decode`] reads.
    pub fn format(&self) -> String {
        let json = serde_json::to_vec(self).expect("an invite always serialises");
        format!("{PREFIX}{VERSION}:{}", URL_SAFE_NO_PAD.encode(json))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invite() -> Invite {
        Invite {
            authd: "authd.example.com:7000".to_owned(),
            ashd: Some("[::1]:2222".to_owned()),
            token: "invite-canary".to_owned(),
            expires_at: 1600,
            root_ca: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_owned(),
        }
    }

    fn encode(json: &str) -> String {
        format!("{PREFIX}{VERSION}:{}", URL_SAFE_NO_PAD.encode(json))
    }

    mod format {
        use super::*;

        #[test]
        fn round_trips_without_padding() {
            let text = invite().format();
            assert!(text.starts_with("ash-invite:v1:"));
            assert!(!text.contains('='), "no padding");
            assert_eq!(Invite::decode(&text).unwrap(), invite());
        }

        #[test]
        fn wrapped_lines_and_whitespace_are_fine() {
            let text = invite().format();
            let wrapped = format!("  {}\n{}\n", &text[..40], &text[40..]);
            assert_eq!(Invite::decode(&wrapped).unwrap(), invite());
        }

        #[test]
        fn ashd_is_optional() {
            let json = serde_json::json!({
                "authd": "a:1", "token": "t", "expires_at": 2000, "root_ca": "x",
            });
            assert_eq!(
                Invite::decode(&encode(&json.to_string())).unwrap().ashd,
                None
            );
        }

        #[test]
        fn the_token_is_not_in_debug_output() {
            assert!(!format!("{:?}", invite()).contains("canary"));
        }
    }

    mod refuses {
        use super::*;

        #[test]
        fn a_bad_prefix() {
            assert!(matches!(Invite::decode(""), Err(DecodeError::Prefix)));
            let text = invite().format().replace("ash-invite", "ssh-invite");
            assert!(matches!(Invite::decode(&text), Err(DecodeError::Prefix)));
        }

        #[test]
        fn an_unknown_version() {
            let text = invite().format().replace(":v1:", ":v2:");
            assert!(matches!(Invite::decode(&text), Err(DecodeError::Version(v)) if v == "v2"));
            assert!(matches!(
                Invite::decode("ash-invite:"),
                Err(DecodeError::Version(_))
            ));
            assert!(matches!(
                Invite::decode("ash-invite:v1"),
                Err(DecodeError::Base64 | DecodeError::Json(_))
            ));
        }

        #[test]
        fn bad_base64_or_padding() {
            assert!(matches!(
                Invite::decode("ash-invite:v1:***not*base64***"),
                Err(DecodeError::Base64)
            ));
            let padded = format!("{}=", invite().format());
            assert!(Invite::decode(&padded).is_err());
        }

        #[test]
        fn bad_json() {
            assert!(matches!(
                Invite::decode(&encode("not json")),
                Err(DecodeError::Json(_))
            ));
            assert!(matches!(
                Invite::decode(&encode(r#"{"authd":"a:1"}"#)),
                Err(DecodeError::Json(_))
            ));
        }
    }
}
