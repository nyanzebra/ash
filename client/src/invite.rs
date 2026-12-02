//! The invite as `ash` sees it: the format is `api::invite`, this is what makes
//! one acceptable to enrol with.

pub use api::invite::Invite;

use crate::{error::InviteError, tls};

/// Reads `text` and checks it as of `now` (Unix seconds): `authd` and `ashd`
/// are addresses, there is a token, the root CA holds a certificate, and it has
/// not expired.
pub fn parse(text: &str, now: u64) -> Result<Invite, InviteError> {
    let invite = Invite::decode(text)?;
    validate(&invite, now)?;
    Ok(invite)
}

fn validate(invite: &Invite, now: u64) -> Result<(), InviteError> {
    if tls::split_host_port(&invite.authd).is_err() {
        return Err(InviteError::InvalidAuthd);
    }
    if invite
        .ashd
        .as_deref()
        .is_some_and(|a| tls::split_host_port(a).is_err())
    {
        return Err(InviteError::InvalidAshd);
    }
    if invite.token.is_empty() {
        return Err(InviteError::EmptyToken);
    }
    if tls::certs_from_pem(invite.root_ca.as_bytes()).is_err() {
        return Err(InviteError::NoRootCa);
    }
    if invite.expires_at <= now {
        return Err(InviteError::Expired);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use api::invite::{PREFIX, VERSION};
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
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
        assert_eq!(parse(&text, 1000).unwrap(), invite);
        // wrapped lines and surrounding whitespace are fine
        let wrapped = format!("  {}\n{}\n", &text[..40], &text[40..]);
        assert_eq!(parse(&wrapped, 1000).unwrap(), invite);
    }

    #[test]
    fn missing_ashd_is_allowed() {
        let mut with_null = invite(1000);
        with_null.ashd = None;
        assert!(with_null.format().len() > 20);
        assert_eq!(parse(&with_null.format(), 1000).unwrap().ashd, None);
        let json = serde_json::json!({
            "authd": "a:1", "token": "t", "expires_at": 2000, "root_ca": root_pem(),
        });
        assert_eq!(parse(&encode(&json.to_string()), 1000).unwrap().ashd, None);
    }

    #[test]
    fn rejects_bad_prefix() {
        let text = invite(1000).format();
        assert!(matches!(parse("", 1), Err(InviteError::Prefix)));
        assert!(matches!(
            parse(&text.replace("ash-invite", "ssh-invite"), 1000),
            Err(InviteError::Prefix)
        ));
    }

    #[test]
    fn rejects_unknown_version() {
        let text = invite(1000).format().replace(":v1:", ":v2:");
        assert!(matches!(parse(&text, 1000), Err(InviteError::Version(v)) if v == "v2"));
        assert!(matches!(
            parse("ash-invite:v1", 1000),
            Err(InviteError::Base64 | InviteError::Json(_))
        ));
        assert!(matches!(
            parse("ash-invite:", 1000),
            Err(InviteError::Version(_))
        ));
    }

    #[test]
    fn rejects_bad_base64() {
        assert!(matches!(
            parse("ash-invite:v1:***not*base64***", 1000),
            Err(InviteError::Base64)
        ));
        // padded or standard-alphabet input is not the documented encoding
        let padded = format!("{}=", invite(1000).format());
        assert!(parse(&padded, 1000).is_err());
    }

    #[test]
    fn rejects_bad_json() {
        assert!(matches!(
            parse(&encode("not json"), 1000),
            Err(InviteError::Json(_))
        ));
        assert!(matches!(
            parse(&encode(r#"{"authd":"a:1"}"#), 1000),
            Err(InviteError::Json(_))
        ));
    }

    #[test]
    fn rejects_expired() {
        let text = invite(1000).format();
        assert!(matches!(parse(&text, 1600), Err(InviteError::Expired)));
        assert!(matches!(parse(&text, 5000), Err(InviteError::Expired)));
        assert!(parse(&text, 1599).is_ok());
    }

    #[test]
    fn rejects_invalid_content() {
        let check = |edit: fn(&mut Invite)| {
            let mut invite = invite(1000);
            edit(&mut invite);
            assert!(
                matches!(
                    parse(&invite.format(), 1000),
                    Err(InviteError::InvalidAuthd
                        | InviteError::InvalidAshd
                        | InviteError::EmptyToken
                        | InviteError::NoRootCa)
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
