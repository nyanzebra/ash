//! How a token reaches the person it is for.
//!
//! An account has a list of [`Provider`]s, at most one per [`Kind`]: `authd`
//! stores them and `ash-notify` delivers through them. Adding a provider means
//! adding a variant here and to [`Kind`], appended at the end (the wire order is
//! the declaration order). That is a deliberate wire change, kinds are never
//! strings.
//!
//! The value of a provider is a person's address. It is checked here, once, for
//! both daemons, because it ends up in an SMTP envelope, in a URL path (ntfy)
//! or in an API call (Slack, Discord). **Never log it**: log [`Provider::kind`].

use std::{
    fmt::{self, Display},
    str::FromStr,
};

/// One way to reach an account. `Debug` shows the kind and not the value, so a
/// stray `{:?}` does not put a person's address in a log.
#[derive(Clone, Eq, Hash, PartialEq, broto::Encode, broto::Decode)]
pub enum Provider {
    Email { address: String },
    Ntfy { topic: String },
    Slack { user_id: String },
    Discord { user_id: String },
}

/// What a [`Provider`] is, without the person it reaches.
#[derive(
    Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, broto::Encode, broto::Decode,
)]
pub enum Kind {
    Email,
    Ntfy,
    Slack,
    Discord,
}

#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum InvalidProvider {
    /// Deliberately without the value, it is a person's address.
    #[error("invalid {kind} provider: {reason}")]
    Value { kind: Kind, reason: &'static str },

    #[error("unknown provider `{0}`, expected one of: email, ntfy, slack, discord")]
    UnknownKind(String),

    #[error("expected `<kind>=<value>`, for example `email=bob@example.com`")]
    Syntax,

    #[error("more than one {0} provider")]
    Duplicate(Kind),
}

impl Kind {
    pub const ALL: [Kind; 4] = [Kind::Email, Kind::Ntfy, Kind::Slack, Kind::Discord];

    pub fn name(self) -> &'static str {
        match self {
            Kind::Email => "email",
            Kind::Ntfy => "ntfy",
            Kind::Slack => "slack",
            Kind::Discord => "discord",
        }
    }
}

impl Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Kind {
    type Err = InvalidProvider;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Kind::ALL
            .into_iter()
            .find(|kind| kind.name() == name)
            .ok_or_else(|| InvalidProvider::UnknownKind(name.to_owned()))
    }
}

impl Provider {
    /// The provider of `kind` for `value`, checked.
    pub fn new(kind: Kind, value: impl Into<String>) -> Result<Self, InvalidProvider> {
        let value = value.into();
        let provider = match kind {
            Kind::Email => Provider::Email { address: value },
            Kind::Ntfy => Provider::Ntfy { topic: value },
            Kind::Slack => Provider::Slack { user_id: value },
            Kind::Discord => Provider::Discord { user_id: value },
        };
        provider.validate()?;
        Ok(provider)
    }

    pub fn kind(&self) -> Kind {
        match self {
            Provider::Email { .. } => Kind::Email,
            Provider::Ntfy { .. } => Kind::Ntfy,
            Provider::Slack { .. } => Kind::Slack,
            Provider::Discord { .. } => Kind::Discord,
        }
    }

    /// The address, topic or user id. Never log it.
    pub fn value(&self) -> &str {
        match self {
            Provider::Email { address } => address,
            Provider::Ntfy { topic } => topic,
            Provider::Slack { user_id } | Provider::Discord { user_id } => user_id,
        }
    }

    /// Everything that arrives over the wire is checked with this before it is
    /// stored or used.
    pub fn validate(&self) -> Result<(), InvalidProvider> {
        let kind = self.kind();
        let value = self.value();
        match kind {
            Kind::Email => email(value),
            Kind::Ntfy => ntfy_topic(value),
            Kind::Slack => slack_user_id(value),
            Kind::Discord => discord_user_id(value),
        }
        .map_err(|reason| InvalidProvider::Value { kind, reason })
    }
}

impl fmt::Debug for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Provider::{:?}(<redacted>)", self.kind())
    }
}

/// `<kind>=<value>`, as the command line spells it. Not for logs.
impl Display for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}={}", self.kind(), self.value())
    }
}

impl FromStr for Provider {
    type Err = InvalidProvider;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (kind, value) = text.split_once('=').ok_or(InvalidProvider::Syntax)?;
        Provider::new(kind.parse()?, value)
    }
}

/// Checks every provider, and that no kind is there twice.
pub fn check(providers: &[Provider]) -> Result<(), InvalidProvider> {
    for (at, provider) in providers.iter().enumerate() {
        provider.validate()?;
        if providers[..at].iter().any(|p| p.kind() == provider.kind()) {
            return Err(InvalidProvider::Duplicate(provider.kind()));
        }
    }
    Ok(())
}

type Check = Result<(), &'static str>;

/// ASCII only, a single `@`, and the characters of RFC 5322 `atext` in the
/// local part: nothing that could end an SMTP command or add a header.
fn email(address: &str) -> Check {
    const ATEXT: &str = "!#$%&'*+/=?^_`{|}~-";

    if address.len() > 254 {
        return Err("longer than 254 bytes");
    }
    let (local, domain) = address.split_once('@').ok_or("missing `@`")?;
    if domain.contains('@') {
        return Err("more than one `@`");
    }
    if local.is_empty() || local.len() > 64 {
        return Err("the part before the `@` must be 1 to 64 bytes");
    }
    let dots = local.starts_with('.') || local.ends_with('.') || local.contains("..");
    if dots
        || !local
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || ATEXT.contains(c))
    {
        return Err("the part before the `@` has a character that is not allowed");
    }
    if domain.is_empty() {
        return Err("missing the domain");
    }
    for label in domain.split('.') {
        let hyphens = label.starts_with('-') || label.ends_with('-');
        let ok = (1..=63).contains(&label.len())
            && !hyphens
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
        if !ok {
            return Err("the domain is not a valid host name");
        }
    }
    Ok(())
}

/// A topic is a URL path segment: `[A-Za-z0-9_-]{1,64}`. On a public server it
/// is also the only secret, `ash-notify` can ask for a longer one.
fn ntfy_topic(topic: &str) -> Check {
    let ok = (1..=64).contains(&topic.len())
        && topic
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    ok.then_some(())
        .ok_or("a topic is 1 to 64 of A-Z, a-z, 0-9, `_` and `-`")
}

/// `U` or `W` followed by upper case letters and digits, like `U012ABCDEF`.
fn slack_user_id(id: &str) -> Check {
    let mut chars = id.chars();
    let ok = (9..=32).contains(&id.len())
        && chars.next().is_some_and(|c| c == 'U' || c == 'W')
        && chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
    ok.then_some(())
        .ok_or("a Slack user id is `U` or `W` and 8 to 31 of A-Z and 0-9")
}

/// A snowflake: 17 to 20 decimal digits.
fn discord_user_id(id: &str) -> Check {
    let ok = (17..=20).contains(&id.len()) && id.chars().all(|c| c.is_ascii_digit());
    ok.then_some(())
        .ok_or("a Discord user id is 17 to 20 digits")
}

#[cfg(test)]
mod tests {
    use broto::{Decode as _, Encode as _};
    use futures::{executor::block_on, io::Cursor};

    use super::*;

    fn invalid(kind: Kind, value: &str) -> bool {
        matches!(
            Provider::new(kind, value),
            Err(InvalidProvider::Value { .. })
        )
    }

    mod email {
        use super::*;

        #[test]
        fn ordinary_addresses_are_accepted() {
            for address in [
                "bob@example.com",
                "a@b",
                "first.last+tag@sub.example.org",
                "o'brien@example.com",
                "x_y-z@e-x.com",
            ] {
                assert!(Provider::new(Kind::Email, address).is_ok(), "{address}");
            }
        }

        #[test]
        fn anything_that_could_end_a_command_or_add_a_header_is_not() {
            for address in [
                "",
                "bob",
                "@example.com",
                "bob@",
                "a@b@c",
                "a b@example.com",
                "bob@example.com\r\nBcc: eve@example.com",
                "bob@example.com\n",
                "\"bob\"@example.com",
                "<bob@example.com>",
                "bob@exa_mple.com",
                "bob@-example.com",
                "bob@example..com",
                ".bob@example.com",
                "bob.@example.com",
                "bo..b@example.com",
                "bób@example.com",
            ] {
                assert!(invalid(Kind::Email, address), "{address:?}");
            }
        }

        #[test]
        fn the_lengths_are_bounded() {
            let local = "a".repeat(64);
            assert!(Provider::new(Kind::Email, format!("{local}@example.com")).is_ok());
            assert!(invalid(Kind::Email, &format!("{local}a@example.com")));
            assert!(invalid(Kind::Email, &format!("a@{}.com", "d".repeat(64))));
            assert!(invalid(
                Kind::Email,
                &format!("a@{}", vec!["d".repeat(60); 5].join("."))
            ));
        }
    }

    mod ntfy {
        use super::*;

        #[test]
        fn a_topic_is_a_safe_path_segment() {
            assert!(Provider::new(Kind::Ntfy, "alice-7f3k_Q9x").is_ok());
            for topic in ["", "a/b", "a b", "a?x=1", "..", "a#b", "ü", &"t".repeat(65)] {
                assert!(invalid(Kind::Ntfy, topic), "{topic:?}");
            }
        }
    }

    mod slack {
        use super::*;

        #[test]
        fn ids_look_like_slack_ids() {
            assert!(Provider::new(Kind::Slack, "U012ABCDEF").is_ok());
            assert!(Provider::new(Kind::Slack, "W0123456789").is_ok());
            for id in [
                "",
                "u012abcdef",
                "C012ABCDEF",
                "U012",
                "U012ABC DEF",
                "U012ABCDE\n",
            ] {
                assert!(invalid(Kind::Slack, id), "{id:?}");
            }
        }
    }

    mod discord {
        use super::*;

        #[test]
        fn ids_are_snowflakes() {
            assert!(Provider::new(Kind::Discord, "80351110224678912").is_ok());
            for id in [
                "",
                "1234",
                "8035111022467891x",
                "123456789012345678901",
                "-8035111022467891",
            ] {
                assert!(invalid(Kind::Discord, id), "{id:?}");
            }
        }
    }

    mod parse {
        use super::*;

        #[test]
        fn kind_equals_value() {
            let provider: Provider = "email=bob@example.com".parse().unwrap();
            assert_eq!(
                provider,
                Provider::Email {
                    address: "bob@example.com".into()
                }
            );
            assert_eq!(provider.to_string(), "email=bob@example.com");
            assert_eq!(provider.kind(), Kind::Email);
        }

        #[test]
        fn the_value_may_contain_an_equals_sign() {
            let provider: Provider = "email=a=b@example.com".parse().unwrap();
            assert_eq!(provider.value(), "a=b@example.com");
        }

        #[test]
        fn mistakes_are_named_without_echoing_the_value() {
            assert_eq!(
                "bob@example.com".parse::<Provider>(),
                Err(InvalidProvider::Syntax)
            );
            assert!(matches!(
                "sms=555".parse::<Provider>(),
                Err(InvalidProvider::UnknownKind(kind)) if kind == "sms"
            ));
            let message = "email=secret-person"
                .parse::<Provider>()
                .unwrap_err()
                .to_string();
            assert!(!message.contains("secret-person"), "{message}");
        }

        #[test]
        fn every_kind_round_trips_through_its_name() {
            for kind in Kind::ALL {
                assert_eq!(kind.name().parse::<Kind>().unwrap(), kind);
            }
        }
    }

    mod list {
        use super::*;

        #[test]
        fn one_provider_per_kind() {
            let a = Provider::new(Kind::Email, "a@example.com").unwrap();
            let b = Provider::new(Kind::Email, "b@example.com").unwrap();
            let c = Provider::new(Kind::Ntfy, "topic-1").unwrap();
            assert_eq!(check(&[a.clone(), c]), Ok(()));
            assert_eq!(check(&[a, b]), Err(InvalidProvider::Duplicate(Kind::Email)));
        }

        #[test]
        fn a_provider_built_by_hand_is_still_checked() {
            let sneaky = Provider::Ntfy {
                topic: "../admin".into(),
            };
            assert!(check(&[sneaky]).is_err());
        }
    }

    mod wire {
        use super::*;

        #[test]
        fn providers_round_trip() {
            for provider in [
                Provider::new(Kind::Email, "a@example.com").unwrap(),
                Provider::new(Kind::Ntfy, "topic").unwrap(),
                Provider::new(Kind::Slack, "U012ABCDEF").unwrap(),
                Provider::new(Kind::Discord, "80351110224678912").unwrap(),
            ] {
                let mut bytes = Vec::new();
                block_on(provider.encode(&mut bytes)).unwrap();
                let back = block_on(Provider::decode(&mut Cursor::new(bytes))).unwrap();
                assert_eq!(back, provider);
            }
        }

        #[test]
        fn debug_output_names_the_kind_and_not_the_person() {
            let provider = Provider::new(Kind::Email, "debug-canary@example.com").unwrap();
            let shown = format!("{provider:?} {:?}", vec![provider.clone()]);
            assert!(shown.contains("Email"), "{shown}");
            assert!(!shown.contains("canary"), "{shown}");
        }

        #[test]
        fn the_kind_is_a_single_stable_byte() {
            let mut bytes = Vec::new();
            block_on(Kind::Discord.encode(&mut bytes)).unwrap();
            assert_eq!(bytes, [3]);
        }
    }
}
