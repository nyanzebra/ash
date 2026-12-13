//! `/etc/ash-notify/config.toml`: which providers are enabled and where they
//! are. A provider is enabled by having its table, no table means refused.
//! Nothing here comes from a request: the places a token can be sent to are
//! decided by the root-owned config, never by the caller.

use std::{env, fs, path::Path};

use serde::Deserialize;
use ureq::http::Uri;

use crate::{Error, Result};

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub ntfy: Option<Ntfy>,
    pub slack: Option<Slack>,
    pub discord: Option<Discord>,
    pub email: Option<Email>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ntfy {
    /// `https://ntfy.example.org`. Plain `http` only for the local host.
    pub server: String,
    /// Name of the systemd credential that holds the access token of the
    /// server (`LoadCredential=ntfy-token:...`), if it needs one. Never the
    /// token itself: this file is not a secret store.
    pub token_credential: Option<String>,
}

/// A Slack workspace, through one app's bot.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Slack {
    /// Name of the systemd credential that holds the bot token (`xoxb-...`).
    pub token_credential: String,
    /// Where the Web API is, `https://slack.com/api` unless set (for tests, or
    /// a proxy that is on purpose).
    #[serde(default = "Slack::default_api")]
    pub api: String,
}

impl Slack {
    fn default_api() -> String {
        "https://slack.com/api".to_owned()
    }
}

/// Discord, through one application's bot.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Discord {
    /// Name of the systemd credential that holds the bot token.
    pub token_credential: String,
    #[serde(default = "Discord::default_api")]
    pub api: String,
}

impl Discord {
    fn default_api() -> String {
        "https://discord.com/api/v10".to_owned()
    }
}

/// How the connection to the mail server is protected.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tls {
    /// Plain, then upgraded (port 587). The upgrade is required: a server that
    /// does not offer it is not used.
    #[default]
    Starttls,
    /// TLS from the first byte (port 465).
    Implicit,
    /// No TLS, for a mail server on this machine only.
    None,
}

/// An SMTP server that takes the mail.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Email {
    pub host: String,
    /// Defaults to 587 for `starttls`, 465 for `implicit`, 25 for `none`.
    pub port: Option<u16>,
    #[serde(default)]
    pub tls: Tls,
    /// The sender: `ash@example.org`.
    pub from: String,
    /// The login, if the server needs one. Both or neither.
    pub username: Option<String>,
    /// Name of the systemd credential that holds the password.
    pub password_credential: Option<String>,
}

impl Email {
    pub fn port(&self) -> u16 {
        self.port.unwrap_or(match self.tls {
            Tls::Starttls => 587,
            Tls::Implicit => 465,
            Tls::None => 25,
        })
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).map_err(|source| Error::Config {
            path: path.to_owned(),
            reason: source.to_string(),
        })?;
        let config: Self = toml::from_str(&text).map_err(|source| Error::Config {
            path: path.to_owned(),
            reason: source.to_string(),
        })?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(ntfy) = &self.ntfy {
            check_server("ntfy", &ntfy.server)?;
            if let Some(name) = &ntfy.token_credential {
                check_credential_name(name)?;
            }
        }
        if let Some(slack) = &self.slack {
            check_server("slack", &slack.api)?;
            check_credential_name(&slack.token_credential)?;
        }
        if let Some(discord) = &self.discord {
            check_server("discord", &discord.api)?;
            check_credential_name(&discord.token_credential)?;
        }
        if let Some(email) = &self.email {
            email.validate()?;
        }
        Ok(())
    }
}

impl Email {
    fn validate(&self) -> Result<()> {
        let bad = |reason: &'static str| Error::Email { reason };
        if self.host.is_empty() || self.host.len() > 253 || !is_hostname(&self.host) {
            return Err(bad("host is not a host name or address"));
        }
        if self.port == Some(0) {
            return Err(bad("port 0"));
        }
        // An invite must not cross a network in the clear.
        if self.tls == Tls::None && !is_local(&self.host) {
            return Err(bad(
                "tls = \"none\" is only for a mail server on this machine",
            ));
        }
        if ash_types::provider::Provider::new(ash_types::provider::Kind::Email, self.from.as_str())
            .is_err()
        {
            return Err(bad("from is not a valid email address"));
        }
        match (&self.username, &self.password_credential) {
            (Some(user), Some(credential)) => {
                if user.is_empty() || user.len() > 256 || user.chars().any(|c| c.is_control()) {
                    return Err(bad("username is empty, too long or has control characters"));
                }
                check_credential_name(credential)?;
            }
            (None, None) => {}
            _ => return Err(bad("username and password_credential go together")),
        }
        Ok(())
    }
}

/// Letters, digits, `-` and `.`, or an IPv6 address in brackets. Nothing that
/// could be a second host, a port or a path.
fn is_hostname(host: &str) -> bool {
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return inner.parse::<std::net::Ipv6Addr>().is_ok();
    }
    !host.starts_with(['-', '.'])
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

/// `https`, or `http` for a host that is this machine: a token must not cross
/// a network in the clear. No credentials or query in the URL (the access
/// token has its own place), and no fragment.
fn check_server(provider: &'static str, server: &str) -> Result<()> {
    let bad = |reason: &'static str| Error::Server {
        provider,
        server: server.to_owned(),
        reason,
    };
    let uri: Uri = server.parse().map_err(|_| bad("not a URL"))?;
    let host = uri.host().ok_or_else(|| bad("no host"))?;
    match uri.scheme_str() {
        Some("https") => {}
        Some("http") if is_local(host) => {}
        Some("http") => return Err(bad("plain http is only for the local host, use https")),
        _ => return Err(bad("the scheme must be https")),
    }
    if uri.authority().is_some_and(|a| a.as_str().contains('@')) {
        return Err(bad("no user or password in the URL"));
    }
    if uri.query().is_some() || server.contains('#') {
        return Err(bad("no query or fragment"));
    }
    Ok(())
}

fn is_local(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

/// A credential is a file name in `$CREDENTIALS_DIRECTORY`: no paths.
fn check_credential_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        && !name.starts_with('.');
    ok.then_some(())
        .ok_or_else(|| Error::Credential(name.to_owned()))
}

/// The value of a systemd credential, without the trailing newline.
pub(crate) fn credential(name: &str) -> Result<String> {
    check_credential_name(name)?;
    let dir = env::var("CREDENTIALS_DIRECTORY").map_err(|_| Error::NoCredentials)?;
    let value = fs::read_to_string(Path::new(&dir).join(name))
        .map_err(|_| Error::Credential(name.to_owned()))?;
    Ok(value.trim_end_matches(['\n', '\r']).to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Config> {
        let config: Config = toml::from_str(text).map_err(|e| Error::Config {
            path: "test".into(),
            reason: e.to_string(),
        })?;
        config.validate()?;
        Ok(config)
    }

    mod providers {
        use super::*;

        #[test]
        fn none_are_enabled_without_a_table() {
            assert!(parse("").unwrap().ntfy.is_none());
        }

        #[test]
        fn a_table_enables_one() {
            let config = parse("[ntfy]\nserver = \"https://ntfy.example.org\"\n").unwrap();
            assert_eq!(config.ntfy.unwrap().server, "https://ntfy.example.org");
        }

        #[test]
        fn unknown_keys_and_providers_are_refused() {
            assert!(parse("[ntfy]\nserver = \"https://n.example.org\"\ntoken = \"x\"\n").is_err());
            assert!(parse("[sms]\nserver = \"https://n.example.org\"\n").is_err());
        }
    }

    mod servers {
        use super::*;

        fn server(url: &str) -> Result<Config> {
            parse(&format!("[ntfy]\nserver = {url:?}\n"))
        }

        #[test]
        fn https_anywhere_and_http_only_here() {
            for url in [
                "https://ntfy.example.org",
                "https://ntfy.example.org:8443/prefix",
                "http://127.0.0.1:8080",
                "http://localhost",
                "http://[::1]:9000",
            ] {
                assert!(server(url).is_ok(), "{url}");
            }
            for url in [
                "http://ntfy.example.org",
                "http://127.0.0.1.example.org",
                "ftp://ntfy.example.org",
                "ntfy.example.org",
                "",
                "https://user:pw@ntfy.example.org",
                "https://ntfy.example.org/?x=1",
                "https://ntfy.example.org/#frag",
            ] {
                assert!(server(url).is_err(), "{url}");
            }
        }
    }

    mod credentials {
        use super::*;

        #[test]
        fn are_names_and_never_paths() {
            for name in ["ntfy-token", "ntfy_token.1", "a"] {
                assert!(check_credential_name(name).is_ok(), "{name}");
            }
            for name in [
                "",
                "../etc/passwd",
                "a/b",
                ".hidden",
                "a b",
                &"x".repeat(65),
            ] {
                assert!(check_credential_name(name).is_err(), "{name:?}");
            }
        }
    }

    mod chat_providers {
        use super::*;

        #[test]
        fn a_bot_token_credential_is_required() {
            assert!(parse("[slack]\n").is_err());
            assert!(parse("[discord]\n").is_err());
            let config = parse("[slack]\ntoken_credential = \"slack-token\"\n").unwrap();
            assert_eq!(config.slack.unwrap().api, "https://slack.com/api");
            let config = parse("[discord]\ntoken_credential = \"discord-token\"\n").unwrap();
            assert_eq!(config.discord.unwrap().api, "https://discord.com/api/v10");
        }

        #[test]
        fn the_token_is_a_credential_name_never_a_path_or_a_value() {
            for name in ["../etc/shadow", "a/b", "", ".hidden"] {
                let slack = format!("[slack]\ntoken_credential = {name:?}\n");
                let discord = format!("[discord]\ntoken_credential = {name:?}\n");
                assert!(parse(&slack).is_err(), "{name:?}");
                assert!(parse(&discord).is_err(), "{name:?}");
            }
            assert!(parse("[slack]\ntoken_credential = \"a\"\ntoken = \"xoxb-1\"\n").is_err());
        }

        #[test]
        fn the_api_url_follows_the_same_rules_as_a_ntfy_server() {
            let slack = |api: &str| {
                parse(&format!(
                    "[slack]\ntoken_credential = \"t\"\napi = {api:?}\n"
                ))
            };
            assert!(slack("http://127.0.0.1:9000/api").is_ok());
            assert!(slack("https://slack.example.org/api").is_ok());
            for api in [
                "http://slack.example.org/api",
                "ftp://x",
                "https://u:p@x.org/",
                "https://x.org/?a=1",
            ] {
                assert!(slack(api).is_err(), "{api}");
            }
        }

        #[test]
        fn the_error_says_which_provider() {
            let error = parse("[discord]\ntoken_credential = \"t\"\napi = \"http://x.org\"\n")
                .unwrap_err()
                .to_string();
            assert!(error.starts_with("discord server"), "{error}");
        }
    }

    mod email {
        use super::*;

        const BASE: &str = "[email]\nhost = \"mail.example.org\"\nfrom = \"ash@example.org\"\n";

        #[test]
        fn starttls_on_587_is_the_default() {
            let email = parse(BASE).unwrap().email.unwrap();
            assert_eq!((email.tls, email.port()), (Tls::Starttls, 587));
        }

        #[test]
        fn the_port_follows_the_protection_unless_set() {
            let with = |extra: &str| parse(&format!("{BASE}{extra}")).unwrap().email.unwrap();
            assert_eq!(with("tls = \"implicit\"\n").port(), 465);
            assert_eq!(with("port = 2525\n").port(), 2525);
        }

        #[test]
        fn no_tls_is_for_this_machine_only() {
            let with = |host: &str| {
                parse(&format!(
                    "[email]\nhost = {host:?}\nfrom = \"ash@example.org\"\ntls = \"none\"\n"
                ))
            };
            for host in ["127.0.0.1", "localhost", "[::1]"] {
                assert!(with(host).is_ok(), "{host}");
            }
            for host in ["mail.example.org", "10.0.0.5", "127.0.0.1.example.org"] {
                assert!(with(host).is_err(), "{host}");
            }
        }

        #[test]
        fn the_host_is_a_host_and_nothing_more() {
            for host in ["mail.example.org", "10.0.0.5", "[::1]", "a-b.example"] {
                let text = format!("[email]\nhost = {host:?}\nfrom = \"a@example.org\"\n");
                assert!(parse(&text).is_ok(), "{host}");
            }
            for host in [
                "", "a b", "x.org:25", "x.org/y", "-x.org", ".x.org", "a@b.org", "[nope]",
            ] {
                let text = format!("[email]\nhost = {host:?}\nfrom = \"a@example.org\"\n");
                assert!(parse(&text).is_err(), "{host:?}");
            }
        }

        #[test]
        fn the_sender_is_an_address_that_could_not_inject_anything() {
            for from in [
                "a@b.org\r\nBcc: x@y.org",
                "no address",
                "",
                "a@b@c.org",
                "<a@b.org>",
            ] {
                let text = format!("[email]\nhost = \"mail.example.org\"\nfrom = {from:?}\n");
                assert!(parse(&text).is_err(), "{from:?}");
            }
        }

        #[test]
        fn a_login_is_a_user_and_a_credential_together() {
            let with = |extra: &str| parse(&format!("{BASE}{extra}"));
            assert!(with("username = \"ash\"\npassword_credential = \"smtp-password\"\n").is_ok());
            assert!(with("username = \"ash\"\n").is_err());
            assert!(with("password_credential = \"smtp-password\"\n").is_err());
            assert!(with("username = \"\"\npassword_credential = \"p\"\n").is_err());
            assert!(with("username = \"ash\"\npassword_credential = \"../x\"\n").is_err());
            assert!(with("username = \"ash\"\npassword = \"hunter2\"\n").is_err());
        }

        #[test]
        fn unknown_protections_and_port_zero_are_refused() {
            assert!(parse(&format!("{BASE}tls = \"ssl3\"\n")).is_err());
            assert!(parse(&format!("{BASE}port = 0\n")).is_err());
        }
    }

    mod the_shipped_example {
        use super::*;

        /// `key = value` where the key is a bare word, not a sentence that has
        /// ` = ` somewhere in it.
        fn is_assignment(line: &str) -> bool {
            line.split_once(" = ").is_some_and(|(key, _)| {
                !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            })
        }

        /// The config that `install` writes, with its examples switched on.
        fn uncommented() -> String {
            let daemon = include_str!("../daemon.toml");
            let after = daemon
                .split_once("filename = \"config.toml\"\ncontent = \"\"\"\n")
                .expect("the bootstrap config")
                .1;
            let content = after.split_once("\"\"\"").expect("its end").0;
            content
                .lines()
                .map(|line| match line.strip_prefix("# ") {
                    Some(rest) if rest.starts_with('[') || is_assignment(rest) => rest,
                    _ => line,
                })
                .collect::<Vec<_>>()
                .join("\n")
        }

        #[test]
        fn is_valid_for_every_provider_at_once() {
            let config = parse(&uncommented()).unwrap();
            assert!(config.ntfy.is_some());
            assert!(config.slack.is_some());
            assert!(config.discord.is_some());
            let email = config.email.unwrap();
            assert_eq!((email.tls, email.port()), (Tls::Starttls, 587));
        }

        #[test]
        fn enables_nothing_as_it_ships() {
            let daemon = include_str!("../daemon.toml");
            let after = daemon
                .split_once("filename = \"config.toml\"\ncontent = \"\"\"\n")
                .unwrap()
                .1;
            let content = after.split_once("\"\"\"").unwrap().0;
            let config = parse(content).unwrap();
            assert!(config.ntfy.is_none() && config.slack.is_none());
            assert!(config.discord.is_none() && config.email.is_none());
        }
    }
}
