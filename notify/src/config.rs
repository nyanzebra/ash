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
            check_server(&ntfy.server)?;
            if let Some(name) = &ntfy.token_credential {
                check_credential_name(name)?;
            }
        }
        Ok(())
    }
}

/// `https`, or `http` for a host that is this machine: a token must not cross
/// a network in the clear. No credentials or query in the URL (the access
/// token has its own place), and no fragment.
fn check_server(server: &str) -> Result<()> {
    let bad = |reason: &'static str| Error::Server {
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
}
