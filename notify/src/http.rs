//! What every HTTP provider shares: one way of building a client that cannot
//! send a token somewhere nobody configured.

use std::{sync::Arc, time::Duration};

use ureq::{Agent, tls::TlsConfig};

const TIMEOUT: Duration = Duration::from_secs(10);

/// A client that:
/// - uses `aws-lc-rs`, as the rest of ash (`ureq` never picks a crypto
///   provider by itself and panics on the first HTTPS request without one),
/// - follows no redirect, which would carry the token to another host,
/// - ignores the proxy settings of the environment, which would too,
/// - times out, and treats an HTTP error status as an answer, not an error.
pub(crate) fn agent() -> Agent {
    let tls = TlsConfig::builder()
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .build();
    Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(TIMEOUT))
        .max_redirects(0)
        .proxy(None)
        .http_status_as_error(false)
        .user_agent("ash-notify")
        .build()
        .into()
}

use api::notify::Refusal;
use serde_json::Value;

/// What a service answered: its status and its JSON body (`Null` if it had
/// none that parses).
pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) json: Value,
}

/// How much of an answer is read. These services answer in a few hundred bytes.
const MAX_ANSWER: u64 = 64 * 1024;

/// POSTs `body` as JSON with an `Authorization` header. A transport failure is
/// logged without the body or the headers (the error names the host, nothing
/// else) and is [`Refusal::Failed`].
pub(crate) fn post_json(
    agent: &Agent,
    url: &str,
    authorization: &str,
    user_agent: Option<&str>,
    body: &Value,
) -> Result<Answer, Refusal> {
    let mut request = agent
        .post(url)
        .header("Authorization", authorization)
        .header("Content-Type", "application/json; charset=utf-8");
    if let Some(user_agent) = user_agent {
        request = request.header("User-Agent", user_agent);
    }
    match request.send(body.to_string()) {
        Ok(mut response) => {
            let status = response.status().as_u16();
            let json = response
                .body_mut()
                .with_config()
                .limit(MAX_ANSWER)
                .read_to_string()
                .ok()
                .and_then(|text| serde_json::from_str(&text).ok())
                .unwrap_or(Value::Null);
            Ok(Answer { status, json })
        }
        Err(err) => {
            log::warn!("request failed: {err}");
            Err(Refusal::Failed)
        }
    }
}

/// An error code from a service, if it is the plain word it should be (they
/// are `snake_case` names). It is logged, so what a service sends is not
/// trusted to be fit for a log.
pub(crate) fn error_code(value: &Value) -> &str {
    value
        .as_str()
        .filter(|code| {
            !code.is_empty()
                && code.len() <= 64
                && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        })
        .unwrap_or("unknown")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real TLS, against the internet: `cargo test -p ash-notify -- --ignored`.
    /// A fake over plain HTTP cannot show that certificates are checked, or
    /// that a crypto provider is set (`ureq` panics on the first HTTPS request
    /// without one).
    mod real_tls {
        use super::*;

        fn get(url: &'static str) -> Result<u16, String> {
            agent()
                .get(url)
                .call()
                .map(|r| r.status().as_u16())
                .map_err(|e| e.to_string())
        }

        #[test]
        #[ignore = "needs the internet"]
        fn a_valid_certificate_is_trusted() {
            assert_eq!(get("https://example.com/"), Ok(200));
        }

        #[test]
        #[ignore = "needs the internet"]
        fn expired_self_signed_wrong_host_and_untrusted_certificates_are_refused() {
            for url in [
                "https://expired.badssl.com/",
                "https://self-signed.badssl.com/",
                "https://wrong.host.badssl.com/",
                "https://untrusted-root.badssl.com/",
            ] {
                assert!(get(url).is_err(), "{url} was accepted");
            }
        }
    }
}
