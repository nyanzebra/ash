//! What a person reads. Plain text, so every provider can carry it.

use time::{OffsetDateTime, macros::format_description};

/// An invite, ready to be worded.
pub struct Message<'a> {
    /// The invite in its single-string form. A secret.
    pub invite: &'a str,
    /// Unix seconds.
    pub expires_at: u64,
    /// SHA-256 of the root CA.
    pub fingerprint: &'a str,
}

impl Message<'_> {
    /// What shows up first, so it says nothing that is secret.
    pub fn title(&self) -> &'static str {
        "Your ASH invite"
    }

    pub fn body(&self) -> String {
        format!(
            "You have been invited to ASH.\n\
             \n\
             Save everything between the lines to a file and run:\n\
             \n\
             \x20   ash enrol --invite-file <that file>\n\
             \n\
             ----\n\
             {invite}\n\
             ----\n\
             \n\
             It works once, until {until}.\n\
             Root CA fingerprint (SHA-256):\n\
             {fingerprint}\n\
             Check that it is what your administrator told you. If it is not, do not use this invite.\n",
            invite = self.invite,
            until = until(self.expires_at),
            fingerprint = self.fingerprint,
        )
    }
}

fn until(unix: u64) -> String {
    let format = format_description!("[year]-[month]-[day] [hour]:[minute] UTC");
    i64::try_from(unix)
        .ok()
        .and_then(|secs| OffsetDateTime::from_unix_timestamp(secs).ok())
        .and_then(|time| time.format(&format).ok())
        .unwrap_or_else(|| "a short while from now".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(expires_at: u64) -> Message<'static> {
        Message {
            invite: "ash-invite:v1:canary",
            expires_at,
            fingerprint: "AB:CD:EF",
        }
    }

    #[test]
    fn the_body_has_the_invite_the_expiry_and_the_fingerprint() {
        let body = message(1_700_000_000).body();
        assert!(body.contains("ash-invite:v1:canary"));
        assert!(body.contains("2023-11-14 22:13 UTC"), "{body}");
        assert!(body.contains("AB:CD:EF"));
        assert!(body.contains("ash enrol --invite-file"));
    }

    #[test]
    fn the_title_is_never_the_invite() {
        assert!(!message(1).title().contains("canary"));
    }

    #[test]
    fn an_impossible_time_does_not_stop_the_message() {
        assert!(message(u64::MAX).body().contains("a short while from now"));
    }
}
