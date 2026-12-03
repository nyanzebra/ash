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
        self.worded(
            "Save everything between the lines to a file",
            "----\n",
            "----\n",
        )
    }

    /// For chat services that format text: the invite is in a code block, so
    /// nothing in it (`_`, `*`, `~`) is taken for formatting and it can be
    /// copied whole.
    pub fn fenced_body(&self) -> String {
        self.worded("Save the code block to a file", "```\n", "```\n")
    }

    /// The same, in two messages for a service whose limit is too small for
    /// one: what to do and what to check, then the invite alone in its code
    /// block. If the second does not arrive, the first is harmless.
    pub fn fenced_parts(&self) -> [String; 2] {
        [
            format!(
                "You have been invited to ASH.\n\
                 \n\
                 The next message is your invite. Save the code block to a file and run:\n\
                 \n\
                 \x20   ash enrol --invite-file <that file>\n\
                 \n\
                 It works once, until {until}.\n\
                 Root CA fingerprint (SHA-256):\n\
                 {fingerprint}\n\
                 Check that it is what your administrator told you. If it is not, do not use the invite.\n",
                until = until(self.expires_at),
                fingerprint = self.fingerprint,
            ),
            format!("```\n{}\n```\n", self.invite),
        ]
    }

    fn worded(&self, save: &str, open: &str, close: &str) -> String {
        format!(
            "You have been invited to ASH.\n\
             \n\
             {save} and run:\n\
             \n\
             \x20   ash enrol --invite-file <that file>\n\
             \n\
             {open}\
             {invite}\n\
             {close}\
             \n\
             It works once, until {until}.\n\
             Root CA fingerprint (SHA-256):\n\
             {fingerprint}\n\
             Check that it is what your administrator told you. If it is not, do not use this invite.\n",
            save = save,
            open = open,
            close = close,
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
    fn the_fenced_body_puts_the_invite_alone_in_a_code_block() {
        let body = message(1_700_000_000).fenced_body();
        assert!(body.contains("```\nash-invite:v1:canary\n```\n"), "{body}");
        assert!(!body.contains("----"));
        assert!(body.contains("AB:CD:EF") && body.contains("2023-11-14 22:13 UTC"));
    }

    #[test]
    fn in_two_parts_the_invite_is_alone_in_the_second() {
        let [first, second] = message(1_700_000_000).fenced_parts();
        assert!(!first.contains("canary"), "the invite is not in the first");
        assert!(first.contains("AB:CD:EF") && first.contains("2023-11-14 22:13 UTC"));
        assert_eq!(second, "```\nash-invite:v1:canary\n```\n");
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
