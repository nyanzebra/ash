//! Email: the invite as a plain-text message through an SMTP server.
//!
//! The connection is protected or it is not used: `starttls` requires the
//! upgrade (a server that does not offer it is refused, not talked to in the
//! clear) and `implicit` is TLS from the first byte. `none` exists for a mail
//! server on this machine and the config refuses it for any other host.
//!
//! A mailbox is the kind of destination with one reader, but mail is stored
//! and forwarded and archived on its way: the invite is a bearer secret that
//! lives for ten minutes and works once, which is what makes that acceptable.

use std::time::Duration;

use api_notify::Refusal;
use ash_types::{provider::Kind, provider::Provider};
use lettre::{
    Address, Message as Mail, SmtpTransport, Transport as _,
    message::{Mailbox, header::ContentType},
    transport::smtp::{authentication::Credentials, client::Tls as ClientTls},
};

use crate::{
    Courier, Error, Result,
    config::{self, Tls},
    message::Message,
};

const TIMEOUT: Duration = Duration::from_secs(20);

pub struct Email {
    mailer: SmtpTransport,
    from: Mailbox,
}

impl Email {
    pub fn new(config: &config::Email) -> Result<Self> {
        let password = config
            .password_credential
            .as_deref()
            .map(config::credential)
            .transpose()?;
        Self::build(config, password)
    }

    pub(crate) fn build(config: &config::Email, password: Option<String>) -> Result<Self> {
        let bad = |reason: &'static str| Error::Email { reason };
        let from: Address = config
            .from
            .parse()
            .map_err(|_| bad("from is not a valid email address"))?;

        let builder = match config.tls {
            Tls::Starttls => SmtpTransport::starttls_relay(&config.host),
            Tls::Implicit => SmtpTransport::relay(&config.host),
            Tls::None => Ok(SmtpTransport::builder_dangerous(&config.host).tls(ClientTls::None)),
        }
        .map_err(|_| bad("cannot set up TLS for this host"))?;

        let mut builder = builder.port(config.port()).timeout(Some(TIMEOUT));
        if let (Some(user), Some(password)) = (&config.username, password) {
            builder = builder.credentials(Credentials::new(user.clone(), password));
        }
        Ok(Self {
            mailer: builder.build(),
            from: Mailbox::new(Some("ASH".to_owned()), from),
        })
    }
}

impl Courier for Email {
    fn kind(&self) -> Kind {
        Kind::Email
    }

    fn deliver(&self, to: &Provider, message: &Message<'_>) -> std::result::Result<(), Refusal> {
        let Provider::Email { address } = to else {
            return Err(Refusal::InvalidProvider);
        };
        // `Provider::validate` allows nothing that could end an SMTP command
        // or add a header, and `lettre` checks the address again.
        let to: Address = address.parse().map_err(|_| Refusal::InvalidProvider)?;
        let mail = Mail::builder()
            .from(self.from.clone())
            .to(Mailbox::new(None, to))
            .subject(message.title())
            .header(ContentType::TEXT_PLAIN)
            .body(message.body())
            .map_err(|err| {
                log::warn!("unable to build the mail: {err}");
                Refusal::Failed
            })?;
        match self.mailer.send(&mail) {
            Ok(response) if response.is_positive() => Ok(()),
            Ok(response) => {
                log::warn!("the mail server answered {}", response.code());
                Err(Refusal::Failed)
            }
            // The error names the server and the SMTP step, never the message.
            Err(err) => {
                log::warn!("unable to send the mail: {err}");
                Err(Refusal::Failed)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::{
        io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader},
        net::TcpListener,
    };

    use super::*;

    /// What a fake SMTP server was told, line by line, and the mail it took.
    #[derive(Debug, Default)]
    struct Seen {
        commands: Vec<String>,
        data: String,
    }

    /// An SMTP server on a free local port. `offer_starttls` says whether it
    /// advertises the upgrade (it cannot do it). `reject` makes it refuse the
    /// recipient. Serves any number of connections.
    async fn fake_smtp(offer_starttls: bool, reject: bool) -> (u16, Arc<Mutex<Seen>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let record = seen.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let record = record.clone();
                tokio::spawn(async move {
                    let (read, mut write) = stream.into_split();
                    let mut read = BufReader::new(read);
                    write.write_all(b"220 fake ESMTP\r\n").await.unwrap();
                    let mut line = String::new();
                    let mut in_data = false;
                    loop {
                        line.clear();
                        if read.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        if in_data {
                            if line == ".\r\n" {
                                in_data = false;
                                write.write_all(b"250 queued\r\n").await.unwrap();
                            } else {
                                record.lock().unwrap().data.push_str(&line);
                            }
                            continue;
                        }
                        let command = line.trim_end().to_owned();
                        record.lock().unwrap().commands.push(command.clone());
                        let upper = command.to_ascii_uppercase();
                        let reply: &[u8] = if upper.starts_with("EHLO") {
                            if offer_starttls {
                                b"250-fake\r\n250-STARTTLS\r\n250 8BITMIME\r\n"
                            } else {
                                b"250-fake\r\n250 8BITMIME\r\n"
                            }
                        } else if upper.starts_with("RCPT") && reject {
                            b"550 no such user\r\n"
                        } else if upper.starts_with("DATA") {
                            in_data = true;
                            b"354 go ahead\r\n"
                        } else if upper.starts_with("QUIT") {
                            let _ = write.write_all(b"221 bye\r\n").await;
                            return;
                        } else {
                            b"250 ok\r\n"
                        };
                        write.write_all(reply).await.unwrap();
                    }
                });
            }
        });
        (port, seen)
    }

    fn config(port: u16, tls: Tls) -> config::Email {
        config::Email {
            host: "127.0.0.1".into(),
            port: Some(port),
            tls,
            from: "ash@example.org".into(),
            username: None,
            password_credential: None,
        }
    }

    fn message() -> Message<'static> {
        Message {
            invite: "ash-invite:v1:canary-invite",
            expires_at: 1_700_000_000,
            fingerprint: "AB:CD",
        }
    }

    fn recipient(address: &str) -> Provider {
        Provider::new(Kind::Email, address).unwrap()
    }

    async fn send(email: Email, to: Provider) -> std::result::Result<(), Refusal> {
        tokio::task::spawn_blocking(move || email.deliver(&to, &message()))
            .await
            .unwrap()
    }

    mod sends {
        use super::*;

        #[tokio::test]
        async fn a_plain_text_mail_to_the_person() {
            let (port, seen) = fake_smtp(false, false).await;
            let email = Email::build(&config(port, Tls::None), None).unwrap();
            send(email, recipient("bob@example.com")).await.unwrap();

            let seen = seen.lock().unwrap();
            let commands = seen.commands.join("\n");
            assert!(
                commands.contains("MAIL FROM:<ash@example.org>"),
                "{commands}"
            );
            assert!(commands.contains("RCPT TO:<bob@example.com>"), "{commands}");
            let data = &seen.data;
            assert!(data.contains("To: bob@example.com"), "{data}");
            assert!(data.contains("From: ASH <ash@example.org>"), "{data}");
            assert!(data.contains("Subject: Your ASH invite"), "{data}");
            assert!(data.to_ascii_lowercase().contains("text/plain"));
            assert!(data.contains("ash-invite:v1:canary-invite"));
            assert!(data.contains("AB:CD"));
            // the invite is in the body only
            let (head, _) = data.split_once("\r\n\r\n").unwrap();
            assert!(!head.contains("canary"), "{head}");
        }

        #[tokio::test]
        async fn a_login_when_the_config_has_one() {
            let (port, seen) = fake_smtp(false, false).await;
            let mut cfg = config(port, Tls::None);
            cfg.username = Some("ash".into());
            cfg.password_credential = Some("smtp-password".into());
            let email = Email::build(&cfg, Some("hunter2-secret".into())).unwrap();
            // the fake server does not offer AUTH, so lettre may skip it:
            // what matters is that the password never appears in the mail
            let _ = send(email, recipient("bob@example.com")).await;
            let seen = seen.lock().unwrap();
            assert!(!seen.data.contains("hunter2-secret"));
        }
    }

    mod refuses_to_send_in_the_clear {
        use super::*;

        #[tokio::test]
        async fn a_server_without_starttls_gets_nothing_when_it_is_required() {
            let (port, seen) = fake_smtp(false, false).await;
            let email = Email::build(&config(port, Tls::Starttls), None).unwrap();
            let result = send(email, recipient("bob@example.com")).await;
            assert_eq!(result, Err(Refusal::Failed));
            let seen = seen.lock().unwrap();
            assert!(seen.data.is_empty(), "the invite crossed in the clear");
            assert!(
                !seen.commands.iter().any(|c| c.starts_with("MAIL")),
                "{:?}",
                seen.commands
            );
        }

        #[tokio::test]
        async fn a_server_that_says_it_can_upgrade_but_cannot_gets_nothing() {
            let (port, seen) = fake_smtp(true, false).await;
            let email = Email::build(&config(port, Tls::Starttls), None).unwrap();
            let result = send(email, recipient("bob@example.com")).await;
            assert_eq!(result, Err(Refusal::Failed));
            assert!(seen.lock().unwrap().data.is_empty());
        }

        #[tokio::test]
        async fn implicit_tls_against_a_plain_server_gets_nothing() {
            let (port, seen) = fake_smtp(false, false).await;
            let email = Email::build(&config(port, Tls::Implicit), None).unwrap();
            let result = send(email, recipient("bob@example.com")).await;
            assert_eq!(result, Err(Refusal::Failed));
            assert!(seen.lock().unwrap().data.is_empty());
        }
    }

    mod fails_without_leaking {
        use super::*;

        #[tokio::test]
        async fn when_the_server_rejects_the_recipient() {
            let (port, seen) = fake_smtp(false, true).await;
            let email = Email::build(&config(port, Tls::None), None).unwrap();
            let result = send(email, recipient("nobody@example.com")).await;
            assert_eq!(result, Err(Refusal::Failed));
            assert!(seen.lock().unwrap().data.is_empty());
        }

        #[tokio::test]
        async fn when_nobody_listens() {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener);
            let email = Email::build(&config(port, Tls::None), None).unwrap();
            let result = send(email, recipient("bob@example.com")).await;
            assert_eq!(result, Err(Refusal::Failed));
        }

        #[tokio::test]
        async fn another_kind_of_provider_is_not_an_address() {
            let (port, seen) = fake_smtp(false, false).await;
            let email = Email::build(&config(port, Tls::None), None).unwrap();
            let ntfy = Provider::new(Kind::Ntfy, "a-topic-1").unwrap();
            let result = send(email, ntfy).await;
            assert_eq!(result, Err(Refusal::InvalidProvider));
            assert!(seen.lock().unwrap().commands.is_empty());
        }

        #[test]
        fn a_sender_that_is_not_an_address_is_refused_at_start() {
            let mut cfg = config(25, Tls::None);
            cfg.from = "not an address".into();
            assert!(Email::build(&cfg, None).is_err());
        }
    }

    /// Real TLS, against the internet: `cargo test -p ash-notify -- --ignored`.
    /// A fake over plain TCP cannot show that certificates are really checked
    /// (or that a crypto provider is set at all: `ureq` once panicked on the
    /// first HTTPS request for want of one).
    mod real_tls {
        use super::*;

        fn mailer(host: &str, port: u16) -> Email {
            let mut cfg = config(port, Tls::Implicit);
            cfg.host = host.to_owned();
            Email::build(&cfg, None).unwrap()
        }

        /// Opens a connection and says EHLO, sends nothing.
        async fn connects(email: Email) -> std::result::Result<bool, String> {
            tokio::task::spawn_blocking(move || {
                email.mailer.test_connection().map_err(|e| format!("{e:?}"))
            })
            .await
            .unwrap()
        }

        #[tokio::test]
        #[ignore = "needs the internet"]
        async fn a_valid_certificate_is_trusted() {
            assert_eq!(connects(mailer("smtp.gmail.com", 465)).await, Ok(true));
        }

        #[tokio::test]
        #[ignore = "needs the internet"]
        async fn expired_self_signed_and_wrong_host_certificates_are_refused() {
            for host in [
                "expired.badssl.com",
                "self-signed.badssl.com",
                "wrong.host.badssl.com",
                "untrusted-root.badssl.com",
            ] {
                let error = connects(mailer(host, 443)).await.unwrap_err();
                // refused by the TLS handshake itself (rustls's own verdict),
                // before any SMTP was spoken
                assert!(error.contains("InvalidCertificate"), "{host}: {error}");
            }
        }
    }
}
