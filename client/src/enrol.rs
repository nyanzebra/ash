//! `ash enrol`: redeem an invite for a certificate.
//!
//! The invite's root CA is the only trust anchor. The key pair is generated
//! here and only a CSR leaves the machine.

use std::{
    io::{IsTerminal as _, Read as _, Write as _},
    path::{Path, PathBuf},
    time::SystemTime,
};

use anyhow::{Context as _, Result, anyhow, bail};
use api::identity::x509::{self, Subject};
use clap::Args as ClapArgs;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use termion::input::TermRead as _;

use crate::{
    authd::{self, Connection},
    invite::{self, Invite},
    profile::{self, ADMIN_STEM, Info, Profile, ROOT_FILE},
    timefmt, tls,
};

/// Longest invite we are willing to read.
const MAX_INVITE_BYTES: u64 = 64 * 1024;

#[derive(ClapArgs)]
pub struct Args {
    /// File holding the invite, or `-` for stdin. Without it the invite is
    /// read from stdin when that is not a terminal, else prompted for.
    /// (An invite is a secret and is never taken as an argument.)
    #[arg(long, value_name = "PATH")]
    invite_file: Option<PathBuf>,
    /// Profile name to store the credentials under (default: derived from the
    /// authd address).
    #[arg(long)]
    profile: Option<String>,
}

/// What `redeem` stored.
#[derive(Debug)]
pub struct Enrolled {
    pub profile: Profile,
    pub subject: Subject,
    pub not_after: SystemTime,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
}

pub async fn run(args: Args) -> Result<()> {
    let text = read_invite(args.invite_file.as_deref())?;
    let invite = invite::parse(&text, timefmt::now_unix())?;
    let root = profile::config_root()?;
    let enrolled = redeem(&invite, &root, args.profile.as_deref()).await?;

    let now = SystemTime::now();
    println!("Enrolled in profile `{}`.", enrolled.profile.name());
    match &enrolled.subject {
        Subject::Session { role, .. } => println!("Role:        {role}"),
        Subject::Admin { admin_id } => println!("Role:        administrator ({admin_id})"),
    }
    println!("Expires:     {}", timefmt::expiry(enrolled.not_after, now));
    println!("Certificate: {}", enrolled.cert_file.display());
    println!("Private key: {}", enrolled.key_file.display());
    println!(
        "Root CA:     {}",
        enrolled.profile.path(ROOT_FILE).display()
    );
    if let Subject::Session { role, .. } = &enrolled.subject {
        println!("Connect with: ash connect --role {role}");
    }
    Ok(())
}

fn read_invite(file: Option<&Path>) -> Result<String> {
    match file {
        Some(path) if path == Path::new("-") => read_stdin(),
        Some(path) => {
            let mut text = String::new();
            std::fs::File::open(path)
                .and_then(|f| f.take(MAX_INVITE_BYTES).read_to_string(&mut text))
                .with_context(|| format!("cannot read the invite from {}", path.display()))?;
            Ok(text)
        }
        None if !std::io::stdin().is_terminal() => read_stdin(),
        None => prompt(),
    }
}

fn read_stdin() -> Result<String> {
    let mut text = String::new();
    std::io::stdin()
        .lock()
        .take(MAX_INVITE_BYTES)
        .read_to_string(&mut text)
        .context("cannot read the invite from stdin")?;
    Ok(text)
}

/// Asks on the terminal, without echo.
fn prompt() -> Result<String> {
    let mut input = termion::get_tty()
        .context("no terminal to ask on, use --invite-file or pipe the invite to stdin")?;
    let mut output = input.try_clone()?;
    write!(
        output,
        "Paste the invite (input is hidden), then press Enter: "
    )?;
    output.flush()?;
    let line = input.read_passwd(&mut output);
    writeln!(output)?;
    line?.ok_or_else(|| anyhow!("aborted"))
}

/// Redeems `invite` and stores the result in the profile below `config_root`.
pub async fn redeem(
    invite: &Invite,
    config_root: &Path,
    profile_name: Option<&str>,
) -> Result<Enrolled> {
    let name = match profile_name {
        Some(name) => name.to_owned(),
        None => profile::default_name(&invite.authd)?,
    };
    let profile = Profile::at(config_root, &name)?;

    let roots = tls::roots_from_pem(invite.root_ca.as_bytes())?;
    let connector = tls::connector(roots, None)?;

    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let csr = CertificateParams::new(vec![])?
        .serialize_request(&key)?
        .pem()?;

    let request = api::Request::Session(api::session::Request::Auth(api::session::Auth {
        correlation_id: api::CorrelationId::generate(),
        token: api::Token::from(invite.token.clone()),
        public_key: api::PublicKey::from(csr),
    }));
    let mut connection = Connection::open(&invite.authd, &connector).await?;
    let response = connection.call(request).await?;
    let api::Response::Session(api::session::Response::AuthAck(ack)) = response else {
        return Err(authd::unexpected());
    };
    let session = ack
        .result
        .map_err(|reason| anyhow!("the invite was rejected: {}", String::from(reason)))?;

    let chain_pem = String::from(session.cert);
    let chain = tls::certs_from_pem(chain_pem.as_bytes()).context("authd sent a bad chain")?;
    let claims = x509::claims(&chain).context("authd sent a certificate we cannot accept")?;
    if claims.not_after <= SystemTime::now() {
        bail!("authd sent a certificate that has already expired");
    }
    let stem = match &claims.subject {
        Subject::Session { role, .. } => {
            if *role != session.role {
                bail!(
                    "authd sent a certificate for role `{role}`, not `{}`",
                    session.role
                );
            }
            role.to_string()
        }
        Subject::Admin { .. } => ADMIN_STEM.to_owned(),
    };

    // Keep an ashd address we already know when the invite has none.
    let ashd = invite
        .ashd
        .clone()
        .or_else(|| profile.info().ok().and_then(|info| info.ashd));

    profile.create()?;
    profile.store_identity(&stem, &chain_pem, &key.serialize_pem())?;
    profile.write(ROOT_FILE, invite.root_ca.as_bytes(), 0o644)?;
    profile.write_info(&Info {
        authd: invite.authd.clone(),
        ashd,
    })?;

    Ok(Enrolled {
        cert_file: profile.path(&format!("{stem}.crt")),
        key_file: profile.path(&format!("{stem}.key")),
        profile,
        subject: claims.subject,
        not_after: claims.not_after,
    })
}

#[cfg(test)]
mod tests {
    use std::{os::unix::fs::MetadataExt as _, sync::Arc};

    use api::{Role, Ttl, session};
    use broto::{Decode as _, Encode as _};
    use futures_util::io::AsyncReadExt as _;
    use rcgen::{
        BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
        DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyUsagePurpose, PublicKeyData as _,
        SanType,
    };
    use rustls_pki_types::PrivatePkcs8KeyDer;
    use time::{Duration, OffsetDateTime};
    use tokio::net::TcpListener;
    use tokio_rustls::{TlsAcceptor, rustls::ServerConfig};
    use tokio_util::compat::TokioAsyncReadCompatExt as _;

    use super::*;
    use crate::invite::tests::invite;

    fn ca(
        cn: &str,
        parent: Option<&Issuer<'static, KeyPair>>,
    ) -> (String, Issuer<'static, KeyPair>) {
        let mut params = CertificateParams::new(vec![]).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        params.distinguished_name = dn;
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = match parent {
            Some(parent) => params.clone().signed_by(&key, parent).unwrap(),
            None => params.clone().self_signed(&key).unwrap(),
        };
        (cert.pem(), Issuer::new(params, key))
    }

    /// A one-shot authd: TLS with a server certificate for `localhost` from a
    /// fresh root, answering the first `Session.Auth` by issuing a role `ro`
    /// chain when the token is `good-token`.
    async fn fake_authd() -> (String, String) {
        let (root_pem, root) = ca("ASH Root CA", None);

        let server_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server_cert = params.signed_by(&server_key, &root).unwrap();
        let tls_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![server_cert.der().clone()],
                PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls_config));

        let (inter_pem, inter) = ca("ASH Intermediate CA - ro", Some(&root));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = format!("localhost:{}", listener.local_addr().unwrap().port());

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let Ok(stream) = acceptor.accept(tcp).await else {
                return;
            };
            let (mut reader, mut writer) = stream.compat().split();
            let request =
                api::Request::from(api::wire::Request::decode(&mut reader).await.unwrap());
            let api::Request::Session(session::Request::Auth(auth)) = request else {
                panic!("expected Session.Auth, got {request:?}");
            };
            let result = if auth.token == api::Token::from("good-token") {
                let mut csr =
                    CertificateSigningRequestParams::from_pem(auth.public_key.as_ref()).unwrap();
                assert_eq!(csr.public_key.algorithm(), &PKCS_ECDSA_P256_SHA256);
                csr.params.subject_alt_names = api::identity::leaf_uris(
                    &Role::from("ro"),
                    api::AccountId::from(7u128),
                    session::SessionId::from(api::Id::from(9u128)),
                )
                .into_iter()
                .map(|uri| SanType::URI(uri.try_into().unwrap()))
                .collect();
                csr.params.is_ca = IsCa::ExplicitNoCa;
                csr.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
                csr.params.not_after = OffsetDateTime::now_utc() + Duration::hours(8);
                let leaf = csr.signed_by(&inter).unwrap();
                Ok(session::Session {
                    id: session::SessionId::from(api::Id::from(9u128)),
                    role: Role::from("ro"),
                    cert: api::Cert::from(format!("{}{inter_pem}", leaf.pem())),
                    ttl: Ttl::from(8 * 3600),
                })
            } else {
                Err(api::Reason::from("Invalid token"))
            };
            let response = api::Response::Session(session::Response::AuthAck(session::AuthAck {
                correlation_id: auth.correlation_id,
                result,
            }));
            api::wire::Response::from(response)
                .encode(&mut writer)
                .await
                .unwrap();
            futures_util::io::AsyncWriteExt::flush(&mut writer)
                .await
                .unwrap();
            // keep the connection open until the client has read the answer
            let mut rest = vec![];
            let _ = reader.read_to_end(&mut rest).await;
        });
        (root_pem, addr)
    }

    fn invite_for(root_pem: &str, authd: String, token: &str) -> Invite {
        Invite {
            authd,
            ashd: Some("localhost:2222".to_owned()),
            token: token.to_owned(),
            expires_at: timefmt::now_unix() + 600,
            root_ca: root_pem.to_owned(),
        }
    }

    #[tokio::test]
    async fn enrol_against_a_fake_authd_stores_a_usable_identity() {
        let (root_pem, addr) = fake_authd().await;
        let config = tempfile::tempdir().unwrap();
        let invite = invite_for(&root_pem, addr.clone(), "good-token");

        let enrolled = redeem(&invite, config.path(), None).await.unwrap();

        assert!(matches!(
            &enrolled.subject,
            Subject::Session { role, account_id, session_id }
                if *role == Role::from("ro")
                    && account_id.to_string() == "7"
                    && session_id.to_string() == "9"
        ));
        assert!(enrolled.not_after > SystemTime::now() + std::time::Duration::from_secs(7 * 3600));

        // profile name is derived from the authd address
        let profile = enrolled.profile;
        assert_eq!(profile.name(), addr.replace(':', "_"));
        assert_eq!(profile.roles(), ["ro"]);
        assert_eq!(
            profile.info().unwrap(),
            Info {
                authd: addr,
                ashd: Some("localhost:2222".to_owned())
            }
        );
        assert_eq!(profile.root_pem().unwrap(), root_pem);
        assert_eq!(
            std::fs::metadata(profile.dir()).unwrap().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&enrolled.key_file).unwrap().mode() & 0o777,
            0o600
        );

        // the stored chain is accepted by `claims` and the key belongs to it
        let identity = profile.identity("ro").unwrap();
        assert_eq!(identity.chain.len(), 2);
        let claims = x509::claims(&identity.chain).unwrap();
        assert_eq!(claims.not_after, enrolled.not_after);
        let key = KeyPair::from_pem(&std::fs::read_to_string(&enrolled.key_file).unwrap()).unwrap();
        let (_, leaf) = x509_parser::parse_x509_certificate(&identity.chain[0]).unwrap();
        assert_eq!(
            leaf.tbs_certificate
                .subject_pki
                .subject_public_key
                .data
                .as_ref(),
            key.der_bytes()
        );
        // and a TLS client can be built from it, trusting the stored root
        tls::connector(profile.roots().unwrap(), Some(identity)).unwrap();

        // `connect` accepts it for its role and only for its role
        let now = SystemTime::now();
        let ok = crate::connect::load_session(&profile, "ro", now).unwrap();
        assert_eq!(ok.1.not_after, claims.not_after);
        let err = crate::connect::load_session(&profile, "dev", now).unwrap_err();
        assert!(err.to_string().contains("ro"), "{err}");
        let far = now + std::time::Duration::from_secs(9 * 3600);
        let err = crate::connect::load_session(&profile, "ro", far).unwrap_err();
        assert!(err.to_string().contains("enrol"), "{err}");
    }

    #[tokio::test]
    async fn a_rejected_token_is_an_error_and_stores_nothing() {
        let (root_pem, addr) = fake_authd().await;
        let config = tempfile::tempdir().unwrap();
        let invite = invite_for(&root_pem, addr, "wrong-token");

        let err = redeem(&invite, config.path(), Some("p")).await.unwrap_err();
        assert!(err.to_string().contains("Invalid token"), "{err}");
        assert!(!config.path().join("p").exists());
    }

    #[tokio::test]
    async fn an_untrusted_server_is_refused() {
        let (_root_pem, addr) = fake_authd().await;
        let config = tempfile::tempdir().unwrap();
        // the invite pins some other root
        let mut invite = invite(timefmt::now_unix());
        invite.authd = addr;
        let err = redeem(&invite, config.path(), Some("p")).await.unwrap_err();
        assert!(err.to_string().contains("TLS"), "{err}");
        assert!(!config.path().join("p").exists());
    }
}
