use std::sync::Arc;

use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{self, RootCertStore, server::WebPkiClientVerifier},
};

use crate::{Error, ca::Paths};

/// The authd listener: a server certificate from the root CA, and an
/// *optional* client certificate. Enrolment has no certificate yet, the admin
/// requests are authorised per request (see `service`).
pub(crate) fn acceptor(paths: &Paths) -> crate::Result<TlsAcceptor> {
    let config_err = |what: &str, err: &dyn std::fmt::Display| {
        log::error!("{what}: {err}");
        Error::Tls(what.to_owned())
    };

    let chain = CertificateDer::pem_file_iter(paths.server_cert())
        .map_err(|e| config_err("server certificate", &e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| config_err("server certificate", &e))?;
    let key = PrivateKeyDer::from_pem_file(paths.server_key())
        .map_err(|e| config_err("server key", &e))?;

    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(paths.root_cert_path())
        .map_err(|e| config_err("root certificate", &e))?
    {
        let cert = cert.map_err(|e| config_err("root certificate", &e))?;
        roots
            .add(cert)
            .map_err(|e| config_err("root certificate", &e))?;
    }

    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .allow_unauthenticated()
        .build()
        .map_err(|e| config_err("client verifier", &e))?;

    let config = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(|e| config_err("server identity", &e))?;

    Ok(TlsAcceptor::from(Arc::new(config)))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use api::{
        CorrelationId, PublicKey, Role, Token, account,
        account::Account,
        admin,
        session::{self, SessionId},
    };
    use broto::{Decode as _, Encode as _};
    use futures_util::io::AsyncReadExt as _;
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
    use tokio::{
        net::{TcpListener, TcpStream},
        sync::Mutex,
    };
    use tokio_rustls::{TlsConnector, rustls::pki_types::ServerName};
    use tokio_util::compat::TokioAsyncReadCompatExt as _;

    use super::*;
    use crate::{bootstrap, service, store::Store, test_util::init_ids};

    struct Fixture {
        _dir: tempfile::TempDir,
        addr: std::net::SocketAddr,
        root: RootCertStore,
        admin_dir: std::path::PathBuf,
    }

    async fn start() -> Fixture {
        init_ids();
        let dir = tempfile::tempdir().unwrap();
        let admin_dir = dir.path().join("admin");
        bootstrap::run(
            dir.path(),
            &dir.path().join("db"),
            &["localhost".to_owned()],
            "alice",
            &admin_dir,
        )
        .await
        .unwrap();

        let store = Store::new(dir.path().join("db"), dir.path()).await.unwrap();
        let paths = store.ca_paths().clone();
        let acceptor = acceptor(&paths).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let audit = audit::Audit::open(dir.path().join("audit.jsonl"), "authd").unwrap();
        tokio::spawn(service::serve_tls(
            Arc::new(service::Shared {
                store: Mutex::new(store),
                audit,
                priv_ash: None,
            }),
            listener,
            acceptor,
        ));

        let mut root = RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(admin_dir.join("root.crt")).unwrap() {
            root.add(cert.unwrap()).unwrap();
        }
        Fixture {
            _dir: dir,
            addr,
            root,
            admin_dir,
        }
    }

    /// Sends `requests` over TLS, optionally with the admin certificate, and
    /// returns the responses.
    async fn talk(fx: &Fixture, admin: bool, requests: Vec<api::Request>) -> Vec<api::Response> {
        let builder = rustls::ClientConfig::builder().with_root_certificates(fx.root.clone());
        let config = if admin {
            let chain = CertificateDer::pem_file_iter(fx.admin_dir.join("admin.crt"))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            let key = PrivateKeyDer::from_pem_file(fx.admin_dir.join("admin.key")).unwrap();
            builder.with_client_auth_cert(chain, key).unwrap()
        } else {
            builder.with_no_client_auth()
        };
        let stream = TcpStream::connect(fx.addr).await.unwrap();
        let stream = TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("localhost").unwrap(), stream)
            .await
            .unwrap();
        let (mut reader, mut writer) = stream.compat().split();
        let mut responses = vec![];
        for request in requests {
            api::wire::Request::from(request)
                .encode(&mut writer)
                .await
                .unwrap();
            responses.push(api::Response::from(
                api::wire::Response::decode(&mut reader).await.unwrap(),
            ));
        }
        responses
    }

    fn add_account() -> api::Request {
        api::Request::Account(account::Request::Add(account::Add {
            correlation_id: CorrelationId::from(1),
            account: Account {
                email: "bob@example.com".into(),
                roles: vec![Role::from("ro")].into(),
            },
        }))
    }

    fn redeem(token: Token) -> api::Request {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let csr = CertificateParams::new(vec![])
            .unwrap()
            .serialize_request(&key)
            .unwrap();
        api::Request::Session(session::Request::Auth(session::Auth {
            correlation_id: CorrelationId::from(2),
            token,
            public_key: PublicKey::from(csr.pem().unwrap()),
        }))
    }

    #[tokio::test]
    async fn anonymous_is_limited_to_redeeming_and_admin_is_not() {
        let fx = start().await;

        // no client certificate: administration is refused
        let responses = talk(&fx, false, vec![add_account()]).await;
        let message = format!("{responses:?}");
        assert!(message.contains("Permission denied"), "{message}");

        // ... but redeeming is reachable (and fails for a bogus token)
        let responses = talk(&fx, false, vec![redeem(Token::from("bogus".to_owned()))]).await;
        assert!(format!("{responses:?}").contains("Invalid token"));

        // the admin certificate, through the real handshake, is authorised
        let responses = talk(
            &fx,
            true,
            vec![
                add_account(),
                api::Request::Admin(admin::Request::List(admin::List {
                    correlation_id: CorrelationId::from(3),
                })),
            ],
        )
        .await;
        assert!(
            matches!(
                &responses[0],
                api::Response::Account(account::Response::AddAck(account::AddAck {
                    result: Ok(_),
                    ..
                }))
            ),
            "{responses:?}"
        );
        let api::Response::Admin(admin::Response::ListAck(admin::ListAck {
            result: Ok(admins),
            ..
        })) = &responses[1]
        else {
            panic!("{responses:?}");
        };
        assert_eq!(admins.len(), 1);
        assert_eq!(admins[0].handle, "alice");
    }

    #[tokio::test]
    async fn full_enrolment_over_tls_issues_a_session_cert_that_is_not_admin() {
        let fx = start().await;

        // admin adds an account and a token
        let responses = talk(&fx, true, vec![add_account()]).await;
        let api::Response::Account(account::Response::AddAck(account::AddAck {
            result: Ok(account_id),
            ..
        })) = &responses[0]
        else {
            panic!("{responses:?}");
        };
        let responses = talk(
            &fx,
            true,
            vec![api::Request::Token(api::token::Request::Generate(
                api::token::Generate {
                    correlation_id: CorrelationId::from(4),
                    account_id: *account_id,
                    role: Role::from("ro"),
                    ttl: api::Ttl::from(3600),
                    additional_device: false.into(),
                },
            ))],
        )
        .await;
        let api::Response::Token(api::token::Response::GenerateAck(api::token::GenerateAck {
            result: Ok(token),
            ..
        })) = &responses[0]
        else {
            panic!("{responses:?}");
        };

        // the user redeems it anonymously
        let responses = talk(&fx, false, vec![redeem(token.clone())]).await;
        let api::Response::Session(session::Response::AuthAck(session::AuthAck {
            result: Ok(session),
            ..
        })) = &responses[0]
        else {
            panic!("{responses:?}");
        };
        let _: SessionId = session.id;

        // the chain says session/ro/<account>, never admin
        let chain: String = session.cert.clone().into();
        let ders = CertificateDer::pem_slice_iter(chain.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(ders.len(), 2);
        let claims = api::identity::x509::claims(&ders).unwrap();
        assert!(matches!(
            claims.subject,
            api::identity::x509::Subject::Session { role, account_id: a, .. }
                if role == Role::from("ro") && a == *account_id
        ));
    }
}
