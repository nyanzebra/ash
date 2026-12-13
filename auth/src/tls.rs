use std::sync::Arc;

use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{self, RootCertStore, server::WebPkiClientVerifier},
};

use crate::{Error, ca::Paths, error::TlsFile};

/// The authd listener: a server certificate from the root CA, and an
/// *optional* client certificate. Enrolment has no certificate yet, the admin
/// requests are authorised per request (see `service`).
pub(crate) fn acceptor(paths: &Paths) -> crate::Result<TlsAcceptor> {
    let pem = |what| move |source| Error::Pem { what, source };

    let chain = CertificateDer::pem_file_iter(paths.server_cert())
        .map_err(pem(TlsFile::ServerCertificate))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(pem(TlsFile::ServerCertificate))?;
    let key = PrivateKeyDer::from_pem_file(paths.server_key()).map_err(pem(TlsFile::ServerKey))?;

    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(paths.root_cert_path())
        .map_err(pem(TlsFile::RootCertificate))?
    {
        let cert = cert.map_err(pem(TlsFile::RootCertificate))?;
        roots.add(cert).map_err(Error::RootCertificate)?;
    }

    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .allow_unauthenticated()
        .build()
        .map_err(Error::ClientVerifier)?;

    let config = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(Error::ServerIdentity)?;

    Ok(TlsAcceptor::from(Arc::new(config)))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use api::{
        PublicKey, Role, Token, account,
        account::Account,
        admin,
        rpc::Call as _,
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

        audit_log::init(&Default::default()).unwrap();
        let store = Store::new(dir.path().join("db"), dir.path()).await.unwrap();
        let paths = store.ca_paths().clone();
        let acceptor = acceptor(&paths).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(service::serve_tls(
            Arc::new(service::Shared {
                store: Mutex::new(store),
                priv_ash: None,
                delivery: None,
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
            responses.push(
                api::wire::Response::decode(&mut reader)
                    .await
                    .unwrap()
                    .into_parts()
                    .1,
            );
        }
        responses
    }

    fn add_account() -> api::Request {
        account::Add {
            account: Account::new(vec![Role::from("ro")], vec![]).unwrap(),
        }
        .request()
    }

    fn redeem(token: Token) -> api::Request {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let csr = CertificateParams::new(vec![])
            .unwrap()
            .serialize_request(&key)
            .unwrap();
        session::Auth {
            token,
            public_key: PublicKey::from(csr.pem().unwrap()),
        }
        .request()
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
        let responses = talk(&fx, true, vec![add_account(), admin::List {}.request()]).await;
        assert!(
            matches!(account::Add::reply(responses[0].clone()), Some(Ok(_))),
            "{responses:?}"
        );
        let Some(Ok(admins)) = admin::List::reply(responses[1].clone()) else {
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
        let Some(Ok(account_id)) = account::Add::reply(responses[0].clone()) else {
            panic!("{responses:?}");
        };
        let responses = talk(
            &fx,
            true,
            vec![
                api::token::Generate {
                    account_id,
                    role: Role::from("ro"),
                    ttl: api::Ttl::from(3600),
                    additional_device: false,
                }
                .request(),
            ],
        )
        .await;
        let Some(Ok(token)) = api::token::Generate::reply(responses[0].clone()) else {
            panic!("{responses:?}");
        };

        // the user redeems it anonymously
        let responses = talk(&fx, false, vec![redeem(token)]).await;
        let Some(Ok(session)) = session::Auth::reply(responses[0].clone()) else {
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
                if role == Role::from("ro") && a == account_id
        ));
    }
}
