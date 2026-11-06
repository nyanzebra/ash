//! First-time setup, like generating a host key for `sshd`: creates the CAs,
//! the TLS server certificate and the first administrator.

use std::path::{Path, PathBuf};

use api::PublicKey;
use aws_lc_rs::digest::{SHA256, digest};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls_pki_types::{CertificateDer, pem::PemObject as _};

use crate::{Error, ca::write_new, store::Store};

pub(crate) struct Bootstrapped {
    /// SHA-256 of the root CA, for the operator to compare on the client.
    pub(crate) root_fingerprint: String,
    pub(crate) admin_dir: PathBuf,
}

/// `AA:BB:..` SHA-256 of the DER certificate in `pem`.
pub(crate) fn fingerprint(pem: &str) -> crate::Result<String> {
    let der = CertificateDer::from_pem_slice(pem.as_bytes())
        .map_err(|_| Error::Corrupt("root certificate"))?;
    let hash = digest(&SHA256, der.as_ref());
    Ok(hash
        .as_ref()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":"))
}

/// Creates everything authd needs below `root` and the first admin
/// credentials in `admin_dir`.
///
/// Refuses to run when an admin exists already, so it can never replace the
/// credentials of a working installation.
pub(crate) async fn run(
    root: &Path,
    db_path: &Path,
    server_names: &[String],
    admin_handle: &str,
    admin_dir: &Path,
) -> crate::Result<Bootstrapped> {
    if server_names.is_empty() {
        return Err(Error::Bootstrap("at least one server name is needed"));
    }
    let mut store = Store::new(db_path, root).await?;
    if store.has_admins()? {
        return Err(Error::Bootstrap("already bootstrapped, an admin exists"));
    }
    store.ensure_server_cert(server_names).await?;

    // The private key is generated here and never leaves the admin dir.
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let csr = CertificateParams::new(vec![])?
        .serialize_request(&key)?
        .pem()?;
    let session = store.bootstrap_admin(admin_handle, &PublicKey::from(csr))?;

    let root_pem = store.root_pem().to_owned();
    let chain: String = session.cert.into();
    let key_pem = key.serialize_pem();
    let dir = admin_dir.to_owned();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::create_dir_all(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        write_new(&dir.join("admin.key"), key_pem.as_bytes(), 0o600)?;
        write_new(&dir.join("admin.crt"), chain.as_bytes(), 0o644)?;
        write_new(&dir.join("root.crt"), root_pem.as_bytes(), 0o644)
    })
    .await
    .map_err(std::io::Error::other)??;

    Ok(Bootstrapped {
        root_fingerprint: fingerprint(store.root_pem())?,
        admin_dir: admin_dir.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::init_ids;

    #[tokio::test]
    async fn creates_everything_once() {
        init_ids();
        let dir = tempfile::tempdir().unwrap();
        let admin_dir = dir.path().join("admin");
        let names = vec!["auth.example.com".to_owned(), "10.0.0.5".to_owned()];

        let done = run(
            dir.path(),
            &dir.path().join("db"),
            &names,
            "alice",
            &admin_dir,
        )
        .await
        .unwrap();

        // fingerprint looks like 32 colon separated hex bytes
        assert_eq!(done.root_fingerprint.split(':').count(), 32);

        for file in ["admin.key", "admin.crt", "root.crt"] {
            assert!(admin_dir.join(file).exists(), "{file}");
        }
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&admin_dir.join("admin.key")), 0o600);
        assert_eq!(mode(&admin_dir), 0o700);
        assert!(dir.path().join("etc/ash-auth/certs/server.crt").exists());
        assert_eq!(
            mode(&dir.path().join("var/lib/ash-auth/ca/tls/server.key")),
            0o600
        );

        // the admin cert chains to the root and says what it should
        let chain = std::fs::read_to_string(admin_dir.join("admin.crt")).unwrap();
        let ders: Vec<_> = CertificateDer::pem_slice_iter(chain.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
        let claims = api::identity::x509::claims(&ders).unwrap();
        assert!(matches!(
            claims.subject,
            api::identity::x509::Subject::Admin { .. }
        ));

        // second run refuses, and changes nothing
        let key_before = std::fs::read(admin_dir.join("admin.key")).unwrap();
        let again = run(
            dir.path(),
            &dir.path().join("db"),
            &names,
            "mallory",
            &dir.path().join("other"),
        )
        .await;
        assert!(matches!(again, Err(Error::Bootstrap(_))));
        assert_eq!(
            std::fs::read(admin_dir.join("admin.key")).unwrap(),
            key_before
        );
        assert!(!dir.path().join("other").exists());
    }

    #[tokio::test]
    async fn needs_a_server_name() {
        init_ids();
        let dir = tempfile::tempdir().unwrap();
        let result = run(dir.path(), &dir.path().join("db"), &[], "alice", dir.path()).await;
        assert!(matches!(result, Err(Error::Bootstrap(_))));
    }
}
