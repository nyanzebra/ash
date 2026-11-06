use std::{
    io::Write as _,
    os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
};

use api::{AccountId, AdminId, PublicKey, Role, Ttl, identity, session::SessionId};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateSigningRequestParams,
    DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256, SanType,
};
use time::{Duration, OffsetDateTime};

mod store;
pub(crate) use store::Store;
use tokio::fs::{create_dir_all, read_dir, read_to_string, remove_file};

use crate::Error;

const SECRET_DIR: &str = "var/lib/ash-auth/ca";
const CERT_DIR: &str = "etc/ash-auth/certs";
const ROLES: &str = "roles";

/// Role names are used in file paths and certificate URIs, so they must be
/// restricted, see [`Role::is_valid`].
pub(crate) fn validate_role(role: &Role) -> crate::Result<()> {
    if role.is_valid() {
        Ok(())
    } else {
        Err(Error::InvalidRole(role.clone()))
    }
}

/// Where the CA material lives, relative to a root directory (`/` in
/// production).
#[derive(Clone, Debug)]
pub(crate) struct Paths {
    root: PathBuf,
}

impl Paths {
    pub(crate) fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn secret_dir(&self) -> PathBuf {
        self.root.join(SECRET_DIR)
    }

    fn cert_dir(&self) -> PathBuf {
        self.root.join(CERT_DIR)
    }

    fn role_secret_dir(&self) -> PathBuf {
        self.secret_dir().join(ROLES)
    }

    fn role_cert_dir(&self) -> PathBuf {
        self.cert_dir().join(ROLES)
    }

    fn root_key(&self) -> PathBuf {
        self.secret_dir().join("root.key")
    }

    fn root_cert(&self) -> PathBuf {
        self.cert_dir().join("root.crt")
    }

    fn admin_key(&self) -> PathBuf {
        self.secret_dir().join("admin.key")
    }

    fn admin_cert(&self) -> PathBuf {
        self.cert_dir().join("admin.crt")
    }

    pub(crate) fn server_key(&self) -> PathBuf {
        self.secret_dir().join("tls").join("server.key")
    }

    pub(crate) fn server_cert(&self) -> PathBuf {
        self.cert_dir().join("server.crt")
    }

    pub(crate) fn root_cert_path(&self) -> PathBuf {
        self.root_cert()
    }

    fn role_key(&self, role: &str) -> PathBuf {
        self.role_secret_dir().join(format!("{role}.key"))
    }

    fn role_cert(&self, role: &str) -> PathBuf {
        self.role_cert_dir().join(format!("{role}.crt"))
    }
}

#[derive(Debug)]
pub(crate) struct CA {
    issuer: Issuer<'static, KeyPair>,
    cert_pem: String,
}

impl CA {
    fn generate(params: CertificateParams) -> crate::Result<Self> {
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;

        let cert = params.clone().self_signed(&key_pair)?;
        let cert_pem = cert.pem();
        let issuer = Issuer::new(params, key_pair);

        Ok(Self { issuer, cert_pem })
    }

    fn sign(&self, params: CertificateParams) -> crate::Result<Self> {
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;

        let cert = params.clone().signed_by(&key_pair, &self.issuer)?;
        let cert_pem = cert.pem();
        let issuer = Issuer::new(params, key_pair);

        Ok(Self { issuer, cert_pem })
    }

    fn signed_by(&self, csr: CertificateSigningRequestParams) -> crate::Result<Certificate> {
        csr.signed_by(&self.issuer).map_err(Error::Rcgen)
    }
}

#[derive(Debug)]
pub(crate) struct PermanentCA {
    ca: CA,
    key_path: PathBuf,
    cert_path: PathBuf,
}

impl PermanentCA {
    async fn delete(&self) -> crate::Result<()> {
        remove_file(&self.key_path).await?;
        remove_file(&self.cert_path).await?;
        Ok(())
    }

    async fn load(key_path: PathBuf, cert_path: PathBuf) -> crate::Result<Self> {
        let cert_pem = read_to_string(&cert_path).await?;
        let key_pem = read_to_string(&key_path).await?;

        let key_pair = KeyPair::from_pem(&key_pem)?;
        let issuer = Issuer::from_ca_cert_pem(&cert_pem, key_pair)?;

        Ok(Self {
            ca: CA { cert_pem, issuer },
            key_path,
            cert_path,
        })
    }

    /// Saves the CA, refusing to overwrite anything that already exists.
    async fn save(&self) -> crate::Result<()> {
        let key = self.ca.issuer.key().serialize_pem();
        let cert = self.ca.cert_pem.clone();
        let (key_path, cert_path) = (self.key_path.clone(), self.cert_path.clone());

        for parent in [key_path.parent(), cert_path.parent()]
            .into_iter()
            .flatten()
        {
            create_dir_all(parent).await.inspect_err(|err| {
                log::error!("unable to create parent directory '{parent:?}': {err}")
            })?;
        }

        tokio::task::spawn_blocking(move || {
            // Key first: a cert without its key is harmless, the reverse is
            // not recoverable.
            write_new(&key_path, key.as_bytes(), 0o600)?;
            write_new(&cert_path, cert.as_bytes(), 0o644)
        })
        .await
        .map_err(std::io::Error::other)??;

        Ok(())
    }
}

/// Creates `path` with `mode` (no window with looser permissions), failing
/// if it already exists.
pub(crate) fn write_new(path: &Path, contents: &[u8], mode: u32) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .inspect_err(|err| log::error!("unable to create '{path:?}': {err}"))?;
    file.write_all(contents)?;
    file.sync_all()?;
    // The umask may have removed bits that were asked for.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

/// Writes `contents` to `path` by way of a new file renamed over it, so a
/// reader sees the old or the new file, never half of one. With `owner` the
/// file is handed to that (uid, gid) first, otherwise it keeps the owner of
/// the file it replaces, if there is one.
pub(crate) fn replace_file(
    path: &Path,
    contents: &[u8],
    mode: u32,
    owner: Option<(u32, u32)>,
) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    let owner = owner.or_else(|| {
        std::fs::metadata(path)
            .ok()
            .map(|meta| (meta.uid(), meta.gid()))
    });
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".new");
    let tmp = PathBuf::from(tmp);
    let _ = std::fs::remove_file(&tmp);
    write_new(&tmp, contents, mode)?;
    if let Some((uid, gid)) = owner {
        std::os::unix::fs::chown(&tmp, Some(uid), Some(gid))?;
    }
    std::fs::rename(&tmp, path)
}

impl PermanentCA {
    fn sign(&self, params: CertificateParams) -> crate::Result<CA> {
        self.ca.sign(params)
    }

    fn signed_by(&self, csr: CertificateSigningRequestParams) -> crate::Result<Certificate> {
        self.ca.signed_by(csr)
    }
}

#[derive(Debug)]
pub(crate) struct RootCA {
    ca: PermanentCA,
    paths: Paths,
}

impl RootCA {
    pub(crate) async fn load(paths: &Paths) -> crate::Result<Self> {
        let ca = PermanentCA::load(paths.root_key(), paths.root_cert()).await?;
        Ok(Self {
            ca,
            paths: paths.clone(),
        })
    }

    pub(crate) async fn save(&self) -> crate::Result<()> {
        self.ca.save().await
    }

    pub(crate) fn generate(paths: &Paths) -> crate::Result<Self> {
        let mut params = CertificateParams::new(vec![])?;
        // The root only signs role intermediates.
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = OffsetDateTime::now_utc();
        params.not_after = OffsetDateTime::now_utc() + Duration::days(3650);

        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "ASH Root CA");
        dn.push(DnType::OrganizationName, "ASH");
        params.distinguished_name = dn;

        let ca = CA::generate(params)?;
        let permanent_ca = PermanentCA {
            ca,
            key_path: paths.root_key(),
            cert_path: paths.root_cert(),
        };

        log::info!("root CA generated (ECDSA P-256)");

        Ok(Self {
            ca: permanent_ca,
            paths: paths.clone(),
        })
    }

    pub(crate) fn intermediate(&self, role: &Role) -> crate::Result<IntermediateCA> {
        validate_role(role)?;

        let mut params = CertificateParams::new(vec![])?;
        // Intermediates only sign leaves.
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = OffsetDateTime::now_utc();
        params.not_after = OffsetDateTime::now_utc() + Duration::days(365);

        let mut distinguished_name = DistinguishedName::new();
        distinguished_name.push(DnType::CommonName, identity::intermediate_common_name(role));
        distinguished_name.push(DnType::OrganizationName, "ASH");
        params.distinguished_name = distinguished_name;

        let ca = self.ca.sign(params)?;
        let permanent_ca = PermanentCA {
            ca,
            key_path: self.paths.role_key(role.as_ref()),
            cert_path: self.paths.role_cert(role.as_ref()),
        };

        log::info!("intermediate CA generated for role '{role}' (ECDSA P-256)");
        Ok(IntermediateCA {
            ca: permanent_ca,
            role: role.clone(),
        })
    }

    pub(crate) fn admin(&self) -> crate::Result<AdminCA> {
        let mut params = CertificateParams::new(vec![])?;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = OffsetDateTime::now_utc();
        params.not_after = OffsetDateTime::now_utc() + Duration::days(365 * 5);

        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, identity::ADMIN_CA_COMMON_NAME);
        dn.push(DnType::OrganizationName, "ASH");
        params.distinguished_name = dn;

        let ca = self.ca.sign(params)?;
        log::info!("admin CA generated (ECDSA P-256)");
        Ok(AdminCA {
            ca: PermanentCA {
                ca,
                key_path: self.paths.admin_key(),
                cert_path: self.paths.admin_cert(),
            },
        })
    }

    /// Issues the TLS server certificate for `names` (DNS names or IP
    /// addresses), valid for a year.
    pub(crate) fn server_cert(&self, names: &[String]) -> crate::Result<ServerCert> {
        let mut params = CertificateParams::new(names.to_vec())?;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.not_before = OffsetDateTime::now_utc();
        params.not_after = OffsetDateTime::now_utc() + Duration::days(365);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "ASH Auth Server");
        params.distinguished_name = dn;

        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let cert = params.signed_by(&key, &self.ca.ca.issuer)?;
        Ok(ServerCert {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        })
    }

    pub(crate) fn cert_pem(&self) -> &str {
        &self.ca.ca.cert_pem
    }
}

/// The TLS identity of the authd listener.
pub(crate) struct ServerCert {
    pub(crate) cert_pem: String,
    pub(crate) key_pem: String,
}

/// What a server certificate on disk says about itself.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct ServerCertInfo {
    /// DNS names and IP addresses, as given when it was issued.
    pub(crate) names: Vec<String>,
    /// Unix time.
    pub(crate) not_after: i64,
}

impl ServerCertInfo {
    pub(crate) fn read(path: &Path) -> crate::Result<Self> {
        use x509_parser::{
            extensions::{GeneralName, ParsedExtension},
            pem::parse_x509_pem,
        };

        let bad = |what: &str| Error::Tls(format!("{}: {what}", path.display()));
        let pem = std::fs::read(path)?;
        let (_, pem) = parse_x509_pem(&pem).map_err(|_| bad("not a PEM certificate"))?;
        let cert = pem.parse_x509().map_err(|_| bad("not a certificate"))?;
        let mut names = vec![];
        for ext in cert.extensions() {
            if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
                for name in &san.general_names {
                    match name {
                        GeneralName::DNSName(dns) => names.push((*dns).to_owned()),
                        GeneralName::IPAddress(ip) => match ip.len() {
                            4 => names.push(
                                std::net::Ipv4Addr::from(
                                    <[u8; 4]>::try_from(*ip).expect("4 bytes"),
                                )
                                .to_string(),
                            ),
                            16 => names.push(
                                std::net::Ipv6Addr::from(
                                    <[u8; 16]>::try_from(*ip).expect("16 bytes"),
                                )
                                .to_string(),
                            ),
                            _ => return Err(bad("odd IP address in the SAN")),
                        },
                        _ => {}
                    }
                }
            }
        }
        if names.is_empty() {
            return Err(bad("no names in the certificate"));
        }
        Ok(Self {
            names,
            not_after: cert.validity().not_after.timestamp(),
        })
    }
}

impl ServerCert {
    /// Replaces the certificate and key below `paths` atomically (the files
    /// are written next to them and renamed), keeping their owner. Used to
    /// renew: a reader sees the old pair or the new one, never half of one.
    pub(crate) async fn replace(&self, paths: &Paths) -> crate::Result<()> {
        let (cert_path, key_path) = (paths.server_cert(), paths.server_key());
        let (cert, key) = (self.cert_pem.clone(), self.key_pem.clone());
        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            // The key goes first: a key without its certificate is only
            // a failed start, the other way round could serve a bad pair.
            replace_file(&key_path, key.as_bytes(), 0o600, None)?;
            replace_file(&cert_path, cert.as_bytes(), 0o644, None)
        })
        .await
        .map_err(std::io::Error::other)??;
        Ok(())
    }

    /// Writes the certificate and key below `paths`, never overwriting.
    pub(crate) async fn save(&self, paths: &Paths) -> crate::Result<()> {
        let (cert_path, key_path) = (paths.server_cert(), paths.server_key());
        for parent in [cert_path.parent(), key_path.parent()]
            .into_iter()
            .flatten()
        {
            create_dir_all(parent).await?;
        }
        let (cert, key) = (self.cert_pem.clone(), self.key_pem.clone());
        tokio::task::spawn_blocking(move || {
            write_new(&key_path, key.as_bytes(), 0o600)?;
            write_new(&cert_path, cert.as_bytes(), 0o644)
        })
        .await
        .map_err(std::io::Error::other)??;
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) struct IntermediateCA {
    ca: PermanentCA,
    role: Role,
}

/// A freshly issued leaf certificate.
pub(crate) struct Issued {
    /// The leaf followed by its intermediate, the root is the trust anchor
    /// and is not included.
    pub(crate) chain_pem: String,
}

impl IntermediateCA {
    pub(crate) async fn delete(&self) -> crate::Result<()> {
        self.ca.delete().await
    }

    pub(crate) fn role(&self) -> &Role {
        &self.role
    }

    pub(crate) async fn save(&self) -> crate::Result<()> {
        self.ca.save().await
    }

    /// Issues a client certificate for the CSR in `public_key`.
    ///
    /// The identity is carried in URI SANs, nothing from the CSR other than
    /// its (ECDSA P-256) key is trusted:
    ///
    /// - `urn:ash:role:<role>`
    /// - `urn:ash:account:<id>`
    /// - `urn:ash:session:<id>`
    pub(crate) fn session(
        &self,
        id: SessionId,
        account_id: AccountId,
        public_key: &PublicKey,
        ttl: Ttl,
    ) -> crate::Result<Issued> {
        issue_leaf(
            &self.ca,
            public_key,
            identity::leaf_uris(&self.role, account_id, id),
            &format!("{id}"),
            &format!("ASH Role - {}", self.role),
            ttl,
        )
    }
}

/// Signs the CSR in `public_key` with `ca`. The identity is carried only in
/// `uris`; nothing from the CSR other than its (ECDSA P-256) key is trusted.
fn issue_leaf(
    ca: &PermanentCA,
    public_key: &PublicKey,
    uris: impl IntoIterator<Item = String>,
    common_name: &str,
    organization: &str,
    ttl: Ttl,
) -> crate::Result<Issued> {
    let mut csr = CertificateSigningRequestParams::from_pem(public_key.as_ref())?;
    if csr.public_key.algorithm() != &PKCS_ECDSA_P256_SHA256 {
        return Err(Error::InvalidCsr("key must be ECDSA P-256"));
    }

    csr.params.subject_alt_names = uris
        .into_iter()
        .map(|uri| {
            uri.try_into()
                .map(SanType::URI)
                .map_err(|_| Error::InvalidCsr("identity is not a valid URI"))
        })
        .collect::<crate::Result<_>>()?;

    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    dn.push(DnType::OrganizationName, organization);

    csr.params.distinguished_name = dn;
    csr.params.is_ca = IsCa::ExplicitNoCa;
    csr.params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    csr.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    csr.params.custom_extensions = vec![];
    csr.params.not_before = OffsetDateTime::now_utc();
    csr.params.not_after = OffsetDateTime::now_utc() + Duration::seconds(u64::from(ttl) as i64);

    let cert = ca.signed_by(csr)?;
    let chain_pem = format!("{}{}", cert.pem(), ca.ca.cert_pem);
    Ok(Issued { chain_pem })
}

/// The CA that signs administrator certificates. It is separate from the role
/// CAs, so a session certificate can never act as an admin.
#[derive(Debug)]
pub(crate) struct AdminCA {
    ca: PermanentCA,
}

impl AdminCA {
    async fn load(paths: &Paths) -> crate::Result<Self> {
        Ok(Self {
            ca: PermanentCA::load(paths.admin_key(), paths.admin_cert()).await?,
        })
    }

    pub(crate) async fn save(&self) -> crate::Result<()> {
        self.ca.save().await
    }

    /// Issues an administrator certificate, valid for `ttl`.
    pub(crate) fn issue(
        &self,
        id: AdminId,
        handle: &str,
        public_key: &PublicKey,
        ttl: Ttl,
    ) -> crate::Result<Issued> {
        issue_leaf(
            &self.ca,
            public_key,
            [identity::admin_uri(id)],
            handle,
            "ASH Admin",
            ttl,
        )
    }
}

/// Loads every role intermediate found on disk.
async fn intermediates(paths: &Paths) -> crate::Result<Vec<IntermediateCA>> {
    let mut cert_entries = match read_dir(paths.role_cert_dir()).await {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(e.into()),
    };

    let mut res = vec![];

    while let Some(entry) = cert_entries.next_entry().await? {
        let cert_path = entry.path();

        let Some(role) = cert_path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".crt"))
            .map(|n| Role::from(n.to_owned()))
        else {
            continue;
        };
        if validate_role(&role).is_err() {
            log::warn!("ignoring certificate with invalid role name {cert_path:?}");
            continue;
        }

        let key_path = paths.role_key(role.as_ref());
        if !key_path.exists() {
            log::warn!("cert found for role '{role}' but no matching key at {key_path:?}");
            continue;
        }

        // A role we cannot load must not silently disappear, the caller
        // decides what to do about it.
        let ca = PermanentCA::load(key_path, cert_path).await?;
        res.push(IntermediateCA { ca, role });
    }

    Ok(res)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use rcgen::CertificateParams;
    use x509_parser::{
        extensions::GeneralName,
        prelude::{FromDer as _, X509Certificate},
    };

    use super::*;
    use crate::test_util::init_ids;

    fn csr(alg: &'static rcgen::SignatureAlgorithm) -> (KeyPair, PublicKey) {
        let key = KeyPair::generate_for(alg).unwrap();
        let csr = CertificateParams::new(vec!["evil.example".to_string()])
            .unwrap()
            .serialize_request(&key)
            .unwrap();
        (key, PublicKey::from(csr.pem().unwrap()))
    }

    fn der(pem: &str) -> Vec<u8> {
        pem::parse(pem).unwrap().into_contents()
    }

    fn uris(cert: &X509Certificate<'_>) -> BTreeSet<String> {
        cert.subject_alternative_name()
            .unwrap()
            .expect("san")
            .value
            .general_names
            .iter()
            .filter_map(|n| match n {
                GeneralName::URI(u) => Some(u.to_string()),
                _ => None,
            })
            .collect()
    }

    #[tokio::test]
    async fn save_load_roundtrip_and_chain() {
        init_ids();
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());

        let root = RootCA::generate(&paths).unwrap();
        root.save().await.unwrap();
        let role = Role::from("read-only");
        let inter = root.intermediate(&role).unwrap();
        inter.save().await.unwrap();

        // A new process must find both again.
        let root2 = RootCA::load(&paths).await.unwrap();
        assert_eq!(root2.cert_pem(), root.cert_pem());
        let loaded = intermediates(&paths).await.unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].role(), &role);

        // Key files are private.
        let mode = std::fs::metadata(paths.root_key())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let mode = std::fs::metadata(paths.role_key("read-only"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);

        // Issue from the reloaded intermediate.
        let (_key, csr) = csr(&PKCS_ECDSA_P256_SHA256);
        let session_id = SessionId::generate();
        let account_id = AccountId::generate();
        let issued = loaded[0]
            .session(session_id, account_id, &csr, Ttl::from(3600))
            .unwrap();

        let certs = pem::parse_many(&issued.chain_pem).unwrap();
        assert_eq!(certs.len(), 2, "leaf + intermediate");
        let (_, leaf) = X509Certificate::from_der(certs[0].contents()).unwrap();
        let (_, inter_cert) = X509Certificate::from_der(certs[1].contents()).unwrap();
        let root_der = der(root.cert_pem());
        let (_, root_cert) = X509Certificate::from_der(&root_der).unwrap();

        // chain validates up to the root
        leaf.verify_signature(Some(inter_cert.public_key()))
            .unwrap();
        inter_cert
            .verify_signature(Some(root_cert.public_key()))
            .unwrap();
        root_cert.verify_signature(None).unwrap();

        // identity is in SAN URIs, nothing from the CSR leaked in
        assert_eq!(
            uris(&leaf),
            BTreeSet::from([
                format!("{}read-only", identity::URN_ROLE),
                format!("{}{account_id}", identity::URN_ACCOUNT),
                format!("{}{session_id}", identity::URN_SESSION),
            ])
        );
        assert!(
            !leaf
                .subject_alternative_name()
                .unwrap()
                .unwrap()
                .value
                .general_names
                .iter()
                .any(|n| matches!(n, GeneralName::DNSName(_)))
        );
        assert!(!leaf.is_ca());
        assert!(
            leaf.extended_key_usage()
                .unwrap()
                .unwrap()
                .value
                .client_auth
        );
        let lifetime =
            leaf.validity().not_after.timestamp() - leaf.validity().not_before.timestamp();
        assert_eq!(lifetime, 3600);
    }

    #[test]
    fn rejects_non_p256_keys() {
        init_ids();
        let paths = Paths::new("/nonexistent");
        let root = RootCA::generate(&paths).unwrap();
        let inter = root.intermediate(&Role::from("a")).unwrap();
        let (_key, csr) = csr(&rcgen::PKCS_ED25519);
        let err = inter
            .session(
                SessionId::generate(),
                AccountId::generate(),
                &csr,
                Ttl::from(60),
            )
            .err()
            .expect("must reject");
        assert!(matches!(err, Error::InvalidCsr(_)), "{err}");
    }
}
