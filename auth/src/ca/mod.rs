use std::{
    fs::{self, Permissions, set_permissions},
    os::unix::fs::PermissionsExt as _,
    path::PathBuf,
};

use api::{PublicKey, TTL, server::session::SessionId};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateSigningRequestParams,
    DistinguishedName, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ML_DSA_65,
};
use time::{Duration, OffsetDateTime};

mod store;
pub(crate) use store::Store;

use crate::Error;

const MAX_SESSION_TTL: u16 = u16::MAX;
const SECRET_DIR: &str = "/var/lib/ash-auth/ca";
const SECRET_DIR_ROLES: &str = "/var/lib/ash-auth/ca/roles";
const CERT_DIR: &str = "/etc/ash-auth/certs";
const CERT_DIR_ROLES: &str = "/etc/ash-auth/certs/roles";

pub(crate) fn intermediates() -> crate::Result<Vec<IntermediateCA>> {
    let certs = std::fs::read_dir(CERT_DIR_ROLES).inspect_err(|err| {
        log::debug!("unable to read intermediates due to '{err}'");
    })?;

    let secrets = std::fs::read_dir(SECRET_DIR_ROLES).inspect_err(|err| {
        log::debug!("unable to read intermediates due to '{err}'");
    })?;

    Ok(certs
        .zip(secrets)
        .filter_map(|(cert, secret)| {
            let cert_path = cert.ok()?.path();
            let secret_path = secret.ok()?.path();

            let cert_name = cert_path
                .file_name()
                .and_then(|n| n.to_str())?
                .strip_suffix(".crt")?
                .to_owned();

            let secret_name = secret_path
                .file_name()
                .and_then(|n| n.to_str())?
                .strip_suffix(".pem")?
                .to_owned();

            if secret_name != cert_name {
                log::error!(
                    "certificate name '{cert_name}' does not match secret name '{secret_name}'"
                );
                return None;
            }

            PermanentCA::load(cert_path, secret_path)
                .map(|ca| IntermediateCA {
                    ca,
                    role: cert_name,
                })
                .ok()
        })
        .collect())
}

pub(crate) struct CA {
    issuer: Issuer<'static, KeyPair>,
    cert_pem: String,
}

impl CA {
    fn generate(params: CertificateParams) -> crate::Result<Self> {
        let key_pair = KeyPair::generate_for(&PKCS_ML_DSA_65)?;

        let cert = params.clone().self_signed(&key_pair)?;
        let cert_pem = cert.pem();
        let issuer = Issuer::new(params, key_pair);

        Ok(Self { issuer, cert_pem })
    }

    fn sign(&self, params: CertificateParams) -> crate::Result<Self> {
        let key_pair = KeyPair::generate_for(&PKCS_ML_DSA_65)?;

        let cert = params.clone().signed_by(&key_pair, &self.issuer)?;
        let cert_pem = cert.pem();
        let issuer = Issuer::new(params, key_pair);

        Ok(Self { issuer, cert_pem })
    }

    fn signed_by(&self, csr: CertificateSigningRequestParams) -> crate::Result<Certificate> {
        csr.signed_by(&self.issuer).map_err(Error::Rcgen)
    }
}

pub(crate) struct PermanentCA {
    ca: CA,
    key_path: PathBuf,
    cert_path: PathBuf,
}

impl PermanentCA {
    fn delete(&self) -> crate::Result<()> {
        fs::remove_file(&self.key_path)?;
        fs::remove_file(&self.cert_path)?;
        Ok(())
    }

    fn load(key_path: PathBuf, cert_path: PathBuf) -> crate::Result<Self> {
        let key_pem = fs::read_to_string(&key_path)?;
        let cert_pem = fs::read_to_string(&cert_path)?;

        let key_pair = KeyPair::from_pem(&key_pem)?;
        let issuer = Issuer::from_ca_cert_pem(&cert_pem, key_pair)?;

        Ok(Self {
            ca: CA { cert_pem, issuer },
            key_path,
            cert_path,
        })
    }

    fn save(&self) -> crate::Result<()> {
        if let Some(parent) = self.cert_path.parent() {
            fs::create_dir_all(parent)?;

            fs::write(&self.cert_path, &self.ca.cert_pem)?;
            set_permissions(&self.cert_path, Permissions::from_mode(0o644))?;
        }

        if let Some(parent) = self.key_path.parent() {
            fs::create_dir_all(parent)?;
            fs::write(&self.key_path, self.ca.issuer.key().serialize_pem())?;
            set_permissions(&self.key_path, Permissions::from_mode(0o600))?;
        }

        Ok(())
    }
}

impl PermanentCA {
    fn sign(&self, params: CertificateParams) -> crate::Result<CA> {
        self.ca.sign(params)
    }

    fn signed_by(&self, csr: CertificateSigningRequestParams) -> crate::Result<Certificate> {
        self.ca.signed_by(csr)
    }
}

pub(crate) struct RootCA {
    ca: PermanentCA,
}

impl RootCA {
    fn root_secret() -> PathBuf {
        PathBuf::from(SECRET_DIR).join("root.key")
    }

    fn root_cert() -> PathBuf {
        PathBuf::from(CERT_DIR).join("root.crt")
    }

    fn intermediate_secret(role: &str) -> PathBuf {
        PathBuf::from(SECRET_DIR).join(format!("{}.key", role))
    }

    fn intermediate_cert(role: &str) -> PathBuf {
        PathBuf::from(CERT_DIR).join(format!("{}.crt", role))
    }

    pub(crate) fn load() -> crate::Result<Self> {
        let ca = PermanentCA::load(Self::root_secret(), Self::root_cert())?;
        Ok(Self { ca })
    }

    pub(crate) fn save(&self) -> crate::Result<()> {
        self.ca.save()
    }

    pub(crate) fn generate() -> crate::Result<Self> {
        let mut params = CertificateParams::new(vec![])?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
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
            key_path: Self::root_secret(),
            cert_path: Self::root_cert(),
        };

        tracing::info!("root CA generated (ML-DSA-65)");

        Ok(Self { ca: permanent_ca })
    }

    pub(crate) fn intermediate(&self, role: &str) -> crate::Result<IntermediateCA> {
        let mut params = CertificateParams::new(vec![])?;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = OffsetDateTime::now_utc();
        params.not_after = OffsetDateTime::now_utc() + Duration::days(365);

        let mut distinguished_name = DistinguishedName::new();
        distinguished_name.push(
            DnType::CommonName,
            format!("ASH Intermediate CA - {}", role),
        );
        distinguished_name.push(DnType::OrganizationName, "ASH");
        params.distinguished_name = distinguished_name;

        let ca = self.ca.sign(params)?;
        let permanent_ca = PermanentCA {
            ca,
            key_path: Self::intermediate_secret(role),
            cert_path: Self::intermediate_cert(role),
        };

        log::info!("intermediate CA generated (ML-DSA-44)");
        Ok(IntermediateCA {
            ca: permanent_ca,
            role: role.to_owned(),
        })
    }
}

pub(crate) struct IntermediateCA {
    ca: PermanentCA,
    role: String,
}

impl IntermediateCA {
    pub(crate) fn delete(&self) -> crate::Result<()> {
        self.ca.delete()
    }

    pub(crate) fn role(&self) -> &str {
        &self.role
    }

    pub(crate) fn session(
        &self,
        id: SessionId,
        public_key: PublicKey,
        ttl: TTL,
    ) -> crate::Result<Certificate> {
        let mut csr = CertificateSigningRequestParams::from_pem(public_key.as_ref())?;

        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, format!("{id}"));
        dn.push(
            DnType::OrganizationName,
            format!("ASH Role - {}", self.role),
        );

        csr.params.distinguished_name = dn;
        csr.params.is_ca = IsCa::NoCa;
        csr.params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        csr.params.not_before = OffsetDateTime::now_utc();
        csr.params.not_after = OffsetDateTime::now_utc() + Duration::seconds(u64::from(ttl) as i64);

        self.ca.signed_by(csr)
    }
}
