use std::{
    fs::{Permissions, set_permissions},
    os::unix::fs::PermissionsExt as _,
    path::PathBuf,
};

use api::{PublicKey, Ttl, session::SessionId};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateSigningRequestParams,
    DistinguishedName, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ML_DSA_65,
};
use time::{Duration, OffsetDateTime};

mod store;
pub(crate) use store::Store;
use tokio::fs::{create_dir_all, read_dir, read_to_string, remove_file, write};

use crate::Error;

#[cfg(not(test))]
const ROOT: &str = "/";
#[cfg(test)]
pub const ROOT: &str = "test";
const SECRET_DIR: &str = "var/lib/ash-auth/ca";
const SECRET_DIR_ROLES: &str = "var/lib/ash-auth/ca/roles";
const CERT_DIR: &str = "etc/ash-auth/certs";
const CERT_DIR_ROLES: &str = "etc/ash-auth/certs/roles";

#[derive(Debug)]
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

    async fn save(&self) -> crate::Result<()> {
        if let Some(parent) = self.cert_path.parent() {
            create_dir_all(parent).await.inspect_err(|err| {
                log::error!("unable to create parent directory '{parent:?}': {err}")
            })?;

            write(&self.cert_path, &self.ca.cert_pem)
                .await
                .inspect_err(|err| {
                    log::error!("unable to save certificate '{:?}': {err}", self.cert_path)
                })?;
            set_permissions(&self.cert_path, Permissions::from_mode(0o644)).inspect_err(|err| {
                log::error!("unable to set permissions on '{:?}': {err}", self.cert_path)
            })?;
        }

        if let Some(parent) = self.key_path.parent() {
            create_dir_all(parent)
                .await
                .inspect_err(|err| log::error!("unable to create parent directory: {err}"))?;
            write(&self.key_path, self.ca.issuer.key().serialize_pem())
                .await
                .inspect_err(|err| log::error!("unable to save key: {err}"))?;
            set_permissions(&self.key_path, Permissions::from_mode(0o600))
                .inspect_err(|err| log::error!("unable to set permissions: {err}"))?;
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

#[derive(Debug)]
pub(crate) struct RootCA {
    ca: PermanentCA,
}

impl RootCA {
    pub(crate) async fn load() -> crate::Result<Self> {
        let ca = PermanentCA::load(root_cert(), root_secret()).await?;
        Ok(Self { ca })
    }

    pub(crate) async fn save(&self) -> crate::Result<()> {
        self.ca.save().await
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
            key_path: root_secret(),
            cert_path: root_cert(),
        };

        log::info!("root CA generated (ML-DSA-65) {:?}", permanent_ca);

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
            key_path: intermediate_secret(role),
            cert_path: intermediate_cert(role),
        };

        log::info!("intermediate CA generated (ML-DSA-44)");
        Ok(IntermediateCA {
            ca: permanent_ca,
            role: role.to_owned(),
        })
    }
}

#[derive(Debug)]
pub(crate) struct IntermediateCA {
    ca: PermanentCA,
    role: String,
}

impl IntermediateCA {
    pub(crate) async fn delete(&self) -> crate::Result<()> {
        self.ca.delete().await
    }

    pub(crate) fn role(&self) -> &str {
        &self.role
    }

    pub(crate) async fn save(&self) -> crate::Result<()> {
        self.ca.save().await
    }

    pub(crate) fn session(
        &self,
        id: SessionId,
        public_key: PublicKey,
        ttl: Ttl,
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

fn secret_dir() -> PathBuf {
    PathBuf::from(ROOT).join(SECRET_DIR)
}

fn secret_dir_roles() -> PathBuf {
    PathBuf::from(ROOT).join(SECRET_DIR_ROLES)
}

fn cert_dir() -> PathBuf {
    PathBuf::from(ROOT).join(CERT_DIR)
}

fn cert_dir_roles() -> PathBuf {
    PathBuf::from(ROOT).join(CERT_DIR_ROLES)
}

async fn intermediates() -> crate::Result<Vec<IntermediateCA>> {
    let mut cert_entries = match read_dir(cert_dir_roles()).await {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(e.into()),
    };

    let mut res = vec![];

    while let Some(entry) = cert_entries.next_entry().await? {
        let cert_path = entry.path();

        if let Some(role) = cert_path
            .clone()
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".crt"))
        {
            let key_path = secret_dir_roles().join(format!("{}.pem", role));

            if !key_path.exists() {
                log::warn!("cert found for role '{role}' but no matching key at {key_path:?}");
            } else {
                let ca = PermanentCA::load(cert_path, key_path)
                    .await
                    .map_err(|e| log::error!("failed to load CA for role '{role}': {e}"))
                    .ok()
                    .map(|ca| IntermediateCA {
                        ca,
                        role: role.to_owned(),
                    });

                if let Some(ca) = ca {
                    res.push(ca);
                }
            }
        }
    }

    Ok(res)
}

fn root_secret() -> PathBuf {
    secret_dir().join("root.key")
}

fn root_cert() -> PathBuf {
    cert_dir().join("root.crt")
}

fn intermediate_secret(role: &str) -> PathBuf {
    secret_dir().join(format!("{}.key", role))
}

fn intermediate_cert(role: &str) -> PathBuf {
    cert_dir().join(format!("{}.crt", role))
}
