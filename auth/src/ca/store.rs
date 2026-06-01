use std::collections::HashMap;

use api::{PublicKey, Role, TTL, server::account::AccountId};
use rcgen::CertificateSigningRequestParams;

use super::{IntermediateCA, RootCA, intermediates};

pub(crate) struct Store {
    root: RootCA,
    roles: HashMap<Role, IntermediateCA>,
}

impl Store {
    pub(crate) fn new() -> crate::Result<Self> {
        match RootCA::load() {
            Ok(root) => {
                let roles = intermediates()
                    .inspect_err(|err| {
                        log::debug!("unable to load intermediate CAs due to '{err}'")
                    })
                    .unwrap_or_default()
                    .into_iter()
                    .map(|ca| (ca.role().into(), ca))
                    .collect::<HashMap<_, _>>();
                Ok(Self { root, roles })
            }
            Err(err) => {
                log::debug!("unable to load root CA due to '{err}'");
                Ok(Self {
                    root: RootCA::generate()?,
                    roles: Default::default(),
                })
            }
        }
    }

    pub(crate) fn add(&mut self, role: Role) -> crate::Result<()> {
        let ca = self.root.intermediate(role.as_ref())?;
        self.roles.insert(role, ca);
        Ok(())
    }

    pub(crate) fn get(&self, role: &Role) -> Option<&IntermediateCA> {
        self.roles.get(role)
    }

    pub(crate) fn remove(&mut self, role: Role) {
        if let Some(ca) = self.roles.remove(&role) {
            if let Err(err) = ca.delete() {
                log::error!("unable to delete CA for role '{role}': {err}");
            }
        }
    }

    pub(crate) fn issue(
        &self,
        account_id: AccountId,
        public_key: PublicKey,
        ttl: TTL,
    ) -> crate::Result<Certificate> {
        // Parse the CSR — this validates the self-signature (proof of key possession)
        // and gives us access to the public key
        let csr = CertificateSigningRequestParams::from_pem(csr_pem).map_err(AshError::Cert)?;

        // Build cert params, overriding the CSR's DN with our own
        let mut params = CertificateParams::new(vec![])?;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.not_before = OffsetDateTime::now_utc();
        params.not_after = now_plus_secs(ttl_secs);

        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, user_id);
        dn.push(
            DnType::OrganizationName,
            format!("ASH Role - {}", self.role),
        );
        params.distinguished_name = dn;

        // signed_by_with_request embeds the CSR's public key into the cert
        // while signing the cert with our intermediate — the client's public key
        // is what ends up in SubjectPublicKeyInfo, not our intermediate's
        let cert = params
            .signed_by_with_request(&csr, &self.issuer)
            .map_err(AshError::Cert)?;

        Ok(cert)
    }
}
