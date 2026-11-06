//! The identity of a connected client, taken from its verified certificate.
//!
//! The claim parsing lives in `api::identity::x509` so that `authd` and
//! `ashd` can not disagree about what a certificate means.

use std::time::SystemTime;

use api::{
    AccountId, Role,
    identity::x509::{self, Subject},
    session::SessionId,
};

use crate::error::{Error, Result};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Identity {
    pub(crate) role: Role,
    pub(crate) account_id: AccountId,
    pub(crate) session_id: SessionId,
    /// The connection must be closed at this time.
    pub(crate) not_after: SystemTime,
}

/// Only session certificates open sessions: an admin certificate is refused
/// here even though it chains to the same root.
pub(crate) fn from_chain<C: AsRef<[u8]>>(chain: &[C]) -> Result<Identity> {
    let claims = x509::claims(chain).map_err(|err| Error::PermissionDenied(err.0))?;
    match claims.subject {
        Subject::Session {
            role,
            account_id,
            session_id,
        } => Ok(Identity {
            role,
            account_id,
            session_id,
            not_after: claims.not_after,
        }),
        Subject::Admin { .. } => Err(Error::PermissionDenied(
            "administrator certificates can not open sessions".to_owned(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType,
    };
    use time::{Duration, OffsetDateTime};

    use super::*;

    fn ca(
        cn: &str,
        parent: Option<&Issuer<'static, KeyPair>>,
    ) -> (Issuer<'static, KeyPair>, Vec<u8>) {
        let mut params = CertificateParams::new(vec![]).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        params.distinguished_name = dn;
        let key = KeyPair::generate().unwrap();
        let cert = match parent {
            Some(p) => params.clone().signed_by(&key, p).unwrap(),
            None => params.clone().self_signed(&key).unwrap(),
        };
        (Issuer::new(params, key), cert.der().to_vec())
    }

    fn chain(issuer_cn: &str, uris: &[&str]) -> Vec<Vec<u8>> {
        let (root, _) = ca("ASH Root CA", None);
        let (inter, inter_der) = ca(issuer_cn, Some(&root));
        let mut params = CertificateParams::new(vec![]).unwrap();
        params.subject_alt_names = uris
            .iter()
            .map(|u| SanType::URI((*u).to_owned().try_into().unwrap()))
            .collect();
        params.is_ca = IsCa::ExplicitNoCa;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.not_after = OffsetDateTime::now_utc() + Duration::hours(1);
        let leaf = params
            .signed_by(&KeyPair::generate().unwrap(), &inter)
            .unwrap();
        vec![leaf.der().to_vec(), inter_der]
    }

    const SESSION: [&str; 3] = ["urn:ash:role:ro", "urn:ash:account:7", "urn:ash:session:9"];

    #[test]
    fn session_certificate_is_accepted() {
        let id = from_chain(&chain("ASH Intermediate CA - ro", &SESSION)).unwrap();
        assert_eq!(id.role, Role::from("ro"));
        assert_eq!(id.account_id.to_string(), "7");
        assert_eq!(id.session_id.to_string(), "9");
    }

    #[test]
    fn role_must_match_issuer() {
        assert!(from_chain(&chain("ASH Intermediate CA - admin", &SESSION)).is_err());
    }

    #[test]
    fn admin_certificate_can_not_open_a_session() {
        assert!(from_chain(&chain("ASH Admin CA", &["urn:ash:admin:1"])).is_err());
    }
}
