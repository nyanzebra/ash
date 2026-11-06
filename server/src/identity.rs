//! Extracts the ASH identity from a verified client certificate chain.
//!
//! The TLS layer has already checked the signature chain, validity period
//! and `clientAuth` usage against the root CA. This module checks the
//! ASH-specific claims.

use std::time::{Duration, SystemTime};

use api::{
    AccountId, Role,
    identity::{self, URN_ACCOUNT, URN_ROLE, URN_SESSION},
    session::SessionId,
};
use x509_parser::{
    extensions::GeneralName,
    prelude::{FromDer as _, X509Certificate},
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

fn denied(why: &str) -> Error {
    Error::PermissionDenied(why.to_owned())
}

fn parse(der: &[u8]) -> Result<X509Certificate<'_>> {
    X509Certificate::from_der(der)
        .map(|(_, cert)| cert)
        .map_err(|err| Error::X509(err.to_string()))
}

/// Validates the claims of the leaf (`chain[0]`) and returns its identity.
///
/// - exactly one role, account and session URI SAN, no other `urn:ash:` URIs
/// - the role name is well formed
/// - the leaf is not a CA and is allowed to authenticate clients
/// - the leaf was issued by the intermediate of its own role (`chain[1]`)
pub(crate) fn from_chain<C: AsRef<[u8]>>(chain: &[C]) -> Result<Identity> {
    let [leaf, intermediate, ..] = chain else {
        return Err(denied("certificate chain must contain the intermediate"));
    };
    let leaf = parse(leaf.as_ref())?;
    let intermediate = parse(intermediate.as_ref())?;

    if leaf.is_ca() {
        return Err(denied("client certificate must not be a CA"));
    }
    let client_auth = leaf
        .extended_key_usage()
        .map_err(|err| Error::X509(err.to_string()))?
        .is_some_and(|eku| eku.value.client_auth);
    if !client_auth {
        return Err(denied("certificate is not valid for client authentication"));
    }

    let (mut role, mut account, mut session) = (None, None, None);
    let san = leaf
        .subject_alternative_name()
        .map_err(|err| Error::X509(err.to_string()))?
        .ok_or_else(|| denied("certificate has no subject alternative names"))?;
    for name in &san.value.general_names {
        let GeneralName::URI(uri) = name else {
            continue;
        };
        let slot = if let Some(value) = uri.strip_prefix(URN_ROLE) {
            (&mut role, value)
        } else if let Some(value) = uri.strip_prefix(URN_ACCOUNT) {
            (&mut account, value)
        } else if let Some(value) = uri.strip_prefix(URN_SESSION) {
            (&mut session, value)
        } else if uri.starts_with("urn:ash:") {
            return Err(denied("unknown ASH identity in certificate"));
        } else {
            continue;
        };
        if slot.0.replace(slot.1.to_owned()).is_some() {
            return Err(denied("duplicate ASH identity in certificate"));
        }
    }

    let role = Role::from(role.ok_or_else(|| denied("certificate has no role"))?);
    if !role.is_valid() {
        return Err(denied("certificate has an invalid role"));
    }
    let id = |value: Option<String>, what: &str| {
        value
            .as_deref()
            .and_then(identity::parse_id)
            .ok_or_else(|| denied(&format!("certificate has no valid {what}")))
    };
    let account_id = AccountId::from(id(account, "account")?);
    let session_id = SessionId::from(id(session, "session")?);

    // A leaf may only claim the role its issuer owns.
    let issuer_cn = intermediate
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok());
    if issuer_cn != Some(identity::intermediate_common_name(&role).as_str()) {
        return Err(denied("role does not match the issuing CA"));
    }

    let not_after = u64::try_from(leaf.validity().not_after.timestamp())
        .map_err(|_| Error::X509("certificate expires before 1970".to_owned()))?;

    Ok(Identity {
        role,
        account_id,
        session_id,
        not_after: SystemTime::UNIX_EPOCH + Duration::from_secs(not_after),
    })
}

#[cfg(test)]
mod tests {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType,
    };
    use time::{Duration as TimeDuration, OffsetDateTime};

    use super::*;

    struct Ca {
        issuer: Issuer<'static, KeyPair>,
        der: Vec<u8>,
    }

    fn ca(cn: &str, parent: Option<&Ca>) -> Ca {
        let mut params = CertificateParams::new(vec![]).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        params.distinguished_name = dn;
        let key = KeyPair::generate().unwrap();
        let cert = match parent {
            Some(p) => params.clone().signed_by(&key, &p.issuer).unwrap(),
            None => params.clone().self_signed(&key).unwrap(),
        };
        Ca {
            der: cert.der().to_vec(),
            issuer: Issuer::new(params, key),
        }
    }

    struct Leaf {
        uris: Vec<String>,
        ca: bool,
        client_auth: bool,
    }

    impl Default for Leaf {
        fn default() -> Self {
            Self {
                uris: uris("ro", 7, 9),
                ca: false,
                client_auth: true,
            }
        }
    }

    fn uris(role: &str, account: u128, session: u128) -> Vec<String> {
        vec![
            format!("{URN_ROLE}{role}"),
            format!("{URN_ACCOUNT}{account}"),
            format!("{URN_SESSION}{session}"),
        ]
    }

    fn issue(inter: &Ca, leaf: Leaf) -> Vec<u8> {
        let mut params = CertificateParams::new(vec![]).unwrap();
        params.subject_alt_names = leaf
            .uris
            .into_iter()
            .map(|u| SanType::URI(u.try_into().unwrap()))
            .collect();
        params.is_ca = if leaf.ca {
            IsCa::Ca(BasicConstraints::Constrained(0))
        } else {
            IsCa::ExplicitNoCa
        };
        if leaf.client_auth {
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        }
        params.not_after = OffsetDateTime::now_utc() + TimeDuration::hours(1);
        let key = KeyPair::generate().unwrap();
        params.signed_by(&key, &inter.issuer).unwrap().der().to_vec()
    }

    fn chain(role_ca: &str, leaf: Leaf) -> Vec<Vec<u8>> {
        let root = ca("ASH Root CA", None);
        let inter = ca(&format!("ASH Intermediate CA - {role_ca}"), Some(&root));
        vec![issue(&inter, leaf), inter.der.clone()]
    }

    #[test]
    fn accepts_valid_leaf() {
        let id = from_chain(&chain("ro", Leaf::default())).unwrap();
        assert_eq!(id.role, Role::from("ro"));
        assert_eq!(id.account_id.to_string(), "7");
        assert_eq!(id.session_id.to_string(), "9");
        let left = id.not_after.duration_since(SystemTime::now()).unwrap();
        assert!(left > Duration::from_secs(3500) && left <= Duration::from_secs(3600));
    }

    #[test]
    fn rejects_role_not_owned_by_issuer() {
        // the "ro" intermediate signing a leaf that claims "admin"
        let leaf = Leaf {
            uris: uris("admin", 7, 9),
            ..Default::default()
        };
        assert!(from_chain(&chain("ro", leaf)).is_err());
    }

    #[test]
    fn rejects_missing_intermediate() {
        let c = chain("ro", Leaf::default());
        assert!(from_chain(&c[..1]).is_err());
        assert!(from_chain::<Vec<u8>>(&[]).is_err());
    }

    #[test]
    fn rejects_malformed_claims() {
        let cases: Vec<Vec<String>> = vec![
            // missing each
            uris("ro", 7, 9)[1..].to_vec(),
            [&uris("ro", 7, 9)[..1], &uris("ro", 7, 9)[2..]].concat(),
            uris("ro", 7, 9)[..2].to_vec(),
            // duplicates
            [uris("ro", 7, 9), uris("ro", 7, 9)].concat(),
            [uris("ro", 7, 9), vec![format!("{URN_ROLE}admin")]].concat(),
            // unknown ash identity
            [uris("ro", 7, 9), vec!["urn:ash:superuser:1".to_owned()]].concat(),
            // bad values
            uris("RO", 7, 9),
            uris("../etc", 7, 9),
            vec![
                format!("{URN_ROLE}ro"),
                format!("{URN_ACCOUNT}x"),
                format!("{URN_SESSION}9"),
            ],
        ];
        for uris in cases {
            let leaf = Leaf {
                uris: uris.clone(),
                ..Default::default()
            };
            assert!(from_chain(&chain("ro", leaf)).is_err(), "{uris:?}");
        }
    }

    #[test]
    fn ignores_unrelated_uris() {
        let leaf = Leaf {
            uris: [uris("ro", 7, 9), vec!["https://example.com/x".to_owned()]].concat(),
            ..Default::default()
        };
        assert!(from_chain(&chain("ro", leaf)).is_ok());
    }

    #[test]
    fn rejects_ca_and_non_client_auth_leaf() {
        let leaf = Leaf {
            ca: true,
            ..Default::default()
        };
        assert!(from_chain(&chain("ro", leaf)).is_err());
        let leaf = Leaf {
            client_auth: false,
            ..Default::default()
        };
        assert!(from_chain(&chain("ro", leaf)).is_err());
    }
}
