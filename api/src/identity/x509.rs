//! Reads the ASH claims out of a client certificate chain.
//!
//! The TLS layer has already verified the signature chain, the validity
//! period and `clientAuth` against the root CA. This checks the ASH specific
//! claims, which both `authd` and `ashd` must interpret identically.

use std::time::{Duration, SystemTime};

use x509_parser::{
    extensions::GeneralName,
    prelude::{FromDer as _, X509Certificate},
};

use super::{
    ADMIN_CA_COMMON_NAME, URN_ACCOUNT, URN_ADMIN, URN_ROLE, URN_SESSION, intermediate_common_name,
    parse_id,
};
use crate::{AccountId, AdminId, Role, session::SessionId};

/// What a certificate says its holder is.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Subject {
    /// An account acting in a role.
    Session {
        role: Role,
        account_id: AccountId,
        session_id: SessionId,
    },
    /// An administrator.
    Admin { admin_id: AdminId },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Claims {
    pub subject: Subject,
    /// The connection must be closed at this time.
    pub not_after: SystemTime,
}

/// Why a certificate was refused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Error(pub String);

impl std::error::Error for Error {}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn err(why: impl Into<String>) -> Error {
    Error(why.into())
}

fn parse(der: &[u8]) -> Result<X509Certificate<'_>, Error> {
    X509Certificate::from_der(der)
        .map(|(_, cert)| cert)
        .map_err(|e| err(format!("malformed certificate: {e}")))
}

/// Validates the claims of the leaf (`chain[0]`), which must be followed by
/// its issuing intermediate (`chain[1]`).
///
/// - the leaf is not a CA and is allowed to authenticate clients
/// - it has exactly one of each identity URI SAN of **either** a session
///   (role, account, session) **or** an admin, never a mix, and no unknown
///   `urn:ash:` URIs
/// - a session role is well formed and is the role of the issuing
///   intermediate, an admin leaf was issued by the Admin CA
pub fn claims<C: AsRef<[u8]>>(chain: &[C]) -> Result<Claims, Error> {
    let [leaf, issuer, ..] = chain else {
        return Err(err("certificate chain must contain the issuing CA"));
    };
    let leaf = parse(leaf.as_ref())?;
    let issuer = parse(issuer.as_ref())?;

    if leaf.is_ca() {
        return Err(err("client certificate must not be a CA"));
    }
    let client_auth = leaf
        .extended_key_usage()
        .map_err(|e| err(e.to_string()))?
        .is_some_and(|eku| eku.value.client_auth);
    if !client_auth {
        return Err(err("certificate is not valid for client authentication"));
    }

    let (mut role, mut account, mut session, mut admin) = (None, None, None, None);
    let san = leaf
        .subject_alternative_name()
        .map_err(|e| err(e.to_string()))?
        .ok_or_else(|| err("certificate has no subject alternative names"))?;
    for name in &san.value.general_names {
        let GeneralName::URI(uri) = name else {
            continue;
        };
        let (slot, value) = if let Some(v) = uri.strip_prefix(URN_ROLE) {
            (&mut role, v)
        } else if let Some(v) = uri.strip_prefix(URN_ACCOUNT) {
            (&mut account, v)
        } else if let Some(v) = uri.strip_prefix(URN_SESSION) {
            (&mut session, v)
        } else if let Some(v) = uri.strip_prefix(URN_ADMIN) {
            (&mut admin, v)
        } else if uri.starts_with("urn:ash:") {
            return Err(err("unknown ASH identity in certificate"));
        } else {
            continue;
        };
        if slot.replace(value.to_owned()).is_some() {
            return Err(err("duplicate ASH identity in certificate"));
        }
    }

    let issuer_cn = issuer
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(str::to_owned);
    let id = |value: &Option<String>, what: &str| {
        value
            .as_deref()
            .and_then(parse_id)
            .ok_or_else(|| err(format!("certificate has no valid {what}")))
    };

    let subject = match (&role, &account, &session, &admin) {
        (None, None, None, Some(_)) => {
            if issuer_cn.as_deref() != Some(ADMIN_CA_COMMON_NAME) {
                return Err(err("admin certificate was not issued by the Admin CA"));
            }
            Subject::Admin {
                admin_id: AdminId::from(id(&admin, "admin")?),
            }
        }
        (Some(_), Some(_), Some(_), None) => {
            let role = Role::from(role.clone().unwrap_or_default());
            if !role.is_valid() {
                return Err(err("certificate has an invalid role"));
            }
            // A leaf may only claim the role its issuer owns.
            if issuer_cn.as_deref() != Some(intermediate_common_name(&role).as_str()) {
                return Err(err("role does not match the issuing CA"));
            }
            Subject::Session {
                role,
                account_id: AccountId::from(id(&account, "account")?),
                session_id: SessionId::from(id(&session, "session")?),
            }
        }
        _ => return Err(err("certificate has an incomplete or mixed identity")),
    };

    let not_after = u64::try_from(leaf.validity().not_after.timestamp())
        .map_err(|_| err("certificate expires before 1970"))?;

    Ok(Claims {
        subject,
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
                uris: session_uris("ro", 7, 9),
                ca: false,
                client_auth: true,
            }
        }
    }

    fn session_uris(role: &str, account: u128, session: u128) -> Vec<String> {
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
        params
            .signed_by(&key, &inter.issuer)
            .unwrap()
            .der()
            .to_vec()
    }

    fn chain(issuer_cn: &str, leaf: Leaf) -> Vec<Vec<u8>> {
        let root = ca("ASH Root CA", None);
        let inter = ca(issuer_cn, Some(&root));
        vec![issue(&inter, leaf), inter.der.clone()]
    }

    fn role_chain(role_ca: &str, leaf: Leaf) -> Vec<Vec<u8>> {
        chain(&format!("ASH Intermediate CA - {role_ca}"), leaf)
    }

    #[test]
    fn accepts_valid_session_leaf() {
        let claims = claims(&role_chain("ro", Leaf::default())).unwrap();
        let Subject::Session {
            role,
            account_id,
            session_id,
        } = claims.subject
        else {
            panic!("expected a session subject");
        };
        assert_eq!(role, Role::from("ro"));
        assert_eq!(account_id.to_string(), "7");
        assert_eq!(session_id.to_string(), "9");
        let left = claims.not_after.duration_since(SystemTime::now()).unwrap();
        assert!(left > Duration::from_secs(3500) && left <= Duration::from_secs(3600));
    }

    #[test]
    fn accepts_valid_admin_leaf() {
        let leaf = Leaf {
            uris: vec![format!("{URN_ADMIN}42")],
            ..Default::default()
        };
        let claims = claims(&chain(ADMIN_CA_COMMON_NAME, leaf)).unwrap();
        assert_eq!(
            claims.subject,
            Subject::Admin {
                admin_id: AdminId::from(crate::Id::from(42u128))
            }
        );
    }

    #[test]
    fn admin_claim_needs_the_admin_ca() {
        // A role intermediate (or anything else) must not be able to mint admins.
        let leaf = || Leaf {
            uris: vec![format!("{URN_ADMIN}42")],
            ..Default::default()
        };
        assert!(claims(&role_chain("ro", leaf())).is_err());
        assert!(claims(&role_chain("admin", leaf())).is_err());
        assert!(claims(&chain("ASH Admin CA ", leaf())).is_err());
    }

    #[test]
    fn session_claim_cannot_come_from_the_admin_ca() {
        assert!(claims(&chain(ADMIN_CA_COMMON_NAME, Leaf::default())).is_err());
    }

    #[test]
    fn rejects_role_not_owned_by_issuer() {
        let leaf = Leaf {
            uris: session_uris("admin", 7, 9),
            ..Default::default()
        };
        assert!(claims(&role_chain("ro", leaf)).is_err());
    }

    #[test]
    fn rejects_missing_issuer() {
        let c = role_chain("ro", Leaf::default());
        assert!(claims(&c[..1]).is_err());
        assert!(claims::<Vec<u8>>(&[]).is_err());
    }

    #[test]
    fn rejects_malformed_claims() {
        let ok = || session_uris("ro", 7, 9);
        let cases: Vec<Vec<String>> = vec![
            // missing each
            ok()[1..].to_vec(),
            [&ok()[..1], &ok()[2..]].concat(),
            ok()[..2].to_vec(),
            // duplicates
            [ok(), ok()].concat(),
            [ok(), vec![format!("{URN_ROLE}admin")]].concat(),
            // mixed session and admin
            [ok(), vec![format!("{URN_ADMIN}1")]].concat(),
            // unknown ash identity
            [ok(), vec!["urn:ash:superuser:1".to_owned()]].concat(),
            // bad values
            session_uris("RO", 7, 9),
            session_uris("../etc", 7, 9),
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
            assert!(claims(&role_chain("ro", leaf)).is_err(), "{uris:?}");
        }
    }

    #[test]
    fn ignores_unrelated_uris() {
        let leaf = Leaf {
            uris: [
                session_uris("ro", 7, 9),
                vec!["https://example.com/x".to_owned()],
            ]
            .concat(),
            ..Default::default()
        };
        assert!(claims(&role_chain("ro", leaf)).is_ok());
    }

    #[test]
    fn rejects_ca_and_non_client_auth_leaf() {
        let leaf = Leaf {
            ca: true,
            ..Default::default()
        };
        assert!(claims(&role_chain("ro", leaf)).is_err());
        let leaf = Leaf {
            client_auth: false,
            ..Default::default()
        };
        assert!(claims(&role_chain("ro", leaf)).is_err());
    }
}
