//! How an ASH identity is carried in a client certificate.
//!
//! authd writes these into the URI SANs of every leaf certificate and `ashd`
//! reads them back, so both sides must agree on the exact spelling.

use crate::{AccountId, Id, Role, session::SessionId};

pub const URN_ROLE: &str = "urn:ash:role:";
pub const URN_ACCOUNT: &str = "urn:ash:account:";
pub const URN_SESSION: &str = "urn:ash:session:";
pub const URN_ADMIN: &str = "urn:ash:admin:";

/// Common name of the CA that signs administrator certificates.
pub const ADMIN_CA_COMMON_NAME: &str = "ASH Admin CA";

#[cfg(feature = "x509")]
pub mod x509;

/// Longest role name, role names end up in file names and Unix group names.
pub const MAX_ROLE_LEN: usize = 24;

impl Role {
    /// Role names are used in file paths, certificate URIs and Unix names, so
    /// they are restricted to `[a-z][a-z0-9_-]{0,23}`. The limit leaves room for
    /// a prefix within the 32 character limit of Unix group names.
    pub fn is_valid(&self) -> bool {
        let name: &str = self.as_ref();
        let mut chars = name.chars();
        name.len() <= MAX_ROLE_LEN
            && chars.next().is_some_and(|c| c.is_ascii_lowercase())
            && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    }
}

/// Common name of the intermediate CA that signs leaves for `role`. `ashd`
/// checks that the role in the leaf is the role of its issuer, so a leaf can
/// not claim a role its intermediate does not own.
pub fn intermediate_common_name(role: &Role) -> String {
    format!("ASH Intermediate CA - {role}")
}

/// The URI SANs of a leaf certificate.
pub fn leaf_uris(role: &Role, account_id: AccountId, session_id: SessionId) -> [String; 3] {
    [
        format!("{URN_ROLE}{role}"),
        format!("{URN_ACCOUNT}{account_id}"),
        format!("{URN_SESSION}{session_id}"),
    ]
}

/// The URI SAN of an administrator certificate.
pub fn admin_uri(admin_id: crate::AdminId) -> String {
    format!("{URN_ADMIN}{admin_id}")
}

/// Parses the decimal form that `Display` writes for ids.
pub fn parse_id(s: &str) -> Option<Id> {
    s.parse::<u128>().ok().map(Id::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_name_validation() {
        for ok in ["a", "admin", "read-only", "ro_1", &"a".repeat(24)] {
            assert!(Role::from(ok).is_valid(), "{ok} must be valid");
        }
        for bad in [
            "",
            "A",
            "1a",
            "../x",
            "a/b",
            "a b",
            "a:b",
            "a\0",
            "é",
            &"a".repeat(25),
        ] {
            assert!(!Role::from(bad).is_valid(), "{bad:?} must be invalid");
        }
    }

    #[test]
    fn id_roundtrip() {
        let id = Id::from(0x1234_5678_9abc_def0_u128);
        assert_eq!(parse_id(&id.to_string()), Some(id));
        assert_eq!(parse_id("nope"), None);
        assert_eq!(parse_id(""), None);
    }
}
