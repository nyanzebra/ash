//! How an ASH identity is carried in a client certificate.
//!
//! authd writes these into the URI SANs of every leaf certificate and `ashd`
//! reads them back, so both sides must agree on the exact spelling.

use ash_types::{AccountId, AdminId, Role, SessionId};

pub const URN_ROLE: &str = "urn:ash:role:";
pub const URN_ACCOUNT: &str = "urn:ash:account:";
pub const URN_SESSION: &str = "urn:ash:session:";
pub const URN_ADMIN: &str = "urn:ash:admin:";

/// Common name of the CA that signs administrator certificates.
pub const ADMIN_CA_COMMON_NAME: &str = "ASH Admin CA";

pub mod x509;

mod error;
pub use error::{Error, Result};

/// An id a certificate claims.
#[derive(Copy, Clone, Debug, Eq, PartialEq, derive_more::Display)]
#[display(rename_all = "lowercase")]
pub enum Claim {
    Admin,
    Account,
    Session,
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
pub fn admin_uri(admin_id: AdminId) -> String {
    format!("{URN_ADMIN}{admin_id}")
}
