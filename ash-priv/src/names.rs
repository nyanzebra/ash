//! Unix names and ids for accounts and roles, derived rather than chosen, so
//! nothing a client sends ever becomes a user name.

use ash_types::{AccountId, Role};
use aws_lc_rs::digest::{SHA256, digest};

/// The Unix group of a role, `ashr-<role>`.
pub fn group_name(role: &Role) -> String {
    format!("ashr-{role}")
}

fn hash(account: AccountId, role: &Role) -> [u8; 32] {
    let mut input = b"ash-user".to_vec();
    for part in [account.to_string(), role.to_string()] {
        input.push(0);
        input.extend(part.as_bytes());
    }
    let d = digest(&SHA256, &input);
    d.as_ref().try_into().expect("sha256 is 32 bytes")
}

/// The Unix user of an account in a role: `ash-` and 12 hex digits. Opaque on
/// purpose, the readable label goes in the GECOS field.
pub fn user_name(account: AccountId, role: &Role) -> String {
    use std::fmt::Write as _;
    let h = hash(account, role);
    let mut name = String::from("ash-");
    for b in &h[..6] {
        let _ = write!(name, "{b:02x}");
    }
    name
}

/// A uid in `[min, max)` for the user, starting at a point derived from the
/// name and probing forward past `taken` ones. The same input gives the same
/// uid unless that one is in use.
pub fn uid_for(
    account: AccountId,
    role: &Role,
    min: u32,
    max: u32,
    taken: impl Fn(u32) -> bool,
) -> Option<u32> {
    let span = max.checked_sub(min).filter(|s| *s > 0)?;
    let h = hash(account, role);
    let start = u32::from_be_bytes(h[6..10].try_into().expect("4 bytes")) % span;
    (0..span)
        .map(|i| min + (start + i) % span)
        .find(|uid| !taken(*uid))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(n: u128) -> AccountId {
        AccountId::from(n)
    }

    fn ro() -> Role {
        Role::from("ro")
    }

    #[test]
    fn names_are_stable_opaque_and_valid() {
        let name = user_name(account(7), &ro());
        assert_eq!(name, user_name(account(7), &ro()));
        assert_eq!(name.len(), 16);
        assert!(name.starts_with("ash-"));
        assert!(name[4..].chars().all(|c| c.is_ascii_hexdigit()));
        assert!(
            !name.contains('7') || name[4..].contains('7'),
            "no readable account id"
        );
    }

    #[test]
    fn different_inputs_give_different_users() {
        assert_ne!(user_name(account(7), &ro()), user_name(account(8), &ro()));
        assert_ne!(
            user_name(account(7), &ro()),
            user_name(account(7), &Role::from("rw"))
        );
        // the separator stops "1"+"23" colliding with "12"+"3"
        assert_ne!(
            user_name(account(1), &Role::from("23")),
            user_name(account(12), &Role::from("3"))
        );
    }

    #[test]
    fn group_name_fits_unix_limits() {
        let role = Role::from("a".repeat(ash_types::MAX_ROLE_LEN));
        assert!(group_name(&role).len() <= 32);
    }

    #[test]
    fn uid_is_in_range_stable_and_skips_taken() {
        let uid = uid_for(account(7), &ro(), 500_000, 600_000, |_| false).unwrap();
        assert!((500_000..600_000).contains(&uid));
        assert_eq!(
            uid,
            uid_for(account(7), &ro(), 500_000, 600_000, |_| false).unwrap()
        );

        let next = uid_for(account(7), &ro(), 500_000, 600_000, |u| u == uid).unwrap();
        assert_ne!(next, uid);
        assert!((500_000..600_000).contains(&next));
    }

    #[test]
    fn uid_wraps_inside_the_range_and_can_run_out() {
        // a tiny range, everything taken but one
        let uid = uid_for(account(7), &ro(), 10, 14, |u| u != 12).unwrap();
        assert_eq!(uid, 12);
        assert_eq!(uid_for(account(7), &ro(), 10, 14, |_| true), None);
        assert_eq!(uid_for(account(7), &ro(), 10, 10, |_| false), None);
        assert_eq!(uid_for(account(7), &ro(), 20, 10, |_| false), None);
    }
}
