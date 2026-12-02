use std::collections::{BTreeMap, HashMap};

use api::{AccountId, Role, Token, Ttl};
use aws_lc_rs::digest::{SHA256, digest};

use crate::unix_now;

/// Tokens are short lived, single use bearer secrets.
const TOKEN_LIFETIME_SECS: u64 = 600; // 10 minutes

type TokenHash = [u8; 32];

fn hash(token: &Token) -> TokenHash {
    let d = digest(&SHA256, token.as_ref().as_bytes());
    d.as_ref().try_into().expect("sha256 is 32 bytes")
}

/// What a token can be redeemed for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Purpose {
    /// A certificate for an account acting in a role.
    Session { account_id: AccountId, role: Role },
    /// An administrator certificate.
    Admin { handle: String },
}

/// What a token entitles its bearer to.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Grant {
    pub(crate) purpose: Purpose,
    /// Lifetime of the session certificate issued for this token.
    pub(crate) ttl: Ttl,
    /// Keep the account's other certificate for this role instead of
    /// superseding it, so a second device can be enrolled.
    pub(crate) additional_device: bool,
}

impl Grant {
    pub(crate) fn session(account_id: AccountId, role: Role, ttl: Ttl, additional: bool) -> Self {
        Self {
            purpose: Purpose::Session { account_id, role },
            ttl,
            additional_device: additional,
        }
    }

    pub(crate) fn admin(handle: String, ttl: Ttl) -> Self {
        Self {
            purpose: Purpose::Admin { handle },
            ttl,
            additional_device: false,
        }
    }
}

struct Entry {
    grant: Grant,
    expires_at: u64,
}

/// A collection of one time tokens used for authentication.
///
/// Only the SHA-256 of a token is retained, so a dump of the process state
/// does not reveal usable tokens.
#[derive(Default)]
pub(crate) struct Tokens {
    tokens: HashMap<TokenHash, Entry>,
    // Hashes of `Token`s that may expire, by expiry time.
    expire_map: BTreeMap<u64, Vec<TokenHash>>,
}

impl Tokens {
    /// Generates a new token for `grant` and adds it to the internal state.
    pub(crate) fn generate(&mut self, grant: Grant) -> Token {
        self.generate_at(grant, unix_now())
    }

    fn generate_at(&mut self, grant: Grant, now: u64) -> Token {
        let token = Self::random_token();
        let expires_at = now + TOKEN_LIFETIME_SECS;
        let h = hash(&token);
        self.tokens.insert(h, Entry { grant, expires_at });
        self.expire_map.entry(expires_at).or_default().push(h);
        token
    }

    /// When `token` stops working, if it is still there.
    pub(crate) fn expires_at(&self, token: &Token) -> Option<u64> {
        self.tokens.get(&hash(token)).map(|entry| entry.expires_at)
    }

    /// Looks up the grant for `token` without consuming it.
    pub(crate) fn peek(&mut self, token: &Token) -> crate::Result<Grant> {
        self.peek_at(token, unix_now())
    }

    fn peek_at(&mut self, token: &Token, now: u64) -> crate::Result<Grant> {
        self.cleanup(now);
        match self.tokens.get(&hash(token)) {
            Some(entry) if now <= entry.expires_at => Ok(entry.grant.clone()),
            _ => Err(crate::Error::InvalidToken),
        }
    }

    /// Burns `token`, call this only once the credential has been issued.
    pub(crate) fn consume(&mut self, token: &Token) {
        if let Some(entry) = self.tokens.remove(&hash(token))
            && let Some(hashes) = self.expire_map.get_mut(&entry.expires_at)
        {
            let h = hash(token);
            hashes.retain(|x| *x != h);
            if hashes.is_empty() {
                self.expire_map.remove(&entry.expires_at);
            }
        }
    }

    /// Revokes all outstanding tokens for the account.
    pub(crate) fn revoke_account(&mut self, account_id: AccountId) {
        self.tokens.retain(|_, e| {
            !matches!(&e.grant.purpose, Purpose::Session { account_id: a, .. } if *a == account_id)
        });
        self.prune_expire_map();
    }

    /// Revokes all outstanding tokens for the `role` of the account.
    pub(crate) fn revoke_account_role(&mut self, account_id: AccountId, role: &Role) {
        self.tokens.retain(|_, e| {
            !matches!(&e.grant.purpose,
                Purpose::Session { account_id: a, role: r } if *a == account_id && r == role)
        });
        self.prune_expire_map();
    }

    /// Revokes all outstanding tokens for `role`.
    pub(crate) fn revoke_role(&mut self, role: &Role) {
        self.tokens.retain(
            |_, e| !matches!(&e.grant.purpose, Purpose::Session { role: r, .. } if r == role),
        );
        self.prune_expire_map();
    }

    fn prune_expire_map(&mut self) {
        let tokens = &self.tokens;
        self.expire_map.retain(|_, hashes| {
            hashes.retain(|h| tokens.contains_key(h));
            !hashes.is_empty()
        });
    }

    /// Removes expired tokens from the internal state.
    pub(crate) fn cleanup(&mut self, now: u64) {
        let live = self.expire_map.split_off(&now);
        for hashes in std::mem::replace(&mut self.expire_map, live).into_values() {
            for h in hashes {
                self.tokens.remove(&h);
            }
        }
    }

    fn random_token() -> Token {
        use std::fmt::Write;
        // 32 random bytes → 64 hex chars
        let mut bytes = [0u8; 32];
        aws_lc_rs::rand::fill(&mut bytes).expect("rng failed");
        let mut hex = String::with_capacity(64);
        for b in bytes {
            write!(hex, "{:02x}", b).unwrap();
        }
        Token::from(hex)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::init_ids;

    fn grant(account: u128, role: &str) -> Grant {
        init_ids();
        Grant::session(
            AccountId::from(api::Id::from(account)),
            Role::from(role),
            Ttl::from(60),
            false,
        )
    }

    fn account(n: u128) -> AccountId {
        AccountId::from(api::Id::from(n))
    }

    #[test]
    fn peek_does_not_consume() {
        let mut tokens = Tokens::default();
        let token = tokens.generate_at(grant(1, "a"), 100);
        assert_eq!(tokens.peek_at(&token, 100).unwrap(), grant(1, "a"));
        assert_eq!(tokens.peek_at(&token, 100).unwrap(), grant(1, "a"));
    }

    #[test]
    fn consume_is_single_use() {
        let mut tokens = Tokens::default();
        let token = tokens.generate_at(grant(1, "a"), 100);
        tokens.consume(&token);
        assert!(tokens.peek_at(&token, 100).is_err());
        assert!(tokens.tokens.is_empty());
        assert!(tokens.expire_map.is_empty());
    }

    #[test]
    fn expires() {
        let mut tokens = Tokens::default();
        let token = tokens.generate_at(grant(1, "a"), 100);
        assert!(tokens.peek_at(&token, 100 + TOKEN_LIFETIME_SECS).is_ok());
        assert!(tokens.peek_at(&token, 101 + TOKEN_LIFETIME_SECS).is_err());
        assert!(tokens.tokens.is_empty());
        assert!(tokens.expire_map.is_empty());
    }

    #[test]
    fn unknown_token_is_invalid() {
        let mut tokens = Tokens::default();
        assert!(tokens.peek_at(&Token::from("nope".to_string()), 0).is_err());
    }

    #[test]
    fn revoking_accounts_and_roles_leaves_admin_tokens() {
        let mut tokens = Tokens::default();
        let admin = tokens.generate_at(Grant::admin("carol".into(), Ttl::from(60)), 100);
        tokens.revoke_account(account(1));
        tokens.revoke_role(&Role::from("a"));
        assert!(tokens.peek_at(&admin, 100).is_ok());
    }

    #[test]
    fn stores_only_hashes() {
        let mut tokens = Tokens::default();
        let token = tokens.generate_at(grant(1, "a"), 100);
        assert!(
            tokens
                .tokens
                .keys()
                .all(|k| k.as_slice() != token.as_ref().as_bytes())
        );
    }

    #[test]
    fn revoke_by_account_and_role() {
        let mut tokens = Tokens::default();
        let a = tokens.generate_at(grant(1, "a"), 100);
        let b = tokens.generate_at(grant(1, "b"), 100);
        let c = tokens.generate_at(grant(2, "a"), 100);

        tokens.revoke_account_role(account(1), &Role::from("a"));
        assert!(tokens.peek_at(&a, 100).is_err());
        assert!(tokens.peek_at(&b, 100).is_ok());
        assert!(tokens.peek_at(&c, 100).is_ok());

        tokens.revoke_role(&Role::from("a"));
        assert!(tokens.peek_at(&c, 100).is_err());

        tokens.revoke_account(account(1));
        assert!(tokens.peek_at(&b, 100).is_err());
        assert!(tokens.tokens.is_empty());
        assert!(tokens.expire_map.is_empty());
    }
}
