use std::collections::{BTreeMap, HashMap};

use api::{token::Entry as Listed, token::Target, token::TokenId};
use ash_types::{AccountId, Role, Token, Ttl};
use aws_lc_rs::digest::{SHA256, digest};

use crate::unix_now;

/// Tokens are short lived, single use bearer secrets.
const TOKEN_LIFETIME_SECS: u64 = 600; // 10 minutes

type TokenHash = [u8; 32];

fn hash(token: &Token) -> TokenHash {
    let d = digest(&SHA256, token.as_ref().as_bytes());
    d.as_ref().try_into().expect("sha256 is 32 bytes")
}

/// The public name of the token with this hash: its first 8 bytes.
fn id_of(hash: &TokenHash) -> TokenId {
    TokenId::from(u64::from_be_bytes(
        hash[..8].try_into().expect("8 of 32 bytes"),
    ))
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

    /// Up to `limit` tokens that can still be redeemed, in the order of their
    /// ids, starting after `after`. The second value is where the next page
    /// starts, `None` on the last one.
    pub(crate) fn list(
        &self,
        after: Option<TokenId>,
        limit: usize,
    ) -> (Vec<Listed>, Option<TokenId>) {
        self.list_at(after, limit, unix_now())
    }

    fn list_at(
        &self,
        after: Option<TokenId>,
        limit: usize,
        now: u64,
    ) -> (Vec<Listed>, Option<TokenId>) {
        let mut live: Vec<_> = self
            .tokens
            .iter()
            .filter(|(_, entry)| now <= entry.expires_at)
            .map(|(hash, entry)| (id_of(hash), entry))
            .filter(|(id, _)| after.is_none_or(|after| *id > after))
            .collect();
        live.sort_unstable_by_key(|(id, _)| *id);

        let next = (live.len() > limit).then(|| live[limit - 1].0);
        let listed = live
            .into_iter()
            .take(limit)
            .map(|(id, entry)| Listed {
                id,
                target: match &entry.grant.purpose {
                    Purpose::Session { account_id, role } => Target::Account {
                        account_id: *account_id,
                        role: role.clone(),
                    },
                    Purpose::Admin { handle } => Target::Admin {
                        handle: handle.clone(),
                    },
                },
                expires_at: entry.expires_at,
                additional_device: entry.grant.additional_device,
            })
            .collect();
        (listed, next)
    }

    /// Burns the token with this id. Returns whether there was one.
    pub(crate) fn revoke(&mut self, id: TokenId) -> bool {
        let before = self.tokens.len();
        self.tokens.retain(|hash, _| id_of(hash) != id);
        self.prune_expire_map();
        self.tokens.len() != before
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
            AccountId::from(ash_types::Id::from(account)),
            Role::from(role),
            Ttl::from(60),
            false,
        )
    }

    fn account(n: u128) -> AccountId {
        AccountId::from(ash_types::Id::from(n))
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

    mod listing {
        use super::*;

        fn ids(listed: &[Listed]) -> Vec<TokenId> {
            listed.iter().map(|l| l.id).collect()
        }

        #[test]
        fn what_is_listed_says_what_the_token_is_for_and_is_not_the_token() {
            let mut tokens = Tokens::default();
            let token = tokens.generate_at(grant(1, "ops"), 100);
            tokens.generate_at(Grant::admin("alice".into(), Ttl::from(60)), 100);

            let (listed, next) = tokens.list_at(None, 10, 100);
            assert_eq!(next, None);
            assert_eq!(listed.len(), 2);
            assert!(listed.iter().any(|l| l.target
                == Target::Account {
                    account_id: account(1),
                    role: Role::from("ops")
                }
                && l.expires_at == 100 + TOKEN_LIFETIME_SECS
                && !l.additional_device));
            assert!(listed.iter().any(|l| l.target
                == Target::Admin {
                    handle: "alice".into()
                }));
            let shown = format!("{listed:?}");
            assert!(!shown.contains(token.as_ref()), "the token is in the list");
        }

        #[test]
        fn the_order_is_by_id_and_pages_neither_skip_nor_repeat() {
            let mut tokens = Tokens::default();
            for n in 0..7 {
                tokens.generate_at(grant(n, "a"), 100);
            }
            let (all, _) = tokens.list_at(None, 100, 100);
            assert_eq!(all.len(), 7);
            assert!(ids(&all).windows(2).all(|w| w[0] < w[1]));

            let mut seen = vec![];
            let mut after = None;
            loop {
                let (page, next) = tokens.list_at(after, 3, 100);
                assert!(page.len() <= 3);
                seen.extend(ids(&page));
                match next {
                    Some(next) => after = Some(next),
                    None => break,
                }
            }
            assert_eq!(seen, ids(&all));
        }

        #[test]
        fn a_full_last_page_has_no_next() {
            let mut tokens = Tokens::default();
            for n in 0..4 {
                tokens.generate_at(grant(n, "a"), 100);
            }
            let (page, next) = tokens.list_at(None, 4, 100);
            assert_eq!((page.len(), next), (4, None));
        }

        #[test]
        fn expired_and_redeemed_tokens_are_not_listed() {
            let mut tokens = Tokens::default();
            let old = tokens.generate_at(grant(1, "a"), 100);
            let used = tokens.generate_at(grant(2, "a"), 1000);
            tokens.generate_at(grant(3, "a"), 1000);
            tokens.consume(&used);
            // the first has run out, the second is gone, the third is left
            let (listed, _) = tokens.list_at(None, 10, 100 + TOKEN_LIFETIME_SECS + 1);
            assert_eq!(listed.len(), 1);
            assert_eq!(
                listed[0].target,
                Target::Account {
                    account_id: account(3),
                    role: Role::from("a")
                }
            );
            let _ = old;
        }

        #[test]
        fn a_token_is_revoked_by_its_id_and_cannot_be_redeemed_after() {
            let mut tokens = Tokens::default();
            let doomed = tokens.generate_at(grant(1, "a"), 100);
            let kept = tokens.generate_at(grant(2, "a"), 100);
            let id = id_of(&hash(&doomed));

            assert!(tokens.revoke(id));
            assert!(tokens.peek_at(&doomed, 100).is_err());
            assert!(tokens.peek_at(&kept, 100).is_ok());
            assert!(
                tokens
                    .expire_map
                    .values()
                    .flatten()
                    .all(|h| tokens.tokens.contains_key(h))
            );
            // there is nothing left to revoke
            assert!(!tokens.revoke(id));
        }
    }
}
