use std::collections::{BTreeMap, HashMap};

use api::{Token, Ttl};

use crate::unix_now;

const TOKEN_LIFETIME_SECS: u64 = 900; // 15 minutes

/// A collection of tokens used for authentication.
pub(crate) struct Tokens {
    // Map of the token that will be used for authentication,
    // with the TTL of the session should one be established.
    tokens: HashMap<Token, (Ttl, u64)>,
    // Map of `Token`s that may expire.
    expire_map: BTreeMap<u64, Vec<Token>>,
}

impl Tokens {
    pub(crate) fn new() -> crate::Result<Self> {
        Ok(Self {
            tokens: Default::default(),
            expire_map: Default::default(),
        })
    }

    /// Generates a new token and adds it to the internal state.
    pub(crate) fn generate(&mut self, session_ttl: Ttl) -> Token {
        let token = Self::random_token();
        let expires_at = unix_now() + TOKEN_LIFETIME_SECS;
        self.tokens.insert(token.clone(), (session_ttl, expires_at));
        self.expire_map
            .entry(expires_at)
            .or_default()
            .push(token.clone());
        token
    }

    /// Verify and remove the `Token` if present.
    /// Internally also removes all tokens that have expired.
    pub(crate) fn verify(&mut self, token: &Token) -> crate::Result<Ttl> {
        self.cleanup();
        match self.tokens.remove(token) {
            Some((ttl, expires_at)) if unix_now() <= expires_at => Ok(ttl),
            Some(_) => Err(crate::Error::InvalidToken(token.clone())), // expired
            None => Err(crate::Error::InvalidToken(token.clone())),    // not found / already used
        }
    }

    /// Removes expired tokens from the internal state.
    fn cleanup(&mut self) {
        let now = unix_now();
        for token in self.expire_map.range(..now).flat_map(|(_, tokens)| tokens) {
            self.tokens.remove(token);
        }

        self.expire_map.retain(|expires_at, _| *expires_at > now);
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
