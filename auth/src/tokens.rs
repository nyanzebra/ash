use std::{collections::HashMap, time::Duration};

use api::{Token, Ttl};

use totp_rs::{Algorithm, Secret, TOTP};

use crate::{Error, Result};

/// A collection of tokens used for authentication.
pub(crate) struct Tokens {
    // Map of the token that will be used for authentication,
    // with the TTL of the session should one be established.
    tokens: HashMap<Token, Ttl>,
    // Map of TTLs to the tokens that are currently active.
    ttls: HashMap<Ttl, Vec<Token>>,
    // The TOTP instance used for generating TOTP codes.
    totp: TOTP,
}

impl Tokens {
    const ALGORITHM: Algorithm = Algorithm::SHA1;
    const DIGITS: usize = 6;
    const STEP: u64 = 30;
    const SKEW: u8 = 1;
    const KILL_TIME: u64 = Self::STEP * 2;

    pub(crate) fn new() -> crate::Result<Self> {
        let secret = Secret::generate_secret();
        let totp = TOTP::new(
            Self::ALGORITHM,
            Self::DIGITS,
            Self::SKEW,
            Self::STEP,
            secret.to_bytes()?,
        )?;

        Ok(Self {
            tokens: Default::default(),
            ttls: Default::default(),
            totp,
        })
    }

    /// Removes expired tokens from the internal state.
    pub(crate) fn cleanup(&mut self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time moved backwards")
            .as_secs();
        self.ttls.retain(|ttl, _| u64::from(*ttl) >= now);
    }

    /// Generates a new token and adds it to the internal state.
    pub(crate) fn generate(&mut self, session_ttl: Ttl) -> Result<Token> {
        let token = self.totp();
        self.tokens.insert(token.clone(), session_ttl);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time moved backwards");
        self.ttls
            .entry(Ttl::new(
                now.as_secs() + Duration::from_secs(Self::KILL_TIME).as_secs(),
            ))
            .or_default()
            .push(token.clone());
        Ok(token)
    }

    /// Verifies a token against the internal state.
    pub(crate) fn verify(&mut self, token: &Token) -> Result<Ttl> {
        if let Some(session_ttl) = self.tokens.remove(token)
            && self.totp.check_current(token.as_ref())?
        {
            Ok(session_ttl)
        } else {
            Err(Error::InvalidToken(token.clone()))
        }
    }

    fn totp(&self) -> Token {
        Token::from(self.totp.generate_current().expect("totp"))
    }
}
