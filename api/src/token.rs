use std::str::FromStr;

use broto::Bounded;

use super::{AccountId, Reason, Role, Token, Ttl, provider::Kind, rpc::calls};

/// The most tokens one [`List`] answers with.
pub const PAGE_SIZE: usize = 100;
/// What a page may hold when it is decoded, with room above [`PAGE_SIZE`].
const MAX_PAGE: usize = 128;

/// Names a token without being it: the first 8 bytes of the SHA-256 that
/// `authd` keeps of the token, as 16 hex digits. Enough to tell tokens apart
/// and to revoke one, useless for redeeming it.
#[derive(
    Copy,
    Clone,
    Debug,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    derive_more::Display,
    derive_more::From,
    broto::Encode,
    broto::Decode,
)]
#[display("{_0:016x}")]
pub struct TokenId(u64);

#[derive(Debug, Eq, PartialEq, thiserror::Error)]
#[error("a token id is 16 hex digits")]
pub struct InvalidTokenId;

impl FromStr for TokenId {
    type Err = InvalidTokenId;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() != 16 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(InvalidTokenId);
        }
        u64::from_str_radix(s, 16)
            .map(Self)
            .map_err(|_| InvalidTokenId)
    }
}

/// What an unredeemed token is good for.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Target {
    /// A certificate for the account in the role.
    Account { account_id: AccountId, role: Role },
    /// An administrator certificate for the handle.
    Admin { handle: String },
}

/// What a list shows of a token. Never the token.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Entry {
    pub id: TokenId,
    pub target: Target,
    /// Unix seconds.
    pub expires_at: u64,
    pub additional_device: bool,
}

/// One page of the tokens that have not been redeemed or expired, in the order
/// of their ids.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Page {
    pub tokens: Bounded<Vec<Entry>, MAX_PAGE>,
    /// Where the next page starts (pass it as [`List::after`]), `None` on the
    /// last page.
    pub next: Option<TokenId>,
}

#[calls(Token, error = Reason)]
pub enum Request {
    /// A token for an account to enrol a certificate for a role.
    #[call(reply = Token, audit = Admin, who = Admin)]
    Generate {
        account_id: AccountId,
        role: Role,
        ttl: Ttl,
        additional_device: bool,
    },

    /// The same, sent by the server through a provider of the account: the
    /// administrator never sees the token.
    #[call(reply = (), audit = Admin, who = Admin)]
    Deliver {
        account_id: AccountId,
        role: Role,
        ttl: Ttl,
        additional_device: bool,
        kind: Kind,
    },

    #[call(reply = Page, audit = Read, who = Admin)]
    List { after: Option<TokenId> },

    /// Cancels an unredeemed token by its id.
    #[call(reply = (), audit = Admin, who = Admin)]
    Revoke { id: TokenId },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_16_hex_digits_both_ways() {
        let id = TokenId::from(0xab_cdu64);
        assert_eq!(id.to_string(), "000000000000abcd");
        assert_eq!("000000000000abcd".parse::<TokenId>(), Ok(id));
        assert_eq!("000000000000ABCD".parse::<TokenId>(), Ok(id));
    }

    #[test]
    fn anything_else_is_not_an_id() {
        for bad in [
            "",
            "abcd",
            "000000000000abcg",
            "+00000000000abcd",
            "000000000000abcd0",
        ] {
            assert_eq!(bad.parse::<TokenId>(), Err(InvalidTokenId), "{bad:?}");
        }
    }
}
