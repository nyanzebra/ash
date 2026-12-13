use std::str::FromStr;

pub use crate::generated::v1::token::*;

/// The most tokens one [`List`] answers with.
pub const PAGE_SIZE: usize = 100;
/// What a page may hold when it is decoded, with room above [`PAGE_SIZE`].
pub(crate) const MAX_PAGE: usize = 128;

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
