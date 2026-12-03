use std::{fmt, str::FromStr};

use super::{AccountId, CorrelationId, Role, Token, Ttl, provider::Kind};

/// The most tokens one [`List`] answers with.
pub const PAGE_SIZE: usize = 100;

/// Names a token without being it: the first 8 bytes of the SHA-256 that
/// `authd` keeps of the token, as 16 hex digits. Enough to tell tokens apart
/// and to revoke one, useless for redeeming it.
#[derive(
    Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, broto::Encode, broto::Decode,
)]
pub struct TokenId(u64);

impl From<u64> for TokenId {
    fn from(id: u64) -> Self {
        Self(id)
    }
}

impl fmt::Display for TokenId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:016x}", self.0)
    }
}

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

/// One page of the tokens that have not been redeemed or expired, in the
/// order of their ids.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Page {
    /// At most [`PAGE_SIZE`], the bound leaves room for it to grow.
    #[bound(128)]
    pub tokens: Vec<Entry>,
    /// Where the next page starts (pass it as [`List::after`]), `None` on the
    /// last page.
    pub next: Option<TokenId>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct List {
    pub correlation_id: CorrelationId,
    /// `None` for the first page, then the `next` of the last one.
    pub after: Option<TokenId>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct ListAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Page, crate::Reason>,
}

/// Cancels an unredeemed token, for an invite that went to the wrong place.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Revoke {
    pub correlation_id: CorrelationId,
    pub id: TokenId,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct RevokeAck {
    pub correlation_id: CorrelationId,
    /// An error if there is no such token (it may have been used, or expired).
    pub result: Result<(), crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Generate {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
    pub role: Role,
    pub ttl: Ttl,
    pub additional_device: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct GenerateAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Token, crate::Reason>,
}

/// Makes a token like [`Generate`] and sends it, as an invite, to the person
/// through one of the account's providers. The admin never sees the token: the
/// ack says only whether it was delivered. If it could not be, the token is
/// revoked, nothing is left over.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Deliver {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
    pub role: Role,
    pub ttl: Ttl,
    pub additional_device: bool,
    /// Which of the account's providers to use.
    pub kind: Kind,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct DeliverAck {
    pub correlation_id: CorrelationId,
    pub result: Result<(), crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Request {
    Generate(Generate),
    Deliver(Deliver),
    List(List),
    Revoke(Revoke),
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Response {
    GenerateAck(GenerateAck),
    DeliverAck(DeliverAck),
    ListAck(ListAck),
    RevokeAck(RevokeAck),
}

impl Request {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Request::Generate(req) => req.correlation_id,
            Request::Deliver(req) => req.correlation_id,
            Request::List(req) => req.correlation_id,
            Request::Revoke(req) => req.correlation_id,
        }
    }
}

impl Response {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Response::GenerateAck(resp) => resp.correlation_id,
            Response::DeliverAck(resp) => resp.correlation_id,
            Response::ListAck(resp) => resp.correlation_id,
            Response::RevokeAck(resp) => resp.correlation_id,
        }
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
