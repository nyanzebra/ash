use std::fmt::Display;

use derive_more::{Constructor, From, Into};

use crate::{AccountId, Cert, CorrelationId, Id, PublicKey, Role, Token, Ttl};

#[derive(
    Copy,
    Clone,
    Debug,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    Constructor,
    From,
    Into,
    broto::Encode,
    broto::Decode,
)]
pub struct SessionId(Id);

impl SessionId {
    pub fn generate() -> Self {
        Self(Id::generate())
    }
}

impl From<SessionId> for [u8; size_of::<SessionId>()] {
    fn from(id: SessionId) -> Self {
        id.0.into()
    }
}

impl From<[u8; size_of::<SessionId>()]> for SessionId {
    fn from(bytes: [u8; size_of::<SessionId>()]) -> Self {
        Self(Id::from(bytes))
    }
}

impl Display for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Session {
    pub id: SessionId,
    pub role: Role,
    pub cert: Cert,
    pub ttl: Ttl,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Auth {
    pub correlation_id: CorrelationId,
    pub token: Token,
    pub public_key: PublicKey,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct AuthAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Session, crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Get {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct GetAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Vec<Session>, crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Revoke {
    pub correlation_id: CorrelationId,
    pub session_id: SessionId,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct RevokeAck {
    pub correlation_id: CorrelationId,
    pub result: Result<(), crate::Reason>,
}

/// The most sessions one [`List`] answers with.
pub const PAGE_SIZE: usize = 100;

/// What a list shows of a session: which one, whose, and until when. Never the
/// certificate.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Entry {
    pub id: SessionId,
    pub account_id: AccountId,
    pub role: Role,
    /// Unix seconds.
    pub expires_at: u64,
}

/// One page of sessions, in the order of their ids.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Page {
    /// At most [`PAGE_SIZE`], the bound leaves room for it to grow.
    #[bound(128)]
    pub sessions: Vec<Entry>,
    /// Where the next page starts (pass it as [`List::after`]), `None` on the
    /// last page.
    pub next: Option<SessionId>,
}

/// Lists sessions, of every account unless one is given, one page at a time.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct List {
    pub correlation_id: CorrelationId,
    /// Only the sessions of this account.
    pub account_id: Option<AccountId>,
    /// Only the sessions of this role.
    pub role: Option<Role>,
    /// `None` for the first page, then the `next` of the last one.
    pub after: Option<SessionId>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct ListAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Page, crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Request {
    Auth(Auth),
    Get(Get),
    Revoke(Revoke),
    List(List),
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Response {
    AuthAck(AuthAck),
    GetAck(GetAck),
    RevokeAck(RevokeAck),
    ListAck(ListAck),
}

impl Request {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Request::Auth(req) => req.correlation_id,
            Request::Get(req) => req.correlation_id,
            Request::Revoke(req) => req.correlation_id,
            Request::List(req) => req.correlation_id,
        }
    }
}

impl Response {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Response::AuthAck(resp) => resp.correlation_id,
            Response::GetAck(resp) => resp.correlation_id,
            Response::RevokeAck(resp) => resp.correlation_id,
            Response::ListAck(resp) => resp.correlation_id,
        }
    }
}
