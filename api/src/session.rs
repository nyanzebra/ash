use derive_more::{Constructor, Display, From, FromStr, Into};

use broto::Bounded;

use crate::{AccountId, Cert, Id, PublicKey, Reason, Role, Token, Ttl, rpc::calls};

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
    Display,
    FromStr,
    broto::Encode,
    broto::Decode,
)]
#[from(Id, u128)]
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

/// A certificate that was issued.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Session {
    pub id: SessionId,
    pub role: Role,
    /// The certificate, PEM.
    pub cert: Cert,
    pub ttl: Ttl,
}

/// The most sessions one listing answers with.
pub const PAGE_SIZE: usize = 100;
/// What a page may hold when it is decoded, with room above [`PAGE_SIZE`].
const MAX_PAGE: usize = 128;

/// What a listing shows of a session.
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
    pub sessions: Bounded<Vec<Entry>, MAX_PAGE>,
    /// Where the next page starts (pass it as [`List::after`]), `None` on the
    /// last page.
    pub next: Option<SessionId>,
}

#[calls(Session, error = Reason)]
pub enum Request {
    /// Redeems a token for a certificate for the key in `public_key`.
    #[call(reply = Session, audit = Authentication, who = Anyone)]
    Auth { token: Token, public_key: PublicKey },

    /// The sessions of an account that are still good: `ashd` asks it.
    #[call(reply = Vec<Session>, audit = Read, who = Server)]
    Get { account_id: AccountId },

    #[call(reply = (), audit = Admin, who = Admin)]
    Revoke { session_id: SessionId },

    #[call(reply = Page, audit = Read, who = Admin)]
    List {
        account_id: Option<AccountId>,
        role: Option<Role>,
        after: Option<SessionId>,
    },
}
