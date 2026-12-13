use derive_more::{Constructor, Display, From, FromStr, Into};

use crate::Id;

pub use crate::generated::v1::session::*;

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

/// The most sessions one listing answers with.
pub const PAGE_SIZE: usize = 100;
/// What a page may hold when it is decoded, with room above [`PAGE_SIZE`].
pub(crate) const MAX_PAGE: usize = 128;
