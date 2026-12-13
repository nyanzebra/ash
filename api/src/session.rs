pub use crate::generated::v1::session::*;

/// The most sessions one listing answers with.
pub const PAGE_SIZE: usize = 100;
/// What a page may hold when it is decoded, with room above [`PAGE_SIZE`].
pub(crate) const MAX_PAGE: usize = 128;
