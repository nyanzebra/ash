//! Length-capped `Vec` for wire types.
//!
//! `broto` decodes `Vec<T>` with `Vec::with_capacity(claimed_len)`, so a peer
//! that claims a huge number of elements makes the process abort on allocation
//! failure, before it has sent (or been authenticated for) anything else.
//! Every collection that can appear in a *request* (which is decoded before the
//! caller is authorised) must use [`Bounded`] instead.

use std::io::{Error as IoError, ErrorKind};

/// A `Vec<T>` that refuses to decode more than `MAX` elements. The length is
/// checked before anything is allocated.
#[derive(Debug, Clone, Eq, Hash, PartialEq)]
pub struct Bounded<T, const MAX: usize>(Vec<T>);

impl<T, const MAX: usize> Bounded<T, MAX> {
    pub fn into_vec(self) -> Vec<T> {
        self.0
    }
}

impl<T, const MAX: usize> Default for Bounded<T, MAX> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T, const MAX: usize> From<Vec<T>> for Bounded<T, MAX> {
    fn from(value: Vec<T>) -> Self {
        Self(value)
    }
}

impl<T, const MAX: usize> FromIterator<T> for Bounded<T, MAX> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}

impl<T, const MAX: usize> IntoIterator for Bounded<T, MAX> {
    type Item = T;
    type IntoIter = std::vec::IntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a, T, const MAX: usize> IntoIterator for &'a Bounded<T, MAX> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl<T, const MAX: usize> std::ops::Deref for Bounded<T, MAX> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T: broto::Encode, const MAX: usize> broto::Encode for Bounded<T, MAX> {
    async fn encode<W>(&self, writer: &mut W) -> broto::Result<usize>
    where
        W: broto::AsyncWrite + Unpin,
    {
        // Same wire format as `Vec<T>`.
        self.0.encode(writer).await
    }
}

impl<T: broto::Decode, const MAX: usize> broto::Decode for Bounded<T, MAX> {
    async fn decode<R>(reader: &mut R) -> broto::Result<Self>
    where
        R: broto::AsyncRead + Unpin,
    {
        const { assert!(MAX <= u16::MAX as usize, "broto lengths are u16") };
        // The same prefix `Vec<T>` uses.
        let len = u16::decode(reader).await? as usize;
        if len > MAX {
            return Err(IoError::new(
                ErrorKind::InvalidData,
                format!("collection of {len} elements exceeds the limit of {MAX}"),
            )
            .into());
        }
        // Don't trust even a legal length for the up-front reservation.
        let mut items = Vec::with_capacity(len.min(256));
        for _ in 0..len {
            items.push(T::decode(reader).await?);
        }
        Ok(Self(items))
    }
}

#[cfg(test)]
mod tests {
    use broto::{Decode as _, Encode as _};
    use futures::{executor::block_on, io::Cursor};

    use super::Bounded;

    type Small = Bounded<u8, 4>;

    fn decode(bytes: Vec<u8>) -> broto::Result<Small> {
        block_on(Small::decode(&mut Cursor::new(bytes)))
    }

    #[test]
    fn round_trips_and_matches_vec_encoding() {
        let mut bounded = Vec::new();
        block_on(Small::from(vec![1, 2, 3]).encode(&mut bounded)).unwrap();
        let mut plain = Vec::new();
        block_on(vec![1u8, 2, 3].encode(&mut plain)).unwrap();
        assert_eq!(bounded, plain);
        assert_eq!(decode(bounded).unwrap().into_vec(), vec![1, 2, 3]);
    }

    #[test]
    fn rejects_over_limit_without_allocating() {
        let mut bytes = u16::MAX.to_be_bytes().to_vec();
        bytes.extend_from_slice(&[1, 2, 3]);
        assert!(decode(bytes).is_err());

        let mut bytes = 5u16.to_be_bytes().to_vec();
        bytes.extend_from_slice(&[1, 2, 3, 4, 5]);
        assert!(decode(bytes).is_err());
    }

    #[test]
    fn short_input_is_an_error_not_a_panic() {
        let mut bytes = 4u16.to_be_bytes().to_vec();
        bytes.push(1);
        assert!(decode(bytes).is_err());
    }
}
