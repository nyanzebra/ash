//! The terminal protocol between `ash` and `ashd`, carried on the mTLS stream.
//!
//! Every frame is a `broto` enum: a one byte tag, then its fields. The tags
//! are pinned with `#[tag(..)]`, they are the wire format and must not move.
//! Terminal bytes are a [`Bytes`], a `u16` length (at most [`MAX_PAYLOAD`],
//! checked *before* anything is allocated, the peer is not trusted to be sane)
//! and then the bytes in one read.
//!
//! ```text
//! client                                   server
//!   Hello { version, size }  ───▶
//!                                  ◀───  Ready            (or Error)
//!   Data / Resize                  ───▶
//!                                  ◀───  Data ...
//!                                  ◀───  Exit { status }  (or Error)
//! ```
//!
//! `Hello` must be the first frame and nothing else may come before `Ready`.
//! `Exit` carries the shell's exit code, or `128 + signal`. `Error` ends the
//! session and its text is meant for a person.

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio_util::compat::TokioAsyncReadCompatExt as _;

pub use bytes::{Bytes, MAX_PAYLOAD};

use crate::Result;

/// The version of this protocol, sent in [`Client::Hello`].
pub const VERSION: u8 = 1;

/// The longest error text sent, longer ones are cut, not refused.
const MAX_ERROR_TEXT: usize = 1024;

/// Frames from the client.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Client {
    #[tag(1)]
    Hello { version: u8, size: Size },
    #[tag(2)]
    Data(Bytes),
    #[tag(3)]
    Resize(Size),
}

/// The size of a terminal, in characters.
#[derive(Copy, Clone, Debug, Eq, Hash, PartialEq, broto::Encode, broto::Decode)]
pub struct Size {
    pub rows: u16,
    pub cols: u16,
}

impl Size {
    /// The most rows or columns anyone gets: the peer is not trusted to be
    /// sane, and the terminal's buffers grow with it.
    pub const MAX: u16 = 1000;

    /// This size within `1..=`[`Size::MAX`] on both sides.
    pub fn clamped(self) -> Self {
        Self {
            rows: self.rows.clamp(1, Self::MAX),
            cols: self.cols.clamp(1, Self::MAX),
        }
    }
}

/// Frames from the server.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Server {
    #[tag(1)]
    Ready,
    #[tag(2)]
    Data(Bytes),
    #[tag(3)]
    Exit { status: i32 },
    #[tag(4)]
    Error(String),
}

impl Server {
    /// An error frame. Text longer than the protocol allows is cut, on a char
    /// boundary: the client is better off with half a reason than with none.
    pub fn error(text: impl Into<String>) -> Self {
        let mut text = text.into();
        if text.len() > MAX_ERROR_TEXT {
            let mut end = MAX_ERROR_TEXT;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            text.truncate(end);
        }
        Server::Error(text)
    }
}

/// Writes one frame.
///
/// Encodes into memory first, so a frame goes out in one write and is never
/// interleaved or left half-encoded by an error.
pub async fn write<W, T>(w: &mut W, frame: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: broto::Encode,
{
    let mut wire = Vec::new();
    frame.encode(&mut wire).await?;
    w.write_all(&wire).await?;
    w.flush().await?;
    Ok(())
}

/// Reads one frame. `None` is a clean end of the stream between frames, being
/// cut off inside a frame is an error.
///
/// Not cancel safe: do not use it as a branch of `select!`, read in a task
/// and pass the frames on.
pub async fn read<R, T>(r: &mut R) -> Result<Option<T>>
where
    R: AsyncRead + Unpin,
    T: broto::Decode,
{
    let mut first = [0u8; 1];
    if r.read(&mut first).await? == 0 {
        return Ok(None);
    }
    // Put the byte back in front of the stream for the decoder.
    let mut frame =
        futures_util::io::AsyncReadExt::chain(futures_util::io::Cursor::new(first), r.compat());
    Ok(Some(T::decode(&mut frame).await?))
}

mod bytes {
    use std::io::{Error as IoError, ErrorKind};

    use futures_util::io::{AsyncReadExt as _, AsyncWriteExt as _};

    /// Largest payload of a frame. Data is sent in chunks of at most this. It
    /// has to fit the `u16` length.
    pub const MAX_PAYLOAD: usize = 32 * 1024;

    const _: () = assert!(MAX_PAYLOAD <= u16::MAX as usize);

    /// Terminal bytes. On the wire: a `u16` length, then the bytes.
    #[derive(Clone, Debug, Default, Eq, PartialEq)]
    pub struct Bytes(Vec<u8>);

    impl Bytes {
        pub fn into_vec(self) -> Vec<u8> {
            self.0
        }
    }

    impl From<Vec<u8>> for Bytes {
        fn from(value: Vec<u8>) -> Self {
            Self(value)
        }
    }

    impl From<&[u8]> for Bytes {
        fn from(value: &[u8]) -> Self {
            Self(value.to_vec())
        }
    }

    impl std::ops::Deref for Bytes {
        type Target = [u8];

        fn deref(&self) -> &[u8] {
            &self.0
        }
    }

    impl broto::Encode for Bytes {
        async fn encode<W>(&self, writer: &mut W) -> broto::Result<usize>
        where
            W: broto::AsyncWrite + Unpin,
        {
            if self.0.len() > MAX_PAYLOAD {
                return Err(broto::Error::LengthOverflow(self.0.len()));
            }
            let total = (self.0.len() as u16).encode(writer).await?;
            writer.write_all(&self.0).await?;
            Ok(total + self.0.len())
        }
    }

    impl broto::Decode for Bytes {
        async fn decode<R>(reader: &mut R) -> broto::Result<Self>
        where
            R: broto::AsyncRead + Unpin,
        {
            let len = u16::decode(reader).await? as usize;
            if len > MAX_PAYLOAD {
                return Err(IoError::new(
                    ErrorKind::InvalidData,
                    format!("{len} bytes exceed the limit of {MAX_PAYLOAD}"),
                )
                .into());
            }
            let mut bytes = vec![0u8; len];
            reader.read_exact(&mut bytes).await?;
            Ok(Self(bytes))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn client_round_trip(frame: Client) -> Client {
        let mut wire = vec![];
        write(&mut wire, &frame).await.unwrap();
        read::<_, Client>(&mut wire.as_slice())
            .await
            .unwrap()
            .unwrap()
    }

    async fn server_round_trip(frame: Server) -> Server {
        let mut wire = vec![];
        write(&mut wire, &frame).await.unwrap();
        read::<_, Server>(&mut wire.as_slice())
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn every_frame_round_trips() {
        for frame in [
            Client::Hello {
                version: VERSION,
                size: Size { rows: 24, cols: 80 },
            },
            Client::Data(b"ls\r".as_slice().into()),
            Client::Data(Bytes::default()),
            Client::Resize(Size {
                rows: 50,
                cols: 200,
            }),
        ] {
            assert_eq!(client_round_trip(frame.clone()).await, frame);
        }
        for frame in [
            Server::Ready,
            Server::Data(vec![0, 255, 10].into()),
            Server::Exit { status: 0 },
            Server::Exit { status: 137 },
            Server::Exit { status: -1 },
            Server::Error("certificate revoked".into()),
        ] {
            assert_eq!(server_round_trip(frame.clone()).await, frame);
        }
    }

    #[tokio::test]
    async fn the_wire_format_is_stable() {
        let mut wire = vec![];
        write(
            &mut wire,
            &Client::Hello {
                version: 1,
                size: Size { rows: 24, cols: 80 },
            },
        )
        .await
        .unwrap();
        assert_eq!(wire, [1, 1, 0, 24, 0, 80]);

        let mut wire = vec![];
        write(&mut wire, &Client::Data(b"ab".as_slice().into()))
            .await
            .unwrap();
        assert_eq!(wire, [2, 0, 2, b'a', b'b']);

        let mut wire = vec![];
        write(&mut wire, &Server::Exit { status: 3 }).await.unwrap();
        assert_eq!(wire, [3, 0, 0, 0, 3]);

        let mut wire = vec![];
        write(&mut wire, &Server::Ready).await.unwrap();
        assert_eq!(wire, [1]);
    }

    #[tokio::test]
    async fn a_huge_length_is_refused_before_allocating() {
        for len in [u16::MAX, (MAX_PAYLOAD + 1) as u16] {
            let mut wire = vec![2];
            wire.extend(len.to_be_bytes());
            // Nothing follows the length: refusing must not need the bytes.
            assert!(read::<_, Client>(&mut wire.as_slice()).await.is_err());
        }
    }

    #[tokio::test]
    async fn oversized_writes_are_refused() {
        let mut wire = vec![];
        assert!(
            write(&mut wire, &Server::Data(vec![0; MAX_PAYLOAD + 1].into()))
                .await
                .is_err()
        );
        assert!(wire.is_empty());
        write(&mut wire, &Server::Data(vec![0; MAX_PAYLOAD].into()))
            .await
            .unwrap();
        assert_eq!(
            read::<_, Server>(&mut wire.as_slice()).await.unwrap(),
            Some(Server::Data(vec![0; MAX_PAYLOAD].into()))
        );
    }

    #[tokio::test]
    async fn end_of_stream_is_clean_only_between_frames() {
        assert_eq!(read::<_, Client>(&mut [].as_slice()).await.unwrap(), None);
        // cut off inside the length, and inside the payload
        assert!(read::<_, Client>(&mut [2, 0].as_slice()).await.is_err());
        assert!(
            read::<_, Client>(&mut [2, 0, 4, 1].as_slice())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn malformed_frames_are_errors() {
        for wire in [
            vec![99u8],       // unknown tag
            vec![1, 1],       // hello too short
            vec![3, 0, 1, 0], // resize too short
        ] {
            assert!(
                read::<_, Client>(&mut wire.as_slice()).await.is_err(),
                "{wire:?}"
            );
        }
        for wire in [
            vec![99u8],
            vec![3, 0, 1], // status too short
        ] {
            assert!(
                read::<_, Server>(&mut wire.as_slice()).await.is_err(),
                "{wire:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_long_error_is_cut_not_refused() {
        let long = "é".repeat(2000);
        match server_round_trip(Server::error(long)).await {
            Server::Error(text) => {
                assert!(text.len() <= MAX_ERROR_TEXT);
                assert!(text.chars().all(|c| c == 'é'));
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn frames_follow_each_other() {
        let mut wire = vec![];
        write(&mut wire, &Client::Data(b"a".as_slice().into()))
            .await
            .unwrap();
        write(&mut wire, &Client::Resize(Size { rows: 1, cols: 2 }))
            .await
            .unwrap();
        let mut r = wire.as_slice();
        assert_eq!(
            read::<_, Client>(&mut r).await.unwrap(),
            Some(Client::Data(b"a".as_slice().into()))
        );
        assert_eq!(
            read::<_, Client>(&mut r).await.unwrap(),
            Some(Client::Resize(Size { rows: 1, cols: 2 }))
        );
        assert_eq!(read::<_, Client>(&mut r).await.unwrap(), None);
    }
}
