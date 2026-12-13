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

/// The types, generated from `spec/` by `build.rs`.
mod generated {
    include!(concat!(env!("OUT_DIR"), "/generated.rs"));
}

mod error;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio_util::compat::TokioAsyncReadCompatExt as _;

pub use error::{Error, Result};
pub use generated::term::*;

/// Largest payload of a frame. Data is sent in chunks of at most this. It
/// has to fit the `u16` length.
pub const MAX_PAYLOAD: usize = 32 * 1024;

const _: () = assert!(MAX_PAYLOAD <= u16::MAX as usize);

/// A chunk of terminal bytes, for a frame. Callers read into buffers no larger
/// than [`MAX_PAYLOAD`]; a longer slice is cut to fit.
pub fn chunk(data: &[u8]) -> Bytes {
    debug_assert!(data.len() <= MAX_PAYLOAD, "a chunk is at most MAX_PAYLOAD");
    let data = &data[..data.len().min(MAX_PAYLOAD)];
    Bytes::try_from(data.to_vec()).expect("cut to fit")
}

/// The version of this protocol, sent in [`Client::Hello`].
pub const VERSION: u8 = 1;

/// The longest error text sent, longer ones are cut, not refused.
const MAX_ERROR_TEXT: usize = 1024;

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

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(payload: &[u8]) -> Bytes {
        payload.to_vec().try_into().unwrap()
    }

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
            Client::Data(bytes(b"ls\r")),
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
            Server::Data(bytes(&[0, 255, 10])),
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
        write(&mut wire, &Client::Data(bytes(b"ab"))).await.unwrap();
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
    async fn the_largest_payload_goes_through_and_a_larger_one_cannot_be_made() {
        assert!(Bytes::try_from(vec![0; MAX_PAYLOAD + 1]).is_err());
        let mut wire = vec![];
        write(&mut wire, &Server::Data(bytes(&[0; MAX_PAYLOAD])))
            .await
            .unwrap();
        assert_eq!(
            read::<_, Server>(&mut wire.as_slice()).await.unwrap(),
            Some(Server::Data(bytes(&[0; MAX_PAYLOAD])))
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
        write(&mut wire, &Client::Data(bytes(b"a"))).await.unwrap();
        write(&mut wire, &Client::Resize(Size { rows: 1, cols: 2 }))
            .await
            .unwrap();
        let mut r = wire.as_slice();
        assert_eq!(
            read::<_, Client>(&mut r).await.unwrap(),
            Some(Client::Data(bytes(b"a")))
        );
        assert_eq!(
            read::<_, Client>(&mut r).await.unwrap(),
            Some(Client::Resize(Size { rows: 1, cols: 2 }))
        );
        assert_eq!(read::<_, Client>(&mut r).await.unwrap(), None);
    }
}
