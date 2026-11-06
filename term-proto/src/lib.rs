//! The terminal protocol between `ash` and `ashd`, carried on the mTLS stream.
//!
//! A frame is `tag: u8`, `length: u32` (big endian), then `length` bytes. The
//! length is checked against [`MAX_PAYLOAD`] *before* anything is allocated,
//! the peer is not trusted to be sane.
//!
//! ```text
//! client                                   server
//!   Hello { version, rows, cols }  ───▶
//!                                  ◀───  Ready            (or Error)
//!   Data / Resize                  ───▶
//!                                  ◀───  Data ...
//!                                  ◀───  Exit { status }  (or Error)
//! ```
//!
//! `Hello` must be the first frame and nothing else may come before `Ready`.
//! `Exit` carries the shell's exit code, or `128 + signal`. `Error` ends the
//! session and its text is meant for a person.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

/// The version of this protocol, sent in [`Client::Hello`].
pub const VERSION: u8 = 1;

/// Largest payload of a frame. Data is sent in chunks of at most this.
pub const MAX_PAYLOAD: usize = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("frame of {0} bytes is too large")]
    TooLarge(usize),
    #[error("malformed frame: {0}")]
    Malformed(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;

/// Frames from the client.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Client {
    Hello { version: u8, rows: u16, cols: u16 },
    Data(Vec<u8>),
    Resize { rows: u16, cols: u16 },
}

/// Frames from the server.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Server {
    Ready,
    Data(Vec<u8>),
    Exit { status: i32 },
    Error(String),
}

const HELLO: u8 = 1;
const CLIENT_DATA: u8 = 2;
const RESIZE: u8 = 3;

const READY: u8 = 1;
const SERVER_DATA: u8 = 2;
const EXIT: u8 = 3;
const ERROR: u8 = 4;

fn size(payload: &[u8], at: usize) -> Result<[u8; 2]> {
    payload
        .get(at..at + 2)
        .map(|b| [b[0], b[1]])
        .ok_or(Error::Malformed("too short"))
}

fn dimensions(payload: &[u8], at: usize) -> Result<(u16, u16)> {
    Ok((
        u16::from_be_bytes(size(payload, at)?),
        u16::from_be_bytes(size(payload, at + 2)?),
    ))
}

impl Client {
    fn parts(&self) -> (u8, Vec<u8>) {
        match self {
            Client::Hello {
                version,
                rows,
                cols,
            } => {
                let mut p = vec![*version];
                p.extend(rows.to_be_bytes());
                p.extend(cols.to_be_bytes());
                (HELLO, p)
            }
            Client::Data(data) => (CLIENT_DATA, data.clone()),
            Client::Resize { rows, cols } => {
                let mut p = rows.to_be_bytes().to_vec();
                p.extend(cols.to_be_bytes());
                (RESIZE, p)
            }
        }
    }

    fn parse(tag: u8, payload: Vec<u8>) -> Result<Self> {
        match tag {
            HELLO => {
                let version = *payload.first().ok_or(Error::Malformed("too short"))?;
                let (rows, cols) = dimensions(&payload, 1)?;
                Ok(Client::Hello {
                    version,
                    rows,
                    cols,
                })
            }
            CLIENT_DATA => Ok(Client::Data(payload)),
            RESIZE => {
                let (rows, cols) = dimensions(&payload, 0)?;
                Ok(Client::Resize { rows, cols })
            }
            _ => Err(Error::Malformed("unknown frame")),
        }
    }
}

impl Server {
    fn parts(&self) -> (u8, Vec<u8>) {
        match self {
            Server::Ready => (READY, vec![]),
            Server::Data(data) => (SERVER_DATA, data.clone()),
            Server::Exit { status } => (EXIT, status.to_be_bytes().to_vec()),
            Server::Error(reason) => {
                let mut text = reason.as_bytes();
                // Keep a long text a legal frame, cut on a char boundary.
                if text.len() > 1024 {
                    let mut end = 1024;
                    while !reason.is_char_boundary(end) {
                        end -= 1;
                    }
                    text = &reason.as_bytes()[..end];
                }
                (ERROR, text.to_vec())
            }
        }
    }

    fn parse(tag: u8, payload: Vec<u8>) -> Result<Self> {
        match tag {
            READY => Ok(Server::Ready),
            SERVER_DATA => Ok(Server::Data(payload)),
            EXIT => {
                let bytes: [u8; 4] = payload
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Malformed("exit status"))?;
                Ok(Server::Exit {
                    status: i32::from_be_bytes(bytes),
                })
            }
            ERROR => Ok(Server::Error(
                String::from_utf8_lossy(&payload).into_owned(),
            )),
            _ => Err(Error::Malformed("unknown frame")),
        }
    }
}

async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, tag: u8, payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_PAYLOAD {
        return Err(Error::TooLarge(payload.len()));
    }
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(tag);
    frame.extend((payload.len() as u32).to_be_bytes());
    frame.extend(payload);
    // One write, so a frame is never interleaved.
    w.write_all(&frame).await?;
    w.flush().await?;
    Ok(())
}

/// Reads one frame. `None` is a clean end of the stream between frames.
async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<(u8, Vec<u8>)>> {
    let mut header = [0u8; 5];
    // Distinguish "nothing more" from "cut off in the middle of a header".
    let first = r.read(&mut header[..1]).await?;
    if first == 0 {
        return Ok(None);
    }
    r.read_exact(&mut header[1..]).await?;
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > MAX_PAYLOAD {
        return Err(Error::TooLarge(len));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    Ok(Some((header[0], payload)))
}

pub async fn write_client<W: AsyncWrite + Unpin>(w: &mut W, frame: &Client) -> Result<()> {
    let (tag, payload) = frame.parts();
    write_frame(w, tag, &payload).await
}

pub async fn write_server<W: AsyncWrite + Unpin>(w: &mut W, frame: &Server) -> Result<()> {
    let (tag, payload) = frame.parts();
    write_frame(w, tag, &payload).await
}

/// Reads a frame the client sent. Not cancel safe: do not use it as a branch
/// of `select!`, read in a task and pass the frames on.
pub async fn read_client<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Client>> {
    match read_frame(r).await? {
        Some((tag, payload)) => Client::parse(tag, payload).map(Some),
        None => Ok(None),
    }
}

/// Reads a frame the server sent. Not cancel safe, see [`read_client`].
pub async fn read_server<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Server>> {
    match read_frame(r).await? {
        Some((tag, payload)) => Server::parse(tag, payload).map(Some),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn client_round_trip(frame: Client) -> Client {
        let mut wire = vec![];
        write_client(&mut wire, &frame).await.unwrap();
        read_client(&mut wire.as_slice()).await.unwrap().unwrap()
    }

    async fn server_round_trip(frame: Server) -> Server {
        let mut wire = vec![];
        write_server(&mut wire, &frame).await.unwrap();
        read_server(&mut wire.as_slice()).await.unwrap().unwrap()
    }

    #[tokio::test]
    async fn every_frame_round_trips() {
        for frame in [
            Client::Hello {
                version: VERSION,
                rows: 24,
                cols: 80,
            },
            Client::Data(b"ls\r".to_vec()),
            Client::Data(vec![]),
            Client::Resize {
                rows: 50,
                cols: 200,
            },
        ] {
            assert_eq!(client_round_trip(frame.clone()).await, frame);
        }
        for frame in [
            Server::Ready,
            Server::Data(vec![0, 255, 10]),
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
        write_client(
            &mut wire,
            &Client::Hello {
                version: 1,
                rows: 24,
                cols: 80,
            },
        )
        .await
        .unwrap();
        assert_eq!(wire, [1, 0, 0, 0, 5, 1, 0, 24, 0, 80]);

        let mut wire = vec![];
        write_server(&mut wire, &Server::Exit { status: 3 })
            .await
            .unwrap();
        assert_eq!(wire, [3, 0, 0, 0, 4, 0, 0, 0, 3]);
    }

    #[tokio::test]
    async fn a_huge_length_is_refused_before_allocating() {
        let mut wire = vec![CLIENT_DATA];
        wire.extend(u32::MAX.to_be_bytes());
        let err = read_client(&mut wire.as_slice()).await.unwrap_err();
        assert!(matches!(err, Error::TooLarge(_)), "{err}");

        let mut wire = vec![CLIENT_DATA];
        wire.extend(((MAX_PAYLOAD + 1) as u32).to_be_bytes());
        assert!(read_client(&mut wire.as_slice()).await.is_err());
    }

    #[tokio::test]
    async fn oversized_writes_are_refused() {
        let mut wire = vec![];
        let err = write_server(&mut wire, &Server::Data(vec![0; MAX_PAYLOAD + 1]))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::TooLarge(_)));
        assert!(wire.is_empty());
        write_server(&mut wire, &Server::Data(vec![0; MAX_PAYLOAD]))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn end_of_stream_is_clean_only_between_frames() {
        assert_eq!(read_client(&mut [].as_slice()).await.unwrap(), None);
        // cut off inside the header, and inside the payload
        assert!(read_client(&mut [CLIENT_DATA, 0].as_slice()).await.is_err());
        assert!(
            read_client(&mut [CLIENT_DATA, 0, 0, 0, 4, 1].as_slice())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn malformed_frames_are_errors() {
        for wire in [
            vec![99u8, 0, 0, 0, 0],            // unknown tag
            vec![HELLO, 0, 0, 0, 1, 1],        // hello too short
            vec![RESIZE, 0, 0, 0, 3, 0, 1, 0], // resize too short
        ] {
            assert!(read_client(&mut wire.as_slice()).await.is_err(), "{wire:?}");
        }
        for wire in [
            vec![99u8, 0, 0, 0, 0],
            vec![EXIT, 0, 0, 0, 2, 0, 1], // status too short
        ] {
            assert!(read_server(&mut wire.as_slice()).await.is_err(), "{wire:?}");
        }
    }

    #[tokio::test]
    async fn a_long_error_is_cut_not_refused() {
        let long = "é".repeat(2000);
        match server_round_trip(Server::Error(long)).await {
            Server::Error(text) => {
                assert!(text.len() <= 1024);
                assert!(text.chars().all(|c| c == 'é'));
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn frames_follow_each_other() {
        let mut wire = vec![];
        write_client(&mut wire, &Client::Data(b"a".to_vec()))
            .await
            .unwrap();
        write_client(&mut wire, &Client::Resize { rows: 1, cols: 2 })
            .await
            .unwrap();
        let mut r = wire.as_slice();
        assert_eq!(
            read_client(&mut r).await.unwrap(),
            Some(Client::Data(b"a".to_vec()))
        );
        assert_eq!(
            read_client(&mut r).await.unwrap(),
            Some(Client::Resize { rows: 1, cols: 2 })
        );
        assert_eq!(read_client(&mut r).await.unwrap(), None);
    }
}
