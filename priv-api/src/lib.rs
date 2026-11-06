//! The protocol between `ashd` (unprivileged) and `ash-priv` (root).
//!
//! One connection is one session lease: `ashd` connects, sends [`Request::Open`]
//! and receives [`Response::Opened`] together with the PTY master file
//! descriptor (`SCM_RIGHTS`). The session lives as long as the connection:
//! if `ashd` closes it, or dies, `ash-priv` kills and removes the session.
//! When the shell exits, `ash-priv` sends [`Response::Exited`].
//!
//! Frames are a 4 byte big endian length followed by JSON. Only identifiers
//! cross this boundary, never paths, commands, or environment: `ash-priv`
//! decides all of those itself.

use std::{
    io::{IoSlice, IoSliceMut},
    os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd},
};

use nix::sys::socket::{ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _, Interest},
    net::UnixStream,
};

/// Larger frames are refused, requests are tiny.
pub const MAX_FRAME: usize = 16 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("frame too large ({0} bytes)")]
    TooLarge(usize),
    #[error("malformed frame: {0}")]
    Malformed(String),
    #[error("expected a file descriptor with the message")]
    MissingFd,
    #[error("the peer closed the connection")]
    Closed,
    #[error("ash-priv refused: {0}")]
    Refused(String),
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    /// From `ashd`, on its socket.
    Open(Open),
    /// From `authd`, on its own socket: the account no longer exists. Locks
    /// its users and kills their processes, homes are purged later.
    RemoveAccount { account_id: String },
    /// From `authd`: the role no longer exists, same for all its users.
    RemoveRole { role: String },
    /// From `authd`: the account lost one role.
    RemoveAccountRole { account_id: String, role: String },
}

/// Open a shell for (`account_id`, `role`).
///
/// `ash-priv` trusts nothing in here beyond it being what `ashd` verified from
/// the client certificate, and re-validates every field.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Open {
    pub account_id: String,
    pub role: String,
    pub session_id: String,
    pub rows: u16,
    pub cols: u16,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    /// The shell is running, the PTY master is attached to this message.
    Opened {
        pid: i32,
    },
    /// The shell exited, `status` is its exit code or `128 + signal`.
    Exited {
        status: i32,
    },
    /// Answer to a removal: the Unix users that were locked.
    Removed {
        users: Vec<String>,
    },
    Error {
        reason: String,
    },
}

fn encode<T: Serialize>(message: &T) -> Result<Vec<u8>> {
    let body = serde_json::to_vec(message).map_err(|e| Error::Malformed(e.to_string()))?;
    if body.len() > MAX_FRAME {
        return Err(Error::TooLarge(body.len()));
    }
    let mut frame = (body.len() as u32).to_be_bytes().to_vec();
    frame.extend(body);
    Ok(frame)
}

/// Writes `message`, attaching `fd` to it if given.
pub async fn write_frame<T: Serialize>(
    stream: &mut UnixStream,
    message: &T,
    fd: Option<RawFd>,
) -> Result<()> {
    let frame = encode(message)?;
    let Some(fd) = fd else {
        stream.write_all(&frame).await?;
        return stream.flush().await.map_err(Into::into);
    };

    // The descriptor travels with the first byte, sent in one call.
    let mut sent = 0;
    while sent < frame.len() {
        let fds = [fd];
        let n = stream
            .async_io(Interest::WRITABLE, || {
                let iov = [IoSlice::new(&frame[sent..])];
                let cmsg = [ControlMessage::ScmRights(&fds)];
                let cmsgs: &[ControlMessage<'_>] = if sent == 0 { &cmsg } else { &[] };
                sendmsg::<()>(stream.as_raw_fd(), &iov, cmsgs, MsgFlags::empty(), None)
                    .map_err(std::io::Error::from)
            })
            .await?;
        sent += n;
    }
    Ok(())
}

/// Reads one frame and the descriptor attached to it, if any.
pub async fn read_frame<T: DeserializeOwned>(
    stream: &mut UnixStream,
) -> Result<(T, Option<OwnedFd>)> {
    let mut header = [0u8; 4];
    let mut fd = None;
    let mut filled = 0;
    while filled < header.len() {
        let (n, received) = stream
            .async_io(Interest::READABLE, || {
                let mut space = nix::cmsg_space!([RawFd; 1]);
                let mut iov = [IoSliceMut::new(&mut header[filled..])];
                let msg = recvmsg::<()>(
                    stream.as_raw_fd(),
                    &mut iov,
                    Some(&mut space),
                    // Do not leak the descriptor into children.
                    MsgFlags::MSG_CMSG_CLOEXEC,
                )
                .map_err(std::io::Error::from)?;
                let mut got = None;
                for cmsg in msg.cmsgs().map_err(std::io::Error::from)? {
                    if let ControlMessageOwned::ScmRights(fds) = cmsg {
                        for raw in fds {
                            // SAFETY: the kernel just gave us this descriptor.
                            let owned = unsafe { OwnedFd::from_raw_fd(raw) };
                            if got.is_none() {
                                got = Some(owned);
                            }
                        }
                    }
                }
                Ok((msg.bytes, got))
            })
            .await?;
        if n == 0 {
            return Err(Error::Closed);
        }
        if fd.is_none() {
            fd = received;
        }
        filled += n;
    }

    let len = u32::from_be_bytes(header) as usize;
    if len > MAX_FRAME {
        return Err(Error::TooLarge(len));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            Error::Closed
        } else {
            e.into()
        }
    })?;
    let message = serde_json::from_slice(&body).map_err(|e| Error::Malformed(e.to_string()))?;
    Ok((message, fd))
}

/// The `ashd` side: asks `ash-priv` to open a session.
///
/// Returns the PTY master and the lease. Keep the lease alive for as long as
/// the session should run, dropping it ends the session.
pub async fn open(socket: impl AsRef<std::path::Path>, request: Open) -> Result<(OwnedFd, Lease)> {
    let mut stream = UnixStream::connect(socket).await?;
    write_frame(&mut stream, &Request::Open(request), None).await?;
    let (response, fd): (Response, _) = read_frame(&mut stream).await?;
    match response {
        Response::Opened { pid } => Ok((fd.ok_or(Error::MissingFd)?, Lease { stream, pid })),
        Response::Error { reason } => Err(Error::Refused(reason)),
        Response::Exited { .. } | Response::Removed { .. } => {
            Err(Error::Malformed("unexpected response to open".to_owned()))
        }
    }
}

async fn remove(socket: &std::path::Path, request: Request) -> Result<Vec<String>> {
    let mut stream = UnixStream::connect(socket).await?;
    write_frame(&mut stream, &request, None).await?;
    let (response, _): (Response, _) = read_frame(&mut stream).await?;
    match response {
        Response::Removed { users } => Ok(users),
        Response::Error { reason } => Err(Error::Refused(reason)),
        _ => Err(Error::Malformed(
            "unexpected response to removal".to_owned(),
        )),
    }
}

/// The `authd` side: the account was removed. Returns the locked users.
pub async fn remove_account(
    socket: impl AsRef<std::path::Path>,
    account_id: &str,
) -> Result<Vec<String>> {
    let account_id = account_id.to_owned();
    remove(socket.as_ref(), Request::RemoveAccount { account_id }).await
}

/// The `authd` side: the account lost `role`. Returns the locked users.
pub async fn remove_account_role(
    socket: impl AsRef<std::path::Path>,
    account_id: &str,
    role: &str,
) -> Result<Vec<String>> {
    let (account_id, role) = (account_id.to_owned(), role.to_owned());
    remove(
        socket.as_ref(),
        Request::RemoveAccountRole { account_id, role },
    )
    .await
}

/// The `authd` side: the role was removed. Returns the locked users.
pub async fn remove_role(socket: impl AsRef<std::path::Path>, role: &str) -> Result<Vec<String>> {
    let role = role.to_owned();
    remove(socket.as_ref(), Request::RemoveRole { role }).await
}

/// A running session. Dropping it closes the connection and with it the
/// session.
pub struct Lease {
    stream: UnixStream,
    pid: i32,
}

impl Lease {
    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Waits for the shell to exit and returns its status. Resolves to `None`
    /// if `ash-priv` went away without saying.
    pub async fn exited(&mut self) -> Option<i32> {
        match read_frame::<Response>(&mut self.stream).await {
            Ok((Response::Exited { status }, _)) => Some(status),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};

    use super::*;

    fn open_request() -> Open {
        Open {
            account_id: "7".into(),
            role: "ro".into(),
            session_id: "9".into(),
            rows: 24,
            cols: 80,
        }
    }

    #[tokio::test]
    async fn frames_round_trip_without_fd() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        write_frame(&mut a, &Request::Open(open_request()), None)
            .await
            .unwrap();
        let (got, fd): (Request, _) = read_frame(&mut b).await.unwrap();
        assert_eq!(got, Request::Open(open_request()));
        assert!(fd.is_none());
    }

    #[tokio::test]
    async fn descriptor_travels_with_the_message() {
        let (mut a, mut b) = UnixStream::pair().unwrap();

        let (read_end, write_end) = nix::unistd::pipe().unwrap();
        write_frame(
            &mut a,
            &Response::Opened { pid: 42 },
            Some(write_end.as_raw_fd()),
        )
        .await
        .unwrap();
        drop(write_end);

        let (got, fd): (Response, _) = read_frame(&mut b).await.unwrap();
        assert_eq!(got, Response::Opened { pid: 42 });
        let fd = fd.expect("descriptor");

        // the received descriptor is the other end of the original pipe
        let mut writer = std::fs::File::from(fd);
        writer.write_all(b"hello").unwrap();
        drop(writer);
        let mut text = String::new();
        std::fs::File::from(read_end)
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "hello");
    }

    #[tokio::test]
    async fn several_frames_in_a_row_keep_their_boundaries() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        for status in 0..5 {
            write_frame(&mut a, &Response::Exited { status }, None)
                .await
                .unwrap();
        }
        for status in 0..5 {
            let (got, _): (Response, _) = read_frame(&mut b).await.unwrap();
            assert_eq!(got, Response::Exited { status });
        }
    }

    #[tokio::test]
    async fn oversized_and_malformed_frames_are_refused() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        a.write_all(&(MAX_FRAME as u32 + 1).to_be_bytes())
            .await
            .unwrap();
        assert!(matches!(
            read_frame::<Request>(&mut b).await,
            Err(Error::TooLarge(_))
        ));

        let (mut a, mut b) = UnixStream::pair().unwrap();
        a.write_all(&3u32.to_be_bytes()).await.unwrap();
        a.write_all(b"{{{").await.unwrap();
        assert!(matches!(
            read_frame::<Request>(&mut b).await,
            Err(Error::Malformed(_))
        ));

        // unknown request kinds are refused too
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let body = br#"{"type":"format_disk"}"#;
        a.write_all(&(body.len() as u32).to_be_bytes())
            .await
            .unwrap();
        a.write_all(body).await.unwrap();
        assert!(matches!(
            read_frame::<Request>(&mut b).await,
            Err(Error::Malformed(_))
        ));
    }

    #[tokio::test]
    async fn closing_is_reported() {
        let (a, mut b) = UnixStream::pair().unwrap();
        drop(a);
        assert!(matches!(
            read_frame::<Request>(&mut b).await,
            Err(Error::Closed)
        ));
    }
}
