use std::{
    io::{self, IoSlice, IoSliceMut},
    marker::PhantomData,
    mem::{self, MaybeUninit},
    os::fd::{BorrowedFd, OwnedFd},
    path::Path,
};

use rustix::{
    cmsg_space,
    net::{
        RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
        SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
    },
};
use tokio::{io::Interest, net::UnixStream};

use crate::{Error, Result};

/// Larger frames are refused. The messages are small.
pub const MAX_FRAME: usize = 16 * 1024;

const _: () = assert!(MAX_FRAME <= u16::MAX as usize);

/// Size of the length in front of every frame.
const HEADER: usize = 2;

/// One end of a connection that sends `Tx` and receives `Rx`.
///
/// Receiving is a small state machine: it knows how much of the current
/// frame has arrived and asks the socket for exactly the rest, so it never
/// reads into the next frame. That is what lets a descriptor be tied to its
/// frame, and what makes [`Channel::recv`] cancel safe.
///
/// After an error other than [`Error::Malformed`] the stream can no longer be
/// trusted to be in step: drop the channel.
pub struct Channel<Tx, Rx> {
    stream: UnixStream,
    incoming: Incoming,
    _messages: PhantomData<fn(&Tx) -> Rx>,
}

impl<Tx, Rx> Channel<Tx, Rx>
where
    Tx: broto::Encode,
    Rx: broto::Decode,
{
    pub fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            incoming: Incoming::new(),
            _messages: PhantomData,
        }
    }

    pub async fn connect(path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self::new(UnixStream::connect(path).await?))
    }

    /// Sends `message`, with `fd` attached if given.
    ///
    /// Not cancel safe: a send that is dropped half way leaves half a frame
    /// on the wire.
    pub async fn send(&mut self, message: &Tx, fd: Option<BorrowedFd<'_>>) -> Result<()> {
        let mut frame = vec![0u8; HEADER];
        message.encode(&mut frame).await?;
        let len = frame.len() - HEADER;
        if len > MAX_FRAME {
            return Err(Error::TooLarge(len));
        }
        frame[..HEADER].copy_from_slice(&(len as u16).to_be_bytes());

        // The descriptor goes with the first byte, so with the first call.
        let mut sent = 0;
        while sent < frame.len() {
            let fd = fd.filter(|_| sent == 0);
            sent += self
                .stream
                .async_io(Interest::WRITABLE, || {
                    send_some(&self.stream, &frame[sent..], fd)
                })
                .await?;
        }
        Ok(())
    }

    /// Receives the next message and the descriptor attached to it, if any.
    ///
    /// Cancel safe: what has arrived is kept for the next call.
    pub async fn recv(&mut self) -> Result<(Rx, Option<OwnedFd>)> {
        loop {
            let (n, fd) = self
                .stream
                .async_io(Interest::READABLE, || {
                    recv_some(&self.stream, self.incoming.missing())
                })
                .await?;
            if n == 0 {
                return Err(Error::Closed);
            }
            if let Some((body, fd)) = self.incoming.advance(n, fd)? {
                return Ok((decode(&body).await?, fd));
            }
        }
    }

    pub fn into_inner(self) -> UnixStream {
        self.stream
    }
}

async fn decode<T>(mut body: &[u8]) -> Result<T>
where
    T: broto::Decode,
{
    let message = T::decode(&mut body).await?;
    match body.len() {
        0 => Ok(message),
        left => Err(Error::Trailing(left)),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Header,
    Body,
}

/// The frame being received.
struct Incoming {
    phase: Phase,
    /// The header or the body, whichever is being read.
    buf: Vec<u8>,
    filled: usize,
    fd: Option<OwnedFd>,
}

impl Incoming {
    fn new() -> Self {
        Self {
            phase: Phase::Header,
            buf: vec![0; HEADER],
            filled: 0,
            fd: None,
        }
    }

    /// What is still needed of the header or body.
    fn missing(&mut self) -> &mut [u8] {
        &mut self.buf[self.filled..]
    }

    /// Accounts for `n` bytes more and for a descriptor that came with them.
    /// Returns the body, and the descriptor, once the frame is complete.
    fn advance(
        &mut self,
        n: usize,
        fd: Option<OwnedFd>,
    ) -> Result<Option<(Vec<u8>, Option<OwnedFd>)>> {
        // One descriptor per frame, a stray second one is closed.
        if self.fd.is_none() {
            self.fd = fd;
        }
        self.filled += n;
        if self.filled < self.buf.len() {
            return Ok(None);
        }

        if self.phase == Phase::Header {
            let len = usize::from(u16::from_be_bytes([self.buf[0], self.buf[1]]));
            if len > MAX_FRAME {
                return Err(Error::TooLarge(len));
            }
            self.phase = Phase::Body;
            self.buf = vec![0; len];
            self.filled = 0;
            if len > 0 {
                return Ok(None);
            }
        }

        self.phase = Phase::Header;
        self.filled = 0;
        let body = mem::replace(&mut self.buf, vec![0; HEADER]);
        Ok(Some((body, self.fd.take())))
    }
}

fn send_some(socket: &UnixStream, bytes: &[u8], fd: Option<BorrowedFd<'_>>) -> io::Result<usize> {
    let fds = fd.map(|fd| [fd]);
    let mut space = [MaybeUninit::uninit(); cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if let Some(fds) = &fds {
        control.push(SendAncillaryMessage::ScmRights(fds));
    }
    let sent = sendmsg(
        socket,
        &[IoSlice::new(bytes)],
        &mut control,
        SendFlags::NOSIGNAL,
    )?;
    Ok(sent)
}

fn recv_some(socket: &UnixStream, into: &mut [u8]) -> io::Result<(usize, Option<OwnedFd>)> {
    let mut space = [MaybeUninit::uninit(); cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let received = recvmsg(
        socket,
        &mut [IoSliceMut::new(into)],
        &mut control,
        // Do not leak the descriptor into children.
        RecvFlags::CMSG_CLOEXEC,
    )?;

    let mut fd = None;
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(fds) = message {
            for received in fds {
                if fd.is_none() {
                    fd = Some(received);
                }
            }
        }
    }
    if received.flags.contains(ReturnFlags::CTRUNC) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "more descriptors than a frame may carry",
        ));
    }
    Ok((received.bytes, fd))
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read as _, Write as _},
        os::{fd::AsFd as _, unix::net::UnixStream as StdStream},
    };

    use tokio::io::AsyncWriteExt as _;

    use super::*;

    #[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
    enum Message {
        #[tag(1)]
        Number(u32),
        #[tag(2)]
        Text(String),
    }

    type Pair = Channel<Message, Message>;

    fn pair() -> (Pair, Pair) {
        let (a, b) = UnixStream::pair().unwrap();
        (Channel::new(a), Channel::new(b))
    }

    #[tokio::test]
    async fn messages_round_trip_without_fd() {
        let (mut a, mut b) = pair();
        a.send(&Message::Text("hi".into()), None).await.unwrap();
        let (got, fd) = b.recv().await.unwrap();
        assert_eq!(got, Message::Text("hi".into()));
        assert!(fd.is_none());
    }

    #[tokio::test]
    async fn descriptor_travels_with_the_message() {
        let (mut a, mut b) = pair();
        let (ours, theirs) = StdStream::pair().unwrap();

        a.send(&Message::Number(42), Some(theirs.as_fd()))
            .await
            .unwrap();
        drop(theirs);

        let (got, fd) = b.recv().await.unwrap();
        assert_eq!(got, Message::Number(42));

        // the received descriptor is the other end of the original pair
        let mut received = StdStream::from(fd.expect("descriptor"));
        received.write_all(b"hello").unwrap();
        drop(received);
        let mut text = String::new();
        { ours }.read_to_string(&mut text).unwrap();
        assert_eq!(text, "hello");
    }

    #[tokio::test]
    async fn a_descriptor_belongs_to_its_frame_only() {
        let (mut a, mut b) = pair();
        let (_ours, theirs) = StdStream::pair().unwrap();

        a.send(&Message::Number(1), None).await.unwrap();
        a.send(&Message::Number(2), Some(theirs.as_fd()))
            .await
            .unwrap();
        a.send(&Message::Number(3), None).await.unwrap();

        assert!(b.recv().await.unwrap().1.is_none());
        let (got, fd) = b.recv().await.unwrap();
        assert_eq!(got, Message::Number(2));
        assert!(fd.is_some());
        assert!(b.recv().await.unwrap().1.is_none());
    }

    #[tokio::test]
    async fn received_descriptors_are_close_on_exec() {
        let (mut a, mut b) = pair();
        let (_ours, theirs) = StdStream::pair().unwrap();
        a.send(&Message::Number(1), Some(theirs.as_fd()))
            .await
            .unwrap();
        let fd = b.recv().await.unwrap().1.unwrap();
        let flags = rustix::io::fcntl_getfd(&fd).unwrap();
        assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
    }

    #[tokio::test]
    async fn several_frames_in_a_row_keep_their_boundaries() {
        let (mut a, mut b) = pair();
        for n in 0..5 {
            a.send(&Message::Number(n), None).await.unwrap();
        }
        for n in 0..5 {
            assert_eq!(b.recv().await.unwrap().0, Message::Number(n));
        }
    }

    #[tokio::test]
    async fn recv_can_be_cancelled_without_losing_bytes() {
        let (mut a, b) = UnixStream::pair().unwrap();
        let mut b: Pair = Channel::new(b);

        // Number(7): length 5, tag 1, then the u32
        a.write_all(&[0, 5, 1, 0]).await.unwrap();
        let waited = tokio::time::timeout(std::time::Duration::from_millis(20), b.recv()).await;
        assert!(waited.is_err(), "half a frame is not a message");

        a.write_all(&[0, 0, 7]).await.unwrap();
        assert_eq!(b.recv().await.unwrap().0, Message::Number(7));
    }

    #[tokio::test]
    async fn oversized_and_malformed_frames_are_refused() {
        let (mut a, b) = UnixStream::pair().unwrap();
        let mut b: Pair = Channel::new(b);
        a.write_all(&(MAX_FRAME as u16 + 1).to_be_bytes())
            .await
            .unwrap();
        assert!(matches!(b.recv().await, Err(Error::TooLarge(_))));

        // an unknown tag
        let (mut a, b) = UnixStream::pair().unwrap();
        let mut b: Pair = Channel::new(b);
        a.write_all(&[0, 1, 99]).await.unwrap();
        assert!(matches!(b.recv().await, Err(Error::Malformed(_))));

        // cut off inside the message
        let (mut a, b) = UnixStream::pair().unwrap();
        let mut b: Pair = Channel::new(b);
        a.write_all(&[0, 2, 1, 0]).await.unwrap();
        assert!(matches!(b.recv().await, Err(Error::Malformed(_))));

        // more than the message
        let (mut a, b) = UnixStream::pair().unwrap();
        let mut b: Pair = Channel::new(b);
        a.write_all(&[0, 6, 1, 0, 0, 0, 7, 0]).await.unwrap();
        assert!(matches!(b.recv().await, Err(Error::Trailing(1))));

        // nothing at all
        let (mut a, b) = UnixStream::pair().unwrap();
        let mut b: Pair = Channel::new(b);
        a.write_all(&[0, 0]).await.unwrap();
        assert!(matches!(b.recv().await, Err(Error::Malformed(_))));
    }

    #[tokio::test]
    async fn too_large_messages_are_not_sent() {
        let (mut a, mut b) = pair();
        let big = Message::Text("x".repeat(MAX_FRAME));
        assert!(matches!(a.send(&big, None).await, Err(Error::TooLarge(_))));
        // nothing went out
        a.send(&Message::Number(1), None).await.unwrap();
        assert_eq!(b.recv().await.unwrap().0, Message::Number(1));
    }

    #[tokio::test]
    async fn closing_is_reported() {
        let (a, mut b) = pair();
        drop(a);
        assert!(matches!(b.recv().await, Err(Error::Closed)));
    }
}
