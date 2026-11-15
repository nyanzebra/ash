//! The terminal master `ash-priv` handed over, as an async stream.

use std::{
    io,
    os::fd::OwnedFd,
    pin::Pin,
    task::{Context, Poll},
};

use api::term::Size;
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, unix::AsyncFd};

pub(crate) struct Pty {
    fd: AsyncFd<OwnedFd>,
}

impl Pty {
    pub(crate) fn new(fd: OwnedFd) -> io::Result<Self> {
        let flags = OFlag::from_bits_truncate(fcntl(&fd, FcntlArg::F_GETFL)?);
        fcntl(&fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
        // SAFETY: a pty master supports epoll, and `AsyncFd` owns the fd, so
        // nothing else closes it while registered.
        let fd = unsafe { AsyncFd::register(fd) }.map_err(|e| e.into_parts().1)?;
        Ok(Self { fd })
    }
}

/// Changes the window size of a terminal, from any task. The kernel tells the
/// shell's foreground process group (`SIGWINCH`).
pub(crate) struct Resizer(OwnedFd);

impl Resizer {
    pub(crate) fn resize(&self, size: Size) -> io::Result<()> {
        use std::os::fd::AsRawFd as _;

        let size = libc::winsize {
            ws_row: size.rows,
            ws_col: size.cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: a valid pty fd and a pointer to a live `winsize`.
        let rc = unsafe { libc::ioctl(self.0.as_raw_fd(), libc::TIOCSWINSZ, &size) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

impl Pty {
    /// A handle that can resize this terminal while the `Pty` itself is busy
    /// being read and written.
    pub(crate) fn resizer(&self) -> io::Result<Resizer> {
        Ok(Resizer(self.fd.get_ref().try_clone()?))
    }
}

impl AsyncRead for Pty {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let mut guard = match self.fd.poll_read_ready(cx)? {
                Poll::Ready(guard) => guard,
                Poll::Pending => return Poll::Pending,
            };
            let unfilled = buf.initialize_unfilled();
            match guard
                .try_io(|fd| nix::unistd::read(fd.get_ref(), unfilled).map_err(io::Error::from))
            {
                Ok(Ok(n)) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                // The kernel reports a closed slave side as EIO: end of file.
                Ok(Err(err)) if err.raw_os_error() == Some(libc::EIO) => {
                    return Poll::Ready(Ok(()));
                }
                Ok(Err(err)) => return Poll::Ready(Err(err)),
                Err(_would_block) => continue,
            }
        }
    }
}

impl AsyncWrite for Pty {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut guard = match self.fd.poll_write_ready(cx)? {
                Poll::Ready(guard) => guard,
                Poll::Pending => return Poll::Pending,
            };
            match guard.try_io(|fd| nix::unistd::write(fd.get_ref(), buf).map_err(io::Error::from))
            {
                Ok(result) => return Poll::Ready(result),
                Err(_would_block) => continue,
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    #[tokio::test]
    async fn the_window_size_reaches_the_terminal() {
        let pty = nix::pty::openpty(None, None).unwrap();
        let master = Pty::new(pty.master).unwrap();
        master
            .resizer()
            .unwrap()
            .resize(Size {
                rows: 40,
                cols: 132,
            })
            .unwrap();

        let mut size = libc::winsize {
            ws_row: 0,
            ws_col: 0,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        use std::os::fd::AsRawFd as _;
        let rc = unsafe { libc::ioctl(pty.slave.as_raw_fd(), libc::TIOCGWINSZ, &mut size) };
        assert_eq!(rc, 0);
        assert_eq!((size.ws_row, size.ws_col), (40, 132));
    }

    #[tokio::test]
    async fn bytes_flow_both_ways_and_the_close_is_end_of_file() {
        let pty = nix::pty::openpty(None, None).unwrap();
        let mut master = Pty::new(pty.master).unwrap();
        let mut slave = std::fs::File::from(pty.slave);

        // raw mode on the slave so the line discipline does not echo or edit
        let mut attrs = nix::sys::termios::tcgetattr(&slave).unwrap();
        nix::sys::termios::cfmakeraw(&mut attrs);
        nix::sys::termios::tcsetattr(&slave, nix::sys::termios::SetArg::TCSANOW, &attrs).unwrap();

        use std::io::{Read as _, Write as _};
        master.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        slave.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping");

        slave.write_all(b"pong").unwrap();
        let mut got = [0u8; 4];
        master.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"pong");

        drop(slave);
        let mut rest = vec![];
        master.read_to_end(&mut rest).await.unwrap();
    }
}
