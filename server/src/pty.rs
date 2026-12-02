//! The terminal master `ash-priv` handed over, as an async stream.

use std::os::fd::OwnedFd;

use nix::fcntl::{FcntlArg, OFlag, fcntl};

use crate::error::Result;

/// Registers the master of a terminal with the runtime.
pub(crate) fn adopt(master: OwnedFd) -> Result<pty_process::Pty> {
    let flags =
        OFlag::from_bits_truncate(fcntl(&master, FcntlArg::F_GETFL).map_err(std::io::Error::from)?);
    fcntl(&master, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK)).map_err(std::io::Error::from)?;
    // SAFETY: `ash-priv` sends the master of a pty it opened, and it is now
    // non-blocking, which is what `from_fd` asks for.
    Ok(unsafe { pty_process::Pty::from_fd(master) }?)
}

#[cfg(test)]
mod tests {
    use std::{
        fs::File,
        io::{Read as _, Write as _},
    };

    use nix::sys::termios;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    #[tokio::test]
    async fn an_adopted_master_resizes_carries_bytes_and_ends_with_the_slave() {
        let pty = nix::pty::openpty(None, None).unwrap();
        let (mut master, mut writer) = adopt(pty.master).unwrap().into_split();
        let mut slave = File::from(pty.slave);

        writer.resize(pty_process::Size::new(40, 132)).unwrap();
        let size = rustix::termios::tcgetwinsize(&slave).unwrap();
        assert_eq!((size.ws_row, size.ws_col), (40, 132));

        // raw mode on the slave so the line discipline does not echo or edit
        let mut attrs = termios::tcgetattr(&slave).unwrap();
        termios::cfmakeraw(&mut attrs);
        termios::tcsetattr(&slave, termios::SetArg::TCSANOW, &attrs).unwrap();

        writer.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        slave.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping");

        slave.write_all(b"pong").unwrap();
        master.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"pong");

        drop(slave);
        let mut rest = vec![];
        // the kernel reports the closed slave as EIO, and `output` treats any
        // read error as the end
        let _ = master.read_to_end(&mut rest).await;
    }
}
