use std::{
    io::{Read, Write},
    sync::Arc,
    time::{Duration, SystemTime},
};

use log::{error, info, warn};
use portable_pty::{Child, CommandBuilder, PtySize, native_pty_system};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, ToSocketAddrs},
    sync::Semaphore,
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

use crate::{
    error::{Error, Result},
    identity::{self, Identity},
    sandbox::Sandbox,
};

/// A client that does not finish the TLS handshake in this time is dropped.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) async fn run<A>(addr: A, tls_acceptor: TlsAcceptor, max_connections: usize) -> Result<()>
where
    A: ToSocketAddrs,
{
    let listener = TcpListener::bind(addr).await?;
    let permits = Arc::new(Semaphore::new(max_connections));

    loop {
        let (stream, addr) = match listener.accept().await {
            Ok(conn) => conn,
            // Per-connection errors (e.g. a reset before accept) and fd
            // exhaustion must not take the server down.
            Err(err) => {
                error!("accept failed: {err}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };

        let Ok(permit) = permits.clone().try_acquire_owned() else {
            warn!("{addr}: rejected, at the connection limit");
            continue;
        };
        let acceptor = tls_acceptor.clone();

        tokio::spawn(async move {
            let _permit = permit;
            match serve(stream, acceptor).await {
                Ok(()) => info!("{addr}: session ended"),
                Err(err) => error!("{addr}: {err}"),
            }
        });
    }
}

async fn serve(stream: TcpStream, acceptor: TlsAcceptor) -> Result<()> {
    let stream = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream))
        .await
        .map_err(|_| Error::PermissionDenied("TLS handshake timed out".to_owned()))??;

    let chain = stream
        .get_ref()
        .1
        .peer_certificates()
        .ok_or_else(|| Error::PermissionDenied("no client certificate provided".to_owned()))?;
    let Identity {
        role,
        account_id,
        session_id,
        not_after,
    } = identity::from_chain(chain)?;

    info!("account '{account_id}' connected as role '{role}', session '{session_id}'");

    let sandbox = Sandbox::new(role, session_id)?;

    let (sock_reader, sock_writer) = tokio::io::split(stream);
    let pty = pty(sock_reader, sock_writer).await?;

    sandbox.add_proc_to_sandbox(pty.child.process_id().expect("child pid") as libc::pid_t)?;

    // The session ends when the certificate does. Dropping `pty` kills the
    // shell.
    let remaining = not_after
        .duration_since(SystemTime::now())
        .unwrap_or_default();
    match timeout(remaining, pty.wait()).await {
        Ok(res) => res,
        Err(_) => {
            warn!("session '{session_id}': certificate expired, closing");
            Ok(())
        }
    }
}

struct Pty {
    child: Box<dyn Child + Send>,
    pty_to_socket_handle: Option<JoinHandle<Result<()>>>,
    socket_to_pty_handle: Option<JoinHandle<Result<()>>>,
}

impl Pty {
    async fn wait(mut self) -> Result<()> {
        if let Some(handle) = self.pty_to_socket_handle.take() {
            handle.await??;
        }
        if let Some(handle) = self.socket_to_pty_handle.take() {
            handle.await??;
        }
        Ok(())
    }
}

impl Drop for Pty {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(handle) = self.pty_to_socket_handle.take() {
            handle.abort();
        }
        if let Some(handle) = self.socket_to_pty_handle.take() {
            handle.abort();
        }
    }
}

async fn pty<R, W>(sock_reader: R, sock_writer: W) -> Result<Pty>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    const SHELL: &str = "SHELL";
    const SHELL_BIN: &str = "/bin/sh";

    let pty = native_pty_system();

    let term = pty
        .openpty(PtySize {
            rows: 24,
            cols: 80,
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|e| Error::Other(e.to_string()))?;

    let mut cmd =
        CommandBuilder::new(std::env::var(SHELL).unwrap_or_else(|_| SHELL_BIN.to_string()));
    cmd.env("TERM", "xterm-256color");

    let child = term
        .slave
        .spawn_command(cmd)
        .map_err(|e| Error::Other(e.to_string()))?;
    drop(term.slave);

    let term_reader = term
        .master
        .try_clone_reader()
        .map_err(|e| Error::Other(e.to_string()))?;
    let term_writer = term
        .master
        .take_writer()
        .map_err(|e| Error::Other(e.to_string()))?;

    Ok(Pty {
        child,
        pty_to_socket_handle: Some(tokio::spawn(async move {
            sync_read_to_async_write(term_reader, sock_writer).await
        })),
        socket_to_pty_handle: Some(tokio::spawn(async move {
            sync_write_to_async_read(sock_reader, term_writer).await
        })),
    })
}

async fn sync_read_to_async_write<R, W>(mut reader: R, mut writer: W) -> Result<()>
where
    R: Read + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut buffer = [0u8; 4096];
    loop {
        // Use spawn_blocking for synchronous I/O
        let (r, buf, res) = tokio::task::spawn_blocking(move || {
            let n = reader.read(&mut buffer);
            (reader, buffer, n)
        })
        .await
        .map_err(Error::Tokio)?;

        reader = r;
        buffer = buf;
        let n = res?;

        if n == 0 {
            warn!("EOF");
            return Ok(());
        }

        writer.write_all(&buffer[..n]).await?;
    }
}

async fn sync_write_to_async_read<R, W>(mut reader: R, mut writer: W) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: Write + Send + 'static,
{
    let mut buffer = [0u8; 4096];
    loop {
        let n = reader.read(&mut buffer).await?;
        if n == 0 {
            warn!("EOF");
            return Ok(());
        }

        // Use spawn_blocking for synchronous write
        let write_buffer = buffer[..n].to_vec();
        let (w, res) = tokio::task::spawn_blocking(move || {
            let result = writer.write_all(&write_buffer);
            (writer, result)
        })
        .await?;

        res?;

        writer = w;
    }
}
