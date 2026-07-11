use std::io::{Read, Write};

use api::{Role, session::SessionId};
use log::{error, warn};
use portable_pty::{Child, CommandBuilder, PtySize, native_pty_system};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, ToSocketAddrs},
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::{
    error::{Error, Result},
    sandbox::Sandbox,
};

pub(crate) async fn run<'a, A>(addr: A, tls_acceptor: TlsAcceptor) -> Result<()>
where
    A: ToSocketAddrs,
{
    let listener = TcpListener::bind(addr).await?;

    while let Ok((stream, addr)) = listener.accept().await {
        let acceptor = tls_acceptor.clone();

        tokio::spawn(async move {
            let stream = acceptor.accept(stream).await?;

            let client_certs =
                stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .ok_or(Error::PermissionDenied(
                        "No client certificate provided".to_string(),
                    ))?;

            if client_certs.is_empty() {
                return Err(Error::PermissionDenied(
                    "no client certificate provided".to_string(),
                ));
            }

            let cert = &client_certs[0];

            let cert = X509Certificate::from_der(cert.as_ref())
                .map_err(|err| Error::X509(err.to_string()))?
                .1;

            let cn = cert
                .subject()
                .iter_common_name()
                .next()
                .ok_or(Error::MissingCommonName)?;

            let role = Role::from(cn.as_str().map_err(|_| Error::MissingCommonName)?);

            let session_id = SessionId::generate();

            let sandbox = Sandbox::new(role.clone(), session_id)?;

            let (sock_reader, sock_writer) = tokio::io::split(stream);

            let pty = pty(sock_reader, sock_writer).await.inspect_err(|e| {
                error!("{addr} had err {e:?}");
            })?;

            sandbox
                .add_proc_to_sandbox(pty.child.process_id().expect("child pid") as libc::pid_t)?;

            pty.wait().await?;

            Ok::<_, Error>(())
        });
    }

    Ok(())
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
    const SHELL: &'static str = "SHELL";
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
