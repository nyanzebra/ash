use std::{
    collections::HashMap,
    io::{Read, Write},
};

use log::{error, warn};
use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, ToSocketAddrs},
};
use tokio_rustls::TlsAcceptor;
use x509_parser::prelude::{FromDer, X509Certificate};

use config::CgroupConfig;

use crate::{
    cgroup::Cgroups,
    error::{Error, Result},
};

pub(crate) async fn run<A>(
    addr: A,
    tls_acceptor: TlsAcceptor,
    cgroup_manager: Cgroups,
    role_configs: HashMap<String, CgroupConfig>,
) -> Result<()>
where
    A: ToSocketAddrs,
{
    let listener = TcpListener::bind(addr).await?;

    while let Ok((stream, addr)) = listener.accept().await {
        let acceptor = tls_acceptor.clone();
        let cgroup_manager = cgroup_manager.clone();
        let role_configs = role_configs.clone();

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
                .map_err(Error::X509)?
                .1;

            let cn = cert
                .subject()
                .iter_common_name()
                .next()
                .ok_or(Error::MissingCommonName)?;

            let name = cn.as_str().map_err(|_| Error::MissingCommonName)?;

            let uuid = uuid::Uuid::new_v4();
            // Generate unique session ID for this connection
            let session_id = format!("{}-{}", name, uuid);

            // Apply role-based cgroup limits
            if let Some(role_config) = role_configs.get(name) {
                if let Err(e) = cgroup_manager.create_session_cgroup(&session_id, role_config) {
                    error!("Failed to create cgroup for role {}: {:?}", name, e);
                    return Ok(());
                }

                // Add current process to the cgroup
                if let Err(e) =
                    cgroup_manager.add_process_to_session(&session_id, std::process::id() as u64)
                {
                    error!("Failed to add process to cgroup: {:?}", e);
                }
            } else {
                error!("No configuration found for role: {}", name);
            }

            let (sock_reader, sock_writer) = tokio::io::split(stream);

            if let Err(err) = pty(sock_reader, sock_writer).await {
                error!("{addr} had err {err:?}");
            }

            // Cleanup cgroup after session ends
            if let Err(e) = cgroup_manager.remove_session_cgroup(&session_id) {
                error!(
                    "Failed to cleanup cgroup for session {}: {:?}",
                    session_id, e
                );
            }

            Ok::<(), Error>(())
        });
    }

    Ok(())
}

async fn pty<R, W>(sock_reader: R, sock_writer: W) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let pty = native_pty_system();

    let term = pty.openpty(PtySize {
        rows: 24,
        cols: 80,
        pixel_width: 0,
        pixel_height: 0,
    })?;

    let mut cmd =
        CommandBuilder::new(std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string()));
    cmd.env("TERM", "xterm-256color");

    let mut child = term.slave.spawn_command(cmd)?;
    drop(term.slave);

    let term_reader = term.master.try_clone_reader()?;
    let term_writer = term.master.take_writer()?;

    let pty_to_socket =
        tokio::spawn(async move { sync_read_to_async_write(term_reader, sock_writer).await });

    let socket_to_pty =
        tokio::spawn(async move { sync_write_to_async_read(sock_reader, term_writer).await });

    tokio::select! {
        res = socket_to_pty => { res??; },
        res = pty_to_socket => { res??; },
    }

    let _ = child.kill();
    let _ = child.wait();

    Ok(())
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
