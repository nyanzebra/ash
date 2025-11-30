use std::{
    error::Error,
    io::{self, Read, Write},
};

use auth::RoleConfig;

use clap::{Parser, Subcommand};
use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use termion::raw::IntoRawMode;
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    net::{TcpListener, TcpStream, ToSocketAddrs},
};
use tokio_rustls::rustls::RootCertStore;

mod cgroup;
mod config;
mod daemon;
mod error;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    println!("Starting server on {}", address);
    server(&address).await?;

    Ok(())
}

async fn server<A>(addr: A) -> Result<(), Box<dyn Error>>
where
    A: ToSocketAddrs,
{
    let listener = TcpListener::bind(addr).await?;
    while let Ok((stream, addr)) = listener.accept().await {
        tokio::spawn(async move {
            if let Err(err) = pty(stream).await {
                eprintln!("{addr} had err {err:?}");
            }
        });
    }

    Ok(())
}

async fn pty(stream: TcpStream) -> Result<(), Box<dyn Error>> {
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

    let (sock_reader, sock_writer) = stream.into_split();

    let pty_to_socket = tokio::spawn(async move {
        sync_read_to_async_write(term_reader, sock_writer).await;
    });

    let socket_to_pty =
        tokio::spawn(async move { sync_write_to_async_read(sock_reader, term_writer).await });

    tokio::select! {
        _ = socket_to_pty => {},
        _ = pty_to_socket => {},
    }

    let _ = child.kill();
    let _ = child.wait();

    Ok(())
}

async fn sync_read_to_async_write<R, W>(mut reader: R, mut writer: W)
where
    R: Read + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut buffer = [0u8; 4096];
    loop {
        // Use spawn_blocking for synchronous I/O
        let res = tokio::task::spawn_blocking(move || {
            let result = reader.read(&mut buffer);
            (reader, buffer, result)
        })
        .await;

        let Ok((r, buf, read_result)) = res else {
            eprintln!("Task panicked");
            break;
        };

        reader = r;
        buffer = buf;

        let Ok(n) = read_result else {
            eprintln!("failed to read: {:?}", read_result.err().unwrap());
            break;
        };

        if n == 0 {
            println!("EOF");
            break;
        }

        if let Err(err) = writer.write_all(&buffer[..n]).await {
            eprintln!("failed to write: {err:?}");
            break;
        }
    }
}

async fn sync_write_to_async_read<R, W>(mut reader: R, mut writer: W)
where
    R: AsyncRead + Unpin + Send + 'static,
    W: Write + Send + 'static,
{
    let mut buffer = [0u8; 4096];
    loop {
        let res = reader.read(&mut buffer).await;
        let Ok(n) = res else {
            eprintln!("failed to read from socket: {:?}", res.err().unwrap());
            break;
        };

        if n == 0 {
            println!("EOF");
            break;
        }

        // Use spawn_blocking for synchronous write
        let write_buffer = buffer[..n].to_vec();
        let write_res = tokio::task::spawn_blocking(move || {
            let result = writer.write_all(&write_buffer);
            (writer, result)
        })
        .await;

        let Ok((w, write_result)) = write_res else {
            eprintln!("Write task panicked");
            break;
        };

        writer = w;

        if let Err(err) = write_result {
            eprintln!("failed to write to term: {err:?}");
            break;
        }
    }
}
