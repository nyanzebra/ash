//! `ash connect`: open a shell on ashd with a stored session certificate.

use std::{io, time::SystemTime};

use anyhow::{Context as _, Result, anyhow, bail};
use api::identity::x509::{self, Claims, Subject};
use clap::Args as ClapArgs;
use termion::raw::IntoRawMode as _;
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    sync::mpsc,
};

use crate::{
    profile::{self, Profile},
    timefmt,
    tls::{self, Identity},
};

#[derive(ClapArgs)]
pub struct Args {
    /// Profile to use (default: the only one there is).
    #[arg(long)]
    profile: Option<String>,
    /// Role to connect as, it must have been enrolled.
    #[arg(short, long)]
    role: String,
    /// ashd address as HOST:PORT (default: the one in the profile).
    #[arg(short, long)]
    address: Option<String>,
}

/// Opens the shell and returns its exit status.
pub async fn run(args: Args) -> Result<u8> {
    let root = profile::config_root()?;
    let profile = Profile::select(&root, args.profile.as_deref())?;
    let (identity, claims) = load_session(&profile, &args.role, SystemTime::now())?;
    let address = match args.address {
        Some(address) => address,
        None => profile.info()?.ashd.ok_or_else(|| {
            anyhow!(
                "profile `{}` has no ashd address, pass --address HOST:PORT",
                profile.name()
            )
        })?,
    };

    let connector = tls::connector(profile.roots()?, Some(identity))?;
    eprintln!(
        "Connecting to {address} as role `{}` (certificate valid {})",
        args.role,
        timefmt::expiry(claims.not_after, SystemTime::now())
    );
    let stream = tls::connect(&address, &connector).await?;
    eprintln!("Connected.");

    match transmit(stream).await? {
        Outcome::Exit(status) => {
            eprintln!("Connection closed.");
            Ok(status.clamp(0, 255) as u8)
        }
        Outcome::Error(reason) => {
            eprintln!("Session ended by the server: {reason}");
            Ok(ERROR_STATUS)
        }
        Outcome::Closed(reason) => {
            eprintln!("Connection closed: {reason}");
            Ok(ERROR_STATUS)
        }
    }
}

/// Like `ssh`: the shell's own status is passed on, this one means ash failed.
const ERROR_STATUS: u8 = 255;

/// The stored certificate for `role`: it must be a session certificate for
/// exactly that role, with more than a minute left.
pub fn load_session(profile: &Profile, role: &str, now: SystemTime) -> Result<(Identity, Claims)> {
    // The role becomes a file name: only well formed roles get that far.
    if !api::Role::from(role).is_valid() {
        bail!("`{role}` is not a valid role name");
    }
    if !profile.path(&format!("{role}.crt")).is_file() {
        let roles = profile.roles();
        let have = if roles.is_empty() {
            "none".to_owned()
        } else {
            roles.join(", ")
        };
        bail!(
            "profile `{}` has no certificate for role `{role}` (roles enrolled: {have}), \
             run `ash enrol` with an invite for it",
            profile.name()
        );
    }

    let identity = profile.identity(role)?;
    let claims = x509::claims(&identity.chain).with_context(|| {
        format!("the stored certificate for role `{role}` is invalid, run `ash enrol` again")
    })?;
    match &claims.subject {
        Subject::Session { role: actual, .. } if actual.to_string() == role => {}
        _ => bail!(
            "the stored certificate {role}.crt is not a session certificate for role `{role}`, run `ash enrol` again"
        ),
    }
    profile::ensure_fresh(claims.not_after, now).map_err(|_| {
        anyhow!(
            "the certificate for role `{role}` expired at {}, run `ash enrol` again",
            timefmt::utc(timefmt::unix(claims.not_after))
        )
    })?;
    Ok((identity, claims))
}

/// How a session ended.
#[derive(Debug, Eq, PartialEq)]
pub enum Outcome {
    /// The shell exited with this status (`128 + n` if killed by signal `n`).
    Exit(i32),
    /// The server ended the session and said why.
    Error(String),
    /// The connection went away without the server saying anything.
    Closed(&'static str),
}

/// Speaks the terminal protocol on `stream`: says hello with `size`, waits
/// for the server to accept, calls `ready` (which puts the terminal into raw
/// mode, the returned guard is dropped before this returns), then relays
/// `input` and `output` and forwards `resizes` until the session ends.
async fn converse<S, I, O, G>(
    stream: S,
    (rows, cols): (u16, u16),
    mut input: I,
    mut output: O,
    mut resizes: mpsc::Receiver<(u16, u16)>,
    ready: impl FnOnce() -> Result<G>,
) -> Result<Outcome>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
    I: AsyncRead + Send + Unpin + 'static,
    O: AsyncWrite + Send + Unpin + 'static,
{
    let (mut from_server, mut to_server) = tokio::io::split(stream);
    proto::term::write_client(
        &mut to_server,
        &proto::term::Client::Hello {
            version: proto::term::VERSION,
            rows,
            cols,
        },
    )
    .await?;
    match proto::term::read_server(&mut from_server).await? {
        Some(proto::term::Server::Ready) => {}
        Some(proto::term::Server::Error(reason)) => return Ok(Outcome::Error(reason)),
        Some(_) => bail!("the server answered with something unexpected"),
        None => bail!("the server closed the connection without answering"),
    }
    let _guard = ready()?;

    // One task owns the write side, the others send it frames.
    let (frames, mut queue) = mpsc::channel::<proto::term::Client>(32);
    let mut writer = tokio::spawn(async move {
        while let Some(frame) = queue.recv().await {
            if proto::term::write_client(&mut to_server, &frame)
                .await
                .is_err()
            {
                return Outcome::Closed("connection error");
            }
        }
        Outcome::Closed("connection error")
    });

    let keys = frames.clone();
    let mut keyboard = tokio::spawn(async move {
        let mut buffer = [0u8; 4096];
        loop {
            match input.read(&mut buffer).await {
                Ok(0) => return Outcome::Closed("end of input"),
                Ok(n) => {
                    let data = proto::term::Client::Data(buffer[..n].into());
                    if keys.send(data).await.is_err() {
                        return Outcome::Closed("connection error");
                    }
                }
                Err(_) => return Outcome::Closed("cannot read from the terminal"),
            }
        }
    });

    let mut window = tokio::spawn(async move {
        while let Some((rows, cols)) = resizes.recv().await {
            if frames
                .send(proto::term::Client::Resize { rows, cols })
                .await
                .is_err()
            {
                break;
            }
        }
        std::future::pending::<Outcome>().await
    });

    let mut screen = tokio::spawn(async move {
        loop {
            match proto::term::read_server(&mut from_server).await {
                Ok(Some(proto::term::Server::Data(data))) => {
                    if output.write_all(&data).await.is_err() || output.flush().await.is_err() {
                        return Outcome::Closed("cannot write to the terminal");
                    }
                }
                Ok(Some(proto::term::Server::Exit { status })) => return Outcome::Exit(status),
                Ok(Some(proto::term::Server::Error(reason))) => return Outcome::Error(reason),
                Ok(Some(proto::term::Server::Ready)) => {
                    return Outcome::Closed("protocol error");
                }
                Ok(None) => return Outcome::Closed("closed by the server"),
                Err(_) => return Outcome::Closed("connection error"),
            }
        }
    });

    let outcome = tokio::select! {
        r = &mut screen => r,
        r = &mut keyboard => r,
        r = &mut writer => r,
        r = &mut window => r,
    };
    for task in [&screen, &keyboard, &writer, &window] {
        task.abort();
    }
    Ok(outcome.unwrap_or(Outcome::Closed("internal error")))
}

fn size() -> Option<(u16, u16)> {
    // termion reports (columns, rows)
    termion::terminal_size()
        .ok()
        .map(|(cols, rows)| (rows, cols))
}

/// Pipes the terminal to the connection until the session ends.
async fn transmit<S>(stream: S) -> Result<Outcome>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (resize_tx, resize_rx) = mpsc::channel(4);
    let mut winch = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())?;
    let watcher = tokio::spawn(async move {
        while winch.recv().await.is_some() {
            if let Some(size) = size()
                && resize_tx.send(size).await.is_err()
            {
                break;
            }
        }
    });

    let outcome = converse(
        stream,
        size().unwrap_or((24, 80)),
        tokio::io::stdin(),
        tokio::io::stdout(),
        resize_rx,
        // Nothing is printed while the terminal is raw.
        || {
            io::stdout()
                .into_raw_mode()
                .context("stdout must be a terminal to run a shell")
        },
    )
    .await;
    watcher.abort();
    outcome
}

#[cfg(test)]
mod tests {
    use proto::term::{Client, Server, read_client, write_server};
    use tokio::io::duplex;

    use super::*;

    /// A client wired to in-memory pipes.
    struct Rig {
        /// What the user types.
        keys: tokio::io::DuplexStream,
        /// What the terminal shows.
        screen: tokio::io::DuplexStream,
        resize: mpsc::Sender<(u16, u16)>,
        /// The server end.
        server: tokio::io::DuplexStream,
        outcome: tokio::task::JoinHandle<Result<Outcome>>,
    }

    fn rig() -> Rig {
        let (client_end, server) = duplex(4096);
        let (keys, input) = duplex(4096);
        let (output, screen) = duplex(4096);
        let (resize, resizes) = mpsc::channel(4);
        let outcome = tokio::spawn(converse(
            client_end,
            (24, 80),
            input,
            output,
            resizes,
            || Ok(()),
        ));
        Rig {
            keys,
            screen,
            resize,
            server,
            outcome,
        }
    }

    async fn finished(rig: Rig) -> Outcome {
        tokio::time::timeout(std::time::Duration::from_secs(5), rig.outcome)
            .await
            .expect("the client must finish")
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn says_hello_with_the_terminal_size_first() {
        let mut rig = rig();
        assert_eq!(
            read_client(&mut rig.server).await.unwrap(),
            Some(Client::Hello {
                version: proto::term::VERSION,
                rows: 24,
                cols: 80
            })
        );
    }

    #[tokio::test]
    async fn keys_resizes_output_and_the_exit_status_all_pass_through() {
        let mut rig = rig();
        read_client(&mut rig.server).await.unwrap(); // hello
        write_server(&mut rig.server, &Server::Ready).await.unwrap();

        rig.keys.write_all(b"ls\r").await.unwrap();
        assert_eq!(
            read_client(&mut rig.server).await.unwrap(),
            Some(Client::Data(b"ls\r".as_slice().into()))
        );

        rig.resize.send((50, 132)).await.unwrap();
        assert_eq!(
            read_client(&mut rig.server).await.unwrap(),
            Some(Client::Resize {
                rows: 50,
                cols: 132
            })
        );

        write_server(
            &mut rig.server,
            &Server::Data(b"file\r\n".as_slice().into()),
        )
        .await
        .unwrap();
        let mut shown = [0u8; 6];
        rig.screen.read_exact(&mut shown).await.unwrap();
        assert_eq!(&shown, b"file\r\n");

        write_server(&mut rig.server, &Server::Exit { status: 3 })
            .await
            .unwrap();
        assert_eq!(finished(rig).await, Outcome::Exit(3));
    }

    #[tokio::test]
    async fn a_refusal_is_reported() {
        let mut rig = rig();
        read_client(&mut rig.server).await.unwrap();
        write_server(
            &mut rig.server,
            &Server::Error("certificate revoked".into()),
        )
        .await
        .unwrap();
        let outcome = rig.outcome.await.unwrap().unwrap();
        assert_eq!(outcome, Outcome::Error("certificate revoked".into()));
    }

    #[tokio::test]
    async fn the_terminal_is_taken_only_after_ready() {
        let (client_end, mut server) = duplex(4096);
        let (_keys, input) = duplex(64);
        let (output, _screen) = duplex(64);
        let (_resize, resizes) = mpsc::channel(1);
        let taken = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = taken.clone();
        let run = tokio::spawn(converse(
            client_end,
            (1, 1),
            input,
            output,
            resizes,
            move || {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            },
        ));
        read_client(&mut server).await.unwrap();
        tokio::task::yield_now().await;
        assert!(!taken.load(std::sync::atomic::Ordering::SeqCst));
        write_server(&mut server, &Server::Ready).await.unwrap();
        write_server(&mut server, &Server::Exit { status: 0 })
            .await
            .unwrap();
        assert_eq!(run.await.unwrap().unwrap(), Outcome::Exit(0));
        assert!(taken.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn a_server_that_hangs_up_is_a_closed_connection() {
        let mut rig = rig();
        read_client(&mut rig.server).await.unwrap();
        write_server(&mut rig.server, &Server::Ready).await.unwrap();
        drop(rig.server);
        rig.server = duplex(1).0;
        assert_eq!(finished(rig).await, Outcome::Closed("closed by the server"));
    }

    #[tokio::test]
    async fn an_answer_that_is_not_ready_is_an_error() {
        let mut rig = rig();
        read_client(&mut rig.server).await.unwrap();
        write_server(&mut rig.server, &Server::Data(vec![1].into()))
            .await
            .unwrap();
        assert!(rig.outcome.await.unwrap().is_err());
    }
}
