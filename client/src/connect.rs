//! `ash connect`: open a shell on ashd with a stored session certificate.

use std::{
    io::{self, Write as _},
    time::SystemTime,
};

use anyhow::{Context as _, Result, anyhow, bail};
use api::identity::x509::{self, Claims, Subject};
use clap::Args as ClapArgs;
use termion::raw::IntoRawMode as _;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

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

pub async fn run(args: Args) -> Result<()> {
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

    let reason = transmit(stream).await?;
    eprintln!("Connection closed: {reason}");
    Ok(())
}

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

/// Pipes the terminal to the connection until either side ends and returns
/// why. Nothing is printed while the terminal is raw.
async fn transmit<S>(stream: S) -> Result<&'static str>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (sock_read, sock_write) = tokio::io::split(stream);

    let raw = io::stdout()
        .into_raw_mode()
        .context("stdout must be a terminal to run a shell")?;

    let mut to_stdout = tokio::spawn(socket_to_stdout(sock_read));
    let mut to_socket = tokio::spawn(stdin_to_socket(sock_write));

    let reason = tokio::select! {
        r = &mut to_stdout => r,
        r = &mut to_socket => r,
    };
    to_stdout.abort();
    to_socket.abort();

    // Back to a cooked terminal before saying anything.
    drop(raw);
    Ok(reason.unwrap_or("internal error"))
}

async fn socket_to_stdout(mut socket: impl AsyncRead + Unpin) -> &'static str {
    let mut buffer = [0u8; 4096];
    let mut stdout = io::stdout();
    loop {
        match socket.read(&mut buffer).await {
            Ok(0) => return "closed by the server",
            Ok(n) => {
                if stdout.write_all(&buffer[..n]).is_err() || stdout.flush().is_err() {
                    return "cannot write to the terminal";
                }
            }
            Err(_) => return "connection error",
        }
    }
}

async fn stdin_to_socket(mut socket: impl AsyncWrite + Unpin) -> &'static str {
    let mut stdin = tokio::io::stdin();
    let mut buffer = [0u8; 1024];
    loop {
        match stdin.read(&mut buffer).await {
            Ok(0) => return "end of input",
            Ok(n) => {
                if socket.write_all(&buffer[..n]).await.is_err() || socket.flush().await.is_err() {
                    return "connection error";
                }
            }
            Err(_) => return "cannot read from the terminal",
        }
    }
}
