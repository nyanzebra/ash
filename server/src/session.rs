use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use audit::{Audit, Outcome};
use log::{error, info, warn};
use priv_api::Open;
use tokio::{
    io::{AsyncRead, AsyncWrite, copy, split},
    net::{TcpListener, TcpStream, ToSocketAddrs},
    sync::Semaphore,
    time::{interval, sleep, timeout},
};
use tokio_rustls::TlsAcceptor;

use crate::{
    authd::Authd,
    error::{Error, Result},
    identity::{self, Identity},
    pty::Pty,
    watch::{Check, End, Watch},
};

/// A client that does not finish the TLS handshake in this time is dropped.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Terminal size until the protocol can carry resizes (tracker D-01).
const ROWS: u16 = 24;
const COLS: u16 = 80;

/// What a session needs from the outside.
pub(crate) struct Context {
    pub(crate) authd: Authd,
    pub(crate) priv_socket: PathBuf,
    pub(crate) audit: Audit,
    /// How often authd is asked whether the certificate is still good.
    pub(crate) recheck: Duration,
    /// How long a session survives authd being unreachable.
    pub(crate) grace: Duration,
}

pub(crate) async fn run<A>(
    addr: A,
    tls_acceptor: TlsAcceptor,
    max_connections: usize,
    ctx: Arc<Context>,
) -> Result<()>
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
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };

        let Ok(permit) = permits.clone().try_acquire_owned() else {
            warn!("{addr}: rejected, at the connection limit");
            continue;
        };
        let (acceptor, ctx) = (tls_acceptor.clone(), ctx.clone());

        tokio::spawn(async move {
            let _permit = permit;
            match serve(stream, acceptor, &ctx).await {
                Ok(()) => info!("{addr}: session ended"),
                Err(err) => error!("{addr}: {err}"),
            }
        });
    }
}

async fn serve(stream: TcpStream, acceptor: TlsAcceptor, ctx: &Context) -> Result<()> {
    let stream = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream))
        .await
        .map_err(|_| Error::PermissionDenied("TLS handshake timed out".to_owned()))??;

    let chain = stream
        .get_ref()
        .1
        .peer_certificates()
        .ok_or_else(|| Error::PermissionDenied("no client certificate provided".to_owned()))?;
    let identity = identity::from_chain(chain)?;
    session(stream, identity, ctx).await
}

fn record(
    ctx: &Context,
    event: &str,
    outcome: Outcome,
    id: &Identity,
    extra: &[(&str, String)],
) -> Result<()> {
    let mut detail = vec![
        ("role", id.role.to_string()),
        ("session", id.session_id.to_string()),
    ];
    detail.extend(extra.iter().map(|(k, v)| (*k, v.clone())));
    ctx.audit
        .record(
            event,
            outcome,
            &format!("account:{}", id.account_id),
            audit::detail(detail),
        )
        .map(|_| ())
        .map_err(|e| Error::Other(format!("audit: {e}")))
}

/// Runs one authenticated session on `stream` until it ends for any reason.
pub(crate) async fn session<S>(stream: S, id: Identity, ctx: &Context) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Nothing happens before this is on record.
    record(ctx, "session.open", Outcome::Attempt, &id, &[])?;

    // The certificate must be good *now*; if authd can not say, it is not.
    match ctx.authd.check(id.account_id, id.session_id).await {
        Check::Live => {}
        check => {
            let reason = match check {
                Check::Revoked => "certificate revoked",
                _ => "authd unreachable",
            };
            let _ = record(
                ctx,
                "session.open",
                Outcome::Denied,
                &id,
                &[("reason", reason.to_owned())],
            );
            return Err(Error::PermissionDenied(reason.to_owned()));
        }
    }

    let open = Open {
        account_id: id.account_id.to_string(),
        role: id.role.to_string(),
        session_id: id.session_id.to_string(),
        rows: ROWS,
        cols: COLS,
    };
    let (master, mut lease) = match priv_api::open(&ctx.priv_socket, open).await {
        Ok(opened) => opened,
        Err(err) => {
            let _ = record(
                ctx,
                "session.open",
                Outcome::Error,
                &id,
                &[("reason", err.to_string())],
            );
            return Err(Error::Other(format!("unable to open the session: {err}")));
        }
    };
    let pty = Pty::new(master)?;
    record(
        ctx,
        "session.open",
        Outcome::Ok,
        &id,
        &[("pid", lease.pid().to_string())],
    )?;
    info!(
        "account '{}' in role '{}': session '{}' open",
        id.account_id, id.role, id.session_id
    );

    let remaining = id
        .not_after
        .duration_since(SystemTime::now())
        .unwrap_or_default();

    // Either side finishing ends the session: a client that hangs up must
    // not leave the shell running, and a shell that exits must not leave the
    // client hanging.
    let (mut client_in, mut client_out) = split(stream);
    let (mut pty_out, mut pty_in) = split(pty);
    let reason = tokio::select! {
        _ = copy(&mut client_in, &mut pty_in) => "client disconnected".to_owned(),
        _ = copy(&mut pty_out, &mut client_out) => "terminal closed".to_owned(),
        status = lease.exited() => match status {
            Some(status) => format!("shell exited ({status})"),
            None => "ash-priv went away".to_owned(),
        },
        end = watch(ctx, &id) => match end {
            End::Revoked => "certificate revoked".to_owned(),
            End::AuthdUnreachable => "authd unreachable".to_owned(),
        },
        _ = sleep(remaining) => "certificate expired".to_owned(),
    };

    // Dropping the lease at the end of this function makes ash-priv kill and
    // remove the session.
    warn!("session '{}' ended: {reason}", id.session_id);
    let _ = record(ctx, "session.end", Outcome::Ok, &id, &[("reason", reason)]);
    Ok(())
}

/// Resolves when the session has to end because of what authd says.
async fn watch(ctx: &Context, id: &Identity) -> End {
    let mut watch = Watch::new(ctx.grace);
    let mut ticker = interval(ctx.recheck);
    ticker.tick().await; // the first tick is immediate, and we just checked
    loop {
        ticker.tick().await;
        let check = ctx.authd.check(id.account_id, id.session_id).await;
        if let Some(end) = watch.observe(check, Instant::now()) {
            return end;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read as _, Write as _},
        os::fd::AsRawFd as _,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    use api::{
        AccountId, Cert, Id, Request, Response, Role, Ttl, session as api_session,
        session::SessionId,
    };
    use broto::{Decode as _, Encode as _};
    use futures_util::io::AsyncReadExt as _;
    use priv_api::{Response as PrivResponse, write_frame};
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::UnixListener,
    };
    use tokio_util::compat::TokioAsyncReadCompatExt as _;

    use super::*;

    struct Fakes {
        _dir: tempfile::TempDir,
        ctx: Context,
        live: Arc<AtomicBool>,
        opens: Arc<AtomicUsize>,
        closed: Arc<AtomicUsize>,
    }

    const ACCOUNT: u128 = 7;
    const SESSION: u128 = 9;

    fn identity(valid_for: Duration) -> Identity {
        Identity {
            role: Role::from("ro"),
            account_id: AccountId::from(Id::from(ACCOUNT)),
            session_id: SessionId::from(Id::from(SESSION)),
            not_after: SystemTime::now() + valid_for,
        }
    }

    /// An authd that says the session is live while `live` is set.
    fn fake_authd(path: &std::path::Path, live: Arc<AtomicBool>) {
        let listener = UnixListener::bind(path).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let live = live.clone();
                tokio::spawn(async move {
                    let (mut reader, mut writer) = stream.compat().split();
                    let Ok(request) = proto::Request::decode(&mut reader).await else {
                        return;
                    };
                    let Request::Session(api_session::Request::Get(get)) = Request::from(request)
                    else {
                        return;
                    };
                    let sessions = if live.load(Ordering::SeqCst) {
                        vec![api_session::Session {
                            id: SessionId::from(Id::from(SESSION)),
                            role: Role::from("ro"),
                            cert: Cert::from(String::new()),
                            ttl: Ttl::from(60),
                        }]
                    } else {
                        vec![]
                    };
                    let response =
                        Response::Session(api_session::Response::GetAck(api_session::GetAck {
                            correlation_id: get.correlation_id,
                            result: Ok(sessions),
                        }));
                    let _ = proto::Response::from(response).encode(&mut writer).await;
                });
            }
        });
    }

    /// An ash-priv that hands out a terminal which echoes what it is sent.
    fn fake_priv(path: &std::path::Path, opens: Arc<AtomicUsize>, closed: Arc<AtomicUsize>) {
        let listener = UnixListener::bind(path).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let (opens, closed) = (opens.clone(), closed.clone());
                tokio::spawn(async move {
                    let Ok((_request, _)) =
                        priv_api::read_frame::<priv_api::Request>(&mut stream).await
                    else {
                        return;
                    };
                    opens.fetch_add(1, Ordering::SeqCst);

                    let pty = nix::pty::openpty(None, None).unwrap();
                    let mut attrs = nix::sys::termios::tcgetattr(&pty.slave).unwrap();
                    nix::sys::termios::cfmakeraw(&mut attrs);
                    nix::sys::termios::tcsetattr(
                        &pty.slave,
                        nix::sys::termios::SetArg::TCSANOW,
                        &attrs,
                    )
                    .unwrap();
                    let mut slave = std::fs::File::from(pty.slave);
                    std::thread::spawn(move || {
                        let mut buf = [0u8; 64];
                        while let Ok(n) = slave.read(&mut buf) {
                            if n == 0 || slave.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    });
                    write_frame(
                        &mut stream,
                        &PrivResponse::Opened { pid: 1234 },
                        Some(pty.master.as_raw_fd()),
                    )
                    .await
                    .unwrap();
                    drop(pty.master);

                    // the lease: ends when ashd closes the connection
                    let mut byte = [0u8; 1];
                    let _ = stream.read(&mut byte).await;
                    closed.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
    }

    fn fakes(live: bool) -> Fakes {
        let dir = tempfile::tempdir().unwrap();
        let live = Arc::new(AtomicBool::new(live));
        let (opens, closed) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        fake_authd(&dir.path().join("authd.sock"), live.clone());
        fake_priv(&dir.path().join("priv.sock"), opens.clone(), closed.clone());
        let ctx = Context {
            authd: Authd::new(dir.path().join("authd.sock")),
            priv_socket: dir.path().join("priv.sock"),
            audit: Audit::open(dir.path().join("audit.jsonl"), "ashd").unwrap(),
            recheck: Duration::from_millis(50),
            grace: Duration::from_millis(200),
        };
        Fakes {
            _dir: dir,
            ctx,
            live,
            opens,
            closed,
        }
    }

    fn log(f: &Fakes) -> String {
        let path = f._dir.path().join("audit.jsonl");
        audit::verify(&path).expect("audit chain verifies");
        std::fs::read_to_string(path).unwrap()
    }

    #[tokio::test]
    async fn the_terminal_is_wired_to_the_client() {
        let f = fakes(true);
        let (mut client, server) = tokio::io::duplex(1024);
        let ctx = &f.ctx;
        let run = session(server, identity(Duration::from_secs(60)), ctx);
        let drive = async {
            client.write_all(b"hello").await.unwrap();
            let mut got = [0u8; 5];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hello");
            drop(client);
        };
        let (result, ()) = tokio::join!(run, drive);
        result.unwrap();

        assert_eq!(f.opens.load(Ordering::SeqCst), 1);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            f.closed.load(Ordering::SeqCst),
            1,
            "the lease must be released"
        );
        let log = log(&f);
        assert!(log.contains(r#""event":"session.open","outcome":"attempt""#));
        assert!(log.contains(r#""outcome":"ok""#));
        assert!(log.contains(r#""event":"session.end""#));
    }

    #[tokio::test]
    async fn a_revoked_certificate_is_refused_and_never_reaches_ash_priv() {
        let f = fakes(false);
        let (_client, server) = tokio::io::duplex(1024);
        let err = session(server, identity(Duration::from_secs(60)), &f.ctx)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("revoked"), "{err}");
        assert_eq!(f.opens.load(Ordering::SeqCst), 0);
        assert!(log(&f).contains(r#""outcome":"denied""#));
    }

    #[tokio::test]
    async fn an_unreachable_authd_means_no_new_sessions() {
        let mut f = fakes(true);
        f.ctx.authd = Authd::new("/nonexistent/authd.sock");
        let (_client, server) = tokio::io::duplex(1024);
        let err = session(server, identity(Duration::from_secs(60)), &f.ctx)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("unreachable"), "{err}");
        assert_eq!(f.opens.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn revoking_a_live_session_ends_it() {
        let f = fakes(true);
        let (mut client, server) = tokio::io::duplex(1024);
        let live = f.live.clone();
        let run = session(server, identity(Duration::from_secs(60)), &f.ctx);
        let drive = async {
            client.write_all(b"x").await.unwrap();
            let mut got = [0u8; 1];
            client.read_exact(&mut got).await.unwrap();
            live.store(false, Ordering::SeqCst);
            // the server hangs up within a few rechecks
            let mut rest = vec![];
            tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut rest))
                .await
                .expect("the session must end")
                .unwrap();
        };
        let (result, ()) = tokio::join!(run, drive);
        result.unwrap();
        assert!(log(&f).contains("certificate revoked"));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(f.closed.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_session_ends_when_its_certificate_expires() {
        let f = fakes(true);
        let (_client, server) = tokio::io::duplex(1024);
        let started = Instant::now();
        session(server, identity(Duration::from_millis(300)), &f.ctx)
            .await
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(log(&f).contains("certificate expired"));
    }

    #[tokio::test]
    async fn authd_going_away_ends_the_session_after_the_grace_period() {
        let f = fakes(true);
        // authd answers once, then the socket vanishes
        let dir = f._dir.path().to_owned();
        let (_client, server) = tokio::io::duplex(1024);
        let run = session(server, identity(Duration::from_secs(60)), &f.ctx);
        let kill = async {
            tokio::time::sleep(Duration::from_millis(150)).await;
            std::fs::remove_file(dir.join("authd.sock")).unwrap();
        };
        let (result, ()) = tokio::join!(run, kill);
        result.unwrap();
        assert!(log(&f).contains("authd unreachable"));
    }
}
