use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use api::{RequestId, privileged::Open, term::Size};
use log::{error, info, warn};
use pty_process::OwnedWritePty;
use tokio::{
    io::{
        AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadHalf, WriteHalf, split,
    },
    net::{TcpListener, TcpStream, ToSocketAddrs},
    sync::{Semaphore, watch},
    time::{interval, sleep, timeout},
};
use tokio_rustls::TlsAcceptor;

use crate::{
    authd::Authd,
    error::{Denial, Error, OpenError, Result},
    identity::{self, Identity},
    privileged::{AshPriv, Lease},
    pty,
    watch::{Check, End, Watch},
};

/// A client that does not finish the TLS handshake in this time is dropped.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The client must say hello within this time of the handshake.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// A client that does not read for this long is cut off.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long output is forwarded after the shell exits.
const DRAIN: Duration = Duration::from_secs(1);

/// How long to wait for the exit status once the terminal has closed.
const EXIT_WAIT: Duration = Duration::from_secs(2);

/// A session event of `$id`, see `audit_log::audit!`. Evaluates to whether the
/// audit log is still healthy.
macro_rules! audit_session {
    ($id:expr, $kind:ident, $result:ident, $method:literal $(, $key:ident = $value:expr)*) => {
        audit_log::audit!(
            $kind,
            $result,
            principal = format!("account:{}", $id.account_id),
            method = $method;
            role = $id.role.to_string(),
            session = $id.session_id.to_string()
            $(, $key = $value)*
        )
    };
}

/// What a session needs from the outside.
pub(crate) struct Context {
    pub(crate) authd: Authd,
    pub(crate) priv_ash: AshPriv,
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
        .map_err(|_| Error::HandshakeTimeout)??;

    let chain = stream
        .get_ref()
        .1
        .peer_certificates()
        .ok_or(Error::NoClientCertificate)?;
    let identity = identity::from_chain(chain)?;
    session(stream, identity, ctx).await
}

/// Why the relay stopped, which decides what the client is told.
enum Why {
    ClientGone,
    TerminalClosed,
    Exited(Option<i32>),
    Authd(End),
    Expired,
}

impl Why {
    /// What to log, and the last frame for the client if it is still
    /// listening, given the shell's `status` if it is known.
    fn ending(&self, status: Option<i32>) -> (String, Option<api::term::Server>) {
        use api::term::Server;
        match self {
            Why::ClientGone => ("client disconnected".to_owned(), None),
            Why::Authd(End::Revoked) => (
                "certificate revoked".to_owned(),
                Some(Server::error("certificate revoked")),
            ),
            Why::Authd(End::AuthdUnreachable) => (
                "authd unreachable".to_owned(),
                Some(Server::error("authd unreachable")),
            ),
            Why::Expired => (
                "certificate expired".to_owned(),
                Some(Server::error("certificate expired")),
            ),
            Why::Exited(_) | Why::TerminalClosed => match status {
                Some(status) => (
                    format!("shell exited ({status})"),
                    Some(Server::Exit { status }),
                ),
                None => (
                    match self {
                        Why::Exited(_) => "ash-priv went away".to_owned(),
                        _ => "terminal closed".to_owned(),
                    },
                    Some(Server::error("the session ended unexpectedly")),
                ),
            },
        }
    }
}

/// What the output task is asked to do.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mode {
    Run,
    /// The shell is gone: forward what is left, briefly, then stop.
    Drain,
    Stop,
}

struct Output<W> {
    writer: W,
    /// The client stopped taking data, nothing more can be sent to it.
    broken: bool,
}

/// Sends `frame`, giving up on a client that does not read: a stalled
/// client must not hold the session open past revocation or expiry.
async fn send<W>(writer: &mut W, frame: &api::term::Server) -> bool
where
    W: AsyncWrite + Unpin,
{
    matches!(
        timeout(WRITE_TIMEOUT, api::term::write(writer, frame)).await,
        Ok(Ok(()))
    )
}

/// Terminal to client. Runs until the terminal closes, the client stops
/// reading, or it is told to stop.
async fn output<R, W>(mut pty: R, mut writer: W, mut mode: watch::Receiver<Mode>) -> Output<W>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0u8; 8 * 1024];
    let mut deadline: Option<tokio::time::Instant> = None;
    loop {
        let read = async {
            match deadline {
                Some(deadline) => tokio::time::timeout_at(deadline, pty.read(&mut buffer))
                    .await
                    .unwrap_or(Ok(0)),
                None => pty.read(&mut buffer).await,
            }
        };
        tokio::select! {
            changed = mode.changed() => {
                let current = *mode.borrow();
                if changed.is_err() || current == Mode::Stop {
                    return Output { writer, broken: false };
                }
                if current == Mode::Drain && deadline.is_none() {
                    deadline = Some(tokio::time::Instant::now() + DRAIN);
                }
            }
            n = read => match n {
                Ok(n) if n > 0 => {
                    let frame = api::term::Server::Data(buffer[..n].into());
                    if !send(&mut writer, &frame).await {
                        return Output { writer, broken: true };
                    }
                }
                _ => return Output { writer, broken: false },
            },
        }
    }
}

/// Client to terminal. Ends when the client goes, or breaks the protocol.
async fn input<R>(mut client: R, mut pty: OwnedWritePty)
where
    R: AsyncRead + Unpin,
{
    loop {
        match api::term::read(&mut client).await {
            Ok(Some(api::term::Client::Data(data))) => {
                if pty.write_all(&data).await.is_err() {
                    return;
                }
            }
            Ok(Some(api::term::Client::Resize(size))) => {
                let size = size.clamped();
                if let Err(err) = pty.resize(pty_process::Size::new(size.rows, size.cols)) {
                    warn!("unable to resize the terminal: {err}");
                }
            }
            // `Hello` is only valid once, and anything unreadable ends it.
            Ok(Some(api::term::Client::Hello { .. })) | Ok(None) | Err(_) => return,
        }
    }
}

/// The client's first frame: protocol version and terminal size.
async fn hello<R>(client: &mut R) -> Result<Size>
where
    R: AsyncRead + Unpin,
{
    let frame = timeout(HELLO_TIMEOUT, api::term::read(client))
        .await
        .map_err(|_| Error::HelloTimeout)?
        .map_err(Error::BadHello)?;
    match frame {
        Some(api::term::Client::Hello {
            version: api::term::VERSION,
            size,
        }) => Ok(size.clamped()),
        Some(api::term::Client::Hello { version, .. }) => Err(Error::UnsupportedVersion(version)),
        _ => Err(Error::ExpectedHello),
    }
}

/// Runs one authenticated session on `stream` until it ends for any reason.
pub(crate) async fn session<S>(stream: S, id: Identity, ctx: &Context) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (reader, writer) = split(stream);
    let connection = Connection {
        ctx,
        id,
        reader,
        writer,
    };
    let Some(running) = connection.admit().await?.open().await? else {
        return Ok(());
    };
    running.relay().await
}

/// An authenticated client, before it has said anything. A session goes
/// `Connection`, `Admitted` (it said hello), `Running` (it has a shell): each
/// step consumes the one before, so a step can not be skipped or repeated.
struct Connection<'a, S> {
    ctx: &'a Context,
    id: Identity,
    reader: ReadHalf<S>,
    writer: WriteHalf<S>,
}

/// The client said hello: a protocol version we speak and a terminal size.
struct Admitted<'a, S> {
    connection: Connection<'a, S>,
    size: Size,
}

/// The shell is open and the client has been told so.
struct Running<'a, S> {
    connection: Connection<'a, S>,
    pty: pty_process::Pty,
    lease: Lease,
}

impl<'a, S> Connection<'a, S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    /// Tells the client why the session is over, then returns the error to
    /// fail with. `shown` has to be text that is safe to show.
    async fn refuse(mut self, shown: impl Into<String>, err: Error) -> Error {
        let _ = send(&mut self.writer, &api::term::Server::error(shown)).await;
        err
    }

    /// Reads the client's hello.
    async fn admit(mut self) -> Result<Admitted<'a, S>> {
        match hello(&mut self.reader).await {
            Ok(size) => Ok(Admitted {
                connection: self,
                size,
            }),
            Err(err) => Err(self.refuse(err.to_string(), err).await),
        }
    }

    /// The certificate must be good *now*; if authd can not say, it is not.
    async fn check(&self) -> std::result::Result<(), Denial> {
        match self
            .ctx
            .authd
            .check(self.id.account_id, self.id.session_id)
            .await
        {
            Check::Live => Ok(()),
            Check::Revoked => Err(Denial::Revoked),
            _ => Err(Denial::AuthdUnreachable),
        }
    }
}

impl<'a, S> Admitted<'a, S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    /// Has `ash-priv` open the shell and tells the client it is ready. `None`
    /// if the client left before it was told.
    async fn open(self) -> Result<Option<Running<'a, S>>> {
        let Admitted {
            mut connection,
            size,
        } = self;
        let id = &connection.id;

        // Nothing happens before this is on record, and nothing happens if it
        // can not be.
        let request_id = RequestId::generate();
        audit_session!(
            id,
            ConnectionEstablished,
            NotApplicable,
            "session.open",
            correlation_id = request_id.to_string().as_str()
        )?;

        if let Err(denial) = connection.check().await {
            let _ = audit_session!(
                id,
                AuthenticationAttempt,
                Denied,
                "session.open",
                reason = denial.to_string(),
                correlation_id = request_id.to_string().as_str()
            );
            return Err(connection.refuse(denial.to_string(), denial.into()).await);
        }

        let open = Open {
            request_id,
            account_id: id.account_id,
            role: id.role.clone(),
            session_id: id.session_id,
            size,
        };
        let (master, lease) = match connection.ctx.priv_ash.open(open).await {
            Ok(opened) => opened,
            Err(err) => {
                let _ = audit_session!(
                    id,
                    ConnectionEstablished,
                    Failure,
                    "session.open",
                    reason = err.to_string(),
                    correlation_id = request_id.to_string().as_str()
                );
                let shown = match &err {
                    OpenError::Refused(refusal) => refusal.to_string(),
                    _ => "unable to open the session".to_owned(),
                };
                return Err(connection.refuse(shown, err.into()).await);
            }
        };
        let pty = pty::adopt(master)?;

        audit_session!(
            id,
            ConnectionEstablished,
            Success,
            "session.open",
            pid = lease.pid().to_string(),
            correlation_id = request_id.to_string().as_str()
        )?;
        info!(
            "account '{}' in role '{}': session '{}' open (request {request_id})",
            id.account_id, id.role, id.session_id
        );
        if !send(&mut connection.writer, &api::term::Server::Ready).await {
            return Ok(None);
        }
        Ok(Some(Running {
            connection,
            pty,
            lease,
        }))
    }
}

impl<S> Running<'_, S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    /// Relays between the client and the shell until either ends, or the
    /// certificate does, then tells the client how it ended.
    async fn relay(self) -> Result<()> {
        let Running {
            connection,
            pty,
            mut lease,
        } = self;
        let Connection {
            ctx,
            id,
            reader,
            writer,
        } = connection;

        let remaining = id
            .not_after
            .duration_since(SystemTime::now())
            .unwrap_or_default();

        // Each direction is its own task so that a full terminal does not hold
        // up the output, and neither is ever cancelled half way through a
        // frame.
        let (pty_out, pty_in) = pty.into_split();
        let (mode, mode_rx) = watch::channel(Mode::Run);
        let mut output = tokio::spawn(output(pty_out, writer, mode_rx));
        let mut input = tokio::spawn(input(reader, pty_in));

        let mut finished = None;
        let why = tokio::select! {
            _ = &mut input => Why::ClientGone,
            out = &mut output => {
                finished = out.ok();
                Why::TerminalClosed
            }
            status = lease.exited() => Why::Exited(status),
            end = watch(ctx, &id) => Why::Authd(end),
            _ = sleep(remaining) => Why::Expired,
        };

        // The shell has exited: let its last output through. Anything else,
        // stop.
        let _ = mode.send(match why {
            Why::Exited(_) => Mode::Drain,
            _ => Mode::Stop,
        });
        let finished = match finished {
            Some(out) => Some(out),
            None => output.await.ok(),
        };
        input.abort();

        // A terminal that closed usually means the shell is exiting: its status
        // follows in a moment.
        let status = match &why {
            Why::Exited(status) => *status,
            Why::TerminalClosed => timeout(EXIT_WAIT, lease.exited()).await.ok().flatten(),
            _ => None,
        };

        let (reason, last) = why.ending(status);
        if let (Some(mut out), Some(frame)) = (finished, last)
            && !out.broken
            && send(&mut out.writer, &frame).await
        {
            let _ = out.writer.shutdown().await;
        }

        // Dropping the lease at the end of this function makes ash-priv kill
        // and remove the session.
        warn!("session '{}' ended: {reason}", id.session_id);
        let _ = audit_session!(
            id,
            ConnectionClosed,
            Success,
            "session.end",
            reason = reason.to_string()
        );
        Ok(())
    }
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
        os::fd::AsFd as _,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    use api::{
        AccountId, Cert, Id, Request, Role, Ttl,
        privileged::{Pid, Request as PrivRequest, Response as PrivResponse},
        rpc::Call as _,
        session as api_session,
        session::SessionId,
    };
    use broto::{Decode as _, Encode as _};
    use futures_util::io::AsyncReadExt as _;
    use tokio::net::UnixListener;
    use tokio_util::compat::TokioAsyncReadCompatExt as _;

    use super::*;

    /// The audit log is process-wide. A test that breaks it holds this
    /// exclusively, all the others share it.
    static HEALTH: std::sync::RwLock<()> = std::sync::RwLock::new(());

    enum Hold {
        Shared(#[allow(dead_code)] std::sync::RwLockReadGuard<'static, ()>),
        Exclusive(#[allow(dead_code)] std::sync::RwLockWriteGuard<'static, ()>),
    }

    struct Fakes {
        _hold: Hold,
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
                    let Ok(request) = api::wire::Request::decode(&mut reader).await else {
                        return;
                    };
                    let Request::Session(api_session::Request::Get(api_session::Get { .. })) =
                        Request::from(request)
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
                    let response = api::wire::Response::new(
                        RequestId::generate(),
                        api_session::Get::respond(Ok(sessions)),
                    );
                    let _ = response.encode(&mut writer).await;
                });
            }
        });
    }

    /// An ash-priv that hands out a terminal which echoes what it is sent.
    fn fake_priv(
        path: &std::path::Path,
        opens: Arc<AtomicUsize>,
        closed: Arc<AtomicUsize>,
        exit: Option<i32>,
    ) {
        let listener = UnixListener::bind(path).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let (opens, closed) = (opens.clone(), closed.clone());
                tokio::spawn(async move {
                    let mut channel = ipc::Channel::<PrivResponse, PrivRequest>::new(stream);
                    let Ok((_request, _)) = channel.recv().await else {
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
                        if exit.is_some() {
                            // a shell that says goodbye and ends
                            let _ = slave.write_all(b"bye");
                            return;
                        }
                        let mut buf = [0u8; 64];
                        while let Ok(n) = slave.read(&mut buf) {
                            if n == 0 || slave.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    });
                    channel
                        .send(
                            &PrivResponse::Opened {
                                pid: Pid::new(1234),
                            },
                            Some(pty.master.as_fd()),
                        )
                        .await
                        .unwrap();
                    drop(pty.master);
                    if let Some(status) = exit {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        channel
                            .send(&PrivResponse::Exited { status }, None)
                            .await
                            .unwrap();
                    }

                    // the lease: ends when ashd closes the connection
                    let _ = channel.recv().await;
                    closed.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
    }

    fn fakes(live: bool) -> Fakes {
        fakes_with(live, None)
    }

    fn fakes_with(live: bool, exit: Option<i32>) -> Fakes {
        audit_log::init(&Default::default()).unwrap();
        let hold = Hold::Shared(HEALTH.read().unwrap_or_else(|e| e.into_inner()));
        fakes_holding(live, exit, hold)
    }

    fn fakes_holding(live: bool, exit: Option<i32>, hold: Hold) -> Fakes {
        let dir = tempfile::tempdir().unwrap();
        let live = Arc::new(AtomicBool::new(live));
        let (opens, closed) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        fake_authd(&dir.path().join("authd.sock"), live.clone());
        fake_priv(
            &dir.path().join("priv.sock"),
            opens.clone(),
            closed.clone(),
            exit,
        );
        let ctx = Context {
            authd: Authd::new(dir.path().join("authd.sock")),
            priv_ash: AshPriv::new(dir.path().join("priv.sock")),
            recheck: Duration::from_millis(50),
            grace: Duration::from_millis(200),
        };
        Fakes {
            _hold: hold,
            _dir: dir,
            ctx,
            live,
            opens,
            closed,
        }
    }

    fn log(_: &Fakes) -> String {
        audit_log::read_for_tests()
    }

    use api::term::{Client, Server, read, write};

    async fn hello<S>(client: &mut S)
    where
        S: AsyncWrite + Unpin,
    {
        write(
            client,
            &Client::Hello {
                version: api::term::VERSION,
                size: Size { rows: 24, cols: 80 },
            },
        )
        .await
        .unwrap();
    }

    /// The next frame, failing the test instead of hanging.
    async fn next<S>(client: &mut S) -> Option<Server>
    where
        S: AsyncRead + Unpin,
    {
        timeout(Duration::from_secs(5), read::<_, Server>(client))
            .await
            .expect("the server must answer")
            .unwrap()
    }

    /// Reads until the stream ends, returns the data and the last frame.
    async fn until_end<S>(client: &mut S) -> (Vec<u8>, Option<Server>)
    where
        S: AsyncRead + Unpin,
    {
        let (mut data, mut last) = (vec![], None);
        while let Some(frame) = next(client).await {
            match frame {
                Server::Data(d) => data.extend(d.iter()),
                other => last = Some(other),
            }
        }
        (data, last)
    }

    #[tokio::test]
    async fn the_terminal_is_wired_to_the_client() {
        let f = fakes(true);
        let (mut client, server) = tokio::io::duplex(1024);
        let ctx = &f.ctx;
        let run = session(server, identity(Duration::from_secs(60)), ctx);
        let drive = async {
            hello(&mut client).await;
            assert_eq!(next(&mut client).await, Some(Server::Ready));
            write(&mut client, &Client::Data(b"hello".as_slice().into()))
                .await
                .unwrap();
            write(
                &mut client,
                &Client::Resize(Size {
                    rows: 30,
                    cols: 100,
                }),
            )
            .await
            .unwrap();
            let mut echoed: Vec<u8> = vec![];
            while echoed.len() < 5 {
                match next(&mut client).await {
                    Some(Server::Data(d)) => echoed.extend(d.iter()),
                    other => panic!("{other:?}"),
                }
            }
            assert_eq!(echoed, b"hello");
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
        assert!(log.contains(r#""method":"session.open","result":"not_applicable""#));
        assert!(log.contains(r#""result":"success""#));
        assert!(log.contains(r#""method":"session.end""#));
    }

    #[tokio::test]
    async fn a_revoked_certificate_is_refused_and_never_reaches_ash_priv() {
        let f = fakes(false);
        let (mut client, server) = tokio::io::duplex(1024);
        hello(&mut client).await;
        let err = session(server, identity(Duration::from_secs(60)), &f.ctx)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("revoked"), "{err}");
        // and the client is told why
        assert_eq!(
            next(&mut client).await,
            Some(Server::Error("certificate revoked".to_owned()))
        );
        assert_eq!(f.opens.load(Ordering::SeqCst), 0);
        assert!(log(&f).contains(r#""result":"denied""#));
    }

    /// Restores the health of the audit log when the test ends.
    struct Broken;

    impl Drop for Broken {
        fn drop(&mut self) {
            audit_log::HEALTHY.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn no_session_opens_when_the_audit_log_is_broken() {
        audit_log::init(&Default::default()).unwrap();
        let hold = Hold::Exclusive(HEALTH.write().unwrap_or_else(|e| e.into_inner()));
        let f = fakes_holding(true, None, hold);
        let _broken = Broken;
        audit_log::HEALTHY.store(false, Ordering::SeqCst);

        let (mut client, server) = tokio::io::duplex(1024);
        hello(&mut client).await;
        let err = session(server, identity(Duration::from_secs(60)), &f.ctx)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("audit"), "{err}");
        assert_eq!(f.opens.load(Ordering::SeqCst), 0, "nothing was opened");
    }

    #[tokio::test]
    async fn an_unreachable_authd_means_no_new_sessions() {
        let mut f = fakes(true);
        f.ctx.authd = Authd::new("/nonexistent/authd.sock");
        let (mut client, server) = tokio::io::duplex(1024);
        hello(&mut client).await;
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
            hello(&mut client).await;
            assert_eq!(next(&mut client).await, Some(Server::Ready));
            write(&mut client, &Client::Data(b"x".as_slice().into()))
                .await
                .unwrap();
            assert_eq!(
                next(&mut client).await,
                Some(Server::Data(b"x".as_slice().into()))
            );
            live.store(false, Ordering::SeqCst);
            // the server tells the client and hangs up within a few rechecks
            let (_, last) = until_end(&mut client).await;
            assert_eq!(last, Some(Server::Error("certificate revoked".to_owned())));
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
        let (mut client, server) = tokio::io::duplex(1024);
        hello(&mut client).await;
        let started = Instant::now();
        session(server, identity(Duration::from_millis(300)), &f.ctx)
            .await
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        let (_, last) = until_end(&mut client).await;
        assert_eq!(last, Some(Server::Error("certificate expired".to_owned())));
        assert!(log(&f).contains("certificate expired"));
    }

    #[tokio::test]
    async fn authd_going_away_ends_the_session_after_the_grace_period() {
        let f = fakes(true);
        // authd answers once, then the socket vanishes
        let dir = f._dir.path().to_owned();
        let (mut client, server) = tokio::io::duplex(1024);
        hello(&mut client).await;
        let run = session(server, identity(Duration::from_secs(60)), &f.ctx);
        let kill = async {
            tokio::time::sleep(Duration::from_millis(150)).await;
            std::fs::remove_file(dir.join("authd.sock")).unwrap();
        };
        let (result, ()) = tokio::join!(run, kill);
        result.unwrap();
        assert!(log(&f).contains("authd unreachable"));
    }

    #[tokio::test]
    async fn the_exit_status_and_last_output_reach_the_client() {
        let f = fakes_with(true, Some(7));
        let (mut client, server) = tokio::io::duplex(1024);
        hello(&mut client).await;
        let run = session(server, identity(Duration::from_secs(60)), &f.ctx);
        let drive = async {
            assert_eq!(next(&mut client).await, Some(Server::Ready));
            until_end(&mut client).await
        };
        let (result, (data, last)) = tokio::join!(run, drive);
        result.unwrap();
        assert_eq!(data, b"bye");
        assert_eq!(last, Some(Server::Exit { status: 7 }));
        assert!(log(&f).contains("shell exited (7)"));
    }

    #[tokio::test]
    async fn the_first_frame_must_be_a_matching_hello() {
        let f = fakes(true);

        // data before hello
        let (mut client, server) = tokio::io::duplex(1024);
        write(&mut client, &Client::Data(b"x".as_slice().into()))
            .await
            .unwrap();
        assert!(
            session(server, identity(Duration::from_secs(60)), &f.ctx)
                .await
                .is_err()
        );
        assert!(matches!(next(&mut client).await, Some(Server::Error(_))));

        // a protocol this server does not speak
        let (mut client, server) = tokio::io::duplex(1024);
        write(
            &mut client,
            &Client::Hello {
                version: 99,
                size: Size { rows: 24, cols: 80 },
            },
        )
        .await
        .unwrap();
        assert!(
            session(server, identity(Duration::from_secs(60)), &f.ctx)
                .await
                .is_err()
        );
        match next(&mut client).await {
            Some(Server::Error(text)) => assert!(text.contains("version"), "{text}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(f.opens.load(Ordering::SeqCst), 0, "nothing was opened");
    }

    #[tokio::test]
    async fn a_second_hello_ends_the_session() {
        let f = fakes(true);
        let (mut client, server) = tokio::io::duplex(1024);
        hello(&mut client).await;
        let run = session(server, identity(Duration::from_secs(60)), &f.ctx);
        let drive = async {
            assert_eq!(next(&mut client).await, Some(Server::Ready));
            hello(&mut client).await;
            let _ = until_end(&mut client).await;
        };
        let (result, ()) = tokio::join!(run, drive);
        result.unwrap();
        assert!(log(&f).contains("client disconnected"));
    }
}
