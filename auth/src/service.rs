use std::{
    collections::BTreeMap,
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, SystemTime},
};

use api::{
    AdminId, Reason, Request, RequestId, Response,
    identity::x509::{self, Subject},
    rpc::Handler,
};
use audit_log::AuditResult;
use broto::{Decode as _, Encode as _};
use futures_util::io::AsyncReadExt as _;
use log::{error, info, warn};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, UnixListener},
    sync::{Mutex, MutexGuard},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::compat::TokioAsyncReadCompatExt as _;
#[cfg(test)]
use tokio_util::compat::TokioAsyncWriteCompatExt as _;

use crate::{
    Error,
    calls::{Audit, Detail, Handle, Who},
    notify::Notify,
    privileged::{AshPriv, Removal},
    store::Store,
};

/// Everything a connection needs, shared by all of them.
pub(crate) struct Shared {
    pub(crate) store: Mutex<Store>,
    /// The `ash-priv` socket for removals, if there is an `ash-priv`.
    pub(crate) priv_ash: Option<AshPriv>,
    /// Sending invites through `ash-notify`, if it is set up.
    pub(crate) delivery: Option<Delivery>,
}

/// What it takes to send an invite: `ash-notify`, and where the person is to
/// enrol (the invite carries it).
pub(crate) struct Delivery {
    pub(crate) notify: Notify,
    /// `host:port` the clients reach this authd at.
    pub(crate) authd: String,
    /// `host:port` of `ashd`, when it is known.
    pub(crate) ashd: Option<String>,
}

/// Who is on the other end of a connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Caller {
    /// No (usable) client certificate. Can only redeem a token.
    Anonymous { source: Option<IpAddr> },
    /// Holds an administrator certificate.
    Admin {
        id: AdminId,
        /// The certificate expires then, the connection must not outlive it.
        not_after: SystemTime,
    },
    /// Connected over the local Unix socket as root (break-glass) or as the
    /// daemon's own user.
    Local,
    /// `ashd`, over the Unix socket. May only ask whether a certificate is
    /// still good.
    Server,
}

impl Caller {
    fn label(&self) -> String {
        match self {
            Caller::Anonymous { source: Some(ip) } => format!("anonymous@{ip}"),
            Caller::Anonymous { source: None } => "anonymous".to_owned(),
            Caller::Admin { id, .. } => format!("admin:{id}"),
            Caller::Local => "local".to_owned(),
            Caller::Server => "ashd".to_owned(),
        }
    }
}

/// Who may make a call: only redeeming a token needs no credentials, `ashd`
/// may only ask whether a certificate is still good, everything else is
/// administration.
fn allowed(caller: &Caller, who: Who) -> bool {
    match caller {
        Caller::Admin { .. } | Caller::Local => true,
        Caller::Anonymous { .. } => who == Who::Anyone,
        Caller::Server => who == Who::Server,
    }
}

fn reason(err: Error) -> Reason {
    Reason::new(err.to_string())
}

/// What a call is answered with: who is asking, and the id of the request, which
/// is written on its audit records and on the ones `ash-priv` and `ash-notify`
/// make of what it asks of them.
pub(crate) struct Ctx<'a> {
    pub(crate) shared: &'a Shared,
    pub(crate) caller: &'a Caller,
    pub(crate) request_id: RequestId,
}

impl Ctx<'_> {
    pub(crate) async fn store(&self) -> MutexGuard<'_, Store> {
        self.shared.store.lock().await
    }

    pub(crate) fn delivery(&self) -> crate::Result<&Delivery> {
        self.shared
            .delivery
            .as_ref()
            .ok_or(Error::DeliveryNotConfigured)
    }
}

/// Every call has the same way through: [`run`].
impl<T: Handle> Handler<T> for Ctx<'_> {
    fn call(&self, call: T) -> impl Future<Output = Result<T::Reply, Reason>> + Send {
        run(self, call)
    }
}

/// Writes one audit record, and fails if the audit log is, or has become,
/// unhealthy. A request that is about to run and has no result yet is
/// [`AuditResult::NotApplicable`]. `detail` holds identifiers, never secrets.
fn record(
    audit: Audit,
    method: &str,
    principal: &str,
    result: AuditResult,
    detail: Detail,
    request_id: RequestId,
) -> audit_log::Result<()> {
    let params = serde_json::json!(detail.into_iter().collect::<BTreeMap<_, _>>());
    let correlation_id = request_id.to_string();
    macro_rules! emit {
        ($event:ident) => {
            audit_log::audit!(
                $event,
                result,
                correlation_id = correlation_id.as_str(),
                principal = principal,
                method = method,
                params = params
            )
        };
    }
    match (result, audit) {
        (AuditResult::Denied, _) => emit!(AuthorizationCheck),
        (_, Audit::Authentication) => emit!(AuthenticationAttempt),
        (_, Audit::Change) => emit!(ConfigurationChange),
        (_, Audit::Admin) => emit!(AdminAction),
        (_, Audit::Read) => emit!(MethodInvocation),
    }
}

/// Answers one call, and writes it to the audit log.
///
/// Calls that change anything are recorded *before* they run, and are refused
/// if that fails, so nothing happens unaudited.
async fn run<T: Handle>(ctx: &Ctx<'_>, call: T) -> Result<T::Reply, Reason> {
    let (shared, caller, request_id) = (ctx.shared, ctx.caller, ctx.request_id);
    let actor = caller.label();
    let mut detail = call.detail();
    if let Caller::Anonymous { source: Some(ip) } = caller {
        detail.push(("source", ip.to_string()));
    }
    let audit = |result, detail: Detail| {
        record(T::AUDIT, T::NAME, &actor, result, detail, request_id)
            .inspect_err(|err| error!("audit: {err}"))
    };

    // The credentials are checked on every request, not only at connect: an
    // admin revoked (or expired) while connected loses access immediately.
    let admin_valid = match caller {
        Caller::Admin { id, not_after } => {
            SystemTime::now() < *not_after && shared.store.lock().await.is_admin_active(*id)
        }
        _ => true,
    };
    if !admin_valid || !allowed(caller, T::WHO) {
        warn!("{actor}: {} refused [{request_id}]", T::NAME);
        detail.push(("reason", "permission denied".to_owned()));
        _ = audit(AuditResult::Denied, detail);
        return Err(reason(Error::PermissionDenied));
    }

    if T::AUDIT != Audit::Read && audit(AuditResult::NotApplicable, detail.clone()).is_err() {
        return Err(Reason::new("audit log unavailable".to_owned()));
    }

    info!("{actor}: {} [{request_id}]", T::NAME);
    let removal = call.removal();
    let result = call.handle(ctx).await;

    let (outcome, extra) = match &result {
        Ok(reply) => (AuditResult::Success, T::outcome(reply)),
        Err(err) => (AuditResult::Failure, vec![("reason", err.to_string())]),
    };
    detail.extend(extra);
    _ = audit(outcome, detail);

    if let (AuditResult::Success, Some(removal)) = (outcome, removal) {
        deprovision(shared, &actor, removal, request_id).await;
    }
    result.map_err(reason)
}

/// Answers one request, with the id that names it.
pub(crate) async fn answer(
    shared: &Shared,
    caller: &Caller,
    request: Request,
) -> (RequestId, Response) {
    let request_id = RequestId::generate();
    let ctx = Ctx {
        shared,
        caller,
        request_id,
    };
    (request_id, request.dispatch(&ctx).await)
}

/// Answers one request.
#[cfg(test)]
pub(crate) async fn dispatch(shared: &Shared, caller: &Caller, request: Request) -> Response {
    answer(shared, caller, request).await.1
}

/// Removes expired sessions and tokens once a minute.
pub(crate) async fn purge_loop(shared: Arc<Shared>) {
    let mut ticker = tokio::time::interval(Duration::from_secs(60));
    loop {
        ticker.tick().await;
        let gone = shared.store.lock().await.purge_expired();
        if gone > 0 {
            info!("{gone} expired session(s) removed");
        }
    }
}

/// Tells `ash-priv` to lock the Unix users that went with an account or role.
///
/// The certificates are already revoked, so access is gone whatever happens
/// here. A failure is therefore recorded and logged, not returned: it leaves
/// an unreachable user behind, never a way in.
async fn deprovision(shared: &Shared, actor: &str, removal: Removal, request_id: RequestId) {
    let Some(priv_ash) = &shared.priv_ash else {
        return;
    };
    let work = priv_ash.remove(&removal, request_id);
    let (outcome, detail) = match timeout(PRIV_TIMEOUT, work).await {
        Ok(Ok(users)) => {
            let users: Vec<_> = users.iter().map(ToString::to_string).collect();
            (AuditResult::Success, ("users", users.join(",")))
        }
        Ok(Err(err)) => (AuditResult::Failure, ("reason", err.to_string())),
        Err(_) => (AuditResult::Failure, ("reason", "timed out".to_owned())),
    };
    if outcome == AuditResult::Failure {
        error!("ash-priv could not remove the users: {}", detail.1);
    }
    _ = record(
        Audit::Admin,
        "privilege.deprovision",
        actor,
        outcome,
        vec![detail],
        request_id,
    );
}

pub(crate) const PRIV_TIMEOUT: Duration = Duration::from_secs(30);

/// Anonymous peers that say nothing are dropped after this long.
const ANONYMOUS_IDLE: Duration = Duration::from_secs(60);

pub(crate) async fn handle<R, W>(
    shared: Arc<Shared>,
    caller: Caller,
    mut reader: R,
    mut writer: W,
) -> anyhow::Result<()>
where
    R: broto::AsyncRead + Unpin + Send + 'static,
    W: broto::AsyncWrite + Unpin + Send + 'static,
{
    loop {
        let decoded = api::wire::Request::decode(&mut reader);
        let request = match caller {
            Caller::Anonymous { .. } => timeout(ANONYMOUS_IDLE, decoded)
                .await
                .map_err(|_| anyhow::anyhow!("idle"))?,
            _ => decoded.await,
        };
        let request = match request {
            Ok(request) => request,
            Err(broto::Error::IO(err)) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
                info!("{}: connection terminated", caller.label());
                return Ok(());
            }
            Err(err) => anyhow::bail!("{}", err),
        };

        let (request_id, response) = answer(&shared, &caller, Request::from(request)).await;
        api::wire::Response::new(request_id, response)
            .encode(&mut writer)
            .await?;
    }
}

/// Serves the local Unix socket. Only root (break-glass) and the daemon's own
/// user are let in; everything else is dropped before a byte is read.
pub(crate) async fn serve_unix(
    shared: Arc<Shared>,
    listener: UnixListener,
    server_uid: Option<u32>,
) -> anyhow::Result<()> {
    let own_uid = nix::unistd::geteuid().as_raw();
    loop {
        let (socket, _) = match listener.accept().await {
            Ok(conn) => conn,
            Err(err) => {
                error!("unix accept failed: {err}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let caller = match socket.peer_cred() {
            Ok(cred) if cred.uid() == 0 || cred.uid() == own_uid => Caller::Local,
            Ok(cred) if Some(cred.uid()) == server_uid => Caller::Server,
            Ok(cred) => {
                warn!("refused unix peer with uid {}", cred.uid());
                continue;
            }
            Err(err) => {
                warn!("unable to read unix peer credentials: {err}");
                continue;
            }
        };
        let shared = shared.clone();
        let (reader, writer) = socket.compat().split();
        tokio::spawn(async move {
            _ = handle(shared, caller, reader, writer)
                .await
                .inspect_err(|err| error!("local connection: {err:#}"));
        });
    }
}

/// A client that does not finish the TLS handshake in this time is dropped.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Determines the caller from the (already chain-verified) client chain.
///
/// Anything that is not a valid admin certificate is anonymous, it may still
/// redeem a token (for example re-enrolling with an expired session cert).
fn caller_from_chain<C>(chain: Option<&[C]>, source: IpAddr) -> Caller
where
    C: AsRef<[u8]>,
{
    let anonymous = Caller::Anonymous {
        source: Some(source),
    };
    let Some(chain) = chain else {
        return anonymous;
    };
    match x509::claims(chain) {
        Ok(claims) => match claims.subject {
            Subject::Admin { admin_id } => Caller::Admin {
                id: admin_id,
                not_after: claims.not_after,
            },
            Subject::Session { .. } => anonymous,
        },
        Err(_) => anonymous,
    }
}

/// Serves the TLS listener: enrolment (no client certificate) and
/// administration (admin certificate).
pub(crate) async fn serve_tls(
    shared: Arc<Shared>,
    listener: TcpListener,
    acceptor: TlsAcceptor,
) -> anyhow::Result<()> {
    loop {
        let (stream, peer): (_, SocketAddr) = match listener.accept().await {
            Ok(conn) => conn,
            Err(err) => {
                error!("accept failed: {err}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let (shared, acceptor) = (shared.clone(), acceptor.clone());
        tokio::spawn(async move {
            let result: anyhow::Result<()> = async {
                let stream = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await??;
                let caller = caller_from_chain(stream.get_ref().1.peer_certificates(), peer.ip());
                let (reader, writer) = serve_split(stream);
                handle(shared, caller, reader, writer).await
            }
            .await;
            if let Err(err) = result {
                warn!("{peer}: {err:#}");
            }
        });
    }
}

fn serve_split<S>(
    stream: S,
) -> (
    impl broto::AsyncRead + Unpin + Send + 'static,
    impl broto::AsyncWrite + Unpin + Send + 'static,
)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    use futures_util::io::AsyncReadExt as _;
    stream.compat().split()
}

#[cfg(test)]
mod tests {
    use std::fmt::Debug;

    use api::{
        AccountId, PublicKey, Role,
        account::{self, Account},
        admin,
        invite::Invite,
        privileged::{Request as PrivRequest, UnixUser, manage},
        provider::{Kind, Provider},
        role,
        rpc::Call,
        session, token,
    };
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};

    use super::*;
    use crate::test_util::init_ids;

    fn csr() -> PublicKey {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let csr = CertificateParams::new(vec![])
            .unwrap()
            .serialize_request(&key)
            .unwrap();
        PublicKey::from(csr.pem().unwrap())
    }

    /// The audit log is process-wide. A test that breaks it holds this
    /// exclusively, all the others share it.
    static HEALTH: std::sync::RwLock<()> = std::sync::RwLock::new(());

    enum Hold {
        Shared(#[allow(dead_code)] std::sync::RwLockReadGuard<'static, ()>),
        Exclusive(#[allow(dead_code)] std::sync::RwLockWriteGuard<'static, ()>),
    }

    /// The directory of a test, and its claim on the audit log's health.
    struct Dir {
        dir: tempfile::TempDir,
        hold: Hold,
    }

    impl Dir {
        fn path(&self) -> &std::path::Path {
            self.dir.path()
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            if matches!(self.hold, Hold::Exclusive(_)) {
                audit_log::HEALTHY.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
    }

    async fn store() -> (Dir, Arc<Shared>) {
        fixture(false).await
    }

    async fn fixture(exclusive: bool) -> (Dir, Arc<Shared>) {
        init_ids();
        audit_log::init(&Default::default()).unwrap();
        let hold = if exclusive {
            Hold::Exclusive(HEALTH.write().unwrap_or_else(|e| e.into_inner()))
        } else {
            Hold::Shared(HEALTH.read().unwrap_or_else(|e| e.into_inner()))
        };
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path().join("db"), dir.path()).await.unwrap();
        (
            Dir { dir, hold },
            Arc::new(Shared {
                store: Mutex::new(store),
                priv_ash: None,
                delivery: None,
            }),
        )
    }

    /// Makes `call` as `caller`, with the id authd made up for the request.
    async fn ask_with_id<T>(
        shared: &Shared,
        caller: &Caller,
        call: T,
    ) -> (RequestId, Result<T::Reply, Reason>)
    where
        T: Call<Request = Request, Response = Response, Error = Reason>,
    {
        let (id, response) = answer(shared, caller, call.request()).await;
        let reply = T::reply(response).expect("the answer to the call that was made");
        (id, reply)
    }

    async fn ask<T>(shared: &Shared, caller: &Caller, call: T) -> Result<T::Reply, Reason>
    where
        T: Call<Request = Request, Response = Response, Error = Reason>,
    {
        ask_with_id(shared, caller, call).await.1
    }

    /// Makes `call` as the local administrator, who may do everything.
    async fn local<T>(shared: &Shared, call: T) -> Result<T::Reply, Reason>
    where
        T: Call<Request = Request, Response = Response, Error = Reason>,
    {
        ask(shared, &Caller::Local, call).await
    }

    /// The text of the reason a call was refused for.
    fn why<T: Debug>(result: Result<T, Reason>) -> String {
        result.unwrap_err().as_ref().to_owned()
    }

    fn assert_denied<T: Debug>(result: Result<T, Reason>) {
        assert_eq!(why(result), "Permission denied");
    }

    fn anonymous() -> Caller {
        Caller::Anonymous { source: None }
    }

    fn template(text: &[u8]) -> role::Template {
        text.to_vec().try_into().unwrap()
    }

    fn new_account(role: &str, providers: Vec<Provider>) -> account::Add {
        account::Add {
            account: Account {
                roles: vec![Role::from(role)].try_into().unwrap(),
                providers: providers.try_into().unwrap(),
            },
        }
    }

    fn add_account() -> account::Add {
        new_account("admin", vec![])
    }

    async fn add(shared: &Shared, role: &str, providers: Vec<Provider>) -> AccountId {
        local(shared, new_account(role, providers))
            .await
            .expect("the account must be added")
    }

    fn add_role(text: &[u8]) -> role::Add {
        role::Add {
            role: Role::from("ops"),
            template: template(text),
        }
    }

    fn provider(kind: Kind, value: &str) -> Provider {
        Provider::new(kind, value).unwrap()
    }

    /// Bootstraps the first administrator and returns its id.
    async fn bootstrap(shared: &Shared, handle: &str) -> AdminId {
        let mut store = shared.store.lock().await;
        store.bootstrap_admin(handle, &csr()).unwrap();
        store.list_admins().unwrap()[0].id
    }

    #[test]
    fn daemon_toml_parses() {
        crate::daemon().expect("daemon.toml must match the `daemon` crate schema");
    }

    #[tokio::test]
    async fn accounts_are_added_over_the_wire() -> anyhow::Result<()> {
        let (_dir, store) = store().await;

        let (request_reader, request_writer) = tokio::io::duplex(1024);
        let (response_reader, response_writer) = tokio::io::duplex(1024);
        let (request_reader, mut request_writer) =
            (request_reader.compat(), request_writer.compat_write());
        let mut response_reader = response_reader.compat();
        let response_writer = response_writer.compat_write();

        tokio::spawn(async move {
            for _ in 0..2 {
                _ = api::wire::Request::from(add_account().request())
                    .encode(&mut request_writer)
                    .await;
            }
        });
        tokio::spawn(async move {
            _ = handle(store, Caller::Local, request_reader, response_writer).await;
        });

        let mut responses = vec![];
        while let Ok(response) = api::wire::Response::decode(&mut response_reader).await {
            responses.push(response.into_parts());
        }

        assert_eq!(responses.len(), 2);
        let [(first_request, first), (second_request, second)] = responses.try_into().unwrap();
        assert_ne!(
            first_request, second_request,
            "every request has its own id"
        );
        let first = account::Add::reply(first)
            .unwrap()
            .expect("account must be added");
        let second = account::Add::reply(second)
            .unwrap()
            .expect("account must be added");
        assert_ne!(first, second, "every add is a new account");
        Ok(())
    }

    /// An `ash-priv` that records what it is asked and locks one user each.
    fn fake_priv(path: &std::path::Path) -> Arc<std::sync::Mutex<Vec<PrivRequest>>> {
        let seen = Arc::new(std::sync::Mutex::new(vec![]));
        let listener = tokio::net::UnixListener::bind(path).unwrap();
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let mut channel =
                    ipc::Channel::<api::privileged::Response, PrivRequest>::new(stream);
                let Ok((request, _)) = channel.recv().await else {
                    continue;
                };
                let PrivRequest::Manage(call) = &request else {
                    continue;
                };
                let users = || vec![UnixUser::from("ash-test")];
                let answer = match call {
                    manage::Request::DefineRole(_) => manage::DefineRole::respond(Ok(())),
                    manage::Request::ReadRole(_) => {
                        manage::ReadRole::respond(Ok(template(b"role = \"ops\"")))
                    }
                    manage::Request::CheckRole(_) => {
                        manage::CheckRole::respond(Ok(role::Diagnostics {
                            items: vec![role::Diagnostic {
                                severity: role::Severity::Error,
                                start: 0,
                                end: 4,
                                message: "no".to_owned(),
                            }]
                            .try_into()
                            .unwrap(),
                        }))
                    }
                    manage::Request::RemoveAccount(_) => {
                        manage::RemoveAccount::respond(Ok(users()))
                    }
                    manage::Request::RemoveRole(_) => manage::RemoveRole::respond(Ok(users())),
                    manage::Request::RemoveAccountRole(_) => {
                        manage::RemoveAccountRole::respond(Ok(users()))
                    }
                };
                log.lock().unwrap().push(request);
                _ = channel
                    .send(&api::privileged::Response::Manage(answer), None)
                    .await;
            }
        });
        seen
    }

    /// A store whose `authd` talks to a fake `ash-priv`.
    async fn with_priv() -> (Dir, Arc<Shared>, Arc<std::sync::Mutex<Vec<PrivRequest>>>) {
        let (dir, mut shared) = store().await;
        let socket = dir.path().join("priv.sock");
        let seen = fake_priv(&socket);
        Arc::get_mut(&mut shared).unwrap().priv_ash = Some(AshPriv::new(socket));
        (dir, shared, seen)
    }

    #[tokio::test]
    async fn removing_accounts_and_roles_locks_their_unix_users() {
        let (_dir, shared, seen) = with_priv().await;

        let id = add(&shared, "admin", vec![]).await;
        let (roles_request, roles) = ask_with_id(
            &shared,
            &Caller::Local,
            account::RemoveRoles {
                account_id: id,
                roles: vec![Role::from("admin")].try_into().unwrap(),
            },
        )
        .await;
        roles.unwrap();
        let (remove_request, removed) =
            ask_with_id(&shared, &Caller::Local, account::Remove { id }).await;
        removed.unwrap();

        // and it was told which request it was working for
        assert_eq!(
            *seen.lock().unwrap(),
            [
                PrivRequest::Manage(
                    manage::RemoveAccountRole {
                        request_id: roles_request,
                        account_id: id,
                        role: "admin".into(),
                    }
                    .request()
                ),
                PrivRequest::Manage(
                    manage::RemoveAccount {
                        request_id: remove_request,
                        account_id: id,
                    }
                    .request()
                ),
            ]
        );
        // and it is on the record
        let log = audit_log::read_for_tests();
        let recorded = log
            .lines()
            .filter(|l| l.contains("privilege.deprovision") && l.contains("ash-test"))
            .count();
        assert_eq!(recorded, 2);
    }

    mod reading_roles {
        use super::*;

        fn get() -> role::Get {
            role::Get {
                role: Role::from("ops"),
            }
        }

        fn validate(text: &[u8]) -> role::Validate {
            role::Validate {
                role: Role::from("ops"),
                template: template(text),
            }
        }

        #[tokio::test]
        async fn a_definition_is_read_back_and_checked_through_ash_priv() {
            let (_dir, shared, seen) = with_priv().await;

            let (read, got) = ask_with_id(&shared, &Caller::Local, get()).await;
            assert_eq!(got.unwrap().as_slice(), b"role = \"ops\"");
            let (check, found) = ask_with_id(&shared, &Caller::Local, validate(b"x = 1")).await;
            assert_eq!(found.unwrap().items.len(), 1);
            assert_eq!(
                *seen.lock().unwrap(),
                [
                    PrivRequest::Manage(
                        manage::ReadRole {
                            request_id: read,
                            role: "ops".into(),
                        }
                        .request()
                    ),
                    PrivRequest::Manage(
                        manage::CheckRole {
                            request_id: check,
                            role: "ops".into(),
                            template: template(b"x = 1"),
                        }
                        .request()
                    ),
                ]
            );
        }

        #[tokio::test]
        async fn without_ash_priv_they_are_refused() {
            let (_dir, shared) = store().await;
            assert!(local(&shared, get()).await.is_err());
            assert!(local(&shared, validate(b"")).await.is_err());
        }

        #[test]
        fn they_are_reads_and_need_an_admin() {
            assert_eq!(role::Get::AUDIT, Audit::Read);
            assert_eq!(role::Validate::AUDIT, Audit::Read);
            assert!(!allowed(&anonymous(), role::Get::WHO));
            assert!(!allowed(&anonymous(), role::Validate::WHO));
        }
    }

    mod defining_roles {
        use super::*;

        #[tokio::test]
        async fn a_definition_goes_to_ash_priv_before_the_role_exists() {
            let (_dir, shared, seen) = with_priv().await;

            let (id, result) =
                ask_with_id(&shared, &Caller::Local, add_role(b"role = \"ops\"")).await;
            assert_eq!(result, Ok(()));
            assert_eq!(
                *seen.lock().unwrap(),
                [PrivRequest::Manage(
                    manage::DefineRole {
                        request_id: id,
                        role: "ops".into(),
                        template: template(b"role = \"ops\""),
                    }
                    .request()
                )]
            );
            assert!(shared.store.lock().await.has_role(&Role::from("ops")));
        }

        #[tokio::test]
        async fn no_definition_means_nothing_is_sent() {
            let (_dir, shared, seen) = with_priv().await;

            assert_eq!(local(&shared, add_role(b"")).await, Ok(()));
            assert!(seen.lock().unwrap().is_empty());
        }

        #[tokio::test]
        async fn a_definition_ash_priv_cannot_take_registers_no_role() {
            let (dir, mut shared) = store().await;
            Arc::get_mut(&mut shared).unwrap().priv_ash =
                Some(AshPriv::new(dir.path().join("nobody.sock")));

            assert!(local(&shared, add_role(b"role = \"ops\"")).await.is_err());
            assert!(!shared.store.lock().await.has_role(&Role::from("ops")));
        }

        #[tokio::test]
        async fn a_definition_needs_an_ash_priv() {
            let (_dir, shared) = store().await;
            let reason = why(local(&shared, add_role(b"role = \"ops\"")).await);
            assert!(reason.contains("ash-priv"), "{reason}");
        }
    }

    #[tokio::test]
    async fn an_unreachable_ash_priv_does_not_undo_the_removal() {
        let (dir, mut shared) = store().await;
        Arc::get_mut(&mut shared).unwrap().priv_ash =
            Some(AshPriv::new(dir.path().join("nobody.sock")));
        let id = add(&shared, "admin", vec![]).await;
        local(&shared, account::Remove { id }).await.unwrap();
        let log = audit_log::read_for_tests();
        let line = log
            .lines()
            .find(|l| l.contains("privilege.deprovision") && l.contains("failure"))
            .unwrap();
        assert!(line.contains("\"result\":\"failure\""), "{line}");
    }

    #[tokio::test]
    async fn oversized_collection_is_rejected_before_allocation() {
        // `role::Add` ends with its template, so the last 2 bytes are the
        // template's length prefix. Claim an absurd length.
        let mut bytes = vec![];
        let request = role::Add {
            role: Role::from("ro"),
            template: Default::default(),
        };
        api::wire::Request::from(request.request())
            .encode(&mut futures_util::io::Cursor::new(&mut bytes))
            .await
            .unwrap();
        let at = bytes.len() - 2;
        bytes[at..].copy_from_slice(&u16::MAX.to_be_bytes());

        let (_dir, store) = store().await;
        let (writer, _unused) = tokio::io::duplex(64);
        let result = handle(
            store,
            anonymous(),
            futures_util::io::Cursor::new(bytes),
            writer.compat_write(),
        )
        .await;
        assert!(result.is_err(), "the connection must be dropped");
    }

    #[tokio::test]
    async fn anonymous_callers_can_only_redeem_tokens() {
        let (_dir, store) = store().await;
        let anonymous = anonymous();

        assert_denied(ask(&store, &anonymous, add_account()).await);
        assert_denied(ask(&store, &anonymous, admin::List {}).await);
        assert_denied(
            ask(
                &store,
                &anonymous,
                admin::Invite {
                    handle: "mallory".into(),
                },
            )
            .await,
        );
        assert_denied(
            ask(
                &store,
                &anonymous,
                session::Revoke {
                    session_id: session::SessionId::generate(),
                },
            )
            .await,
        );

        // Redeeming is allowed to try, and fails on its own merits.
        let redeem = session::Auth {
            token: api::Token::from("nope".to_owned()),
            public_key: csr(),
        };
        let reason = why(ask(&store, &anonymous, redeem).await);
        assert!(reason.contains("Invalid token"), "{reason}");
    }

    #[tokio::test]
    async fn admin_enrolment_and_revocation() {
        let (_dir, store) = store().await;
        let local_caller = Caller::Local;

        // first admin: bootstrapped, a second bootstrap is refused
        let first = store
            .store
            .lock()
            .await
            .bootstrap_admin("alice", &csr())
            .unwrap();
        assert!(
            store
                .store
                .lock()
                .await
                .bootstrap_admin("eve", &csr())
                .is_err()
        );
        assert_eq!(first.role, Role::from("admin"));

        let admins = store.store.lock().await.list_admins().unwrap();
        assert_eq!(admins.len(), 1);
        let alice = admins[0].id;
        let alice_caller = Caller::Admin {
            id: alice,
            not_after: SystemTime::now() + Duration::from_secs(60),
        };

        // alice can invite carol, carol redeems the invite anonymously
        let token = ask(
            &store,
            &alice_caller,
            admin::Invite {
                handle: "carol".into(),
            },
        )
        .await
        .expect("invite must succeed");
        let redeem = |token: api::Token| session::Auth {
            token,
            public_key: csr(),
        };
        ask(&store, &anonymous(), redeem(token.clone()))
            .await
            .expect("the invite must be redeemed");
        assert_eq!(store.store.lock().await.list_admins().unwrap().len(), 2);

        // an invite is single use
        let again = why(ask(&store, &anonymous(), redeem(token)).await);
        assert!(again.contains("Invalid token"), "{again}");

        // alice revokes carol, then she is the last admin and can not go
        let carol = store
            .store
            .lock()
            .await
            .list_admins()
            .unwrap()
            .into_iter()
            .find(|a| a.handle == "carol")
            .unwrap()
            .id;
        let revoke = |id| admin::Revoke { id };
        ask(&store, &alice_caller, revoke(carol)).await.unwrap();
        let last = why(ask(&store, &alice_caller, revoke(alice)).await);
        assert!(last.contains("last active admin"), "{last}");

        // break glass works
        ask(&store, &local_caller, revoke(alice)).await.unwrap();

        // a revoked admin loses access on its open connection
        assert_denied(ask(&store, &alice_caller, add_account()).await);
    }

    #[tokio::test]
    async fn everything_is_audited_and_nothing_secret_is_logged() {
        let (_dir, store) = store().await;
        store
            .store
            .lock()
            .await
            .bootstrap_admin("alice", &csr())
            .unwrap();

        let token = local(
            &store,
            admin::Invite {
                handle: "carol".into(),
            },
        )
        .await
        .expect("invite must succeed");
        let anonymous = Caller::Anonymous {
            source: Some("192.0.2.7".parse().unwrap()),
        };
        _ = ask(&store, &anonymous, add_account()).await;
        _ = ask(
            &store,
            &anonymous,
            session::Auth {
                token: token.clone(),
                public_key: csr(),
            },
        )
        .await;

        let log = audit_log::read_for_tests();

        // who did what, with what result
        assert!(log.contains(r#""method":"Admin.Invite""#));
        assert!(log.contains(r#""principal":"local""#));
        assert!(log.contains(r#""result":"not_applicable""#));
        assert!(log.contains(r#""result":"denied""#));
        assert!(log.contains(r#""principal":"anonymous@192.0.2.7""#));
        assert!(log.contains(r#""method":"Session.Auth""#));

        // secrets stay out
        let token: String = token.into();
        assert!(!log.contains(&token), "token leaked into the audit log");
        assert!(!log.contains("BEGIN"), "key material leaked");
    }

    #[tokio::test]
    async fn the_records_of_a_request_carry_its_id() {
        let (_dir, store) = store().await;

        let (change, added) = ask_with_id(&store, &Caller::Local, add_account()).await;
        added.unwrap();
        let (read, listed) = ask_with_id(&store, &Caller::Local, admin::List {}).await;
        listed.unwrap();
        let (refused, result) = ask_with_id(&store, &anonymous(), add_account()).await;
        assert_denied(result);
        assert_ne!(change, read, "every request has its own id");
        assert_ne!(change, refused);

        let log = audit_log::read_for_tests();
        let records = |id: RequestId| {
            let wanted = format!(r#""correlation_id":"{id}""#);
            log.lines()
                .filter(|line| line.contains(&wanted))
                .collect::<Vec<_>>()
        };

        // a change is written before it runs and once more with its result
        let records_of_change = records(change);
        assert_eq!(records_of_change.len(), 2, "{records_of_change:#?}");
        assert!(
            records_of_change
                .iter()
                .all(|r| r.contains(r#""method":"Account.Add""#))
        );
        assert!(
            records_of_change
                .iter()
                .any(|r| r.contains(r#""result":"not_applicable""#))
        );
        assert!(
            records_of_change
                .iter()
                .any(|r| r.contains(r#""result":"success""#))
        );

        // a read is written once, after the fact
        let records_of_read = records(read);
        assert_eq!(records_of_read.len(), 1, "{records_of_read:#?}");
        assert!(records_of_read[0].contains(r#""method":"Admin.List""#));

        // and so is a refusal
        let records_of_refusal = records(refused);
        assert_eq!(records_of_refusal.len(), 1, "{records_of_refusal:#?}");
        assert!(records_of_refusal[0].contains(r#""result":"denied""#));
    }

    #[tokio::test]
    async fn changes_are_refused_when_the_audit_log_is_broken() {
        let (_dir, store) = fixture(true).await;
        audit_log::HEALTHY.store(false, std::sync::atomic::Ordering::SeqCst);

        // a change is refused and does not happen
        let reason = why(local(&store, add_account()).await);
        assert!(reason.contains("audit log unavailable"), "{reason}");
        assert!(store.store.lock().await.list_admins().unwrap().is_empty());
        let invite = admin::Invite {
            handle: "carol".into(),
        };
        let reason = why(local(&store, invite).await);
        assert!(reason.contains("audit log unavailable"), "{reason}");

        // reads keep working
        local(&store, admin::List {}).await.unwrap();
    }

    #[tokio::test]
    async fn the_server_can_only_look_at_sessions() {
        let (_dir, store) = store().await;
        let get = session::Get {
            account_id: AccountId::generate(),
        };
        let sessions = ask(&store, &Caller::Server, get).await.unwrap();
        assert!(sessions.is_empty());

        assert_denied(ask(&store, &Caller::Server, add_account()).await);
        assert_denied(ask(&store, &Caller::Server, admin::List {}).await);
        let revoke = session::Revoke {
            session_id: session::SessionId::generate(),
        };
        assert_denied(ask(&store, &Caller::Server, revoke).await);
    }

    #[tokio::test]
    async fn expired_admin_connection_is_refused() {
        let (_dir, store) = store().await;
        let id = bootstrap(&store, "alice").await;
        let caller = Caller::Admin {
            id,
            not_after: SystemTime::now() - Duration::from_secs(1),
        };
        assert_denied(ask(&store, &caller, add_account()).await);
    }

    mod list {
        use super::*;

        async fn page(
            shared: &Shared,
            caller: &Caller,
            after: Option<AccountId>,
        ) -> Result<account::Page, Reason> {
            ask(shared, caller, account::List { after }).await
        }

        #[tokio::test]
        async fn an_admin_pages_through_every_account() {
            let (_dir, shared) = store().await;
            let mut added = vec![];
            for n in 0..(account::PAGE_SIZE + 5) {
                added.push(add(&shared, &format!("r{}", n % 3), vec![]).await);
            }

            let (mut seen, mut after, mut pages) = (vec![], None, 0);
            loop {
                let page = page(&shared, &Caller::Local, after).await.unwrap();
                assert!(page.accounts.len() <= account::PAGE_SIZE);
                seen.extend(page.accounts.iter().map(|a| a.id));
                pages += 1;
                match page.next {
                    Some(next) => after = Some(next),
                    None => break,
                }
            }
            assert_eq!(pages, 2);
            seen.sort();
            added.sort();
            assert_eq!(seen, added);
        }

        #[tokio::test]
        async fn it_shows_roles_and_kinds_but_never_addresses() {
            let (_dir, shared) = store().await;
            let id = add(
                &shared,
                "listed",
                vec![
                    provider(Kind::Email, "list-canary-5e1d@example.com"),
                    provider(Kind::Ntfy, "list-canary-topic-5e1d"),
                ],
            )
            .await;

            let page = page(&shared, &Caller::Local, None).await.unwrap();
            let mine = page.accounts.iter().find(|a| a.id == id).unwrap();
            assert_eq!(mine.roles.as_slice(), [Role::from("listed")]);
            assert_eq!(mine.providers.as_slice(), [Kind::Email, Kind::Ntfy]);
            assert!(!format!("{page:?}").contains("canary"));

            let log = audit_log::read_for_tests();
            assert!(log.contains(r#""method":"Account.List""#));
            assert!(
                !log.contains("list-canary"),
                "an address reached the audit log"
            );
        }

        #[tokio::test]
        async fn only_administration_may_list() {
            let (_dir, shared) = store().await;
            add(&shared, "ro", vec![]).await;
            for caller in [&anonymous(), &Caller::Server] {
                assert_denied(page(&shared, caller, None).await);
            }
        }

        #[test]
        fn listing_does_not_need_the_audit_log_to_be_writable() {
            // a read, like `Account.Get`: refusing it would only lock the
            // admin out of looking at what is there
            assert_eq!(account::List::AUDIT, Audit::Read);
        }
    }

    mod listing_roles {
        use super::*;

        async fn roles(shared: &Shared, caller: &Caller) -> Result<Vec<String>, Reason> {
            let roles = ask(shared, caller, role::List {}).await?;
            Ok(roles.iter().map(|r| r.to_string()).collect())
        }

        async fn define(shared: &Shared, names: &[&str]) {
            for name in names {
                let add = role::Add {
                    role: Role::from(*name),
                    template: Default::default(),
                };
                local(shared, add).await.unwrap();
            }
        }

        #[tokio::test]
        async fn the_roles_come_back_in_alphabetical_order() {
            let (_dir, shared) = store().await;
            assert_eq!(roles(&shared, &Caller::Local).await, Ok(vec![]));
            define(&shared, &["ops", "dev", "read-only"]).await;
            assert_eq!(
                roles(&shared, &Caller::Local).await.unwrap(),
                ["dev", "ops", "read-only"]
            );
        }

        #[tokio::test]
        async fn a_removed_role_is_gone_from_the_list() {
            let (_dir, shared) = store().await;
            define(&shared, &["dev", "ops"]).await;
            let remove = role::Remove {
                role: Role::from("dev"),
            };
            local(&shared, remove).await.unwrap();
            assert_eq!(roles(&shared, &Caller::Local).await.unwrap(), ["ops"]);
        }

        #[tokio::test]
        async fn only_administration_may_list_roles() {
            let (_dir, shared) = store().await;
            for caller in [&anonymous(), &Caller::Server] {
                assert_denied(roles(&shared, caller).await);
            }
        }

        #[test]
        fn a_read_does_not_need_the_audit_log_to_be_writable() {
            assert_eq!(role::List::AUDIT, Audit::Read);
        }
    }

    mod tokens_listed_and_revoked {
        use api::token::{Target, TokenId};

        use super::*;

        fn list() -> token::List {
            token::List { after: None }
        }

        async fn page(shared: &Shared, caller: &Caller) -> Result<token::Page, Reason> {
            ask(shared, caller, list()).await
        }

        async fn revoked(shared: &Shared, caller: &Caller, id: TokenId) -> Result<(), Reason> {
            ask(shared, caller, token::Revoke { id }).await
        }

        async fn invite(shared: &Shared) -> api::Token {
            let mut store = shared.store.lock().await;
            store.add_role(Role::from("ops")).await.unwrap();
            store
                .invite_admin("alice")
                .expect("a token for a new administrator")
        }

        #[tokio::test]
        async fn an_admin_sees_the_invites_but_not_their_secrets() {
            let (_dir, shared) = store().await;
            let token = invite(&shared).await;
            let page = page(&shared, &Caller::Local).await.unwrap();
            assert_eq!(page.tokens.len(), 1);
            assert_eq!(
                page.tokens[0].target,
                Target::Admin {
                    handle: "alice".into()
                }
            );
            assert!(!format!("{page:?}").contains(token.as_ref()));
        }

        #[tokio::test]
        async fn a_revoked_invite_is_gone_and_cannot_be_revoked_twice() {
            let (_dir, shared) = store().await;
            invite(&shared).await;
            let id = page(&shared, &Caller::Local).await.unwrap().tokens[0].id;

            assert_eq!(revoked(&shared, &Caller::Local, id).await, Ok(()));
            assert!(
                page(&shared, &Caller::Local)
                    .await
                    .unwrap()
                    .tokens
                    .is_empty()
            );
            let reason = why(revoked(&shared, &Caller::Local, id).await);
            assert!(reason.contains("no such token"), "{reason}");
        }

        #[tokio::test]
        async fn only_administration_may_list_or_revoke() {
            let (_dir, shared) = store().await;
            invite(&shared).await;
            let id = page(&shared, &Caller::Local).await.unwrap().tokens[0].id;
            for caller in [&anonymous(), &Caller::Server] {
                assert_denied(page(&shared, caller).await);
                assert_denied(revoked(&shared, caller, id).await);
            }
            assert_eq!(page(&shared, &Caller::Local).await.unwrap().tokens.len(), 1);
        }

        #[test]
        fn listing_is_a_read_and_revoking_is_a_change() {
            assert_eq!(token::List::AUDIT, Audit::Read);
            assert_ne!(token::Revoke::AUDIT, Audit::Read);
        }

        #[tokio::test]
        async fn the_audit_log_names_the_token_by_id_only() {
            let (_dir, shared) = store().await;
            let token = invite(&shared).await;
            let id = page(&shared, &Caller::Local).await.unwrap().tokens[0].id;
            revoked(&shared, &Caller::Local, id).await.unwrap();
            let log = audit_log::read_for_tests();
            assert!(
                log.contains(&id.to_string()),
                "the id is on the record: {}",
                log.lines()
                    .filter(|l| l.contains("Token.Revoke"))
                    .collect::<Vec<_>>()
                    .join("\n")
            );
            assert!(!log.contains(token.as_ref()), "the token reached the log");
        }
    }

    mod listing_sessions {
        use super::*;

        fn list() -> session::List {
            session::List {
                account_id: None,
                role: None,
                after: None,
            }
        }

        #[tokio::test]
        async fn an_admin_gets_a_page_even_when_there_is_nothing() {
            let (_dir, shared) = store().await;
            let page = local(&shared, list()).await.unwrap();
            assert!(page.sessions.is_empty() && page.next.is_none());
        }

        #[tokio::test]
        async fn only_administration_may_list_sessions() {
            let (_dir, shared) = store().await;
            // ashd may ask about one account (`Session.Get`), not list them all
            for caller in [&anonymous(), &Caller::Server] {
                assert_denied(ask(&shared, caller, list()).await);
            }
        }

        #[test]
        fn a_read_does_not_need_the_audit_log_to_be_writable() {
            assert_eq!(session::List::AUDIT, Audit::Read);
        }
    }

    mod deliver {
        use std::sync::Mutex as StdMutex;

        use api::notify::{Refusal, Request as NotifyRequest, Response as NotifyResponse};
        use tokio::net::UnixListener;

        use super::*;

        const AUTHD: &str = "auth.example.com:2223";
        const ASHD: &str = "shell.example.com:2222";

        /// A fake `ash-notify` that remembers every request and answers with
        /// `answer`.
        struct FakeNotify {
            socket: std::path::PathBuf,
            seen: Arc<StdMutex<Vec<api::notify::Deliver>>>,
        }

        fn fake_notify(dir: &Dir, answer: Option<Refusal>) -> FakeNotify {
            let socket = dir.path().join("notify.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let seen = Arc::new(StdMutex::new(vec![]));
            let record = seen.clone();
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let mut channel = ipc::Channel::<NotifyResponse, NotifyRequest>::new(stream);
                    let Ok((NotifyRequest::Deliver(deliver), _)) = channel.recv().await else {
                        continue;
                    };
                    record.lock().unwrap().push(deliver);
                    let response = api::notify::Deliver::respond(answer.map_or(Ok(()), Err));
                    _ = channel.send(&response, None).await;
                }
            });
            FakeNotify { socket, seen }
        }

        /// A store whose `authd` can deliver through `notify`.
        async fn delivering(answer: Option<Refusal>) -> (Dir, Arc<Shared>, FakeNotify) {
            let (dir, mut shared) = store().await;
            let notify = fake_notify(&dir, answer);
            Arc::get_mut(&mut shared).unwrap().delivery = Some(Delivery {
                notify: Notify::new(&notify.socket),
                authd: AUTHD.to_owned(),
                ashd: Some(ASHD.to_owned()),
            });
            (dir, shared, notify)
        }

        fn ntfy(topic: &str) -> Provider {
            provider(Kind::Ntfy, topic)
        }

        fn deliver_call(id: AccountId, role: &str, kind: Kind) -> token::Deliver {
            token::Deliver {
                account_id: id,
                role: Role::from(role),
                ttl: api::Ttl::from(3600),
                additional_device: false,
                kind,
            }
        }

        async fn deliver(
            shared: &Shared,
            caller: &Caller,
            id: AccountId,
            kind: Kind,
        ) -> Result<(), Reason> {
            ask(shared, caller, deliver_call(id, "ro", kind)).await
        }

        /// The invite that was handed over, and whether its token still works.
        async fn redeemable(shared: &Shared, delivered: &api::notify::Deliver) -> (Invite, bool) {
            let invite = Invite::decode(delivered.invite.expose()).unwrap();
            let redeem = session::Auth {
                token: api::Token::from(invite.token.clone()),
                public_key: csr(),
            };
            let ok = ask(shared, &anonymous(), redeem).await.is_ok();
            (invite, ok)
        }

        mod delivers {
            use super::*;

            #[tokio::test]
            async fn an_invite_that_pins_this_authd_and_works_once() {
                let (_dir, shared, notify) = delivering(None).await;
                let id = add(&shared, "ro", vec![ntfy("bob-topic-1")]).await;

                let (request_id, result) =
                    ask_with_id(&shared, &Caller::Local, deliver_call(id, "ro", Kind::Ntfy)).await;
                result.unwrap();

                let delivered = notify.seen.lock().unwrap().remove(0);
                assert_eq!(delivered.request_id, request_id);
                assert_eq!(delivered.provider, ntfy("bob-topic-1"));
                let root = shared.store.lock().await.root_pem().to_owned();
                assert_eq!(
                    delivered.fingerprint,
                    crate::bootstrap::fingerprint(&root).unwrap()
                );

                let (invite, works) = redeemable(&shared, &delivered).await;
                assert!(works, "the token in the invite must enrol");
                assert_eq!(
                    (invite.authd.as_str(), invite.ashd.as_deref()),
                    (AUTHD, Some(ASHD))
                );
                assert_eq!(invite.root_ca, root, "the invite pins this authd's root CA");
                assert_eq!(delivered.expires_at, invite.expires_at);
                assert!(invite.expires_at > crate::unix_now());
            }

            #[tokio::test]
            async fn the_ack_carries_nothing_but_success() {
                let (_dir, shared, _notify) = delivering(None).await;
                let id = add(&shared, "ro", vec![ntfy("bob-topic-1")]).await;
                let request = deliver_call(id, "ro", Kind::Ntfy).request();
                let response = dispatch(&shared, &Caller::Local, request).await;
                assert_eq!(token::Deliver::reply(response.clone()), Some(Ok(())));
                assert!(!format!("{response:?}").contains("ash-invite"));
            }
        }

        mod revokes_the_token {
            use super::*;

            #[tokio::test]
            async fn when_ash_notify_could_not_deliver() {
                for refusal in [Refusal::Failed, Refusal::NotEnabled, Refusal::TooLong] {
                    let (_dir, shared, notify) = delivering(Some(refusal)).await;
                    let id = add(&shared, "ro", vec![ntfy("bob-topic-1")]).await;

                    let reason = why(deliver(&shared, &Caller::Local, id, Kind::Ntfy).await);
                    assert_eq!(reason, refusal.to_string());

                    let delivered = notify.seen.lock().unwrap().remove(0);
                    let (_, works) = redeemable(&shared, &delivered).await;
                    assert!(!works, "{refusal}: an undelivered token must not enrol");
                }
            }

            #[tokio::test]
            async fn when_ash_notify_is_not_there() {
                let (dir, mut shared) = store().await;
                Arc::get_mut(&mut shared).unwrap().delivery = Some(Delivery {
                    notify: Notify::new(dir.path().join("nobody.sock")),
                    authd: AUTHD.to_owned(),
                    ashd: None,
                });
                let id = add(&shared, "ro", vec![ntfy("bob-topic-1")]).await;
                let reason = why(deliver(&shared, &Caller::Local, id, Kind::Ntfy).await);
                assert_eq!(reason, "ash-notify is not reachable");
            }
        }

        mod refuses {
            use super::*;

            #[tokio::test]
            async fn a_kind_the_account_does_not_have_and_makes_no_token() {
                let (_dir, shared, notify) = delivering(None).await;
                let id = add(&shared, "ro", vec![ntfy("bob-topic-1")]).await;
                let reason = why(deliver(&shared, &Caller::Local, id, Kind::Email).await);
                assert_eq!(reason, "the account has no email provider");
                assert!(notify.seen.lock().unwrap().is_empty());
            }

            #[tokio::test]
            async fn when_delivery_is_not_set_up() {
                let (_dir, shared) = store().await;
                let id = add(&shared, "ro", vec![ntfy("bob-topic-1")]).await;
                let reason = why(deliver(&shared, &Caller::Local, id, Kind::Ntfy).await);
                assert!(reason.contains("not set up"), "{reason:?}");
            }

            #[tokio::test]
            async fn a_role_the_account_does_not_have() {
                let (_dir, shared, notify) = delivering(None).await;
                let id = add(&shared, "ro", vec![ntfy("bob-topic-1")]).await;
                let result = local(&shared, deliver_call(id, "admin", Kind::Ntfy)).await;
                assert!(result.is_err(), "{result:?}");
                assert!(notify.seen.lock().unwrap().is_empty());
            }

            #[tokio::test]
            async fn anyone_but_administration() {
                let (_dir, shared, notify) = delivering(None).await;
                let id = add(&shared, "ro", vec![ntfy("bob-topic-1")]).await;
                for caller in [&anonymous(), &Caller::Server] {
                    assert_denied(deliver(&shared, caller, id, Kind::Ntfy).await);
                }
                assert!(notify.seen.lock().unwrap().is_empty());
            }
        }

        mod audit {
            use super::*;

            #[tokio::test]
            async fn names_the_provider_and_never_the_token_the_invite_or_the_address() {
                let (_dir, shared, notify) = delivering(None).await;
                let id = add(&shared, "ro", vec![ntfy("deliver-canary-topic-8c4e")]).await;
                deliver(&shared, &Caller::Local, id, Kind::Ntfy)
                    .await
                    .unwrap();

                let delivered = notify.seen.lock().unwrap().remove(0);
                let token = Invite::decode(delivered.invite.expose()).unwrap().token;

                let log = audit_log::read_for_tests();
                assert!(log.contains(r#""method":"Token.Deliver""#));
                assert!(log.contains(r#""provider":"ntfy""#));
                assert!(
                    !log.contains("deliver-canary"),
                    "the address reached the audit log"
                );
                assert!(!log.contains(&token), "the token reached the audit log");
                assert!(
                    !log.contains("ash-invite"),
                    "the invite reached the audit log"
                );
            }
        }

        mod for_a_new_administrator {
            use super::*;

            async fn invite(
                shared: &Shared,
                caller: &Caller,
                handle: &str,
                provider: Provider,
            ) -> Result<(), Reason> {
                let call = admin::Deliver {
                    handle: handle.to_owned(),
                    provider,
                };
                ask(shared, caller, call).await
            }

            async fn pending_tokens(shared: &Shared) -> usize {
                shared
                    .store
                    .lock()
                    .await
                    .list_tokens(None)
                    .unwrap()
                    .tokens
                    .len()
            }

            #[tokio::test]
            async fn an_admin_invite_that_pins_this_authd_and_enrols_once() {
                let (_dir, shared, notify) = delivering(None).await;
                invite(&shared, &Caller::Local, "carol", ntfy("carol-topic-1"))
                    .await
                    .unwrap();

                let delivered = notify.seen.lock().unwrap().remove(0);
                assert_eq!(delivered.provider, ntfy("carol-topic-1"));
                let root = shared.store.lock().await.root_pem().to_owned();
                let invite = Invite::decode(delivered.invite.expose()).unwrap();
                assert_eq!(invite.root_ca, root);
                assert_eq!(invite.authd, AUTHD);

                // it is an administrator's token, redeemed for the handle it
                // was made for
                let listed = shared.store.lock().await.list_tokens(None).unwrap().tokens;
                assert_eq!(
                    listed[0].target,
                    api::token::Target::Admin {
                        handle: "carol".into()
                    }
                );
                let (_, works) = redeemable(&shared, &delivered).await;
                assert!(works, "the token in the invite must enrol");
                let (_, again) = redeemable(&shared, &delivered).await;
                assert!(!again, "and only once");
            }

            #[tokio::test]
            async fn the_token_is_revoked_when_it_could_not_be_delivered() {
                for refusal in [Refusal::Failed, Refusal::NotEnabled, Refusal::TooLong] {
                    let (_dir, shared, notify) = delivering(Some(refusal)).await;
                    let reason =
                        why(invite(&shared, &Caller::Local, "carol", ntfy("carol-topic-1")).await);
                    assert_eq!(reason, refusal.to_string());
                    let delivered = notify.seen.lock().unwrap().remove(0);
                    let (_, works) = redeemable(&shared, &delivered).await;
                    assert!(!works, "{refusal}: an undelivered token must not enrol");
                    assert_eq!(pending_tokens(&shared).await, 0);
                }
            }

            #[tokio::test]
            async fn a_bad_handle_or_destination_makes_no_token_and_sends_nothing() {
                let (_dir, shared, notify) = delivering(None).await;
                for handle in ["", "Carol", "a b", "../x", &"a".repeat(65)] {
                    let result =
                        invite(&shared, &Caller::Local, handle, ntfy("carol-topic-1")).await;
                    assert!(result.is_err(), "{handle:?}");
                }
                // a provider that arrived over the wire is checked like any
                // other
                let bad = Provider::Email {
                    address: "a@b.org\r\nBcc: x@y.org".into(),
                };
                assert!(invite(&shared, &Caller::Local, "carol", bad).await.is_err());
                assert!(notify.seen.lock().unwrap().is_empty());
                assert_eq!(pending_tokens(&shared).await, 0);
            }

            #[tokio::test]
            async fn only_administration_may_ask() {
                let (_dir, shared, notify) = delivering(None).await;
                for caller in [&anonymous(), &Caller::Server] {
                    assert_denied(invite(&shared, caller, "carol", ntfy("carol-topic-1")).await);
                }
                assert!(notify.seen.lock().unwrap().is_empty());
            }

            #[tokio::test]
            async fn when_delivery_is_not_set_up_no_token_is_made() {
                let (_dir, shared) = store().await;
                let reason =
                    why(invite(&shared, &Caller::Local, "carol", ntfy("carol-topic-1")).await);
                assert!(reason.contains("not set up"), "{reason:?}");
                assert_eq!(pending_tokens(&shared).await, 0);
            }

            #[tokio::test]
            async fn the_audit_log_names_the_handle_and_kind_only() {
                let (_dir, shared, notify) = delivering(None).await;
                invite(
                    &shared,
                    &Caller::Local,
                    "dora",
                    ntfy("admin-canary-topic-5d2b"),
                )
                .await
                .unwrap();
                let delivered = notify.seen.lock().unwrap().remove(0);
                let token = Invite::decode(delivered.invite.expose()).unwrap().token;
                let log = audit_log::read_for_tests();
                assert!(log.contains(r#""method":"Admin.Deliver""#));
                assert!(log.contains(r#""handle":"dora""#));
                assert!(log.contains(r#""provider":"ntfy""#));
                assert!(!log.contains("admin-canary"), "the address reached the log");
                assert!(!log.contains(&token), "the token reached the log");
                assert!(!log.contains("ash-invite"), "the invite reached the log");
            }
        }
    }

    mod providers {
        use super::*;

        async fn set(
            shared: &Shared,
            caller: &Caller,
            id: AccountId,
            providers: Vec<Provider>,
        ) -> Result<(), Reason> {
            let call = account::AddProviders {
                account_id: id,
                providers: providers.try_into().unwrap(),
            };
            ask(shared, caller, call).await
        }

        async fn unset(shared: &Shared, id: AccountId, kinds: Vec<Kind>) -> Result<(), Reason> {
            let call = account::RemoveProviders {
                account_id: id,
                kinds: kinds.try_into().unwrap(),
            };
            local(shared, call).await
        }

        async fn providers_of(shared: &Shared, id: AccountId) -> Vec<Provider> {
            let account = local(shared, account::Get { id }).await.unwrap();
            account.providers.into_inner()
        }

        #[tokio::test]
        async fn are_set_replaced_and_removed_over_the_wire() {
            let (_dir, shared) = store().await;
            let id = add(
                &shared,
                "ro",
                vec![provider(Kind::Email, "old@example.com")],
            )
            .await;

            set(
                &shared,
                &Caller::Local,
                id,
                vec![
                    provider(Kind::Email, "new@example.com"),
                    provider(Kind::Ntfy, "bob-topic-1"),
                ],
            )
            .await
            .unwrap();
            assert_eq!(
                providers_of(&shared, id).await,
                [
                    provider(Kind::Email, "new@example.com"),
                    provider(Kind::Ntfy, "bob-topic-1"),
                ]
            );

            unset(&shared, id, vec![Kind::Email]).await.unwrap();
            assert_eq!(
                providers_of(&shared, id).await,
                [provider(Kind::Ntfy, "bob-topic-1")]
            );
        }

        #[tokio::test]
        async fn a_bad_one_is_refused_and_its_value_is_not_echoed() {
            let (_dir, shared) = store().await;
            let id = add(&shared, "ro", vec![]).await;

            // built by hand, not through `Provider::new`, as a hostile peer
            // would
            let sneaky = Provider::Ntfy {
                topic: "../secret-topic-x".into(),
            };
            let reason = why(set(&shared, &Caller::Local, id, vec![sneaky]).await);
            assert!(!reason.contains("secret-topic-x"), "{reason:?}");
            assert!(providers_of(&shared, id).await.is_empty());

            let twice = vec![
                provider(Kind::Email, "a@example.com"),
                provider(Kind::Email, "b@example.com"),
            ];
            let reason = why(set(&shared, &Caller::Local, id, twice).await);
            assert!(reason.contains("more than one email"), "{reason:?}");
            assert!(providers_of(&shared, id).await.is_empty());
        }

        #[tokio::test]
        async fn a_new_account_is_checked_too() {
            let (_dir, shared) = store().await;
            let bad = Provider::Slack {
                user_id: "nope".into(),
            };
            let reason = why(local(&shared, new_account("ro", vec![bad])).await);
            assert!(reason.contains("invalid slack provider"), "{reason}");

            let twice = vec![
                provider(Kind::Email, "a@example.com"),
                provider(Kind::Email, "b@example.com"),
            ];
            let reason = why(local(&shared, new_account("ro", twice)).await);
            assert!(reason.contains("more than one email"), "{reason}");
        }

        #[tokio::test]
        async fn an_unknown_account_is_refused() {
            let (_dir, shared) = store().await;
            let nobody = AccountId::generate();
            let email = vec![provider(Kind::Email, "a@example.com")];
            assert!(set(&shared, &Caller::Local, nobody, email).await.is_err());
            assert!(unset(&shared, nobody, vec![Kind::Email]).await.is_err());
        }

        #[tokio::test]
        async fn only_administration_may_change_them() {
            let (_dir, shared) = store().await;
            let id = add(&shared, "ro", vec![]).await;
            let email = vec![provider(Kind::Email, "a@example.com")];
            for caller in [&anonymous(), &Caller::Server] {
                assert_denied(set(&shared, caller, id, email.clone()).await);
            }
            assert!(providers_of(&shared, id).await.is_empty());
        }

        #[tokio::test]
        async fn the_audit_log_names_the_kinds_and_never_the_addresses() {
            let (_dir, shared) = store().await;
            let address = "audit-canary-7f3a9c@example.com";
            let topic = "audit-canary-topic-7f3a9c";
            let id = add(&shared, "ro", vec![provider(Kind::Email, address)]).await;
            set(
                &shared,
                &Caller::Local,
                id,
                vec![provider(Kind::Ntfy, topic)],
            )
            .await
            .unwrap();

            let log = audit_log::read_for_tests();
            assert!(log.contains(r#""method":"Account.AddProviders""#));
            assert!(log.contains(r#""providers":"ntfy""#));
            assert!(log.contains(r#""providers":"email""#));
            assert!(
                !log.contains("audit-canary"),
                "an address reached the audit log"
            );
        }
    }
}
