use std::{collections::BTreeMap, os::fd::AsFd as _, path::PathBuf, sync::Arc, time::Duration};

use access_control::{Permission, config::Rule, set_perms};
use api::{
    AccountId, RequestId, Role,
    privileged::{Open, Refusal, Request, Response, UnixUser, manage},
    role::{Diagnostics, Template},
    rpc::Call,
    session::SessionId,
    term::Size,
};
use audit_log::AuditResult;
use cgroups::interface::v2::Cgroup;
use log::{error, info, warn};
use tokio::{net::UnixListener, sync::Mutex};

use crate::{
    Error, Result, diagnose,
    filters::Filters,
    removal, rolefile,
    sandbox::{self, Layers, probe::Host, quota},
    session::{self, Plan},
    users::{self, Policy},
};

pub struct Config {
    pub roles_dir: PathBuf,
    /// Who must own the role files, root.
    pub role_owner_uid: u32,
    pub policy: Policy,
    /// Only this user (`ashd`) and root may talk to us.
    pub ashd_uid: u32,
    /// How long the home of a removed user is kept.
    pub retention: Duration,
    /// The program started as the sandbox helper: `ash-priv` itself.
    pub helper: PathBuf,
    /// What the host's kernel gives, asked once at start.
    pub host: Host,
}

/// Which socket a connection arrived on, and with it what it may ask for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Peer {
    /// `ashd`: open sessions.
    Ashd(u32),
    /// `authd`: remove accounts and roles.
    Authd(u32),
}

impl Peer {
    fn uid(self) -> u32 {
        match self {
            Peer::Ashd(uid) | Peer::Authd(uid) => uid,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Peer::Ashd(_) => "ashd",
            Peer::Authd(_) => "authd",
        }
    }
}

/// `ash-priv`'s end of a connection: it receives requests and sends responses.
type Channel = ipc::Channel<Response, Request>;

pub struct Server {
    config: Config,
    filters: Mutex<Filters>,
}

/// What stays alive for as long as a session runs, and is undone when it
/// ends, whatever the reason.
struct Confinement {
    cgroup: Cgroup<'static>,
    server: Arc<Server>,
}

impl Drop for Confinement {
    fn drop(&mut self) {
        // Everything in the cgroup is killed when it is removed.
        let name = self.cgroup.name().to_owned();
        if let Ok(mut filters) = self.server.filters.try_lock() {
            filters.detach(&name);
        } else {
            let server = self.server.clone();
            tokio::spawn(async move { server.filters.lock().await.detach(&name) });
        }
    }
}

/// What a removal request covers.
enum Removal {
    Account(AccountId),
    Role(Role),
    AccountRole(AccountId, Role),
}

impl Removal {
    /// The audit event and detail, or a refusal if a role is not valid.
    fn validate(&self) -> Result<(&'static str, Vec<(&'static str, String)>)> {
        let role = |role: &Role| {
            role.is_valid()
                .then(|| role.to_string())
                .ok_or_else(|| Error::InvalidRole(role.clone()))
        };
        Ok(match self {
            Removal::Account(a) => ("account.remove", vec![("account", a.to_string())]),
            Removal::Role(r) => ("role.remove", vec![("role", role(r)?)]),
            Removal::AccountRole(a, r) => (
                "account.remove_role",
                vec![("account", a.to_string()), ("role", role(r)?)],
            ),
        })
    }

    /// Only call after [`Removal::validate`].
    fn matches(&self, user: &removal::Managed) -> bool {
        match self {
            Removal::Account(a) => *a == user.account,
            Removal::Role(r) => *r == user.role,
            Removal::AccountRole(a, r) => *a == user.account && *r == user.role,
        }
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// The validated form of [`Open`].
#[derive(Debug, Eq, PartialEq)]
pub struct Validated {
    pub request_id: RequestId,
    pub account: AccountId,
    pub role: Role,
    pub session: SessionId,
    pub size: Size,
}

/// Re-checks everything `ashd` sent, it is not trusted to have done so. The
/// ids can not be malformed, they are numbers, the role is a string.
pub fn validate(open: Open) -> Result<Validated> {
    if !open.role.is_valid() {
        return Err(Error::InvalidRole(open.role));
    }
    Ok(Validated {
        request_id: open.request_id,
        account: open.account_id,
        role: open.role,
        session: open.session_id,
        size: open.size.clamped(),
    })
}

impl Server {
    pub fn new(config: Config, filters: Filters) -> Arc<Self> {
        Arc::new(Self {
            config,
            filters: Mutex::new(filters),
        })
    }

    /// Serves `listener`. Only `peer` (and root) may connect.
    pub async fn serve(self: Arc<Self>, listener: UnixListener, peer: Peer) -> anyhow::Result<()> {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(conn) => conn,
                Err(err) => {
                    error!("accept failed: {err}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            match stream.peer_cred() {
                Ok(cred) if cred.uid() == 0 || cred.uid() == peer.uid() => {}
                Ok(cred) => {
                    warn!("refused peer with uid {}", cred.uid());
                    continue;
                }
                Err(err) => {
                    warn!("unable to read peer credentials: {err}");
                    continue;
                }
            }
            let server = self.clone();
            tokio::spawn(async move { server.connection(stream, peer).await });
        }
    }

    async fn connection(self: Arc<Self>, stream: tokio::net::UnixStream, peer: Peer) {
        let mut channel = Channel::new(stream);
        let request = match channel.recv().await {
            Ok((request, _)) => request,
            Err(err) => {
                warn!("bad request: {err}");
                return;
            }
        };
        let result = match (request, peer) {
            (Request::Open(open), Peer::Ashd(_)) => self.clone().open(open, &mut channel).await,
            (Request::Manage(call), Peer::Authd(_)) => {
                let response = Response::Manage(self.manage(call).await);
                let _ = channel.send(&response, None).await;
                Ok(())
            }
            _ => Err(Error::NotAllowed(peer)),
        };
        if let Err(err) = result {
            warn!("{} request failed: {err}", peer.name());
            let _ = channel.send(&Response::Refused(err.refusal()), None).await;
        }
    }

    /// Answers one call of `authd`. A failure is the refusal inside the answer
    /// to that call.
    async fn manage(self: Arc<Self>, call: manage::Request) -> manage::Response {
        use manage::Request as Ask;
        fn answer<T: Call<Response = manage::Response, Error = Refusal>>(
            result: Result<T::Reply>,
        ) -> manage::Response {
            T::respond(result.map_err(|err| {
                warn!("{} failed: {err}", T::NAME);
                err.refusal()
            }))
        }
        match call {
            Ask::RemoveAccount(c) => answer::<manage::RemoveAccount>(
                self.remove(c.request_id, Removal::Account(c.account_id))
                    .await,
            ),
            Ask::RemoveRole(c) => {
                answer::<manage::RemoveRole>(self.remove(c.request_id, Removal::Role(c.role)).await)
            }
            Ask::RemoveAccountRole(c) => answer::<manage::RemoveAccountRole>(
                self.remove(c.request_id, Removal::AccountRole(c.account_id, c.role))
                    .await,
            ),
            Ask::DefineRole(c) => answer::<manage::DefineRole>(
                self.define_role(c.request_id, c.role, c.template).await,
            ),
            Ask::ReadRole(c) => answer::<manage::ReadRole>(self.read_role(c.role).await),
            Ask::CheckRole(c) => {
                answer::<manage::CheckRole>(Self::check_role(c.role, c.template).await)
            }
        }
    }

    async fn open(self: Arc<Self>, open: Open, channel: &mut Channel) -> Result<()> {
        let v = validate(open)?;
        let who = vec![
            ("account", v.account.to_string()),
            ("role", v.role.to_string()),
            ("session", v.session.to_string()),
        ];
        // Nothing is created before this is on record.
        audit(
            &v.request_id,
            Kind::Open,
            "session.open",
            "ashd",
            AuditResult::NotApplicable,
            who.clone(),
        )?;

        match self.clone().start(&v).await {
            Ok((spawned, confinement, user, sandbox)) => {
                let mut detail = who;
                detail.push(("user", user));
                detail.push(("pid", spawned.pid.to_string()));
                // what the shell is boxed in with, and what this role is not
                detail.push(("sandbox", sandbox));
                audit(
                    &v.request_id,
                    Kind::Open,
                    "session.open",
                    "ashd",
                    AuditResult::Success,
                    detail,
                )?;
                self.run(channel, spawned, confinement, &v).await;
                Ok(())
            }
            Err(err) => {
                let mut detail = who;
                detail.push(("reason", err.to_string()));
                let _ = audit(
                    &v.request_id,
                    Kind::Open,
                    "session.open",
                    "ashd",
                    AuditResult::Failure,
                    detail,
                );
                Err(err)
            }
        }
    }

    async fn remove(
        self: Arc<Self>,
        request_id: RequestId,
        what: Removal,
    ) -> Result<Vec<UnixUser>> {
        let (event, detail) = what.validate()?;
        let record = |result, extra: Vec<(&str, String)>| {
            audit(
                &request_id,
                Kind::Remove,
                event,
                "authd",
                result,
                detail.iter().cloned().chain(extra),
            )
        };
        record(AuditResult::NotApplicable, vec![])?;

        let policy = self.config.policy.clone();
        let roles_dir = self.config.roles_dir.clone();
        let done = tokio::task::spawn_blocking(move || -> Result<Vec<UnixUser>> {
            // The definition goes first: a role that is gone must not come
            // back with its old policy when the name is used again.
            if let Removal::Role(role) = &what {
                rolefile::delete(&roles_dir, role)?;
            }
            let mut locked = vec![];
            for user in removal::managed_users(&policy)? {
                if what.matches(&user) {
                    removal::remove_user(&policy, &user, now())?;
                    locked.push(UnixUser::from(user.name));
                }
            }
            Ok(locked)
        })
        .await?;

        match done {
            Ok(users) => {
                let names: Vec<_> = users.iter().map(ToString::to_string).collect();
                record(AuditResult::Success, vec![("users", names.join(","))])?;
                Ok(users)
            }
            Err(err) => {
                let _ = record(AuditResult::Failure, vec![("reason", err.to_string())]);
                Err(err)
            }
        }
    }

    /// Writes the definition of a role, if it is a valid one.
    async fn define_role(
        &self,
        request_id: RequestId,
        role: Role,
        template: Template,
    ) -> Result<()> {
        if !role.is_valid() {
            return Err(Error::InvalidRole(role));
        }
        let who = [
            ("role", role.to_string()),
            ("bytes", template.len().to_string()),
        ];
        let record = |result, extra: Vec<(&str, String)>| {
            audit(
                &request_id,
                Kind::Change,
                "role.define",
                "authd",
                result,
                who.iter().cloned().chain(extra),
            )
        };
        record(AuditResult::NotApplicable, vec![])?;

        let dir = self.config.roles_dir.clone();
        let done =
            tokio::task::spawn_blocking(move || rolefile::define(&dir, &role, &template)).await?;
        match done {
            Ok(()) => {
                record(AuditResult::Success, vec![])?;
                Ok(())
            }
            Err(err) => {
                let _ = record(AuditResult::Failure, vec![("reason", err.to_string())]);
                Err(err)
            }
        }
    }

    /// Hands back the definition of a role, if its file is a trusted one.
    /// Changes nothing, so there is nothing to put on record here.
    async fn read_role(&self, role: Role) -> Result<Template> {
        let (dir, owner) = (self.config.roles_dir.clone(), self.config.role_owner_uid);
        let template =
            tokio::task::spawn_blocking(move || rolefile::read_text(&dir, &role, owner)).await??;
        template.try_into().map_err(|_| Error::RoleTooLarge)
    }

    /// Says what is wrong with a definition, without storing it. This is the
    /// same judgement `define_role` would pass, so an editor can show it live.
    async fn check_role(role: Role, template: Template) -> Result<Diagnostics> {
        if !role.is_valid() {
            return Err(Error::InvalidRole(role));
        }
        tokio::task::spawn_blocking(move || match std::str::from_utf8(&template) {
            Ok(text) => Ok(diagnose::diagnose(text, &role)),
            Err(_) => Err(Error::RoleNotUtf8),
        })
        .await?
    }

    /// Deletes the users whose retention has run out, once an hour.
    pub async fn purge_loop(self: Arc<Self>) {
        loop {
            let (policy, roles, retention) = (
                self.config.policy.clone(),
                self.config.roles_dir.clone(),
                self.config.retention,
            );
            let purged = tokio::task::spawn_blocking(move || {
                removal::purge_due(&policy, &roles, retention, now())
            })
            .await;
            match purged {
                Ok(Ok(users)) => {
                    for user in users {
                        info!("purged {user}");
                        let _ = audit(
                            None,
                            Kind::Admin,
                            "user.purge",
                            "ash-priv",
                            AuditResult::Success,
                            [("user", user)],
                        );
                    }
                }
                Ok(Err(err)) => warn!("purge failed: {err}"),
                Err(err) => warn!("purge task failed: {err}"),
            }
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    }

    async fn start(
        self: Arc<Self>,
        v: &Validated,
    ) -> Result<(session::Spawned, Confinement, String, String)> {
        let config = &self.config;
        let role = rolefile::load(&config.roles_dir, &v.role, config.role_owner_uid)?;

        let policy = config.policy.clone();
        let (account, role_name, shell) = (v.account, v.role.clone(), role.shell.clone());
        let identity = tokio::task::spawn_blocking(move || {
            users::ensure_user(&policy, account, &role_name, &shell)
        })
        .await??;
        let switch = users::check_switch(&config.policy, &identity)?;

        let acl = role.acl.clone();
        tokio::task::spawn_blocking(move || apply_acl(&acl.rules)).await??;

        let cgroup = Cgroup::build(&format!("ash-{}", v.session), &role.cgroup)?;
        let confinement = Confinement {
            cgroup,
            server: self.clone(),
        };
        self.filters
            .lock()
            .await
            .attach(&confinement.cgroup, &role.ebpf.network)?;

        // the disk quota is the one layer that is a limit and not the helper's
        // work: enforced here, or the session is refused
        let quota_set = match role.sandbox.disk.quota {
            Some(limit) => {
                let (home_base, uid, bytes) = (
                    config.policy.home_base.clone(),
                    switch.0.as_raw(),
                    limit.bytes(),
                );
                tokio::task::spawn_blocking(move || -> Result<()> {
                    let mount = quota::filesystem(&home_base)?;
                    quota::check(&mount)?;
                    quota::set(&mount, uid, bytes)
                })
                .await??;
                Some(limit.bytes())
            }
            None => None,
        };

        let layers = Layers::for_role(&role.sandbox, &identity.home);
        let mut sandbox_summary = layers.summary(config.host.landlock_abi, &role.sandbox);
        if let Some(bytes) = quota_set {
            sandbox_summary.push_str(&format!(",quota:{bytes}"));
        }
        for path in sandbox::landlock::unreachable(
            role.acl.rules.iter().map(|rule| rule.path.as_str()),
            layers
                .landlock
                .as_ref()
                .unwrap_or(&sandbox::landlock::Plan::default()),
        ) {
            if layers.landlock.is_some() {
                warn!(
                    "role {}: the ACL on {path} is under no Landlock rule, the ceiling will deny it",
                    v.role
                );
            }
        }

        let plan = Plan {
            user: identity.name.clone(),
            shell: role.shell,
            home: identity.home.clone(),
            switch: Some(switch),
            size: v.size,
            cgroup_procs: Some(confinement.cgroup.path().join("cgroup.procs")),
            layers,
            helper: config.helper.clone(),
        };
        let spawned = session::spawn(&plan).await?;
        Ok((spawned, confinement, identity.name, sandbox_summary))
    }

    /// Hands the terminal to `ashd`, then holds the session until the shell
    /// exits or `ashd` lets go of the connection.
    async fn run(
        &self,
        channel: &mut Channel,
        mut spawned: session::Spawned,
        confinement: Confinement,
        v: &Validated,
    ) {
        let opened = Response::Opened { pid: spawned.pid };
        if let Err(err) = channel.send(&opened, Some(spawned.master.as_fd())).await {
            error!(
                "session {}: unable to hand over the terminal: {err}",
                v.session
            );
            return;
        }
        // The terminal is ashd's now.
        drop(spawned.master);

        let mut killed_by = None;
        let status = tokio::select! {
            status = spawned.child.wait() => {
                use std::os::unix::process::ExitStatusExt as _;
                let status = status.ok().map(|s| {
                    killed_by = s.signal();
                    s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(0))
                }).unwrap_or(-1);
                let _ = channel.send(&Response::Exited { status }, None).await;
                Some(status)
            }
            // ashd never writes again: anything here, EOF included, means the
            // lease is over.
            _ = channel.recv() => None,
        };
        info!("session {} ended ({status:?})", v.session);

        // The one signal the sandbox sends is `SIGSYS`: a syscall the filter
        // kills for (`bpf`, `kexec`, module loading). `exit 159` is not it, a
        // plain exit code has no signal. No syscall name: naming it would need
        // the audit netlink or a user-space supervisor.
        if killed_by == Some(libc::SIGSYS) {
            warn!(
                "session {}: the shell was killed by the seccomp filter",
                v.session
            );
            let _ = audit(
                &v.request_id,
                Kind::Violation,
                "sandbox.violation",
                "ash-priv",
                AuditResult::Denied,
                [
                    ("session", v.session.to_string()),
                    ("account", v.account.to_string()),
                    ("role", v.role.to_string()),
                    ("layer", "seccomp".to_owned()),
                ],
            );
        }

        // Kill whatever is left, then undo the confinement.
        let _ = spawned.child.start_kill();
        drop(confinement);
        let _ = audit(
            &v.request_id,
            Kind::Close,
            "session.close",
            "ashd",
            AuditResult::Success,
            [
                ("session", v.session.to_string()),
                (
                    "status",
                    status.map_or("lease dropped".to_owned(), |s| s.to_string()),
                ),
            ],
        );
    }
}

/// What an audit record is about.
#[derive(Clone, Copy)]
enum Kind {
    Open,
    Close,
    Remove,
    Change,
    Admin,
    /// The sandbox refused something the shell did.
    Violation,
}

/// Writes one audit record, and fails if the audit log is, or has become,
/// unhealthy. An action that is about to happen and has no result yet is
/// [`AuditResult::NotApplicable`]. `detail` holds identifiers, never secrets.
fn audit<'a>(
    request_id: impl Into<Option<&'a RequestId>>,
    kind: Kind,
    method: &str,
    principal: &str,
    result: AuditResult,
    detail: impl IntoIterator<Item = (&'a str, String)>,
) -> Result<()> {
    let correlation_id = request_id.into().map(ToString::to_string);
    let params = serde_json::json!(detail.into_iter().collect::<BTreeMap<_, _>>());
    macro_rules! emit {
        ($event:ident) => {
            match correlation_id.as_deref() {
                Some(id) => audit_log::audit!(
                    $event,
                    result,
                    principal = principal,
                    method = method,
                    correlation_id = id,
                    params = params
                ),
                None => audit_log::audit!(
                    $event,
                    result,
                    principal = principal,
                    method = method,
                    params = params
                ),
            }
        };
    }
    Ok(match kind {
        Kind::Open => emit!(ConnectionEstablished),
        Kind::Close => emit!(ConnectionClosed),
        Kind::Remove | Kind::Change => emit!(ConfigurationChange),
        Kind::Violation => emit!(AuthorizationCheck),
        Kind::Admin => emit!(AdminAction),
    }?)
}

/// Applies the role's ACL rules. A rule that is invalid or fails is an
/// error, never skipped.
fn apply_acl(rules: &[Rule]) -> Result<()> {
    for Rule { path, permissions } in rules {
        let permissions = permissions
            .iter()
            .map(|p| Permission::try_from(p.clone()))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|source| Error::InvalidAclRule {
                path: path.clone(),
                source,
            })?;
        set_perms(path, None, permissions).map_err(|source| Error::Acl {
            path: path.clone(),
            source,
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(account: u128, role: &str, session: u128) -> Open {
        Open {
            request_id: RequestId::from(1u128),
            account_id: AccountId::from(account),
            role: Role::from(role),
            session_id: SessionId::from(session.to_be_bytes()),
            size: Size { rows: 24, cols: 80 },
        }
    }

    #[test]
    fn valid_requests_pass_unchanged() {
        let v = validate(open(7, "ro", 9)).unwrap();
        assert_eq!(v.account, AccountId::from(7u128));
        assert_eq!(v.session, SessionId::from(9u128.to_be_bytes()));
        assert_eq!(v.role, Role::from("ro"));
    }

    #[test]
    fn hostile_roles_are_refused() {
        for role in ["../ro", "RO", "", "a b", &"a".repeat(25)] {
            assert!(
                matches!(validate(open(7, role, 9)), Err(Error::InvalidRole(_))),
                "{role:?}"
            );
        }
    }

    fn managed(account: u128, role: &str) -> removal::Managed {
        removal::Managed {
            name: "ash-x".into(),
            uid: 500_001,
            account: AccountId::from(account),
            role: role.into(),
        }
    }

    #[test]
    fn removals_match_exactly_what_they_name() {
        let user = managed(7, "ro");
        let account = |n: u128| AccountId::from(n);
        assert!(Removal::Account(account(7)).matches(&user));
        assert!(!Removal::Account(account(8)).matches(&user));
        assert!(Removal::Role("ro".into()).matches(&user));
        assert!(!Removal::Role("r".into()).matches(&user));
        assert!(Removal::AccountRole(account(7), "ro".into()).matches(&user));
        assert!(!Removal::AccountRole(account(7), "dev".into()).matches(&user));
        assert!(!Removal::AccountRole(account(8), "ro".into()).matches(&user));
    }

    #[test]
    fn hostile_removals_are_refused() {
        for removal in [
            Removal::Role("../ro".into()),
            Removal::Role("RO".into()),
            Removal::AccountRole(AccountId::from(7u128), "a b".into()),
        ] {
            assert!(matches!(removal.validate(), Err(Error::InvalidRole(_))));
        }
        assert!(Removal::Role("ro".into()).validate().is_ok());
    }

    #[test]
    fn terminal_size_is_bounded() {
        let mut o = open(7, "ro", 9);
        o.size = Size {
            rows: 0,
            cols: u16::MAX,
        };
        let v = validate(o).unwrap();
        assert_eq!(
            v.size,
            Size {
                rows: 1,
                cols: 1000
            }
        );
    }

    #[test]
    fn the_request_id_is_on_the_audit_record() {
        audit_log::init(&Default::default()).unwrap();
        let id = RequestId::from(0xabcd_u128);
        audit(
            &id,
            Kind::Remove,
            "role.remove",
            "authd",
            AuditResult::Success,
            [("role", "rid-canary-1".to_owned())],
        )
        .unwrap();
        let log = audit_log::read_for_tests();
        let line = log.lines().find(|l| l.contains("rid-canary-1")).unwrap();
        assert!(
            line.contains(&format!(r#""correlation_id":"{id}""#)),
            "{line}"
        );
    }

    #[test]
    fn only_what_is_safe_is_shown() {
        use api::privileged::Refusal;
        assert_eq!(
            Error::InvalidRole("x".into()).refusal(),
            Refusal::InvalidRole
        );
        assert_eq!(
            Error::NotAllowed(Peer::Ashd(1)).refusal(),
            Refusal::NotAllowed
        );
        // paths, commands and ids stay in the log
        assert_eq!(Error::Survivors(500_000).refusal(), Refusal::Internal);
        assert_eq!(Error::NoFreeUid.refusal(), Refusal::Internal);
    }
}
