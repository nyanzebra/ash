use std::{path::PathBuf, sync::Arc, time::Duration};

use access_control::{Permission, config::Rule, set_perms};
use api::{Role, identity::parse_id};
use audit::{Audit, Outcome};
use cgroups::interface::v2::Cgroup;
use log::{error, info, warn};
use priv_api::{Open, Request, Response, read_frame, write_frame};
use tokio::{net::UnixListener, net::UnixStream, sync::Mutex};

use crate::{
    Error, Result,
    filters::Filters,
    removal, rolefile,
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

    fn name(self) -> &'static str {
        match self {
            Peer::Ashd(_) => "ashd",
            Peer::Authd(_) => "authd",
        }
    }
}

pub struct Server {
    config: Config,
    filters: Mutex<Filters>,
    audit: Audit,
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

/// What a removal request covers, canonicalised.
enum Removal {
    Account(String),
    Role(String),
    AccountRole(String, String),
}

impl Removal {
    /// The audit event and detail, or a refusal if an id is not valid.
    fn validate(&self) -> Result<(&'static str, Vec<(&'static str, String)>)> {
        let account = |id: &str| {
            parse_id(id)
                .map(|i| i.to_string())
                .ok_or_else(|| Error::Refused("invalid account".to_owned()))
        };
        let role = |role: &str| {
            Role::from(role.to_owned())
                .is_valid()
                .then(|| role.to_owned())
                .ok_or_else(|| Error::Refused("invalid role".to_owned()))
        };
        Ok(match self {
            Removal::Account(a) => ("account.remove", vec![("account", account(a)?)]),
            Removal::Role(r) => ("role.remove", vec![("role", role(r)?)]),
            Removal::AccountRole(a, r) => (
                "account.remove_role",
                vec![("account", account(a)?), ("role", role(r)?)],
            ),
        })
    }

    /// Only call after [`Removal::validate`].
    fn matches(&self, user: &removal::Managed) -> bool {
        let canonical = |id: &str| parse_id(id).map(|i| i.to_string());
        match self {
            Removal::Account(a) => canonical(a).as_deref() == Some(&user.account),
            Removal::Role(r) => *r == user.role,
            Removal::AccountRole(a, r) => {
                canonical(a).as_deref() == Some(&user.account) && *r == user.role
            }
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
    pub account: String,
    pub role: Role,
    pub session: String,
    pub rows: u16,
    pub cols: u16,
}

/// Re-checks everything `ashd` sent, it is not trusted to have done so.
pub fn validate(open: &Open) -> Result<Validated> {
    let id = |what: &str, value: &str| {
        parse_id(value)
            .map(|id| id.to_string())
            .ok_or_else(|| Error::Refused(format!("invalid {what}")))
    };
    let role = Role::from(open.role.clone());
    if !role.is_valid() {
        return Err(Error::Refused("invalid role".to_owned()));
    }
    // Canonical forms, so "007" and "7" are the same account.
    let account = id("account", &open.account_id)?;
    let session = id("session", &open.session_id)?;
    Ok(Validated {
        account,
        role,
        session,
        rows: open.rows.clamp(1, 1000),
        cols: open.cols.clamp(1, 1000),
    })
}

impl Server {
    pub fn new(config: Config, filters: Filters, audit: Audit) -> Arc<Self> {
        Arc::new(Self {
            config,
            filters: Mutex::new(filters),
            audit,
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

    async fn connection(self: Arc<Self>, mut stream: UnixStream, peer: Peer) {
        let request = match read_frame::<Request>(&mut stream).await {
            Ok((request, _)) => request,
            Err(err) => {
                warn!("bad request: {err}");
                return;
            }
        };
        let result = match (request, peer) {
            (Request::Open(open), Peer::Ashd(_)) => self.clone().open(open, &mut stream).await,
            (Request::RemoveAccount { account_id }, Peer::Authd(_)) => {
                self.remove(&mut stream, Removal::Account(account_id)).await
            }
            (Request::RemoveRole { role }, Peer::Authd(_)) => {
                self.remove(&mut stream, Removal::Role(role)).await
            }
            (Request::RemoveAccountRole { account_id, role }, Peer::Authd(_)) => {
                self.remove(&mut stream, Removal::AccountRole(account_id, role))
                    .await
            }
            _ => Err(Error::Refused(format!(
                "not allowed on the {} socket",
                peer.name()
            ))),
        };
        match result {
            Ok(()) => {}
            Err(err) => {
                let reason = match &err {
                    Error::Refused(reason) => reason.clone(),
                    other => {
                        error!("session failed: {other}");
                        "internal error".to_owned()
                    }
                };
                let _ = write_frame(&mut stream, &Response::Error { reason }, None).await;
            }
        }
    }

    fn audit(&self, outcome: Outcome, detail: Vec<(&str, String)>) -> Result<()> {
        self.audit
            .record("session.open", outcome, "ashd", audit::detail(detail))
            .map(|_| ())
            .map_err(|e| Error::Other(format!("audit: {e}")))
    }

    async fn open(self: Arc<Self>, open: Open, stream: &mut UnixStream) -> Result<()> {
        let v = validate(&open)?;
        let who = vec![
            ("account", v.account.clone()),
            ("role", v.role.to_string()),
            ("session", v.session.clone()),
        ];
        // Nothing is created before this is on record.
        self.audit(Outcome::Attempt, who.clone())?;

        match self.clone().start(&v).await {
            Ok((spawned, confinement, user)) => {
                let mut detail = who;
                detail.push(("user", user));
                detail.push(("pid", spawned.pid.to_string()));
                self.audit(Outcome::Ok, detail)?;
                self.run(stream, spawned, confinement, &v).await;
                Ok(())
            }
            Err(err) => {
                let mut detail = who;
                detail.push(("reason", err.to_string()));
                let _ = self.audit(Outcome::Error, detail);
                Err(err)
            }
        }
    }

    async fn remove(self: Arc<Self>, stream: &mut UnixStream, what: Removal) -> Result<()> {
        let (event, detail) = what.validate()?;
        let record = |outcome, extra: Vec<(&str, String)>| {
            let detail = detail.iter().cloned().chain(extra);
            self.audit
                .record(event, outcome, "authd", audit::detail(detail))
                .map(|_| ())
                .map_err(|e| Error::Other(format!("audit: {e}")))
        };
        record(Outcome::Attempt, vec![])?;

        let policy = self.config.policy.clone();
        let done = tokio::task::spawn_blocking(move || -> Result<Vec<String>> {
            let mut locked = vec![];
            for user in removal::managed_users(&policy)? {
                if what.matches(&user) {
                    removal::remove_user(&policy, &user, now())?;
                    locked.push(user.name);
                }
            }
            Ok(locked)
        })
        .await
        .map_err(|e| Error::Other(e.to_string()))?;

        match done {
            Ok(users) => {
                record(Outcome::Ok, vec![("users", users.join(","))])?;
                let _ = write_frame(stream, &Response::Removed { users }, None).await;
                Ok(())
            }
            Err(err) => {
                let _ = record(Outcome::Error, vec![("reason", err.to_string())]);
                Err(err)
            }
        }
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
                        let _ = self.audit.record(
                            "user.purge",
                            Outcome::Ok,
                            "ash-priv",
                            audit::detail([("user", user)]),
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
    ) -> Result<(session::Spawned, Confinement, String)> {
        let config = &self.config;
        let role = rolefile::load(&config.roles_dir, &v.role, config.role_owner_uid)?;

        let policy = config.policy.clone();
        let (account, role_name, shell) =
            (v.account.clone(), v.role.to_string(), role.shell.clone());
        let identity = tokio::task::spawn_blocking(move || {
            users::ensure_user(&policy, &account, &role_name, &shell)
        })
        .await
        .map_err(|e| Error::Other(e.to_string()))??;
        let switch = users::check_switch(&config.policy, &identity)?;

        let acl = role.acl.clone();
        tokio::task::spawn_blocking(move || apply_acl(&acl.rules))
            .await
            .map_err(|e| Error::Other(e.to_string()))??;

        let cgroup = Cgroup::build(&format!("ash-{}", v.session), &role.cgroup)
            .map_err(|e| Error::Other(format!("cgroup: {e}")))?;
        let confinement = Confinement {
            cgroup,
            server: self.clone(),
        };
        self.filters
            .lock()
            .await
            .attach(&confinement.cgroup, &role.ebpf.network.denied_addresses.0)?;

        let plan = Plan {
            user: identity.name.clone(),
            shell: role.shell,
            home: identity.home.clone(),
            switch: Some(switch),
            rows: v.rows,
            cols: v.cols,
            cgroup_procs: Some(confinement.cgroup.path().join("cgroup.procs")),
        };
        let spawned = session::spawn(&plan)?;
        Ok((spawned, confinement, identity.name))
    }

    /// Hands the terminal to `ashd`, then holds the session until the shell
    /// exits or `ashd` lets go of the connection.
    async fn run(
        &self,
        stream: &mut UnixStream,
        mut spawned: session::Spawned,
        confinement: Confinement,
        v: &Validated,
    ) {
        use std::os::fd::AsRawFd as _;

        let opened = Response::Opened { pid: spawned.pid };
        if let Err(err) = write_frame(stream, &opened, Some(spawned.master.as_raw_fd())).await {
            error!(
                "session {}: unable to hand over the terminal: {err}",
                v.session
            );
            return;
        }
        // The terminal is ashd's now.
        drop(spawned.master);

        let mut byte = [0u8; 1];
        let status = tokio::select! {
            status = spawned.child.wait() => {
                let status = status.ok().map(|s| {
                    use std::os::unix::process::ExitStatusExt as _;
                    s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(0))
                }).unwrap_or(-1);
                let _ = write_frame(stream, &Response::Exited { status }, None).await;
                Some(status)
            }
            // ashd never writes again: anything here, EOF included, means the
            // lease is over.
            _ = tokio::io::AsyncReadExt::read(stream, &mut byte) => None,
        };
        info!("session {} ended ({status:?})", v.session);

        // Kill whatever is left, then undo the confinement.
        let _ = spawned.child.start_kill();
        drop(confinement);
        let _ = self.audit.record(
            "session.close",
            Outcome::Ok,
            "ashd",
            audit::detail([
                ("session", v.session.clone()),
                (
                    "status",
                    status.map_or("lease dropped".to_owned(), |s| s.to_string()),
                ),
            ]),
        );
    }
}

/// Applies the role's ACL rules. A rule that is invalid or fails is an
/// error, never skipped.
fn apply_acl(rules: &[Rule]) -> Result<()> {
    for Rule { path, permissions } in rules {
        let permissions = permissions
            .iter()
            .map(|p| Permission::try_from(p.clone()))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| Error::Refused(format!("invalid ACL rule for '{path}': {e}")))?;
        set_perms(path, None, permissions)
            .map_err(|e| Error::Other(format!("ACL for '{path}': {e}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(account: &str, role: &str, session: &str) -> Open {
        Open {
            account_id: account.into(),
            role: role.into(),
            session_id: session.into(),
            rows: 24,
            cols: 80,
        }
    }

    #[test]
    fn valid_requests_are_canonicalised() {
        let v = validate(&open("007", "ro", "9")).unwrap();
        assert_eq!(v.account, "7");
        assert_eq!(v.session, "9");
        assert_eq!(v.role, Role::from("ro"));
    }

    #[test]
    fn hostile_requests_are_refused() {
        for (account, role, session) in [
            ("../../etc", "ro", "9"),
            ("7", "../ro", "9"),
            ("7", "RO", "9"),
            ("7", "ro", "9; rm -rf /"),
            ("", "ro", "9"),
            ("7", "ro", ""),
            ("-1", "ro", "9"),
            ("7", &"a".repeat(25), "9"),
        ] {
            assert!(
                validate(&open(account, role, session)).is_err(),
                "{account:?} {role:?} {session:?}"
            );
        }
    }

    fn managed(account: &str, role: &str) -> removal::Managed {
        removal::Managed {
            name: "ash-x".into(),
            uid: 500_001,
            account: account.into(),
            role: role.into(),
        }
    }

    #[test]
    fn removals_match_exactly_what_they_name() {
        let user = managed("7", "ro");
        assert!(Removal::Account("007".into()).matches(&user));
        assert!(!Removal::Account("8".into()).matches(&user));
        assert!(Removal::Role("ro".into()).matches(&user));
        assert!(!Removal::Role("r".into()).matches(&user));
        assert!(Removal::AccountRole("7".into(), "ro".into()).matches(&user));
        assert!(!Removal::AccountRole("7".into(), "dev".into()).matches(&user));
        assert!(!Removal::AccountRole("8".into(), "ro".into()).matches(&user));
    }

    #[test]
    fn hostile_removals_are_refused() {
        for removal in [
            Removal::Account("../x".into()),
            Removal::Account(String::new()),
            Removal::Role("../ro".into()),
            Removal::Role("RO".into()),
            Removal::AccountRole("7".into(), "a b".into()),
        ] {
            assert!(removal.validate().is_err());
        }
        assert!(Removal::Role("ro".into()).validate().is_ok());
    }

    #[test]
    fn terminal_size_is_bounded() {
        let mut o = open("7", "ro", "9");
        o.rows = 0;
        o.cols = u16::MAX;
        let v = validate(&o).unwrap();
        assert_eq!((v.rows, v.cols), (1, 1000));
    }
}
