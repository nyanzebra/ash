use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, SystemTime},
};

use api::{
    AdminId, Reason, Request, Response, account, admin,
    identity::x509::{self, Subject},
    role, session, token,
};
use audit::{Audit, Outcome};
use broto::{Decode as _, Encode as _};
use futures_util::io::AsyncReadExt as _;
use log::{error, info, warn};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, UnixListener},
    sync::Mutex,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::compat::TokioAsyncReadCompatExt as _;
#[cfg(test)]
use tokio_util::compat::TokioAsyncWriteCompatExt as _;

use crate::{Error, store::Store};

/// Everything a connection needs, shared by all of them.
pub(crate) struct Shared {
    pub(crate) store: Mutex<Store>,
    pub(crate) audit: Audit,
    /// The `ash-priv` socket for removals, if there is an `ash-priv`.
    pub(crate) priv_ash: Option<priv_api::Client>,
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

/// Only redeeming a token needs no credentials, everything else is
/// administration.
fn allowed(caller: &Caller, request: &Request) -> bool {
    match caller {
        Caller::Admin { .. } | Caller::Local => true,
        Caller::Anonymous { .. } => matches!(request, Request::Session(session::Request::Auth(_))),
        Caller::Server => matches!(request, Request::Session(session::Request::Get(_))),
    }
}

/// The error response that matches `request`.
fn fail(request: &Request, reason: Reason) -> Response {
    match request {
        Request::Account(request) => Response::Account(match request {
            account::Request::Add(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                account::Response::AddAck(account::AddAck {
                    correlation_id,
                    result,
                })
            }
            account::Request::AddRoles(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                account::Response::AddRolesAck(account::AddRolesAck {
                    correlation_id,
                    result,
                })
            }
            account::Request::Get(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                account::Response::GetAck(account::GetAck {
                    correlation_id,
                    result,
                })
            }
            account::Request::Remove(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                account::Response::RemoveAck(account::RemoveAck {
                    correlation_id,
                    result,
                })
            }
            account::Request::RemoveRoles(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                account::Response::RemoveRolesAck(account::RemoveRolesAck {
                    correlation_id,
                    result,
                })
            }
        }),
        Request::Role(request) => Response::Role(match request {
            role::Request::Add(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                role::Response::AddAck(role::AddAck {
                    correlation_id,
                    result,
                })
            }
            role::Request::Remove(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                role::Response::RemoveAck(role::RemoveAck {
                    correlation_id,
                    result,
                })
            }
        }),
        Request::Session(request) => Response::Session(match request {
            session::Request::Auth(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                session::Response::AuthAck(session::AuthAck {
                    correlation_id,
                    result,
                })
            }
            session::Request::Get(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                session::Response::GetAck(session::GetAck {
                    correlation_id,
                    result,
                })
            }
            session::Request::Revoke(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                session::Response::RevokeAck(session::RevokeAck {
                    correlation_id,
                    result,
                })
            }
        }),
        Request::Token(token::Request::Generate(r)) => {
            let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
            Response::Token(token::Response::GenerateAck(token::GenerateAck {
                correlation_id,
                result,
            }))
        }
        Request::Admin(request) => Response::Admin(match request {
            admin::Request::Invite(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                admin::Response::InviteAck(admin::InviteAck {
                    correlation_id,
                    result,
                })
            }
            admin::Request::List(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                admin::Response::ListAck(admin::ListAck {
                    correlation_id,
                    result,
                })
            }
            admin::Request::Revoke(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                admin::Response::RevokeAck(admin::RevokeAck {
                    correlation_id,
                    result,
                })
            }
        }),
    }
}

fn reason(err: Error) -> Reason {
    Reason::new(err.to_string())
}

/// A short name for the log, never the content (it may hold tokens).
fn name(request: &Request) -> &'static str {
    match request {
        Request::Account(account::Request::Add(_)) => "Account.Add",
        Request::Account(account::Request::AddRoles(_)) => "Account.AddRoles",
        Request::Account(account::Request::Get(_)) => "Account.Get",
        Request::Account(account::Request::Remove(_)) => "Account.Remove",
        Request::Account(account::Request::RemoveRoles(_)) => "Account.RemoveRoles",
        Request::Role(role::Request::Add(_)) => "Role.Add",
        Request::Role(role::Request::Remove(_)) => "Role.Remove",
        Request::Session(session::Request::Auth(_)) => "Session.Auth",
        Request::Session(session::Request::Get(_)) => "Session.Get",
        Request::Session(session::Request::Revoke(_)) => "Session.Revoke",
        Request::Token(token::Request::Generate(_)) => "Token.Generate",
        Request::Admin(admin::Request::Invite(_)) => "Admin.Invite",
        Request::Admin(admin::Request::List(_)) => "Admin.List",
        Request::Admin(admin::Request::Revoke(_)) => "Admin.Revoke",
    }
}

fn is_read_only(request: &Request) -> bool {
    matches!(
        request,
        Request::Account(account::Request::Get(_))
            | Request::Session(session::Request::Get(_))
            | Request::Admin(admin::Request::List(_))
    )
}

/// Identifiers of what the request is about. Never the token or the CSR.
fn detail_of(request: &Request, caller: &Caller) -> std::collections::BTreeMap<String, String> {
    let mut pairs: Vec<(&str, String)> = vec![];
    match request {
        Request::Account(account::Request::Add(r)) => {
            pairs.push(("email", r.account.email.clone()));
            pairs.push(("roles", join(&r.account.roles)));
        }
        Request::Account(account::Request::AddRoles(r)) => {
            pairs.push(("account", r.account_id.to_string()));
            pairs.push(("roles", join(&r.roles)));
        }
        Request::Account(account::Request::RemoveRoles(r)) => {
            pairs.push(("account", r.account_id.to_string()));
            pairs.push(("roles", join(&r.roles)));
        }
        Request::Account(account::Request::Get(r)) => pairs.push(("account", r.id.to_string())),
        Request::Account(account::Request::Remove(r)) => pairs.push(("account", r.id.to_string())),
        Request::Role(role::Request::Add(r)) => pairs.push(("role", r.role.to_string())),
        Request::Role(role::Request::Remove(r)) => pairs.push(("role", r.role.to_string())),
        Request::Session(session::Request::Get(r)) => {
            pairs.push(("account", r.account_id.to_string()))
        }
        Request::Session(session::Request::Revoke(r)) => {
            pairs.push(("session", r.session_id.to_string()))
        }
        Request::Session(session::Request::Auth(_)) => {}
        Request::Token(token::Request::Generate(r)) => {
            pairs.push(("account", r.account_id.to_string()));
            pairs.push(("role", r.role.to_string()));
            pairs.push(("additional_device", bool::from(r.additional_device).to_string()));
        }
        Request::Admin(admin::Request::Invite(r)) => pairs.push(("handle", r.handle.clone())),
        Request::Admin(admin::Request::Revoke(r)) => pairs.push(("admin", r.id.to_string())),
        Request::Admin(admin::Request::List(_)) => {}
    }
    if let Caller::Anonymous { source: Some(ip) } = caller {
        pairs.push(("source", ip.to_string()));
    }
    audit::detail(pairs)
}

fn join(roles: &[api::Role]) -> String {
    roles
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Whether the response is a success, with the identifiers it produced.
fn outcome_of(response: &Response) -> (Outcome, Vec<(&'static str, String)>) {
    fn out<T>(
        result: &Result<T, api::Reason>,
        ok: impl FnOnce(&T) -> Vec<(&'static str, String)>,
    ) -> (Outcome, Vec<(&'static str, String)>) {
        match result {
            Ok(value) => (Outcome::Ok, ok(value)),
            Err(reason) => (Outcome::Error, vec![("reason", reason.as_ref().to_owned())]),
        }
    }
    fn none<T>(_: &T) -> Vec<(&'static str, String)> {
        vec![]
    }
    match response {
        Response::Account(response) => match response {
            account::Response::AddAck(r) => out(&r.result, |id| vec![("account", id.to_string())]),
            account::Response::AddRolesAck(r) => out(&r.result, none),
            account::Response::GetAck(r) => out(&r.result, none),
            account::Response::RemoveAck(r) => out(&r.result, |s| {
                vec![("revoked_sessions", s.len().to_string())]
            }),
            account::Response::RemoveRolesAck(r) => out(&r.result, |s| {
                vec![("revoked_sessions", s.len().to_string())]
            }),
        },
        Response::Role(response) => match response {
            role::Response::AddAck(r) => out(&r.result, none),
            role::Response::RemoveAck(r) => out(&r.result, |s| {
                vec![("revoked_sessions", s.len().to_string())]
            }),
        },
        Response::Session(response) => match response {
            session::Response::AuthAck(r) => out(&r.result, |s| {
                vec![("session", s.id.to_string()), ("role", s.role.to_string())]
            }),
            session::Response::GetAck(r) => out(&r.result, none),
            session::Response::RevokeAck(r) => out(&r.result, none),
        },
        Response::Token(token::Response::GenerateAck(r)) => out(&r.result, none),
        Response::Admin(response) => match response {
            admin::Response::InviteAck(r) => out(&r.result, none),
            admin::Response::ListAck(r) => out(&r.result, none),
            admin::Response::RevokeAck(r) => out(&r.result, none),
        },
    }
}

/// Answers one request, and writes it to the audit log.
///
/// Requests that change anything are recorded *before* they run, and are
/// refused if that fails, so nothing happens unaudited.
pub(crate) async fn dispatch(shared: &Shared, caller: &Caller, request: Request) -> Response {
    let (event, actor) = (name(&request), caller.label());
    let detail = detail_of(&request, caller);
    let audit = |outcome, detail| {
        shared
            .audit
            .record(event, outcome, &actor, detail)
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
    if !admin_valid || !allowed(caller, &request) {
        warn!("{actor}: {event} refused");
        let mut detail = detail;
        detail.insert("reason".to_owned(), "permission denied".to_owned());
        _ = audit(Outcome::Denied, detail);
        return fail(&request, reason(Error::PermissionDenied));
    }

    let mutating = !is_read_only(&request);
    if mutating && audit(Outcome::Attempt, detail.clone()).is_err() {
        return fail(&request, Reason::new("audit log unavailable".to_owned()));
    }

    info!("{actor}: {event}");
    let removal = removal_of(&request);
    let response = execute(&shared.store, caller, request).await;

    let (outcome, extra) = outcome_of(&response);
    let mut detail = detail;
    detail.extend(extra.into_iter().map(|(k, v)| (k.to_owned(), v)));
    _ = audit(outcome, detail);

    if let (Outcome::Ok, Some(removal)) = (outcome, removal) {
        deprovision(shared, &actor, removal).await;
    }
    response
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

/// What a successful request takes away from the host.
enum Removal {
    Account(String),
    Role(String),
    AccountRoles(String, Vec<String>),
}

fn removal_of(request: &Request) -> Option<Removal> {
    match request {
        Request::Account(account::Request::Remove(r)) => Some(Removal::Account(r.id.to_string())),
        Request::Account(account::Request::RemoveRoles(r)) => Some(Removal::AccountRoles(
            r.account_id.to_string(),
            r.roles.iter().map(|r| r.to_string()).collect(),
        )),
        Request::Role(role::Request::Remove(r)) => Some(Removal::Role(r.role.to_string())),
        _ => None,
    }
}

/// Tells `ash-priv` to lock the Unix users that went with an account or role.
///
/// The certificates are already revoked, so access is gone whatever happens
/// here. A failure is therefore recorded and logged, not returned: it leaves
/// an unreachable user behind, never a way in.
async fn deprovision(shared: &Shared, actor: &str, removal: Removal) {
    let Some(priv_ash) = &shared.priv_ash else {
        return;
    };
    let work = async {
        let mut users = vec![];
        match &removal {
            Removal::Account(id) => users.extend(priv_ash.remove_account(id).await?),
            Removal::Role(role) => users.extend(priv_ash.remove_role(role).await?),
            Removal::AccountRoles(id, roles) => {
                for role in roles {
                    users.extend(priv_ash.remove_account_role(id, role).await?);
                }
            }
        }
        Ok::<_, priv_api::Error>(users)
    };
    let (outcome, detail) = match timeout(PRIV_TIMEOUT, work).await {
        Ok(Ok(users)) => (Outcome::Ok, ("users", users.join(","))),
        Ok(Err(err)) => (Outcome::Error, ("reason", err.to_string())),
        Err(_) => (Outcome::Error, ("reason", "timed out".to_owned())),
    };
    if outcome == Outcome::Error {
        error!("ash-priv could not remove the users: {}", detail.1);
    }
    _ = shared.audit.record(
        "privilege.deprovision",
        outcome,
        actor,
        audit::detail([detail]),
    );
}

const PRIV_TIMEOUT: Duration = Duration::from_secs(30);

async fn execute(store: &Mutex<Store>, caller: &Caller, request: Request) -> Response {
    let mut store = store.lock().await;
    match request {
        Request::Account(request) => Response::Account(match request {
            account::Request::Add(account::Add {
                correlation_id,
                account,
            }) => account::Response::AddAck(account::AddAck {
                correlation_id,
                result: store.upsert_account(account).await.map_err(reason),
            }),
            account::Request::AddRoles(account::AddRoles {
                correlation_id,
                account_id,
                roles,
            }) => account::Response::AddRolesAck(account::AddRolesAck {
                correlation_id,
                result: store
                    .add_account_roles(account_id, &roles)
                    .await
                    .map_err(reason),
            }),
            account::Request::Get(account::Get { correlation_id, id }) => {
                account::Response::GetAck(account::GetAck {
                    correlation_id,
                    result: store.get_account(id).map_err(reason),
                })
            }
            account::Request::Remove(account::Remove { correlation_id, id }) => {
                account::Response::RemoveAck(account::RemoveAck {
                    correlation_id,
                    result: store.remove_account(id).map_err(reason),
                })
            }
            account::Request::RemoveRoles(account::RemoveRoles {
                correlation_id,
                account_id,
                roles,
            }) => account::Response::RemoveRolesAck(account::RemoveRolesAck {
                correlation_id,
                result: store
                    .remove_account_roles(account_id, &roles)
                    .map_err(reason),
            }),
        }),
        Request::Role(request) => Response::Role(match request {
            role::Request::Add(role::Add {
                correlation_id,
                role,
                ..
            }) => role::Response::AddAck(role::AddAck {
                correlation_id,
                result: store.add_role(role).await.map_err(reason),
            }),
            role::Request::Remove(role::Remove {
                correlation_id,
                role,
            }) => role::Response::RemoveAck(role::RemoveAck {
                correlation_id,
                result: store.remove_role(&role).await.map_err(reason),
            }),
        }),
        Request::Session(request) => Response::Session(match request {
            session::Request::Auth(session::Auth {
                correlation_id,
                token,
                public_key,
            }) => {
                let source = match caller {
                    Caller::Anonymous { source } => *source,
                    _ => None,
                };
                session::Response::AuthAck(session::AuthAck {
                    correlation_id,
                    result: store
                        .create_session(token, public_key, source)
                        .map_err(reason),
                })
            }
            session::Request::Get(session::Get {
                correlation_id,
                account_id,
            }) => session::Response::GetAck(session::GetAck {
                correlation_id,
                // No sessions is an answer, not an error.
                result: Ok(store.get_sessions(account_id).unwrap_or_default()),
            }),
            session::Request::Revoke(session::Revoke {
                correlation_id,
                session_id,
            }) => session::Response::RevokeAck(session::RevokeAck {
                correlation_id,
                result: store.revoke_session(session_id).map_err(reason),
            }),
        }),
        Request::Token(token::Request::Generate(token::Generate {
            correlation_id,
            account_id,
            role,
            ttl,
            additional_device,
        })) => Response::Token(token::Response::GenerateAck(token::GenerateAck {
            correlation_id,
            result: store
                .generate_token_for_account(account_id, role, ttl, additional_device.into())
                .map_err(reason),
        })),
        Request::Admin(request) => Response::Admin(match request {
            admin::Request::Invite(admin::Invite {
                correlation_id,
                handle,
            }) => admin::Response::InviteAck(admin::InviteAck {
                correlation_id,
                result: store.invite_admin(&handle).map_err(reason),
            }),
            admin::Request::List(admin::List { correlation_id }) => {
                admin::Response::ListAck(admin::ListAck {
                    correlation_id,
                    result: store.list_admins().map_err(reason),
                })
            }
            admin::Request::Revoke(admin::Revoke { correlation_id, id }) => {
                // Only the local root can remove the last admin.
                let force = matches!(caller, Caller::Local);
                admin::Response::RevokeAck(admin::RevokeAck {
                    correlation_id,
                    result: store.revoke_admin(id, force).map_err(reason),
                })
            }
        }),
    }
}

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

        let response = dispatch(&shared, &caller, Request::from(request)).await;
        api::wire::Response::from(response).encode(&mut writer).await?;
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
fn caller_from_chain<C: AsRef<[u8]>>(chain: Option<&[C]>, source: IpAddr) -> Caller {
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
    use std::sync::Once;

    use api::{AccountId, CorrelationId, PublicKey, Role, account::Account};
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};

    use super::*;
    use crate::test_util::init_ids;

    static LOG_INIT: Once = Once::new();

    fn csr() -> PublicKey {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let csr = CertificateParams::new(vec![])
            .unwrap()
            .serialize_request(&key)
            .unwrap();
        PublicKey::from(csr.pem().unwrap())
    }

    async fn store() -> (tempfile::TempDir, Arc<Shared>) {
        LOG_INIT.call_once(|| {
            env_logger::init();
        });
        init_ids();
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path().join("db"), dir.path()).await.unwrap();
        let audit = Audit::open(dir.path().join("audit.jsonl"), "authd").unwrap();
        (
            dir,
            Arc::new(Shared {
                store: Mutex::new(store),
                audit,
                priv_ash: None,
            }),
        )
    }

    fn add_account(n: u128) -> Request {
        Request::Account(account::Request::Add(account::Add {
            correlation_id: CorrelationId::from(n),
            account: Account {
                email: "cats@gmail.com".to_string(),
                roles: vec![Role::from("admin")].into(),
            },
        }))
    }

    fn add_ack(response: &Response, correlation_id: u128) -> Option<AccountId> {
        match response {
            Response::Account(account::Response::AddAck(account::AddAck {
                correlation_id: id,
                result: Ok(account_id),
            })) if *id == CorrelationId::from(correlation_id) => Some(*account_id),
            _ => None,
        }
    }

    fn denied(response: &Response) -> bool {
        matches!(
            response,
            Response::Account(account::Response::AddAck(account::AddAck { result: Err(r), .. }))
                if r.as_ref() == "Permission denied"
        )
    }

    #[test]
    fn daemon_toml_parses() {
        crate::daemon().expect("daemon.toml must match the `daemon` crate schema");
    }

    #[tokio::test]
    async fn accounts_add_and_update_over_the_wire() -> anyhow::Result<()> {
        let (_dir, store) = store().await;

        let (request_reader, request_writer) = tokio::io::duplex(1024);
        let (response_reader, response_writer) = tokio::io::duplex(1024);
        let (request_reader, mut request_writer) =
            (request_reader.compat(), request_writer.compat_write());
        let mut response_reader = response_reader.compat();
        let response_writer = response_writer.compat_write();

        tokio::spawn(async move {
            for request in [add_account(1), add_account(2)] {
                _ = api::wire::Request::from(request)
                    .encode(&mut request_writer)
                    .await;
            }
        });
        tokio::spawn(async move {
            _ = handle(store, Caller::Local, request_reader, response_writer).await;
        });

        let mut responses = vec![];
        while let Ok(response) = api::wire::Response::decode(&mut response_reader).await {
            responses.push(Response::from(response));
        }

        assert_eq!(responses.len(), 2);
        let first = add_ack(&responses[0], 1).expect("account must be added");
        let second = add_ack(&responses[1], 2).expect("account must be updated");
        assert_eq!(first, second, "upsert must keep the account id");
        Ok(())
    }

    /// An `ash-priv` that records what it is asked and locks one user each.
    fn fake_priv(path: &std::path::Path) -> Arc<std::sync::Mutex<Vec<priv_api::Request>>> {
        let seen = Arc::new(std::sync::Mutex::new(vec![]));
        let listener = tokio::net::UnixListener::bind(path).unwrap();
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let mut channel = priv_api::PrivChannel::new(stream);
                let Ok((request, _)) = channel.recv().await else {
                    continue;
                };
                log.lock().unwrap().push(request);
                let users = vec!["ash-test".to_owned()];
                _ = channel
                    .send(&priv_api::Response::Removed { users }, None)
                    .await;
            }
        });
        seen
    }

    #[tokio::test]
    async fn removing_accounts_and_roles_locks_their_unix_users() {
        let (dir, mut shared) = store().await;
        let socket = dir.path().join("priv.sock");
        let seen = fake_priv(&socket);
        Arc::get_mut(&mut shared).unwrap().priv_ash = Some(priv_api::Client::new(socket));

        let id = add_ack(&dispatch(&shared, &Caller::Local, add_account(1)).await, 1).unwrap();
        let remove_roles = Request::Account(account::Request::RemoveRoles(account::RemoveRoles {
            correlation_id: CorrelationId::from(2),
            account_id: id,
            roles: vec![Role::from("admin")].into(),
        }));
        let remove = Request::Account(account::Request::Remove(account::Remove {
            correlation_id: CorrelationId::from(3),
            id,
        }));
        for request in [remove_roles, remove] {
            let response = dispatch(&shared, &Caller::Local, request).await;
            assert!(!format!("{response:?}").contains("Err"), "{response:?}");
        }

        let seen = seen.lock().unwrap();
        assert_eq!(
            *seen,
            [
                priv_api::Request::RemoveAccountRole {
                    account_id: id.to_string(),
                    role: "admin".into()
                },
                priv_api::Request::RemoveAccount {
                    account_id: id.to_string()
                },
            ]
        );
        // and it is on the record
        drop(seen);
        let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert_eq!(log.matches("privilege.deprovision").count(), 2);
    }

    #[tokio::test]
    async fn an_unreachable_ash_priv_does_not_undo_the_removal() {
        let (dir, mut shared) = store().await;
        Arc::get_mut(&mut shared).unwrap().priv_ash =
            Some(priv_api::Client::new(dir.path().join("nobody.sock")));
        let id = add_ack(&dispatch(&shared, &Caller::Local, add_account(1)).await, 1).unwrap();
        let response = dispatch(
            &shared,
            &Caller::Local,
            Request::Account(account::Request::Remove(account::Remove {
                correlation_id: CorrelationId::from(2),
                id,
            })),
        )
        .await;
        assert!(!format!("{response:?}").contains("Err"), "{response:?}");
        let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        let line = log
            .lines()
            .find(|l| l.contains("privilege.deprovision"))
            .unwrap();
        assert!(line.contains("\"outcome\":\"error\""), "{line}");
    }

    #[tokio::test]
    async fn oversized_collection_is_rejected_before_allocation() {
        // `role::Add` ends with its template, so the last 2 bytes are the
        // template's length prefix. Claim an absurd length.
        let mut bytes = vec![];
        api::wire::Request::from(Request::Role(role::Request::Add(role::Add {
            correlation_id: CorrelationId::from(1),
            role: Role::from("ro"),
            template: Default::default(),
        })))
        .encode(&mut futures_util::io::Cursor::new(&mut bytes))
        .await
        .unwrap();
        let at = bytes.len() - 2;
        bytes[at..].copy_from_slice(&u16::MAX.to_be_bytes());

        let (_dir, store) = store().await;
        let (writer, _unused) = tokio::io::duplex(64);
        let result = handle(
            store,
            Caller::Anonymous { source: None },
            futures_util::io::Cursor::new(bytes),
            writer.compat_write(),
        )
        .await;
        assert!(result.is_err(), "the connection must be dropped");
    }

    #[tokio::test]
    async fn anonymous_callers_can_only_redeem_tokens() {
        let (_dir, store) = store().await;
        let anonymous = Caller::Anonymous { source: None };

        assert!(denied(&dispatch(&store, &anonymous, add_account(1)).await));

        for request in [
            Request::Admin(admin::Request::List(admin::List {
                correlation_id: CorrelationId::from(2),
            })),
            Request::Admin(admin::Request::Invite(admin::Invite {
                correlation_id: CorrelationId::from(3),
                handle: "mallory".into(),
            })),
            Request::Session(session::Request::Revoke(session::Revoke {
                correlation_id: CorrelationId::from(4),
                session_id: session::SessionId::generate(),
            })),
        ] {
            let response = dispatch(&store, &anonymous, request).await;
            let message = format!("{response:?}");
            assert!(message.contains("Permission denied"), "{message}");
        }

        // Redeeming is allowed to try, and fails on its own merits.
        let response = dispatch(
            &store,
            &anonymous,
            Request::Session(session::Request::Auth(session::Auth {
                correlation_id: CorrelationId::from(5),
                token: api::Token::from("nope".to_owned()),
                public_key: csr(),
            })),
        )
        .await;
        let message = format!("{response:?}");
        assert!(message.contains("Invalid token"), "{message}");
    }

    #[tokio::test]
    async fn admin_enrolment_and_revocation() {
        let (_dir, store) = store().await;
        let local = Caller::Local;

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
        let Response::Admin(admin::Response::InviteAck(admin::InviteAck {
            result: Ok(token), ..
        })) = dispatch(
            &store,
            &alice_caller,
            Request::Admin(admin::Request::Invite(admin::Invite {
                correlation_id: CorrelationId::from(1),
                handle: "carol".into(),
            })),
        )
        .await
        else {
            panic!("invite must succeed");
        };
        let redeemed = dispatch(
            &store,
            &Caller::Anonymous { source: None },
            Request::Session(session::Request::Auth(session::Auth {
                correlation_id: CorrelationId::from(2),
                token: token.clone(),
                public_key: csr(),
            })),
        )
        .await;
        assert!(matches!(
            redeemed,
            Response::Session(session::Response::AuthAck(session::AuthAck {
                result: Ok(_),
                ..
            }))
        ));
        assert_eq!(store.store.lock().await.list_admins().unwrap().len(), 2);

        // an invite is single use
        let again = dispatch(
            &store,
            &Caller::Anonymous { source: None },
            Request::Session(session::Request::Auth(session::Auth {
                correlation_id: CorrelationId::from(3),
                token,
                public_key: csr(),
            })),
        )
        .await;
        assert!(format!("{again:?}").contains("Invalid token"));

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
        let revoke = |id, n| {
            Request::Admin(admin::Request::Revoke(admin::Revoke {
                correlation_id: CorrelationId::from(n),
                id,
            }))
        };
        let ok = dispatch(&store, &alice_caller, revoke(carol, 4)).await;
        assert!(matches!(
            ok,
            Response::Admin(admin::Response::RevokeAck(admin::RevokeAck {
                result: Ok(()),
                ..
            }))
        ));
        let last = dispatch(&store, &alice_caller, revoke(alice, 5)).await;
        assert!(
            format!("{last:?}").contains("last active admin"),
            "{last:?}"
        );

        // break glass works
        let forced = dispatch(&store, &local, revoke(alice, 6)).await;
        assert!(matches!(
            forced,
            Response::Admin(admin::Response::RevokeAck(admin::RevokeAck {
                result: Ok(()),
                ..
            }))
        ));

        // a revoked admin loses access on its open connection
        assert!(denied(
            &dispatch(&store, &alice_caller, add_account(7)).await
        ));
    }

    #[tokio::test]
    async fn everything_is_audited_and_nothing_secret_is_logged() {
        let (dir, store) = store().await;
        store
            .store
            .lock()
            .await
            .bootstrap_admin("alice", &csr())
            .unwrap();
        let alice = Caller::Local;

        let Response::Admin(admin::Response::InviteAck(admin::InviteAck {
            result: Ok(token), ..
        })) = dispatch(
            &store,
            &alice,
            Request::Admin(admin::Request::Invite(admin::Invite {
                correlation_id: CorrelationId::from(1),
                handle: "carol".into(),
            })),
        )
        .await
        else {
            panic!("invite must succeed");
        };
        let anonymous = Caller::Anonymous {
            source: Some("192.0.2.7".parse().unwrap()),
        };
        dispatch(&store, &anonymous, add_account(2)).await;
        dispatch(
            &store,
            &anonymous,
            Request::Session(session::Request::Auth(session::Auth {
                correlation_id: CorrelationId::from(3),
                token: token.clone(),
                public_key: csr(),
            })),
        )
        .await;

        let path = dir.path().join("audit.jsonl");
        let (count, _) = audit::verify(&path).unwrap();
        assert_eq!(
            count, 5,
            "invite attempt+result, one denied, redeem attempt+result"
        );
        let log = std::fs::read_to_string(&path).unwrap();

        // who did what, with what result
        assert!(log.contains(r#""event":"Admin.Invite""#));
        assert!(log.contains(r#""actor":"local""#));
        assert!(log.contains(r#""outcome":"attempt""#));
        assert!(log.contains(r#""outcome":"denied""#));
        assert!(log.contains(r#""actor":"anonymous@192.0.2.7""#));
        assert!(log.contains(r#""event":"Session.Auth""#));

        // secrets stay out
        let token: String = token.into();
        assert!(!log.contains(&token), "token leaked into the audit log");
        assert!(!log.contains("BEGIN"), "key material leaked");
    }

    #[tokio::test]
    async fn changes_are_refused_when_the_audit_log_is_broken() {
        let (_dir, store) = store().await;
        store.audit.poison();

        // a change is refused and does not happen
        let response = dispatch(&store, &Caller::Local, add_account(1)).await;
        assert!(
            format!("{response:?}").contains("audit log unavailable"),
            "{response:?}"
        );
        assert!(store.store.lock().await.list_admins().unwrap().is_empty());
        let invite = Request::Admin(admin::Request::Invite(admin::Invite {
            correlation_id: CorrelationId::from(2),
            handle: "carol".into(),
        }));
        let response = dispatch(&store, &Caller::Local, invite).await;
        assert!(format!("{response:?}").contains("audit log unavailable"));

        // reads keep working
        let list = Request::Admin(admin::Request::List(admin::List {
            correlation_id: CorrelationId::from(3),
        }));
        let response = dispatch(&store, &Caller::Local, list).await;
        assert!(matches!(
            response,
            Response::Admin(admin::Response::ListAck(admin::ListAck {
                result: Ok(_),
                ..
            }))
        ));
    }

    #[tokio::test]
    async fn the_server_can_only_look_at_sessions() {
        let (_dir, store) = store().await;
        let get = Request::Session(session::Request::Get(session::Get {
            correlation_id: CorrelationId::from(1),
            account_id: AccountId::generate(),
        }));
        let response = dispatch(&store, &Caller::Server, get).await;
        assert!(
            matches!(
                response,
                Response::Session(session::Response::GetAck(session::GetAck {
                    result: Ok(ref sessions),
                    ..
                })) if sessions.is_empty()
            ),
            "{response:?}"
        );
        assert!(!format!("{response:?}").contains("Permission denied"));

        for request in [
            add_account(2),
            Request::Admin(admin::Request::List(admin::List {
                correlation_id: CorrelationId::from(3),
            })),
            Request::Session(session::Request::Revoke(session::Revoke {
                correlation_id: CorrelationId::from(4),
                session_id: session::SessionId::generate(),
            })),
        ] {
            let message = format!("{:?}", dispatch(&store, &Caller::Server, request).await);
            assert!(message.contains("Permission denied"), "{message}");
        }
    }

    #[tokio::test]
    async fn expired_admin_connection_is_refused() {
        let (_dir, store) = store().await;
        store
            .store
            .lock()
            .await
            .bootstrap_admin("alice", &csr())
            .unwrap();
        let id = store.store.lock().await.list_admins().unwrap()[0].id;
        let caller = Caller::Admin {
            id,
            not_after: SystemTime::now() - Duration::from_secs(1),
        };
        assert!(denied(&dispatch(&store, &caller, add_account(1)).await));
    }
}
