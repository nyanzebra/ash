use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, SystemTime},
};

use api::{
    AdminId, Reason, Request, Response, Secret, account, admin,
    identity::x509::{self, Subject},
    invite::Invite,
    provider::{Kind as ProviderKind, Provider},
    role, session, token,
};
use audit_log::AuditResult;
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

use crate::{
    Error,
    notify::Notify,
    privileged::{AshPriv, Removal},
    sessions::Filter,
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
            account::Request::AddProviders(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                account::Response::AddProvidersAck(account::AddProvidersAck {
                    correlation_id,
                    result,
                })
            }
            account::Request::RemoveProviders(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                account::Response::RemoveProvidersAck(account::RemoveProvidersAck {
                    correlation_id,
                    result,
                })
            }
            account::Request::List(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                account::Response::ListAck(account::ListAck {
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
            role::Request::List(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                role::Response::ListAck(role::ListAck {
                    correlation_id,
                    result,
                })
            }
            role::Request::Get(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                role::Response::GetAck(role::GetAck {
                    correlation_id,
                    result,
                })
            }
            role::Request::Validate(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                role::Response::ValidateAck(role::ValidateAck {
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
            session::Request::List(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                session::Response::ListAck(session::ListAck {
                    correlation_id,
                    result,
                })
            }
        }),
        Request::Token(request) => Response::Token(match request {
            token::Request::Generate(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                token::Response::GenerateAck(token::GenerateAck {
                    correlation_id,
                    result,
                })
            }
            token::Request::Deliver(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                token::Response::DeliverAck(token::DeliverAck {
                    correlation_id,
                    result,
                })
            }
            token::Request::List(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                token::Response::ListAck(token::ListAck {
                    correlation_id,
                    result,
                })
            }
            token::Request::Revoke(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                token::Response::RevokeAck(token::RevokeAck {
                    correlation_id,
                    result,
                })
            }
        }),
        Request::Admin(request) => Response::Admin(match request {
            admin::Request::Invite(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                admin::Response::InviteAck(admin::InviteAck {
                    correlation_id,
                    result,
                })
            }
            admin::Request::Deliver(r) => {
                let (correlation_id, result) = (r.correlation_id, Err(reason.clone()));
                admin::Response::DeliverAck(admin::DeliverAck {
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
        Request::Account(account::Request::AddProviders(_)) => "Account.AddProviders",
        Request::Account(account::Request::RemoveProviders(_)) => "Account.RemoveProviders",
        Request::Account(account::Request::List(_)) => "Account.List",
        Request::Role(role::Request::Add(_)) => "Role.Add",
        Request::Role(role::Request::Remove(_)) => "Role.Remove",
        Request::Role(role::Request::List(_)) => "Role.List",
        Request::Role(role::Request::Get(_)) => "Role.Get",
        Request::Role(role::Request::Validate(_)) => "Role.Validate",
        Request::Session(session::Request::Auth(_)) => "Session.Auth",
        Request::Session(session::Request::Get(_)) => "Session.Get",
        Request::Session(session::Request::Revoke(_)) => "Session.Revoke",
        Request::Session(session::Request::List(_)) => "Session.List",
        Request::Token(token::Request::Generate(_)) => "Token.Generate",
        Request::Token(token::Request::Deliver(_)) => "Token.Deliver",
        Request::Token(token::Request::List(_)) => "Token.List",
        Request::Token(token::Request::Revoke(_)) => "Token.Revoke",
        Request::Admin(admin::Request::Invite(_)) => "Admin.Invite",
        Request::Admin(admin::Request::Deliver(_)) => "Admin.Deliver",
        Request::Admin(admin::Request::List(_)) => "Admin.List",
        Request::Admin(admin::Request::Revoke(_)) => "Admin.Revoke",
    }
}

fn is_read_only(request: &Request) -> bool {
    matches!(
        request,
        Request::Account(account::Request::Get(_) | account::Request::List(_))
            | Request::Role(
                role::Request::List(_) | role::Request::Get(_) | role::Request::Validate(_),
            )
            | Request::Session(session::Request::Get(_) | session::Request::List(_))
            | Request::Token(token::Request::List(_))
            | Request::Admin(admin::Request::List(_))
    )
}

/// Identifiers of what the request is about. Never the token or the CSR.
fn detail_of(request: &Request, caller: &Caller) -> Vec<(&'static str, String)> {
    let mut pairs: Vec<(&'static str, String)> = vec![];
    match request {
        // Which providers, never where they lead: an address is a person's
        // data and the audit log is not the place for it.
        Request::Account(account::Request::Add(r)) => {
            pairs.push(("roles", join(&r.account.roles)));
            pairs.push((
                "providers",
                kinds(r.account.providers.iter().map(Provider::kind)),
            ));
        }
        Request::Account(account::Request::AddProviders(r)) => {
            pairs.push(("account", r.account_id.to_string()));
            pairs.push(("providers", kinds(r.providers.iter().map(Provider::kind))));
        }
        Request::Account(account::Request::RemoveProviders(r)) => {
            pairs.push(("account", r.account_id.to_string()));
            pairs.push(("providers", kinds(r.kinds.iter().copied())));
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
        Request::Account(account::Request::List(_)) => {}
        Request::Account(account::Request::Remove(r)) => pairs.push(("account", r.id.to_string())),
        Request::Role(role::Request::Add(r)) => pairs.push(("role", r.role.to_string())),
        Request::Role(role::Request::Remove(r)) => pairs.push(("role", r.role.to_string())),
        Request::Role(role::Request::List(_)) => {}
        // The name and the size, never the text.
        Request::Role(role::Request::Get(r)) => pairs.push(("role", r.role.to_string())),
        Request::Role(role::Request::Validate(r)) => {
            pairs.push(("role", r.role.to_string()));
            pairs.push(("bytes", r.template.len().to_string()));
        }
        Request::Session(session::Request::Get(r)) => {
            pairs.push(("account", r.account_id.to_string()))
        }
        Request::Session(session::Request::Revoke(r)) => {
            pairs.push(("session", r.session_id.to_string()))
        }
        Request::Session(session::Request::Auth(_)) => {}
        Request::Session(session::Request::List(r)) => {
            if let Some(account) = &r.account_id {
                pairs.push(("account", account.to_string()));
            }
            if let Some(role) = &r.role {
                pairs.push(("role", role.to_string()));
            }
        }
        Request::Token(token::Request::Generate(r)) => {
            pairs.push(("account", r.account_id.to_string()));
            pairs.push(("role", r.role.to_string()));
            pairs.push(("additional_device", r.additional_device.to_string()));
        }
        // Which provider, never where it leads, and never the token.
        Request::Token(token::Request::Deliver(r)) => {
            pairs.push(("account", r.account_id.to_string()));
            pairs.push(("role", r.role.to_string()));
            pairs.push(("additional_device", r.additional_device.to_string()));
            pairs.push(("provider", r.kind.to_string()));
        }
        Request::Token(token::Request::List(_)) => {}
        // The id names the invite, it is not the token (and a key with "token"
        // in it would be redacted).
        Request::Token(token::Request::Revoke(r)) => pairs.push(("invite", r.id.to_string())),
        Request::Admin(admin::Request::Invite(r)) => pairs.push(("handle", r.handle.clone())),
        // Which provider, never where it leads, and never the token.
        Request::Admin(admin::Request::Deliver(r)) => {
            pairs.push(("handle", r.handle.clone()));
            pairs.push(("provider", r.provider.kind().to_string()));
        }
        Request::Admin(admin::Request::Revoke(r)) => pairs.push(("admin", r.id.to_string())),
        Request::Admin(admin::Request::List(_)) => {}
    }
    if let Caller::Anonymous { source: Some(ip) } = caller {
        pairs.push(("source", ip.to_string()));
    }
    pairs
}

fn kinds(kinds: impl Iterator<Item = ProviderKind>) -> String {
    kinds
        .map(|kind| kind.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

fn join(roles: &[api::Role]) -> String {
    roles
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Whether the response is a success, with the identifiers it produced.
fn outcome_of(response: &Response) -> (AuditResult, Vec<(&'static str, String)>) {
    fn out<T>(
        result: &Result<T, api::Reason>,
        ok: impl FnOnce(&T) -> Vec<(&'static str, String)>,
    ) -> (AuditResult, Vec<(&'static str, String)>) {
        match result {
            Ok(value) => (AuditResult::Success, ok(value)),
            Err(reason) => (
                AuditResult::Failure,
                vec![("reason", reason.as_ref().to_owned())],
            ),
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
            account::Response::ListAck(r) => out(&r.result, |page| {
                vec![("accounts", page.accounts.len().to_string())]
            }),
            account::Response::AddProvidersAck(r) => out(&r.result, none),
            account::Response::RemoveProvidersAck(r) => out(&r.result, none),
        },
        Response::Role(response) => match response {
            role::Response::AddAck(r) => out(&r.result, none),
            role::Response::RemoveAck(r) => out(&r.result, |s| {
                vec![("revoked_sessions", s.len().to_string())]
            }),
            role::Response::ListAck(r) => {
                out(&r.result, |l| vec![("roles", l.roles.len().to_string())])
            }
            role::Response::GetAck(r) => {
                out(&r.result, |d| vec![("bytes", d.template.len().to_string())])
            }
            role::Response::ValidateAck(r) => {
                out(&r.result, |d| vec![("problems", d.items.len().to_string())])
            }
        },
        Response::Session(response) => match response {
            session::Response::AuthAck(r) => out(&r.result, |s| {
                vec![("session", s.id.to_string()), ("role", s.role.to_string())]
            }),
            session::Response::GetAck(r) => out(&r.result, none),
            session::Response::RevokeAck(r) => out(&r.result, none),
            session::Response::ListAck(r) => out(&r.result, |page| {
                vec![("sessions", page.sessions.len().to_string())]
            }),
        },
        Response::Token(token::Response::GenerateAck(r)) => out(&r.result, none),
        Response::Token(token::Response::DeliverAck(r)) => out(&r.result, none),
        Response::Token(token::Response::ListAck(r)) => out(&r.result, |page| {
            vec![("tokens", page.tokens.len().to_string())]
        }),
        Response::Token(token::Response::RevokeAck(r)) => out(&r.result, none),
        Response::Admin(response) => match response {
            admin::Response::InviteAck(r) => out(&r.result, none),
            admin::Response::DeliverAck(r) => out(&r.result, none),
            admin::Response::ListAck(r) => out(&r.result, none),
            admin::Response::RevokeAck(r) => out(&r.result, none),
        },
    }
}

/// What a request is, for the audit log.
#[derive(Clone, Copy)]
enum Kind {
    Authentication,
    Change,
    Admin,
    Call,
}

fn kind_of(request: &Request) -> Kind {
    match request {
        Request::Session(session::Request::Auth(_)) => Kind::Authentication,
        Request::Account(
            account::Request::Add(_)
            | account::Request::AddRoles(_)
            | account::Request::Remove(_)
            | account::Request::RemoveRoles(_)
            | account::Request::AddProviders(_)
            | account::Request::RemoveProviders(_),
        )
        | Request::Role(role::Request::Add(_) | role::Request::Remove(_)) => Kind::Change,
        Request::Session(session::Request::Revoke(_))
        | Request::Token(
            token::Request::Generate(_) | token::Request::Deliver(_) | token::Request::Revoke(_),
        )
        | Request::Admin(
            admin::Request::Invite(_) | admin::Request::Deliver(_) | admin::Request::Revoke(_),
        ) => Kind::Admin,
        Request::Account(account::Request::Get(_) | account::Request::List(_))
        | Request::Role(
            role::Request::List(_) | role::Request::Get(_) | role::Request::Validate(_),
        )
        | Request::Session(session::Request::Get(_) | session::Request::List(_))
        | Request::Token(token::Request::List(_))
        | Request::Admin(admin::Request::List(_)) => Kind::Call,
    }
}

/// Writes one audit record, and fails if the audit log is, or has become,
/// unhealthy. A request that is about to run and has no result yet is
/// [`AuditResult::NotApplicable`]. `detail` holds identifiers, never secrets.
fn record(
    kind: Kind,
    method: &str,
    principal: &str,
    result: AuditResult,
    detail: Vec<(&'static str, String)>,
) -> audit_log::Result<()> {
    let params = serde_json::json!(detail.into_iter().collect::<BTreeMap<_, _>>());
    macro_rules! emit {
        ($event:ident) => {
            audit_log::audit!(
                $event,
                result,
                principal = principal,
                method = method,
                params = params
            )
        };
    }
    match (result, kind) {
        (AuditResult::Denied, _) => emit!(AuthorizationCheck),
        (_, Kind::Authentication) => emit!(AuthenticationAttempt),
        (_, Kind::Change) => emit!(ConfigurationChange),
        (_, Kind::Admin) => emit!(AdminAction),
        (_, Kind::Call) => emit!(MethodInvocation),
    }
}

/// Answers one request, and writes it to the audit log.
///
/// Requests that change anything are recorded *before* they run, and are
/// refused if that fails, so nothing happens unaudited.
pub(crate) async fn dispatch(shared: &Shared, caller: &Caller, request: Request) -> Response {
    let (event, actor) = (name(&request), caller.label());
    let detail = detail_of(&request, caller);
    let kind = kind_of(&request);
    let audit = |result, detail: Vec<(&'static str, String)>| {
        record(kind, event, &actor, result, detail).inspect_err(|err| error!("audit: {err}"))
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
        detail.push(("reason", "permission denied".to_owned()));
        _ = audit(AuditResult::Denied, detail);
        return fail(&request, reason(Error::PermissionDenied));
    }

    let mutating = !is_read_only(&request);
    if mutating && audit(AuditResult::NotApplicable, detail.clone()).is_err() {
        return fail(&request, Reason::new("audit log unavailable".to_owned()));
    }

    info!("{actor}: {event}");
    let removal = removal_of(&request);
    let response = execute(shared, caller, request).await;

    let (outcome, extra) = outcome_of(&response);
    let mut detail = detail;
    detail.extend(extra);
    _ = audit(outcome, detail);

    if let (AuditResult::Success, Some(removal)) = (outcome, removal) {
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

fn removal_of(request: &Request) -> Option<Removal> {
    match request {
        Request::Account(account::Request::Remove(r)) => Some(Removal::Account(r.id)),
        Request::Account(account::Request::RemoveRoles(r)) => {
            Some(Removal::AccountRoles(r.account_id, r.roles.clone()))
        }
        Request::Role(role::Request::Remove(r)) => Some(Removal::Role(r.role.clone())),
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
    let work = priv_ash.remove(&removal);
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
        Kind::Admin,
        "privilege.deprovision",
        actor,
        outcome,
        vec![detail],
    );
}

const PRIV_TIMEOUT: Duration = Duration::from_secs(30);

/// Makes a token, sends it to the person as an invite and answers whether that
/// worked. The admin never sees the token, and if it could not be delivered it
/// is revoked: nothing is left over.
async fn deliver_invite(shared: &Shared, deliver: token::Deliver) -> token::DeliverAck {
    let correlation_id = deliver.correlation_id;
    let result = send_invite(shared, deliver).await.map_err(reason);
    token::DeliverAck {
        correlation_id,
        result,
    }
}

async fn send_invite(shared: &Shared, deliver: token::Deliver) -> crate::Result<()> {
    let delivery = shared
        .delivery
        .as_ref()
        .ok_or(Error::DeliveryNotConfigured)?;
    let prepared = shared.store.lock().await.prepare_delivery(
        deliver.account_id,
        deliver.role,
        deliver.ttl,
        deliver.additional_device,
        deliver.kind,
    )?;
    send_prepared(shared, delivery, prepared).await
}

/// Like [`deliver_invite`], for the invite of a new administrator.
async fn deliver_admin_invite(shared: &Shared, deliver: admin::Deliver) -> admin::DeliverAck {
    let correlation_id = deliver.correlation_id;
    let result = send_admin_invite(shared, deliver).await.map_err(reason);
    admin::DeliverAck {
        correlation_id,
        result,
    }
}

async fn send_admin_invite(shared: &Shared, deliver: admin::Deliver) -> crate::Result<()> {
    let delivery = shared
        .delivery
        .as_ref()
        .ok_or(Error::DeliveryNotConfigured)?;
    let prepared = shared
        .store
        .lock()
        .await
        .prepare_admin_delivery(&deliver.handle, deliver.provider)?;
    send_prepared(shared, delivery, prepared).await
}

/// Sends the invite for `prepared` and revokes its token if that fails, for
/// every kind of invite alike.
async fn send_prepared(
    shared: &Shared,
    delivery: &Delivery,
    prepared: crate::store::Delivery,
) -> crate::Result<()> {
    let invite = Invite {
        authd: delivery.authd.clone(),
        ashd: delivery.ashd.clone(),
        token: prepared.token.as_ref().to_owned(),
        expires_at: prepared.expires_at,
        root_ca: prepared.root_pem.clone(),
    };
    let sent = match crate::bootstrap::fingerprint(&prepared.root_pem) {
        Ok(fingerprint) => delivery
            .notify
            .deliver(
                prepared.provider,
                Secret::from(invite.format()),
                prepared.expires_at,
                fingerprint,
            )
            .await
            .map_err(Error::from),
        Err(err) => Err(err),
    };
    if sent.is_err() {
        shared.store.lock().await.revoke_token(&prepared.token);
    }
    sent
}

/// Has `ash-priv` check and write the definition that came with a role. It
/// happens before the role is registered: a definition that does not hold
/// means no role, and a registered role always has a file.
async fn define_role(shared: &Shared, add: &role::Add) -> crate::Result<()> {
    let priv_ash = shared.priv_ash.as_ref().ok_or(Error::DefinitionNeedsPriv)?;
    let work = priv_ash.define(add.role.clone(), add.template.clone());
    match timeout(PRIV_TIMEOUT, work).await {
        Ok(done) => Ok(done?),
        Err(_) => Err(Error::PrivTimeout),
    }
}

/// `Role.Get` and `Role.Validate`: the definition lives in a file only
/// `ash-priv` can read and judge, so it is asked. Nothing is changed.
async fn read_role(shared: &Shared, request: Request) -> Response {
    let Some(priv_ash) = shared.priv_ash.as_ref() else {
        return fail(&request, reason(Error::DefinitionNeedsPriv));
    };
    let result = match request {
        Request::Role(role::Request::Get(get)) => {
            let work = priv_ash.read_role(get.role);
            let answer = timeout(PRIV_TIMEOUT, work).await;
            role::Response::GetAck(role::GetAck {
                correlation_id: get.correlation_id,
                result: flatten(answer).map(|template| role::Definition { template }),
            })
        }
        Request::Role(role::Request::Validate(check)) => {
            let work = priv_ash.check_role(check.role, check.template);
            let answer = timeout(PRIV_TIMEOUT, work).await;
            role::Response::ValidateAck(role::ValidateAck {
                correlation_id: check.correlation_id,
                result: flatten(answer),
            })
        }
        other => return fail(&other, Reason::new("not a role read".to_owned())),
    };
    Response::Role(result)
}

fn flatten<T>(
    answer: Result<Result<T, crate::error::PrivError>, tokio::time::error::Elapsed>,
) -> Result<T, Reason> {
    match answer {
        Ok(done) => done.map_err(|err| reason(Error::from(err))),
        Err(_) => Err(reason(Error::PrivTimeout)),
    }
}

async fn execute(shared: &Shared, caller: &Caller, request: Request) -> Response {
    // Answered by `ash-priv`, so before the store is locked.
    if let Request::Role(role::Request::Get(_) | role::Request::Validate(_)) = &request {
        return read_role(shared, request).await;
    }
    if let Request::Role(role::Request::Add(add)) = &request
        && !add.template.is_empty()
        && let Err(err) = define_role(shared, add).await
    {
        return Response::Role(role::Response::AddAck(role::AddAck {
            correlation_id: add.correlation_id,
            result: Err(reason(err)),
        }));
    }
    let mut store = shared.store.lock().await;
    match request {
        Request::Account(request) => Response::Account(match request {
            account::Request::Add(account::Add {
                correlation_id,
                account,
            }) => account::Response::AddAck(account::AddAck {
                correlation_id,
                result: store.add_account(account).await.map_err(reason),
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
            account::Request::List(account::List {
                correlation_id,
                after,
            }) => account::Response::ListAck(account::ListAck {
                correlation_id,
                result: store.list_accounts(after).map_err(reason),
            }),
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
            account::Request::AddProviders(account::AddProviders {
                correlation_id,
                account_id,
                providers,
            }) => account::Response::AddProvidersAck(account::AddProvidersAck {
                correlation_id,
                result: store
                    .add_account_providers(account_id, &providers)
                    .map_err(reason),
            }),
            account::Request::RemoveProviders(account::RemoveProviders {
                correlation_id,
                account_id,
                kinds,
            }) => account::Response::RemoveProvidersAck(account::RemoveProvidersAck {
                correlation_id,
                result: store
                    .remove_account_providers(account_id, &kinds)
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
            role::Request::Get(_) | role::Request::Validate(_) => {
                unreachable!("answered before the store is locked")
            }
            role::Request::List(role::List { correlation_id }) => {
                role::Response::ListAck(role::ListAck {
                    correlation_id,
                    result: Ok(store.list_roles()),
                })
            }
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
            session::Request::List(session::List {
                correlation_id,
                account_id,
                role,
                after,
            }) => session::Response::ListAck(session::ListAck {
                correlation_id,
                result: Ok(store.list_sessions(&Filter { account_id, role }, after)),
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
                .generate_token_for_account(account_id, role, ttl, additional_device)
                .map_err(reason),
        })),
        Request::Token(token::Request::List(token::List {
            correlation_id,
            after,
        })) => Response::Token(token::Response::ListAck(token::ListAck {
            correlation_id,
            result: Ok(store.list_tokens(after)),
        })),
        Request::Token(token::Request::Revoke(token::Revoke { correlation_id, id })) => {
            Response::Token(token::Response::RevokeAck(token::RevokeAck {
                correlation_id,
                result: store.revoke_token_by_id(id).map_err(reason),
            }))
        }
        Request::Token(token::Request::Deliver(deliver)) => {
            // Talking to a provider takes seconds, the store is not held for
            // it.
            drop(store);
            Response::Token(token::Response::DeliverAck(
                deliver_invite(shared, deliver).await,
            ))
        }
        Request::Admin(admin::Request::Deliver(deliver)) => {
            drop(store);
            Response::Admin(admin::Response::DeliverAck(
                deliver_admin_invite(shared, deliver).await,
            ))
        }
        Request::Admin(request) => Response::Admin(match request {
            admin::Request::Deliver(_) => unreachable!("handled above"),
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
        api::wire::Response::from(response)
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

    use api::{
        AccountId, CorrelationId, PublicKey, Role,
        account::Account,
        privileged::{
            AccountRole, DefineRole, Request as PrivRequest, Response as PrivResponse, RoleText,
            UnixUser,
        },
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

    fn add_account(n: u128) -> Request {
        Request::Account(account::Request::Add(account::Add {
            correlation_id: CorrelationId::from(n),
            account: Account {
                roles: vec![Role::from("admin")],
                providers: vec![],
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
    async fn accounts_are_added_over_the_wire() -> anyhow::Result<()> {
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
        let second = add_ack(&responses[1], 2).expect("account must be added");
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
                let mut channel = ipc::Channel::<PrivResponse, PrivRequest>::new(stream);
                let Ok((request, _)) = channel.recv().await else {
                    continue;
                };
                let answer = match &request {
                    PrivRequest::DefineRole(_) => PrivResponse::Defined,
                    PrivRequest::ReadRole(_) => PrivResponse::RoleText(RoleText {
                        template: b"role = \"ops\"".to_vec(),
                    }),
                    PrivRequest::CheckRole(_) => PrivResponse::Checked(role::Diagnostics {
                        items: vec![role::Diagnostic {
                            severity: role::Severity::Error,
                            start: 0,
                            end: 4,
                            message: "no".to_owned(),
                        }],
                    }),
                    _ => PrivResponse::Removed {
                        users: vec![UnixUser::from("ash-test")],
                    },
                };
                log.lock().unwrap().push(request);
                _ = channel.send(&answer, None).await;
            }
        });
        seen
    }

    #[tokio::test]
    async fn removing_accounts_and_roles_locks_their_unix_users() {
        let (dir, mut shared) = store().await;
        let socket = dir.path().join("priv.sock");
        let seen = fake_priv(&socket);
        Arc::get_mut(&mut shared).unwrap().priv_ash = Some(AshPriv::new(socket));

        let id = add_ack(&dispatch(&shared, &Caller::Local, add_account(1)).await, 1).unwrap();
        let remove_roles = Request::Account(account::Request::RemoveRoles(account::RemoveRoles {
            correlation_id: CorrelationId::from(2),
            account_id: id,
            roles: vec![Role::from("admin")],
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
                PrivRequest::RemoveAccountRole(AccountRole {
                    account_id: id,
                    role: "admin".into()
                }),
                PrivRequest::RemoveAccount(id),
            ]
        );
        // and it is on the record
        drop(seen);
        let log = audit_log::read_for_tests();
        let recorded = log
            .lines()
            .filter(|l| l.contains("privilege.deprovision") && l.contains("ash-test"))
            .count();
        assert_eq!(recorded, 2);
    }

    fn add_role(template: &[u8]) -> Request {
        Request::Role(role::Request::Add(role::Add {
            correlation_id: CorrelationId::from(1),
            role: Role::from("ops"),
            template: template.to_vec(),
        }))
    }

    fn role_added(response: &Response) -> Result<(), String> {
        match response {
            Response::Role(role::Response::AddAck(ack)) => {
                ack.result.clone().map_err(|r| r.as_ref().to_owned())
            }
            other => panic!("{other:?}"),
        }
    }

    mod reading_roles {
        use super::*;

        fn get() -> Request {
            Request::Role(role::Request::Get(role::Get {
                correlation_id: CorrelationId::from(1),
                role: Role::from("ops"),
            }))
        }

        fn validate(template: &[u8]) -> Request {
            Request::Role(role::Request::Validate(role::Validate {
                correlation_id: CorrelationId::from(2),
                role: Role::from("ops"),
                template: template.to_vec(),
            }))
        }

        #[tokio::test]
        async fn a_definition_is_read_back_and_checked_through_ash_priv() {
            let (dir, mut shared) = store().await;
            let socket = dir.path().join("priv.sock");
            let seen = fake_priv(&socket);
            Arc::get_mut(&mut shared).unwrap().priv_ash = Some(AshPriv::new(socket));

            match dispatch(&shared, &Caller::Local, get()).await {
                Response::Role(role::Response::GetAck(ack)) => {
                    assert_eq!(ack.result.unwrap().template, b"role = \"ops\"");
                }
                other => panic!("{other:?}"),
            }
            match dispatch(&shared, &Caller::Local, validate(b"x = 1")).await {
                Response::Role(role::Response::ValidateAck(ack)) => {
                    assert_eq!(ack.result.unwrap().items.len(), 1);
                }
                other => panic!("{other:?}"),
            }
            assert_eq!(
                *seen.lock().unwrap(),
                [
                    PrivRequest::ReadRole("ops".into()),
                    PrivRequest::CheckRole(DefineRole {
                        role: "ops".into(),
                        template: b"x = 1".to_vec(),
                    }),
                ]
            );
        }

        #[tokio::test]
        async fn without_ash_priv_they_are_refused() {
            let (_dir, shared) = store().await;
            let get = dispatch(&shared, &Caller::Local, get()).await;
            assert!(matches!(
                get,
                Response::Role(role::Response::GetAck(role::GetAck { result: Err(_), .. }))
            ));
            let check = dispatch(&shared, &Caller::Local, validate(b"")).await;
            assert!(matches!(
                check,
                Response::Role(role::Response::ValidateAck(role::ValidateAck {
                    result: Err(_),
                    ..
                }))
            ));
        }

        #[test]
        fn they_are_reads_and_need_an_admin() {
            assert!(is_read_only(&get()));
            assert!(is_read_only(&validate(b"")));
            let anonymous = Caller::Anonymous { source: None };
            assert!(!allowed(&anonymous, &get()));
            assert!(!allowed(&anonymous, &validate(b"")));
        }
    }

    mod defining_roles {
        use super::*;

        #[tokio::test]
        async fn a_definition_goes_to_ash_priv_before_the_role_exists() {
            let (dir, mut shared) = store().await;
            let socket = dir.path().join("priv.sock");
            let seen = fake_priv(&socket);
            Arc::get_mut(&mut shared).unwrap().priv_ash = Some(AshPriv::new(socket));

            let response = dispatch(&shared, &Caller::Local, add_role(b"role = \"ops\"")).await;
            assert_eq!(role_added(&response), Ok(()));
            assert_eq!(
                *seen.lock().unwrap(),
                [PrivRequest::DefineRole(DefineRole {
                    role: "ops".into(),
                    template: b"role = \"ops\"".to_vec(),
                })]
            );
            assert!(shared.store.lock().await.has_role(&Role::from("ops")));
        }

        #[tokio::test]
        async fn no_definition_means_nothing_is_sent() {
            let (dir, mut shared) = store().await;
            let socket = dir.path().join("priv.sock");
            let seen = fake_priv(&socket);
            Arc::get_mut(&mut shared).unwrap().priv_ash = Some(AshPriv::new(socket));

            let response = dispatch(&shared, &Caller::Local, add_role(b"")).await;
            assert_eq!(role_added(&response), Ok(()));
            assert!(seen.lock().unwrap().is_empty());
        }

        #[tokio::test]
        async fn a_definition_ash_priv_cannot_take_registers_no_role() {
            let (dir, mut shared) = store().await;
            Arc::get_mut(&mut shared).unwrap().priv_ash =
                Some(AshPriv::new(dir.path().join("nobody.sock")));

            let response = dispatch(&shared, &Caller::Local, add_role(b"role = \"ops\"")).await;
            assert!(role_added(&response).is_err());
            assert!(!shared.store.lock().await.has_role(&Role::from("ops")));
        }

        #[tokio::test]
        async fn a_definition_needs_an_ash_priv() {
            let (_dir, shared) = store().await;
            let response = dispatch(&shared, &Caller::Local, add_role(b"role = \"ops\"")).await;
            assert!(role_added(&response).unwrap_err().contains("ash-priv"));
        }
    }

    #[tokio::test]
    async fn an_unreachable_ash_priv_does_not_undo_the_removal() {
        let (dir, mut shared) = store().await;
        Arc::get_mut(&mut shared).unwrap().priv_ash =
            Some(AshPriv::new(dir.path().join("nobody.sock")));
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
        let (_dir, store) = store().await;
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
    async fn changes_are_refused_when_the_audit_log_is_broken() {
        let (_dir, store) = fixture(true).await;
        audit_log::HEALTHY.store(false, std::sync::atomic::Ordering::SeqCst);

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
    mod list {
        use api::provider::{Kind, Provider};

        use super::*;

        async fn page(
            shared: &Shared,
            caller: &Caller,
            after: Option<AccountId>,
        ) -> Result<account::Page, Reason> {
            let request = Request::Account(account::Request::List(account::List {
                correlation_id: CorrelationId::from(9),
                after,
            }));
            match dispatch(shared, caller, request).await {
                Response::Account(account::Response::ListAck(ack)) => ack.result,
                other => panic!("{other:?}"),
            }
        }

        async fn add(shared: &Shared, role: &str, providers: Vec<Provider>) -> AccountId {
            let request = Request::Account(account::Request::Add(account::Add {
                correlation_id: CorrelationId::from(1),
                account: Account {
                    roles: vec![Role::from(role)],
                    providers,
                },
            }));
            let response = dispatch(shared, &Caller::Local, request).await;
            add_ack(&response, 1).expect("the account must be added")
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
                    Provider::new(Kind::Email, "list-canary-5e1d@example.com").unwrap(),
                    Provider::new(Kind::Ntfy, "list-canary-topic-5e1d").unwrap(),
                ],
            )
            .await;

            let page = page(&shared, &Caller::Local, None).await.unwrap();
            let mine = page.accounts.iter().find(|a| a.id == id).unwrap();
            assert_eq!(mine.roles, [Role::from("listed")]);
            assert_eq!(mine.providers, [Kind::Email, Kind::Ntfy]);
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
            let anonymous = Caller::Anonymous { source: None };
            for caller in [&anonymous, &Caller::Server] {
                let reason = page(&shared, caller, None).await.unwrap_err();
                assert_eq!(reason.as_ref(), "Permission denied");
            }
        }

        #[tokio::test]
        async fn listing_does_not_need_the_audit_log_to_be_writable() {
            // a read, like `Account.Get`: refusing it would only lock the
            // admin out of looking at what is there
            assert!(super::is_read_only(&Request::Account(
                account::Request::List(account::List {
                    correlation_id: CorrelationId::from(1),
                    after: None,
                })
            )));
        }
    }

    mod listing_roles {
        use super::*;

        async fn roles(shared: &Shared, caller: &Caller) -> Result<Vec<String>, String> {
            let request = Request::Role(role::Request::List(role::List {
                correlation_id: CorrelationId::from(1),
            }));
            match dispatch(shared, caller, request).await {
                Response::Role(role::Response::ListAck(ack)) => ack
                    .result
                    .map(|l| l.roles.iter().map(|r| r.to_string()).collect())
                    .map_err(|r| r.as_ref().to_owned()),
                other => panic!("{other:?}"),
            }
        }

        #[tokio::test]
        async fn the_roles_come_back_in_alphabetical_order() {
            let (_dir, shared) = store().await;
            assert_eq!(roles(&shared, &Caller::Local).await, Ok(vec![]));
            for name in ["ops", "dev", "read-only"] {
                let request = Request::Role(role::Request::Add(role::Add {
                    correlation_id: CorrelationId::from(2),
                    role: Role::from(name),
                    template: vec![],
                }));
                dispatch(&shared, &Caller::Local, request).await;
            }
            assert_eq!(
                roles(&shared, &Caller::Local).await.unwrap(),
                ["dev", "ops", "read-only"]
            );
        }

        #[tokio::test]
        async fn a_removed_role_is_gone_from_the_list() {
            let (_dir, shared) = store().await;
            for name in ["dev", "ops"] {
                let request = Request::Role(role::Request::Add(role::Add {
                    correlation_id: CorrelationId::from(2),
                    role: Role::from(name),
                    template: vec![],
                }));
                dispatch(&shared, &Caller::Local, request).await;
            }
            let remove = Request::Role(role::Request::Remove(role::Remove {
                correlation_id: CorrelationId::from(3),
                role: Role::from("dev"),
            }));
            dispatch(&shared, &Caller::Local, remove).await;
            assert_eq!(roles(&shared, &Caller::Local).await.unwrap(), ["ops"]);
        }

        #[tokio::test]
        async fn only_administration_may_list_roles() {
            let (_dir, shared) = store().await;
            let anonymous = Caller::Anonymous { source: None };
            for caller in [&anonymous, &Caller::Server] {
                assert_eq!(
                    roles(&shared, caller).await.unwrap_err(),
                    "Permission denied"
                );
            }
        }

        #[test]
        fn a_read_does_not_need_the_audit_log_to_be_writable() {
            assert!(super::super::is_read_only(&Request::Role(
                role::Request::List(role::List {
                    correlation_id: CorrelationId::from(1),
                })
            )));
        }
    }

    mod tokens_listed_and_revoked {
        use api::token::{Target, TokenId};

        use super::*;

        fn list() -> Request {
            Request::Token(token::Request::List(token::List {
                correlation_id: CorrelationId::from(1),
                after: None,
            }))
        }

        fn revoke(id: TokenId) -> Request {
            Request::Token(token::Request::Revoke(token::Revoke {
                correlation_id: CorrelationId::from(2),
                id,
            }))
        }

        async fn page(shared: &Shared, caller: &Caller) -> Result<token::Page, String> {
            match dispatch(shared, caller, list()).await {
                Response::Token(token::Response::ListAck(ack)) => {
                    ack.result.map_err(|r| r.as_ref().to_owned())
                }
                other => panic!("{other:?}"),
            }
        }

        async fn revoked(shared: &Shared, caller: &Caller, id: TokenId) -> Result<(), String> {
            match dispatch(shared, caller, revoke(id)).await {
                Response::Token(token::Response::RevokeAck(ack)) => {
                    ack.result.map_err(|r| r.as_ref().to_owned())
                }
                other => panic!("{other:?}"),
            }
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
            assert!(
                revoked(&shared, &Caller::Local, id)
                    .await
                    .unwrap_err()
                    .contains("no such token")
            );
        }

        #[tokio::test]
        async fn only_administration_may_list_or_revoke() {
            let (_dir, shared) = store().await;
            invite(&shared).await;
            let id = page(&shared, &Caller::Local).await.unwrap().tokens[0].id;
            let anonymous = Caller::Anonymous { source: None };
            for caller in [&anonymous, &Caller::Server] {
                assert_eq!(
                    page(&shared, caller).await.unwrap_err(),
                    "Permission denied"
                );
                assert_eq!(
                    revoked(&shared, caller, id).await.unwrap_err(),
                    "Permission denied"
                );
            }
            assert_eq!(page(&shared, &Caller::Local).await.unwrap().tokens.len(), 1);
        }

        #[test]
        fn listing_is_a_read_and_revoking_is_a_change() {
            assert!(super::super::is_read_only(&list()));
            assert!(!super::super::is_read_only(&revoke(TokenId::from(1))));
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

        fn list() -> Request {
            Request::Session(session::Request::List(session::List {
                correlation_id: CorrelationId::from(1),
                account_id: None,
                role: None,
                after: None,
            }))
        }

        #[tokio::test]
        async fn an_admin_gets_a_page_even_when_there_is_nothing() {
            let (_dir, shared) = store().await;
            match dispatch(&shared, &Caller::Local, list()).await {
                Response::Session(session::Response::ListAck(ack)) => {
                    let page = ack.result.unwrap();
                    assert!(page.sessions.is_empty() && page.next.is_none());
                }
                other => panic!("{other:?}"),
            }
        }

        #[tokio::test]
        async fn only_administration_may_list_sessions() {
            let (_dir, shared) = store().await;
            let anonymous = Caller::Anonymous { source: None };
            // ashd may ask about one account (`Session.Get`), not list them all
            for caller in [&anonymous, &Caller::Server] {
                match dispatch(&shared, caller, list()).await {
                    Response::Session(session::Response::ListAck(ack)) => {
                        assert_eq!(ack.result.unwrap_err().as_ref(), "Permission denied");
                    }
                    other => panic!("{other:?}"),
                }
            }
        }

        #[test]
        fn a_read_does_not_need_the_audit_log_to_be_writable() {
            assert!(super::super::is_read_only(&list()));
        }
    }

    mod deliver {
        use std::sync::Mutex as StdMutex;

        use api::{
            notify::{Refusal, Request as NotifyRequest, Response as NotifyResponse},
            provider::{Kind, Provider},
        };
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
                    let correlation_id = deliver.correlation_id;
                    record.lock().unwrap().push(deliver);
                    let response = match answer {
                        None => NotifyResponse::Delivered { correlation_id },
                        Some(refusal) => NotifyResponse::Refused {
                            correlation_id,
                            refusal,
                        },
                    };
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

        async fn account(shared: &Shared, providers: Vec<Provider>) -> AccountId {
            let request = Request::Account(account::Request::Add(account::Add {
                correlation_id: CorrelationId::from(1),
                account: Account {
                    roles: vec![Role::from("ro")],
                    providers,
                },
            }));
            add_ack(&dispatch(shared, &Caller::Local, request).await, 1).unwrap()
        }

        fn ntfy(topic: &str) -> Provider {
            Provider::new(Kind::Ntfy, topic).unwrap()
        }

        async fn deliver(
            shared: &Shared,
            caller: &Caller,
            id: AccountId,
            kind: Kind,
        ) -> Result<(), Reason> {
            let request = Request::Token(token::Request::Deliver(token::Deliver {
                correlation_id: CorrelationId::from(2),
                account_id: id,
                role: Role::from("ro"),
                ttl: api::Ttl::from(3600),
                additional_device: false,
                kind,
            }));
            match dispatch(shared, caller, request).await {
                Response::Token(token::Response::DeliverAck(ack)) => ack.result,
                other => panic!("{other:?}"),
            }
        }

        /// The invite that was handed over, and whether its token still works.
        async fn redeemable(shared: &Shared, delivered: &api::notify::Deliver) -> (Invite, bool) {
            let invite = Invite::decode(delivered.invite.expose()).unwrap();
            let request = Request::Session(session::Request::Auth(session::Auth {
                correlation_id: CorrelationId::from(3),
                token: api::Token::from(invite.token.clone()),
                public_key: csr(),
            }));
            let anonymous = Caller::Anonymous { source: None };
            let ok = matches!(
                dispatch(shared, &anonymous, request).await,
                Response::Session(session::Response::AuthAck(session::AuthAck {
                    result: Ok(_),
                    ..
                }))
            );
            (invite, ok)
        }

        mod delivers {
            use super::*;

            #[tokio::test]
            async fn an_invite_that_pins_this_authd_and_works_once() {
                let (_dir, shared, notify) = delivering(None).await;
                let id = account(&shared, vec![ntfy("bob-topic-1")]).await;

                deliver(&shared, &Caller::Local, id, Kind::Ntfy)
                    .await
                    .unwrap();

                let delivered = notify.seen.lock().unwrap().remove(0);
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
                let id = account(&shared, vec![ntfy("bob-topic-1")]).await;
                let request = Request::Token(token::Request::Deliver(token::Deliver {
                    correlation_id: CorrelationId::from(2),
                    account_id: id,
                    role: Role::from("ro"),
                    ttl: api::Ttl::from(3600),
                    additional_device: false,
                    kind: Kind::Ntfy,
                }));
                let response = dispatch(&shared, &Caller::Local, request).await;
                let Response::Token(token::Response::DeliverAck(ack)) = &response else {
                    panic!("{response:?}");
                };
                assert_eq!(ack.result, Ok(()));
                assert!(!format!("{response:?}").contains("ash-invite"));
            }
        }

        mod revokes_the_token {
            use super::*;

            #[tokio::test]
            async fn when_ash_notify_could_not_deliver() {
                for refusal in [Refusal::Failed, Refusal::NotEnabled, Refusal::TooLong] {
                    let (_dir, shared, notify) = delivering(Some(refusal)).await;
                    let id = account(&shared, vec![ntfy("bob-topic-1")]).await;

                    let reason = deliver(&shared, &Caller::Local, id, Kind::Ntfy)
                        .await
                        .unwrap_err();
                    assert_eq!(reason.as_ref(), refusal.to_string());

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
                let id = account(&shared, vec![ntfy("bob-topic-1")]).await;
                let reason = deliver(&shared, &Caller::Local, id, Kind::Ntfy)
                    .await
                    .unwrap_err();
                assert_eq!(reason.as_ref(), "ash-notify is not reachable");
            }
        }

        mod refuses {
            use super::*;

            #[tokio::test]
            async fn a_kind_the_account_does_not_have_and_makes_no_token() {
                let (_dir, shared, notify) = delivering(None).await;
                let id = account(&shared, vec![ntfy("bob-topic-1")]).await;
                let reason = deliver(&shared, &Caller::Local, id, Kind::Email)
                    .await
                    .unwrap_err();
                assert_eq!(reason.as_ref(), "the account has no email provider");
                assert!(notify.seen.lock().unwrap().is_empty());
            }

            #[tokio::test]
            async fn when_delivery_is_not_set_up() {
                let (_dir, shared) = store().await;
                let id = account(&shared, vec![ntfy("bob-topic-1")]).await;
                let reason = deliver(&shared, &Caller::Local, id, Kind::Ntfy)
                    .await
                    .unwrap_err();
                assert!(reason.as_ref().contains("not set up"), "{reason:?}");
            }

            #[tokio::test]
            async fn a_role_the_account_does_not_have() {
                let (_dir, shared, notify) = delivering(None).await;
                let id = account(&shared, vec![ntfy("bob-topic-1")]).await;
                let request = Request::Token(token::Request::Deliver(token::Deliver {
                    correlation_id: CorrelationId::from(2),
                    account_id: id,
                    role: Role::from("admin"),
                    ttl: api::Ttl::from(3600),
                    additional_device: false,
                    kind: Kind::Ntfy,
                }));
                let response = dispatch(&shared, &Caller::Local, request).await;
                assert!(format!("{response:?}").contains("Err"), "{response:?}");
                assert!(notify.seen.lock().unwrap().is_empty());
            }

            #[tokio::test]
            async fn anyone_but_administration() {
                let (_dir, shared, notify) = delivering(None).await;
                let id = account(&shared, vec![ntfy("bob-topic-1")]).await;
                let anonymous = Caller::Anonymous { source: None };
                for caller in [&anonymous, &Caller::Server] {
                    let reason = deliver(&shared, caller, id, Kind::Ntfy).await.unwrap_err();
                    assert_eq!(reason.as_ref(), "Permission denied");
                }
                assert!(notify.seen.lock().unwrap().is_empty());
            }
        }

        mod audit {
            use super::*;

            #[tokio::test]
            async fn names_the_provider_and_never_the_token_the_invite_or_the_address() {
                let (_dir, shared, notify) = delivering(None).await;
                let id = account(&shared, vec![ntfy("deliver-canary-topic-8c4e")]).await;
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
                let request = Request::Admin(admin::Request::Deliver(admin::Deliver {
                    correlation_id: CorrelationId::from(2),
                    handle: handle.to_owned(),
                    provider,
                }));
                match dispatch(shared, caller, request).await {
                    Response::Admin(admin::Response::DeliverAck(ack)) => ack.result,
                    other => panic!("{other:?}"),
                }
            }

            async fn pending_tokens(shared: &Shared) -> usize {
                shared.store.lock().await.list_tokens(None).tokens.len()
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
                let listed = shared.store.lock().await.list_tokens(None).tokens;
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
                    let reason = invite(&shared, &Caller::Local, "carol", ntfy("carol-topic-1"))
                        .await
                        .unwrap_err();
                    assert_eq!(reason.as_ref(), refusal.to_string());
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
                let anonymous = Caller::Anonymous { source: None };
                for caller in [&anonymous, &Caller::Server] {
                    let reason = invite(&shared, caller, "carol", ntfy("carol-topic-1"))
                        .await
                        .unwrap_err();
                    assert_eq!(reason.as_ref(), "Permission denied");
                }
                assert!(notify.seen.lock().unwrap().is_empty());
            }

            #[tokio::test]
            async fn when_delivery_is_not_set_up_no_token_is_made() {
                let (_dir, shared) = store().await;
                let reason = invite(&shared, &Caller::Local, "carol", ntfy("carol-topic-1"))
                    .await
                    .unwrap_err();
                assert!(reason.as_ref().contains("not set up"), "{reason:?}");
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
        use api::provider::{Kind, Provider};

        use super::*;

        fn provider(kind: Kind, value: &str) -> Provider {
            Provider::new(kind, value).unwrap()
        }

        fn account_with(providers: Vec<Provider>) -> Request {
            Request::Account(account::Request::Add(account::Add {
                correlation_id: CorrelationId::from(1),
                account: Account {
                    roles: vec![Role::from("ro")],
                    providers,
                },
            }))
        }

        async fn add(shared: &Shared, providers: Vec<Provider>) -> AccountId {
            let response = dispatch(shared, &Caller::Local, account_with(providers)).await;
            add_ack(&response, 1).expect("the account must be added")
        }

        async fn set(
            shared: &Shared,
            caller: &Caller,
            id: AccountId,
            providers: Vec<Provider>,
        ) -> Result<(), Reason> {
            let request = Request::Account(account::Request::AddProviders(account::AddProviders {
                correlation_id: CorrelationId::from(2),
                account_id: id,
                providers,
            }));
            match dispatch(shared, caller, request).await {
                Response::Account(account::Response::AddProvidersAck(ack)) => ack.result,
                other => panic!("{other:?}"),
            }
        }

        async fn unset(shared: &Shared, id: AccountId, kinds: Vec<Kind>) -> Result<(), Reason> {
            let request = Request::Account(account::Request::RemoveProviders(
                account::RemoveProviders {
                    correlation_id: CorrelationId::from(3),
                    account_id: id,
                    kinds,
                },
            ));
            match dispatch(shared, &Caller::Local, request).await {
                Response::Account(account::Response::RemoveProvidersAck(ack)) => ack.result,
                other => panic!("{other:?}"),
            }
        }

        async fn providers_of(shared: &Shared, id: AccountId) -> Vec<Provider> {
            let request = Request::Account(account::Request::Get(account::Get {
                correlation_id: CorrelationId::from(4),
                id,
            }));
            match dispatch(shared, &Caller::Local, request).await {
                Response::Account(account::Response::GetAck(ack)) => ack.result.unwrap().providers,
                other => panic!("{other:?}"),
            }
        }

        #[tokio::test]
        async fn are_set_replaced_and_removed_over_the_wire() {
            let (_dir, shared) = store().await;
            let id = add(&shared, vec![provider(Kind::Email, "old@example.com")]).await;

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
            let id = add(&shared, vec![]).await;

            // built by hand, not through `Provider::new`, as a hostile peer
            // would
            let sneaky = Provider::Ntfy {
                topic: "../secret-topic-x".into(),
            };
            let reason = set(&shared, &Caller::Local, id, vec![sneaky])
                .await
                .unwrap_err();
            assert!(!reason.as_ref().contains("secret-topic-x"), "{reason:?}");
            assert!(providers_of(&shared, id).await.is_empty());

            let twice = vec![
                provider(Kind::Email, "a@example.com"),
                provider(Kind::Email, "b@example.com"),
            ];
            let reason = set(&shared, &Caller::Local, id, twice).await.unwrap_err();
            assert!(
                reason.as_ref().contains("more than one email"),
                "{reason:?}"
            );
            assert!(providers_of(&shared, id).await.is_empty());
        }

        #[tokio::test]
        async fn a_new_account_is_checked_too() {
            let (_dir, shared) = store().await;
            let bad = Provider::Slack {
                user_id: "nope".into(),
            };
            let response = dispatch(&shared, &Caller::Local, account_with(vec![bad])).await;
            assert!(format!("{response:?}").contains("invalid slack provider"));

            let twice = vec![
                provider(Kind::Email, "a@example.com"),
                provider(Kind::Email, "b@example.com"),
            ];
            let response = dispatch(&shared, &Caller::Local, account_with(twice)).await;
            assert!(format!("{response:?}").contains("more than one email"));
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
            let id = add(&shared, vec![]).await;
            let email = vec![provider(Kind::Email, "a@example.com")];
            let anonymous = Caller::Anonymous { source: None };
            for caller in [&anonymous, &Caller::Server] {
                let reason = set(&shared, caller, id, email.clone()).await.unwrap_err();
                assert_eq!(reason.as_ref(), "Permission denied");
            }
            assert!(providers_of(&shared, id).await.is_empty());
        }

        #[tokio::test]
        async fn the_audit_log_names_the_kinds_and_never_the_addresses() {
            let (_dir, shared) = store().await;
            let address = "audit-canary-7f3a9c@example.com";
            let topic = "audit-canary-topic-7f3a9c";
            let id = add(&shared, vec![provider(Kind::Email, address)]).await;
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
