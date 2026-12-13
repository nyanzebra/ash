//! `ash admin web`: a page for the administrator's own browser, with every
//! task `ash admin` has and an editor for role definitions that is served by
//! the same language server as `ash admin lsp`.
//!
//! It runs on the administrator's machine and uses the administrator's
//! certificate, like the command line does: nothing new can reach authd that
//! the administrator could not already ask for, and no server holds an admin
//! key for it. What has to be defended is the page itself, from other pages
//! of the same browser:
//!
//! * it listens on the loopback address only, on a port of its own;
//! * the page and its address carry a random secret (in the URL fragment, which
//!   a browser never sends anywhere) that every call to `/api` must show, so a
//!   page of another origin, which cannot read it, cannot call;
//! * `Host` must be the loopback address (DNS rebinding) and `Origin`, if there
//!   is one, must be this server (cross-site requests);
//! * what is read and how long it takes is bounded, and every connection is
//!   closed after its answer.
//!
//! Invites are secrets. They are in the answer to the call that made them and
//! nowhere else: not in the log (which has the method and the path only), not
//! kept here, and not cached.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context as _, Result, anyhow};
use api::{account, admin, role, session, token, token::TokenId};
use ash_types::{Role, RoleList, Ttl, provider, provider::Kind, provider::Provider};
use axum::{
    Router,
    body::{Body, Bytes},
    extract::State as AxState,
    http::{HeaderMap, HeaderValue, StatusCode},
    response::Response,
};
use clap::Args as ClapArgs;
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{
    net::TcpListener,
    sync::{Mutex, Semaphore},
    time::timeout,
};

use crate::{
    admin::{DEFAULT_CERT_TTL_SECS, INVITE_TTL_SECS, make_invite, parse_id, parse_role},
    lsp,
    ops::Remote,
    timefmt,
};

/// The head of a request: the request line and the headers.
const MAX_HEAD: usize = 16 * 1024;
/// The body of a request. A role definition is at most 32 KiB.
const MAX_BODY: usize = lsp::MAX_MESSAGE;
/// How long a request may take to arrive, and to be answered.
const READ_TIME: Duration = Duration::from_secs(10);
const WORK_TIME: Duration = Duration::from_secs(60);
/// Connections served at once.
const MAX_CONNECTIONS: usize = 32;

#[derive(ClapArgs)]
pub struct Args {
    /// The port to listen on, on 127.0.0.1 (default: one the system picks).
    #[arg(long, default_value_t = 0)]
    port: u16,
}

/// What the page is made of. The editor (Monaco) comes with the binary:
/// nothing is fetched from anywhere when the page is opened.
mod assets {
    pub(super) struct Asset {
        pub(super) path: &'static str,
        pub(super) body: &'static [u8],
        pub(super) gzip: bool,
    }

    macro_rules! plain {
        ($path:literal, $file:literal) => {
            Asset {
                path: $path,
                body: include_bytes!(concat!("../web/", $file)),
                gzip: false,
            }
        };
    }

    macro_rules! gz {
        ($($file:literal),* $(,)?) => {
            [$(Asset {
                path: concat!("/monaco/", $file),
                body: include_bytes!(concat!("../web/monaco/", $file, ".gz")),
                gzip: true,
            }),*]
        };
    }

    pub(super) const PAGE: [Asset; 3] = [
        plain!("/", "index.html"),
        plain!("/app.js", "app.js"),
        plain!("/app.css", "app.css"),
    ];

    pub(super) const MONACO: [Asset; 11] = gz![
        "vs/loader.js",
        "vs/index.js",
        "vs/editor-CG9c2pE-.js",
        "vs/toggleHighContrast-CmI6H2gJ.js",
        "vs/index-BVflv2uG.js",
        "vs/monaco.contribution-BRs4bdz5.js",
        "vs/monaco.contribution-ChoOM5Gg.js",
        "vs/monaco.contribution-DKFaWvum.js",
        "vs/monaco.contribution-DbKqsbmO.js",
        "vs/basic-languages/monaco.contribution.js",
        "vs/editor/editor.main.css",
    ];

    /// The worker is its own entry, it is not an AMD module.
    pub(super) const WORKER: [Asset; 1] = gz!["vs/assets/editor.worker-Dpo8bqBT.js"];

    pub(super) fn find(path: &str) -> Option<&'static Asset> {
        PAGE.iter()
            .chain(MONACO.iter())
            .chain(WORKER.iter())
            .find(|asset| asset.path == path)
    }

    /// The starting points an administrator can pick for a new role.
    pub(super) const TEMPLATES: [(&str, &str); 8] = [
        (
            "read-only",
            include_str!("../../templates/roles/read-only.toml"),
        ),
        (
            "developer",
            include_str!("../../templates/roles/developer.toml"),
        ),
        (
            "on-call",
            include_str!("../../templates/roles/on-call.toml"),
        ),
        (
            "auditor",
            include_str!("../../templates/roles/auditor.toml"),
        ),
        (
            "ci-runner",
            include_str!("../../templates/roles/ci-runner.toml"),
        ),
        (
            "contractor",
            include_str!("../../templates/roles/contractor.toml"),
        ),
        (
            "db-admin",
            include_str!("../../templates/roles/db-admin.toml"),
        ),
        (
            "locked-down",
            include_str!("../../templates/roles/locked-down.toml"),
        ),
    ];
}

/// An answer that is an error, as the page is told.
#[derive(Debug)]
struct Fail {
    status: u16,
    message: String,
}

fn fail(status: u16, message: impl Into<String>) -> Fail {
    Fail {
        status,
        message: message.into(),
    }
}

impl From<broto::BoundExceeded> for Fail {
    fn from(err: broto::BoundExceeded) -> Self {
        fail(422, err.to_string())
    }
}

impl From<ash_types::provider::InvalidProvider> for Fail {
    fn from(err: ash_types::provider::InvalidProvider) -> Self {
        fail(422, err.to_string())
    }
}

/// What authd, or the profile, said: the page shows it as it is.
impl From<anyhow::Error> for Fail {
    fn from(err: anyhow::Error) -> Self {
        fail(422, format!("{err:#}"))
    }
}

/// What a call is, once it has been admitted and its body read.
struct Request {
    method: String,
    path: String,
    query: String,
    headers: HeaderMap,
    body: Bytes,
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        header(&self.headers, name)
    }

    fn json<T: for<'de> Deserialize<'de>>(&self) -> Result<T, Fail> {
        if self
            .header("content-type")
            .map(|t| t.split(';').next().unwrap_or("").trim())
            != Some("application/json")
        {
            return Err(fail(415, "the body is JSON"));
        }
        serde_json::from_slice(&self.body).map_err(|e| fail(400, format!("bad request: {e}")))
    }

    fn param(&self, name: &str) -> Option<String> {
        serde_urlencoded::from_str::<Vec<(String, String)>>(&self.query)
            .ok()?
            .into_iter()
            .find_map(|(key, value)| (key == name).then_some(value))
    }
}

/// What every answer says about itself. The page may load its own files and
/// nothing else, and may not be put in a frame.
const SECURITY_HEADERS: [(&str, &str); 7] = [
    ("cache-control", "no-store"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    ("x-frame-options", "DENY"),
    (
        "content-security-policy",
        "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
         img-src 'self' data:; font-src 'self' data:; connect-src 'self'; worker-src 'self'; \
         base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    ),
];

/// An answer, with what every answer says about itself.
fn answer(status: u16, content_type: &str, gzip: bool, body: Vec<u8>) -> Response {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() =
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(content_type) {
        headers.insert("content-type", value);
    }
    if gzip {
        headers.insert("content-encoding", HeaderValue::from_static("gzip"));
    }
    for (name, value) in SECURITY_HEADERS {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

fn refusal(fail: Fail) -> Response {
    let body = json!({ "error": fail.message }).to_string();
    answer(fail.status, "application/json", false, body.into_bytes())
}

fn content_type(path: &str) -> &'static str {
    match path.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        _ if path == "/" => "text/html; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Compares in a time that does not depend on where the texts differ.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |diff, (x, y)| diff | (x ^ y))
            == 0
}

/// 32 random bytes from the system, as hex.
fn new_secret() -> Result<String> {
    use std::io::Read as _;
    let mut bytes = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .context("cannot get random bytes from the system")?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

struct State {
    remote: Arc<Remote>,
    secret: String,
    /// The `Host` values that are this server.
    hosts: [String; 2],
    lsp: Mutex<lsp::Server<Arc<Remote>>>,
}

impl State {
    fn new(remote: Remote, port: u16, secret: String) -> Self {
        let remote = Arc::new(remote);
        Self {
            lsp: Mutex::new(lsp::Server::new(remote.clone())),
            remote,
            secret,
            hosts: [format!("127.0.0.1:{port}"), format!("localhost:{port}")],
        }
    }

    /// Whether the request may be served at all, before what it asks for is
    /// looked at (and before its body is read).
    fn admit(&self, headers: &HeaderMap) -> Result<(), Fail> {
        let host = header(headers, "host").unwrap_or("");
        if !self.hosts.iter().any(|h| h == host) {
            return Err(fail(403, "this is not the address of the server"));
        }
        if let Some(origin) = header(headers, "origin")
            && !self.hosts.iter().any(|h| origin == format!("http://{h}"))
        {
            return Err(fail(403, "a request from another origin"));
        }
        if let Some(site) = header(headers, "sec-fetch-site")
            && !matches!(site, "same-origin" | "none")
        {
            return Err(fail(403, "a request from another site"));
        }
        let announced = header(headers, "content-length").and_then(|n| n.parse::<usize>().ok());
        if announced.is_some_and(|n| n > MAX_BODY) {
            return Err(fail(413, "the body is too large"));
        }
        Ok(())
    }

    fn authenticate(&self, request: &Request) -> Result<(), Fail> {
        let given = request
            .header("authorization")
            .and_then(|value| value.strip_prefix("Bearer "))
            .unwrap_or("");
        if same(given, &self.secret) {
            Ok(())
        } else {
            Err(fail(
                401,
                "the page does not have the secret: open the address `ash admin web` printed",
            ))
        }
    }

    async fn serve(&self, request: Request) -> (u16, &'static str, bool, Vec<u8>) {
        let json = |status: u16, value: Value| {
            (
                status,
                "application/json",
                false,
                value.to_string().into_bytes(),
            )
        };
        if let Some(path) = request.path.strip_prefix("/api/") {
            let result = match self.authenticate(&request) {
                Ok(()) => self.api(path, &request).await,
                Err(f) => Err(f),
            };
            return match result {
                Ok(value) => json(200, value),
                Err(f) => json(f.status, json!({ "error": f.message })),
            };
        }
        if request.method != "GET" {
            return json(405, json!({ "error": "only GET" }));
        }
        match assets::find(&request.path) {
            Some(asset) => (
                200,
                content_type(asset.path),
                asset.gzip,
                asset.body.to_vec(),
            ),
            None => json(404, json!({ "error": "no such page" })),
        }
    }

    async fn api(&self, path: &str, request: &Request) -> Result<Value, Fail> {
        let get = request.method == "GET";
        let post = request.method == "POST";
        let remote = &*self.remote;
        match path {
            "state" if get => Ok(json!({
                "profile": remote.profile.name(),
                "authd": remote.info.authd,
                "ashd": remote.info.ashd,
                "invite_minutes": INVITE_TTL_SECS / 60,
                "templates": assets::TEMPLATES.iter().map(|(name, text)| json!({ "name": name, "text": text })).collect::<Vec<_>>(),
            })),
            "accounts" if get => {
                let accounts = remote.accounts().await?;
                Ok(json!(
                    accounts
                        .iter()
                        .map(|a| json!({
                            "id": a.id.to_string(),
                            "roles": a.roles.iter().map(ToString::to_string).collect::<Vec<_>>(),
                            // which kinds, never where they lead
                            "providers": a.providers.iter().map(ToString::to_string).collect::<Vec<_>>(),
                        }))
                        .collect::<Vec<_>>()
                ))
            }
            "roles" if get => {
                let roles = remote.call(role::List {}).await?;
                Ok(json!(
                    roles.iter().map(ToString::to_string).collect::<Vec<_>>()
                ))
            }
            "role" if get => {
                let role = role(request.param("role").unwrap_or_default())?;
                let text = remote.call(role::Get { role }).await?;
                Ok(json!({ "template": String::from_utf8_lossy(&text) }))
            }
            "tokens" if get => {
                let tokens = remote.tokens().await?;
                Ok(json!(tokens.iter().map(token_json).collect::<Vec<_>>()))
            }
            "admins" if get => {
                let admins = remote.call(admin::List {}).await?;
                Ok(json!(
                    admins
                        .iter()
                        .map(|a| json!({
                            "id": a.id.to_string(),
                            "handle": a.handle,
                            "not_after": a.not_after,
                            "revoked": a.revoked,
                        }))
                        .collect::<Vec<_>>()
                ))
            }
            "sessions" if get => {
                let account = request.param("account").filter(|a| !a.is_empty());
                let named = request.param("role").filter(|r| !r.is_empty());
                let account = account.as_deref().map(id).transpose()?;
                let named = named.map(role).transpose()?;
                let sessions = remote.sessions(account, named).await?;
                Ok(json!(
                    sessions
                        .iter()
                        .map(|s| json!({
                            "id": s.id.to_string(),
                            "account": s.account_id.to_string(),
                            "role": s.role.to_string(),
                            "expires_at": s.expires_at,
                        }))
                        .collect::<Vec<_>>()
                ))
            }
            "lsp" if post => {
                let message: Value = request.json()?;
                let mut server = self.lsp.lock().await;
                let mut out = server.handle(message).await;
                out.extend(server.flush().await);
                Ok(json!(out))
            }
            _ if post => self.change(path, request).await,
            _ => Err(fail(404, "no such call")),
        }
    }

    /// The calls that change something.
    async fn change(&self, path: &str, request: &Request) -> Result<Value, Fail> {
        let remote = &*self.remote;
        match path {
            "account-add" => {
                let body: AccountAdd = request.json()?;
                let account = account::Account {
                    roles: roles(body.roles)?,
                    providers: providers(&body.providers)?.try_into()?,
                };
                account.validate()?;
                let id = remote.call(account::Add { account }).await?;
                Ok(json!({ "id": id.to_string() }))
            }
            "account-remove" => {
                let body: Id = request.json()?;
                let revoked = remote.call(account::Remove { id: id(&body.id)? }).await?;
                Ok(json!({ "revoked_sessions": revoked.len() }))
            }
            "account-roles-add" => {
                let body: AccountRoles = request.json()?;
                let (account_id, roles) = (id(&body.id)?, roles(body.roles)?);
                remote.call(account::AddRoles { account_id, roles }).await?;
                Ok(json!({}))
            }
            "account-roles-remove" => {
                let body: AccountRoles = request.json()?;
                let (account_id, roles) = (id(&body.id)?, roles(body.roles)?);
                let revoked = remote
                    .call(account::RemoveRoles { account_id, roles })
                    .await?;
                Ok(json!({ "revoked_sessions": revoked.len() }))
            }
            "account-providers-add" => {
                let body: AccountProviders = request.json()?;
                let providers = providers(&body.providers)?;
                provider::check(&providers)?;
                remote
                    .call(account::AddProviders {
                        account_id: id(&body.id)?,
                        providers: providers.try_into()?,
                    })
                    .await?;
                Ok(json!({}))
            }
            "account-providers-remove" => {
                let body: AccountKinds = request.json()?;
                let kinds = body
                    .kinds
                    .iter()
                    .map(|k| k.parse::<Kind>().map_err(|e| fail(400, e.to_string())))
                    .collect::<Result<Vec<_>, _>>()?;
                remote
                    .call(account::RemoveProviders {
                        account_id: id(&body.id)?,
                        kinds: kinds.try_into()?,
                    })
                    .await?;
                Ok(json!({}))
            }
            "role-add" => {
                let body: RoleAdd = request.json()?;
                let template = body.template.unwrap_or_default().into_bytes();
                let role = role(body.role)?;
                let template = template.try_into()?;
                remote.call(role::Add { role, template }).await?;
                Ok(json!({}))
            }
            "role-remove" => {
                let body: RoleName = request.json()?;
                let role = role(body.role)?;
                let revoked = remote.call(role::Remove { role }).await?;
                Ok(json!({ "revoked_sessions": revoked.len() }))
            }
            "token" => {
                let body: TokenRequest = request.json()?;
                let (account, role) = (id(&body.account)?, role(body.role)?);
                let ttl = Ttl::from(body.ttl.unwrap_or(DEFAULT_CERT_TTL_SECS));
                match body.deliver {
                    Some(kind) => {
                        let kind = kind.parse::<Kind>().map_err(|e| fail(400, e.to_string()))?;
                        remote
                            .call(token::Deliver {
                                account_id: account,
                                role,
                                ttl,
                                additional_device: body.additional_device,
                                kind,
                            })
                            .await?;
                        Ok(
                            json!({ "delivered": kind.to_string(), "minutes": INVITE_TTL_SECS / 60 }),
                        )
                    }
                    None => {
                        let token = remote
                            .call(token::Generate {
                                account_id: account,
                                role,
                                ttl,
                                additional_device: body.additional_device,
                            })
                            .await?;
                        self.invite_json(body.ashd, token)
                    }
                }
            }
            "token-revoke" => {
                let body: Id = request.json()?;
                let id = body
                    .id
                    .parse::<TokenId>()
                    .map_err(|e| fail(400, e.to_string()))?;
                remote.call(token::Revoke { id }).await?;
                Ok(json!({}))
            }
            "invite" => {
                let body: InviteRequest = request.json()?;
                match body.deliver {
                    Some(provider) => {
                        let provider = provider
                            .parse::<Provider>()
                            .map_err(|e| fail(400, e.to_string()))?;
                        let kind = provider.kind();
                        remote
                            .call(admin::Deliver {
                                handle: body.handle,
                                provider,
                            })
                            .await?;
                        Ok(
                            json!({ "delivered": kind.to_string(), "minutes": INVITE_TTL_SECS / 60 }),
                        )
                    }
                    None => {
                        let token = remote
                            .call(admin::Invite {
                                handle: body.handle,
                            })
                            .await?;
                        self.invite_json(body.ashd, token)
                    }
                }
            }
            "admin-revoke" => {
                let body: Id = request.json()?;
                remote.call(admin::Revoke { id: id(&body.id)? }).await?;
                Ok(json!({}))
            }
            "session-revoke" => {
                let body: Id = request.json()?;
                remote
                    .call(session::Revoke {
                        session_id: id(&body.id)?,
                    })
                    .await?;
                Ok(json!({}))
            }
            _ => Err(fail(404, "no such call")),
        }
    }

    /// The invite for the page to show once.
    fn invite_json(&self, ashd: Option<String>, token: ash_types::Token) -> Result<Value, Fail> {
        let invite = make_invite(
            &self.remote.profile,
            &self.remote.info,
            ashd.filter(|a| !a.is_empty()),
            token,
            timefmt::now_unix(),
        )?;
        Ok(json!({ "invite": invite.format(), "minutes": INVITE_TTL_SECS / 60 }))
    }
}

fn token_json(entry: &token::Entry) -> Value {
    let target = match &entry.target {
        token::Target::Account { account_id, role } => {
            json!({ "account": account_id.to_string(), "role": role.to_string() })
        }
        token::Target::Admin { handle } => json!({ "admin": handle }),
    };
    json!({
        "id": entry.id.to_string(),
        "target": target,
        "expires_at": entry.expires_at,
        "additional_device": entry.additional_device,
    })
}

fn id<T: std::str::FromStr>(text: &str) -> Result<T, Fail> {
    parse_id(text).map_err(|e| fail(400, e.to_string()))
}

fn role(name: String) -> Result<Role, Fail> {
    parse_role(name).map_err(|e| fail(400, e.to_string()))
}

fn roles(names: Vec<String>) -> Result<RoleList, Fail> {
    names
        .into_iter()
        .map(role)
        .collect::<Result<Vec<_>, _>>()?
        .try_into()
        .map_err(|e: broto::BoundExceeded| fail(422, e.to_string()))
}

fn providers(texts: &[String]) -> Result<Vec<Provider>, Fail> {
    texts
        .iter()
        .map(|text| {
            text.parse()
                .map_err(|e: ash_types::provider::InvalidProvider| fail(400, e.to_string()))
        })
        .collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Id {
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleName {
    role: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountAdd {
    roles: Vec<String>,
    #[serde(default)]
    providers: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountRoles {
    id: String,
    roles: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountProviders {
    id: String,
    providers: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountKinds {
    id: String,
    kinds: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleAdd {
    role: String,
    /// Without it the server's own file for the role is used.
    template: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenRequest {
    account: String,
    role: String,
    ttl: Option<u64>,
    #[serde(default)]
    additional_device: bool,
    ashd: Option<String>,
    /// A provider kind: the server sends the invite and nobody here sees it.
    deliver: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteRequest {
    handle: String,
    ashd: Option<String>,
    /// `<kind>=<where>`.
    deliver: Option<String>,
}

/// The one handler: admitted by its head, then its body is read (to a limit),
/// then it is answered.
async fn handle(AxState(state): AxState<Arc<State>>, request: axum::extract::Request) -> Response {
    let (parts, body) = request.into_parts();
    if let Err(f) = state.admit(&parts.headers) {
        return refusal(f);
    }
    // the method and the path: no query, no body, no header
    log::info!("{} {}", parts.method, parts.uri.path());
    let body = match axum::body::to_bytes(body, MAX_BODY).await {
        Ok(body) => body,
        Err(err) if err.to_string().contains("length limit") => {
            return refusal(fail(413, "the body is too large"));
        }
        Err(_) => return refusal(fail(400, "the body is not complete")),
    };
    let request = Request {
        method: parts.method.to_string(),
        path: parts.uri.path().to_owned(),
        query: parts.uri.query().unwrap_or("").to_owned(),
        headers: parts.headers,
        body,
    };
    let (status, kind, gzip, body) = state.serve(request).await;
    answer(status, kind, gzip, body)
}

/// Serves until interrupted.
pub(crate) async fn run(remote: Remote, args: Args) -> Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, args.port))
        .await
        .context("cannot listen on the loopback address")?;
    serve(listener, remote, new_secret()?, true).await
}

async fn serve(
    listener: TcpListener,
    remote: Remote,
    secret: String,
    announce: bool,
) -> Result<()> {
    let SocketAddr::V4(addr) = listener.local_addr()? else {
        return Err(anyhow!("not an IPv4 address"));
    };
    let state = Arc::new(State::new(remote, addr.port(), secret));
    if announce {
        // the one place the secret is written
        println!("Open this address in your browser (it is a secret, do not share it):");
        println!("http://127.0.0.1:{}/#{}", addr.port(), state.secret);
        println!(
            "Administering {} as the administrator of profile `{}`. Ctrl-C stops it.",
            state.remote.info.authd,
            state.remote.profile.name()
        );
    }
    let app = Router::new().fallback(handle).with_state(state);
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (stream, _) = tokio::select! {
            accepted = listener.accept() => accepted?,
            _ = tokio::signal::ctrl_c() => return Ok(()),
        };
        // a client that opens more than that waits, it does not use more
        let Ok(permit) = limit.clone().acquire_owned().await else {
            return Ok(());
        };
        let service = TowerToHyperService::new(app.clone());
        tokio::spawn(async move {
            // one answer, then the connection closes; a head that is slow or
            // too large is refused by hyper
            let connection = http1::Builder::new()
                .keep_alive(false)
                .timer(TokioTimer::new())
                .header_read_timeout(READ_TIME)
                .max_buf_size(MAX_HEAD)
                .serve_connection(TokioIo::new(stream), service);
            if let Ok(Err(err)) = timeout(WORK_TIME, connection).await {
                log::debug!("the connection ended: {err}");
            }
            drop(permit);
        });
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::TcpStream,
    };

    use super::*;
    use crate::profile::{Info, Profile};

    const SECRET: &str = "s3cret";

    /// A server whose authd is nobody: it answers what does not need authd.
    async fn start(dir: &Path) -> (u16, tokio::task::JoinHandle<Result<()>>) {
        let profile = Profile::at(dir, "p").unwrap();
        profile.create().unwrap();
        let info = Info {
            authd: "127.0.0.1:1".to_owned(),
            ashd: None,
        };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let remote = Remote::new(profile, info);
        let task = tokio::spawn(serve(listener, remote, SECRET.to_owned(), false));
        (port, task)
    }

    struct Reply {
        status: u16,
        headers: String,
        body: Vec<u8>,
    }

    /// Sends `raw` as it is, and reads the whole answer.
    async fn send(port: u16, raw: &[u8]) -> Reply {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        stream.write_all(raw).await.unwrap();
        // the request is all there is: a server that waits for more is told
        stream.shutdown().await.unwrap();
        let mut all = vec![];
        let _ = stream.read_to_end(&mut all).await;
        let split = all.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&all[..split]).into_owned();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        Reply {
            status,
            headers: head,
            body: all[split + 4..].to_vec(),
        }
    }

    fn get(port: u16, path: &str, extra: &str) -> Vec<u8> {
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{extra}\r\n").into_bytes()
    }

    fn post(port: u16, path: &str, extra: &str, body: &str) -> Vec<u8> {
        format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra}\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn bearer() -> String {
        format!("Authorization: Bearer {SECRET}\r\n")
    }

    mod the_page {
        use super::*;

        #[tokio::test]
        async fn is_served_from_the_binary_with_its_limits_on_it() {
            let dir = tempfile::tempdir().unwrap();
            let (port, _task) = start(dir.path()).await;
            for path in ["/", "/app.js", "/app.css"] {
                let reply = send(port, &get(port, path, "")).await;
                assert_eq!(reply.status, 200, "{path}");
                assert!(!reply.body.is_empty());
                assert!(
                    reply
                        .headers
                        .contains("content-security-policy: default-src 'none'")
                );
                assert!(reply.headers.contains("frame-ancestors 'none'"));
                assert!(reply.headers.contains("cache-control: no-store"));
                assert!(reply.headers.contains("connection: close"));
                assert!(!reply.headers.contains("access-control"), "no CORS, ever");
            }
            let editor = send(port, &get(port, "/monaco/vs/loader.js", "")).await;
            assert_eq!(editor.status, 200);
            assert!(editor.headers.contains("content-encoding: gzip"));
            assert_eq!(&editor.body[..2], [0x1f, 0x8b], "gzip as stored");
            assert_eq!(send(port, &get(port, "/nothing", "")).await.status, 404);
        }

        #[tokio::test]
        async fn does_not_need_the_secret_and_holds_none() {
            let dir = tempfile::tempdir().unwrap();
            let (port, _task) = start(dir.path()).await;
            for asset in assets::PAGE.iter() {
                let text = String::from_utf8_lossy(asset.body);
                assert!(!text.contains(SECRET));
                assert!(
                    !text.contains("http://") && !text.contains("https://"),
                    "{}: no outside address",
                    asset.path
                );
            }
            let _ = port;
        }
    }

    mod the_api {
        use super::*;

        #[tokio::test]
        async fn needs_the_secret() {
            let dir = tempfile::tempdir().unwrap();
            let (port, _task) = start(dir.path()).await;
            assert_eq!(send(port, &get(port, "/api/roles", "")).await.status, 401);
            let wrong = "Authorization: Bearer nope\r\n";
            assert_eq!(
                send(port, &get(port, "/api/roles", wrong)).await.status,
                401
            );
            // a prefix of the secret, or the secret and more
            let prefix = "Authorization: Bearer s3cre\r\n";
            assert_eq!(
                send(port, &get(port, "/api/roles", prefix)).await.status,
                401
            );
            let longer = "Authorization: Bearer s3cret0\r\n";
            assert_eq!(
                send(port, &get(port, "/api/roles", longer)).await.status,
                401
            );
            // with it, the call goes on to authd, which is not there
            let reply = send(port, &get(port, "/api/roles", &bearer())).await;
            assert_eq!(reply.status, 422);
            // the secret in the address is not it
            let reply = send(port, &get(port, &format!("/api/roles?token={SECRET}"), "")).await;
            assert_eq!(reply.status, 401);
        }

        #[tokio::test]
        async fn is_for_this_server_only() {
            let dir = tempfile::tempdir().unwrap();
            let (port, _task) = start(dir.path()).await;
            let with = |extra: &str| get(port, "/api/state", &format!("{}{extra}", bearer()));

            assert_eq!(send(port, &with("")).await.status, 200);
            assert_eq!(
                send(port, &with(&format!("Origin: http://127.0.0.1:{port}\r\n")))
                    .await
                    .status,
                200
            );
            assert_eq!(
                send(port, &with("Origin: http://evil.example\r\n"))
                    .await
                    .status,
                403
            );
            assert_eq!(send(port, &with("Origin: null\r\n")).await.status, 403);
            assert_eq!(
                send(port, &with("Sec-Fetch-Site: cross-site\r\n"))
                    .await
                    .status,
                403
            );
            assert_eq!(
                send(port, &with("Sec-Fetch-Site: same-site\r\n"))
                    .await
                    .status,
                403
            );
            assert_eq!(
                send(port, &with("Sec-Fetch-Site: same-origin\r\n"))
                    .await
                    .status,
                200
            );

            // DNS rebinding: the name is somebody else's, the machine is ours
            let rebound = format!(
                "GET /api/state HTTP/1.1\r\nHost: evil.example:{port}\r\n{}\r\n",
                bearer()
            );
            assert_eq!(send(port, rebound.as_bytes()).await.status, 403);
            let wrong_port = format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                port.wrapping_add(1)
            );
            assert_eq!(send(port, wrong_port.as_bytes()).await.status, 403);
            let none = "GET / HTTP/1.1\r\n\r\n";
            assert_eq!(send(port, none.as_bytes()).await.status, 403);
        }

        #[tokio::test]
        async fn takes_json_and_only_the_fields_it_knows() {
            let dir = tempfile::tempdir().unwrap();
            let (port, _task) = start(dir.path()).await;
            let call = |body: &str| post(port, "/api/session-revoke", &bearer(), body);
            assert_eq!(
                send(port, &call("{\"id\":\"x\"}")).await.status,
                400,
                "not an id"
            );
            assert_eq!(
                send(port, &call("{\"id\":\"1\",\"more\":1}")).await.status,
                400
            );
            assert_eq!(send(port, &call("nonsense")).await.status, 400);
            // a form is not JSON, which is what keeps a plain form post out
            let form = format!(
                "POST /api/session-revoke HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: text/plain\r\nContent-Length: 8\r\n{}\r\nid=1&x=2",
                bearer()
            );
            assert_eq!(send(port, form.as_bytes()).await.status, 415);
            assert_eq!(
                send(port, &get(port, "/api/session-revoke", &bearer()))
                    .await
                    .status,
                404
            );
            assert_eq!(
                send(port, &post(port, "/api/nothing", &bearer(), "{}"))
                    .await
                    .status,
                404
            );
            let put = format!(
                "PUT /api/roles HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{}\r\n",
                bearer()
            );
            assert_eq!(send(port, put.as_bytes()).await.status, 404);
            let put = format!("DELETE / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
            assert_eq!(send(port, put.as_bytes()).await.status, 405);
        }

        #[tokio::test]
        async fn checks_what_it_is_given_before_asking_authd() {
            let dir = tempfile::tempdir().unwrap();
            let (port, _task) = start(dir.path()).await;
            let call = |path: &str, body: &str| post(port, path, &bearer(), body);
            // each of these is refused here, and would have been a 422 from a
            // call that failed to reach authd
            for (path, body) in [
                ("/api/account-add", r#"{"roles":["../etc"]}"#),
                (
                    "/api/account-add",
                    r#"{"roles":["ro"],"providers":["email=nonsense"]}"#,
                ),
                (
                    "/api/account-add",
                    r#"{"roles":["ro"],"providers":["fax=1"]}"#,
                ),
                ("/api/role-add", r#"{"role":"RO"}"#),
                ("/api/token", r#"{"account":"x","role":"ro"}"#),
                (
                    "/api/token",
                    r#"{"account":"1","role":"ro","deliver":"pigeon"}"#,
                ),
                ("/api/token-revoke", r#"{"id":"zz"}"#),
                (
                    "/api/account-providers-remove",
                    r#"{"id":"1","kinds":["pigeon"]}"#,
                ),
            ] {
                let reply = send(port, &call(path, body)).await;
                assert_eq!(
                    reply.status,
                    400,
                    "{path} {body}: {}",
                    String::from_utf8_lossy(&reply.body)
                );
            }
        }

        #[tokio::test]
        async fn knows_the_templates() {
            let dir = tempfile::tempdir().unwrap();
            let (port, _task) = start(dir.path()).await;
            let reply = send(port, &get(port, "/api/state", &bearer())).await;
            let state: Value = serde_json::from_slice(&reply.body).unwrap();
            assert_eq!(state["profile"], "p");
            assert_eq!(
                state["templates"].as_array().unwrap().len(),
                assets::TEMPLATES.len()
            );
            assert!(
                state["templates"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("role = ")
            );
        }
    }

    mod the_connection {
        use super::*;

        #[tokio::test]
        async fn is_bounded() {
            let dir = tempfile::tempdir().unwrap();
            let (port, _task) = start(dir.path()).await;
            let huge = format!("X-Pad: {}\r\n", "a".repeat(MAX_HEAD));
            assert_eq!(send(port, &get(port, "/", &huge)).await.status, 431);

            let big = format!(
                "POST /api/lsp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{}\r\n",
                MAX_BODY + 1,
                bearer()
            );
            assert_eq!(send(port, big.as_bytes()).await.status, 413);

            // a body that is not sent with its length is read to the same limit
            let chunked = format!(
                "POST /api/lsp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n{}\r\n0\r\n\r\n",
                bearer()
            );
            assert_eq!(send(port, chunked.as_bytes()).await.status, 400);
            assert_eq!(
                send(port, b"\x16\x03\x01 garbage\r\n\r\n").await.status,
                400
            );

            // a body that stops short is not waited for forever: the client
            // closing is enough
            let short = format!(
                "POST /api/lsp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: 50\r\n{}\r\n{{}}",
                bearer()
            );
            assert_eq!(send(port, short.as_bytes()).await.status, 400);
        }

        #[tokio::test]
        async fn keeps_serving_after_bad_requests() {
            let dir = tempfile::tempdir().unwrap();
            let (port, _task) = start(dir.path()).await;
            for _ in 0..5 {
                send(port, b"nonsense\r\n\r\n").await;
            }
            assert_eq!(send(port, &get(port, "/", "")).await.status, 200);
        }
    }

    mod the_language_server {
        use super::*;

        #[tokio::test]
        async fn answers_the_editor_through_the_page() {
            let dir = tempfile::tempdir().unwrap();
            let (port, _task) = start(dir.path()).await;
            let call = |message: Value| post(port, "/api/lsp", &bearer(), &message.to_string());

            let init = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} });
            let reply = send(port, &call(init)).await;
            assert_eq!(reply.status, 200);
            let out: Value = serde_json::from_slice(&reply.body).unwrap();
            assert_eq!(out[0]["result"]["capabilities"]["hoverProvider"], true);

            // what is typed is judged by authd, which is not there: the editor
            // is told so as a warning and not left waiting
            let open = json!({ "jsonrpc": "2.0", "method": "textDocument/didOpen",
                "params": { "textDocument": { "uri": "file:///ops.toml", "version": 1, "text": "role = \"ops\"\n" } } });
            let out: Value = serde_json::from_slice(&send(port, &call(open)).await.body).unwrap();
            assert_eq!(out[0]["method"], "textDocument/publishDiagnostics");
            assert_eq!(out[0]["params"]["diagnostics"][0]["severity"], 2);

            let hover = json!({ "jsonrpc": "2.0", "id": 2, "method": "textDocument/hover",
                "params": { "textDocument": { "uri": "file:///ops.toml" }, "position": { "line": 0, "character": 1 } } });
            let out: Value = serde_json::from_slice(&send(port, &call(hover)).await.body).unwrap();
            assert!(
                out[0]["result"]["contents"]["value"]
                    .as_str()
                    .unwrap()
                    .contains("role")
            );
        }
    }

    #[test]
    fn small_helpers_do_what_they_say() {
        assert!(same("abc", "abc"));
        assert!(!same("abc", "abd"));
        assert!(!same("abc", "ab"));
        assert!(!same("", "a"));
        assert!(same("", ""));
        let request = Request {
            method: "GET".to_owned(),
            path: "/".to_owned(),
            query: "role=a%20b+c&amount=%e2%82%ac".to_owned(),
            headers: HeaderMap::new(),
            body: Bytes::new(),
        };
        assert_eq!(request.param("role").as_deref(), Some("a b c"));
        assert_eq!(request.param("amount").as_deref(), Some("€"));
        assert_eq!(request.param("missing"), None);
        let (a, b) = (new_secret().unwrap(), new_secret().unwrap());
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
    }
}
