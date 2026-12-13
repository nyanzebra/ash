//! What each call of authd's protocol does, and what the audit log says of it.
//!
//! One `impl` per call. The rest (who may call, the audit record before and
//! after, the answer) is the same for every call and is done once, in
//! `service::run`. A call that changes something has to say what it is about
//! (`detail`), because it is written on the record before anything happens;
//! the ones that only look say it too, and what they answer with (`outcome`)
//! when there is something to add. Never a token, a CSR or an address.

use std::future::Future;

use api::{account, admin, role, session, token};
use api_priv as privileged;
use api_priv::{Refusal, manage};
use ash_invite::Invite;
use ash_types::{AccountId, Reason, Role, Secret, provider::Kind, provider::Provider};
use broto_buff::Call;
use tokio::time::timeout;

use crate::{
    Error,
    privileged::Removal,
    service::{Caller, Ctx, Delivery, PRIV_TIMEOUT},
    sessions::Filter,
};

/// Identifiers, for the audit log.
pub(crate) type Detail = Vec<(&'static str, String)>;

/// What a call is, for the audit log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Audit {
    /// Proving who one is, with a token.
    Authentication,
    /// A change to what accounts and roles exist.
    Change,
    /// An action an administrator takes (invites, revocations).
    Admin,
    /// Only looks: written after the fact, and never refused for want of an
    /// audit log.
    Read,
}

/// Who may make a call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Who {
    /// Anybody, even without credentials. Administrators too.
    Anyone,
    /// `ashd`. Administrators too.
    Server,
    /// Administrators.
    Admin,
}

/// What the server does for one call.
pub(crate) trait Handle:
    Call<Request = api::Request, Response = api::Response, Error = Reason, Reply: Send> + Send
{
    const AUDIT: Audit;
    const WHO: Who;

    /// What the call is about: ids, names, counts.
    fn detail(&self) -> Detail;

    /// What the answer adds to the record of a call that worked.
    fn outcome(_reply: &Self::Reply) -> Detail {
        vec![]
    }

    /// What `ash-priv` has to be told once this worked: the Unix users that
    /// went with an account or a role.
    fn removal(&self) -> Option<Removal> {
        None
    }

    fn handle(self, ctx: &Ctx<'_>) -> impl Future<Output = crate::Result<Self::Reply>> + Send;
}

fn kinds(kinds: impl Iterator<Item = Kind>) -> String {
    kinds
        .map(|kind| kind.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

fn join(roles: &[Role]) -> String {
    roles
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn revoked(sessions: &[ash_types::SessionId]) -> Detail {
    vec![("revoked_sessions", sessions.len().to_string())]
}

/// Asks `ash-priv`, which gives up on a call after a while.
async fn ask_priv<T>(ctx: &Ctx<'_>, call: T) -> crate::Result<T::Reply>
where
    T: Call<Request = privileged::Request, Response = privileged::Response, Error = Refusal>,
{
    let priv_ash = ctx
        .shared
        .priv_ash
        .as_ref()
        .ok_or(Error::DefinitionNeedsPriv)?;
    match timeout(PRIV_TIMEOUT, priv_ash.call(call)).await {
        Ok(done) => Ok(done?),
        Err(_) => Err(Error::PrivTimeout),
    }
}

// ----------------------------------------------------------------- accounts

impl Handle for account::Add {
    const AUDIT: Audit = Audit::Change;
    const WHO: Who = Who::Admin;

    fn detail(&self) -> Detail {
        // Which providers, never where they lead: an address is a person's
        // data and the audit log is not the place for it.
        vec![
            ("roles", join(&self.account.roles)),
            (
                "providers",
                kinds(self.account.providers.iter().map(Provider::kind)),
            ),
        ]
    }

    fn outcome(id: &AccountId) -> Detail {
        vec![("account", id.to_string())]
    }

    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<AccountId> {
        ctx.store().await.add_account(self.account).await
    }
}

impl Handle for account::AddRoles {
    const AUDIT: Audit = Audit::Change;
    const WHO: Who = Who::Admin;

    fn detail(&self) -> Detail {
        vec![
            ("account", self.account_id.to_string()),
            ("roles", join(&self.roles)),
        ]
    }

    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<()> {
        ctx.store()
            .await
            .add_account_roles(self.account_id, &self.roles)
            .await
    }
}

impl Handle for account::Get {
    const AUDIT: Audit = Audit::Read;
    const WHO: Who = Who::Admin;

    fn detail(&self) -> Detail {
        vec![("account", self.id.to_string())]
    }

    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<account::Account> {
        ctx.store().await.get_account(self.id)
    }
}

impl Handle for account::Remove {
    const AUDIT: Audit = Audit::Change;
    const WHO: Who = Who::Admin;

    fn detail(&self) -> Detail {
        vec![("account", self.id.to_string())]
    }

    fn outcome(sessions: &Vec<ash_types::SessionId>) -> Detail {
        revoked(sessions)
    }

    fn removal(&self) -> Option<Removal> {
        Some(Removal::Account(self.id))
    }

    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<Vec<ash_types::SessionId>> {
        ctx.store().await.remove_account(self.id)
    }
}

impl Handle for account::RemoveRoles {
    const AUDIT: Audit = Audit::Change;
    const WHO: Who = Who::Admin;

    fn detail(&self) -> Detail {
        vec![
            ("account", self.account_id.to_string()),
            ("roles", join(&self.roles)),
        ]
    }

    fn outcome(sessions: &Vec<ash_types::SessionId>) -> Detail {
        revoked(sessions)
    }

    fn removal(&self) -> Option<Removal> {
        Some(Removal::AccountRoles(self.account_id, self.roles.to_vec()))
    }

    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<Vec<ash_types::SessionId>> {
        ctx.store()
            .await
            .remove_account_roles(self.account_id, &self.roles)
    }
}

impl Handle for account::AddProviders {
    const AUDIT: Audit = Audit::Change;
    const WHO: Who = Who::Admin;

    fn detail(&self) -> Detail {
        vec![
            ("account", self.account_id.to_string()),
            (
                "providers",
                kinds(self.providers.iter().map(Provider::kind)),
            ),
        ]
    }

    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<()> {
        ctx.store()
            .await
            .add_account_providers(self.account_id, &self.providers)
    }
}

impl Handle for account::RemoveProviders {
    const AUDIT: Audit = Audit::Change;
    const WHO: Who = Who::Admin;

    fn detail(&self) -> Detail {
        vec![
            ("account", self.account_id.to_string()),
            ("providers", kinds(self.kinds.iter().copied())),
        ]
    }

    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<()> {
        ctx.store()
            .await
            .remove_account_providers(self.account_id, &self.kinds)
    }
}

impl Handle for account::List {
    const AUDIT: Audit = Audit::Read;
    const WHO: Who = Who::Admin;

    fn detail(&self) -> Detail {
        vec![]
    }

    fn outcome(page: &account::Page) -> Detail {
        vec![("accounts", page.accounts.len().to_string())]
    }

    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<account::Page> {
        ctx.store().await.list_accounts(self.after)
    }
}

// ------------------------------------------------------------------- admins

impl Handle for admin::Invite {
    const AUDIT: Audit = Audit::Admin;
    const WHO: Who = Who::Admin;

    fn detail(&self) -> Detail {
        vec![("handle", self.handle.clone())]
    }

    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<ash_types::Token> {
        ctx.store().await.invite_admin(&self.handle)
    }
}

impl Handle for admin::Deliver {
    const AUDIT: Audit = Audit::Admin;
    const WHO: Who = Who::Admin;

    fn detail(&self) -> Detail {
        // Which provider, never where it leads, and never the token.
        vec![
            ("handle", self.handle.clone()),
            ("provider", self.provider.kind().to_string()),
        ]
    }

    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<()> {
        let delivery = ctx.delivery()?;
        // Talking to a provider takes seconds, the store is not held for it.
        let prepared = ctx
            .store()
            .await
            .prepare_admin_delivery(&self.handle, self.provider)?;
        send_prepared(ctx, delivery, prepared).await
    }
}

impl Handle for admin::List {
    const AUDIT: Audit = Audit::Read;
    const WHO: Who = Who::Admin;

    fn detail(&self) -> Detail {
        vec![]
    }

    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<Vec<admin::AdminInfo>> {
        ctx.store().await.list_admins()
    }
}

impl Handle for admin::Revoke {
    const AUDIT: Audit = Audit::Admin;
    const WHO: Who = Who::Admin;

    fn detail(&self) -> Detail {
        vec![("admin", self.id.to_string())]
    }

    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<()> {
        // Only the local root can remove the last admin.
        let force = matches!(ctx.caller, Caller::Local);
        ctx.store().await.revoke_admin(self.id, force)
    }
}

// -------------------------------------------------------------------- roles

impl Handle for role::Add {
    const AUDIT: Audit = Audit::Change;
    const WHO: Who = Who::Admin;

    fn detail(&self) -> Detail {
        vec![("role", self.role.to_string())]
    }

    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<()> {
        // `ash-priv` checks and writes the definition before the role is
        // registered: a definition that does not hold means no role, and a
        // registered role always has a file.
        if !self.template.is_empty() {
            let define = manage::DefineRole {
                request_id: ctx.request_id,
                role: self.role.clone(),
                template: self.template,
            };
            ask_priv(ctx, define).await?;
        }
        ctx.store().await.add_role(self.role).await
    }
}

impl Handle for role::Remove {
    const AUDIT: Audit = Audit::Change;
    const WHO: Who = Who::Admin;

    fn detail(&self) -> Detail {
        vec![("role", self.role.to_string())]
    }

    fn outcome(sessions: &Vec<ash_types::SessionId>) -> Detail {
        revoked(sessions)
    }

    fn removal(&self) -> Option<Removal> {
        Some(Removal::Role(self.role.clone()))
    }

    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<Vec<ash_types::SessionId>> {
        ctx.store().await.remove_role(&self.role).await
    }
}

impl Handle for role::List {
    const AUDIT: Audit = Audit::Read;
    const WHO: Who = Who::Admin;

    fn detail(&self) -> Detail {
        vec![]
    }

    fn outcome(roles: &broto::Bounded<Vec<Role>, { ash_role::MAX_ROLES_ON_HOST }>) -> Detail {
        vec![("roles", roles.len().to_string())]
    }

    async fn handle(
        self,
        ctx: &Ctx<'_>,
    ) -> crate::Result<broto::Bounded<Vec<Role>, { ash_role::MAX_ROLES_ON_HOST }>> {
        ctx.store().await.list_roles()
    }
}

impl Handle for role::Get {
    const AUDIT: Audit = Audit::Read;
    const WHO: Who = Who::Admin;

    fn detail(&self) -> Detail {
        // The name, never the text.
        vec![("role", self.role.to_string())]
    }

    fn outcome(template: &ash_role::Template) -> Detail {
        vec![("bytes", template.len().to_string())]
    }

    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<ash_role::Template> {
        // The definition lives in a file only `ash-priv` can read, so it is
        // asked, before the store is locked. Nothing is changed.
        let read = manage::ReadRole {
            request_id: ctx.request_id,
            role: self.role,
        };
        ask_priv(ctx, read).await
    }
}

impl Handle for role::Validate {
    const AUDIT: Audit = Audit::Read;
    const WHO: Who = Who::Admin;

    fn detail(&self) -> Detail {
        vec![
            ("role", self.role.to_string()),
            ("bytes", self.template.len().to_string()),
        ]
    }

    fn outcome(found: &ash_role::Diagnostics) -> Detail {
        vec![("problems", found.items.len().to_string())]
    }

    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<ash_role::Diagnostics> {
        let check = manage::CheckRole {
            request_id: ctx.request_id,
            role: self.role,
            template: self.template,
        };
        ask_priv(ctx, check).await
    }
}

// ----------------------------------------------------------------- sessions

impl Handle for session::Auth {
    const AUDIT: Audit = Audit::Authentication;
    const WHO: Who = Who::Anyone;

    fn detail(&self) -> Detail {
        vec![]
    }

    fn outcome(session: &session::Session) -> Detail {
        vec![
            ("session", session.id.to_string()),
            ("role", session.role.to_string()),
        ]
    }

    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<session::Session> {
        let source = match ctx.caller {
            Caller::Anonymous { source } => *source,
            _ => None,
        };
        ctx.store()
            .await
            .create_session(self.token, self.public_key, source)
    }
}

impl Handle for session::Get {
    const AUDIT: Audit = Audit::Read;
    const WHO: Who = Who::Server;

    fn detail(&self) -> Detail {
        vec![("account", self.account_id.to_string())]
    }

    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<Vec<session::Session>> {
        // No sessions is an answer, not an error.
        Ok(ctx
            .store()
            .await
            .get_sessions(self.account_id)
            .unwrap_or_default())
    }
}

impl Handle for session::Revoke {
    const AUDIT: Audit = Audit::Admin;
    const WHO: Who = Who::Admin;

    fn detail(&self) -> Detail {
        vec![("session", self.session_id.to_string())]
    }

    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<()> {
        ctx.store().await.revoke_session(self.session_id)
    }
}

impl Handle for session::List {
    const AUDIT: Audit = Audit::Read;
    const WHO: Who = Who::Admin;

    fn detail(&self) -> Detail {
        let mut detail = vec![];
        if let Some(account) = &self.account_id {
            detail.push(("account", account.to_string()));
        }
        if let Some(role) = &self.role {
            detail.push(("role", role.to_string()));
        }
        detail
    }

    fn outcome(page: &session::Page) -> Detail {
        vec![("sessions", page.sessions.len().to_string())]
    }

    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<session::Page> {
        let filter = Filter {
            account_id: self.account_id,
            role: self.role,
        };
        ctx.store().await.list_sessions(&filter, self.after)
    }
}

// ------------------------------------------------------------------- tokens

impl Handle for token::Generate {
    const AUDIT: Audit = Audit::Admin;
    const WHO: Who = Who::Admin;

    fn detail(&self) -> Detail {
        vec![
            ("account", self.account_id.to_string()),
            ("role", self.role.to_string()),
            ("additional_device", self.additional_device.to_string()),
        ]
    }

    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<ash_types::Token> {
        ctx.store().await.generate_token_for_account(
            self.account_id,
            self.role,
            self.ttl,
            self.additional_device,
        )
    }
}

impl Handle for token::Deliver {
    const AUDIT: Audit = Audit::Admin;
    const WHO: Who = Who::Admin;

    fn detail(&self) -> Detail {
        // Which provider, never where it leads, and never the token.
        vec![
            ("account", self.account_id.to_string()),
            ("role", self.role.to_string()),
            ("additional_device", self.additional_device.to_string()),
            ("provider", self.kind.to_string()),
        ]
    }

    /// Makes a token, sends it to the person as an invite and answers whether
    /// that worked. The admin never sees the token, and if it could not be
    /// delivered it is revoked: nothing is left over.
    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<()> {
        let delivery = ctx.delivery()?;
        let prepared = ctx.store().await.prepare_delivery(
            self.account_id,
            self.role,
            self.ttl,
            self.additional_device,
            self.kind,
        )?;
        send_prepared(ctx, delivery, prepared).await
    }
}

impl Handle for token::List {
    const AUDIT: Audit = Audit::Read;
    const WHO: Who = Who::Admin;

    fn detail(&self) -> Detail {
        vec![]
    }

    fn outcome(page: &token::Page) -> Detail {
        vec![("tokens", page.tokens.len().to_string())]
    }

    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<token::Page> {
        ctx.store().await.list_tokens(self.after)
    }
}

impl Handle for token::Revoke {
    const AUDIT: Audit = Audit::Admin;
    const WHO: Who = Who::Admin;

    fn detail(&self) -> Detail {
        // The id names the invite, it is not the token (and a key with "token"
        // in it would be redacted).
        vec![("invite", self.id.to_string())]
    }

    async fn handle(self, ctx: &Ctx<'_>) -> crate::Result<()> {
        ctx.store().await.revoke_token_by_id(self.id)
    }
}

// ------------------------------------------------------------------ invites

/// Sends the invite for `prepared` and revokes its token if that fails, for
/// every kind of invite alike.
async fn send_prepared(
    ctx: &Ctx<'_>,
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
                ctx.request_id,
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
        ctx.store().await.revoke_token(&prepared.token);
    }
    sent
}
