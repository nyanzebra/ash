//! What an administrator can do, as typed calls. The command line (`admin`)
//! and the web page (`web`) both go through here, so they cannot drift apart.

use anyhow::Result;
use api::{
    AccountId, AdminId, CorrelationId, Role, Ttl, account, admin,
    provider::{self, Kind, Provider},
    role,
    session::{self, SessionId},
    token::{self, TokenId},
};

use crate::{
    admin::connect,
    authd::{self, accepted},
    profile::{Info, Profile},
};

/// An authd that `ash admin` can reach with the profile's admin certificate.
/// Every call opens its own connection: a page that stays open for hours must
/// not hold one, and the certificate is checked again each time.
pub(crate) struct Remote {
    pub(crate) profile: Profile,
    pub(crate) info: Info,
}

impl Remote {
    pub(crate) fn new(profile: Profile, info: Info) -> Self {
        Self { profile, info }
    }

    /// Sends `request`, and picks the answer out of the response: `pick`
    /// returns `None` for a response of the wrong kind.
    async fn ask<T>(
        &self,
        request: api::Request,
        pick: impl FnOnce(api::Response) -> Option<Result<T, api::Reason>>,
    ) -> Result<T> {
        let mut authd = connect(&self.profile, &self.info).await?;
        let response = authd.call(request).await?;
        accepted(pick(response).ok_or_else(authd::unexpected)?)
    }

    /// Reads every page of a list.
    async fn pages<T, K>(
        &self,
        request: impl Fn(Option<K>) -> api::Request,
        pick: impl Fn(api::Response) -> Option<Result<(Vec<T>, Option<K>), api::Reason>>,
    ) -> Result<Vec<T>> {
        let mut items = vec![];
        let mut after = None;
        loop {
            let (page, next) = self.ask(request(after), &pick).await?;
            items.extend(page);
            match next {
                Some(next) => after = Some(next),
                None => return Ok(items),
            }
        }
    }

    pub(crate) async fn accounts(&self) -> Result<Vec<account::Summary>> {
        self.pages(
            |after| {
                api::Request::Account(account::Request::List(account::List {
                    correlation_id: CorrelationId::generate(),
                    after,
                }))
            },
            |response| match response {
                api::Response::Account(account::Response::ListAck(ack)) => {
                    Some(ack.result.map(|page| (page.accounts, page.next)))
                }
                _ => None,
            },
        )
        .await
    }

    pub(crate) async fn add_account(&self, account: account::Account) -> Result<AccountId> {
        account.validate()?;
        let request = api::Request::Account(account::Request::Add(account::Add {
            correlation_id: CorrelationId::generate(),
            account,
        }));
        self.ask(request, |response| match response {
            api::Response::Account(account::Response::AddAck(ack)) => Some(ack.result),
            _ => None,
        })
        .await
    }

    pub(crate) async fn remove_account(&self, id: AccountId) -> Result<Vec<SessionId>> {
        let request = api::Request::Account(account::Request::Remove(account::Remove {
            correlation_id: CorrelationId::generate(),
            id,
        }));
        self.ask(request, |response| match response {
            api::Response::Account(account::Response::RemoveAck(ack)) => Some(ack.result),
            _ => None,
        })
        .await
    }

    pub(crate) async fn add_account_roles(&self, id: AccountId, roles: Vec<Role>) -> Result<()> {
        let request = api::Request::Account(account::Request::AddRoles(account::AddRoles {
            correlation_id: CorrelationId::generate(),
            account_id: id,
            roles,
        }));
        self.ask(request, |response| match response {
            api::Response::Account(account::Response::AddRolesAck(ack)) => Some(ack.result),
            _ => None,
        })
        .await
    }

    pub(crate) async fn remove_account_roles(
        &self,
        id: AccountId,
        roles: Vec<Role>,
    ) -> Result<Vec<SessionId>> {
        let request = api::Request::Account(account::Request::RemoveRoles(account::RemoveRoles {
            correlation_id: CorrelationId::generate(),
            account_id: id,
            roles,
        }));
        self.ask(request, |response| match response {
            api::Response::Account(account::Response::RemoveRolesAck(ack)) => Some(ack.result),
            _ => None,
        })
        .await
    }

    pub(crate) async fn add_account_providers(
        &self,
        id: AccountId,
        providers: Vec<Provider>,
    ) -> Result<()> {
        provider::check(&providers)?;
        let request =
            api::Request::Account(account::Request::AddProviders(account::AddProviders {
                correlation_id: CorrelationId::generate(),
                account_id: id,
                providers,
            }));
        self.ask(request, |response| match response {
            api::Response::Account(account::Response::AddProvidersAck(ack)) => Some(ack.result),
            _ => None,
        })
        .await
    }

    pub(crate) async fn remove_account_providers(
        &self,
        id: AccountId,
        kinds: Vec<Kind>,
    ) -> Result<()> {
        let request = api::Request::Account(account::Request::RemoveProviders(
            account::RemoveProviders {
                correlation_id: CorrelationId::generate(),
                account_id: id,
                kinds,
            },
        ));
        self.ask(request, |response| match response {
            api::Response::Account(account::Response::RemoveProvidersAck(ack)) => Some(ack.result),
            _ => None,
        })
        .await
    }

    pub(crate) async fn roles(&self) -> Result<Vec<Role>> {
        let request = api::Request::Role(role::Request::List(role::List {
            correlation_id: CorrelationId::generate(),
        }));
        let roles = self
            .ask(request, |response| match response {
                api::Response::Role(role::Response::ListAck(ack)) => Some(ack.result),
                _ => None,
            })
            .await?;
        Ok(roles.roles)
    }

    /// An empty `template` registers a role whose file is already on the
    /// server.
    pub(crate) async fn add_role(&self, role: Role, template: Vec<u8>) -> Result<()> {
        let request = api::Request::Role(role::Request::Add(role::Add {
            correlation_id: CorrelationId::generate(),
            role,
            template,
        }));
        self.ask(request, |response| match response {
            api::Response::Role(role::Response::AddAck(ack)) => Some(ack.result),
            _ => None,
        })
        .await
    }

    pub(crate) async fn remove_role(&self, role: Role) -> Result<Vec<SessionId>> {
        let request = api::Request::Role(role::Request::Remove(role::Remove {
            correlation_id: CorrelationId::generate(),
            role,
        }));
        self.ask(request, |response| match response {
            api::Response::Role(role::Response::RemoveAck(ack)) => Some(ack.result),
            _ => None,
        })
        .await
    }

    /// The definition the server has for `role`.
    pub(crate) async fn role_text(&self, role: Role) -> Result<Vec<u8>> {
        let request = api::Request::Role(role::Request::Get(role::Get {
            correlation_id: CorrelationId::generate(),
            role,
        }));
        let definition = self
            .ask(request, |response| match response {
                api::Response::Role(role::Response::GetAck(ack)) => Some(ack.result),
                _ => None,
            })
            .await?;
        Ok(definition.template)
    }

    /// What the server would say about `template` for `role`. Nothing is
    /// stored.
    pub(crate) async fn check_role(
        &self,
        role: Role,
        template: Vec<u8>,
    ) -> Result<role::Diagnostics> {
        let request = api::Request::Role(role::Request::Validate(role::Validate {
            correlation_id: CorrelationId::generate(),
            role,
            template,
        }));
        self.ask(request, |response| match response {
            api::Response::Role(role::Response::ValidateAck(ack)) => Some(ack.result),
            _ => None,
        })
        .await
    }

    pub(crate) async fn tokens(&self) -> Result<Vec<token::Entry>> {
        self.pages(
            |after| {
                api::Request::Token(token::Request::List(token::List {
                    correlation_id: CorrelationId::generate(),
                    after,
                }))
            },
            |response| match response {
                api::Response::Token(token::Response::ListAck(ack)) => {
                    Some(ack.result.map(|page| (page.tokens, page.next)))
                }
                _ => None,
            },
        )
        .await
    }

    pub(crate) async fn revoke_token(&self, id: TokenId) -> Result<()> {
        let request = api::Request::Token(token::Request::Revoke(token::Revoke {
            correlation_id: CorrelationId::generate(),
            id,
        }));
        self.ask(request, |response| match response {
            api::Response::Token(token::Response::RevokeAck(ack)) => Some(ack.result),
            _ => None,
        })
        .await
    }

    /// An invite for an account, whose token the caller must hand over.
    pub(crate) async fn token(
        &self,
        account_id: AccountId,
        role: Role,
        ttl: Ttl,
        additional_device: bool,
    ) -> Result<api::Token> {
        let request = api::Request::Token(token::Request::Generate(token::Generate {
            correlation_id: CorrelationId::generate(),
            account_id,
            role,
            ttl,
            additional_device,
        }));
        self.ask(request, |response| match response {
            api::Response::Token(token::Response::GenerateAck(ack)) => Some(ack.result),
            _ => None,
        })
        .await
    }

    /// The same, sent by the server: nobody here sees the token.
    pub(crate) async fn deliver_token(
        &self,
        account_id: AccountId,
        role: Role,
        ttl: Ttl,
        additional_device: bool,
        kind: Kind,
    ) -> Result<()> {
        let request = api::Request::Token(token::Request::Deliver(token::Deliver {
            correlation_id: CorrelationId::generate(),
            account_id,
            role,
            ttl,
            additional_device,
            kind,
        }));
        self.ask(request, |response| match response {
            api::Response::Token(token::Response::DeliverAck(ack)) => Some(ack.result),
            _ => None,
        })
        .await
    }

    pub(crate) async fn invite(&self, handle: String) -> Result<api::Token> {
        let request = api::Request::Admin(admin::Request::Invite(admin::Invite {
            correlation_id: CorrelationId::generate(),
            handle,
        }));
        self.ask(request, |response| match response {
            api::Response::Admin(admin::Response::InviteAck(ack)) => Some(ack.result),
            _ => None,
        })
        .await
    }

    pub(crate) async fn deliver_invite(&self, handle: String, provider: Provider) -> Result<()> {
        let request = api::Request::Admin(admin::Request::Deliver(admin::Deliver {
            correlation_id: CorrelationId::generate(),
            handle,
            provider,
        }));
        self.ask(request, |response| match response {
            api::Response::Admin(admin::Response::DeliverAck(ack)) => Some(ack.result),
            _ => None,
        })
        .await
    }

    pub(crate) async fn admins(&self) -> Result<Vec<admin::AdminInfo>> {
        let request = api::Request::Admin(admin::Request::List(admin::List {
            correlation_id: CorrelationId::generate(),
        }));
        self.ask(request, |response| match response {
            api::Response::Admin(admin::Response::ListAck(ack)) => Some(ack.result),
            _ => None,
        })
        .await
    }

    pub(crate) async fn revoke_admin(&self, id: AdminId) -> Result<()> {
        let request = api::Request::Admin(admin::Request::Revoke(admin::Revoke {
            correlation_id: CorrelationId::generate(),
            id,
        }));
        self.ask(request, |response| match response {
            api::Response::Admin(admin::Response::RevokeAck(ack)) => Some(ack.result),
            _ => None,
        })
        .await
    }

    pub(crate) async fn sessions(
        &self,
        account_id: Option<AccountId>,
        role: Option<Role>,
    ) -> Result<Vec<session::Entry>> {
        self.pages(
            |after| {
                api::Request::Session(session::Request::List(session::List {
                    correlation_id: CorrelationId::generate(),
                    account_id,
                    role: role.clone(),
                    after,
                }))
            },
            |response| match response {
                api::Response::Session(session::Response::ListAck(ack)) => {
                    Some(ack.result.map(|page| (page.sessions, page.next)))
                }
                _ => None,
            },
        )
        .await
    }

    pub(crate) async fn revoke_session(&self, session_id: SessionId) -> Result<()> {
        let request = api::Request::Session(session::Request::Revoke(session::Revoke {
            correlation_id: CorrelationId::generate(),
            session_id,
        }));
        self.ask(request, |response| match response {
            api::Response::Session(session::Response::RevokeAck(ack)) => Some(ack.result),
            _ => None,
        })
        .await
    }
}
