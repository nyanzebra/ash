use std::{collections::HashMap, path::Path};

use api::{
    AccountId, Cert, PublicKey, Role, Token, Ttl,
    account::Account,
    session::{Session, SessionId},
};

use rcgen::Certificate;

use crate::{
    Error,
    accounts::Accounts,
    ca::{self},
    sessions::Sessions,
    tokens::{Grant, Tokens},
    unix_now,
};

pub(crate) struct Store {
    accounts: Accounts,
    cas: ca::Store,
    sessions: Sessions,
    tokens: Tokens,

    active_certs: HashMap<SessionId, Certificate>,
}

impl Store {
    pub(crate) async fn new(db_path: impl AsRef<Path>) -> crate::Result<Self> {
        let accounts = Accounts::new(db_path)?;
        let cas = ca::Store::new().await?;
        let sessions = Sessions::default();
        let tokens = Tokens::default();

        Ok(Self {
            accounts,
            cas,
            sessions,
            tokens,
            active_certs: Default::default(),
        })
    }
}

impl Store {
    pub(crate) async fn upsert_account(&mut self, account: Account) -> crate::Result<AccountId> {
        let roles = account.roles.clone();
        let account_id = self.accounts.upsert(account)?;

        for role in roles {
            if self.cas.get(&role).is_none() {
                self.cas.add(role).await?;
            }
        }

        Ok(account_id)
    }

    pub(crate) fn get_account(&self, id: AccountId) -> crate::Result<Account> {
        self.accounts.get(id)
    }

    pub(crate) fn remove_account(
        &mut self,
        account_id: AccountId,
    ) -> crate::Result<Vec<SessionId>> {
        self.accounts.remove(account_id)?;
        self.tokens.revoke_account(account_id);
        let sessions = self.sessions.remove_all(account_id);
        self.forget_certs(&sessions);
        Ok(sessions)
    }

    pub(crate) async fn add_account_roles(
        &mut self,
        account_id: AccountId,
        roles: &[Role],
    ) -> crate::Result<()> {
        self.accounts.add_roles(account_id, roles)?;

        // Ensure an intermediate CA exists for each role
        for role in roles {
            if self.cas.get(role).is_none() {
                self.cas.add(role.clone()).await?;
            }
        }

        Ok(())
    }

    pub(crate) fn remove_account_roles(
        &mut self,
        account_id: AccountId,
        roles: &[Role],
    ) -> crate::Result<Vec<SessionId>> {
        self.accounts.remove_roles(account_id, roles)?;
        for role in roles {
            self.tokens.revoke_account_role(account_id, role);
        }
        let sessions = self.sessions.remove_roles(account_id, roles);
        self.forget_certs(&sessions);
        Ok(sessions)
    }
}

impl Store {
    pub(crate) fn generate_token_for_account(
        &mut self,
        account_id: AccountId,
        role: Role,
        ttl: Ttl,
    ) -> crate::Result<Token> {
        // First check if the account has the role
        if !self.accounts.get(account_id)?.roles.contains(&role) {
            return Err(crate::Error::AccountNoRole(account_id, role));
        }
        Ok(self.tokens.generate(Grant {
            account_id,
            role,
            ttl,
        }))
    }
}

impl Store {
    pub(crate) fn create_session(
        &mut self,
        token: Token,
        public_key: PublicKey,
    ) -> crate::Result<Session> {
        let now = unix_now();
        let expired = self.sessions.cleanup(now);
        self.forget_certs(&expired);

        // Nothing is consumed until the certificate has been issued, so a
        // failure here does not burn the token.
        let Grant {
            account_id,
            role,
            ttl,
        } = self.tokens.peek(&token)?;

        let Some(intermediate) = self.cas.get(&role) else {
            return Err(Error::InvalidRole(role));
        };

        let id = SessionId::generate();
        let cert = intermediate.session(id, public_key, ttl)?;

        let session = Session {
            id,
            role,
            cert: Cert::from(cert.pem()),
            ttl,
        };
        let replaced = self.sessions.add(account_id, session.clone(), now);
        self.forget_certs(&replaced);
        self.active_certs.insert(id, cert);
        self.tokens.consume(&token);
        Ok(session)
    }

    pub(crate) fn get_sessions(&self, account_id: AccountId) -> Option<Vec<Session>> {
        self.sessions.get_sessions(account_id)
    }

    pub(crate) fn revoke_session(&mut self, session_id: SessionId) -> crate::Result<()> {
        self.active_certs.remove(&session_id);
        self.sessions.remove(session_id);
        Ok(())
    }

    fn forget_certs(&mut self, ids: &[SessionId]) {
        for id in ids {
            self.active_certs.remove(id);
        }
    }
}

impl Store {
    pub(crate) async fn add_role(&mut self, role: Role) -> crate::Result<()> {
        self.cas.add(role).await
    }

    pub(crate) async fn remove_role(&mut self, role: &Role) -> crate::Result<Vec<SessionId>> {
        self.cas.remove(role).await;
        self.tokens.revoke_role(role);

        let mut sessions = vec![];
        let account_ids = self.accounts.remove_role_from_accounts(role)?;

        for account_id in account_ids {
            sessions.extend(self.sessions.remove_role(account_id, role));
        }
        self.forget_certs(&sessions);

        Ok(sessions)
    }
}
