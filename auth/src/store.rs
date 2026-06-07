use std::collections::{HashMap, HashSet};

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
    tokens::Tokens,
};

pub(crate) struct Store {
    accounts: Accounts,
    cas: ca::Store,
    sessions: Sessions,
    tokens: Tokens,

    active_tokens: HashMap<AccountId, HashSet<Token>>,
    active_requests: HashMap<Token, (AccountId, Role)>,
    active_certs: HashMap<SessionId, Certificate>,
}

impl Store {
    pub(crate) fn new() -> crate::Result<Self> {
        let accounts = Accounts::new()?;
        let cas = ca::Store::new()?;
        let sessions = Sessions::default();
        let tokens = Tokens::new()?;

        Ok(Self {
            accounts,
            cas,
            sessions,
            tokens,
            active_tokens: Default::default(),
            active_requests: Default::default(),
            active_certs: Default::default(),
        })
    }
}

impl Store {
    pub(crate) fn upsert_account(&mut self, account: Account) -> crate::Result<AccountId> {
        let id = self.accounts.upsert(account)?;
        if !self.active_tokens.contains_key(&id) {
            self.active_tokens.insert(id.clone(), HashSet::default());
        }
        Ok(id)
    }

    pub(crate) fn get_account(&self, id: AccountId) -> crate::Result<Account> {
        self.accounts.get(&id)
    }

    pub(crate) fn remove_account(&mut self, id: AccountId) -> crate::Result<Vec<SessionId>> {
        let sessions = self.sessions.remove_all(id);
        self.accounts.remove(id)?;
        Ok(sessions)
    }

    pub(crate) fn add_account_roles(
        &mut self,
        account_id: AccountId,
        roles: &[Role],
    ) -> crate::Result<()> {
        self.accounts.add_roles(account_id, roles)?;
        Ok(())
    }

    pub(crate) fn remove_account_roles(
        &mut self,
        account_id: AccountId,
        roles: &[Role],
    ) -> crate::Result<Vec<SessionId>> {
        self.accounts.remove_roles(account_id, roles)?;
        let sessions = self.sessions.remove_roles(account_id, roles);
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
        if !self.accounts.get(&account_id)?.roles.contains(&role) {
            return Err(crate::Error::AccountNoRole(account_id, role));
        }
        let token = self.tokens.generate(ttl)?;
        self.active_tokens
            .entry(account_id.clone())
            .or_default()
            .insert(token.clone());
        self.active_requests
            .insert(token.clone(), (account_id.clone(), role));
        Ok(token)
    }
}

impl Store {
    pub(crate) fn create_session(
        &mut self,
        token: Token,
        public_key: PublicKey,
    ) -> crate::Result<Session> {
        let ttl = self.tokens.verify(&token)?;
        let Some((account_id, role)) = self.active_requests.remove(&token) else {
            return Err(Error::InvalidToken(token));
        };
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
        self.sessions.add(account_id, session.clone());
        self.active_certs.insert(id, cert.clone());
        Ok(session)
    }

    pub(crate) fn get_sessions(&self, account_id: AccountId) -> Option<Vec<Session>> {
        self.sessions.get_sessions(account_id)
    }

    pub(crate) fn revoke_session(&mut self, session_id: SessionId) -> crate::Result<()> {
        if let Some(_cert) = self.active_certs.remove(&session_id) {
            self.sessions.remove(session_id);
        }
        Ok(())
    }
}
