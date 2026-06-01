use std::collections::{HashMap, HashSet};

use api::{
    Cert, Role, TTL, Token,
    client::handshake::{Handshake, HandshakeAck},
    server::{
        account::{Account, AccountId},
        session::{Session, SessionId},
    },
};

use rcgen::Certificate;

use crate::{
    Error, Result,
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
    active_sessions: HashMap<SessionId, Certificate>,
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
            active_sessions: Default::default(),
        })
    }

    pub(crate) fn upsert_account(&mut self, account: Account) -> crate::Result<AccountId> {
        let id = self.accounts.upsert(account)?;
        if !self.active_tokens.contains_key(&id) {
            self.active_tokens.insert(id.clone(), HashSet::default());
        }
        Ok(id)
    }

    pub(crate) fn generate_token_for_account(
        &mut self,
        account_id: AccountId,
        role: Role,
        ttl: TTL,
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

    fn remove_account_role(
        &mut self,
        account_id: AccountId,
        role: Role,
    ) -> crate::Result<Vec<SessionId>> {
        self.accounts.remove_role(account_id, role.clone())?;
        let sessions = self.sessions.remove_role(account_id, role);
        Ok(sessions)
    }

    fn create_session(
        &mut self,
        Handshake {
            correlation_id,
            token,
            public_key,
        }: Handshake,
    ) -> crate::Result<HandshakeAck> {
        let ttl = self.tokens.verify(&token)?;
        let Some((account_id, role)) = self.active_requests.remove(&token) else {
            return Err(Error::InvalidToken(token));
        };
        let Some(intermediate) = self.cas.get(&role) else {
            return Err(Error::InvalidRole(role));
        };

        let id = SessionId::new();

        let cert = intermediate.session(id, public_key, ttl)?;

        let session = Session {
            id: SessionId::new(),
            role,
            cert: Cert::from(cert.pem()),
            ttl,
        };
        self.sessions.add(account_id, session);
        self.active_sessions.insert(id, cert.clone());
        Ok(HandshakeAck {
            correlation_id,
            issued_cert: Ok(Cert::from(cert.pem())),
        })
    }
}
