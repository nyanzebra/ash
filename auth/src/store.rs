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
    /// `ca_root` is the directory the CA material lives below (`/` in
    /// production).
    pub(crate) async fn new(
        db_path: impl AsRef<Path>,
        ca_root: impl AsRef<Path>,
    ) -> crate::Result<Self> {
        let accounts = Accounts::new(db_path)?;
        let cas = ca::Store::new(ca_root).await?;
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
        for role in &roles {
            ca::validate_role(role)?;
        }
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
        for role in roles {
            ca::validate_role(role)?;
        }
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
        ca::validate_role(&role)?;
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
        let issued = intermediate.session(id, account_id, &public_key, ttl)?;

        let session = Session {
            id,
            role,
            cert: Cert::from(issued.chain_pem),
            ttl,
        };
        let replaced = self.sessions.add(account_id, session.clone(), now);
        self.forget_certs(&replaced);
        self.active_certs.insert(id, issued.cert);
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
        ca::validate_role(&role)?;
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

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};

    use super::*;
    use crate::test_util::init_ids;

    async fn store() -> (tempfile::TempDir, Store) {
        init_ids();
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path().join("db"), dir.path()).await.unwrap();
        (dir, store)
    }

    fn csr() -> PublicKey {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let csr = CertificateParams::new(vec![])
            .unwrap()
            .serialize_request(&key)
            .unwrap();
        PublicKey::from(csr.pem().unwrap())
    }

    async fn account(store: &mut Store, email: &str, roles: &[&str]) -> AccountId {
        store
            .upsert_account(Account {
                email: email.to_owned(),
                roles: roles.iter().map(|r| Role::from(*r)).collect(),
            })
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn failed_issue_does_not_burn_token() {
        let (_dir, mut store) = store().await;
        let id = account(&mut store, "a@x.com", &["ro"]).await;
        let token = store
            .generate_token_for_account(id, Role::from("ro"), Ttl::from(60))
            .unwrap();

        let bad = PublicKey::from("not a csr".to_owned());
        assert!(store.create_session(token.clone(), bad).is_err());

        let session = store.create_session(token.clone(), csr()).unwrap();
        assert_eq!(session.role, Role::from("ro"));

        // single use
        assert!(matches!(
            store.create_session(token, csr()),
            Err(Error::InvalidToken)
        ));
    }

    #[tokio::test]
    async fn token_requires_role_on_account() {
        let (_dir, mut store) = store().await;
        let id = account(&mut store, "a@x.com", &["ro"]).await;
        assert!(matches!(
            store.generate_token_for_account(id, Role::from("rw"), Ttl::from(60)),
            Err(Error::AccountNoRole(..))
        ));
    }

    #[tokio::test]
    async fn invalid_role_names_are_rejected() {
        let (_dir, mut store) = store().await;
        assert!(matches!(
            store
                .upsert_account(Account {
                    email: "a@x.com".into(),
                    roles: vec![Role::from("../../etc/passwd")],
                })
                .await,
            Err(Error::InvalidRole(_))
        ));
    }

    #[tokio::test]
    async fn new_session_replaces_same_role() {
        let (_dir, mut store) = store().await;
        let id = account(&mut store, "a@x.com", &["ro"]).await;
        let mut ids = vec![];
        for _ in 0..2 {
            let token = store
                .generate_token_for_account(id, Role::from("ro"), Ttl::from(60))
                .unwrap();
            ids.push(store.create_session(token, csr()).unwrap().id);
        }
        let live = store.get_sessions(id).unwrap();
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].id, ids[1]);
        assert!(!store.active_certs.contains_key(&ids[0]));
    }

    #[tokio::test]
    async fn removing_role_or_account_revokes_tokens_and_sessions() {
        let (_dir, mut store) = store().await;
        let id = account(&mut store, "a@x.com", &["ro", "rw"]).await;

        let t_ro = store
            .generate_token_for_account(id, Role::from("ro"), Ttl::from(60))
            .unwrap();
        let t_rw = store
            .generate_token_for_account(id, Role::from("rw"), Ttl::from(60))
            .unwrap();
        let live = store.create_session(t_rw, csr()).unwrap();

        let killed = store.remove_account_roles(id, &[Role::from("rw")]).unwrap();
        assert_eq!(killed, vec![live.id]);
        assert!(store.get_sessions(id).is_none());
        assert!(store.active_certs.is_empty());

        // outstanding token for the other role dies with the account
        store.remove_account(id).unwrap();
        assert!(store.create_session(t_ro, csr()).is_err());
    }

    #[tokio::test]
    async fn root_ca_survives_restart() {
        init_ids();
        let dir = tempfile::tempdir().unwrap();
        let first = Store::new(dir.path().join("db"), dir.path()).await.unwrap();
        let pem = first.cas.root_pem().to_owned();
        drop(first);
        let second = Store::new(dir.path().join("db2"), dir.path()).await.unwrap();
        assert_eq!(second.cas.root_pem(), pem);
    }

    #[tokio::test]
    async fn unreadable_root_ca_is_not_regenerated() {
        init_ids();
        let dir = tempfile::tempdir().unwrap();
        drop(Store::new(dir.path().join("db"), dir.path()).await.unwrap());
        let key = dir.path().join("var/lib/ash-auth/ca/root.key");
        std::fs::write(&key, "garbage").unwrap();
        assert!(Store::new(dir.path().join("db2"), dir.path()).await.is_err());
        assert_eq!(std::fs::read_to_string(key).unwrap(), "garbage");
    }
}
