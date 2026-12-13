use std::{net::IpAddr, path::Path, sync::Arc};

use api::{
    account::Account, account::PAGE_SIZE, account::Page, admin::AdminInfo, session::Session,
    token::TokenId,
};
use ash_types::{
    AccountId, AdminId, Cert, PublicKey, Role, SessionId, Token, Ttl, provider, provider::Kind,
    provider::Provider,
};

use crate::{
    Error,
    accounts::Accounts,
    admins::Admins,
    ca::{self},
    ratelimit::Limiter,
    sessionlog::SessionLog,
    sessions::Sessions,
    tokens::{Grant, Purpose, Tokens},
    unix_now,
};

/// Role certificates are never longer lived than this, whatever was asked.
const MAX_CERT_TTL_SECS: u64 = 24 * 60 * 60;
/// Administrator certificates are renewed about quarterly.
const ADMIN_CERT_TTL_SECS: u64 = 90 * 24 * 60 * 60;
/// The label in `Session.role` of an administrator enrolment.
pub(crate) const ADMIN_ROLE_LABEL: &str = "admin";

/// `[a-z][a-z0-9_]{0,15}`, the handle of an administrator ends up in logs and
/// certificates.
fn valid_handle(handle: &str) -> bool {
    let mut chars = handle.chars();
    handle.len() <= 16
        && chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// An invite that is ready to be sent.
pub(crate) struct Delivery {
    pub(crate) token: Token,
    /// Unix seconds.
    pub(crate) expires_at: u64,
    pub(crate) provider: Provider,
    /// The PEM of the root CA, which the invite pins.
    pub(crate) root_pem: String,
}

pub(crate) struct Store {
    accounts: Accounts,
    admins: Admins,
    cas: ca::Store,
    sessions: Sessions,
    session_log: SessionLog,
    tokens: Tokens,
    limiter: Limiter,
}

impl Store {
    /// `ca_root` is the directory the CA material lives below (`/` in
    /// production).
    pub(crate) async fn new(
        db_path: impl AsRef<Path>,
        ca_root: impl AsRef<Path>,
    ) -> crate::Result<Self> {
        if let Some(dir) = db_path.as_ref().parent() {
            std::fs::create_dir_all(dir)?;
        }
        let db = Arc::new(redb::Database::create(db_path)?);
        let accounts = Accounts::new(&db)?;
        let admins = Admins::new(&db)?;
        let cas = ca::Store::new(ca_root).await?;
        let session_log = SessionLog::new(&db)?;
        let mut sessions = Sessions::default();
        // Certificates issued before a restart stay valid until they expire
        // or are revoked.
        let now = unix_now();
        for (account_id, session, issued_at) in session_log.load()? {
            let expires_at = issued_at.saturating_add(u64::from(session.ttl));
            if expires_at <= now {
                session_log.remove(&[session.id])?;
            } else {
                // `keep_existing`: all of them were valid when stored.
                sessions.add(account_id, session, issued_at, true);
            }
        }
        let tokens = Tokens::default();

        Ok(Self {
            accounts,
            admins,
            cas,
            sessions,
            session_log,
            tokens,
            limiter: Limiter::default(),
        })
    }
}

impl Store {
    pub(crate) async fn add_account(&mut self, account: Account) -> crate::Result<AccountId> {
        account.validate()?;
        let roles = account.roles.clone();
        for role in roles.iter() {
            ca::validate_role(role)?;
        }
        let account_id = self.accounts.add(account)?;

        for role in roles.into_inner() {
            if self.cas.get(&role).is_none() {
                self.cas.add(role).await?;
            }
        }

        Ok(account_id)
    }

    pub(crate) fn add_account_providers(
        &mut self,
        id: AccountId,
        providers: &[Provider],
    ) -> crate::Result<()> {
        provider::check(providers)?;
        self.accounts.add_providers(id, providers)
    }

    pub(crate) fn remove_account_providers(
        &mut self,
        id: AccountId,
        kinds: &[Kind],
    ) -> crate::Result<()> {
        self.accounts.remove_providers(id, kinds)
    }

    pub(crate) fn list_accounts(&self, after: Option<AccountId>) -> crate::Result<Page> {
        let (accounts, next) = self.accounts.list(after, PAGE_SIZE)?;
        Ok(Page {
            accounts: crate::error::bounded(accounts)?,
            next,
        })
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
        self.forget(&sessions);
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
        self.forget(&sessions);
        Ok(sessions)
    }
}

impl Store {
    pub(crate) fn generate_token_for_account(
        &mut self,
        account_id: AccountId,
        role: Role,
        ttl: Ttl,
        additional_device: bool,
    ) -> crate::Result<Token> {
        ca::validate_role(&role)?;
        // First check if the account has the role
        if !self.accounts.get(account_id)?.roles.contains(&role) {
            return Err(crate::Error::AccountNoRole(account_id, role));
        }
        let ttl = Ttl::from(u64::from(ttl).min(MAX_CERT_TTL_SECS));
        Ok(self
            .tokens
            .generate(Grant::session(account_id, role, ttl, additional_device)))
    }

    /// What it takes to send an invite to an account: the provider of `kind` it
    /// has, and a new token. The provider is found first, so a token is only
    /// made when there is somewhere to send it.
    pub(crate) fn prepare_delivery(
        &mut self,
        account_id: AccountId,
        role: Role,
        ttl: Ttl,
        additional_device: bool,
        kind: Kind,
    ) -> crate::Result<Delivery> {
        let provider = self
            .accounts
            .get(account_id)?
            .providers
            .into_inner()
            .into_iter()
            .find(|provider| provider.kind() == kind)
            .ok_or(Error::NoProvider(kind))?;
        let token = self.generate_token_for_account(account_id, role, ttl, additional_device)?;
        let expires_at = self
            .tokens
            .expires_at(&token)
            .expect("a token that was just made is there");
        Ok(Delivery {
            token,
            expires_at,
            provider,
            root_pem: self.root_pem().to_owned(),
        })
    }

    /// What it takes to send an invite to a new administrator: a token for
    /// `handle`, and where to send it, which is checked here. Nothing is made
    /// unless both are fine.
    pub(crate) fn prepare_admin_delivery(
        &mut self,
        handle: &str,
        provider: Provider,
    ) -> crate::Result<Delivery> {
        provider.validate()?;
        let token = self.invite_admin(handle)?;
        let expires_at = self
            .tokens
            .expires_at(&token)
            .expect("a token that was just made is there");
        Ok(Delivery {
            token,
            expires_at,
            provider,
            root_pem: self.root_pem().to_owned(),
        })
    }

    /// Makes `token` useless, for an invite that could not be delivered.
    pub(crate) fn revoke_token(&mut self, token: &Token) {
        self.tokens.consume(token);
    }

    pub(crate) fn list_tokens(&self, after: Option<TokenId>) -> crate::Result<api::token::Page> {
        let (tokens, next) = self.tokens.list(after, api::token::PAGE_SIZE);
        Ok(api::token::Page {
            tokens: crate::error::bounded(tokens)?,
            next,
        })
    }

    /// Cancels an unredeemed token by its id.
    pub(crate) fn revoke_token_by_id(&mut self, id: TokenId) -> crate::Result<()> {
        if self.tokens.revoke(id) {
            Ok(())
        } else {
            Err(Error::NoSuchToken)
        }
    }

    /// A token that enrols a new administrator.
    pub(crate) fn invite_admin(&mut self, handle: &str) -> crate::Result<Token> {
        if !valid_handle(handle) {
            return Err(Error::InvalidHandle);
        }
        Ok(self.tokens.generate(Grant::admin(
            handle.to_owned(),
            Ttl::from(ADMIN_CERT_TTL_SECS),
        )))
    }
}

impl Store {
    pub(crate) fn root_pem(&self) -> &str {
        self.cas.root_pem()
    }

    pub(crate) fn ca_paths(&self) -> &ca::Paths {
        self.cas.paths()
    }

    /// Creates the TLS server certificate for `names` unless one exists.
    pub(crate) async fn ensure_server_cert(&self, names: &[String]) -> crate::Result<bool> {
        self.cas.ensure_server_cert(names).await
    }

    pub(crate) fn has_admins(&self) -> crate::Result<bool> {
        Ok(!self.admins.list()?.is_empty())
    }

    pub(crate) fn is_admin_active(&self, id: AdminId) -> bool {
        self.admins.is_active(id, unix_now())
    }

    pub(crate) fn list_admins(&self) -> crate::Result<Vec<AdminInfo>> {
        Ok(self
            .admins
            .list()?
            .into_iter()
            .map(|(id, admin)| AdminInfo {
                id,
                handle: admin.handle,
                not_after: admin.not_after,
                revoked: admin.revoked,
            })
            .collect())
    }

    /// `force` skips the last-admin guard, only for the local root.
    pub(crate) fn revoke_admin(&mut self, id: AdminId, force: bool) -> crate::Result<()> {
        self.admins.revoke(id, unix_now(), force)
    }

    /// Enrols the very first admin, without a token. Fails once any admin
    /// exists, later admins come in with `Admin.Invite`.
    pub(crate) fn bootstrap_admin(
        &mut self,
        handle: &str,
        public_key: &PublicKey,
    ) -> crate::Result<Session> {
        if !self.admins.list()?.is_empty() {
            return Err(Error::PermissionDenied);
        }
        self.issue_admin(handle, public_key)
    }

    fn issue_admin(&mut self, handle: &str, public_key: &PublicKey) -> crate::Result<Session> {
        if !valid_handle(handle) {
            return Err(Error::InvalidHandle);
        }
        let now = unix_now();
        let id = AdminId::generate();
        let ttl = Ttl::from(ADMIN_CERT_TTL_SECS);
        let issued = self.cas.admin().issue(id, handle, public_key, ttl)?;
        self.admins
            .add(id, handle.to_owned(), now + ADMIN_CERT_TTL_SECS)?;
        Ok(Session {
            id: SessionId::generate(),
            role: Role::from(ADMIN_ROLE_LABEL),
            cert: Cert::from(issued.chain_pem),
            ttl,
        })
    }
}

impl Store {
    /// Redeems `token` for a certificate for the CSR in `public_key`.
    ///
    /// `source` is the peer address, failed attempts are rate limited per
    /// source.
    pub(crate) fn create_session(
        &mut self,
        token: Token,
        public_key: PublicKey,
        source: Option<IpAddr>,
    ) -> crate::Result<Session> {
        let now = unix_now();
        if let Some(source) = source
            && !self.limiter.allowed(source, now)
        {
            return Err(Error::RateLimited);
        }

        let result = self.redeem(&token, &public_key, now);
        match (&result, source) {
            (Err(Error::InvalidToken), Some(source)) => self.limiter.record_failure(source, now),
            (Ok(_), Some(source)) => self.limiter.record_success(source),
            _ => {}
        }
        result
    }

    fn redeem(
        &mut self,
        token: &Token,
        public_key: &PublicKey,
        now: u64,
    ) -> crate::Result<Session> {
        let expired = self.sessions.cleanup(now);
        self.forget(&expired);

        // Nothing is consumed until the certificate has been issued, so a
        // failure here does not burn the token.
        let Grant {
            purpose,
            ttl,
            additional_device,
        } = self.tokens.peek(token)?;

        let session = match purpose {
            Purpose::Admin { handle } => self.issue_admin(&handle, public_key)?,
            Purpose::Session { account_id, role } => {
                let Some(intermediate) = self.cas.get(&role) else {
                    return Err(Error::InvalidRole(role));
                };

                let id = SessionId::generate();
                let issued = intermediate.session(id, account_id, public_key, ttl)?;

                let session = Session {
                    id,
                    role,
                    cert: Cert::from(issued.chain_pem),
                    ttl,
                };
                // Persisted before it is handed out, so a certificate that
                // was issued can always be revoked, also after a restart.
                self.session_log.put(account_id, &session, now)?;
                let replaced =
                    self.sessions
                        .add(account_id, session.clone(), now, additional_device);
                self.forget(&replaced);
                session
            }
        };
        self.tokens.consume(token);
        Ok(session)
    }

    pub(crate) fn get_sessions(&self, account_id: AccountId) -> Option<Vec<Session>> {
        self.sessions.get_sessions(account_id)
    }

    pub(crate) fn list_sessions(
        &self,
        filter: &crate::sessions::Filter,
        after: Option<SessionId>,
    ) -> crate::Result<api::session::Page> {
        let (sessions, next) = self.sessions.list(filter, after, api::session::PAGE_SIZE);
        Ok(api::session::Page {
            sessions: crate::error::bounded(sessions)?,
            next,
        })
    }

    pub(crate) fn revoke_session(&mut self, session_id: SessionId) -> crate::Result<()> {
        self.sessions.remove(session_id);
        self.session_log.remove(&[session_id])
    }

    /// Drops expired tokens and sessions, from memory and from the database.
    /// Returns how many sessions went. Run it periodically, nothing else
    /// removes them.
    pub(crate) fn purge_expired(&mut self) -> usize {
        self.purge_expired_at(unix_now())
    }

    fn purge_expired_at(&mut self, now: u64) -> usize {
        self.tokens.cleanup(now);
        let gone = self.sessions.cleanup(now);
        if !gone.is_empty() {
            self.forget(&gone);
        }
        gone.len()
    }

    /// Drops sessions that have been removed from memory from the disk too.
    fn forget(&mut self, ids: &[SessionId]) {
        if let Err(err) = self.session_log.remove(ids) {
            // They are gone from memory, so they are not honoured; the stale
            // record is dropped on the next restart when it expires.
            log::error!("unable to remove sessions from the database: {err}");
        }
    }
}

impl Store {
    pub(crate) async fn add_role(&mut self, role: Role) -> crate::Result<()> {
        ca::validate_role(&role)?;
        self.cas.add(role).await
    }

    pub(crate) fn list_roles(
        &self,
    ) -> crate::Result<broto::Bounded<Vec<Role>, { ash_role::MAX_ROLES_ON_HOST }>> {
        crate::error::bounded(self.cas.names())
    }

    #[cfg(test)]
    pub(crate) fn has_role(&self, role: &Role) -> bool {
        self.cas.has(role)
    }

    pub(crate) async fn remove_role(&mut self, role: &Role) -> crate::Result<Vec<SessionId>> {
        self.cas.remove(role).await;
        self.tokens.revoke_role(role);

        let mut sessions = vec![];
        let account_ids = self.accounts.remove_role_from_accounts(role)?;

        for account_id in account_ids {
            sessions.extend(self.sessions.remove_role(account_id, role));
        }
        self.forget(&sessions);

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

    async fn account(store: &mut Store, roles: &[&str]) -> AccountId {
        store
            .add_account(
                Account::new(roles.iter().map(|r| Role::from(*r)).collect(), vec![]).unwrap(),
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn failed_issue_does_not_burn_token() {
        let (_dir, mut store) = store().await;
        let id = account(&mut store, &["ro"]).await;
        let token = store
            .generate_token_for_account(id, Role::from("ro"), Ttl::from(60), false)
            .unwrap();

        let bad = PublicKey::from("not a csr".to_owned());
        assert!(store.create_session(token.clone(), bad, None).is_err());

        let session = store.create_session(token.clone(), csr(), None).unwrap();
        assert_eq!(session.role, Role::from("ro"));

        // single use
        assert!(matches!(
            store.create_session(token, csr(), None),
            Err(Error::InvalidToken)
        ));
    }

    #[tokio::test]
    async fn token_requires_role_on_account() {
        let (_dir, mut store) = store().await;
        let id = account(&mut store, &["ro"]).await;
        assert!(matches!(
            store.generate_token_for_account(id, Role::from("rw"), Ttl::from(60), false),
            Err(Error::AccountNoRole(..))
        ));
    }

    #[tokio::test]
    async fn invalid_role_names_are_rejected() {
        let (_dir, mut store) = store().await;
        assert!(matches!(
            store
                .add_account(Account::new(vec![Role::from("../../etc/passwd")], vec![]).unwrap())
                .await,
            Err(Error::InvalidRole(_))
        ));
    }

    #[tokio::test]
    async fn new_session_replaces_same_role() {
        let (_dir, mut store) = store().await;
        let id = account(&mut store, &["ro"]).await;
        let mut ids = vec![];
        for _ in 0..2 {
            let token = store
                .generate_token_for_account(id, Role::from("ro"), Ttl::from(60), false)
                .unwrap();
            ids.push(store.create_session(token, csr(), None).unwrap().id);
        }
        let live = store.get_sessions(id).unwrap();
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].id, ids[1]);
        assert_eq!(store.session_log.load().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn the_server_certificate_is_renewed_in_place_with_its_names() {
        use std::time::Duration;

        use crate::ca::ServerCertInfo;

        let (_dir, store) = store().await;
        let names = vec!["authd.example".to_owned(), "10.0.0.7".to_owned()];
        assert!(store.ensure_server_cert(&names).await.unwrap());
        let (cert, key) = (
            store.ca_paths().server_cert(),
            store.ca_paths().server_key(),
        );
        let before = ServerCertInfo::read(&cert).unwrap();
        assert_eq!(before.names, names);
        let old_key = std::fs::read(&key).unwrap();

        // a fresh certificate is left alone
        let day = Duration::from_secs(86_400);
        assert_eq!(
            store.cas.renew_server_cert(30 * day, false).await.unwrap(),
            None
        );
        assert_eq!(std::fs::read(&key).unwrap(), old_key);

        // one that expires within the window is replaced, same names
        let renewed = store.cas.renew_server_cert(400 * day, false).await.unwrap();
        assert!(renewed.is_some());
        assert_ne!(std::fs::read(&key).unwrap(), old_key);
        let after = ServerCertInfo::read(&cert).unwrap();
        assert_eq!(after.names, names);
        assert!(after.not_after >= before.not_after);
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&key).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // and it can be forced
        assert!(
            store
                .cas
                .renew_server_cert(day, true)
                .await
                .unwrap()
                .is_some()
        );
        // no leftovers
        assert!(!cert.with_extension("crt.new").exists());
    }

    #[tokio::test]
    async fn ashd_gets_a_server_certificate_signed_by_the_root() {
        use crate::ca::ServerCertInfo;

        let (dir, store) = store().await;
        let out = dir.path().join("etc-ash");
        let names = vec!["shell.example.com".to_owned()];
        let me = (
            nix::unistd::geteuid().as_raw(),
            nix::unistd::getegid().as_raw(),
        );

        store
            .cas
            .issue_server_cert(&names, &out, Some(me), false)
            .await
            .unwrap();
        assert_eq!(
            ServerCertInfo::read(&out.join("server.crt")).unwrap().names,
            names
        );
        assert_eq!(
            std::fs::read_to_string(out.join("root.crt")).unwrap(),
            store.root_pem()
        );
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |f: &str| std::fs::metadata(out.join(f)).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode("server.key"), mode("server.crt")), (0o600, 0o644));

        // existing files are not overwritten by accident
        let key = std::fs::read(out.join("server.key")).unwrap();
        assert!(
            store
                .cas
                .issue_server_cert(&names, &out, Some(me), false)
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(out.join("server.key")).unwrap(), key);
        store
            .cas
            .issue_server_cert(&names, &out, Some(me), true)
            .await
            .unwrap();
        assert_ne!(std::fs::read(out.join("server.key")).unwrap(), key);
        assert!(
            store
                .cas
                .issue_server_cert(&[], &out, Some(me), true)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn expired_sessions_and_tokens_are_purged() {
        let (_dir, mut store) = store().await;
        let id = account(&mut store, &["ro", "rw"]).await;
        let token = |store: &mut Store, role: &str| {
            store
                .generate_token_for_account(id, Role::from(role), Ttl::from(60), false)
                .unwrap()
        };
        let t = token(&mut store, "ro");
        store.create_session(t, csr(), None).unwrap();
        let unredeemed = token(&mut store, "rw");

        assert_eq!(store.purge_expired(), 0, "nothing has expired yet");
        assert!(store.get_sessions(id).is_some());

        // a day later: the session and the token are gone, in the database too
        let later = unix_now() + 24 * 60 * 60;
        assert_eq!(store.purge_expired_at(later), 1);
        assert!(store.get_sessions(id).is_none());
        assert!(store.session_log.load().unwrap().is_empty());
        assert!(store.create_session(unredeemed, csr(), None).is_err());
    }

    #[tokio::test]
    async fn removing_role_or_account_revokes_tokens_and_sessions() {
        let (_dir, mut store) = store().await;
        let id = account(&mut store, &["ro", "rw"]).await;

        let t_ro = store
            .generate_token_for_account(id, Role::from("ro"), Ttl::from(60), false)
            .unwrap();
        let t_rw = store
            .generate_token_for_account(id, Role::from("rw"), Ttl::from(60), false)
            .unwrap();
        let live = store.create_session(t_rw, csr(), None).unwrap();

        let killed = store.remove_account_roles(id, &[Role::from("rw")]).unwrap();
        assert_eq!(killed, vec![live.id]);
        assert!(store.get_sessions(id).is_none());
        assert!(store.session_log.load().unwrap().is_empty());

        // outstanding token for the other role dies with the account
        store.remove_account(id).unwrap();
        assert!(store.create_session(t_ro, csr(), None).is_err());
    }

    #[tokio::test]
    async fn root_ca_survives_restart() {
        init_ids();
        let dir = tempfile::tempdir().unwrap();
        let first = Store::new(dir.path().join("db"), dir.path()).await.unwrap();
        let pem = first.cas.root_pem().to_owned();
        drop(first);
        let second = Store::new(dir.path().join("db2"), dir.path())
            .await
            .unwrap();
        assert_eq!(second.cas.root_pem(), pem);
    }

    #[tokio::test]
    async fn unreadable_root_ca_is_not_regenerated() {
        init_ids();
        let dir = tempfile::tempdir().unwrap();
        drop(Store::new(dir.path().join("db"), dir.path()).await.unwrap());
        let key = dir.path().join("var/lib/ash-auth/ca/root.key");
        std::fs::write(&key, "garbage").unwrap();
        assert!(
            Store::new(dir.path().join("db2"), dir.path())
                .await
                .is_err()
        );
        assert_eq!(std::fs::read_to_string(key).unwrap(), "garbage");
    }
}

#[cfg(test)]
mod persistence_tests {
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

    #[tokio::test]
    async fn sessions_survive_a_restart() {
        init_ids();
        let dir = tempfile::tempdir().unwrap();
        let (account, session) = {
            let mut store = Store::new(dir.path().join("db"), dir.path()).await.unwrap();
            let account = store
                .add_account(Account::new(vec![Role::from("ro")], vec![]).unwrap())
                .await
                .unwrap();
            let token = store
                .generate_token_for_account(account, Role::from("ro"), Ttl::from(3600), false)
                .unwrap();
            (account, store.create_session(token, csr(), None).unwrap())
        };

        let mut store = Store::new(dir.path().join("db"), dir.path()).await.unwrap();
        assert_eq!(store.get_sessions(account), Some(vec![session.clone()]));

        // and it can still be revoked, for good
        store.revoke_session(session.id).unwrap();
        assert!(store.get_sessions(account).is_none());
        drop(store);
        let store = Store::new(dir.path().join("db"), dir.path()).await.unwrap();
        assert!(store.get_sessions(account).is_none());
    }

    #[tokio::test]
    async fn expired_sessions_are_not_restored() {
        init_ids();
        let dir = tempfile::tempdir().unwrap();
        {
            let store = Store::new(dir.path().join("db"), dir.path()).await.unwrap();
            let session = Session {
                id: SessionId::generate(),
                role: Role::from("ro"),
                cert: Cert::from(String::new()),
                ttl: Ttl::from(10),
            };
            // issued long ago
            store
                .session_log
                .put(AccountId::generate(), &session, 1_000)
                .unwrap();
        }
        let store = Store::new(dir.path().join("db"), dir.path()).await.unwrap();
        assert!(store.session_log.load().unwrap().is_empty());
    }
}
