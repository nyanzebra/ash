use api::{
    Id, Role,
    server::account::{Account, AccountId},
};

use crate::Error;

pub(crate) struct Accounts {
    accounts: fjall::Keyspace,

    db: fjall::Database,
}

impl Accounts {
    pub(crate) fn new() -> crate::Result<Self> {
        let db = fjall::Database::builder("/var/lib/ash-auth/.fjall_data").open()?;
        let accounts = db.keyspace("accounts", fjall::KeyspaceCreateOptions::default)?;

        Ok(Self { accounts, db })
    }

    /// Upserts an account into the store, creating it if it doesn't exist.
    pub(crate) fn upsert(&mut self, Account { email, roles }: Account) -> crate::Result<AccountId> {
        let mut batch = fjall::OwnedWriteBatch::with_capacity(self.db.clone(), roles.len());
        for key in roles.into_iter().map(|role| format!("{email}:{role}")) {
            batch.insert(&self.accounts, key, b"");
        }

        // If we already have the account return the `AccountId` for it.
        if let Some(account_id) = self.accounts.get(&email)?.map(|id| {
            let id: [u8; size_of::<Id>()] =
                id[..size_of::<Id>()].try_into().expect("must be id bytes");
            let id = Id::from_bytes(id);
            AccountId::from(id)
        }) {
            batch.commit()?;
            return Ok(account_id);
        }

        // If we don't have the account, create a new one and insert it into the database.
        let account_id = AccountId::new();
        batch.insert(&self.accounts, email.clone(), account_id.to_bytes());
        batch.insert(&self.accounts, account_id.to_bytes(), email);

        batch.commit()?;
        Ok(account_id)
    }

    /// Gets the account for the given `AccountId`.
    pub(crate) fn get(&self, id: &AccountId) -> crate::Result<Account> {
        let email = self
            .accounts
            .get(&id.to_bytes())?
            .ok_or(Error::AccountNotFound(*id))?
            .to_vec();
        let email = String::from_utf8(email).expect("email must be valid utf-8");

        let roles = self
            .accounts
            .prefix(&email)
            .into_iter()
            .flat_map(|guard| {
                let key = guard.key().ok()?.to_vec();
                let key = String::from_utf8(key).ok()?;
                let split = key.split(':');
                split.last().map(|s| s.to_owned())
            })
            .map(|key| Role::from(key))
            .collect();

        Ok(Account { email, roles })
    }

    pub(crate) fn remove_role(&mut self, id: AccountId, role: Role) -> crate::Result<()> {
        let email = self
            .accounts
            .get(&id.to_bytes())?
            .ok_or(Error::AccountNotFound(id))?
            .to_vec();
        let email = String::from_utf8(email).expect("email must be valid utf-8");
        self.accounts.remove(&format!("{email}:{role}"))?;

        Ok(())
    }

    pub(crate) fn remove(&mut self, id: AccountId) -> crate::Result<()> {
        let email = self
            .accounts
            .get(&id.to_bytes())?
            .ok_or(Error::AccountNotFound(id))?
            .to_vec();
        let email = String::from_utf8(email).expect("email must be valid utf-8");
        self.accounts.remove(&id.to_bytes())?;
        self.accounts.remove(&format!("{email}"))?;
        Ok(())
    }
}
