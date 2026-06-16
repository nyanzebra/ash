use api::{AccountId, Id, Role, account::Account};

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
        let account_id = AccountId::generate();
        batch.insert(&self.accounts, email.clone(), account_id.to_bytes());
        batch.insert(&self.accounts, account_id.to_bytes(), email);

        batch.commit()?;
        Ok(account_id)
    }

    /// Gets the account for the given `AccountId`.
    pub(crate) fn get(&self, id: &AccountId) -> crate::Result<Account> {
        let email = self
            .accounts
            .get(id.to_bytes())?
            .ok_or(Error::AccountNotFound(*id))?
            .to_vec();
        let email = String::from_utf8(email).expect("email must be valid utf-8");

        let roles = self
            .accounts
            .prefix(&email)
            .flat_map(|guard| {
                let key = guard.key().ok()?.to_vec();
                let key = String::from_utf8(key).ok()?;
                let mut split = key.split(':');
                split.next_back().map(|s| s.to_owned())
            })
            .map(Role::from)
            .collect();

        Ok(Account { email, roles })
    }

    pub(crate) fn add_roles(&mut self, id: AccountId, roles: &[Role]) -> crate::Result<()> {
        let email = self
            .accounts
            .get(id.to_bytes())?
            .ok_or(Error::AccountNotFound(id))?
            .to_vec();
        let email = String::from_utf8(email).expect("email must be valid utf-8");
        let mut batch = fjall::OwnedWriteBatch::with_capacity(self.db.clone(), roles.len());
        for role in roles {
            batch.insert(&self.accounts, format!("{email}:{role}"), "");
        }
        batch.commit()?;

        Ok(())
    }

    pub(crate) fn remove_roles(&mut self, id: AccountId, roles: &[Role]) -> crate::Result<()> {
        let email = self
            .accounts
            .get(id.to_bytes())?
            .ok_or(Error::AccountNotFound(id))?
            .to_vec();
        let email = String::from_utf8(email).expect("email must be valid utf-8");

        let mut batch = fjall::OwnedWriteBatch::with_capacity(self.db.clone(), roles.len());
        for role in roles {
            batch.remove(&self.accounts, format!("{email}:{role}"));
        }
        batch.commit()?;

        Ok(())
    }
    pub(crate) fn remove_role_from_accounts(
        &mut self,
        role: &Role,
    ) -> crate::Result<Vec<AccountId>> {
        let suffix = format!(":{role}");

        let keys_to_remove: Vec<Vec<u8>> = self
            .accounts
            .iter()
            .filter_map(|guard| {
                let key = guard.key().ok()?.to_vec();
                let key_str = String::from_utf8(key.clone()).ok()?;
                if key_str.ends_with(&suffix) {
                    Some(key)
                } else {
                    None
                }
            })
            .collect();

        // Resolve email → AccountId for each affected email before mutating
        let mut account_ids = Vec::with_capacity(keys_to_remove.len());
        for key in &keys_to_remove {
            let key_str = String::from_utf8(key.clone()).expect("valid utf-8");
            // Strip the ":role" suffix to get the email
            let email = &key_str[..key_str.len() - suffix.len()];
            if let Some(id_bytes) = self.accounts.get(email)? {
                let id: [u8; size_of::<Id>()] = id_bytes[..size_of::<Id>()]
                    .try_into()
                    .expect("must be id bytes");
                account_ids.push(AccountId::from(Id::from_bytes(id)));
            }
        }

        let mut batch =
            fjall::OwnedWriteBatch::with_capacity(self.db.clone(), keys_to_remove.len());
        for key in keys_to_remove {
            batch.remove(&self.accounts, key);
        }
        batch.commit()?;

        Ok(account_ids)
    }

    pub(crate) fn remove(&mut self, id: AccountId) -> crate::Result<()> {
        let email = self
            .accounts
            .get(id.to_bytes())?
            .ok_or(Error::AccountNotFound(id))?
            .to_vec();
        let email = String::from_utf8(email).expect("email must be valid utf-8");
        self.accounts.remove(id.to_bytes())?;
        self.accounts.remove(email.to_string())?;
        Ok(())
    }
}
