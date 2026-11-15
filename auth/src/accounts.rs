use api::{AccountId, Id, Role, account::Account};

use crate::Error;

const ID_LEN: usize = size_of::<Id>();

// Key schema, every key starts with a one byte tag so the namespaces can
// never overlap and every lookup is an exact key or an unambiguous prefix:
//
//   `e` email                    -> account id (16 bytes)
//   `i` account id (16 bytes)    -> email
//   `r` account id (16 bytes) role -> ""         (roles of an account)
//   `R` role 0x00 account id (16 bytes) -> ""    (accounts of a role)
const EMAIL: u8 = b'e';
const ID: u8 = b'i';
const ROLE: u8 = b'r';
const ROLE_INDEX: u8 = b'R';

fn email_key(email: &str) -> Vec<u8> {
    [&[EMAIL][..], email.as_bytes()].concat()
}

fn id_key(id: AccountId) -> Vec<u8> {
    let id: [u8; ID_LEN] = id.into();
    [&[ID][..], &id].concat()
}

fn role_prefix(id: AccountId) -> Vec<u8> {
    let id: [u8; ID_LEN] = id.into();
    [&[ROLE][..], &id].concat()
}

fn role_key(id: AccountId, role: &Role) -> Vec<u8> {
    [role_prefix(id), role.as_ref().as_bytes().to_vec()].concat()
}

fn role_index_prefix(role: &Role) -> Vec<u8> {
    [&[ROLE_INDEX][..], role.as_ref().as_bytes(), &[0]].concat()
}

fn role_index_key(role: &Role, id: AccountId) -> Vec<u8> {
    let id: [u8; ID_LEN] = id.into();
    [role_index_prefix(role), id.to_vec()].concat()
}

pub(crate) struct Accounts {
    accounts: fjall::Keyspace,

    db: fjall::Database,
}

impl Accounts {
    pub(crate) fn new(db: &fjall::Database) -> crate::Result<Self> {
        let accounts = db.keyspace("accounts_v2", fjall::KeyspaceCreateOptions::default)?;

        Ok(Self {
            accounts,
            db: db.clone(),
        })
    }

    fn batch(&self, capacity: usize) -> fjall::OwnedWriteBatch {
        fjall::OwnedWriteBatch::with_capacity(self.db.clone(), capacity)
    }

    fn email_of(&self, id: AccountId) -> crate::Result<String> {
        let email = self
            .accounts
            .get(id_key(id))?
            .ok_or(Error::AccountNotFound(id))?;
        Ok(String::from_utf8_lossy(&email).into_owned())
    }

    /// Upserts an account into the store, creating it if it doesn't exist.
    /// The roles of an existing account are extended, never reduced.
    pub(crate) fn upsert(&mut self, Account { email, roles }: Account) -> crate::Result<AccountId> {
        let existing = self.accounts.get(email_key(&email))?.map(|id| {
            let id: [u8; ID_LEN] = id[..ID_LEN].try_into().expect("must be id bytes");
            AccountId::from(id)
        });

        let mut batch = self.batch(roles.len() * 2 + 2);
        let account_id = match existing {
            Some(id) => id,
            None => {
                let id = AccountId::generate();
                let bytes: [u8; ID_LEN] = id.into();
                batch.insert(&self.accounts, email_key(&email), bytes);
                batch.insert(&self.accounts, id_key(id), email.as_bytes());
                id
            }
        };
        for role in &roles {
            batch.insert(&self.accounts, role_key(account_id, role), b"");
            batch.insert(&self.accounts, role_index_key(role, account_id), b"");
        }
        batch.commit()?;
        Ok(account_id)
    }

    /// Gets the account for the given `AccountId`.
    pub(crate) fn get(&self, id: AccountId) -> crate::Result<Account> {
        let email = self.email_of(id)?;
        let prefix = role_prefix(id);

        let mut roles = vec![];
        for guard in self.accounts.prefix(&prefix) {
            let key = guard.key()?;
            let role = String::from_utf8_lossy(&key[prefix.len()..]).into_owned();
            roles.push(Role::from(role));
        }

        Ok(Account {
            email,
            roles: roles.into(),
        })
    }

    pub(crate) fn add_roles(&mut self, id: AccountId, roles: &[Role]) -> crate::Result<()> {
        self.email_of(id)?;
        let mut batch = self.batch(roles.len() * 2);
        for role in roles {
            batch.insert(&self.accounts, role_key(id, role), b"");
            batch.insert(&self.accounts, role_index_key(role, id), b"");
        }
        batch.commit()?;

        Ok(())
    }

    pub(crate) fn remove_roles(&mut self, id: AccountId, roles: &[Role]) -> crate::Result<()> {
        self.email_of(id)?;
        let mut batch = self.batch(roles.len() * 2);
        for role in roles {
            batch.remove(&self.accounts, role_key(id, role));
            batch.remove(&self.accounts, role_index_key(role, id));
        }
        batch.commit()?;

        Ok(())
    }

    /// Removes `role` from every account that has it, returning the accounts
    /// that were affected.
    pub(crate) fn remove_role_from_accounts(
        &mut self,
        role: &Role,
    ) -> crate::Result<Vec<AccountId>> {
        let prefix = role_index_prefix(role);

        let mut account_ids = vec![];
        for guard in self.accounts.prefix(&prefix) {
            let key = guard.key()?;
            let id: [u8; ID_LEN] = key[prefix.len()..]
                .try_into()
                .expect("role index key ends with id bytes");
            account_ids.push(AccountId::from(id));
        }

        let mut batch = self.batch(account_ids.len() * 2);
        for id in &account_ids {
            batch.remove(&self.accounts, role_key(*id, role));
            batch.remove(&self.accounts, role_index_key(role, *id));
        }
        batch.commit()?;

        Ok(account_ids)
    }

    /// Removes the account and everything that refers to it.
    pub(crate) fn remove(&mut self, id: AccountId) -> crate::Result<()> {
        let account = self.get(id)?;

        let mut batch = self.batch(account.roles.len() * 2 + 2);
        for role in &account.roles {
            batch.remove(&self.accounts, role_key(id, role));
            batch.remove(&self.accounts, role_index_key(role, id));
        }
        batch.remove(&self.accounts, id_key(id));
        batch.remove(&self.accounts, email_key(&account.email));
        batch.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn accounts() -> (tempfile::TempDir, Accounts) {
        crate::test_util::init_ids();
        let dir = tempfile::tempdir().unwrap();
        let db = fjall::Database::builder(dir.path()).open().unwrap();
        let accounts = Accounts::new(&db).unwrap();
        (dir, accounts)
    }

    fn account(email: &str, roles: &[&str]) -> Account {
        Account {
            email: email.to_owned(),
            roles: roles.iter().map(|r| Role::from(*r)).collect(),
        }
    }

    fn roles(account: &Account) -> BTreeSet<String> {
        account
            .roles
            .iter()
            .map(|r| r.as_ref().to_owned())
            .collect()
    }

    fn set(roles: &[&str]) -> BTreeSet<String> {
        roles.iter().map(|r| r.to_string()).collect()
    }

    #[test]
    fn get_returns_roles_not_email() {
        let (_dir, mut accounts) = accounts();
        let id = accounts
            .upsert(account("a@x.com", &["admin", "ro"]))
            .unwrap();
        let got = accounts.get(id).unwrap();
        assert_eq!(got.email, "a@x.com");
        assert_eq!(roles(&got), set(&["admin", "ro"]));
    }

    #[test]
    fn email_prefixes_do_not_leak_roles() {
        let (_dir, mut accounts) = accounts();
        let short = accounts.upsert(account("a@x.com", &["one"])).unwrap();
        let long = accounts.upsert(account("a@x.com.au", &["two"])).unwrap();
        assert_ne!(short, long);
        assert_eq!(roles(&accounts.get(short).unwrap()), set(&["one"]));
        assert_eq!(roles(&accounts.get(long).unwrap()), set(&["two"]));
    }

    #[test]
    fn upsert_is_idempotent_and_extends_roles() {
        let (_dir, mut accounts) = accounts();
        let a = accounts.upsert(account("a@x.com", &["one"])).unwrap();
        let b = accounts.upsert(account("a@x.com", &["two"])).unwrap();
        assert_eq!(a, b);
        assert_eq!(roles(&accounts.get(a).unwrap()), set(&["one", "two"]));
    }

    #[test]
    fn role_names_that_prefix_each_other() {
        let (_dir, mut accounts) = accounts();
        let id = accounts
            .upsert(account("a@x.com", &["ro", "ro:x", "r"]))
            .unwrap();
        accounts.remove_roles(id, &[Role::from("ro")]).unwrap();
        assert_eq!(roles(&accounts.get(id).unwrap()), set(&["ro:x", "r"]));
    }

    #[test]
    fn remove_deletes_everything() {
        let (_dir, mut accounts) = accounts();
        let id = accounts
            .upsert(account("a@x.com", &["one", "two"]))
            .unwrap();
        accounts.remove(id).unwrap();
        assert!(matches!(accounts.get(id), Err(Error::AccountNotFound(_))));
        assert!(
            accounts.accounts.iter().next().is_none(),
            "keys left behind"
        );

        // Re-adding the same email must not resurrect the old roles.
        let new = accounts.upsert(account("a@x.com", &["three"])).unwrap();
        assert_ne!(new, id);
        assert_eq!(roles(&accounts.get(new).unwrap()), set(&["three"]));
    }

    #[test]
    fn remove_role_from_accounts_is_exact() {
        let (_dir, mut accounts) = accounts();
        let a = accounts.upsert(account("a@x.com", &["ro", "rw"])).unwrap();
        let b = accounts.upsert(account("b@x.com", &["ro"])).unwrap();
        let c = accounts.upsert(account("c@x.com", &["ro2"])).unwrap();

        let affected = accounts
            .remove_role_from_accounts(&Role::from("ro"))
            .unwrap();
        assert_eq!(
            affected.into_iter().collect::<BTreeSet<_>>(),
            [a, b].into_iter().collect::<BTreeSet<_>>()
        );
        assert_eq!(roles(&accounts.get(a).unwrap()), set(&["rw"]));
        assert!(accounts.get(b).unwrap().roles.is_empty());
        assert_eq!(roles(&accounts.get(c).unwrap()), set(&["ro2"]));
    }
}
