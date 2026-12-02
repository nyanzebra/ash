use std::ops::Bound;

use api::{
    AccountId, Id, Role,
    account::{Account, Summary},
    provider::{Kind, Provider},
};

use crate::Error;

const ID_LEN: usize = size_of::<Id>();

// Key schema, every key starts with a one byte tag so the namespaces can
// never overlap and every lookup is an exact key or an unambiguous prefix:
//
//   `i` account id (16 bytes)    -> ""           (the account exists)
//   `r` account id (16 bytes) role -> ""         (roles of an account)
//   `R` role 0x00 account id (16 bytes) -> ""    (accounts of a role)
//   `p` account id (16 bytes) kind -> value      (providers of an account)
const ID: u8 = b'i';
const ROLE: u8 = b'r';
const ROLE_INDEX: u8 = b'R';
const PROVIDER: u8 = b'p';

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

fn provider_prefix(id: AccountId) -> Vec<u8> {
    let id: [u8; ID_LEN] = id.into();
    [&[PROVIDER][..], &id].concat()
}

fn provider_key(id: AccountId, kind: Kind) -> Vec<u8> {
    [provider_prefix(id), kind.name().as_bytes().to_vec()].concat()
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
        let accounts = db.keyspace("accounts_v3", fjall::KeyspaceCreateOptions::default)?;

        Ok(Self {
            accounts,
            db: db.clone(),
        })
    }

    fn batch(&self, capacity: usize) -> fjall::OwnedWriteBatch {
        fjall::OwnedWriteBatch::with_capacity(self.db.clone(), capacity)
    }

    fn ensure_exists(&self, id: AccountId) -> crate::Result<()> {
        match self.accounts.get(id_key(id))? {
            Some(_) => Ok(()),
            None => Err(Error::AccountNotFound(id)),
        }
    }

    /// Adds an account with a new id. The caller has validated it.
    pub(crate) fn add(
        &mut self,
        Account { roles, providers }: Account,
    ) -> crate::Result<AccountId> {
        let id = AccountId::generate();
        let mut batch = self.batch(roles.len() * 2 + providers.len() + 1);
        batch.insert(&self.accounts, id_key(id), b"");
        for role in &roles {
            batch.insert(&self.accounts, role_key(id, role), b"");
            batch.insert(&self.accounts, role_index_key(role, id), b"");
        }
        for provider in &providers {
            batch.insert(
                &self.accounts,
                provider_key(id, provider.kind()),
                provider.value().as_bytes(),
            );
        }
        batch.commit()?;
        Ok(id)
    }

    /// Gets the account for the given `AccountId`.
    pub(crate) fn get(&self, id: AccountId) -> crate::Result<Account> {
        self.ensure_exists(id)?;
        Ok(Account {
            roles: self.roles_of(id)?,
            providers: self.providers(id)?,
        })
    }

    /// Up to `limit` accounts after `after` (`None` for the first), in the
    /// order of their ids, and the id to continue after if there are more.
    pub(crate) fn list(
        &self,
        after: Option<AccountId>,
        limit: usize,
    ) -> crate::Result<(Vec<Summary>, Option<AccountId>)> {
        let start = match after {
            Some(id) => Bound::Excluded(id_key(id)),
            None => Bound::Included(vec![ID]),
        };
        // every account marker starts with `ID`
        let end = Bound::Excluded(vec![ID + 1]);

        let mut accounts = vec![];
        for guard in self.accounts.range((start, end)) {
            let key = guard.key()?;
            let id: [u8; ID_LEN] = key[1..]
                .try_into()
                .expect("an account key ends with its id");
            let id = AccountId::from(id);
            if accounts.len() == limit {
                // there is at least one more: continue after the last one
                let last = accounts.last().map(|summary: &Summary| summary.id);
                return Ok((accounts, last));
            }
            accounts.push(Summary {
                id,
                roles: self.roles_of(id)?,
                providers: self.provider_kinds(id)?,
            });
        }
        Ok((accounts, None))
    }

    fn roles_of(&self, id: AccountId) -> crate::Result<Vec<Role>> {
        let prefix = role_prefix(id);

        let mut roles = vec![];
        for guard in self.accounts.prefix(&prefix) {
            let key = guard.key()?;
            let role = String::from_utf8_lossy(&key[prefix.len()..]).into_owned();
            roles.push(Role::from(role));
        }
        Ok(roles)
    }

    /// Which providers an account has, without reading where they lead.
    fn provider_kinds(&self, id: AccountId) -> crate::Result<Vec<Kind>> {
        let prefix = provider_prefix(id);

        let mut kinds = vec![];
        for guard in self.accounts.prefix(&prefix) {
            let key = guard.key()?;
            kinds.push(String::from_utf8_lossy(&key[prefix.len()..]).parse::<Kind>()?);
        }
        kinds.sort();
        Ok(kinds)
    }

    /// The providers of an account, in the order of their kinds.
    fn providers(&self, id: AccountId) -> crate::Result<Vec<Provider>> {
        let prefix = provider_prefix(id);

        let mut providers = vec![];
        for guard in self.accounts.prefix(&prefix) {
            let (key, value) = guard.into_inner()?;
            let kind = String::from_utf8_lossy(&key[prefix.len()..]).parse::<Kind>()?;
            let value = String::from_utf8_lossy(&value).into_owned();
            // What is stored was checked when it went in, a failure here is
            // a damaged database, not a request to refuse.
            providers.push(Provider::new(kind, value)?);
        }
        providers.sort_by_key(Provider::kind);
        Ok(providers)
    }

    pub(crate) fn add_roles(&mut self, id: AccountId, roles: &[Role]) -> crate::Result<()> {
        self.ensure_exists(id)?;
        let mut batch = self.batch(roles.len() * 2);
        for role in roles {
            batch.insert(&self.accounts, role_key(id, role), b"");
            batch.insert(&self.accounts, role_index_key(role, id), b"");
        }
        batch.commit()?;

        Ok(())
    }

    /// Sets providers, replacing one of the same kind. The caller has validated
    /// them.
    pub(crate) fn add_providers(
        &mut self,
        id: AccountId,
        providers: &[Provider],
    ) -> crate::Result<()> {
        self.ensure_exists(id)?;
        let mut batch = self.batch(providers.len());
        for provider in providers {
            batch.insert(
                &self.accounts,
                provider_key(id, provider.kind()),
                provider.value().as_bytes(),
            );
        }
        batch.commit()?;
        Ok(())
    }

    pub(crate) fn remove_providers(&mut self, id: AccountId, kinds: &[Kind]) -> crate::Result<()> {
        self.ensure_exists(id)?;
        let mut batch = self.batch(kinds.len());
        for kind in kinds {
            batch.remove(&self.accounts, provider_key(id, *kind));
        }
        batch.commit()?;
        Ok(())
    }

    pub(crate) fn remove_roles(&mut self, id: AccountId, roles: &[Role]) -> crate::Result<()> {
        self.ensure_exists(id)?;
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

        let mut batch = self.batch(account.roles.len() * 2 + account.providers.len() + 2);
        for role in &account.roles {
            batch.remove(&self.accounts, role_key(id, role));
            batch.remove(&self.accounts, role_index_key(role, id));
        }
        for provider in &account.providers {
            batch.remove(&self.accounts, provider_key(id, provider.kind()));
        }
        batch.remove(&self.accounts, id_key(id));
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

    fn account(roles: &[&str]) -> Account {
        Account {
            roles: roles.iter().map(|r| Role::from(*r)).collect(),
            providers: vec![],
        }
    }

    fn provider(kind: Kind, value: &str) -> Provider {
        Provider::new(kind, value).unwrap()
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

    mod accounts {
        use super::*;

        #[test]
        fn every_add_is_a_new_account() {
            let (_dir, mut accounts) = accounts();
            let a = accounts.add(account(&["one"])).unwrap();
            let b = accounts.add(account(&["one"])).unwrap();
            assert_ne!(a, b);
            assert_eq!(roles(&accounts.get(a).unwrap()), set(&["one"]));
            assert_eq!(roles(&accounts.get(b).unwrap()), set(&["one"]));
        }

        #[test]
        fn an_account_without_roles_or_providers_exists() {
            let (_dir, mut accounts) = accounts();
            let id = accounts.add(account(&[])).unwrap();
            assert_eq!(accounts.get(id).unwrap(), account(&[]));
        }
    }

    mod list {
        use super::*;

        fn ids(page: &[Summary]) -> Vec<AccountId> {
            page.iter().map(|summary| summary.id).collect()
        }

        #[test]
        fn nothing_to_list() {
            let (_dir, accounts) = accounts();
            assert_eq!(accounts.list(None, 10).unwrap(), (vec![], None));
        }

        #[test]
        fn one_page_when_everything_fits() {
            let (_dir, mut accounts) = accounts();
            let a = accounts.add(account(&["ro"])).unwrap();
            let b = accounts.add(account(&["rw"])).unwrap();
            let (page, next) = accounts.list(None, 2).unwrap();
            assert_eq!(next, None, "exactly a page is not more than a page");
            assert_eq!(
                ids(&page).into_iter().collect::<BTreeSet<_>>(),
                [a, b].into_iter().collect::<BTreeSet<_>>()
            );
        }

        #[test]
        fn pages_cover_every_account_once_in_the_order_of_their_ids() {
            let (_dir, mut accounts) = accounts();
            let added: BTreeSet<_> = (0..7)
                .map(|_| accounts.add(account(&["ro"])).unwrap())
                .collect();

            let mut seen = vec![];
            let mut after = None;
            let mut pages = 0;
            loop {
                let (page, next) = accounts.list(after, 3).unwrap();
                assert!(page.len() <= 3);
                seen.extend(ids(&page));
                pages += 1;
                match next {
                    Some(id) => after = Some(id),
                    None => break,
                }
            }
            assert_eq!(pages, 3);
            assert_eq!(seen.len(), 7, "no account twice or missing");
            assert_eq!(seen.iter().copied().collect::<BTreeSet<_>>(), added);
            let mut ordered = seen.clone();
            ordered.sort();
            assert_eq!(seen, ordered);
        }

        #[test]
        fn a_summary_has_roles_and_kinds_but_no_addresses() {
            let (_dir, mut accounts) = accounts();
            let id = accounts
                .add(Account {
                    providers: vec![
                        provider(Kind::Ntfy, "list-canary-topic"),
                        provider(Kind::Email, "list-canary@example.com"),
                    ],
                    ..account(&["ro", "rw"])
                })
                .unwrap();
            let (page, _) = accounts.list(None, 10).unwrap();
            assert_eq!(page.len(), 1);
            assert_eq!(page[0].id, id);
            assert_eq!(
                page[0]
                    .roles
                    .iter()
                    .map(|r| r.to_string())
                    .collect::<BTreeSet<_>>(),
                set(&["ro", "rw"])
            );
            assert_eq!(page[0].providers, [Kind::Email, Kind::Ntfy]);
            assert!(!format!("{page:?}").contains("canary"));
        }

        #[test]
        fn removed_accounts_are_gone() {
            let (_dir, mut accounts) = accounts();
            let a = accounts.add(account(&["ro"])).unwrap();
            let b = accounts.add(account(&["ro"])).unwrap();
            accounts.remove(a).unwrap();
            assert_eq!(ids(&accounts.list(None, 10).unwrap().0), [b]);
        }

        #[test]
        fn a_cursor_past_the_end_is_an_empty_last_page() {
            let (_dir, mut accounts) = accounts();
            accounts.add(account(&["ro"])).unwrap();
            let past = AccountId::from(Id::from(u128::MAX));
            assert_eq!(accounts.list(Some(past), 10).unwrap(), (vec![], None));
        }
    }

    mod roles {
        use super::*;

        #[test]
        fn names_that_prefix_each_other() {
            let (_dir, mut accounts) = accounts();
            let id = accounts.add(account(&["ro", "ro:x", "r"])).unwrap();
            accounts.remove_roles(id, &[Role::from("ro")]).unwrap();
            assert_eq!(roles(&accounts.get(id).unwrap()), set(&["ro:x", "r"]));
        }

        #[test]
        fn removing_a_role_from_accounts_is_exact() {
            let (_dir, mut accounts) = accounts();
            let a = accounts.add(account(&["ro", "rw"])).unwrap();
            let b = accounts.add(account(&["ro"])).unwrap();
            let c = accounts.add(account(&["ro2"])).unwrap();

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

    mod providers {
        use super::*;

        #[test]
        fn are_stored_and_returned_in_the_order_of_their_kinds() {
            let (_dir, mut accounts) = accounts();
            let id = accounts
                .add(Account {
                    providers: vec![
                        provider(Kind::Discord, "80351110224678912"),
                        provider(Kind::Email, "bob@example.com"),
                    ],
                    ..account(&["ro"])
                })
                .unwrap();
            assert_eq!(
                accounts.get(id).unwrap().providers,
                [
                    provider(Kind::Email, "bob@example.com"),
                    provider(Kind::Discord, "80351110224678912"),
                ]
            );
        }

        #[test]
        fn one_of_the_same_kind_is_replaced_and_the_others_are_kept() {
            let (_dir, mut accounts) = accounts();
            let id = accounts.add(account(&["ro"])).unwrap();
            accounts
                .add_providers(
                    id,
                    &[
                        provider(Kind::Email, "old@example.com"),
                        provider(Kind::Ntfy, "topic-1"),
                    ],
                )
                .unwrap();
            accounts
                .add_providers(id, &[provider(Kind::Email, "new@example.com")])
                .unwrap();
            assert_eq!(
                accounts.get(id).unwrap().providers,
                [
                    provider(Kind::Email, "new@example.com"),
                    provider(Kind::Ntfy, "topic-1"),
                ]
            );
        }

        #[test]
        fn removing_by_kind() {
            let (_dir, mut accounts) = accounts();
            let id = accounts.add(account(&["ro"])).unwrap();
            accounts
                .add_providers(
                    id,
                    &[
                        provider(Kind::Email, "bob@example.com"),
                        provider(Kind::Slack, "U012ABCDEF"),
                    ],
                )
                .unwrap();
            // a kind the account does not have is not an error
            accounts
                .remove_providers(id, &[Kind::Email, Kind::Discord])
                .unwrap();
            assert_eq!(
                accounts.get(id).unwrap().providers,
                [provider(Kind::Slack, "U012ABCDEF")]
            );
        }

        #[test]
        fn an_unknown_account_is_refused() {
            let (_dir, mut accounts) = accounts();
            let nobody = AccountId::from(Id::from(99u128));
            let email = [provider(Kind::Email, "a@example.com")];
            assert!(matches!(
                accounts.add_providers(nobody, &email),
                Err(Error::AccountNotFound(_))
            ));
            assert!(matches!(
                accounts.remove_providers(nobody, &[Kind::Email]),
                Err(Error::AccountNotFound(_))
            ));
        }
    }

    mod removal {
        use super::*;

        #[test]
        fn leaves_nothing_behind() {
            let (_dir, mut accounts) = accounts();
            let id = accounts
                .add(Account {
                    providers: vec![provider(Kind::Email, "bob@example.com")],
                    ..account(&["one", "two"])
                })
                .unwrap();
            accounts.remove(id).unwrap();
            assert!(matches!(accounts.get(id), Err(Error::AccountNotFound(_))));
            assert!(
                accounts.accounts.iter().next().is_none(),
                "keys left behind"
            );
        }
    }
}
