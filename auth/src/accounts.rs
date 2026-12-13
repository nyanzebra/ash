use std::{ops::Bound, sync::Arc};

use api::{account::Account, account::Summary};
use ash_types::{AccountId, Id, Role, provider::Kind, provider::Provider};
use redb::{
    Database, MultimapTableDefinition, ReadableDatabase, ReadableMultimapTable, ReadableTable,
    TableDefinition, WriteTransaction,
};

use crate::{Error, error::bounded};

// What is stored, by the id of the account (a number: its order is the order
// of the listing) or by the name of a role.
/// The accounts that exist.
const ACCOUNTS: TableDefinition<u128, ()> = TableDefinition::new("accounts");
/// The roles of an account.
const ROLES: MultimapTableDefinition<u128, &str> = MultimapTableDefinition::new("account_roles");
/// The accounts of a role: the same pairs the other way round.
const BY_ROLE: MultimapTableDefinition<&str, u128> = MultimapTableDefinition::new("role_accounts");
/// The providers of an account: the kind, and where it leads.
const PROVIDERS: MultimapTableDefinition<u128, (&str, &str)> =
    MultimapTableDefinition::new("account_providers");

fn raw(id: AccountId) -> u128 {
    Id::from(id).into()
}

fn name(role: &Role) -> &str {
    role.as_ref()
}

pub(crate) struct Accounts {
    db: Arc<Database>,
}

impl Accounts {
    pub(crate) fn new(db: &Arc<Database>) -> crate::Result<Self> {
        // a table exists once it has been opened for writing: reading one that
        // never was is an error
        let tx = db.begin_write()?;
        tx.open_table(ACCOUNTS)?;
        tx.open_multimap_table(ROLES)?;
        tx.open_multimap_table(BY_ROLE)?;
        tx.open_multimap_table(PROVIDERS)?;
        tx.commit()?;
        Ok(Self { db: db.clone() })
    }

    /// Runs `change` in one transaction: all of it happens or none of it.
    fn write<T>(
        &self,
        change: impl FnOnce(&WriteTransaction) -> crate::Result<T>,
    ) -> crate::Result<T> {
        let tx = self.db.begin_write()?;
        let done = change(&tx)?;
        tx.commit()?;
        Ok(done)
    }

    fn ensure_exists(tx: &WriteTransaction, id: AccountId) -> crate::Result<()> {
        match tx.open_table(ACCOUNTS)?.get(raw(id))? {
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
        self.write(|tx| {
            tx.open_table(ACCOUNTS)?.insert(raw(id), ())?;
            Self::put_roles(tx, id, &roles)?;
            let mut table = tx.open_multimap_table(PROVIDERS)?;
            for provider in providers.iter() {
                table.insert(raw(id), (provider.kind().name(), provider.value()))?;
            }
            Ok(())
        })?;
        Ok(id)
    }

    fn put_roles(tx: &WriteTransaction, id: AccountId, roles: &[Role]) -> crate::Result<()> {
        let mut of = tx.open_multimap_table(ROLES)?;
        let mut by = tx.open_multimap_table(BY_ROLE)?;
        for role in roles {
            of.insert(raw(id), name(role))?;
            by.insert(name(role), raw(id))?;
        }
        Ok(())
    }

    /// Gets the account for the given `AccountId`.
    pub(crate) fn get(&self, id: AccountId) -> crate::Result<Account> {
        let tx = self.db.begin_read()?;
        if tx.open_table(ACCOUNTS)?.get(raw(id))?.is_none() {
            return Err(Error::AccountNotFound(id));
        }
        let (roles, providers) = (
            tx.open_multimap_table(ROLES)?,
            tx.open_multimap_table(PROVIDERS)?,
        );
        Ok(Account {
            roles: bounded(roles_of(&roles, id)?)?,
            providers: bounded(providers_of(&providers, id)?)?,
        })
    }

    /// Up to `limit` accounts after `after` (`None` for the first), in the
    /// order of their ids, and the id to continue after if there are more.
    pub(crate) fn list(
        &self,
        after: Option<AccountId>,
        limit: usize,
    ) -> crate::Result<(Vec<Summary>, Option<AccountId>)> {
        let tx = self.db.begin_read()?;
        let (accounts, roles, providers) = (
            tx.open_table(ACCOUNTS)?,
            tx.open_multimap_table(ROLES)?,
            tx.open_multimap_table(PROVIDERS)?,
        );
        let start = after.map_or(Bound::Unbounded, |id| Bound::Excluded(raw(id)));

        let mut found = vec![];
        for entry in accounts.range::<u128>((start, Bound::Unbounded))? {
            let id = AccountId::from(entry?.0.value());
            if found.len() == limit {
                // there is at least one more: continue after the last one
                let last = found.last().map(|summary: &Summary| summary.id);
                return Ok((found, last));
            }
            let mut kinds: Vec<Kind> = vec![];
            for provider in providers.get(raw(id))? {
                kinds.push(provider?.value().0.parse()?);
            }
            kinds.sort();
            found.push(Summary {
                id,
                roles: bounded(roles_of(&roles, id)?)?,
                providers: bounded(kinds)?,
            });
        }
        Ok((found, None))
    }

    pub(crate) fn add_roles(&mut self, id: AccountId, roles: &[Role]) -> crate::Result<()> {
        self.write(|tx| {
            Self::ensure_exists(tx, id)?;
            Self::put_roles(tx, id, roles)
        })
    }

    /// Sets providers, replacing one of the same kind. The caller has validated
    /// them.
    pub(crate) fn add_providers(
        &mut self,
        id: AccountId,
        providers: &[Provider],
    ) -> crate::Result<()> {
        self.write(|tx| {
            Self::ensure_exists(tx, id)?;
            let mut table = tx.open_multimap_table(PROVIDERS)?;
            for provider in providers {
                forget_kind(&mut table, id, provider.kind())?;
                table.insert(raw(id), (provider.kind().name(), provider.value()))?;
            }
            Ok(())
        })
    }

    pub(crate) fn remove_providers(&mut self, id: AccountId, kinds: &[Kind]) -> crate::Result<()> {
        self.write(|tx| {
            Self::ensure_exists(tx, id)?;
            let mut table = tx.open_multimap_table(PROVIDERS)?;
            for kind in kinds {
                forget_kind(&mut table, id, *kind)?;
            }
            Ok(())
        })
    }

    pub(crate) fn remove_roles(&mut self, id: AccountId, roles: &[Role]) -> crate::Result<()> {
        self.write(|tx| {
            Self::ensure_exists(tx, id)?;
            Self::drop_roles(tx, id, roles)
        })
    }

    fn drop_roles(tx: &WriteTransaction, id: AccountId, roles: &[Role]) -> crate::Result<()> {
        let mut of = tx.open_multimap_table(ROLES)?;
        let mut by = tx.open_multimap_table(BY_ROLE)?;
        for role in roles {
            of.remove(raw(id), name(role))?;
            by.remove(name(role), raw(id))?;
        }
        Ok(())
    }

    /// Removes `role` from every account that has it, returning the accounts
    /// that were affected.
    pub(crate) fn remove_role_from_accounts(
        &mut self,
        role: &Role,
    ) -> crate::Result<Vec<AccountId>> {
        self.write(|tx| {
            let mut by = tx.open_multimap_table(BY_ROLE)?;
            let mut ids = vec![];
            for id in by.get(name(role))? {
                ids.push(AccountId::from(id?.value()));
            }
            by.remove_all(name(role))?;
            let mut of = tx.open_multimap_table(ROLES)?;
            for id in &ids {
                of.remove(raw(*id), name(role))?;
            }
            Ok(ids)
        })
    }

    /// Removes the account and everything that refers to it.
    pub(crate) fn remove(&mut self, id: AccountId) -> crate::Result<()> {
        self.write(|tx| {
            Self::ensure_exists(tx, id)?;
            let roles = roles_of(&tx.open_multimap_table(ROLES)?, id)?;
            Self::drop_roles(tx, id, &roles)?;
            tx.open_multimap_table(PROVIDERS)?.remove_all(raw(id))?;
            tx.open_table(ACCOUNTS)?.remove(raw(id))?;
            Ok(())
        })
    }
}

fn roles_of(
    table: &impl ReadableMultimapTable<u128, &'static str>,
    id: AccountId,
) -> crate::Result<Vec<Role>> {
    let mut roles = vec![];
    for role in table.get(raw(id))? {
        roles.push(Role::from(role?.value()));
    }
    Ok(roles)
}

/// The providers of an account, in the order of their kinds.
fn providers_of(
    table: &impl ReadableMultimapTable<u128, (&'static str, &'static str)>,
    id: AccountId,
) -> crate::Result<Vec<Provider>> {
    let mut providers = vec![];
    for entry in table.get(raw(id))? {
        let entry = entry?;
        let (kind, value) = entry.value();
        // What is stored was checked when it went in, a failure here is a
        // damaged database, not a request to refuse.
        providers.push(Provider::new(kind.parse()?, value)?);
    }
    providers.sort_by_key(Provider::kind);
    Ok(providers)
}

/// Drops what the account has of `kind`, wherever it leads.
fn forget_kind(
    table: &mut redb::MultimapTable<u128, (&'static str, &'static str)>,
    id: AccountId,
    kind: Kind,
) -> crate::Result<()> {
    let mut old = vec![];
    for entry in table.get(raw(id))? {
        let entry = entry?;
        let (stored, value) = entry.value();
        if stored == kind.name() {
            old.push(value.to_owned());
        }
    }
    for value in old {
        table.remove(raw(id), (kind.name(), value.as_str()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use redb::ReadableTableMetadata as _;

    use super::*;

    fn accounts() -> (tempfile::TempDir, Accounts) {
        crate::test_util::init_ids();
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(redb::Database::create(dir.path().join("t.redb")).unwrap());
        let accounts = Accounts::new(&db).unwrap();
        (dir, accounts)
    }

    fn account(roles: &[&str]) -> Account {
        Account::new(roles.iter().map(|r| Role::from(*r)).collect(), vec![]).unwrap()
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
                    ]
                    .try_into()
                    .unwrap(),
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
            assert_eq!(*page[0].providers, [Kind::Email, Kind::Ntfy]);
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
                    ]
                    .try_into()
                    .unwrap(),
                    ..account(&["ro"])
                })
                .unwrap();
            assert_eq!(
                *accounts.get(id).unwrap().providers,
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
                *accounts.get(id).unwrap().providers,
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
                *accounts.get(id).unwrap().providers,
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
                    providers: vec![provider(Kind::Email, "bob@example.com")]
                        .try_into()
                        .unwrap(),
                    ..account(&["one", "two"])
                })
                .unwrap();
            accounts.remove(id).unwrap();
            assert!(matches!(accounts.get(id), Err(Error::AccountNotFound(_))));
            let tx = accounts.db.begin_read().unwrap();
            assert!(tx.open_table(ACCOUNTS).unwrap().is_empty().unwrap());
            assert!(tx.open_multimap_table(ROLES).unwrap().is_empty().unwrap());
            assert!(tx.open_multimap_table(BY_ROLE).unwrap().is_empty().unwrap());
            assert!(
                tx.open_multimap_table(PROVIDERS)
                    .unwrap()
                    .is_empty()
                    .unwrap()
            );
        }
    }
}
