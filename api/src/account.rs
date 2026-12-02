use crate::{
    AccountId, CorrelationId, Role,
    provider::{self, InvalidProvider, Kind, Provider},
    session::SessionId,
};

/// The most providers an account can have, one per kind with room to grow.
pub const MAX_PROVIDERS: u16 = 16;

/// The most accounts one [`List`] answers with.
pub const PAGE_SIZE: usize = 100;

#[derive(Clone, Debug, Eq, Hash, PartialEq, broto::Encode, broto::Decode)]
pub struct Account {
    /// At most 256 roles, checked before anything is allocated.
    #[bound(256)]
    pub roles: Vec<Role>,
    /// How a token reaches the person, at most one per kind.
    #[bound(16)]
    pub providers: Vec<Provider>,
}

impl Account {
    /// Everything that arrives over the wire is checked with this before it is
    /// stored. The roles are checked by whoever owns the role names.
    pub fn validate(&self) -> Result<(), InvalidProvider> {
        provider::check(&self.providers)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Add {
    pub correlation_id: CorrelationId,
    pub account: Account,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct AddAck {
    pub correlation_id: CorrelationId,
    pub result: Result<AccountId, crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Get {
    pub correlation_id: CorrelationId,
    pub id: AccountId,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct GetAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Account, crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Remove {
    pub correlation_id: CorrelationId,
    pub id: AccountId,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct RemoveAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Vec<SessionId>, crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct AddRoles {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
    /// At most 256 roles, checked before anything is allocated.
    #[bound(256)]
    pub roles: Vec<Role>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct AddRolesAck {
    pub correlation_id: CorrelationId,
    pub result: Result<(), crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct RemoveRoles {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
    /// At most 256 roles, checked before anything is allocated.
    #[bound(256)]
    pub roles: Vec<Role>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct RemoveRolesAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Vec<SessionId>, crate::Reason>,
}

/// What a list shows of an account: who it is and what it can do, and which
/// providers it has, but not where they lead (that is [`Get`]).
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Summary {
    pub id: AccountId,
    /// At most 256 roles, checked before anything is allocated.
    #[bound(256)]
    pub roles: Vec<Role>,
    /// At most [`MAX_PROVIDERS`], checked before anything is allocated.
    #[bound(16)]
    pub providers: Vec<Kind>,
}

/// One page of accounts, in the order of their ids.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Page {
    /// At most [`PAGE_SIZE`], the bound leaves room for it to grow.
    #[bound(128)]
    pub accounts: Vec<Summary>,
    /// Where the next page starts (pass it as [`List::after`]), `None` on the
    /// last page.
    pub next: Option<AccountId>,
}

/// Lists accounts, one page at a time.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct List {
    pub correlation_id: CorrelationId,
    /// `None` for the first page, then the `next` of the last one.
    pub after: Option<AccountId>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct ListAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Page, crate::Reason>,
}

/// Sets providers: one of the same kind is replaced, the others are kept.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct AddProviders {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
    /// At most [`MAX_PROVIDERS`], checked before anything is allocated.
    #[bound(16)]
    pub providers: Vec<Provider>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct AddProvidersAck {
    pub correlation_id: CorrelationId,
    pub result: Result<(), crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct RemoveProviders {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
    /// At most [`MAX_PROVIDERS`], checked before anything is allocated.
    #[bound(16)]
    pub kinds: Vec<Kind>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct RemoveProvidersAck {
    pub correlation_id: CorrelationId,
    pub result: Result<(), crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Request {
    Add(Add),
    AddRoles(AddRoles),
    Get(Get),
    Remove(Remove),
    RemoveRoles(RemoveRoles),
    AddProviders(AddProviders),
    RemoveProviders(RemoveProviders),
    List(List),
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Response {
    AddAck(AddAck),
    AddRolesAck(AddRolesAck),
    GetAck(GetAck),
    RemoveAck(RemoveAck),
    RemoveRolesAck(RemoveRolesAck),
    AddProvidersAck(AddProvidersAck),
    RemoveProvidersAck(RemoveProvidersAck),
    ListAck(ListAck),
}

impl Request {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Request::Add(req) => req.correlation_id,
            Request::AddRoles(req) => req.correlation_id,
            Request::Get(req) => req.correlation_id,
            Request::Remove(req) => req.correlation_id,
            Request::RemoveRoles(req) => req.correlation_id,
            Request::AddProviders(req) => req.correlation_id,
            Request::RemoveProviders(req) => req.correlation_id,
            Request::List(req) => req.correlation_id,
        }
    }
}

impl Response {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Response::AddAck(resp) => resp.correlation_id,
            Response::AddRolesAck(resp) => resp.correlation_id,
            Response::GetAck(resp) => resp.correlation_id,
            Response::RemoveAck(resp) => resp.correlation_id,
            Response::RemoveRolesAck(resp) => resp.correlation_id,
            Response::AddProvidersAck(resp) => resp.correlation_id,
            Response::RemoveProvidersAck(resp) => resp.correlation_id,
            Response::ListAck(resp) => resp.correlation_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use broto::Decode as _;
    use futures::{executor::block_on, io::Cursor};

    use super::*;

    fn account(roles: usize) -> Account {
        Account {
            roles: (0..roles).map(|n| Role::from(format!("r{n}"))).collect(),
            providers: vec![],
        }
    }

    fn encode<T: broto::Encode>(value: &T) -> broto::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        block_on(value.encode(&mut bytes))?;
        Ok(bytes)
    }

    mod roles {
        use super::*;

        #[test]
        fn the_most_roles_allowed_round_trip() {
            let bytes = encode(&account(256)).unwrap();
            let decoded = block_on(Account::decode(&mut Cursor::new(bytes))).unwrap();
            assert_eq!(decoded, account(256));
        }

        #[test]
        fn too_many_roles_are_refused_both_ways() {
            assert!(encode(&account(257)).is_err());

            // A peer that does not use our encoder and claims far more than it
            // sends. The roles come before the (empty) providers: a role count
            // of 0 and a provider count of 0 are the last four bytes.
            let mut bytes = encode(&account(0)).unwrap();
            let at = bytes.len() - 4;
            bytes[at..at + 2].copy_from_slice(&u16::MAX.to_be_bytes());
            assert!(block_on(Account::decode(&mut Cursor::new(bytes))).is_err());
        }
    }

    mod providers {
        use super::*;

        fn with(providers: Vec<Provider>) -> Account {
            Account {
                providers,
                ..account(1)
            }
        }

        #[test]
        fn round_trip_with_every_kind() {
            let account = with(vec![
                Provider::new(Kind::Email, "bob@example.com").unwrap(),
                Provider::new(Kind::Ntfy, "bob-topic-1").unwrap(),
                Provider::new(Kind::Slack, "U012ABCDEF").unwrap(),
                Provider::new(Kind::Discord, "80351110224678912").unwrap(),
            ]);
            let bytes = encode(&account).unwrap();
            assert_eq!(
                block_on(Account::decode(&mut Cursor::new(bytes))).unwrap(),
                account
            );
            assert_eq!(account.validate(), Ok(()));
        }

        #[test]
        fn too_many_are_refused_both_ways() {
            let many = vec![Provider::new(Kind::Ntfy, "topic").unwrap(); 17];
            assert!(encode(&with(many)).is_err());

            let mut bytes = encode(&with(vec![])).unwrap();
            let at = bytes.len() - 2;
            bytes[at..].copy_from_slice(&u16::MAX.to_be_bytes());
            assert!(block_on(Account::decode(&mut Cursor::new(bytes))).is_err());
        }

        #[test]
        fn the_requests_that_change_them_are_bounded_too() {
            let kinds = RemoveProviders {
                correlation_id: CorrelationId::from(1),
                account_id: AccountId::from(2),
                kinds: vec![Kind::Email; 17],
            };
            assert!(encode(&kinds).is_err());
        }
    }

    mod list {
        use super::*;

        fn summary(n: u128, roles: usize) -> Summary {
            Summary {
                id: AccountId::from(n),
                roles: (0..roles).map(|r| Role::from(format!("r{r}"))).collect(),
                providers: vec![Kind::Email, Kind::Ntfy],
            }
        }

        #[test]
        fn a_full_page_round_trips_and_carries_no_addresses() {
            let page = Page {
                accounts: (0..PAGE_SIZE as u128).map(|n| summary(n, 3)).collect(),
                next: Some(AccountId::from(99u128)),
            };
            let bytes = encode(&page).unwrap();
            assert_eq!(
                block_on(Page::decode(&mut Cursor::new(bytes))).unwrap(),
                page
            );
        }

        #[test]
        fn the_last_page_has_no_next() {
            let page = Page {
                accounts: vec![summary(1, 0)],
                next: None,
            };
            let bytes = encode(&page).unwrap();
            assert_eq!(
                block_on(Page::decode(&mut Cursor::new(bytes)))
                    .unwrap()
                    .next,
                None
            );
        }

        #[test]
        fn a_page_is_bounded_both_ways() {
            let too_many = Page {
                accounts: (0..129u128).map(|n| summary(n, 0)).collect(),
                next: None,
            };
            assert!(encode(&too_many).is_err());

            // a peer that claims more accounts than it sends
            let mut bytes = encode(&Page {
                accounts: vec![],
                next: None,
            })
            .unwrap();
            bytes[..2].copy_from_slice(&u16::MAX.to_be_bytes());
            assert!(block_on(Page::decode(&mut Cursor::new(bytes))).is_err());
        }

        #[test]
        fn a_summary_is_bounded_too() {
            assert!(encode(&summary(1, 257)).is_err());
        }

        #[test]
        fn the_request_carries_an_optional_cursor() {
            for after in [None, Some(AccountId::from(7u128))] {
                let list = List {
                    correlation_id: CorrelationId::from(1),
                    after,
                };
                let bytes = encode(&list).unwrap();
                assert_eq!(
                    block_on(List::decode(&mut Cursor::new(bytes))).unwrap(),
                    list
                );
            }
        }
    }

    mod validate {
        use super::*;

        #[test]
        fn a_provider_built_by_hand_or_twice_is_refused() {
            let bad = Account {
                providers: vec![Provider::Ntfy {
                    topic: "../x".into(),
                }],
                ..account(1)
            };
            assert!(matches!(bad.validate(), Err(InvalidProvider::Value { .. })));

            let twice = Account {
                providers: vec![
                    Provider::new(Kind::Email, "a@example.com").unwrap(),
                    Provider::new(Kind::Email, "b@example.com").unwrap(),
                ],
                ..account(1)
            };
            assert_eq!(
                twice.validate(),
                Err(InvalidProvider::Duplicate(Kind::Email))
            );
        }
    }
}
