use broto::Bounded;

use crate::{
    Role,
    provider::{self, InvalidProvider, Kind, Provider},
};

pub use crate::generated::v1::account::*;

/// The most ways to reach an account: one of each kind, with room to grow.
pub const MAX_PROVIDERS: usize = 16;
/// The most accounts in one page of a listing.
pub const PAGE_SIZE: usize = 100;
/// What a page may hold when it is decoded, with room above [`PAGE_SIZE`].
pub(crate) const MAX_PAGE: usize = 128;

pub type Providers = Bounded<Vec<Provider>, MAX_PROVIDERS>;
pub type Kinds = Bounded<Vec<Kind>, MAX_PROVIDERS>;

impl Account {
    /// An account with these roles and providers, if there are no more than
    /// are allowed.
    pub fn new(roles: Vec<Role>, providers: Vec<Provider>) -> Result<Self, broto::BoundExceeded> {
        Ok(Self {
            roles: roles.try_into()?,
            providers: providers.try_into()?,
        })
    }

    /// Checks every provider, and that no kind is there twice.
    pub fn validate(&self) -> Result<(), InvalidProvider> {
        provider::check(&self.providers)
    }
}

#[cfg(test)]
mod tests {
    use futures::{executor::block_on, io::Cursor};

    use super::*;
    use crate::{AccountId, RoleList};

    fn roles(count: usize) -> Result<RoleList, broto::BoundExceeded> {
        (0..count)
            .map(|n| Role::from(format!("r{n}")))
            .collect::<Vec<_>>()
            .try_into()
    }

    fn account(role_count: usize) -> Account {
        Account {
            roles: roles(role_count).unwrap(),
            providers: Providers::default(),
        }
    }

    fn encode<T: broto::Encode>(value: &T) -> Vec<u8> {
        let mut bytes = Vec::new();
        block_on(value.encode(&mut bytes)).unwrap();
        bytes
    }

    fn decode<T: broto::Decode>(bytes: Vec<u8>) -> broto::Result<T> {
        block_on(T::decode(&mut Cursor::new(bytes)))
    }

    mod roles {
        use super::*;

        #[test]
        fn the_most_roles_allowed_round_trip() {
            let decoded: Account = decode(encode(&account(crate::MAX_ROLES))).unwrap();
            assert_eq!(decoded, account(crate::MAX_ROLES));
        }

        #[test]
        fn one_more_cannot_be_built_and_a_peer_that_sends_it_is_refused() {
            assert!(roles(crate::MAX_ROLES + 1).is_err());

            // A peer that does not use our encoder and claims far more than it
            // sends. The roles come before the (empty) providers: a role count
            // of 0 and a provider count of 0 are the last four bytes.
            let mut bytes = encode(&account(0));
            let at = bytes.len() - 4;
            bytes[at..at + 2].copy_from_slice(&u16::MAX.to_be_bytes());
            assert!(decode::<Account>(bytes).is_err());
        }
    }

    mod providers {
        use super::*;

        fn with(providers: Vec<Provider>) -> Result<Account, broto::BoundExceeded> {
            Ok(Account {
                providers: providers.try_into()?,
                ..account(1)
            })
        }

        #[test]
        fn round_trip_with_every_kind() {
            let account = with(vec![
                Provider::new(Kind::Email, "bob@example.com").unwrap(),
                Provider::new(Kind::Ntfy, "bob-topic-1").unwrap(),
                Provider::new(Kind::Slack, "U012ABCDEF").unwrap(),
                Provider::new(Kind::Discord, "80351110224678912").unwrap(),
            ])
            .unwrap();
            assert_eq!(decode::<Account>(encode(&account)).unwrap(), account);
            assert_eq!(account.validate(), Ok(()));
        }

        #[test]
        fn too_many_are_refused_both_ways() {
            let many = vec![Provider::new(Kind::Ntfy, "topic").unwrap(); MAX_PROVIDERS + 1];
            assert!(with(many).is_err());

            let mut bytes = encode(&with(vec![]).unwrap());
            let at = bytes.len() - 2;
            bytes[at..].copy_from_slice(&u16::MAX.to_be_bytes());
            assert!(decode::<Account>(bytes).is_err());
        }

        #[test]
        fn the_calls_that_change_them_are_bounded_too() {
            assert!(Kinds::try_from(vec![Kind::Email; MAX_PROVIDERS + 1]).is_err());
            assert!(Kinds::try_from(vec![Kind::Email; MAX_PROVIDERS]).is_ok());
        }
    }

    mod list {
        use super::*;

        fn summary(n: u128, role_count: usize) -> Summary {
            Summary {
                id: AccountId::from(n),
                roles: roles(role_count).unwrap(),
                providers: vec![Kind::Email, Kind::Ntfy].try_into().unwrap(),
            }
        }

        fn page(
            accounts: Vec<Summary>,
            next: Option<AccountId>,
        ) -> Result<Page, broto::BoundExceeded> {
            Ok(Page {
                accounts: accounts.try_into()?,
                next,
            })
        }

        #[test]
        fn a_full_page_round_trips_and_carries_no_addresses() {
            let full = page(
                (0..PAGE_SIZE as u128).map(|n| summary(n, 3)).collect(),
                Some(AccountId::from(99u128)),
            )
            .unwrap();
            assert_eq!(decode::<Page>(encode(&full)).unwrap(), full);
        }

        #[test]
        fn the_last_page_has_no_next() {
            let last = page(vec![summary(1, 0)], None).unwrap();
            assert_eq!(decode::<Page>(encode(&last)).unwrap().next, None);
        }

        #[test]
        fn a_page_is_bounded_both_ways() {
            assert!(page((0..129u128).map(|n| summary(n, 0)).collect(), None).is_err());

            // a peer that claims more accounts than it sends
            let mut bytes = encode(&page(vec![], None).unwrap());
            bytes[..2].copy_from_slice(&u16::MAX.to_be_bytes());
            assert!(decode::<Page>(bytes).is_err());
        }

        #[test]
        fn the_call_carries_an_optional_cursor() {
            for after in [None, Some(AccountId::from(7u128))] {
                let list = List { after };
                assert_eq!(decode::<List>(encode(&list)).unwrap(), list);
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
                }]
                .try_into()
                .unwrap(),
                ..account(1)
            };
            assert!(matches!(bad.validate(), Err(InvalidProvider::Value { .. })));

            let twice = Account {
                providers: vec![
                    Provider::new(Kind::Email, "a@example.com").unwrap(),
                    Provider::new(Kind::Email, "b@example.com").unwrap(),
                ]
                .try_into()
                .unwrap(),
                ..account(1)
            };
            assert_eq!(
                twice.validate(),
                Err(InvalidProvider::Duplicate(Kind::Email))
            );
        }
    }
}
