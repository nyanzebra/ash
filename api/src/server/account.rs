use crate::{CorrelationId, Id, Response, Role, Token};

#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct AccountId(Id);

impl AccountId {
    pub fn new() -> Self {
        Self(Id::new())
    }

    pub fn to_bytes(&self) -> [u8; size_of::<Self>()] {
        self.0.to_bytes()
    }
}

impl From<Id> for AccountId {
    fn from(value: Id) -> Self {
        Self(value)
    }
}

impl From<AccountId> for Id {
    fn from(value: AccountId) -> Self {
        value.0
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Account {
    pub email: String,
    pub roles: Vec<Role>,
}

#[derive(Debug)]
pub struct Add {
    pub correlation_id: CorrelationId,
    pub account: Account,
}

#[derive(Debug)]
pub struct SavedInfo {
    pub id: AccountId,
    pub token: Token,
}

#[derive(Debug)]
pub struct AddAck {
    pub correlation_id: CorrelationId,
    pub response: Response<SavedInfo>,
}

#[derive(Debug)]
pub struct Remove {
    pub correlation_id: CorrelationId,
    pub id: AccountId,
}

#[derive(Debug)]
pub struct RemoveAck {
    pub correlation_id: CorrelationId,
    pub response: Response<()>,
}

mod v1 {
    use proto::v1::server::account;

    use super::*;

    impl From<AccountId> for account::AccountId {
        fn from(value: AccountId) -> Self {
            Self::from(proto::v1::Id::from(value.0))
        }
    }

    impl From<account::AccountId> for AccountId {
        fn from(value: account::AccountId) -> Self {
            Self(Id::from(proto::v1::Id::from(value)))
        }
    }

    impl From<Account> for account::Account {
        fn from(value: Account) -> Self {
            Self {
                email: value.email,
                roles: value.roles.into_iter().map(|x| x.into()).collect(),
            }
        }
    }

    impl From<account::Account> for Account {
        fn from(value: account::Account) -> Self {
            Self {
                email: value.email,
                roles: value.roles.into_iter().map(|x| Role::from(x)).collect(),
            }
        }
    }

    impl From<SavedInfo> for account::SavedInfo {
        fn from(value: SavedInfo) -> Self {
            Self {
                id: value.id.into(),
                token: value.token.into(),
            }
        }
    }

    impl From<account::SavedInfo> for SavedInfo {
        fn from(value: account::SavedInfo) -> Self {
            Self {
                id: value.id.into(),
                token: value.token.into(),
            }
        }
    }

    impl From<Add> for account::Add {
        fn from(value: Add) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                account: value.account.into(),
            }
        }
    }

    impl From<account::Add> for Add {
        fn from(value: account::Add) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                account: value.account.into(),
            }
        }
    }

    impl From<AddAck> for account::AddAck {
        fn from(value: AddAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                response: value
                    .response
                    .map(|info| info.into())
                    .map_err(|reason| reason.into()),
            }
        }
    }

    impl From<account::AddAck> for AddAck {
        fn from(value: account::AddAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                response: value
                    .response
                    .map(|info| info.into())
                    .map_err(|reason| reason.into()),
            }
        }
    }

    impl From<Remove> for account::Remove {
        fn from(value: Remove) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                id: value.id.into(),
            }
        }
    }

    impl From<account::Remove> for Remove {
        fn from(value: account::Remove) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                id: value.id.into(),
            }
        }
    }

    impl From<RemoveAck> for account::RemoveAck {
        fn from(value: RemoveAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                response: value
                    .response
                    .map(|info| info.into())
                    .map_err(|reason| reason.into()),
            }
        }
    }

    impl From<account::RemoveAck> for RemoveAck {
        fn from(value: account::RemoveAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                response: value
                    .response
                    .map(|info| info.into())
                    .map_err(|reason| reason.into()),
            }
        }
    }
}
