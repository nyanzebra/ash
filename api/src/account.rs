use crate::{AccountId, CorrelationId, Role, session::SessionId};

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
pub struct AddAck {
    pub correlation_id: CorrelationId,
    pub result: crate::Result<AccountId>,
}

#[derive(Debug)]
pub struct Get {
    pub correlation_id: CorrelationId,
    pub id: AccountId,
}

#[derive(Debug)]
pub struct GetAck {
    pub correlation_id: CorrelationId,
    pub result: crate::Result<Account>,
}

#[derive(Debug)]
pub struct Remove {
    pub correlation_id: CorrelationId,
    pub id: AccountId,
}

#[derive(Debug)]
pub struct RemoveAck {
    pub correlation_id: CorrelationId,
    pub result: crate::Result<Vec<SessionId>>,
}

#[derive(Debug)]
pub enum Request {
    Add(Add),
    Get(Get),
    Remove(Remove),
}

#[derive(Debug)]
pub enum Response {
    AddAck(AddAck),
    GetAck(GetAck),
    RemoveAck(RemoveAck),
}

mod v1 {
    use proto::v1::account;

    use super::*;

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
                result: value.result.map(|r| r.into()).map_err(|e| e.into()),
            }
        }
    }

    impl From<account::AddAck> for AddAck {
        fn from(value: account::AddAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value.result.map(|r| r.into()).map_err(|e| e.into()),
            }
        }
    }

    impl From<Get> for account::Get {
        fn from(value: Get) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                id: value.id.into(),
            }
        }
    }

    impl From<account::Get> for Get {
        fn from(value: account::Get) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                id: value.id.into(),
            }
        }
    }

    impl From<GetAck> for account::GetAck {
        fn from(value: GetAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value.result.map(|r| r.into()).map_err(|e| e.into()),
            }
        }
    }

    impl From<account::GetAck> for GetAck {
        fn from(value: account::GetAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value.result.map(|r| r.into()).map_err(|e| e.into()),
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
                result: value
                    .result
                    .map(|r| r.into_iter().map(|s| s.into()).collect::<Vec<_>>())
                    .map_err(|e| e.into()),
            }
        }
    }

    impl From<account::RemoveAck> for RemoveAck {
        fn from(value: account::RemoveAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value
                    .result
                    .map(|r| r.into_iter().map(|s| s.into()).collect::<Vec<_>>())
                    .map_err(|e| e.into()),
            }
        }
    }

    impl From<Request> for account::Request {
        fn from(value: Request) -> Self {
            match value {
                Request::Add(add) => Self::Add(add.into()),
                Request::Get(get) => Self::Get(get.into()),
                Request::Remove(remove) => Self::Remove(remove.into()),
            }
        }
    }

    impl From<account::Request> for Request {
        fn from(value: account::Request) -> Self {
            match value {
                account::Request::Add(add) => Self::Add(add.into()),
                account::Request::Get(get) => Self::Get(get.into()),
                account::Request::Remove(remove) => Self::Remove(remove.into()),
            }
        }
    }

    impl From<account::Response> for Response {
        fn from(value: account::Response) -> Self {
            match value {
                account::Response::AddAck(add) => Self::AddAck(add.into()),
                account::Response::GetAck(get) => Self::GetAck(get.into()),
                account::Response::RemoveAck(remove) => Self::RemoveAck(remove.into()),
            }
        }
    }

    impl From<Response> for account::Response {
        fn from(value: Response) -> Self {
            match value {
                Response::AddAck(add) => Self::AddAck(add.into()),
                Response::GetAck(get) => Self::GetAck(get.into()),
                Response::RemoveAck(remove) => Self::RemoveAck(remove.into()),
            }
        }
    }
}
