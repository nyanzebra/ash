use crate::{AccountId, CorrelationId, Role, session::SessionId};

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Account {
    pub email: String,
    pub roles: Vec<Role>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Add {
    pub correlation_id: CorrelationId,
    pub account: Account,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AddAck {
    pub correlation_id: CorrelationId,
    pub result: crate::Result<AccountId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Get {
    pub correlation_id: CorrelationId,
    pub id: AccountId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetAck {
    pub correlation_id: CorrelationId,
    pub result: crate::Result<Account>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Remove {
    pub correlation_id: CorrelationId,
    pub id: AccountId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoveAck {
    pub correlation_id: CorrelationId,
    pub result: crate::Result<Vec<SessionId>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AddRoles {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
    pub roles: Vec<Role>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AddRolesAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<()>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoveRoles {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
    pub roles: Vec<Role>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoveRolesAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<Vec<SessionId>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Request {
    Add(Add),
    AddRoles(AddRoles),
    Get(Get),
    Remove(Remove),
    RemoveRoles(RemoveRoles),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Response {
    AddAck(AddAck),
    AddRolesAck(AddRolesAck),
    GetAck(GetAck),
    RemoveAck(RemoveAck),
    RemoveRolesAck(RemoveRolesAck),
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
                roles: value.roles.into_iter().map(Role::from).collect(),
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

    impl From<AddRoles> for account::AddRoles {
        fn from(value: AddRoles) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                account_id: value.account_id.into(),
                roles: value.roles.into_iter().map(|r| r.into()).collect(),
            }
        }
    }

    impl From<account::AddRoles> for AddRoles {
        fn from(value: account::AddRoles) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                account_id: value.account_id.into(),
                roles: value.roles.into_iter().map(|r| r.into()).collect(),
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

    impl From<AddRolesAck> for account::AddRolesAck {
        fn from(value: AddRolesAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value.result.map_err(|e| e.into()),
            }
        }
    }

    impl From<account::AddRolesAck> for AddRolesAck {
        fn from(value: account::AddRolesAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value.result.map_err(|e| e.into()),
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

    impl From<RemoveRoles> for account::RemoveRoles {
        fn from(value: RemoveRoles) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                account_id: value.account_id.into(),
                roles: value.roles.into_iter().map(|r| r.into()).collect(),
            }
        }
    }

    impl From<account::RemoveRoles> for RemoveRoles {
        fn from(value: account::RemoveRoles) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                account_id: value.account_id.into(),
                roles: value.roles.into_iter().map(|r| r.into()).collect(),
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

    impl From<RemoveRolesAck> for account::RemoveRolesAck {
        fn from(value: RemoveRolesAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value
                    .result
                    .map(|r| r.into_iter().map(|s| s.into()).collect::<Vec<_>>())
                    .map_err(|e| e.into()),
            }
        }
    }

    impl From<account::RemoveRolesAck> for RemoveRolesAck {
        fn from(value: account::RemoveRolesAck) -> Self {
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
                Request::AddRoles(add) => Self::AddRoles(add.into()),
                Request::Get(get) => Self::Get(get.into()),
                Request::Remove(remove) => Self::Remove(remove.into()),
                Request::RemoveRoles(remove) => Self::RemoveRoles(remove.into()),
            }
        }
    }

    impl From<account::Request> for Request {
        fn from(value: account::Request) -> Self {
            match value {
                account::Request::Add(add) => Self::Add(add.into()),
                account::Request::AddRoles(add) => Self::AddRoles(add.into()),
                account::Request::Get(get) => Self::Get(get.into()),
                account::Request::Remove(remove) => Self::Remove(remove.into()),
                account::Request::RemoveRoles(remove) => Self::RemoveRoles(remove.into()),
            }
        }
    }

    impl From<account::Response> for Response {
        fn from(value: account::Response) -> Self {
            match value {
                account::Response::AddAck(add) => Self::AddAck(add.into()),
                account::Response::AddRolesAck(add) => Self::AddRolesAck(add.into()),
                account::Response::GetAck(get) => Self::GetAck(get.into()),
                account::Response::RemoveAck(remove) => Self::RemoveAck(remove.into()),
                account::Response::RemoveRolesAck(remove) => Self::RemoveRolesAck(remove.into()),
            }
        }
    }

    impl From<Response> for account::Response {
        fn from(value: Response) -> Self {
            match value {
                Response::AddAck(add) => Self::AddAck(add.into()),
                Response::AddRolesAck(add) => Self::AddRolesAck(add.into()),
                Response::GetAck(get) => Self::GetAck(get.into()),
                Response::RemoveAck(remove) => Self::RemoveAck(remove.into()),
                Response::RemoveRolesAck(remove) => Self::RemoveRolesAck(remove.into()),
            }
        }
    }
}
