use crate::session::SessionId;

use super::{AccountId, CorrelationId, Role};

#[derive(Debug)]
pub struct Add {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
    pub roles: Vec<Role>,
}

#[derive(Debug)]
pub struct AddAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<()>,
}

#[derive(Debug)]
pub struct Remove {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
    pub roles: Vec<Role>,
}

#[derive(Debug)]
pub struct RemoveAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<Vec<SessionId>>,
}

#[derive(Debug)]
pub enum Request {
    Add(Add),
    Remove(Remove),
}

#[derive(Debug)]
pub enum Response {
    AddAck(AddAck),
    RemoveAck(RemoveAck),
}

mod v1 {
    use proto::v1::role;

    use super::*;

    impl From<Add> for role::Add {
        fn from(value: Add) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                account_id: value.account_id.into(),
                roles: value.roles.into_iter().map(|r| r.into()).collect(),
            }
        }
    }

    impl From<role::Add> for Add {
        fn from(value: role::Add) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                account_id: value.account_id.into(),
                roles: value.roles.into_iter().map(|r| r.into()).collect(),
            }
        }
    }

    impl From<AddAck> for role::AddAck {
        fn from(value: AddAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value.result.map(|r| r.into()).map_err(|e| e.into()),
            }
        }
    }

    impl From<role::AddAck> for AddAck {
        fn from(value: role::AddAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value.result.map(|r| r.into()).map_err(|e| e.into()),
            }
        }
    }

    impl From<Remove> for role::Remove {
        fn from(value: Remove) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                account_id: value.account_id.into(),
                roles: value.roles.into_iter().map(|r| r.into()).collect(),
            }
        }
    }

    impl From<role::Remove> for Remove {
        fn from(value: role::Remove) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                account_id: value.account_id.into(),
                roles: value.roles.into_iter().map(|r| r.into()).collect(),
            }
        }
    }

    impl From<RemoveAck> for role::RemoveAck {
        fn from(value: RemoveAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value
                    .result
                    .map(|r| r.into_iter().map(|s| s.into()).collect())
                    .map_err(|e| e.into()),
            }
        }
    }

    impl From<role::RemoveAck> for RemoveAck {
        fn from(value: role::RemoveAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value
                    .result
                    .map(|r| r.into_iter().map(|s| s.into()).collect())
                    .map_err(|e| e.into()),
            }
        }
    }

    impl From<Request> for role::Request {
        fn from(value: Request) -> Self {
            match value {
                Request::Add(add) => Self::Add(add.into()),
                Request::Remove(remove) => Self::Remove(remove.into()),
            }
        }
    }

    impl From<role::Request> for Request {
        fn from(value: role::Request) -> Self {
            match value {
                role::Request::Add(add) => Self::Add(add.into()),
                role::Request::Remove(remove) => Self::Remove(remove.into()),
            }
        }
    }

    impl From<Response> for role::Response {
        fn from(value: Response) -> Self {
            match value {
                Response::AddAck(ack) => Self::AddAck(ack.into()),
                Response::RemoveAck(ack) => Self::RemoveAck(ack.into()),
            }
        }
    }

    impl From<role::Response> for Response {
        fn from(value: role::Response) -> Self {
            match value {
                role::Response::AddAck(ack) => Self::AddAck(ack.into()),
                role::Response::RemoveAck(ack) => Self::RemoveAck(ack.into()),
            }
        }
    }
}
