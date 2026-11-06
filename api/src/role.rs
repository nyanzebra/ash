use crate::session::SessionId;

use super::{CorrelationId, Role};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Add {
    pub correlation_id: CorrelationId,
    pub role: Role,
    pub template: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AddAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<()>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Remove {
    pub correlation_id: CorrelationId,
    pub role: Role,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoveAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<Vec<SessionId>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Request {
    Add(Add),
    Remove(Remove),
}

#[derive(Clone, Debug, Eq, PartialEq)]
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
                role: value.role.into(),
                template: value.template.into(),
            }
        }
    }

    impl From<role::Add> for Add {
        fn from(value: role::Add) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                role: value.role.into(),
                template: value.template.into_vec(),
            }
        }
    }

    impl From<AddAck> for role::AddAck {
        fn from(value: AddAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value.result.map_err(|e| e.into()),
            }
        }
    }

    impl From<role::AddAck> for AddAck {
        fn from(value: role::AddAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value.result.map_err(|e| e.into()),
            }
        }
    }

    impl From<Remove> for role::Remove {
        fn from(value: Remove) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                role: value.role.into(),
            }
        }
    }

    impl From<role::Remove> for Remove {
        fn from(value: role::Remove) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                role: value.role.into(),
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
