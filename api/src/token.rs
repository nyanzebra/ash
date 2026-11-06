use super::{AccountId, CorrelationId, Role, Token, Ttl};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Generate {
    pub correlation_id: CorrelationId,
    pub account_id: AccountId,
    pub role: Role,
    pub ttl: Ttl,
    pub additional_device: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenerateAck {
    pub correlation_id: CorrelationId,
    pub result: super::Result<Token>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Request {
    Generate(Generate),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Response {
    GenerateAck(GenerateAck),
}

mod v1 {
    use proto::v1::token;

    use super::*;

    impl From<Generate> for token::Generate {
        fn from(value: Generate) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                account_id: value.account_id.into(),
                role: value.role.into(),
                ttl: value.ttl.into(),
                additional_device: u8::from(value.additional_device),
            }
        }
    }

    impl From<token::Generate> for Generate {
        fn from(value: token::Generate) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                account_id: value.account_id.into(),
                role: value.role.into(),
                ttl: value.ttl.into(),
                additional_device: value.additional_device != 0,
            }
        }
    }

    impl From<token::GenerateAck> for GenerateAck {
        fn from(value: token::GenerateAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value.result.map(|r| r.into()).map_err(|e| e.into()),
            }
        }
    }

    impl From<GenerateAck> for token::GenerateAck {
        fn from(value: GenerateAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value.result.map(|r| r.into()).map_err(|e| e.into()),
            }
        }
    }

    impl From<token::Request> for Request {
        fn from(value: token::Request) -> Self {
            match value {
                token::Request::Generate(req) => Self::Generate(req.into()),
            }
        }
    }

    impl From<Request> for token::Request {
        fn from(value: Request) -> Self {
            match value {
                Request::Generate(req) => Self::Generate(req.into()),
            }
        }
    }

    impl From<token::Response> for Response {
        fn from(value: token::Response) -> Self {
            match value {
                token::Response::GenerateAck(ack) => Self::GenerateAck(ack.into()),
            }
        }
    }

    impl From<Response> for token::Response {
        fn from(value: Response) -> Self {
            match value {
                Response::GenerateAck(ack) => Self::GenerateAck(ack.into()),
            }
        }
    }
}
