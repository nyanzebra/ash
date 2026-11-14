pub mod term;
pub mod v1;

mod bounded;
pub use bounded::Bounded;

mod error;
pub use error::{Error, Result};

#[derive(Debug, broto::Encode, broto::Decode)]
pub enum Request {
    V1(v1::Request),
}

impl Request {
    pub fn correlation_id(&self) -> v1::CorrelationId {
        match self {
            Request::V1(v1) => v1.correlation_id(),
        }
    }
}

#[derive(Debug, broto::Encode, broto::Decode)]
pub enum Response {
    V1(v1::Response),
}

impl Response {
    pub fn correlation_id(&self) -> v1::CorrelationId {
        match self {
            Response::V1(v1) => v1.correlation_id(),
        }
    }
}

pub enum Version {
    V1,
}
