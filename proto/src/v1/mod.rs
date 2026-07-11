use furl::Furl;

pub mod account;
pub mod role;
pub mod session;
pub mod token;

use crate::{Decode, Encode};

#[derive(Debug, Clone, PartialEq, Eq, Furl, Encode, Decode)]
pub struct Token(String);

#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Furl, Encode, Decode)]
pub struct Ttl(u64);

#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Furl, Encode, Decode)]
pub struct Id(u128);

#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Furl, Encode, Decode)]
pub struct CorrelationId(Id);

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Furl, Encode, Decode)]
pub struct Role(String);

#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Furl, Encode, Decode)]
pub struct AccountId(Id);

#[derive(Clone, Debug, Eq, Hash, PartialEq, Furl, Encode, Decode)]
pub struct Cert(String);

#[derive(Clone, Debug, Eq, Hash, PartialEq, Furl, Encode, Decode)]
pub struct PublicKey(String);

#[derive(Clone, Debug, Eq, Hash, PartialEq, Furl, Encode, Decode)]
pub struct Reason(String);

pub type Result<T> = std::result::Result<T, Reason>;

#[derive(Debug, Encode, Decode)]
pub enum Request {
    Account(account::Request),
    Role(role::Request),
    Session(session::Request),
    Token(token::Request),
}

impl Request {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Request::Account(req) => req.correlation_id(),
            Request::Role(req) => req.correlation_id(),
            Request::Session(req) => req.correlation_id(),
            Request::Token(req) => req.correlation_id(),
        }
    }
}

#[derive(Debug, Encode, Decode)]
pub enum Response {
    Account(account::Response),
    Role(role::Response),
    Session(session::Response),
    Token(token::Response),
}

impl Response {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Response::Account(resp) => resp.correlation_id(),
            Response::Role(resp) => resp.correlation_id(),
            Response::Session(resp) => resp.correlation_id(),
            Response::Token(resp) => resp.correlation_id(),
        }
    }
}
