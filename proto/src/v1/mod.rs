pub mod account;
pub mod admin;
pub mod role;
pub mod session;
pub mod token;

#[derive(
    Debug, Clone, PartialEq, Eq, derive_more::From, derive_more::Into, broto::Encode, broto::Decode,
)]
pub struct Token(String);

#[derive(
    Copy,
    Clone,
    Debug,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    derive_more::From,
    derive_more::Into,
    broto::Encode,
    broto::Decode,
)]
pub struct Ttl(u64);

#[derive(
    Copy,
    Clone,
    Debug,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    derive_more::From,
    derive_more::Into,
    broto::Encode,
    broto::Decode,
)]
pub struct Id(u128);

#[derive(
    Copy,
    Clone,
    Debug,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    derive_more::From,
    derive_more::Into,
    broto::Encode,
    broto::Decode,
)]
#[from(u128, Id)]
#[into(u128, Id)]
pub struct CorrelationId(Id);

#[derive(
    Clone,
    Debug,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    derive_more::From,
    derive_more::Into,
    derive_more::AsRef,
    broto::Encode,
    broto::Decode,
)]
pub struct Role(String);

#[derive(
    Copy,
    Clone,
    Debug,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    derive_more::From,
    derive_more::Into,
    broto::Encode,
    broto::Decode,
)]
#[from(u128, Id)]
#[into(u128, Id)]
pub struct AccountId(Id);

#[derive(
    Copy,
    Clone,
    Debug,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    derive_more::From,
    derive_more::Into,
    broto::Encode,
    broto::Decode,
)]
#[from(u128, Id)]
#[into(u128, Id)]
pub struct AdminId(Id);

#[derive(
    Clone,
    Debug,
    Eq,
    Hash,
    PartialEq,
    derive_more::From,
    derive_more::Into,
    broto::Encode,
    broto::Decode,
)]
pub struct Cert(String);

#[derive(
    Clone,
    Debug,
    Eq,
    Hash,
    PartialEq,
    derive_more::From,
    derive_more::Into,
    broto::Encode,
    broto::Decode,
)]
pub struct PublicKey(String);

#[derive(
    Clone,
    Debug,
    Eq,
    Hash,
    PartialEq,
    derive_more::From,
    derive_more::Into,
    broto::Encode,
    broto::Decode,
)]
pub struct Reason(String);

pub type Result<T> = std::result::Result<T, Reason>;

#[derive(Debug, broto::Encode, broto::Decode)]
pub enum Request {
    Account(account::Request),
    Admin(admin::Request),
    Role(role::Request),
    Session(session::Request),
    Token(token::Request),
}

impl Request {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Request::Account(req) => req.correlation_id(),
            Request::Admin(req) => req.correlation_id(),
            Request::Role(req) => req.correlation_id(),
            Request::Session(req) => req.correlation_id(),
            Request::Token(req) => req.correlation_id(),
        }
    }
}

#[derive(Debug, broto::Encode, broto::Decode)]
pub enum Response {
    Account(account::Response),
    Admin(admin::Response),
    Role(role::Response),
    Session(session::Response),
    Token(token::Response),
}

impl Response {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Response::Account(resp) => resp.correlation_id(),
            Response::Admin(resp) => resp.correlation_id(),
            Response::Role(resp) => resp.correlation_id(),
            Response::Session(resp) => resp.correlation_id(),
            Response::Token(resp) => resp.correlation_id(),
        }
    }
}
