use std::fmt::Display;

use derive_more::{AsRef, Constructor, From, Into};

pub mod account;
pub mod admin;
pub mod identity;
pub mod privileged;
pub mod role;
pub mod session;
pub mod term;
pub mod token;
pub mod wire;

mod bounded;
pub use bounded::Bounded;

mod error;
pub use error::{Error, Result};

/// A boolean on the wire: `broto` has no `bool`.
#[derive(Copy, Clone, Debug, Eq, Hash, PartialEq, broto::Encode, broto::Decode)]
pub enum Flag {
    #[tag(0)]
    Off,
    #[tag(1)]
    On,
}

impl From<bool> for Flag {
    fn from(value: bool) -> Self {
        if value { Self::On } else { Self::Off }
    }
}

impl From<Flag> for bool {
    fn from(flag: Flag) -> Self {
        flag == Flag::On
    }
}

#[derive(
    Copy,
    Clone,
    Debug,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    Constructor,
    From,
    Into,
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
    Constructor,
    From,
    Into,
    broto::Encode,
    broto::Decode,
)]
pub struct Id(u128);

impl Id {
    pub fn generate() -> Self {
        Self(id::id_generator())
    }
}

impl From<Id> for [u8; size_of::<Id>()] {
    fn from(value: Id) -> Self {
        value.0.to_be_bytes()
    }
}

impl From<[u8; size_of::<Id>()]> for Id {
    fn from(bytes: [u8; size_of::<Id>()]) -> Self {
        Self(u128::from_be_bytes(bytes))
    }
}

impl Display for Id {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(
    Copy,
    Clone,
    Debug,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    Constructor,
    From,
    Into,
    broto::Encode,
    broto::Decode,
)]
pub struct CorrelationId(Id);

impl CorrelationId {
    pub fn generate() -> Self {
        Self(Id::generate())
    }
}

impl From<u128> for CorrelationId {
    fn from(value: u128) -> Self {
        value.to_be_bytes().into()
    }
}

impl From<[u8; size_of::<CorrelationId>()]> for CorrelationId {
    fn from(bytes: [u8; size_of::<CorrelationId>()]) -> Self {
        Self(Id::from(bytes))
    }
}

impl From<CorrelationId> for [u8; size_of::<CorrelationId>()] {
    fn from(id: CorrelationId) -> Self {
        id.0.into()
    }
}

impl Display for CorrelationId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(
    Clone,
    Debug,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    AsRef,
    Constructor,
    From,
    Into,
    broto::Encode,
    broto::Decode,
)]
#[from(String, &str)]
pub struct Role(#[as_ref(str)] String);

impl Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(
    Clone, Debug, Eq, PartialEq, AsRef, Constructor, From, Into, broto::Encode, broto::Decode,
)]
#[from(String, &str)]
pub struct PublicKey(#[as_ref(str)] String);

#[derive(
    Clone, Debug, Eq, Hash, PartialEq, AsRef, Constructor, From, Into, broto::Encode, broto::Decode,
)]
#[from(String, &str)]
pub struct Reason(#[as_ref(str)] String);

#[derive(
    Clone, Debug, Eq, Hash, PartialEq, AsRef, Constructor, From, Into, broto::Encode, broto::Decode,
)]
#[from(String, &str)]
pub struct Token(#[as_ref(str)] String);

#[derive(
    Clone, Debug, Eq, PartialEq, AsRef, Constructor, From, Into, broto::Encode, broto::Decode,
)]
#[from(String, &str)]
pub struct Cert(#[as_ref(str)] String);

#[derive(
    Copy,
    Clone,
    Debug,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    Constructor,
    From,
    Into,
    broto::Encode,
    broto::Decode,
)]
pub struct AccountId(Id);

impl Display for AccountId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl AccountId {
    pub fn generate() -> Self {
        Self(Id::generate())
    }
}

impl From<u128> for AccountId {
    fn from(value: u128) -> Self {
        value.to_be_bytes().into()
    }
}

impl From<[u8; size_of::<AccountId>()]> for AccountId {
    fn from(bytes: [u8; size_of::<AccountId>()]) -> Self {
        Self(Id::from(bytes))
    }
}

impl From<AccountId> for [u8; size_of::<AccountId>()] {
    fn from(id: AccountId) -> Self {
        id.0.into()
    }
}

#[derive(
    Copy,
    Clone,
    Debug,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    Constructor,
    From,
    Into,
    broto::Encode,
    broto::Decode,
)]
pub struct AdminId(Id);

impl Display for AdminId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl AdminId {
    pub fn generate() -> Self {
        Self(Id::generate())
    }
}

impl From<u128> for AdminId {
    fn from(value: u128) -> Self {
        value.to_be_bytes().into()
    }
}

impl From<[u8; size_of::<AdminId>()]> for AdminId {
    fn from(bytes: [u8; size_of::<AdminId>()]) -> Self {
        Self(Id::from(bytes))
    }
}

impl From<AdminId> for [u8; size_of::<AdminId>()] {
    fn from(id: AdminId) -> Self {
        id.0.into()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Request {
    Account(account::Request),
    Admin(admin::Request),
    Role(role::Request),
    Session(session::Request),
    Token(token::Request),
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Response {
    Account(account::Response),
    Admin(admin::Response),
    Role(role::Response),
    Session(session::Response),
    Token(token::Response),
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

pub mod id {
    use std::sync::OnceLock;

    static GENERATOR: OnceLock<fn() -> u128> = OnceLock::new();

    /// Replaces the id generator (random UUIDs by default), so tests can get
    /// predictable ids. The first call wins and it applies to the whole
    /// process; it is not a feature flag so that it can never change what a
    /// production build does.
    pub fn set_generator(generator: fn() -> u128) {
        GENERATOR.get_or_init(|| generator);
    }

    pub(super) fn id_generator() -> u128 {
        match GENERATOR.get() {
            Some(generator) => generator(),
            None => uuid::Uuid::new_v4().as_u128(),
        }
    }
}
