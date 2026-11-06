use std::fmt::Display;

use derive_more::{AsRef, Constructor, From, Into};

pub mod account;
pub mod admin;
pub mod identity;
pub mod role;
pub mod session;
pub mod token;

#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Constructor, From, Into)]
pub struct Ttl(u64);

#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Constructor, From, Into)]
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

#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Constructor, From, Into)]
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

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, AsRef, Constructor, From, Into)]
#[from(String, &str)]
pub struct Role(#[as_ref(str)] String);

impl Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, AsRef, Constructor, From, Into)]
#[from(String, &str)]
pub struct PublicKey(#[as_ref(str)] String);

#[derive(Clone, Debug, Eq, Hash, PartialEq, AsRef, Constructor, From, Into)]
#[from(String, &str)]
pub struct Reason(#[as_ref(str)] String);

pub type Result<T> = std::result::Result<T, Reason>;

#[derive(Clone, Debug, Eq, Hash, PartialEq, AsRef, Constructor, From, Into)]
#[from(String, &str)]
pub struct Token(#[as_ref(str)] String);

#[derive(Clone, Debug, Eq, PartialEq, AsRef, Constructor, From, Into)]
#[from(String, &str)]
pub struct Cert(#[as_ref(str)] String);

#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Constructor, From, Into)]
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

#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Constructor, From, Into)]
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Request {
    Account(account::Request),
    Admin(admin::Request),
    Role(role::Request),
    Session(session::Request),
    Token(token::Request),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Response {
    Account(account::Response),
    Admin(admin::Response),
    Role(role::Response),
    Session(session::Response),
    Token(token::Response),
}

mod v1 {
    use proto::v1;

    use super::*;

    impl From<v1::Ttl> for Ttl {
        fn from(ttl: v1::Ttl) -> Self {
            Self(u64::from(ttl))
        }
    }

    impl From<Ttl> for v1::Ttl {
        fn from(ttl: Ttl) -> Self {
            v1::Ttl::from(u64::from(ttl))
        }
    }

    impl From<v1::Id> for Id {
        fn from(id: v1::Id) -> Self {
            Self(u128::from(id))
        }
    }

    impl From<Id> for v1::Id {
        fn from(id: Id) -> Self {
            v1::Id::from(u128::from(id))
        }
    }

    impl From<v1::CorrelationId> for CorrelationId {
        fn from(id: v1::CorrelationId) -> Self {
            Self(Id::from(v1::Id::from(id)))
        }
    }

    impl From<CorrelationId> for v1::CorrelationId {
        fn from(id: CorrelationId) -> Self {
            Self::from(v1::Id::from(id.0))
        }
    }

    impl From<v1::Role> for Role {
        fn from(role: v1::Role) -> Self {
            Self(role.into())
        }
    }

    impl From<Role> for v1::Role {
        fn from(role: Role) -> Self {
            Self::from(role.0)
        }
    }

    impl From<v1::PublicKey> for PublicKey {
        fn from(key: v1::PublicKey) -> Self {
            Self(key.into())
        }
    }

    impl From<PublicKey> for v1::PublicKey {
        fn from(key: PublicKey) -> Self {
            Self::from(key.0)
        }
    }

    impl From<v1::Cert> for Cert {
        fn from(msg: v1::Cert) -> Self {
            Self(msg.into())
        }
    }

    impl From<Cert> for v1::Cert {
        fn from(msg: Cert) -> Self {
            Self::from(msg.0)
        }
    }

    impl From<v1::Token> for Token {
        fn from(msg: v1::Token) -> Self {
            Self(msg.into())
        }
    }

    impl From<Token> for v1::Token {
        fn from(msg: Token) -> Self {
            Self::from(msg.0)
        }
    }

    impl From<v1::AccountId> for AccountId {
        fn from(msg: v1::AccountId) -> Self {
            Self(v1::Id::from(msg).into())
        }
    }

    impl From<AccountId> for v1::AccountId {
        fn from(msg: AccountId) -> Self {
            Self::from(v1::Id::from(msg.0))
        }
    }

    impl From<v1::AdminId> for AdminId {
        fn from(msg: v1::AdminId) -> Self {
            Self(v1::Id::from(msg).into())
        }
    }

    impl From<AdminId> for v1::AdminId {
        fn from(msg: AdminId) -> Self {
            Self::from(v1::Id::from(msg.0))
        }
    }

    impl From<v1::Reason> for Reason {
        fn from(reason: v1::Reason) -> Self {
            Self(reason.into())
        }
    }

    impl From<Reason> for v1::Reason {
        fn from(reason: Reason) -> Self {
            Self::from(reason.0)
        }
    }

    impl From<v1::Request> for Request {
        fn from(msg: v1::Request) -> Self {
            match msg {
                v1::Request::Account(account) => Self::Account(account.into()),
                v1::Request::Admin(admin) => Self::Admin(admin.into()),
                v1::Request::Role(role) => Self::Role(role.into()),
                v1::Request::Session(session) => Self::Session(session.into()),
                v1::Request::Token(token) => Self::Token(token.into()),
            }
        }
    }

    impl From<Request> for v1::Request {
        fn from(msg: Request) -> Self {
            match msg {
                Request::Account(account) => Self::Account(account.into()),
                Request::Admin(admin) => Self::Admin(admin.into()),
                Request::Role(role) => Self::Role(role.into()),
                Request::Session(session) => Self::Session(session.into()),
                Request::Token(token) => Self::Token(token.into()),
            }
        }
    }

    impl From<proto::Request> for Request {
        fn from(msg: proto::Request) -> Self {
            match msg {
                proto::Request::V1(request) => request.into(),
            }
        }
    }

    impl From<Request> for proto::Request {
        fn from(msg: Request) -> Self {
            proto::Request::V1(msg.into())
        }
    }

    impl From<v1::Response> for Response {
        fn from(msg: v1::Response) -> Self {
            match msg {
                v1::Response::Account(account) => Self::Account(account.into()),
                v1::Response::Admin(admin) => Self::Admin(admin.into()),
                v1::Response::Role(role) => Self::Role(role.into()),
                v1::Response::Session(session) => Self::Session(session.into()),
                v1::Response::Token(token) => Self::Token(token.into()),
            }
        }
    }

    impl From<Response> for v1::Response {
        fn from(msg: Response) -> Self {
            match msg {
                Response::Account(account) => Self::Account(account.into()),
                Response::Admin(admin) => Self::Admin(admin.into()),
                Response::Role(role) => Self::Role(role.into()),
                Response::Session(session) => Self::Session(session.into()),
                Response::Token(token) => Self::Token(token.into()),
            }
        }
    }

    impl From<proto::Response> for Response {
        fn from(msg: proto::Response) -> Self {
            match msg {
                proto::Response::V1(response) => response.into(),
            }
        }
    }

    impl From<Response> for proto::Response {
        fn from(msg: Response) -> Self {
            proto::Response::V1(msg.into())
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
