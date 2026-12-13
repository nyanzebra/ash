use derive_more::{AsRef, Constructor, Display, From, FromStr, Into};

#[allow(dead_code, unused_imports, reason = "generated: not every part of it is used")]
mod generated;

pub mod account;
pub mod admin;
pub mod identity;
#[cfg(feature = "invite")]
pub mod invite;
pub mod notify;
pub mod privileged;
pub mod provider;
pub mod role;
pub mod rpc;
pub mod session;
pub mod term;
pub mod token;
pub mod wire;

mod error;
pub use error::{Error, Result};

/// The most roles an account has, or one request names.
pub const MAX_ROLES: usize = 256;

/// Roles, as many as [`MAX_ROLES`]: more is refused when it is decoded,
/// before anything is allocated for it.
pub type RoleList = broto::Bounded<Vec<Role>, MAX_ROLES>;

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
    Display,
    FromStr,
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

/// Names one request across everything that takes part in it. The server that
/// answers a request makes it up, writes it on the audit records of the
/// request (and of what that asks of other daemons) and sends it back with
/// the response, so what was asked, what happened and what was answered can be
/// put together, and an administrator can quote it.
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
    Display,
    FromStr,
    broto::Encode,
    broto::Decode,
)]
#[from(Id, u128)]
pub struct RequestId(Id);

impl RequestId {
    pub fn generate() -> Self {
        Self(Id::generate())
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
    Display,
    broto::Encode,
    broto::Decode,
)]
#[from(String, &str)]
pub struct Role(#[as_ref(str)] String);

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

/// A one-time enrolment token, a bearer secret: `Debug` does not show it.
#[derive(
    Clone, Eq, Hash, PartialEq, AsRef, Constructor, From, Into, broto::Encode, broto::Decode,
)]
#[from(String, &str)]
pub struct Token(#[as_ref(str)] String);

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

/// Text that must not reach a log, an error or a panic, such as an invite (it
/// holds a token): `Debug` does not show it and there is no `Display`. Reading
/// it is explicit, [`Secret::expose`].
#[derive(Clone, Eq, PartialEq, From, broto::Encode, broto::Decode)]
#[from(String, &str)]
pub struct Secret(String);

impl Secret {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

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
    Display,
    FromStr,
    broto::Encode,
    broto::Decode,
)]
#[from(Id, u128)]
pub struct AccountId(Id);

impl AccountId {
    pub fn generate() -> Self {
        Self(Id::generate())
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
    Display,
    FromStr,
    broto::Encode,
    broto::Decode,
)]
#[from(Id, u128)]
pub struct AdminId(Id);

impl AdminId {
    pub fn generate() -> Self {
        Self(Id::generate())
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
    /// Hands the request to `handler`, and wraps its answer.
    pub async fn dispatch<H>(self, handler: &H) -> Response
    where
        H: account::Handlers
            + admin::Handlers
            + role::Handlers
            + session::Handlers
            + token::Handlers
            + Sync,
    {
        match self {
            Request::Account(request) => Response::Account(request.dispatch(handler).await),
            Request::Admin(request) => Response::Admin(request.dispatch(handler).await),
            Request::Role(request) => Response::Role(request.dispatch(handler).await),
            Request::Session(request) => Response::Session(request.dispatch(handler).await),
            Request::Token(request) => Response::Token(request.dispatch(handler).await),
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

#[cfg(test)]
mod redaction {
    use super::*;

    #[test]
    fn secrets_do_not_show_in_debug_output() {
        let token = Token::from("tok-canary-1f");
        assert!(!format!("{token:?}").contains("canary"));
        assert!(!format!("{:?}", Some(token.clone())).contains("canary"));
        assert_eq!(token.as_ref() as &str, "tok-canary-1f");

        let secret = Secret::from("invite-canary-2e");
        assert!(!format!("{secret:?}").contains("canary"));
        assert!(!format!("{:#?}", vec![secret.clone()]).contains("canary"));
        assert_eq!(secret.expose(), "invite-canary-2e");
    }
}
