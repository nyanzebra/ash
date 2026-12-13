/// The protocols, generated from `spec/` by `build.rs`.
mod generated {
    include!(concat!(env!("OUT_DIR"), "/generated.rs"));
}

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

impl RequestId {
    pub fn generate() -> Self {
        Self(Id::generate())
    }
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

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

/// What a client asks: one request of one group. Generated, with the groups,
/// from `spec/v1`.
pub use generated::{
    core::*,
    v1::{Request, Response},
};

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
