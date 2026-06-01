pub mod client;
pub mod server;

use crate::{Decode, Encode};

#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Encode, Decode)]
pub struct TTL(u64);

impl From<u64> for TTL {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<TTL> for u64 {
    fn from(value: TTL) -> Self {
        value.0
    }
}

#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Encode, Decode)]
pub struct Id(u128);

impl From<u128> for Id {
    fn from(value: u128) -> Self {
        Self(value)
    }
}

impl From<Id> for u128 {
    fn from(value: Id) -> Self {
        value.0
    }
}

#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Encode, Decode)]
pub struct CorrelationId(Id);

impl From<Id> for CorrelationId {
    fn from(value: Id) -> Self {
        Self(value)
    }
}

impl From<CorrelationId> for Id {
    fn from(value: CorrelationId) -> Self {
        value.0
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Encode, Decode)]
pub struct Role(String);

impl From<String> for Role {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for Role {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

impl AsRef<str> for Role {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Encode, Decode)]
pub struct Reason {
    pub code: u8,
    pub message: Option<String>,
}

pub type Response<T> = std::result::Result<T, Reason>;

#[derive(Debug, Encode, Decode)]
pub struct Token(String);

impl From<String> for Token {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for Token {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

impl AsRef<str> for Token {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Encode, Decode)]
pub struct Cert(String);

impl From<String> for Cert {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for Cert {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

impl AsRef<str> for Cert {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Encode, Decode)]
pub struct PublicKey(String);

impl From<String> for PublicKey {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for PublicKey {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

impl AsRef<str> for PublicKey {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Encode, Decode)]
pub enum Message {
    Client(Client),
    Server(Server),
}

#[derive(Debug, Encode, Decode)]
pub enum Client {
    Handshake(client::handshake::Handshake),
    HandshakeAck(client::handshake::HandshakeAck),
}

#[derive(Debug, Encode, Decode)]
pub enum Server {
    Account(Account),
    Session(Session),
}

#[derive(Debug, Encode, Decode)]
pub enum Account {
    Add(server::account::Add),
    AddAck(server::account::AddAck),
    Remove(server::account::Remove),
    RemoveAck(server::account::RemoveAck),
}

#[derive(Debug, Encode, Decode)]
pub enum Session {
    Add(server::session::Add),
    AddAck(server::session::AddAck),
    Remove(server::session::Remove),
    RemoveAck(server::session::RemoveAck),
}
