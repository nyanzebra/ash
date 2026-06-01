use std::{fmt::Display, time::Duration};

pub mod client;
pub mod server;

#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct TTL(u64);

impl TTL {
    pub fn new(duration: Duration) -> Self {
        Self(duration.as_secs())
    }
}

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

#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Id(u128);

impl Id {
    pub fn new() -> Self {
        Self(uuid::Uuid::new_v4().as_u128())
    }

    pub fn to_bytes(&self) -> [u8; size_of::<Self>()] {
        self.0.to_be_bytes()
    }

    pub fn from_bytes(bytes: [u8; size_of::<Self>()]) -> Self {
        Self(u128::from_be_bytes(bytes))
    }
}

impl Display for Id {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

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

#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CorrelationId(Id);

impl CorrelationId {
    pub fn new() -> Self {
        Self(Id::new())
    }

    pub fn to_bytes(&self) -> [u8; size_of::<Self>()] {
        self.0.to_bytes()
    }
}

impl Display for CorrelationId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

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

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Role(String);

impl Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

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

#[derive(Clone, Debug)]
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

#[derive(Debug)]
pub struct Reason {
    code: u8,
    message: Option<String>,
}

pub type Response<T> = std::result::Result<T, Reason>;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Token(String);

impl From<String> for Token {
    fn from(msg: String) -> Self {
        Self(msg)
    }
}

impl From<&str> for Token {
    fn from(msg: &str) -> Self {
        Self(msg.to_string())
    }
}

impl AsRef<str> for Token {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug)]
pub struct Cert(String);

impl From<String> for Cert {
    fn from(msg: String) -> Self {
        Self(msg)
    }
}

impl From<&str> for Cert {
    fn from(msg: &str) -> Self {
        Self(msg.to_string())
    }
}

impl AsRef<str> for Cert {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[derive(Debug)]
pub enum Message {
    Client(Client),
    Server(Server),
}

#[derive(Debug)]
pub enum Client {
    Handshake(client::handshake::Handshake),
    HandshakeAck(client::handshake::HandshakeAck),
}

#[derive(Debug)]
pub enum Server {
    Account(Account),
    Session(Session),
}

#[derive(Debug)]
pub enum Account {
    Add(server::account::Add),
    AddAck(server::account::AddAck),
    Remove(server::account::Remove),
    RemoveAck(server::account::RemoveAck),
}

#[derive(Debug)]
pub enum Session {
    Add(server::session::Add),
    AddAck(server::session::AddAck),
    Remove(server::session::Remove),
    RemoveAck(server::session::RemoveAck),
}

impl Message {
    pub fn into_proto(self, version: proto::Version) -> proto::VersionedMessage {
        match version {
            proto::Version::V1 => proto::VersionedMessage::V1(self.into()),
        }
    }
}

pub struct VersionedMessage {
    pub version: proto::Version,
    pub message: Message,
}

impl VersionedMessage {
    pub fn into_proto(self) -> proto::VersionedMessage {
        match self.version {
            proto::Version::V1 => {
                proto::VersionedMessage::V1(proto::v1::Message::from(self.message))
            }
        }
    }
}

mod v1 {
    use proto::v1;

    use super::*;

    impl From<v1::TTL> for TTL {
        fn from(ttl: v1::TTL) -> Self {
            Self(u64::from(ttl))
        }
    }

    impl From<TTL> for v1::TTL {
        fn from(ttl: TTL) -> Self {
            v1::TTL::from(u64::from(ttl))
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
            Self(role.as_ref().to_string())
        }
    }

    impl From<Role> for v1::Role {
        fn from(role: Role) -> Self {
            v1::Role::from(role.as_ref())
        }
    }

    impl From<v1::PublicKey> for PublicKey {
        fn from(key: v1::PublicKey) -> Self {
            Self(key.as_ref().to_string())
        }
    }

    impl From<PublicKey> for v1::PublicKey {
        fn from(key: PublicKey) -> Self {
            v1::PublicKey::from(key.as_ref())
        }
    }

    impl From<v1::Cert> for Cert {
        fn from(msg: v1::Cert) -> Self {
            Self(msg.as_ref().to_string())
        }
    }

    impl From<Cert> for v1::Cert {
        fn from(msg: Cert) -> Self {
            Self::from(msg.0)
        }
    }

    impl From<v1::Token> for Token {
        fn from(msg: v1::Token) -> Self {
            Self(msg.as_ref().to_string())
        }
    }

    impl From<Token> for v1::Token {
        fn from(msg: Token) -> Self {
            Self::from(msg.0)
        }
    }

    impl From<v1::Reason> for Reason {
        fn from(reason: v1::Reason) -> Self {
            Self {
                code: reason.code,
                message: reason.message.map(String::from),
            }
        }
    }

    impl From<Reason> for v1::Reason {
        fn from(reason: Reason) -> Self {
            Self {
                code: reason.code,
                message: reason.message.map(|s| s.into()),
            }
        }
    }

    impl From<v1::Client> for Client {
        fn from(client: v1::Client) -> Self {
            match client {
                v1::Client::Handshake(h) => Self::Handshake(h.into()),
                v1::Client::HandshakeAck(h) => Self::HandshakeAck(h.into()),
            }
        }
    }

    impl From<Client> for v1::Client {
        fn from(client: Client) -> Self {
            match client {
                Client::Handshake(h) => Self::Handshake(h.into()),
                Client::HandshakeAck(h) => Self::HandshakeAck(h.into()),
            }
        }
    }

    impl From<Account> for v1::Account {
        fn from(account: Account) -> Self {
            match account {
                Account::Add(add) => Self::Add(add.into()),
                Account::AddAck(add_ack) => Self::AddAck(add_ack.into()),
                Account::Remove(remove) => Self::Remove(remove.into()),
                Account::RemoveAck(remove_ack) => Self::RemoveAck(remove_ack.into()),
            }
        }
    }

    impl From<v1::Account> for Account {
        fn from(account: v1::Account) -> Self {
            match account {
                v1::Account::Add(add) => Self::Add(add.into()),
                v1::Account::AddAck(add_ack) => Self::AddAck(add_ack.into()),
                v1::Account::Remove(remove) => Self::Remove(remove.into()),
                v1::Account::RemoveAck(remove_ack) => Self::RemoveAck(remove_ack.into()),
            }
        }
    }

    impl From<Session> for v1::Session {
        fn from(session: Session) -> Self {
            match session {
                Session::Add(add) => Self::Add(add.into()),
                Session::AddAck(add_ack) => Self::AddAck(add_ack.into()),
                Session::Remove(remove) => Self::Remove(remove.into()),
                Session::RemoveAck(remove_ack) => Self::RemoveAck(remove_ack.into()),
            }
        }
    }

    impl From<v1::Session> for Session {
        fn from(session: v1::Session) -> Self {
            match session {
                v1::Session::Add(add) => Self::Add(add.into()),
                v1::Session::AddAck(add_ack) => Self::AddAck(add_ack.into()),
                v1::Session::Remove(remove) => Self::Remove(remove.into()),
                v1::Session::RemoveAck(remove_ack) => Self::RemoveAck(remove_ack.into()),
            }
        }
    }

    impl From<Server> for v1::Server {
        fn from(server: Server) -> Self {
            match server {
                Server::Account(account) => Self::Account(account.into()),
                Server::Session(session) => Self::Session(session.into()),
            }
        }
    }

    impl From<v1::Server> for Server {
        fn from(server: v1::Server) -> Self {
            match server {
                v1::Server::Account(account) => Self::Account(account.into()),
                v1::Server::Session(session) => Self::Session(session.into()),
            }
        }
    }

    impl From<v1::Message> for Message {
        fn from(msg: v1::Message) -> Self {
            match msg {
                v1::Message::Client(client) => Self::Client(client.into()),
                v1::Message::Server(server) => Self::Server(server.into()),
            }
        }
    }

    impl From<Message> for v1::Message {
        fn from(msg: Message) -> Self {
            match msg {
                Message::Client(client) => Self::Client(client.into()),
                Message::Server(server) => Self::Server(server.into()),
            }
        }
    }

    impl From<VersionedMessage> for proto::VersionedMessage {
        fn from(msg: VersionedMessage) -> Self {
            match msg {
                VersionedMessage { version, message } => match version {
                    proto::Version::V1 => Self::V1(message.into()),
                },
            }
        }
    }

    impl From<proto::VersionedMessage> for VersionedMessage {
        fn from(msg: proto::VersionedMessage) -> Self {
            match msg {
                proto::VersionedMessage::V1(v1) => Self {
                    version: proto::Version::V1,
                    message: v1.into(),
                },
            }
        }
    }
}
