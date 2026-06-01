use std::{
    collections::{BTreeMap, HashMap},
    fs::read_to_string,
    os::unix::net::UnixStream,
    path::Path,
};

use api::{
    Cert, Client, CorrelationId, Id, Message, PublicKey, Reason, Response, Role, Token,
    VersionedMessage,
    client::handshake::{Handshake, HandshakeAck},
    server::{
        account::{Account, AccountId},
        session::{Session, SessionId},
    },
};
use daemon::Daemon;

use clap::Parser as _;
use proto::{Decode as _, Encode as _};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use serde::{Deserialize, Serialize};
use totp_rs::{Algorithm, Secret, TOTP};

mod accounts;
mod ca;

mod error;
use error::{Error, Result};

mod sessions;
mod store;
use store::Store;
mod tokens;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Config {
    address: String,
    port: u16,
}

#[derive(Debug, clap::Parser)]
#[command(version, about = "ASH Daemon - Secure containerized shell server", long_about = None)]
enum Args {
    Install,
    Uninstall,
    Start,
}

struct Entry {
    role: api::Role,
    correlation_id: CorrelationId,
    totp: Token,
}

#[tokio::main]
async fn main() -> Result<()> {
    let daemon: Daemon = toml::from_str(include_str!("../daemon.toml")).expect("daemon");
    match Args::parse() {
        Args::Install => {
            daemon.install()?;
        }
        Args::Uninstall => {
            daemon.uninstall()?;
        }
        Args::Start => {
            let store = Store::new();

            let mut stream = UnixStream::connect("/tmp/ash-auth.sock")?;

            loop {
                let VersionedMessage { version, message } =
                    VersionedMessage::from(proto::VersionedMessage::decode(&mut stream)?);

                match version {
                    proto::Version::V1 => {
                        let response =
                            proto::VersionedMessage::from(v1::handle_request(message, &mut store));
                        response.encode(&mut stream)?;
                    }
                }
            }
        }
    }

    Ok(())
}

mod v1 {
    use api::{
        Account, Client, Message, Response, Server, Session, VersionedMessage,
        client::handshake::{Handshake, HandshakeAck},
        server::account,
    };

    use crate::store::Store;

    pub(super) fn handle_request(
        request: Message,
        store: &mut Store,
    ) -> crate::Result<VersionedMessage> {
        let resposne = match request {
            Message::Client(client) => match client {
                Client::Handshake(Handshake {
                    correlation_id,
                    token,
                    public_key,
                }) => todo!(),
                Client::HandshakeAck(HandshakeAck {
                    correlation_id,
                    issued_cert,
                }) => {
                    todo!()
                }
            },
            Message::Server(server) => match server {
                Server::Account(account) => match account {
                    Account::Add(account::Add {
                        correlation_id,
                        account,
                    }) => {
                        let id = store.upsert_account(account)?;
                        account::AddAck {
                            correlation_id,
                            response: Ok(account::SavedInfo { id, token: todo!() }),
                        }
                    }
                    Account::AddAck(add_ack) => todo!(),
                    Account::Remove(remove) => todo!(),
                    Account::RemoveAck(remove_ack) => todo!(),
                },
                Server::Session(session) => match session {
                    Session::Add(add) => todo!(),
                    Session::AddAck(add_ack) => todo!(),
                    Session::Remove(remove) => todo!(),
                    Session::RemoveAck(remove_ack) => todo!(),
                },
            },
        };

        Ok(response)
    }
}
