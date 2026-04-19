use std::collections::{BTreeMap, HashMap};

use api::{
    CorrelationId, Id, Message, Response, Role, Token, VersionedMessage,
    server::{
        account::{Account, AccountId},
        session::{Session, SessionId},
    },
};
use daemon::Daemon;

use clap::Parser as _;
use proto::{Decode as _, Encode as _};
use serde::{Deserialize, Serialize};
use totp_rs::{Algorithm, Secret, TOTP};

mod error;
use error::{Error, Result};

const MAX_SESSION_TTL: u16 = u16::MAX;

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

struct Store {
    tokens: HashMap<Token, AccountId>,
    accounts: HashMap<AccountId, Account>,
    account_ids: HashMap<Account, AccountId>,

    sessions: HashMap<SessionId, Session>,

    session_cleanup: BTreeMap<u16, SessionId>,

    totp: TOTP,
}

impl Store {
    fn new() -> Self {
        let secret = Secret::generate_secret();
        let totp = TOTP::new(
            Algorithm::SHA1,
            6,
            1,
            30,
            secret.to_bytes().expect("secret"),
        )
        .expect("totp");
        Self {
            tokens: HashMap::new(),
            accounts: HashMap::new(),
            account_ids: HashMap::new(),
            sessions: HashMap::new(),
            session_cleanup: BTreeMap::new(),
            totp,
        }
    }

    fn create_account(&mut self, account: Account) -> Result<()> {
        if self.account_ids.contains_key(&account) {
            return Err(Error::AccountExists(account));
        }

        let token = self.totp.generate_current().expect("totp");
        let account_id = AccountId::new();

        self.tokens.insert(Token::from(token), account_id);
        self.accounts.insert(account_id, account.clone());
        self.account_ids.insert(account, account_id);

        Ok(())
    }

    fn get_account(&self, account_id: AccountId) -> Option<&Account> {
        self.accounts.get(&account_id)
    }

    fn remove_account(&mut self, account_id: AccountId) -> Result<()> {
        if let Some(account) = self.accounts.remove(&account_id) {
            self.account_ids.remove(&account);
            self.tokens.retain(|_, id| *id != account_id);
            Ok(())
        } else {
            Err(Error::AccountNotFound(account_id))
        }
    }

    fn create_session(&mut self, token: Token, )

    fn totp(&self) -> Token {
        Token::from(self.totp.generate_current().expect("totp"))
    }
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
            let totp_store = Store::new();

            let (mut writer, mut reader) = fifo::open("/tmp/ash-auth")?;
            loop {
                let VersionedMessage { version, message } =
                    VersionedMessage::from(proto::VersionedMessage::decode(&mut reader)?);
                match message {
                    Message::TOTPGenerate(TOTPGenerate {
                        session_id,
                        correlation_id: new_correlation_id,
                    }) => {
                        if let Err(err) = totp_store.validate(&session_id, new_correlation_id) {
                            let ack = Message::TOTPGenerateAck(TOTPGenerateAck {
                                correlation_id: new_correlation_id,
                                response: Response::Err {
                                    code: err.code,
                                    reason: err.reason,
                                },
                            });

                            ack.encode(&mut writer)?;
                            continue;
                        }

                        let ack = Message::TOTPGenerateAck(TOTPGenerateAck {
                            correlation_id,
                            response: Response::Ok(token),
                        });

                        ack.encode(&mut writer)?;
                    }
                    Message::TOTPGenerateAck(totpgenerate_ack) => {
                        panic!("unexpected message '{totpgenerate_ack:?}'")
                    }
                    Message::MakeSessionCert(make_session_cert) => {
                        panic!("unexpected message '{make_session_cert:?}'")
                    }
                    Message::MakeSessionCertAck(make_session_cert_ack) => {
                        panic!("unexpected message '{make_session_cert_ack:?}'")
                    }
                }
            }
        }
    }

    Ok(())
}
