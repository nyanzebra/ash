use std::{
    os::unix::net::UnixStream,
    time::{SystemTime, UNIX_EPOCH},
};

use api::{Reason, Request, Response, account, role, session, token};
use daemon::Daemon;

use clap::Parser as _;
use proto::{Decode as _, Encode as _};

mod accounts;
mod ca;

mod error;
use error::{Error, Result};

mod sessions;
mod store;
use store::Store;

mod tokens;

#[derive(Debug, clap::Parser)]
#[command(version, about = "ASH Daemon - Secure containerized shell server", long_about = None)]
enum Args {
    Install,
    Uninstall,
    Start,
}

#[tokio::main]
async fn main() -> Result<()> {
    let daemon: Daemon = toml::from_str(include_str!("../daemon.toml"))?;
    match Args::parse() {
        Args::Install => {
            daemon.install()?;
        }
        Args::Uninstall => {
            daemon.uninstall()?;
        }
        Args::Start => {
            let mut store = Store::new()?;

            let mut stream = UnixStream::connect("/tmp/ash-auth.sock")?;

            loop {
                let response = match Request::from(proto::Request::decode(&mut stream)?) {
                    Request::Account(request) => match request {
                        account::Request::Add(account::Add {
                            correlation_id,
                            account,
                        }) => {
                            let result = store
                                .upsert_account(account)
                                .map_err(|e| Reason::new(format!("{}", e)));
                            Response::Account(account::Response::AddAck(account::AddAck {
                                correlation_id,
                                result,
                            }))
                        }
                        account::Request::AddRoles(account::AddRoles {
                            correlation_id,
                            account_id,
                            roles,
                        }) => {
                            let result = store
                                .add_account_roles(account_id, &roles)
                                .map_err(|e| Reason::new(format!("{}", e)));
                            Response::Account(account::Response::AddRolesAck(
                                account::AddRolesAck {
                                    correlation_id,
                                    result,
                                },
                            ))
                        }
                        account::Request::Get(account::Get { correlation_id, id }) => {
                            let result = store
                                .get_account(id)
                                .map_err(|e| Reason::new(format!("{}", e)));
                            Response::Account(account::Response::GetAck(account::GetAck {
                                correlation_id,
                                result,
                            }))
                        }
                        account::Request::Remove(account::Remove { correlation_id, id }) => {
                            let result = store
                                .remove_account(id)
                                .map_err(|e| Reason::new(format!("{}", e)));
                            Response::Account(account::Response::RemoveAck(account::RemoveAck {
                                correlation_id,
                                result,
                            }))
                        }
                        account::Request::RemoveRoles(account::RemoveRoles {
                            correlation_id,
                            account_id,
                            roles,
                        }) => {
                            let result = store
                                .remove_account_roles(account_id, &roles)
                                .map_err(|e| Reason::new(format!("{}", e)));
                            Response::Role(role::Response::RemoveAck(role::RemoveAck {
                                correlation_id,
                                result,
                            }))
                        }
                    },
                    Request::Role(request) => match request {
                        role::Request::Add(role::Add {
                            correlation_id,
                            role,
                            ..
                        }) => {
                            let result = store
                                .add_role(role)
                                .map_err(|e| Reason::new(format!("{}", e)));
                            Response::Role(role::Response::AddAck(role::AddAck {
                                correlation_id,
                                result,
                            }))
                        }
                        role::Request::Remove(role::Remove {
                            correlation_id,
                            role,
                        }) => {
                            let result = store
                                .remove_role(&role)
                                .map_err(|e| Reason::new(format!("{}", e)));
                            Response::Role(role::Response::RemoveAck(role::RemoveAck {
                                correlation_id,
                                result,
                            }))
                        }
                    },
                    Request::Session(request) => match request {
                        session::Request::Auth(session::Auth {
                            correlation_id,
                            token,
                            public_key,
                        }) => {
                            let result = store
                                .create_session(token, public_key)
                                .map_err(|e| Reason::new(format!("{}", e)));
                            Response::Session(session::Response::AuthAck(session::AuthAck {
                                correlation_id,
                                result,
                            }))
                        }
                        session::Request::Get(session::Get {
                            correlation_id,
                            account_id,
                        }) => {
                            let result = store
                                .get_sessions(account_id)
                                .ok_or(Reason::new("no sessions found".to_owned()));
                            Response::Session(session::Response::GetAck(session::GetAck {
                                correlation_id,
                                result,
                            }))
                        }
                        session::Request::Revoke(session::Revoke {
                            correlation_id,
                            session_id,
                        }) => {
                            let result = store
                                .revoke_session(session_id)
                                .map_err(|e| Reason::new(format!("{}", e)));
                            Response::Session(session::Response::RevokeAck(session::RevokeAck {
                                correlation_id,
                                result,
                            }))
                        }
                    },
                    Request::Token(request) => match request {
                        token::Request::Generate(token::Generate {
                            correlation_id,
                            account_id,
                            role,
                            ttl,
                        }) => {
                            let result = store
                                .generate_token_for_account(account_id, role, ttl)
                                .map_err(|e| Reason::new(format!("{}", e)));
                            Response::Token(token::Response::GenerateAck(token::GenerateAck {
                                correlation_id,
                                result,
                            }))
                        }
                    },
                };

                proto::Response::from(response).encode(&mut stream)?;
            }
        }
    }

    Ok(())
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time moved backwards")
        .as_secs()
}
