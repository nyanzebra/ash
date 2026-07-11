use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use api::{Reason, Request, Response, account, role, session, token};
use daemon::Daemon;

use clap::Parser as _;
use log::error;
use proto::{Decode as _, Encode as _};

mod accounts;
mod ca;

mod error;
use error::{Error, Result};

mod sessions;
mod store;
use store::Store;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::UnixListener,
    sync::Mutex,
};

mod tokens;

#[derive(Debug, clap::Parser)]
#[command(version, about = "ASH Daemon - Secure containerized shell server", long_about = None)]
enum Args {
    Install,
    Uninstall,
    Start,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let daemon: Daemon = toml::from_str(include_str!("../daemon.toml"))?;
    match Args::parse() {
        Args::Install => {
            daemon.install()?;
        }
        Args::Uninstall => {
            daemon.uninstall()?;
        }
        Args::Start => {
            let store = Arc::new(Mutex::new(Store::new()?));

            let listener = UnixListener::bind("/run/ash-auth/authd.sock")?;

            loop {
                let store = store.clone();
                let (socket, _peer_addr) = listener.accept().await?;
                let (reader, writer) = tokio::io::split(socket);
                tokio::spawn(async move {
                    _ = handle(store, reader, writer)
                        .await
                        .inspect_err(|err| error!("'{err:?}'"));
                });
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

async fn handle<R, W>(store: Arc<Mutex<Store>>, mut reader: R, mut writer: W) -> anyhow::Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    loop {
        let response = match Request::from(proto::Request::decode(&mut reader).await?) {
            Request::Account(request) => match request {
                account::Request::Add(account::Add {
                    correlation_id,
                    account,
                }) => {
                    let result = store
                        .lock()
                        .await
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
                        .lock()
                        .await
                        .add_account_roles(account_id, &roles)
                        .map_err(|e| Reason::new(format!("{}", e)));
                    Response::Account(account::Response::AddRolesAck(account::AddRolesAck {
                        correlation_id,
                        result,
                    }))
                }
                account::Request::Get(account::Get { correlation_id, id }) => {
                    let result = store
                        .lock()
                        .await
                        .get_account(id)
                        .map_err(|e| Reason::new(format!("{}", e)));
                    Response::Account(account::Response::GetAck(account::GetAck {
                        correlation_id,
                        result,
                    }))
                }
                account::Request::Remove(account::Remove { correlation_id, id }) => {
                    let result = store
                        .lock()
                        .await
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
                        .lock()
                        .await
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
                        .lock()
                        .await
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
                        .lock()
                        .await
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
                        .lock()
                        .await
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
                        .lock()
                        .await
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
                        .lock()
                        .await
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
                        .lock()
                        .await
                        .generate_token_for_account(account_id, role, ttl)
                        .map_err(|e| Reason::new(format!("{}", e)));
                    Response::Token(token::Response::GenerateAck(token::GenerateAck {
                        correlation_id,
                        result,
                    }))
                }
            },
        };

        proto::Response::from(response).encode(&mut writer).await?;
    }
}

#[cfg(test)]
mod tests {
    use api::{CorrelationId, Role, account::Account};
    use tokio::sync::mpsc::channel;

    use super::*;

    #[tokio::test]
    async fn accounts() -> anyhow::Result<()> {
        let store = Arc::new(Mutex::new(Store::new()?));

        let (mut reader, mut writer) = tokio::io::duplex(1024);
        let requests = [Request::Account(api::account::Request::Add(
            api::account::Add {
                correlation_id: CorrelationId::generate(),
                account: Account {
                    email: "cats@gmail.com".to_string(),
                    roles: vec![Role::from("admin")],
                },
            },
        ))];

        for request in requests {
            proto::Request::from(request).encode(&mut writer).await?;
        }

        {
            let reader = reader.clone();
            tokio::spawn(async move {
                // Expect a broken pipe since we just terminate the
                // stream.
                //
                // NOTE:
                // reader and writer are reversed for testing output of each.
                _ = handle(store, writer, reader)
                    .await
                    .inspect_err(|err| error!("'{err:?}'"));
            });
        }

        let mut responses = vec![];
        while let Ok(response) = proto::Response::decode(&mut reader).await {
            responses.push(response);
        }

        Ok(())
    }

    fn stream() -> (tokio_util::io::StreamReader, tokio_util::io::StreamWriter) {
        let (tx, rx) = channel(10);
        (StreamReader::new(rx), StreamWriter::new(tx))
    }
}
