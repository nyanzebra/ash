use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use api::{Reason, Request, Response, account, role, session, token};
use daemon::Daemon;

use broto::{Decode as _, Encode as _};
use clap::Parser as _;
use futures_util::io::AsyncReadExt as _;
use log::{error, warn};
use tokio::{net::UnixListener, sync::Mutex};
use tokio_util::compat::TokioAsyncReadCompatExt as _;
#[cfg(test)]
use tokio_util::compat::TokioAsyncWriteCompatExt as _;

mod accounts;
mod ca;

mod error;
use error::{Error, Result};

mod sessions;
mod store;
use store::Store;

mod tokens;

#[cfg(test)]
mod test_util {
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(1);

    fn generator() -> u128 {
        COUNTER.fetch_add(1, Ordering::SeqCst) as u128
    }

    /// Ids are unique across the whole test process, tests must not depend on
    /// their concrete values.
    pub(crate) fn init_ids() {
        api::id::tests::init_generator(generator);
    }
}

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
            let store = Arc::new(Mutex::new(
                Store::new("/var/lib/ash-auth/.fjall_data").await?,
            ));

            let listener = UnixListener::bind("/run/ash-auth/authd.sock")?;

            loop {
                let store = store.clone();
                let (socket, _peer_addr) = listener.accept().await?;
                let (reader, writer) = socket.compat().split();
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
    R: broto::AsyncRead + Unpin + Send + 'static,
    W: broto::AsyncWrite + Unpin + Send + 'static,
{
    loop {
        let request = match proto::Request::decode(&mut reader).await {
            Ok(request) => request,
            Err(broto::Error::IO(err)) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
                warn!("connection terminated");
                return Ok(());
            }
            Err(err) => anyhow::bail!("{}", err),
        };
        let response = match Request::from(request) {
            Request::Account(request) => match request {
                account::Request::Add(account::Add {
                    correlation_id,
                    account,
                }) => {
                    let result = store
                        .lock()
                        .await
                        .upsert_account(account)
                        .await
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
                        .await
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
                    Response::Account(account::Response::RemoveRolesAck(
                        account::RemoveRolesAck {
                            correlation_id,
                            result,
                        },
                    ))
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
                        .await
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
                        .await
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

    use std::{env::set_current_dir, sync::Once};

    use api::{AccountId, CorrelationId, Role, account::Account};
    use tokio::fs::create_dir_all;

    use super::*;

    static LOG_INIT: Once = Once::new();
    // The id generator and the process cwd are global, so tests that use
    // `run` must not overlap. Remove once X-02/A-20 make them injectable.
    static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn accounts_add() -> anyhow::Result<()> {
        let requests = vec![Request::Account(api::account::Request::Add(
            api::account::Add {
                correlation_id: CorrelationId::from(1),
                account: Account {
                    email: "cats@gmail.com".to_string(),
                    roles: vec![Role::from("admin")],
                },
            },
        ))];
        let responses = run(&requests).await?;

        assert_eq!(responses.len(), 1);
        add_ack(&responses[0], 1).expect("account must be added");

        Ok(())
    }

    #[tokio::test]
    async fn accounts_update() -> anyhow::Result<()> {
        let requests = vec![
            Request::Account(api::account::Request::Add(api::account::Add {
                correlation_id: CorrelationId::from(1),
                account: Account {
                    email: "cats@gmail.com".to_string(),
                    roles: vec![Role::from("admin")],
                },
            })),
            Request::Account(api::account::Request::Add(api::account::Add {
                correlation_id: CorrelationId::from(2),
                account: Account {
                    email: "cats@gmail.com".to_string(),
                    roles: vec![Role::from("admin"), Role::from("test")],
                },
            })),
        ];
        let responses = run(&requests).await?;

        assert_eq!(responses.len(), 2);
        let first = add_ack(&responses[0], 1).expect("account must be added");
        let second = add_ack(&responses[1], 2).expect("account must be updated");
        assert_eq!(first, second, "upsert must keep the account id");

        Ok(())
    }

    fn add_ack(response: &Response, correlation_id: u128) -> Option<AccountId> {
        match response {
            api::Response::Account(api::account::Response::AddAck(api::account::AddAck {
                correlation_id: id,
                result: Ok(account_id),
            })) if *id == CorrelationId::from(correlation_id) => Some(*account_id),
            _ => None,
        }
    }

    async fn run(requests: &[Request]) -> anyhow::Result<Vec<Response>> {
        LOG_INIT.call_once(|| {
            env_logger::init();
        });

        let _serial = SERIAL.lock().await;
        test_util::init_ids();

        let temp_dir = tempfile::tempdir()?;
        println!("temp_dir: {:?}", temp_dir.path());

        create_dir_all(temp_dir.path().join(ca::ROOT)).await?;

        set_current_dir(temp_dir.path().join(ca::ROOT))?;
        println!("current_dir: {:?}", std::env::current_dir()?);

        let store = Arc::new(Mutex::new(Store::new(temp_dir.path()).await?));
        println!("store created");
        let (request_reader, request_writer) = tokio::io::duplex(1024);
        let (response_reader, response_writer) = tokio::io::duplex(1024);
        let (request_reader, mut request_writer) =
            (request_reader.compat(), request_writer.compat_write());
        let mut response_reader = response_reader.compat();
        let response_writer = response_writer.compat_write();

        {
            let requests = requests.iter().map(|x| x.clone()).collect::<Vec<_>>();
            tokio::spawn(async move {
                for request in requests {
                    _ = proto::Request::from(request)
                        .encode(&mut request_writer)
                        .await
                        .inspect_err(|err| error!("'{err:?}'"));
                }
            });
        }

        println!("requests queued");

        {
            tokio::spawn(async move {
                // Expect a broken pipe since we just terminate the
                // stream.
                _ = handle(store, request_reader, response_writer)
                    .await
                    .inspect_err(|err| error!("'{err:?}'"));
            });
        }

        println!("waiting for responses");
        let mut responses = vec![];
        while let Ok(response) = proto::Response::decode(&mut response_reader).await {
            responses.push(api::Response::from(response));
        }

        Ok(responses)
    }
}
