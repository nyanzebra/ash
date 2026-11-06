use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use clap::Parser as _;
use daemon::Daemon;
use tokio::{
    net::{TcpListener, UnixListener},
    sync::Mutex,
};

mod accounts;
mod admins;
mod bootstrap;
mod ca;

mod error;
use error::{Error, Result};

mod ratelimit;
mod service;
mod sessionlog;
mod sessions;
mod store;
mod tls;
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
        api::id::set_generator(generator);
    }
}

#[derive(Debug, clap::Parser)]
#[command(version, about = "ASH auth daemon: accounts, roles, tokens and certificates", long_about = None)]
struct Cli {
    /// Directory the daemon's state lives below, `/` in production.
    #[arg(long, global = true, default_value = "/")]
    root: PathBuf,
    #[command(subcommand)]
    command: Args,
}

#[derive(Debug, clap::Subcommand)]
enum Args {
    /// Creates the CAs, the TLS server certificate and the first
    /// administrator, without touching the system (no root needed). `install`
    /// does this too.
    Bootstrap {
        #[arg(long = "server-name", required = true)]
        server_names: Vec<String>,
        #[arg(long, default_value = "admin")]
        admin_handle: String,
        #[arg(long, default_value = "/etc/ash-auth/admin")]
        admin_dir: PathBuf,
    },
    /// Installs the service (needs root), creates the CAs, the TLS server
    /// certificate and the first administrator.
    Install {
        /// DNS name or IP address clients reach this server by. Repeatable.
        #[arg(long = "server-name", required = true)]
        server_names: Vec<String>,
        /// Handle of the first administrator.
        #[arg(long, default_value = "admin")]
        admin_handle: String,
        /// Where the first administrator's key and certificate are written.
        #[arg(long, default_value = "/etc/ash-auth/admin")]
        admin_dir: PathBuf,
    },
    Uninstall,
    Start {
        /// TLS listener for enrolment and administration.
        #[arg(long, default_value = "0.0.0.0:2223")]
        listen: SocketAddr,
        /// Unix socket for the local root and `ashd`.
        #[arg(long, default_value = "/run/ash-auth/authd.sock")]
        socket: PathBuf,
        /// The tamper-evident audit log, see the `audit` crate.
        #[arg(long, default_value = "/var/log/ash-auth/audit.jsonl")]
        audit_log: PathBuf,
        /// Start a new audit file after this many bytes (0 = never). Rotated
        /// files are named `<log>.<last seq>` and stay part of the chain.
        #[arg(long, default_value_t = 64 * 1024 * 1024)]
        audit_max_bytes: u64,
        /// The `ash-priv` socket for authd. When an account or role is
        /// removed, its Unix users are locked through it. Absent socket:
        /// nothing to lock, logged and audited.
        #[arg(long, default_value = "/run/ash-priv/authd.sock")]
        priv_socket: PathBuf,
        /// The user `ashd` runs as, it may ask about sessions over the Unix
        /// socket (and nothing else).
        #[arg(long, default_value = "ash")]
        server_user: String,
    },
}

const DB_DIR: &str = "var/lib/ash-auth/.fjall_data";
const USER: &str = "ash-auth";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let Cli { root, command } = Cli::parse();
    let db_path = root.join(DB_DIR);
    match command {
        Args::Bootstrap {
            server_names,
            admin_handle,
            admin_dir,
        } => {
            let done =
                bootstrap::run(&root, &db_path, &server_names, &admin_handle, &admin_dir).await?;
            print_bootstrapped(&done);
        }
        Args::Install {
            server_names,
            admin_handle,
            admin_dir,
        } => {
            daemon()?.install()?;
            match bootstrap::run(&root, &db_path, &server_names, &admin_handle, &admin_dir).await {
                Ok(done) => {
                    // The service runs as its own user and owns its state.
                    for dir in [
                        "/var/lib/ash-auth",
                        "/etc/ash-auth/certs",
                        "/etc/ash-auth/server.crt",
                    ] {
                        chown_recursive(dir.as_ref(), USER)?;
                    }
                    println!("Admin credentials written to {}", done.admin_dir.display());
                    println!("Root CA SHA-256 fingerprint:\n  {}", done.root_fingerprint);
                    println!(
                        "Copy admin.crt, admin.key and root.crt to the admin machine, then delete them here."
                    );
                }
                Err(err @ Error::Bootstrap(_)) => {
                    println!("Skipping bootstrap: {err}");
                }
                Err(err) => return Err(err.into()),
            }
        }
        Args::Uninstall => {
            daemon()?.uninstall()?;
        }
        Args::Start {
            listen,
            socket,
            audit_log,
            audit_max_bytes,
            priv_socket,
            server_user,
        } => {
            let server_uid = nix::unistd::User::from_name(&server_user)?.map(|u| u.uid.as_raw());
            if server_uid.is_none() {
                log::warn!("no user '{server_user}', ashd will not be able to query sessions");
            }
            let store = Store::new(&db_path, &root).await?;
            let acceptor = tls::acceptor(store.ca_paths())?;
            // Refuses to start on a log that does not verify.
            let audit = audit::Audit::open_with(
                &audit_log,
                "authd",
                audit::Options {
                    max_bytes: (audit_max_bytes > 0).then_some(audit_max_bytes),
                },
            )?;
            audit.record(
                "authd.start",
                audit::Outcome::Ok,
                "authd",
                audit::detail([("version", env!("CARGO_PKG_VERSION").to_owned())]),
            )?;
            let shared = Arc::new(service::Shared {
                store: Mutex::new(store),
                audit,
                priv_socket: Some(priv_socket),
            });

            let tcp = TcpListener::bind(listen).await?;
            let unix = bind_unix(&socket)?;
            log::info!("listening on {listen} and {}", socket.display());

            tokio::select! {
                res = service::serve_tls(shared.clone(), tcp, acceptor) => res?,
                res = service::serve_unix(shared, unix, server_uid) => res?,
                _ = tokio::signal::ctrl_c() => log::info!("shutting down"),
            }
        }
    }

    Ok(())
}

fn print_bootstrapped(done: &bootstrap::Bootstrapped) {
    println!("Admin credentials written to {}", done.admin_dir.display());
    println!("Root CA SHA-256 fingerprint:\n  {}", done.root_fingerprint);
    println!(
        "Copy admin.crt, admin.key and root.crt to the admin machine \
         (`ash admin import`), then delete them here."
    );
}

/// Binds the Unix socket, replacing a stale socket from a previous run but
/// nothing else.
fn bind_unix(path: &std::path::Path) -> anyhow::Result<UnixListener> {
    use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(path)?,
        Ok(_) => anyhow::bail!("{} exists and is not a socket", path.display()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}

fn chown_recursive(path: &std::path::Path, user: &str) -> anyhow::Result<()> {
    use nix::unistd::{User, chown};

    let user = User::from_name(user)?.ok_or_else(|| anyhow::anyhow!("no user '{user}'"))?;
    fn walk(
        path: &std::path::Path,
        uid: nix::unistd::Uid,
        gid: nix::unistd::Gid,
    ) -> anyhow::Result<()> {
        if !path.exists() {
            return Ok(());
        }
        chown(path, Some(uid), Some(gid))?;
        if path.is_dir() {
            for entry in std::fs::read_dir(path)? {
                walk(&entry?.path(), uid, gid)?;
            }
        }
        Ok(())
    }
    walk(path, user.uid, user.gid)
}

fn daemon() -> anyhow::Result<Daemon> {
    Ok(toml::from_str(include_str!("../daemon.toml"))?)
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time moved backwards")
        .as_secs()
}
