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
mod calls;

mod error;
use error::{Error, Result};

mod notify;
mod privileged;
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
        ash_types::id::set_generator(generator);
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
    /// Issue a new TLS server certificate (same names) when the current one
    /// is close to expiry. Restart authd afterwards, it reads the
    /// certificate at start. Run as the owner of the state (or root).
    RenewServerCert {
        /// Renew if it expires within this many days.
        #[arg(long, default_value_t = 30)]
        within_days: u64,
        /// Renew whatever its expiry.
        #[arg(long)]
        force: bool,
    },
    /// Issue the TLS server certificate for `ashd` (signed by the ASH root,
    /// which is also what clients trust) and write `server.crt`,
    /// `server.key` and `root.crt` for it. Run again with --force to renew.
    IssueServerCert {
        #[arg(long = "server-name", required = true)]
        server_names: Vec<String>,
        /// Where `ashd`'s config expects the files.
        #[arg(long, default_value = "/etc/ash")]
        out_dir: PathBuf,
        /// The user that owns the files, the one `ashd` runs as.
        #[arg(long, default_value = "ash")]
        owner: String,
        /// Replace files that exist.
        #[arg(long)]
        force: bool,
    },
    Start {
        /// TLS listener for enrolment and administration.
        #[arg(long, default_value = "0.0.0.0:2223")]
        listen: SocketAddr,
        /// Unix socket for the local root and `ashd`.
        #[arg(long, default_value = "/run/ash-auth/authd.sock")]
        socket: PathBuf,
        /// The tamper-evident audit log, see the `audit-log` crate.
        #[arg(long, default_value = "/var/log/ash-auth/audit.jsonl")]
        audit_log: PathBuf,
        /// Start a new audit file after this many bytes (0 = never).
        #[arg(long, default_value_t = 64 * 1024 * 1024)]
        audit_max_bytes: u64,
        /// How many rotated audit files to keep (0 = all).
        #[arg(long, default_value_t = 50)]
        audit_keep: usize,
        /// The `ash-priv` socket for authd. When an account or role is
        /// removed, its Unix users are locked through it. Absent socket:
        /// nothing to lock, logged and audited.
        #[arg(long, default_value = "/run/ash-priv/authd.sock")]
        priv_socket: PathBuf,
        /// The user `ashd` runs as, it may ask about sessions over the Unix
        /// socket (and nothing else).
        #[arg(long, default_value = "ash")]
        server_user: String,
        /// The `ash-notify` socket. Invites are delivered through it
        /// (`ash admin token --deliver`).
        #[arg(long, default_value = "/run/ash-notify/notify.sock")]
        notify_socket: PathBuf,
        /// `host:port` the clients reach this authd at. The invites carry it:
        /// without it nothing can be delivered.
        #[arg(long, value_parser = parse_address)]
        public_authd: Option<String>,
        /// `host:port` of `ashd`, for the invites.
        #[arg(long, value_parser = parse_address)]
        public_ashd: Option<String>,
    },
}

/// `host:port`, checked at start: an invite with a broken address would reach
/// a person before anyone noticed.
fn parse_address(address: &str) -> std::result::Result<String, String> {
    let (host, port) = address.rsplit_once(':').ok_or("expected host:port")?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let host_ok = !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
    match port.parse::<u16>() {
        Ok(port) if host_ok && port != 0 => Ok(address.to_owned()),
        _ => Err("expected host:port, like auth.example.com:2223".to_owned()),
    }
}

const DB_FILE: &str = "var/lib/ash-auth/state.redb";
const USER: &str = "ash-auth";
/// The key of the audit log's hash chain, handed to the unit with
/// `LoadCredential=audit-key:...`.
const AUDIT_KEY: &str = "/etc/credstore/ash-authd.audit-key";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let Cli { root, command } = Cli::parse();
    // The daemon logs through `audit_log`, the one-off commands have no audit
    // log (or key) and log to stderr.
    if !matches!(command, Args::Start { .. }) {
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    }
    let db_path = root.join(DB_FILE);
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
            if audit_log::provision_key(AUDIT_KEY.as_ref())? {
                println!("Audit log key written to {AUDIT_KEY}, back it up.");
            }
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
                Err(err @ (Error::NoServerNames | Error::AlreadyBootstrapped)) => {
                    println!("Skipping bootstrap: {err}");
                }
                Err(err) => return Err(err.into()),
            }
        }
        Args::Uninstall => {
            daemon()?.uninstall()?;
        }
        Args::IssueServerCert {
            server_names,
            out_dir,
            owner,
            force,
        } => {
            let owner = nix::unistd::User::from_name(&owner)?
                .ok_or_else(|| anyhow::anyhow!("no user '{owner}'"))?;
            let cas = ca::Store::new(&root).await?;
            cas.issue_server_cert(
                &server_names,
                &out_dir,
                Some((owner.uid.as_raw(), owner.gid.as_raw())),
                force,
            )
            .await?;
            println!(
                "Wrote server.crt, server.key and root.crt to {}. Restart ashd.",
                out_dir.display()
            );
        }
        Args::RenewServerCert { within_days, force } => {
            // Only the CA files, not the database: authd holds that open
            // while it runs, and renewing must work then.
            let cas = ca::Store::new(&root).await?;
            let within = std::time::Duration::from_secs(within_days * 86_400);
            match cas.renew_server_cert(within, force).await? {
                Some(not_after) => {
                    println!(
                        "Issued a new server certificate, valid until {}. Restart authd.",
                        unix_to_utc(not_after)
                    );
                }
                None => {
                    println!("The server certificate is good for more than {within_days} days.")
                }
            }
        }
        Args::Start {
            listen,
            socket,
            audit_log,
            audit_max_bytes,
            audit_keep,
            priv_socket,
            server_user,
            notify_socket,
            public_authd,
            public_ashd,
        } => {
            // Refuses to start over audit files that hold no valid chained entry.
            // From here on everything that uses `log` goes through the same logger.
            audit_log::init(&audit_log::Config {
                max_bytes: audit_max_bytes,
                keep: audit_keep,
                ..audit_log::Config::new(audit_log, "authd")
            })?;
            let server_uid = nix::unistd::User::from_name(&server_user)?.map(|u| u.uid.as_raw());
            if server_uid.is_none() {
                log::warn!("no user '{server_user}', ashd will not be able to query sessions");
            }
            let store = Store::new(&db_path, &root).await?;
            warn_if_expiring(store.ca_paths());
            let acceptor = tls::acceptor(store.ca_paths())?;
            audit_log::audit!(
                AdminAction,
                Success,
                principal = "authd",
                method = "authd.start";
                version = env!("CARGO_PKG_VERSION")
            )?;
            let shared = Arc::new(service::Shared {
                store: Mutex::new(store),
                priv_ash: Some(privileged::AshPriv::new(priv_socket)),
                delivery: public_authd.map(|authd| service::Delivery {
                    notify: notify::Notify::new(notify_socket),
                    authd,
                    ashd: public_ashd,
                }),
            });

            let tcp = TcpListener::bind(listen).await?;
            let unix = bind_unix(&socket)?;
            log::info!("listening on {listen} and {}", socket.display());

            tokio::spawn(service::purge_loop(shared.clone()));

            tokio::select! {
                res = service::serve_tls(shared.clone(), tcp, acceptor) => res?,
                res = service::serve_unix(shared, unix, server_uid) => res?,
                () = shutdown() => log::info!("shutting down"),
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
fn unix_to_utc(secs: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(secs)
        .map(|t| t.to_string())
        .unwrap_or_else(|_| secs.to_string())
}

/// Clients stop trusting the server the day its certificate expires, so say
/// so early (`authd renew-server-cert`).
fn warn_if_expiring(paths: &ca::Paths) {
    match ca::ServerCertInfo::read(&paths.server_cert()) {
        Ok(info) => {
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            let left = (info.not_after - now) / 86_400;
            if left < 0 {
                log::error!("the TLS server certificate expired, run `renew-server-cert`");
            } else if left < 30 {
                log::warn!(
                    "the TLS server certificate expires in {left} days, run `renew-server-cert`"
                );
            }
        }
        Err(err) => log::warn!("unable to read the TLS server certificate: {err}"),
    }
}

/// Resolves on SIGINT or SIGTERM (what systemd sends).
async fn shutdown() {
    use tokio::signal::unix::{SignalKind, signal};

    match (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) {
        (Ok(mut term), Ok(mut int)) => {
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
            }
        }
        _ => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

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
