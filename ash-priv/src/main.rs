use std::{
    os::unix::fs::{FileTypeExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
};

use ash_priv::{
    filters::Filters,
    sandbox,
    server::{Config, Peer, Server},
    users::Policy,
};
use clap::Parser as _;
use daemon::Daemon;
use nix::unistd::{Gid, User, chown};
use tokio::net::UnixListener;

/// The key of the audit log's hash chain, handed to the unit with
/// `LoadCredential=audit-key:...`.
const AUDIT_KEY: &str = "/etc/credstore/ash-priv.audit-key";

#[derive(Debug, clap::Parser)]
#[allow(clippy::large_enum_variant)] // parsed once, at start
#[command(version, about = "ASH privileged helper: users, cgroups, filters and shells", long_about = None)]
enum Args {
    Install,
    Uninstall,
    Start {
        #[arg(long, default_value = "/run/ash-priv/priv.sock")]
        socket: PathBuf,
        #[arg(long, default_value = "/etc/ash/roles")]
        roles_dir: PathBuf,
        /// The only user (besides root) allowed to open sessions.
        #[arg(long, default_value = "ash")]
        ashd_user: String,
        /// The user `authd` runs as, it may remove accounts and roles over
        /// its own socket.
        #[arg(long, default_value = "ash-auth")]
        authd_user: String,
        #[arg(long, default_value = "/run/ash-priv/authd.sock")]
        authd_socket: PathBuf,
        /// Days the home of a removed account or role is kept.
        #[arg(long, default_value_t = 30)]
        retention_days: u64,
        #[arg(long, default_value_t = 500_000)]
        uid_min: u32,
        #[arg(long, default_value_t = 600_000)]
        uid_max: u32,
        #[arg(long, default_value = "/var/lib/ash/home")]
        home_base: PathBuf,
        #[arg(long, default_value = "/var/log/ash-priv/audit.jsonl")]
        audit_log: PathBuf,
        /// Start a new audit file after this many bytes (0 = never).
        #[arg(long, default_value_t = 64 * 1024 * 1024)]
        audit_max_bytes: u64,
        /// How many rotated audit files to keep (0 = all).
        #[arg(long, default_value_t = 50)]
        audit_keep: usize,
        /// Start on a kernel without Landlock (a VM's or a container host's is
        /// often built without it). Not a degraded mode: a session of a role
        /// that has Landlock on is refused, only roles that opted out of it
        /// (`[sandbox.landlock] enabled = false`) get shells. Logged and audited.
        #[arg(long)]
        allow_missing_landlock: bool,
    },
}

fn daemon() -> anyhow::Result<Daemon> {
    Ok(toml::from_str(include_str!("../daemon.toml"))?)
}

fn main() -> anyhow::Result<()> {
    // The helper that puts a shell in its sandbox is this same program, and it
    // must start before there is a runtime: it is a single-threaded process.
    let mut raw = std::env::args_os();
    if raw
        .nth(1)
        .is_some_and(|arg| arg == ash_priv::sandbox::init::SUBCOMMAND)
    {
        ash_priv::sandbox::init::main(raw);
    }
    run()
}

#[tokio::main]
async fn run() -> anyhow::Result<()> {
    let args = Args::parse();
    // The daemon logs through `audit_log`, install and uninstall have no audit
    // log (or key) and log to stderr.
    if !matches!(args, Args::Start { .. }) {
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    }
    match args {
        Args::Install => {
            daemon()?.install()?;
            if audit_log::provision_key(AUDIT_KEY.as_ref())? {
                println!("Audit log key written to {AUDIT_KEY}, back it up.");
            }
        }
        Args::Uninstall => daemon()?.uninstall()?,
        Args::Start {
            socket,
            roles_dir,
            ashd_user,
            authd_user,
            authd_socket,
            retention_days,
            uid_min,
            uid_max,
            home_base,
            audit_log,
            audit_max_bytes,
            audit_keep,
            allow_missing_landlock,
        } => {
            // Refuses to start over audit files that hold no valid chained entry.
            // From here on everything that uses `log` goes through the same logger.
            audit_log::init(&audit_log::Config {
                max_bytes: audit_max_bytes,
                keep: audit_keep,
                ..audit_log::Config::new(audit_log, "ash-priv")
            })?;
            anyhow::ensure!(
                nix::unistd::geteuid().is_root(),
                "ash-priv must run as root"
            );
            anyhow::ensure!(uid_min >= 1000 && uid_min < uid_max, "invalid uid range");
            let ashd = User::from_name(&ashd_user)?
                .ok_or_else(|| anyhow::anyhow!("no user '{ashd_user}'"))?;

            // Every role gets Landlock, seccomp and the namespaces: a host that
            // cannot give them is not a host to run shells on. No degraded mode.
            let host = sandbox::probe::host();
            log::info!("host: {}", host.describe());
            if allow_missing_landlock
                && host.landlock_abi < ash_priv::sandbox::landlock::MIN_ABI_NUMBER
            {
                log::warn!(
                    "--allow-missing-landlock: this host has no Landlock, only roles that opt out of it get shells"
                );
            }
            if let Err(err) = sandbox::probe::require_except(&host, allow_missing_landlock) {
                // On record, so that "ash-priv does not start" has a reason.
                let _ = audit_log::audit!(
                    AdminAction,
                    Failure,
                    principal = "ash-priv",
                    method = "ash-priv.start";
                    version = env!("CARGO_PKG_VERSION"),
                    reason = err.to_string()
                );
                return Err(err.into());
            }
            // a host that is refused is left as it was found
            ash_priv::cgroup_bootstrap();
            audit_log::audit!(
                AdminAction,
                Success,
                principal = "ash-priv",
                method = "ash-priv.start";
                version = env!("CARGO_PKG_VERSION"),
                host = host.describe(),
                landlock_waived = (allow_missing_landlock
                    && host.landlock_abi < ash_priv::sandbox::landlock::MIN_ABI_NUMBER)
                    .to_string()
            )?;
            let server = Server::new(
                Config {
                    roles_dir,
                    role_owner_uid: 0,
                    policy: Policy {
                        uid_min,
                        uid_max,
                        home_base,
                        passwd_file: "/etc/passwd".into(),
                    },
                    ashd_uid: ashd.uid.as_raw(),
                    retention: std::time::Duration::from_secs(retention_days * 86_400),
                    // this very program, started again as the sandbox helper
                    helper: std::env::current_exe()?,
                    host,
                },
                Filters::load()?,
            );
            let listener = bind(&socket, ashd.gid)?;
            log::info!("listening on {}", socket.display());
            tokio::spawn(server.clone().purge_loop());
            match User::from_name(&authd_user)? {
                Some(authd) => {
                    let listener = bind(&authd_socket, authd.gid)?;
                    log::info!("listening on {}", authd_socket.display());
                    let server = server.clone();
                    let peer = Peer::Authd(authd.uid.as_raw());
                    tokio::spawn(async move {
                        if let Err(err) = server.serve(listener, peer).await {
                            log::error!("authd socket: {err}");
                        }
                    });
                }
                None => log::warn!("no user '{authd_user}', accounts and roles can't be removed"),
            }
            tokio::select! {
                res = server.serve(listener, Peer::Ashd(ashd.uid.as_raw())) => res?,
                () = shutdown() => log::info!("shutting down"),
            }
        }
    }
    Ok(())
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

/// Binds the socket for `ashd`'s group only; the peer credentials are checked
/// again on every connection.
fn bind(path: &Path, gid: Gid) -> anyhow::Result<UnixListener> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(path)?,
        Ok(_) => anyhow::bail!("{} exists and is not a socket", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let listener = UnixListener::bind(path)?;
    chown(path, None, Some(gid))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}
