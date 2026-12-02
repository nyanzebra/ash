use std::{
    os::unix::fs::{FileTypeExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
};

use ash_notify::{Config, Couriers, Server};
use clap::Parser as _;
use daemon::Daemon;
use nix::unistd::{Gid, User, chown};
use tokio::net::UnixListener;

/// The key of the audit log's hash chain, handed to the unit with
/// `LoadCredential=audit-key:...`.
const AUDIT_KEY: &str = "/etc/credstore/ash-notify.audit-key";

#[derive(Debug, clap::Parser)]
#[command(version, about = "ASH notifier: delivers invites through ntfy, email, Slack and Discord", long_about = None)]
enum Args {
    Install,
    Uninstall,
    Start {
        #[arg(long, default_value = "/run/ash-notify/notify.sock")]
        socket: PathBuf,
        /// Which providers are enabled, and where they are.
        #[arg(long, default_value = "/etc/ash-notify/config.toml")]
        config: PathBuf,
        /// The only user (besides root) allowed to ask for a delivery.
        #[arg(long, default_value = "ash-auth")]
        authd_user: String,
        #[arg(long, default_value = "/var/log/ash-notify/audit.jsonl")]
        audit_log: PathBuf,
        /// Start a new audit file after this many bytes (0 = never).
        #[arg(long, default_value_t = 64 * 1024 * 1024)]
        audit_max_bytes: u64,
        /// How many rotated audit files to keep (0 = all).
        #[arg(long, default_value_t = 50)]
        audit_keep: usize,
    },
}

fn daemon() -> anyhow::Result<Daemon> {
    Ok(toml::from_str(include_str!("../daemon.toml"))?)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    // The daemon logs through `audit_log`, install and uninstall have no audit
    // log (or key) and log to stderr.
    match args {
        Args::Install => {
            daemon()?.install()?;
            if audit_log::provision_key(AUDIT_KEY.as_ref())? {
                println!("Audit log key written to {AUDIT_KEY}, back it up.");
            }
            println!(
                "Enable providers in /etc/ash-notify/config.toml, then: systemctl start ash-notify"
            );
        }
        Args::Uninstall => daemon()?.uninstall()?,
        Args::Start {
            socket,
            config,
            authd_user,
            audit_log,
            audit_max_bytes,
            audit_keep,
        } => {
            // Refuses to start over audit files that hold no valid chained entry.
            // From here on everything that uses `log` goes through the same logger.
            audit_log::init(&audit_log::Config {
                max_bytes: audit_max_bytes,
                keep: audit_keep,
                ..audit_log::Config::new(audit_log, "ash-notify")
            })?;
            let authd = User::from_name(&authd_user)?
                .ok_or_else(|| anyhow::anyhow!("no user '{authd_user}'"))?;

            let couriers = Couriers::from_config(&Config::load(&config)?)?;
            audit_log::audit!(
                AdminAction,
                Success,
                principal = "ash-notify",
                method = "ash-notify.start";
                version = env!("CARGO_PKG_VERSION")
            )?;

            let listener = bind(&socket, authd.gid)?;
            log::info!("listening on {}", socket.display());
            let server = Server::new(couriers, authd.uid.as_raw());
            tokio::select! {
                res = server.serve(listener) => res?,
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

/// Binds the socket for `authd`'s group only; the peer credentials are checked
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

#[cfg(test)]
mod tests {
    #[test]
    fn daemon_toml_parses() {
        super::daemon().expect("daemon.toml must match the `daemon` crate schema");
    }
}
