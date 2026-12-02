use std::{io::BufReader, path::PathBuf, sync::Arc};

use clap::Parser;
use log::info;

use daemon::Daemon;
use rustls_pki_types::{PrivateKeyDer, pem::PemObject as _};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{self, RootCertStore, pki_types::CertificateDer, server::WebPkiClientVerifier},
};

mod authd;
mod config;
mod error;
mod identity;
mod privileged;
mod pty;
mod session;
mod watch;

use crate::{config::ServerConfig, error::Result};

/// The key of the audit log's hash chain, handed to the unit with
/// `LoadCredential=audit-key:...`.
const AUDIT_KEY: &str = "/etc/credstore/ashd.audit-key";

#[derive(Debug, clap::Parser)]
#[command(version, about = "ASH Daemon - Secure containerized shell server", long_about = None)]
enum Args {
    Install,
    Uninstall,
    Start {
        #[arg(short, long, default_value = "/etc/ash/config.toml")]
        config: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let matches = Args::parse();

    let daemon: Daemon = toml::from_str(include_str!("../daemon.toml"))?;

    match matches {
        Args::Install => {
            daemon.install()?;
            if audit_log::provision_key(AUDIT_KEY.as_ref())? {
                println!("Audit log key written to {AUDIT_KEY}, back it up.");
            }
            info!("Daemon installed successfully");
            info!("Start with: sudo systemctl start ashd");
        }
        Args::Uninstall => {
            daemon.uninstall()?;
            info!("Daemon uninstalled successfully");
        }
        Args::Start { config } => {
            let config: ServerConfig =
                toml::from_str(&std::fs::read_to_string(PathBuf::from(config))?)?;

            // Refuses to start over audit files that hold no valid chained entry.
            // From here on everything that uses `log` goes through the same logger.
            let logging = &config.logging;
            audit_log::init(&audit_log::Config {
                level: logging.level.parse()?,
                max_bytes: logging.audit_max_bytes,
                keep: logging.audit_keep,
                ..audit_log::Config::new(&logging.audit_log, "ashd")
            })?;
            info!("Starting ASH daemon...");

            let session = &config.session_server;
            let session_tls = build_tls_acceptor(
                &session.tls_cert_path,
                &session.tls_key_path,
                &session.ca_cert_path,
            )?;

            audit_log::audit!(
                AdminAction,
                Success,
                principal = "ashd",
                method = "ashd.start";
                version = env!("CARGO_PKG_VERSION")
            )?;
            let backends = &config.backends;
            let ctx = Arc::new(session::Context {
                authd: authd::Authd::new(&backends.authd_socket),
                priv_ash: privileged::AshPriv::new(&backends.priv_socket),
                recheck: std::time::Duration::from_secs(backends.recheck_secs.max(1)),
                grace: std::time::Duration::from_secs(backends.outage_grace_secs),
            });

            tokio::select! {
                res = session::run(
                    format!("{}:{}", session.bind_address, session.port),
                    session_tls,
                    session.max_connections,
                    ctx,
                ) => res?,
                () = shutdown() => info!("shutting down"),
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

/// Builds an acceptor that requires a client certificate chaining to
/// `ca_cert_path`.
fn build_tls_acceptor(
    cert_path: &PathBuf,
    key_path: &PathBuf,
    ca_cert_path: &PathBuf,
) -> Result<TlsAcceptor> {
    let certs = read_certs(cert_path)?;
    let key = read_key(key_path)?;

    let mut root_store = RootCertStore::empty();
    for ca_cert in read_certs(ca_cert_path)? {
        root_store.add(ca_cert)?;
    }

    let verifier = WebPkiClientVerifier::builder(Arc::new(root_store)).build()?;

    let config = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)?;

    Ok(TlsAcceptor::from(Arc::new(config)))
}

fn read_certs(path: &PathBuf) -> Result<Vec<CertificateDer<'static>>> {
    let cert_file = std::fs::File::open(path)?;
    let mut reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_reader_iter(&mut reader).collect::<std::result::Result<_, _>>()?;
    Ok(certs)
}

fn read_key(path: &PathBuf) -> Result<PrivateKeyDer<'static>> {
    let key_file = std::fs::File::open(path)?;
    let mut reader = BufReader::new(key_file);
    let key = PrivateKeyDer::from_pem_reader(&mut reader)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use daemon::*;

    #[test]
    fn daemon_toml_parses() {
        toml::from_str::<Daemon>(include_str!("../daemon.toml"))
            .expect("daemon.toml must match the `daemon` crate schema");
    }

    #[test]
    fn bootstrap_config_parses() {
        let daemon = toml::from_str::<toml::Table>(include_str!("../daemon.toml")).unwrap();
        let content = daemon["bootstrap"]["configs"][0]["content"]
            .as_str()
            .unwrap();
        toml::from_str::<crate::config::ServerConfig>(content)
            .expect("the seeded config must parse");
    }
}
