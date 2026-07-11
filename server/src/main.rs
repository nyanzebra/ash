use std::{io::BufReader, path::PathBuf, sync::Arc};

use clap::Parser;
use log::info;

use daemon::Daemon;
use rustls_pki_types::{PrivateKeyDer, pem::PemObject as _};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{self, RootCertStore, pki_types::CertificateDer, server::WebPkiClientVerifier},
};

// mod cgroup;
mod auth;
mod config;
mod error;
mod sandbox;
mod server;
mod session;

use crate::{
    config::ServerConfig,
    error::{Error, Result},
};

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

    println!("{:?}", toml::to_string(&daemon));

    match matches {
        Args::Install => {
            daemon.install()?;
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
            info!("Starting ASH daemon...");

            let auth_tls = build_tls_acceptor(
                &config.auth_server.tls_cert_path,
                &config.auth_server.tls_key_path,
                None,
            )?;

            let session_tls = build_tls_acceptor(
                &config.session_server.tls_cert_path,
                &config.session_server.tls_key_path,
                Some(&config.session_server.ca_cert_path),
            )?;

            tokio::spawn(async move {
                auth::run(
                    format!(
                        "{}:{}",
                        config.auth_server.bind_address, config.auth_server.port
                    ),
                    auth_tls,
                )
                .await
            });
            session::run(
                format!(
                    "{}:{}",
                    config.session_server.bind_address, config.session_server.port
                ),
                session_tls,
            )
            .await?;
        }
    }

    Ok(())
}

fn build_tls_acceptor(
    cert_path: &PathBuf,
    key_path: &PathBuf,
    ca_cert_path: Option<&PathBuf>,
) -> Result<TlsAcceptor> {
    let certs = read_certs(cert_path)?;

    // Load server private key
    let key = read_key(key_path)?;

    let config = if let Some(ca_path) = ca_cert_path {
        // mTLS — verify client certs against this CA
        let ca_certs = read_certs(ca_path)?;

        let mut root_store = RootCertStore::empty();
        for ca_cert in ca_certs {
            root_store
                .add(ca_cert)
                .map_err(|err| Error::Config(err.to_string()))?;
        }

        let verifier = WebPkiClientVerifier::builder(Arc::new(root_store))
            .build()
            .map_err(|err| Error::Config(err.to_string()))?;

        rustls::ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|err| Error::Config(err.to_string()))?
    } else {
        // TLS only — no client cert
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|err| Error::Config(err.to_string()))?
    };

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
    fn example() {
        let daemon: Daemon = toml::from_str(include_str!("../daemon.toml")).unwrap();

        println!("{:?}", toml::to_string(&daemon));
    }
}
