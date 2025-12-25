use std::{
    fs,
    io::{self, BufReader, Write as _},
    path::PathBuf,
    sync::Arc,
};

use clap::Parser;
use log::{error, info};
use termion::raw::IntoRawMode;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        ClientConfig, RootCertStore,
        pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    },
};

mod error;
use error::Result;

use crate::error::Error;

#[derive(Parser)]
#[command(name = "ash")]
#[command(about = "Ash secure shell client with mTLS role-based authentication")]
struct Config {
    /// Server address to connect to (default: localhost:8443)
    #[arg(short, long, default_value = "localhost:8443")]
    address: String,
    /// Role to authenticate as (must match certificate CN)
    #[arg(short, long, required = true)]
    role: String,
    /// Path to client certificate file
    #[arg(long, required = true)]
    cert: PathBuf,
    /// Path to client private key file
    #[arg(long, required = true)]
    key: PathBuf,
    /// Path to CA certificate file
    #[arg(long, required = true)]
    ca_cert: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    let Config {
        address,
        role,
        cert,
        key,
        ca_cert,
    } = Config::parse();

    info!(
        "🔐 Connecting to ash daemon at {} as role '{}'",
        address, role
    );
    client(&address, &role, &cert, &key, &ca_cert).await
}

async fn client(
    addr: &str,
    role: &str,
    cert_path: &PathBuf,
    key_path: &PathBuf,
    ca_cert_path: &PathBuf,
) -> Result<()> {
    // Load client certificate and key
    println!("🔑 Loading client certificate and key...");
    let cert_chain = load_cert_chain(cert_path)?;
    let private_key = load_private_key(key_path)?;
    let ca_cert = load_ca_cert(ca_cert_path)?;

    // Set up TLS client configuration with client certificate
    let mut root_store = RootCertStore::empty();
    root_store.add(ca_cert)?;

    let client_config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_client_auth_cert(cert_chain, private_key)?;

    let connector = TlsConnector::from(Arc::new(client_config));

    println!("🌐 Connecting to {}...", addr);
    let stream = TcpStream::connect(addr).await?;

    // Extract hostname from address for TLS validation
    let hostname = addr
        .split(':')
        .next()
        .expect("Address must contain a hostname");
    let domain = ServerName::try_from(hostname.to_owned())?;

    let tls_stream = connector.connect(domain, stream).await?;

    println!(
        "✅ mTLS handshake successful - authenticated as role: {}",
        role
    );
    println!("🚀 Starting secure shell session...");

    transmit_tls(tls_stream).await?;

    Ok(())
}

fn load_cert_chain(cert_path: &PathBuf) -> Result<Vec<CertificateDer<'static>>> {
    let cert_file = fs::File::open(cert_path)?;
    let mut cert_reader = BufReader::new(cert_file);
    let cert_chain = rustls_pemfile::certs(&mut cert_reader).collect::<io::Result<Vec<_>>>()?;

    if cert_chain.is_empty() {
        return Err(Error::NoCertificateFound);
    }

    Ok(cert_chain)
}

fn load_private_key(key_path: &PathBuf) -> Result<PrivateKeyDer<'static>> {
    let key_file = fs::File::open(key_path)?;
    let mut key_reader = BufReader::new(key_file);

    rustls_pemfile::private_key(&mut key_reader)?.ok_or(Error::NoPrivateKeyFound)
}

fn load_ca_cert(ca_path: &PathBuf) -> Result<CertificateDer<'static>> {
    let ca_file = fs::File::open(ca_path)?;
    let mut ca_reader = BufReader::new(ca_file);
    let mut ca_certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut ca_reader).collect::<io::Result<Vec<_>>>()?;

    if ca_certs.is_empty() {
        return Err(Error::NoCaFound);
    }

    Ok(ca_certs.remove(0))
}

async fn transmit_tls(stream: tokio_rustls::client::TlsStream<TcpStream>) -> Result<()> {
    let (mut sock_read, mut sock_write) = tokio::io::split(stream);

    let _stdout = std::io::stdout().into_raw_mode()?;

    // Task to read from socket and write to stdout
    let socket_to_stdout = tokio::spawn(async move {
        let mut buffer = [0u8; 4096];
        let mut stdout = io::stdout();

        loop {
            match sock_read.read(&mut buffer).await {
                Ok(0) => {
                    error!("Server closed connection");
                    break;
                }
                Ok(n) => {
                    if stdout.write_all(&buffer[..n]).is_err() {
                        break;
                    }
                    let _ = stdout.flush();
                }
                Err(e) => {
                    error!("Socket read error: {e}");
                    break;
                }
            }
        }
    });

    // Task to read from stdin and write to socket
    let stdin_to_socket = tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let stdin = tokio::io::stdin();
        let mut stdin = tokio::io::BufReader::new(stdin);
        let mut buffer = [0u8; 1024];

        loop {
            match stdin.read(&mut buffer).await {
                Ok(0) => {
                    error!("Connection closed by client");
                    break;
                }
                Ok(n) => {
                    if let Err(e) = sock_write.write_all(&buffer[..n]).await {
                        error!("Socket write error: {e}");
                        break;
                    }
                }
                Err(e) => {
                    error!("Stdin read error: {e}");
                    break;
                }
            }
        }
    });

    // Wait for either task to complete
    tokio::select! {
        _ = socket_to_stdout => {},
        _ = stdin_to_socket => {},
    }

    println!("🔌 Connection closed");
    Ok(())
}

