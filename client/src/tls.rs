//! TLS client plumbing shared by enrol, connect and admin.

use std::{net::Ipv6Addr, sync::Arc, time::Duration};

use anyhow::{Context as _, Result, anyhow, bail};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject as _};
use tokio::net::TcpStream;
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{ClientConfig, RootCertStore},
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// A certificate chain (leaf first) and the private key of its leaf.
#[derive(Debug)]
pub struct Identity {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

/// Splits `host:port` or `[v6]:port` into the host (brackets removed) and port.
pub fn split_host_port(addr: &str) -> Result<(&str, u16)> {
    let (host, port) = if let Some(rest) = addr.strip_prefix('[') {
        let (host, rest) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("missing `]` in address `{addr}`"))?;
        let port = rest
            .strip_prefix(':')
            .ok_or_else(|| anyhow!("address `{addr}` must be `[host]:port`"))?;
        if host.parse::<Ipv6Addr>().is_err() {
            bail!("`[{host}]` in `{addr}` is not an IPv6 address");
        }
        (host, port)
    } else {
        let (host, port) = addr
            .rsplit_once(':')
            .ok_or_else(|| anyhow!("address `{addr}` must be `host:port`"))?;
        if host.contains(':') {
            bail!("IPv6 address in `{addr}` must be written in brackets, like `[::1]:2222`");
        }
        (host, port)
    };
    if host.is_empty() {
        bail!("address `{addr}` has no host");
    }
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| anyhow!("address `{addr}` has an invalid port"))?;
    Ok((host, port))
}

/// The name to verify the server certificate against (also the SNI).
pub fn server_name(host: &str) -> Result<ServerName<'static>> {
    ServerName::try_from(host.to_owned()).map_err(|e| anyhow!("invalid server name `{host}`: {e}"))
}

/// All certificates in `pem`, at least one.
pub fn certs_from_pem(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| anyhow!("malformed certificate PEM: {e}"))?;
    if certs.is_empty() {
        bail!("no certificate found");
    }
    Ok(certs)
}

pub fn key_from_pem(pem: &[u8]) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_slice(pem).map_err(|e| anyhow!("malformed private key PEM: {e}"))
}

/// A trust store with every certificate of `pem`.
pub fn roots_from_pem(pem: &[u8]) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for cert in certs_from_pem(pem)? {
        roots
            .add(cert)
            .map_err(|e| anyhow!("unusable root certificate: {e}"))?;
    }
    Ok(roots)
}

/// A connector that trusts only `roots`, presenting `identity` if given.
pub fn connector(roots: RootCertStore, identity: Option<Identity>) -> Result<TlsConnector> {
    let builder = ClientConfig::builder().with_root_certificates(roots);
    let config = match identity {
        Some(Identity { chain, key }) => builder
            .with_client_auth_cert(chain, key)
            .context("certificate and key do not form a usable identity")?,
        None => builder.with_no_client_auth(),
    };
    Ok(TlsConnector::from(Arc::new(config)))
}

/// Opens a TCP connection to `addr` and completes the TLS handshake.
pub async fn connect(addr: &str, connector: &TlsConnector) -> Result<TlsStream<TcpStream>> {
    let (host, port) = split_host_port(addr)?;
    let name = server_name(host)?;
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| anyhow!("timed out connecting to {addr}"))?
        .with_context(|| format!("cannot connect to {addr}"))?;
    tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(name, tcp))
        .await
        .map_err(|_| anyhow!("timed out during the TLS handshake with {addr}"))?
        .with_context(|| format!("TLS handshake with {addr} failed"))
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, KeyPair};

    use super::*;

    #[test]
    fn host_port_forms() {
        assert_eq!(
            split_host_port("example.com:22").unwrap(),
            ("example.com", 22)
        );
        assert_eq!(
            split_host_port("10.0.0.1:2222").unwrap(),
            ("10.0.0.1", 2222)
        );
        assert_eq!(split_host_port("[::1]:2222").unwrap(), ("::1", 2222));
        assert_eq!(
            split_host_port("[2001:db8::7]:65535").unwrap(),
            ("2001:db8::7", 65535)
        );
    }

    #[test]
    fn host_port_rejections() {
        for bad in [
            "",
            "host",
            ":22",
            "host:",
            "host:0",
            "host:65536",
            "host:x",
            "::1:2222",
            "[::1]",
            "[::1]2222",
            "[::1:2222",
            "[host]:22",
            "[]:22",
            "a:b:22",
        ] {
            assert!(split_host_port(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn server_names() {
        assert!(matches!(
            server_name("::1").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(matches!(
            server_name("127.0.0.1").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(matches!(
            server_name("example.com").unwrap(),
            ServerName::DnsName(_)
        ));
        assert!(server_name("not a name").is_err());
        assert!(server_name("").is_err());
    }

    fn pem() -> String {
        let key = KeyPair::generate().unwrap();
        CertificateParams::new(vec![])
            .unwrap()
            .self_signed(&key)
            .unwrap()
            .pem()
    }

    #[test]
    fn trusts_every_certificate_and_rejects_empty() {
        let two = format!("{}{}", pem(), pem());
        assert_eq!(roots_from_pem(two.as_bytes()).unwrap().len(), 2);
        assert!(roots_from_pem(b"").is_err());
        assert!(roots_from_pem(b"nothing here\n").is_err());
        assert!(
            certs_from_pem(b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n")
                .is_err()
        );
    }
}
