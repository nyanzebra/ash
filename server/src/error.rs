use api::{
    identity::x509,
    privileged::{Refusal, Response},
};
use tokio_rustls::rustls;

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("pem error: '{0}'")]
    Pem(#[from] rustls_pki_types::pem::Error),

    #[error("io err '{0}'")]
    Io(#[from] std::io::Error),

    #[error("terminal: {0}")]
    Terminal(#[from] pty_process::Error),

    #[error("tls configuration: {0}")]
    Tls(#[from] rustls::Error),

    #[error("client certificate verifier: {0}")]
    Verifier(#[from] rustls::server::VerifierBuilderError),

    #[error("TLS handshake timed out")]
    HandshakeTimeout,

    #[error("no client certificate provided")]
    NoClientCertificate,

    #[error("invalid client certificate: {0}")]
    Certificate(#[from] x509::Error),

    #[error("administrator certificates can not open sessions")]
    AdminCertificate,

    #[error("no hello")]
    HelloTimeout,

    #[error("bad hello: {0}")]
    BadHello(api::Error),

    #[error("unsupported protocol version {0}, this server speaks {version}", version = api::term::VERSION)]
    UnsupportedVersion(u8),

    #[error("expected hello")]
    ExpectedHello,

    #[error("{0}")]
    Denied(#[from] Denial),

    #[error("audit: {0}")]
    Audit(#[from] audit_log::Error),

    #[error("unable to open the session: {0}")]
    Open(#[from] OpenError),
}

/// Why an open session may not go on, or start. The text is shown to the
/// client.
#[derive(Copy, Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub(crate) enum Denial {
    #[error("certificate revoked")]
    Revoked,

    #[error("authd unreachable")]
    AuthdUnreachable,
}

/// Why `ash-priv` could not open a session.
#[derive(Debug, thiserror::Error)]
pub(crate) enum OpenError {
    #[error(transparent)]
    Ipc(#[from] ipc::Error),

    #[error("ash-priv refused: {0}")]
    Refused(Refusal),

    #[error("the answer came without the terminal")]
    MissingTerminal,

    #[error("unexpected answer from ash-priv: {0:?}")]
    Unexpected(Response),
}

pub(crate) type Result<T> = std::result::Result<T, Error>;
