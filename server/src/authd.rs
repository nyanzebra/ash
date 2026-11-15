//! Asking authd whether a certificate is still good.

use std::{path::PathBuf, time::Duration};

use api::{AccountId, CorrelationId, Request, Response, session, session::SessionId};
use broto::{Decode as _, Encode as _};
use futures_util::io::AsyncReadExt as _;
use tokio::{net::UnixStream, time::timeout};
use tokio_util::compat::TokioAsyncReadCompatExt as _;

use crate::watch::Check;

/// A check that takes longer than this counts as authd being unreachable.
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub(crate) struct Authd {
    socket: PathBuf,
}

impl Authd {
    pub(crate) fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    /// Whether the certificate of `session_id` for `account_id` is live. Any
    /// failure to get an answer is [`Check::Unreachable`], never `Live`.
    pub(crate) async fn check(&self, account_id: AccountId, session_id: SessionId) -> Check {
        match timeout(TIMEOUT, self.sessions(account_id)).await {
            Ok(Ok(sessions)) if sessions.iter().any(|s| s.id == session_id) => Check::Live,
            Ok(Ok(_)) => Check::Revoked,
            Ok(Err(err)) => {
                log::warn!("authd check failed: {err}");
                Check::Unreachable
            }
            Err(_) => {
                log::warn!("authd check timed out");
                Check::Unreachable
            }
        }
    }

    async fn sessions(&self, account_id: AccountId) -> anyhow::Result<Vec<session::Session>> {
        let stream = UnixStream::connect(&self.socket).await?;
        let (mut reader, mut writer) = stream.compat().split();
        let request = Request::Session(session::Request::Get(session::Get {
            correlation_id: CorrelationId::generate(),
            account_id,
        }));
        api::wire::Request::from(request)
            .encode(&mut writer)
            .await?;
        match Response::from(api::wire::Response::decode(&mut reader).await?) {
            Response::Session(session::Response::GetAck(session::GetAck { result, .. })) => result
                .map_err(|reason| anyhow::anyhow!("authd refused: {}", reason.as_ref() as &str)),
            other => anyhow::bail!("unexpected answer from authd: {other:?}"),
        }
    }
}
