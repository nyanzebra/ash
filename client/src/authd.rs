//! The request/response client for the authd TLS listener.
//!
//! Each request is one `api::Request`, encoded as `api::wire::Request`; the answer
//! is one `api::wire::Response`.

use std::time::Duration;

use anyhow::{Result, anyhow};
use broto::{Decode as _, Encode as _};
use futures_util::io::{AsyncReadExt as _, AsyncWriteExt as _, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, client::TlsStream};
use tokio_util::compat::{Compat, TokioAsyncReadCompatExt as _};

use crate::tls;

const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

type Stream = Compat<TlsStream<TcpStream>>;

pub struct Connection {
    reader: ReadHalf<Stream>,
    writer: WriteHalf<Stream>,
}

impl Connection {
    pub async fn open(addr: &str, connector: &TlsConnector) -> Result<Self> {
        let stream = tls::connect(addr, connector).await?;
        let (reader, writer) = stream.compat().split();
        Ok(Self { reader, writer })
    }

    /// Sends `request` and waits for the response.
    pub async fn call(&mut self, request: api::Request) -> Result<api::Response> {
        api::wire::Request::from(request)
            .encode(&mut self.writer)
            .await
            .map_err(|e| anyhow!("cannot send the request: {e:?}"))?;
        self.writer.flush().await?;
        let response =
            tokio::time::timeout(RESPONSE_TIMEOUT, api::wire::Response::decode(&mut self.reader))
                .await
                .map_err(|_| anyhow!("authd did not answer in time"))?
                .map_err(|e| anyhow!("cannot read the response: {e:?}"))?;
        Ok(api::Response::from(response))
    }
}

/// Turns an authd refusal into an error.
pub fn accepted<T>(result: std::result::Result<T, api::Reason>) -> Result<T> {
    result.map_err(|reason| anyhow!("authd refused the request: {}", String::from(reason)))
}

/// The response was not the kind that goes with the request. The content is
/// not shown, it may carry secrets.
pub fn unexpected() -> anyhow::Error {
    anyhow!("authd answered with an unexpected kind of response")
}
