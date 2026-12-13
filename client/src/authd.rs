//! The request/response client for the authd TLS listener.
//!
//! Each request is one `api::Request`, encoded as `api::wire::Request`; the
//! answer is one `api::wire::Response`.

use std::time::Duration;

use anyhow::{Result, anyhow};
use broto::{Decode as _, Encode as _};
use futures_util::io::{AsyncReadExt as _, AsyncWriteExt as _, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, client::TlsStream};
use tokio_util::compat::{Compat, TokioAsyncReadCompatExt as _};

use ash_types::RequestId;
use broto_buff::Call;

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

    /// Sends `request` and waits for the response, with the id authd made up
    /// for the request.
    pub async fn send(&mut self, request: api::Request) -> Result<(RequestId, api::Response)> {
        api::wire::Request::from(request)
            .encode(&mut self.writer)
            .await
            .map_err(|e| anyhow!("cannot send the request: {e:?}"))?;
        self.writer.flush().await?;
        let response = tokio::time::timeout(
            RESPONSE_TIMEOUT,
            api::wire::Response::decode(&mut self.reader),
        )
        .await
        .map_err(|_| anyhow!("authd did not answer in time"))?
        .map_err(|e| anyhow!("cannot read the response: {e:?}"))?;
        Ok(response.into_parts())
    }

    /// Makes one call. A refusal is an error that carries the request id.
    pub async fn call<T>(&mut self, call: T) -> Result<T::Reply>
    where
        T: Call<Request = api::Request, Response = api::Response, Error = ash_types::Reason>,
    {
        let (request_id, response) = self.send(call.request()).await?;
        match T::reply(response).ok_or_else(unexpected)? {
            Ok(reply) => Ok(reply),
            Err(reason) => Err(refused(reason, request_id)),
        }
    }
}

/// An authd refusal as an error.
pub fn refused(reason: ash_types::Reason, request_id: RequestId) -> anyhow::Error {
    anyhow!(
        "authd refused the request: {} (request {request_id})",
        String::from(reason)
    )
}

/// The response was not the kind that goes with the request. The content is
/// not shown, it may carry secrets.
pub fn unexpected() -> anyhow::Error {
    anyhow!("authd answered with an unexpected kind of response")
}
