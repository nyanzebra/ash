use std::marker::Send;

use log::{error, info};
use proto::{Decode as _, Encode as _};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, ToSocketAddrs, UnixStream},
};
use tokio_rustls::TlsAcceptor;

pub(crate) async fn run<'a, A>(addr: A, acceptor: TlsAcceptor) -> anyhow::Result<()>
where
    A: ToSocketAddrs,
{
    let listener = TcpListener::bind(addr).await?;

    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let stream = acceptor.accept(stream).await?;

        let (stream_read, stream_write) = tokio::io::split(stream);

        tokio::spawn(async move {
            info!("auth: client connected from {peer_addr}");

            handle(stream_read, stream_write).await
        });
    }
}

async fn handle<R, S>(mut client_read: R, mut client_write: S) -> anyhow::Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    S: AsyncWrite + Unpin + Send + 'static,
{
    let socket = UnixStream::connect("/run/ash-auth/authd.sock").await?;
    let (mut auth_read, mut auth_write) = tokio::io::split(socket);

    let (tx, rx) = tokio::sync::oneshot::channel::<proto::Response>();

    tokio::spawn(async move {
        if let Ok(request) = proto::Request::decode(&mut client_read)
            .await
            .inspect_err(|err| error!("failed to decode auth request due to: '{err}'"))
        {
            _ = request
                .encode(&mut auth_write)
                .await
                .inspect_err(|err| error!("failed to encode auth request: '{err}'"));
            match proto::Response::decode(&mut auth_read).await {
                Ok(response) => {
                    let correlation_id = response.correlation_id();
                    _ = tx.send(response).inspect_err(|_err| {
                        error!("failed to dispatch auth response for '{correlation_id:?}'",)
                    });
                }
                Err(err) => log::warn!("failed to decode auth response: '{err}'"),
            }
        }
    });

    tokio::spawn(async move {
        if let Ok(response) = rx.await {
            _ = response
                .encode(&mut client_write)
                .await
                .inspect_err(|err| error!("failed to encode auth response: '{err}'"));
        }
    });

    Ok(())
}
