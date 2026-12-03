//! A fake HTTP server for the providers' tests.

use std::sync::{Arc, Mutex};

use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
};

/// The requests a fake server got, in order, as the text that arrived.
pub(crate) type Seen = Arc<Mutex<Vec<String>>>;

/// A server on a free local port that answers its n-th request with the n-th
/// of `replies` (status, JSON body) and records every request. A request after
/// the last reply is answered with the last one. Returns its URL.
pub(crate) async fn server(replies: Vec<(u16, &'static str)>) -> (String, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Seen::default();
    let record = seen.clone();
    tokio::spawn(async move {
        for n in 0.. {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let request = read_request(&mut stream).await;
            record.lock().unwrap().push(request);
            let (status, body) = replies[n.min(replies.len() - 1)];
            let reply = format!(
                "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(reply.as_bytes()).await;
        }
    });
    (url, seen)
}

/// One answer for every request.
pub(crate) async fn always(status: u16, body: &'static str) -> (String, Seen) {
    server(vec![(status, body)]).await
}

/// Reads until the headers and as many body bytes as `content-length` says.
async fn read_request(stream: &mut tokio::net::TcpStream) -> String {
    let mut buf = vec![0u8; 64 * 1024];
    let mut got = 0;
    loop {
        let n = stream.read(&mut buf[got..]).await.unwrap_or(0);
        got += n;
        let text = String::from_utf8_lossy(&buf[..got]).into_owned();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .and_then(|v| v.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            if body.len() >= length {
                return text;
            }
        }
        if n == 0 {
            return text;
        }
    }
}

/// The JSON body of a recorded request.
pub(crate) fn body(request: &str) -> serde_json::Value {
    let (_, body) = request.split_once("\r\n\r\n").expect("a body");
    serde_json::from_str(body).expect("a JSON body")
}
