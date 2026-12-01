//! HTTP/2 (`network: "http"` / `"h2"`) inbound transport server handler.

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;

use crate::async_stream::AsyncStream;
use crate::resolver::Resolver;
use crate::tcp::tcp_handler::{TcpServerHandler, TcpServerSetupResult};
use crate::tunnix::xff::{PeerOverrideStream, apply_trusted_x_forwarded_for};

#[derive(Debug)]
pub struct Http2StreamServerHandler {
    path: String,
    hosts: Vec<String>,
    headers: BTreeMap<String, String>,
    trusted_x_forwarded_for: Vec<String>,
    inner: Arc<dyn TcpServerHandler>,
    resolver: Arc<dyn Resolver>,
}

impl Http2StreamServerHandler {
    pub fn new(
        path: String,
        hosts: Vec<String>,
        headers: BTreeMap<String, String>,
        trusted_x_forwarded_for: Vec<String>,
        inner: Arc<dyn TcpServerHandler>,
        resolver: Arc<dyn Resolver>,
    ) -> Self {
        let mut normalized_path = path.trim().to_string();
        if normalized_path.is_empty() {
            normalized_path = "/".to_string();
        } else if !normalized_path.starts_with('/') {
            normalized_path.insert(0, '/');
        }
        Self {
            path: normalized_path,
            hosts: hosts
                .into_iter()
                .map(|h| h.trim().to_string())
                .filter(|h| !h.is_empty())
                .collect(),
            headers,
            trusted_x_forwarded_for,
            inner,
            resolver,
        }
    }

    fn path_matches(&self, req_path: &str) -> bool {
        if self.path == "/" {
            return req_path.starts_with('/');
        }
        let trimmed = self.path.trim_end_matches('/');
        req_path == trimmed
            || req_path == self.path
            || req_path.starts_with(&format!("{trimmed}/"))
    }

    fn host_matches(&self, request: &http::Request<h2::RecvStream>) -> bool {
        if self.hosts.is_empty() {
            return true;
        }
        let actual = request
            .uri()
            .authority()
            .map(|a| a.as_str())
            .or_else(|| request.headers().get(http::header::HOST).and_then(|v| v.to_str().ok()))
            .unwrap_or("");
        let Ok(actual_auth) = actual.parse::<http::uri::Authority>() else {
            return false;
        };
        self.hosts.iter().any(|expected| {
            expected
                .parse::<http::uri::Authority>()
                .is_ok_and(|exp| exp.host().eq_ignore_ascii_case(actual_auth.host()))
        })
    }

    async fn serve(self: Arc<Self>, stream: Box<dyn AsyncStream>) -> io::Result<()> {
        let peer = stream.peer_addr();
        let mut connection = tokio::time::timeout(
            Duration::from_secs(10),
            crate::http2::server_builder()
                .initial_window_size(crate::http2::STREAM_WINDOW)
                .initial_connection_window_size(crate::http2::CONNECTION_WINDOW)
                .handshake::<_, Bytes>(stream),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP/2 handshake timed out"))?
        .map_err(io::Error::other)?;

        let mut tasks = tokio::task::JoinSet::new();
        loop {
            let request = tokio::select! {
                request = connection.accept() => request,
                _ = tasks.join_next(), if !tasks.is_empty() => continue,
            };
            let Some(request) = request else {
                return Ok(());
            };
            let (request, mut respond) = request.map_err(io::Error::other)?;
            if !matches!(*request.method(), http::Method::PUT | http::Method::POST) {
                let mut response = http::Response::new(());
                *response.status_mut() = http::StatusCode::METHOD_NOT_ALLOWED;
                let _ = respond.send_response(response, true);
                continue;
            }
            if !self.path_matches(request.uri().path()) || !self.host_matches(&request) {
                let mut response = http::Response::new(());
                *response.status_mut() = http::StatusCode::NOT_FOUND;
                let _ = respond.send_response(response, true);
                continue;
            }
            let Some(permit) = crate::resources::try_stream() else {
                respond.send_reset(h2::Reason::REFUSED_STREAM);
                continue;
            };
            let effective_peer = apply_trusted_x_forwarded_for(
                request.headers(),
                &self.trusted_x_forwarded_for,
                peer,
            );
            let mut resp_builder = http::Response::builder().status(200);
            for (k, v) in &self.headers {
                if !matches!(
                    k.to_ascii_lowercase().as_str(),
                    "connection" | "keep-alive" | "transfer-encoding" | "upgrade" | "host"
                ) {
                    resp_builder = resp_builder.header(k.as_str(), v.as_str());
                }
            }
            let response = match resp_builder.body(()) {
                Ok(response) => response,
                Err(e) => {
                    respond.send_reset(h2::Reason::INTERNAL_ERROR);
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid HTTP/2 response header: {e}"),
                    ));
                }
            };
            let send = match respond.send_response(response, false) {
                Ok(send) => send,
                Err(_) => continue,
            };
            let body = request.into_body();
            let this = self.clone();
            tasks.spawn(async move {
                let raw = PeerOverrideStream::new(
                    crate::http2::stream::H2MultiStream::new(send, body),
                    effective_peer,
                );
                let meter = crate::tunnix::ConnMeter::new(effective_peer);
                let stream = crate::tunnix::MeteredStream::new(raw, meter.clone());
                let result = crate::tunnix::meter::scope(
                    meter,
                    crate::tcp::tcp_server::process_stream_with_permit(
                        stream,
                        this.inner.clone(),
                        this.resolver.clone(),
                        permit,
                        Duration::from_secs(60),
                    ),
                )
                .await;
                if let Err(e) = result {
                    log::debug!("HTTP/2 inbound stream ended: {e}");
                }
            });
        }
    }
}

#[async_trait]
impl TcpServerHandler for Http2StreamServerHandler {
    async fn setup_server_stream(
        &self,
        stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        let this = Arc::new(Self {
            path: self.path.clone(),
            hosts: self.hosts.clone(),
            headers: self.headers.clone(),
            trusted_x_forwarded_for: self.trusted_x_forwarded_for.clone(),
            inner: self.inner.clone(),
            resolver: self.resolver.clone(),
        });
        Ok(TcpServerSetupResult::Session(Box::pin(async move {
            if let Err(e) = this.serve(stream).await {
                log::debug!("HTTP/2 inbound connection ended: {e}");
            }
        })))
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[derive(Debug)]
    struct InnerEcho;

    #[async_trait]
    impl TcpServerHandler for InnerEcho {
        async fn setup_server_stream(
            &self,
            mut stream: Box<dyn AsyncStream>,
        ) -> io::Result<TcpServerSetupResult> {
            assert_eq!(
                stream.peer_addr(),
                Some("203.0.113.88:55555".parse().unwrap())
            );
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await?;
            stream.write_all(&buf).await?;
            stream.flush().await?;
            stream.shutdown().await?;
            Ok(TcpServerSetupResult::Session(Box::pin(async {})))
        }
    }

    #[tokio::test]
    async fn http2_inbound_tunnels_bidi_stream_and_rejects_wrong_path() {
        let handler = Http2StreamServerHandler::new(
            "/h2path".to_string(),
            vec!["h2.example.com".to_string()],
            std::collections::BTreeMap::new(),
            vec!["127.0.0.1".to_string()],
            Arc::new(InnerEcho),
            Arc::new(crate::resolver::NativeResolver::new()),
        );
        let trusted_peer: SocketAddr = "127.0.0.1:55555".parse().unwrap();
        let (srv, cli) = tokio::io::duplex(16384);
        let srv_wrapped = Box::new(crate::tunnix::xff::PeerOverrideStream::new(
            Box::new(srv),
            Some(trusted_peer),
        ));
        let srv_task = tokio::spawn(async move {
            let res = handler.setup_server_stream(srv_wrapped).await.unwrap();
            if let TcpServerSetupResult::Session(fut) = res {
                fut.await;
            }
        });

        let (mut send_req, conn) = h2::client::handshake(cli).await.unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        // 1. Valid PUT matching path & host + XFF
        let req = http::Request::builder()
            .method("PUT")
            .uri("https://h2.example.com/h2path")
            .header("x-forwarded-for", "203.0.113.88")
            .body(())
            .unwrap();
        let (resp_fut, mut send_body) = send_req.send_request(req, false).unwrap();
        send_body.send_data(bytes::Bytes::from_static(b"HELLO"), true).unwrap();
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);
        let mut body = resp.into_body();
        let chunk = body.data().await.unwrap().unwrap();
        assert_eq!(&chunk[..], b"HELLO");

        // 2. Wrong path returns 404
        let bad_req = http::Request::builder()
            .method("PUT")
            .uri("https://h2.example.com/wrong")
            .body(())
            .unwrap();
        let (bad_fut, _) = send_req.send_request(bad_req, true).unwrap();
        let bad_resp = bad_fut.await.unwrap();
        assert_eq!(bad_resp.status(), http::StatusCode::NOT_FOUND);

        drop(send_req);
        conn_task.abort();
        srv_task.abort();
    }

    #[tokio::test]
    async fn http2_inbound_invalid_headers_return_error_without_panic() {
        for bad_headers in [
            std::collections::BTreeMap::from([(String::new(), "v".to_string())]),
            std::collections::BTreeMap::from([("bad name".to_string(), "v".to_string())]),
            std::collections::BTreeMap::from([("X-Bad".to_string(), "a\r\nb".to_string())]),
        ] {
            let handler = Arc::new(Http2StreamServerHandler::new(
                "/h2path".to_string(),
                vec!["h2.example.com".to_string()],
                bad_headers,
                vec![],
                Arc::new(InnerEcho),
                Arc::new(crate::resolver::NativeResolver::new()),
            ));
            let (srv, cli) = tokio::io::duplex(16384);
            let srv_task = tokio::spawn(async move { handler.serve(Box::new(srv)).await });

            let (mut send_req, conn) = h2::client::handshake(cli).await.unwrap();
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });

            let req = http::Request::builder()
                .method("PUT")
                .uri("https://h2.example.com/h2path")
                .body(())
                .unwrap();
            let (resp_fut, _send_body) = send_req.send_request(req, false).unwrap();
            assert!(resp_fut.await.is_err());

            let srv_result = srv_task.await.expect("serve task must not panic");
            assert!(
                srv_result.is_err(),
                "invalid response headers must return io::Error"
            );
            assert_eq!(srv_result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
            conn_task.abort();
        }
    }
}
