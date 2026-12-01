//! TCP HTTP header obfuscation server handler.
//!
//! Matches Xray's `transport/internet/headers/http` and V2Board / Shadowsocks HTTP obfs:
//! reads and validates the initial HTTP/1.x request head (up to 8192 bytes), preserves
//! any pipelined payload bytes, and lazily prepends an `HTTP/1.1 200 OK` response head
//! before the first server write.

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::async_stream::{AsyncPing, AsyncStream};
use crate::prepend_stream::PrependStream;
use crate::tcp::tcp_handler::{TcpServerHandler, TcpServerSetupResult};

const MAX_HEADER_BYTES: usize = 8192;

#[derive(Debug)]
pub struct TcpHttpObfsServerHandler {
    paths: Vec<String>,
    host: Option<String>,
    response_headers: BTreeMap<String, String>,
    inner: Box<dyn TcpServerHandler>,
}

impl TcpHttpObfsServerHandler {
    pub fn new(
        paths: Vec<String>,
        host: Option<String>,
        response_headers: BTreeMap<String, String>,
        inner: Box<dyn TcpServerHandler>,
    ) -> Self {
        Self {
            paths,
            host: host.map(|h| h.trim().to_string()).filter(|h| !h.is_empty()),
            response_headers,
            inner,
        }
    }

    fn build_response_head(&self) -> io::Result<Vec<u8>> {
        let mut head = String::from("HTTP/1.1 200 OK\r\n");
        let mut has_cache = false;
        let mut has_pragma = false;
        let mut has_conn = false;
        let mut seen = std::collections::HashSet::with_capacity(self.response_headers.len());
        for (k, v) in &self.response_headers {
            let name = http::header::HeaderName::from_bytes(k.as_bytes()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid TCP HTTP obfs response header name {k:?}"),
                )
            })?;
            if !seen.insert(name) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("duplicate TCP HTTP obfs response header {k:?}"),
                ));
            }
            http::HeaderValue::from_str(v).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid TCP HTTP obfs response header value for {k:?}"),
                )
            })?;
            let kl = k.to_ascii_lowercase();
            if kl == "cache-control" {
                has_cache = true;
            } else if kl == "pragma" {
                has_pragma = true;
            } else if kl == "connection" {
                has_conn = true;
            }
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        if !has_cache {
            head.push_str("Cache-Control: no-cache\r\n");
        }
        if !has_pragma {
            head.push_str("Pragma: no-cache\r\n");
        }
        if !has_conn {
            head.push_str("Connection: keep-alive\r\n");
        }
        head.push_str("\r\n");
        Ok(head.into_bytes())
    }
}

fn host_matches(expected: &str, actual: &str) -> bool {
    let Ok(exp) = expected.parse::<http::uri::Authority>() else {
        return expected.eq_ignore_ascii_case(actual);
    };
    let Ok(act) = actual.parse::<http::uri::Authority>() else {
        return false;
    };
    exp.host().eq_ignore_ascii_case(act.host())
}

async fn reject_http(stream: &mut Box<dyn AsyncStream>, status: &str) -> io::Error {
    let resp = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
    io::Error::new(io::ErrorKind::InvalidData, status.to_owned())
}

#[async_trait]
impl TcpServerHandler for TcpHttpObfsServerHandler {
    async fn setup_server_stream(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        let mut buf = Vec::with_capacity(1024);
        let mut tmp = [0u8; 1024];
        let header_end;
        loop {
            let n = server_stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF before HTTP header",
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                if pos + 4 > MAX_HEADER_BYTES {
                    return Err(reject_http(&mut server_stream, "400 Bad Request").await);
                }
                header_end = pos + 4;
                break;
            }
            if buf.len() > MAX_HEADER_BYTES {
                return Err(reject_http(&mut server_stream, "400 Bad Request").await);
            }
        }

        let Ok(head_str) = std::str::from_utf8(&buf[..header_end - 4]) else {
            return Err(reject_http(&mut server_stream, "400 Bad Request").await);
        };
        let mut lines = head_str.split("\r\n");
        let Some(req_line) = lines.next() else {
            return Err(reject_http(&mut server_stream, "400 Bad Request").await);
        };
        let mut req_parts = req_line.split_whitespace();
        let (Some(_method), Some(raw_target), Some(version), None) = (
            req_parts.next(),
            req_parts.next(),
            req_parts.next(),
            req_parts.next(),
        ) else {
            return Err(reject_http(&mut server_stream, "400 Bad Request").await);
        };
        if !version.starts_with("HTTP/1.") {
            return Err(reject_http(&mut server_stream, "400 Bad Request").await);
        }

        let mut req_host: Option<&str> = None;
        for line in lines {
            let Some((k, v)) = line.split_once(':') else {
                return Err(reject_http(&mut server_stream, "400 Bad Request").await);
            };
            if k.trim().eq_ignore_ascii_case("host") {
                req_host = Some(v.trim());
            }
        }

        if let Some(expected_host) = &self.host {
            let Some(actual_host) = req_host else {
                return Err(reject_http(&mut server_stream, "404 Not Found").await);
            };
            if !host_matches(expected_host, actual_host) {
                return Err(reject_http(&mut server_stream, "404 Not Found").await);
            }
        }

        if !self.paths.is_empty() {
            let req_path = raw_target.split_once('?').map_or(raw_target, |(p, _)| p);
            if !self.paths.iter().any(|p| p == req_path) {
                return Err(reject_http(&mut server_stream, "404 Not Found").await);
            }
        }

        let leftover = &buf[header_end..];
        let stream: Box<dyn AsyncStream> = if leftover.is_empty() {
            server_stream
        } else {
            Box::new(PrependStream::new(
                server_stream,
                Some(leftover.to_vec().into_boxed_slice()),
            ))
        };
        let head = self.build_response_head()?;
        let wrapped = Box::new(HttpObfsResponseStream::new(stream, head));
        self.inner.setup_server_stream(wrapped).await
    }
}

struct HttpObfsResponseStream {
    inner: Box<dyn AsyncStream>,
    header: Vec<u8>,
    header_pos: usize,
}

impl HttpObfsResponseStream {
    fn new(inner: Box<dyn AsyncStream>, header: Vec<u8>) -> Self {
        Self {
            inner,
            header,
            header_pos: 0,
        }
    }

    fn poll_write_pending_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.header_pos < self.header.len() {
            let n = ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.header[self.header_pos..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write HTTP obfs response header",
                )));
            }
            self.header_pos += n;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for HttpObfsResponseStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for HttpObfsResponseStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_write_pending_header(cx))?;
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.header_pos > 0 && this.header_pos < this.header.len() {
            ready!(this.poll_write_pending_header(cx))?;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl AsyncPing for HttpObfsResponseStream {
    fn supports_ping(&self) -> bool {
        self.inner.supports_ping()
    }

    fn poll_write_ping(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Pin::new(&mut self.get_mut().inner).poll_write_ping(cx)
    }
}

impl AsyncStream for HttpObfsResponseStream {
    fn local_addr(&self) -> Option<SocketAddr> {
        self.inner.local_addr()
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        self.inner.peer_addr()
    }

    fn flow(&self) -> Option<&Arc<crate::control::flows::FlowEntry>> {
        self.inner.flow()
    }

    fn preferred_write_size(&self) -> Option<std::num::NonZeroUsize> {
        self.inner.preferred_write_size()
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[derive(Debug)]
    struct EchoInner;

    #[async_trait]
    impl TcpServerHandler for EchoInner {
        async fn setup_server_stream(
            &self,
            mut stream: Box<dyn AsyncStream>,
        ) -> io::Result<TcpServerSetupResult> {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            stream.write_all(&b).await?;
            stream.flush().await?;
            Ok(TcpServerSetupResult::Session(Box::pin(async {})))
        }
    }

    #[tokio::test]
    async fn tcp_http_obfs_valid_path_host_and_rejects_mismatch() {
        let handler = TcpHttpObfsServerHandler::new(
            vec!["/obfs".to_string()],
            Some("obfs.example.com".to_string()),
            std::collections::BTreeMap::from([("X-Test".to_string(), "ok".to_string())]),
            Box::new(EchoInner),
        );

        // Valid request + trailing inner payload
        let (srv, mut cli) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move {
            handler.setup_server_stream(Box::new(srv)).await
        });
        cli.write_all(
            b"GET /obfs HTTP/1.1\r\nHost: OBFS.EXAMPLE.COM:8080\r\n\r\nPING",
        )
        .await
        .unwrap();
        let mut resp = vec![0u8; 256];
        let n = cli.read(&mut resp).await.unwrap();
        let s = String::from_utf8_lossy(&resp[..n]);
        assert!(s.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(s.contains("X-Test: ok\r\n"));
        assert!(s.ends_with("\r\n\r\nPING"));
        assert!(task.await.unwrap().is_ok());

        // Wrong path gets 404
        let handler2 = TcpHttpObfsServerHandler::new(
            vec!["/obfs".to_string()],
            None,
            std::collections::BTreeMap::new(),
            Box::new(EchoInner),
        );
        let (srv, mut cli) = tokio::io::duplex(1024);
        let task = tokio::spawn(async move {
            handler2.setup_server_stream(Box::new(srv)).await
        });
        cli.write_all(b"GET /wrong HTTP/1.1\r\nHost: a\r\n\r\n")
            .await
            .unwrap();
        let mut err_buf = vec![0u8; 128];
        let n = cli.read(&mut err_buf).await.unwrap();
        assert!(String::from_utf8_lossy(&err_buf[..n]).starts_with("HTTP/1.1 404 Not Found"));
        assert!(task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn tcp_http_obfs_rejects_invalid_and_duplicate_response_headers() {
        for bad_headers in [
            std::collections::BTreeMap::from([(
                "X-Resp".to_string(),
                "ok\r\nX-Injected: pwn".to_string(),
            )]),
            std::collections::BTreeMap::from([(String::new(), "ok".to_string())]),
            std::collections::BTreeMap::from([("bad name".to_string(), "ok".to_string())]),
            std::collections::BTreeMap::from([
                ("x-resp".to_string(), "v1".to_string()),
                ("X-Resp".to_string(), "v2".to_string()),
            ]),
        ] {
            let handler = TcpHttpObfsServerHandler::new(
                vec!["/obfs".to_string()],
                Some("obfs.example.com".to_string()),
                bad_headers,
                Box::new(EchoInner),
            );
            let (srv, mut cli) = tokio::io::duplex(4096);
            let task = tokio::spawn(async move {
                handler.setup_server_stream(Box::new(srv)).await
            });
            cli.write_all(b"GET /obfs HTTP/1.1\r\nHost: obfs.example.com\r\n\r\nPING")
                .await
                .unwrap();
            let mut buf = Vec::new();
            let _ = cli.read_to_end(&mut buf).await;
            assert!(
                buf.is_empty(),
                "must not write injected response headers on wire, got {:?}",
                String::from_utf8_lossy(&buf)
            );
            let res = task.await.unwrap();
            assert!(res.is_err());
            assert_eq!(res.err().unwrap().kind(), io::ErrorKind::InvalidInput);
        }
    }
}
