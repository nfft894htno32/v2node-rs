use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce as AesNonce};
use anyhow::{Context, Result, bail};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Prk, Salt};
use aws_lc_rs::hmac as aws_hmac;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL_NOPAD;
use bytes::{Buf, Bytes, BytesMut};
use chacha20poly1305::ChaCha20Poly1305;
use futures_util::{Sink, Stream};
use hmac::{Hmac, Mac};
use prost::encoding::{decode_varint, encode_varint};
use rand::RngExt as _;
use rustls::pki_types::ServerName;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer as _;

use super::{BoxStream, DEFAULT_IO_TIMEOUT, PrefixedStream, build_tls_config};
use crate::fixtures::{x25519, x25519_base};

type HmacSha256 = Hmac<Sha256>;

// ============================================================================
// 1. TCP HTTP Header Obfuscation & HTTPUpgrade
// ============================================================================

/// Reads until `\r\n\r\n` from `stream` with timeout, verifies `expected_status` substring
/// in the status line, and returns `(header_bytes, leftover_body_bytes)`.
pub async fn read_http_head<S: AsyncRead + Unpin>(
    stream: &mut S,
    expected_status: &str,
    timeout: Duration,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    let header_end = tokio::time::timeout(timeout, async {
        loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(pos);
            }
            if buf.len() > 16 * 1024 {
                bail!("HTTP response header exceeded 16 KiB");
            }
            let n = stream.read(&mut tmp).await.context("read HTTP header")?;
            if n == 0 {
                bail!("EOF before end of HTTP response header");
            }
            buf.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .with_context(|| format!("timed out waiting for HTTP response header ({timeout:?})"))??;

    let head = buf[..header_end + 4].to_vec();
    let trailing = buf[header_end + 4..].to_vec();
    let head_str = String::from_utf8_lossy(&head);
    let first_line = head_str.lines().next().unwrap_or("");
    if !first_line.contains(expected_status) {
        bail!("unexpected HTTP status line: {first_line:?} (expected {expected_status:?})");
    }
    Ok((head, trailing))
}

/// Stream wrapper for TCP with HTTP/1.1 header obfuscation (`header.type = "http"`).
/// Sends the HTTP GET request prefix before the first write and strips the server's
/// `HTTP/1.1 200 ... \r\n\r\n` response header lazily on first read without losing trailing bytes.
pub struct TcpHttpObfsStream {
    inner: BoxStream,
    pending_req: Vec<u8>,
    req_sent: usize,
    resp_stripped: bool,
    resp_hdr_buf: Vec<u8>,
    trailing: Vec<u8>,
    trailing_pos: usize,
}

impl TcpHttpObfsStream {
    pub fn new(inner: BoxStream, host: &str, path: &str) -> Self {
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\nPragma: no-cache\r\n\r\n"
        );
        Self {
            inner,
            pending_req: req.into_bytes(),
            req_sent: 0,
            resp_stripped: false,
            resp_hdr_buf: Vec::new(),
            trailing: Vec::new(),
            trailing_pos: 0,
        }
    }
}

impl AsyncRead for TcpHttpObfsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.trailing_pos < self.trailing.len() {
            let avail = &self.trailing[self.trailing_pos..];
            let take = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..take]);
            self.trailing_pos += take;
            return Poll::Ready(Ok(()));
        }
        if self.resp_stripped {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }

        loop {
            let mut tmp = [0u8; 1024];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    self.resp_hdr_buf.extend_from_slice(filled);
                    if let Some(pos) = self.resp_hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let first_line = String::from_utf8_lossy(&self.resp_hdr_buf[..pos])
                            .lines()
                            .next()
                            .unwrap_or("")
                            .to_string();
                        if !first_line.contains("200") {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unexpected TCP HTTP obfs response: {first_line}"),
                            )));
                        }
                        self.trailing = self.resp_hdr_buf[pos + 4..].to_vec();
                        self.trailing_pos = 0;
                        self.resp_hdr_buf.clear();
                        self.resp_stripped = true;
                        if self.trailing_pos < self.trailing.len() {
                            let avail = &self.trailing[self.trailing_pos..];
                            let take = avail.len().min(buf.remaining());
                            buf.put_slice(&avail[..take]);
                            self.trailing_pos += take;
                            return Poll::Ready(Ok(()));
                        }
                        return Pin::new(&mut self.inner).poll_read(cx, buf);
                    }
                    if self.resp_hdr_buf.len() > 16 * 1024 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "TCP HTTP obfs response header exceeded 16 KiB",
                        )));
                    }
                }
            }
        }
    }
}

impl AsyncWrite for TcpHttpObfsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Self {
            inner,
            pending_req,
            req_sent,
            ..
        } = self.get_mut();
        while *req_sent < pending_req.len() {
            let mut combined = Vec::with_capacity(pending_req.len() - *req_sent + buf.len());
            combined.extend_from_slice(&pending_req[*req_sent..]);
            combined.extend_from_slice(buf);
            let n = match Pin::new(&mut *inner).poll_write(cx, &combined) {
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            if n == 0 {
                return Poll::Ready(Ok(0));
            }
            let rem_hdr = pending_req.len() - *req_sent;
            if n <= rem_hdr {
                *req_sent += n;
                continue;
            } else {
                *req_sent = pending_req.len();
                return Poll::Ready(Ok(n - rem_hdr));
            }
        }
        Pin::new(&mut *inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let Self {
            inner,
            pending_req,
            req_sent,
            ..
        } = self.get_mut();
        while *req_sent < pending_req.len() {
            let n = match Pin::new(&mut *inner).poll_write(cx, &pending_req[*req_sent..]) {
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to flush TCP HTTP obfs header",
                )));
            }
            *req_sent += n;
        }
        Pin::new(&mut *inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub fn wrap_tcp_http_obfs(stream: BoxStream, host: &str, path: &str) -> BoxStream {
    let norm_path = if path.is_empty() { "/" } else { path };
    Box::new(TcpHttpObfsStream::new(stream, host, norm_path))
}

/// Performs an HTTPUpgrade (`Connection: Upgrade`, `Upgrade: websocket`) handshake over `stream`.
pub async fn connect_httpupgrade(
    mut stream: BoxStream,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> Result<BoxStream> {
    let norm_path = if path.is_empty() { "/" } else { path };
    let mut req = format!(
        "GET {norm_path} HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
    );
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("host")
            && !k.eq_ignore_ascii_case("connection")
            && !k.eq_ignore_ascii_case("upgrade")
        {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    req.push_str("\r\n");

    tokio::time::timeout(DEFAULT_IO_TIMEOUT, async {
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .context("timed out writing HTTPUpgrade request")??;

    let (_head, trailing) = read_http_head(&mut stream, "101", DEFAULT_IO_TIMEOUT).await?;
    Ok(Box::new(PrefixedStream::new(trailing, stream)))
}

// ============================================================================
// 2. WebSocket (`ws`)
// ============================================================================

struct WsStreamAdapter {
    ws: WebSocketStream<BoxStream>,
    read_buf: BytesMut,
    eof: bool,
}

impl AsyncRead for WsStreamAdapter {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let take = self.read_buf.len().min(buf.remaining());
            buf.put_slice(&self.read_buf.split_to(take));
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }

        loop {
            match Pin::new(&mut self.ws).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e)));
                }
                Poll::Ready(Some(Ok(msg))) => match msg {
                    Message::Binary(data) => {
                        if data.is_empty() {
                            continue;
                        }
                        self.read_buf.extend_from_slice(&data);
                        let take = self.read_buf.len().min(buf.remaining());
                        buf.put_slice(&self.read_buf.split_to(take));
                        return Poll::Ready(Ok(()));
                    }
                    Message::Text(text) => {
                        if text.is_empty() {
                            continue;
                        }
                        self.read_buf.extend_from_slice(text.as_bytes());
                        let take = self.read_buf.len().min(buf.remaining());
                        buf.put_slice(&self.read_buf.split_to(take));
                        return Poll::Ready(Ok(()));
                    }
                    Message::Close(_) => {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => continue,
                },
            }
        }
    }
}

impl AsyncWrite for WsStreamAdapter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.ws).poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e)));
            }
            Poll::Ready(Ok(())) => {}
        }
        let msg = Message::Binary(Bytes::copy_from_slice(buf));
        if let Err(e) = Pin::new(&mut self.ws).start_send(msg) {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e)));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws)
            .poll_flush(cx)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws)
            .poll_close(cx)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    }
}

pub async fn connect_ws(
    stream: BoxStream,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> Result<BoxStream> {
    let norm_path = if path.is_empty() { "/" } else { path };
    let uri = format!("ws://{host}{norm_path}");
    let mut builder = http::Request::builder()
        .method("GET")
        .uri(&uri)
        .header("Host", host)
        .header("Upgrade", "websocket")
        .header("Connection", "Upgrade")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Sec-WebSocket-Version", "13");

    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("host")
            && !k.eq_ignore_ascii_case("upgrade")
            && !k.eq_ignore_ascii_case("connection")
            && !k.eq_ignore_ascii_case("sec-websocket-key")
            && !k.eq_ignore_ascii_case("sec-websocket-version")
        {
            builder = builder.header(*k, *v);
        }
    }
    let req = builder.body(()).context("build WebSocket HTTP request")?;
    let (ws, _resp) = tokio::time::timeout(DEFAULT_IO_TIMEOUT, tokio_tungstenite::client_async(req, stream))
        .await
        .context("timed out during WebSocket handshake")?
        .context("WebSocket handshake failed")?;

    Ok(Box::new(WsStreamAdapter {
        ws,
        read_buf: BytesMut::new(),
        eof: false,
    }))
}

// ============================================================================
// 3. HTTP/2 (`network: "http"`) & gRPC (`grpc`)
// ============================================================================

struct H2ByteStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    read_buf: BytesMut,
    eof: bool,
    _driver: tokio::task::JoinHandle<()>,
}

impl AsyncRead for H2ByteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let take = self.read_buf.len().min(buf.remaining());
            buf.put_slice(&self.read_buf.split_to(take));
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }

        loop {
            match Pin::new(&mut self.recv).poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e)));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    let len = chunk.len();
                    if len == 0 {
                        continue;
                    }
                    let _ = self.recv.flow_control().release_capacity(len);
                    self.read_buf.extend_from_slice(&chunk);
                    let take = self.read_buf.len().min(buf.remaining());
                    buf.put_slice(&self.read_buf.split_to(take));
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for H2ByteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.send.reserve_capacity(buf.len());
        match self.send.poll_capacity(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(None) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "h2 send stream closed",
                )));
            }
            Poll::Ready(Some(Err(e))) => {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e)));
            }
            Poll::Ready(Some(Ok(cap))) => {
                let n = cap.min(buf.len());
                self.send
                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

pub async fn connect_h2(
    stream: BoxStream,
    authority: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> Result<BoxStream> {
    let norm_path = if path.is_empty() { "/" } else { path };
    let (mut send_req, conn) = tokio::time::timeout(DEFAULT_IO_TIMEOUT, h2::client::handshake(stream))
        .await
        .context("timed out during H2 handshake")?
        .context("H2 handshake failed")?;

    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });

    let uri = format!("https://{authority}{norm_path}");
    let mut builder = http::Request::builder()
        .method("PUT")
        .uri(&uri)
        .header("host", authority);
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("host") {
            builder = builder.header(*k, *v);
        }
    }
    let req = builder.body(()).context("build H2 request")?;

    tokio::time::timeout(DEFAULT_IO_TIMEOUT, send_req.clone().ready())
        .await
        .context("timed out waiting for H2 send_req ready")?
        .context("H2 send_req ready error")?;
    let (resp_fut, send_stream) = send_req.send_request(req, false).context("send H2 request")?;
    let resp = tokio::time::timeout(DEFAULT_IO_TIMEOUT, resp_fut)
        .await
        .context("timed out awaiting H2 response headers")?
        .context("H2 response error")?;
    if !resp.status().is_success() {
        bail!("H2 transport returned non-success status {}", resp.status());
    }
    let recv_stream = resp.into_body();
    Ok(Box::new(H2ByteStream {
        send: send_stream,
        recv: recv_stream,
        read_buf: BytesMut::new(),
        eof: false,
        _driver: driver,
    }))
}

/// Encodes payload bytes as a 5-byte gRPC frame containing protobuf `Hunk`/`MultiHunk` (`bytes data = 1`).
pub fn encode_grpc_hunk(data: &[u8], multi_mode: bool) -> Vec<u8> {
    let mut pb = Vec::with_capacity(data.len() + 16);
    if multi_mode && data.len() > 1 {
        let mid = data.len() / 2;
        for chunk in [&data[..mid], &data[mid..]] {
            pb.push(0x0a);
            encode_varint(chunk.len() as u64, &mut pb);
            pb.extend_from_slice(chunk);
        }
    } else {
        pb.push(0x0a);
        encode_varint(data.len() as u64, &mut pb);
        pb.extend_from_slice(data);
    }
    let mut frame = Vec::with_capacity(5 + pb.len());
    frame.push(0x00); // uncompressed
    frame.extend_from_slice(&(pb.len() as u32).to_be_bytes());
    frame.extend_from_slice(&pb);
    frame
}

/// Decodes as many complete gRPC+protobuf `Hunk`/`MultiHunk` frames from `src` as available.
pub fn decode_grpc_hunk_frames(src: &mut BytesMut) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while src.len() >= 5 {
        let compressed = src[0];
        if compressed != 0 {
            bail!("unsupported compressed gRPC flag: {compressed}");
        }
        let frame_len = u32::from_be_bytes([src[1], src[2], src[3], src[4]]) as usize;
        if src.len() < 5 + frame_len {
            break;
        }
        src.advance(5);
        let pb = src.split_to(frame_len);
        let mut slice: &[u8] = &pb;
        while !slice.is_empty() {
            let key = decode_varint(&mut slice).context("decode protobuf key")?;
            let wire_type = (key & 0x07) as u8;
            let field_num = key >> 3;
            if wire_type != 2 {
                bail!("unexpected protobuf wire type {wire_type} on field {field_num}");
            }
            let len = decode_varint(&mut slice).context("decode protobuf len")? as usize;
            if slice.len() < len {
                bail!("truncated protobuf hunk payload");
            }
            if field_num == 1 {
                out.extend_from_slice(&slice[..len]);
            }
            slice = &slice[len..];
        }
    }
    Ok(out)
}

struct GrpcStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    raw_in: BytesMut,
    decoded_in: BytesMut,
    multi_mode: bool,
    eof: bool,
    _driver: tokio::task::JoinHandle<()>,
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.decoded_in.is_empty() {
            let take = self.decoded_in.len().min(buf.remaining());
            buf.put_slice(&self.decoded_in.split_to(take));
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }

        loop {
            match Pin::new(&mut self.recv).poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e)));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    let len = chunk.len();
                    if len == 0 {
                        continue;
                    }
                    let _ = self.recv.flow_control().release_capacity(len);
                    self.raw_in.extend_from_slice(&chunk);
                    let mut raw = std::mem::take(&mut self.raw_in);
                    let parsed = decode_grpc_hunk_frames(&mut raw);
                    self.raw_in = raw;
                    match parsed {
                        Ok(bytes) if !bytes.is_empty() => {
                            self.decoded_in.extend_from_slice(&bytes);
                            let take = self.decoded_in.len().min(buf.remaining());
                            buf.put_slice(&self.decoded_in.split_to(take));
                            return Poll::Ready(Ok(()));
                        }
                        Ok(_) => continue,
                        Err(e) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("{e:#}"),
                            )));
                        }
                    }
                }
            }
        }
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let framed = encode_grpc_hunk(buf, self.multi_mode);
        self.send.reserve_capacity(framed.len());
        match self.send.poll_capacity(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(None) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "grpc h2 stream closed",
                )));
            }
            Poll::Ready(Some(Err(e))) => {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e)));
            }
            Poll::Ready(Some(Ok(cap))) => {
                if cap < framed.len() {
                    // Send a smaller slice whose framed size fits within `cap`.
                    let max_data = cap.saturating_sub(16).max(1).min(buf.len());
                    let small_frame = encode_grpc_hunk(&buf[..max_data], false);
                    self.send
                        .send_data(Bytes::from(small_frame), false)
                        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                    return Poll::Ready(Ok(max_data));
                }
                self.send
                    .send_data(Bytes::from(framed), false)
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                Poll::Ready(Ok(buf.len()))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

pub async fn connect_grpc(
    stream: BoxStream,
    authority: &str,
    service_name: &str,
    multi_mode: bool,
) -> Result<BoxStream> {
    let (mut send_req, conn) = tokio::time::timeout(DEFAULT_IO_TIMEOUT, h2::client::handshake(stream))
        .await
        .context("timed out during gRPC H2 handshake")?
        .context("gRPC H2 handshake failed")?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let method_name = if multi_mode { "TunMulti" } else { "Tun" };
    let svc = service_name.trim_matches('/');
    let uri = format!("https://{authority}/{svc}/{method_name}");
    let req = http::Request::builder()
        .method("POST")
        .uri(&uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", "grpc-rust/0.1")
        .body(())
        .context("build gRPC request")?;

    tokio::time::timeout(DEFAULT_IO_TIMEOUT, send_req.clone().ready())
        .await
        .context("timed out waiting for gRPC H2 ready")??;
    let (resp_fut, send_stream) = send_req.send_request(req, false).context("send gRPC request")?;
    let resp = tokio::time::timeout(DEFAULT_IO_TIMEOUT, resp_fut)
        .await
        .context("timed out awaiting gRPC response headers")??;
    if resp.status() != http::StatusCode::OK {
        bail!("gRPC server returned status {}", resp.status());
    }
    Ok(Box::new(GrpcStream {
        send: send_stream,
        recv: resp.into_body(),
        raw_in: BytesMut::new(),
        decoded_in: BytesMut::new(),
        multi_mode,
        eof: false,
        _driver: driver,
    }))
}

// ============================================================================
// 4. XHTTP / SplitHTTP (`xhttp` / `splithttp`)
// ============================================================================

#[derive(Debug, Clone)]
pub struct XhttpClientConfig {
    pub mode: String,
    pub path: String,
    pub host: String,
    pub headers: Vec<(String, String)>,
    pub x_padding_obfs_mode: bool,
    pub x_padding_len: usize,
    pub no_grpc_header: bool,
    pub no_sse_header: bool,
}

impl Default for XhttpClientConfig {
    fn default() -> Self {
        Self {
            mode: "stream-one".to_string(),
            path: "/".to_string(),
            host: "localhost".to_string(),
            headers: Vec::new(),
            x_padding_obfs_mode: false,
            x_padding_len: 120,
            no_grpc_header: false,
            no_sse_header: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct XhttpResponseMeta {
    pub status: http::StatusCode,
    pub content_type: Option<String>,
    pub x_padding: Option<String>,
    pub headers: Vec<(String, String)>,
}

pub fn build_xhttp_request_parts(
    cfg: &XhttpClientConfig,
    suffix: &str,
) -> (String, Vec<(String, String)>) {
    let base = if cfg.path.is_empty() {
        "/"
    } else {
        cfg.path.as_str()
    };
    let clean_base = base.trim_end_matches('/');
    let full_path = if suffix.is_empty() {
        if clean_base.is_empty() {
            "/".to_string()
        } else {
            format!("{clean_base}/")
        }
    } else if clean_base.is_empty() {
        format!("/{}", suffix.trim_start_matches('/'))
    } else {
        format!("{clean_base}/{}", suffix.trim_start_matches('/'))
    };

    let mut hdrs = cfg.headers.clone();
    if cfg.x_padding_len > 0 {
        let pad = "X".repeat(cfg.x_padding_len);
        hdrs.push((
            "Referer".to_string(),
            format!("https://{}{full_path}?x_padding={pad}", cfg.host),
        ));
    }
    let uri = format!("https://{}{full_path}", cfg.host);
    (uri, hdrs)
}

pub fn build_xhttp_upload_parts(
    cfg: &XhttpClientConfig,
    suffix: &str,
    sequence: Option<u64>,
) -> (String, Vec<(String, String)>) {
    let (uri, mut hdrs) = build_xhttp_request_parts(cfg, suffix);
    if sequence.is_none() && !cfg.no_grpc_header {
        hdrs.retain(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
        hdrs.push(("content-type".to_string(), "application/grpc".to_string()));
    }
    (uri, hdrs)
}

struct SplitH2Stream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    read_buf: BytesMut,
    eof: bool,
    post_err: Option<Arc<std::sync::Mutex<Option<String>>>>,
    _drivers: Vec<tokio::task::JoinHandle<()>>,
}

impl SplitH2Stream {
    fn check_post_err(&self) -> io::Result<()> {
        if let Some(slot) = &self.post_err
            && let Some(msg) = slot.lock().unwrap().as_ref()
        {
            return Err(io::Error::new(io::ErrorKind::InvalidData, msg.clone()));
        }
        Ok(())
    }
}

impl AsyncRead for SplitH2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Err(e) = self.check_post_err() {
            return Poll::Ready(Err(e));
        }
        if !self.read_buf.is_empty() {
            let take = self.read_buf.len().min(buf.remaining());
            buf.put_slice(&self.read_buf.split_to(take));
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        loop {
            match Pin::new(&mut self.recv).poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e)));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    let len = chunk.len();
                    if len == 0 {
                        continue;
                    }
                    let _ = self.recv.flow_control().release_capacity(len);
                    self.read_buf.extend_from_slice(&chunk);
                    let take = self.read_buf.len().min(buf.remaining());
                    buf.put_slice(&self.read_buf.split_to(take));
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for SplitH2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Err(e) = self.check_post_err() {
            return Poll::Ready(Err(e));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.send.reserve_capacity(buf.len());
        match self.send.poll_capacity(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(None) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "xhttp uplink stream closed",
                )));
            }
            Poll::Ready(Some(Err(e))) => {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e)));
            }
            Poll::Ready(Some(Ok(cap))) => {
                let n = cap.min(buf.len());
                self.send
                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if let Err(e) = self.check_post_err() {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        if let Err(e) = self.check_post_err() {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(()))
    }
}

/// Connects XHTTP in `stream-one` or `stream-up` mode (optionally with separate `download_stream`).
pub async fn connect_xhttp_stream(
    uplink_stream: BoxStream,
    download_stream: Option<BoxStream>,
    cfg: &XhttpClientConfig,
) -> Result<(BoxStream, XhttpResponseMeta)> {
    let (mut up_req, up_conn) =
        tokio::time::timeout(DEFAULT_IO_TIMEOUT, h2::client::handshake(uplink_stream))
            .await
            .context("timed out during XHTTP uplink H2 handshake")?
            .context("XHTTP uplink H2 handshake failed")?;
    let up_driver = tokio::spawn(async move {
        let _ = up_conn.await;
    });

    if cfg.mode == "stream-one" {
        let (uri, hdrs) = build_xhttp_upload_parts(cfg, "", None);
        let mut builder = http::Request::builder().method("POST").uri(&uri);
        for (k, v) in hdrs {
            builder = builder.header(k, v);
        }
        let req = builder.body(()).context("build XHTTP stream-one request")?;
        tokio::time::timeout(DEFAULT_IO_TIMEOUT, up_req.clone().ready()).await??;
        let (resp_fut, send_stream) = up_req.send_request(req, false)?;
        let resp = tokio::time::timeout(DEFAULT_IO_TIMEOUT, resp_fut).await??;
        let meta = extract_xhttp_meta(&resp);
        if !resp.status().is_success() {
            bail!("XHTTP stream-one failed with HTTP {}", resp.status());
        }
        return Ok((
            Box::new(SplitH2Stream {
                send: send_stream,
                recv: resp.into_body(),
                read_buf: BytesMut::new(),
                eof: false,
                post_err: None,
                _drivers: vec![up_driver],
            }),
            meta,
        ));
    }

    // stream-up mode: GET /{session} for downlink + streaming POST /{session} for uplink
    let session_id = uuid::Uuid::new_v4().to_string();
    let mut drivers = vec![up_driver];
    let mut down_req = if let Some(ds) = download_stream {
        let (dr, dc) = tokio::time::timeout(DEFAULT_IO_TIMEOUT, h2::client::handshake(ds))
            .await
            .context("timed out during XHTTP downlink H2 handshake")?
            .context("XHTTP downlink H2 handshake failed")?;
        drivers.push(tokio::spawn(async move {
            let _ = dc.await;
        }));
        dr
    } else {
        up_req.clone()
    };

    let (get_uri, get_hdrs) = build_xhttp_request_parts(cfg, &session_id);
    let mut get_builder = http::Request::builder().method("GET").uri(&get_uri);
    for (k, v) in get_hdrs {
        get_builder = get_builder.header(k, v);
    }
    let get_req = get_builder.body(())?;
    tokio::time::timeout(DEFAULT_IO_TIMEOUT, down_req.clone().ready()).await??;
    let (get_resp_fut, _) = down_req.send_request(get_req, true)?;

    let (post_uri, post_hdrs) = build_xhttp_upload_parts(cfg, &session_id, None);
    let mut post_builder = http::Request::builder().method("POST").uri(&post_uri);
    for (k, v) in post_hdrs {
        post_builder = post_builder.header(k, v);
    }
    let post_req = post_builder.body(())?;
    tokio::time::timeout(DEFAULT_IO_TIMEOUT, up_req.clone().ready()).await??;
    let (post_resp_fut, send_stream) = up_req.send_request(post_req, false)?;

    let get_resp = tokio::time::timeout(DEFAULT_IO_TIMEOUT, get_resp_fut).await??;
    let meta = extract_xhttp_meta(&get_resp);
    if !get_resp.status().is_success() {
        bail!("XHTTP stream-up GET failed with HTTP {}", get_resp.status());
    }
    let post_err = Arc::new(std::sync::Mutex::new(None));
    let post_err_tx = post_err.clone();
    let post_resp_task = tokio::spawn(async move {
        match post_resp_fut.await {
            Ok(resp) => {
                let st = resp.status();
                if st.as_u16() >= 400 {
                    *post_err_tx.lock().unwrap() =
                        Some(format!("XHTTP stream-up POST failed with HTTP {st}"));
                }
            }
            Err(e) => {
                *post_err_tx.lock().unwrap() =
                    Some(format!("XHTTP stream-up POST response error: {e}"));
            }
        }
    });
    drivers.push(post_resp_task);
    tokio::task::yield_now().await;
    if let Some(msg) = post_err.lock().unwrap().as_ref() {
        bail!("{msg}");
    }

    Ok((
        Box::new(SplitH2Stream {
            send: send_stream,
            recv: get_resp.into_body(),
            read_buf: BytesMut::new(),
            eof: false,
            post_err: Some(post_err),
            _drivers: drivers,
        }),
        meta,
    ))
}

fn extract_xhttp_meta<T>(resp: &http::Response<T>) -> XhttpResponseMeta {
    let ct = resp
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let xp = resp
        .headers()
        .get("x-padding")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let headers = resp
        .headers()
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|s| (k.as_str().to_string(), s.to_string()))
        })
        .collect();
    XhttpResponseMeta {
        status: resp.status(),
        content_type: ct,
        x_padding: xp,
        headers,
    }
}

/// Interactive `packet-up` XHTTP client supporting explicit sequenced/out-of-order POST chunks.
pub struct XhttpPacketUpClient {
    up_req: h2::client::SendRequest<Bytes>,
    recv: h2::RecvStream,
    cfg: XhttpClientConfig,
    session_id: String,
    read_buf: BytesMut,
    pub meta: XhttpResponseMeta,
    _drivers: Vec<tokio::task::JoinHandle<()>>,
}

impl XhttpPacketUpClient {
    pub async fn connect(
        uplink_stream: BoxStream,
        download_stream: Option<BoxStream>,
        cfg: XhttpClientConfig,
    ) -> Result<Self> {
        let (up_req, up_conn) =
            tokio::time::timeout(DEFAULT_IO_TIMEOUT, h2::client::handshake(uplink_stream))
                .await
                .context("timed out during XHTTP packet-up uplink H2 handshake")??;
        let mut drivers = vec![tokio::spawn(async move {
            let _ = up_conn.await;
        })];

        let mut down_req = if let Some(ds) = download_stream {
            let (dr, dc) = tokio::time::timeout(DEFAULT_IO_TIMEOUT, h2::client::handshake(ds))
                .await
                .context("timed out during XHTTP packet-up downlink H2 handshake")??;
            drivers.push(tokio::spawn(async move {
                let _ = dc.await;
            }));
            dr
        } else {
            up_req.clone()
        };

        let session_id = uuid::Uuid::new_v4().to_string();
        let (get_uri, get_hdrs) = build_xhttp_request_parts(&cfg, &session_id);
        let mut builder = http::Request::builder().method("GET").uri(&get_uri);
        for (k, v) in get_hdrs {
            builder = builder.header(k, v);
        }
        let get_req = builder.body(())?;
        tokio::time::timeout(DEFAULT_IO_TIMEOUT, down_req.clone().ready()).await??;
        let (resp_fut, _) = down_req.send_request(get_req, true)?;
        let resp = tokio::time::timeout(DEFAULT_IO_TIMEOUT, resp_fut).await??;
        let meta = extract_xhttp_meta(&resp);
        if !resp.status().is_success() {
            bail!("XHTTP packet-up GET failed with HTTP {}", resp.status());
        }

        Ok(Self {
            up_req,
            recv: resp.into_body(),
            cfg,
            session_id,
            read_buf: BytesMut::new(),
            meta,
            _drivers: drivers,
        })
    }

    /// Sends a sequenced `packet-up` uplink chunk (`POST /{session}/{seq}`).
    /// Per the XHTTP wire contract, `packet-up` uploads (`sequence = Some(seq)`) never emit
    /// `content-type: application/grpc`, regardless of `cfg.no_grpc_header`.
    pub async fn post_chunk(&mut self, seq: u64, data: &[u8]) -> Result<http::StatusCode> {
        let suffix = format!("{}/{seq}", self.session_id);
        let (uri, hdrs) = build_xhttp_upload_parts(&self.cfg, &suffix, Some(seq));
        let mut builder = http::Request::builder()
            .method("POST")
            .uri(&uri)
            .header(http::header::CONTENT_LENGTH, data.len().to_string());
        for (k, v) in hdrs {
            builder = builder.header(k, v);
        }
        let req = builder.body(())?;
        tokio::time::timeout(DEFAULT_IO_TIMEOUT, self.up_req.clone().ready()).await??;
        let (resp_fut, mut send_stream) = self.up_req.send_request(req, data.is_empty())?;
        if !data.is_empty() {
            send_stream.send_data(Bytes::copy_from_slice(data), true)?;
        }
        let resp = tokio::time::timeout(DEFAULT_IO_TIMEOUT, resp_fut).await??;
        Ok(resp.status())
    }

    pub async fn read_exact_downlink(&mut self, len: usize) -> Result<Vec<u8>> {
        tokio::time::timeout(DEFAULT_IO_TIMEOUT, async {
            while self.read_buf.len() < len {
                match self.recv.data().await {
                    Some(Ok(chunk)) => {
                        let _ = self.recv.flow_control().release_capacity(chunk.len());
                        self.read_buf.extend_from_slice(&chunk);
                    }
                    Some(Err(e)) => bail!("XHTTP downlink error: {e}"),
                    None => bail!(
                        "XHTTP downlink EOF with {} of {} bytes",
                        self.read_buf.len(),
                        len
                    ),
                }
            }
            Ok(self.read_buf.split_to(len).to_vec())
        })
        .await
        .context("timed out reading XHTTP downlink")?
    }
}

// ============================================================================
// 5. TLS + ECH
// ============================================================================

pub async fn wrap_tls(
    stream: BoxStream,
    server_name: &str,
    ca_pem: Option<&str>,
    alpn: &[&[u8]],
    ech_config_b64: Option<&str>,
) -> Result<BoxStream> {
    let cfg = build_tls_config(ca_pem, alpn, ech_config_b64)?;
    let connector = TlsConnector::from(Arc::new(cfg));
    let sni = ServerName::try_from(server_name.to_string())
        .with_context(|| format!("invalid TLS server_name: {server_name}"))?;
    let tls = tokio::time::timeout(DEFAULT_IO_TIMEOUT, connector.connect(sni, stream))
        .await
        .context("timed out during TLS handshake")?
        .context("TLS handshake failed")?;
    Ok(Box::new(tls))
}

// ============================================================================
// 6. REALITY (TLS 1.3 ClientHello SessionId Auth + Full TLS 1.3 Stream)
// ============================================================================

#[derive(Debug, Clone)]
pub struct RealityParams {
    pub sni: String,
    pub server_pub_b64url: String,
    pub short_id_hex: String,
    pub valid_auth: bool,
    pub timestamp_override: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tls13Cipher {
    Aes128GcmSha256,
    ChaCha20Poly1305Sha256,
}

impl Tls13Cipher {
    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::ChaCha20Poly1305Sha256 => 32,
        }
    }
}

struct ExactLen(usize);
impl KeyType for ExactLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> Prk {
    Salt::new(HKDF_SHA256, salt).extract(ikm)
}

fn hkdf_expand_sha256(prk: &Prk, info: &[u8], len: usize) -> Result<Vec<u8>> {
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, ExactLen(len))
        .map_err(|_| anyhow::anyhow!("HKDF expand failed"))?;
    let mut out = vec![0u8; len];
    okm.fill(&mut out)
        .map_err(|_| anyhow::anyhow!("HKDF fill failed"))?;
    Ok(out)
}

fn hkdf_expand_label(secret: &[u8], label: &[u8], context: &[u8], len: usize) -> Result<Vec<u8>> {
    let full_label_len = 6 + label.len();
    let mut hkdf_label = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    hkdf_label.extend_from_slice(&(len as u16).to_be_bytes());
    hkdf_label.push(full_label_len as u8);
    hkdf_label.extend_from_slice(b"tls13 ");
    hkdf_label.extend_from_slice(label);
    hkdf_label.push(context.len() as u8);
    hkdf_label.extend_from_slice(context);

    let prk = Prk::new_less_safe(HKDF_SHA256, secret);
    hkdf_expand_sha256(&prk, &hkdf_label, len)
}

fn derive_secret(secret: &[u8], label: &[u8], transcript_hash: &[u8]) -> Result<Vec<u8>> {
    hkdf_expand_label(secret, label, transcript_hash, 32)
}

#[derive(Clone)]
struct TrafficKeys {
    cipher: Tls13Cipher,
    key: Vec<u8>,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficKeys {
    fn from_secret(cipher: Tls13Cipher, secret: &[u8]) -> Result<Self> {
        let key = hkdf_expand_label(secret, b"key", b"", cipher.key_len())?;
        let iv_vec = hkdf_expand_label(secret, b"iv", b"", 12)?;
        let iv: [u8; 12] = iv_vec.try_into().unwrap();
        Ok(Self {
            cipher,
            key,
            iv,
            seq: 0,
        })
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let mut nonce = self.iv;
        let seq_be = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_be[i];
        }
        self.seq += 1;
        nonce
    }

    fn encrypt_record(&mut self, inner_type: u8, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut inner = Vec::with_capacity(plaintext.len() + 1);
        inner.extend_from_slice(plaintext);
        inner.push(inner_type);

        let ct_len = inner.len() + 16;
        let aad = [
            0x17,
            0x03,
            0x03,
            ((ct_len >> 8) & 0xff) as u8,
            (ct_len & 0xff) as u8,
        ];
        let nonce = self.next_nonce();
        let ct = match self.cipher {
            Tls13Cipher::Aes128GcmSha256 => {
                let aead = Aes128Gcm::new_from_slice(&self.key)
                    .map_err(|e| anyhow::anyhow!("AES-128-GCM key error: {e}"))?;
                aead.encrypt(AesNonce::from_slice(&nonce), Payload { msg: &inner, aad: &aad })
                    .map_err(|e| anyhow::anyhow!("AES-128-GCM encrypt error: {e}"))?
            }
            Tls13Cipher::ChaCha20Poly1305Sha256 => {
                let aead = ChaCha20Poly1305::new_from_slice(&self.key)
                    .map_err(|e| anyhow::anyhow!("ChaCha20 key error: {e}"))?;
                aead.encrypt(
                    chacha20poly1305::Nonce::from_slice(&nonce),
                    Payload { msg: &inner, aad: &aad },
                )
                .map_err(|e| anyhow::anyhow!("ChaCha20 encrypt error: {e}"))?
            }
        };

        let mut rec = Vec::with_capacity(5 + ct.len());
        rec.extend_from_slice(&aad);
        rec.extend_from_slice(&ct);
        Ok(rec)
    }

    fn decrypt_record(&mut self, rec_header: [u8; 5], ciphertext: &[u8]) -> Result<(u8, Vec<u8>)> {
        let nonce = self.next_nonce();
        let mut plain = match self.cipher {
            Tls13Cipher::Aes128GcmSha256 => {
                let aead = Aes128Gcm::new_from_slice(&self.key)
                    .map_err(|e| anyhow::anyhow!("AES-128-GCM key error: {e}"))?;
                aead.decrypt(
                    AesNonce::from_slice(&nonce),
                    Payload {
                        msg: ciphertext,
                        aad: &rec_header,
                    },
                )
                .map_err(|e| anyhow::anyhow!("TLS 1.3 AES-GCM decrypt failed: {e}"))?
            }
            Tls13Cipher::ChaCha20Poly1305Sha256 => {
                let aead = ChaCha20Poly1305::new_from_slice(&self.key)
                    .map_err(|e| anyhow::anyhow!("ChaCha20 key error: {e}"))?;
                aead.decrypt(
                    chacha20poly1305::Nonce::from_slice(&nonce),
                    Payload {
                        msg: ciphertext,
                        aad: &rec_header,
                    },
                )
                .map_err(|e| anyhow::anyhow!("TLS 1.3 ChaCha20 decrypt failed: {e}"))?
            }
        };
        while plain.last() == Some(&0) {
            plain.pop();
        }
        let inner_type = plain
            .pop()
            .context("empty TLS 1.3 decrypted inner plaintext")?;
        Ok((inner_type, plain))
    }
}

/// Builds a TLS 1.3 `ClientHello` handshake message (without the 5-byte TLS record header)
/// with REALITY AES-128-GCM encrypted `SessionId`, returning `(handshake_bytes, eph_priv, random)`.
pub fn build_reality_client_hello(
    params: &RealityParams,
) -> Result<(Vec<u8>, [u8; 32], [u8; 32])> {
    build_reality_client_hello_with_alpn(params, &[])
}

/// Builds a REALITY TLS 1.3 `ClientHello` with optional ALPN (`0x0010`) extension protocols.
pub fn build_reality_client_hello_with_alpn(
    params: &RealityParams,
    alpn: &[&[u8]],
) -> Result<(Vec<u8>, [u8; 32], [u8; 32])> {
    let server_pub_vec = B64_URL_NOPAD
        .decode(params.server_pub_b64url.trim())
        .context("decode REALITY server_pub_b64url")?;
    let server_pub: [u8; 32] = server_pub_vec
        .try_into()
        .map_err(|_| anyhow::anyhow!("REALITY server public key must be 32 bytes"))?;

    let mut rng = rand::rng();
    let mut eph_priv = [0u8; 32];
    rng.fill(&mut eph_priv);
    eph_priv[0] &= 248;
    eph_priv[31] &= 127;
    eph_priv[31] |= 64;
    let eph_pub = x25519_base(&eph_priv);

    let mut random = [0u8; 32];
    rng.fill(&mut random);

    let mut exts = Vec::new();
    // 0x0000 server_name
    let sni_bytes = params.sni.as_bytes();
    let sni_list_len = 3 + sni_bytes.len();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&((2 + sni_list_len) as u16).to_be_bytes());
    exts.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    exts.push(0x00); // host_name
    exts.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni_bytes);

    // 0x0010 application_layer_protocol_negotiation (optional)
    if !alpn.is_empty() {
        let mut list_len: usize = 0;
        for proto in alpn {
            anyhow::ensure!(
                !proto.is_empty() && proto.len() <= u8::MAX as usize,
                "invalid ALPN protocol length {}",
                proto.len()
            );
            list_len += 1 + proto.len();
        }
        anyhow::ensure!(
            list_len <= u16::MAX as usize - 2,
            "ALPN extension list too large"
        );
        exts.extend_from_slice(&0x0010u16.to_be_bytes());
        exts.extend_from_slice(&((2 + list_len) as u16).to_be_bytes());
        exts.extend_from_slice(&(list_len as u16).to_be_bytes());
        for proto in alpn {
            exts.push(proto.len() as u8);
            exts.extend_from_slice(proto);
        }
    }

    // 0x002b supported_versions: TLS 1.3 (0x0304)
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&3u16.to_be_bytes());
    exts.extend_from_slice(&[2, 0x03, 0x04]);

    // 0x000a supported_groups: x25519 (0x001d)
    exts.extend_from_slice(&0x000au16.to_be_bytes());
    exts.extend_from_slice(&4u16.to_be_bytes());
    exts.extend_from_slice(&[0x00, 0x02, 0x00, 0x1d]);

    // 0x000d signature_algorithms
    let sig_algs: [u16; 4] = [0x0403, 0x0804, 0x0807, 0x0401];
    exts.extend_from_slice(&0x000du16.to_be_bytes());
    exts.extend_from_slice(&((2 + sig_algs.len() * 2) as u16).to_be_bytes());
    exts.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
    for alg in sig_algs {
        exts.extend_from_slice(&alg.to_be_bytes());
    }

    // 0x0033 key_share: x25519 (0x001d, 32 bytes)
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&38u16.to_be_bytes());
    exts.extend_from_slice(&36u16.to_be_bytes());
    exts.extend_from_slice(&0x001du16.to_be_bytes());
    exts.extend_from_slice(&32u16.to_be_bytes());
    exts.extend_from_slice(&eph_pub);

    let mut body = Vec::with_capacity(128 + exts.len());
    body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy_version
    body.extend_from_slice(&random);
    body.push(32); // session_id_len = 32
    let sid_offset_in_body = body.len();
    body.extend_from_slice(&[0u8; 32]); // zeroed SessionId for AAD
    body.extend_from_slice(&4u16.to_be_bytes()); // cipher_suites_len
    body.extend_from_slice(&[0x13, 0x01, 0x13, 0x03]); // TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256
    body.push(1); // compression_methods_len
    body.push(0x00);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(0x01); // ClientHello
    let body_len = body.len();
    handshake.push(((body_len >> 16) & 0xff) as u8);
    handshake.push(((body_len >> 8) & 0xff) as u8);
    handshake.push((body_len & 0xff) as u8);
    let sid_offset = 4 + sid_offset_in_body;
    handshake.extend_from_slice(&body);

    let shared = x25519(&eph_priv, &server_pub);
    let auth_prk = hkdf_extract_sha256(&random[..20], &shared);
    let auth_key = hkdf_expand_sha256(&auth_prk, b"REALITY", 32)?;

    let ts = params.timestamp_override.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0)
    });
    let sid_bytes = hex::decode(params.short_id_hex.trim()).unwrap_or_default();
    let mut sid_padded = [0u8; 8];
    let copy_len = sid_bytes.len().min(8);
    sid_padded[..copy_len].copy_from_slice(&sid_bytes[..copy_len]);

    let mut plain_sid = [0u8; 16];
    plain_sid[0] = 1; // protocol version major
    plain_sid[1] = 8; // minor
    plain_sid[2] = 0; // patch
    plain_sid[3] = 0;
    plain_sid[4..8].copy_from_slice(&ts.to_be_bytes());
    plain_sid[8..16].copy_from_slice(&sid_padded);

    let aead = Aes256Gcm::new_from_slice(&auth_key)
        .map_err(|e| anyhow::anyhow!("REALITY AES-256-GCM key error: {e}"))?;
    let mut enc_sid = aead
        .encrypt(
            AesNonce::from_slice(&random[20..32]),
            Payload {
                msg: &plain_sid,
                aad: &handshake,
            },
        )
        .map_err(|e| anyhow::anyhow!("REALITY SessionId encrypt error: {e}"))?;
    if !params.valid_auth {
        enc_sid[31] ^= 0xff;
    }
    handshake[sid_offset..sid_offset + 32].copy_from_slice(&enc_sid);

    Ok((handshake, eph_priv, random))
}

/// Server-side helper (for deterministic unit testing) decrypting a REALITY `ClientHello` `SessionId`.
pub fn decrypt_reality_session_id(
    client_hello_handshake: &[u8],
    server_priv: &[u8; 32],
) -> Result<[u8; 16]> {
    if client_hello_handshake.len() < 4 + 34 + 32 {
        bail!("ClientHello too short for REALITY");
    }
    let random = &client_hello_handshake[6..38];
    let sid_len = client_hello_handshake[38] as usize;
    if sid_len != 32 {
        bail!("unexpected ClientHello session_id length {sid_len}");
    }
    let enc_sid = &client_hello_handshake[39..71];

    // Parse extensions to locate key_share x25519 pubkey (0x0033 -> 0x001d)
    let cs_len = u16::from_be_bytes([client_hello_handshake[71], client_hello_handshake[72]]) as usize;
    let comp_off = 73 + cs_len;
    let comp_len = client_hello_handshake[comp_off] as usize;
    let exts_off = comp_off + 1 + comp_len;
    let exts_len = u16::from_be_bytes([
        client_hello_handshake[exts_off],
        client_hello_handshake[exts_off + 1],
    ]) as usize;
    let mut pos = exts_off + 2;
    let end = pos + exts_len;
    let mut client_pub: Option<[u8; 32]> = None;
    while pos + 4 <= end {
        let etype = u16::from_be_bytes([client_hello_handshake[pos], client_hello_handshake[pos + 1]]);
        let elen = u16::from_be_bytes([client_hello_handshake[pos + 2], client_hello_handshake[pos + 3]]) as usize;
        pos += 4;
        if etype == 0x0033 && elen >= 6 {
            let mut kpos = pos + 2;
            while kpos + 4 <= pos + elen {
                let grp = u16::from_be_bytes([client_hello_handshake[kpos], client_hello_handshake[kpos + 1]]);
                let klen = u16::from_be_bytes([client_hello_handshake[kpos + 2], client_hello_handshake[kpos + 3]]) as usize;
                kpos += 4;
                if grp == 0x001d && klen == 32 && kpos + 32 <= pos + elen {
                    client_pub = Some(client_hello_handshake[kpos..kpos + 32].try_into().unwrap());
                    break;
                }
                kpos += klen;
            }
        }
        pos += elen;
    }
    let cpub = client_pub.context("missing x25519 key_share in ClientHello")?;

    let mut aad = client_hello_handshake.to_vec();
    aad[39..71].fill(0);

    let shared = x25519(server_priv, &cpub);
    let auth_prk = hkdf_extract_sha256(&random[..20], &shared);
    let auth_key = hkdf_expand_sha256(&auth_prk, b"REALITY", 32)?;
    let aead = Aes256Gcm::new_from_slice(&auth_key)
        .map_err(|e| anyhow::anyhow!("AES-256-GCM key error: {e}"))?;
    let plain = aead
        .decrypt(
            AesNonce::from_slice(&random[20..32]),
            Payload {
                msg: enc_sid,
                aad: &aad,
            },
        )
        .map_err(|e| anyhow::anyhow!("REALITY SessionId auth decrypt failed: {e}"))?;
    Ok(plain.try_into().unwrap())
}

async fn read_tls_record<S: AsyncRead + Unpin>(
    stream: &mut S,
    timeout: Duration,
) -> Result<([u8; 5], Vec<u8>)> {
    tokio::time::timeout(timeout, async {
        let mut hdr = [0u8; 5];
        stream
            .read_exact(&mut hdr)
            .await
            .context("read TLS record header")?;
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if len > 18 * 1024 {
            bail!("TLS record exceeded 18 KiB: {len}");
        }
        let mut payload = vec![0u8; len];
        stream
            .read_exact(&mut payload)
            .await
            .context("read TLS record payload")?;
        Ok((hdr, payload))
    })
    .await
    .with_context(|| format!("timed out reading TLS record ({timeout:?})"))?
}

fn parse_server_hello(sh: &[u8]) -> Result<(Tls13Cipher, [u8; 32])> {
    if sh.len() < 4 + 34 + 4 || sh[0] != 0x02 {
        bail!("expected TLS ServerHello (0x02), got {:?}", sh.first());
    }
    let sid_len = sh[38] as usize;
    let cs_off = 39 + sid_len;
    if cs_off + 3 > sh.len() {
        bail!("truncated ServerHello");
    }
    let cs = u16::from_be_bytes([sh[cs_off], sh[cs_off + 1]]);
    let cipher = match cs {
        0x1301 => Tls13Cipher::Aes128GcmSha256,
        0x1303 => Tls13Cipher::ChaCha20Poly1305Sha256,
        other => bail!("unsupported TLS 1.3 cipher suite 0x{other:04x}"),
    };
    let exts_off = cs_off + 3;
    if exts_off + 2 > sh.len() {
        bail!("missing ServerHello extensions");
    }
    let exts_len = u16::from_be_bytes([sh[exts_off], sh[exts_off + 1]]) as usize;
    let mut pos = exts_off + 2;
    let end = (pos + exts_len).min(sh.len());
    let mut is_tls13 = false;
    let mut server_pub: Option<[u8; 32]> = None;

    while pos + 4 <= end {
        let etype = u16::from_be_bytes([sh[pos], sh[pos + 1]]);
        let elen = u16::from_be_bytes([sh[pos + 2], sh[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > end {
            break;
        }
        if etype == 0x002b && elen == 2 && sh[pos] == 0x03 && sh[pos + 1] == 0x04 {
            is_tls13 = true;
        } else if etype == 0x0033 && elen == 36 {
            let grp = u16::from_be_bytes([sh[pos], sh[pos + 1]]);
            let klen = u16::from_be_bytes([sh[pos + 2], sh[pos + 3]]) as usize;
            if grp == 0x001d && klen == 32 {
                server_pub = Some(sh[pos + 4..pos + 36].try_into().unwrap());
            }
        }
        pos += elen;
    }

    if !is_tls13 {
        bail!("ServerHello did not negotiate TLS 1.3");
    }
    let spub = server_pub.context("ServerHello missing x25519 key_share")?;
    Ok((cipher, spub))
}

fn parse_encrypted_extensions_alpn(msg: &[u8]) -> Option<Vec<u8>> {
    if msg.len() < 6 || msg[0] != 0x08 {
        return None;
    }
    let exts_len = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let mut pos = 6usize;
    let end = (pos + exts_len).min(msg.len());
    while pos + 4 <= end {
        let etype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let elen = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > end {
            break;
        }
        if etype == 0x0010 && elen >= 4 {
            let list_len = u16::from_be_bytes([msg[pos], msg[pos + 1]]) as usize;
            if 2 + list_len <= elen && list_len >= 2 {
                let proto_len = msg[pos + 2] as usize;
                if proto_len > 0 && 3 + proto_len <= 2 + list_len {
                    return Some(msg[pos + 3..pos + 3 + proto_len].to_vec());
                }
            }
        }
        pos += elen;
    }
    None
}

/// TLS 1.3 ApplicationData stream produced by [`connect_reality`] / [`connect_reality_with_alpn`].
pub struct RealityTlsStream {
    inner: BoxStream,
    peer_cert_der: Option<Vec<u8>>,
    peer_alpn: Option<Vec<u8>>,
    c_ap: TrafficKeys,
    s_ap: TrafficKeys,
    read_plain: VecDeque<u8>,
    pending_read: Vec<u8>,
    pending_write: Vec<u8>,
    write_pos: usize,
    read_raw: bool,
    write_raw: bool,
    eof: bool,
}

impl RealityTlsStream {
    pub fn peer_cert_der(&self) -> Option<&[u8]> {
        self.peer_cert_der.as_deref()
    }

    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.peer_alpn.as_deref()
    }

    /// Switches the read side of this REALITY stream to raw XTLS splice mode,
    /// preserving any already-decrypted plaintext followed by buffered wire bytes.
    pub fn start_raw_read(&mut self) {
        if !self.read_raw {
            if !self.pending_read.is_empty() {
                self.read_plain.extend(self.pending_read.drain(..));
            }
            self.read_raw = true;
        }
    }

    /// Switches the write side of this REALITY stream to raw XTLS splice mode.
    /// Any previously encrypted outer TLS bytes in `pending_write` are still
    /// flushed before raw writes are forwarded.
    pub fn start_raw_write(&mut self) {
        self.write_raw = true;
    }
}

impl AsyncRead for RealityTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_plain.is_empty() {
            let take = self.read_plain.len().min(buf.remaining());
            for _ in 0..take {
                if let Some(b) = self.read_plain.pop_front() {
                    buf.put_slice(&[b]);
                }
            }
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        if self.read_raw {
            let prev_len = buf.filled().len();
            match Pin::new(&mut self.inner).poll_read(cx, buf) {
                Poll::Ready(Ok(())) => {
                    if buf.filled().len() == prev_len {
                        self.eof = true;
                    }
                    return Poll::Ready(Ok(()));
                }
                other => return other,
            }
        }

        loop {
            while self.pending_read.len() < 5 {
                let mut tmp = [0u8; 4096];
                let mut rbuf = ReadBuf::new(&mut tmp);
                match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let filled = rbuf.filled();
                        if filled.is_empty() {
                            self.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        self.pending_read.extend_from_slice(filled);
                    }
                }
            }

            let rec_len = u16::from_be_bytes([self.pending_read[3], self.pending_read[4]]) as usize;
            while self.pending_read.len() < 5 + rec_len {
                let mut tmp = [0u8; 4096];
                let mut rbuf = ReadBuf::new(&mut tmp);
                match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let filled = rbuf.filled();
                        if filled.is_empty() {
                            self.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        self.pending_read.extend_from_slice(filled);
                    }
                }
            }

            let hdr: [u8; 5] = self.pending_read[..5].try_into().unwrap();
            let body = self.pending_read[5..5 + rec_len].to_vec();
            self.pending_read.drain(..5 + rec_len);

            if hdr[0] == 0x14 {
                continue; // ChangeCipherSpec
            }
            if hdr[0] == 0x15 {
                self.eof = true;
                return Poll::Ready(Ok(()));
            }
            if hdr[0] != 0x17 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected TLS 1.3 record type {}", hdr[0]),
                )));
            }
            match self.s_ap.decrypt_record(hdr, &body) {
                Ok((0x17, data)) => {
                    if data.is_empty() {
                        continue;
                    }
                    self.read_plain.extend(data);
                    let take = self.read_plain.len().min(buf.remaining());
                    for _ in 0..take {
                        if let Some(b) = self.read_plain.pop_front() {
                            buf.put_slice(&[b]);
                        }
                    }
                    return Poll::Ready(Ok(()));
                }
                Ok((0x16, _post_hs)) => continue, // NewSessionTicket etc.
                Ok((0x15, _alert)) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Ok((other, _)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected TLS 1.3 inner content type {other}"),
                    )));
                }
                Err(e) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{e:#}"),
                    )));
                }
            }
        }
    }
}

impl AsyncWrite for RealityTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Self {
            inner,
            c_ap,
            pending_write,
            write_pos,
            write_raw,
            ..
        } = self.get_mut();
        if *write_pos < pending_write.len() {
            while *write_pos < pending_write.len() {
                let n = match Pin::new(&mut *inner)
                    .poll_write(cx, &pending_write[*write_pos..])
                {
                    Poll::Ready(Ok(n)) => n,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                };
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS write zero",
                    )));
                }
                *write_pos += n;
            }
            pending_write.clear();
            *write_pos = 0;
        }
        if *write_raw {
            return Pin::new(&mut *inner).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk = &buf[..buf.len().min(16000)];
        let rec = c_ap
            .encrypt_record(0x17, chunk)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("{e:#}")))?;
        *pending_write = rec;
        *write_pos = 0;
        while *write_pos < pending_write.len() {
            match Pin::new(&mut *inner).poll_write(cx, &pending_write[*write_pos..]) {
                Poll::Ready(Ok(n)) => {
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "TLS write zero",
                        )));
                    }
                    *write_pos += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Ready(Ok(chunk.len())),
            }
        }
        pending_write.clear();
        *write_pos = 0;
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let Self {
            inner,
            pending_write,
            write_pos,
            ..
        } = self.get_mut();
        while *write_pos < pending_write.len() {
            let n = match Pin::new(&mut *inner).poll_write(cx, &pending_write[*write_pos..]) {
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "TLS flush write zero",
                )));
            }
            *write_pos += n;
        }
        pending_write.clear();
        *write_pos = 0;
        Pin::new(&mut *inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let Self {
            inner,
            c_ap,
            pending_write,
            write_pos,
            write_raw,
            ..
        } = self.get_mut();
        if !*write_raw
            && let Ok(alert) = c_ap.encrypt_record(0x15, &[1, 0])
        {
            pending_write.extend_from_slice(&alert);
        }
        while *write_pos < pending_write.len() {
            let n = match Pin::new(&mut *inner).poll_write(cx, &pending_write[*write_pos..]) {
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            if n == 0 {
                break;
            }
            *write_pos += n;
        }
        pending_write.clear();
        *write_pos = 0;
        Pin::new(&mut *inner).poll_shutdown(cx)
    }
}

/// Verifies a REALITY server's temporary Ed25519 certificate signature:
/// `HMAC-SHA512(auth_key, ed25519_pubkey)`.
pub fn verify_reality_auth_cert(cert_der: &[u8], auth_key: &[u8; 32]) -> Result<()> {
    let (remaining, cert) = X509Certificate::from_der(cert_der)
        .map_err(|e| anyhow::anyhow!("parse REALITY X.509 certificate: {e}"))?;
    if !remaining.is_empty() {
        bail!("trailing bytes in REALITY certificate");
    }
    let spki = cert.public_key();
    let pubkey_data: &[u8] = &spki.subject_public_key.data;
    if pubkey_data.len() != 32 || spki.algorithm.algorithm.to_id_string() != "1.3.101.112" {
        bail!("REALITY certificate public key is not Ed25519");
    }
    let signature: &[u8] = &cert.signature_value.data;
    if signature.len() != 64 {
        bail!(
            "REALITY certificate signature length {} != 64",
            signature.len()
        );
    }
    let key = aws_hmac::Key::new(aws_hmac::HMAC_SHA512, auth_key);
    aws_hmac::verify(&key, pubkey_data, signature)
        .map_err(|_| anyhow::anyhow!("REALITY certificate HMAC verification failed"))?;
    Ok(())
}

/// Performs a complete REALITY TLS 1.3 handshake over `stream`.
/// Does not enforce HMAC certificate verification so fallback-to-dest probes succeed.
pub async fn connect_reality(
    stream: BoxStream,
    params: &RealityParams,
) -> Result<RealityTlsStream> {
    connect_reality_inner(stream, params, &[], false).await
}

/// Performs a complete REALITY TLS 1.3 handshake over `stream`, verifying the server's
/// `HMAC-SHA512(auth_key, ed25519_pubkey)` certificate so fallback destinations fail closed.
pub async fn connect_reality_strict(
    stream: BoxStream,
    params: &RealityParams,
) -> Result<RealityTlsStream> {
    connect_reality_inner(stream, params, &[], true).await
}

/// Performs a complete REALITY TLS 1.3 handshake over `stream`, advertising optional ALPN protocols.
pub async fn connect_reality_with_alpn(
    stream: BoxStream,
    params: &RealityParams,
    alpn: &[&[u8]],
) -> Result<RealityTlsStream> {
    connect_reality_inner(stream, params, alpn, false).await
}

/// Strict variant of [`connect_reality_with_alpn`] enforcing REALITY certificate HMAC verification.
pub async fn connect_reality_strict_with_alpn(
    stream: BoxStream,
    params: &RealityParams,
    alpn: &[&[u8]],
) -> Result<RealityTlsStream> {
    connect_reality_inner(stream, params, alpn, true).await
}

async fn connect_reality_inner(
    mut stream: BoxStream,
    params: &RealityParams,
    alpn: &[&[u8]],
    verify_cert_hmac: bool,
) -> Result<RealityTlsStream> {
    let (ch_bytes, eph_priv, random) = build_reality_client_hello_with_alpn(params, alpn)?;
    let server_pub_vec = B64_URL_NOPAD
        .decode(params.server_pub_b64url.trim())
        .context("decode REALITY server_pub_b64url")?;
    let server_pub: [u8; 32] = server_pub_vec
        .try_into()
        .map_err(|_| anyhow::anyhow!("REALITY server public key must be 32 bytes"))?;
    let auth_shared = x25519(&eph_priv, &server_pub);
    let auth_prk = hkdf_extract_sha256(&random[..20], &auth_shared);
    let auth_key_vec = hkdf_expand_sha256(&auth_prk, b"REALITY", 32)?;
    let auth_key: [u8; 32] = auth_key_vec.try_into().unwrap();
    let mut rec = Vec::with_capacity(5 + ch_bytes.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(ch_bytes.len() as u16).to_be_bytes());
    rec.extend_from_slice(&ch_bytes);

    tokio::time::timeout(DEFAULT_IO_TIMEOUT, async {
        stream.write_all(&rec).await?;
        stream.flush().await
    })
    .await
    .context("timed out sending REALITY ClientHello")??;

    let (sh_hdr, sh_rec) = read_tls_record(&mut stream, DEFAULT_IO_TIMEOUT).await?;
    if sh_hdr[0] != 0x16 {
        bail!("expected TLS Handshake record (0x16), got 0x{:02x}", sh_hdr[0]);
    }
    let (cipher, server_pub) = parse_server_hello(&sh_rec)?;

    let mut transcript = Sha256::new();
    transcript.update(&ch_bytes);
    transcript.update(&sh_rec);
    let h1 = transcript.clone().finalize().to_vec();

    let ecdhe = x25519(&eph_priv, &server_pub);
    let empty_hash = Sha256::digest([]);
    let mut early_mac = <HmacSha256 as Mac>::new_from_slice(&[0u8; 32]).unwrap();
    early_mac.update(&[0u8; 32]);
    let early_secret_exact: [u8; 32] = early_mac.finalize().into_bytes().into();
    let derived_hs = derive_secret(&early_secret_exact, b"derived", &empty_hash)?;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&derived_hs).unwrap();
    mac.update(&ecdhe);
    let hs_secret: [u8; 32] = mac.finalize().into_bytes().into();

    let c_hs_secret = derive_secret(&hs_secret, b"c hs traffic", &h1)?;
    let s_hs_secret = derive_secret(&hs_secret, b"s hs traffic", &h1)?;
    let mut c_hs_keys = TrafficKeys::from_secret(cipher, &c_hs_secret)?;
    let mut s_hs_keys = TrafficKeys::from_secret(cipher, &s_hs_secret)?;

    let mut hs_buf = Vec::new();
    let mut server_finished_seen = false;
    let mut peer_cert_der = None;
    let mut peer_alpn = None;

    while !server_finished_seen {
        let (hdr, body) = read_tls_record(&mut stream, DEFAULT_IO_TIMEOUT).await?;
        if hdr[0] == 0x14 {
            continue; // ChangeCipherSpec
        }
        if hdr[0] == 0x15 {
            bail!("TLS alert received during REALITY handshake: {:?}", body);
        }
        if hdr[0] != 0x17 {
            bail!("unexpected record type 0x{:02x} during encrypted handshake", hdr[0]);
        }
        let (inner_type, plain) = s_hs_keys.decrypt_record(hdr, &body)?;
        if inner_type == 0x15 {
            bail!("encrypted TLS alert during REALITY handshake: {:?}", plain);
        }
        if inner_type != 0x16 {
            bail!("expected encrypted handshake inner type 0x16, got 0x{inner_type:02x}");
        }
        hs_buf.extend_from_slice(&plain);

        while hs_buf.len() >= 4 {
            let msg_type = hs_buf[0];
            let msg_len =
                ((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | (hs_buf[3] as usize);
            if hs_buf.len() < 4 + msg_len {
                break;
            }
            let full_msg = hs_buf[..4 + msg_len].to_vec();
            hs_buf.drain(..4 + msg_len);

            if msg_type == 0x08
                && let Some(selected) = parse_encrypted_extensions_alpn(&full_msg)
            {
                peer_alpn = Some(selected);
            }

            if msg_type == 0x0b && full_msg.len() > 11 {
                // Certificate: 1B ctx_len, 3B list_len, 3B cert_len, cert_der...
                let ctx_len = full_msg[4] as usize;
                let entry_off = 5 + ctx_len + 3;
                if entry_off + 3 <= full_msg.len() {
                    let cert_len = ((full_msg[entry_off] as usize) << 16)
                        | ((full_msg[entry_off + 1] as usize) << 8)
                        | (full_msg[entry_off + 2] as usize);
                    if entry_off + 3 + cert_len <= full_msg.len() {
                        peer_cert_der = Some(full_msg[entry_off + 3..entry_off + 3 + cert_len].to_vec());
                    }
                }
            }

            if msg_type == 0x14 {
                // Verify Server Finished HMAC
                let pre_fin_hash = transcript.clone().finalize().to_vec();
                let fin_key = hkdf_expand_label(&s_hs_secret, b"finished", b"", 32)?;
                let mut fmac = <HmacSha256 as Mac>::new_from_slice(&fin_key).unwrap();
                fmac.update(&pre_fin_hash);
                let expected_fin = fmac.finalize().into_bytes();
                if &full_msg[4..] != expected_fin.as_slice() {
                    bail!("REALITY server Finished MAC mismatch");
                }
                transcript.update(&full_msg);
                server_finished_seen = true;
                break;
            } else {
                transcript.update(&full_msg);
            }
        }
    }

    if verify_cert_hmac {
        let cert_der = peer_cert_der
            .as_deref()
            .context("REALITY server did not send Certificate message")?;
        verify_reality_auth_cert(cert_der, &auth_key)?;
    }

    let h_server_fin = transcript.finalize().to_vec();
    let derived_ms = derive_secret(&hs_secret, b"derived", &empty_hash)?;
    let mut ms_mac = <HmacSha256 as Mac>::new_from_slice(&derived_ms).unwrap();
    ms_mac.update(&[0u8; 32]);
    let master_secret: [u8; 32] = ms_mac.finalize().into_bytes().into();

    let c_ap_secret = derive_secret(&master_secret, b"c ap traffic", &h_server_fin)?;
    let s_ap_secret = derive_secret(&master_secret, b"s ap traffic", &h_server_fin)?;
    let c_ap = TrafficKeys::from_secret(cipher, &c_ap_secret)?;
    let s_ap = TrafficKeys::from_secret(cipher, &s_ap_secret)?;

    let c_fin_key = hkdf_expand_label(&c_hs_secret, b"finished", b"", 32)?;
    let mut cf_mac = <HmacSha256 as Mac>::new_from_slice(&c_fin_key).unwrap();
    cf_mac.update(&h_server_fin);
    let c_fin_verify = cf_mac.finalize().into_bytes();
    let mut c_fin_msg = Vec::with_capacity(36);
    c_fin_msg.extend_from_slice(&[0x14, 0x00, 0x00, 0x20]);
    c_fin_msg.extend_from_slice(&c_fin_verify);
    let c_fin_rec = c_hs_keys.encrypt_record(0x16, &c_fin_msg)?;

    let mut out_bytes = vec![0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
    out_bytes.extend_from_slice(&c_fin_rec);
    tokio::time::timeout(DEFAULT_IO_TIMEOUT, async {
        stream.write_all(&out_bytes).await?;
        stream.flush().await
    })
    .await
    .context("timed out sending REALITY Client Finished")??;

    Ok(RealityTlsStream {
        inner: stream,
        peer_cert_der,
        peer_alpn,
        c_ap,
        s_ap,
        read_plain: VecDeque::new(),
        pending_read: Vec::new(),
        pending_write: Vec::new(),
        write_pos: 0,
        read_raw: false,
        write_raw: false,
        eof: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{generate_ech_keypair, generate_reality_keypair};
    use tokio::io::duplex;

    #[tokio::test]
    async fn tcp_http_obfs_and_httpupgrade_strip_headers_preserve_trailing() {
        // 1. TCP HTTP obfs strips HTTP 200 header and preserves pipelined body
        let (client_io, mut server_io) = duplex(4096);
        let srv_task = tokio::spawn(async move {
            let mut req_buf = [0u8; 512];
            let n = server_io.read(&mut req_buf).await.unwrap();
            let req_str = std::str::from_utf8(&req_buf[..n]).unwrap();
            assert!(req_str.starts_with("GET /obfs HTTP/1.1\r\nHost: obfs.example\r\n"));
            assert!(req_str.contains("hello-req"));
            server_io
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\npipelined-body")
                .await
                .unwrap();
        });
        let mut obfs = wrap_tcp_http_obfs(Box::new(client_io), "obfs.example", "/obfs");
        obfs.write_all(b"hello-req").await.unwrap();
        obfs.flush().await.unwrap();
        let mut got = [0u8; 14];
        obfs.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"pipelined-body");
        srv_task.await.unwrap();

        // 2. HTTPUpgrade strips 101 Switching Protocols and preserves trailing payload
        let (client_io, mut server_io) = duplex(4096);
        let srv_task = tokio::spawn(async move {
            let mut req_buf = [0u8; 512];
            let n = server_io.read(&mut req_buf).await.unwrap();
            let req_str = std::str::from_utf8(&req_buf[..n]).unwrap();
            assert!(req_str.contains("Upgrade: websocket"));
            assert!(req_str.contains("X-Custom: abc"));
            server_io
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\ntrailing-bytes",
                )
                .await
                .unwrap();
        });
        let mut upg = connect_httpupgrade(
            Box::new(client_io),
            "upg.example",
            "/ws-upg",
            &[("X-Custom", "abc")],
        )
        .await
        .unwrap();
        let mut got2 = [0u8; 14];
        upg.read_exact(&mut got2).await.unwrap();
        assert_eq!(&got2, b"trailing-bytes");
        srv_task.await.unwrap();
    }

    #[test]
    fn grpc_hunk_multihunk_wire_framing_roundtrip() {
        let f1 = encode_grpc_hunk(b"grpc-payload-one", false);
        assert_eq!(f1[0], 0x00);
        let pb_len = u32::from_be_bytes([f1[1], f1[2], f1[3], f1[4]]) as usize;
        assert_eq!(pb_len + 5, f1.len());
        assert_eq!(f1[5], 0x0a);

        let f2 = encode_grpc_hunk(b"multi-chunk-payload", true);
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&f1);
        buf.extend_from_slice(&f2);
        let decoded = decode_grpc_hunk_frames(&mut buf).unwrap();
        assert_eq!(&decoded, b"grpc-payload-onemulti-chunk-payload");
        assert!(buf.is_empty());
    }

    #[test]
    fn xhttp_padding_and_packet_up_url_encoding() {
        let mut cfg = XhttpClientConfig {
            mode: "packet-up".to_string(),
            path: "/xhttp/".to_string(),
            host: "cdn.example.test".to_string(),
            headers: vec![("X-App".to_string(), "v2".to_string())],
            x_padding_obfs_mode: true,
            x_padding_len: 16,
            no_grpc_header: true,
            no_sse_header: true,
        };
        let (uri, hdrs) = build_xhttp_request_parts(&cfg, "sess-1/42");
        assert_eq!(uri, "https://cdn.example.test/xhttp/sess-1/42");
        assert!(hdrs.iter().any(|(k, v)| k == "Referer" && v == "https://cdn.example.test/xhttp/sess-1/42?x_padding=XXXXXXXXXXXXXXXX"));

        cfg.x_padding_obfs_mode = false;
        let (uri2, hdrs2) = build_xhttp_request_parts(&cfg, "");
        assert_eq!(uri2, "https://cdn.example.test/xhttp/");
        assert!(hdrs2.iter().any(|(k, v)| k == "Referer" && v == "https://cdn.example.test/xhttp/?x_padding=XXXXXXXXXXXXXXXX"));
    }

    #[test]
    fn ech_config_list_prefix_parses_in_rustls() {
        let (ech_config_b64, _ech_key_b64) = generate_ech_keypair("public.ech.example").unwrap();
        let tls_cfg = build_tls_config(None, &[b"http/1.1"], Some(&ech_config_b64))
            .expect("Helper::generateEchKeyPair ech_config with 2B list prefix must parse in rustls");
        assert_eq!(tls_cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }

    #[test]
    fn reality_client_hello_session_id_decrypts_with_server_key() {
        let (priv_b64, pub_b64, short_id) = generate_reality_keypair();
        let server_priv: [u8; 32] = B64_URL_NOPAD
            .decode(&priv_b64)
            .unwrap()
            .try_into()
            .unwrap();
        let params = RealityParams {
            sni: "www.example.com".to_string(),
            server_pub_b64url: pub_b64,
            short_id_hex: short_id.clone(),
            valid_auth: true,
            timestamp_override: Some(1_700_000_123),
        };
        let (ch, _eph, _rand) = build_reality_client_hello(&params).unwrap();
        let plain_sid = decrypt_reality_session_id(&ch, &server_priv).unwrap();
        assert_eq!(&plain_sid[0..4], &[1, 8, 0, 0]);
        assert_eq!(
            u32::from_be_bytes([plain_sid[4], plain_sid[5], plain_sid[6], plain_sid[7]]),
            1_700_000_123
        );
        let expected_sid = hex::decode(&short_id).unwrap();
        assert_eq!(&plain_sid[8..8 + expected_sid.len()], expected_sid.as_slice());

        // Corrupted auth tag must fail decryption
        let mut bad_params = params;
        bad_params.valid_auth = false;
        let (bad_ch, _, _) = build_reality_client_hello(&bad_params).unwrap();
        assert!(decrypt_reality_session_id(&bad_ch, &server_priv).is_err());
    }

    #[tokio::test]
    async fn tcp_http_obfs_exact_header_boundary_write_does_not_return_write_zero() {
        struct ExactHeaderChunkSink {
            header_len: usize,
            writes: usize,
            captured: Vec<u8>,
        }
        impl AsyncRead for ExactHeaderChunkSink {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for ExactHeaderChunkSink {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.writes += 1;
                let take = if self.writes == 1 {
                    buf.len().min(self.header_len)
                } else {
                    buf.len()
                };
                self.captured.extend_from_slice(&buf[..take]);
                Poll::Ready(Ok(take))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let (probe_io, _) = duplex(64);
        let probe = TcpHttpObfsStream::new(Box::new(probe_io), "h.test", "/p");
        let hdr_len = probe.pending_req.len();
        let captured_buf = Arc::new(std::sync::Mutex::new(Vec::new()));
        struct SharedSink {
            inner: ExactHeaderChunkSink,
            out: Arc<std::sync::Mutex<Vec<u8>>>,
        }
        impl AsyncRead for SharedSink {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for SharedSink {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let res = Pin::new(&mut self.inner).poll_write(cx, buf);
                if let Poll::Ready(Ok(n)) = res {
                    *self.out.lock().unwrap() = self.inner.captured.clone();
                    return Poll::Ready(Ok(n));
                }
                res
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let sink = SharedSink {
            inner: ExactHeaderChunkSink {
                header_len: hdr_len,
                writes: 0,
                captured: Vec::new(),
            },
            out: captured_buf.clone(),
        };
        let mut obfs = wrap_tcp_http_obfs(Box::new(sink), "h.test", "/p");
        obfs.write_all(b"boundary-payload").await.unwrap();
        let wire = captured_buf.lock().unwrap();
        assert!(wire.ends_with(b"boundary-payload"));
        assert_eq!(wire.len(), hdr_len + b"boundary-payload".len());
    }

    #[tokio::test]
    async fn xhttp_stream_up_checks_post_response_status() {
        let (client_io, server_io) = duplex(16384);
        let srv = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            while let Some(Ok((req, mut respond))) = conn.accept().await {
                if req.method() == http::Method::GET {
                    let resp = http::Response::builder().status(200).body(()).unwrap();
                    let _ = respond.send_response(resp, false);
                } else {
                    let resp = http::Response::builder().status(403).body(()).unwrap();
                    let _ = respond.send_response(resp, true);
                }
            }
        });
        let cfg = XhttpClientConfig {
            mode: "stream-up".to_string(),
            path: "/xh".to_string(),
            host: "xh.test".to_string(),
            ..Default::default()
        };
        let res = connect_xhttp_stream(Box::new(client_io), None, &cfg).await;
        match res {
            Err(e) => assert!(format!("{e:#}").contains("403"), "unexpected err: {e:#}"),
            Ok((mut s, _)) => {
                let mut tmp = [0u8; 8];
                let w_or_r = tokio::time::timeout(Duration::from_secs(2), s.read(&mut tmp)).await;
                let err_str = format!("{:?}", w_or_r);
                assert!(err_str.contains("403"), "expected 403 error, got {err_str}");
            }
        }
        srv.abort();
    }

    #[tokio::test]
    async fn xhttp_no_grpc_header_behavior_by_mode() {
        // 1. Unit check of build_xhttp_upload_parts across sequence and no_grpc_header
        let mut cfg = XhttpClientConfig {
            mode: "stream-one".to_string(),
            path: "/xh".to_string(),
            host: "xh.test".to_string(),
            headers: vec![("Content-Type".to_string(), "application/octet-stream".to_string())],
            no_grpc_header: false,
            ..Default::default()
        };
        let (_u1, h1) = build_xhttp_upload_parts(&cfg, "", None);
        assert_eq!(
            h1.iter().filter(|(k, _)| k.eq_ignore_ascii_case("content-type")).count(),
            1
        );
        assert!(h1.iter().any(|(k, v)| k == "content-type" && v == "application/grpc"));

        let (_u_pkt, h_pkt) = build_xhttp_upload_parts(&cfg, "sess/0", Some(0));
        assert!(!h_pkt.iter().any(|(_, v)| v == "application/grpc"));
        assert!(h_pkt.iter().any(|(k, v)| k == "Content-Type" && v == "application/octet-stream"));

        cfg.no_grpc_header = true;
        let (_u2, h2) = build_xhttp_upload_parts(&cfg, "sess", None);
        assert!(!h2.iter().any(|(_, v)| v == "application/grpc"));
        assert!(h2.iter().any(|(k, v)| k == "Content-Type" && v == "application/octet-stream"));

        // 2. Wire check via connect_xhttp_stream (stream-one & stream-up) and XhttpPacketUpClient
        async fn capture_post_content_type(
            mode: &str,
            no_grpc_header: bool,
        ) -> Option<String> {
            let (client_io, server_io) = duplex(16384);
            let observed = Arc::new(std::sync::Mutex::new(None::<Option<String>>));
            let observed_srv = observed.clone();
            let srv = tokio::spawn(async move {
                let mut conn = h2::server::handshake(server_io).await.unwrap();
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    if req.method() == http::Method::POST {
                        let ct = req
                            .headers()
                            .get(http::header::CONTENT_TYPE)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        *observed_srv.lock().unwrap() = Some(ct);
                    }
                    let resp = http::Response::builder().status(200).body(()).unwrap();
                    let _ = respond.send_response(resp, false);
                }
            });
            let cfg = XhttpClientConfig {
                mode: mode.to_string(),
                path: "/xh".to_string(),
                host: "xh.test".to_string(),
                no_grpc_header,
                ..Default::default()
            };
            if mode == "packet-up" {
                let mut client = XhttpPacketUpClient::connect(Box::new(client_io), None, cfg)
                    .await
                    .unwrap();
                assert_eq!(client.post_chunk(0, b"hi").await.unwrap(), 200);
            } else {
                let (_s, _) = connect_xhttp_stream(Box::new(client_io), None, &cfg)
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            srv.abort();
            observed.lock().unwrap().take().flatten()
        }

        assert_eq!(
            capture_post_content_type("stream-one", false).await.as_deref(),
            Some("application/grpc")
        );
        assert_eq!(capture_post_content_type("stream-one", true).await, None);
        assert_eq!(
            capture_post_content_type("stream-up", false).await.as_deref(),
            Some("application/grpc")
        );
        assert_eq!(capture_post_content_type("stream-up", true).await, None);
        assert_eq!(capture_post_content_type("packet-up", false).await, None);
    }

    #[test]
    fn reality_client_hello_with_alpn_includes_0x0010_and_decrypts_session_id() {
        let (priv_b64, pub_b64, short_id) = generate_reality_keypair();
        let server_priv: [u8; 32] = B64_URL_NOPAD
            .decode(&priv_b64)
            .unwrap()
            .try_into()
            .unwrap();
        let params = RealityParams {
            sni: "alpn.example.com".to_string(),
            server_pub_b64url: pub_b64,
            short_id_hex: short_id.clone(),
            valid_auth: true,
            timestamp_override: Some(1_700_000_456),
        };
        let (ch, _eph, _rand) =
            build_reality_client_hello_with_alpn(&params, &[b"h2", b"http/1.1"]).unwrap();

        // Decrypting SessionId proves 0x0010 was included in AEAD AAD & transcript ClientHello
        let plain_sid = decrypt_reality_session_id(&ch, &server_priv).unwrap();
        let expected_sid = hex::decode(&short_id).unwrap();
        assert_eq!(&plain_sid[8..8 + expected_sid.len()], expected_sid.as_slice());

        // Parse ClientHello extensions to confirm 0x0010 contains [h2, http/1.1]
        let cs_len = u16::from_be_bytes([ch[71], ch[72]]) as usize;
        let comp_off = 73 + cs_len;
        let comp_len = ch[comp_off] as usize;
        let exts_off = comp_off + 1 + comp_len;
        let exts_len = u16::from_be_bytes([ch[exts_off], ch[exts_off + 1]]) as usize;
        let mut pos = exts_off + 2;
        let end = pos + exts_len;
        let mut alpn_list = Vec::new();
        while pos + 4 <= end {
            let etype = u16::from_be_bytes([ch[pos], ch[pos + 1]]);
            let elen = u16::from_be_bytes([ch[pos + 2], ch[pos + 3]]) as usize;
            pos += 4;
            if etype == 0x0010 {
                let list_len = u16::from_be_bytes([ch[pos], ch[pos + 1]]) as usize;
                let mut p = pos + 2;
                let list_end = p + list_len;
                while p < list_end {
                    let l = ch[p] as usize;
                    p += 1;
                    alpn_list.push(ch[p..p + l].to_vec());
                    p += l;
                }
            }
            pos += elen;
        }
        assert_eq!(alpn_list, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);

        // Verify EncryptedExtensions ALPN parser
        let ee_msg = [
            0x08, 0x00, 0x00, 0x0b, // Handshake header (len=11)
            0x00, 0x09,             // extensions len = 9
            0x00, 0x10, 0x00, 0x05, // ALPN ext len = 5
            0x00, 0x03, 0x02, b'h', b'2',
        ];
        assert_eq!(parse_encrypted_extensions_alpn(&ee_msg).as_deref(), Some(b"h2".as_slice()));
    }

    #[test]
    fn reality_strict_cert_hmac_rejects_ordinary_self_signed_cert() {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let params = rcgen::CertificateParams::new(vec!["fallback.test".to_string()]).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let auth_key = [0x55u8; 32];
        assert!(verify_reality_auth_cert(cert.der(), &auth_key).is_err());

        // Patch signature with HMAC-SHA512(auth_key, ed25519_pubkey) -> must verify
        let mut der = cert.der().to_vec();
        let (_, parsed) = X509Certificate::from_der(&der).unwrap();
        let pubkey = parsed.public_key().subject_public_key.data.to_vec();
        let sig_offset = parsed.signature_value.data.as_ptr() as usize - der.as_ptr() as usize;
        let tag = aws_hmac::sign(&aws_hmac::Key::new(aws_hmac::HMAC_SHA512, &auth_key), &pubkey);
        der[sig_offset..sig_offset + 64].copy_from_slice(tag.as_ref());
        assert!(verify_reality_auth_cert(&der, &auth_key).is_ok());
    }
}
