//! Xray-compatible gRPC transport ("gun") on the server side.
//!
//! Each HTTP/2 POST to `/<service>/Tun` (or `/TunMulti`) is one proxied stream.
//! Messages are gRPC frames (`0x00 | u32 len | protobuf`) whose protobuf is
//! `Hunk { bytes data = 1; }` (or `MultiHunk { repeated bytes data = 1; }`).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::address::ResolvedLocation;
use crate::async_stream::{AsyncMessageStream, AsyncPing, AsyncStream};
use crate::resolver::Resolver;
use crate::tcp::tcp_handler::{
    ClientTransport, TcpClientHandler, TcpClientSetupResult, TcpServerHandler, TcpServerSetupResult,
};

/// Largest gRPC message accepted from a client.
const MAX_MESSAGE: usize = 4 * 1024 * 1024;
/// Payload per frame written to the client.
const WRITE_CHUNK: usize = 16 * 1024;

/// Gun framing over a raw HTTP/2 stream.
pub struct GunStream<S> {
    inner: S,
    read_buf: BytesMut,
    /// Decoded payload not yet handed to the reader.
    out: Bytes,
    /// Remaining hunks of the current MultiHunk message.
    message: Bytes,
    write_buf: BytesMut,
    eof: bool,
}

impl<S> GunStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            read_buf: BytesMut::with_capacity(32 * 1024),
            out: Bytes::new(),
            message: Bytes::new(),
            write_buf: BytesMut::new(),
            eof: false,
        }
    }
}

fn read_varint(buf: &mut Bytes) -> io::Result<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        if !buf.has_remaining() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated varint",
            ));
        }
        let byte = buf.get_u8();
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "varint too long",
    ))
}

fn put_varint(buf: &mut BytesMut, mut value: u64) {
    while value >= 0x80 {
        buf.put_u8((value as u8) | 0x80);
        value >>= 7;
    }
    buf.put_u8(value as u8);
}

/// Takes the next `data` field from a Hunk/MultiHunk message, skipping unknown fields.
fn next_hunk(message: &mut Bytes) -> io::Result<Option<Bytes>> {
    while message.has_remaining() {
        let key = read_varint(message)?;
        let (field, wire) = (key >> 3, key & 7);
        match wire {
            2 => {
                let len = read_varint(message)? as usize;
                if len > message.remaining() {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated hunk"));
                }
                let data = message.split_to(len);
                if field == 1 {
                    return Ok(Some(data));
                }
            }
            0 => {
                read_varint(message)?;
            }
            1 => message.advance(8.min(message.remaining())),
            5 => message.advance(4.min(message.remaining())),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "bad protobuf wire type",
                ));
            }
        }
    }
    Ok(None)
}

impl<S: AsyncRead + Unpin> AsyncRead for GunStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.out.is_empty() {
                let n = this.out.len().min(buf.remaining());
                buf.put_slice(&this.out.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if let Some(hunk) = next_hunk(&mut this.message)? {
                this.out = hunk;
                continue;
            }
            // Need a complete gRPC message: flag(1) + length(4) + body.
            if this.read_buf.len() >= 5 {
                let len = u32::from_be_bytes(this.read_buf[1..5].try_into().unwrap()) as usize;
                if this.read_buf[0] != 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "compressed gRPC messages are not supported",
                    )));
                }
                if len > MAX_MESSAGE {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "gRPC message too large",
                    )));
                }
                if this.read_buf.len() >= 5 + len {
                    this.read_buf.advance(5);
                    this.message = this.read_buf.split_to(len).freeze();
                    continue;
                }
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            let mut chunk = [0u8; 16 * 1024];
            let mut rb = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
            if rb.filled().is_empty() {
                this.eof = true;
                if !this.read_buf.is_empty() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated gRPC message",
                    )));
                }
                continue;
            }
            this.read_buf.extend_from_slice(rb.filled());
        }
    }
}

impl<S: AsyncWrite + Unpin> GunStream<S> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_buf.is_empty() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.write_buf))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.write_buf.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for GunStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let data = &buf[..buf.len().min(WRITE_CHUNK)];
        let mut hunk = BytesMut::with_capacity(data.len() + 6);
        hunk.put_u8(0x0a);
        put_varint(&mut hunk, data.len() as u64);
        hunk.put_slice(data);
        this.write_buf.put_u8(0);
        this.write_buf.put_u32(hunk.len() as u32);
        this.write_buf.put_slice(&hunk);
        // Queued; the next write/flush finishes draining it.
        let _ = this.poll_drain(cx)?;
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S> AsyncPing for GunStream<S> {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl<S: AsyncStream> AsyncStream for GunStream<S> {
    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.peer_addr()
    }
}

/// Carries the peer address of the HTTP/2 connection onto each gun stream.
struct WithPeer<S> {
    inner: S,
    peer: Option<std::net::SocketAddr>,
}

impl<S: AsyncRead + Unpin> AsyncRead for WithPeer<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WithPeer<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: AsyncPing + Unpin> AsyncPing for WithPeer<S> {
    fn supports_ping(&self) -> bool {
        self.inner.supports_ping()
    }
    fn poll_write_ping(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Pin::new(&mut self.get_mut().inner).poll_write_ping(cx)
    }
}

impl<S: AsyncStream> AsyncStream for WithPeer<S> {
    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.peer
    }
}

/// gRPC transport server: HTTP/2 connection, one inner session per POST stream.
#[derive(Debug)]
pub struct GrpcServerHandler {
    /// Service name (`Tun` path is `/<name>/Tun`), or a custom path starting with `/`.
    service: String,
    trusted_x_forwarded_for: Vec<String>,
    inner: Arc<dyn TcpServerHandler>,
    resolver: Arc<dyn Resolver>,
}

impl GrpcServerHandler {
    pub fn new(
        service: Option<String>,
        inner: Arc<dyn TcpServerHandler>,
        resolver: Arc<dyn Resolver>,
    ) -> Self {
        Self::with_trusted_xff(service, Vec::new(), inner, resolver)
    }

    pub fn with_trusted_xff(
        service: Option<String>,
        trusted_x_forwarded_for: Vec<String>,
        inner: Arc<dyn TcpServerHandler>,
        resolver: Arc<dyn Resolver>,
    ) -> Self {
        Self {
            service: service.unwrap_or_default().trim().to_string(),
            trusted_x_forwarded_for,
            inner,
            resolver,
        }
    }

    fn path_matches(&self, path: &str) -> bool {
        let service = self.service.trim_matches('/');
        if self.service.starts_with('/') {
            // Xray custom form: "/a/b|c" -> "/a/b" and "/a/c"; accept the given prefix.
            let first = self.service.split('|').next().unwrap_or("");
            return path == first || path.starts_with(&format!("{}/", first.trim_end_matches('/')));
        }
        if service.is_empty() {
            return path.ends_with("/Tun") || path.ends_with("/TunMulti");
        }
        path == format!("/{service}/Tun") || path == format!("/{service}/TunMulti")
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
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "gRPC handshake timed out"))?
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
            let is_grpc = request
                .headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("application/grpc"));
            if request.method() != http::Method::POST
                || !is_grpc
                || !self.path_matches(request.uri().path())
            {
                let response = http::Response::builder().status(404).body(()).unwrap();
                let _ = respond.send_response(response, true);
                continue;
            }
            let Some(permit) = crate::resources::try_stream() else {
                respond.send_reset(h2::Reason::REFUSED_STREAM);
                continue;
            };
            let response = http::Response::builder()
                .status(200)
                .header(http::header::CONTENT_TYPE, "application/grpc")
                .body(())
                .unwrap();
            let send = match respond.send_response(response, false) {
                Ok(send) => send,
                Err(_) => continue,
            };
            let effective_peer = super::xff::apply_trusted_x_forwarded_for(
                request.headers(),
                &self.trusted_x_forwarded_for,
                peer,
            );
            let body = request.into_body();
            let this = self.clone();
            tasks.spawn(async move {
                let raw = WithPeer {
                    inner: crate::http2::stream::H2MultiStream::new(send, body),
                    peer: effective_peer,
                };
                let gun = GunStream::new(raw);
                let meter = super::ConnMeter::new(effective_peer);
                let stream = super::MeteredStream::new(gun, meter.clone());
                let result = super::meter::scope(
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
                    log::debug!("gRPC stream ended: {e}");
                }
            });
        }
    }
}

#[async_trait]
impl TcpServerHandler for GrpcServerHandler {
    async fn setup_server_stream(
        &self,
        stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        let this = Arc::new(Self {
            service: self.service.clone(),
            trusted_x_forwarded_for: self.trusted_x_forwarded_for.clone(),
            inner: self.inner.clone(),
            resolver: self.resolver.clone(),
        });
        Ok(TcpServerSetupResult::Session(Box::pin(async move {
            if let Err(e) = this.serve(stream).await {
                log::debug!("gRPC connection ended: {e}");
            }
        })))
    }
}

/// gRPC ("gun") client transport handler: opens an HTTP/2 POST `/<service>/Tun` stream
/// and wraps it in [`GunStream`] for the inner proxy protocol.
#[derive(Debug)]
pub struct GrpcClientHandler {
    authority: String,
    service: String,
    inner: Box<dyn TcpClientHandler>,
}

impl GrpcClientHandler {
    pub fn new(authority: String, service: Option<String>, inner: Box<dyn TcpClientHandler>) -> Self {
        Self {
            authority,
            service: service.unwrap_or_default().trim().to_string(),
            inner,
        }
    }

    fn request_path(&self) -> String {
        if self.service.starts_with('/') {
            let first = self.service.split('|').next().unwrap_or("/Tun");
            if first.is_empty() {
                "/Tun".to_string()
            } else {
                first.to_string()
            }
        } else {
            let trimmed = self.service.trim_matches('/');
            if trimmed.is_empty() {
                "/Tun".to_string()
            } else {
                format!("/{trimmed}/Tun")
            }
        }
    }

    async fn open_gun_stream(
        &self,
        stream: Box<dyn AsyncStream>,
    ) -> io::Result<Box<dyn AsyncStream>> {
        let peer = stream.peer_addr();
        let (send_request, connection) = tokio::time::timeout(
            Duration::from_secs(10),
            h2::client::Builder::new()
                .initial_window_size(crate::http2::STREAM_WINDOW)
                .initial_connection_window_size(crate::http2::CONNECTION_WINDOW)
                .handshake::<_, Bytes>(stream),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "gRPC client handshake timed out"))?
        .map_err(io::Error::other)?;

        tokio::spawn(async move {
            if let Err(e) = connection.await {
                log::debug!("gRPC client HTTP/2 connection ended: {e}");
            }
        });

        let mut ready = send_request.ready().await.map_err(io::Error::other)?;
        let path = self.request_path();
        let uri: http::Uri = format!("https://{}{}", self.authority, path)
            .parse()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid gRPC URI: {e}")))?;
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri(uri)
            .header(http::header::CONTENT_TYPE, "application/grpc")
            .header(http::header::TE, "trailers")
            .body(())
            .map_err(io::Error::other)?;
        let (resp_fut, send_stream) = ready.send_request(req, false).map_err(io::Error::other)?;
        // Resolve the HTTP/2 response lazily on first read so inner proxy protocols
        // (VLESS/VMess/Trojan) can write their request header immediately without
        // deadlocking servers that wait for the first gRPC message before sending 200 OK.
        let raw = GrpcH2Stream::new(send_stream, resp_fut, peer);
        Ok(Box::new(GunStream::new(raw)))
    }
}

/// Lazy-response HTTP/2 client stream for gRPC ("gun"): allows immediate writes
/// via `SendStream` while resolving `ResponseFuture` on the first `poll_read`.
struct GrpcH2Stream {
    send: h2::SendStream<Bytes>,
    recv_pending: Option<h2::client::ResponseFuture>,
    recv: Option<h2::RecvStream>,
    recv_buf: Bytes,
    recv_eof: bool,
    recv_failed: bool,
    shutdown_sent: bool,
    peer: Option<std::net::SocketAddr>,
}

fn check_grpc_status(headers: &http::HeaderMap) -> io::Result<()> {
    if let Some(grpc_status) = headers.get("grpc-status") {
        let status_str = grpc_status.to_str().unwrap_or("<non-utf8>").trim();
        if status_str != "0" {
            let grpc_msg = headers
                .get("grpc-message")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            return Err(io::Error::other(if grpc_msg.is_empty() {
                format!("gRPC server returned error status {status_str}")
            } else {
                format!("gRPC server returned error status {status_str}: {grpc_msg}")
            }));
        }
    }
    Ok(())
}

impl GrpcH2Stream {
    fn new(
        send: h2::SendStream<Bytes>,
        resp_fut: h2::client::ResponseFuture,
        peer: Option<std::net::SocketAddr>,
    ) -> Self {
        Self {
            send,
            recv_pending: Some(resp_fut),
            recv: None,
            recv_buf: Bytes::new(),
            recv_eof: false,
            recv_failed: false,
            shutdown_sent: false,
            peer,
        }
    }

    fn poll_resolve_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.recv.is_some() {
            return Poll::Ready(Ok(()));
        }
        let Some(rx) = self.recv_pending.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "gRPC response stream unavailable",
            )));
        };
        match Pin::new(rx).poll(cx) {
            Poll::Ready(Ok(resp)) => {
                self.recv_pending = None;
                if resp.status() != http::StatusCode::OK {
                    return Poll::Ready(Err(io::Error::other(format!(
                        "gRPC server rejected request with HTTP {}",
                        resp.status()
                    ))));
                }
                if let Err(e) = check_grpc_status(resp.headers()) {
                    return Poll::Ready(Err(e));
                }
                self.recv = Some(resp.into_body());
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => {
                self.recv_pending = None;
                Poll::Ready(Err(io::Error::other(e)))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncRead for GrpcH2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.recv_failed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "gRPC response stream previously failed",
            )));
        }
        if self.recv_eof && self.recv_buf.is_empty() {
            return Poll::Ready(Ok(()));
        }
        if let Err(e) = std::task::ready!(self.poll_resolve_recv(cx)) {
            self.recv_failed = true;
            return Poll::Ready(Err(e));
        }
        for _ in 0..32 {
            if !self.recv_buf.is_empty() {
                let count = self.recv_buf.len().min(buf.remaining());
                buf.put_slice(&self.recv_buf.split_to(count));
                if let Some(recv) = self.recv.as_mut() {
                    recv.flow_control()
                        .release_capacity(count)
                        .map_err(io::Error::other)?;
                }
                return Poll::Ready(Ok(()));
            }
            let Some(recv) = self.recv.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            match std::task::ready!(recv.poll_data(cx)) {
                Some(Ok(data)) => self.recv_buf = data,
                Some(Err(e)) => {
                    self.recv_failed = true;
                    return Poll::Ready(Err(io::Error::other(e)));
                }
                None => {
                    match std::task::ready!(recv.poll_trailers(cx)) {
                        Ok(Some(trailers)) => {
                            if let Err(e) = check_grpc_status(&trailers) {
                                self.recv_failed = true;
                                return Poll::Ready(Err(e));
                            }
                            self.recv_eof = true;
                        }
                        Ok(None) => {
                            self.recv_eof = true;
                        }
                        Err(e) => {
                            self.recv_failed = true;
                            return Poll::Ready(Err(io::Error::other(e)));
                        }
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl AsyncWrite for GrpcH2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.shutdown_sent {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let wanted = buf.len().min(16 * 1024);
        self.send.reserve_capacity(wanted);
        loop {
            let capacity = self.send.capacity();
            if capacity != 0 {
                let count = wanted.min(capacity);
                self.send
                    .send_data(Bytes::copy_from_slice(&buf[..count]), false)
                    .map_err(io::Error::other)?;
                return Poll::Ready(Ok(count));
            }
            match std::task::ready!(self.send.poll_capacity(cx)) {
                Some(Ok(_)) => continue,
                Some(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
                None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.shutdown_sent {
            self.send
                .send_data(Bytes::new(), true)
                .map_err(io::Error::other)?;
            self.shutdown_sent = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for GrpcH2Stream {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncStream for GrpcH2Stream {
    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.peer
    }
}

#[async_trait]
impl TcpClientHandler for GrpcClientHandler {
    fn has_session_pool(&self) -> bool {
        self.inner.has_session_pool()
    }

    async fn connect_client_tcp(
        &self,
        transport: ClientTransport<'_>,
        target: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        let transport = transport.wrap(|stream| self.open_gun_stream(stream));
        self.inner.connect_client_tcp(transport, target).await
    }

    async fn connect_client_udp(
        &self,
        transport: ClientTransport<'_>,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        let transport = transport.wrap(|stream| self.open_gun_stream(stream));
        self.inner.connect_client_udp(transport, target).await
    }

    async fn prepare_target(
        &self,
        target: ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
    ) -> io::Result<ResolvedLocation> {
        self.inner.prepare_target(target, resolver).await
    }

    async fn setup_client_tcp_stream(
        &self,
        client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        let gun = self.open_gun_stream(client_stream).await?;
        self.inner
            .setup_client_tcp_stream(gun, remote_location)
            .await
    }

    fn supports_udp_over_tcp(&self) -> bool {
        self.inner.supports_udp_over_tcp()
    }

    async fn setup_client_udp_bidirectional(
        &self,
        client_stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        let gun = self.open_gun_stream(client_stream).await?;
        self.inner.setup_client_udp_bidirectional(gun, target).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn gun_roundtrip_and_multihunk() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let mut writer = GunStream::new(a);
        writer.write_all(b"hello").await.unwrap();
        writer.flush().await.unwrap();
        let (mut raw_r, mut raw_w) = tokio::io::split(b);
        // Frame on the wire: 0, len=7, 0x0a, 5, "hello".
        let mut frame = [0u8; 12];
        raw_r.read_exact(&mut frame).await.unwrap();
        assert_eq!(
            &frame,
            &[0, 0, 0, 0, 7, 0x0a, 5, b'h', b'e', b'l', b'l', b'o']
        );
        // A MultiHunk with two entries and an unknown varint field.
        let msg = [0x0a, 2, b'a', b'b', 0x10, 1, 0x0a, 1, b'c'];
        let mut wire = vec![0, 0, 0, 0, msg.len() as u8];
        wire.extend_from_slice(&msg);
        raw_w.write_all(&wire).await.unwrap();
        raw_w.shutdown().await.unwrap();
        let mut got = Vec::new();
        writer.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"abc");
    }

    #[test]
    fn service_paths() {
        let h = |s: &str| GrpcServerHandler {
            service: s.into(),
            inner: Arc::new(crate::tunnix::grpc::tests::Noop),
            resolver: Arc::new(crate::resolver::NativeResolver::new()),
            trusted_x_forwarded_for: Vec::new(),
        };
        assert!(h("svc").path_matches("/svc/Tun"));
        assert!(h("svc").path_matches("/svc/TunMulti"));
        assert!(!h("svc").path_matches("/other/Tun"));
        assert!(h("/my/path|multi").path_matches("/my/path"));
    }

    #[tokio::test]
    async fn grpc_client_and_server_roundtrip() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);

        #[derive(Debug)]
        struct EchoInner(tokio::sync::mpsc::Sender<Vec<u8>>);
        #[async_trait]
        impl TcpServerHandler for EchoInner {
            async fn setup_server_stream(
                &self,
                mut stream: Box<dyn AsyncStream>,
            ) -> io::Result<TcpServerSetupResult> {
                let tx = self.0.clone();
                Ok(TcpServerSetupResult::Session(Box::pin(async move {
                    let mut buf = [0u8; 64];
                    let n = stream.read(&mut buf).await.unwrap();
                    let _ = tx.send(buf[..n].to_vec()).await;
                    let _ = stream.write_all(b"grpc-pong").await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                })))
            }
        }

        #[derive(Debug)]
        struct PassthroughClient;
        #[async_trait]
        impl TcpClientHandler for PassthroughClient {
            async fn setup_client_tcp_stream(
                &self,
                client_stream: Box<dyn AsyncStream>,
                _remote_location: ResolvedLocation,
            ) -> io::Result<TcpClientSetupResult> {
                Ok(TcpClientSetupResult {
                    client_stream,
                    early_data: None,
                })
            }
        }

        let srv = Arc::new(GrpcServerHandler::new(
            Some("my-svc".into()),
            Arc::new(EchoInner(tx)),
            Arc::new(crate::resolver::NativeResolver::new()),
        ));
        let srv_task = tokio::spawn(async move {
            let _ = srv.serve(Box::new(b)).await;
        });

        let cli = GrpcClientHandler::new(
            "grpc.example.com".into(),
            Some("my-svc".into()),
            Box::new(PassthroughClient),
        );
        let mut setup = cli
            .setup_client_tcp_stream(
                Box::new(a),
                ResolvedLocation::new(crate::address::NetLocation::from_str("1.1.1.1:80", None).unwrap()),
            )
            .await
            .unwrap();
        setup.client_stream.write_all(b"grpc-ping").await.unwrap();
        setup.client_stream.flush().await.unwrap();
        let mut resp = [0u8; 9];
        setup.client_stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"grpc-pong");
        assert_eq!(rx.recv().await.unwrap(), b"grpc-ping");
        srv_task.abort();
    }

    #[tokio::test]
    async fn grpc_client_does_not_deadlock_when_server_reads_before_sending_response_headers() {
        // Simulates grpc-go / Xray servers that read the first client DATA frame
        // (e.g. VLESS/Trojan header) before emitting HTTP/2 200 OK response headers.
        let (a, b) = tokio::io::duplex(64 * 1024);
        let srv_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(b).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            assert_eq!(req.uri().path(), "/lazy-svc/Tun");
            let mut body = req.into_body();
            let stream_task = tokio::spawn(async move {
                // MUST receive client DATA BEFORE sending HTTP/2 200 OK!
                let first = body.data().await.unwrap().unwrap();
                let mut decoded = Vec::new();
                let mut gun_in = first.as_ref();
                assert!(gun_in.len() > 7);
                // Skip 5-byte gRPC frame header + protobuf field 1 (0x0a + varint len)
                gun_in = &gun_in[5..];
                assert_eq!(gun_in[0], 0x0a);
                let plen = gun_in[1] as usize;
                decoded.extend_from_slice(&gun_in[2..2 + plen]);
                assert_eq!(decoded, b"hello-lazy");

                let resp = http::Response::builder()
                    .status(200)
                    .header(http::header::CONTENT_TYPE, "application/grpc")
                    .body(())
                    .unwrap();
                let send = respond.send_response(resp, false).unwrap();
                let raw = WithPeer {
                    inner: crate::http2::stream::H2MultiStream::new(send, body),
                    peer: None,
                };
                let mut gun = GunStream::new(raw);
                gun.write_all(b"lazy-ack").await.unwrap();
                gun.flush().await.unwrap();
                gun.shutdown().await.unwrap();
            });
            while conn.accept().await.is_some() {}
            let _ = stream_task.await;
        });

        #[derive(Debug)]
        struct PassthroughClient;
        #[async_trait]
        impl TcpClientHandler for PassthroughClient {
            async fn setup_client_tcp_stream(
                &self,
                client_stream: Box<dyn AsyncStream>,
                _remote_location: ResolvedLocation,
            ) -> io::Result<TcpClientSetupResult> {
                Ok(TcpClientSetupResult {
                    client_stream,
                    early_data: None,
                })
            }
        }

        let cli = GrpcClientHandler::new(
            "lazy.example.com".into(),
            Some("lazy-svc".into()),
            Box::new(PassthroughClient),
        );
        let mut setup = tokio::time::timeout(
            Duration::from_secs(3),
            cli.setup_client_tcp_stream(
                Box::new(a),
                ResolvedLocation::new(
                    crate::address::NetLocation::from_str("1.1.1.1:80", None).unwrap(),
                ),
            ),
        )
        .await
        .expect("setup must not block waiting for server response headers")
        .unwrap();
        setup.client_stream.write_all(b"hello-lazy").await.unwrap();
        setup.client_stream.flush().await.unwrap();
        let mut reply = [0u8; 8];
        tokio::time::timeout(
            Duration::from_secs(3),
            setup.client_stream.read_exact(&mut reply),
        )
        .await
        .expect("lazy response must arrive promptly")
        .unwrap();
        assert_eq!(&reply, b"lazy-ack");
        srv_task.abort();
    }

    #[tokio::test]
    async fn grpc_client_returns_error_on_nonzero_grpc_status_header() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let srv_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(b).await.unwrap();
            if let Some(Ok((_req, mut respond))) = conn.accept().await {
                let resp = http::Response::builder()
                    .status(200)
                    .header(http::header::CONTENT_TYPE, "application/grpc")
                    .header("grpc-status", "12")
                    .header("grpc-message", "unknown service wrong-svc")
                    .body(())
                    .unwrap();
                let _ = respond.send_response(resp, true);
            }
            while conn.accept().await.is_some() {}
        });

        #[derive(Debug)]
        struct PassthroughClient;
        #[async_trait]
        impl TcpClientHandler for PassthroughClient {
            async fn setup_client_tcp_stream(
                &self,
                client_stream: Box<dyn AsyncStream>,
                _remote_location: ResolvedLocation,
            ) -> io::Result<TcpClientSetupResult> {
                Ok(TcpClientSetupResult {
                    client_stream,
                    early_data: None,
                })
            }
        }

        let cli = GrpcClientHandler::new(
            "grpc.example.com".into(),
            Some("wrong-svc".into()),
            Box::new(PassthroughClient),
        );
        let mut setup = cli
            .setup_client_tcp_stream(
                Box::new(a),
                ResolvedLocation::new(
                    crate::address::NetLocation::from_str("1.1.1.1:80", None).unwrap(),
                ),
            )
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        let err = setup.client_stream.read(&mut buf).await.unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("12"), "expected grpc-status 12 in error, got: {msg}");
        assert!(
            msg.contains("unknown service"),
            "expected grpc-message in error, got: {msg}"
        );
        srv_task.abort();
    }

    #[tokio::test]
    async fn grpc_client_returns_error_on_nonzero_grpc_status_trailer() {
        #[derive(Debug)]
        struct PassthroughClient;
        #[async_trait]
        impl TcpClientHandler for PassthroughClient {
            async fn setup_client_tcp_stream(
                &self,
                client_stream: Box<dyn AsyncStream>,
                _remote_location: ResolvedLocation,
            ) -> io::Result<TcpClientSetupResult> {
                Ok(TcpClientSetupResult {
                    client_stream,
                    early_data: None,
                })
            }
        }

        // Case 1: 200 OK headers -> 0 DATA frames -> trailing HEADERS with grpc-status=14.
        {
            let (a, b) = tokio::io::duplex(64 * 1024);
            let srv_task = tokio::spawn(async move {
                let mut conn = h2::server::handshake(b).await.unwrap();
                if let Some(Ok((_req, mut respond))) = conn.accept().await {
                    let resp = http::Response::builder()
                        .status(200)
                        .header(http::header::CONTENT_TYPE, "application/grpc")
                        .body(())
                        .unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();
                    let mut trailers = http::HeaderMap::new();
                    trailers.insert("grpc-status", http::HeaderValue::from_static("14"));
                    trailers.insert(
                        "grpc-message",
                        http::HeaderValue::from_static("backend unavailable"),
                    );
                    send.send_trailers(trailers).unwrap();
                }
                while conn.accept().await.is_some() {}
            });

            let cli = GrpcClientHandler::new(
                "grpc.example.com".into(),
                Some("svc".into()),
                Box::new(PassthroughClient),
            );
            let mut setup = cli
                .setup_client_tcp_stream(
                    Box::new(a),
                    ResolvedLocation::new(
                        crate::address::NetLocation::from_str("1.1.1.1:80", None).unwrap(),
                    ),
                )
                .await
                .unwrap();
            let mut buf = [0u8; 16];
            let err = setup.client_stream.read(&mut buf).await.unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains("14"), "expected grpc-status 14, got: {msg}");
            assert!(msg.contains("backend unavailable"), "{msg}");
            // Repeat read must remain an error rather than returning silent EOF.
            assert!(setup.client_stream.read(&mut buf).await.is_err());
            srv_task.abort();
        }

        // Case 2: 200 OK headers -> valid gun DATA frame -> trailing HEADERS with grpc-status=13.
        {
            let (a, b) = tokio::io::duplex(64 * 1024);
            let srv_task = tokio::spawn(async move {
                let mut conn = h2::server::handshake(b).await.unwrap();
                if let Some(Ok((_req, mut respond))) = conn.accept().await {
                    let resp = http::Response::builder()
                        .status(200)
                        .header(http::header::CONTENT_TYPE, "application/grpc")
                        .body(())
                        .unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();
                    // Valid gun frame: [0, len(4), 0x0a, varint(7), "partial"]
                    let payload = b"partial";
                    let mut frame = BytesMut::new();
                    frame.put_u8(0);
                    frame.put_u32((2 + payload.len()) as u32);
                    frame.put_u8(0x0a);
                    frame.put_u8(payload.len() as u8);
                    frame.put_slice(payload);
                    send.send_data(frame.freeze(), false).unwrap();
                    let mut trailers = http::HeaderMap::new();
                    trailers.insert("grpc-status", http::HeaderValue::from_static("13"));
                    trailers.insert("grpc-message", http::HeaderValue::from_static("internal abort"));
                    send.send_trailers(trailers).unwrap();
                }
                while conn.accept().await.is_some() {}
            });

            let cli = GrpcClientHandler::new(
                "grpc.example.com".into(),
                Some("svc".into()),
                Box::new(PassthroughClient),
            );
            let mut setup = cli
                .setup_client_tcp_stream(
                    Box::new(a),
                    ResolvedLocation::new(
                        crate::address::NetLocation::from_str("1.1.1.1:80", None).unwrap(),
                    ),
                )
                .await
                .unwrap();
            let mut first = [0u8; 7];
            setup.client_stream.read_exact(&mut first).await.unwrap();
            assert_eq!(&first, b"partial");
            let mut more = [0u8; 8];
            let err = setup.client_stream.read(&mut more).await.unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains("13"), "expected grpc-status 13, got: {msg}");
            assert!(msg.contains("internal abort"), "{msg}");
            srv_task.abort();
        }
    }

    #[derive(Debug)]
    struct Noop;

    #[async_trait]
    impl TcpServerHandler for Noop {
        async fn setup_server_stream(
            &self,
            _stream: Box<dyn AsyncStream>,
        ) -> io::Result<TcpServerSetupResult> {
            Err(io::Error::other("noop"))
        }
    }
}
