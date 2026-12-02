//! Per-connection traffic metering and rate limiting.
//!
//! Every accepted TCP connection is wrapped in a [`MeteredStream`] and runs inside a
//! task-local [`ConnMeter`]. When a protocol handler authenticates a user from a
//! [`UserStore`], it binds the user to the meter. From then on the raw socket bytes
//! are counted to that user and throttled by the user's shared token bucket.
//! Bytes exchanged before authentication (TLS/REALITY handshakes, probes) are not
//! billed. Revoking a user closes its live connections on their next I/O.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

use super::users::{User, UserStore};
use crate::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadMessage, AsyncShutdownMessage,
    AsyncStream, AsyncWriteMessage,
};

#[derive(Debug)]
pub struct ConnMeter {
    peer: parking_lot::RwLock<Option<SocketAddr>>,
    user: OnceLock<Arc<User>>,
    store: OnceLock<Weak<UserStore>>,
    peer_gen: AtomicU32,
    last_online_stamp: AtomicU64,
}

#[inline]
fn pack_online_stamp(peer_gen: u32, epoch: u64) -> u64 {
    (u64::from(peer_gen) << 32) | (epoch & 0xFFFF_FFFF)
}

impl ConnMeter {
    pub fn new(peer: Option<SocketAddr>) -> Arc<Self> {
        Arc::new(Self {
            peer: parking_lot::RwLock::new(peer),
            user: OnceLock::new(),
            store: OnceLock::new(),
            peer_gen: AtomicU32::new(0),
            last_online_stamp: AtomicU64::new(0),
        })
    }

    pub fn set_peer(&self, peer: SocketAddr) {
        *self.peer.write() = Some(peer);
        self.peer_gen.fetch_add(1, Ordering::Release);
        self.last_online_stamp.store(0, Ordering::Relaxed);
    }

    pub fn peer(&self) -> Option<SocketAddr> {
        *self.peer.read()
    }

    pub fn user(&self) -> Option<&Arc<User>> {
        self.user.get()
    }

    #[inline]
    fn touch_online_for(&self, user: &User) {
        let epoch = user.online_epoch();
        let peer_gen = self.peer_gen.load(Ordering::Acquire);
        let wanted = pack_online_stamp(peer_gen, epoch);
        if self.last_online_stamp.load(Ordering::Relaxed) != wanted {
            self.touch_online_slow(user, peer_gen, wanted);
        }
    }

    #[cold]
    fn touch_online_slow(&self, user: &User, peer_gen: u32, wanted: u64) {
        let ip = self.peer().map(|addr| addr.ip());
        if let Some(store) = self.store.get().and_then(Weak::upgrade) {
            store.refresh_online(user, ip);
        }
        if self.peer_gen.load(Ordering::Acquire) == peer_gen {
            self.last_online_stamp.store(wanted, Ordering::Relaxed);
        }
    }

    /// Counts datagram payload received from the client.
    #[inline]
    pub fn count_up(&self, n: usize) {
        if n > 0
            && let Some(user) = self.user.get()
        {
            user.add_up(n as u64);
            self.touch_online_for(user);
        }
    }

    /// Counts datagram payload sent to the client.
    #[inline]
    pub fn count_down(&self, n: usize) {
        if n > 0
            && let Some(user) = self.user.get()
        {
            user.add_down(n as u64);
            self.touch_online_for(user);
        }
    }

    pub fn is_revoked(&self) -> bool {
        self.user.get().is_some_and(|u| u.is_revoked())
    }

    pub async fn notified_revoked(&self) {
        match self.user.get() {
            Some(user) => user.notified_revoked().await,
            None => std::future::pending().await,
        }
    }
}

/// The current connection's meter (whether or not a user is bound yet).
pub fn current() -> Option<Arc<ConnMeter>> {
    METER.try_with(Arc::clone).ok()
}

/// The current connection's meter when a user is bound to it.
pub fn current_bound() -> Option<Arc<ConnMeter>> {
    METER
        .try_with(Arc::clone)
        .ok()
        .filter(|m| m.user().is_some())
}

/// Counts the payload exchanged with the destination: reads are downlink,
/// writes are uplink.
pub fn payload_stream(
    stream: Box<dyn AsyncStream>,
    meter: &Arc<ConnMeter>,
) -> Box<dyn AsyncStream> {
    Box::new(PayloadMeter {
        inner: stream,
        meter: meter.clone(),
    })
}

/// Counts net datagram payloads exchanged with the destination over an [`AsyncMessageStream`].
pub fn payload_message_stream(
    stream: Box<dyn AsyncMessageStream>,
    meter: &Arc<ConnMeter>,
) -> Box<dyn AsyncMessageStream> {
    Box::new(PayloadMessageMeter {
        inner: stream,
        meter: meter.clone(),
        bill_down: true,
    })
}

/// Counts only uplink datagrams written to the destination over an [`AsyncMessageStream`].
pub fn payload_message_stream_uplink(
    stream: Box<dyn AsyncMessageStream>,
    meter: &Arc<ConnMeter>,
) -> Box<dyn AsyncMessageStream> {
    Box::new(PayloadMessageMeter {
        inner: stream,
        meter: meter.clone(),
        bill_down: false,
    })
}

struct PayloadMessageMeter {
    inner: Box<dyn AsyncMessageStream>,
    meter: Arc<ConnMeter>,
    bill_down: bool,
}

impl AsyncReadMessage for PayloadMessageMeter {
    fn read_message_eof_on_empty(&self) -> bool {
        self.inner.read_message_eof_on_empty()
    }

    fn poll_read_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.inner).poll_read_message(cx, buf))?;
        let n = buf.filled().len() - before;
        if n > 0 && this.bill_down {
            this.meter.count_down(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWriteMessage for PayloadMessageMeter {
    fn poll_write_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(Pin::new(&mut this.inner).poll_write_message(cx, buf))?;
        if !buf.is_empty() {
            this.meter.count_up(buf.len());
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncFlushMessage for PayloadMessageMeter {
    fn poll_flush_message(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush_message(cx)
    }
}

impl AsyncShutdownMessage for PayloadMessageMeter {
    fn poll_shutdown_message(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown_message(cx)
    }
}

impl AsyncPing for PayloadMessageMeter {
    fn supports_ping(&self) -> bool {
        self.inner.supports_ping()
    }

    fn poll_write_ping(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Pin::new(&mut self.get_mut().inner).poll_write_ping(cx)
    }
}

impl AsyncMessageStream for PayloadMessageMeter {
    fn flow(&self) -> Option<&Arc<crate::control::flows::FlowEntry>> {
        self.inner.flow()
    }
}

struct PayloadMeter {
    inner: Box<dyn AsyncStream>,
    meter: Arc<ConnMeter>,
}

impl AsyncRead for PayloadMeter {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        this.meter.count_down(buf.filled().len() - before);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for PayloadMeter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let n = ready!(Pin::new(&mut this.inner).poll_write(cx, buf))?;
        this.meter.count_up(n);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl AsyncPing for PayloadMeter {
    fn supports_ping(&self) -> bool {
        self.inner.supports_ping()
    }

    fn poll_write_ping(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Pin::new(&mut self.get_mut().inner).poll_write_ping(cx)
    }
}

impl AsyncStream for PayloadMeter {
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

/// Meters of live QUIC connections, keyed by `quinn::Connection::stable_id`.
static QUIC_METERS: std::sync::LazyLock<
    parking_lot::RwLock<std::collections::HashMap<usize, Arc<ConnMeter>>>,
> = std::sync::LazyLock::new(Default::default);

/// Removes the QUIC connection's meter when dropped.
pub struct QuicMeterGuard(usize);

impl Drop for QuicMeterGuard {
    fn drop(&mut self) {
        QUIC_METERS.write().remove(&self.0);
    }
}

pub fn register_quic(stable_id: usize, meter: Arc<ConnMeter>) -> QuicMeterGuard {
    QUIC_METERS.write().insert(stable_id, meter);
    QuicMeterGuard(stable_id)
}

pub fn quic_meter(stable_id: usize) -> Option<Arc<ConnMeter>> {
    QUIC_METERS.read().get(&stable_id).cloned()
}

/// Wraps a stream with `meter` when one is present.
pub fn wrap_stream(
    stream: Box<dyn AsyncStream>,
    meter: Option<&Arc<ConnMeter>>,
) -> Box<dyn AsyncStream> {
    match meter {
        Some(meter) => Box::new(MeteredStream::new(stream, meter.clone())),
        None => stream,
    }
}

/// Closes a QUIC connection once its user is revoked. Returns when the connection closes.
pub async fn watch_quic_revocation(connection: quinn::Connection, meter: Arc<ConnMeter>) {
    loop {
        if meter.is_revoked() {
            connection.close(0u32.into(), b"user removed");
            return;
        }
        tokio::select! {
            _ = connection.closed() => return,
            _ = meter.notified_revoked() => {
                if meter.is_revoked() {
                    connection.close(0u32.into(), b"user removed");
                    return;
                }
            }
            _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => {
                if meter.is_revoked() {
                    connection.close(0u32.into(), b"user removed");
                    return;
                }
            }
        }
    }
}

tokio::task_local! {
    static METER: Arc<ConnMeter>;
}

/// Runs `future` with `meter` as the current connection's meter.
pub async fn scope<F: Future>(meter: Arc<ConnMeter>, future: F) -> F::Output {
    METER.scope(meter, future).await
}

/// Binds an authenticated user to the current connection, enforcing the device limit.
pub fn bind_user(store: &UserStore, user: &Arc<User>) -> io::Result<()> {
    let meter = METER.try_with(Arc::clone).ok();
    bind_user_to(meter.as_ref(), store, user)
}

/// Binds an authenticated user to an explicit meter (QUIC connections).
pub fn bind_user_to(
    meter: Option<&Arc<ConnMeter>>,
    store: &UserStore,
    user: &Arc<User>,
) -> io::Result<()> {
    if user.is_revoked() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "user removed",
        ));
    }
    // Capture epoch and peer generation BEFORE `admit` so a concurrent
    // `take_online_above` draining `user.online` right after `admit` is never
    // masked by storing the post-drain epoch.
    let epoch_before = user.online_epoch();
    let peer_gen_before = meter
        .map(|m| m.peer_gen.load(Ordering::Acquire))
        .unwrap_or(0);
    let ip = meter.and_then(|m| m.peer()).map(|addr| addr.ip());
    if !store.admit(user, ip) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("device limit reached for uid {}", user.uid),
        ));
    }
    if let Some(meter) = meter {
        let _ = meter.store.set(store.weak_ref());
        let _ = meter.user.set(user.clone());
        if meter.peer_gen.load(Ordering::Acquire) == peer_gen_before {
            meter.last_online_stamp.store(
                pack_online_stamp(peer_gen_before, epoch_before),
                Ordering::Relaxed,
            );
        }
    }
    Ok(())
}

enum GateState {
    Idle,
    Waiting {
        sleep: Pin<Box<Sleep>>,
        reserved: usize,
    },
    Ready {
        reserved: usize,
    },
}

impl GateState {
    fn reserved(&self) -> usize {
        match self {
            Self::Idle => 0,
            Self::Waiting { reserved, .. } | Self::Ready { reserved } => *reserved,
        }
    }
}

pub struct MeteredStream<S> {
    inner: S,
    meter: Arc<ConnMeter>,
    user: Option<Arc<User>>,
    read_gate: GateState,
    write_gate: GateState,
}

impl<S> MeteredStream<S> {
    pub fn new(inner: S, meter: Arc<ConnMeter>) -> Self {
        Self {
            inner,
            meter,
            user: None,
            read_gate: GateState::Idle,
            write_gate: GateState::Idle,
        }
    }

    #[inline]
    fn user(&mut self) -> Option<&Arc<User>> {
        if self.user.is_none() {
            self.user = self.meter.user().cloned();
        }
        self.user.as_ref()
    }

    #[inline]
    fn check_revoked(&mut self) -> io::Result<()> {
        if self.user().is_some_and(|u| u.is_revoked()) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "user removed",
            ));
        }
        Ok(())
    }
}

impl<S> Drop for MeteredStream<S> {
    fn drop(&mut self) {
        let total = self
            .read_gate
            .reserved()
            .saturating_add(self.write_gate.reserved());
        if total > 0
            && let Some(user) = self.user.as_ref().or_else(|| self.meter.user())
        {
            user.refund(total);
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for MeteredStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_revoked()?;
        loop {
            match &mut this.read_gate {
                GateState::Idle => {
                    let want = buf.remaining();
                    if want > 0
                        && let Some(user) = this.user.as_ref()
                        && user.is_rate_limited()
                    {
                        if let Some(wait) = user.reserve(want) {
                            this.read_gate = GateState::Waiting {
                                sleep: Box::pin(tokio::time::sleep(wait)),
                                reserved: want,
                            };
                            continue;
                        }
                        this.read_gate = GateState::Ready { reserved: want };
                        continue;
                    }
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
                GateState::Waiting { sleep, reserved } => {
                    ready!(sleep.as_mut().poll(cx));
                    this.read_gate = GateState::Ready {
                        reserved: *reserved,
                    };
                }
                GateState::Ready { reserved } => {
                    let mut reserved_amt = *reserved;
                    let remaining = buf.remaining();
                    if remaining < reserved_amt {
                        if let Some(user) = this.user.as_ref() {
                            user.refund(reserved_amt - remaining);
                        }
                        reserved_amt = remaining;
                        *reserved = reserved_amt;
                    }
                    let before = buf.filled().len();
                    match Pin::new(&mut this.inner).poll_read(cx, buf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => {
                            this.read_gate = GateState::Idle;
                            if let Some(user) = this.user.as_ref() {
                                user.refund(reserved_amt);
                            }
                            return Poll::Ready(Err(e));
                        }
                        Poll::Ready(Ok(())) => {
                            let n = buf.filled().len() - before;
                            this.read_gate = GateState::Idle;
                            if let Some(user) = this.user.as_ref() {
                                if reserved_amt > n {
                                    user.refund(reserved_amt - n);
                                } else if n > reserved_amt {
                                    let _ = user.reserve(n - reserved_amt);
                                }
                            }
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MeteredStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.check_revoked()?;
        loop {
            match &mut this.write_gate {
                GateState::Idle => {
                    let want = buf.len();
                    if want > 0
                        && let Some(user) = this.user.as_ref()
                        && user.is_rate_limited()
                    {
                        if let Some(wait) = user.reserve(want) {
                            this.write_gate = GateState::Waiting {
                                sleep: Box::pin(tokio::time::sleep(wait)),
                                reserved: want,
                            };
                            continue;
                        }
                        this.write_gate = GateState::Ready { reserved: want };
                        continue;
                    }
                    return Pin::new(&mut this.inner).poll_write(cx, buf);
                }
                GateState::Waiting { sleep, reserved } => {
                    ready!(sleep.as_mut().poll(cx));
                    this.write_gate = GateState::Ready {
                        reserved: *reserved,
                    };
                }
                GateState::Ready { reserved } => {
                    let mut reserved_amt = *reserved;
                    let max_len = buf.len().min(reserved_amt);
                    if max_len < reserved_amt {
                        if let Some(user) = this.user.as_ref() {
                            user.refund(reserved_amt - max_len);
                        }
                        reserved_amt = max_len;
                        *reserved = reserved_amt;
                    }
                    match Pin::new(&mut this.inner).poll_write(cx, &buf[..max_len]) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => {
                            this.write_gate = GateState::Idle;
                            if let Some(user) = this.user.as_ref() {
                                user.refund(reserved_amt);
                            }
                            return Poll::Ready(Err(e));
                        }
                        Poll::Ready(Ok(n)) => {
                            this.write_gate = GateState::Idle;
                            if reserved_amt > n
                                && let Some(user) = this.user.as_ref()
                            {
                                user.refund(reserved_amt - n);
                            }
                            return Poll::Ready(Ok(n));
                        }
                    }
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: AsyncPing + Unpin> AsyncPing for MeteredStream<S> {
    fn supports_ping(&self) -> bool {
        self.inner.supports_ping()
    }

    fn poll_write_ping(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Pin::new(&mut self.get_mut().inner).poll_write_ping(cx)
    }
}

// `plain_tcp` stays `None`: Linux splice would bypass metering.
impl<S: AsyncStream> AsyncStream for MeteredStream<S> {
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
    use super::*;
    use crate::tunnix::users::UserSpec;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const A: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    #[tokio::test]
    async fn counts_only_after_bind_and_closes_on_revoke() {
        struct DummyPingStream(tokio::io::DuplexStream);
        impl AsyncRead for DummyPingStream {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for DummyPingStream {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.0).poll_write(cx, buf)
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_shutdown(cx)
            }
        }
        impl AsyncPing for DummyPingStream {
            fn supports_ping(&self) -> bool {
                false
            }
            fn poll_write_ping(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<bool>> {
                Poll::Ready(Ok(false))
            }
        }
        impl AsyncStream for DummyPingStream {}

        let store = UserStore::new("t");
        store.sync(&[UserSpec {
            uid: 3,
            uuid: A.into(),
            speed_limit: 0,
            device_limit: 0,
        }]);
        let (client, server) = tokio::io::duplex(1024);
        let (outbound_local, mut outbound_remote) = tokio::io::duplex(1024);
        let meter = ConnMeter::new(Some("9.9.9.9:1000".parse().unwrap()));
        let mut server = MeteredStream::new(server, meter.clone());
        let mut client = client;

        scope(meter.clone(), async {
            client.write_all(b"handshake").await.unwrap();
            let mut buf = [0u8; 9];
            server.read_exact(&mut buf).await.unwrap();
            let user = store.find_by_password(A).unwrap();
            bind_user(&store, &user).unwrap();
            // Outer MeteredStream does not bill protocol framing/headers.
            client.write_all(b"frame-hdr").await.unwrap();
            server.read_exact(&mut buf).await.unwrap();
            server.write_all(b"resp-hdr").await.unwrap();
            let mut resp = [0u8; 8];
            client.read_exact(&mut resp).await.unwrap();
            assert!(store.take_traffic(0).is_empty());

            // Outbound PayloadMeter bills exact net payload.
            let mut outbound = payload_stream(Box::new(DummyPingStream(outbound_local)), &meter);
            outbound.write_all(b"12345").await.unwrap();
            outbound_remote.write_all(b"abc").await.unwrap();
            let mut out_buf = [0u8; 3];
            outbound.read_exact(&mut out_buf).await.unwrap();
        })
        .await;

        let traffic = store.take_traffic(0);
        assert_eq!(traffic.len(), 1);
        assert_eq!((traffic[0].up, traffic[0].down), (5, 3));
        assert_eq!(store.take_online()[&3], vec!["9.9.9.9".to_string()]);

        store.sync(&[]);
        let err = server.write_all(b"x").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
    }

    #[tokio::test(start_paused = true)]
    async fn metered_stream_pre_transfer_no_double_charge_and_refund_on_partial_or_drop() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::Poll;

        struct ScriptedIo {
            writes_seen: Arc<AtomicUsize>,
            pending_polls_left: usize,
            partial_write: usize,
        }
        impl AsyncRead for ScriptedIo {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let data = b"hi";
                let take = data.len().min(buf.remaining());
                buf.put_slice(&data[..take]);
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for ScriptedIo {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.pending_polls_left > 0 {
                    self.pending_polls_left -= 1;
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let n = self.partial_write.min(buf.len());
                self.writes_seen.fetch_add(n, Ordering::SeqCst);
                Poll::Ready(Ok(n))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let store = UserStore::new("rate-pre");
        // 1 Mbps = 125_000 B/s
        store.sync(&[UserSpec {
            uid: 1,
            uuid: A.into(),
            speed_limit: 1,
            device_limit: 0,
        }]);
        let user = store.find_by_password(A).unwrap();
        let meter = ConnMeter::new(Some("1.1.1.1:100".parse().unwrap()));
        bind_user_to(Some(&meter), &store, &user).unwrap();

        // Exhaust 1s burst (125_000 B).
        assert!(user.reserve(125_000).is_none());

        let writes_seen = Arc::new(AtomicUsize::new(0));
        let io = ScriptedIo {
            writes_seen: writes_seen.clone(),
            pending_polls_left: 2,
            partial_write: 1_000,
        };
        let metered = MeteredStream::new(io, meter.clone());

        // Write 50_000 B: MUST wait ~400ms BEFORE inner.poll_write is reached!
        let buf = vec![0xAAu8; 50_000];
        let fut = tokio::spawn(async move {
            let mut metered = metered;
            let n = metered.write(&buf).await.unwrap();
            (n, metered)
        });
        tokio::task::yield_now().await;
        assert_eq!(writes_seen.load(Ordering::SeqCst), 0);

        // Advance past 400ms wait; inner returns Pending twice without double-charging!
        tokio::time::advance(std::time::Duration::from_millis(450)).await;
        let (n, mut metered) = fut.await.unwrap();
        assert_eq!(n, 1_000);
        assert_eq!(writes_seen.load(Ordering::SeqCst), 1_000);

        // Partial write of 1_000 out of 50_000 refunded 49_000 tokens; bucket only owes ~1_000 B (not 50_000 or 150_000).
        // (User::bucket uses std::time::Instant, so under start_paused virtual time 1_000 B debt remains ~8ms.)
        assert!(user.reserve(0).is_none());
        let wait_after = user.reserve(10_000).unwrap();
        assert!(wait_after < std::time::Duration::from_millis(200), "wait_after={wait_after:?}");

        // Dropping a MeteredStream while in Waiting refunds its reserved tokens.
        let mut read_buf = vec![0u8; 25_000];
        let mut rd = ReadBuf::new(&mut read_buf);
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut metered).poll_read(&mut cx, &mut rd).is_pending());
        drop(metered);
        // After dropping metered, the 25_000 reserved tokens were refunded.
        let after_drop = user.reserve(1_000).unwrap();
        assert!(after_drop < std::time::Duration::from_millis(200), "after_drop={after_drop:?}");
    }

    #[tokio::test]
    async fn payload_message_meter_bills_only_successful_messages() {
        use crate::async_stream::{
            AsyncFlushMessage, AsyncMessageStream, AsyncReadMessage, AsyncShutdownMessage,
            AsyncWriteMessage,
        };

        struct MockMsgStream {
            fail_write: bool,
        }
        impl AsyncReadMessage for MockMsgStream {
            fn poll_read_message(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                buf.put_slice(b"pong");
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWriteMessage for MockMsgStream {
            fn poll_write_message(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<()>> {
                if self.fail_write {
                    Poll::Ready(Err(io::Error::other("write failed")))
                } else {
                    Poll::Ready(Ok(()))
                }
            }
        }
        impl AsyncFlushMessage for MockMsgStream {
            fn poll_flush_message(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncShutdownMessage for MockMsgStream {
            fn poll_shutdown_message(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncPing for MockMsgStream {
            fn supports_ping(&self) -> bool {
                false
            }
            fn poll_write_ping(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<bool>> {
                Poll::Ready(Ok(false))
            }
        }
        impl AsyncMessageStream for MockMsgStream {}

        let store = UserStore::new("msg-meter");
        store.sync(&[UserSpec {
            uid: 8,
            uuid: A.into(),
            speed_limit: 0,
            device_limit: 0,
        }]);
        let user = store.find_by_password(A).unwrap();
        let meter = ConnMeter::new(None);
        bind_user_to(Some(&meter), &store, &user).unwrap();

        let mut ok_stream = payload_message_stream(Box::new(MockMsgStream { fail_write: false }), &meter);
        let mut fail_stream = payload_message_stream(Box::new(MockMsgStream { fail_write: true }), &meter);
        futures::future::poll_fn(|cx| Pin::new(&mut ok_stream).poll_write_message(cx, b"hello12"))
            .await
            .unwrap();
        assert!(
            futures::future::poll_fn(|cx| Pin::new(&mut fail_stream).poll_write_message(cx, b"nope"))
                .await
                .is_err()
        );
        let mut rbuf = [0u8; 16];
        let mut r = ReadBuf::new(&mut rbuf);
        futures::future::poll_fn(|cx| Pin::new(&mut ok_stream).poll_read_message(cx, &mut r))
            .await
            .unwrap();
        let traffic = store.take_traffic(0);
        assert_eq!(traffic.len(), 1);
        assert_eq!((traffic[0].up, traffic[0].down), (7, 4));
    }

    #[tokio::test]
    async fn metered_stream_partial_write_above_rate_refunds_full_surplus() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::Poll;

        struct PartialOnceIo {
            writes_seen: Arc<AtomicUsize>,
            first_partial: bool,
        }
        impl AsyncRead for PartialOnceIo {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for PartialOnceIo {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let n = if self.first_partial {
                    self.first_partial = false;
                    1_000.min(buf.len())
                } else {
                    buf.len()
                };
                self.writes_seen.fetch_add(n, Ordering::SeqCst);
                Poll::Ready(Ok(n))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let store = UserStore::new("partial-above-rate");
        store.sync(&[UserSpec {
            uid: 1,
            uuid: A.into(),
            speed_limit: 8, // 1_000_000 B/s
            device_limit: 0,
        }]);
        let user = store.find_by_password(A).unwrap();
        // Drain initial 1s burst so 1_200_000 B sleeps ~200ms in real time to pay off debt.
        assert!(user.reserve(1_000_000).is_none());

        let meter = ConnMeter::new(Some("1.1.1.1:100".parse().unwrap()));
        bind_user_to(Some(&meter), &store, &user).unwrap();

        let writes_seen = Arc::new(AtomicUsize::new(0));
        let mut metered = MeteredStream::new(
            PartialOnceIo {
                writes_seen: writes_seen.clone(),
                first_partial: true,
            },
            meter,
        );

        let buf = vec![0xBBu8; 1_200_000];
        let n = metered.write(&buf).await.unwrap();
        assert_eq!(n, 1_000);
        // Retry remaining 1_199_000 B (> rate_f = 1_000_000): full 1_199_000 surplus was refunded,
        // so retry MUST complete immediately without sleeping ~199ms!
        let start = tokio::time::Instant::now();
        let n2 = metered.write(&buf[1_000..]).await.unwrap();
        assert_eq!(n2, 1_199_000);
        assert!(start.elapsed() < std::time::Duration::from_millis(80));
        assert_eq!(writes_seen.load(Ordering::SeqCst), 1_200_000);
    }

    #[test]
    fn long_lived_connection_refreshes_online_and_enforces_device_limit_across_windows() {
        let ip1: std::net::IpAddr = "198.51.100.10".parse().unwrap();
        let ip2: std::net::IpAddr = "198.51.100.20".parse().unwrap();
        let ip3: std::net::IpAddr = "198.51.100.30".parse().unwrap();

        // device_limit = 1: long-lived connection from ip1 transfers across 3 push windows.
        let store = UserStore::new("long-lived-online");
        store.sync(&[UserSpec {
            uid: 7,
            uuid: A.into(),
            speed_limit: 0,
            device_limit: 1,
        }]);
        let user = store.find_by_password(A).unwrap();
        let meter = ConnMeter::new(Some(SocketAddr::new(ip1, 50000)));
        bind_user_to(Some(&meter), &store, &user).unwrap();

        // Window 1: ip1 transfers 100 bytes -> reported in /alive.
        meter.count_up(100);
        let w1 = store.take_online_above(10);
        assert_eq!(w1.get(&7).map(Vec::as_slice), Some(&[ip1.to_string()][..]));

        // Window 2: NO new bind_user call! Long-lived session transfers 50 bytes.
        meter.count_down(50);
        // Even before alivelist updates (alive = 0), ip2 MUST be rejected!
        assert!(
            !store.admit(&user, Some(ip2)),
            "ip2 must be blocked while long-lived ip1 is active in window 2"
        );
        // And after alivelist reports alive = 1, ip2 MUST still be rejected.
        store.set_alive(std::collections::HashMap::from([(7, 1)]));
        assert!(!store.admit(&user, Some(ip2)));
        let w2 = store.take_online_above(10);
        assert_eq!(w2.get(&7).map(Vec::as_slice), Some(&[ip1.to_string()][..]));

        // Window 3: long-lived session stays active; device_limit raised to 2 -> ip2 allowed, ip3 rejected.
        store.sync(&[UserSpec {
            uid: 7,
            uuid: A.into(),
            speed_limit: 0,
            device_limit: 2,
        }]);
        meter.count_up(200);
        assert!(
            store.admit(&user, Some(ip2)),
            "ip1 graced via previous_online must not double-count against alive=1 when limit=2"
        );
        assert!(
            !store.admit(&user, Some(ip3)),
            "ip3 must be rejected when ip1 (graced) + ip2 (new) fill limit=2"
        );
        let mut w3 = store.take_online_above(10).remove(&7).unwrap();
        w3.sort();
        assert_eq!(w3, vec![ip1.to_string(), ip2.to_string()]);

        // Window 4: long-lived session is completely idle (0 bytes) -> NOT reported!
        assert!(store.take_online_above(0).is_empty());
    }
}
