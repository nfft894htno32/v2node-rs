//! Native Shadowsocks UDP server (AEAD and 2022), multi-user aware.
//!
//! Enabled with `transport: udp` on a Shadowsocks server entry. Each client
//! association (`(SocketAddr, uid)` for Legacy AEAD, `(uid, client_session)`
//! for SS-2022) gets a `UdpRelay` that applies the listener's routing rules.

use std::collections::VecDeque;
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::cipher::{
    AES_128, AES_256, DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext,
    UnboundCipherKey,
};
use bytes::Bytes;
use indexmap::IndexMap;
use lru::LruCache;
use parking_lot::Mutex;
use rustc_hash::{FxBuildHasher, FxHashMap, FxHasher};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::users::{User, UserStore};
use super::{ConnMeter, lookup_store};
use crate::address::NetLocation;
use crate::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncReadMessage, AsyncWriteMessage,
};
use crate::client_proxy_selector::{ClientProxySelector, LiveResolver, LiveSelector};
use crate::config::{
    BindLocation, ResolvedServerConfig, ResolvedServerProxyConfig, ShadowsocksConfig,
};
use crate::resolver::Resolver;
use crate::shadowsocks::DefaultKey;
use crate::shadowsocks::ShadowsocksCipher;
use crate::shadowsocks::ShadowsocksKey;

const IDLE: Duration = Duration::from_secs(120);
const TAG: usize = 16;
const DEFAULT_MAX_UDP_SESSIONS: usize = 4096;
const RECENT_REPLAY_CAP: usize = 4096;
const RECENT_REPLAY_TTL: Duration = Duration::from_secs(60);
const WORKER_QUEUE_CAP: usize = 4096;
const SS_RELAY_QUEUE_SIZE: usize = 4;
const UPLINK_PACER_CAP: usize = 32;
const MAX_UDP_DEBT_SECS: f64 = 2.0;
const DEFAULT_MAX_UDP_DESTS_PER_SESSION: usize = 1024;
const MAX_PENDING_CONNECTS: usize = 8;
const SESSION_SETUP_TIMEOUT: Duration = Duration::from_secs(30);
const DEST_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const DEST_IDLE_SWEEP_INTERVAL: Duration = Duration::from_secs(15);

#[derive(Clone)]
enum Mode {
    /// AEAD; `key` is the single-user key when there is no store.
    Aead { key: Option<DefaultKey> },
    /// 2022 AES: `psk` is the server key (iPSK in multi-user mode).
    Aead2022 {
        psk: Box<[u8]>,
        ecb_dec: Arc<DecryptingKey>,
    },
    /// 2022 ChaCha20: XChaCha20-Poly1305 with no EIH.
    Aead2022ChaCha { psk: Box<[u8]> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum SessionKey {
    Legacy { addr: SocketAddr, uid: Option<i64> },
    Ss2022 { uid: Option<i64>, client_session: u64 },
}

#[derive(Clone, Copy, Debug, Default)]
struct ReplayWindow {
    initialized: bool,
    max_id: u64,
    bitmap: u64,
}

impl ReplayWindow {
    fn check_and_accept(&mut self, packet_id: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.max_id = packet_id;
            self.bitmap = 1;
            return true;
        }
        if packet_id > self.max_id {
            let shift = packet_id - self.max_id;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.max_id = packet_id;
            true
        } else {
            let diff = self.max_id - packet_id;
            if diff >= 64 {
                return false;
            }
            let mask = 1u64 << diff;
            if (self.bitmap & mask) != 0 {
                return false;
            }
            self.bitmap |= mask;
            true
        }
    }
}

type LegacyAddrEntry = (Option<i64>, DefaultKey, Arc<User>);
type ChachaAddrEntry = (Option<i64>, Box<[u8]>, Arc<User>);
type DecodedChacha2022Packet = (u64, u64, Option<Arc<User>>, Box<[u8]>, NetLocation, Vec<u8>);

struct SessionTable {
    cache: LruCache<SessionKey, Arc<Session>>,
    legacy_by_addr: FxHashMap<SocketAddr, Vec<LegacyAddrEntry>>,
    chacha2022_by_addr: FxHashMap<SocketAddr, Vec<ChachaAddrEntry>>,
}

impl SessionTable {
    fn new(max_sessions: usize) -> Self {
        Self {
            cache: LruCache::new(NonZeroUsize::new(max_sessions.max(1)).unwrap()),
            legacy_by_addr: FxHashMap::default(),
            chacha2022_by_addr: FxHashMap::default(),
        }
    }

    fn hints_for_addr(&self, addr: SocketAddr) -> Vec<(DefaultKey, Arc<User>)> {
        self.legacy_by_addr
            .get(&addr)
            .map(|entries| {
                entries
                    .iter()
                    .filter(|(_, _, u)| !u.is_revoked())
                    .map(|(_, k, u)| (k.clone(), u.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn chacha_hints_for_addr(&self, addr: SocketAddr) -> Vec<(Box<[u8]>, Arc<User>)> {
        self.chacha2022_by_addr
            .get(&addr)
            .map(|entries| {
                entries
                    .iter()
                    .filter(|(_, _, u)| !u.is_revoked())
                    .map(|(_, k, u)| (k.clone(), u.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn record_chacha_hint(&mut self, addr: SocketAddr, uid: Option<i64>, upsk: &[u8], user: &Arc<User>) {
        let entries = self.chacha2022_by_addr.entry(addr).or_default();
        if let Some(existing) = entries.iter_mut().find(|(u, _, _)| *u == uid) {
            existing.1 = Box::from(upsk);
            existing.2 = user.clone();
        } else {
            entries.push((uid, Box::from(upsk), user.clone()));
        }
    }

    fn remove_chacha_hint(&mut self, addr: SocketAddr, uid: Option<i64>) {
        if let Some(entries) = self.chacha2022_by_addr.get_mut(&addr) {
            entries.retain(|(u, _, _)| *u != uid);
            if entries.is_empty() {
                self.chacha2022_by_addr.remove(&addr);
            }
        }
    }

    fn record_legacy_hint(&mut self, key: SessionKey, session: &Session) {
        if let SessionKey::Legacy { addr, uid } = key
            && let Reply::Aead { key: ref dkey } = session.reply
            && let Some(user) = session.meter.user()
        {
            let entries = self.legacy_by_addr.entry(addr).or_default();
            if let Some(existing) = entries.iter_mut().find(|(u, _, _)| *u == uid) {
                existing.1 = dkey.clone();
                existing.2 = user.clone();
            } else {
                entries.push((uid, dkey.clone(), user.clone()));
            }
        } else if let SessionKey::Ss2022 { uid, .. } = key
            && let Reply::Aead2022ChaCha { ref upsk, .. } = session.reply
            && let Some(user) = session.meter.user()
        {
            let addr = *session.client.lock();
            self.record_chacha_hint(addr, uid, upsk, user);
        }
    }

    fn remove_legacy_hint(&mut self, key: SessionKey, session: Option<&Session>) {
        if let SessionKey::Legacy { addr, uid } = key
            && let Some(entries) = self.legacy_by_addr.get_mut(&addr)
        {
            entries.retain(|(u, _, _)| *u != uid);
            if entries.is_empty() {
                self.legacy_by_addr.remove(&addr);
            }
        } else if let SessionKey::Ss2022 { uid, .. } = key
            && let Some(session) = session
            && matches!(session.reply, Reply::Aead2022ChaCha { .. })
        {
            let addr = *session.client.lock();
            self.remove_chacha_hint(addr, uid);
        }
    }

    fn insert(
        &mut self,
        key: SessionKey,
        session: Arc<Session>,
    ) -> Option<(SessionKey, Arc<Session>)> {
        self.record_legacy_hint(key, &session);
        let evicted = self.cache.push(key, session);
        if let Some((evicted_key, evicted_session)) = evicted {
            if evicted_key != key {
                self.remove_legacy_hint(evicted_key, Some(&evicted_session));
                return Some((evicted_key, evicted_session));
            }
            return Some((evicted_key, evicted_session));
        }
        None
    }

    fn remove(&mut self, key: &SessionKey) -> Option<Arc<Session>> {
        let removed = self.cache.pop(key);
        if let Some(ref session) = removed {
            self.remove_legacy_hint(*key, Some(session));
        }
        removed
    }

    fn remove_if_same(&mut self, key: &SessionKey, target: &Arc<Session>) -> Option<Arc<Session>> {
        if self
            .cache
            .peek(key)
            .is_some_and(|current| Arc::ptr_eq(current, target))
        {
            self.remove(key)
        } else {
            None
        }
    }

    fn sweep_expired(&mut self) -> Vec<(SessionKey, Arc<Session>)> {
        let expired_keys: Vec<SessionKey> = self
            .cache
            .iter()
            .filter_map(|(k, s)| (s.relay.idle_for() >= IDLE || s.meter.is_revoked()).then_some(*k))
            .collect();
        let mut out = Vec::with_capacity(expired_keys.len());
        for key in expired_keys {
            if let Some(session) = self.remove(&key) {
                out.push((key, session));
            }
        }
        out
    }

    fn drain_all(&mut self) -> Vec<(SessionKey, Arc<Session>)> {
        let mut out = Vec::with_capacity(self.cache.len());
        while let Some((k, s)) = self.cache.pop_lru() {
            out.push((k, s));
        }
        self.legacy_by_addr.clear();
        self.chacha2022_by_addr.clear();
        out
    }
}

type PacerMsg = (Bytes, NetLocation, tokio::time::Instant);

struct Server {
    socket: Arc<UdpSocket>,
    cipher: ShadowsocksCipher,
    mode: Mode,
    store: Option<Arc<UserStore>>,
    selector: LiveSelector,
    resolver: LiveResolver,
    sessions: Mutex<SessionTable>,
    recent_replays: Mutex<LruCache<SessionKey, (ReplayWindow, Instant)>>,
    ecb_enc_cache: Mutex<LruCache<Box<[u8]>, Arc<EncryptingKey>>>,
}

struct SsRelay {
    _permit: crate::resources::BudgetPermit,
    tx: mpsc::Sender<(Bytes, NetLocation)>,
    rx: Mutex<Option<mpsc::Receiver<(Bytes, NetLocation)>>>,
    task: Mutex<Option<tokio::task::AbortHandle>>,
    last_activity: Mutex<Instant>,
}

impl SsRelay {
    fn new() -> io::Result<Self> {
        let permit = crate::resources::try_stream().ok_or_else(crate::resources::exhausted)?;
        let (tx, rx) = mpsc::channel(SS_RELAY_QUEUE_SIZE);
        Ok(Self {
            _permit: permit,
            tx,
            rx: Mutex::new(Some(rx)),
            task: Mutex::new(None),
            last_activity: Mutex::new(Instant::now()),
        })
    }

    fn idle_for(&self) -> Duration {
        self.last_activity.lock().elapsed()
    }

    fn touch(&self) {
        *self.last_activity.lock() = Instant::now();
    }

    fn send_to(&self, data: Bytes, target: NetLocation) -> io::Result<QueueOutcome> {
        if data.len() > crate::udp_fragments::MAX_UDP_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP payload too large",
            ));
        }
        self.touch();
        match self.tx.try_send((data, target)) {
            Ok(()) => Ok(QueueOutcome::Queued),
            Err(mpsc::error::TrySendError::Full(_)) => Ok(QueueOutcome::DroppedFull),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "UDP relay closed",
            )),
        }
    }

    fn close(&self) {
        *self.rx.lock() = None;
        if let Some(task) = self.task.lock().take() {
            task.abort();
        }
    }

    #[cfg(test)]
    fn abort_for_test(&self) {
        self.close();
    }
}

impl Drop for SsRelay {
    fn drop(&mut self) {
        self.close();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QueueOutcome {
    Queued,
    DroppedFull,
}

fn is_permanent_udp_send_error(e: &io::Error) -> bool {
    let permanent_kind = matches!(
        e.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
            | io::ErrorKind::InvalidInput
            | io::ErrorKind::PermissionDenied
            | io::ErrorKind::AddrNotAvailable
    );
    #[cfg(unix)]
    {
        permanent_kind || e.raw_os_error() == Some(libc::EBADF)
    }
    #[cfg(not(unix))]
    {
        permanent_kind
    }
}

struct Session {
    relay: SsRelay,
    client: Mutex<SocketAddr>,
    meter: Arc<ConnMeter>,
    cancel: CancellationToken,
    uplink_tx: Mutex<Option<mpsc::Sender<PacerMsg>>>,
    uplink_task: Mutex<Option<tokio::task::AbortHandle>>,
    replay: Option<Mutex<ReplayWindow>>,
    reply: Reply,
}

impl Session {
    fn close(&self) {
        self.cancel.cancel();
        self.relay.close();
        if let Some(pacer) = self.uplink_task.lock().take() {
            pacer.abort();
        }
        *self.uplink_tx.lock() = None;
    }
}

enum Reply {
    Aead {
        key: DefaultKey,
    },
    Aead2022 {
        upsk: Box<[u8]>,
        ecb_enc: Arc<EncryptingKey>,
        client_session: u64,
        server_session: u64,
        packet_id: AtomicU64,
    },
    Aead2022ChaCha {
        upsk: Box<[u8]>,
        client_session: u64,
        server_session: u64,
        packet_id: AtomicU64,
    },
}

impl Drop for Session {
    fn drop(&mut self) {
        self.close();
    }
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

fn aes_ecb_decryptor(key: &[u8]) -> io::Result<DecryptingKey> {
    let alg = if key.len() == 16 { &AES_128 } else { &AES_256 };
    UnboundCipherKey::new(alg, key)
        .and_then(DecryptingKey::ecb)
        .map_err(|_| invalid("aes key"))
}

fn aes_ecb_encryptor(key: &[u8]) -> io::Result<EncryptingKey> {
    let alg = if key.len() == 16 { &AES_128 } else { &AES_256 };
    UnboundCipherKey::new(alg, key)
        .and_then(EncryptingKey::ecb)
        .map_err(|_| invalid("aes key"))
}

fn session_subkey(psk: &[u8], salt: &[u8]) -> Vec<u8> {
    let mut material = Vec::with_capacity(psk.len() + salt.len());
    material.extend_from_slice(psk);
    material.extend_from_slice(salt);
    let mut out = vec![0u8; psk.len()];
    let mut hasher = blake3::Hasher::new_derive_key("shadowsocks 2022 session subkey");
    hasher.update(&material);
    hasher.finalize_xof().fill(&mut out);
    out
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn upsk_hash(len: usize) -> super::users::Derive {
    fn h16(u: &User) -> Option<Vec<u8>> {
        Some(blake3::hash(u.uuid.as_bytes().get(..16)?).as_bytes()[..16].to_vec())
    }
    fn h32(u: &User) -> Option<Vec<u8>> {
        Some(blake3::hash(u.uuid.as_bytes().get(..32)?).as_bytes()[..16].to_vec())
    }
    if len == 16 { h16 } else { h32 }
}

fn hchacha20(key: &[u8; 32], nonce16: &[u8; 16]) -> [u8; 32] {
    #[inline]
    fn qr(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        x[a] = x[a].wrapping_add(x[b]);
        x[d] ^= x[a];
        x[d] = x[d].rotate_left(16);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] ^= x[c];
        x[b] = x[b].rotate_left(12);
        x[a] = x[a].wrapping_add(x[b]);
        x[d] ^= x[a];
        x[d] = x[d].rotate_left(8);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] ^= x[c];
        x[b] = x[b].rotate_left(7);
    }

    let mut x = [0u32; 16];
    x[0] = 0x6170_7865;
    x[1] = 0x3320_646e;
    x[2] = 0x7962_2d32;
    x[3] = 0x6b20_6574;
    for (i, chunk) in key.as_chunks::<4>().0.iter().enumerate() {
        x[4 + i] = u32::from_le_bytes(*chunk);
    }
    for (i, chunk) in nonce16.as_chunks::<4>().0.iter().enumerate() {
        x[12 + i] = u32::from_le_bytes(*chunk);
    }
    for _ in 0..10 {
        qr(&mut x, 0, 4, 8, 12);
        qr(&mut x, 1, 5, 9, 13);
        qr(&mut x, 2, 6, 10, 14);
        qr(&mut x, 3, 7, 11, 15);
        qr(&mut x, 0, 5, 10, 15);
        qr(&mut x, 1, 6, 11, 12);
        qr(&mut x, 2, 7, 8, 13);
        qr(&mut x, 3, 4, 9, 14);
    }
    let mut out = [0u8; 32];
    for (i, word) in x[0..4].iter().chain(x[12..16].iter()).enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

pub(crate) fn xchacha20_poly1305_open(
    key: &[u8],
    nonce24: &[u8; 24],
    ciphertext: &[u8],
) -> Option<Vec<u8>> {
    let key: &[u8; 32] = key.try_into().ok()?;
    let subkey = hchacha20(key, nonce24[..16].try_into().unwrap());
    let mut nonce12 = [0u8; 12];
    nonce12[4..12].copy_from_slice(&nonce24[16..24]);
    let unbound = UnboundKey::new(&aws_lc_rs::aead::CHACHA20_POLY1305, &subkey).ok()?;
    let opener = LessSafeKey::new(unbound);
    let mut data = ciphertext.to_vec();
    let plain_len = opener
        .open_in_place(Nonce::assume_unique_for_key(nonce12), Aad::empty(), &mut data)
        .ok()?
        .len();
    data.truncate(plain_len);
    Some(data)
}

pub(crate) fn xchacha20_poly1305_seal(
    key: &[u8],
    nonce24: &[u8; 24],
    data: &mut Vec<u8>,
) -> io::Result<()> {
    let key: &[u8; 32] = key.try_into().map_err(|_| invalid("xchacha key"))?;
    let subkey = hchacha20(key, nonce24[..16].try_into().unwrap());
    let mut nonce12 = [0u8; 12];
    nonce12[4..12].copy_from_slice(&nonce24[16..24]);
    let unbound = UnboundKey::new(&aws_lc_rs::aead::CHACHA20_POLY1305, &subkey)
        .map_err(|_| invalid("xchacha key"))?;
    LessSafeKey::new(unbound)
        .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce12), Aad::empty(), data)
        .map_err(|_| invalid("seal"))
}

fn upsk_psk32(u: &User) -> Option<Vec<u8>> {
    Some(u.uuid.as_bytes().get(..32)?.to_vec())
}

fn legacy_key(len: usize) -> (&'static str, super::users::Derive) {
    fn k16(u: &User) -> Option<Vec<u8>> {
        Some(crate::shadowsocks::default_key::get_key_bytes(&u.uuid, 16).into_vec())
    }
    fn k24(u: &User) -> Option<Vec<u8>> {
        Some(crate::shadowsocks::default_key::get_key_bytes(&u.uuid, 24).into_vec())
    }
    fn k32(u: &User) -> Option<Vec<u8>> {
        Some(crate::shadowsocks::default_key::get_key_bytes(&u.uuid, 32).into_vec())
    }
    match len {
        16 => ("ss-legacy-16", k16),
        24 => ("ss-legacy-24", k24),
        _ => ("ss-legacy-32", k32),
    }
}

#[cfg(test)]
pub(crate) fn decode_aead2022_chacha_packet_with_id(
    packet: &[u8],
    psk: &[u8],
    store: Option<&UserStore>,
) -> io::Result<DecodedChacha2022Packet> {
    decode_aead2022_chacha_packet_with_hints(packet, psk, store, &[])
}

fn decode_aead2022_chacha_packet_with_hints(
    packet: &[u8],
    psk: &[u8],
    store: Option<&UserStore>,
    hints: &[(Box<[u8]>, Arc<User>)],
) -> io::Result<DecodedChacha2022Packet> {
    if packet.len() < 24 + 27 + TAG {
        return Err(invalid("short packet"));
    }
    let nonce: &[u8; 24] = packet[..24].try_into().unwrap();
    let ciphertext = &packet[24..];
    let (upsk, user, data): (Box<[u8]>, Option<Arc<User>>, Vec<u8>) = if let Some(store) = store {
        let mut found = None;
        // O(1) fast path: check users already active from this SocketAddr first.
        for (k, u) in hints {
            if let Some(plain) = xchacha20_poly1305_open(k, nonce, ciphertext) {
                found = Some((k.clone(), Some(u.clone()), plain));
                break;
            }
        }
        if found.is_none() {
            let index = store.derived("ss2022-chacha-32", upsk_psk32);
            for (k, u) in index.list.iter() {
                if let Some(plain) = xchacha20_poly1305_open(k, nonce, ciphertext) {
                    found = Some((k.clone().into_boxed_slice(), Some(u.clone()), plain));
                    break;
                }
            }
        }
        found.ok_or_else(|| invalid("unknown user"))?
    } else {
        let plain =
            xchacha20_poly1305_open(psk, nonce, ciphertext).ok_or_else(|| invalid("decrypt failed"))?;
        (Box::from(psk), None, plain)
    };
    // client_session(8) + packet_id(8) + type(1) + timestamp(8) + padding_len(2) + padding + addr + payload
    if data.len() < 27 || data[16] != 0 {
        return Err(invalid("bad header type"));
    }
    let client_session = u64::from_be_bytes(data[..8].try_into().unwrap());
    let packet_id = u64::from_be_bytes(data[8..16].try_into().unwrap());
    let ts = u64::from_be_bytes(data[17..25].try_into().unwrap());
    if now_secs().abs_diff(ts) > 30 {
        return Err(invalid("bad timestamp"));
    }
    let pad = u16::from_be_bytes([data[25], data[26]]) as usize;
    if pad > 900 {
        return Err(invalid("bad padding length"));
    }
    let start = 27 + pad;
    if data.len() < start {
        return Err(invalid("short padding"));
    }
    let (dest, used) = crate::uot::socks_addr::parse_socks_packet_address(&data[start..])?
        .ok_or_else(|| invalid("bad address"))?;
    Ok((
        client_session,
        packet_id,
        user,
        upsk,
        dest,
        data[start + used..].to_vec(),
    ))
}

#[cfg(test)]
pub(crate) fn decode_aead2022_chacha_packet(
    packet: &[u8],
    psk: &[u8],
    store: Option<&UserStore>,
) -> io::Result<(u64, Option<Arc<User>>, Box<[u8]>, NetLocation, Vec<u8>)> {
    let (cs, _pid, user, upsk, dest, payload) =
        decode_aead2022_chacha_packet_with_id(packet, psk, store)?;
    Ok((cs, user, upsk, dest, payload))
}

pub(crate) fn encode_aead2022_chacha_reply(
    upsk: &[u8],
    server_session: u64,
    packet_id: u64,
    client_session: u64,
    src: &NetLocation,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let mut addr = vec![0u8; 1 + 1 + 255 + 2];
    let addr_len = crate::uot::socks_addr::write_socks_packet_address(&mut addr, src)?;
    addr.truncate(addr_len);
    let nonce: [u8; 24] = rand::random();
    let mut body = Vec::with_capacity(8 + 8 + 1 + 8 + 8 + 2 + addr.len() + payload.len() + TAG);
    body.extend_from_slice(&server_session.to_be_bytes());
    body.extend_from_slice(&packet_id.to_be_bytes());
    body.push(1);
    body.extend_from_slice(&now_secs().to_be_bytes());
    body.extend_from_slice(&client_session.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&addr);
    body.extend_from_slice(payload);
    xchacha20_poly1305_seal(upsk, &nonce, &mut body)?;
    let mut out = Vec::with_capacity(24 + body.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    Ok(out)
}

struct DecodedPacket {
    key: SessionKey,
    user: Option<Arc<User>>,
    reply: Reply,
    dest: NetLocation,
    payload: Vec<u8>,
    packet_id: Option<u64>,
}

impl Server {
    fn new(
        socket: Arc<UdpSocket>,
        cipher: ShadowsocksCipher,
        mode: Mode,
        store: Option<Arc<UserStore>>,
        selector: impl Into<LiveSelector>,
        resolver: impl Into<LiveResolver>,
        max_sessions: usize,
    ) -> Self {
        Self {
            socket,
            cipher,
            mode,
            store,
            selector: selector.into(),
            resolver: resolver.into(),
            sessions: Mutex::new(SessionTable::new(max_sessions)),
            recent_replays: Mutex::new(LruCache::new(
                NonZeroUsize::new(RECENT_REPLAY_CAP).unwrap(),
            )),
            ecb_enc_cache: Mutex::new(LruCache::new(
                NonZeroUsize::new(max_sessions.max(DEFAULT_MAX_UDP_SESSIONS)).unwrap(),
            )),
        }
    }

    fn get_or_build_ecb_enc(&self, upsk: &[u8]) -> io::Result<Arc<EncryptingKey>> {
        if let Some(cached) = self.ecb_enc_cache.lock().get(upsk).cloned() {
            return Ok(cached);
        }
        let enc = Arc::new(aes_ecb_encryptor(upsk)?);
        let mut cache = self.ecb_enc_cache.lock();
        if let Some(cached) = cache.get(upsk).cloned() {
            return Ok(cached);
        }
        cache.put(Box::from(upsk), enc.clone());
        Ok(enc)
    }

    fn stash_replay(&self, key: SessionKey, session: &Session) {
        if let Some(replay) = &session.replay {
            let window = *replay.lock();
            self.recent_replays
                .lock()
                .put(key, (window, Instant::now()));
        }
    }

    fn remove_session_if_same(&self, key: &SessionKey, session: &Arc<Session>) {
        if let Some(removed) = self.sessions.lock().remove_if_same(key, session) {
            self.stash_replay(*key, &removed);
            removed.close();
        }
    }

    fn sweep_idle(&self) {
        let expired = self.sessions.lock().sweep_expired();
        for (key, session) in expired {
            self.stash_replay(key, &session);
            session.close();
        }
    }

    fn close_all(&self) {
        let all = self.sessions.lock().drain_all();
        for (key, session) in all {
            self.stash_replay(key, &session);
            session.close();
        }
    }

    fn open(&self, key: &[u8], nonce: [u8; 12], data: &mut Vec<u8>) -> bool {
        let Ok(unbound) = UnboundKey::new(self.cipher.algorithm(), key) else {
            return false;
        };
        let opener = LessSafeKey::new(unbound);
        match opener.open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), data) {
            Ok(plain) => {
                let len = plain.len();
                data.truncate(len);
                true
            }
            Err(_) => false,
        }
    }

    fn seal(&self, key: &[u8], nonce: [u8; 12], data: &mut Vec<u8>) -> io::Result<()> {
        let unbound =
            UnboundKey::new(self.cipher.algorithm(), key).map_err(|_| invalid("aead key"))?;
        LessSafeKey::new(unbound)
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), data)
            .map_err(|_| invalid("seal"))
    }

    /// Decodes & authenticates one client packet before any session reuse or billing.
    fn decode(&self, packet: &[u8], from: SocketAddr) -> io::Result<DecodedPacket> {
        let key_len = self.cipher.algorithm().key_len();
        match &self.mode {
            Mode::Aead { key } => {
                let salt_len = self.cipher.salt_len();
                if packet.len() < salt_len + TAG {
                    return Err(invalid("short packet"));
                }
                let (salt, body) = packet.split_at(salt_len);
                let try_default_key = |dkey: &DefaultKey| -> Option<Vec<u8>> {
                    let subkey = dkey.create_session_key(salt);
                    let mut data = body.to_vec();
                    self.open(&subkey, [0; 12], &mut data).then_some(data)
                };
                let (reply_key, user, plain) = if let Some(store) = &self.store {
                    // O(1) fast path: check users already active from `from` first.
                    let hints = self.sessions.lock().hints_for_addr(from);
                    let mut found = None;
                    for (dkey, u) in hints {
                        if let Some(plain) = try_default_key(&dkey) {
                            found = Some((dkey, Some(u), plain));
                            break;
                        }
                    }
                    if found.is_none() {
                        let (derive_name, derive_fn) = legacy_key(key_len);
                        let index = store.derived(derive_name, derive_fn);
                        for (k, u) in index.list.iter() {
                            let dkey = DefaultKey::from_bytes(k);
                            if let Some(plain) = try_default_key(&dkey) {
                                found = Some((dkey, Some(u.clone()), plain));
                                break;
                            }
                        }
                    }
                    found.ok_or_else(|| invalid("unknown user"))?
                } else {
                    let key = key.as_ref().ok_or_else(|| invalid("no key"))?;
                    let subkey = key.create_session_key(salt);
                    let mut data = body.to_vec();
                    if !self.open(&subkey, [0; 12], &mut data) {
                        return Err(invalid("decrypt failed"));
                    }
                    (key.clone(), None, data)
                };
                let (dest, used) = crate::uot::socks_addr::parse_socks_packet_address(&plain)?
                    .ok_or_else(|| invalid("bad address"))?;
                let uid = user.as_ref().map(|u| u.uid);
                Ok(DecodedPacket {
                    key: SessionKey::Legacy { addr: from, uid },
                    user,
                    reply: Reply::Aead { key: reply_key },
                    dest,
                    payload: plain[used..].to_vec(),
                    packet_id: None,
                })
            }
            Mode::Aead2022 { psk, ecb_dec } => {
                let multi = self.store.is_some();
                let min = 16 + if multi { 16 } else { 0 } + TAG;
                if packet.len() < min {
                    return Err(invalid("short packet"));
                }
                let mut header = [0u8; 16];
                header.copy_from_slice(&packet[..16]);
                ecb_dec
                    .decrypt(&mut header, DecryptionContext::None)
                    .map_err(|_| invalid("header"))?;
                let mut offset = 16;
                let (upsk, user): (Box<[u8]>, Option<Arc<User>>) = if let Some(store) = &self.store
                {
                    let mut eih = [0u8; 16];
                    eih.copy_from_slice(&packet[16..32]);
                    ecb_dec
                        .decrypt(&mut eih, DecryptionContext::None)
                        .map_err(|_| invalid("eih"))?;
                    for (a, b) in eih.iter_mut().zip(header.iter()) {
                        *a ^= b;
                    }
                    offset = 32;
                    let index = store.derived(
                        if key_len == 16 {
                            "ss2022-16"
                        } else {
                            "ss2022-32"
                        },
                        upsk_hash(key_len),
                    );
                    let user = index
                        .map
                        .get(&eih[..])
                        .ok_or_else(|| invalid("unknown user"))?
                        .clone();
                    let upsk = user
                        .uuid
                        .as_bytes()
                        .get(..key_len)
                        .ok_or_else(|| invalid("short uuid"))?;
                    (upsk.into(), Some(user))
                } else {
                    (psk.clone(), None)
                };
                let client_session = u64::from_be_bytes(header[..8].try_into().unwrap());
                let packet_id = u64::from_be_bytes(header[8..16].try_into().unwrap());
                let subkey = session_subkey(&upsk, &header[..8]);
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&header[4..16]);
                let mut data = packet[offset..].to_vec();
                if !self.open(&subkey, nonce, &mut data) {
                    return Err(invalid("decrypt failed"));
                }
                // type(1) timestamp(8) padding_len(2) padding addr payload
                if data.len() < 11 || data[0] != 0 {
                    return Err(invalid("bad header type"));
                }
                let ts = u64::from_be_bytes(data[1..9].try_into().unwrap());
                if now_secs().abs_diff(ts) > 30 {
                    return Err(invalid("bad timestamp"));
                }
                let pad = u16::from_be_bytes([data[9], data[10]]) as usize;
                if pad > 900 {
                    return Err(invalid("bad padding length"));
                }
                let start = 11 + pad;
                if data.len() < start {
                    return Err(invalid("short padding"));
                }
                let (dest, used) =
                    crate::uot::socks_addr::parse_socks_packet_address(&data[start..])?
                        .ok_or_else(|| invalid("bad address"))?;
                let payload = data[start + used..].to_vec();
                let ecb_enc = self.get_or_build_ecb_enc(&upsk)?;
                let uid = user.as_ref().map(|u| u.uid);
                Ok(DecodedPacket {
                    key: SessionKey::Ss2022 {
                        uid,
                        client_session,
                    },
                    user,
                    reply: Reply::Aead2022 {
                        upsk,
                        ecb_enc,
                        client_session,
                        server_session: rand::random(),
                        packet_id: AtomicU64::new(0),
                    },
                    dest,
                    payload,
                    packet_id: Some(packet_id),
                })
            }
            Mode::Aead2022ChaCha { psk } => {
                let hints = if self.store.is_some() {
                    self.sessions.lock().chacha_hints_for_addr(from)
                } else {
                    Vec::new()
                };
                let (client_session, packet_id, user, upsk, dest, payload) =
                    decode_aead2022_chacha_packet_with_hints(
                        packet,
                        psk,
                        self.store.as_deref(),
                        &hints,
                    )?;
                let uid = user.as_ref().map(|u| u.uid);
                Ok(DecodedPacket {
                    key: SessionKey::Ss2022 {
                        uid,
                        client_session,
                    },
                    user,
                    reply: Reply::Aead2022ChaCha {
                        upsk,
                        client_session,
                        server_session: rand::random(),
                        packet_id: AtomicU64::new(0),
                    },
                    dest,
                    payload,
                    packet_id: Some(packet_id),
                })
            }
        }
    }

    fn encode_reply(
        &self,
        reply: &Reply,
        src: &NetLocation,
        payload: &[u8],
    ) -> io::Result<Vec<u8>> {
        let mut addr = vec![0u8; 1 + 1 + 255 + 2];
        let addr_len = crate::uot::socks_addr::write_socks_packet_address(&mut addr, src)?;
        addr.truncate(addr_len);
        match reply {
            Reply::Aead { key } => {
                let salt_len = self.cipher.salt_len();
                let salt: Vec<u8> = (0..salt_len).map(|_| rand::random::<u8>()).collect();
                let subkey = key.create_session_key(&salt);
                let mut body = addr;
                body.extend_from_slice(payload);
                self.seal(&subkey, [0; 12], &mut body)?;
                let mut out = salt;
                out.extend_from_slice(&body);
                Ok(out)
            }
            Reply::Aead2022 {
                upsk,
                ecb_enc,
                client_session,
                server_session,
                packet_id,
            } => {
                let mut header = [0u8; 16];
                header[..8].copy_from_slice(&server_session.to_be_bytes());
                header[8..]
                    .copy_from_slice(&packet_id.fetch_add(1, Ordering::Relaxed).to_be_bytes());
                let mut body = Vec::with_capacity(1 + 8 + 8 + 2 + addr.len() + payload.len() + TAG);
                body.push(1);
                body.extend_from_slice(&now_secs().to_be_bytes());
                body.extend_from_slice(&client_session.to_be_bytes());
                body.extend_from_slice(&0u16.to_be_bytes());
                body.extend_from_slice(&addr);
                body.extend_from_slice(payload);
                let subkey = session_subkey(upsk, &header[..8]);
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&header[4..16]);
                self.seal(&subkey, nonce, &mut body)?;
                ecb_enc
                    .less_safe_encrypt(&mut header, EncryptionContext::None)
                    .map_err(|_| invalid("header"))?;
                let mut out = header.to_vec();
                out.extend_from_slice(&body);
                Ok(out)
            }
            Reply::Aead2022ChaCha {
                upsk,
                client_session,
                server_session,
                packet_id,
            } => encode_aead2022_chacha_reply(
                upsk,
                *server_session,
                packet_id.fetch_add(1, Ordering::Relaxed),
                *client_session,
                src,
                payload,
            ),
        }
    }

    fn spawn_reply_task(self: &Arc<Self>, key: SessionKey, session: &Arc<Session>) {
        let Some(rx) = session.relay.rx.lock().take() else {
            return;
        };
        let server_weak = Arc::downgrade(self);
        let weak = Arc::downgrade(session);
        let selector = self.selector.clone();
        let resolver = self.resolver.clone();
        let peer = *session.client.lock();
        let meter = session.meter.clone();
        let cancel = session.cancel.clone();
        let task = crate::network_tasks::spawn(run_ss_relay_session(
            server_weak,
            key,
            weak,
            selector,
            resolver,
            peer,
            meter,
            cancel,
            rx,
        ));
        let abort = task.abort_handle();
        *session.relay.task.lock() = Some(abort.clone());
        if session.cancel.is_cancelled() {
            abort.abort();
        }
    }

    fn enqueue_delayed_uplink(
        self: &Arc<Self>,
        key: SessionKey,
        session: &Arc<Session>,
        data: Bytes,
        dest: NetLocation,
        deadline: tokio::time::Instant,
    ) {
        let payload_len = data.len();
        let tx = {
            let mut guard = session.uplink_tx.lock();
            if let Some(tx) = guard.as_ref() {
                tx.clone()
            } else {
                struct PacerDropGuard {
                    rx: mpsc::Receiver<PacerMsg>,
                    in_flight: usize,
                    meter: Arc<ConnMeter>,
                }

                impl Drop for PacerDropGuard {
                    fn drop(&mut self) {
                        self.rx.close();
                        let mut total = self.in_flight;
                        while let Ok((pkt, _, _)) = self.rx.try_recv() {
                            total = total.saturating_add(pkt.len());
                        }
                        if total > 0
                            && let Some(user) = self.meter.user()
                        {
                            user.refund(total);
                        }
                    }
                }

                let (tx, rx) = mpsc::channel::<PacerMsg>(UPLINK_PACER_CAP);
                let weak = Arc::downgrade(session);
                let server_weak = Arc::downgrade(self);
                let cancel = session.cancel.clone();
                let mut pacer_guard = PacerDropGuard {
                    rx,
                    in_flight: 0,
                    meter: session.meter.clone(),
                };
                let handle = crate::network_tasks::spawn(async move {
                    while let Some((pkt, dst, deadline)) = tokio::select! {
                        _ = cancel.cancelled() => None,
                        msg = pacer_guard.rx.recv() => msg,
                    } {
                        let len = pkt.len();
                        pacer_guard.in_flight = len;
                        if tokio::time::Instant::now() < deadline {
                            tokio::select! {
                                _ = cancel.cancelled() => return,
                                _ = tokio::time::sleep_until(deadline) => {}
                            }
                        }
                        let Some(session) = weak.upgrade() else {
                            return;
                        };
                        if session.meter.is_revoked() {
                            return;
                        }
                        match session.relay.send_to(pkt, dst) {
                            Ok(QueueOutcome::Queued) => {
                                pacer_guard.in_flight = 0;
                            }
                            Ok(QueueOutcome::DroppedFull) => {
                                pacer_guard.in_flight = 0;
                                if let Some(user) = session.meter.user() {
                                    user.refund(len);
                                }
                            }
                            Err(_) => {
                                if let Some(server) = server_weak.upgrade() {
                                    server.remove_session_if_same(&key, &session);
                                }
                                session.close();
                                return;
                            }
                        }
                    }
                });
                *session.uplink_task.lock() = Some(handle.abort_handle());
                *guard = Some(tx.clone());
                tx
            }
        };
        if tx.try_send((data, dest, deadline)).is_err()
            && let Some(user) = session.meter.user()
        {
            user.refund(payload_len);
        }
    }

    async fn handle(self: &Arc<Self>, packet: &[u8], from: SocketAddr) -> io::Result<()> {
        // 1. Authenticate/decrypt + SIP022 timestamp/padding validation BEFORE any session/admit/billing.
        let decoded = self.decode(packet, from)?;
        let DecodedPacket {
            key,
            user,
            reply,
            dest,
            payload,
            packet_id,
        } = decoded;

        // 2. Check existing non-revoked session; enforce ReplayWindow BEFORE updating client addr or billing.
        let mut revoked_evicted: Option<Arc<Session>> = None;
        let existing = {
            let mut table = self.sessions.lock();
            if let Some(s) = table.cache.peek(&key).cloned() {
                if s.meter.is_revoked() {
                    revoked_evicted = table.remove(&key);
                    None
                } else {
                    if let (Some(pid), Some(replay)) = (packet_id, &s.replay)
                        && !replay.lock().check_and_accept(pid)
                    {
                        return Err(invalid("replayed packet"));
                    }
                    let prev_addr = {
                        let mut client_guard = s.client.lock();
                        let prev = *client_guard;
                        if prev.ip() != from.ip()
                            && let (Some(store), Some(user)) = (&self.store, s.meter.user())
                            && !store.admit(user, Some(from.ip()))
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("device limit reached for uid {}", user.uid),
                            ));
                        }
                        if prev != from {
                            *client_guard = from;
                            s.meter.set_peer(from);
                        }
                        prev
                    };
                    if prev_addr != from
                        && let SessionKey::Ss2022 { uid, .. } = key
                        && let Reply::Aead2022ChaCha { ref upsk, .. } = s.reply
                        && let Some(user) = s.meter.user()
                    {
                        table.remove_chacha_hint(prev_addr, uid);
                        table.record_chacha_hint(from, uid, upsk, user);
                    }
                    table.cache.promote(&key);
                    Some(s)
                }
            } else {
                None
            }
        };
        if let Some(evicted) = revoked_evicted {
            self.stash_replay(key, &evicted);
            evicted.close();
        }

        let session = match existing {
            Some(s) => s,
            None => {
                // 3. For SS-2022 new session, check/accept replay window BEFORE bind_user_to / admit!
                let replay_window = if let Some(pid) = packet_id {
                    let mut window = {
                        let mut recent = self.recent_replays.lock();
                        if let Some((w, at)) = recent.pop(&key)
                            && at.elapsed() <= RECENT_REPLAY_TTL
                        {
                            w
                        } else {
                            ReplayWindow::default()
                        }
                    };
                    if !window.check_and_accept(pid) {
                        self.recent_replays
                            .lock()
                            .put(key, (window, Instant::now()));
                        return Err(invalid("replayed packet"));
                    }
                    Some(window)
                } else {
                    None
                };

                // 4. Admit user (device_limit) only after auth + timestamp + replay checks passed.
                let meter = ConnMeter::new(Some(from));
                if let (Some(store), Some(user)) = (&self.store, &user)
                    && let Err(e) = super::meter::bind_user_to(Some(&meter), store, user)
                {
                    if let Some(window) = replay_window {
                        self.recent_replays
                            .lock()
                            .put(key, (window, Instant::now()));
                    }
                    return Err(e);
                }

                let relay = match SsRelay::new() {
                    Ok(relay) => relay,
                    Err(e) => {
                        if let Some(window) = replay_window {
                            self.recent_replays
                                .lock()
                                .put(key, (window, Instant::now()));
                        }
                        return Err(e);
                    }
                };

                let new_session = Arc::new(Session {
                    relay,
                    client: Mutex::new(from),
                    meter,
                    cancel: CancellationToken::new(),
                    uplink_tx: Mutex::new(None),
                    uplink_task: Mutex::new(None),
                    replay: replay_window.map(Mutex::new),
                    reply,
                });

                let mut evicted: Option<(SessionKey, Arc<Session>)> = None;
                let mut race_winner: Option<Arc<Session>> = None;
                {
                    let mut table = self.sessions.lock();
                    if let Some(winner) = table.cache.peek(&key).cloned()
                        && !winner.meter.is_revoked()
                    {
                        table.cache.promote(&key);
                        race_winner = Some(winner);
                    } else {
                        evicted = table.insert(key, new_session.clone());
                    }
                }
                if let Some((evicted_key, evicted_session)) = evicted {
                    self.stash_replay(evicted_key, &evicted_session);
                    evicted_session.close();
                }

                if let Some(winner) = race_winner {
                    if let (Some(pid), Some(replay)) = (packet_id, &winner.replay)
                        && !replay.lock().check_and_accept(pid)
                    {
                        return Err(invalid("replayed packet"));
                    }
                    let prev_addr = {
                        let mut client_guard = winner.client.lock();
                        let prev = *client_guard;
                        if prev.ip() != from.ip()
                            && let (Some(store), Some(user)) = (&self.store, winner.meter.user())
                            && !store.admit(user, Some(from.ip()))
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("device limit reached for uid {}", user.uid),
                            ));
                        }
                        if prev != from {
                            *client_guard = from;
                            winner.meter.set_peer(from);
                        }
                        prev
                    };
                    if prev_addr != from
                        && let SessionKey::Ss2022 { uid, .. } = key
                        && let Reply::Aead2022ChaCha { ref upsk, .. } = winner.reply
                        && let Some(user) = winner.meter.user()
                    {
                        let mut table = self.sessions.lock();
                        table.remove_chacha_hint(prev_addr, uid);
                        table.record_chacha_hint(from, uid, upsk, user);
                    }
                    winner
                } else {
                    self.spawn_reply_task(key, &new_session);
                    new_session
                }
            }
        };

        // 5. Pre-transfer rate limit (non-blocking pacer on congestion) + post-send_to billing.
        let payload_len = payload.len();
        let data = Bytes::from(payload);
        if let Some(user) = session.meter.user() {
            match user.reserve_bounded(payload_len, MAX_UDP_DEBT_SECS) {
                Err(()) => return Ok(()),
                Ok(Some(wait)) => {
                    self.enqueue_delayed_uplink(
                        key,
                        &session,
                        data,
                        dest,
                        tokio::time::Instant::now() + wait,
                    );
                    return Ok(());
                }
                Ok(None) => {}
            }
        }

        match session.relay.send_to(data, dest) {
            Ok(QueueOutcome::Queued) => Ok(()),
            Ok(QueueOutcome::DroppedFull) => {
                if let Some(user) = session.meter.user() {
                    user.refund(payload_len);
                }
                Ok(())
            }
            Err(e) => {
                if let Some(user) = session.meter.user() {
                    user.refund(payload_len);
                }
                self.remove_session_if_same(&key, &session);
                session.close();
                Err(e)
            }
        }
    }
}

struct DestEntry {
    reply_identity: NetLocation,
    remote: Box<dyn AsyncMessageStream>,
    pending_writes: VecDeque<Bytes>,
    last_activity: tokio::time::Instant,
}

type ConnectFut = Pin<Box<dyn Future<Output = io::Result<crate::routing::ingress::UdpSetup>> + Send>>;

struct PendingConnect {
    dest: NetLocation,
    cache_policy_failure: bool,
    fut: ConnectFut,
    deadline: Pin<Box<tokio::time::Sleep>>,
    packets: Vec<Bytes>,
}

fn drain_dest_entry_writes(cx: &mut Context<'_>, entry: &mut DestEntry) -> bool {
    let mut wrote = false;
    while let Some(pkt) = entry.pending_writes.front() {
        match Pin::new(&mut entry.remote).poll_write_message(cx, pkt) {
            Poll::Ready(Ok(())) => {
                entry.pending_writes.pop_front();
                wrote = true;
            }
            Poll::Pending => return true,
            Poll::Ready(Err(_)) => return false,
        }
    }
    if wrote && Pin::new(&mut entry.remote).poll_flush_message(cx).is_ready() {
        // Flushed pending writes
    }
    true
}

fn send_to_dest_entry(cx: &mut Context<'_>, entry: &mut DestEntry, data: Bytes) -> bool {
    entry.last_activity = tokio::time::Instant::now();
    if !drain_dest_entry_writes(cx, entry) {
        return false;
    }
    if !entry.pending_writes.is_empty() {
        if entry.pending_writes.len() < 8 {
            entry.pending_writes.push_back(data);
        }
        return true;
    }
    match Pin::new(&mut entry.remote).poll_write_message(cx, &data) {
        Poll::Ready(Ok(())) => {
            match Pin::new(&mut entry.remote).poll_flush_message(cx) {
                Poll::Ready(Err(_)) => false,
                Poll::Ready(Ok(())) | Poll::Pending => true,
            }
        }
        Poll::Pending => {
            entry.pending_writes.push_back(data);
            true
        }
        Poll::Ready(Err(_)) => false,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_ss_relay_session(
    server_weak: std::sync::Weak<Server>,
    key: SessionKey,
    session_weak: std::sync::Weak<Session>,
    selector: LiveSelector,
    resolver: LiveResolver,
    peer: SocketAddr,
    meter: Arc<ConnMeter>,
    cancel: CancellationToken,
    rx: mpsc::Receiver<(Bytes, NetLocation)>,
) {
    let dest_cap = crate::resources::limits()
        .max_udp_destinations
        .unwrap_or(DEFAULT_MAX_UDP_DESTS_PER_SESSION)
        .max(1);
    run_ss_relay_session_with_limits(
        server_weak,
        key,
        session_weak,
        selector,
        resolver,
        peer,
        meter,
        cancel,
        rx,
        dest_cap,
        SESSION_SETUP_TIMEOUT,
        DEST_IDLE_TIMEOUT,
        DEST_IDLE_SWEEP_INTERVAL,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_ss_relay_session_with_limits(
    server_weak: std::sync::Weak<Server>,
    key: SessionKey,
    session_weak: std::sync::Weak<Session>,
    selector: LiveSelector,
    resolver: LiveResolver,
    peer: SocketAddr,
    meter: Arc<ConnMeter>,
    cancel: CancellationToken,
    mut rx: mpsc::Receiver<(Bytes, NetLocation)>,
    dest_cap: usize,
    setup_timeout: Duration,
    dest_idle_timeout: Duration,
    idle_sweep_interval: Duration,
) {
    const MAX_BLOCKED: usize = 16;
    const MAX_STARTUP_PACKETS: usize = 4;

    let mut cancelled = Box::pin(cancel.cancelled_owned());
    let mut first: Option<(NetLocation, DestEntry)> = None;
    let mut extra: Option<Box<IndexMap<NetLocation, DestEntry, FxBuildHasher>>> = None;
    let mut blocked: Option<Vec<NetLocation>> = None;
    let mut pending: Vec<PendingConnect> = Vec::new();
    let mut rx_closed = false;
    let mut poll_cursor: usize = 0;
    let mut last_selector_ptr = Arc::as_ptr(&selector.load_full()) as usize;
    let mut idle_sweep = Box::pin(tokio::time::interval(idle_sweep_interval));
    idle_sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let next_reply: Option<(NetLocation, Vec<u8>)> = std::future::poll_fn(|cx| {
            if cancelled.as_mut().poll(cx).is_ready() {
                return Poll::Ready(None);
            }

            // 1. Poll all in-flight outbound setups and enforce setup timeout.
            if !pending.is_empty() {
                let mut idx = 0;
                while idx < pending.len() {
                    let mut pend = pending.swap_remove(idx);
                    match pend.fut.as_mut().poll(cx) {
                        Poll::Ready(Ok(setup)) => {
                            let active_dests = (first.is_some() as usize)
                                + extra.as_ref().map_or(0, |m| m.len());
                            if active_dests >= dest_cap {
                                continue;
                            }
                            let remote = crate::tunnix::meter::payload_message_stream_uplink(
                                setup.stream,
                                &meter,
                            );
                            let mut entry = DestEntry {
                                reply_identity: setup.reply_identity,
                                remote,
                                pending_writes: VecDeque::new(),
                                last_activity: tokio::time::Instant::now(),
                            };
                            let mut alive = true;
                            for pkt in pend.packets {
                                if !send_to_dest_entry(cx, &mut entry, pkt) {
                                    alive = false;
                                    break;
                                }
                            }
                            if alive {
                                if first.is_none() {
                                    first = Some((pend.dest, entry));
                                } else {
                                    extra
                                        .get_or_insert_with(|| {
                                            Box::new(IndexMap::with_hasher(FxBuildHasher))
                                        })
                                        .insert(pend.dest, entry);
                                }
                            }
                        }
                        Poll::Ready(Err(e)) => {
                            if pend.cache_policy_failure
                                && crate::routing::ingress::is_policy_block(&e)
                            {
                                let list = blocked.get_or_insert_with(Vec::new);
                                if list.len() < MAX_BLOCKED && !list.contains(&pend.dest) {
                                    list.push(pend.dest);
                                }
                            }
                        }
                        Poll::Pending => {
                            if pend.deadline.as_mut().poll(cx).is_ready() {
                                // Setup timed out; drop pending connect.
                                continue;
                            }
                            pending.push(pend);
                            let last = pending.len() - 1;
                            if idx < last {
                                pending.swap(idx, last);
                            }
                            idx += 1;
                        }
                    }
                }
            }

            // 2. Drain inbound datagrams without blocking existing destinations behind pending dials.
            while !rx_closed {
                match rx.poll_recv(cx) {
                    Poll::Ready(Some((data, dest))) => {
                        let cur_selector = selector.load_full();
                        let cur_ptr = Arc::as_ptr(&cur_selector) as usize;
                        if cur_ptr != last_selector_ptr {
                            first = None;
                            extra = None;
                            blocked = None;
                            pending.clear();
                            poll_cursor = 0;
                            last_selector_ptr = cur_ptr;
                        }

                        if let Some((ref f_dest, ref mut f_entry)) = first
                            && *f_dest == dest
                        {
                            if !send_to_dest_entry(cx, f_entry, data) {
                                first = None;
                            }
                            continue;
                        }
                        if let Some(ref mut map) = extra
                            && let Some(entry) = map.get_mut(&dest)
                        {
                            if !send_to_dest_entry(cx, entry, data) {
                                map.swap_remove(&dest);
                            }
                            continue;
                        }
                        if let Some(pend) = pending.iter_mut().find(|p| p.dest == dest) {
                            if pend.packets.len() < MAX_STARTUP_PACKETS {
                                pend.packets.push(data);
                            }
                            continue;
                        }
                        if blocked.as_ref().is_some_and(|b| b.contains(&dest)) {
                            continue;
                        }

                        let active_dests = (first.is_some() as usize)
                            + extra.as_ref().map_or(0, |m| m.len())
                            + pending.len();
                        if active_dests >= dest_cap || pending.len() >= MAX_PENDING_CONNECTS {
                            continue;
                        }

                        let Ok(mut prepared) = cur_selector.prepare(dest.clone().into()) else {
                            continue;
                        };
                        crate::routing::ingress::classify_target(&cur_selector, &mut prepared, &data);
                        let may_depend_on_packet = matches!(
                            &prepared,
                            crate::client_proxy_selector::IngressTarget::Forward(target)
                                if cur_selector.should_sniff_udp(target)
                        );
                        let cache_policy_failure = !may_depend_on_packet
                            && matches!(
                                &prepared,
                                crate::client_proxy_selector::IngressTarget::Forward(target)
                                    if !target.is_fake_dns()
                            );
                        let require_ip_reply = !cur_selector.fake_dns_enabled();
                        let res_arc = resolver.load_full();
                        let fut: ConnectFut = Box::pin(async move {
                            crate::routing::ingress::connect_prepared_udp(
                                &cur_selector,
                                prepared,
                                &res_arc,
                                require_ip_reply,
                                Some(peer),
                            )
                            .await
                        });
                        let mut pend = PendingConnect {
                            dest,
                            cache_policy_failure,
                            fut,
                            deadline: Box::pin(tokio::time::sleep(setup_timeout)),
                            packets: Vec::with_capacity(MAX_STARTUP_PACKETS),
                        };
                        pend.packets.push(data);
                        match pend.fut.as_mut().poll(cx) {
                            Poll::Ready(Ok(setup)) => {
                                let remote = crate::tunnix::meter::payload_message_stream_uplink(
                                    setup.stream,
                                    &meter,
                                );
                                let mut entry = DestEntry {
                                    reply_identity: setup.reply_identity,
                                    remote,
                                    pending_writes: VecDeque::new(),
                                    last_activity: tokio::time::Instant::now(),
                                };
                                if send_to_dest_entry(cx, &mut entry, pend.packets.pop().unwrap()) {
                                    if first.is_none() {
                                        first = Some((pend.dest, entry));
                                    } else {
                                        extra
                                            .get_or_insert_with(|| {
                                                Box::new(IndexMap::with_hasher(FxBuildHasher))
                                            })
                                            .insert(pend.dest, entry);
                                    }
                                }
                            }
                            Poll::Ready(Err(e)) => {
                                if pend.cache_policy_failure
                                    && crate::routing::ingress::is_policy_block(&e)
                                {
                                    let list = blocked.get_or_insert_with(Vec::new);
                                    if list.len() < MAX_BLOCKED && !list.contains(&pend.dest) {
                                        list.push(pend.dest);
                                    }
                                }
                            }
                            Poll::Pending => {
                                let _ = pend.deadline.as_mut().poll(cx);
                                pending.push(pend);
                            }
                        }
                    }
                    Poll::Ready(None) => {
                        rx_closed = true;
                        break;
                    }
                    Poll::Pending => break,
                }
            }

            // 3. Evict idle destination entries periodically.
            while idle_sweep.as_mut().poll_tick(cx).is_ready() {
                if let Some((_, ref entry)) = first
                    && entry.last_activity.elapsed() >= dest_idle_timeout
                {
                    first = None;
                }
                if let Some(ref mut map) = extra {
                    map.retain(|_, entry| entry.last_activity.elapsed() < dest_idle_timeout);
                }
            }

            // 4. Flush pending writes & poll replies round-robin across [first] + extra.
            thread_local! {
                static SS_REPLY_SCRATCH: std::cell::Cell<Option<Box<[u8]>>> =
                    const { std::cell::Cell::new(None) };
            }
            struct ScratchGuard(Option<Box<[u8]>>);
            impl Drop for ScratchGuard {
                fn drop(&mut self) {
                    if let Some(buf) = self.0.take() {
                        let _ = SS_REPLY_SCRATCH.try_with(|cell| {
                            if cell.take().is_none() {
                                cell.set(Some(buf));
                            }
                        });
                    }
                }
            }
            let mut scratch = ScratchGuard(Some(
                SS_REPLY_SCRATCH
                    .try_with(|cell| cell.take())
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| vec![0u8; 65535].into_boxed_slice()),
            ));
            let buf: &mut [u8] = scratch.0.as_mut().unwrap();

            let mut poll_entry = |entry: &mut DestEntry| -> Result<Option<(NetLocation, Vec<u8>)>, ()> {
                if !drain_dest_entry_writes(cx, entry) {
                    return Err(());
                }
                let mut rbuf = tokio::io::ReadBuf::new(buf);
                match Pin::new(&mut entry.remote).poll_read_message(cx, &mut rbuf) {
                    Poll::Ready(Ok(())) => {
                        let n = rbuf.filled().len();
                        if n == 0 && entry.remote.read_message_eof_on_empty() {
                            return Err(());
                        }
                        entry.last_activity = tokio::time::Instant::now();
                        Ok(Some((entry.reply_identity.clone(), rbuf.filled().to_vec())))
                    }
                    Poll::Ready(Err(_)) => Err(()),
                    Poll::Pending => Ok(None),
                }
            };

            let has_first = usize::from(first.is_some());
            let extra_len = extra.as_ref().map_or(0, |m| m.len());
            let total = has_first + extra_len;
            if total > 0 {
                let start = poll_cursor % total;
                let mut dead_first = false;
                let mut dead_extra: Vec<NetLocation> = Vec::new();
                let mut reply_out: Option<(NetLocation, Vec<u8>)> = None;

                for step in 0..total {
                    let slot = (start + step) % total;
                    if has_first == 1 && slot == 0 {
                        if let Some((_, ref mut entry)) = first {
                            match poll_entry(entry) {
                                Ok(Some(reply)) => {
                                    poll_cursor = (slot + 1) % total;
                                    reply_out = Some(reply);
                                    break;
                                }
                                Ok(None) => {}
                                Err(()) => dead_first = true,
                            }
                        }
                    } else if let Some(ref mut map) = extra
                        && let Some((k, entry)) = map.get_index_mut(slot - has_first)
                    {
                        match poll_entry(entry) {
                            Ok(Some(reply)) => {
                                poll_cursor = (slot + 1) % total;
                                reply_out = Some(reply);
                                break;
                            }
                            Ok(None) => {}
                            Err(()) => dead_extra.push(k.clone()),
                        }
                    }
                }

                if dead_first {
                    first = None;
                }
                if let Some(ref mut map) = extra {
                    for k in dead_extra {
                        map.swap_remove(&k);
                    }
                }
                if let Some(reply) = reply_out {
                    return Poll::Ready(Some(reply));
                }
            }

            if rx_closed
                && first.is_none()
                && extra.as_ref().is_none_or(|m| m.is_empty())
                && pending.is_empty()
            {
                return Poll::Ready(None);
            }
            Poll::Pending
        })
        .await;

        let Some((src, data)) = next_reply else {
            return;
        };
        let Some(session) = session_weak.upgrade() else {
            return;
        };
        session.relay.touch();
        if session.meter.is_revoked() {
            return;
        }
        let payload_len = data.len();
        if let Some(user) = session.meter.user() {
            match user.reserve_bounded(payload_len, MAX_UDP_DEBT_SECS) {
                Err(()) => continue,
                Ok(Some(wait)) => {
                    let sleep = Box::pin(tokio::time::sleep(wait));
                    tokio::select! {
                        _ = cancelled.as_mut() => {
                            user.refund(payload_len);
                            return;
                        }
                        _ = sleep => {}
                    }
                }
                Ok(None) => {}
            }
        }
        let Some(server) = server_weak.upgrade() else {
            return;
        };
        let Ok(out) = server.encode_reply(&session.reply, &src, &data) else {
            if let Some(user) = session.meter.user() {
                user.refund(payload_len);
            }
            continue;
        };
        let to = *session.client.lock();
        match server.socket.send_to(&out, to).await {
            Ok(_) => {
                session.meter.count_down(payload_len);
            }
            Err(e) => {
                if let Some(user) = session.meter.user() {
                    user.refund(payload_len);
                }
                if is_permanent_udp_send_error(&e) {
                    server.remove_session_if_same(&key, &session);
                    session.close();
                    return;
                }
            }
        }
    }
}

fn shard_for(addr: SocketAddr, worker_count: usize) -> usize {
    let mut hasher = FxHasher::default();
    addr.hash(&mut hasher);
    (hasher.finish() as usize) % worker_count
}

struct ShutdownGuard {
    handles: Vec<tokio::task::AbortHandle>,
    server: Arc<Server>,
}

impl Drop for ShutdownGuard {
    fn drop(&mut self) {
        for h in &self.handles {
            h.abort();
        }
        self.server.close_all();
    }
}

pub(crate) struct SsUdpLiveHandle {
    selector: LiveSelector,
    resolver: LiveResolver,
    task: Option<JoinHandle<()>>,
}

pub(crate) struct StagedSsUdpUpdate {
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
}

impl SsUdpLiveHandle {
    pub(crate) async fn spawn(
        addr: SocketAddr,
        config: &ResolvedServerConfig,
        resolver: Arc<dyn Resolver>,
        admission: Option<tokio_util::sync::CancellationToken>,
    ) -> io::Result<Self> {
        let (cipher, mode, store, selector_arc) = build_ss_udp_parts(config, &resolver)?;
        let selector = LiveSelector::new(selector_arc);
        let live_resolver = LiveResolver::new(resolver);
        let max_sessions = crate::resources::limits()
            .max_udp_destinations
            .unwrap_or(DEFAULT_MAX_UDP_SESSIONS)
            .max(1);
        let worker_count = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 32);

        let socket = Arc::new(UdpSocket::bind(addr).await?);
        println!("Starting Shadowsocks UDP server at {addr}");
        let server = Arc::new(Server::new(
            socket.clone(),
            cipher,
            mode,
            store,
            selector.clone(),
            live_resolver.clone(),
            max_sessions,
        ));

        let mut worker_txs = Vec::with_capacity(worker_count);
        let mut child_aborts = Vec::with_capacity(worker_count + 1);
        for _ in 0..worker_count {
            let (tx, mut rx) = mpsc::channel::<(Bytes, SocketAddr)>(WORKER_QUEUE_CAP);
            let srv = server.clone();
            let worker_handle = crate::network_tasks::spawn(async move {
                while let Some((pkt, from)) = rx.recv().await {
                    if let Err(e) = srv.handle(&pkt, from).await {
                        log::debug!("Shadowsocks UDP from {from}: {e}");
                    }
                }
            });
            child_aborts.push(worker_handle.abort_handle());
            worker_txs.push(tx);
        }

        let sweep_srv = server.clone();
        let sweep_handle = crate::network_tasks::spawn(async move {
            let mut sweep = tokio::time::interval(Duration::from_secs(30));
            loop {
                sweep.tick().await;
                sweep_srv.sweep_idle();
            }
        });
        child_aborts.push(sweep_handle.abort_handle());

        let task = crate::network_tasks::spawn(async move {
            let _guard = ShutdownGuard {
                handles: child_aborts,
                server,
            };
            if let Some(admission) = admission {
                admission.cancelled().await;
            }
            let mut buf = vec![0u8; 65536];
            loop {
                let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                    continue;
                };
                let shard = shard_for(from, worker_count);
                let _ = worker_txs[shard].try_send((Bytes::copy_from_slice(&buf[..n]), from));
            }
        });

        Ok(Self {
            selector,
            resolver: live_resolver,
            task: Some(task),
        })
    }

    pub(crate) fn prepare_update(
        &self,
        config: &ResolvedServerConfig,
        resolver: Arc<dyn Resolver>,
    ) -> io::Result<StagedSsUdpUpdate> {
        let (_, _, _, selector) = build_ss_udp_parts(config, &resolver)?;
        Ok(StagedSsUdpUpdate { selector, resolver })
    }

    pub(crate) fn commit_update(&mut self, update: StagedSsUdpUpdate) {
        self.selector.store(update.selector);
        self.resolver.store(update.resolver);
    }

    pub(crate) async fn stop(mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for SsUdpLiveHandle {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

pub(crate) fn listener_key_parts(
    config: &ResolvedServerConfig,
) -> io::Result<(ShadowsocksCipher, [u8; 32])> {
    let ResolvedServerProxyConfig::Shadowsocks { config: ss, .. } = &config.protocol else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "UDP listener transport is only supported for Shadowsocks",
        ));
    };
    let (cipher, digest_input): (ShadowsocksCipher, Vec<u8>) = match ss {
        ShadowsocksConfig::Legacy { cipher, password } => (*cipher, password.as_bytes().to_vec()),
        ShadowsocksConfig::Aead2022 {
            cipher, key_bytes, ..
        } => {
            if cipher.algorithm().key_len() != key_bytes.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Shadowsocks 2022 key must be {} bytes",
                        cipher.algorithm().key_len()
                    ),
                ));
            }
            (*cipher, key_bytes.to_vec())
        }
    };
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &digest_input);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    Ok((cipher, out))
}

type SsUdpParts = (
    ShadowsocksCipher,
    Mode,
    Option<Arc<UserStore>>,
    Arc<ClientProxySelector>,
);

fn build_ss_udp_parts(
    config: &ResolvedServerConfig,
    resolver: &Arc<dyn Resolver>,
) -> io::Result<SsUdpParts> {
    let ResolvedServerProxyConfig::Shadowsocks { config: ss, .. } = &config.protocol else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "UDP listener transport is only supported for Shadowsocks",
        ));
    };
    let (cipher, mode, store) = match ss {
        ShadowsocksConfig::Legacy { cipher, password } => {
            let store = lookup_store(password);
            let key = store
                .is_none()
                .then(|| DefaultKey::new(password, cipher.algorithm().key_len()));
            (*cipher, Mode::Aead { key }, store)
        }
        ShadowsocksConfig::Aead2022 {
            cipher, key_bytes, ..
        } => {
            if cipher.algorithm().key_len() != key_bytes.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Shadowsocks 2022 key must be {} bytes",
                        cipher.algorithm().key_len()
                    ),
                ));
            }
            use base64::Engine as _;
            let store = lookup_store(&base64::engine::general_purpose::STANDARD.encode(key_bytes));
            let mode = if cipher.name() == "chacha20-ietf-poly1305" {
                Mode::Aead2022ChaCha {
                    psk: key_bytes.clone(),
                }
            } else {
                let ecb_dec = Arc::new(aes_ecb_decryptor(key_bytes)?);
                Mode::Aead2022 {
                    psk: key_bytes.clone(),
                    ecb_dec,
                }
            };
            (*cipher, mode, store)
        }
    };
    let selector = Arc::new(
        crate::tcp::tcp_client_handler_factory::create_tcp_client_proxy_selector(
            config.rules.clone().into_vec(),
            resolver.clone(),
        )?
        .with_sniff(config.sniff)
        .with_route_only(config.route_only)
        .with_dns_interception(resolver.clone(), super::dns_hijack()),
    );
    Ok((cipher, mode, store, selector))
}

/// Starts the UDP side of a Shadowsocks server entry.
pub async fn start(
    config: ResolvedServerConfig,
    resolver: Arc<dyn Resolver>,
) -> io::Result<Vec<JoinHandle<()>>> {
    let ResolvedServerConfig {
        bind_location,
        protocol,
        rules,
        sniff,
        route_only,
        ..
    } = config;
    let ResolvedServerProxyConfig::Shadowsocks { config: ss, .. } = protocol else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "UDP listener transport is only supported for Shadowsocks",
        ));
    };
    let (cipher, mode, store) = match ss {
        ShadowsocksConfig::Legacy { cipher, password } => {
            let store = lookup_store(&password);
            let key = store
                .is_none()
                .then(|| DefaultKey::new(&password, cipher.algorithm().key_len()));
            (cipher, Mode::Aead { key }, store)
        }
        ShadowsocksConfig::Aead2022 {
            cipher, key_bytes, ..
        } => {
            if cipher.algorithm().key_len() != key_bytes.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Shadowsocks 2022 key must be {} bytes",
                        cipher.algorithm().key_len()
                    ),
                ));
            }
            use base64::Engine as _;
            let store = lookup_store(&base64::engine::general_purpose::STANDARD.encode(&key_bytes));
            let mode = if cipher.name() == "chacha20-ietf-poly1305" {
                Mode::Aead2022ChaCha { psk: key_bytes }
            } else {
                let ecb_dec = Arc::new(aes_ecb_decryptor(&key_bytes)?);
                Mode::Aead2022 {
                    psk: key_bytes,
                    ecb_dec,
                }
            };
            (cipher, mode, store)
        }
    };
    let addresses = match bind_location {
        BindLocation::Address(addresses) => {
            let mut out = Vec::new();
            for a in addresses.into_vec() {
                out.extend(a.to_socket_addrs()?);
            }
            out
        }
        _ => return Err(io::Error::other("Shadowsocks UDP needs an address")),
    };
    let selector = Arc::new(
        crate::tcp::tcp_client_handler_factory::create_tcp_client_proxy_selector(
            rules.into_vec(),
            resolver.clone(),
        )?
        .with_sniff(sniff)
        .with_route_only(route_only)
        .with_dns_interception(resolver.clone(), super::dns_hijack()),
    );
    let max_sessions = crate::resources::limits()
        .max_udp_destinations
        .unwrap_or(DEFAULT_MAX_UDP_SESSIONS)
        .max(1);
    let worker_count = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 32);

    let mut handles = Vec::new();
    for addr in addresses {
        let socket = Arc::new(UdpSocket::bind(addr).await?);
        println!("Starting Shadowsocks UDP server at {addr}");
        let server = Arc::new(Server::new(
            socket.clone(),
            cipher,
            mode.clone(),
            store.clone(),
            selector.clone(),
            resolver.clone(),
            max_sessions,
        ));

        let mut worker_txs = Vec::with_capacity(worker_count);
        let mut child_aborts = Vec::with_capacity(worker_count + 1);
        for _ in 0..worker_count {
            let (tx, mut rx) = mpsc::channel::<(Bytes, SocketAddr)>(WORKER_QUEUE_CAP);
            let srv = server.clone();
            let worker_handle = crate::network_tasks::spawn(async move {
                while let Some((pkt, from)) = rx.recv().await {
                    if let Err(e) = srv.handle(&pkt, from).await {
                        log::debug!("Shadowsocks UDP from {from}: {e}");
                    }
                }
            });
            child_aborts.push(worker_handle.abort_handle());
            worker_txs.push(tx);
        }

        let sweep_srv = server.clone();
        let sweep_handle = crate::network_tasks::spawn(async move {
            let mut sweep = tokio::time::interval(Duration::from_secs(30));
            loop {
                sweep.tick().await;
                sweep_srv.sweep_idle();
            }
        });
        child_aborts.push(sweep_handle.abort_handle());

        handles.push(crate::network_tasks::spawn(async move {
            let _guard = ShutdownGuard {
                handles: child_aborts,
                server,
            };
            let mut buf = vec![0u8; 65536];
            loop {
                let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                    continue;
                };
                let shard = shard_for(from, worker_count);
                let _ = worker_txs[shard].try_send((Bytes::copy_from_slice(&buf[..n]), from));
            }
        }));
    }
    Ok(handles)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnix::UserSpec;

    #[test]
    fn hchacha20_matches_draft_irtf_cfrg_test_vector() {
        // draft-irtf-cfrg-xchacha Section A.2 test vector
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let nonce: [u8; 16] = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a,
            0x00, 0x00, 0x00, 0x00, 0x31, 0x41, 0x59, 0x27,
        ];
        let expected: [u8; 32] = [
            0x82, 0x41, 0x3b, 0x42, 0x27, 0xb2, 0x7b, 0xfe,
            0xd3, 0x0e, 0x42, 0x50, 0x8a, 0x87, 0x7d, 0x73,
            0xa0, 0xf9, 0xe4, 0xd5, 0x8a, 0x74, 0xa8, 0x53,
            0xc1, 0x2e, 0xc4, 0x13, 0x26, 0xd3, 0xec, 0xdc,
        ];
        assert_eq!(hchacha20(&key, &nonce), expected);
    }

    #[test]
    fn ss2022_chacha20_udp_single_and_multi_user_packet_roundtrip() {
        let psk = [0x33u8; 32];
        let store = UserStore::new("ss2022-udp-test");
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        store.sync(&[
            UserSpec {
                uid: 1,
                uuid: "short".into(),
                speed_limit: 0,
                device_limit: 0,
            },
            UserSpec {
                uid: 7,
                uuid: uuid.into(),
                speed_limit: 0,
                device_limit: 0,
            },
        ]);
        let upsk = &uuid.as_bytes()[..32];

        let build_req = |key: &[u8], client_session: u64| {
            let nonce: [u8; 24] = rand::random();
            let mut body = Vec::new();
            body.extend_from_slice(&client_session.to_be_bytes());
            body.extend_from_slice(&1u64.to_be_bytes()); // packet_id
            body.push(0); // client packet type
            body.extend_from_slice(&now_secs().to_be_bytes());
            body.extend_from_slice(&0u16.to_be_bytes()); // pad len
            let mut addr = vec![0u8; 32];
            let alen = crate::uot::socks_addr::write_socks_packet_address(
                &mut addr,
                &NetLocation::from_ip_addr("1.1.1.1".parse().unwrap(), 53),
            )
            .unwrap();
            body.extend_from_slice(&addr[..alen]);
            body.extend_from_slice(b"dns-query");
            xchacha20_poly1305_seal(key, &nonce, &mut body).unwrap();
            let mut pkt = nonce.to_vec();
            pkt.extend_from_slice(&body);
            pkt
        };

        // Single-PSK decode + reply encode
        let single_pkt = build_req(&psk, 0x1122334455667788);
        let (cs, user, decoded_upsk, dest, payload) =
            decode_aead2022_chacha_packet(&single_pkt, &psk, None).unwrap();
        assert_eq!(cs, 0x1122334455667788);
        assert!(user.is_none());
        assert_eq!(dest.to_string(), "1.1.1.1:53");
        assert_eq!(&payload, b"dns-query");
        let reply = encode_aead2022_chacha_reply(
            &decoded_upsk,
            0x9988776655443322,
            0,
            cs,
            &dest,
            b"dns-resp",
        )
        .unwrap();
        let plain_reply = xchacha20_poly1305_open(
            &decoded_upsk,
            reply[..24].try_into().unwrap(),
            &reply[24..],
        )
        .unwrap();
        assert_eq!(plain_reply[16], 1); // server packet type

        // Multi-user trial decode skips short UUID and identifies uid=7
        let multi_pkt = build_req(upsk, 0xCAFEBABE);
        let (cs, user, _, dest, payload) =
            decode_aead2022_chacha_packet(&multi_pkt, &psk, Some(&store)).unwrap();
        assert_eq!(cs, 0xCAFEBABE);
        assert_eq!(user.unwrap().uid, 7);
        assert_eq!(dest.to_string(), "1.1.1.1:53");
        assert_eq!(&payload, b"dns-query");
    }

    #[test]
    fn upsk_hash_rejects_short_uuid_without_panicking() {
        let store = UserStore::new("short-uuid-test");
        store.sync(&[UserSpec {
            uid: 1,
            uuid: "short".into(),
            speed_limit: 0,
            device_limit: 0,
        }]);
        assert!(store.derived("test-h16", upsk_hash(16)).map.is_empty());
        assert!(store.derived("test-h32", upsk_hash(32)).map.is_empty());
        assert!(store.derived("test-p32", upsk_psk32).list.is_empty());
    }

    fn build_ss2022_aes_packet(
        psk: &[u8],
        upsk: &[u8],
        eih_mode: bool,
        client_session: u64,
        packet_id: u64,
        ts: u64,
        pad_len: usize,
        dest: &NetLocation,
        payload: &[u8],
    ) -> Vec<u8> {
        let alg = if psk.len() == 16 {
            &aws_lc_rs::aead::AES_128_GCM
        } else {
            &aws_lc_rs::aead::AES_256_GCM
        };
        let enc = aes_ecb_encryptor(psk).unwrap();
        let mut header = [0u8; 16];
        header[..8].copy_from_slice(&client_session.to_be_bytes());
        header[8..16].copy_from_slice(&packet_id.to_be_bytes());
        let plain_header = header;
        enc.less_safe_encrypt(&mut header, EncryptionContext::None)
            .unwrap();

        let mut out = header.to_vec();
        if eih_mode {
            let hash = blake3::hash(upsk);
            let mut eih = [0u8; 16];
            eih.copy_from_slice(&hash.as_bytes()[..16]);
            for (a, b) in eih.iter_mut().zip(plain_header.iter()) {
                *a ^= b;
            }
            enc.less_safe_encrypt(&mut eih, EncryptionContext::None)
                .unwrap();
            out.extend_from_slice(&eih);
        }

        let mut addr = vec![0u8; 32];
        let alen = crate::uot::socks_addr::write_socks_packet_address(&mut addr, dest).unwrap();
        addr.truncate(alen);

        let mut body = Vec::new();
        body.push(0);
        body.extend_from_slice(&ts.to_be_bytes());
        body.extend_from_slice(&(pad_len as u16).to_be_bytes());
        body.resize(body.len() + pad_len, 0x55);
        body.extend_from_slice(&addr);
        body.extend_from_slice(payload);

        let subkey = session_subkey(upsk, &plain_header[..8]);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&plain_header[4..16]);
        let unbound = UnboundKey::new(alg, &subkey).unwrap();
        LessSafeKey::new(unbound)
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut body)
            .unwrap();
        out.extend_from_slice(&body);
        out
    }

    fn build_ss2022_chacha_packet(
        upsk: &[u8],
        client_session: u64,
        packet_id: u64,
        ts: u64,
        dest: &NetLocation,
        payload: &[u8],
    ) -> Vec<u8> {
        let nonce: [u8; 24] = rand::random();
        let mut body = Vec::new();
        body.extend_from_slice(&client_session.to_be_bytes());
        body.extend_from_slice(&packet_id.to_be_bytes());
        body.push(0);
        body.extend_from_slice(&ts.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        let mut addr = vec![0u8; 32];
        let alen = crate::uot::socks_addr::write_socks_packet_address(&mut addr, dest).unwrap();
        body.extend_from_slice(&addr[..alen]);
        body.extend_from_slice(payload);
        xchacha20_poly1305_seal(upsk, &nonce, &mut body).unwrap();
        let mut pkt = nonce.to_vec();
        pkt.extend_from_slice(&body);
        pkt
    }

    fn build_legacy_aead_packet(
        cipher: ShadowsocksCipher,
        password: &str,
        dest: &NetLocation,
        payload: &[u8],
    ) -> Vec<u8> {
        let salt: Vec<u8> = (0..cipher.salt_len()).map(|_| rand::random::<u8>()).collect();
        let dkey = DefaultKey::new(password, cipher.algorithm().key_len());
        let subkey = dkey.create_session_key(&salt);
        let mut addr = vec![0u8; 32];
        let alen = crate::uot::socks_addr::write_socks_packet_address(&mut addr, dest).unwrap();
        let mut body = addr[..alen].to_vec();
        body.extend_from_slice(payload);
        let unbound = UnboundKey::new(cipher.algorithm(), &subkey).unwrap();
        LessSafeKey::new(unbound)
            .seal_in_place_append_tag(Nonce::assume_unique_for_key([0; 12]), Aad::empty(), &mut body)
            .unwrap();
        let mut out = salt;
        out.extend_from_slice(&body);
        out
    }

    fn decode_legacy_aead_reply(
        cipher: ShadowsocksCipher,
        password: &str,
        packet: &[u8],
    ) -> Option<Vec<u8>> {
        let salt_len = cipher.salt_len();
        if packet.len() < salt_len + TAG {
            return None;
        }
        let dkey = DefaultKey::new(password, cipher.algorithm().key_len());
        let subkey = dkey.create_session_key(&packet[..salt_len]);
        let mut body = packet[salt_len..].to_vec();
        let unbound = UnboundKey::new(cipher.algorithm(), &subkey).ok()?;
        let len = LessSafeKey::new(unbound)
            .open_in_place(Nonce::assume_unique_for_key([0; 12]), Aad::empty(), &mut body)
            .ok()?
            .len();
        body.truncate(len);
        let (_, used) = crate::uot::socks_addr::parse_socks_packet_address(&body).ok()??;
        Some(body[used..].to_vec())
    }

    fn decode_ss2022_aes_reply(upsk: &[u8], packet: &[u8]) -> Option<Vec<u8>> {
        let alg = if upsk.len() == 16 {
            &aws_lc_rs::aead::AES_128_GCM
        } else {
            &aws_lc_rs::aead::AES_256_GCM
        };
        if packet.len() < 16 + TAG {
            return None;
        }
        let dec = aes_ecb_decryptor(upsk).ok()?;
        let mut header = [0u8; 16];
        header.copy_from_slice(&packet[..16]);
        dec.decrypt(&mut header, DecryptionContext::None).ok()?;
        let subkey = session_subkey(upsk, &header[..8]);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&header[4..16]);
        let mut body = packet[16..].to_vec();
        let unbound = UnboundKey::new(alg, &subkey).ok()?;
        let len = LessSafeKey::new(unbound)
            .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut body)
            .ok()?
            .len();
        body.truncate(len);
        if body.len() < 19 || body[0] != 1 {
            return None;
        }
        let pad = u16::from_be_bytes([body[17], body[18]]) as usize;
        let (_, used) = crate::uot::socks_addr::parse_socks_packet_address(&body[19 + pad..]).ok()??;
        Some(body[19 + pad + used..].to_vec())
    }

    async fn test_server(
        cipher: ShadowsocksCipher,
        mode: Mode,
        store: Option<Arc<UserStore>>,
        rules_yaml: &str,
        max_sessions: usize,
    ) -> (Arc<Server>, SocketAddr, Arc<UdpSocket>) {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = sock.local_addr().unwrap();
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let rules = crate::config::test_support::from_yaml(rules_yaml).unwrap();
        let selector = Arc::new(
            crate::tcp::tcp_client_handler_factory::create_test_selector(rules, resolver.clone())
                .unwrap(),
        );
        let server = Arc::new(Server::new(
            sock.clone(),
            cipher,
            mode,
            store,
            selector,
            resolver,
            max_sessions,
        ));
        (server, addr, sock)
    }

    #[test]
    fn replay_window_64_bit_boundary_cases() {
        let mut w = ReplayWindow::default();
        assert!(w.check_and_accept(0));
        assert!(!w.check_and_accept(0));
        assert!(w.check_and_accept(1));
        assert!(w.check_and_accept(64));
        assert!(w.check_and_accept(10));
        assert!(!w.check_and_accept(64));
        assert!(!w.check_and_accept(10));
        assert!(w.check_and_accept(65));
        assert!(!w.check_and_accept(1)); // diff = 64 -> out of window
        assert!(w.check_and_accept(2)); // diff = 63 -> edge in window
        assert!(!w.check_and_accept(2));
    }

    #[tokio::test]
    async fn t1_ss2022_same_client_session_isolated_by_uid() {
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let dest = NetLocation::from_ip_addr(target_addr.ip(), target_addr.port());

        let psk = [0x11u8; 16];
        let u1_uuid = "11111111-1111-4111-8111-111111111111";
        let u2_uuid = "22222222-2222-4222-8222-222222222222";
        let store = UserStore::new("t1-aes128");
        store.sync(&[
            UserSpec { uid: 1, uuid: u1_uuid.into(), speed_limit: 0, device_limit: 0 },
            UserSpec { uid: 2, uuid: u2_uuid.into(), speed_limit: 0, device_limit: 0 },
        ]);
        let cipher = ShadowsocksCipher::try_from("aes-128-gcm").unwrap();
        let mode = Mode::Aead2022 {
            psk: Box::from(psk),
            ecb_dec: Arc::new(aes_ecb_decryptor(&psk).unwrap()),
        };
        let (server, server_addr, _srv_sock) =
            test_server(cipher, mode, Some(store.clone()), "- mask: 0.0.0.0/0\n  action: allow\n", 16).await;

        let c1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let c2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let shared_cs = 0xDEAD_BEEF_CAFE_BABEu64;

        let p1 = build_ss2022_aes_packet(
            &psk,
            &u1_uuid.as_bytes()[..16],
            true,
            shared_cs,
            0,
            now_secs(),
            0,
            &dest,
            b"from-u1",
        );
        let p2 = build_ss2022_aes_packet(
            &psk,
            &u2_uuid.as_bytes()[..16],
            true,
            shared_cs,
            0,
            now_secs(),
            0,
            &dest,
            b"from-u2-xx",
        );

        server.handle(&p1, c1.local_addr().unwrap()).await.unwrap();
        server.handle(&p2, c2.local_addr().unwrap()).await.unwrap();
        assert_eq!(server.sessions.lock().cache.len(), 2);

        // Echo back from target for both requests and verify each client gets its own encrypted reply.
        let mut buf = [0u8; 256];
        for _ in 0..2 {
            let (n, src) = tokio::time::timeout(Duration::from_secs(2), target.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let reply_payload = if &buf[..n] == b"from-u1" { b"reply1".as_slice() } else { b"reply22".as_slice() };
            target.send_to(reply_payload, src).await.unwrap();
        }

        let (n1, from1) = tokio::time::timeout(Duration::from_secs(2), c1.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(from1, server_addr);
        assert_eq!(decode_ss2022_aes_reply(&u1_uuid.as_bytes()[..16], &buf[..n1]).unwrap(), b"reply1");
        assert!(decode_ss2022_aes_reply(&u2_uuid.as_bytes()[..16], &buf[..n1]).is_none());

        let (n2, from2) = tokio::time::timeout(Duration::from_secs(2), c2.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(from2, server_addr);
        assert_eq!(decode_ss2022_aes_reply(&u2_uuid.as_bytes()[..16], &buf[..n2]).unwrap(), b"reply22");
        assert!(decode_ss2022_aes_reply(&u1_uuid.as_bytes()[..16], &buf[..n2]).is_none());

        let by_uid: std::collections::HashMap<i64, (u64, u64)> = store
            .take_traffic(0)
            .into_iter()
            .map(|t| (t.uid, (t.up, t.down)))
            .collect();
        assert_eq!(by_uid[&1], (7, 6));
        assert_eq!(by_uid[&2], (10, 7));
        server.close_all();
    }

    #[tokio::test]
    async fn t2_t3_ss2022_replay_timestamp_padding_and_strict_admit_ordering() {
        let psk = [0x22u8; 16];
        let u1_uuid = "11111111-1111-4111-8111-111111111111";
        let store = UserStore::new("t2-t3");
        store.sync(&[UserSpec {
            uid: 1,
            uuid: u1_uuid.into(),
            speed_limit: 0,
            device_limit: 1,
        }]);
        let cipher = ShadowsocksCipher::try_from("aes-128-gcm").unwrap();
        let mode = Mode::Aead2022 {
            psk: Box::from(psk),
            ecb_dec: Arc::new(aes_ecb_decryptor(&psk).unwrap()),
        };
        let (server, _, _) =
            test_server(cipher, mode, Some(store.clone()), "- mask: 0.0.0.0/0\n  action: allow\n", 16).await;

        let dest_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dest_addr = dest_sock.local_addr().unwrap();
        let dest = NetLocation::from_ip_addr(dest_addr.ip(), dest_addr.port());
        let upsk = &u1_uuid.as_bytes()[..16];
        let ip1: SocketAddr = "10.0.0.1:1001".parse().unwrap();
        let ip2: SocketAddr = "10.0.0.2:1002".parse().unwrap();
        let ip3: SocketAddr = "10.0.0.3:1003".parse().unwrap();

        // Timestamp > 30s skew rejected before admit.
        let stale_ts = build_ss2022_aes_packet(psk.as_slice(), upsk, true, 10, 0, now_secs() - 60, 0, &dest, b"x");
        assert!(server.handle(&stale_ts, ip2).await.is_err());
        assert!(store.take_online().is_empty());

        // Padding > 900 rejected before admit.
        let bad_pad = build_ss2022_aes_packet(psk.as_slice(), upsk, true, 10, 0, now_secs(), 901, &dest, b"x");
        assert!(server.handle(&bad_pad, ip2).await.is_err());
        assert!(store.take_online().is_empty());

        // Valid packet 0 from ip1 admitted and billed after UdpRelay writes to socket.
        let pkt0 = build_ss2022_aes_packet(psk.as_slice(), upsk, true, 10, 0, now_secs(), 10, &dest, b"hello");
        server.handle(&pkt0, ip1).await.unwrap();
        let mut rbuf = [0u8; 32];
        let (rn, _) = tokio::time::timeout(Duration::from_secs(2), dest_sock.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rbuf[..rn], b"hello");
        let t = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let traffic = store.take_traffic(0);
                if !traffic.is_empty() {
                    break traffic;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(t[0].up, 5);

        // Replay pkt0 from ip2: MUST fail before updating client addr, admitting ip2, or billing!
        assert!(server.handle(&pkt0, ip2).await.is_err());
        assert!(store.take_traffic(0).is_empty());
        {
            let table = server.sessions.lock();
            let s = table.cache.peek(&SessionKey::Ss2022 { uid: Some(1), client_session: 10 }).unwrap();
            assert_eq!(*s.client.lock(), ip1);
        }

        // Evict session into recent_replays, then replay pkt0 from ip3 -> rejected BEFORE admit!
        server.close_all();
        assert!(server.handle(&pkt0, ip3).await.is_err());
        assert!(store.take_traffic(0).is_empty());

        // Valid packet 1 from ip1 still admitted; valid packet 2 from ip3 (both roaming & new session) rejected by device_limit=1.
        let pkt1 = build_ss2022_aes_packet(psk.as_slice(), upsk, true, 10, 1, now_secs(), 0, &dest, b"ok");
        server.handle(&pkt1, ip1).await.unwrap();
        let pkt2 = build_ss2022_aes_packet(psk.as_slice(), upsk, true, 10, 2, now_secs(), 0, &dest, b"no");
        assert!(server.handle(&pkt2, ip3).await.is_err());
        let pkt3 = build_ss2022_aes_packet(psk.as_slice(), upsk, true, 11, 0, now_secs(), 0, &dest, b"no2");
        assert!(server.handle(&pkt3, ip3).await.is_err());
        server.close_all();
    }

    #[tokio::test]
    async fn t4_legacy_aead_shared_nat_isolates_users_by_uid() {
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let taddr = target.local_addr().unwrap();
        let dest = NetLocation::from_ip_addr(taddr.ip(), taddr.port());

        let store = UserStore::new("t4-legacy-nat");
        store.sync(&[
            UserSpec { uid: 1, uuid: "pass-user-a".into(), speed_limit: 0, device_limit: 0 },
            UserSpec { uid: 2, uuid: "pass-user-b".into(), speed_limit: 0, device_limit: 0 },
        ]);
        let cipher = ShadowsocksCipher::try_from("aes-128-gcm").unwrap();
        let (server, _saddr, srv_sock) =
            test_server(cipher, Mode::Aead { key: None }, Some(store.clone()), "- mask: 0.0.0.0/0\n  action: allow\n", 16).await;

        let shared_nat_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let nat_addr = shared_nat_client.local_addr().unwrap();

        let p_a = build_legacy_aead_packet(cipher, "pass-user-a", &dest, b"msgA");
        let p_b = build_legacy_aead_packet(cipher, "pass-user-b", &dest, b"msgBBBB");

        // Both arrive from the EXACT SAME SocketAddr (shared NAT).
        server.handle(&p_a, nat_addr).await.unwrap();
        server.handle(&p_b, nat_addr).await.unwrap();
        // Fast path reuses hints on second packet from User A.
        let p_a2 = build_legacy_aead_packet(cipher, "pass-user-a", &dest, b"A2");
        server.handle(&p_a2, nat_addr).await.unwrap();

        assert_eq!(server.sessions.lock().cache.len(), 2);

        let mut buf = [0u8; 256];
        for _ in 0..3 {
            let (n, src) = tokio::time::timeout(Duration::from_secs(2), target.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            if &buf[..n] == b"msgA" {
                target.send_to(b"repA", src).await.unwrap();
            } else if &buf[..n] == b"msgBBBB" {
                target.send_to(b"repB", src).await.unwrap();
            }
        }

        let mut got_a = false;
        let mut got_b = false;
        for _ in 0..2 {
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), shared_nat_client.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            if let Some(r) = decode_legacy_aead_reply(cipher, "pass-user-a", &buf[..n]) {
                assert_eq!(r, b"repA");
                got_a = true;
            } else if let Some(r) = decode_legacy_aead_reply(cipher, "pass-user-b", &buf[..n]) {
                assert_eq!(r, b"repB");
                got_b = true;
            }
        }
        assert!(got_a && got_b);
        drop(srv_sock);

        let by_uid: std::collections::HashMap<i64, (u64, u64)> = store
            .take_traffic(0)
            .into_iter()
            .map(|t| (t.uid, (t.up, t.down)))
            .collect();
        assert_eq!(by_uid[&1], (6, 4));
        assert_eq!(by_uid[&2], (7, 4));
        server.close_all();
    }

    #[tokio::test]
    async fn t5_bounded_lru_evicts_oldest_and_aborts_reply_task() {
        let psk = [0x33u8; 32];
        let cipher = ShadowsocksCipher::try_from("chacha20-ietf-poly1305").unwrap();
        let (server, _, _) = test_server(
            cipher,
            Mode::Aead2022ChaCha { psk: Box::from(psk) },
            None,
            "- mask: 0.0.0.0/0\n  action: allow\n",
            2,
        )
        .await;
        let dest = NetLocation::from_ip_addr("127.0.0.1".parse().unwrap(), 9999);
        let from: SocketAddr = "127.0.0.1:50000".parse().unwrap();

        let pkt1 = build_ss2022_chacha_packet(&psk, 1, 0, now_secs(), &dest, b"1");
        let pkt2 = build_ss2022_chacha_packet(&psk, 2, 0, now_secs(), &dest, b"2");
        let pkt1_b = build_ss2022_chacha_packet(&psk, 1, 1, now_secs(), &dest, b"1b");
        let pkt3 = build_ss2022_chacha_packet(&psk, 3, 0, now_secs(), &dest, b"3");

        server.handle(&pkt1, from).await.unwrap();
        server.handle(&pkt2, from).await.unwrap();
        let weak2 = {
            let table = server.sessions.lock();
            Arc::downgrade(table.cache.peek(&SessionKey::Ss2022 { uid: None, client_session: 2 }).unwrap())
        };
        // Promote session 1, then insert session 3 -> session 2 MUST be evicted and closed!
        server.handle(&pkt1_b, from).await.unwrap();
        server.handle(&pkt3, from).await.unwrap();

        assert_eq!(server.sessions.lock().cache.len(), 2);
        assert!(server.sessions.lock().cache.peek(&SessionKey::Ss2022 { uid: None, client_session: 2 }).is_none());
        tokio::time::timeout(Duration::from_secs(2), async {
            while weak2.strong_count() > 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        server.close_all();
    }

    #[tokio::test]
    async fn t6_send_to_failure_deletes_session_and_skips_billing() {
        let psk = [0x44u8; 16];
        let u1_uuid = "11111111-1111-4111-8111-111111111111";
        let store = UserStore::new("t6-send-fail");
        store.sync(&[UserSpec {
            uid: 1,
            uuid: u1_uuid.into(),
            speed_limit: 0,
            device_limit: 0,
        }]);
        let cipher = ShadowsocksCipher::try_from("aes-128-gcm").unwrap();
        let mode = Mode::Aead2022 {
            psk: Box::from(psk),
            ecb_dec: Arc::new(aes_ecb_decryptor(&psk).unwrap()),
        };
        let (server, _, _) =
            test_server(cipher, mode, Some(store.clone()), "- mask: 0.0.0.0/0\n  action: allow\n", 16).await;
        let dest_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dest_addr = dest_sock.local_addr().unwrap();
        let dest = NetLocation::from_ip_addr(dest_addr.ip(), dest_addr.port());
        let from: SocketAddr = "127.0.0.1:50001".parse().unwrap();

        // Payload > MAX_UDP_PAYLOAD (65535) triggers InvalidInput from UdpRelay::send_to!
        let huge = vec![0xABu8; 65_540];
        let pkt = build_ss2022_aes_packet(
            &psk,
            &u1_uuid.as_bytes()[..16],
            true,
            77,
            0,
            now_secs(),
            0,
            &dest,
            &huge,
        );
        assert!(server.handle(&pkt, from).await.is_err());
        assert_eq!(server.sessions.lock().cache.len(), 0);
        assert!(store.take_traffic(0).is_empty());

        // Existing session whose UdpRelay breaks (`BrokenPipe`) is also removed and NOT billed!
        let ok_pkt = build_ss2022_aes_packet(
            &psk,
            &u1_uuid.as_bytes()[..16],
            true,
            78,
            0,
            now_secs(),
            0,
            &dest,
            b"init",
        );
        server.handle(&ok_pkt, from).await.unwrap();
        let mut rbuf = [0u8; 32];
        let (rn, _) = tokio::time::timeout(Duration::from_secs(2), dest_sock.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rbuf[..rn], b"init");
        let t = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let traffic = store.take_traffic(0);
                if !traffic.is_empty() {
                    break traffic;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(t[0].up, 4);
        {
            let table = server.sessions.lock();
            let s = table
                .cache
                .peek(&SessionKey::Ss2022 {
                    uid: Some(1),
                    client_session: 78,
                })
                .unwrap();
            s.relay.abort_for_test();
        }
        // Wait briefly for UdpRelay's dropped channel receiver to close.
        tokio::time::sleep(Duration::from_millis(20)).await;
        let fail_pkt = build_ss2022_aes_packet(
            &psk,
            &u1_uuid.as_bytes()[..16],
            true,
            78,
            1,
            now_secs(),
            0,
            &dest,
            b"after-close-must-not-bill",
        );
        assert!(server.handle(&fail_pkt, from).await.is_err());
        assert_eq!(server.sessions.lock().cache.len(), 0);
        assert!(store.take_traffic(0).is_empty());
        server.close_all();
    }

    #[tokio::test]
    async fn t7_t9_sharded_start_route_only_and_no_cross_user_hol_blocking() {
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let taddr = target.local_addr().unwrap();

        let psk = [0x55u8; 32];
        let u1_uuid = "11111111-1111-4111-8111-111111111111";
        let u2_uuid = "22222222-2222-4222-8222-222222222222";
        let placeholder = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, psk);
        let store = UserStore::new("t7-t9");
        store.sync(&[
            // User 1 throttled to 1 Mbps (125_000 B/s); User 2 unlimited.
            UserSpec { uid: 1, uuid: u1_uuid.into(), speed_limit: 1, device_limit: 0 },
            UserSpec { uid: 2, uuid: u2_uuid.into(), speed_limit: 0, device_limit: 0 },
        ]);
        let _reg = super::super::register_store(&placeholder, store.clone());

        let free_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let bind_addr = free_sock.local_addr().unwrap();
        drop(free_sock);

        let mut cfg: ResolvedServerConfig = crate::config::test_support::from_yaml(&format!(
            r#"
address: "{bind_addr}"
transport: udp
sniff: true
route_only: true
protocol:
  type: shadowsocks
  cipher: 2022-blake3-chacha20-poly1305
  password: "{placeholder}"
rules:
  - mask: "blocked.test"
    action: block
  - mask: "0.0.0.0/0"
    action: allow
"#
        ))
        .unwrap();
        let mut compiler = crate::rules::Compiler::default();
        let mut compiled_rules = cfg.rules.into_vec();
        for rule in &mut compiled_rules {
            rule.compile(&mut compiler).unwrap();
        }
        cfg.rules = crate::option_util::NoneOrSome::Some(compiled_rules);
        let handles = start(cfg, Arc::new(crate::resolver::NativeResolver::new())).await.unwrap();

        // Saturate User 1's 1Mbps bucket + queue delayed uplink, then verify User 2 gets instant reply.
        let c1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let c2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dest_ok = NetLocation::from_ip_addr(taddr.ip(), taddr.port());
        let dest_blocked = NetLocation::from_str(&format!("blocked.test:{}", taddr.port()), None).unwrap();

        let big = vec![0x77u8; 40_000];
        for pid in 0..5u64 {
            let pkt = build_ss2022_chacha_packet(u1_uuid.as_bytes()[..32].try_into().unwrap(), 101, pid, now_secs(), &dest_ok, &big);
            c1.send_to(&pkt, bind_addr).await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Blocked destination is rejected by route_only / rules.
        let blocked_pkt = build_ss2022_chacha_packet(u2_uuid.as_bytes()[..32].try_into().unwrap(), 201, 0, now_secs(), &dest_blocked, b"nope");
        c2.send_to(&blocked_pkt, bind_addr).await.unwrap();
        // Unlimited User 2 packet arrives immediately without HOL blocking from User 1!
        let fast_pkt = build_ss2022_chacha_packet(u2_uuid.as_bytes()[..32].try_into().unwrap(), 202, 0, now_secs(), &dest_ok, b"fast-u2");
        c2.send_to(&fast_pkt, bind_addr).await.unwrap();

        let mut buf = [0u8; 65536];
        let mut saw_u2 = false;
        for _ in 0..5 {
            let (n, src) = tokio::time::timeout(Duration::from_secs(2), target.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_ne!(&buf[..n], b"nope");
            if &buf[..n] == b"fast-u2" {
                target.send_to(b"pong-u2", src).await.unwrap();
                saw_u2 = true;
                break;
            }
        }
        assert!(saw_u2);
        let (rn, _) = tokio::time::timeout(Duration::from_secs(2), c2.recv_from(&mut buf)).await.unwrap().unwrap();
        let plain = xchacha20_poly1305_open(&u2_uuid.as_bytes()[..32], buf[..24].try_into().unwrap(), &buf[24..rn]).unwrap();
        assert!(plain.ends_with(b"pong-u2"));

        for h in handles {
            h.abort();
        }
        super::super::unregister_store_if_same(&placeholder, &store);
    }

    #[tokio::test]
    async fn t10_blocked_target_and_queue_overflow_not_billed() {
        let psk = [0x66u8; 16];
        let u1_uuid = "11111111-1111-4111-8111-111111111111";
        let store = UserStore::new("t10-udp-billing");
        store.sync(&[UserSpec {
            uid: 1,
            uuid: u1_uuid.into(),
            speed_limit: 0,
            device_limit: 0,
        }]);
        let cipher = ShadowsocksCipher::try_from("aes-128-gcm").unwrap();
        let mode = Mode::Aead2022 {
            psk: Box::from(psk),
            ecb_dec: Arc::new(aes_ecb_decryptor(&psk).unwrap()),
        };
        let rules_yaml = "- mask: \"198.51.100.8\"\n  action: block\n- mask: 0.0.0.0/0\n  action: allow\n";
        let (server, _, _) =
            test_server(cipher, mode, Some(store.clone()), rules_yaml, 16).await;

        let upsk = &u1_uuid.as_bytes()[..16];
        let from: SocketAddr = "127.0.0.1:50123".parse().unwrap();
        let blocked_dest = NetLocation::from_ip_addr("198.51.100.8".parse().unwrap(), 4444);

        // 1. Blocked destination must bill 0 bytes.
        let blocked_pkt = build_ss2022_aes_packet(
            &psk,
            upsk,
            true,
            10,
            0,
            now_secs(),
            0,
            &blocked_dest,
            b"blocked-payload",
        );
        server.handle(&blocked_pkt, from).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(store.take_traffic(0).is_empty());

        // 2. Burst > UdpRelay QUEUE_SIZE (4): dropped packets must NOT be billed.
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_dest = NetLocation::from_ip_addr(echo_addr.ip(), echo_addr.port());
        let burst_count = 20usize;
        let payload = vec![0xCDu8; 250];
        for pid in 1..=(burst_count as u64) {
            let pkt = build_ss2022_aes_packet(
                &psk,
                upsk,
                true,
                11,
                pid,
                now_secs(),
                0,
                &echo_dest,
                &payload,
            );
            server.handle(&pkt, from).await.unwrap();
        }

        let mut delivered_up = 0u64;
        let mut buf = [0u8; 1024];
        loop {
            match tokio::time::timeout(Duration::from_millis(100), echo.recv_from(&mut buf)).await {
                Ok(Ok((n, _src))) => delivered_up += n as u64,
                _ => break,
            }
        }
        assert!(delivered_up > 0);
        assert!(
            delivered_up < (burst_count * payload.len()) as u64,
            "expected queue drops (delivered={delivered_up})"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
        let traffic = store.take_traffic(0);
        assert_eq!(traffic.len(), 1);
        assert_eq!(traffic[0].up, delivered_up);
        assert_eq!(traffic[0].down, 0);
        server.close_all();
    }

    #[tokio::test]
    async fn t11_pacer_cancel_refunds_buffered_tokens_and_race_winner_replay_preserves_client() {
        // Part A: Pacer cancel refunds BOTH sleeping packet and all queued packets in rx.
        let psk = [0x77u8; 16];
        let u1_uuid = "11111111-1111-4111-8111-111111111111";
        let store = UserStore::new("t11-pacer-refund");
        store.sync(&[UserSpec {
            uid: 1,
            uuid: u1_uuid.into(),
            speed_limit: 8, // 1_000_000 B/s
            device_limit: 1,
        }]);
        let user = store.find_by_password(u1_uuid).unwrap();
        let cipher = ShadowsocksCipher::try_from("aes-128-gcm").unwrap();
        let mode = Mode::Aead2022 {
            psk: Box::from(psk),
            ecb_dec: Arc::new(aes_ecb_decryptor(&psk).unwrap()),
        };
        let (server, _, _) =
            test_server(cipher, mode, Some(store.clone()), "- mask: 0.0.0.0/0\n  action: allow\n", 16).await;

        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let dest = NetLocation::from_ip_addr(echo_addr.ip(), echo_addr.port());
        let upsk = &u1_uuid.as_bytes()[..16];
        let ip1: SocketAddr = "10.1.0.1:40001".parse().unwrap();
        let ip2: SocketAddr = "10.1.0.2:40002".parse().unwrap();

        // Drain initial 1s burst so subsequent packets enter delayed uplink pacer.
        assert!(user.reserve_bounded(1_000_000, 2.0).unwrap().is_none());
        let queued_payload = vec![0x5Au8; 25_000];
        for pid in 0..8u64 {
            let pkt = build_ss2022_aes_packet(
                &psk,
                upsk,
                true,
                21,
                pid,
                now_secs(),
                0,
                &dest,
                &queued_payload,
            );
            server.handle(&pkt, ip1).await.unwrap();
        }
        // Bucket now holds 200_000 B debt; close_all aborts pacer task before sleep finishes.
        server.close_all();
        tokio::time::sleep(Duration::from_millis(30)).await;
        // All 8 * 25_000 B must be refunded so reserve_bounded(1_950_000, 2.0) succeeds.
        assert!(user.reserve_bounded(1_950_000, 2.0).is_ok());
        assert!(store.take_traffic(0).is_empty());

        // Part B: Concurrent race_winner replay must NEVER overwrite winner.client!
        let store2 = UserStore::new("t11-race-winner");
        store2.sync(&[UserSpec {
            uid: 1,
            uuid: u1_uuid.into(),
            speed_limit: 0,
            device_limit: 2,
        }]);
        let cipher2 = ShadowsocksCipher::try_from("aes-128-gcm").unwrap();
        let mode2 = Mode::Aead2022 {
            psk: Box::from(psk),
            ecb_dec: Arc::new(aes_ecb_decryptor(&psk).unwrap()),
        };
        let (server2, _, _) =
            test_server(cipher2, mode2, Some(store2.clone()), "- mask: 0.0.0.0/0\n  action: allow\n", 16).await;

        let pkt_race = Arc::new(build_ss2022_aes_packet(
            &psk,
            upsk,
            true,
            99,
            0,
            now_secs(),
            0,
            &dest,
            b"race",
        ));
        let (r1, r2) = tokio::join!(
            server2.handle(&pkt_race, ip1),
            server2.handle(&pkt_race, ip2),
        );
        let expected_winner_ip = match (r1.is_ok(), r2.is_ok()) {
            (true, false) => ip1,
            (false, true) => ip2,
            other => panic!("expected exactly one winner and one replay rejection, got {other:?}"),
        };
        {
            let table = server2.sessions.lock();
            let s = table
                .cache
                .peek(&SessionKey::Ss2022 {
                    uid: Some(1),
                    client_session: 99,
                })
                .unwrap();
            assert_eq!(*s.client.lock(), expected_winner_ip);
        }
        server2.close_all();
    }

    #[tokio::test]
    async fn t12_ss2022_aes_ecb_encryptor_is_cached_per_upsk() {
        let psk = [0x55u8; 16];
        let u1_uuid = "55555555-5555-4555-8555-555555555555";
        let store = UserStore::new("t12-ecb-cache");
        store.sync(&[UserSpec {
            uid: 1,
            uuid: u1_uuid.into(),
            speed_limit: 0,
            device_limit: 0,
        }]);
        let cipher = ShadowsocksCipher::try_from("aes-128-gcm").unwrap();
        let mode = Mode::Aead2022 {
            psk: Box::from(psk),
            ecb_dec: Arc::new(aes_ecb_decryptor(&psk).unwrap()),
        };
        let (server, _, _) = test_server(
            cipher,
            mode,
            Some(store),
            "- mask: 0.0.0.0/0\n  action: allow\n",
            16,
        )
        .await;
        let upsk = &u1_uuid.as_bytes()[..16];
        let dest = NetLocation::from_ip_addr("127.0.0.1".parse().unwrap(), 9999);
        let from: SocketAddr = "127.0.0.1:50123".parse().unwrap();

        let pkt1 = build_ss2022_aes_packet(&psk, upsk, true, 1, 0, now_secs(), 0, &dest, b"a");
        let pkt2 = build_ss2022_aes_packet(&psk, upsk, true, 2, 0, now_secs(), 0, &dest, b"b");
        server.handle(&pkt1, from).await.unwrap();
        server.handle(&pkt2, from).await.unwrap();

        let table = server.sessions.lock();
        let s1 = table
            .cache
            .peek(&SessionKey::Ss2022 {
                uid: Some(1),
                client_session: 1,
            })
            .unwrap();
        let s2 = table
            .cache
            .peek(&SessionKey::Ss2022 {
                uid: Some(1),
                client_session: 2,
            })
            .unwrap();
        match (&s1.reply, &s2.reply) {
            (Reply::Aead2022 { ecb_enc: e1, .. }, Reply::Aead2022 { ecb_enc: e2, .. }) => {
                assert!(Arc::ptr_eq(e1, e2), "expected cached Arc<EncryptingKey> reuse");
            }
            _ => panic!("expected Aead2022 reply"),
        }
        drop(table);
        server.close_all();
    }

    #[tokio::test]
    async fn t5_ss_udp_downlink_fairness_under_flood() {
        let psk = [0x61u8; 16];
        let u1_uuid = "11111111-1111-4111-8111-111111111111";
        let store = UserStore::new("t5-ss-udp-fairness");
        store.sync(&[UserSpec {
            uid: 1,
            uuid: u1_uuid.into(),
            speed_limit: 0,
            device_limit: 0,
        }]);
        let cipher = ShadowsocksCipher::try_from("aes-128-gcm").unwrap();
        let mode = Mode::Aead2022 {
            psk: Box::from(psk),
            ecb_dec: Arc::new(aes_ecb_decryptor(&psk).unwrap()),
        };
        let (server, _srv_addr, srv_sock) = test_server(
            cipher,
            mode,
            Some(store),
            "- mask: 0.0.0.0/0\n  action: allow\n",
            16,
        )
        .await;

        let client_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client_addr = client_sock.local_addr().unwrap();
        let recv_task = tokio::spawn({
            let server = server.clone();
            let srv_sock = srv_sock.clone();
            async move {
                let mut buf = [0u8; 65536];
                while let Ok((n, from)) = srv_sock.recv_from(&mut buf).await {
                    let _ = server.handle(&buf[..n], from).await;
                }
            }
        });

        let target_first = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let target_extra = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let dest_first = NetLocation::from_ip_addr(
            target_first.local_addr().unwrap().ip(),
            target_first.local_addr().unwrap().port(),
        );
        let dest_extra = NetLocation::from_ip_addr(
            target_extra.local_addr().unwrap().ip(),
            target_extra.local_addr().unwrap().port(),
        );
        let upsk = &u1_uuid.as_bytes()[..16];

        // Open `first` destination first.
        let p0 = build_ss2022_aes_packet(
            &psk,
            upsk,
            true,
            501,
            0,
            now_secs(),
            0,
            &dest_first,
            b"open-first",
        );
        client_sock
            .send_to(&p0, srv_sock.local_addr().unwrap())
            .await
            .unwrap();
        let mut rbuf = [0u8; 1024];
        let (n, src_first) =
            tokio::time::timeout(Duration::from_secs(2), target_first.recv_from(&mut rbuf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&rbuf[..n], b"open-first");

        // Open `extra` destination second.
        let p1 = build_ss2022_aes_packet(
            &psk,
            upsk,
            true,
            501,
            1,
            now_secs(),
            0,
            &dest_extra,
            b"open-extra",
        );
        client_sock
            .send_to(&p1, srv_sock.local_addr().unwrap())
            .await
            .unwrap();
        let (n, src_extra) =
            tokio::time::timeout(Duration::from_secs(2), target_extra.recv_from(&mut rbuf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&rbuf[..n], b"open-extra");

        // Flood replies on `first` while concurrently sending replies on `extra`.
        const FLOOD_COUNT: usize = 80;
        const EXTRA_COUNT: usize = 10;
        let flood_task = tokio::spawn({
            let target_first = target_first.clone();
            async move {
                for i in 0..FLOOD_COUNT {
                    let msg = format!("flood-{i}");
                    let _ = target_first.send_to(msg.as_bytes(), src_first).await;
                }
            }
        });
        let extra_task = tokio::spawn({
            let target_extra = target_extra.clone();
            async move {
                for i in 0..EXTRA_COUNT {
                    let msg = format!("extra-{i}");
                    let _ = target_extra.send_to(msg.as_bytes(), src_extra).await;
                    tokio::task::yield_now().await;
                }
            }
        });
        let _ = tokio::join!(flood_task, extra_task);

        let mut seen_extra = 0usize;
        let mut seen_flood = 0usize;
        let mut first_extra_at_flood_count = None;
        let mut recv_buf = [0u8; 4096];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while seen_extra < EXTRA_COUNT && tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(500), client_sock.recv_from(&mut recv_buf)).await {
                Ok(Ok((rn, _from))) => {
                    if let Some(plain) = decode_ss2022_aes_reply(upsk, &recv_buf[..rn]) {
                        if plain.starts_with(b"extra-") {
                            if first_extra_at_flood_count.is_none() {
                                first_extra_at_flood_count = Some(seen_flood);
                            }
                            seen_extra += 1;
                        } else if plain.starts_with(b"flood-") {
                            seen_flood += 1;
                        }
                    }
                }
                _ => break,
            }
        }
        assert_eq!(seen_extra, EXTRA_COUNT, "all extra replies must arrive under flood");
        assert!(
            first_extra_at_flood_count.is_some_and(|c| c < FLOOD_COUNT),
            "extra reply must interleave before all {FLOOD_COUNT} flood replies (saw {first_extra_at_flood_count:?}; client_addr={client_addr})"
        );

        recv_task.abort();
        server.close_all();
    }

    #[tokio::test]
    async fn t5_ss_udp_hung_pending_dial_does_not_starve_existing_dest_and_times_out() {
        // Hung SOCKS5 TCP listener accepts connection and never responds -> connect_prepared_udp stalls.
        let hung_socks = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hung_addr = hung_socks.local_addr().unwrap();
        let hung_accept = tokio::spawn(async move {
            let (sock, _) = hung_socks.accept().await.unwrap();
            sock
        });

        let u1_uuid = "11111111-1111-4111-8111-111111111111";
        let rules_yaml = format!(
            "- mask: \"203.0.113.99\"\n  action: allow\n  client_chain:\n    address: \"{hung_addr}\"\n    protocol:\n      type: tls\n      sni_hostname: \"hung.test\"\n      verify: false\n      protocol:\n        type: vless\n        user_id: \"{u1_uuid}\"\n        udp_enabled: true\n- mask: 0.0.0.0/0\n  action: allow\n"
        );
        let psk = [0x62u8; 16];
        let store = UserStore::new("t5-ss-udp-pending-timeout");
        store.sync(&[UserSpec {
            uid: 1,
            uuid: u1_uuid.into(),
            speed_limit: 0,
            device_limit: 0,
        }]);
        let cipher = ShadowsocksCipher::try_from("aes-128-gcm").unwrap();
        let mode = Mode::Aead2022 {
            psk: Box::from(psk),
            ecb_dec: Arc::new(aes_ecb_decryptor(&psk).unwrap()),
        };
        let (server, _, srv_sock) =
            test_server(cipher, mode, Some(store.clone()), &rules_yaml, 16).await;

        let client_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client_addr = client_sock.local_addr().unwrap();
        let key = SessionKey::Ss2022 {
            uid: Some(1),
            client_session: 700,
        };
        let user = store.find_by_password(u1_uuid).unwrap();
        let meter = ConnMeter::new(Some(client_addr));
        super::super::meter::bind_user_to(Some(&meter), &store, &user).unwrap();
        let cancel = CancellationToken::new();
        let (tx, rx) = mpsc::channel::<(Bytes, NetLocation)>(16);
        let session = Arc::new(Session {
            relay: SsRelay::new().unwrap(),
            client: Mutex::new(client_addr),
            meter: meter.clone(),
            cancel: cancel.clone(),
            uplink_tx: Mutex::new(None),
            uplink_task: Mutex::new(None),
            replay: None,
            reply: Reply::Aead2022 {
                upsk: Box::from(&u1_uuid.as_bytes()[..16]),
                ecb_enc: Arc::new(aes_ecb_encryptor(&u1_uuid.as_bytes()[..16]).unwrap()),
                client_session: 700,
                server_session: 701,
                packet_id: AtomicU64::new(0),
            },
        });
        server.sessions.lock().insert(key, session.clone());

        let relay_task = tokio::spawn(run_ss_relay_session_with_limits(
            Arc::downgrade(&server),
            key,
            Arc::downgrade(&session),
            server.selector.clone(),
            server.resolver.clone(),
            client_addr,
            meter,
            cancel.clone(),
            rx,
            16,
            Duration::from_millis(120),
            Duration::from_secs(60),
            Duration::from_secs(15),
        ));

        // 1. Open healthy dest_a first.
        let echo_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_a_addr = echo_a.local_addr().unwrap();
        let dest_a = NetLocation::from_ip_addr(echo_a_addr.ip(), echo_a_addr.port());
        tx.send((Bytes::from_static(b"hello-a"), dest_a.clone()))
            .await
            .unwrap();
        let mut buf = [0u8; 256];
        let (n, src_a) = tokio::time::timeout(Duration::from_secs(2), echo_a.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"hello-a");

        // 2. Trigger hung dial to dest_b (203.0.113.99:9000 via hung SOCKS5).
        let dest_b = NetLocation::from_ip_addr("203.0.113.99".parse().unwrap(), 9000);
        tx.send((Bytes::from_static(b"hung-b"), dest_b)).await.unwrap();

        let mut hung_peer_sock = tokio::time::timeout(Duration::from_secs(2), hung_accept)
            .await
            .unwrap()
            .unwrap();

        // 3. While dest_b is pending, existing dest_a MUST continue forwarding & echoing without blocking!
        tx.send((Bytes::from_static(b"still-alive-a"), dest_a.clone()))
            .await
            .unwrap();
        let (n2, _) = tokio::time::timeout(Duration::from_secs(1), echo_a.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n2], b"still-alive-a");
        echo_a.send_to(b"reply-a", src_a).await.unwrap();
        let (rn, _) =
            tokio::time::timeout(Duration::from_secs(1), client_sock.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(
            decode_ss2022_aes_reply(&u1_uuid.as_bytes()[..16], &buf[..rn]).as_deref(),
            Some(&b"reply-a"[..])
        );

        // 4. Wait past setup_timeout (120ms): hung PendingConnect must time out and drop its TCP socket (EOF).
        use tokio::io::AsyncReadExt as _;
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut tmp = [0u8; 512];
            loop {
                match hung_peer_sock.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
        })
        .await
        .expect("hung pending dial must be dropped on setup timeout");

        drop(tx);
        cancel.cancel();
        let _ = relay_task.await;
        drop(srv_sock);
        server.close_all();
    }

    #[tokio::test]
    async fn t5_ss_udp_extra_dest_cap_and_idle_eviction() {
        let psk = [0x63u8; 16];
        let u1_uuid = "11111111-1111-4111-8111-111111111111";
        let store = UserStore::new("t5-ss-udp-cap-idle");
        store.sync(&[UserSpec {
            uid: 1,
            uuid: u1_uuid.into(),
            speed_limit: 0,
            device_limit: 0,
        }]);
        let cipher = ShadowsocksCipher::try_from("aes-128-gcm").unwrap();
        let mode = Mode::Aead2022 {
            psk: Box::from(psk),
            ecb_dec: Arc::new(aes_ecb_decryptor(&psk).unwrap()),
        };
        let (server, _, _) = test_server(
            cipher,
            mode,
            Some(store.clone()),
            "- mask: 0.0.0.0/0\n  action: allow\n",
            16,
        )
        .await;

        let client_addr: SocketAddr = "127.0.0.1:50999".parse().unwrap();
        let key = SessionKey::Ss2022 {
            uid: Some(1),
            client_session: 800,
        };
        let user = store.find_by_password(u1_uuid).unwrap();
        let meter = ConnMeter::new(Some(client_addr));
        super::super::meter::bind_user_to(Some(&meter), &store, &user).unwrap();
        let cancel = CancellationToken::new();
        let (tx, rx) = mpsc::channel::<(Bytes, NetLocation)>(32);
        let session = Arc::new(Session {
            relay: SsRelay::new().unwrap(),
            client: Mutex::new(client_addr),
            meter: meter.clone(),
            cancel: cancel.clone(),
            uplink_tx: Mutex::new(None),
            uplink_task: Mutex::new(None),
            replay: None,
            reply: Reply::Aead2022 {
                upsk: Box::from(&u1_uuid.as_bytes()[..16]),
                ecb_enc: Arc::new(aes_ecb_encryptor(&psk).unwrap()),
                client_session: 800,
                server_session: 801,
                packet_id: AtomicU64::new(0),
            },
        });
        server.sessions.lock().insert(key, session.clone());

        let relay_task = tokio::spawn(run_ss_relay_session_with_limits(
            Arc::downgrade(&server),
            key,
            Arc::downgrade(&session),
            server.selector.clone(),
            server.resolver.clone(),
            client_addr,
            meter,
            cancel.clone(),
            rx,
            3, // dest_cap = 3 (first + 2 extra)
            Duration::from_secs(5),
            Duration::from_millis(90),
            Duration::from_millis(20),
        ));

        let mut socks = Vec::new();
        let mut dests = Vec::new();
        for _ in 0..5 {
            let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let a = s.local_addr().unwrap();
            dests.push(NetLocation::from_ip_addr(a.ip(), a.port()));
            socks.push(s);
        }

        // Send to first 3 destinations -> all 3 admitted and receive packets.
        let mut buf = [0u8; 128];
        for i in 0..3 {
            tx.send((Bytes::from(format!("p{i}")), dests[i].clone()))
                .await
                .unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(1), socks[i].recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], format!("p{i}").as_bytes());
        }

        // Send to destinations 3 and 4 -> capped at dest_cap = 3, must NOT open!
        for i in 3..5 {
            tx.send((Bytes::from(format!("p{i}")), dests[i].clone()))
                .await
                .unwrap();
        }
        for i in 3..5 {
            let res = tokio::time::timeout(Duration::from_millis(60), socks[i].recv_from(&mut buf))
                .await;
            assert!(res.is_err(), "dest {i} should be rejected when dest_cap=3 is full");
        }

        // Keep dests[0] active while letting dests[1] & dests[2] go idle past 90ms + sweep.
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(45)).await;
            tx.send((Bytes::from_static(b"keep-0"), dests[0].clone()))
                .await
                .unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(1), socks[0].recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], b"keep-0");
        }

        // Now dests[1] and dests[2] were idle-evicted -> dests[3] can be opened!
        tx.send((Bytes::from_static(b"p3-after-evict"), dests[3].clone()))
            .await
            .unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), socks[3].recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"p3-after-evict");

        drop(tx);
        cancel.cancel();
        let _ = relay_task.await;
        server.close_all();
    }
}
