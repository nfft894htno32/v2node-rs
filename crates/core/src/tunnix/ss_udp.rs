//! Native Shadowsocks UDP server (AEAD and 2022), multi-user aware.
//!
//! Enabled with `transport: udp` on a Shadowsocks server entry. Each client
//! association (source address for AEAD, client session id for 2022) gets a
//! `UdpRelay` that applies the listener's routing rules.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::cipher::{
    AES_128, AES_256, DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext,
    UnboundCipherKey,
};
use bytes::Bytes;
use parking_lot::Mutex;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use super::users::{User, UserStore};
use super::{ConnMeter, lookup_store};
use crate::address::NetLocation;
use crate::client_proxy_selector::ClientProxySelector;
use crate::config::{
    BindLocation, ResolvedServerConfig, ResolvedServerProxyConfig, ShadowsocksConfig,
};
use crate::resolver::Resolver;
use crate::routing::udp_relay::UdpRelay;
use crate::shadowsocks::DefaultKey;
use crate::shadowsocks::ShadowsocksCipher;
use crate::shadowsocks::ShadowsocksKey;

const IDLE: Duration = Duration::from_secs(120);
const TAG: usize = 16;

enum Mode {
    /// AEAD; `key` is the single-user key when there is no store.
    Aead { key: Option<DefaultKey> },
    /// 2022 AES: `psk` is the server key (iPSK in multi-user mode).
    Aead2022 { psk: Box<[u8]> },
    /// 2022 ChaCha20: XChaCha20-Poly1305 with no EIH.
    Aead2022ChaCha { psk: Box<[u8]> },
}

struct Server {
    socket: Arc<UdpSocket>,
    cipher: ShadowsocksCipher,
    mode: Mode,
    store: Option<Arc<UserStore>>,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    sessions: Mutex<HashMap<SessionKey, Arc<Session>>>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum SessionKey {
    Addr(SocketAddr),
    Session(u64),
}

struct Session {
    relay: UdpRelay,
    client: Mutex<SocketAddr>,
    meter: Arc<ConnMeter>,
    task: Mutex<Option<tokio::task::AbortHandle>>,
    reply: Reply,
}

enum Reply {
    Aead {
        key: DefaultKey,
    },
    Aead2022 {
        upsk: Box<[u8]>,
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
        if let Some(task) = self.task.lock().take() {
            task.abort();
        }
    }
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

fn aes_ecb(key: &[u8]) -> io::Result<(DecryptingKey, EncryptingKey)> {
    let alg = if key.len() == 16 { &AES_128 } else { &AES_256 };
    let d = UnboundCipherKey::new(alg, key)
        .and_then(DecryptingKey::ecb)
        .map_err(|_| invalid("aes key"))?;
    let e = UnboundCipherKey::new(alg, key)
        .and_then(EncryptingKey::ecb)
        .map_err(|_| invalid("aes key"))?;
    Ok((d, e))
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
    for (i, chunk) in key.chunks_exact(4).enumerate() {
        x[4 + i] = u32::from_le_bytes(chunk.try_into().unwrap());
    }
    for (i, chunk) in nonce16.chunks_exact(4).enumerate() {
        x[12 + i] = u32::from_le_bytes(chunk.try_into().unwrap());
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

pub(crate) fn decode_aead2022_chacha_packet(
    packet: &[u8],
    psk: &[u8],
    store: Option<&UserStore>,
) -> io::Result<(u64, Option<Arc<User>>, Box<[u8]>, NetLocation, Vec<u8>)> {
    if packet.len() < 24 + 27 + TAG {
        return Err(invalid("short packet"));
    }
    let nonce: &[u8; 24] = packet[..24].try_into().unwrap();
    let ciphertext = &packet[24..];
    let (upsk, user, data): (Box<[u8]>, Option<Arc<User>>, Vec<u8>) = if let Some(store) = store {
        let index = store.derived("ss2022-chacha-32", upsk_psk32);
        let mut found = None;
        for (k, u) in index.list.iter() {
            if let Some(plain) = xchacha20_poly1305_open(k, nonce, ciphertext) {
                found = Some((k.clone().into_boxed_slice(), Some(u.clone()), plain));
                break;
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
    Ok((client_session, user, upsk, dest, data[start + used..].to_vec()))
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

impl Server {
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

    /// Decodes one client packet: (session key, user, reply state, destination, payload).
    fn decode(
        &self,
        packet: &[u8],
    ) -> io::Result<(
        SessionKey,
        Option<Arc<User>>,
        Option<Reply>,
        NetLocation,
        Vec<u8>,
    )> {
        let key_len = self.cipher.algorithm().key_len();
        match &self.mode {
            Mode::Aead { key } => {
                let salt_len = self.cipher.salt_len();
                if packet.len() < salt_len + TAG {
                    return Err(invalid("short packet"));
                }
                let (salt, body) = packet.split_at(salt_len);
                let try_key = |key_bytes: &[u8]| -> Option<Vec<u8>> {
                    let subkey = DefaultKey::from_bytes(key_bytes).create_session_key(salt);
                    let mut data = body.to_vec();
                    self.open(&subkey, [0; 12], &mut data).then_some(data)
                };
                let (key_bytes, user, plain) = if let Some(store) = &self.store {
                    let mut found = None;
                    let (derive_name, derive_fn) = legacy_key(key_len);
                    let index = store.derived(derive_name, derive_fn);
                    for (k, u) in index.list.iter() {
                        if let Some(plain) = try_key(k) {
                            found = Some((k.clone().into_boxed_slice(), Some(u.clone()), plain));
                            break;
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
                    (Box::from(&[][..]), None, data)
                };
                let (dest, used) = crate::uot::socks_addr::parse_socks_packet_address(&plain)?
                    .ok_or_else(|| invalid("bad address"))?;
                let reply_key = if key_bytes.is_empty() {
                    match &self.mode {
                        Mode::Aead { key: Some(k) } => k.clone(),
                        _ => return Err(invalid("no key")),
                    }
                } else {
                    DefaultKey::from_bytes(&key_bytes)
                };
                Ok((
                    SessionKey::Addr(SocketAddr::from(([0, 0, 0, 0], 0))),
                    user,
                    Some(Reply::Aead { key: reply_key }),
                    dest,
                    plain[used..].to_vec(),
                ))
            }
            Mode::Aead2022 { psk } => {
                let multi = self.store.is_some();
                let min = 16 + if multi { 16 } else { 0 } + TAG;
                if packet.len() < min {
                    return Err(invalid("short packet"));
                }
                let (dec, _) = aes_ecb(psk)?;
                let mut header = [0u8; 16];
                header.copy_from_slice(&packet[..16]);
                dec.decrypt(&mut header, DecryptionContext::None)
                    .map_err(|_| invalid("header"))?;
                let mut offset = 16;
                let (upsk, user): (Box<[u8]>, Option<Arc<User>>) = if let Some(store) = &self.store
                {
                    let mut eih = [0u8; 16];
                    eih.copy_from_slice(&packet[16..32]);
                    dec.decrypt(&mut eih, DecryptionContext::None)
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
                let start = 11 + pad;
                if data.len() < start {
                    return Err(invalid("short padding"));
                }
                let (dest, used) =
                    crate::uot::socks_addr::parse_socks_packet_address(&data[start..])?
                        .ok_or_else(|| invalid("bad address"))?;
                let payload = data[start + used..].to_vec();
                Ok((
                    SessionKey::Session(client_session),
                    user,
                    Some(Reply::Aead2022 {
                        upsk,
                        client_session,
                        server_session: rand::random(),
                        packet_id: AtomicU64::new(0),
                    }),
                    dest,
                    payload,
                ))
            }
            Mode::Aead2022ChaCha { psk } => {
                let (client_session, user, upsk, dest, payload) =
                    decode_aead2022_chacha_packet(packet, psk, self.store.as_deref())?;
                Ok((
                    SessionKey::Session(client_session),
                    user,
                    Some(Reply::Aead2022ChaCha {
                        upsk,
                        client_session,
                        server_session: rand::random(),
                        packet_id: AtomicU64::new(0),
                    }),
                    dest,
                    payload,
                ))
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
                let (_, enc) = aes_ecb(upsk)?;
                enc.less_safe_encrypt(&mut header, EncryptionContext::None)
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

    async fn handle(self: &Arc<Self>, packet: &[u8], from: SocketAddr) -> io::Result<()> {
        let (mut key, user, reply, dest, payload) = self.decode(packet)?;
        if let SessionKey::Addr(_) = key {
            key = SessionKey::Addr(from);
        }
        let existing = self.sessions.lock().get(&key).cloned();
        let session = match existing {
            Some(s) if !s.meter.is_revoked() => {
                *s.client.lock() = from;
                s
            }
            _ => {
                let meter = ConnMeter::new(Some(from));
                if let (Some(store), Some(user)) = (&self.store, &user) {
                    super::meter::bind_user_to(Some(&meter), store, user)?;
                }
                let relay =
                    UdpRelay::new(self.selector.clone(), self.resolver.clone(), Some(from))?;
                let session = Arc::new(Session {
                    relay,
                    client: Mutex::new(from),
                    meter,
                    task: Mutex::new(None),
                    reply: reply.ok_or_else(|| invalid("no reply state"))?,
                });
                let server = self.clone();
                let weak = Arc::downgrade(&session);
                let task = tokio::spawn(async move {
                    loop {
                        let Some(session) = weak.upgrade() else {
                            return;
                        };
                        let Ok((data, src)) = session.relay.recv().await else {
                            return;
                        };
                        if session.meter.is_revoked() {
                            return;
                        }
                        session.meter.count_down(data.len());
                        let Ok(out) = server.encode_reply(&session.reply, &src, &data) else {
                            continue;
                        };
                        let to = *session.client.lock();
                        let _ = server.socket.send_to(&out, to).await;
                    }
                });
                *session.task.lock() = Some(task.abort_handle());
                self.sessions.lock().insert(key, session.clone());
                session
            }
        };
        session.meter.count_up(payload.len());
        session.relay.send_to(Bytes::from(payload), dest)
    }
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
                Mode::Aead2022 { psk: key_bytes }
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
    let mut handles = Vec::new();
    let mode = Arc::new(Mutex::new(Some(mode)));
    for addr in addresses {
        let socket = Arc::new(UdpSocket::bind(addr).await?);
        println!("Starting Shadowsocks UDP server at {addr}");
        let server = Arc::new(Server {
            socket: socket.clone(),
            cipher,
            mode: match &*mode.lock() {
                Some(Mode::Aead { key }) => Mode::Aead { key: key.clone() },
                Some(Mode::Aead2022 { psk }) => Mode::Aead2022 { psk: psk.clone() },
                Some(Mode::Aead2022ChaCha { psk }) => Mode::Aead2022ChaCha { psk: psk.clone() },
                None => unreachable!(),
            },
            store: store.clone(),
            selector: selector.clone(),
            resolver: resolver.clone(),
            sessions: Mutex::new(HashMap::new()),
        });
        handles.push(crate::network_tasks::spawn(async move {
            let mut buf = vec![0u8; 65536];
            let mut sweep = tokio::time::interval(Duration::from_secs(30));
            loop {
                tokio::select! {
                    _ = sweep.tick() => {
                        server.sessions.lock().retain(|_, s| s.relay.idle_for() < IDLE && !s.meter.is_revoked());
                    }
                    received = socket.recv_from(&mut buf) => {
                        let Ok((n, from)) = received else { continue };
                        if let Err(e) = server.handle(&buf[..n], from).await {
                            log::debug!("Shadowsocks UDP from {from}: {e}");
                        }
                    }
                }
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
}
