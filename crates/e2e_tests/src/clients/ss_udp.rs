use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket as StdUdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockDecrypt as _, BlockEncrypt as _, KeyInit as _};
use aes::{Aes128, Aes256};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use chacha20poly1305::aead::Aead as _;
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac as _};
use rand::RngExt as _;
use sha1::Sha1;
use tokio::net::UdpSocket;

use super::TargetAddr;
use super::protocols::{SsCipherKind, evp_bytes_to_key, ss2022_session_subkey};

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hkdf_sha1(salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> Result<Vec<u8>> {
    type HmacSha1 = Hmac<Sha1>;
    let mut prk_mac = <HmacSha1 as hmac::Mac>::new_from_slice(salt).context("hkdf_sha1 salt")?;
    prk_mac.update(ikm);
    let prk = prk_mac.finalize().into_bytes();
    let mut okm = Vec::with_capacity(len);
    let mut t = Vec::new();
    let mut counter = 1u8;
    while okm.len() < len {
        let mut mac = <HmacSha1 as hmac::Mac>::new_from_slice(&prk).context("hkdf_sha1 prk")?;
        mac.update(&t);
        mac.update(info);
        mac.update(&[counter]);
        t = mac.finalize().into_bytes().to_vec();
        okm.extend_from_slice(&t);
        counter = counter.checked_add(1).context("hkdf_sha1 counter overflow")?;
    }
    okm.truncate(len);
    Ok(okm)
}

fn aes_ecb_encrypt_block(key: &[u8], block: [u8; 16]) -> Result<[u8; 16]> {
    let mut b = aes::Block::from(block);
    match key.len() {
        16 => Aes128::new_from_slice(key)
            .map_err(|e| anyhow::anyhow!("aes128 key: {e}"))?
            .encrypt_block(&mut b),
        32 => Aes256::new_from_slice(key)
            .map_err(|e| anyhow::anyhow!("aes256 key: {e}"))?
            .encrypt_block(&mut b),
        other => bail!("unsupported AES-ECB key len {other}"),
    }
    Ok(b.into())
}

fn aes_ecb_decrypt_block(key: &[u8], block: [u8; 16]) -> Result<[u8; 16]> {
    let mut b = aes::Block::from(block);
    match key.len() {
        16 => Aes128::new_from_slice(key)
            .map_err(|e| anyhow::anyhow!("aes128 key: {e}"))?
            .decrypt_block(&mut b),
        32 => Aes256::new_from_slice(key)
            .map_err(|e| anyhow::anyhow!("aes256 key: {e}"))?
            .decrypt_block(&mut b),
        other => bail!("unsupported AES-ECB key len {other}"),
    }
    Ok(b.into())
}

fn ss_aead_seal(kind: SsCipherKind, key: &[u8], nonce: &[u8; 12], pt: &[u8]) -> Result<Vec<u8>> {
    match kind {
        SsCipherKind::LegacyAes128Gcm | SsCipherKind::Ss2022Aes128Gcm => {
            Aes128Gcm::new_from_slice(key)
                .map_err(|e| anyhow::anyhow!("aes128gcm key: {e}"))?
                .encrypt(Nonce::from_slice(nonce), pt)
                .map_err(|e| anyhow::anyhow!("aes128gcm encrypt: {e}"))
        }
        SsCipherKind::LegacyAes256Gcm | SsCipherKind::Ss2022Aes256Gcm => {
            Aes256Gcm::new_from_slice(key)
                .map_err(|e| anyhow::anyhow!("aes256gcm key: {e}"))?
                .encrypt(Nonce::from_slice(nonce), pt)
                .map_err(|e| anyhow::anyhow!("aes256gcm encrypt: {e}"))
        }
        SsCipherKind::LegacyChaCha20Poly1305 => ChaCha20Poly1305::new_from_slice(key)
            .map_err(|e| anyhow::anyhow!("chacha20 key: {e}"))?
            .encrypt(chacha20poly1305::Nonce::from_slice(nonce), pt)
            .map_err(|e| anyhow::anyhow!("chacha20 encrypt: {e}")),
        SsCipherKind::Ss2022ChaCha20Poly1305 => {
            bail!("Ss2022ChaCha20Poly1305 uses XChaCha20Poly1305 24-byte nonce")
        }
    }
}

fn ss_aead_open(kind: SsCipherKind, key: &[u8], nonce: &[u8; 12], ct: &[u8]) -> Result<Vec<u8>> {
    match kind {
        SsCipherKind::LegacyAes128Gcm | SsCipherKind::Ss2022Aes128Gcm => {
            Aes128Gcm::new_from_slice(key)
                .map_err(|e| anyhow::anyhow!("aes128gcm key: {e}"))?
                .decrypt(Nonce::from_slice(nonce), ct)
                .map_err(|e| anyhow::anyhow!("aes128gcm decrypt: {e}"))
        }
        SsCipherKind::LegacyAes256Gcm | SsCipherKind::Ss2022Aes256Gcm => {
            Aes256Gcm::new_from_slice(key)
                .map_err(|e| anyhow::anyhow!("aes256gcm key: {e}"))?
                .decrypt(Nonce::from_slice(nonce), ct)
                .map_err(|e| anyhow::anyhow!("aes256gcm decrypt: {e}"))
        }
        SsCipherKind::LegacyChaCha20Poly1305 => ChaCha20Poly1305::new_from_slice(key)
            .map_err(|e| anyhow::anyhow!("chacha20 key: {e}"))?
            .decrypt(chacha20poly1305::Nonce::from_slice(nonce), ct)
            .map_err(|e| anyhow::anyhow!("chacha20 decrypt: {e}")),
        SsCipherKind::Ss2022ChaCha20Poly1305 => {
            bail!("Ss2022ChaCha20Poly1305 uses XChaCha20Poly1305 24-byte nonce")
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsUdpReply {
    pub session_id: u64,
    pub packet_id: u64,
    pub client_session_id: u64,
    pub timestamp: u64,
    pub src_addr: TargetAddr,
    pub payload: Vec<u8>,
}

/// Parses a SOCKS5 address (`[ATYP(0x01|0x03|0x04), addr..., port_be]`) returning `(TargetAddr, bytes_consumed)`.
pub fn parse_socks5_addr(buf: &[u8]) -> Result<(TargetAddr, usize)> {
    let atyp = *buf.first().context("empty SOCKS5 address")?;
    match atyp {
        0x01 => {
            if buf.len() < 7 {
                bail!("truncated SOCKS5 IPv4 address");
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((TargetAddr::V4(SocketAddrV4::new(ip, port)), 7))
        }
        0x03 => {
            let len = *buf.get(1).context("missing SOCKS5 domain length")? as usize;
            if len == 0 || buf.len() < 2 + len + 2 {
                bail!("truncated or empty SOCKS5 domain address");
            }
            let host = std::str::from_utf8(&buf[2..2 + len])
                .context("invalid UTF-8 in SOCKS5 domain")?
                .to_string();
            let port = u16::from_be_bytes([buf[2 + len], buf[2 + len + 1]]);
            Ok((TargetAddr::Domain(host, port), 2 + len + 2))
        }
        0x04 => {
            if buf.len() < 19 {
                bail!("truncated SOCKS5 IPv6 address");
            }
            let octets: [u8; 16] = buf[1..17].try_into().unwrap();
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((TargetAddr::V6(SocketAddrV6::new(ip, port, 0, 0)), 19))
        }
        other => bail!("unsupported SOCKS5 address type 0x{other:02x}"),
    }
}

/// Encodes a SIP022 SS-2022 AES-128/256-GCM UDP client-to-server datagram.
pub fn encode_ss2022_aes_udp_packet(
    kind: SsCipherKind,
    server_psk: Option<&[u8]>,
    user_psk: &[u8],
    session_id: u64,
    packet_id: u64,
    timestamp_secs: u64,
    padding: &[u8],
    target: &TargetAddr,
    payload: &[u8],
) -> Result<Vec<u8>> {
    if !matches!(
        kind,
        SsCipherKind::Ss2022Aes128Gcm | SsCipherKind::Ss2022Aes256Gcm
    ) {
        bail!("encode_ss2022_aes_udp_packet requires AES-GCM SS-2022 cipher");
    }
    let key_len = kind.key_len();
    if user_psk.len() != key_len {
        bail!(
            "SS-2022 user_psk len {} != expected {}",
            user_psk.len(),
            key_len
        );
    }

    let mut sep_hdr = [0u8; 16];
    sep_hdr[..8].copy_from_slice(&session_id.to_be_bytes());
    sep_hdr[8..16].copy_from_slice(&packet_id.to_be_bytes());

    let mut prefix = Vec::with_capacity(32);
    if let Some(spsk) = server_psk {
        if spsk.len() != key_len {
            bail!(
                "SS-2022 server_psk len {} != expected {}",
                spsk.len(),
                key_len
            );
        }
        let enc_hdr = aes_ecb_encrypt_block(spsk, sep_hdr)?;
        let u_hash = blake3::hash(user_psk);
        let mut eih_plain = [0u8; 16];
        for i in 0..16 {
            eih_plain[i] = u_hash.as_bytes()[i] ^ sep_hdr[i];
        }
        let enc_eih = aes_ecb_encrypt_block(spsk, eih_plain)?;
        prefix.extend_from_slice(&enc_hdr);
        prefix.extend_from_slice(&enc_eih);
    } else {
        let enc_hdr = aes_ecb_encrypt_block(user_psk, sep_hdr)?;
        prefix.extend_from_slice(&enc_hdr);
    }

    let subkey = ss2022_session_subkey(user_psk, &sep_hdr[..8], key_len);
    let nonce: [u8; 12] = sep_hdr[4..16].try_into().unwrap();
    let target_bytes = target.to_socks5_bytes()?;
    if padding.len() > u16::MAX as usize {
        bail!("padding exceeds u16::MAX");
    }

    let mut body = Vec::with_capacity(11 + padding.len() + target_bytes.len() + payload.len());
    body.push(0x00); // Type = ClientToServer
    body.extend_from_slice(&timestamp_secs.to_be_bytes());
    body.extend_from_slice(&(padding.len() as u16).to_be_bytes());
    body.extend_from_slice(padding);
    body.extend_from_slice(&target_bytes);
    body.extend_from_slice(payload);

    let ct = ss_aead_seal(kind, &subkey, &nonce, &body)?;
    let mut out = Vec::with_capacity(prefix.len() + ct.len());
    out.extend_from_slice(&prefix);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decodes a SIP022 SS-2022 AES-128/256-GCM UDP server-to-client reply datagram.
pub fn decode_ss2022_aes_udp_reply(
    kind: SsCipherKind,
    user_psk: &[u8],
    pkt: &[u8],
) -> Result<SsUdpReply> {
    if !matches!(
        kind,
        SsCipherKind::Ss2022Aes128Gcm | SsCipherKind::Ss2022Aes256Gcm
    ) {
        bail!("decode_ss2022_aes_udp_reply requires AES-GCM SS-2022 cipher");
    }
    let key_len = kind.key_len();
    if pkt.len() < 16 + 16 {
        bail!("SS-2022 AES UDP reply too short ({} bytes)", pkt.len());
    }
    let enc_hdr: [u8; 16] = pkt[..16].try_into().unwrap();
    let sep_hdr = aes_ecb_decrypt_block(user_psk, enc_hdr)?;
    let session_id = u64::from_be_bytes(sep_hdr[..8].try_into().unwrap());
    let packet_id = u64::from_be_bytes(sep_hdr[8..16].try_into().unwrap());
    let nonce: [u8; 12] = sep_hdr[4..16].try_into().unwrap();
    let subkey = ss2022_session_subkey(user_psk, &sep_hdr[..8], key_len);

    let body = ss_aead_open(kind, &subkey, &nonce, &pkt[16..])?;
    if body.len() < 19 {
        bail!("SS-2022 AES UDP reply body too short ({} bytes)", body.len());
    }
    if body[0] != 0x01 {
        bail!("unexpected SS-2022 UDP reply type: 0x{:02x}", body[0]);
    }
    let timestamp = u64::from_be_bytes(body[1..9].try_into().unwrap());
    let client_session_id = u64::from_be_bytes(body[9..17].try_into().unwrap());
    let pad_len = u16::from_be_bytes([body[17], body[18]]) as usize;
    let addr_off = 19 + pad_len;
    if body.len() < addr_off {
        bail!("SS-2022 AES UDP reply padding exceeds body");
    }
    let (src_addr, consumed) = parse_socks5_addr(&body[addr_off..])?;
    let payload = body[addr_off + consumed..].to_vec();
    Ok(SsUdpReply {
        session_id,
        packet_id,
        client_session_id,
        timestamp,
        src_addr,
        payload,
    })
}

/// Encodes a SIP022 `2022-blake3-chacha20-poly1305` UDP client-to-server datagram (24-byte XChaCha20 nonce).
pub fn encode_ss2022_chacha20_udp_packet(
    psk: &[u8],
    nonce_24: [u8; 24],
    session_id: u64,
    packet_id: u64,
    timestamp_secs: u64,
    padding: &[u8],
    target: &TargetAddr,
    payload: &[u8],
) -> Result<Vec<u8>> {
    if psk.len() != 32 {
        bail!("2022-blake3-chacha20-poly1305 requires 32-byte key, got {}", psk.len());
    }
    if padding.len() > u16::MAX as usize {
        bail!("padding exceeds u16::MAX");
    }
    let target_bytes = target.to_socks5_bytes()?;
    let mut plaintext =
        Vec::with_capacity(27 + padding.len() + target_bytes.len() + payload.len());
    plaintext.extend_from_slice(&session_id.to_be_bytes());
    plaintext.extend_from_slice(&packet_id.to_be_bytes());
    plaintext.push(0x00); // Type = ClientToServer
    plaintext.extend_from_slice(&timestamp_secs.to_be_bytes());
    plaintext.extend_from_slice(&(padding.len() as u16).to_be_bytes());
    plaintext.extend_from_slice(padding);
    plaintext.extend_from_slice(&target_bytes);
    plaintext.extend_from_slice(payload);

    let cipher = XChaCha20Poly1305::new_from_slice(psk)
        .map_err(|e| anyhow::anyhow!("XChaCha20Poly1305 key init failed: {e}"))?;
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce_24), plaintext.as_slice())
        .map_err(|e| anyhow::anyhow!("XChaCha20Poly1305 encrypt failed: {e}"))?;
    let mut out = Vec::with_capacity(24 + ct.len());
    out.extend_from_slice(&nonce_24);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decodes a SIP022 `2022-blake3-chacha20-poly1305` UDP server-to-client reply datagram.
pub fn decode_ss2022_chacha20_udp_reply(psk: &[u8], pkt: &[u8]) -> Result<SsUdpReply> {
    if psk.len() != 32 {
        bail!("2022-blake3-chacha20-poly1305 requires 32-byte key, got {}", psk.len());
    }
    if pkt.len() < 24 + 16 {
        bail!("SS-2022 ChaCha20 UDP reply too short ({} bytes)", pkt.len());
    }
    let cipher = XChaCha20Poly1305::new_from_slice(psk)
        .map_err(|e| anyhow::anyhow!("XChaCha20Poly1305 key init failed: {e}"))?;
    let body = cipher
        .decrypt(XNonce::from_slice(&pkt[..24]), &pkt[24..])
        .map_err(|e| anyhow::anyhow!("XChaCha20Poly1305 decrypt failed: {e}"))?;
    if body.len() < 35 {
        bail!("SS-2022 ChaCha20 UDP reply body too short ({} bytes)", body.len());
    }
    let session_id = u64::from_be_bytes(body[..8].try_into().unwrap());
    let packet_id = u64::from_be_bytes(body[8..16].try_into().unwrap());
    if body[16] != 0x01 {
        bail!("unexpected SS-2022 ChaCha20 reply type: 0x{:02x}", body[16]);
    }
    let timestamp = u64::from_be_bytes(body[17..25].try_into().unwrap());
    let client_session_id = u64::from_be_bytes(body[25..33].try_into().unwrap());
    let pad_len = u16::from_be_bytes([body[33], body[34]]) as usize;
    let addr_off = 35 + pad_len;
    if body.len() < addr_off {
        bail!("SS-2022 ChaCha20 UDP reply padding exceeds body");
    }
    let (src_addr, consumed) = parse_socks5_addr(&body[addr_off..])?;
    let payload = body[addr_off + consumed..].to_vec();
    Ok(SsUdpReply {
        session_id,
        packet_id,
        client_session_id,
        timestamp,
        src_addr,
        payload,
    })
}

/// Encodes a Legacy AEAD Shadowsocks UDP datagram (`[salt || AEAD(ATYP+Addr+Port+Payload)]`).
pub fn encode_legacy_aead_udp_packet(
    kind: SsCipherKind,
    psk: &[u8],
    salt: &[u8],
    target: &TargetAddr,
    payload: &[u8],
) -> Result<Vec<u8>> {
    if kind.is_2022() {
        bail!("encode_legacy_aead_udp_packet requires legacy AEAD cipher");
    }
    let key_len = kind.key_len();
    if salt.len() != key_len {
        bail!("legacy salt len {} != expected {}", salt.len(), key_len);
    }
    let subkey = hkdf_sha1(salt, psk, b"ss-subkey", key_len)?;
    let target_bytes = target.to_socks5_bytes()?;
    let mut plain = Vec::with_capacity(target_bytes.len() + payload.len());
    plain.extend_from_slice(&target_bytes);
    plain.extend_from_slice(payload);
    let ct = ss_aead_seal(kind, &subkey, &[0u8; 12], &plain)?;
    let mut out = Vec::with_capacity(salt.len() + ct.len());
    out.extend_from_slice(salt);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decodes a Legacy AEAD Shadowsocks UDP reply datagram.
pub fn decode_legacy_aead_udp_reply(
    kind: SsCipherKind,
    psk: &[u8],
    pkt: &[u8],
) -> Result<SsUdpReply> {
    if kind.is_2022() {
        bail!("decode_legacy_aead_udp_reply requires legacy AEAD cipher");
    }
    let key_len = kind.key_len();
    if pkt.len() < key_len + 16 {
        bail!("legacy AEAD UDP reply too short ({} bytes)", pkt.len());
    }
    let salt = &pkt[..key_len];
    let subkey = hkdf_sha1(salt, psk, b"ss-subkey", key_len)?;
    let plain = ss_aead_open(kind, &subkey, &[0u8; 12], &pkt[key_len..])?;
    let (src_addr, consumed) = parse_socks5_addr(&plain)?;
    Ok(SsUdpReply {
        session_id: 0,
        packet_id: 0,
        client_session_id: 0,
        timestamp: 0,
        src_addr,
        payload: plain[consumed..].to_vec(),
    })
}

fn bind_ephemeral_tokio_udp() -> Result<UdpSocket> {
    let std_sock = StdUdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .context("bind ephemeral UDP socket")?;
    std_sock
        .set_nonblocking(true)
        .context("set nonblocking on UDP socket")?;
    UdpSocket::from_std(std_sock).context("wrap std UdpSocket into tokio UdpSocket")
}

/// Opaque-box Shadowsocks UDP client supporting SIP022 SS-2022 (`AES-128/256-GCM`,
/// `2022-blake3-chacha20-poly1305`) and Legacy AEAD ciphers, plus adversarial packet crafting.
pub struct SsUdpClient {
    sock: UdpSocket,
    server_addr: SocketAddr,
    kind: SsCipherKind,
    server_psk: Option<Vec<u8>>,
    user_psk: Vec<u8>,
    client_session_id: u64,
    next_packet_id: AtomicU64,
}

impl SsUdpClient {
    pub fn new(
        server_addr: SocketAddr,
        cipher_name: &str,
        user_secret: &str,
        server_key_b64: Option<&str>,
    ) -> Result<Self> {
        let kind = SsCipherKind::from_name(cipher_name)?;
        let key_len = kind.key_len();
        let (user_psk, server_psk) = if kind.is_2022() {
            let upsk = B64_STD
                .decode(user_secret.trim())
                .context("decode SS-2022 user base64 key")?;
            if upsk.len() != key_len {
                bail!(
                    "SS-2022 user key decoded len {} != expected {}",
                    upsk.len(),
                    key_len
                );
            }
            let spsk = if kind == SsCipherKind::Ss2022ChaCha20Poly1305 {
                None
            } else if let Some(sk_b64) = server_key_b64 {
                let sk = B64_STD
                    .decode(sk_b64.trim())
                    .context("decode SS-2022 server_key")?;
                if sk.len() != key_len {
                    bail!(
                        "SS-2022 server_key decoded len {} != expected {}",
                        sk.len(),
                        key_len
                    );
                }
                Some(sk)
            } else {
                None
            };
            (upsk, spsk)
        } else {
            (evp_bytes_to_key(user_secret.as_bytes(), key_len), None)
        };

        let mut sid_bytes = [0u8; 8];
        rand::rng().fill(&mut sid_bytes);
        let client_session_id = u64::from_be_bytes(sid_bytes);

        Ok(Self {
            sock: bind_ephemeral_tokio_udp()?,
            server_addr,
            kind,
            server_psk,
            user_psk,
            client_session_id,
            next_packet_id: AtomicU64::new(0),
        })
    }

    pub fn with_session_id(mut self, session_id: u64) -> Self {
        self.client_session_id = session_id;
        self
    }

    pub fn client_session_id(&self) -> u64 {
        self.client_session_id
    }

    pub fn kind(&self) -> SsCipherKind {
        self.kind
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.sock.local_addr()?)
    }

    pub fn reset_socket(&mut self) -> Result<()> {
        self.sock = bind_ephemeral_tokio_udp()?;
        Ok(())
    }

    pub fn encode_packet(
        &self,
        session_id: u64,
        packet_id: u64,
        timestamp: u64,
        padding: &[u8],
        target: &TargetAddr,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        match self.kind {
            SsCipherKind::Ss2022Aes128Gcm | SsCipherKind::Ss2022Aes256Gcm => {
                encode_ss2022_aes_udp_packet(
                    self.kind,
                    self.server_psk.as_deref(),
                    &self.user_psk,
                    session_id,
                    packet_id,
                    timestamp,
                    padding,
                    target,
                    payload,
                )
            }
            SsCipherKind::Ss2022ChaCha20Poly1305 => {
                let mut nonce = [0u8; 24];
                rand::rng().fill(&mut nonce);
                encode_ss2022_chacha20_udp_packet(
                    &self.user_psk,
                    nonce,
                    session_id,
                    packet_id,
                    timestamp,
                    padding,
                    target,
                    payload,
                )
            }
            _ => {
                let mut salt = vec![0u8; self.kind.key_len()];
                rand::rng().fill(&mut salt[..]);
                encode_legacy_aead_udp_packet(self.kind, &self.user_psk, &salt, target, payload)
            }
        }
    }

    pub fn decode_reply(&self, pkt: &[u8]) -> Result<SsUdpReply> {
        match self.kind {
            SsCipherKind::Ss2022Aes128Gcm | SsCipherKind::Ss2022Aes256Gcm => {
                decode_ss2022_aes_udp_reply(self.kind, &self.user_psk, pkt).or_else(|e| {
                    if let Some(spsk) = &self.server_psk {
                        decode_ss2022_aes_udp_reply(self.kind, spsk, pkt)
                    } else {
                        Err(e)
                    }
                })
            }
            SsCipherKind::Ss2022ChaCha20Poly1305 => {
                decode_ss2022_chacha20_udp_reply(&self.user_psk, pkt)
            }
            _ => decode_legacy_aead_udp_reply(self.kind, &self.user_psk, pkt),
        }
    }

    pub async fn send_to(&self, target: &TargetAddr, payload: &[u8]) -> Result<u64> {
        let packet_id = self.next_packet_id.fetch_add(1, Ordering::SeqCst);
        let wire = self.encode_packet(
            self.client_session_id,
            packet_id,
            unix_secs(),
            &[],
            target,
            payload,
        )?;
        self.sock.send_to(&wire, self.server_addr).await?;
        Ok(packet_id)
    }

    pub async fn send_with_params(
        &self,
        session_id: u64,
        packet_id: u64,
        timestamp: u64,
        padding: &[u8],
        target: &TargetAddr,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        let wire = self.encode_packet(session_id, packet_id, timestamp, padding, target, payload)?;
        self.sock.send_to(&wire, self.server_addr).await?;
        Ok(wire)
    }

    pub async fn send_raw(&self, raw: &[u8]) -> Result<()> {
        self.sock.send_to(raw, self.server_addr).await?;
        Ok(())
    }

    pub async fn recv_reply(&self, timeout: Duration) -> Result<SsUdpReply> {
        let mut buf = [0u8; 65535];
        let (n, _) = tokio::time::timeout(timeout, self.sock.recv_from(&mut buf))
            .await
            .with_context(|| format!("timed out receiving SS UDP reply after {timeout:?}"))?
            .context("recv_from SS UDP reply")?;
        self.decode_reply(&buf[..n])
    }

    pub async fn echo_udp(
        &self,
        target: &TargetAddr,
        payload: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        self.send_to(target, payload).await?;
        let reply = self.recv_reply(timeout).await?;
        Ok(reply.payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_target() -> TargetAddr {
        TargetAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 9999))
    }

    #[test]
    fn ss2022_aes128_and_aes256_udp_client_and_reply_wire_roundtrip() {
        for (kind, spsk, upsk) in [
            (SsCipherKind::Ss2022Aes128Gcm, vec![0x11u8; 16], vec![0x22u8; 16]),
            (SsCipherKind::Ss2022Aes256Gcm, vec![0x33u8; 32], vec![0x44u8; 32]),
        ] {
            let sid = 0x0102_0304_0506_0708u64;
            let pid = 42u64;
            let ts = 1_700_000_123u64;
            let pkt = encode_ss2022_aes_udp_packet(
                kind,
                Some(&spsk),
                &upsk,
                sid,
                pid,
                ts,
                b"pad",
                &test_target(),
                b"hello-aes-udp",
            )
            .unwrap();

            // Server-side decode of client packet
            let dec_hdr = aes_ecb_decrypt_block(&spsk, pkt[..16].try_into().unwrap()).unwrap();
            assert_eq!(u64::from_be_bytes(dec_hdr[..8].try_into().unwrap()), sid);
            assert_eq!(u64::from_be_bytes(dec_hdr[8..16].try_into().unwrap()), pid);

            let dec_eih = aes_ecb_decrypt_block(&spsk, pkt[16..32].try_into().unwrap()).unwrap();
            let u_hash = blake3::hash(&upsk);
            let mut recovered_hash_prefix = [0u8; 16];
            for i in 0..16 {
                recovered_hash_prefix[i] = dec_eih[i] ^ dec_hdr[i];
            }
            assert_eq!(recovered_hash_prefix, u_hash.as_bytes()[..16]);

            let subkey = ss2022_session_subkey(&upsk, &dec_hdr[..8], kind.key_len());
            let nonce: [u8; 12] = dec_hdr[4..16].try_into().unwrap();
            let body = ss_aead_open(kind, &subkey, &nonce, &pkt[32..]).unwrap();
            assert_eq!(body[0], 0x00);
            assert_eq!(u64::from_be_bytes(body[1..9].try_into().unwrap()), ts);
            assert_eq!(u16::from_be_bytes([body[9], body[10]]), 3);
            assert_eq!(&body[11..14], b"pad");
            let (addr, used) = parse_socks5_addr(&body[14..]).unwrap();
            assert_eq!(addr, test_target());
            assert_eq!(&body[14 + used..], b"hello-aes-udp");

            // Server->client reply wire roundtrip
            let srv_sid = 0xaaaa_bbbb_cccc_dddd_u64;
            let srv_pid = 7u64;
            let mut reply_sep = [0u8; 16];
            reply_sep[..8].copy_from_slice(&srv_sid.to_be_bytes());
            reply_sep[8..16].copy_from_slice(&srv_pid.to_be_bytes());
            let enc_reply_hdr = aes_ecb_encrypt_block(&upsk, reply_sep).unwrap();
            let reply_subkey = ss2022_session_subkey(&upsk, &reply_sep[..8], kind.key_len());
            let reply_nonce: [u8; 12] = reply_sep[4..16].try_into().unwrap();
            let mut reply_body = Vec::new();
            reply_body.push(0x01);
            reply_body.extend_from_slice(&ts.to_be_bytes());
            reply_body.extend_from_slice(&sid.to_be_bytes());
            reply_body.extend_from_slice(&0u16.to_be_bytes());
            reply_body.extend_from_slice(&test_target().to_socks5_bytes().unwrap());
            reply_body.extend_from_slice(b"pong-aes");
            let reply_ct = ss_aead_seal(kind, &reply_subkey, &reply_nonce, &reply_body).unwrap();
            let mut reply_pkt = Vec::from(enc_reply_hdr);
            reply_pkt.extend_from_slice(&reply_ct);

            let decoded = decode_ss2022_aes_udp_reply(kind, &upsk, &reply_pkt).unwrap();
            assert_eq!(decoded.session_id, srv_sid);
            assert_eq!(decoded.packet_id, srv_pid);
            assert_eq!(decoded.client_session_id, sid);
            assert_eq!(decoded.timestamp, ts);
            assert_eq!(decoded.src_addr, test_target());
            assert_eq!(decoded.payload, b"pong-aes");
        }
    }

    #[test]
    fn ss2022_chacha20_poly1305_udp_xchacha20_roundtrip() {
        let psk = [0x77u8; 32];
        let nonce = [0x99u8; 24];
        let sid = 0x1234_5678_9abc_def0u64;
        let pid = 9u64;
        let ts = 1_700_000_555u64;
        let pkt = encode_ss2022_chacha20_udp_packet(
            &psk,
            nonce,
            sid,
            pid,
            ts,
            b"xy",
            &test_target(),
            b"chacha-udp",
        )
        .unwrap();
        assert_eq!(&pkt[..24], &nonce);

        let cipher = XChaCha20Poly1305::new_from_slice(&psk).unwrap();
        let plain = cipher.decrypt(XNonce::from_slice(&nonce), &pkt[24..]).unwrap();
        assert_eq!(u64::from_be_bytes(plain[..8].try_into().unwrap()), sid);
        assert_eq!(u64::from_be_bytes(plain[8..16].try_into().unwrap()), pid);
        assert_eq!(plain[16], 0x00);

        // Build reply
        let srv_sid = 0x5555_6666_7777_8888u64;
        let mut rplain = Vec::new();
        rplain.extend_from_slice(&srv_sid.to_be_bytes());
        rplain.extend_from_slice(&3u64.to_be_bytes());
        rplain.push(0x01);
        rplain.extend_from_slice(&ts.to_be_bytes());
        rplain.extend_from_slice(&sid.to_be_bytes());
        rplain.extend_from_slice(&0u16.to_be_bytes());
        rplain.extend_from_slice(&test_target().to_socks5_bytes().unwrap());
        rplain.extend_from_slice(b"chacha-pong");
        let rnonce = [0x12u8; 24];
        let rct = cipher.encrypt(XNonce::from_slice(&rnonce), rplain.as_slice()).unwrap();
        let mut rpkt = Vec::from(rnonce);
        rpkt.extend_from_slice(&rct);

        let reply = decode_ss2022_chacha20_udp_reply(&psk, &rpkt).unwrap();
        assert_eq!(reply.session_id, srv_sid);
        assert_eq!(reply.packet_id, 3);
        assert_eq!(reply.client_session_id, sid);
        assert_eq!(reply.payload, b"chacha-pong");
    }

    #[test]
    fn legacy_aead_udp_aes_and_chacha20_roundtrip() {
        for kind in [
            SsCipherKind::LegacyAes128Gcm,
            SsCipherKind::LegacyAes256Gcm,
            SsCipherKind::LegacyChaCha20Poly1305,
        ] {
            let psk = evp_bytes_to_key(b"legacy-pass", kind.key_len());
            let salt = vec![0x5a; kind.key_len()];
            let pkt = encode_legacy_aead_udp_packet(
                kind,
                &psk,
                &salt,
                &TargetAddr::Domain("echo.e2e.test".to_string(), 5353),
                b"legacy-payload",
            )
            .unwrap();
            let decoded = decode_legacy_aead_udp_reply(kind, &psk, &pkt).unwrap();
            assert_eq!(
                decoded.src_addr,
                TargetAddr::Domain("echo.e2e.test".to_string(), 5353)
            );
            assert_eq!(decoded.payload, b"legacy-payload");
        }
    }

    #[test]
    fn ss2022_eih_xor_matches_sip022_udp_spec() {
        let spsk = [0xabu8; 16];
        let upsk = [0xcdu8; 16];
        let sid = 0x1122_3344_5566_7788u64;
        let pid = 0x99aa_bbcc_ddee_ff00u64;
        let pkt = encode_ss2022_aes_udp_packet(
            SsCipherKind::Ss2022Aes128Gcm,
            Some(&spsk),
            &upsk,
            sid,
            pid,
            1_700_000_000,
            &[],
            &test_target(),
            b"x",
        )
        .unwrap();
        let mut expected_sep = [0u8; 16];
        expected_sep[..8].copy_from_slice(&sid.to_be_bytes());
        expected_sep[8..16].copy_from_slice(&pid.to_be_bytes());
        let expected_eih_plain: [u8; 16] = {
            let h = blake3::hash(&upsk);
            let mut buf = [0u8; 16];
            for i in 0..16 {
                buf[i] = h.as_bytes()[i] ^ expected_sep[i];
            }
            buf
        };
        let expected_eih = aes_ecb_encrypt_block(&spsk, expected_eih_plain).unwrap();
        assert_eq!(&pkt[16..32], &expected_eih);
    }
}
