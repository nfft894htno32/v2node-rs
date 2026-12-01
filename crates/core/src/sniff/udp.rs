use std::net::IpAddr;

use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::cipher::{AES_128, EncryptingKey, EncryptionContext, UnboundCipherKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Prk, Salt};
use rustls::server::Acceptor;

use crate::rules::Protocol;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct UdpSniffResult {
    pub protocol: Option<Protocol>,
    pub hostname: Option<String>,
}

pub(crate) fn sniff(packet: &[u8]) -> UdpSniffResult {
    if stun(packet) {
        UdpSniffResult {
            protocol: Some(Protocol::Stun),
            hostname: None,
        }
    } else if dtls(packet) {
        UdpSniffResult {
            protocol: Some(Protocol::Dtls),
            hostname: None,
        }
    } else if let Some(res) = quic(packet) {
        res
    } else if bittorrent(packet) {
        UdpSniffResult {
            protocol: Some(Protocol::Bittorrent),
            hostname: None,
        }
    } else {
        UdpSniffResult::default()
    }
}

#[allow(dead_code)]
pub(crate) fn classify(packet: &[u8]) -> Option<Protocol> {
    sniff(packet).protocol
}

fn stun(packet: &[u8]) -> bool {
    if packet.len() < 20 || packet[0] & 0xc0 != 0 || packet[4..8] != [0x21, 0x12, 0xa4, 0x42] {
        return false;
    }
    let len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if !len.is_multiple_of(4) || len + 20 != packet.len() {
        return false;
    }
    // RFC 8489 attribute lengths exclude padding, whose contents are unconstrained.
    let mut attributes = &packet[20..];
    while !attributes.is_empty() {
        if attributes.len() < 4 {
            return false;
        }
        let len = u16::from_be_bytes([attributes[2], attributes[3]]) as usize;
        let padded = (len + 3) & !3;
        let Some(rest) = attributes.get(4 + padded..) else {
            return false;
        };
        attributes = rest;
    }
    true
}

fn dtls(mut packet: &[u8]) -> bool {
    if packet.is_empty() {
        return false;
    }
    // Classic records may be concatenated. CID and unified headers require session state.
    while !packet.is_empty() {
        if packet.len() < 13
            || !matches!(packet[0], 20..=24 | 26)
            || packet[1] != 0xfe
            || !matches!(packet[2], 0xff | 0xfd)
        {
            return false;
        }
        let len = u16::from_be_bytes([packet[11], packet[12]]) as usize;
        let Some(rest) = packet.get(13 + len..) else {
            return false;
        };
        packet = rest;
    }
    true
}

const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf;

const QUIC_V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
    0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];
const QUIC_V2_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d,
    0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
];

fn read_quic_varint(data: &[u8], pos: &mut usize) -> Option<usize> {
    let first = *data.get(*pos)?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    let slice = data.get(*pos..*pos + len)?;
    let mut val = (first & 0x3f) as u64;
    for &b in &slice[1..] {
        val = (val << 8) | (b as u64);
    }
    *pos += len;
    usize::try_from(val).ok()
}

struct HkdfLen(usize);

impl KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_expand_label(prk: &Prk, label: &[u8], out: &mut [u8]) -> Option<()> {
    let full_label_len = 6usize + label.len();
    if full_label_len > u8::MAX as usize {
        return None;
    }
    let mut info = Vec::with_capacity(4 + full_label_len);
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0); // empty context
    let binding = [info.as_slice()];
    let okm = prk.expand(&binding, HkdfLen(out.len())).ok()?;
    okm.fill(out).ok()
}

fn decrypt_quic_initial_sni(
    packet: &[u8],
    version: u32,
    dcid: &[u8],
    pn_offset: usize,
    packet_end: usize,
) -> Option<Option<String>> {
    if pn_offset + 20 > packet_end || packet_end > packet.len() {
        return None;
    }
    let (salt, key_label, iv_label, hp_label) = match version {
        QUIC_V1 => (&QUIC_V1_SALT, b"quic key".as_slice(), b"quic iv".as_slice(), b"quic hp".as_slice()),
        QUIC_V2 => (&QUIC_V2_SALT, b"quicv2 key".as_slice(), b"quicv2 iv".as_slice(), b"quicv2 hp".as_slice()),
        _ => return None,
    };

    let initial_secret = Salt::new(HKDF_SHA256, salt).extract(dcid);
    let mut client_secret = [0u8; 32];
    hkdf_expand_label(&initial_secret, b"client in", &mut client_secret)?;
    let client_prk = Prk::new_less_safe(HKDF_SHA256, &client_secret);

    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    hkdf_expand_label(&client_prk, key_label, &mut key)?;
    hkdf_expand_label(&client_prk, iv_label, &mut iv)?;
    hkdf_expand_label(&client_prk, hp_label, &mut hp)?;

    let hp_unbound = UnboundCipherKey::new(&AES_128, &hp).ok()?;
    let hp_enc = EncryptingKey::ecb(hp_unbound).ok()?;
    let mut mask = [0u8; 16];
    mask.copy_from_slice(&packet[pn_offset + 4..pn_offset + 20]);
    hp_enc.less_safe_encrypt(&mut mask, EncryptionContext::None).ok()?;

    let first_byte = packet[0] ^ (mask[0] & 0x0f);
    let pn_len = ((first_byte & 0x03) + 1) as usize;
    if pn_offset + pn_len + 16 > packet_end {
        return None;
    }

    let mut pn: u64 = 0;
    let mut aad = Vec::with_capacity(pn_offset + pn_len);
    aad.push(first_byte);
    aad.extend_from_slice(&packet[1..pn_offset]);
    for i in 0..pn_len {
        let b = packet[pn_offset + i] ^ mask[1 + i];
        aad.push(b);
        pn = (pn << 8) | (b as u64);
    }

    let mut nonce = iv;
    let pn_bytes = pn.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_bytes[i];
    }

    let unbound = UnboundKey::new(&AES_128_GCM, &key).ok()?;
    let opener = LessSafeKey::new(unbound);
    let mut buf = packet[pn_offset + pn_len..packet_end].to_vec();
    let plain = opener
        .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(&aad), &mut buf)
        .ok()?;

    // Reassemble CRYPTO frames (frame type 0x06) up to 16 KiB.
    let mut crypto_buf: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    while pos < plain.len() {
        let frame_type = plain[pos];
        pos += 1;
        match frame_type {
            0x00 | 0x01 => continue, // PADDING / PING
            0x02 | 0x03 => {
                // ACK frame: largest_ack, ack_delay, ack_range_count, first_ack_range, then ranges
                let _largest = read_quic_varint(plain, &mut pos)?;
                let _delay = read_quic_varint(plain, &mut pos)?;
                let range_count = read_quic_varint(plain, &mut pos)?;
                let _first_range = read_quic_varint(plain, &mut pos)?;
                for _ in 0..range_count {
                    let _gap = read_quic_varint(plain, &mut pos)?;
                    let _ack = read_quic_varint(plain, &mut pos)?;
                }
                if frame_type == 0x03 {
                    let _ect0 = read_quic_varint(plain, &mut pos)?;
                    let _ect1 = read_quic_varint(plain, &mut pos)?;
                    let _ecn_ce = read_quic_varint(plain, &mut pos)?;
                }
            }
            0x06 => {
                let offset = read_quic_varint(plain, &mut pos)?;
                let len = read_quic_varint(plain, &mut pos)?;
                let slice = plain.get(pos..pos + len)?;
                pos += len;
                let end = offset.checked_add(len)?;
                if end <= 16 * 1024 {
                    if crypto_buf.len() < end {
                        crypto_buf.resize(end, 0);
                    }
                    crypto_buf[offset..end].copy_from_slice(slice);
                }
            }
            _ => break,
        }
    }

    if crypto_buf.len() < 4 || crypto_buf[0] != 0x01 {
        return Some(None);
    }
    let ch_len = ((crypto_buf[1] as usize) << 16)
        | ((crypto_buf[2] as usize) << 8)
        | (crypto_buf[3] as usize);
    if let Some(handshake) = crypto_buf.get(..4 + ch_len) {
        let mut tls_records = Vec::with_capacity(handshake.len() + 10);
        for chunk in handshake.chunks(16384) {
            tls_records.extend_from_slice(&[0x16, 0x03, 0x01]);
            tls_records.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            tls_records.extend_from_slice(chunk);
        }
        let mut acceptor = Acceptor::default();
        let mut cursor = tls_records.as_slice();
        while !cursor.is_empty() {
            let Ok(read) = acceptor.read_tls(&mut cursor) else {
                break;
            };
            if read == 0 {
                break;
            }
            if let Ok(Some(accepted)) = acceptor.accept() {
                return Some(
                    accepted
                        .client_hello()
                        .server_name()
                        .filter(|name| name.trim_end_matches('.').parse::<IpAddr>().is_err())
                        .map(str::to_owned),
                );
            }
        }
    }
    // Modern PQ (e.g., X25519MLKEM768) ClientHellos can span two QUIC Initial datagrams,
    // while the SNI extension (0x0000) typically appears in the first datagram before key_share.
    Some(extract_partial_client_hello_sni(&crypto_buf))
}

fn extract_partial_client_hello_sni(crypto_buf: &[u8]) -> Option<String> {
    if crypto_buf.len() < 38 || crypto_buf[0] != 0x01 {
        return None;
    }
    let mut pos = 4 + 2 + 32; // handshake header + legacy_version + random
    let sid_len = *crypto_buf.get(pos)? as usize;
    pos += 1 + sid_len;
    let cs_len = u16::from_be_bytes([*crypto_buf.get(pos)?, *crypto_buf.get(pos + 1)?]) as usize;
    pos += 2 + cs_len;
    let comp_len = *crypto_buf.get(pos)? as usize;
    pos += 1 + comp_len;
    let _ext_total = u16::from_be_bytes([*crypto_buf.get(pos)?, *crypto_buf.get(pos + 1)?]) as usize;
    pos += 2;
    while pos + 4 <= crypto_buf.len() {
        let ext_type = u16::from_be_bytes([crypto_buf[pos], crypto_buf[pos + 1]]);
        let ext_len = u16::from_be_bytes([crypto_buf[pos + 2], crypto_buf[pos + 3]]) as usize;
        pos += 4;
        let Some(ext_data) = crypto_buf.get(pos..pos + ext_len) else {
            break;
        };
        if ext_type == 0x0000 && ext_data.len() >= 2 {
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            let mut ep = 2usize;
            let list_end = (2 + list_len).min(ext_data.len());
            while ep + 3 <= list_end {
                let name_type = ext_data[ep];
                let name_len = u16::from_be_bytes([ext_data[ep + 1], ext_data[ep + 2]]) as usize;
                ep += 3;
                let Some(name_bytes) = ext_data.get(ep..ep + name_len) else {
                    break;
                };
                if name_type == 0x00
                    && let Ok(name) = std::str::from_utf8(name_bytes)
                    && name.trim_end_matches('.').parse::<IpAddr>().is_err()
                {
                    return Some(name.to_ascii_lowercase());
                }
                ep += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

fn quic(packet: &[u8]) -> Option<UdpSniffResult> {
    if packet.len() < 20 {
        return None;
    }
    let mut offset = 0usize;
    let mut classified = false;
    while offset < packet.len() {
        let slice = &packet[offset..];
        if slice.len() < 7 {
            break;
        }
        let first_byte = slice[0];
        if (first_byte & 0xc0) != 0xc0 {
            break;
        }
        let version = u32::from_be_bytes([slice[1], slice[2], slice[3], slice[4]]);
        if version != QUIC_V1 && version != QUIC_V2 {
            break;
        }
        let raw_type = (first_byte & 0x30) >> 4;
        let (is_initial, is_retry) = match version {
            QUIC_V1 => (raw_type == 0, raw_type == 3),
            QUIC_V2 => (raw_type == 1, raw_type == 0),
            _ => unreachable!(),
        };
        let mut pos = 5usize;
        let dcid_len = *slice.get(pos)? as usize;
        pos += 1;
        if dcid_len > 20 || pos + dcid_len > slice.len() {
            break;
        }
        let dcid = &slice[pos..pos + dcid_len];
        pos += dcid_len;

        let scid_len = *slice.get(pos)? as usize;
        pos += 1;
        if scid_len > 20 || pos + scid_len > slice.len() {
            break;
        }
        pos += scid_len;

        if is_retry {
            break;
        }
        if is_initial {
            let token_len = read_quic_varint(slice, &mut pos)?;
            let Some(next_pos) = pos.checked_add(token_len) else {
                break;
            };
            if next_pos > slice.len() {
                break;
            }
            pos = next_pos;
        }
        let Some(payload_len) = read_quic_varint(slice, &mut pos) else {
            break;
        };
        let Some(packet_end) = pos.checked_add(payload_len) else {
            break;
        };
        if payload_len < 16 || packet_end > slice.len() {
            break;
        }
        if offset == 0 && packet.len() >= 1200 {
            classified = true;
        }
        if is_initial
            && let Some(sni) = decrypt_quic_initial_sni(slice, version, dcid, pos, packet_end)
        {
            return Some(UdpSniffResult {
                protocol: Some(Protocol::Quic),
                hostname: sni,
            });
        }
        if packet_end == slice.len() && packet.len() >= 1200 {
            classified = true;
        }
        offset += packet_end;
    }
    classified.then_some(UdpSniffResult {
        protocol: Some(Protocol::Quic),
        hostname: None,
    })
}

fn bittorrent(packet: &[u8]) -> bool {
    // 1. BT-DHT (BEP 5) bencoded dictionary
    if packet.len() >= 20
        && packet.starts_with(b"d1:")
        && packet.ends_with(b"e")
        && (packet.windows(6).any(|w| w == b"1:y1:q")
            || packet.windows(6).any(|w| w == b"1:y1:r")
            || packet.windows(6).any(|w| w == b"1:y1:e"))
    {
        return true;
    }
    // 2. UDP Tracker Protocol (BEP 15)
    if packet.len() == 16
        && packet[0..8] == [0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80]
        && packet[8..12] == [0, 0, 0, 0]
    {
        return true;
    }
    if packet.len() >= 98
        && u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]) == 1
        && u32::from_be_bytes([packet[80], packet[81], packet[82], packet[83]]) <= 3
        && u16::from_be_bytes([packet[96], packet[97]]) != 0
    {
        return true;
    }
    // 3. uTP (BEP 29)
    if packet.len() >= 20 && (packet[0] & 0x0f) == 1 && (packet[0] >> 4) <= 4 && packet[1] <= 2 {
        let pkt_type = packet[0] >> 4;
        let mut ext = packet[1];
        let mut pos = 20usize;
        let mut valid_ext = true;
        while ext != 0 {
            if pos + 2 > packet.len() {
                valid_ext = false;
                break;
            }
            ext = packet[pos];
            let ext_len = packet[pos + 1] as usize;
            pos += 2 + ext_len;
            if pos > packet.len() {
                valid_ext = false;
                break;
            }
        }
        if valid_ext {
            if packet[pos..].starts_with(b"\x13BitTorrent protocol") {
                return true;
            }
            if pkt_type == 4
                && packet.len() == pos
                && packet[8..12] == [0, 0, 0, 0]
                && packet[18..20] == [0, 0]
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // Fixtures from sing-box common/sniff/{stun,dtls}_test.go at 0af5fae7.
    pub(crate) fn stun_packet() -> Vec<u8> {
        hex("000100002112a44224b1a025d0c180c484341306")
    }

    pub(crate) fn dtls_packet() -> Vec<u8> {
        hex(
            "16fefd0000000000000000007e010000720000000000000072fefd668a43523798e064bd806d0c87660de9c611a59bbdfc3892c4e072d94f2cafc40000000cc02bc02fc00ac014c02cc0300100003c000d0010000e0403050306030401050106010807ff01000100000a00080006001d00170018000b00020100000e000900060008000700010000170000",
        )
    }

    fn hex(value: &str) -> Vec<u8> {
        (0..value.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn reference_packets_and_truncations() {
        for (packet, protocol) in [
            (stun_packet(), Protocol::Stun),
            (dtls_packet(), Protocol::Dtls),
            (
                hex(
                    "17fefd000100000000000100440001000000000001a4f682b77ecadd10f3f3a2f78d90566212366ff8209fd77314f5a49352f9bb9bd12f4daba0b4736ae29e46b9714d3b424b3e6d0234736619b5aa0d3f",
                ),
                Protocol::Dtls,
            ),
        ] {
            assert_eq!(classify(&packet), Some(protocol));
            for len in 0..packet.len() {
                assert_eq!(classify(&packet[..len]), None, "{protocol:?}: {len}");
            }
            let mut trailing = packet;
            trailing.push(0);
            assert_eq!(classify(&trailing), None);
        }
    }

    #[test]
    fn stun_attributes_and_transaction_ids() {
        let mut packet = stun_packet();
        for txid in [0, 255] {
            packet[8..20].fill(txid);
            assert_eq!(classify(&packet), Some(Protocol::Stun));
        }
        packet[1] = 3; // TURN Allocate is STUN-formatted too.
        packet[3] = 8;
        packet.extend_from_slice(&[0x80, 0xff, 0, 1, 42, 255, 255, 255]);
        assert_eq!(classify(&packet), Some(Protocol::Stun));
        for (index, value) in [(0, 0x40), (0, 0x80), (4, 0), (3, 7), (23, 5)] {
            let mut invalid = packet.clone();
            invalid[index] = value;
            assert_eq!(classify(&invalid), None);
        }
    }

    #[test]
    fn dtls_records_versions_and_unsupported_headers() {
        let hello = dtls_packet();
        let mut packet = hello.clone();
        packet.extend_from_slice(&hello);
        assert_eq!(classify(&packet), Some(Protocol::Dtls));
        packet.pop();
        assert_eq!(classify(&packet), None);
        for version in [0xfd, 0xff] {
            for content_type in [20, 21, 22, 23, 24, 26] {
                let mut packet = hello.clone();
                packet[0] = content_type;
                packet[2] = version;
                packet[3..11].fill(255);
                assert_eq!(classify(&packet), Some(Protocol::Dtls));
            }
        }
        for (index, value) in [(0, 25), (0, 32), (0, 128), (1, 3), (2, 0xfc)] {
            let mut packet = hello.clone();
            packet[index] = value;
            assert_eq!(classify(&packet), None);
        }
    }

    pub(crate) fn quic_initial_packet(sni: &str) -> Vec<u8> {
        // Generate a single-datagram QUIC v1 Initial packet using quinn_proto::Endpoint
        // (X25519 key_share fits inside 1200B regardless of rustls extension shuffling).
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        let mut crypto = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        crypto.alpn_protocols = vec![b"h3".to_vec()];
        let quic_crypto = quinn_proto::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap();
        let client_cfg = quinn_proto::ClientConfig::new(std::sync::Arc::new(quic_crypto));
        let mut endpoint = quinn_proto::Endpoint::new(
            std::sync::Arc::new(quinn_proto::EndpointConfig::default()),
            None,
            true,
            None,
        );
        let (_, mut conn) = endpoint
            .connect(
                std::time::Instant::now(),
                client_cfg,
                "127.0.0.1:443".parse().unwrap(),
                sni,
            )
            .unwrap();
        let mut buf = Vec::new();
        let tx = conn.poll_transmit(std::time::Instant::now(), 1, &mut buf).unwrap();
        buf.truncate(tx.size);
        buf
    }

    #[test]
    fn quic_initial_extracts_sni_and_bittorrent_udp_variants_classify() {
        let pkt = quic_initial_packet("quic-sni.example");
        let sniffed = sniff(&pkt);
        assert_eq!(sniffed.protocol, Some(Protocol::Quic));
        assert_eq!(sniffed.hostname.as_deref(), Some("quic-sni.example"));
        assert_eq!(classify(&pkt), Some(Protocol::Quic));

        // Partial PQ-style ClientHello where SNI precedes a truncated large key_share extension.
        let mut partial_ch = vec![0x01, 0x00, 0x05, 0xf0, 0x03, 0x03];
        partial_ch.extend_from_slice(&[0u8; 32]); // random
        partial_ch.push(0); // session_id_len
        partial_ch.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        partial_ch.extend_from_slice(&[0x01, 0x00]); // compression
        partial_ch.extend_from_slice(&[0x05, 0xc0]); // extensions_len
        // server_name extension for partial-pq.example
        let host = b"partial-pq.example";
        let sni_ext_len = (5 + host.len()) as u16;
        partial_ch.extend_from_slice(&0x0000u16.to_be_bytes());
        partial_ch.extend_from_slice(&sni_ext_len.to_be_bytes());
        partial_ch.extend_from_slice(&((3 + host.len()) as u16).to_be_bytes());
        partial_ch.push(0x00);
        partial_ch.extend_from_slice(&(host.len() as u16).to_be_bytes());
        partial_ch.extend_from_slice(host);
        // truncated key_share extension (declared 1250B, only 10B present in packet 1)
        partial_ch.extend_from_slice(&0x0033u16.to_be_bytes());
        partial_ch.extend_from_slice(&1250u16.to_be_bytes());
        partial_ch.extend_from_slice(&[0u8; 10]);
        assert_eq!(
            extract_partial_client_hello_sni(&partial_ch).as_deref(),
            Some("partial-pq.example")
        );

        // Corrupted/truncated QUIC packet under 1200B fails AEAD and is not falsely matched.
        let mut short_bad = pkt[..100].to_vec();
        short_bad[99] ^= 0xff;
        assert_eq!(sniff(&short_bad).hostname, None);

        // BitTorrent DHT
        let dht = b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe";
        assert_eq!(classify(dht), Some(Protocol::Bittorrent));

        // BitTorrent BEP 15 UDP Tracker Connect
        let mut tracker = vec![0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80];
        tracker.extend_from_slice(&0u32.to_be_bytes());
        tracker.extend_from_slice(&0x12345678u32.to_be_bytes());
        assert_eq!(classify(&tracker), Some(Protocol::Bittorrent));

        // uTP SYN (version 1, type 4 = ST_SYN, ext 0) with seq_nr = 0, seq_nr = 1, and random seq_nr
        let mut utp_syn = vec![0u8; 20];
        utp_syn[0] = (4 << 4) | 1;
        assert_eq!(classify(&utp_syn), Some(Protocol::Bittorrent));

        let mut utp_syn_seq1 = utp_syn.clone();
        utp_syn_seq1[16..18].copy_from_slice(&1u16.to_be_bytes());
        assert_eq!(classify(&utp_syn_seq1), Some(Protocol::Bittorrent));

        let mut utp_syn_rand = utp_syn.clone();
        utp_syn_rand[16..18].copy_from_slice(&0xabcd_u16.to_be_bytes());
        assert_eq!(classify(&utp_syn_rand), Some(Protocol::Bittorrent));

        // Invalid ack_nr != 0 or timestamp_difference != 0 must not classify as uTP ST_SYN
        let mut utp_bad_ack = utp_syn_seq1.clone();
        utp_bad_ack[18..20].copy_from_slice(&1u16.to_be_bytes());
        assert_eq!(classify(&utp_bad_ack), None);

        let mut utp_bad_ts_diff = utp_syn_seq1.clone();
        utp_bad_ts_diff[8..12].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(classify(&utp_bad_ts_diff), None);

        // Plain 29-byte UDP DNS query must return (None, None)
        let plain_dns = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00,
            0x01,
        ];
        assert_eq!(sniff(&plain_dns), UdpSniffResult::default());

        // uTP DATA carrying BitTorrent handshake
        let mut utp_bt = vec![0u8; 20];
        utp_bt[0] = 1; // ST_DATA, version 1
        utp_bt.extend_from_slice(b"\x13BitTorrent protocol\x00\x00\x00\x00\x00\x00\x00\x00");
        assert_eq!(classify(&utp_bt), Some(Protocol::Bittorrent));
    }
}
