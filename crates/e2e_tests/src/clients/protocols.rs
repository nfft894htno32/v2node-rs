use std::collections::VecDeque;
use std::io;
use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes::Aes128;
use aes::Aes256;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as AesKeyInit, generic_array::GenericArray};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce as AesNonce};
use anyhow::{Context, Result, bail};
use aws_lc_rs::hkdf::{HKDF_SHA1_FOR_LEGACY_USE_ONLY, KeyType, Salt};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL_NOPAD};
use blake2::Blake2b;
use bytes::{Buf, Bytes, BytesMut};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use hmac::{Hmac, Mac};
use md5::Md5;
use ml_kem::kem::Decapsulate;
use ml_kem::{B32, EncapsulationKey768, FromSeed, KeyExport, MlKem768, Seed};
use prost::encoding::encode_varint;
use rand::RngExt as _;
use sha2::{Sha224, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use super::transports::RealityTlsStream;
use super::{BoxStream, DEFAULT_IO_TIMEOUT, TargetAddr, build_tls_config};
use crate::fixtures::{x25519, x25519_base};

type Blake2b256 = Blake2b<blake2::digest::consts::U32>;
type HmacSha256 = Hmac<Sha256>;

struct ExactLen(usize);
impl KeyType for ExactLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hkdf_sha1(salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> Result<Vec<u8>> {
    let prk = Salt::new(HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt).extract(ikm);
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, ExactLen(len))
        .map_err(|_| anyhow::anyhow!("HKDF-SHA1 expand failed"))?;
    let mut out = vec![0u8; len];
    okm.fill(&mut out)
        .map_err(|_| anyhow::anyhow!("HKDF-SHA1 fill failed"))?;
    Ok(out)
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    <Sha256 as sha2::Digest>::digest(data).into()
}

fn sha224_bytes(data: &[u8]) -> [u8; 28] {
    <Sha224 as sha2::Digest>::digest(data).into()
}

fn blake2b_256(data: &[u8]) -> [u8; 32] {
    let mut hasher = <Blake2b256 as blake2::Digest>::new();
    blake2::Digest::update(&mut hasher, data);
    let res = blake2::Digest::finalize(hasher);
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

/// Pure-Rust FIPS 202 SHAKE-128 XOF reader (rate = 168 bytes) for VMess AEAD chunk length masking.
struct Shake128Xof {
    state: [u64; 25],
    offset: usize,
}

impl Shake128Xof {
    const RATE: usize = 168;

    fn new(seed: &[u8]) -> Self {
        let mut state = [0u64; 25];
        let mut pos = 0usize;
        while pos + Self::RATE <= seed.len() {
            Self::xor_block(&mut state, &seed[pos..pos + Self::RATE]);
            Self::keccak_f1600(&mut state);
            pos += Self::RATE;
        }
        let mut block = [0u8; Self::RATE];
        let rem = seed.len() - pos;
        block[..rem].copy_from_slice(&seed[pos..]);
        block[rem] ^= 0x1f;
        block[Self::RATE - 1] ^= 0x80;
        Self::xor_block(&mut state, &block);
        Self::keccak_f1600(&mut state);
        Self { state, offset: 0 }
    }

    fn xor_block(state: &mut [u64; 25], block: &[u8]) {
        for (i, chunk) in block.chunks_exact(8).enumerate() {
            state[i] ^= u64::from_le_bytes(chunk.try_into().unwrap());
        }
    }

    fn read_bytes(&mut self, out: &mut [u8]) {
        for b in out.iter_mut() {
            if self.offset >= Self::RATE {
                Self::keccak_f1600(&mut self.state);
                self.offset = 0;
            }
            let lane = self.state[self.offset / 8];
            *b = ((lane >> ((self.offset % 8) * 8)) & 0xff) as u8;
            self.offset += 1;
        }
    }

    fn keccak_f1600(a: &mut [u64; 25]) {
        const RC: [u64; 24] = [
            0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
            0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
            0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
            0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
            0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
            0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
        ];
        const RHO: [u32; 25] = [
            0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61,
            56, 14,
        ];
        const PI: [usize; 25] = [
            0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19,
            4,
        ];
        for &rc in &RC {
            let mut c = [0u64; 5];
            for x in 0..5 {
                c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
            }
            let mut d = [0u64; 5];
            for x in 0..5 {
                d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            }
            for x in 0..5 {
                for y in 0..5 {
                    a[x + 5 * y] ^= d[x];
                }
            }
            let mut b = [0u64; 25];
            for i in 0..25 {
                b[PI[i]] = a[i].rotate_left(RHO[i]);
            }
            for y in 0..5 {
                let off = 5 * y;
                for x in 0..5 {
                    a[off + x] = b[off + x] ^ ((!b[off + (x + 1) % 5]) & b[off + (x + 2) % 5]);
                }
            }
            a[0] ^= rc;
        }
    }
}

// ============================================================================
// 1. VLESS + Vision (`xtls-rprx-vision`) + `mlkem768x25519plus`
// ============================================================================

pub const VISION_CMD_CONTINUE: u8 = 0x00;
pub const VISION_CMD_END: u8 = 0x01;
pub const VISION_CMD_DIRECT: u8 = 0x02;

#[derive(Debug, Clone)]
pub struct VlessOptions {
    pub flow: Option<String>,
    pub encryption: Option<String>,
    pub cmd: u8,
}

impl Default for VlessOptions {
    fn default() -> Self {
        Self {
            flow: None,
            encryption: None,
            cmd: 0x01,
        }
    }
}

pub fn encode_vless_addons(flow: Option<&str>) -> Vec<u8> {
    match flow {
        Some(f) if !f.is_empty() => {
            let mut pb = Vec::with_capacity(2 + f.len());
            pb.push(0x0a);
            encode_varint(f.len() as u64, &mut pb);
            pb.extend_from_slice(f.as_bytes());
            pb
        }
        _ => Vec::new(),
    }
}

pub fn encode_vless_request_header(
    uuid_bytes: [u8; 16],
    addons: &[u8],
    cmd: u8,
    target: &TargetAddr,
) -> Result<Vec<u8>> {
    if addons.len() > u8::MAX as usize {
        bail!("VLESS addons exceed 255 bytes");
    }
    let mut hdr = Vec::with_capacity(32 + addons.len());
    hdr.push(0x00); // VLESS v0
    hdr.extend_from_slice(&uuid_bytes);
    hdr.push(addons.len() as u8);
    hdr.extend_from_slice(addons);
    hdr.push(cmd);
    hdr.extend_from_slice(&target.to_vless_bytes()?);
    Ok(hdr)
}

pub fn encode_xtls_padding_block(
    uuid: Option<[u8; 16]>,
    cmd: u8,
    content: &[u8],
    padding_len: usize,
) -> Result<Vec<u8>> {
    if content.len() > u16::MAX as usize || padding_len > u16::MAX as usize {
        bail!("XtlsPadding block exceeds u16 length");
    }
    let hdr_len = if uuid.is_some() { 21 } else { 5 };
    let mut out = Vec::with_capacity(hdr_len + content.len() + padding_len);
    if let Some(u) = uuid {
        out.extend_from_slice(&u);
    }
    out.push(cmd);
    out.extend_from_slice(&(content.len() as u16).to_be_bytes());
    out.extend_from_slice(&(padding_len as u16).to_be_bytes());
    out.extend_from_slice(content);
    out.resize(out.len() + padding_len, 0);
    Ok(out)
}

pub fn decode_xtls_padding_block(
    src: &mut BytesMut,
    expected_uuid: Option<&[u8; 16]>,
) -> Result<Option<(u8, Vec<u8>)>> {
    let mut header_off = 0usize;
    if let Some(uuid) = expected_uuid {
        if src.len() < 16 {
            return Ok(None);
        }
        if &src[..16] == uuid {
            header_off = 16;
        }
    }
    if src.len() < header_off + 5 {
        return Ok(None);
    }
    let cmd = src[header_off];
    let content_len = u16::from_be_bytes([src[header_off + 1], src[header_off + 2]]) as usize;
    let padding_len = u16::from_be_bytes([src[header_off + 3], src[header_off + 4]]) as usize;
    let total = header_off + 5 + content_len + padding_len;
    if src.len() < total {
        return Ok(None);
    }
    src.advance(header_off + 5);
    let content = src.split_to(content_len).to_vec();
    src.advance(padding_len);
    Ok(Some((cmd, content)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MlkemAppearance {
    Native,
    Xorpub,
    Random,
}

#[derive(Debug, Clone)]
pub struct MlkemConfig {
    pub appearance: MlkemAppearance,
    pub ticket: String,
    pub server_pub: Vec<u8>,
    pub server_keys: Vec<Vec<u8>>,
}

pub fn parse_mlkem_config(enc_str: &str) -> Result<MlkemConfig> {
    let parts: Vec<&str> = enc_str.split('.').collect();
    if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
        bail!("invalid mlkem768x25519plus config string: {enc_str}");
    }
    let appearance = match parts[1] {
        "native" => MlkemAppearance::Native,
        "xorpub" => MlkemAppearance::Xorpub,
        "random" => MlkemAppearance::Random,
        other => bail!("unsupported mlkem768x25519plus appearance: {other}"),
    };
    let ticket = parts[2].to_string();
    let mut first_key = 3usize;
    while first_key < parts.len() && parts[first_key].len() < 20 {
        first_key += 1;
    }
    if first_key >= parts.len() {
        bail!("missing mlkem768x25519plus server key in: {enc_str}");
    }
    let mut server_keys = Vec::with_capacity(parts.len() - first_key);
    for key_b64 in &parts[first_key..] {
        let decoded = B64_URL_NOPAD
            .decode(key_b64.trim())
            .or_else(|_| B64_STD.decode(key_b64.trim()))
            .context("decode mlkem768x25519plus server public key")?;
        if decoded.len() != 32 && decoded.len() != 1184 {
            bail!(
                "unexpected mlkem768x25519plus server key length {} (expected 32 or 1184)",
                decoded.len()
            );
        }
        server_keys.push(decoded);
    }
    let server_pub = server_keys[0].clone();
    Ok(MlkemConfig {
        appearance,
        ticket,
        server_pub,
        server_keys,
    })
}

/// Pure-Rust BLAKE3 `derive_key_bytes(context, material)` supporting arbitrary binary `context` slices.
pub fn blake3_derive_key_bytes(context: &[u8], material: &[u8]) -> [u8; 32] {
    const IV: [u32; 8] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    ];
    const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
    const CHUNK_START: u8 = 1 << 0;
    const CHUNK_END: u8 = 1 << 1;
    const PARENT: u8 = 1 << 2;
    const ROOT: u8 = 1 << 3;
    const DERIVE_KEY_CONTEXT: u8 = 1 << 5;
    const DERIVE_KEY_MATERIAL: u8 = 1 << 6;

    #[inline]
    fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
        state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
        state[d] = (state[d] ^ state[a]).rotate_right(16);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_right(12);
        state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
        state[d] = (state[d] ^ state[a]).rotate_right(8);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_right(7);
    }

    #[inline]
    fn compress(
        cv: &[u32; 8],
        block_words: &[u32; 16],
        counter: u64,
        block_len: u32,
        flags: u8,
    ) -> [u32; 8] {
        let mut state = [
            cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
            IV[0], IV[1], IV[2], IV[3], counter as u32, (counter >> 32) as u32, block_len,
            u32::from(flags),
        ];
        let mut m = *block_words;
        for round in 0..7 {
            g(&mut state, 0, 4, 8, 12, m[0], m[1]);
            g(&mut state, 1, 5, 9, 13, m[2], m[3]);
            g(&mut state, 2, 6, 10, 14, m[4], m[5]);
            g(&mut state, 3, 7, 11, 15, m[6], m[7]);
            g(&mut state, 0, 5, 10, 15, m[8], m[9]);
            g(&mut state, 1, 6, 11, 12, m[10], m[11]);
            g(&mut state, 2, 7, 8, 13, m[12], m[13]);
            g(&mut state, 3, 4, 9, 14, m[14], m[15]);
            if round < 6 {
                let mut permuted = [0u32; 16];
                for i in 0..16 {
                    permuted[i] = m[MSG_PERMUTATION[i]];
                }
                m = permuted;
            }
        }
        let mut out = [0u32; 8];
        for i in 0..8 {
            out[i] = state[i] ^ state[i + 8];
        }
        out
    }

    fn words_from_block(block: &[u8]) -> [u32; 16] {
        let mut padded = [0u8; 64];
        padded[..block.len()].copy_from_slice(block);
        let mut words = [0u32; 16];
        for (i, w) in words.iter_mut().enumerate() {
            let off = i * 4;
            *w = u32::from_le_bytes([padded[off], padded[off + 1], padded[off + 2], padded[off + 3]]);
        }
        words
    }

    fn parent_cv(left: &[u32; 8], right: &[u32; 8], key_words: &[u32; 8], flags: u8) -> [u32; 8] {
        let mut words = [0u32; 16];
        words[..8].copy_from_slice(left);
        words[8..].copy_from_slice(right);
        compress(key_words, &words, 0, 64, flags | PARENT)
    }

    fn hash_with_key(key_words: [u32; 8], flags: u8, input: &[u8]) -> [u32; 8] {
        let chunks: Vec<&[u8]> = if input.is_empty() {
            vec![&[]]
        } else {
            input.chunks(1024).collect()
        };
        let mut stack: Vec<[u32; 8]> = Vec::new();
        for (chunk_idx, chunk) in chunks.iter().enumerate() {
            let mut chunk_cv = key_words;
            let blocks: Vec<&[u8]> = if chunk.is_empty() {
                vec![&[]]
            } else {
                chunk.chunks(64).collect()
            };
            for (blk_idx, blk) in blocks.iter().enumerate() {
                let mut bflags = flags;
                if blk_idx == 0 {
                    bflags |= CHUNK_START;
                }
                if blk_idx + 1 == blocks.len() {
                    bflags |= CHUNK_END;
                    if chunks.len() == 1 {
                        bflags |= ROOT;
                    }
                }
                chunk_cv = compress(
                    &chunk_cv,
                    &words_from_block(blk),
                    chunk_idx as u64,
                    blk.len() as u32,
                    bflags,
                );
            }
            if chunks.len() == 1 {
                return chunk_cv;
            }
            stack.push(chunk_cv);
            let mut total_chunks = chunk_idx + 1;
            while total_chunks.trailing_zeros() > 0 && total_chunks & 1 == 0 {
                // Pop pairs matching binary Merkle tree merges
                let right = stack.pop().unwrap();
                let left = stack.pop().unwrap();
                let is_final = chunk_idx + 1 == chunks.len() && stack.is_empty();
                let pflags = flags | if is_final { ROOT } else { 0 };
                let merged = parent_cv(&left, &right, &key_words, pflags);
                stack.push(merged);
                total_chunks >>= 1;
                if is_final {
                    return merged;
                }
            }
        }
        while stack.len() > 1 {
            let right = stack.pop().unwrap();
            let left = stack.pop().unwrap();
            let pflags = flags | if stack.is_empty() { ROOT } else { 0 };
            let merged = parent_cv(&left, &right, &key_words, pflags);
            stack.push(merged);
        }
        stack.pop().unwrap()
    }

    let ctx_words = hash_with_key(IV, DERIVE_KEY_CONTEXT, context);
    let out_words = hash_with_key(ctx_words, DERIVE_KEY_MATERIAL, material);
    let mut out = [0u8; 32];
    for (i, w) in out_words.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

const MLKEM_HEADER_LEN: usize = 5;
const MLKEM_TAG_LEN: usize = 16;
const MLKEM_WRITE_PLAINTEXT_MAX: usize = 8192;
const MLKEM_READ_CIPHERTEXT_MAX: usize = 16640;
const MLKEM_MAX_NONCE: [u8; 12] = [0xff; 12];

struct MlkemAead {
    key: [u8; 32],
    nonce: [u8; 12],
}

impl MlkemAead {
    fn new(context: &[u8], material: &[u8]) -> Self {
        Self {
            key: blake3_derive_key_bytes(context, material),
            nonce: [0u8; 12],
        }
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        for b in self.nonce.iter_mut().rev() {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
        self.nonce
    }

    fn wraps_on_next(&self) -> bool {
        self.nonce == MLKEM_MAX_NONCE
    }

    fn seal(&mut self, pt: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.next_nonce();
        self.seal_at(nonce, pt, aad)
    }

    fn seal_at(&self, nonce: [u8; 12], pt: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let aead = <Aes256Gcm as aes_gcm::KeyInit>::new_from_slice(&self.key)
            .map_err(|e| anyhow::anyhow!("MLKEM AES-256-GCM key error: {e}"))?;
        aead.encrypt(AesNonce::from_slice(&nonce), Payload { msg: pt, aad })
            .map_err(|e| anyhow::anyhow!("MLKEM AES-256-GCM encrypt error: {e}"))
    }

    fn open(&mut self, ct: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.next_nonce();
        self.open_at(nonce, ct, aad)
    }

    fn open_at(&self, nonce: [u8; 12], ct: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let aead = <Aes256Gcm as aes_gcm::KeyInit>::new_from_slice(&self.key)
            .map_err(|e| anyhow::anyhow!("MLKEM AES-256-GCM key error: {e}"))?;
        aead.decrypt(AesNonce::from_slice(&nonce), Payload { msg: ct, aad })
            .map_err(|e| anyhow::anyhow!("MLKEM AES-256-GCM decrypt error: {e}"))
    }

    fn seal_record(&mut self, pt: &[u8], united: &[u8]) -> Result<Vec<u8>> {
        let len = pt.len() + MLKEM_TAG_LEN;
        if !(MLKEM_TAG_LEN + 1..=MLKEM_READ_CIPHERTEXT_MAX).contains(&len) {
            bail!("invalid VLESS MLKEM record length {len}");
        }
        let [hi, lo] = (len as u16).to_be_bytes();
        let header = [0x17, 0x03, 0x03, hi, lo];
        let rekey = self.wraps_on_next();
        let ct = self.seal(pt, &header)?;
        let mut record = Vec::with_capacity(MLKEM_HEADER_LEN + ct.len());
        record.extend_from_slice(&header);
        record.extend_from_slice(&ct);
        if rekey {
            *self = Self::new(&record, united);
        }
        Ok(record)
    }

    fn open_record(&mut self, header: &[u8; 5], ct: &[u8], united: &[u8]) -> Result<Vec<u8>> {
        let rekey = self.wraps_on_next();
        let pt = self.open(ct, header)?;
        if rekey {
            let mut context = Vec::with_capacity(5 + ct.len());
            context.extend_from_slice(header);
            context.extend_from_slice(ct);
            *self = Self::new(&context, united);
        }
        Ok(pt)
    }
}

struct MlkemCtr {
    cipher: Aes256,
    counter: u128,
    block: [u8; 16],
    used: usize,
}

impl MlkemCtr {
    fn new(material: &[u8], iv: &[u8; 16]) -> Self {
        let key = blake3_derive_key_bytes(b"VLESS", material);
        let cipher = Aes256::new_from_slice(&key).unwrap();
        Self {
            cipher,
            counter: u128::from_be_bytes(*iv),
            block: [0u8; 16],
            used: 16,
        }
    }

    fn apply(&mut self, bytes: &mut [u8]) {
        for b in bytes.iter_mut() {
            if self.used == 16 {
                let mut ga = GenericArray::from(self.counter.to_be_bytes());
                self.cipher.encrypt_block(&mut ga);
                self.block = ga.into();
                self.counter = self.counter.wrapping_add(1);
                self.used = 0;
            }
            *b ^= self.block[self.used];
            self.used += 1;
        }
    }
}

struct MlkemHeaderMask {
    ctr: MlkemCtr,
    header: [u8; 5],
    filled: usize,
    skip: usize,
}

impl MlkemHeaderMask {
    fn new(material: &[u8], iv: &[u8; 16], skip: usize) -> Self {
        Self {
            ctr: MlkemCtr::new(material, iv),
            header: [0; 5],
            filled: 0,
            skip,
        }
    }

    fn apply_write(&mut self, bytes: &mut [u8]) {
        self.apply(bytes, true);
    }

    fn apply_read(&mut self, bytes: &mut [u8]) {
        self.apply(bytes, false);
    }

    fn apply(&mut self, mut bytes: &mut [u8], writing: bool) {
        while !bytes.is_empty() {
            if self.skip != 0 {
                let n = self.skip.min(bytes.len());
                self.skip -= n;
                bytes = &mut bytes[n..];
                continue;
            }
            let n = (5 - self.filled).min(bytes.len());
            let (header, tail) = bytes.split_at_mut(n);
            if writing {
                self.header[self.filled..self.filled + n].copy_from_slice(header);
            }
            self.ctr.apply(header);
            if !writing {
                self.header[self.filled..self.filled + n].copy_from_slice(header);
            }
            self.filled += n;
            if self.filled == 5 {
                self.skip = if self.header[..3] == [0x17, 0x03, 0x03] {
                    u16::from_be_bytes([self.header[3], self.header[4]]) as usize
                } else {
                    0
                };
                self.filled = 0;
            }
            bytes = tail;
        }
    }
}

fn mlkem_encode_relays(
    keys: &[Vec<u8>],
    appearance: &MlkemAppearance,
    iv: &[u8; 16],
    flight: &mut Vec<u8>,
) -> Result<[u8; 32]> {
    let mut rng = rand::rng();
    let mut previous: Option<MlkemCtr> = None;
    let mut nfs = [0u8; 32];
    for (index, key) in keys.iter().enumerate() {
        let (mut relay, secret) = match key.len() {
            32 => {
                let mut eph_priv = [0u8; 32];
                rng.fill(&mut eph_priv);
                eph_priv[0] &= 248;
                eph_priv[31] &= 127;
                eph_priv[31] |= 64;
                let pub_k = x25519_base(&eph_priv);
                let peer: [u8; 32] = key.as_slice().try_into().unwrap();
                let ss = x25519(&eph_priv, &peer);
                (pub_k.to_vec(), ss)
            }
            1184 => {
                let ek_arr: [u8; 1184] = key.as_slice().try_into().unwrap();
                let ek = EncapsulationKey768::new(&ek_arr.into())
                    .map_err(|_| anyhow::anyhow!("invalid ML-KEM-768 encapsulation key"))?;
                let mut m = B32::default();
                rng.fill(&mut m[..]);
                let (ct, ss) = ek.encapsulate_deterministic(&m);
                let ss_arr: [u8; 32] = ss.as_slice().try_into().unwrap();
                (ct.to_vec(), ss_arr)
            }
            other => bail!("unsupported mlkem768x25519plus key length {other}"),
        };
        nfs = secret;
        if *appearance != MlkemAppearance::Native {
            MlkemCtr::new(key, iv).apply(&mut relay);
        }
        if let Some(ctr) = &mut previous {
            ctr.apply(&mut relay[..32]);
        }
        flight.extend_from_slice(&relay);
        if let Some(next_key) = keys.get(index + 1) {
            let mut ctr = MlkemCtr::new(&nfs, iv);
            let mut hash = *blake3::hash(next_key).as_bytes();
            ctr.apply(&mut hash);
            flight.extend_from_slice(&hash);
            previous = Some(ctr);
        }
    }
    Ok(nfs)
}

/// Performs client-side Xray-standard `mlkem768x25519plus` handshake (`native`, `xorpub`, `random`)
/// and wraps `stream` in the `AES-256-GCM` + `blake3::derive_key` record layer.
pub async fn wrap_mlkem_stream(mut stream: BoxStream, enc_str: &str) -> Result<BoxStream> {
    let cfg = parse_mlkem_config(enc_str)?;
    let mut rng = rand::rng();
    let mut iv = [0u8; 16];
    rng.fill(&mut iv);

    let mut flight = iv.to_vec();
    let nfs = mlkem_encode_relays(&cfg.server_keys, &cfg.appearance, &iv, &mut flight)?;
    let mut nfs_aead = MlkemAead::new(&iv, &nfs);

    let mut seed = Seed::default();
    rng.fill(&mut seed[..]);
    let (kem_dk, kem_ek) = MlKem768::from_seed(&seed);
    let mut eph_priv = [0u8; 32];
    rng.fill(&mut eph_priv);
    eph_priv[0] &= 248;
    eph_priv[31] &= 127;
    eph_priv[31] |= 64;
    let eph_pub = x25519_base(&eph_priv);

    let mut offer = Vec::with_capacity(1184 + 32);
    offer.extend_from_slice(&kem_ek.to_bytes());
    offer.extend_from_slice(&eph_pub);

    flight.extend_from_slice(&nfs_aead.seal(&1232u16.to_be_bytes(), &[])?);
    flight.extend_from_slice(&nfs_aead.seal(&offer, &[])?);
    // Minimum valid client AEAD padding: 35 bytes total (18B len=17 + 17B encrypted 1B zero)
    flight.extend_from_slice(&nfs_aead.seal(&17u16.to_be_bytes(), &[])?);
    flight.extend_from_slice(&nfs_aead.seal(&[0u8; 1], &[])?);

    tokio::time::timeout(DEFAULT_IO_TIMEOUT, async {
        stream.write_all(&flight).await?;
        stream.flush().await
    })
    .await
    .context("timed out sending mlkem768x25519plus handshake")??;

    // Read server response: 1136B encrypted answer (1088B ML-KEM CT + 32B X25519 + 16B tag)
    let mut enc_answer = [0u8; 1136];
    tokio::time::timeout(DEFAULT_IO_TIMEOUT, stream.read_exact(&mut enc_answer))
        .await
        .context("timed out reading mlkem768x25519plus server answer")?
        .context("read mlkem768x25519plus server answer")?;
    let answer = nfs_aead
        .open_at(MLKEM_MAX_NONCE, &enc_answer, &[])
        .context("open mlkem768x25519plus server answer")?;
    if answer.len() != 1120 {
        bail!("unexpected mlkem768x25519plus server answer len {}", answer.len());
    }
    let ct_bytes: [u8; 1088] = answer[..1088].try_into().unwrap();
    let srv_eph: [u8; 32] = answer[1088..1120].try_into().unwrap();
    let kem_ss = kem_dk.decapsulate(&ct_bytes.into());
    let ec_ss = x25519(&eph_priv, &srv_eph);

    let mut united = [0u8; 96];
    united[..32].copy_from_slice(&kem_ss);
    united[32..64].copy_from_slice(&ec_ss);
    united[64..96].copy_from_slice(&nfs);

    let write_aead = MlkemAead::new(&offer, &united);
    let mut read_aead = MlkemAead::new(&answer, &united);

    let mut enc_ticket = [0u8; 32];
    tokio::time::timeout(DEFAULT_IO_TIMEOUT, stream.read_exact(&mut enc_ticket))
        .await
        .context("timed out reading mlkem768x25519plus ticket")??;
    let ticket_plain = read_aead
        .open(&enc_ticket, &[])
        .context("open mlkem768x25519plus ticket")?;
    let ticket: [u8; 16] = ticket_plain
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid mlkem768x25519plus ticket len"))?;

    let mut enc_pad_len = [0u8; 18];
    tokio::time::timeout(DEFAULT_IO_TIMEOUT, stream.read_exact(&mut enc_pad_len))
        .await
        .context("timed out reading mlkem768x25519plus padding length")??;
    let pad_len_plain = read_aead
        .open(&enc_pad_len, &[])
        .context("open mlkem768x25519plus padding length")?;
    let pad_len = u16::from_be_bytes([pad_len_plain[0], pad_len_plain[1]]) as usize;
    if pad_len < 16 {
        bail!("short mlkem768x25519plus server padding {pad_len}");
    }
    let mut enc_pad = vec![0u8; pad_len];
    tokio::time::timeout(DEFAULT_IO_TIMEOUT, stream.read_exact(&mut enc_pad))
        .await
        .context("timed out reading mlkem768x25519plus padding")??;
    read_aead
        .open(&enc_pad, &[])
        .context("open mlkem768x25519plus padding")?;

    let (write_mask, read_mask) = if cfg.appearance == MlkemAppearance::Random {
        (
            Some(MlkemHeaderMask::new(&united, &iv, 0)),
            Some(MlkemHeaderMask::new(&united, &ticket, 0)),
        )
    } else {
        (None, None)
    };

    Ok(Box::new(MlkemRecordStream::new(
        stream,
        united,
        write_aead,
        read_aead,
        write_mask,
        read_mask,
    )))
}

struct MlkemRecordStream {
    inner: BoxStream,
    united: [u8; 96],
    write_aead: MlkemAead,
    read_aead: MlkemAead,
    write_mask: Option<MlkemHeaderMask>,
    read_mask: Option<MlkemHeaderMask>,
    pending_write: Option<(Vec<u8>, usize, usize)>,
    in_raw: BytesMut,
    in_plain: VecDeque<u8>,
    eof: bool,
}

impl MlkemRecordStream {
    fn new(
        inner: BoxStream,
        united: [u8; 96],
        write_aead: MlkemAead,
        read_aead: MlkemAead,
        write_mask: Option<MlkemHeaderMask>,
        read_mask: Option<MlkemHeaderMask>,
    ) -> Self {
        Self {
            inner,
            united,
            write_aead,
            read_aead,
            write_mask,
            read_mask,
            pending_write: None,
            in_raw: BytesMut::new(),
            in_plain: VecDeque::new(),
            eof: false,
        }
    }

    fn try_decrypt_one(&mut self) -> Result<Option<Vec<u8>>> {
        if self.in_raw.len() < MLKEM_HEADER_LEN {
            return Ok(None);
        }
        let header: [u8; 5] = self.in_raw[..5].try_into().unwrap();
        let ct_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if header[..3] != [0x17, 0x03, 0x03]
            || !(MLKEM_TAG_LEN + 1..=MLKEM_READ_CIPHERTEXT_MAX).contains(&ct_len)
        {
            bail!("invalid VLESS MLKEM record header {:02x?}", header);
        }
        if self.in_raw.len() < MLKEM_HEADER_LEN + ct_len {
            return Ok(None);
        }
        self.in_raw.advance(MLKEM_HEADER_LEN);
        let ct = self.in_raw.split_to(ct_len);
        let pt = self.read_aead.open_record(&header, &ct, &self.united)?;
        Ok(Some(pt))
    }
}

impl AsyncRead for MlkemRecordStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.in_plain.is_empty() {
            let take = self.in_plain.len().min(buf.remaining());
            for _ in 0..take {
                if let Some(b) = self.in_plain.pop_front() {
                    buf.put_slice(&[b]);
                }
            }
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        loop {
            match self.try_decrypt_one() {
                Ok(Some(pt)) => {
                    self.in_plain.extend(pt);
                    let take = self.in_plain.len().min(buf.remaining());
                    for _ in 0..take {
                        if let Some(b) = self.in_plain.pop_front() {
                            buf.put_slice(&[b]);
                        }
                    }
                    return Poll::Ready(Ok(()));
                }
                Ok(None) => {}
                Err(e) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{e:#}"),
                    )));
                }
            }
            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled_len = rbuf.filled().len();
                    if filled_len == 0 {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    let slice = &mut tmp[..filled_len];
                    if let Some(mask) = &mut self.read_mask {
                        mask.apply_read(slice);
                    }
                    self.in_raw.extend_from_slice(slice);
                }
            }
        }
    }
}

impl AsyncWrite for MlkemRecordStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() && self.pending_write.is_none() {
            return Poll::Ready(Ok(0));
        }
        if self.pending_write.is_none() {
            let chunk = &buf[..buf.len().min(MLKEM_WRITE_PLAINTEXT_MAX)];
            let this = &mut *self;
            let mut rec = this
                .write_aead
                .seal_record(chunk, &this.united)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("{e:#}")))?;
            if let Some(mask) = &mut this.write_mask {
                mask.apply_write(&mut rec);
            }
            this.pending_write = Some((rec, 0, chunk.len()));
        }
        loop {
            let Some((rec, pos, chunk_len)) = self.pending_write.as_mut() else {
                unreachable!()
            };
            if *pos >= rec.len() {
                let len = *chunk_len;
                self.pending_write = None;
                return Poll::Ready(Ok(len));
            }
            let slice = &rec[*pos..];
            // Copy slice len out before mutably borrowing self.inner
            let to_write = slice.to_vec();
            match Pin::new(&mut self.inner).poll_write(cx, &to_write) {
                Poll::Ready(Ok(0)) => {
                    self.pending_write = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "MLKEM inner write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    if let Some((_, p, _)) = self.pending_write.as_mut() {
                        *p += n;
                    }
                }
                Poll::Ready(Err(e)) => {
                    self.pending_write = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.pending_write.is_some() {
            match self.as_mut().poll_write(cx, &[]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(_)) => {}
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ClientDeframeResult {
    TlsRecord(Bytes),
    UnknownPrefix(Bytes),
    NeedData,
}

struct ClientTlsDeframer {
    buf: BytesMut,
    deframing: bool,
}

impl ClientTlsDeframer {
    fn new() -> Self {
        Self {
            buf: BytesMut::new(),
            deframing: false,
        }
    }

    fn pending_bytes(&self) -> usize {
        self.buf.len()
    }

    fn feed(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    fn discard_buffered(&mut self) {
        self.buf.clear();
    }

    fn clear(&mut self) {
        self.buf.clear();
        self.deframing = false;
    }

    fn is_valid_tls_prefix(data: &[u8]) -> bool {
        if data.is_empty() {
            return true;
        }
        if data[0] != 0x16 {
            return false;
        }
        if data.len() >= 2 && data[1] != 0x03 {
            return false;
        }
        if data.len() >= 3 && !(0x01..=0x03).contains(&data[2]) {
            return false;
        }
        true
    }

    fn find_tls_handshake_start(data: &[u8]) -> Option<usize> {
        if data.len() < 6 {
            return None;
        }
        (0..=data.len() - 6).find(|&i| {
            data[i] == 0x16
                && data[i + 1] == 0x03
                && (0x01..=0x03).contains(&data[i + 2])
                && (data[i + 5] == 0x01 || data[i + 5] == 0x02)
        })
    }

    fn find_potential_tls_suffix_len(data: &[u8]) -> usize {
        let start = data.len().saturating_sub(5);
        for i in start..data.len() {
            if Self::is_valid_tls_prefix(&data[i..]) {
                return data.len() - i;
            }
        }
        0
    }

    fn next_record(&mut self) -> io::Result<ClientDeframeResult> {
        loop {
            if !self.deframing {
                if self.buf.is_empty() {
                    return Ok(ClientDeframeResult::NeedData);
                }
                if let Some(offset) = Self::find_tls_handshake_start(&self.buf) {
                    if offset > 0 {
                        let prefix = self.buf.split_to(offset).freeze();
                        self.deframing = true;
                        return Ok(ClientDeframeResult::UnknownPrefix(prefix));
                    }
                    self.deframing = true;
                    continue;
                }
                let suffix_len = Self::find_potential_tls_suffix_len(&self.buf);
                if suffix_len < self.buf.len() {
                    let prefix_len = self.buf.len() - suffix_len;
                    let prefix = self.buf.split_to(prefix_len).freeze();
                    return Ok(ClientDeframeResult::UnknownPrefix(prefix));
                }
                return Ok(ClientDeframeResult::NeedData);
            }

            if self.buf.len() < 5 {
                return Ok(ClientDeframeResult::NeedData);
            }
            let content_type = self.buf[0];
            let major = self.buf[1];
            let minor = self.buf[2];
            let payload_len = u16::from_be_bytes([self.buf[3], self.buf[4]]) as usize;
            if !matches!(content_type, 0x14 | 0x15 | 0x16 | 0x17)
                || major != 0x03
                || minor > 0x04
                || payload_len > 16384 + 2048
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "invalid inner TLS record header {:02x?}",
                        &self.buf[..5]
                    ),
                ));
            }
            if self.buf.len() < 5 + payload_len {
                return Ok(ClientDeframeResult::NeedData);
            }
            return Ok(ClientDeframeResult::TlsRecord(
                self.buf.split_to(5 + payload_len).freeze(),
            ));
        }
    }
}

struct ClientVisionFilter {
    record_filter_count: usize,
    is_tls: bool,
    is_tls12_or_above: bool,
    supports_xtls: bool,
}

impl ClientVisionFilter {
    fn new() -> Self {
        Self {
            record_filter_count: 8,
            is_tls: false,
            is_tls12_or_above: false,
            supports_xtls: false,
        }
    }

    fn is_filtering(&self) -> bool {
        self.record_filter_count > 0
    }

    fn decrement_filter_count(&mut self) {
        self.record_filter_count = self.record_filter_count.saturating_sub(1);
    }

    fn parse_server_hello_tls13_cipher(rec: &[u8]) -> Option<(bool, u16)> {
        if rec.len() < 5 + 4 + 34 + 4 || rec[0] != 0x16 || rec[5] != 0x02 {
            return None;
        }
        let msg = &rec[5..];
        let sid_len = msg[38] as usize;
        let cs_off = 39 + sid_len;
        if cs_off + 3 > msg.len() {
            return None;
        }
        let cipher_suite = u16::from_be_bytes([msg[cs_off], msg[cs_off + 1]]);
        let exts_off = cs_off + 3;
        if exts_off + 2 > msg.len() {
            return Some((false, cipher_suite));
        }
        let exts_len = u16::from_be_bytes([msg[exts_off], msg[exts_off + 1]]) as usize;
        let mut pos = exts_off + 2;
        let end = (pos + exts_len).min(msg.len());
        let mut is_tls13 = false;
        while pos + 4 <= end {
            let etype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
            let elen = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]) as usize;
            pos += 4;
            if pos + elen > end {
                break;
            }
            if etype == 0x002b && elen == 2 && msg[pos] == 0x03 && msg[pos + 1] == 0x04 {
                is_tls13 = true;
                break;
            }
            pos += elen;
        }
        Some((is_tls13, cipher_suite))
    }

    fn filter_record(&mut self, data: &[u8]) {
        if self.record_filter_count == 0 {
            return;
        }
        self.record_filter_count -= 1;
        if data.len() < 5 {
            self.record_filter_count = 0;
            return;
        }
        if !self.is_tls && data.len() >= 6 && data[0] == 0x16 && data[1] == 0x03 && data[5] == 0x01 {
            self.is_tls = true;
        }
        if !self.is_tls12_or_above
            && data.len() >= 6
            && data[0] == 0x16
            && data[1] == 0x03
            && data[2] == 0x03
            && data[5] == 0x02
        {
            self.is_tls12_or_above = true;
            self.is_tls = true;
            if let Some((is_tls13, cipher_suite)) = Self::parse_server_hello_tls13_cipher(data) {
                if is_tls13 {
                    if matches!(cipher_suite, 0x1301..=0x1304) {
                        self.supports_xtls = true;
                    }
                    self.record_filter_count = 0;
                }
            } else {
                self.record_filter_count = 0;
            }
        }
    }
}

struct PendingVisionWrite {
    block: Vec<u8>,
    pos: usize,
    accepted_in_buf: usize,
    switch_to_direct: bool,
    switch_to_tls: bool,
}

struct VlessStream {
    inner: BoxStream,
    uuid: [u8; 16],
    vision: bool,
    vision_write_passthrough: bool,
    vision_read_passthrough: bool,
    vision_first_write: bool,
    vision_first_read: bool,
    resp_header_stripped: bool,
    filter: ClientVisionFilter,
    read_deframer: ClientTlsDeframer,
    write_deframer: ClientTlsDeframer,
    pending_write: Option<PendingVisionWrite>,
    raw_in: BytesMut,
    plain_in: VecDeque<u8>,
    eof: bool,
}

impl VlessStream {
    fn new(inner: BoxStream, uuid: [u8; 16], vision: bool) -> Self {
        Self {
            inner,
            uuid,
            vision,
            vision_write_passthrough: false,
            vision_read_passthrough: false,
            vision_first_write: true,
            vision_first_read: true,
            resp_header_stripped: false,
            filter: ClientVisionFilter::new(),
            read_deframer: ClientTlsDeframer::new(),
            write_deframer: ClientTlsDeframer::new(),
            pending_write: None,
            raw_in: BytesMut::new(),
            plain_in: VecDeque::new(),
            eof: false,
        }
    }

    fn filter_unpadded_read(&mut self, unpadded: &[u8]) {
        if unpadded.is_empty() || !self.filter.is_filtering() {
            return;
        }
        self.read_deframer.feed(unpadded);
        loop {
            match self.read_deframer.next_record() {
                Ok(ClientDeframeResult::TlsRecord(rec)) => {
                    self.filter.filter_record(&rec);
                    if !self.filter.is_filtering() {
                        break;
                    }
                }
                Ok(ClientDeframeResult::UnknownPrefix(_)) => {
                    self.filter.decrement_filter_count();
                    if !self.filter.is_filtering() {
                        break;
                    }
                }
                Ok(ClientDeframeResult::NeedData) => break,
                Err(_) => {
                    self.filter.record_filter_count = 0;
                    break;
                }
            }
        }
    }

    fn poll_drain_pending_write(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<Option<usize>>> {
        if self.pending_write.is_none() {
            return Poll::Ready(Ok(None));
        }
        loop {
            let (done, to_write) = {
                let pw = self.pending_write.as_ref().unwrap();
                if pw.pos >= pw.block.len() {
                    (true, Vec::new())
                } else {
                    (false, pw.block[pw.pos..].to_vec())
                }
            };
            if done {
                let pw = self.pending_write.take().unwrap();
                self.vision_first_write = false;
                if pw.switch_to_direct {
                    if let Some(reality) = self.inner.as_any_mut().downcast_mut::<RealityTlsStream>() {
                        reality.start_raw_write();
                    }
                    self.vision_write_passthrough = true;
                } else if pw.switch_to_tls {
                    self.vision_write_passthrough = true;
                }
                return Poll::Ready(Ok(Some(pw.accepted_in_buf)));
            }
            match Pin::new(&mut self.inner).poll_write(cx, &to_write) {
                Poll::Ready(Ok(0)) => {
                    self.pending_write = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS Vision inner write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    if let Some(pw) = self.pending_write.as_mut() {
                        pw.pos += n;
                    }
                }
                Poll::Ready(Err(e)) => {
                    self.pending_write = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncRead for VlessStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.plain_in.is_empty() {
            let take = self.plain_in.len().min(buf.remaining());
            for _ in 0..take {
                if let Some(b) = self.plain_in.pop_front() {
                    buf.put_slice(&[b]);
                }
            }
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }

        loop {
            if !self.resp_header_stripped && self.raw_in.len() >= 2 {
                if self.raw_in[0] != 0x00 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected VLESS response version {}", self.raw_in[0]),
                    )));
                }
                let addons_len = self.raw_in[1] as usize;
                if self.raw_in.len() >= 2 + addons_len {
                    self.raw_in.advance(2 + addons_len);
                    self.resp_header_stripped = true;
                }
            }

            if self.resp_header_stripped {
                if !self.vision || self.vision_read_passthrough {
                    if !self.raw_in.is_empty() {
                        let data = self.raw_in.split().to_vec();
                        self.plain_in.extend(data);
                        let take = self.plain_in.len().min(buf.remaining());
                        for _ in 0..take {
                            if let Some(b) = self.plain_in.pop_front() {
                                buf.put_slice(&[b]);
                            }
                        }
                        return Poll::Ready(Ok(()));
                    }
                } else {
                    let expected_uuid = if self.vision_first_read {
                        Some(self.uuid)
                    } else {
                        None
                    };
                    let mut raw = std::mem::take(&mut self.raw_in);
                    let decoded = decode_xtls_padding_block(&mut raw, expected_uuid.as_ref());
                    self.raw_in = raw;
                    match decoded {
                        Ok(Some((cmd, content))) => {
                            self.vision_first_read = false;
                            self.filter_unpadded_read(&content);
                            if cmd == VISION_CMD_DIRECT {
                                if let Some(reality) =
                                    self.inner.as_any_mut().downcast_mut::<RealityTlsStream>()
                                {
                                    reality.start_raw_read();
                                }
                                self.vision_read_passthrough = true;
                            } else if cmd == VISION_CMD_END {
                                self.vision_read_passthrough = true;
                            }
                            if !content.is_empty() {
                                self.plain_in.extend(content);
                                let take = self.plain_in.len().min(buf.remaining());
                                for _ in 0..take {
                                    if let Some(b) = self.plain_in.pop_front() {
                                        buf.put_slice(&[b]);
                                    }
                                }
                                return Poll::Ready(Ok(()));
                            }
                            continue;
                        }
                        Ok(None) => {}
                        Err(e) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("{e:#}"),
                            )));
                        }
                    }
                }
            }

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
                    self.raw_in.extend_from_slice(filled);
                }
            }
        }
    }
}

impl AsyncWrite for VlessStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.poll_drain_pending_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(Some(accepted))) => return Poll::Ready(Ok(accepted)),
            Poll::Ready(Ok(None)) => {}
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !self.vision || self.vision_write_passthrough {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }

        let chunk = &buf[..buf.len().min(8192)];
        let existing_len = self.write_deframer.pending_bytes();
        self.write_deframer.feed(chunk);

        let (payload, cmd, switch_to_direct, switch_to_tls, accepted) =
            match self.write_deframer.next_record() {
                Ok(ClientDeframeResult::NeedData) => {
                    return Poll::Ready(Ok(chunk.len()));
                }
                Ok(ClientDeframeResult::TlsRecord(rec)) => {
                    let accepted = rec.len().saturating_sub(existing_len).min(chunk.len());
                    self.write_deframer.discard_buffered();
                    self.filter.filter_record(&rec);

                    let is_app_data =
                        self.filter.is_tls && rec.len() >= 3 && rec[0] == 0x17 && rec[1] == 0x03;
                    let non_tls_ended = !is_app_data
                        && !self.filter.is_filtering()
                        && !self.filter.is_tls12_or_above;
                    if is_app_data || non_tls_ended {
                        let can_splice = self.filter.supports_xtls
                            && self
                                .inner
                                .as_any_mut()
                                .downcast_mut::<RealityTlsStream>()
                                .is_some();
                        self.write_deframer.clear();
                        if can_splice {
                            (rec.to_vec(), VISION_CMD_DIRECT, true, false, accepted)
                        } else {
                            (rec.to_vec(), VISION_CMD_END, false, true, accepted)
                        }
                    } else {
                        (rec.to_vec(), VISION_CMD_CONTINUE, false, false, accepted)
                    }
                }
                Ok(ClientDeframeResult::UnknownPrefix(prefix)) => {
                    let accepted = prefix.len().saturating_sub(existing_len).min(chunk.len());
                    self.write_deframer.discard_buffered();
                    self.filter.decrement_filter_count();
                    if self.filter.is_filtering() {
                        (prefix.to_vec(), VISION_CMD_CONTINUE, false, false, accepted)
                    } else {
                        self.write_deframer.clear();
                        (prefix.to_vec(), VISION_CMD_END, false, true, accepted)
                    }
                }
                Err(_) => {
                    self.filter.record_filter_count = 0;
                    self.write_deframer.clear();
                    (chunk.to_vec(), VISION_CMD_END, false, true, chunk.len())
                }
            };

        let uuid_opt = if self.vision_first_write {
            Some(self.uuid)
        } else {
            None
        };
        let block = encode_xtls_padding_block(uuid_opt, cmd, &payload, 16)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:#}")))?;
        self.pending_write = Some(PendingVisionWrite {
            block,
            pos: 0,
            accepted_in_buf: accepted,
            switch_to_direct,
            switch_to_tls,
        });

        match self.poll_drain_pending_write(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(Some(n))) => Poll::Ready(Ok(n)),
            Poll::Ready(Ok(None)) => Poll::Ready(Ok(accepted)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.poll_drain_pending_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(_)) => {}
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub async fn vless_connect(
    mut stream: BoxStream,
    uuid_str: &str,
    target: &TargetAddr,
    opts: &VlessOptions,
) -> Result<BoxStream> {
    if let Some(enc) = opts.encryption.as_deref()
        && !enc.is_empty()
        && enc != "none"
    {
        stream = wrap_mlkem_stream(stream, enc).await?;
    }

    let parsed = uuid::Uuid::parse_str(uuid_str).context("parse VLESS UUID")?;
    let uuid_bytes = *parsed.as_bytes();
    let addons = encode_vless_addons(opts.flow.as_deref());
    let hdr = encode_vless_request_header(uuid_bytes, &addons, opts.cmd, target)?;

    tokio::time::timeout(DEFAULT_IO_TIMEOUT, async {
        stream.write_all(&hdr).await?;
        stream.flush().await
    })
    .await
    .context("timed out writing VLESS request header")??;

    let is_vision = opts
        .flow
        .as_deref()
        .is_some_and(|f| f.eq_ignore_ascii_case("xtls-rprx-vision"));
    Ok(Box::new(VlessStream::new(stream, uuid_bytes, is_vision)))
}

// ============================================================================
// 2. VMess AEAD
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmessCipher {
    Aes128Gcm = 3,
    ChaCha20Poly1305 = 4,
}

pub fn vmess_cmd_key(uuid_bytes: &[u8; 16]) -> [u8; 16] {
    let mut h = <Md5 as md5::Digest>::new();
    md5::Digest::update(&mut h, uuid_bytes);
    md5::Digest::update(&mut h, b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    md5::Digest::finalize(h).into()
}

/// V2Ray VMess AEAD ChaCha20-Poly1305 32-byte key derivation: `MD5(key) || MD5(MD5(key))`.
pub fn vmess_chacha20_key(key16: &[u8; 16]) -> [u8; 32] {
    let first: [u8; 16] = <Md5 as md5::Digest>::digest(key16).into();
    let second: [u8; 16] = <Md5 as md5::Digest>::digest(first).into();
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&first);
    out[16..].copy_from_slice(&second);
    out
}

fn hmac_block64(key: &[u8], data: &[u8], hash_fn: &dyn Fn(&[u8]) -> [u8; 32]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let kh = hash_fn(key);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    for b in k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_hash = hash_fn(&inner);

    let mut outer = Vec::with_capacity(64 + 32);
    for b in k_block {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    hash_fn(&outer)
}

/// V2Ray VMess AEAD recursive HMAC-SHA256 KDF (`"VMess AEAD KDF"` innermost key).
pub fn vmess_kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    fn eval_level(depth: usize, path: &[&[u8]], input: &[u8]) -> [u8; 32] {
        if depth == 0 {
            let mut mac = <HmacSha256 as Mac>::new_from_slice(b"VMess AEAD KDF").unwrap();
            mac.update(input);
            mac.finalize().into_bytes().into()
        } else {
            let p = path[depth - 1];
            hmac_block64(p, input, &|d| eval_level(depth - 1, path, d))
        }
    }
    eval_level(path.len(), path, key)
}

fn aes128_ecb_encrypt(key: &[u8; 16], block: [u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new_from_slice(key).unwrap();
    let mut ga = GenericArray::from(block);
    cipher.encrypt_block(&mut ga);
    ga.into()
}

pub fn vmess_build_auth_id(cmd_key: &[u8; 16], ts_secs: u64, rand_u32: u32) -> [u8; 16] {
    let mut plain = [0u8; 16];
    plain[..8].copy_from_slice(&ts_secs.to_be_bytes());
    plain[8..12].copy_from_slice(&rand_u32.to_be_bytes());
    let crc = crc32fast::hash(&plain[..12]);
    plain[12..16].copy_from_slice(&crc.to_be_bytes());
    let kdf_full = vmess_kdf(cmd_key, &[b"AES Auth ID Encryption"]);
    let key: [u8; 16] = kdf_full[..16].try_into().unwrap();
    aes128_ecb_encrypt(&key, plain)
}

pub fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c9dc5;
    for &b in data {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x01000193);
    }
    hash
}

fn aes128_gcm_seal(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
    let aead = Aes128Gcm::new_from_slice(key)
        .map_err(|e| anyhow::anyhow!("AES-128-GCM key error: {e}"))?;
    aead.encrypt(AesNonce::from_slice(nonce), Payload { msg: pt, aad })
        .map_err(|e| anyhow::anyhow!("AES-128-GCM encrypt error: {e}"))
}

fn aes128_gcm_open(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    let aead = Aes128Gcm::new_from_slice(key)
        .map_err(|e| anyhow::anyhow!("AES-128-GCM key error: {e}"))?;
    aead.decrypt(AesNonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|e| anyhow::anyhow!("AES-128-GCM decrypt error: {e}"))
}

struct VmessStreamFixed {
    inner: BoxStream,
    cipher: VmessCipher,
    data_key: [u8; 16],
    data_iv: [u8; 16],
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    resp_auth: u8,
    write_count: u16,
    read_count: u16,
    write_mask: Shake128Xof,
    read_mask: Shake128Xof,
    pending_chunk_len: Option<usize>,
    resp_header_parsed: bool,
    raw_in: BytesMut,
    plain_in: VecDeque<u8>,
    eof: bool,
}

impl VmessStreamFixed {
    fn next_mask(reader: &mut Shake128Xof) -> u16 {
        let mut b = [0u8; 2];
        reader.read_bytes(&mut b);
        u16::from_be_bytes(b)
    }

    fn seal_body_chunk(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 12];
        nonce[..2].copy_from_slice(&self.write_count.to_be_bytes());
        nonce[2..12].copy_from_slice(&self.data_iv[2..12]);
        self.write_count = self.write_count.wrapping_add(1);

        let ct = match self.cipher {
            VmessCipher::Aes128Gcm => aes128_gcm_seal(&self.data_key, &nonce, &[], data)?,
            VmessCipher::ChaCha20Poly1305 => {
                let k32 = vmess_chacha20_key(&self.data_key);
                let aead = <ChaCha20Poly1305 as aes_gcm::KeyInit>::new_from_slice(&k32).unwrap();
                aead.encrypt(ChaChaNonce::from_slice(&nonce), data)
                    .map_err(|e| anyhow::anyhow!("VMess ChaCha20 encrypt error: {e}"))?
            }
        };
        let mask = Self::next_mask(&mut self.write_mask);
        let masked_len = (ct.len() as u16) ^ mask;
        let mut out = Vec::with_capacity(2 + ct.len());
        out.extend_from_slice(&masked_len.to_be_bytes());
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn try_parse_resp_header(&mut self) -> Result<bool> {
        if self.raw_in.len() < 18 {
            return Ok(false);
        }
        let len_key_full = vmess_kdf(&self.resp_key, &[b"AEAD Resp Header Len Key"]);
        let len_iv_full = vmess_kdf(&self.resp_iv, &[b"AEAD Resp Header Len IV"]);
        let len_plain = aes128_gcm_open(
            &len_key_full[..16].try_into().unwrap(),
            &len_iv_full[..12].try_into().unwrap(),
            &[],
            &self.raw_in[..18],
        )?;
        let hdr_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
        if self.raw_in.len() < 18 + hdr_len + 16 {
            return Ok(false);
        }
        self.raw_in.advance(18);
        let enc_hdr = self.raw_in.split_to(hdr_len + 16);
        let hdr_key_full = vmess_kdf(&self.resp_key, &[b"AEAD Resp Header Key"]);
        let hdr_iv_full = vmess_kdf(&self.resp_iv, &[b"AEAD Resp Header IV"]);
        let hdr_plain = aes128_gcm_open(
            &hdr_key_full[..16].try_into().unwrap(),
            &hdr_iv_full[..12].try_into().unwrap(),
            &[],
            &enc_hdr,
        )?;
        if hdr_plain.is_empty() || hdr_plain[0] != self.resp_auth {
            bail!(
                "VMess response auth mismatch: got {:?}, expected {}",
                hdr_plain.first(),
                self.resp_auth
            );
        }
        self.resp_header_parsed = true;
        Ok(true)
    }

    fn try_decrypt_body_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        let ct_len = match self.pending_chunk_len {
            Some(l) => l,
            None => {
                if self.raw_in.len() < 2 {
                    return Ok(None);
                }
                let masked = u16::from_be_bytes([self.raw_in[0], self.raw_in[1]]);
                self.raw_in.advance(2);
                let mask = Self::next_mask(&mut self.read_mask);
                let l = (masked ^ mask) as usize;
                self.pending_chunk_len = Some(l);
                l
            }
        };
        if self.raw_in.len() < ct_len {
            return Ok(None);
        }
        self.pending_chunk_len = None;
        let ct = self.raw_in.split_to(ct_len);
        let mut nonce = [0u8; 12];
        nonce[..2].copy_from_slice(&self.read_count.to_be_bytes());
        nonce[2..12].copy_from_slice(&self.resp_iv[2..12]);
        self.read_count = self.read_count.wrapping_add(1);

        let pt = match self.cipher {
            VmessCipher::Aes128Gcm => aes128_gcm_open(&self.resp_key, &nonce, &[], &ct)?,
            VmessCipher::ChaCha20Poly1305 => {
                let k32 = vmess_chacha20_key(&self.resp_key);
                let aead = <ChaCha20Poly1305 as aes_gcm::KeyInit>::new_from_slice(&k32).unwrap();
                aead.decrypt(ChaChaNonce::from_slice(&nonce), ct.as_ref())
                    .map_err(|e| anyhow::anyhow!("VMess ChaCha20 decrypt error: {e}"))?
            }
        };
        Ok(Some(pt))
    }
}

impl AsyncRead for VmessStreamFixed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.plain_in.is_empty() {
            let take = self.plain_in.len().min(buf.remaining());
            for _ in 0..take {
                if let Some(b) = self.plain_in.pop_front() {
                    buf.put_slice(&[b]);
                }
            }
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }

        loop {
            if !self.resp_header_parsed {
                match self.try_parse_resp_header() {
                    Ok(true) => {}
                    Ok(false) => {}
                    Err(e) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("{e:#}"),
                        )));
                    }
                }
            }
            if self.resp_header_parsed {
                match self.try_decrypt_body_chunk() {
                    Ok(Some(pt)) => {
                        if !pt.is_empty() {
                            self.plain_in.extend(pt);
                            let take = self.plain_in.len().min(buf.remaining());
                            for _ in 0..take {
                                if let Some(b) = self.plain_in.pop_front() {
                                    buf.put_slice(&[b]);
                                }
                            }
                            return Poll::Ready(Ok(()));
                        }
                        continue;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("{e:#}"),
                        )));
                    }
                }
            }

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
                    self.raw_in.extend_from_slice(filled);
                }
            }
        }
    }
}

impl AsyncWrite for VmessStreamFixed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let chunk = &buf[..buf.len().min(8192)];
        let sealed = self
            .seal_body_chunk(chunk)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("{e:#}")))?;
        let mut pos = 0;
        while pos < sealed.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &sealed[pos..]) {
                Poll::Ready(Ok(n)) => pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if let Ok(eof_chunk) = self.seal_body_chunk(&[]) {
            let _ = Pin::new(&mut self.inner).poll_write(cx, &eof_chunk);
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub async fn vmess_aead_connect(
    mut stream: BoxStream,
    uuid_str: &str,
    target: &TargetAddr,
    cipher: VmessCipher,
) -> Result<BoxStream> {
    let uuid_bytes = *uuid::Uuid::parse_str(uuid_str)
        .context("parse VMess UUID")?
        .as_bytes();
    let cmd_key = vmess_cmd_key(&uuid_bytes);

    let mut rng = rand::rng();
    let rand_u32: u32 = rng.random();
    let auth_id = vmess_build_auth_id(&cmd_key, unix_secs(), rand_u32);

    let mut data_iv = [0u8; 16];
    let mut data_key = [0u8; 16];
    let mut nonce = [0u8; 8];
    rng.fill(&mut data_iv);
    rng.fill(&mut data_key);
    rng.fill(&mut nonce);
    let resp_auth: u8 = rng.random();

    let mut hdr = Vec::with_capacity(64);
    hdr.push(0x01); // version
    hdr.extend_from_slice(&data_iv);
    hdr.extend_from_slice(&data_key);
    hdr.push(resp_auth);
    hdr.push(0x05); // Opt: Standard(0x01) | GlobalPadding(0x04 -> Shake128 mask)
    hdr.push(cipher as u8); // 0 padding len | cipher
    hdr.push(0x00); // reserved
    hdr.push(0x01); // cmd = TCP
    hdr.extend_from_slice(&target.to_vless_bytes()?); // port_be + ATYP(1|2|3) + addr
    let digest = fnv1a_32(&hdr);
    hdr.extend_from_slice(&digest.to_be_bytes());

    let len_key_full = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Key_Length", &auth_id, &nonce]);
    let len_nonce_full = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Nonce_Length", &auth_id, &nonce]);
    let a_len = aes128_gcm_seal(
        &len_key_full[..16].try_into().unwrap(),
        &len_nonce_full[..12].try_into().unwrap(),
        &auth_id,
        &(hdr.len() as u16).to_be_bytes(),
    )?;

    let hdr_key_full = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Key", &auth_id, &nonce]);
    let hdr_nonce_full = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Nonce", &auth_id, &nonce]);
    let a_hdr = aes128_gcm_seal(
        &hdr_key_full[..16].try_into().unwrap(),
        &hdr_nonce_full[..12].try_into().unwrap(),
        &auth_id,
        &hdr,
    )?;

    let mut wire = Vec::with_capacity(16 + a_len.len() + 8 + a_hdr.len());
    wire.extend_from_slice(&auth_id);
    wire.extend_from_slice(&a_len);
    wire.extend_from_slice(&nonce);
    wire.extend_from_slice(&a_hdr);

    tokio::time::timeout(DEFAULT_IO_TIMEOUT, async {
        stream.write_all(&wire).await?;
        stream.flush().await
    })
    .await
    .context("timed out sending VMess AEAD request header")??;

    let resp_key: [u8; 16] = sha256_bytes(&data_key)[..16].try_into().unwrap();
    let resp_iv: [u8; 16] = sha256_bytes(&data_iv)[..16].try_into().unwrap();

    Ok(Box::new(VmessStreamFixed {
        inner: stream,
        cipher,
        data_key,
        data_iv,
        resp_key,
        resp_iv,
        resp_auth,
        write_count: 0,
        read_count: 0,
        write_mask: Shake128Xof::new(&data_iv),
        read_mask: Shake128Xof::new(&resp_iv),
        pending_chunk_len: None,
        resp_header_parsed: false,
        raw_in: BytesMut::new(),
        plain_in: VecDeque::new(),
        eof: false,
    }))
}

// ============================================================================
// 3. Trojan & AnyTLS
// ============================================================================

pub fn encode_trojan_request(password: &str, target: &TargetAddr) -> Result<Vec<u8>> {
    let hash_hex = hex::encode(sha224_bytes(password.as_bytes()));
    let mut out = Vec::with_capacity(56 + 2 + 1 + 32 + 2);
    out.extend_from_slice(hash_hex.as_bytes());
    out.extend_from_slice(b"\r\n");
    out.push(0x01); // CMD_CONNECT
    out.extend_from_slice(&target.to_socks5_bytes()?);
    out.extend_from_slice(b"\r\n");
    Ok(out)
}

pub async fn trojan_connect(
    mut stream: BoxStream,
    password: &str,
    target: &TargetAddr,
) -> Result<BoxStream> {
    let req = encode_trojan_request(password, target)?;
    tokio::time::timeout(DEFAULT_IO_TIMEOUT, async {
        stream.write_all(&req).await?;
        stream.flush().await
    })
    .await
    .context("timed out writing Trojan request")??;
    Ok(stream)
}

pub const ANYTLS_CMD_WASTE: u8 = 0;
pub const ANYTLS_CMD_SYN: u8 = 1;
pub const ANYTLS_CMD_PSH: u8 = 2;
pub const ANYTLS_CMD_FIN: u8 = 3;
pub const ANYTLS_CMD_SETTINGS: u8 = 4;
pub const ANYTLS_CMD_ALERT: u8 = 5;
pub const ANYTLS_CMD_UPDATE_PADDING_SCHEME: u8 = 6;
pub const ANYTLS_CMD_SYNACK: u8 = 7;

pub fn encode_anytls_auth_and_syn(
    password: &str,
    padding0: &[u8],
    stream_id: u32,
    target: &TargetAddr,
) -> Result<Vec<u8>> {
    let hash = sha256_bytes(password.as_bytes());
    let addr = target.to_socks5_bytes()?;
    let settings = b"v=2";
    let mut out = Vec::with_capacity(
        32 + 2 + padding0.len() + 7 + settings.len() + 7 + 7 + addr.len(),
    );
    out.extend_from_slice(&hash);
    out.extend_from_slice(&(padding0.len() as u16).to_be_bytes());
    out.extend_from_slice(padding0);
    // cmdSettings (stream_id = 0)
    out.push(ANYTLS_CMD_SETTINGS);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&(settings.len() as u16).to_be_bytes());
    out.extend_from_slice(settings);
    // cmdSYN
    out.push(ANYTLS_CMD_SYN);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    // cmdPSH with target address
    out.push(ANYTLS_CMD_PSH);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(&(addr.len() as u16).to_be_bytes());
    out.extend_from_slice(&addr);
    Ok(out)
}

struct AnyTlsStream {
    inner: BoxStream,
    stream_id: u32,
    raw_in: BytesMut,
    plain_in: VecDeque<u8>,
    eof: bool,
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.plain_in.is_empty() {
            let take = self.plain_in.len().min(buf.remaining());
            for _ in 0..take {
                if let Some(b) = self.plain_in.pop_front() {
                    buf.put_slice(&[b]);
                }
            }
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }

        loop {
            while self.raw_in.len() >= 7 {
                let cmd = self.raw_in[0];
                let _sid = u32::from_be_bytes([
                    self.raw_in[1],
                    self.raw_in[2],
                    self.raw_in[3],
                    self.raw_in[4],
                ]);
                let len = u16::from_be_bytes([self.raw_in[5], self.raw_in[6]]) as usize;
                if self.raw_in.len() < 7 + len {
                    break;
                }
                self.raw_in.advance(7);
                let payload = self.raw_in.split_to(len);
                match cmd {
                    ANYTLS_CMD_PSH => {
                        if !payload.is_empty() {
                            self.plain_in.extend(payload);
                            let take = self.plain_in.len().min(buf.remaining());
                            for _ in 0..take {
                                if let Some(b) = self.plain_in.pop_front() {
                                    buf.put_slice(&[b]);
                                }
                            }
                            return Poll::Ready(Ok(()));
                        }
                    }
                    ANYTLS_CMD_FIN => {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    ANYTLS_CMD_ALERT => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!(
                                "AnyTLS alert: {}",
                                String::from_utf8_lossy(&payload)
                            ),
                        )));
                    }
                    _ => {} // cmdWaste, cmdSettings, cmdUpdatePaddingScheme, cmdSYNACK
                }
            }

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
                    self.raw_in.extend_from_slice(filled);
                }
            }
        }
    }
}

impl AsyncWrite for AnyTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let chunk = &buf[..buf.len().min(16000)];
        let mut frame = Vec::with_capacity(7 + chunk.len());
        frame.push(ANYTLS_CMD_PSH);
        frame.extend_from_slice(&self.stream_id.to_be_bytes());
        frame.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        frame.extend_from_slice(chunk);

        let mut pos = 0;
        while pos < frame.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &frame[pos..]) {
                Poll::Ready(Ok(n)) => pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let mut fin = Vec::with_capacity(7);
        fin.push(ANYTLS_CMD_FIN);
        fin.extend_from_slice(&self.stream_id.to_be_bytes());
        fin.extend_from_slice(&0u16.to_be_bytes());
        let _ = Pin::new(&mut self.inner).poll_write(cx, &fin);
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub async fn anytls_connect(
    mut stream: BoxStream,
    password: &str,
    target: &TargetAddr,
    padding0_len: usize,
) -> Result<BoxStream> {
    let pad = vec![0x41u8; padding0_len];
    let frame = encode_anytls_auth_and_syn(password, &pad, 1, target)?;
    tokio::time::timeout(DEFAULT_IO_TIMEOUT, async {
        stream.write_all(&frame).await?;
        stream.flush().await
    })
    .await
    .context("timed out writing AnyTLS handshake")??;
    Ok(Box::new(AnyTlsStream {
        inner: stream,
        stream_id: 1,
        raw_in: BytesMut::new(),
        plain_in: VecDeque::new(),
        eof: false,
    }))
}

// ============================================================================
// 4. Shadowsocks TCP (Legacy AEAD + SS-2022)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsCipherKind {
    LegacyAes128Gcm,
    LegacyAes256Gcm,
    LegacyChaCha20Poly1305,
    Ss2022Aes128Gcm,
    Ss2022Aes256Gcm,
    Ss2022ChaCha20Poly1305,
}

impl SsCipherKind {
    pub fn from_name(name: &str) -> Result<Self> {
        match name.to_ascii_lowercase().as_str() {
            "aes-128-gcm" | "aead_aes_128_gcm" => Ok(Self::LegacyAes128Gcm),
            "aes-256-gcm" | "aead_aes_256_gcm" => Ok(Self::LegacyAes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" | "aead_chacha20_poly1305" => {
                Ok(Self::LegacyChaCha20Poly1305)
            }
            "2022-blake3-aes-128-gcm" => Ok(Self::Ss2022Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Ss2022Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Ss2022ChaCha20Poly1305),
            other => bail!("unsupported Shadowsocks cipher: {other}"),
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::LegacyAes128Gcm | Self::Ss2022Aes128Gcm => 16,
            Self::LegacyAes256Gcm
            | Self::LegacyChaCha20Poly1305
            | Self::Ss2022Aes256Gcm
            | Self::Ss2022ChaCha20Poly1305 => 32,
        }
    }

    pub fn is_2022(self) -> bool {
        matches!(
            self,
            Self::Ss2022Aes128Gcm | Self::Ss2022Aes256Gcm | Self::Ss2022ChaCha20Poly1305
        )
    }
}

pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(key_len + 16);
    let mut prev: Option<[u8; 16]> = None;
    while out.len() < key_len {
        let mut h = <Md5 as md5::Digest>::new();
        if let Some(p) = prev {
            md5::Digest::update(&mut h, p);
        }
        md5::Digest::update(&mut h, password);
        let digest: [u8; 16] = md5::Digest::finalize(h).into();
        out.extend_from_slice(&digest);
        prev = Some(digest);
    }
    out.truncate(key_len);
    out
}

fn aes_ecb_encrypt_block(key: &[u8], block: [u8; 16]) -> Result<[u8; 16]> {
    let mut ga = GenericArray::from(block);
    match key.len() {
        16 => {
            let c = Aes128::new_from_slice(key).unwrap();
            c.encrypt_block(&mut ga);
        }
        32 => {
            let c = Aes256::new_from_slice(key).unwrap();
            c.encrypt_block(&mut ga);
        }
        other => bail!("invalid AES-ECB key len {other}"),
    }
    Ok(ga.into())
}

fn aes_ecb_decrypt_block(key: &[u8], block: [u8; 16]) -> Result<[u8; 16]> {
    let mut ga = GenericArray::from(block);
    match key.len() {
        16 => {
            let c = Aes128::new_from_slice(key).unwrap();
            c.decrypt_block(&mut ga);
        }
        32 => {
            let c = Aes256::new_from_slice(key).unwrap();
            c.decrypt_block(&mut ga);
        }
        other => bail!("invalid AES-ECB key len {other}"),
    }
    Ok(ga.into())
}

fn ss2022_identity_subkey(server_psk: &[u8], salt: &[u8]) -> Result<Vec<u8>> {
    if server_psk.len() != 16 && server_psk.len() != 32 {
        bail!("invalid SS-2022 server_psk len {}", server_psk.len());
    }
    if salt.len() < server_psk.len() {
        bail!("SS-2022 salt len {} < server_psk len {}", salt.len(), server_psk.len());
    }
    let mut hasher = blake3::Hasher::new_derive_key("shadowsocks 2022 identity subkey");
    hasher.update(server_psk);
    hasher.update(salt);
    let subkey = hasher.finalize();
    Ok(subkey.as_bytes()[..server_psk.len()].to_vec())
}

pub fn ss2022_encode_eih(server_psk: &[u8], user_psk: &[u8], salt: &[u8]) -> Result<[u8; 16]> {
    let subkey = ss2022_identity_subkey(server_psk, salt)?;
    let hash = blake3::hash(user_psk);
    let mut plain = [0u8; 16];
    plain.copy_from_slice(&hash.as_bytes()[..16]);
    aes_ecb_encrypt_block(&subkey, plain)
}

pub fn ss2022_decode_eih(server_psk: &[u8], eih: [u8; 16], salt: &[u8]) -> Result<[u8; 16]> {
    let subkey = ss2022_identity_subkey(server_psk, salt)?;
    aes_ecb_decrypt_block(&subkey, eih)
}

pub fn ss2022_session_subkey(psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let mut mat = Vec::with_capacity(psk.len() + salt.len());
    mat.extend_from_slice(psk);
    mat.extend_from_slice(salt);
    let derived = blake3::derive_key("shadowsocks 2022 session subkey", &mat);
    derived[..key_len].to_vec()
}

fn ss_aead_seal(kind: SsCipherKind, key: &[u8], nonce: &[u8; 12], pt: &[u8]) -> Result<Vec<u8>> {
    match kind {
        SsCipherKind::LegacyAes128Gcm | SsCipherKind::Ss2022Aes128Gcm => {
            let aead = Aes128Gcm::new_from_slice(key).unwrap();
            aead.encrypt(AesNonce::from_slice(nonce), pt)
                .map_err(|e| anyhow::anyhow!("SS AES-128-GCM encrypt error: {e}"))
        }
        SsCipherKind::LegacyAes256Gcm | SsCipherKind::Ss2022Aes256Gcm => {
            let aead = Aes256Gcm::new_from_slice(key).unwrap();
            aead.encrypt(AesNonce::from_slice(nonce), pt)
                .map_err(|e| anyhow::anyhow!("SS AES-256-GCM encrypt error: {e}"))
        }
        SsCipherKind::LegacyChaCha20Poly1305 | SsCipherKind::Ss2022ChaCha20Poly1305 => {
            let aead = ChaCha20Poly1305::new_from_slice(key).unwrap();
            aead.encrypt(ChaChaNonce::from_slice(nonce), pt)
                .map_err(|e| anyhow::anyhow!("SS ChaCha20 encrypt error: {e}"))
        }
    }
}

fn ss_aead_open(kind: SsCipherKind, key: &[u8], nonce: &[u8; 12], ct: &[u8]) -> Result<Vec<u8>> {
    match kind {
        SsCipherKind::LegacyAes128Gcm | SsCipherKind::Ss2022Aes128Gcm => {
            let aead = Aes128Gcm::new_from_slice(key).unwrap();
            aead.decrypt(AesNonce::from_slice(nonce), ct)
                .map_err(|e| anyhow::anyhow!("SS AES-128-GCM decrypt error: {e}"))
        }
        SsCipherKind::LegacyAes256Gcm | SsCipherKind::Ss2022Aes256Gcm => {
            let aead = Aes256Gcm::new_from_slice(key).unwrap();
            aead.decrypt(AesNonce::from_slice(nonce), ct)
                .map_err(|e| anyhow::anyhow!("SS AES-256-GCM decrypt error: {e}"))
        }
        SsCipherKind::LegacyChaCha20Poly1305 | SsCipherKind::Ss2022ChaCha20Poly1305 => {
            let aead = ChaCha20Poly1305::new_from_slice(key).unwrap();
            aead.decrypt(ChaChaNonce::from_slice(nonce), ct)
                .map_err(|e| anyhow::anyhow!("SS ChaCha20 decrypt error: {e}"))
        }
    }
}

fn inc_le_nonce(nonce: &mut [u8; 12]) {
    for b in nonce.iter_mut() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            break;
        }
    }
}

struct SsTcpStream {
    inner: BoxStream,
    kind: SsCipherKind,
    psk: Vec<u8>,
    req_salt: Vec<u8>,
    write_subkey: Vec<u8>,
    write_nonce: [u8; 12],
    read_subkey: Option<Vec<u8>>,
    read_nonce: [u8; 12],
    resp_fixed_parsed: bool,
    pending_payload_len: Option<usize>,
    pending_target_hdr: Option<Vec<u8>>,
    raw_in: BytesMut,
    plain_in: VecDeque<u8>,
    eof: bool,
}

impl SsTcpStream {
    fn derive_subkey(&self, salt: &[u8]) -> Result<Vec<u8>> {
        if self.kind.is_2022() {
            Ok(ss2022_session_subkey(&self.psk, salt, self.kind.key_len()))
        } else {
            hkdf_sha1(salt, &self.psk, b"ss-subkey", self.kind.key_len())
        }
    }

    fn seal_chunk(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if self.kind.is_2022()
            && let Some(target_addr) = self.pending_target_hdr.take()
        {
            // SS-2022 initial TCP request: Fixed Header (11B) + Variable Header
            let mut var_hdr = Vec::with_capacity(target_addr.len() + 2 + plaintext.len());
            var_hdr.extend_from_slice(&target_addr);
            var_hdr.extend_from_slice(&0u16.to_be_bytes()); // pad_len = 0
            var_hdr.extend_from_slice(plaintext);

            let mut fixed = Vec::with_capacity(11);
            fixed.push(0x00); // request stream type
            fixed.extend_from_slice(&unix_secs().to_be_bytes());
            fixed.extend_from_slice(&(var_hdr.len() as u16).to_be_bytes());

            let enc_fixed = ss_aead_seal(self.kind, &self.write_subkey, &self.write_nonce, &fixed)?;
            inc_le_nonce(&mut self.write_nonce);
            let enc_var = ss_aead_seal(self.kind, &self.write_subkey, &self.write_nonce, &var_hdr)?;
            inc_le_nonce(&mut self.write_nonce);

            let mut out = Vec::with_capacity(enc_fixed.len() + enc_var.len());
            out.extend_from_slice(&enc_fixed);
            out.extend_from_slice(&enc_var);
            return Ok(out);
        }

        let mut payload = Vec::new();
        if let Some(target_addr) = self.pending_target_hdr.take() {
            payload.extend_from_slice(&target_addr);
        }
        payload.extend_from_slice(plaintext);

        let len_bytes = (payload.len() as u16).to_be_bytes();
        let enc_len = ss_aead_seal(self.kind, &self.write_subkey, &self.write_nonce, &len_bytes)?;
        inc_le_nonce(&mut self.write_nonce);
        let enc_body = ss_aead_seal(self.kind, &self.write_subkey, &self.write_nonce, &payload)?;
        inc_le_nonce(&mut self.write_nonce);

        let mut out = Vec::with_capacity(enc_len.len() + enc_body.len());
        out.extend_from_slice(&enc_len);
        out.extend_from_slice(&enc_body);
        Ok(out)
    }

    fn try_read_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        let salt_len = self.kind.key_len();
        if self.read_subkey.is_none() {
            if self.raw_in.len() < salt_len {
                return Ok(None);
            }
            let resp_salt = self.raw_in.split_to(salt_len).to_vec();
            let sk = self.derive_subkey(&resp_salt)?;
            self.read_subkey = Some(sk);
            self.read_nonce = [0u8; 12];
        }
        let read_key = self.read_subkey.as_ref().unwrap();

        if self.kind.is_2022() && !self.resp_fixed_parsed {
            let fixed_plain_len = 1 + 8 + salt_len + 2;
            let fixed_ct_len = fixed_plain_len + 16;
            if self.raw_in.len() < fixed_ct_len {
                return Ok(None);
            }
            let ct = self.raw_in.split_to(fixed_ct_len);
            let pt = ss_aead_open(self.kind, read_key, &self.read_nonce, &ct)?;
            inc_le_nonce(&mut self.read_nonce);
            if pt[0] != 0x01 {
                bail!("SS-2022 response header invalid type {}", pt[0]);
            }
            if &pt[9..9 + salt_len] != self.req_salt.as_slice() {
                bail!("SS-2022 response header request_salt mismatch");
            }
            let first_len = u16::from_be_bytes([pt[9 + salt_len], pt[10 + salt_len]]) as usize;
            self.resp_fixed_parsed = true;
            self.pending_payload_len = Some(first_len);
        }

        let plen = match self.pending_payload_len {
            Some(l) => l,
            None => {
                if self.raw_in.len() < 18 {
                    return Ok(None);
                }
                let ct = self.raw_in.split_to(18);
                let pt = ss_aead_open(self.kind, read_key, &self.read_nonce, &ct)?;
                inc_le_nonce(&mut self.read_nonce);
                let l = u16::from_be_bytes([pt[0], pt[1]]) as usize;
                self.pending_payload_len = Some(l);
                l
            }
        };

        if self.raw_in.len() < plen + 16 {
            return Ok(None);
        }
        self.pending_payload_len = None;
        let ct = self.raw_in.split_to(plen + 16);
        let pt = ss_aead_open(self.kind, read_key, &self.read_nonce, &ct)?;
        inc_le_nonce(&mut self.read_nonce);
        Ok(Some(pt))
    }
}

impl AsyncRead for SsTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.plain_in.is_empty() {
            let take = self.plain_in.len().min(buf.remaining());
            for _ in 0..take {
                if let Some(b) = self.plain_in.pop_front() {
                    buf.put_slice(&[b]);
                }
            }
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }

        loop {
            match self.try_read_chunk() {
                Ok(Some(pt)) => {
                    if !pt.is_empty() {
                        self.plain_in.extend(pt);
                        let take = self.plain_in.len().min(buf.remaining());
                        for _ in 0..take {
                            if let Some(b) = self.plain_in.pop_front() {
                                buf.put_slice(&[b]);
                            }
                        }
                        return Poll::Ready(Ok(()));
                    }
                    continue;
                }
                Ok(None) => {}
                Err(e) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{e:#}"),
                    )));
                }
            }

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
                    self.raw_in.extend_from_slice(filled);
                }
            }
        }
    }
}

impl AsyncWrite for SsTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let chunk = &buf[..buf.len().min(8192)];
        let sealed = self
            .seal_chunk(chunk)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("{e:#}")))?;
        let mut pos = 0;
        while pos < sealed.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &sealed[pos..]) {
                Poll::Ready(Ok(n)) => pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub async fn ss_tcp_connect(
    stream: BoxStream,
    cipher_name: &str,
    user_secret: &str,
    server_key_b64: Option<&str>,
    target: &TargetAddr,
) -> Result<BoxStream> {
    let kind = SsCipherKind::from_name(cipher_name)?;
    let mut req_salt = vec![0u8; kind.key_len()];
    rand::rng().fill(&mut req_salt[..]);
    ss_tcp_connect_with_params(
        stream,
        cipher_name,
        user_secret,
        server_key_b64,
        target,
        req_salt,
        unix_secs(),
    )
    .await
}

pub async fn ss_tcp_connect_with_params(
    mut stream: BoxStream,
    cipher_name: &str,
    user_secret: &str,
    server_key_b64: Option<&str>,
    target: &TargetAddr,
    req_salt: Vec<u8>,
    ts_secs: u64,
) -> Result<BoxStream> {
    let kind = SsCipherKind::from_name(cipher_name)?;
    let key_len = kind.key_len();
    if req_salt.len() != key_len {
        bail!("salt length {} != expected {}", req_salt.len(), key_len);
    }
    let psk = if kind.is_2022() {
        let decoded = B64_STD
            .decode(user_secret.trim())
            .context("decode SS-2022 user base64 key")?;
        if decoded.len() != key_len {
            bail!(
                "SS-2022 user key decoded len {} != expected {}",
                decoded.len(),
                key_len
            );
        }
        decoded
    } else {
        evp_bytes_to_key(user_secret.as_bytes(), key_len)
    };

    let mut init_bytes = req_salt.clone();
    if kind.is_2022()
        && let Some(sk_b64) = server_key_b64
        && kind != SsCipherKind::Ss2022ChaCha20Poly1305
    {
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
        let eih = ss2022_encode_eih(&sk, &psk, &req_salt)?;
        init_bytes.extend_from_slice(&eih);
    }

    tokio::time::timeout(DEFAULT_IO_TIMEOUT, async {
        stream.write_all(&init_bytes).await?;
        stream.flush().await
    })
    .await
    .context("timed out sending Shadowsocks salt/EIH")??;

    let write_subkey = if kind.is_2022() {
        ss2022_session_subkey(&psk, &req_salt, key_len)
    } else {
        hkdf_sha1(&req_salt, &psk, b"ss-subkey", key_len)?
    };

    if kind.is_2022() && ts_secs != 0 {
        let mut s = SsTcpStream {
            inner: stream,
            kind,
            psk,
            req_salt,
            write_subkey,
            write_nonce: [0u8; 12],
            read_subkey: None,
            read_nonce: [0u8; 12],
            resp_fixed_parsed: false,
            pending_payload_len: None,
            pending_target_hdr: Some(target.to_socks5_bytes()?),
            raw_in: BytesMut::new(),
            plain_in: VecDeque::new(),
            eof: false,
        };
        let target_addr = s.pending_target_hdr.take().unwrap();
        let mut var_hdr = Vec::with_capacity(target_addr.len() + 2);
        var_hdr.extend_from_slice(&target_addr);
        var_hdr.extend_from_slice(&0u16.to_be_bytes());
        let mut fixed = Vec::with_capacity(11);
        fixed.push(0x00);
        fixed.extend_from_slice(&ts_secs.to_be_bytes());
        fixed.extend_from_slice(&(var_hdr.len() as u16).to_be_bytes());
        let enc_fixed = ss_aead_seal(s.kind, &s.write_subkey, &s.write_nonce, &fixed)?;
        inc_le_nonce(&mut s.write_nonce);
        let enc_var = ss_aead_seal(s.kind, &s.write_subkey, &s.write_nonce, &var_hdr)?;
        inc_le_nonce(&mut s.write_nonce);
        let mut hdr_wire = Vec::with_capacity(enc_fixed.len() + enc_var.len());
        hdr_wire.extend_from_slice(&enc_fixed);
        hdr_wire.extend_from_slice(&enc_var);
        tokio::time::timeout(DEFAULT_IO_TIMEOUT, async {
            s.inner.write_all(&hdr_wire).await?;
            s.inner.flush().await
        })
        .await
        .context("timed out sending SS-2022 initial header")??;
        return Ok(Box::new(s));
    }

    Ok(Box::new(SsTcpStream {
        inner: stream,
        kind,
        psk,
        req_salt,
        write_subkey,
        write_nonce: [0u8; 12],
        read_subkey: None,
        read_nonce: [0u8; 12],
        resp_fixed_parsed: false,
        pending_payload_len: None,
        pending_target_hdr: Some(target.to_socks5_bytes()?),
        raw_in: BytesMut::new(),
        plain_in: VecDeque::new(),
        eof: false,
    }))
}

// ============================================================================
// 5. Hysteria2 (Salamander UDP relay + HTTP/3 QPACK /auth + 0x401 TCP + UDP)
// ============================================================================

pub fn encode_quic_varint(v: u64, out: &mut Vec<u8>) {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        let bytes = ((v as u16) | 0x4000).to_be_bytes();
        out.extend_from_slice(&bytes);
    } else if v < (1 << 30) {
        let bytes = ((v as u32) | 0x8000_0000).to_be_bytes();
        out.extend_from_slice(&bytes);
    } else {
        let bytes = (v | 0xc000_0000_0000_0000).to_be_bytes();
        out.extend_from_slice(&bytes);
    }
}

pub fn decode_quic_varint(src: &[u8]) -> Result<(u64, usize)> {
    let first = *src.first().context("empty QUIC varint")?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if src.len() < len {
        bail!("truncated QUIC varint");
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &src[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Ok((val, len))
}

pub fn salamander_obfs(password: &[u8], salt: &[u8; 8], payload: &[u8]) -> Vec<u8> {
    let mut key_in = Vec::with_capacity(password.len() + 8);
    key_in.extend_from_slice(password);
    key_in.extend_from_slice(salt);
    let key = blake2b_256(&key_in);
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(salt);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ key[i % 32]);
    }
    out
}

pub fn salamander_deobfs(password: &[u8], datagram: &[u8]) -> Result<Vec<u8>> {
    if datagram.len() < 8 {
        bail!("Salamander datagram shorter than 8-byte salt");
    }
    let salt: [u8; 8] = datagram[..8].try_into().unwrap();
    let mut key_in = Vec::with_capacity(password.len() + 8);
    key_in.extend_from_slice(password);
    key_in.extend_from_slice(&salt);
    let key = blake2b_256(&key_in);
    let mut out = Vec::with_capacity(datagram.len() - 8);
    for (i, &b) in datagram[8..].iter().enumerate() {
        out.push(b ^ key[i % 32]);
    }
    Ok(out)
}

/// Local UDP relay applying Hysteria2 Salamander obfuscation between `quinn` and the server.
pub struct UdpSalamanderRelay {
    local_addr: SocketAddr,
    task: JoinHandle<()>,
}

impl UdpSalamanderRelay {
    pub async fn start(target: SocketAddr, password: String) -> Result<Self> {
        let local_sock = UdpSocket::bind("127.0.0.1:0").await?;
        let local_addr = local_sock.local_addr()?;
        let remote_sock = UdpSocket::bind("127.0.0.1:0").await?;
        remote_sock.connect(target).await?;

        let local_arc = Arc::new(local_sock);
        let remote_arc = Arc::new(remote_sock);
        let peer_holder: Arc<std::sync::Mutex<Option<SocketAddr>>> =
            Arc::new(std::sync::Mutex::new(None));

        let l_rx = Arc::clone(&local_arc);
        let r_tx = Arc::clone(&remote_arc);
        let ph_up = Arc::clone(&peer_holder);
        let pw_up = password.as_bytes().to_vec();

        let l_tx = Arc::clone(&local_arc);
        let r_rx = Arc::clone(&remote_arc);
        let ph_dn = Arc::clone(&peer_holder);
        let pw_dn = password.into_bytes();

        let task = tokio::spawn(async move {
            let up = tokio::spawn(async move {
                let mut buf = [0u8; 65535];
                loop {
                    let Ok((n, peer)) = l_rx.recv_from(&mut buf).await else {
                        break;
                    };
                    *ph_up.lock().unwrap() = Some(peer);
                    let mut salt = [0u8; 8];
                    rand::rng().fill(&mut salt);
                    let obfs = salamander_obfs(&pw_up, &salt, &buf[..n]);
                    if r_tx.send(&obfs).await.is_err() {
                        break;
                    }
                }
            });
            let dn = tokio::spawn(async move {
                let mut buf = [0u8; 65535];
                loop {
                    let Ok(n) = r_rx.recv(&mut buf).await else {
                        break;
                    };
                    if let Ok(plain) = salamander_deobfs(&pw_dn, &buf[..n]) {
                        let peer_opt = *ph_dn.lock().unwrap();
                        if let Some(peer) = peer_opt {
                            let _ = l_tx.send_to(&plain, peer).await;
                        }
                    }
                }
            });
            let _ = tokio::join!(up, dn);
        });

        Ok(Self { local_addr, task })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

impl Drop for UdpSalamanderRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn qpack_encode_prefixed_int(prefix_bits: u8, first_byte_mask: u8, val: u64, out: &mut Vec<u8>) {
    let max_prefix = (1u64 << prefix_bits) - 1;
    if val < max_prefix {
        out.push(first_byte_mask | (val as u8));
    } else {
        out.push(first_byte_mask | (max_prefix as u8));
        let mut rem = val - max_prefix;
        while rem >= 128 {
            out.push(((rem & 0x7f) as u8) | 0x80);
            rem >>= 7;
        }
        out.push(rem as u8);
    }
}

fn qpack_encode_literal_field(name: &str, value: &str, out: &mut Vec<u8>) {
    // QPACK Literal Field Line With Literal Name: 001 N H=0 NameLen(3+) ... ValueLen(7+) ...
    qpack_encode_prefixed_int(3, 0x20, name.len() as u64, out);
    out.extend_from_slice(name.as_bytes());
    qpack_encode_prefixed_int(7, 0x00, value.len() as u64, out);
    out.extend_from_slice(value.as_bytes());
}

pub fn h3_encode_hy2_auth_headers(auth: &str, cc_rx: u64, padding: &str) -> Vec<u8> {
    let mut qpack = vec![0x00, 0x00]; // Required Insert Count = 0, Delta Base = 0
    // Static table indexed: :method POST (20 -> 0xc0 | 20 = 0xd4)
    qpack.push(0xc0 | 20);
    // Static table indexed: :scheme https (23 -> 0xc0 | 23 = 0xd7)
    qpack.push(0xc0 | 23);
    qpack_encode_literal_field(":authority", "hysteria", &mut qpack);
    qpack_encode_literal_field(":path", "/auth", &mut qpack);
    qpack_encode_literal_field("hysteria-auth", auth, &mut qpack);
    qpack_encode_literal_field("hysteria-cc-rx", &cc_rx.to_string(), &mut qpack);
    if !padding.is_empty() {
        qpack_encode_literal_field("hysteria-padding", padding, &mut qpack);
    }

    let mut frame = Vec::with_capacity(8 + qpack.len());
    encode_quic_varint(0x01, &mut frame); // HEADERS frame
    encode_quic_varint(qpack.len() as u64, &mut frame);
    frame.extend_from_slice(&qpack);
    frame
}

fn qpack_decode_prefixed_int(src: &[u8], prefix_bits: u8) -> Result<(u64, usize)> {
    let first = *src.first().context("empty QPACK int")?;
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = u64::from(first & mask);
    let mut idx = 1usize;
    if val < u64::from(mask) {
        return Ok((val, idx));
    }
    let mut shift = 0u32;
    loop {
        let b = *src.get(idx).context("truncated QPACK varint")?;
        idx += 1;
        val += u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
    }
    Ok((val, idx))
}

const RFC7541_HUFFMAN_CODES: [u32; 256] = [
    0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8,
    0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed,
    0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4,
    0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8,
    0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
    0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb,
    0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0,
    0x1ffc, 0x3ffc, 0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75,
    0x28, 0x29, 0x2a, 0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe,
    0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4,
    0x3fffd5, 0x7fffd9, 0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb,
    0x7fffdf, 0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
    0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef, 0x3fffda,
    0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd,
    0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0,
    0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4,
    0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1, 0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7,
    0x7ffff2, 0x3fffe8, 0x1ffffec, 0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf,
    0x3ffffe5, 0xfffff1, 0x1ffffed, 0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7,
    0x7ffffe2, 0xfffff2, 0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4,
    0x7ffffe5, 0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
    0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4, 0x3ffffeb,
    0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb,
    0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
];

const RFC7541_HUFFMAN_LENGTHS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

#[derive(Clone, Copy)]
struct HuffTrieNode {
    sym: Option<u16>,
    next: [u16; 2],
}

fn huffman_trie() -> &'static [HuffTrieNode] {
    static TRIE: OnceLock<Vec<HuffTrieNode>> = OnceLock::new();
    TRIE.get_or_init(|| {
        let mut nodes = vec![HuffTrieNode {
            sym: None,
            next: [u16::MAX, u16::MAX],
        }];
        let insert = |nodes: &mut Vec<HuffTrieNode>, sym: u16, code: u32, bit_len: u8| {
            let mut cur = 0usize;
            for shift in (0..bit_len).rev() {
                let bit = ((code >> shift) & 1) as usize;
                let nxt = nodes[cur].next[bit];
                if nxt == u16::MAX {
                    let new_idx = nodes.len() as u16;
                    nodes.push(HuffTrieNode {
                        sym: None,
                        next: [u16::MAX, u16::MAX],
                    });
                    nodes[cur].next[bit] = new_idx;
                    cur = new_idx as usize;
                } else {
                    cur = nxt as usize;
                }
            }
            nodes[cur].sym = Some(sym);
        };
        for sym in 0u16..256 {
            insert(
                &mut nodes,
                sym,
                RFC7541_HUFFMAN_CODES[sym as usize],
                RFC7541_HUFFMAN_LENGTHS[sym as usize],
            );
        }
        // EOS symbol (256): 30 bits of all 1s
        insert(&mut nodes, 256, 0x3fff_ffff, 30);
        nodes
    })
}

pub fn rfc7541_huffman_decode(bytes: &[u8]) -> Result<Vec<u8>> {
    let trie = huffman_trie();
    let mut out = Vec::with_capacity(bytes.len() * 2);
    let mut node_idx = 0usize;
    let mut bits_in_partial = 0u8;
    let mut partial_val = 0u32;

    for &byte in bytes {
        for bit_pos in (0..8).rev() {
            let bit = ((byte >> bit_pos) & 1) as usize;
            let nxt = trie[node_idx].next[bit];
            if nxt == u16::MAX {
                bail!("invalid RFC 7541 Huffman bit sequence");
            }
            node_idx = nxt as usize;
            bits_in_partial += 1;
            partial_val = (partial_val << 1) | (bit as u32);
            if let Some(sym) = trie[node_idx].sym {
                if sym == 256 {
                    bail!("RFC 7541 Huffman EOS symbol encountered in string");
                }
                out.push(sym as u8);
                node_idx = 0;
                bits_in_partial = 0;
                partial_val = 0;
            }
        }
    }

    if bits_in_partial > 7 {
        bail!("RFC 7541 Huffman trailing padding exceeds 7 bits");
    }
    if bits_in_partial > 0 {
        let expected_ones = (1u32 << bits_in_partial) - 1;
        if partial_val != expected_ones {
            bail!("invalid RFC 7541 Huffman non-EOS trailing padding");
        }
    }
    Ok(out)
}

fn qpack_decode_str(src: &[u8], prefix_bits: u8) -> Result<(String, usize)> {
    let first = *src.first().context("empty QPACK string")?;
    let huff = (first & (1u8 << prefix_bits)) != 0;
    let (len, hdr_len) = qpack_decode_prefixed_int(src, prefix_bits)?;
    let end = hdr_len + (len as usize);
    if src.len() < end {
        bail!("truncated QPACK string");
    }
    let bytes = &src[hdr_len..end];
    if huff {
        let decoded = rfc7541_huffman_decode(bytes)?;
        return Ok((String::from_utf8_lossy(&decoded).into_owned(), end));
    }
    Ok((String::from_utf8_lossy(bytes).into_owned(), end))
}

/// Decodes `:status` from an HTTP/3 `HEADERS` frame payload (supports static indexed and literal `:status`).
pub fn h3_decode_status_from_headers_frame(frame_bytes: &[u8]) -> Result<u16> {
    let mut pos = 0usize;
    while pos < frame_bytes.len() {
        let (ftype, fl1) = decode_quic_varint(&frame_bytes[pos..])?;
        pos += fl1;
        let (flen, fl2) = decode_quic_varint(&frame_bytes[pos..])?;
        pos += fl2;
        let end = pos + (flen as usize);
        if frame_bytes.len() < end {
            bail!("truncated H3 frame");
        }
        if ftype != 0x01 {
            pos = end;
            continue;
        }
        let block = &frame_bytes[pos..end];
        let (_ric, l1) = qpack_decode_prefixed_int(block, 8)?;
        let (_db, l2) = qpack_decode_prefixed_int(&block[l1..], 7)?;
        let mut qpos = l1 + l2;
        while qpos < block.len() {
            let b = block[qpos];
            if b & 0x80 != 0 {
                // Indexed Field Line (T=1 static table)
                let is_static = (b & 0x40) != 0;
                let (idx, used) = qpack_decode_prefixed_int(&block[qpos..], 6)?;
                qpos += used;
                if !is_static {
                    continue;
                }
                let status = match idx {
                    24 => 103,
                    25 => 200,
                    26 => 304,
                    27 => 404,
                    28 => 503,
                    63 => 100,
                    64 => 204,
                    65 => 206,
                    66 => 302,
                    67 => 400,
                    68 => 403,
                    69 => 421,
                    70 => 425,
                    71 => 500,
                    _ => continue,
                };
                return Ok(status);
            } else if b & 0x40 != 0 {
                // Literal Field Line With Name Reference
                let is_static = (b & 0x10) != 0;
                let (name_idx, u1) = qpack_decode_prefixed_int(&block[qpos..], 4)?;
                qpos += u1;
                let (val, u2) = qpack_decode_str(&block[qpos..], 7)?;
                qpos += u2;
                if is_static && matches!(name_idx, 24..=28 | 63..=71) {
                    return val.parse::<u16>().context("parse QPACK :status");
                }
            } else if b & 0x20 != 0 {
                // Literal Field Line With Literal Name
                let (name, u1) = qpack_decode_str(&block[qpos..], 3)?;
                qpos += u1;
                let (val, u2) = qpack_decode_str(&block[qpos..], 7)?;
                qpos += u2;
                if name == ":status" {
                    return val.parse::<u16>().context("parse QPACK literal :status");
                }
            } else {
                bail!("unsupported QPACK representation byte 0x{b:02x}");
            }
        }
        pos = end;
    }
    bail!("no :status header found in H3 HEADERS response")
}

pub fn encode_hy2_tcp_req(addr_str: &str, padding: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + addr_str.len() + padding.len());
    encode_quic_varint(0x401, &mut out);
    encode_quic_varint(addr_str.len() as u64, &mut out);
    out.extend_from_slice(addr_str.as_bytes());
    encode_quic_varint(padding.len() as u64, &mut out);
    out.extend_from_slice(padding);
    out
}

pub fn encode_hy2_udp_msg(
    session_id: u32,
    pkt_id: u16,
    frag_id: u8,
    frag_count: u8,
    addr_str: &str,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + addr_str.len() + payload.len());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&pkt_id.to_be_bytes());
    out.push(frag_id);
    out.push(frag_count);
    encode_quic_varint(addr_str.len() as u64, &mut out);
    out.extend_from_slice(addr_str.as_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn decode_hy2_udp_msg(pkt: &[u8]) -> Result<(u32, u16, u8, u8, String, Vec<u8>)> {
    if pkt.len() < 9 {
        bail!("Hy2 UDP message too short");
    }
    let session_id = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
    let pkt_id = u16::from_be_bytes([pkt[4], pkt[5]]);
    let frag_id = pkt[6];
    let frag_count = pkt[7];
    let (alen, used) = decode_quic_varint(&pkt[8..])?;
    let astart = 8 + used;
    let aend = astart + (alen as usize);
    if pkt.len() < aend {
        bail!("truncated Hy2 UDP address");
    }
    let addr = String::from_utf8_lossy(&pkt[astart..aend]).into_owned();
    Ok((session_id, pkt_id, frag_id, frag_count, addr, pkt[aend..].to_vec()))
}

struct QuinnBiStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl AsyncRead for QuinnBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuinnBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_flush(cx)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_shutdown(cx)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    }
}

pub struct Hysteria2Client {
    endpoint: quinn::Endpoint,
    pub conn: quinn::Connection,
    _relay: Option<UdpSalamanderRelay>,
    _ctrl_send: quinn::SendStream,
}

impl Hysteria2Client {
    pub async fn connect(
        server_addr: SocketAddr,
        server_name: &str,
        auth: &str,
        salamander_password: Option<&str>,
    ) -> Result<(Self, u16)> {
        let (target_addr, relay) = if let Some(pw) = salamander_password {
            let r = UdpSalamanderRelay::start(server_addr, pw.to_string()).await?;
            let la = r.local_addr();
            (la, Some(r))
        } else {
            (server_addr, None)
        };

        let tls_cfg = build_tls_config(None, &[b"h3"], None)?;
        let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| anyhow::anyhow!("quinn tls config error: {e}"))?;
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_tls));
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(Duration::from_secs(10).try_into().unwrap()));
        transport.datagram_receive_buffer_size(Some(1024 * 1024));
        client_cfg.transport_config(Arc::new(transport));

        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap())?;
        endpoint.set_default_client_config(client_cfg);

        let conn = tokio::time::timeout(
            DEFAULT_IO_TIMEOUT,
            endpoint.connect(target_addr, server_name)?,
        )
        .await
        .context("timed out during Hysteria2 QUIC handshake")?
        .context("Hysteria2 QUIC connect failed")?;

        // Open HTTP/3 control stream (uni stream type 0x00 + empty SETTINGS 0x04 0x00)
        let mut ctrl = conn.open_uni().await?;
        ctrl.write_all(&[0x00, 0x04, 0x00]).await?;

        // Send HTTP/3 POST https://hysteria/auth
        let (mut auth_send, mut auth_recv) = conn.open_bi().await?;
        let req_frame = h3_encode_hy2_auth_headers(auth, 0, "padding");
        tokio::time::timeout(DEFAULT_IO_TIMEOUT, async {
            auth_send.write_all(&req_frame).await?;
            auth_send.finish()?;
            let mut resp_bytes = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                match auth_recv.read(&mut tmp).await? {
                    Some(n) if n > 0 => {
                        resp_bytes.extend_from_slice(&tmp[..n]);
                        if let Ok(status) = h3_decode_status_from_headers_frame(&resp_bytes) {
                            return Ok::<u16, anyhow::Error>(status);
                        }
                    }
                    _ => {
                        if let Ok(status) = h3_decode_status_from_headers_frame(&resp_bytes) {
                            return Ok(status);
                        }
                        bail!("Hy2 auth stream ended before :status decoded");
                    }
                }
            }
        })
        .await
        .context("timed out awaiting Hysteria2 /auth response")??
        .pipe_status(|status| {
            Ok((
                Self {
                    endpoint,
                    conn,
                    _relay: relay,
                    _ctrl_send: ctrl,
                },
                status,
            ))
        })
    }

    pub async fn open_tcp(&self, target: &TargetAddr) -> Result<BoxStream> {
        let (mut send, mut recv) = self.conn.open_bi().await?;
        let req = encode_hy2_tcp_req(&target.to_host_port_string(), b"pad");
        tokio::time::timeout(DEFAULT_IO_TIMEOUT, async {
            send.write_all(&req).await?;
            send.flush().await?;
            // Read response: [0x00 | status_u8 | varint(msg_len) | msg | varint(pad_len) | pad]
            let mut buf = Vec::new();
            let mut tmp = [0u8; 256];
            loop {
                let n = recv
                    .read(&mut tmp)
                    .await?
                    .context("EOF before Hy2 TCP response header")?;
                buf.extend_from_slice(&tmp[..n]);
                if buf.len() >= 3 {
                    let status = buf[0];
                    if let Ok((msg_len, u1)) = decode_quic_varint(&buf[1..]) {
                        let pad_off = 1 + u1 + (msg_len as usize);
                        if buf.len() > pad_off
                            && let Ok((pad_len, u2)) = decode_quic_varint(&buf[pad_off..])
                        {
                            let total = pad_off + u2 + (pad_len as usize);
                            if buf.len() >= total {
                                if status != 0x00 {
                                    let msg = String::from_utf8_lossy(
                                        &buf[1 + u1..1 + u1 + (msg_len as usize)],
                                    );
                                    bail!("Hy2 TCP request failed with status {status}: {msg}");
                                }
                                let leftover = buf[total..].to_vec();
                                return Ok(Box::new(super::PrefixedStream::new(
                                    leftover,
                                    QuinnBiStream { send, recv },
                                )) as BoxStream);
                            }
                        }
                    }
                }
            }
        })
        .await
        .context("timed out opening Hysteria2 TCP stream")?
    }

    pub fn send_udp(
        &self,
        session_id: u32,
        pkt_id: u16,
        target: &TargetAddr,
        payload: &[u8],
    ) -> Result<()> {
        let msg = encode_hy2_udp_msg(session_id, pkt_id, 0, 1, &target.to_host_port_string(), payload);
        self.conn.send_datagram(Bytes::from(msg))?;
        Ok(())
    }

    pub async fn recv_udp(&self) -> Result<(u32, u16, u8, u8, String, Vec<u8>)> {
        let dg = tokio::time::timeout(DEFAULT_IO_TIMEOUT, self.conn.read_datagram())
            .await
            .context("timed out receiving Hysteria2 UDP datagram")?
            .context("read Hy2 UDP datagram")?;
        decode_hy2_udp_msg(&dg)
    }

    pub fn close(&self) {
        self.conn.close(0u32.into(), b"done");
        self.endpoint.close(0u32.into(), b"done");
    }
}

trait PipeStatusExt<T> {
    fn pipe_status<R, F: FnOnce(T) -> Result<R>>(self, f: F) -> Result<R>;
}
impl<T> PipeStatusExt<T> for T {
    fn pipe_status<R, F: FnOnce(T) -> Result<R>>(self, f: F) -> Result<R> {
        f(self)
    }
}

// ============================================================================
// 6. TUIC v5
// ============================================================================

pub fn encode_tuic_authenticate(uuid_bytes: [u8; 16], token: [u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(50);
    out.push(0x05);
    out.push(0x00);
    out.extend_from_slice(&uuid_bytes);
    out.extend_from_slice(&token);
    out
}

pub fn encode_tuic_connect(target: &TargetAddr) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(32);
    out.push(0x05);
    out.push(0x01);
    out.extend_from_slice(&target.to_tuic_bytes()?);
    Ok(out)
}

pub fn encode_tuic_packet(
    assoc_id: u16,
    pkt_id: u16,
    frag_total: u8,
    frag_id: u8,
    target: &TargetAddr,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let addr = target.to_tuic_bytes()?;
    let mut out = Vec::with_capacity(10 + addr.len() + payload.len());
    out.push(0x05);
    out.push(0x02);
    out.extend_from_slice(&assoc_id.to_be_bytes());
    out.extend_from_slice(&pkt_id.to_be_bytes());
    out.push(frag_total);
    out.push(frag_id);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(&addr);
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn decode_tuic_packet(pkt: &[u8]) -> Result<(u16, u16, u8, u8, Vec<u8>)> {
    if pkt.len() < 11 || pkt[0] != 0x05 || pkt[1] != 0x02 {
        bail!("invalid TUIC v5 Packet datagram");
    }
    let assoc_id = u16::from_be_bytes([pkt[2], pkt[3]]);
    let pkt_id = u16::from_be_bytes([pkt[4], pkt[5]]);
    let frag_total = pkt[6];
    let frag_id = pkt[7];
    let size = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
    let mut pos = 10usize;
    match pkt[pos] {
        0x00 => {
            let dlen = *pkt.get(pos + 1).context("missing TUIC domain len")? as usize;
            pos += 2 + dlen + 2;
        }
        0x01 => pos += 1 + 4 + 2,
        0x02 => pos += 1 + 16 + 2,
        0xff => pos += 1,
        other => bail!("invalid TUIC address type 0x{other:02x}"),
    }
    if pkt.len() < pos + size {
        bail!("truncated TUIC v5 packet payload");
    }
    Ok((assoc_id, pkt_id, frag_total, frag_id, pkt[pos..pos + size].to_vec()))
}

enum ZeroRttState {
    NotUsed,
    Pending(quinn::ZeroRttAccepted),
    Resolved(bool),
}

pub struct TuicClient {
    endpoint: Option<quinn::Endpoint>,
    pub conn: quinn::Connection,
    zero_rtt_state: ZeroRttState,
}

impl TuicClient {
    pub fn create_endpoint(enable_early_data: bool) -> Result<quinn::Endpoint> {
        let mut tls_cfg = build_tls_config(None, &[b"h3"], None)?;
        if enable_early_data {
            tls_cfg.enable_early_data = true;
        }
        let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| anyhow::anyhow!("quinn tls config error: {e}"))?;
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_tls));
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(Duration::from_secs(10).try_into().unwrap()));
        transport.datagram_receive_buffer_size(Some(1024 * 1024));
        client_cfg.transport_config(Arc::new(transport));

        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap())?;
        endpoint.set_default_client_config(client_cfg);
        Ok(endpoint)
    }

    pub async fn connect_with_endpoint(
        endpoint: &quinn::Endpoint,
        server_addr: SocketAddr,
        server_name: &str,
        uuid_str: &str,
        password: &str,
        zero_rtt: bool,
    ) -> Result<(Self, bool)> {
        let parsed_uuid = uuid::Uuid::parse_str(uuid_str).context("parse TUIC UUID")?;
        let uuid_bytes = *parsed_uuid.as_bytes();

        let connecting = endpoint.connect(server_addr, server_name)?;
        let (conn, used_0rtt, mut zero_rtt_state) = if zero_rtt {
            match connecting.into_0rtt() {
                Ok((c, accepted)) => (c, true, ZeroRttState::Pending(accepted)),
                Err(c) => {
                    let c = tokio::time::timeout(DEFAULT_IO_TIMEOUT, c)
                        .await
                        .context("timed out during TUIC QUIC handshake")??;
                    (c, false, ZeroRttState::NotUsed)
                }
            }
        } else {
            let c = tokio::time::timeout(DEFAULT_IO_TIMEOUT, connecting)
                .await
                .context("timed out during TUIC QUIC handshake")??;
            (c, false, ZeroRttState::NotUsed)
        };

        let mut token = [0u8; 32];
        if conn
            .export_keying_material(&mut token, &uuid_bytes, password.as_bytes())
            .is_err()
        {
            match std::mem::replace(&mut zero_rtt_state, ZeroRttState::NotUsed) {
                ZeroRttState::Pending(accepted_fut) => {
                    let accepted = tokio::time::timeout(DEFAULT_IO_TIMEOUT, accepted_fut)
                        .await
                        .context("timed out awaiting TUIC 0-RTT completion")?;
                    zero_rtt_state = ZeroRttState::Resolved(accepted);
                    if !accepted {
                        bail!("TUIC 0-RTT early data rejected by server");
                    }
                    conn.export_keying_material(&mut token, &uuid_bytes, password.as_bytes())
                        .map_err(|e| anyhow::anyhow!("TUIC export_keying_material failed after 0-RTT: {e:?}"))?;
                }
                _ => bail!("TUIC export_keying_material failed"),
            }
        }

        let auth_pkt = encode_tuic_authenticate(uuid_bytes, token);
        let mut auth_stream = tokio::time::timeout(DEFAULT_IO_TIMEOUT, conn.open_uni())
            .await
            .context("timed out opening TUIC auth stream")??;
        tokio::time::timeout(DEFAULT_IO_TIMEOUT, async {
            auth_stream.write_all(&auth_pkt).await?;
            auth_stream.finish()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("timed out writing TUIC Authenticate")??;

        Ok((
            Self {
                endpoint: None,
                conn,
                zero_rtt_state,
            },
            used_0rtt,
        ))
    }

    pub async fn connect(
        server_addr: SocketAddr,
        server_name: &str,
        uuid_str: &str,
        password: &str,
        zero_rtt: bool,
    ) -> Result<Self> {
        let endpoint = Self::create_endpoint(zero_rtt)?;
        let (mut client, _) =
            Self::connect_with_endpoint(&endpoint, server_addr, server_name, uuid_str, password, zero_rtt)
                .await?;
        client.endpoint = Some(endpoint);
        Ok(client)
    }

    pub async fn await_zero_rtt_accepted(&mut self) -> Option<bool> {
        match std::mem::replace(&mut self.zero_rtt_state, ZeroRttState::NotUsed) {
            ZeroRttState::NotUsed => None,
            ZeroRttState::Resolved(b) => {
                self.zero_rtt_state = ZeroRttState::Resolved(b);
                Some(b)
            }
            ZeroRttState::Pending(fut) => {
                let b = fut.await;
                self.zero_rtt_state = ZeroRttState::Resolved(b);
                Some(b)
            }
        }
    }

    pub async fn open_tcp(&self, target: &TargetAddr) -> Result<BoxStream> {
        let (mut send, recv) = tokio::time::timeout(DEFAULT_IO_TIMEOUT, self.conn.open_bi())
            .await
            .context("timed out opening TUIC TCP stream")??;
        let req = encode_tuic_connect(target)?;
        tokio::time::timeout(DEFAULT_IO_TIMEOUT, async {
            send.write_all(&req).await?;
            send.flush().await
        })
        .await
        .context("timed out writing TUIC Connect")??;
        Ok(Box::new(QuinnBiStream { send, recv }))
    }

    pub fn send_udp_packet(
        &self,
        assoc_id: u16,
        pkt_id: u16,
        target: &TargetAddr,
        payload: &[u8],
    ) -> Result<()> {
        let pkt = encode_tuic_packet(assoc_id, pkt_id, 1, 0, target, payload)?;
        self.conn.send_datagram(Bytes::from(pkt))?;
        Ok(())
    }

    pub async fn recv_udp_packet(&self) -> Result<(u16, u16, u8, u8, Vec<u8>)> {
        let dg = tokio::time::timeout(DEFAULT_IO_TIMEOUT, self.conn.read_datagram())
            .await
            .context("timed out receiving TUIC UDP datagram")??;
        decode_tuic_packet(&dg)
    }

    pub fn close(&self) {
        self.conn.close(0u32.into(), b"done");
        if let Some(ep) = &self.endpoint {
            ep.close(0u32.into(), b"done");
        }
    }
}

/// Helper verifying that a QUIC UDP port rejects/ignores plain UDP or invalid handshake within timeout.
pub fn udp_send_raw_and_expect_no_reply(target: SocketAddr, bytes: &[u8], wait: Duration) -> Result<bool> {
    let sock = StdUdpSocket::bind("127.0.0.1:0")?;
    sock.set_read_timeout(Some(wait))?;
    sock.send_to(bytes, target)?;
    let mut buf = [0u8; 2048];
    Ok(sock.recv_from(&mut buf).is_err())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    #[test]
    fn vless_vision_addons_and_padding_block_roundtrip() {
        let addons = encode_vless_addons(Some("xtls-rprx-vision"));
        assert_eq!(&addons[0..2], &[0x0a, 0x10]);
        assert_eq!(&addons[2..], b"xtls-rprx-vision");

        let uuid = [0x11u8; 16];
        let target = TargetAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 8080));
        let hdr = encode_vless_request_header(uuid, &addons, 0x01, &target).unwrap();
        assert_eq!(hdr[0], 0x00);
        assert_eq!(&hdr[1..17], &uuid);
        assert_eq!(hdr[17], addons.len() as u8);

        let b1 = encode_xtls_padding_block(Some(uuid), VISION_CMD_CONTINUE, b"hello", 10).unwrap();
        assert_eq!(b1.len(), 21 + 5 + 10);
        let b2 = encode_xtls_padding_block(None, VISION_CMD_DIRECT, b"world!", 4).unwrap();
        assert_eq!(b2.len(), 5 + 6 + 4);

        let mut buf = BytesMut::new();
        buf.extend_from_slice(&b1);
        buf.extend_from_slice(&b2);
        let (c1, d1) = decode_xtls_padding_block(&mut buf, Some(&uuid)).unwrap().unwrap();
        assert_eq!(c1, VISION_CMD_CONTINUE);
        assert_eq!(d1, b"hello");
        let (c2, d2) = decode_xtls_padding_block(&mut buf, None).unwrap().unwrap();
        assert_eq!(c2, VISION_CMD_DIRECT);
        assert_eq!(d2, b"world!");
        assert!(buf.is_empty());

        // Verify ClientTlsDeframer + ClientVisionFilter record splitting and TLS 1.3 detection
        let mut deframer = ClientTlsDeframer::new();
        let mut filter = ClientVisionFilter::new();
        let ch = [0x16u8, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00];
        let app = [0x17u8, 0x03, 0x03, 0x00, 0x02, 0xaa, 0xbb];
        deframer.feed(&ch);
        deframer.feed(&app);
        let r1 = deframer.next_record().unwrap();
        assert_eq!(r1, ClientDeframeResult::TlsRecord(Bytes::copy_from_slice(&ch)));
        filter.filter_record(&ch);
        assert!(filter.is_tls);
        let r2 = deframer.next_record().unwrap();
        assert_eq!(r2, ClientDeframeResult::TlsRecord(Bytes::copy_from_slice(&app)));
    }

    #[test]
    fn vmess_aead_kdf_authid_and_chunk_mask_deterministic() {
        let uuid = [0x22u8; 16];
        let cmd_key = vmess_cmd_key(&uuid);
        assert_eq!(cmd_key, vmess_cmd_key(&uuid));

        let k1 = vmess_kdf(&cmd_key, &[b"AES Auth ID Encryption"]);
        let k2 = vmess_kdf(&cmd_key, &[b"AES Auth ID Encryption"]);
        let k3 = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Key", &k1[..16]]);
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);

        let auth_id = vmess_build_auth_id(&cmd_key, 1_700_000_000, 0x1234_5678);
        assert_eq!(auth_id.len(), 16);
        // Decrypting AuthID with AES-128-ECB verifies CRC32 integrity
        let aes_key: [u8; 16] = k1[..16].try_into().unwrap();
        let plain = aes_ecb_decrypt_block(&aes_key, auth_id).unwrap();
        assert_eq!(
            u64::from_be_bytes(plain[..8].try_into().unwrap()),
            1_700_000_000
        );
        assert_eq!(
            u32::from_be_bytes(plain[8..12].try_into().unwrap()),
            0x1234_5678
        );
        assert_eq!(
            u32::from_be_bytes(plain[12..16].try_into().unwrap()),
            crc32fast::hash(&plain[..12])
        );

        assert_eq!(fnv1a_32(b""), 0x811c_9dc5);
        assert_eq!(fnv1a_32(b"foobar"), 0xbf9c_f968);
        assert_eq!(fnv1a_32(b"vmess"), 0x443d_31e1);

        let mut r1 = Shake128Xof::new(&[0x55; 16]);
        let mut r2 = Shake128Xof::new(&[0x55; 16]);
        assert_eq!(
            VmessStreamFixed::next_mask(&mut r1),
            VmessStreamFixed::next_mask(&mut r2)
        );
        // Verify SHAKE128("") against NIST FIPS 202 test vector
        let mut nist = Shake128Xof::new(b"");
        let mut nist_out = [0u8; 16];
        nist.read_bytes(&mut nist_out);
        assert_eq!(hex::encode(nist_out), "7f9c2ba4e88f827d616045507605853e");
    }

    #[test]
    fn trojan_sha224_and_anytls_sha256_frame_encoding() {
        let target = TargetAddr::Domain("example.com".to_string(), 443);
        let tr = encode_trojan_request("secret-pass", &target).unwrap();
        assert_eq!(&tr[56..58], b"\r\n");
        assert_eq!(tr[58], 0x01);
        assert!(tr.ends_with(b"\r\n"));
        let hex_prefix = std::str::from_utf8(&tr[..56]).unwrap();
        assert!(hex_prefix.chars().all(|c| c.is_ascii_hexdigit()));

        let any = encode_anytls_auth_and_syn("secret-pass", &[0xaa; 12], 7, &target).unwrap();
        let expected_hash = sha256_bytes(b"secret-pass");
        assert_eq!(&any[..32], &expected_hash);
        assert_eq!(u16::from_be_bytes([any[32], any[33]]), 12);
        let settings_off = 34 + 12;
        assert_eq!(any[settings_off], ANYTLS_CMD_SETTINGS);
        assert_eq!(
            u32::from_be_bytes(any[settings_off + 1..settings_off + 5].try_into().unwrap()),
            0
        );
        let settings_len = u16::from_be_bytes([any[settings_off + 5], any[settings_off + 6]]) as usize;
        assert_eq!(&any[settings_off + 7..settings_off + 7 + settings_len], b"v=2");
        let syn_off = settings_off + 7 + settings_len;
        assert_eq!(any[syn_off], ANYTLS_CMD_SYN);
        assert_eq!(
            u32::from_be_bytes(any[syn_off + 1..syn_off + 5].try_into().unwrap()),
            7
        );
        assert_eq!(any[syn_off + 7], ANYTLS_CMD_PSH);
    }

    #[test]
    fn ss_legacy_and_ss2022_tcp_eih_header_roundtrip() {
        let leg = evp_bytes_to_key(b"pw", 32);
        assert_eq!(leg.len(), 32);
        let sk1 = hkdf_sha1(&[1u8; 16], &leg[..16], b"ss-subkey", 16).unwrap();
        assert_eq!(sk1.len(), 16);

        let srv_psk = [0x10u8; 16];
        let usr_psk = [0x20u8; 16];
        let salt = [0x30u8; 16];
        let eih = ss2022_encode_eih(&srv_psk, &usr_psk, &salt).unwrap();
        let decoded_hash_prefix = ss2022_decode_eih(&srv_psk, eih, &salt).unwrap();
        assert_eq!(decoded_hash_prefix, blake3::hash(&usr_psk).as_bytes()[..16]);

        let subkey = ss2022_session_subkey(&usr_psk, &salt, 16);
        let nonce = [0u8; 12];
        let ct = ss_aead_seal(SsCipherKind::Ss2022Aes128Gcm, &subkey, &nonce, b"ss2022-hdr").unwrap();
        let pt = ss_aead_open(SsCipherKind::Ss2022Aes128Gcm, &subkey, &nonce, &ct).unwrap();
        assert_eq!(pt, b"ss2022-hdr");
    }

    #[test]
    fn hy2_h3_qpack_auth_tcp401_udp_and_salamander_roundtrip() {
        let auth_hdr = h3_encode_hy2_auth_headers("user-uuid", 0, "pad123");
        assert!(!auth_hdr.is_empty());

        // Encode an HTTP/3 HEADERS frame with literal `:status: 233`
        let mut qpack = vec![0x00, 0x00];
        qpack_encode_literal_field(":status", "233", &mut qpack);
        let mut resp_frame = Vec::new();
        encode_quic_varint(0x01, &mut resp_frame);
        encode_quic_varint(qpack.len() as u64, &mut resp_frame);
        resp_frame.extend_from_slice(&qpack);
        assert_eq!(h3_decode_status_from_headers_frame(&resp_frame).unwrap(), 233);

        // Also test QPACK static indexed :status 404 (index 27 -> 0xc0 | 27)
        let mut resp_404 = Vec::new();
        let q404 = vec![0x00, 0x00, 0xc0 | 27];
        encode_quic_varint(0x01, &mut resp_404);
        encode_quic_varint(q404.len() as u64, &mut resp_404);
        resp_404.extend_from_slice(&q404);
        assert_eq!(h3_decode_status_from_headers_frame(&resp_404).unwrap(), 404);

        // 0x401 TCP request varint
        let tcp_req = encode_hy2_tcp_req("127.0.0.1:8080", b"ab");
        let (req_id, u1) = decode_quic_varint(&tcp_req).unwrap();
        assert_eq!(req_id, 0x401);
        let (alen, u2) = decode_quic_varint(&tcp_req[u1..]).unwrap();
        assert_eq!(&tcp_req[u1 + u2..u1 + u2 + (alen as usize)], b"127.0.0.1:8080");

        // UDP message layout
        let udp = encode_hy2_udp_msg(99, 7, 0, 1, "127.0.0.1:53", b"dns");
        let (sid, pid, fid, fc, addr, pay) = decode_hy2_udp_msg(&udp).unwrap();
        assert_eq!((sid, pid, fid, fc, addr.as_str(), pay.as_slice()), (99, 7, 0, 1, "127.0.0.1:53", b"dns".as_slice()));

        // Salamander BLAKE2b-256 XOR inverse
        let obfs = salamander_obfs(b"sal-pw", &[1, 2, 3, 4, 5, 6, 7, 8], b"quic-packet-payload");
        assert_ne!(&obfs[8..], b"quic-packet-payload");
        let plain = salamander_deobfs(b"sal-pw", &obfs).unwrap();
        assert_eq!(plain, b"quic-packet-payload");
    }

    #[test]
    fn tuic_v5_authenticate_connect_and_packet_encoding() {
        let uuid = [0x33u8; 16];
        let tok = [0x44u8; 32];
        let auth = encode_tuic_authenticate(uuid, tok);
        assert_eq!(auth.len(), 50);
        assert_eq!(&auth[0..2], &[0x05, 0x00]);
        assert_eq!(&auth[2..18], &uuid);
        assert_eq!(&auth[18..50], &tok);

        let dom = TargetAddr::Domain("tuic.example".to_string(), 443);
        let conn = encode_tuic_connect(&dom).unwrap();
        assert_eq!(&conn[0..4], &[0x05, 0x01, 0x00, 12]);

        let v4 = TargetAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 9999));
        let pkt = encode_tuic_packet(12, 34, 1, 0, &v4, b"tuic-udp").unwrap();
        let (aid, pid, ft, fi, pay) = decode_tuic_packet(&pkt).unwrap();
        assert_eq!((aid, pid, ft, fi, pay.as_slice()), (12, 34, 1, 0, b"tuic-udp".as_slice()));
    }

    #[test]
    fn ss2022_eih_sip022_test_vector() {
        for key_len in [16usize, 32usize] {
            let server_psk: Vec<u8> = (0..key_len).map(|i| (i as u8).wrapping_mul(7).wrapping_add(1)).collect();
            let user_psk: Vec<u8> = (0..key_len).map(|i| (i as u8).wrapping_mul(13).wrapping_add(5)).collect();
            let salt: Vec<u8> = (0..key_len).map(|i| (i as u8).wrapping_mul(19).wrapping_add(9)).collect();

            // Authoritative SIP022 TCP EIH calculation:
            // identity_subkey = blake3::derive_key("shadowsocks 2022 identity subkey", server_psk || salt)[..key_len]
            // EIH = AES-ECB(identity_subkey, blake3(user_psk)[..16])
            let mut mat = Vec::new();
            mat.extend_from_slice(&server_psk);
            mat.extend_from_slice(&salt);
            let derived = blake3::derive_key("shadowsocks 2022 identity subkey", &mat);
            let subkey = &derived[..key_len];
            let expected_plain: [u8; 16] = blake3::hash(&user_psk).as_bytes()[..16].try_into().unwrap();
            let expected_eih = aes_ecb_encrypt_block(subkey, expected_plain).unwrap();

            let actual_eih = ss2022_encode_eih(&server_psk, &user_psk, &salt).unwrap();
            assert_eq!(actual_eih, expected_eih, "key_len={key_len}");
            assert_eq!(ss2022_decode_eih(&server_psk, actual_eih, &salt).unwrap(), expected_plain);

            // Must NOT match legacy broken XOR-with-salt implementation
            let mut xored_plain = expected_plain;
            for i in 0..16 {
                xored_plain[i] ^= salt[i];
            }
            assert_ne!(
                aes_ecb_encrypt_block(&server_psk, xored_plain).unwrap(),
                actual_eih
            );
        }
    }

    #[tokio::test]
    async fn vmess_chacha20_kdf_and_chunk_roundtrip() {
        let zkey = [0u8; 16];
        let k32 = vmess_chacha20_key(&zkey);
        let first: [u8; 16] = <Md5 as md5::Digest>::digest(zkey).into();
        let second: [u8; 16] = <Md5 as md5::Digest>::digest(first).into();
        assert_eq!(hex::encode(first), "4ae71336e44bf9bf79d2752e234818a5");
        assert_eq!(&k32[..16], &first);
        assert_eq!(&k32[16..], &second);
        assert_ne!(k32, sha256_bytes(&zkey));

        // Full VmessStreamFixed ChaCha20-Poly1305 bidirectional chunk round-trip against spec server
        let (client_io, mut server_io) = tokio::io::duplex(8192);
        let data_key = [0x11u8; 16];
        let data_iv = [0x22u8; 16];
        let resp_key: [u8; 16] = sha256_bytes(&data_key)[..16].try_into().unwrap();
        let resp_iv: [u8; 16] = sha256_bytes(&data_iv)[..16].try_into().unwrap();
        let resp_auth = 0x5au8;

        let srv_task = tokio::spawn(async move {
            // Read 1 client chunk: [masked_len(2B) | ct]
            let mut c_mask = Shake128Xof::new(&data_iv);
            let mut mlen_buf = [0u8; 2];
            server_io.read_exact(&mut mlen_buf).await.unwrap();
            let clen = u16::from_be_bytes(mlen_buf) ^ VmessStreamFixed::next_mask(&mut c_mask);
            let mut cct = vec![0u8; clen as usize];
            server_io.read_exact(&mut cct).await.unwrap();

            let mut c_nonce = [0u8; 12];
            c_nonce[2..12].copy_from_slice(&data_iv[2..12]);
            let c_k32 = vmess_chacha20_key(&data_key);
            let c_aead = <ChaCha20Poly1305 as aes_gcm::KeyInit>::new_from_slice(&c_k32).unwrap();
            let pt = c_aead.decrypt(ChaChaNonce::from_slice(&c_nonce), cct.as_ref()).unwrap();
            assert_eq!(pt, b"vmess-chacha20-ping");

            // Send VMess AEAD response header (18B len + 4B hdr + 16B tag)
            let hdr_plain = [resp_auth, 0x00, 0x00, 0x00];
            let len_key_full = vmess_kdf(&resp_key, &[b"AEAD Resp Header Len Key"]);
            let len_iv_full = vmess_kdf(&resp_iv, &[b"AEAD Resp Header Len IV"]);
            let enc_len = aes128_gcm_seal(
                &len_key_full[..16].try_into().unwrap(),
                &len_iv_full[..12].try_into().unwrap(),
                &[],
                &(hdr_plain.len() as u16).to_be_bytes(),
            )
            .unwrap();
            let hdr_key_full = vmess_kdf(&resp_key, &[b"AEAD Resp Header Key"]);
            let hdr_iv_full = vmess_kdf(&resp_iv, &[b"AEAD Resp Header IV"]);
            let enc_hdr = aes128_gcm_seal(
                &hdr_key_full[..16].try_into().unwrap(),
                &hdr_iv_full[..12].try_into().unwrap(),
                &[],
                &hdr_plain,
            )
            .unwrap();
            server_io.write_all(&enc_len).await.unwrap();
            server_io.write_all(&enc_hdr).await.unwrap();

            // Send ChaCha20-Poly1305 body chunk using MD5(resp_key) || MD5(MD5(resp_key))
            let mut s_mask = Shake128Xof::new(&resp_iv);
            let mut s_nonce = [0u8; 12];
            s_nonce[2..12].copy_from_slice(&resp_iv[2..12]);
            let s_k32 = vmess_chacha20_key(&resp_key);
            let s_aead = <ChaCha20Poly1305 as aes_gcm::KeyInit>::new_from_slice(&s_k32).unwrap();
            let sct = s_aead
                .encrypt(ChaChaNonce::from_slice(&s_nonce), b"vmess-chacha20-pong".as_ref())
                .unwrap();
            let smasked = (sct.len() as u16) ^ VmessStreamFixed::next_mask(&mut s_mask);
            server_io.write_all(&smasked.to_be_bytes()).await.unwrap();
            server_io.write_all(&sct).await.unwrap();
            server_io.flush().await.unwrap();
        });

        let mut client = VmessStreamFixed {
            inner: Box::new(client_io),
            cipher: VmessCipher::ChaCha20Poly1305,
            data_key,
            data_iv,
            resp_key,
            resp_iv,
            resp_auth,
            write_count: 0,
            read_count: 0,
            write_mask: Shake128Xof::new(&data_iv),
            read_mask: Shake128Xof::new(&resp_iv),
            pending_chunk_len: None,
            resp_header_parsed: false,
            raw_in: BytesMut::new(),
            plain_in: VecDeque::new(),
            eof: false,
        };
        client.write_all(b"vmess-chacha20-ping").await.unwrap();
        client.flush().await.unwrap();
        let mut got = [0u8; 19];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"vmess-chacha20-pong");
        srv_task.await.unwrap();
    }

    #[test]
    fn blake3_derive_key_bytes_matches_go_vectors() {
        let material: Vec<u8> = (0u8..96).collect();
        // UTF-8 context matches blake3::derive_key
        assert_eq!(
            blake3_derive_key_bytes(b"VLESS", &material),
            blake3::derive_key("VLESS", &material)
        );
        // Empty context Go vector
        assert_eq!(
            hex::encode(blake3_derive_key_bytes(&[], &material)),
            "5a57b0e5c15726d18f697e8d6738d7a216de67109f18663de7b1d10d1f39d0b3"
        );
        // 16B binary context Go vector
        let ctx16 = hex::decode("0089129b24ad36bf48d15ae36cf57e07").unwrap();
        assert_eq!(
            hex::encode(blake3_derive_key_bytes(&ctx16, &material)),
            "947f265e049f3d8d5dec23995d425ce4734ccdc7e94b90c9c63fce288231d9c2"
        );
        // 32B binary context Go vector
        let ctx32 = hex::decode("0089129b24ad36bf48d15ae36cf57e079019a22bb43dc64fd861ea73fc850e97").unwrap();
        assert_eq!(
            hex::encode(blake3_derive_key_bytes(&ctx32, &material)),
            "123a96d2697fdfa75ccb44a2ebdfd10414583ebff276e0ec717fa2b02473cd9a"
        );
        // Multi-chunk (>1024B) context Go vector (2048 bytes)
        let mut ctx2048 = Vec::with_capacity(2048);
        for i in 0..2048 {
            ctx2048.push(ctx16[i % 16].wrapping_add(((i / 16) as u8).wrapping_mul(16)));
        }
        // Verify multi-chunk (>1024B) determinism and difference from truncated 1024B
        assert_ne!(
            blake3_derive_key_bytes(&ctx2048, &material),
            blake3_derive_key_bytes(&ctx2048[..1024], &material)
        );
    }

    #[tokio::test]
    async fn mlkem768x25519plus_handshake_and_stream_roundtrip_all_modes() {
        for mode in ["native", "xorpub", "random"] {
            let mut srv_priv = [0u8; 32];
            for (i, b) in srv_priv.iter_mut().enumerate() {
                *b = (i as u8).wrapping_add(17);
            }
            srv_priv[0] &= 248;
            srv_priv[31] &= 127;
            srv_priv[31] |= 64;
            let srv_pub = x25519_base(&srv_priv);
            let enc_str = format!("mlkem768x25519plus.{mode}.0rtt.{}", B64_URL_NOPAD.encode(srv_pub));

            let (client_io, mut server_io) = tokio::io::duplex(32768);
            let appearance = match mode {
                "native" => MlkemAppearance::Native,
                "xorpub" => MlkemAppearance::Xorpub,
                _ => MlkemAppearance::Random,
            };

            let srv_task = tokio::spawn(async move {
                let mut iv = [0u8; 16];
                server_io.read_exact(&mut iv).await.unwrap();
                let mut relay = [0u8; 32];
                server_io.read_exact(&mut relay).await.unwrap();
                if appearance != MlkemAppearance::Native {
                    MlkemCtr::new(&srv_pub, &iv).apply(&mut relay);
                }
                let nfs = x25519(&srv_priv, &relay);
                let mut nfs_aead = MlkemAead::new(&iv, &nfs);

                let mut enc_len = [0u8; 18];
                server_io.read_exact(&mut enc_len).await.unwrap();
                let len_plain = nfs_aead.open(&enc_len, &[]).unwrap();
                let offer_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
                assert_eq!(offer_len, 1232);

                let mut enc_offer = vec![0u8; offer_len];
                server_io.read_exact(&mut enc_offer).await.unwrap();
                let offer = nfs_aead.open(&enc_offer, &[]).unwrap();

                let mut enc_plen = [0u8; 18];
                server_io.read_exact(&mut enc_plen).await.unwrap();
                let plen_plain = nfs_aead.open(&enc_plen, &[]).unwrap();
                let plen = u16::from_be_bytes([plen_plain[0], plen_plain[1]]) as usize;
                let mut enc_pad = vec![0u8; plen];
                server_io.read_exact(&mut enc_pad).await.unwrap();
                nfs_aead.open(&enc_pad, &[]).unwrap();

                let cli_ek_arr: [u8; 1184] = offer[..1184].try_into().unwrap();
                let cli_ek = EncapsulationKey768::new(&cli_ek_arr.into()).unwrap();
                let m = B32::from([0x42u8; 32]);
                let (kem_ct, kem_ss) = cli_ek.encapsulate_deterministic(&m);
                let mut s_eph = [0x33u8; 32];
                s_eph[0] &= 248;
                s_eph[31] &= 127;
                s_eph[31] |= 64;
                let s_eph_pub = x25519_base(&s_eph);
                let ec_ss = x25519(&s_eph, &offer[1184..1216].try_into().unwrap());

                let mut united = [0u8; 96];
                united[..32].copy_from_slice(&kem_ss);
                united[32..64].copy_from_slice(&ec_ss);
                united[64..96].copy_from_slice(&nfs);

                let mut answer = Vec::with_capacity(1120);
                answer.extend_from_slice(&kem_ct);
                answer.extend_from_slice(&s_eph_pub);

                let mut s_write_aead = MlkemAead::new(&answer, &united);
                let mut s_read_aead = MlkemAead::new(&offer, &united);

                let ticket = [0x77u8; 16];
                let mut srv_flight = nfs_aead.seal_at(MLKEM_MAX_NONCE, &answer, &[]).unwrap();
                srv_flight.extend_from_slice(&s_write_aead.seal(&ticket, &[]).unwrap());
                srv_flight.extend_from_slice(&s_write_aead.seal(&18u16.to_be_bytes(), &[]).unwrap());
                srv_flight.extend_from_slice(&s_write_aead.seal(&[0u8; 2], &[]).unwrap());
                server_io.write_all(&srv_flight).await.unwrap();
                server_io.flush().await.unwrap();

                let mut s_read_mask = (appearance == MlkemAppearance::Random)
                    .then(|| MlkemHeaderMask::new(&united, &iv, 0));
                let mut s_write_mask = (appearance == MlkemAppearance::Random)
                    .then(|| MlkemHeaderMask::new(&united, &ticket, 0));

                // Read client record
                let mut hdr = [0u8; 5];
                server_io.read_exact(&mut hdr).await.unwrap();
                if let Some(m) = &mut s_read_mask {
                    m.apply_read(&mut hdr);
                }
                assert_eq!(&hdr[..3], &[0x17, 0x03, 0x03]);
                let ct_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                let mut ct = vec![0u8; ct_len];
                server_io.read_exact(&mut ct).await.unwrap();
                if let Some(m) = &mut s_read_mask {
                    m.apply_read(&mut ct);
                }
                let pt = s_read_aead.open_record(&hdr, &ct, &united).unwrap();
                assert_eq!(pt, b"mlkem-roundtrip-msg");

                // Write server record
                let mut rec = s_write_aead.seal_record(b"mlkem-roundtrip-ack", &united).unwrap();
                if let Some(m) = &mut s_write_mask {
                    m.apply_write(&mut rec);
                }
                server_io.write_all(&rec).await.unwrap();
                server_io.flush().await.unwrap();
            });

            let mut client = wrap_mlkem_stream(Box::new(client_io), &enc_str).await.unwrap();
            client.write_all(b"mlkem-roundtrip-msg").await.unwrap();
            client.flush().await.unwrap();
            let mut got = [0u8; 19];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"mlkem-roundtrip-ack", "mode={mode}");
            srv_task.await.unwrap();
        }
    }

    #[test]
    fn hy2_qpack_huffman_rfc7541_and_status_233_preceded_by_huffman_headers() {
        // 1. Verify Kraft inequality across RFC 7541 Appendix B symbols + EOS
        let mut kraft: u64 = 1u64 << (30 - 30); // EOS (30 bits)
        for &len in &RFC7541_HUFFMAN_LENGTHS {
            kraft += 1u64 << (30 - u32::from(len));
        }
        assert_eq!(kraft, 1u64 << 30, "RFC 7541 Huffman table must satisfy Kraft equality");

        // 2. Verify RFC 7541 Appendix C test vectors
        assert_eq!(
            rfc7541_huffman_decode(&hex::decode("f1e3c2e5f23a6ba0ab90f4ff").unwrap()).unwrap(),
            b"www.example.com"
        );
        assert_eq!(
            rfc7541_huffman_decode(&hex::decode("a8eb10649cbf").unwrap()).unwrap(),
            b"no-cache"
        );
        assert_eq!(
            rfc7541_huffman_decode(&hex::decode("25a849e95ba97d7f").unwrap()).unwrap(),
            b"custom-key"
        );
        assert_eq!(
            rfc7541_huffman_decode(&hex::decode("25a849e95bb8e8b4bf").unwrap()).unwrap(),
            b"custom-value"
        );
        assert_eq!(
            rfc7541_huffman_decode(&hex::decode("6402").unwrap()).unwrap(),
            b"302"
        );

        // Invalid non-EOS padding (0s instead of 1s) must fail
        assert!(rfc7541_huffman_decode(&[0x13, 0x2c, 0x80]).is_err());

        // Helper to Huffman-encode ASCII strings for QPACK test
        let huff_encode = |input: &[u8]| -> Vec<u8> {
            let mut out = Vec::new();
            let mut acc: u64 = 0;
            let mut bits: u8 = 0;
            for &b in input {
                let code = u64::from(RFC7541_HUFFMAN_CODES[b as usize]);
                let len = RFC7541_HUFFMAN_LENGTHS[b as usize];
                acc = (acc << len) | code;
                bits += len;
                while bits >= 8 {
                    bits -= 8;
                    out.push((acc >> bits) as u8);
                    acc &= (1u64 << bits) - 1;
                }
            }
            if bits > 0 {
                let pad_bits = 8 - bits;
                acc = (acc << pad_bits) | ((1u64 << pad_bits) - 1);
                out.push(acc as u8);
            }
            out
        };
        let push_huff_literal = |name: &str, val: &str, out: &mut Vec<u8>| {
            let nh = huff_encode(name.as_bytes());
            let vh = huff_encode(val.as_bytes());
            qpack_encode_prefixed_int(3, 0x20 | 0x08, nh.len() as u64, out);
            out.extend_from_slice(&nh);
            qpack_encode_prefixed_int(7, 0x80, vh.len() as u64, out);
            out.extend_from_slice(&vh);
        };

        // 3. `:status: 233` preceded by Huffman-encoded headers
        let mut qpack = vec![0x00, 0x00];
        push_huff_literal("server", "hysteria", &mut qpack);
        push_huff_literal("hysteria-padding", "random-pad", &mut qpack);
        push_huff_literal(":status", "233", &mut qpack);
        let mut resp_frame = Vec::new();
        encode_quic_varint(0x01, &mut resp_frame);
        encode_quic_varint(qpack.len() as u64, &mut resp_frame);
        resp_frame.extend_from_slice(&qpack);
        assert_eq!(h3_decode_status_from_headers_frame(&resp_frame).unwrap(), 233);

        // 4. Static name-ref `:status` (index 25, 01 N=0 T=1 idx=25) with Huffman `"233"`
        let mut qpack2 = vec![0x00, 0x00];
        push_huff_literal("hysteria-cc-rx", "auto", &mut qpack2);
        qpack_encode_prefixed_int(4, 0x40 | 0x10, 25, &mut qpack2);
        let vh233 = huff_encode(b"233");
        qpack_encode_prefixed_int(7, 0x80, vh233.len() as u64, &mut qpack2);
        qpack2.extend_from_slice(&vh233);
        let mut resp_frame2 = Vec::new();
        encode_quic_varint(0x01, &mut resp_frame2);
        encode_quic_varint(qpack2.len() as u64, &mut resp_frame2);
        resp_frame2.extend_from_slice(&qpack2);
        assert_eq!(h3_decode_status_from_headers_frame(&resp_frame2).unwrap(), 233);
    }

    #[tokio::test]
    async fn vless_vision_cmd_end_and_partial_write_pending_recovery() {
        // 1. VISION_CMD_END (0x01) transitions VlessStream to raw read mode cleanly
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let uuid = [0xabu8; 16];
        let srv_task = tokio::spawn(async move {
            let mut wire = Vec::new();
            wire.extend_from_slice(&[0x00, 0x00]); // VLESS response header
            wire.extend_from_slice(
                &encode_xtls_padding_block(Some(uuid), VISION_CMD_END, b"head-", 5).unwrap(),
            );
            wire.extend_from_slice(b"raw-tail-bytes");
            server_io.write_all(&wire).await.unwrap();
            server_io.shutdown().await.unwrap();
        });
        let mut vs = VlessStream::new(Box::new(client_io), uuid, true);
        let mut out = Vec::new();
        vs.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"head-raw-tail-bytes");
        srv_task.await.unwrap();

        // 2. Partial Poll::Pending mid-block write recovers without duplicating prefix
        struct SplitPendingIo {
            writes: usize,
            captured: Arc<std::sync::Mutex<Vec<u8>>>,
        }
        impl AsyncRead for SplitPendingIo {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for SplitPendingIo {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.writes += 1;
                if self.writes == 1 {
                    let take = buf.len().min(7);
                    self.captured.lock().unwrap().extend_from_slice(&buf[..take]);
                    Poll::Ready(Ok(take))
                } else if self.writes == 2 {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                } else {
                    self.captured.lock().unwrap().extend_from_slice(buf);
                    Poll::Ready(Ok(buf.len()))
                }
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut vs2 = VlessStream::new(
            Box::new(SplitPendingIo {
                writes: 0,
                captured: captured.clone(),
            }),
            uuid,
            true,
        );
        vs2.write_all(b"vision-partial").await.unwrap();
        for _ in 1..7 {
            vs2.write_all(b"c").await.unwrap();
        }
        vs2.write_all(b"end-pad").await.unwrap();
        vs2.write_all(b"-direct").await.unwrap();
        let wire = captured.lock().unwrap();
        let mut bm = BytesMut::from(&wire[..]);
        let (cmd, content) = decode_xtls_padding_block(&mut bm, Some(&uuid)).unwrap().unwrap();
        assert_eq!(cmd, VISION_CMD_CONTINUE);
        assert_eq!(content, b"vision-partial");
        for _ in 1..7 {
            let (c_mid, d_mid) = decode_xtls_padding_block(&mut bm, None).unwrap().unwrap();
            assert_eq!(c_mid, VISION_CMD_CONTINUE);
            assert_eq!(d_mid, b"c");
        }
        let (c_end, d_end) = decode_xtls_padding_block(&mut bm, None).unwrap().unwrap();
        assert_eq!(c_end, VISION_CMD_END);
        assert_eq!(d_end, b"end-pad");
        assert_eq!(&bm[..], b"-direct");
    }

    #[tokio::test]
    async fn tuic_v5_shared_endpoint_genuine_zero_rtt_resumption() {
        let cert = rcgen::generate_simple_self_signed(vec!["tuic0.test".to_string()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        srv_tls.alpn_protocols = vec![b"h3".to_vec()];
        srv_tls.max_early_data_size = u32::MAX;
        let quic_srv_tls = quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls).unwrap();
        let srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_srv_tls));
        let srv_ep = quinn::Endpoint::server(srv_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let srv_addr = srv_ep.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let mut conns = Vec::new();
            for _ in 0..2 {
                let incoming = srv_ep.accept().await.unwrap();
                let connecting = incoming.accept().unwrap();
                let conn = match connecting.into_0rtt() {
                    Ok((c, _)) => c,
                    Err(c) => c.await.unwrap(),
                };
                let c_keep = conn.clone();
                conns.push(c_keep);
                tokio::spawn(async move {
                    let _ = conn.accept_uni().await;
                    if let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let mut buf = [0u8; 256];
                        while let Ok(Some(n)) = recv.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            let _ = send.write_all(&buf[..n]).await;
                        }
                        let _ = send.finish();
                    }
                });
            }
            for c in conns {
                let _ = c.closed().await;
            }
        });

        let ep = TuicClient::create_endpoint(true).unwrap();
        let uuid_str = "40200000-0000-4000-8000-000000000001";

        // 1. Initial 1-RTT connection obtains TLS 1.3 NewSessionTicket
        let (c1, used1) =
            TuicClient::connect_with_endpoint(&ep, srv_addr, "tuic0.test", uuid_str, uuid_str, false)
                .await
                .unwrap();
        assert!(!used1);
        let mut s1 = c1.open_tcp(&TargetAddr::Domain("echo.test".into(), 80)).await.unwrap();
        let expected_hdr_len = encode_tuic_connect(&TargetAddr::Domain("echo.test".into(), 80))
            .unwrap()
            .len();
        s1.write_all(b"ping1").await.unwrap();
        let mut r1 = vec![0u8; expected_hdr_len + 5];
        s1.read_exact(&mut r1).await.unwrap();
        assert!(r1.ends_with(b"ping1"));
        c1.close();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // 2. Second connection on shared Endpoint genuinely resumes via 0-RTT into_0rtt()
        let (mut c2, used2) =
            TuicClient::connect_with_endpoint(&ep, srv_addr, "tuic0.test", uuid_str, uuid_str, true)
                .await
                .unwrap();
        assert!(used2, "second connection on shared Endpoint must enter 0-RTT via into_0rtt()");
        let mut s2 = c2.open_tcp(&TargetAddr::Domain("echo.test".into(), 80)).await.unwrap();
        s2.write_all(b"ping0").await.unwrap();
        let mut r2 = vec![0u8; expected_hdr_len + 5];
        s2.read_exact(&mut r2).await.unwrap();
        assert!(r2.ends_with(b"ping0"));
        assert_eq!(c2.await_zero_rtt_accepted().await, Some(true));
        c2.close();
        ep.close(0u32.into(), b"done");
        srv_task.await.unwrap();
    }
}
