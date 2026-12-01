use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::SystemTime;

use async_trait::async_trait;
use aws_lc_rs::aead::{
    AES_128_GCM, Aad, BoundKey, CHACHA20_POLY1305, OpeningKey, SealingKey, UnboundKey,
};
#[cfg(test)]
use aws_lc_rs::cipher::{EncryptingKey as CipherEncryptingKey, EncryptionContext};
use aws_lc_rs::cipher::{
    AES_128, DecryptingKey as CipherDecryptingKey, DecryptionContext, UnboundCipherKey,
};
use bytes::BytesMut;
use rand::RngExt;
use shake::Shake128;
use shake::digest::{ExtendableOutput, Update};
#[cfg(test)]
use tokio::io::AsyncWriteExt;

use super::fnv1a::Fnv1aHasher;
use super::md5::{compute_md5, create_chacha_key};
use super::nonce::{SingleUseNonce, VmessNonceSequence};
use super::vmess_stream::VmessStream;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use crate::address::{Address, NetLocation};
use crate::async_stream::{AsyncPing, AsyncStream};
use crate::client_proxy_selector::{
    ClientProxySelector, LiveResolver, LiveSelector, ResolverSource, SelectorSource,
};
use crate::h2mux::{MUX_DESTINATION_HOST, MUX_DESTINATION_PORT, handle_h2mux_session_live};
use crate::prepend_stream::PrependStream;
use crate::resolver::Resolver;
use crate::stream_reader::StreamReader;
use crate::tcp::tcp_handler::{TcpServerHandler, TcpServerSetupResult};
use crate::util::allocate_vec;
use crate::uuid_util::parse_uuid;
use crate::xudp::XudpMessageStream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const TAG_LEN: usize = 16;
pub(super) const AUTH_ID_TIME_WINDOW_SECS: u64 = 120;

pub(super) fn unix_time_secs(time: SystemTime) -> std::io::Result<u64> {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| std::io::Error::other("system clock is before the Unix epoch"))
}

#[allow(dead_code)]
fn random_auth_id_timestamp() -> std::io::Result<u64> {
    let now = unix_time_secs(crate::clock::now()?)?;
    Ok(rand::rng().random_range(
        now.saturating_sub(AUTH_ID_TIME_WINDOW_SECS)..=now.saturating_add(AUTH_ID_TIME_WINDOW_SECS),
    ))
}

// VMess protocol command types
const COMMAND_TCP: u8 = 1;
const COMMAND_UDP: u8 = 2;
const COMMAND_MUX: u8 = 3; // MUX/XUDP mode

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DataCipher {
    Any,
    Aes128Gcm,
    ChaCha20Poly1305,
    None,
}

impl TryFrom<&str> for DataCipher {
    type Error = std::io::Error;

    fn try_from(name: &str) -> Result<Self, Self::Error> {
        Ok(match name {
            "" | "any" => DataCipher::Any,
            "aes-128-gcm" => DataCipher::Aes128Gcm,
            "chacha20-poly1305" | "chacha20-ietf-poly1305" => DataCipher::ChaCha20Poly1305,
            "none" => DataCipher::None,
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("unsupported VMess cipher: {name}"),
                ));
            }
        })
    }
}

pub struct VmessTcpServerHandler {
    // tunnix: multi-user store registered under the configured UUID
    multi: Option<VmessMulti>,
    data_cipher: DataCipher,
    instruction_key: [u8; 16],
    aead_decrypting_key: CipherDecryptingKey,
    udp_enabled: bool,
    proxy_selector: Arc<ClientProxySelector>,
    live_selector: Option<LiveSelector>,
    resolver: Arc<dyn Resolver>,
    live_resolver: Option<LiveResolver>,
}

impl std::fmt::Debug for VmessTcpServerHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessTcpServerHandler")
            .field("data_cipher", &self.data_cipher)
            .field("udp_enabled", &self.udp_enabled)
            .finish_non_exhaustive()
    }
}

/// Per-user VMess keys, rebuilt when the user store changes.
struct VmessMulti {
    store: Arc<crate::tunnix::UserStore>,
    cache: parking_lot::Mutex<VmessKeyCache>,
}

#[derive(Default)]
struct VmessKeyCache {
    source: Option<Arc<crate::tunnix::users::DerivedIndex>>,
    keys: Arc<Vec<([u8; 16], CipherDecryptingKey, Arc<crate::tunnix::User>)>>,
}

fn vmess_instruction_key(user: &crate::tunnix::User) -> Option<Vec<u8>> {
    let mut bytes = user.uuid_bytes()?.to_vec();
    bytes.extend(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    Some(compute_md5(&bytes).to_vec())
}

impl VmessMulti {
    fn new(store: Arc<crate::tunnix::UserStore>) -> Self {
        Self {
            store,
            cache: parking_lot::Mutex::new(VmessKeyCache::default()),
        }
    }

    fn keys(&self) -> Arc<Vec<([u8; 16], CipherDecryptingKey, Arc<crate::tunnix::User>)>> {
        let index = self.store.derived("vmess-cmd-key", vmess_instruction_key);
        let mut cache = self.cache.lock();
        if cache.source.as_ref().is_some_and(|s| Arc::ptr_eq(s, &index)) {
            return cache.keys.clone();
        }
        let keys: Vec<_> = index
            .list
            .iter()
            .filter_map(|(key, user)| {
                let instruction_key: [u8; 16] = key.as_slice().try_into().ok()?;
                let derived = super::sha2::kdf(&instruction_key, &[b"AES Auth ID Encryption"]);
                let unbound = UnboundCipherKey::new(&AES_128, &derived[0..16]).ok()?;
                Some((instruction_key, CipherDecryptingKey::ecb(unbound).ok()?, user.clone()))
            })
            .collect();
        cache.keys = Arc::new(keys);
        cache.source = Some(index);
        cache.keys.clone()
    }

    /// Finds the user whose auth-ID key decrypts `auth_id` with a valid checksum.
    /// On success `out` holds the decrypted auth ID.
    fn find(
        &self,
        auth_id: &[u8; 16],
        out: &mut [u8; 16],
    ) -> Option<([u8; 16], Arc<crate::tunnix::User>)> {
        for (instruction_key, key, user) in self.keys().iter() {
            out.copy_from_slice(auth_id);
            if key.decrypt(out, DecryptionContext::None).is_err() {
                continue;
            }
            let checksum = super::crc32::crc32c(&out[0..12]);
            if checksum == u32::from_be_bytes(out[12..16].try_into().unwrap()) {
                return Some((*instruction_key, user.clone()));
            }
        }
        None
    }
}

impl VmessTcpServerHandler {
    pub fn new(
        cipher_name: &str,
        user_id: &str,
        udp_enabled: bool,
        proxy_selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
    ) -> std::io::Result<Self> {
        let mut user_id_bytes = parse_uuid(user_id)?;
        user_id_bytes.extend(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
        let instruction_key: [u8; 16] = compute_md5(&user_id_bytes);

        let derived_key = super::sha2::kdf(&instruction_key, &[b"AES Auth ID Encryption"]);
        let unbound_key = UnboundCipherKey::new(&AES_128, &derived_key[0..16]).unwrap();
        let aead_decrypting_key = CipherDecryptingKey::ecb(unbound_key).unwrap();

        Ok(Self {
            multi: crate::tunnix::lookup_store(user_id).map(VmessMulti::new),
            data_cipher: DataCipher::try_from(cipher_name)?,
            aead_decrypting_key,
            instruction_key,
            udp_enabled,
            proxy_selector,
            live_selector: None,
            resolver,
            live_resolver: None,
        })
    }

    pub(crate) fn with_live(
        mut self,
        live_selector: Option<LiveSelector>,
        live_resolver: Option<LiveResolver>,
    ) -> Self {
        self.live_selector = live_selector;
        self.live_resolver = live_resolver;
        self
    }

    fn selector_source(&self) -> SelectorSource {
        match &self.live_selector {
            Some(live) => SelectorSource::Live(live.clone()),
            None => SelectorSource::Static(self.proxy_selector.clone()),
        }
    }

    fn resolver_source(&self) -> ResolverSource {
        match &self.live_resolver {
            Some(live) => ResolverSource::Live(live.clone()),
            None => ResolverSource::Static(self.resolver.clone()),
        }
    }
}

#[async_trait]
impl TcpServerHandler for VmessTcpServerHandler {
    async fn setup_server_stream(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<TcpServerSetupResult> {
        let mut stream_reader = StreamReader::new_with_buffer_size(8192);

        let mut cert_hash = [0u8; 16];
        stream_reader
            .read_slice_into(&mut server_stream, &mut cert_hash)
            .await?;

        // we need to copy it over because if this is an aead request, we need the original
        // bytes for decrypting the header.
        let mut aead_bytes = [0u8; 16];
        aead_bytes.copy_from_slice(&cert_hash);

        let (instruction_key, bound_user) = if let Some(multi) = &self.multi {
            // tunnix: try every user's auth-ID key, like Xray's AuthIDDecoderHolder.
            let (key, user) = multi.find(&cert_hash, &mut aead_bytes).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "AEAD authentication failed: no matching user",
                )
            })?;
            (key, Some((&multi.store, user)))
        } else {
            self.aead_decrypting_key
                .decrypt(&mut aead_bytes, DecryptionContext::None)
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "AEAD auth ID decryption failed",
                    )
                })?;
            let checksum = super::crc32::crc32c(&aead_bytes[0..12]);
            let expected_checksum = u32::from_be_bytes(aead_bytes[12..16].try_into().unwrap());

            if checksum != expected_checksum {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "AEAD authentication failed: checksum mismatch",
                ));
            }
            (self.instruction_key, None)
        };

        let time_secs = u64::from_be_bytes(aead_bytes[0..8].try_into().unwrap());
        super::replay::admit(instruction_key, cert_hash, time_secs)?;
        if let Some((store, user)) = bound_user {
            crate::tunnix::bind_user(store, &user)?;
        }

        let mut encrypted_payload_length = [0u8; 18];
        stream_reader
            .read_slice_into(&mut server_stream, &mut encrypted_payload_length)
            .await?;

        let mut nonce = [0u8; 8];
        stream_reader
            .read_slice_into(&mut server_stream, &mut nonce)
            .await?;

        let header_length_aead_key = super::sha2::kdf(
            &instruction_key,
            &[b"VMess Header AEAD Key_Length", &cert_hash, &nonce],
        );

        let header_length_nonce = super::sha2::kdf(
            &instruction_key,
            &[b"VMess Header AEAD Nonce_Length", &cert_hash, &nonce],
        );

        // TODO: don't unwrap
        let unbound_key = UnboundKey::new(&AES_128_GCM, &header_length_aead_key[0..16]).unwrap();

        let mut opening_key = OpeningKey::new(
            unbound_key,
            SingleUseNonce::new(&header_length_nonce[0..12]),
        );

        if opening_key
            .open_in_place(Aad::from(&cert_hash), &mut encrypted_payload_length)
            .is_err()
        {
            return Err(std::io::Error::other(
                "failed to open encrypted header length",
            ));
        }

        let payload_length = u16::from_be_bytes(encrypted_payload_length[0..2].try_into().unwrap());

        let header_aead_key = super::sha2::kdf(
            &instruction_key,
            &[b"VMess Header AEAD Key", &cert_hash, &nonce],
        );

        let header_nonce = super::sha2::kdf(
            &instruction_key,
            &[b"VMess Header AEAD Nonce", &cert_hash, &nonce],
        );

        let mut encrypted_header = allocate_vec(payload_length as usize + TAG_LEN);

        stream_reader
            .read_slice_into(&mut server_stream, &mut encrypted_header)
            .await?;

        // TODO: don't unwrap
        let unbound_key = UnboundKey::new(&AES_128_GCM, &header_aead_key[0..16]).unwrap();

        let mut opening_key =
            OpeningKey::new(unbound_key, SingleUseNonce::new(&header_nonce[0..12]));

        if opening_key
            .open_in_place(Aad::from(&cert_hash), &mut encrypted_header)
            .is_err()
        {
            return Err(std::io::Error::other("failed to open encrypted header"));
        }

        encrypted_header.truncate(payload_length as usize);
        let mut header_reader = AeadHeaderReader {
            server_stream,
            decrypted_header: encrypted_header,
            cursor: 0,
        };

        let mut fnv_hasher = Fnv1aHasher::new();

        // Read fixed 38-byte header first
        let mut fixed_header = [0u8; 38];
        header_reader.read_slice_into(&mut fixed_header)?;
        fnv_hasher.write(&fixed_header);

        if fixed_header[0] != 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Invalid version {}", fixed_header[0]),
            ));
        }

        let command = fixed_header[37];

        log::debug!("VMess command: {}", command);

        // For MUX/XUDP command (0x03), there is NO destination in the VMess header
        // Destinations come in XUDP frames themselves
        let remote_location = if command == COMMAND_MUX {
            // Use a placeholder address for XUDP - actual destinations come from XUDP frames
            log::info!(
                "VMess MUX/XUDP: No destination in VMess header (destinations come in XUDP frames)"
            );
            NetLocation::new(Address::Ipv4(Ipv4Addr::new(0, 0, 0, 0)), 0)
        } else {
            // For TCP/UDP commands, read port (2 bytes) and address
            let mut port_and_addr_type = [0u8; 3];
            header_reader.read_slice_into(&mut port_and_addr_type)?;
            fnv_hasher.write(&port_and_addr_type);

            let port = u16::from_be_bytes(port_and_addr_type[0..2].try_into().unwrap());

            match port_and_addr_type[2] {
                1 => {
                    // 4 byte ipv4 address
                    let mut address_bytes = [0u8; 4];
                    header_reader.read_slice_into(&mut address_bytes)?;
                    fnv_hasher.write(&address_bytes);

                    let v4addr = Ipv4Addr::new(
                        address_bytes[0],
                        address_bytes[1],
                        address_bytes[2],
                        address_bytes[3],
                    );
                    NetLocation::new(Address::Ipv4(v4addr), port)
                }
                2 => {
                    // domain name
                    let mut domain_name_len = [0u8; 1];
                    header_reader.read_slice_into(&mut domain_name_len)?;
                    fnv_hasher.write(&domain_name_len);

                    let mut domain_name_bytes = allocate_vec(domain_name_len[0] as usize);
                    header_reader.read_slice_into(&mut domain_name_bytes)?;
                    fnv_hasher.write(&domain_name_bytes);

                    let address_str = match std::str::from_utf8(&domain_name_bytes) {
                        Ok(s) => s,
                        Err(e) => {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                format!("Failed to decode address: {e}"),
                            ));
                        }
                    };

                    // Although this is supposed to be a hostname, some clients will pass
                    // ipv4 and ipv6 addresses as well, so parse it rather than directly
                    // using Address:Hostname enum.
                    NetLocation::new(Address::from(address_str)?, port)
                }
                3 => {
                    // 16 byte ipv6 address
                    let mut address_bytes = [0u8; 16];
                    header_reader.read_slice_into(&mut address_bytes)?;
                    fnv_hasher.write(&address_bytes);

                    let v6addr = Ipv6Addr::new(
                        u16::from_be_bytes(address_bytes[0..2].try_into().unwrap()),
                        u16::from_be_bytes(address_bytes[2..4].try_into().unwrap()),
                        u16::from_be_bytes(address_bytes[4..6].try_into().unwrap()),
                        u16::from_be_bytes(address_bytes[6..8].try_into().unwrap()),
                        u16::from_be_bytes(address_bytes[8..10].try_into().unwrap()),
                        u16::from_be_bytes(address_bytes[10..12].try_into().unwrap()),
                        u16::from_be_bytes(address_bytes[12..14].try_into().unwrap()),
                        u16::from_be_bytes(address_bytes[14..16].try_into().unwrap()),
                    );

                    NetLocation::new(Address::Ipv6(v6addr), port)
                }
                invalid_type => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("Invalid address type: {invalid_type}"),
                    ));
                }
            }
        };

        let margin_len: u8 = fixed_header[35] >> 4;
        log::debug!("VMess margin_len: {}, command: {}", margin_len, command);
        if margin_len > 0 {
            let mut margin_bytes = allocate_vec(margin_len as usize).into_boxed_slice();
            header_reader.read_slice_into(&mut margin_bytes)?;
            fnv_hasher.write(&margin_bytes);
        }

        let mut check_bytes = [0u8; 4];
        header_reader.read_slice_into(&mut check_bytes)?;

        let expected_check_value = u32::from_be_bytes(check_bytes[0..4].try_into().unwrap());
        let actual_check_value = fnv_hasher.finish();
        if expected_check_value != actual_check_value {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Bad VMess header checksum",
            ));
        }

        let server_stream = header_reader.into_stream();

        let data_encryption_iv: &[u8] = &fixed_header[1..17];
        let data_encryption_key: &[u8] = &fixed_header[17..33];
        let response_authentication_v = fixed_header[33];
        let option = fixed_header[34];

        let chunked = option & 0x01 == 0x01;

        if option & 0x10 == 0x10 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Auth length option is not supported",
            ));
        }

        let enable_chunk_masking = option & 0x04 == 0x04;
        let enable_global_padding = option & 0x08 == 0x08;

        if enable_global_padding && !enable_chunk_masking {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Global padding cannot be enabled without chunk masking",
            ));
        }

        // the developer docs have incorrect values for the data type,
        // see headers.pb.go in v2ray-core for the correct values.
        let requested_data_cipher = match fixed_header[35] & 0b1111 {
            1 => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Unsupported aes-128-cfb data cipher requested",
                ));
            }
            3 => DataCipher::Aes128Gcm,
            4 => DataCipher::ChaCha20Poly1305,
            5 => DataCipher::None,
            unknown_cipher_type => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("Unknown requested cipher: {unknown_cipher_type}"),
                ));
            }
        };

        if !chunked {
            // sing-box VMess "security": "zero" (and "auto" over TLS) clears OptionChunkStream (0x01)
            // when cipher is None, sending raw unchunked payload bytes after the AEAD header.
            if requested_data_cipher != DataCipher::None || option != 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Standard format data stream was not requested",
                ));
            }
            if command != COMMAND_TCP {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Unchunked VMess stream is only supported for TCP",
                ));
            }
        }

        if self.data_cipher != DataCipher::Any && requested_data_cipher != self.data_cipher {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "Server only allows {:?} but client requested {:?}",
                    self.data_cipher, requested_data_cipher
                ),
            ));
        }

        let response_header: [u8; 4] = [
            response_authentication_v,
            0, // option
            0, // command
            0, // command length
        ];

        // AEAD mode only - use SHA256 for response header keys
        let mut truncated_iv = [0u8; 16];
        let mut truncated_key = [0u8; 16];
        truncated_iv.copy_from_slice(&super::sha2::compute_sha256(data_encryption_iv)[0..16]);
        truncated_key.copy_from_slice(&super::sha2::compute_sha256(data_encryption_key)[0..16]);
        let response_header_iv = truncated_iv;
        let response_header_key = truncated_key;

        let unbound_keys = match requested_data_cipher {
            // TODO: stop unwrapping
            DataCipher::Aes128Gcm => {
                // key is 16 bytes
                Some((
                    UnboundKey::new(&AES_128_GCM, data_encryption_key).unwrap(),
                    UnboundKey::new(&AES_128_GCM, &response_header_key).unwrap(),
                ))
            }
            DataCipher::ChaCha20Poly1305 => {
                // key is 32 bytes
                Some((
                    UnboundKey::new(&CHACHA20_POLY1305, &create_chacha_key(data_encryption_key))
                        .unwrap(),
                    UnboundKey::new(&CHACHA20_POLY1305, &create_chacha_key(&response_header_key))
                        .unwrap(),
                ))
            }
            DataCipher::None => None,
            DataCipher::Any => unreachable!(),
        };

        let data_keys = if let Some((unbound_opening_key, unbound_sealing_key)) = unbound_keys {
            let opening_key = OpeningKey::new(
                unbound_opening_key,
                VmessNonceSequence::new(data_encryption_iv),
            );
            let sealing_key = SealingKey::new(
                unbound_sealing_key,
                VmessNonceSequence::new(&response_header_iv),
            );
            Some((opening_key, sealing_key))
        } else {
            None
        };

        let (read_length_shake_reader, write_length_shake_reader) = if enable_chunk_masking {
            let mut request_hasher = Shake128::default();
            request_hasher.update(data_encryption_iv);
            let request_reader = request_hasher.finalize_xof();

            let mut response_hasher = Shake128::default();
            response_hasher.update(&response_header_iv);
            let response_reader = response_hasher.finalize_xof();

            (Some(request_reader), Some(response_reader))
        } else {
            (None, None)
        };

        // store the response header as prefix bytes to read when we are streaming.
        // writing the response header immediately without reading causes Surge to fail with
        // "Got short header" error.
        // AEAD mode only
        let response_header_length_aead_key =
            super::sha2::kdf(&response_header_key, &[b"AEAD Resp Header Len Key"]);
        let response_header_length_nonce =
            super::sha2::kdf(&response_header_iv, &[b"AEAD Resp Header Len IV"]);

        let mut encrypted_response_header = [0u8; 2 + TAG_LEN + 4 + TAG_LEN];

        // we know the size of response_header already.
        encrypted_response_header[1] = 4;

        // TODO: don't unwrap
        let unbound_key =
            UnboundKey::new(&AES_128_GCM, &response_header_length_aead_key[0..16]).unwrap();
        let mut sealing_key = SealingKey::new(
            unbound_key,
            SingleUseNonce::new(&response_header_length_nonce[0..12]),
        );
        let tag = sealing_key
            .seal_in_place_separate_tag(Aad::empty(), &mut encrypted_response_header[0..2])
            .unwrap();
        encrypted_response_header[2..2 + TAG_LEN].copy_from_slice(tag.as_ref());

        let response_header_aead_key =
            super::sha2::kdf(&response_header_key, &[b"AEAD Resp Header Key"]);
        let response_header_nonce =
            super::sha2::kdf(&response_header_iv, &[b"AEAD Resp Header IV"]);
        let unbound_key = UnboundKey::new(&AES_128_GCM, &response_header_aead_key[0..16]).unwrap();
        let mut sealing_key = SealingKey::new(
            unbound_key,
            SingleUseNonce::new(&response_header_nonce[0..12]),
        );

        encrypted_response_header[2 + TAG_LEN..2 + TAG_LEN + 4].copy_from_slice(&response_header);

        let tag = sealing_key
            .seal_in_place_separate_tag(
                Aad::empty(),
                &mut encrypted_response_header[2 + TAG_LEN..2 + TAG_LEN + 4],
            )
            .unwrap();
        encrypted_response_header[2 + TAG_LEN + 4..].copy_from_slice(tag.as_ref());

        let prefix_bytes = BytesMut::from(&encrypted_response_header[..]);

        match command {
            COMMAND_TCP => {
                // Check for h2mux magic destination
                if let Address::Hostname(host) = remote_location.address()
                    && host == MUX_DESTINATION_HOST
                    && remote_location.port() == MUX_DESTINATION_PORT
                {
                    // Create VMess stream with response header for h2mux
                    let mut vmess_stream = VmessStream::new(
                        server_stream,
                        false,
                        data_keys,
                        read_length_shake_reader,
                        write_length_shake_reader,
                        enable_global_padding,
                        Some(prefix_bytes),
                        None,
                    );

                    let unparsed_data = stream_reader.unparsed_data();
                    if !unparsed_data.is_empty() {
                        vmess_stream.feed_initial_read_data(unparsed_data)?;
                    }

                    let proxy_selector = self.selector_source();
                    let resolver = self.resolver_source();
                    let udp_enabled = self.udp_enabled;

                    return Ok(TcpServerSetupResult::Session(Box::pin(async move {
                        if let Err(e) = handle_h2mux_session_live(
                            Box::new(vmess_stream),
                            None, // initial data already fed to vmess_stream
                            udp_enabled,
                            proxy_selector,
                            resolver,
                        )
                        .await
                        {
                            log::debug!("VMess h2mux session ended: {}", e);
                        }
                    })));
                }

                if !chunked {
                    let wrapped: Box<dyn AsyncStream> =
                        match stream_reader.unparsed_data_owned() {
                            Some(unparsed) => Box::new(PrependStream::new(server_stream, Some(unparsed))),
                            None => server_stream,
                        };
                    let stream = Box::new(VmessZeroStream::new(wrapped, prefix_bytes));
                    if let Address::Hostname(host) = remote_location.address()
                        && host == MUX_DESTINATION_HOST
                        && remote_location.port() == MUX_DESTINATION_PORT
                    {
                        let proxy_selector = self.selector_source();
                        let resolver = self.resolver_source();
                        let udp_enabled = self.udp_enabled;
                        return Ok(TcpServerSetupResult::Session(Box::pin(async move {
                            if let Err(e) = handle_h2mux_session_live(
                                stream,
                                None,
                                udp_enabled,
                                proxy_selector,
                                resolver,
                            )
                            .await
                            {
                                log::debug!("VMess h2mux session ended: {}", e);
                            }
                        })));
                    }
                    return Ok(TcpServerSetupResult::TcpForward {
                        remote_location,
                        stream,
                        need_initial_flush: false,
                        connection_success_response: None,
                        connection_failure_response: None,
                        initial_remote_data: None,
                        proxy_selector: self.proxy_selector.clone(),
                    });
                }

                let mut vmess_stream = VmessStream::new(
                    server_stream,
                    false, // is_udp = false
                    data_keys,
                    read_length_shake_reader,
                    write_length_shake_reader,
                    enable_global_padding,
                    Some(prefix_bytes),
                    None,
                );

                let unparsed_data = stream_reader.unparsed_data();
                if !unparsed_data.is_empty() {
                    vmess_stream.feed_initial_read_data(unparsed_data)?;
                }

                let server_stream = Box::new(vmess_stream);

                Ok(TcpServerSetupResult::TcpForward {
                    remote_location,
                    stream: server_stream,
                    // Wait until there is data to send the response header.
                    need_initial_flush: false,
                    connection_success_response: None,
                    connection_failure_response: None,
                    initial_remote_data: None,
                    proxy_selector: self.proxy_selector.clone(),
                })
            }
            COMMAND_UDP => {
                if !self.udp_enabled {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "UDP not enabled",
                    ));
                }

                let mut vmess_stream = VmessStream::new(
                    server_stream,
                    true, // is_udp = true
                    data_keys,
                    read_length_shake_reader,
                    write_length_shake_reader,
                    enable_global_padding,
                    Some(prefix_bytes),
                    None,
                );

                let unparsed_data = stream_reader.unparsed_data();
                if !unparsed_data.is_empty() {
                    vmess_stream.feed_initial_read_data(unparsed_data)?;
                }

                let server_stream = Box::new(vmess_stream);

                Ok(TcpServerSetupResult::BidirectionalUdp {
                    remote_location,
                    stream: server_stream,
                    need_initial_flush: false,
                    proxy_selector: self.proxy_selector.clone(),
                })
            }
            COMMAND_MUX => {
                if !self.udp_enabled {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "MUX/XUDP requires UDP to be enabled",
                    ));
                }

                // For XUDP mode, use is_udp=false since XUDP wraps the stream
                let mut vmess_stream = VmessStream::new(
                    server_stream,
                    false, // XUDP handles UDP multiplexing, VmessStream sees it as TCP-like
                    data_keys,
                    read_length_shake_reader,
                    write_length_shake_reader,
                    enable_global_padding,
                    Some(prefix_bytes),
                    None,
                );

                let unparsed_data = stream_reader.unparsed_data();
                if !unparsed_data.is_empty() {
                    vmess_stream.feed_initial_read_data(unparsed_data)?;
                }

                // Wrap VmessStream with XudpMessageStream for session multiplexing
                let xudp_stream = XudpMessageStream::new(Box::new(vmess_stream))
                    .with_legacy_resolution(!self.proxy_selector.fake_dns_enabled());

                // No unparsed data to feed since VmessStream already consumed it
                // (XUDP framing starts after VMess header)

                Ok(TcpServerSetupResult::SessionBasedUdp {
                    stream: Box::new(xudp_stream),
                    need_initial_flush: false,
                    proxy_selector: self.selector_source(),
                })
            }
            unknown_protocol_type => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Unknown requested protocol: {unknown_protocol_type}"),
            )),
        }
    }
}

/// Unchunked VMess "zero" cipher stream: lazily writes the AEAD response header before raw bytes.
struct VmessZeroStream {
    inner: Box<dyn AsyncStream>,
    pending_prefix: Option<BytesMut>,
    prefix_offset: usize,
}

impl VmessZeroStream {
    fn new(inner: Box<dyn AsyncStream>, prefix: BytesMut) -> Self {
        Self {
            inner,
            pending_prefix: if prefix.is_empty() { None } else { Some(prefix) },
            prefix_offset: 0,
        }
    }

    fn poll_flush_prefix(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while let Some(prefix) = self.pending_prefix.as_ref() {
            if self.prefix_offset >= prefix.len() {
                self.pending_prefix = None;
                self.prefix_offset = 0;
                break;
            }
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &prefix[self.prefix_offset..]))?;
            if n == 0 {
                return Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::WriteZero)));
            }
            self.prefix_offset += n;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for VmessZeroStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for VmessZeroStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        ready!(self.poll_flush_prefix(cx))?;
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        ready!(self.poll_flush_prefix(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        ready!(self.poll_flush_prefix(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncPing for VmessZeroStream {
    fn supports_ping(&self) -> bool {
        self.inner.supports_ping()
    }

    fn poll_write_ping(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<bool>> {
        Pin::new(&mut self.inner).poll_write_ping(cx)
    }
}

impl AsyncStream for VmessZeroStream {
    fn flow(&self) -> Option<&Arc<crate::control::flows::FlowEntry>> {
        self.inner.flow()
    }
    fn local_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.local_addr()
    }
    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.peer_addr()
    }
    fn preferred_write_size(&self) -> Option<std::num::NonZeroUsize> {
        self.inner.preferred_write_size()
    }
}

struct AeadHeaderReader {
    server_stream: Box<dyn AsyncStream>,
    decrypted_header: Vec<u8>,
    cursor: usize,
}

impl AeadHeaderReader {
    fn read_slice_into(&mut self, data: &mut [u8]) -> std::io::Result<()> {
        let len = data.len();
        let chunk = self
            .decrypted_header
            .get(self.cursor..)
            .and_then(|remaining| remaining.get(..len))
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "truncated VMess header")
            })?;
        data.copy_from_slice(chunk);
        self.cursor += len;
        Ok(())
    }

    fn into_stream(self) -> Box<dyn AsyncStream> {
        self.server_stream
    }
}

#[cfg(test)]
mod header_tests {
    use super::*;

    #[tokio::test]
    async fn corrected_clock_drives_generation_and_preserves_replay_high_water() {
        const CHILD: &str = "SHOES_VMESS_CLOCK_CHILD";
        if std::env::var_os(CHILD).is_none() {
            shoes_test_support::isolated::run_isolated(
                "vmess::vmess_handler::header_tests::corrected_clock_drives_generation_and_preserves_replay_high_water",
                CHILD,
                "1",
            );
            return;
        }
        let raw = unix_time_secs(SystemTime::now()).unwrap();
        let _first = crate::clock::test_offset(600_000_000);
        let identity = rand::random();
        let auth_id = rand::random();
        super::super::replay::admit(identity, auth_id, raw + 600).unwrap();
        assert!(super::super::replay::admit(identity, auth_id, raw + 600).is_err());
        let _forward = crate::clock::test_offset(1_200_000_000);
        assert!(super::super::replay::admit(identity, rand::random(), 0).is_err());
        let _backward = crate::clock::test_offset(600_000_000);
        let error = super::super::replay::admit(identity, rand::random(), raw + 600).unwrap_err();
        assert!(error.to_string().contains("clock rollback"));
        let _recovered = crate::clock::test_offset(1_200_000_000);
        let timestamp = crate::clock::unix_seconds().unwrap();
        let auth_id = rand::random();
        super::super::replay::admit(identity, auth_id, timestamp).unwrap();
        assert!(super::super::replay::admit(identity, auth_id, timestamp).is_err());
    }

    #[test]
    fn configured_ciphers_share_one_fallible_parser() {
        for (name, cipher) in [
            ("", DataCipher::Any),
            ("any", DataCipher::Any),
            ("none", DataCipher::None),
            ("aes-128-gcm", DataCipher::Aes128Gcm),
            ("chacha20-poly1305", DataCipher::ChaCha20Poly1305),
            ("chacha20-ietf-poly1305", DataCipher::ChaCha20Poly1305),
        ] {
            assert_eq!(DataCipher::try_from(name).unwrap(), cipher);
        }
        let uuid = crate::uuid_util::generate_uuid();
        for name in ["auto", "AES-128-GCM", "unsupported"] {
            let expected = format!("unsupported VMess cipher: {name}");
            let server = VmessTcpServerHandler::new(
                name,
                &uuid,
                false,
                Arc::new(ClientProxySelector::new(vec![])),
                Arc::new(crate::resolver::NativeResolver::new()),
            );
            for error in [DataCipher::try_from(name).unwrap_err(), server.unwrap_err()] {
                assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
                assert_eq!(error.to_string(), expected);
            }
        }
    }

    #[tokio::test]
    async fn replay_protection_survives_handler_recreation() {
        let uuid = crate::uuid_util::generate_uuid();
        let mut user_id_bytes = parse_uuid(&uuid).unwrap();
        user_id_bytes.extend(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
        let instruction_key: [u8; 16] = compute_md5(&user_id_bytes);
        let derived_key = super::super::sha2::kdf(&instruction_key, &[b"AES Auth ID Encryption"]);
        let unbound_key = UnboundCipherKey::new(&AES_128, &derived_key[0..16]).unwrap();
        let aead_encrypting_key = CipherEncryptingKey::ecb(unbound_key).unwrap();
        let make_auth_id = |valid_checksum: bool, timestamp: u64| {
            let mut id = [0; 16];
            id[..8].copy_from_slice(&timestamp.to_be_bytes());
            let checksum = super::super::crc32::crc32c(&id[..12]) ^ u32::from(!valid_checksum);
            id[12..].copy_from_slice(&checksum.to_be_bytes());
            aead_encrypting_key
                .less_safe_encrypt(&mut id, EncryptionContext::None)
                .unwrap();
            id
        };
        let now = unix_time_secs(SystemTime::now()).unwrap();
        for (id, expected) in [
            (make_auth_id(false, now), std::io::ErrorKind::InvalidData),
            (
                make_auth_id(true, now.saturating_sub(121)),
                std::io::ErrorKind::InvalidData,
            ),
            (
                make_auth_id(true, now),
                std::io::ErrorKind::ConnectionAborted,
            ),
            (
                make_auth_id(true, now),
                std::io::ErrorKind::PermissionDenied,
            ),
        ] {
            let handler = VmessTcpServerHandler::new(
                "none",
                &uuid,
                false,
                Arc::new(ClientProxySelector::new(vec![])),
                Arc::new(crate::resolver::NativeResolver::new()),
            )
            .unwrap();
            let (server, mut peer) = tokio::io::duplex(64);
            peer.write_all(&id).await.unwrap();
            drop(peer);
            let error = match handler.setup_server_stream(Box::new(server)).await {
                Err(error) => error,
                Ok(_) => panic!("header unexpectedly accepted"),
            };
            assert_eq!(error.kind(), expected, "{error}");
        }
    }

    #[tokio::test]
    async fn decrypted_header_reads_are_bounded_and_non_consuming_on_error() {
        for len in [0, 1, 16, 37, 38] {
            let (stream, _) = tokio::io::duplex(1);
            let mut reader = AeadHeaderReader {
                server_stream: Box::new(stream),
                decrypted_header: vec![7; len],
                cursor: 0,
            };
            assert_eq!(reader.read_slice_into(&mut [0; 38]).is_ok(), len == 38);
            if len < 38 {
                assert_eq!(reader.cursor, 0);
                reader.read_slice_into(&mut vec![0; len]).unwrap();
            }
            reader.read_slice_into(&mut []).unwrap();
            assert_eq!(
                reader.read_slice_into(&mut [0]).unwrap_err().kind(),
                std::io::ErrorKind::UnexpectedEof
            );
        }
    }

    #[test]
    fn clock_before_epoch_is_an_error() {
        assert!(
            unix_time_secs(SystemTime::UNIX_EPOCH - std::time::Duration::from_secs(1)).is_err()
        );
        assert_eq!(unix_time_secs(SystemTime::UNIX_EPOCH).unwrap(), 0);
    }

    #[tokio::test]
    async fn replay_rejected_before_device_limit_admission() {
        let placeholder = crate::uuid_util::generate_uuid();
        let user_uuid = "11111111-1111-4111-8111-111111111111";
        let store = crate::tunnix::UserStore::new("vmess-replay-order");
        store.sync(&[crate::tunnix::UserSpec {
            uid: 42,
            uuid: user_uuid.into(),
            speed_limit: 0,
            device_limit: 1,
        }]);
        let _reg = crate::tunnix::register_store(&placeholder, store.clone());

        let mut user_id_bytes = parse_uuid(user_uuid).unwrap();
        user_id_bytes.extend(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
        let instruction_key: [u8; 16] = compute_md5(&user_id_bytes);
        let derived_key = super::super::sha2::kdf(&instruction_key, &[b"AES Auth ID Encryption"]);
        let unbound_key = UnboundCipherKey::new(&AES_128, &derived_key[0..16]).unwrap();
        let aead_encrypting_key = CipherEncryptingKey::ecb(unbound_key).unwrap();

        let now = unix_time_secs(SystemTime::now()).unwrap();
        let mut auth_id = [0u8; 16];
        auth_id[..8].copy_from_slice(&now.to_be_bytes());
        let checksum = super::super::crc32::crc32c(&auth_id[..12]);
        auth_id[12..].copy_from_slice(&checksum.to_be_bytes());
        aead_encrypting_key
            .less_safe_encrypt(&mut auth_id, EncryptionContext::None)
            .unwrap();

        let handler = VmessTcpServerHandler::new(
            "none",
            &placeholder,
            false,
            Arc::new(ClientProxySelector::new(vec![])),
            Arc::new(crate::resolver::NativeResolver::new()),
        )
        .unwrap();

        // First connection from IP1: admitted into device_limit=1, then fails EOF after auth_id.
        let (s1, mut p1) = tokio::io::duplex(64);
        p1.write_all(&auth_id).await.unwrap();
        drop(p1);
        let m1 = crate::tunnix::ConnMeter::new(Some("10.0.0.1:1001".parse().unwrap()));
        let err1 = crate::tunnix::meter::scope(m1, handler.setup_server_stream(Box::new(s1)))
            .await
            .err()
            .expect("missing payload length should fail");
        assert_ne!(err1.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(store.take_online()[&42], vec!["10.0.0.1".to_string()]);

        // Increase device_limit to 2 to verify replay NEVER calls admit() on IP2.
        store.sync(&[crate::tunnix::UserSpec {
            uid: 42,
            uuid: user_uuid.into(),
            speed_limit: 0,
            device_limit: 2,
        }]);
        let (s2, mut p2) = tokio::io::duplex(64);
        p2.write_all(&auth_id).await.unwrap();
        drop(p2);
        let m2 = crate::tunnix::ConnMeter::new(Some("10.0.0.2:1002".parse().unwrap()));
        let err2 = crate::tunnix::meter::scope(m2, handler.setup_server_stream(Box::new(s2)))
            .await
            .err()
            .expect("replayed auth_id must be rejected");
        assert_eq!(err2.kind(), std::io::ErrorKind::PermissionDenied, "{err2}");
        assert!(err2.to_string().contains("replay"), "{err2}");
        assert!(store.take_online().is_empty(), "replay must not admit IP2");

        // Also confirm with device_limit=1 that replay fails with replay error (not device limit).
        store.sync(&[crate::tunnix::UserSpec {
            uid: 42,
            uuid: user_uuid.into(),
            speed_limit: 0,
            device_limit: 1,
        }]);
        let (s3, mut p3) = tokio::io::duplex(64);
        p3.write_all(&auth_id).await.unwrap();
        drop(p3);
        let m3 = crate::tunnix::ConnMeter::new(Some("10.0.0.3:1003".parse().unwrap()));
        let err3 = crate::tunnix::meter::scope(m3, handler.setup_server_stream(Box::new(s3)))
            .await
            .err()
            .expect("replayed auth_id must be rejected before device_limit");
        assert_eq!(err3.kind(), std::io::ErrorKind::PermissionDenied, "{err3}");
        assert!(err3.to_string().contains("replay"), "{err3}");
        assert!(store.take_online().is_empty());

        crate::tunnix::unregister_store_if_same(&placeholder, &store);
    }

    #[tokio::test]
    async fn zero_stream_prepends_response_header_and_forwards_unchunked_bytes() {
        use tokio::io::AsyncReadExt;

        let (client, server) = tokio::io::duplex(256);
        let prepend = Box::new(PrependStream::new(server, Some(b"hello ".to_vec().into_boxed_slice())));
        let mut zero = VmessZeroStream::new(prepend, BytesMut::from(&b"HDR:"[..]));
        let (mut cr, mut cw) = tokio::io::split(client);
        cw.write_all(b"world").await.unwrap();
        cw.shutdown().await.unwrap();

        let mut req = String::new();
        zero.read_to_string(&mut req).await.unwrap();
        assert_eq!(req, "hello world");

        zero.write_all(b"HTTP/1.1 200 OK").await.unwrap();
        zero.shutdown().await.unwrap();
        let mut resp = Vec::new();
        cr.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"HDR:HTTP/1.1 200 OK");
    }
}
