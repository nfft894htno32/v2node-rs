use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::SystemTime;

use async_trait::async_trait;
use aws_lc_rs::aead::{
    AES_128_GCM, Aad, BoundKey, CHACHA20_POLY1305, OpeningKey, SealingKey, UnboundKey,
};
use aws_lc_rs::cipher::{
    AES_128, DecryptingKey as CipherDecryptingKey, DecryptionContext,
    EncryptingKey as CipherEncryptingKey, EncryptionContext, UnboundCipherKey,
};
use bytes::BytesMut;
use rand::RngExt;
use shake::Shake128;
use shake::digest::{ExtendableOutput, Update};
use tokio::io::AsyncWriteExt;

use super::fnv1a::Fnv1aHasher;
use super::md5::{compute_md5, create_chacha_key};
use super::nonce::{SingleUseNonce, VmessNonceSequence};
use super::vmess_stream::{ReadHeaderInfo, VmessStream};
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use crate::address::{Address, NetLocation, ResolvedLocation};
use crate::async_stream::{AsyncMessageStream, AsyncPing, AsyncStream};
use crate::client_proxy_selector::{
    ClientProxySelector, LiveResolver, LiveSelector, ResolverSource, SelectorSource,
};
use crate::h2mux::{MUX_DESTINATION_HOST, MUX_DESTINATION_PORT, handle_h2mux_session_live};
use crate::prepend_stream::PrependStream;
use crate::resolver::Resolver;
use crate::stream_reader::StreamReader;
use crate::tcp::tcp_handler::{
    TcpClientHandler, TcpClientSetupResult, TcpServerHandler, TcpServerSetupResult,
};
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

type VmessMultiKey = ([u8; 16], CipherDecryptingKey, Arc<crate::tunnix::User>);

#[derive(Default)]
struct VmessKeyCache {
    source: Option<Arc<crate::tunnix::users::DerivedIndex>>,
    keys: Arc<Vec<VmessMultiKey>>,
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

    fn keys(&self) -> Arc<Vec<VmessMultiKey>> {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientDataCipher {
    Aes128Gcm,
    ChaCha20Poly1305,
    None,
    Zero,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ZeroClientReadState {
    ReadHeaderLen,
    ReadHeaderContent(usize),
    Done,
    Failed,
}

/// Client-side unchunked VMess "zero" stream: decrypts and validates the AEAD response
/// header on the first read, then forwards raw unchunked bytes in both directions.
struct VmessZeroClientStream {
    inner: Box<dyn AsyncStream>,
    header_info: Option<ReadHeaderInfo>,
    read_state: ZeroClientReadState,
    header_buf: Vec<u8>,
}

impl VmessZeroClientStream {
    fn new(inner: Box<dyn AsyncStream>, header_info: ReadHeaderInfo) -> Self {
        Self {
            inner,
            header_info: Some(header_info),
            read_state: ZeroClientReadState::ReadHeaderLen,
            header_buf: Vec::with_capacity(2 + TAG_LEN),
        }
    }

    fn poll_verify_response_header(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<bool>> {
        loop {
            let needed = match self.read_state {
                ZeroClientReadState::Done => return Poll::Ready(Ok(true)),
                ZeroClientReadState::Failed => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "VMess response header verification previously failed",
                    )));
                }
                ZeroClientReadState::ReadHeaderLen => 2 + TAG_LEN,
                ZeroClientReadState::ReadHeaderContent(content_len) => content_len + TAG_LEN,
            };

            while self.header_buf.len() < needed {
                let remaining = needed - self.header_buf.len();
                let mut tmp = [0u8; 512];
                let to_read = remaining.min(tmp.len());
                let mut rbuf = ReadBuf::new(&mut tmp[..to_read]);
                ready!(Pin::new(&mut self.inner).poll_read(cx, &mut rbuf))?;
                let n = rbuf.filled().len();
                if n == 0 {
                    if self.read_state == ZeroClientReadState::ReadHeaderLen
                        && self.header_buf.is_empty()
                    {
                        self.read_state = ZeroClientReadState::Done;
                        self.header_info = None;
                        return Poll::Ready(Ok(false));
                    }
                    self.read_state = ZeroClientReadState::Failed;
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "truncated VMess AEAD response header",
                    )));
                }
                self.header_buf.extend_from_slice(rbuf.filled());
            }

            let Some(info) = self.header_info.as_ref() else {
                self.read_state = ZeroClientReadState::Failed;
                return Poll::Ready(Err(std::io::Error::other(
                    "missing VMess response header info",
                )));
            };

            match self.read_state {
                ZeroClientReadState::ReadHeaderLen => {
                    let len_key = super::sha2::kdf(
                        &info.response_header_key[..],
                        &[b"AEAD Resp Header Len Key"],
                    );
                    let len_nonce = super::sha2::kdf(
                        &info.response_header_iv[..],
                        &[b"AEAD Resp Header Len IV"],
                    );
                    let unbound = UnboundKey::new(&AES_128_GCM, &len_key[0..16])
                        .map_err(|_| std::io::Error::other("AES-128-GCM key init failed"))?;
                    let mut opener =
                        OpeningKey::new(unbound, SingleUseNonce::new(&len_nonce[0..12]));
                    if opener
                        .open_in_place(Aad::empty(), &mut self.header_buf[..2 + TAG_LEN])
                        .is_err()
                    {
                        self.read_state = ZeroClientReadState::Failed;
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "failed to open encrypted response header length",
                        )));
                    }
                    let content_len =
                        u16::from_be_bytes([self.header_buf[0], self.header_buf[1]]) as usize;
                    if content_len < 4 {
                        self.read_state = ZeroClientReadState::Failed;
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("VMess response header too short: {content_len}"),
                        )));
                    }
                    self.header_buf.clear();
                    self.read_state = ZeroClientReadState::ReadHeaderContent(content_len);
                }
                ZeroClientReadState::ReadHeaderContent(content_len) => {
                    let hdr_key = super::sha2::kdf(
                        &info.response_header_key[..],
                        &[b"AEAD Resp Header Key"],
                    );
                    let hdr_nonce = super::sha2::kdf(
                        &info.response_header_iv[..],
                        &[b"AEAD Resp Header IV"],
                    );
                    let unbound = UnboundKey::new(&AES_128_GCM, &hdr_key[0..16])
                        .map_err(|_| std::io::Error::other("AES-128-GCM key init failed"))?;
                    let mut opener =
                        OpeningKey::new(unbound, SingleUseNonce::new(&hdr_nonce[0..12]));
                    if opener
                        .open_in_place(Aad::empty(), &mut self.header_buf[..content_len + TAG_LEN])
                        .is_err()
                    {
                        self.read_state = ZeroClientReadState::Failed;
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "failed to open encrypted response header",
                        )));
                    }
                    let expected_v = info.response_authentication_v;
                    let actual_v = self.header_buf[0];
                    if actual_v != expected_v {
                        self.read_state = ZeroClientReadState::Failed;
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!(
                                "Invalid response auth value, expected {expected_v}, got {actual_v}"
                            ),
                        )));
                    }
                    self.header_buf.clear();
                    self.header_buf.shrink_to_fit();
                    self.header_info = None;
                    self.read_state = ZeroClientReadState::Done;
                    return Poll::Ready(Ok(true));
                }
                ZeroClientReadState::Done | ZeroClientReadState::Failed => unreachable!(),
            }
        }
    }
}

impl AsyncRead for VmessZeroClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.read_state != ZeroClientReadState::Done {
            let has_more = ready!(self.poll_verify_response_header(cx))?;
            if !has_more {
                return Poll::Ready(Ok(()));
            }
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for VmessZeroClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncPing for VmessZeroClientStream {
    fn supports_ping(&self) -> bool {
        self.inner.supports_ping()
    }

    fn poll_write_ping(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<bool>> {
        Pin::new(&mut self.inner).poll_write_ping(cx)
    }
}

impl AsyncStream for VmessZeroClientStream {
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

struct VmessClientSession {
    data_encryption_iv: [u8; 16],
    data_encryption_key: [u8; 16],
    response_header_iv: [u8; 16],
    response_header_key: [u8; 16],
    response_authentication_v: u8,
    use_chunk_masking: bool,
    use_global_padding: bool,
    is_zero_tcp: bool,
}

/// VMess AEAD outbound client handler (TCP and UDP).
pub struct VmessTcpClientHandler {
    instruction_key: [u8; 16],
    aead_encrypting_key: CipherEncryptingKey,
    data_cipher: ClientDataCipher,
    udp_enabled: bool,
}

impl std::fmt::Debug for VmessTcpClientHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessTcpClientHandler")
            .field("data_cipher", &self.data_cipher)
            .field("udp_enabled", &self.udp_enabled)
            .finish_non_exhaustive()
    }
}

impl VmessTcpClientHandler {
    pub fn new(cipher_name: &str, user_id: &str, udp_enabled: bool) -> std::io::Result<Self> {
        let data_cipher = match cipher_name.trim().to_ascii_lowercase().as_str() {
            "" | "auto" | "aes-128-gcm" => ClientDataCipher::Aes128Gcm,
            "chacha20-poly1305" | "chacha20-ietf-poly1305" => ClientDataCipher::ChaCha20Poly1305,
            "none" => ClientDataCipher::None,
            "zero" => ClientDataCipher::Zero,
            other => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("unsupported VMess client cipher: {other}"),
                ));
            }
        };
        let mut user_id_bytes = parse_uuid(user_id)?;
        user_id_bytes.extend(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
        let instruction_key: [u8; 16] = compute_md5(&user_id_bytes);
        let derived_key = super::sha2::kdf(&instruction_key, &[b"AES Auth ID Encryption"]);
        let unbound_key = UnboundCipherKey::new(&AES_128, &derived_key[0..16])
            .map_err(|_| std::io::Error::other("invalid AES-128 key"))?;
        let aead_encrypting_key = CipherEncryptingKey::ecb(unbound_key)
            .map_err(|_| std::io::Error::other("failed to init AES-128-ECB"))?;

        Ok(Self {
            instruction_key,
            aead_encrypting_key,
            data_cipher,
            udp_enabled,
        })
    }

    async fn send_aead_request_header(
        &self,
        client_stream: &mut Box<dyn AsyncStream>,
        location: &NetLocation,
        is_udp: bool,
    ) -> std::io::Result<VmessClientSession> {
        let now = unix_time_secs(crate::clock::now()?)?;
        let mut auth_id = [0u8; 16];
        auth_id[0..8].copy_from_slice(&now.to_be_bytes());
        let rand_pad: [u8; 4] = rand::random();
        auth_id[8..12].copy_from_slice(&rand_pad);
        let crc = super::crc32::crc32c(&auth_id[0..12]);
        auth_id[12..16].copy_from_slice(&crc.to_be_bytes());
        self.aead_encrypting_key
            .less_safe_encrypt(&mut auth_id, EncryptionContext::None)
            .map_err(|_| std::io::Error::other("VMess auth ID encryption failed"))?;

        let data_encryption_iv: [u8; 16] = rand::random();
        let data_encryption_key: [u8; 16] = rand::random();
        let response_authentication_v: u8 = rand::random();
        let margin_len: u8 = rand::random::<u8>() & 0x0f;
        let (cipher_code, option, use_chunk_masking, use_global_padding, is_zero_tcp) =
            match self.data_cipher {
                ClientDataCipher::Aes128Gcm => (3u8, 0x01 | 0x04 | 0x08, true, true, false),
                ClientDataCipher::ChaCha20Poly1305 => (4u8, 0x01 | 0x04 | 0x08, true, true, false),
                ClientDataCipher::None => (5u8, 0x01, false, false, false),
                ClientDataCipher::Zero => {
                    if is_udp {
                        // UDP requires chunk boundaries; fall back to standard "none" chunk framing.
                        (5u8, 0x01, false, false, false)
                    } else {
                        // TCP "zero": unchunked raw stream after AEAD request/response headers.
                        (5u8, 0x00, false, false, true)
                    }
                }
            };
        let command = if is_udp { COMMAND_UDP } else { COMMAND_TCP };

        let mut header = Vec::with_capacity(64 + margin_len as usize);
        header.push(1); // version
        header.extend_from_slice(&data_encryption_iv);
        header.extend_from_slice(&data_encryption_key);
        header.push(response_authentication_v);
        header.push(option);
        header.push((margin_len << 4) | cipher_code);
        header.push(0); // reserved
        header.push(command);
        header.extend_from_slice(&location.port().to_be_bytes());
        match location.address() {
            Address::Ipv4(v4) => {
                header.push(1);
                header.extend_from_slice(&v4.octets());
            }
            Address::Hostname(host) => {
                let bytes = host.as_bytes();
                if bytes.len() > 255 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "VMess hostname exceeds 255 bytes",
                    ));
                }
                header.push(2);
                header.push(bytes.len() as u8);
                header.extend_from_slice(bytes);
            }
            Address::Ipv6(v6) => {
                header.push(3);
                header.extend_from_slice(&v6.octets());
            }
        }
        if margin_len > 0 {
            let mut pad = vec![0u8; margin_len as usize];
            rand::fill(&mut pad[..]);
            header.extend_from_slice(&pad);
        }
        let mut fnv = Fnv1aHasher::new();
        fnv.write(&header);
        header.extend_from_slice(&fnv.finish().to_be_bytes());

        let header_len = u16::try_from(header.len()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "VMess header too large")
        })?;
        let nonce: [u8; 8] = rand::random();

        let len_key = super::sha2::kdf(
            &self.instruction_key,
            &[b"VMess Header AEAD Key_Length", &auth_id, &nonce],
        );
        let len_nonce = super::sha2::kdf(
            &self.instruction_key,
            &[b"VMess Header AEAD Nonce_Length", &auth_id, &nonce],
        );
        let mut enc_len = [0u8; 2 + TAG_LEN];
        enc_len[0..2].copy_from_slice(&header_len.to_be_bytes());
        let unbound = UnboundKey::new(&AES_128_GCM, &len_key[0..16])
            .map_err(|_| std::io::Error::other("AES-128-GCM key init failed"))?;
        let mut sealer = SealingKey::new(unbound, SingleUseNonce::new(&len_nonce[0..12]));
        let tag = sealer
            .seal_in_place_separate_tag(Aad::from(&auth_id), &mut enc_len[0..2])
            .map_err(|_| std::io::Error::other("VMess header length seal failed"))?;
        enc_len[2..2 + TAG_LEN].copy_from_slice(tag.as_ref());

        let hdr_key = super::sha2::kdf(
            &self.instruction_key,
            &[b"VMess Header AEAD Key", &auth_id, &nonce],
        );
        let hdr_nonce = super::sha2::kdf(
            &self.instruction_key,
            &[b"VMess Header AEAD Nonce", &auth_id, &nonce],
        );
        let unbound = UnboundKey::new(&AES_128_GCM, &hdr_key[0..16])
            .map_err(|_| std::io::Error::other("AES-128-GCM key init failed"))?;
        let mut sealer = SealingKey::new(unbound, SingleUseNonce::new(&hdr_nonce[0..12]));
        let tag = sealer
            .seal_in_place_separate_tag(Aad::from(&auth_id), &mut header)
            .map_err(|_| std::io::Error::other("VMess header seal failed"))?;
        header.extend_from_slice(tag.as_ref());

        let mut wire = Vec::with_capacity(16 + enc_len.len() + 8 + header.len());
        wire.extend_from_slice(&auth_id);
        wire.extend_from_slice(&enc_len);
        wire.extend_from_slice(&nonce);
        wire.extend_from_slice(&header);
        client_stream.write_all(&wire).await?;
        client_stream.flush().await?;

        let mut response_header_iv = [0u8; 16];
        let mut response_header_key = [0u8; 16];
        response_header_iv.copy_from_slice(&super::sha2::compute_sha256(&data_encryption_iv)[0..16]);
        response_header_key
            .copy_from_slice(&super::sha2::compute_sha256(&data_encryption_key)[0..16]);

        Ok(VmessClientSession {
            data_encryption_iv,
            data_encryption_key,
            response_header_iv,
            response_header_key,
            response_authentication_v,
            use_chunk_masking,
            use_global_padding,
            is_zero_tcp,
        })
    }

    fn build_chunked_vmess_stream(
        &self,
        client_stream: Box<dyn AsyncStream>,
        session: VmessClientSession,
        is_udp: bool,
    ) -> std::io::Result<VmessStream> {
        let data_keys = match self.data_cipher {
            ClientDataCipher::Aes128Gcm => {
                let opening = OpeningKey::new(
                    UnboundKey::new(&AES_128_GCM, &session.response_header_key)
                        .map_err(|_| std::io::Error::other("AES-128-GCM key init failed"))?,
                    VmessNonceSequence::new(&session.response_header_iv),
                );
                let sealing = SealingKey::new(
                    UnboundKey::new(&AES_128_GCM, &session.data_encryption_key)
                        .map_err(|_| std::io::Error::other("AES-128-GCM key init failed"))?,
                    VmessNonceSequence::new(&session.data_encryption_iv),
                );
                Some((opening, sealing))
            }
            ClientDataCipher::ChaCha20Poly1305 => {
                let opening = OpeningKey::new(
                    UnboundKey::new(
                        &CHACHA20_POLY1305,
                        &create_chacha_key(&session.response_header_key),
                    )
                    .map_err(|_| std::io::Error::other("ChaCha20 key init failed"))?,
                    VmessNonceSequence::new(&session.response_header_iv),
                );
                let sealing = SealingKey::new(
                    UnboundKey::new(
                        &CHACHA20_POLY1305,
                        &create_chacha_key(&session.data_encryption_key),
                    )
                    .map_err(|_| std::io::Error::other("ChaCha20 key init failed"))?,
                    VmessNonceSequence::new(&session.data_encryption_iv),
                );
                Some((opening, sealing))
            }
            ClientDataCipher::None | ClientDataCipher::Zero => None,
        };

        let (read_shake, write_shake) = if session.use_chunk_masking {
            let mut req_shake = Shake128::default();
            req_shake.update(&session.data_encryption_iv);
            let write_shake = req_shake.finalize_xof();

            let mut resp_shake = Shake128::default();
            resp_shake.update(&session.response_header_iv);
            let read_shake = resp_shake.finalize_xof();

            (Some(read_shake), Some(write_shake))
        } else {
            (None, None)
        };

        Ok(VmessStream::new(
            client_stream,
            is_udp,
            data_keys,
            read_shake,
            write_shake,
            session.use_global_padding,
            None,
            Some(ReadHeaderInfo {
                response_header_key: session.response_header_key,
                response_header_iv: session.response_header_iv,
                response_authentication_v: session.response_authentication_v,
            }),
        ))
    }
}

#[async_trait]
impl TcpClientHandler for VmessTcpClientHandler {
    async fn setup_client_tcp_stream(
        &self,
        mut client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        let session = self
            .send_aead_request_header(&mut client_stream, remote_location.location(), false)
            .await?;
        let wrapped: Box<dyn AsyncStream> = if session.is_zero_tcp {
            Box::new(VmessZeroClientStream::new(
                client_stream,
                ReadHeaderInfo {
                    response_header_key: session.response_header_key,
                    response_header_iv: session.response_header_iv,
                    response_authentication_v: session.response_authentication_v,
                },
            ))
        } else {
            Box::new(self.build_chunked_vmess_stream(client_stream, session, false)?)
        };
        Ok(TcpClientSetupResult {
            client_stream: wrapped,
            early_data: None,
        })
    }

    fn supports_udp_over_tcp(&self) -> bool {
        self.udp_enabled
    }

    async fn setup_client_udp_bidirectional(
        &self,
        mut client_stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        if !self.udp_enabled {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "VMess UDP outbound is disabled",
            ));
        }
        let session = self
            .send_aead_request_header(&mut client_stream, target.location(), true)
            .await?;
        let vmess_stream = self.build_chunked_vmess_stream(client_stream, session, true)?;
        Ok(Box::new(vmess_stream))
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

    #[tokio::test]
    async fn vmess_client_aead_roundtrip_tcp_and_udp() {
        use tokio::io::AsyncReadExt;

        let uuid = crate::uuid_util::generate_uuid();
        let target = NetLocation::from_str("example.com:443", None).unwrap();
        for cipher in ["aes-128-gcm", "chacha20-poly1305", "none", "zero"] {
            let (client_io, server_io) = tokio::io::duplex(16 * 1024);
            let client = VmessTcpClientHandler::new(cipher, &uuid, true).unwrap();
            let server = VmessTcpServerHandler::new(
                "any",
                &uuid,
                true,
                Arc::new(ClientProxySelector::new(vec![])),
                Arc::new(crate::resolver::NativeResolver::new()),
            )
            .unwrap();
            let loc = ResolvedLocation::new(target.clone());
            let cli_task = tokio::spawn(async move {
                let mut setup = client
                    .setup_client_tcp_stream(Box::new(client_io), loc)
                    .await
                    .unwrap();
                setup.client_stream.write_all(b"vmess-hello").await.unwrap();
                setup.client_stream.flush().await.unwrap();
                let mut buf = [0u8; 11];
                setup.client_stream.read_exact(&mut buf).await.unwrap();
                buf
            });
            let TcpServerSetupResult::TcpForward {
                remote_location,
                mut stream,
                ..
            } = server.setup_server_stream(Box::new(server_io)).await.unwrap()
            else {
                panic!("expected TcpForward");
            };
            assert_eq!(remote_location, target);
            let mut got = [0u8; 11];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"vmess-hello");
            stream.write_all(b"vmess-reply").await.unwrap();
            stream.flush().await.unwrap();
            assert_eq!(&cli_task.await.unwrap(), b"vmess-reply");

            // Also verify real VMess UDP roundtrip for every cipher!
            let (u_cli_io, u_srv_io) = tokio::io::duplex(16 * 1024);
            let u_client = VmessTcpClientHandler::new(cipher, &uuid, true).unwrap();
            let u_server = VmessTcpServerHandler::new(
                "any",
                &uuid,
                true,
                Arc::new(ClientProxySelector::new(vec![])),
                Arc::new(crate::resolver::NativeResolver::new()),
            )
            .unwrap();
            let u_target = NetLocation::from_str("1.1.1.1:53", None).unwrap();
            let u_loc = ResolvedLocation::new(u_target.clone());
            let u_cli_task = tokio::spawn(async move {
                let mut msg = u_client
                    .setup_client_udp_bidirectional(Box::new(u_cli_io), u_loc)
                    .await
                    .unwrap();
                futures::future::poll_fn(|cx| {
                    Pin::new(&mut *msg).poll_write_message(cx, b"vmess-udp-q")
                })
                .await
                .unwrap();
                futures::future::poll_fn(|cx| Pin::new(&mut *msg).poll_flush_message(cx))
                    .await
                    .unwrap();
                let mut buf = [0u8; 64];
                let mut rbuf = tokio::io::ReadBuf::new(&mut buf);
                futures::future::poll_fn(|cx| {
                    Pin::new(&mut *msg).poll_read_message(cx, &mut rbuf)
                })
                .await
                .unwrap();
                rbuf.filled().to_vec()
            });
            let TcpServerSetupResult::BidirectionalUdp {
                remote_location: u_remote,
                stream: mut u_srv_stream,
                ..
            } = u_server.setup_server_stream(Box::new(u_srv_io)).await.unwrap()
            else {
                panic!("expected BidirectionalUdp for cipher={cipher}");
            };
            assert_eq!(u_remote, u_target);
            let mut sbuf = [0u8; 64];
            let mut srbuf = tokio::io::ReadBuf::new(&mut sbuf);
            futures::future::poll_fn(|cx| {
                Pin::new(&mut *u_srv_stream).poll_read_message(cx, &mut srbuf)
            })
            .await
            .unwrap();
            assert_eq!(srbuf.filled(), b"vmess-udp-q");
            futures::future::poll_fn(|cx| {
                Pin::new(&mut *u_srv_stream).poll_write_message(cx, b"vmess-udp-a")
            })
            .await
            .unwrap();
            futures::future::poll_fn(|cx| Pin::new(&mut *u_srv_stream).poll_flush_message(cx))
                .await
                .unwrap();
            assert_eq!(u_cli_task.await.unwrap(), b"vmess-udp-a");
        }
    }

    #[tokio::test]
    async fn vmess_client_wire_options_and_framing_match_standard_aead_spec() {
        use tokio::io::AsyncReadExt;

        let uuid = crate::uuid_util::generate_uuid();
        let mut user_id_bytes = parse_uuid(&uuid).unwrap();
        user_id_bytes.extend(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
        let instruction_key: [u8; 16] = compute_md5(&user_id_bytes);

        let decrypt_request = |wire: &[u8]| -> (Vec<u8>, usize) {
            let auth_id = &wire[0..16];
            let mut enc_len = wire[16..34].to_vec();
            let nonce = &wire[34..42];
            let len_key = super::super::sha2::kdf(
                &instruction_key,
                &[b"VMess Header AEAD Key_Length", auth_id, nonce],
            );
            let len_nonce = super::super::sha2::kdf(
                &instruction_key,
                &[b"VMess Header AEAD Nonce_Length", auth_id, nonce],
            );
            let mut opener = OpeningKey::new(
                UnboundKey::new(&AES_128_GCM, &len_key[0..16]).unwrap(),
                SingleUseNonce::new(&len_nonce[0..12]),
            );
            opener.open_in_place(Aad::from(auth_id), &mut enc_len).unwrap();
            let hdr_len = u16::from_be_bytes([enc_len[0], enc_len[1]]) as usize;
            let hdr_end = 42 + hdr_len + TAG_LEN;
            let mut enc_hdr = wire[42..hdr_end].to_vec();
            let hdr_key = super::super::sha2::kdf(
                &instruction_key,
                &[b"VMess Header AEAD Key", auth_id, nonce],
            );
            let hdr_nonce = super::super::sha2::kdf(
                &instruction_key,
                &[b"VMess Header AEAD Nonce", auth_id, nonce],
            );
            let mut opener = OpeningKey::new(
                UnboundKey::new(&AES_128_GCM, &hdr_key[0..16]).unwrap(),
                SingleUseNonce::new(&hdr_nonce[0..12]),
            );
            opener.open_in_place(Aad::from(auth_id), &mut enc_hdr).unwrap();
            enc_hdr.truncate(hdr_len);
            (enc_hdr, hdr_end)
        };

        let target = NetLocation::from_str("example.com:443", None).unwrap();

        // 1. cipher="none" TCP: option=0x01 (ChunkStream only, no ChunkMasking/GlobalPadding),
        //    payload framed with plain 2-byte big-endian length prefix.
        {
            let (cli_io, mut srv_io) = tokio::io::duplex(4096);
            let client = VmessTcpClientHandler::new("none", &uuid, true).unwrap();
            let mut setup = client
                .setup_client_tcp_stream(Box::new(cli_io), ResolvedLocation::new(target.clone()))
                .await
                .unwrap();
            setup.client_stream.write_all(b"plain-none").await.unwrap();
            setup.client_stream.flush().await.unwrap();
            drop(setup.client_stream);
            let mut wire = Vec::new();
            srv_io.read_to_end(&mut wire).await.unwrap();
            let (hdr, body_off) = decrypt_request(&wire);
            assert_eq!(hdr[34], 0x01, "none TCP must set only ChunkStream (0x01)");
            assert_eq!(hdr[35] & 0x0f, 5, "none TCP cipher code must be 5");
            let body = &wire[body_off..];
            assert_eq!(
                body,
                &[0x00, 10, b'p', b'l', b'a', b'i', b'n', b'-', b'n', b'o', b'n', b'e'],
                "none TCP payload must use unmasked, unpadded 2-byte length chunking"
            );
        }

        // 2. cipher="zero" TCP: option=0x00, cipher_code=5, raw unchunked payload bytes on wire.
        {
            let (cli_io, mut srv_io) = tokio::io::duplex(4096);
            let client = VmessTcpClientHandler::new("zero", &uuid, true).unwrap();
            let mut setup = client
                .setup_client_tcp_stream(Box::new(cli_io), ResolvedLocation::new(target.clone()))
                .await
                .unwrap();
            setup.client_stream.write_all(b"raw-zero-stream").await.unwrap();
            setup.client_stream.flush().await.unwrap();
            drop(setup.client_stream);
            let mut wire = Vec::new();
            srv_io.read_to_end(&mut wire).await.unwrap();
            let (hdr, body_off) = decrypt_request(&wire);
            assert_eq!(hdr[34], 0x00, "zero TCP must set option=0x00");
            assert_eq!(hdr[35] & 0x0f, 5, "zero TCP cipher code must be 5");
            assert_eq!(&wire[body_off..], b"raw-zero-stream", "zero TCP payload must be raw unchunked bytes");
        }

        // 3. cipher="zero" UDP: falls back to option=0x01 (ChunkStream only, no 0x04/0x08).
        {
            let (cli_io, mut srv_io) = tokio::io::duplex(4096);
            let client = VmessTcpClientHandler::new("zero", &uuid, true).unwrap();
            let mut msg = client
                .setup_client_udp_bidirectional(Box::new(cli_io), ResolvedLocation::new(target.clone()))
                .await
                .unwrap();
            futures::future::poll_fn(|cx| Pin::new(&mut *msg).poll_write_message(cx, b"udp-zero"))
                .await
                .unwrap();
            futures::future::poll_fn(|cx| Pin::new(&mut *msg).poll_flush_message(cx))
                .await
                .unwrap();
            drop(msg);
            let mut wire = Vec::new();
            srv_io.read_to_end(&mut wire).await.unwrap();
            let (hdr, body_off) = decrypt_request(&wire);
            assert_eq!(hdr[34], 0x01, "zero UDP must fall back to option=0x01");
            assert_eq!(hdr[35] & 0x0f, 5, "zero UDP cipher code must be 5");
            assert_eq!(hdr[37], COMMAND_UDP);
            assert_eq!(&wire[body_off..], b"\x00\x08udp-zero");
        }

        // 4. cipher="zero" TCP response header validation: byte-by-byte delivery + wrong auth_v rejection + clean EOF.
        {
            let (cli_io, mut srv_io) = tokio::io::duplex(64);
            let iv = [0x11u8; 16];
            let key = [0x22u8; 16];
            let auth_v = 0x5au8;
            let make_resp = |v: u8| -> Vec<u8> {
                let mut out = [0u8; 2 + TAG_LEN + 4 + TAG_LEN];
                out[1] = 4;
                let lk = super::super::sha2::kdf(&key, &[b"AEAD Resp Header Len Key"]);
                let ln = super::super::sha2::kdf(&iv, &[b"AEAD Resp Header Len IV"]);
                let mut s1 = SealingKey::new(
                    UnboundKey::new(&AES_128_GCM, &lk[0..16]).unwrap(),
                    SingleUseNonce::new(&ln[0..12]),
                );
                let t1 = s1.seal_in_place_separate_tag(Aad::empty(), &mut out[0..2]).unwrap();
                out[2..18].copy_from_slice(t1.as_ref());
                out[18..22].copy_from_slice(&[v, 0, 0, 0]);
                let hk = super::super::sha2::kdf(&key, &[b"AEAD Resp Header Key"]);
                let hn = super::super::sha2::kdf(&iv, &[b"AEAD Resp Header IV"]);
                let mut s2 = SealingKey::new(
                    UnboundKey::new(&AES_128_GCM, &hk[0..16]).unwrap(),
                    SingleUseNonce::new(&hn[0..12]),
                );
                let t2 = s2.seal_in_place_separate_tag(Aad::empty(), &mut out[18..22]).unwrap();
                out[22..38].copy_from_slice(t2.as_ref());
                out.to_vec()
            };

            let mut z = VmessZeroClientStream::new(
                Box::new(cli_io),
                ReadHeaderInfo {
                    response_header_key: key,
                    response_header_iv: iv,
                    response_authentication_v: auth_v,
                },
            );
            let resp_bytes = make_resp(auth_v);
            let writer = tokio::spawn(async move {
                for b in resp_bytes {
                    srv_io.write_all(&[b]).await.unwrap();
                    srv_io.flush().await.unwrap();
                }
                srv_io.write_all(b"after-zero-hdr").await.unwrap();
                srv_io.shutdown().await.unwrap();
            });
            let mut got = Vec::new();
            z.read_to_end(&mut got).await.unwrap();
            writer.await.unwrap();
            assert_eq!(got, b"after-zero-hdr");

            // Bad auth_v must fail with InvalidData.
            let (cli_bad, mut srv_bad) = tokio::io::duplex(64);
            srv_bad.write_all(&make_resp(auth_v ^ 0xff)).await.unwrap();
            srv_bad.shutdown().await.unwrap();
            let mut z_bad = VmessZeroClientStream::new(
                Box::new(cli_bad),
                ReadHeaderInfo {
                    response_header_key: key,
                    response_header_iv: iv,
                    response_authentication_v: auth_v,
                },
            );
            let mut tmp = [0u8; 8];
            let err = z_bad.read(&mut tmp).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

            // Extended AEAD response header with cmd_len > 0 (content_len = 9) must also parse cleanly.
            let make_ext_resp = |v: u8, extra: &[u8]| -> Vec<u8> {
                let hdr_len = 4 + extra.len();
                let mut out = vec![0u8; 2 + TAG_LEN + hdr_len + TAG_LEN];
                out[0..2].copy_from_slice(&(hdr_len as u16).to_be_bytes());
                let lk = super::super::sha2::kdf(&key, &[b"AEAD Resp Header Len Key"]);
                let ln = super::super::sha2::kdf(&iv, &[b"AEAD Resp Header Len IV"]);
                let mut s1 = SealingKey::new(
                    UnboundKey::new(&AES_128_GCM, &lk[0..16]).unwrap(),
                    SingleUseNonce::new(&ln[0..12]),
                );
                let t1 = s1.seal_in_place_separate_tag(Aad::empty(), &mut out[0..2]).unwrap();
                out[2..18].copy_from_slice(t1.as_ref());
                out[18..22].copy_from_slice(&[v, 0, 0, extra.len() as u8]);
                out[22..22 + extra.len()].copy_from_slice(extra);
                let hk = super::super::sha2::kdf(&key, &[b"AEAD Resp Header Key"]);
                let hn = super::super::sha2::kdf(&iv, &[b"AEAD Resp Header IV"]);
                let mut s2 = SealingKey::new(
                    UnboundKey::new(&AES_128_GCM, &hk[0..16]).unwrap(),
                    SingleUseNonce::new(&hn[0..12]),
                );
                let t2 = s2
                    .seal_in_place_separate_tag(Aad::empty(), &mut out[18..18 + hdr_len])
                    .unwrap();
                out[18 + hdr_len..].copy_from_slice(t2.as_ref());
                out
            };
            let (cli_ext, mut srv_ext) = tokio::io::duplex(128);
            srv_ext
                .write_all(&make_ext_resp(auth_v, b"extra"))
                .await
                .unwrap();
            srv_ext.write_all(b"payload-after-ext").await.unwrap();
            srv_ext.shutdown().await.unwrap();
            let mut z_ext = VmessZeroClientStream::new(
                Box::new(cli_ext),
                ReadHeaderInfo {
                    response_header_key: key,
                    response_header_iv: iv,
                    response_authentication_v: auth_v,
                },
            );
            let mut got_ext = Vec::new();
            z_ext.read_to_end(&mut got_ext).await.unwrap();
            assert_eq!(got_ext, b"payload-after-ext");
        }

        // 5. Graceful shutdown framing: "none" writes 0x0000 EOF chunk; "zero" writes raw EOF without 0x0000.
        {
            let (cli_io, mut srv_io) = tokio::io::duplex(4096);
            let client = VmessTcpClientHandler::new("none", &uuid, true).unwrap();
            let mut setup = client
                .setup_client_tcp_stream(Box::new(cli_io), ResolvedLocation::new(target.clone()))
                .await
                .unwrap();
            setup.client_stream.write_all(b"hi").await.unwrap();
            setup.client_stream.shutdown().await.unwrap();
            drop(setup.client_stream);
            let mut wire = Vec::new();
            srv_io.read_to_end(&mut wire).await.unwrap();
            let (_hdr, body_off) = decrypt_request(&wire);
            assert_eq!(&wire[body_off..], &[0x00, 0x02, b'h', b'i', 0x00, 0x00]);
        }
        {
            let (cli_io, mut srv_io) = tokio::io::duplex(4096);
            let client = VmessTcpClientHandler::new("zero", &uuid, true).unwrap();
            let mut setup = client
                .setup_client_tcp_stream(Box::new(cli_io), ResolvedLocation::new(target.clone()))
                .await
                .unwrap();
            setup.client_stream.write_all(b"hi").await.unwrap();
            setup.client_stream.shutdown().await.unwrap();
            drop(setup.client_stream);
            let mut wire = Vec::new();
            srv_io.read_to_end(&mut wire).await.unwrap();
            let (_hdr, body_off) = decrypt_request(&wire);
            assert_eq!(&wire[body_off..], b"hi");
        }
    }
}
