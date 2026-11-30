use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Debug, Formatter};

use pki_types::EchConfigListBytes;
use zeroize::Zeroizing;

use crate::crypto::hpke::{EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkeSuite};
use crate::enums::{AlertDescription, HandshakeType};
use crate::error::{EncryptedClientHelloError, InvalidMessage, PeerMisbehaved};
use crate::msgs::base::Payload;
use crate::msgs::codec::{Codec, Reader};
use crate::msgs::enums::ExtensionType;
use crate::msgs::handshake::{
    ClientHelloPayload, EchConfigPayload, EncryptedClientHello, HandshakeMessagePayload,
    HandshakePayload, HpkeSymmetricCipherSuite, Random, ServerNamePayload,
};
use crate::msgs::message::{Message, MessagePayload};
use crate::server::hs::ServerContext;
use crate::server::ServerConfig;
use crate::Error;

/// Server-side Encrypted Client Hello (ECH) configuration pairing a public
/// [`EchConfigPayload`] with its HPKE private key.
#[derive(Clone)]
pub struct ServerEchConfig {
    pub(crate) config: EchConfigPayload,
    private_key: Zeroizing<Vec<u8>>,
    hpke_suites: Vec<&'static dyn Hpke>,
}

impl Debug for ServerEchConfig {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerEchConfig")
            .field("config_id", &self.config_id())
            .field("public_name", &self.public_name())
            .field("private_key", &"<redacted>")
            .finish()
    }
}

impl ServerEchConfig {
    /// Construct a [`ServerEchConfig`] from a single encoded `ECHConfig`
    /// (without the 2-byte `ECHConfigList` length prefix) and raw HPKE private key.
    pub fn from_single_config(
        ech_config: &[u8],
        private_key: HpkePrivateKey,
        hpke_suites: &[&'static dyn Hpke],
    ) -> Result<Self, Error> {
        let mut r = Reader::init(ech_config);
        let config = EchConfigPayload::read(&mut r).map_err(|_| {
            Error::InvalidEncryptedClientHello(EncryptedClientHelloError::InvalidConfigList)
        })?;
        if r.any_left() {
            return Err(Error::InvalidEncryptedClientHello(
                EncryptedClientHelloError::InvalidConfigList,
            ));
        }
        Self::from_payload(config, private_key.secret_bytes().to_vec(), hpke_suites)
    }

    /// Construct [`ServerEchConfig`] entries from an `ECHConfigList` (`ECHConfig ech_configs<4..2^16-1>`)
    /// matching `private_key` (matching the V18 public key or all supported V18 entries if single-entry).
    pub fn from_config_list(
        ech_config_list: EchConfigListBytes<'_>,
        private_key: HpkePrivateKey,
        hpke_suites: &[&'static dyn Hpke],
    ) -> Result<Vec<Self>, Error> {
        let configs = Vec::<EchConfigPayload>::read(&mut Reader::init(&ech_config_list)).map_err(
            |_| Error::InvalidEncryptedClientHello(EncryptedClientHelloError::InvalidConfigList),
        )?;
        let secret = private_key.secret_bytes().to_vec();
        let mut out = Vec::new();
        for config in configs {
            if let Ok(entry) = Self::from_payload(config, secret.clone(), hpke_suites) {
                out.push(entry);
            }
        }
        if out.is_empty() {
            return Err(Error::InvalidEncryptedClientHello(
                EncryptedClientHelloError::NoCompatibleConfig,
            ));
        }
        Ok(out)
    }

    fn from_payload(
        config: EchConfigPayload,
        private_key: Vec<u8>,
        hpke_suites: &[&'static dyn Hpke],
    ) -> Result<Self, Error> {
        let contents = match &config {
            EchConfigPayload::V18(contents) => contents,
            EchConfigPayload::Unknown { .. } => {
                return Err(Error::InvalidEncryptedClientHello(
                    EncryptedClientHelloError::NoCompatibleConfig,
                ));
            }
        };
        if contents.has_unknown_mandatory_extension() || contents.has_duplicate_extension() {
            return Err(Error::InvalidEncryptedClientHello(
                EncryptedClientHelloError::InvalidConfigList,
            ));
        }
        let matching_suites: Vec<&'static dyn Hpke> = contents
            .key_config
            .symmetric_cipher_suites
            .iter()
            .filter_map(|sym| {
                let target = HpkeSuite {
                    kem: contents.key_config.kem_id,
                    sym: *sym,
                };
                hpke_suites.iter().copied().find(|h| h.suite() == target)
            })
            .collect();
        if matching_suites.is_empty() {
            return Err(Error::InvalidEncryptedClientHello(
                EncryptedClientHelloError::NoCompatibleConfig,
            ));
        }
        Ok(Self {
            config,
            private_key: Zeroizing::new(private_key),
            hpke_suites: matching_suites,
        })
    }

    /// Config ID advertised in `ECHConfigContents.key_config.config_id`.
    pub fn config_id(&self) -> u8 {
        match &self.config {
            EchConfigPayload::V18(contents) => contents.key_config.config_id,
            EchConfigPayload::Unknown { .. } => 0,
        }
    }

    /// Public cover name advertised in `ECHConfigContents.public_name`.
    pub fn public_name(&self) -> &str {
        match &self.config {
            EchConfigPayload::V18(contents) => contents.public_name.as_ref(),
            EchConfigPayload::Unknown { .. } => "",
        }
    }

    /// Encode this configuration as a 1-element `ECHConfigList` suitable for client configuration.
    pub fn encoded_config_list(&self) -> Vec<u8> {
        [self.config.clone()].to_vec().get_encoding()
    }

    fn hpke_info(&self) -> Vec<u8> {
        let mut info = Vec::with_capacity(128);
        info.extend_from_slice(b"tls ech\0");
        self.config.encode(&mut info);
        info
    }

    fn find_hpke(&self, sym: HpkeSymmetricCipherSuite) -> Option<&'static dyn Hpke> {
        let kem = match &self.config {
            EchConfigPayload::V18(contents) => contents.key_config.kem_id,
            EchConfigPayload::Unknown { .. } => return None,
        };
        let suite = HpkeSuite { kem, sym };
        self.hpke_suites
            .iter()
            .copied()
            .find(|h| h.suite() == suite)
    }

    fn private_key(&self) -> HpkePrivateKey {
        HpkePrivateKey::from(self.private_key.to_vec())
    }
}

#[derive(Debug)]
pub(crate) struct ServerEchState {
    pub(crate) accepted: bool,
    pub(crate) inner_random: Random,
    pub(crate) opener: Box<dyn HpkeOpener>,
}

/// Decrypt an ECH `outer` ClientHello purely to peek the inner SNI hostname for SNI routing.
///
/// Accepts either a full TLS record (starting with `0x16` + 5-byte record header),
/// a TLS Handshake message (`0x01` + 4-byte header), or a bare `ClientHello` body.
/// Returns `None` if ECH is not offered or decryption does not succeed with any provided config.
pub fn peek_inner_sni(client_hello_bytes: &[u8], ech_configs: &[ServerEchConfig]) -> Option<String> {
    if ech_configs.is_empty() {
        return None;
    }
    let outer_body = extract_ch_body(client_hello_bytes)?;
    let outer_hello = ClientHelloPayload::read(&mut Reader::init(outer_body)).ok()?;
    let outer_ext = match outer_hello.encrypted_client_hello.as_ref()? {
        EncryptedClientHello::Outer(outer) => outer,
        EncryptedClientHello::Inner => return None,
    };
    let aad = build_client_hello_outer_aad(outer_body)?;

    for cfg in ech_configs {
        if cfg.config_id() != outer_ext.config_id {
            continue;
        }
        let Some(hpke) = cfg.find_hpke(outer_ext.cipher_suite) else {
            continue;
        };
        let Ok(mut opener) = hpke.setup_opener(
            &EncapsulatedSecret(outer_ext.enc.0.clone()),
            &cfg.hpke_info(),
            &cfg.private_key(),
        ) else {
            continue;
        };
        let Ok(plaintext) = opener.open(&aad, &outer_ext.payload.0) else {
            continue;
        };
        let Ok(inner_hs) = reconstruct_client_hello_inner_bytes(&plaintext, outer_body) else {
            continue;
        };
        let Ok(inner_hello) = ClientHelloPayload::read(&mut Reader::init(&inner_hs[4..])) else {
            continue;
        };
        if !matches!(
            inner_hello.encrypted_client_hello,
            Some(EncryptedClientHello::Inner)
        ) {
            continue;
        }
        return match &inner_hello.server_name {
            Some(ServerNamePayload::SingleDnsName(name)) => {
                Some(name.as_ref().to_ascii_lowercase())
            }
            _ => None,
        };
    }

    None
}

/// Returns `true` if the ClientHello carries an `EncryptedClientHello::Outer` extension.
pub fn has_ech_outer_extension(client_hello_bytes: &[u8]) -> bool {
    let Some(outer_body) = extract_ch_body(client_hello_bytes) else {
        return false;
    };
    let Ok(outer_hello) = ClientHelloPayload::read(&mut Reader::init(outer_body)) else {
        return false;
    };
    matches!(
        outer_hello.encrypted_client_hello,
        Some(EncryptedClientHello::Outer(_))
    )
}

pub(super) fn process_server_ech<'m>(
    config: &ServerConfig,
    m: Message<'m>,
    done_retry: bool,
    cx: &mut ServerContext<'_>,
) -> Result<Message<'m>, Error> {
    if config.ech_configs.is_empty() || cx.data.reality.is_some() {
        return Ok(m);
    }

    let (outer_hello, encoded_bytes) = match &m.payload {
        MessagePayload::Handshake {
            parsed: HandshakeMessagePayload(HandshakePayload::ClientHello(ch)),
            encoded,
        } => (ch, encoded.bytes()),
        _ => return Ok(m),
    };

    if encoded_bytes.len() < 4 || encoded_bytes[0] != u8::from(HandshakeType::ClientHello) {
        return Ok(m);
    }
    let outer_body = &encoded_bytes[4..];

    let outer_ext = match &outer_hello.encrypted_client_hello {
        None => {
            if done_retry && cx.data.ech.as_ref().is_some_and(|e| e.accepted) {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::UnsolicitedEchExtension,
                ));
            }
            return Ok(m);
        }
        Some(EncryptedClientHello::Inner) => {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::IllegalParameter,
                PeerMisbehaved::UnsolicitedEchExtension,
            ));
        }
        Some(EncryptedClientHello::Outer(outer)) => outer,
    };

    let Some(aad) = build_client_hello_outer_aad(outer_body) else {
        return Err(cx.common.send_fatal_alert(
            AlertDescription::DecodeError,
            InvalidMessage::InvalidContentType,
        ));
    };

    let decrypted: Option<(Vec<u8>, Option<Box<dyn HpkeOpener>>)> = if done_retry {
        if let Some(ech_state) = cx.data.ech.as_mut().filter(|e| e.accepted) {
            if !outer_ext.enc.0.is_empty() {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::UnsolicitedEchExtension,
                ));
            }
            let plaintext = ech_state
                .opener
                .open(&aad, &outer_ext.payload.0)
                .map_err(|_| {
                    cx.common
                        .send_fatal_alert(AlertDescription::DecryptError, Error::DecryptError)
                })?;
            Some((plaintext, None))
        } else {
            // CH1 rejected ECH (e.g. GREASE); CH2 continues with outer hello.
            None
        }
    } else {
        let mut found = None;
        for cfg in &config.ech_configs {
            if cfg.config_id() != outer_ext.config_id {
                continue;
            }
            let Some(hpke) = cfg.find_hpke(outer_ext.cipher_suite) else {
                continue;
            };
            let Ok(mut opener) = hpke.setup_opener(
                &EncapsulatedSecret(outer_ext.enc.0.clone()),
                &cfg.hpke_info(),
                &cfg.private_key(),
            ) else {
                continue;
            };
            if let Ok(plaintext) = opener.open(&aad, &outer_ext.payload.0) {
                found = Some((plaintext, Some(opener)));
                break;
            }
        }
        found
    };

    let Some((plaintext, new_opener)) = decrypted else {
        // ECH rejected (GREASE or unknown/stale key): continue with outer ClientHello
        // and send retry_configs in EncryptedExtensions.
        cx.data.ech_retry_configs = Some(
            config
                .ech_configs
                .iter()
                .map(|c| c.config.clone())
                .collect(),
        );
        return Ok(m);
    };

    let inner_hs = reconstruct_client_hello_inner_bytes(&plaintext, outer_body)
        .map_err(|alert| cx.common.send_fatal_alert(alert, InvalidMessage::TrailingData("EncodedClientHelloInner")))?;

    let inner_hello =
        ClientHelloPayload::read(&mut Reader::init(&inner_hs[4..])).map_err(|err| {
            cx.common
                .send_fatal_alert(AlertDescription::DecodeError, err)
        })?;

    if !matches!(
        inner_hello.encrypted_client_hello,
        Some(EncryptedClientHello::Inner)
    ) {
        return Err(cx.common.send_fatal_alert(
            AlertDescription::IllegalParameter,
            PeerMisbehaved::UnsolicitedEchExtension,
        ));
    }

    if !inner_hello
        .supported_versions
        .as_ref()
        .is_some_and(|v| v.tls13)
    {
        return Err(cx.common.send_fatal_alert(
            AlertDescription::IllegalParameter,
            PeerMisbehaved::UnsolicitedEchExtension,
        ));
    }

    cx.data.ech_retry_configs = None;
    if let Some(opener) = new_opener {
        cx.data.ech = Some(ServerEchState {
            accepted: true,
            inner_random: inner_hello.random,
            opener,
        });
    } else if let Some(ech_state) = cx.data.ech.as_mut() {
        ech_state.inner_random = inner_hello.random;
    }

    Ok(Message {
        version: m.version,
        payload: MessagePayload::Handshake {
            parsed: HandshakeMessagePayload(HandshakePayload::ClientHello(inner_hello)),
            encoded: Payload::Owned(inner_hs),
        },
    })
}

fn extract_ch_body(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() >= 9 && bytes[0] == 0x16 {
        let rec_len = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
        let rec = bytes.get(5..5 + rec_len)?;
        if rec.len() >= 4 && rec[0] == u8::from(HandshakeType::ClientHello) {
            return rec.get(4..);
        }
    }
    if bytes.len() >= 4 && bytes[0] == u8::from(HandshakeType::ClientHello) {
        let msg_len = u32::from_be_bytes([0, bytes[1], bytes[2], bytes[3]]) as usize;
        if bytes.len() == 4 + msg_len {
            return bytes.get(4..);
        }
    }
    Some(bytes)
}

fn build_client_hello_outer_aad(outer_body: &[u8]) -> Option<Vec<u8>> {
    let mut aad = outer_body.to_vec();
    let mut pos = 2 + 32; // client_version + random
    let sid_len = *aad.get(pos)? as usize;
    pos += 1 + sid_len;
    let cs_len = u16::from_be_bytes([*aad.get(pos)?, *aad.get(pos + 1)?]) as usize;
    pos += 2 + cs_len;
    let cm_len = *aad.get(pos)? as usize;
    pos += 1 + cm_len;
    if pos >= aad.len() {
        return None;
    }
    let exts_len = u16::from_be_bytes([*aad.get(pos)?, *aad.get(pos + 1)?]) as usize;
    pos += 2;
    let exts_end = pos.checked_add(exts_len)?;
    if exts_end != aad.len() {
        return None;
    }

    while pos + 4 <= exts_end {
        let ext_type = u16::from_be_bytes([aad[pos], aad[pos + 1]]);
        let ext_len = u16::from_be_bytes([aad[pos + 2], aad[pos + 3]]) as usize;
        pos += 4;
        let ext_end = pos.checked_add(ext_len)?;
        if ext_end > exts_end {
            return None;
        }
        if ext_type == u16::from(ExtensionType::EncryptedClientHello) {
            if ext_len < 1 + 4 + 1 + 2 {
                return None;
            }
            if aad[pos] != 0 {
                return None;
            }
            let mut p = pos + 1 + 4 + 1;
            let enc_len = u16::from_be_bytes([aad[p], aad[p + 1]]) as usize;
            p = p.checked_add(2)?.checked_add(enc_len)?;
            if p + 2 > ext_end {
                return None;
            }
            let payload_len = u16::from_be_bytes([aad[p], aad[p + 1]]) as usize;
            p += 2;
            if p.checked_add(payload_len)? != ext_end {
                return None;
            }
            aad[p..p + payload_len].fill(0);
            return Some(aad);
        }
        pos = ext_end;
    }

    None
}

fn parse_outer_extensions<'a>(outer_body: &'a [u8]) -> Option<(&'a [u8], Vec<(u16, &'a [u8])>)> {
    let mut pos = 2 + 32;
    let sid_len = *outer_body.get(pos)? as usize;
    pos += 1;
    let sid = outer_body.get(pos..pos + sid_len)?;
    pos += sid_len;
    let cs_len = u16::from_be_bytes([*outer_body.get(pos)?, *outer_body.get(pos + 1)?]) as usize;
    pos += 2 + cs_len;
    let cm_len = *outer_body.get(pos)? as usize;
    pos += 1 + cm_len;
    if pos == outer_body.len() {
        return Some((sid, Vec::new()));
    }
    let exts_len = u16::from_be_bytes([*outer_body.get(pos)?, *outer_body.get(pos + 1)?]) as usize;
    pos += 2;
    let exts_end = pos.checked_add(exts_len)?;
    if exts_end != outer_body.len() {
        return None;
    }
    let mut exts = Vec::new();
    while pos + 4 <= exts_end {
        let ext_start = pos;
        let ext_type = u16::from_be_bytes([outer_body[pos], outer_body[pos + 1]]);
        let ext_len = u16::from_be_bytes([outer_body[pos + 2], outer_body[pos + 3]]) as usize;
        pos += 4;
        let ext_end = pos.checked_add(ext_len)?;
        if ext_end > exts_end {
            return None;
        }
        exts.push((ext_type, &outer_body[ext_start..ext_end]));
        pos = ext_end;
    }
    Some((sid, exts))
}

fn reconstruct_client_hello_inner_bytes(
    encoded_inner: &[u8],
    outer_body: &[u8],
) -> Result<Vec<u8>, AlertDescription> {
    let (outer_sid, outer_exts) =
        parse_outer_extensions(outer_body).ok_or(AlertDescription::DecodeError)?;

    let mut pos = 0usize;
    let ver_rand = encoded_inner
        .get(pos..pos + 34)
        .ok_or(AlertDescription::DecodeError)?;
    pos += 34;

    // RFC 9849 §5.1: legacy_session_id in EncodedClientHelloInner MUST be empty.
    let inner_sid_len = *encoded_inner
        .get(pos)
        .ok_or(AlertDescription::DecodeError)?;
    if inner_sid_len != 0 {
        return Err(AlertDescription::IllegalParameter);
    }
    pos += 1;

    let cs_len = u16::from_be_bytes([
        *encoded_inner.get(pos).ok_or(AlertDescription::DecodeError)?,
        *encoded_inner
            .get(pos + 1)
            .ok_or(AlertDescription::DecodeError)?,
    ]) as usize;
    let cs_start = pos;
    pos = pos
        .checked_add(2)
        .and_then(|p| p.checked_add(cs_len))
        .ok_or(AlertDescription::DecodeError)?;
    let cs_bytes = encoded_inner
        .get(cs_start..pos)
        .ok_or(AlertDescription::DecodeError)?;

    let cm_len = *encoded_inner
        .get(pos)
        .ok_or(AlertDescription::DecodeError)? as usize;
    let cm_start = pos;
    pos = pos
        .checked_add(1)
        .and_then(|p| p.checked_add(cm_len))
        .ok_or(AlertDescription::DecodeError)?;
    let cm_bytes = encoded_inner
        .get(cm_start..pos)
        .ok_or(AlertDescription::DecodeError)?;

    let exts_len = u16::from_be_bytes([
        *encoded_inner.get(pos).ok_or(AlertDescription::DecodeError)?,
        *encoded_inner
            .get(pos + 1)
            .ok_or(AlertDescription::DecodeError)?,
    ]) as usize;
    pos += 2;
    let exts_end = pos
        .checked_add(exts_len)
        .ok_or(AlertDescription::DecodeError)?;
    if exts_end > encoded_inner.len() {
        return Err(AlertDescription::DecodeError);
    }

    // All trailing ECH padding bytes must be 0.
    if encoded_inner[exts_end..].iter().any(|&b| b != 0) {
        return Err(AlertDescription::IllegalParameter);
    }

    let ech_outer_exts_code = u16::from(ExtensionType::EncryptedClientHelloOuterExtensions);
    let ech_code = u16::from(ExtensionType::EncryptedClientHello);

    let mut expanded_exts = Vec::with_capacity(exts_len + 128);
    let mut expanded_types = BTreeSet::new();
    while pos < exts_end {
        if pos + 4 > exts_end {
            return Err(AlertDescription::DecodeError);
        }
        let ext_start = pos;
        let ext_type = u16::from_be_bytes([encoded_inner[pos], encoded_inner[pos + 1]]);
        let ext_len = u16::from_be_bytes([encoded_inner[pos + 2], encoded_inner[pos + 3]]) as usize;
        pos += 4;
        let ext_end = pos
            .checked_add(ext_len)
            .ok_or(AlertDescription::DecodeError)?;
        if ext_end > exts_end {
            return Err(AlertDescription::DecodeError);
        }

        if ext_type == ech_outer_exts_code {
            let ext_data = &encoded_inner[pos..ext_end];
            if ext_data.is_empty() {
                return Err(AlertDescription::DecodeError);
            }
            let list_len = ext_data[0] as usize;
            if ext_data.len() != 1 + list_len || list_len % 2 != 0 {
                return Err(AlertDescription::DecodeError);
            }
            for chunk in ext_data[1..].chunks_exact(2) {
                let target_type = u16::from_be_bytes([chunk[0], chunk[1]]);
                if target_type == ech_code
                    || target_type == ech_outer_exts_code
                    || !expanded_types.insert(target_type)
                {
                    return Err(AlertDescription::IllegalParameter);
                }
                let (_, raw_outer) = outer_exts
                    .iter()
                    .find(|(t, _)| *t == target_type)
                    .ok_or(AlertDescription::IllegalParameter)?;
                expanded_exts.extend_from_slice(raw_outer);
            }
        } else {
            expanded_exts.extend_from_slice(&encoded_inner[ext_start..ext_end]);
        }
        pos = ext_end;
    }

    let body_len =
        ver_rand.len() + 1 + outer_sid.len() + cs_bytes.len() + cm_bytes.len() + 2 + expanded_exts.len();
    let total_exts_len = u16::try_from(expanded_exts.len()).map_err(|_| AlertDescription::DecodeError)?;
    let mut out = Vec::with_capacity(4 + body_len);
    out.push(u8::from(HandshakeType::ClientHello));
    let len_bytes = (body_len as u32).to_be_bytes();
    out.extend_from_slice(&len_bytes[1..4]);
    out.extend_from_slice(ver_rand);
    out.push(u8::try_from(outer_sid.len()).map_err(|_| AlertDescription::DecodeError)?);
    out.extend_from_slice(outer_sid);
    out.extend_from_slice(cs_bytes);
    out.extend_from_slice(cm_bytes);
    out.extend_from_slice(&total_exts_len.to_be_bytes());
    out.extend_from_slice(&expanded_exts);
    Ok(out)
}
