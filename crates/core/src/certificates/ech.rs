use std::io;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES;
use rustls::crypto::hpke::HpkePrivateKey;
use rustls::pki_types::EchConfigListBytes;
use rustls::server::ServerEchConfig;

use super::invalid;

pub(crate) fn parse_server_ech_configs(
    ech_key: Option<&str>,
    ech_config: Option<&str>,
) -> io::Result<Vec<ServerEchConfig>> {
    let key_str = ech_key.map(str::trim).filter(|s| !s.is_empty());
    let cfg_str = ech_config.map(str::trim).filter(|s| !s.is_empty());

    let Some(key_str) = key_str else {
        if cfg_str.is_some() {
            return Err(invalid("ech_config requires ech_key"));
        }
        return Ok(Vec::new());
    };

    let key_bytes = decode_base64(key_str, "ech_key")?;
    let extra_cfg_bytes = match cfg_str {
        Some(s) => Some(decode_base64(s, "ech_config")?),
        None => None,
    };

    // 1) v2board Helper::generateEchKeyPair format:
    //    u16(cfg_len) || ECHConfig || u16(num_keys) || (u8(config_id) || u16(priv_len) || priv_key)*
    if let Some(configs) = try_parse_helper_ech_keys(&key_bytes) {
        if let Some(cfg_bytes) = extra_cfg_bytes.as_deref() {
            validate_extra_ech_config(cfg_bytes)?;
        }
        return Ok(configs);
    }

    // 2) Go crypto/tls MarshalECHKeys format:
    //    (u16(priv_len) || priv_key || u16(cfg_len) || ECHConfig/ECHConfigList)+
    if let Some(configs) = try_parse_go_ech_keys(&key_bytes) {
        if let Some(cfg_bytes) = extra_cfg_bytes.as_deref() {
            validate_extra_ech_config(cfg_bytes)?;
        }
        return Ok(configs);
    }

    // 3) Raw HPKE private key bytes paired with explicit ech_config
    if let Some(cfg_bytes) = extra_cfg_bytes.as_deref()
        && matches!(key_bytes.len(), 32 | 48 | 66)
        && let Ok(configs) = parse_ech_config_with_key(cfg_bytes, &key_bytes)
    {
        return Ok(configs);
    }

    Err(invalid("invalid ECH ech_key / ech_config encoding"))
}

fn decode_base64(input: &str, field: &str) -> io::Result<Vec<u8>> {
    let cleaned: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(decoded) = engine.decode(cleaned.as_bytes())
            && !decoded.is_empty()
        {
            return Ok(decoded);
        }
    }
    Err(invalid(&format!("invalid base64 in {field}")))
}

fn read_u16(bytes: &[u8], pos: &mut usize) -> Option<usize> {
    let hi = *bytes.get(*pos)?;
    let lo = *bytes.get(*pos + 1)?;
    *pos += 2;
    Some(u16::from_be_bytes([hi, lo]) as usize)
}

fn parse_ech_config_with_key(
    cfg_bytes: &[u8],
    priv_bytes: &[u8],
) -> Result<Vec<ServerEchConfig>, rustls::Error> {
    if let Ok(single) = ServerEchConfig::from_single_config(
        cfg_bytes,
        HpkePrivateKey::from(priv_bytes.to_vec()),
        ALL_SUPPORTED_SUITES,
    ) {
        return Ok(vec![single]);
    }
    ServerEchConfig::from_config_list(
        EchConfigListBytes::from(cfg_bytes),
        HpkePrivateKey::from(priv_bytes.to_vec()),
        ALL_SUPPORTED_SUITES,
    )
}

fn validate_extra_ech_config(cfg_bytes: &[u8]) -> io::Result<()> {
    // Validate that extra ech_config decodes as a single ECHConfig or ECHConfigList.
    parse_ech_config_with_key(cfg_bytes, &[0u8; 32])
        .map(|_| ())
        .map_err(|_| invalid("invalid ech_config payload"))
}

fn try_parse_helper_ech_keys(bytes: &[u8]) -> Option<Vec<ServerEchConfig>> {
    let mut pos = 0;
    let cfg_len = read_u16(bytes, &mut pos)?;
    if cfg_len < 4 {
        return None;
    }
    let cfg_bytes = bytes.get(pos..pos + cfg_len)?;
    pos += cfg_len;
    let num_keys = read_u16(bytes, &mut pos)?;
    if num_keys == 0 {
        return None;
    }

    let mut out = Vec::with_capacity(num_keys);
    for _ in 0..num_keys {
        let config_id = *bytes.get(pos)?;
        pos += 1;
        let priv_len = read_u16(bytes, &mut pos)?;
        if priv_len == 0 {
            return None;
        }
        let priv_bytes = bytes.get(pos..pos + priv_len)?;
        pos += priv_len;

        let configs = parse_ech_config_with_key(cfg_bytes, priv_bytes).ok()?;
        for cfg in configs {
            if cfg.config_id() == config_id {
                out.push(cfg);
            }
        }
    }
    if pos != bytes.len() || out.is_empty() {
        return None;
    }
    Some(out)
}

fn try_parse_go_ech_keys(bytes: &[u8]) -> Option<Vec<ServerEchConfig>> {
    let mut pos = 0;
    let mut out = Vec::new();
    while pos < bytes.len() {
        let priv_len = read_u16(bytes, &mut pos)?;
        if priv_len == 0 {
            return None;
        }
        let priv_bytes = bytes.get(pos..pos + priv_len)?;
        pos += priv_len;
        let cfg_len = read_u16(bytes, &mut pos)?;
        if cfg_len < 4 {
            return None;
        }
        let cfg_bytes = bytes.get(pos..pos + cfg_len)?;
        pos += cfg_len;
        let configs = parse_ech_config_with_key(cfg_bytes, priv_bytes).ok()?;
        out.extend(configs);
    }
    if out.is_empty() {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls::client::{EchConfig, EchGreaseConfig, EchMode, EchStatus};
    use rustls::crypto::aws_lc_rs;
    use rustls::crypto::hpke::Hpke;
    use rustls::crypto::aws_lc_rs::hpke::{
        ALL_SUPPORTED_SUITES, DH_KEM_X25519_HKDF_SHA256_AES_128,
    };
    use rustls::pki_types::{CertificateDer, EchConfigListBytes, PrivateKeyDer, ServerName};
    use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn build_v18_ech_config(config_id: u8, pub_key: &[u8], public_name: &str) -> Vec<u8> {
        let mut contents = Vec::new();
        contents.push(config_id);
        contents.extend_from_slice(&0x0020u16.to_be_bytes()); // DHKEM(X25519, HKDF-SHA256)
        contents.extend_from_slice(&(pub_key.len() as u16).to_be_bytes());
        contents.extend_from_slice(pub_key);
        let suites: [u8; 12] = [
            0x00, 0x01, 0x00, 0x01, // HKDF-SHA256 / AES-128-GCM
            0x00, 0x01, 0x00, 0x02, // HKDF-SHA256 / AES-256-GCM
            0x00, 0x01, 0x00, 0x03, // HKDF-SHA256 / ChaCha20-Poly1305
        ];
        contents.extend_from_slice(&(suites.len() as u16).to_be_bytes());
        contents.extend_from_slice(&suites);
        contents.push(0); // maximum_name_length
        contents.push(public_name.len() as u8);
        contents.extend_from_slice(public_name.as_bytes());
        contents.extend_from_slice(&0u16.to_be_bytes()); // extensions

        let mut cfg = Vec::new();
        cfg.extend_from_slice(&0xfe0du16.to_be_bytes());
        cfg.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        cfg.extend_from_slice(&contents);
        cfg
    }

    fn helper_php_ech_key(cfg: &[u8], config_id: u8, priv_key: &[u8]) -> String {
        let mut raw = Vec::new();
        raw.extend_from_slice(&(cfg.len() as u16).to_be_bytes());
        raw.extend_from_slice(cfg);
        raw.extend_from_slice(&1u16.to_be_bytes());
        raw.push(config_id);
        raw.extend_from_slice(&(priv_key.len() as u16).to_be_bytes());
        raw.extend_from_slice(priv_key);
        STANDARD.encode(raw)
    }

    fn go_marshal_ech_key(cfg: &[u8], priv_key: &[u8]) -> String {
        let mut raw = Vec::new();
        raw.extend_from_slice(&(priv_key.len() as u16).to_be_bytes());
        raw.extend_from_slice(priv_key);
        raw.extend_from_slice(&(cfg.len() as u16).to_be_bytes());
        raw.extend_from_slice(cfg);
        STANDARD.encode(raw)
    }

    fn drive_handshake(client: &mut ClientConnection, server: &mut ServerConnection) {
        let mut buf = Vec::new();
        for _ in 0..16 {
            buf.clear();
            while client.wants_write() {
                client.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                let mut r = &buf[..];
                server.read_tls(&mut r).unwrap();
                server.process_new_packets().unwrap();
            }
            buf.clear();
            while server.wants_write() {
                server.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                let mut r = &buf[..];
                client.read_tls(&mut r).unwrap();
                client.process_new_packets().unwrap();
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert!(!client.is_handshaking());
        assert!(!server.is_handshaking());
    }

    #[test]
    fn parses_helper_php_and_go_ech_key_formats_and_rejects_bad_inputs() {
        let (kp_pub, kp_priv) = DH_KEM_X25519_HKDF_SHA256_AES_128
            .generate_key_pair()
            .unwrap();
        let cfg = build_v18_ech_config(7, &kp_pub.0, "public.example");
        let helper_key = helper_php_ech_key(&cfg, 7, kp_priv.secret_bytes());
        let go_key = go_marshal_ech_key(&cfg, kp_priv.secret_bytes());
        let cfg_b64 = STANDARD.encode(&cfg);

        let parsed_helper = parse_server_ech_configs(Some(&helper_key), Some(&cfg_b64)).unwrap();
        assert_eq!(parsed_helper.len(), 1);
        assert_eq!(parsed_helper[0].config_id(), 7);
        assert_eq!(parsed_helper[0].public_name(), "public.example");

        let parsed_go = parse_server_ech_configs(Some(&go_key), None).unwrap();
        assert_eq!(parsed_go.len(), 1);
        assert_eq!(parsed_go[0].config_id(), 7);

        assert!(parse_server_ech_configs(None, Some(&cfg_b64)).is_err());
        assert!(parse_server_ech_configs(Some("!!!not-b64!!!"), None).is_err());
    }

    #[test]
    fn real_rustls_client_server_ech_handshake_accept_and_retry_configs() {
        let (kp_pub, kp_priv) = DH_KEM_X25519_HKDF_SHA256_AES_128
            .generate_key_pair()
            .unwrap();
        let cfg = build_v18_ech_config(42, &kp_pub.0, "public.example");
        let helper_key = helper_php_ech_key(&cfg, 42, kp_priv.secret_bytes());
        let ech_configs = parse_server_ech_configs(Some(&helper_key), None).unwrap();
        let ech_config_list = ech_configs[0].encoded_config_list();

        let cert = rcgen::generate_simple_self_signed(vec![
            "secret.internal".to_string(),
            "public.example".to_string(),
        ])
        .unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();
        let roots = Arc::new(roots);

        let provider = Arc::new(aws_lc_rs::default_provider());
        let mut server_cfg = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        server_cfg.ech_configs = ech_configs.clone();
        let server_cfg = Arc::new(server_cfg);

        // 1. Accepted ECH handshake
        let client_ech =
            EchConfig::new(EchConfigListBytes::from(ech_config_list.as_slice()), ALL_SUPPORTED_SUITES)
                .unwrap();
        let client_cfg = Arc::new(
            ClientConfig::builder_with_provider(provider.clone())
                .with_ech(EchMode::Enable(client_ech))
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth(),
        );
        let mut client =
            ClientConnection::new(client_cfg, ServerName::try_from("secret.internal").unwrap())
                .unwrap();
        // Capture initial outer ClientHello record and verify peek_inner_sni extracts inner SNI
        let mut ch_bytes = Vec::new();
        client.write_tls(&mut ch_bytes).unwrap();
        assert_eq!(
            rustls::server::peek_inner_sni(&ch_bytes, &ech_configs).as_deref(),
            Some("secret.internal")
        );

        let mut server = ServerConnection::new(server_cfg.clone()).unwrap();
        let mut r = &ch_bytes[..];
        server.read_tls(&mut r).unwrap();
        server.process_new_packets().unwrap();
        drive_handshake(&mut client, &mut server);
        assert_eq!(client.ech_status(), EchStatus::Accepted);
        assert_eq!(server.server_name(), Some("secret.internal"));

        // 2. GREASE ECH continues cleanly using outer SNI
        let (grease_pub, _) = DH_KEM_X25519_HKDF_SHA256_AES_128
            .generate_key_pair()
            .unwrap();
        let grease = EchGreaseConfig::new(DH_KEM_X25519_HKDF_SHA256_AES_128, grease_pub);
        let grease_cfg = Arc::new(
            ClientConfig::builder_with_provider(provider.clone())
                .with_ech(EchMode::Grease(grease))
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth(),
        );
        let mut client_g =
            ClientConnection::new(grease_cfg, ServerName::try_from("public.example").unwrap())
                .unwrap();
        let mut server_g = ServerConnection::new(server_cfg.clone()).unwrap();
        drive_handshake(&mut client_g, &mut server_g);
        assert_eq!(client_g.ech_status(), EchStatus::Grease);
        assert_eq!(server_g.server_name(), Some("public.example"));

        // 3. Stale/wrong ECH key is rejected and returns retry_configs from server
        let (wrong_pub, _) = DH_KEM_X25519_HKDF_SHA256_AES_128
            .generate_key_pair()
            .unwrap();
        let wrong_cfg = build_v18_ech_config(99, &wrong_pub.0, "public.example");
        let mut wrong_list = Vec::new();
        wrong_list.extend_from_slice(&(wrong_cfg.len() as u16).to_be_bytes());
        wrong_list.extend_from_slice(&wrong_cfg);
        let wrong_ech =
            EchConfig::new(EchConfigListBytes::from(wrong_list.as_slice()), ALL_SUPPORTED_SUITES)
                .unwrap();
        let wrong_client_cfg = Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_ech(EchMode::Enable(wrong_ech))
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let mut client_w = ClientConnection::new(
            wrong_client_cfg,
            ServerName::try_from("secret.internal").unwrap(),
        )
        .unwrap();
        let mut server_w = ServerConnection::new(server_cfg).unwrap();
        let mut buf = Vec::new();
        let mut rejected_with_retry = false;
        for _ in 0..8 {
            buf.clear();
            while client_w.wants_write() {
                client_w.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                let mut r = &buf[..];
                server_w.read_tls(&mut r).unwrap();
                let _ = server_w.process_new_packets();
            }
            buf.clear();
            while server_w.wants_write() {
                server_w.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                let mut r = &buf[..];
                client_w.read_tls(&mut r).unwrap();
                if let Err(rustls::Error::PeerIncompatible(
                    rustls::PeerIncompatible::ServerRejectedEncryptedClientHello(Some(retries)),
                )) = client_w.process_new_packets()
                {
                    assert!(!retries.is_empty());
                    rejected_with_retry = true;
                    break;
                }
            }
        }
        assert!(rejected_with_retry);
    }

    #[tokio::test]
    async fn tls_server_handler_routes_ech_inner_sni_when_unknown_outer_rejected() {
        use rustc_hash::FxHashMap;
        use crate::client_proxy_selector::ClientProxySelector;
        use crate::resolver::NativeResolver;
        use crate::tcp::tcp_handler::{TcpServerHandler, TcpServerSetupResult};
        use crate::tls_server_handler::{InnerProtocol, TlsServerHandler, TlsServerTarget};

        let (kp_pub, kp_priv) = DH_KEM_X25519_HKDF_SHA256_AES_128
            .generate_key_pair()
            .unwrap();
        let cfg = build_v18_ech_config(55, &kp_pub.0, "public.example");
        let helper_key = helper_php_ech_key(&cfg, 55, kp_priv.secret_bytes());
        let ech_configs = parse_server_ech_configs(Some(&helper_key), None).unwrap();
        let ech_list = ech_configs[0].encoded_config_list();

        let cert = rcgen::generate_simple_self_signed(vec!["secret.internal".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();

        let provider = Arc::new(aws_lc_rs::default_provider());
        let mut server_cfg = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        server_cfg.ech_configs = ech_configs;

        #[derive(Debug)]
        struct EchoReady;
        #[async_trait::async_trait]
        impl TcpServerHandler for EchoReady {
            async fn setup_server_stream(
                &self,
                mut server_stream: Box<dyn crate::async_stream::AsyncStream>,
            ) -> io::Result<TcpServerSetupResult> {
                let mut b = [0u8; 4];
                server_stream.read_exact(&mut b).await?;
                server_stream.write_all(&b).await?;
                server_stream.flush().await?;
                Ok(TcpServerSetupResult::Session(Box::pin(async {})))
            }
        }

        let mut sni_targets = FxHashMap::default();
        let selector = Arc::new(ClientProxySelector::new(Vec::new()));
        sni_targets.insert(
            "secret.internal".to_string(),
            TlsServerTarget::Tls {
                certificate_source: None,
                server_config: Arc::new(server_cfg),
                effective_selector: selector,
                inner_protocol: InnerProtocol::Normal(Box::new(EchoReady)),
            },
        );
        let handler = TlsServerHandler::new(
            sni_targets,
            None, // reject_unknown_sni: no default target!
            None,
            Arc::new(NativeResolver::new()),
        );

        let ech_client_cfg = Arc::new(
            ClientConfig::builder_with_provider(provider.clone())
                .with_ech(EchMode::Enable(
                    EchConfig::new(EchConfigListBytes::from(ech_list.as_slice()), ALL_SUPPORTED_SUITES)
                        .unwrap(),
                ))
                .unwrap()
                .with_root_certificates(Arc::new(roots.clone()))
                .with_no_client_auth(),
        );
        let (srv_io, cli_io) = tokio::io::duplex(32768);
        let srv_task = tokio::spawn(async move {
            handler.setup_server_stream(Box::new(srv_io)).await
        });
        let connector = tokio_rustls::TlsConnector::from(ech_client_cfg);
        let mut tls_cli = connector
            .connect(ServerName::try_from("secret.internal").unwrap(), cli_io)
            .await
            .unwrap();
        tls_cli.write_all(b"ping").await.unwrap();
        tls_cli.flush().await.unwrap();
        let mut reply = [0u8; 4];
        tls_cli.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");
        assert!(matches!(srv_task.await.unwrap().unwrap(), TcpServerSetupResult::Session(_)));
    }

    #[tokio::test]
    async fn tls_server_handler_reject_unknown_sni_sends_retry_configs_and_blocks_unknown() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use rustc_hash::FxHashMap;
        use crate::client_proxy_selector::ClientProxySelector;
        use crate::resolver::NativeResolver;
        use crate::tcp::tcp_handler::{TcpServerHandler, TcpServerSetupResult};
        use crate::tls_server_handler::{InnerProtocol, TlsServerHandler, TlsServerTarget};

        let (kp_pub, kp_priv) = DH_KEM_X25519_HKDF_SHA256_AES_128
            .generate_key_pair()
            .unwrap();
        let cfg = build_v18_ech_config(55, &kp_pub.0, "public.example.com");
        let helper_key = helper_php_ech_key(&cfg, 55, kp_priv.secret_bytes());
        let ech_configs = parse_server_ech_configs(Some(&helper_key), None).unwrap();
        let ech_list = ech_configs[0].encoded_config_list();

        let cert = rcgen::generate_simple_self_signed(vec![
            "secret.internal.test".to_string(),
            "public.example.com".to_string(),
        ])
        .unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();
        let roots = Arc::new(roots);

        let provider = Arc::new(aws_lc_rs::default_provider());
        let mut server_cfg = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        server_cfg.ech_configs = ech_configs;

        #[derive(Debug)]
        struct EchoGuarded(Arc<AtomicBool>);
        #[async_trait::async_trait]
        impl TcpServerHandler for EchoGuarded {
            async fn setup_server_stream(
                &self,
                mut server_stream: Box<dyn crate::async_stream::AsyncStream>,
            ) -> io::Result<TcpServerSetupResult> {
                self.0.store(true, Ordering::SeqCst);
                let mut b = [0u8; 4];
                server_stream.read_exact(&mut b).await?;
                server_stream.write_all(&b).await?;
                server_stream.flush().await?;
                Ok(TcpServerSetupResult::Session(Box::pin(async {})))
            }
        }

        let inner_invoked = Arc::new(AtomicBool::new(false));
        let mut sni_targets = FxHashMap::default();
        let selector = Arc::new(ClientProxySelector::new(Vec::new()));
        sni_targets.insert(
            "secret.internal.test".to_string(),
            TlsServerTarget::Tls {
                certificate_source: None,
                server_config: Arc::new(server_cfg),
                effective_selector: selector,
                inner_protocol: InnerProtocol::Normal(Box::new(EchoGuarded(inner_invoked.clone()))),
            },
        );
        let handler = Arc::new(TlsServerHandler::new(
            sni_targets,
            None, // reject_unknown_sni: true
            None,
            Arc::new(NativeResolver::new()),
        ));

        // (a) Valid ECH -> EchStatus::Accepted and inner proxy works
        let ech_client_cfg = Arc::new(
            ClientConfig::builder_with_provider(provider.clone())
                .with_ech(EchMode::Enable(
                    EchConfig::new(EchConfigListBytes::from(ech_list.as_slice()), ALL_SUPPORTED_SUITES)
                        .unwrap(),
                ))
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth(),
        );
        let (srv_io, cli_io) = tokio::io::duplex(32768);
        let h = handler.clone();
        let srv_task = tokio::spawn(async move { h.setup_server_stream(Box::new(srv_io)).await });
        let mut tls_cli = tokio_rustls::TlsConnector::from(ech_client_cfg)
            .connect(ServerName::try_from("secret.internal.test").unwrap(), cli_io)
            .await
            .unwrap();
        assert_eq!(tls_cli.get_ref().1.ech_status(), EchStatus::Accepted);
        tls_cli.write_all(b"ping").await.unwrap();
        tls_cli.flush().await.unwrap();
        let mut reply = [0u8; 4];
        tls_cli.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");
        assert!(matches!(srv_task.await.unwrap().unwrap(), TcpServerSetupResult::Session(_)));
        assert!(inner_invoked.swap(false, Ordering::SeqCst));

        // (b) Wrong/stale ECH key -> client receives ServerRejectedEncryptedClientHello(Some(retry_configs))
        let (wrong_pub, _) = DH_KEM_X25519_HKDF_SHA256_AES_128
            .generate_key_pair()
            .unwrap();
        let wrong_cfg = build_v18_ech_config(99, &wrong_pub.0, "public.example.com");
        let mut wrong_list = Vec::new();
        wrong_list.extend_from_slice(&(wrong_cfg.len() as u16).to_be_bytes());
        wrong_list.extend_from_slice(&wrong_cfg);
        let wrong_client_cfg = Arc::new(
            ClientConfig::builder_with_provider(provider.clone())
                .with_ech(EchMode::Enable(
                    EchConfig::new(
                        EchConfigListBytes::from(wrong_list.as_slice()),
                        ALL_SUPPORTED_SUITES,
                    )
                    .unwrap(),
                ))
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth(),
        );
        let (srv_io, cli_io) = tokio::io::duplex(32768);
        let h = handler.clone();
        let srv_task = tokio::spawn(async move { h.setup_server_stream(Box::new(srv_io)).await });
        let cli_err = tokio_rustls::TlsConnector::from(wrong_client_cfg)
            .connect(ServerName::try_from("secret.internal.test").unwrap(), cli_io)
            .await
            .unwrap_err();
        let rustls_err = cli_err
            .get_ref()
            .and_then(|e| e.downcast_ref::<rustls::Error>())
            .expect("expected rustls::Error from rejected ECH");
        match rustls_err {
            rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::ServerRejectedEncryptedClientHello(Some(retries)),
            ) => {
                assert!(!retries.is_empty());
            }
            other => panic!("expected ServerRejectedEncryptedClientHello(Some(..)), got {other:?}"),
        }
        assert!(srv_task.await.unwrap().is_err());
        assert!(!inner_invoked.load(Ordering::SeqCst));

        // (c) Plain non-ECH unknown SNI (even public.example.com) and GREASE ECH to unknown SNI -> rejected
        let plain_client_cfg = Arc::new(
            ClientConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth(),
        );
        for plain_sni in ["public.example.com", "unknown.example.com"] {
            let (srv_io, cli_io) = tokio::io::duplex(32768);
            let h = handler.clone();
            let srv_task = tokio::spawn(async move { h.setup_server_stream(Box::new(srv_io)).await });
            let cli_res = tokio_rustls::TlsConnector::from(plain_client_cfg.clone())
                .connect(ServerName::try_from(plain_sni).unwrap(), cli_io)
                .await;
            assert!(cli_res.is_err());
            let srv_err = srv_task.await.unwrap().err().expect("expected server err");
            assert!(srv_err.to_string().contains("No default target for unknown SNI"));
            assert!(!inner_invoked.load(Ordering::SeqCst));
        }

        // (d) Valid ECH decrypting to forbidden inner SNI -> rejected without invoking inner handler
        let ech_client_cfg = Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_ech(EchMode::Enable(
                    EchConfig::new(EchConfigListBytes::from(ech_list.as_slice()), ALL_SUPPORTED_SUITES)
                        .unwrap(),
                ))
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let (srv_io, cli_io) = tokio::io::duplex(32768);
        let h = handler.clone();
        let srv_task = tokio::spawn(async move { h.setup_server_stream(Box::new(srv_io)).await });
        let cli_res = tokio_rustls::TlsConnector::from(ech_client_cfg)
            .connect(ServerName::try_from("forbidden.internal.test").unwrap(), cli_io)
            .await;
        assert!(cli_res.is_err());
        let srv_err = srv_task.await.unwrap().err().expect("expected server err");
        assert!(srv_err.to_string().contains("No default target for unknown SNI: forbidden.internal.test"));
        assert!(!inner_invoked.load(Ordering::SeqCst));
    }
}
