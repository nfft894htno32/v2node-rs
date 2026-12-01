use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use e2e_tests::clients::protocols::{
    Hysteria2Client, TuicClient, VlessOptions, VmessCipher, anytls_connect, decode_quic_varint,
    encode_hy2_tcp_req, encode_vless_request_header, ss_tcp_connect, trojan_connect, vless_connect,
    vmess_aead_connect,
};
use e2e_tests::clients::proxy_proto::{ProxyV2Cmd, encode_v1_tcp4, encode_v2_tcp4};
use e2e_tests::clients::ss_udp::SsUdpClient;
use e2e_tests::clients::transports::{
    RealityParams, XhttpClientConfig, XhttpPacketUpClient, connect_grpc, connect_h2,
    connect_httpupgrade, connect_reality, connect_reality_strict, connect_reality_with_alpn,
    connect_ws, connect_xhttp_stream, wrap_tcp_http_obfs, wrap_tls,
};
use e2e_tests::clients::{BoxStream, DEFAULT_IO_TIMEOUT, TargetAddr, tcp_connect_timeout};
use e2e_tests::fixtures::{
    PanelUser, V1ConfigBuilder, V2ConfigBuilder, build_large_geodat_sites, generate_ech_keypair,
    generate_reality_keypair, ss2022_server_key, ss2022_user_key, vless_tcp_echo,
};
use e2e_tests::mock_dns_acme::{
    CloudflareCredentials, DnsProviderKind, MockAcmeServer, MockCloudflareServer, MockDnsStore,
    MockDohServer,
};
use e2e_tests::mock_panel::{EndpointKind, MockPanel, PanelFault};
use e2e_tests::mock_upstream::{
    DnsUdpSink, HttpSniProbeServer, Socks5StubServer, TcpEchoServer, UdpEchoServer,
};
use e2e_tests::node_runner::{NodeConfigBuilder, NodeProcess, NodeSpec, resolve_node_bin};
use e2e_tests::{TempWorkspace, alloc_dual_port, alloc_tcp_port, alloc_udp_port};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::pki_types::CertificateDer;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

fn write_self_signed_tls_settings(
    ws: &TempWorkspace,
    tag: &str,
    domain: &str,
) -> (Value, String, Vec<u8>) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec![domain.to_string(), "127.0.0.1".to_string()]).unwrap();
    let cert_pem = cert.pem();
    let cert_der = cert.der().to_vec();
    let key_pem = signing_key.serialize_pem();
    let cert_path = ws
        .write_file(&format!("{tag}.cer"), cert_pem.as_bytes())
        .unwrap();
    let key_path = ws
        .write_file(&format!("{tag}.key"), key_pem.as_bytes())
        .unwrap();
    let settings = json!({
        "cert_mode": "file",
        "cert_file": cert_path,
        "key_file": key_path,
        "server_name": domain,
    });
    (settings, cert_pem, cert_der)
}

async fn assert_stream_echo(stream: &mut BoxStream, payload: &[u8]) {
    tokio::time::timeout(DEFAULT_IO_TIMEOUT, async {
        stream.write_all(payload).await?;
        stream.flush().await?;
        let mut got = vec![0u8; payload.len()];
        stream.read_exact(&mut got).await?;
        anyhow::ensure!(
            got == payload,
            "echo mismatch: got {}B, expected {}B",
            got.len(),
            payload.len()
        );
        Ok::<_, anyhow::Error>(())
    })
    .await
    .expect("echo I/O timed out")
    .expect("echo I/O failed");
}

async fn try_stream_echo(stream: &mut BoxStream, payload: &[u8]) -> anyhow::Result<()> {
    tokio::time::timeout(DEFAULT_IO_TIMEOUT, async {
        stream.write_all(payload).await?;
        stream.flush().await?;
        let mut got = vec![0u8; payload.len()];
        stream.read_exact(&mut got).await?;
        anyhow::ensure!(got == payload, "echo mismatch");
        Ok(())
    })
    .await?
}

async fn stream_bulk_echo(stream: BoxStream, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut out = vec![0u8; payload.len()];
    let p_clone = payload.to_vec();
    let (mut rd, mut wr) = tokio::io::split(stream);
    let write_fut = async move {
        wr.write_all(&p_clone).await?;
        wr.flush().await?;
        Ok::<_, anyhow::Error>(())
    };
    let read_fut = async {
        rd.read_exact(&mut out).await?;
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(write_fut, read_fut)?;
    Ok(out)
}

fn write_geo_files(ws: &TempWorkspace, site_bytes: Option<&[u8]>, ip_bytes: Option<&[u8]>) {
    if let Some(b) = site_bytes {
        ws.write_file("data/geosite.dat", b).unwrap();
        ws.write_file("data/geo/geosite.dat", b).unwrap();
        ws.write_file("geo/geosite.dat", b).unwrap();
    }
    if let Some(b) = ip_bytes {
        ws.write_file("data/geoip.dat", b).unwrap();
        ws.write_file("data/geo/geoip.dat", b).unwrap();
        ws.write_file("geo/geoip.dat", b).unwrap();
    }
}

fn build_dns_a_query(txid: u16, qname: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in qname.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt
}

async fn wait_for_pushed_at_least(
    panel: &MockPanel,
    uid: u64,
    min_up_down: i64,
    timeout: Duration,
) -> [i64; 2] {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let tot = panel.total_pushed_for_uid(uid);
        if tot[0] >= min_up_down && tot[1] >= min_up_down {
            return tot;
        }
        if tokio::time::Instant::now() >= deadline {
            return tot;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn quic_peer_leaf_der(conn: &quinn::Connection) -> anyhow::Result<Vec<u8>> {
    let id = conn
        .peer_identity()
        .ok_or_else(|| anyhow::anyhow!("missing quic peer_identity"))?;
    let certs = id
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| anyhow::anyhow!("unexpected peer_identity type"))?;
    Ok(certs[0].as_ref().to_vec())
}

async fn connect_hy2_ready(
    addr: SocketAddr,
    sni: &str,
    auth: &str,
    salamander: Option<&str>,
) -> (Hysteria2Client, u16) {
    for _ in 0..35 {
        if let Ok((c, st)) = Hysteria2Client::connect(addr, sni, auth, salamander).await {
            return (c, st);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out connecting Hysteria2 at {addr}");
}

async fn connect_tuic_ready(
    ep: &quinn::Endpoint,
    addr: SocketAddr,
    sni: &str,
    uuid: &str,
    zero_rtt: bool,
) -> (TuicClient, bool) {
    for _ in 0..35 {
        if let Ok(res) =
            TuicClient::connect_with_endpoint(ep, addr, sni, uuid, uuid, zero_rtt).await
        {
            return res;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out connecting TUIC at {addr}");
}

fn assert_node_healthy(node: &mut NodeProcess) {
    assert!(
        node.try_wait().unwrap().is_none(),
        "node exited unexpectedly; logs: {:?}",
        node.logs_snapshot()
    );
    assert!(
        !node.logs_snapshot().iter().any(|l| l.contains("panicked at")),
        "node panicked: {:?}",
        node.logs_snapshot()
    );
}

// ============================================================================
// Pair 1: VLESS + Vision + REALITY (xver: "0") + PROXY protocol v2 + route_only SNI block
// ============================================================================

#[tokio::test]
async fn t3_01_vless_vision_reality_xver_proxy_v2_route_only_sni_block() {
    let inner_probe = HttpSniProbeServer::start_tls(vec!["allowed.t3.test".into()])
        .await
        .unwrap();
    let fallback_probe = HttpSniProbeServer::start_tls(vec!["reality.t3.test".into()])
        .await
        .unwrap();
    let panel = MockPanel::start("tok-t3-01").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "30100001-0000-4000-8000-000000000001");
    let (priv_b64, pub_b64, sid) = generate_reality_keypair();
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("tcp")
            .network_settings(json!({ "acceptProxyProtocol": true }))
            .flow(Some("xtls-rprx-vision".into()))
            .tls(
                2,
                json!({
                    "server_names": ["reality.t3.test"],
                    "dest": "127.0.0.1",
                    "server_port": fallback_probe.addr().port(),
                    "private_key": priv_b64,
                    "short_ids": [sid.clone()],
                    "xver": "0"
                }),
            )
            .routes(vec![json!({
                "id": 1,
                "match": ["domain:blocked.t3.test"],
                "action": "block",
                "action_value": null,
            })])
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .dns_hijack(false)
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t3-01"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10))
        .await
        .unwrap();

    let spoof_src = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 31), 50001);
    let dst = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);

    // 1. Positive: PROXY v2 + REALITY + VLESS Vision + unresolvable allowed SNI -> reaches inner_probe
    let mut tcp1 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    tcp1.write_all(&encode_v2_tcp4(ProxyV2Cmd::Proxy, spoof_src, dst, &[]))
        .await
        .unwrap();
    let r1 = connect_reality(
        Box::new(tcp1),
        &RealityParams {
            sni: "reality.t3.test".into(),
            server_pub_b64url: pub_b64.clone(),
            short_id_hex: sid.clone(),
            valid_auth: true,
            timestamp_override: None,
        },
    )
    .await
    .unwrap();
    let s1 = vless_connect(
        Box::new(r1),
        &u1.uuid,
        &inner_probe.addr().into(),
        &VlessOptions {
            flow: Some("xtls-rprx-vision".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let mut tls1 = wrap_tls(
        s1,
        "allowed.t3.test",
        inner_probe.cert_pem.as_deref(),
        &[b"http/1.1"],
        None,
    )
    .await
    .unwrap();
    tls1.write_all(b"GET /ok HTTP/1.1\r\nHost: allowed.t3.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    tokio::time::timeout(DEFAULT_IO_TIMEOUT, tls1.read_to_end(&mut resp))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&resp).contains("200 OK"));
    {
        let caps = inner_probe.captures.lock().unwrap();
        assert_eq!(caps.len(), 1);
        assert_eq!(caps[0].sni.as_deref(), Some("allowed.t3.test"));
    }

    // 2. route_only forged SNI block: blocked.t3.test blocked before reaching inner_probe
    let mut tcp2 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    tcp2.write_all(&encode_v2_tcp4(ProxyV2Cmd::Proxy, spoof_src, dst, &[]))
        .await
        .unwrap();
    let r2 = connect_reality(
        Box::new(tcp2),
        &RealityParams {
            sni: "reality.t3.test".into(),
            server_pub_b64url: pub_b64.clone(),
            short_id_hex: sid.clone(),
            valid_auth: true,
            timestamp_override: None,
        },
    )
    .await
    .unwrap();
    let s2 = vless_connect(
        Box::new(r2),
        &u1.uuid,
        &inner_probe.addr().into(),
        &VlessOptions {
            flow: Some("xtls-rprx-vision".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(
        wrap_tls(s2, "blocked.t3.test", None, &[b"http/1.1"], None)
            .await
            .is_err(),
        "route_only must block forged SNI domain:blocked.t3.test"
    );
    assert_eq!(inner_probe.captures.lock().unwrap().len(), 1);

    // 3. Negative control: REALITY without mandatory PROXY protocol v2 prefix must fail
    let tcp_raw = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    assert!(
        connect_reality(
            Box::new(tcp_raw),
            &RealityParams {
                sni: "reality.t3.test".into(),
                server_pub_b64url: pub_b64,
                short_id_hex: sid,
                valid_auth: true,
                timestamp_override: None,
            },
        )
        .await
        .is_err(),
        "raw REALITY without PROXY v2 header must fail when acceptProxyProtocol is enabled"
    );

    assert_node_healthy(&mut node);
}

// ============================================================================
// Pair 2: VLESS + MLKEM768 (0rtt) + xhttp (xPaddingObfsMode, xmux, downloadSettings) + PayloadMeter push
// ============================================================================

#[tokio::test]
async fn t3_02_vless_mlkem768_xhttp_extra_payload_meter_push() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t3-02").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "30200001-0000-4000-8000-000000000001");
    let (enc_priv_b64, enc_pub_b64, _) = generate_reality_keypair();
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, ca_pem, _) = write_self_signed_tls_settings(&ws, "t3_02", "xh2.t3.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("xhttp")
            .network_settings(json!({
                "path": "/xh-mlkem",
                "host": "xh2.t3.test",
                "mode": "stream-up",
                "extra": {
                    "xPaddingObfsMode": true,
                    "xmux": {
                        "maxConcurrency": "8",
                        "hKeepAlivePeriod": 30
                    },
                    "downloadSettings": {
                        "address": "127.0.0.1",
                        "port": port,
                        "network": "xhttp",
                        "security": "tls",
                        "xhttpSettings": {
                            "path": "/xh-mlkem"
                        }
                    }
                }
            }))
            .tls(1, tls_settings)
            .encryption(
                Some("mlkem768x25519plus".into()),
                json!({
                    "mode": "native",
                    "rtt": "0rtt",
                    "ticket": "600s",
                    "private_key": enc_priv_b64,
                    "password": enc_pub_b64
                }),
            )
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t3-02"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10))
        .await
        .unwrap();

    // Negative control: plaintext VLESS without MLKEM768 encryption must fail on MLKEM-enabled node
    let tcp_bad = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls_bad = wrap_tls(Box::new(tcp_bad), "xh2.t3.test", Some(&ca_pem), &[b"h2"], None)
        .await
        .unwrap();
    let (xh_bad, _) = connect_xhttp_stream(
        tls_bad,
        None,
        &XhttpClientConfig {
            mode: "stream-up".into(),
            path: "/xh-mlkem".into(),
            host: "xh2.t3.test".into(),
            x_padding_obfs_mode: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let bad_res = async {
        let mut s = vless_connect(xh_bad, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
            .await?;
        try_stream_echo(&mut s, b"no-mlkem").await
    }
    .await;
    assert!(bad_res.is_err(), "plaintext VLESS must fail when MLKEM768 is configured");

    // Positive: XHTTP stream-up + separate downloadSettings + xPaddingObfsMode + VLESS MLKEM768 0rtt
    let tcp_up = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls_up = wrap_tls(Box::new(tcp_up), "xh2.t3.test", Some(&ca_pem), &[b"h2"], None)
        .await
        .unwrap();
    let tcp_dn = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls_dn = wrap_tls(Box::new(tcp_dn), "xh2.t3.test", Some(&ca_pem), &[b"h2"], None)
        .await
        .unwrap();
    let (xh, meta) = connect_xhttp_stream(
        tls_up,
        Some(tls_dn),
        &XhttpClientConfig {
            mode: "stream-up".into(),
            path: "/xh-mlkem".into(),
            host: "xh2.t3.test".into(),
            x_padding_obfs_mode: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(meta.status, 200);

    let enc_str = format!("mlkem768x25519plus.native.0rtt.{enc_pub_b64}");
    let mut vless = vless_connect(
        xh,
        &u1.uuid,
        &echo.addr().into(),
        &VlessOptions {
            encryption: Some(enc_str),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let payload = vec![0x5au8; 4096];
    assert_stream_echo(&mut vless, &payload).await;
    drop(vless);

    let pushed = wait_for_pushed_at_least(&panel, u1.id, 4096, Duration::from_secs(5)).await;
    assert_eq!(
        pushed, [4096, 4096],
        "PayloadMeter must bill exact 4096B net payload and exclude MLKEM768/XHTTP padding: {pushed:?}"
    );
    assert_node_healthy(&mut node);
}

// ============================================================================
// Pair 3: VLESS + network: "http" (H2) + TLS (ech custom) + speed_limit token bucket
// ============================================================================

#[tokio::test]
async fn t3_03_vless_h2_tls_ech_custom_speed_limit() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t3-03").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "30300001-0000-4000-8000-000000000001").with_speed_limit(1);
    let (ech_config_b64, ech_key_b64) = generate_ech_keypair("public.t3.test").unwrap();
    let (wrong_ech_cfg, _) = generate_ech_keypair("wrong.t3.test").unwrap();
    let ws = TempWorkspace::new().unwrap();
    let (mut tls_settings, ca_pem, _) =
        write_self_signed_tls_settings(&ws, "t3_03", "h2ech.t3.test");
    tls_settings["ech"] = json!("custom");
    tls_settings["ech_server_name"] = json!("public.t3.test");
    tls_settings["ech_config"] = json!(ech_config_b64);
    tls_settings["ech_key"] = json!(ech_key_b64);

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("http")
            .network_settings(json!({
                "host": ["h2ech.t3.test"],
                "path": "/h2-ech"
            }))
            .tls(1, tls_settings)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t3-03"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10))
        .await
        .unwrap();

    // Negative control: mismatched ECH config fails TLS handshake
    let tcp_bad = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    assert!(
        wrap_tls(
            Box::new(tcp_bad),
            "h2ech.t3.test",
            Some(&ca_pem),
            &[b"h2"],
            Some(&wrong_ech_cfg),
        )
        .await
        .is_err(),
        "wrong ECH config must fail TLS handshake"
    );

    // Positive: TLS + custom ECH + H2 + VLESS + 1 Mbps rate limit
    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls = wrap_tls(
        Box::new(tcp),
        "h2ech.t3.test",
        Some(&ca_pem),
        &[b"h2"],
        Some(&ech_config_b64),
    )
    .await
    .unwrap();
    let h2 = connect_h2(tls, "h2ech.t3.test", "/h2-ech", &[])
        .await
        .unwrap();
    let vless = vless_connect(h2, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();

    let payload = vec![0x33u8; 384 * 1024];
    let t0 = Instant::now();
    let got = stream_bulk_echo(vless, &payload).await.unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(got, payload);
    assert!(
        elapsed >= Duration::from_millis(1800),
        "384 KiB at 1 Mbps must take >= 1.8s over H2+ECH, took {elapsed:?}"
    );
    assert_node_healthy(&mut node);
}

// ============================================================================
// Pair 4: VMess + WS (host/headers) + trusted_x_forwarded_for + device_limit
// ============================================================================

#[tokio::test]
async fn t3_04_vmess_ws_headers_trusted_xff_device_limit() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t3-04").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "30400001-0000-4000-8000-000000000001").with_device_limit(1);
    let u2 = PanelUser::new(2, "30400002-0000-4000-8000-000000000002").with_device_limit(1);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vmess", port)
            .network("ws")
            .network_settings(json!({
                "path": "/ws4",
                "headers": {
                    "Host": "ws4.t3.test",
                    "X-Edge": "t3"
                }
            }))
            .extra_field("trusted_x_forwarded_for", json!(["127.0.0.1"]))
            .intervals(json!(30), json!(30))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone(), u2.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t3-04"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10))
        .await
        .unwrap();

    // Negative control: missing required X-Edge header rejected at WS handshake
    let tcp_bad = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    assert!(
        connect_ws(
            Box::new(tcp_bad),
            "ws4.t3.test",
            "/ws4",
            &[("X-Forwarded-For", "198.51.100.11")],
        )
        .await
        .is_err(),
        "WS missing required header X-Edge: t3 must be rejected"
    );

    // 1. u1 from XFF 198.51.100.11 succeeds
    let tcp1 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let ws1 = connect_ws(
        Box::new(tcp1),
        "ws4.t3.test",
        "/ws4",
        &[("X-Edge", "t3"), ("X-Forwarded-For", "198.51.100.11")],
    )
    .await
    .unwrap();
    let mut vm1 = vmess_aead_connect(ws1, &u1.uuid, &echo.addr().into(), VmessCipher::Aes128Gcm)
        .await
        .unwrap();
    assert_stream_echo(&mut vm1, b"u1-xff1").await;

    // 2. u2 from SAME XFF 198.51.100.11 succeeds ((uid, IpAddr) dual-key isolation)
    let tcp2 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let ws2 = connect_ws(
        Box::new(tcp2),
        "ws4.t3.test",
        "/ws4",
        &[("X-Edge", "t3"), ("X-Forwarded-For", "198.51.100.11")],
    )
    .await
    .unwrap();
    let mut vm2 = vmess_aead_connect(ws2, &u2.uuid, &echo.addr().into(), VmessCipher::Aes128Gcm)
        .await
        .unwrap();
    assert_stream_echo(&mut vm2, b"u2-xff1").await;

    // 3. u1 from 2nd XFF 198.51.100.12 rejected immediately (device_limit=1)
    let tcp3 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let ws3 = connect_ws(
        Box::new(tcp3),
        "ws4.t3.test",
        "/ws4",
        &[("X-Edge", "t3"), ("X-Forwarded-For", "198.51.100.12")],
    )
    .await
    .unwrap();
    let mut vm3 = vmess_aead_connect(ws3, &u1.uuid, &echo.addr().into(), VmessCipher::Aes128Gcm)
        .await
        .unwrap();
    assert!(
        try_stream_echo(&mut vm3, b"u1-xff2-blocked").await.is_err(),
        "u1 second XFF IP must be rejected by device_limit=1"
    );

    // 4. u1 from original XFF 198.51.100.11 still works
    let tcp4 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let ws4 = connect_ws(
        Box::new(tcp4),
        "ws4.t3.test",
        "/ws4",
        &[("X-Edge", "t3"), ("X-Forwarded-For", "198.51.100.11")],
    )
    .await
    .unwrap();
    let mut vm4 = vmess_aead_connect(ws4, &u1.uuid, &echo.addr().into(), VmessCipher::Aes128Gcm)
        .await
        .unwrap();
    assert_stream_echo(&mut vm4, b"u1-xff1-again").await;
    assert_node_healthy(&mut node);
}

// ============================================================================
// Pair 5: VMess + httpupgrade + acceptProxyProtocol v1 + route -> SOCKS5 outbound
// ============================================================================

#[tokio::test]
async fn t3_05_vmess_httpupgrade_proxy_v1_route_socks5() {
    let echo = TcpEchoServer::start().await.unwrap();
    let socks = Socks5StubServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t3-05").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "30500001-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    let socks_out = json!({
        "tag": "socks-t3-05",
        "protocol": "socks",
        "settings": { "servers": [{ "address": "127.0.0.1", "port": socks.addr().port() }] }
    })
    .to_string();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vmess", port)
            .network("httpupgrade")
            .network_settings(json!({
                "path": "/upg5",
                "host": "upg5.t3.test",
                "acceptProxyProtocol": true
            }))
            .routes(vec![json!({
                "id": 1,
                "match": ["domain:localhost"],
                "action": "route",
                "action_value": socks_out,
            })])
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t3-05"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10))
        .await
        .unwrap();

    // Negative control: httpupgrade without mandatory PROXY v1 prefix must fail
    let tcp_raw = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    assert!(
        connect_httpupgrade(Box::new(tcp_raw), "upg5.t3.test", "/upg5", &[])
            .await
            .is_err(),
        "httpupgrade without PROXY v1 header must fail"
    );

    let spoof_src = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 55), 55001);
    let dst = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);

    // 1. domain:localhost -> routed via Socks5StubServer
    let mut tcp1 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    tcp1.write_all(&encode_v1_tcp4(spoof_src, dst)).await.unwrap();
    let upg1 = connect_httpupgrade(Box::new(tcp1), "upg5.t3.test", "/upg5", &[])
        .await
        .unwrap();
    let mut vm1 = vmess_aead_connect(
        upg1,
        &u1.uuid,
        &TargetAddr::Domain("localhost".into(), echo.addr().port()),
        VmessCipher::ChaCha20Poly1305,
    )
    .await
    .unwrap();
    assert_stream_echo(&mut vm1, b"vmess-upg-proxyv1-socks5").await;
    assert!(
        socks
            .dialed_targets
            .lock()
            .unwrap()
            .iter()
            .any(|(h, p)| h == "localhost" && *p == echo.addr().port()),
        "expected SOCKS5 stub to dial localhost:{}",
        echo.addr().port()
    );

    // 2. Direct control: raw IP target bypasses domain:localhost rule -> does NOT hit Socks5StubServer
    let socks_count_before = socks.dialed_targets.lock().unwrap().len();
    let mut tcp2 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    tcp2.write_all(&encode_v1_tcp4(spoof_src, dst)).await.unwrap();
    let upg2 = connect_httpupgrade(Box::new(tcp2), "upg5.t3.test", "/upg5", &[])
        .await
        .unwrap();
    let mut vm2 = vmess_aead_connect(
        upg2,
        &u1.uuid,
        &echo.addr().into(),
        VmessCipher::ChaCha20Poly1305,
    )
    .await
    .unwrap();
    assert_stream_echo(&mut vm2, b"vmess-upg-direct").await;
    assert_eq!(socks.dialed_targets.lock().unwrap().len(), socks_count_before);
    assert_node_healthy(&mut node);
}

// ============================================================================
// Pair 6: Trojan + gRPC + TLS (ACME DNS-01 wildcard cert) + block_ip CIDR
// ============================================================================

#[tokio::test]
async fn t3_06_trojan_grpc_acme_dns01_wildcard_block_ip() {
    let echo = TcpEchoServer::start().await.unwrap();
    let dns_store = MockDnsStore::new(&["e2e.test"]);
    let acme = MockAcmeServer::start(dns_store.clone()).await.unwrap();
    let cf = MockCloudflareServer::start(
        dns_store.clone(),
        CloudflareCredentials {
            api_token: Some("cf-t3-06".into()),
            email: None,
            api_key: None,
        },
    )
    .await
    .unwrap();
    let doh = MockDohServer::start(dns_store.clone()).await.unwrap();

    let ws = TempWorkspace::new().unwrap();
    let ca_path = ws
        .write_file("acme_ca.pem", acme.ca_cert_pem().as_bytes())
        .unwrap();
    let ca_str = ca_path.to_string_lossy().into_owned();
    let dir_url = acme.directory_url();
    let doh_url = doh.url();
    let cf_base = cf.api_base();

    let panel = MockPanel::start("tok-t3-06").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "30600001-0000-4000-8000-000000000001");
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("trojan", port)
            .network("grpc")
            .network_settings(json!({
                "serviceName": "TrGrpc6",
                "multiMode": false
            }))
            .tls(
                1,
                json!({
                    "cert_mode": "dns",
                    "provider": "cloudflare",
                    "dns_env": "CF_DNS_API_TOKEN=cf-t3-06",
                    "server_name": "e2e.test",
                    "server_names": ["*.e2e.test", "e2e.test"],
                }),
            )
            .routes(vec![json!({
                "id": 1,
                "match": ["198.51.100.0/24"],
                "action": "block_ip",
                "action_value": null,
            })])
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .acme_email("acme@e2e.test")
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t3-06"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(
        &bin,
        &ws.config_path(),
        &[
            ("TUNNIX_ACME_DIRECTORY", &dir_url),
            ("V2NODE_ACME_DIRECTORY", &dir_url),
            ("TUNNIX_ACME_CA_CERT", &ca_str),
            ("V2NODE_ACME_CA_CERT", &ca_str),
            ("SSL_CERT_FILE", &ca_str),
            ("TUNNIX_DOH_URL", &doh_url),
            ("V2NODE_DOH_URL", &doh_url),
            ("TUNNIX_CF_API_BASE", &cf_base),
            ("V2NODE_CF_API_BASE", &cf_base),
        ],
    )
    .unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(35))
        .await
        .unwrap();

    // 1. Positive: wildcard subdomain tr6.e2e.test -> gRPC -> Trojan -> echo
    let tcp1 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls1 = wrap_tls(
        Box::new(tcp1),
        "tr6.e2e.test",
        Some(acme.ca_cert_pem()),
        &[b"h2"],
        None,
    )
    .await
    .unwrap();
    let grpc1 = connect_grpc(tls1, "tr6.e2e.test", "TrGrpc6", false)
        .await
        .unwrap();
    let mut tr1 = trojan_connect(grpc1, &u1.uuid, &echo.addr().into())
        .await
        .unwrap();
    assert_stream_echo(&mut tr1, b"trojan-grpc-acme-wildcard").await;

    // 2. Negative control: block_ip 198.51.100.0/24 blocks target 198.51.100.42
    let tcp2 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls2 = wrap_tls(
        Box::new(tcp2),
        "e2e.test",
        Some(acme.ca_cert_pem()),
        &[b"h2"],
        None,
    )
    .await
    .unwrap();
    let grpc2 = connect_grpc(tls2, "e2e.test", "TrGrpc6", false)
        .await
        .unwrap();
    let blocked_target = TargetAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 42), 8080));
    let mut tr2 = trojan_connect(grpc2, &u1.uuid, &blocked_target)
        .await
        .unwrap();
    assert!(
        try_stream_echo(&mut tr2, b"blocked-cidr").await.is_err(),
        "block_ip 198.51.100.0/24 must reject Trojan gRPC stream"
    );

    // 3. ACME DNS-01 verification
    let logs = dns_store.logs_snapshot();
    assert!(logs.iter().any(|l| {
        l.provider == DnsProviderKind::Cloudflare
            && l.action == "CreateTxt"
            && l.auth_verified
            && l.fqdn.as_deref() == Some("_acme-challenge.e2e.test")
    }));
    assert!(
        logs.iter()
            .all(|l| !l.fqdn.as_deref().unwrap_or("").contains('*'))
    );
    assert!(dns_store.txt_values("_acme-challenge.e2e.test").is_empty());
    assert_node_healthy(&mut node);
}

// ============================================================================
// Pair 7: AnyTLS + padding_scheme + forced TLS + PayloadMeter padding-exclusion
// ============================================================================

#[tokio::test]
async fn t3_07_anytls_padding_scheme_forced_tls_payload_meter() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t3-07").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "30700001-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, ca_pem, _) = write_self_signed_tls_settings(&ws, "t3_07", "any7.t3.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("anytls", port)
            .tls(1, tls_settings)
            .padding_scheme(vec![
                "stop=8".into(),
                "0=200-400".into(),
                "1=400-800".into(),
            ])
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t3-07"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10))
        .await
        .unwrap();

    // Negative control: plaintext AnyTLS without TLS must fail
    let tcp_plain = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let plain_res = async {
        let mut s = anytls_connect(Box::new(tcp_plain), &u1.uuid, &echo.addr().into(), 64).await?;
        try_stream_echo(&mut s, b"no-tls").await
    }
    .await;
    assert!(plain_res.is_err(), "AnyTLS without TLS must fail");

    // Positive: TLS + AnyTLS with 1024B initial padding + padding_scheme + 2 chunks = 4096B
    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls = wrap_tls(Box::new(tcp), "any7.t3.test", Some(&ca_pem), &[b"http/1.1"], None)
        .await
        .unwrap();
    let mut any = anytls_connect(tls, &u1.uuid, &echo.addr().into(), 1024)
        .await
        .unwrap();
    assert_stream_echo(&mut any, &[0x41u8; 2048]).await;
    assert_stream_echo(&mut any, &[0x42u8; 2048]).await;
    drop(any);

    let pushed = wait_for_pushed_at_least(&panel, u1.id, 4096, Duration::from_secs(5)).await;
    assert!(
        pushed[0] >= 4096 && pushed[0] < 4200 && pushed[1] >= 4096 && pushed[1] < 4200,
        "AnyTLS PayloadMeter must bill net payload and exclude padding/headers: {pushed:?}"
    );
    assert_node_healthy(&mut node);
}

// ============================================================================
// Pair 8: SS-2022 (2022-blake3-aes-128-gcm) + TCP HTTP obfs + route_ip -> VLESS outbound
// ============================================================================

#[tokio::test]
async fn t3_08_ss2022_aes128_tcp_http_obfs_route_ip_vless_outbound() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t3-08").await.unwrap();
    let p_ss = alloc_tcp_port();
    let p_vl = alloc_tcp_port();
    let u1 = PanelUser::new(1, "30800001-0000-4000-8000-000000000001");
    let u2 = PanelUser::new(2, "30800002-0000-4000-8000-000000000002");
    let sk = ss2022_server_key("1700000000", 16);
    let uk1 = ss2022_user_key(&u1.uuid, 16);
    let ws = TempWorkspace::new().unwrap();

    // Downstream VLESS hop (Node 2)
    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("vless", p_vl)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u2.clone()]);

    // Ingress SS-2022 + TCP HTTP obfs + route_ip -> Node 2 VLESS outbound
    let vless_out = json!({
        "tag": "vless-hop-t3-08",
        "protocol": "vless",
        "settings": {
            "vnext": [{
                "address": "127.0.0.1",
                "port": p_vl,
                "users": [{ "id": u2.uuid, "encryption": "none" }]
            }]
        }
    })
    .to_string();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("shadowsocks", p_ss)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(sk.clone()))
            .network("tcp")
            .network_settings(json!({
                "path": "/ss8-http",
                "Host": "ss8.t3.test"
            }))
            .routes(vec![json!({
                "id": 1,
                "match": ["127.0.0.1/32"],
                "action": "route_ip",
                "action_value": vless_out,
            })])
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t3-08"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-t3-08"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr_ss: SocketAddr = format!("127.0.0.1:{p_ss}").parse().unwrap();
    let addr_vl: SocketAddr = format!("127.0.0.1:{p_vl}").parse().unwrap();
    node.wait_for_port_open(addr_ss, Duration::from_secs(10))
        .await
        .unwrap();
    node.wait_for_port_open(addr_vl, Duration::from_secs(10))
        .await
        .unwrap();

    // Negative control: raw SS-2022 without TCP HTTP obfs wrapper fails
    let tcp_raw = tcp_connect_timeout(addr_ss, DEFAULT_IO_TIMEOUT)
        .await
        .unwrap();
    let raw_res = async {
        let mut s = ss_tcp_connect(
            Box::new(tcp_raw),
            "2022-blake3-aes-128-gcm",
            &uk1,
            Some(&sk),
            &echo.addr().into(),
        )
        .await?;
        try_stream_echo(&mut s, b"no-obfs").await
    }
    .await;
    assert!(raw_res.is_err(), "raw SS-2022 without HTTP obfs must fail");

    // Positive: TCP HTTP obfs -> SS-2022 -> route_ip 127.0.0.1/32 -> VLESS outbound -> TcpEchoServer
    let tcp = tcp_connect_timeout(addr_ss, DEFAULT_IO_TIMEOUT)
        .await
        .unwrap();
    let obfs = wrap_tcp_http_obfs(Box::new(tcp), "ss8.t3.test", "/ss8-http");
    let mut ss = ss_tcp_connect(
        obfs,
        "2022-blake3-aes-128-gcm",
        &uk1,
        Some(&sk),
        &echo.addr().into(),
    )
    .await
    .unwrap();
    let payload = vec![0x66u8; 2048];
    assert_stream_echo(&mut ss, &payload).await;
    drop(ss);

    let p_u1 = wait_for_pushed_at_least(&panel, u1.id, 2048, Duration::from_secs(5)).await;
    let p_u2 = wait_for_pushed_at_least(&panel, u2.id, 2048, Duration::from_secs(5)).await;
    assert!(p_u1[0] >= 2048 && p_u1[1] >= 2048, "u1 push={p_u1:?}");
    assert!(p_u2[0] >= 2048 && p_u2[1] >= 2048, "downstream VLESS u2 push={p_u2:?}");
    assert_node_healthy(&mut node);
}

// ============================================================================
// Pair 9: SS-2022 (2022-blake3-chacha20-poly1305) UDP + anti-replay + pre-transfer UDP rate limit
// ============================================================================

#[tokio::test]
async fn t3_09_ss2022_chacha20_udp_anti_replay_and_rate_limit() {
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t3-09").await.unwrap();
    let port = alloc_dual_port();
    let u1 = PanelUser::new(1, "30900001-0000-4000-8000-000000000001").with_speed_limit(1);
    let uk32 = ss2022_user_key(&u1.uuid, 32);
    let ws = TempWorkspace::new().unwrap();

    let cfg = V2ConfigBuilder::new("shadowsocks", port)
        .cipher("2022-blake3-chacha20-poly1305")
        .intervals(json!(1), json!(1))
        .build();
    assert!(
        cfg.get("server_key").is_none(),
        "2022-blake3-chacha20-poly1305 must omit server_key"
    );
    panel.set_v2_config(1, cfg);
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t3-09"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10))
        .await
        .unwrap();

    let c1 = SsUdpClient::new(addr, "2022-blake3-chacha20-poly1305", &uk32, None).unwrap();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let pkt0_payload = vec![0x4au8; 256];
    let target: TargetAddr = udp_echo.addr().into();
    let pkt0_wire = c1
        .encode_packet(c1.client_session_id(), 0, now_secs, &[], &target, &pkt0_payload)
        .unwrap();
    c1.send_raw(&pkt0_wire).await.unwrap();
    let rep0 = c1.recv_reply(DEFAULT_IO_TIMEOUT).await.unwrap();
    assert_eq!(rep0.payload, pkt0_payload);

    // Replay pkt0 20x + stale timestamp + tampered AEAD tag -> 0 replies, 0 extra billing
    for _ in 0..20 {
        c1.send_raw(&pkt0_wire).await.unwrap();
    }
    let stale_wire = c1
        .encode_packet(c1.client_session_id(), 10, now_secs - 120, &[], &target, b"stale-ts")
        .unwrap();
    c1.send_raw(&stale_wire).await.unwrap();
    let mut tampered_wire = c1
        .encode_packet(c1.client_session_id(), 11, now_secs, &[], &target, b"tampered")
        .unwrap();
    let last = tampered_wire.len() - 1;
    tampered_wire[last] ^= 0xff;
    c1.send_raw(&tampered_wire).await.unwrap();
    assert!(
        c1.recv_reply(Duration::from_millis(400)).await.is_err(),
        "replayed, stale-timestamp, and tampered SS-2022 UDP packets must receive 0 replies"
    );

    let pushed_after_replay = wait_for_pushed_at_least(&panel, u1.id, 256, Duration::from_secs(5)).await;
    assert_eq!(
        pushed_after_replay, [256, 256],
        "replayed/invalid packets must bill 0 bytes"
    );

    // Rate limit: 300 x 1024B datagrams at 1 Mbps -> >= 1500ms
    let chunk = vec![0x5bu8; 1024];
    let t0 = Instant::now();
    for pid in 1u64..=300 {
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        c1.send_with_params(c1.client_session_id(), pid, now_s, &[], &target, &chunk)
            .await
            .unwrap();
        let rep = c1.recv_reply(DEFAULT_IO_TIMEOUT).await.unwrap();
        assert_eq!(rep.payload.len(), 1024);
    }
    let elapsed = t0.elapsed();
    assert!(
        elapsed >= Duration::from_millis(1500),
        "300 KiB SS-2022 ChaCha20 UDP at 1 Mbps must take >= 1.5s, took {elapsed:?}"
    );
    assert_node_healthy(&mut node);
}

// ============================================================================
// Pair 10: Legacy SS AEAD (chacha20-ietf-poly1305) UDP + shared NAT IP multi-user + device_limit
// ============================================================================

#[tokio::test]
async fn t3_10_ss_legacy_chacha20_udp_shared_nat_and_device_limit() {
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t3-10").await.unwrap();
    let port = alloc_dual_port();
    let u1 = PanelUser::new(1, "31000001-0000-4000-8000-000000000001").with_device_limit(1);
    let u2 = PanelUser::new(2, "31000002-0000-4000-8000-000000000002").with_device_limit(1);
    let u3 = PanelUser::new(3, "31000003-0000-4000-8000-000000000003").with_device_limit(1);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("shadowsocks", port)
            .cipher("chacha20-ietf-poly1305")
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone(), u2.clone(), u3.clone()]);
    // u3 already has 1 remote IP online -> local 127.0.0.1 exceeds device_limit=1
    panel.set_alivelist(1, Some("v2node"), BTreeMap::from([(u3.id, 1)]));

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t3-10"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10))
        .await
        .unwrap();
    panel
        .wait_for_requests(
            |reqs| reqs.iter().any(|r| r.path == "/api/v1/server/UniProxy/alivelist"),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    let mut c1 = SsUdpClient::new(addr, "chacha20-ietf-poly1305", &u1.uuid, None).unwrap();
    let c2 = SsUdpClient::new(addr, "chacha20-ietf-poly1305", &u2.uuid, None).unwrap();
    let c3 = SsUdpClient::new(addr, "chacha20-ietf-poly1305", &u3.uuid, None).unwrap();

    // Concurrent NAT IP 127.0.0.1 for u1 (128B) and u2 (192B)
    let p1_a = vec![0x11u8; 128];
    let p2_a = vec![0x22u8; 192];
    let udp_target: TargetAddr = udp_echo.addr().into();
    let (r1, r2) = tokio::join!(
        c1.echo_udp(&udp_target, &p1_a, DEFAULT_IO_TIMEOUT),
        c2.echo_udp(&udp_target, &p2_a, DEFAULT_IO_TIMEOUT),
    );
    assert_eq!(r1.unwrap(), p1_a);
    assert_eq!(r2.unwrap(), p2_a);

    // Rotate c1 NAT source port on same IP 127.0.0.1 -> still admitted under device_limit=1
    c1.reset_socket().unwrap();
    let p1_b = vec![0x12u8; 128];
    assert_eq!(
        c1.echo_udp(&udp_echo.addr().into(), &p1_b, DEFAULT_IO_TIMEOUT)
            .await
            .unwrap(),
        p1_b
    );

    // Negative control: u3 already at alivelist=1 -> rejected by device_limit=1 and billed 0
    c3.send_to(&udp_echo.addr().into(), b"u3-over-limit")
        .await
        .unwrap();
    assert!(
        c3.recv_reply(Duration::from_millis(400)).await.is_err(),
        "u3 exceeding device_limit=1 must not receive UDP reply"
    );

    let push1 = wait_for_pushed_at_least(&panel, u1.id, 256, Duration::from_secs(5)).await;
    let push2 = wait_for_pushed_at_least(&panel, u2.id, 192, Duration::from_secs(5)).await;
    assert_eq!(push1, [256, 256]);
    assert_eq!(push2, [192, 192]);
    assert_eq!(panel.total_pushed_for_uid(u3.id), [0, 0]);
    assert_node_healthy(&mut node);
}

// ============================================================================
// Pair 11: Hysteria2 (up_mbps: 50, down_mbps: 0) + salamander + coalesced billing + QUIC hot reload
// ============================================================================

#[tokio::test]
async fn t3_11_hy2_single_side_zero_salamander_coalesced_billing_hot_reload() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t3-11").await.unwrap();
    let port = alloc_udp_port();
    let u1 = PanelUser::new(1, "31100001-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_a, _, _) = write_self_signed_tls_settings(&ws, "t3_11_a", "hy2-11.t3.test");
    let (tls_b, _, der_b) = write_self_signed_tls_settings(&ws, "t3_11_b", "hy2-11.t3.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("hysteria2", port)
            .bandwidth(50, 0)
            .obfs(Some("salamander".into()), Some("sal-t3-11".into()))
            .tls(1, tls_a)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t3-11"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    let (hy2, auth_st) = connect_hy2_ready(addr, "hy2-11.t3.test", &u1.uuid, Some("sal-t3-11")).await;
    assert_eq!(auth_st, 233);

    // Negative control: wrong salamander password fails
    assert!(
        Hysteria2Client::connect(addr, "hy2-11.t3.test", &u1.uuid, Some("wrong-sal"))
            .await
            .is_err(),
        "wrong salamander password must fail"
    );

    // Coalesce 2048B request padding + 4096B initial payload into one bi-stream write
    let (mut send, mut recv) = hy2.conn.open_bi().await.unwrap();
    let padding = vec![b'P'; 2048];
    let payload1 = vec![b'D'; 4096];
    let mut wire = encode_hy2_tcp_req(&echo.addr().to_string(), &padding);
    wire.extend_from_slice(&payload1);
    send.write_all(&wire).await.unwrap();
    send.flush().await.unwrap();

    let mut resp_buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let header_end = loop {
        let n = tokio::time::timeout(DEFAULT_IO_TIMEOUT, recv.read(&mut tmp))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        resp_buf.extend_from_slice(&tmp[..n]);
        if resp_buf.len() >= 3
            && let Ok((msg_len, u1_len)) = decode_quic_varint(&resp_buf[1..])
        {
            let pad_off = 1 + u1_len + (msg_len as usize);
            if resp_buf.len() > pad_off
                && let Ok((pad_len, u2_len)) = decode_quic_varint(&resp_buf[pad_off..])
            {
                let total = pad_off + u2_len + (pad_len as usize);
                if resp_buf.len() >= total {
                    assert_eq!(resp_buf[0], 0x00);
                    break total;
                }
            }
        }
    };
    while resp_buf.len() - header_end < 4096 {
        let n = tokio::time::timeout(DEFAULT_IO_TIMEOUT, recv.read(&mut tmp))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        resp_buf.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(&resp_buf[header_end..header_end + 4096], payload1.as_slice());

    // Hot-reload QUIC cert to tls_b while keeping active stream open
    let base_reqs = panel.requests_snapshot().len();
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("hysteria2", port)
            .bandwidth(50, 0)
            .obfs(Some("salamander".into()), Some("sal-t3-11".into()))
            .tls(1, tls_b)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel
        .wait_for_requests(
            |reqs| {
                reqs[base_reqs..]
                    .iter()
                    .any(|r| r.path == "/api/v2/server/config" && r.status_returned == 200)
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok((c2, 233)) =
            Hysteria2Client::connect(addr, "hy2-11.t3.test", &u1.uuid, Some("sal-t3-11")).await
            && quic_peer_leaf_der(&c2.conn).ok().as_ref() == Some(&der_b)
        {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("new Hy2+salamander connections did not switch to Cert B");
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    // Write/echo 1024B more on the ORIGINAL active stream
    let payload2 = vec![b'E'; 1024];
    send.write_all(&payload2).await.unwrap();
    send.flush().await.unwrap();
    let mut got2 = vec![0u8; 1024];
    let already = resp_buf.len() - (header_end + 4096);
    if already >= 1024 {
        got2.copy_from_slice(&resp_buf[header_end + 4096..header_end + 4096 + 1024]);
    } else {
        got2[..already].copy_from_slice(&resp_buf[header_end + 4096..]);
        tokio::time::timeout(DEFAULT_IO_TIMEOUT, recv.read_exact(&mut got2[already..]))
            .await
            .unwrap()
            .unwrap();
    }
    assert_eq!(got2, payload2);
    drop(send);
    drop(recv);

    let pushed = wait_for_pushed_at_least(&panel, u1.id, 5120, Duration::from_secs(5)).await;
    assert_eq!(
        pushed, [5120, 5120],
        "Hy2 coalesced 4096 + post-reload 1024 must bill exact 5120B (excluding 2048B padding)"
    );
    assert_node_healthy(&mut node);
}

// ============================================================================
// Pair 12: Hysteria2 (ignore_client_bandwidth: true) + UDP:53 with block_port: ["53"]
// ============================================================================

#[tokio::test]
async fn t3_12_hy2_ignore_client_bandwidth_and_udp53_block_port() {
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let dns_sink = DnsUdpSink::start().await.unwrap();
    let panel = MockPanel::start("tok-t3-12").await.unwrap();
    let port = alloc_udp_port();
    let u1 = PanelUser::new(1, "31200001-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, _, _) = write_self_signed_tls_settings(&ws, "t3_12", "hy2-12.t3.test");

    let cfg = V2ConfigBuilder::new("hysteria2", port)
        .bandwidth(0, 0)
        .tls(1, tls_settings)
        .routes(vec![
            json!({
                "id": 1,
                "match": ["53"],
                "action": "block_port",
                "action_value": null,
            }),
            json!({
                "id": 2,
                "match": [],
                "action": "dns",
                "action_value": format!("127.0.0.1:{}", dns_sink.addr().port()),
            }),
        ])
        .build();
    assert_eq!(cfg["ignore_client_bandwidth"], json!(true));
    panel.set_v2_config(1, cfg);
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .dns_hijack(true)
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t3-12"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    let (hy2, auth_st) = connect_hy2_ready(addr, "hy2-12.t3.test", &u1.uuid, None).await;
    assert_eq!(auth_st, 233);

    // Negative control: UDP:53 blocked by block_port: ["53"] even when dns_hijack=true + dns route
    let dns_target = TargetAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 53), 53));
    hy2.send_udp(1, 1, &dns_target, &build_dns_a_query(0x5312, "blk53.hy2.test"))
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(600), hy2.recv_udp())
            .await
            .is_err(),
        "UDP:53 must be blocked by block_port:[\"53\"] over Hysteria2"
    );
    assert!(dns_sink.queries.lock().unwrap().is_empty());

    // Positive control: non-53 UDP echoes cleanly
    hy2.send_udp(1, 2, &udp_echo.addr().into(), b"hy2-non53")
        .unwrap();
    let (_, _, _, _, _, rep_data) = hy2.recv_udp().await.unwrap();
    assert_eq!(rep_data, b"hy2-non53");
    assert_node_healthy(&mut node);
}

// ============================================================================
// Pair 13: TUIC (bbr, zero_rtt_handshake: true) + default_out Shadowsocks + UDP rate limit
// ============================================================================

#[tokio::test]
async fn t3_13_tuic_bbr_zero_rtt_default_out_ss_udp_rate_limit() {
    let echo = TcpEchoServer::start().await.unwrap();
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t3-13").await.unwrap();
    let p_tuic = alloc_udp_port();
    let p_ss = alloc_dual_port();
    let u1 = PanelUser::new(1, "31300001-0000-4000-8000-000000000001").with_speed_limit(1);
    let u2 = PanelUser::new(2, "31300002-0000-4000-8000-000000000002");
    let ss_sk = ss2022_server_key("1700000000", 16);
    let ss_uk = ss2022_user_key(&u2.uuid, 16);
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, _, _) = write_self_signed_tls_settings(&ws, "t3_13", "tuic13.t3.test");

    // Downstream SS-2022 hop (Node 2)
    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("shadowsocks", p_ss)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(ss_sk.clone()))
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u2.clone()]);

    // Ingress TUIC (Node 1) -> default_out SS outbound
    let ss_out = json!({
        "tag": "ss-hop-t3-13",
        "protocol": "shadowsocks",
        "settings": {
            "servers": [{
                "address": "127.0.0.1",
                "port": p_ss,
                "method": "2022-blake3-aes-128-gcm",
                "password": format!("{ss_sk}:{ss_uk}"),
            }]
        }
    })
    .to_string();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("tuic", p_tuic)
            .congestion_control("bbr")
            .zero_rtt_handshake(true)
            .tls(1, tls_settings)
            .routes(vec![json!({
                "id": 1,
                "match": [],
                "action": "default_out",
                "action_value": ss_out,
            })])
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t3-13"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-t3-13"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr_tuic: SocketAddr = format!("127.0.0.1:{p_tuic}").parse().unwrap();
    let addr_ss: SocketAddr = format!("127.0.0.1:{p_ss}").parse().unwrap();
    node.wait_for_port_open(addr_ss, Duration::from_secs(10))
        .await
        .unwrap();

    let ep = TuicClient::create_endpoint(true).unwrap();
    // Negative control: invalid UUID rejected
    let (bad_tuic, _) =
        connect_tuic_ready(&ep, addr_tuic, "tuic13.t3.test", "99999999-9999-4999-8999-999999999999", false)
            .await;
    let bad_stream = bad_tuic.open_tcp(&echo.addr().into()).await;
    if let Ok(mut s) = bad_stream {
        assert!(try_stream_echo(&mut s, b"bad-tuic").await.is_err());
    }
    bad_tuic.close();

    // 1. 1-RTT warmup session to populate QUIC session ticket
    let (warm, _) = connect_tuic_ready(&ep, addr_tuic, "tuic13.t3.test", &u1.uuid, false).await;
    let mut s_warm = warm.open_tcp(&echo.addr().into()).await.unwrap();
    assert_stream_echo(&mut s_warm, &[0x71u8; 1024]).await;
    drop(s_warm);
    warm.close();
    tokio::time::sleep(Duration::from_millis(100)).await;

    // 2. Resumed 0-RTT session
    let (mut resumed, used_0rtt) =
        TuicClient::connect_with_endpoint(&ep, addr_tuic, "tuic13.t3.test", &u1.uuid, &u1.uuid, true)
            .await
            .unwrap();
    assert!(used_0rtt, "expected resumed TUIC connection to use 0-RTT");
    let mut s_res = resumed.open_tcp(&echo.addr().into()).await.unwrap();
    assert_stream_echo(&mut s_res, &[0x72u8; 1024]).await;
    assert_eq!(resumed.await_zero_rtt_accepted().await, Some(true));
    drop(s_res);

    // 3. 250 x 1024B TUIC UDP packets via default_out SS hop under 1 Mbps UDP rate limit
    let chunk = vec![0x73u8; 1024];
    let t0 = Instant::now();
    for pid in 0u16..250 {
        resumed
            .send_udp_packet(1, pid, &udp_echo.addr().into(), &chunk)
            .unwrap();
        let (_, _, _, _, rep) = resumed.recv_udp_packet().await.unwrap();
        assert_eq!(rep.len(), 1024);
    }
    let elapsed = t0.elapsed();
    assert!(
        elapsed >= Duration::from_millis(1200),
        "250 KiB TUIC UDP at 1 Mbps must take >= 1.2s, took {elapsed:?}"
    );
    resumed.close();

    let p_u2 = wait_for_pushed_at_least(&panel, u2.id, 250 * 1024, Duration::from_secs(5)).await;
    assert!(
        p_u2[0] >= 250 * 1024 && p_u2[1] >= 250 * 1024,
        "downstream SS node u2 push={p_u2:?}"
    );
    assert_node_healthy(&mut node);
}

// ============================================================================
// Pair 14: UniProxy msgpack sync + node_report_min_traffic > device_online_min_traffic + alive/alivelist
// ============================================================================

#[tokio::test]
async fn t3_14_uniproxy_msgpack_decoupled_min_traffic_alive_alivelist() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t3-14").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "31400001-0000-4000-8000-000000000001").with_device_limit(2);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network_settings(json!({ "acceptProxyProtocol": true }))
            .intervals(json!(1), json!(1))
            .min_traffic(100, 1)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    panel.set_alivelist(1, Some("v2node"), BTreeMap::from([(u1.id, 1)]));

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t3-14"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10))
        .await
        .unwrap();

    let reqs = panel
        .wait_for_requests(
            |rs| {
                rs.iter().any(|r| r.path == "/api/v1/server/UniProxy/user" && r.status_returned == 200)
                    && rs.iter().any(|r| r.path == "/api/v1/server/UniProxy/alivelist" && r.status_returned == 200)
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert!(
        reqs.iter().any(|r| {
            r.path == "/api/v1/server/UniProxy/user"
                && r.headers
                    .get("x-response-format")
                    .is_some_and(|v| v.contains("msgpack"))
        }),
        "expected X-Response-Format: msgpack on /UniProxy/user"
    );
    tokio::time::sleep(Duration::from_millis(150)).await;

    let dst = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let ip1 = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 21), 41001);
    let ip2 = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 22), 41002);

    // 4096B (>= 1 KB alive threshold, < 100 KB push threshold)
    let mut tcp1 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    tcp1.write_all(&encode_v1_tcp4(ip1, dst)).await.unwrap();
    let mut s1 = vless_connect(Box::new(tcp1), &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    assert_stream_echo(&mut s1, &[0x44u8; 4096]).await;
    drop(s1);

    // Negative control: 2nd IP rejected immediately (1 alivelist + 2 > 2)
    let mut tcp_blk = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    tcp_blk.write_all(&encode_v1_tcp4(ip2, dst)).await.unwrap();
    let blk_res = async {
        let mut s = vless_connect(Box::new(tcp_blk), &u1.uuid, &echo.addr().into(), &VlessOptions::default())
            .await?;
        try_stream_echo(&mut s, b"over-limit").await
    }
    .await;
    assert!(blk_res.is_err(), "2nd new IP must be rejected by device_limit=2 + alivelist=1");

    // /alive fires with 198.51.100.21 while /push stays [0, 0]
    panel
        .wait_for_requests(
            |rs| rs.iter().any(|r| r.path == "/api/v1/server/UniProxy/alive" && r.status_returned == 200),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert!(
        panel
            .alives_snapshot()
            .iter()
            .any(|a| a.ips.get(&u1.id).is_some_and(|ips| ips.iter().any(|ip| ip == "198.51.100.21")))
    );
    assert_eq!(panel.total_pushed_for_uid(u1.id), [0, 0]);

    // Push 120 KiB more -> exceeds 100 KB threshold and reconciles full total
    let mut tcp3 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    tcp3.write_all(&encode_v1_tcp4(ip1, dst)).await.unwrap();
    let s3 = vless_connect(Box::new(tcp3), &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    let big = vec![0x45u8; 120 * 1024];
    assert_eq!(stream_bulk_echo(s3, &big).await.unwrap().len(), big.len());
    let pushed = wait_for_pushed_at_least(&panel, u1.id, 126_976, Duration::from_secs(5)).await;
    assert_eq!(pushed, [126_976, 126_976]);
    assert_node_healthy(&mut node);
}

// ============================================================================
// Pair 15: Empty 200 {"users":[]} kick + retired PayloadMeter flush + push failure rollback & retry
// ============================================================================

#[tokio::test]
async fn t3_15_empty_200_kick_retired_flush_push_rollback_retry() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t3-15").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "31500001-0000-4000-8000-000000000001");
    let u2 = PanelUser::new(2, "31500002-0000-4000-8000-000000000002");
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .intervals(json!(3), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone(), u2.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t3-15"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10))
        .await
        .unwrap();

    // Inject Http500 BEFORE traffic so periodic push cannot steal it before kick flush
    let base_reqs = panel.requests_snapshot().len();
    panel.inject_fault(EndpointKind::Push, PanelFault::Http500("push err".into()));

    assert_eq!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), &vec![0x51u8; 2048])
            .await
            .unwrap()
            .len(),
        2048
    );
    assert_eq!(
        vless_tcp_echo(addr, &u2.uuid, echo.addr(), &vec![0x52u8; 3072])
            .await
            .unwrap()
            .len(),
        3072
    );

    // Kick all users via empty 200 {"users":[]}
    panel.set_users(1, Some("v2node"), vec![]);
    panel
        .wait_for_requests(
            |rs| {
                rs[base_reqs..]
                    .iter()
                    .any(|r| r.path == "/api/v1/server/UniProxy/push" && r.status_returned == 500)
            },
            Duration::from_secs(6),
        )
        .await
        .unwrap();
    assert_eq!(panel.total_pushed_for_uid(u1.id), [0, 0]);
    assert_eq!(panel.total_pushed_for_uid(u2.id), [0, 0]);

    // Both kicked users must be rejected on new connections
    assert!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), b"kicked-1")
            .await
            .is_err()
    );
    assert!(
        vless_tcp_echo(addr, &u2.uuid, echo.addr(), b"kicked-2")
            .await
            .is_err()
    );

    // Next push succeeds and reconciles rolled-back retired traffic
    let p1 = wait_for_pushed_at_least(&panel, u1.id, 2048, Duration::from_secs(6)).await;
    let p2 = wait_for_pushed_at_least(&panel, u2.id, 3072, Duration::from_secs(6)).await;
    assert_eq!(p1, [2048, 2048]);
    assert_eq!(p2, [3072, 3072]);
    assert_node_healthy(&mut node);
}

// ============================================================================
// Pair 16: Multi-node (api_host, vless, 1) + (api_host, hysteria2, 2) isolation + apply() rollback
// ============================================================================

#[tokio::test]
async fn t3_16_multi_node_type_isolation_and_apply_rollback_on_node2() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t3-16").await.unwrap();
    let p_vl = alloc_tcp_port();
    let p_hy2 = alloc_udp_port();
    let u1 = PanelUser::new(1, "31600001-0000-4000-8000-000000000001");
    let u2 = PanelUser::new(2, "31600002-0000-4000-8000-000000000002");
    let ws = TempWorkspace::new().unwrap();
    let (tls_hy, _, _) = write_self_signed_tls_settings(&ws, "t3_16_hy", "hy16.t3.test");

    panel.set_v1_config(
        1,
        Some("vless"),
        json!({
            "server_port": p_vl,
            "network": "tcp",
            "tls": 0,
            "base_config": { "push_interval": 1, "pull_interval": 1 }
        }),
    );
    panel.set_users(1, Some("vless"), vec![u1.clone()]);

    panel.set_v1_config(
        2,
        Some("hysteria2"),
        V1ConfigBuilder::hysteria2(p_hy2, "salamander", "sal-good")
            .field("tls", json!(1))
            .field("tls_settings", tls_hy)
            .build(),
    );
    panel.set_users(2, Some("hysteria2"), vec![u2.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::v2board(panel.url(), 1, "tok-t3-16", "vless"))
        .add_node(NodeSpec::v2board(panel.url(), 2, "tok-t3-16", "hysteria2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr_vl: SocketAddr = format!("127.0.0.1:{p_vl}").parse().unwrap();
    let addr_hy2: SocketAddr = format!("127.0.0.1:{p_hy2}").parse().unwrap();
    node.wait_for_port_open(addr_vl, Duration::from_secs(10))
        .await
        .unwrap();

    // Verify isolation between Node 1 and Node 2
    assert_eq!(
        vless_tcp_echo(addr_vl, &u1.uuid, echo.addr(), b"n1-ok")
            .await
            .unwrap(),
        b"n1-ok"
    );
    assert!(
        vless_tcp_echo(addr_vl, &u2.uuid, echo.addr(), b"n1-reject-u2")
            .await
            .is_err()
    );

    let (hy2_ok, st) = connect_hy2_ready(addr_hy2, "hy16.t3.test", &u2.uuid, Some("sal-good")).await;
    assert_eq!(st, 233);
    let mut s_hy = hy2_ok.open_tcp(&echo.addr().into()).await.unwrap();
    assert_stream_echo(&mut s_hy, b"n2-ok").await;
    drop(s_hy);
    hy2_ok.close();

    if let Ok((hy2_bad, st_bad)) =
        Hysteria2Client::connect(addr_hy2, "hy16.t3.test", &u1.uuid, Some("sal-good")).await
    {
        assert_ne!(
            st_bad, 233,
            "Node 2 must reject Node 1 user u1 with non-233 status"
        );
        assert!(
            hy2_bad.open_tcp(&echo.addr().into()).await.is_err(),
            "Node 2 must reject stream opening for rejected user u1"
        );
        hy2_bad.close();
    }

    // Reload Node 2 with broken cert_file AND new salamander password -> must roll back!
    let base_reqs = panel.requests_snapshot().len();
    panel.set_v1_config(
        2,
        Some("hysteria2"),
        V1ConfigBuilder::hysteria2(p_hy2, "salamander", "sal-bad")
            .field("tls", json!(1))
            .field(
                "tls_settings",
                json!({
                    "cert_mode": "file",
                    "cert_file": "/nonexistent/bad-t3-16.cer",
                    "key_file": "/nonexistent/bad-t3-16.key"
                }),
            )
            .build(),
    );
    panel
        .wait_for_requests(
            |rs| {
                rs[base_reqs..].iter().any(|r| {
                    r.path == "/api/v1/server/UniProxy/config"
                        && r.query.contains("node_id=2")
                        && r.status_returned == 200
                })
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    node.wait_for_log("new config not applied, keeping the old one", Duration::from_secs(5))
        .await
        .unwrap();

    // Node 1 undisturbed and Node 2 rolled back to sal-good (sal-bad rejected)
    assert_eq!(
        vless_tcp_echo(addr_vl, &u1.uuid, echo.addr(), b"n1-still-ok")
            .await
            .unwrap(),
        b"n1-still-ok"
    );
    assert!(
        Hysteria2Client::connect(addr_hy2, "hy16.t3.test", &u2.uuid, Some("sal-bad"))
            .await
            .is_err(),
        "rolled-back Node 2 must reject sal-bad"
    );
    let (hy2_rb, st_rb) =
        Hysteria2Client::connect(addr_hy2, "hy16.t3.test", &u2.uuid, Some("sal-good"))
            .await
            .unwrap();
    assert_eq!(st_rb, 233);
    let mut s_rb = hy2_rb.open_tcp(&echo.addr().into()).await.unwrap();
    assert_stream_echo(&mut s_rb, b"n2-rolled-back").await;
    assert_node_healthy(&mut node);
}

// ============================================================================
// Pair 17: geosite: rule + route_only forged SNI + Direct vs Block outbound
// ============================================================================

#[tokio::test]
async fn t3_17_geosite_route_only_forged_sni_direct_vs_block() {
    let probe = HttpSniProbeServer::start_tls(vec![
        "allowed.geo.test".into(),
        "blocked.geo.test".into(),
    ])
    .await
    .unwrap();
    let panel = MockPanel::start("tok-t3-17").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "31700001-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    let geosite_bytes = build_large_geodat_sites("BLOCKEDGEO", &["blocked.geo.test"], 10, 500);
    write_geo_files(&ws, Some(&geosite_bytes), None);
    let geo_dir = ws.geo_dir().display().to_string();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .routes(vec![json!({
                "id": 1,
                "match": ["geosite:blockedgeo"],
                "action": "block",
                "action_value": null,
            })])
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .dns_hijack(false)
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t3-17"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(
        &bin,
        &ws.config_path(),
        &[("V2NODE_GEODATA_DIR", &geo_dir), ("TUNNIX_GEODATA_DIR", &geo_dir)],
    )
    .unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10))
        .await
        .unwrap();

    // 1. Allowed SNI via Direct outbound -> preserves dialed probe.addr()
    let tcp1 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let s1 = vless_connect(Box::new(tcp1), &u1.uuid, &probe.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    let mut tls1 = wrap_tls(
        s1,
        "allowed.geo.test",
        probe.cert_pem.as_deref(),
        &[b"http/1.1"],
        None,
    )
    .await
    .unwrap();
    tls1.write_all(b"GET /geo HTTP/1.1\r\nHost: allowed.geo.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    tokio::time::timeout(DEFAULT_IO_TIMEOUT, tls1.read_to_end(&mut resp))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&resp).contains("200 OK"));
    assert_eq!(probe.captures.lock().unwrap().len(), 1);
    assert_eq!(
        probe.captures.lock().unwrap()[0].sni.as_deref(),
        Some("allowed.geo.test")
    );

    // 2. Forged SNI matching geosite:blockedgeo -> blocked before reaching probe
    let tcp2 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let s2 = vless_connect(Box::new(tcp2), &u1.uuid, &probe.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    assert!(
        wrap_tls(s2, "sub.blocked.geo.test", None, &[b"http/1.1"], None)
            .await
            .is_err(),
        "forged SNI matching geosite:blockedgeo must be blocked"
    );
    assert_eq!(probe.captures.lock().unwrap().len(), 1);
    assert_node_healthy(&mut node);
}

// ============================================================================
// Pair 18: 304 Not Modified config & user ETag caching + ArcSwap route-only hot update
// ============================================================================

#[tokio::test]
async fn t3_18_etag_304_caching_and_arcswap_route_hot_update_live_stream() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t3-18").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "31800001-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t3-18"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10))
        .await
        .unwrap();

    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut active = vless_connect(Box::new(tcp), &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    assert_stream_echo(&mut active, b"before-304").await;

    // Wait for BOTH config 304 and user 304, verifying unquoted If-None-Match
    let reqs = panel
        .wait_for_requests(
            |rs| {
                rs.iter().any(|r| r.path == "/api/v2/server/config" && r.status_returned == 304)
                    && rs.iter().any(|r| r.path == "/api/v1/server/UniProxy/user" && r.status_returned == 304)
            },
            Duration::from_secs(6),
        )
        .await
        .unwrap();
    assert!(reqs.iter().any(|r| {
        r.path == "/api/v2/server/config"
            && r.status_returned == 304
            && r.headers
                .get("if-none-match")
                .is_some_and(|v| !v.starts_with('"') && !v.ends_with('"'))
    }));
    assert_stream_echo(&mut active, b"during-304").await;

    // Update routes -> triggers 200 config reload then subsequent 304
    let base_reqs = panel.requests_snapshot().len();
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .routes(vec![json!({
                "id": 1,
                "match": ["domain:blocked-hot.test"],
                "action": "block",
                "action_value": null,
            })])
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel
        .wait_for_requests(
            |rs| {
                let tail = &rs[base_reqs..];
                let idx_200 = tail
                    .iter()
                    .position(|r| r.path == "/api/v2/server/config" && r.status_returned == 200);
                idx_200.is_some_and(|i| {
                    tail[i + 1..]
                        .iter()
                        .any(|r| r.path == "/api/v2/server/config" && r.status_returned == 304)
                })
            },
            Duration::from_secs(6),
        )
        .await
        .unwrap();

    // Active stream survives with zero drop while new connection to blocked-hot.test is blocked
    assert_stream_echo(&mut active, b"after-hot-route").await;
    let tcp_blk = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let blk_res = async {
        let mut s = vless_connect(
            Box::new(tcp_blk),
            &u1.uuid,
            &TargetAddr::Domain("blocked-hot.test".into(), echo.addr().port()),
            &VlessOptions::default(),
        )
        .await?;
        try_stream_echo(&mut s, b"blocked").await
    }
    .await;
    assert!(blk_res.is_err(), "new stream to blocked-hot.test must be blocked");
    assert_node_healthy(&mut node);
}

// ============================================================================
// Pair 19: xhttp (noGRPCHeader, noSSEHeader, scMaxBufferedPosts) + REALITY short_ids + PayloadMeter
// ============================================================================

#[tokio::test]
async fn t3_19_xhttp_extra_headers_and_reality_short_ids_payload_meter() {
    let echo = TcpEchoServer::start().await.unwrap();
    let fallback_probe = HttpSniProbeServer::start_tls(vec!["xh19.t3.test".into()])
        .await
        .unwrap();
    let panel = MockPanel::start("tok-t3-19").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "31900001-0000-4000-8000-000000000001");
    let (priv_b64, pub_b64, sid_a) = generate_reality_keypair();
    let sid_b = "cafebabe".to_string();
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("xhttp")
            .network_settings(json!({
                "path": "/xh19",
                "host": "xh19.t3.test",
                "mode": "auto",
                "extra": {
                    "noGRPCHeader": true,
                    "noSSEHeader": true,
                    "scMaxBufferedPosts": 4
                }
            }))
            .tls(
                2,
                json!({
                    "server_names": ["xh19.t3.test"],
                    "dest": "127.0.0.1",
                    "server_port": fallback_probe.addr().port(),
                    "private_key": priv_b64,
                    "short_ids": [sid_a.clone(), sid_b.clone()],
                    "xver": 0
                }),
            )
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t3-19"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10))
        .await
        .unwrap();

    // 1. Negative control: unlisted short_id falls back / fails REALITY auth
    let tcp_bad = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    assert!(
        connect_reality_strict(
            Box::new(tcp_bad),
            &RealityParams {
                sni: "xh19.t3.test".into(),
                server_pub_b64url: pub_b64.clone(),
                short_id_hex: "deadbeef".into(),
                valid_auth: true,
                timestamp_override: None,
            },
        )
        .await
        .is_err(),
        "unlisted short_id must not complete REALITY handshake"
    );

    // 2. Positive: 2nd short_id (sid_b) + XhttpPacketUpClient (noSSEHeader + OOO posts)
    let tcp1 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let r1 = connect_reality_with_alpn(
        Box::new(tcp1),
        &RealityParams {
            sni: "xh19.t3.test".into(),
            server_pub_b64url: pub_b64.clone(),
            short_id_hex: sid_b.clone(),
            valid_auth: true,
            timestamp_override: None,
        },
        &[b"h2"],
    )
    .await
    .unwrap();
    if let Some(alpn) = r1.negotiated_alpn() {
        assert_eq!(alpn, b"h2");
    }
    let mut client = XhttpPacketUpClient::connect(
        Box::new(r1),
        None,
        XhttpClientConfig {
            mode: "packet-up".into(),
            path: "/xh19".into(),
            host: "xh19.t3.test".into(),
            no_grpc_header: true,
            no_sse_header: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(client.meta.status, 200);
    assert!(
        client
            .meta
            .content_type
            .as_deref()
            .is_none_or(|ct| !ct.contains("text/event-stream")),
        "noSSEHeader: true must suppress text/event-stream, got {:?}",
        client.meta.content_type
    );

    let parsed_uuid = *uuid::Uuid::parse_str(&u1.uuid).unwrap().as_bytes();
    let hdr = encode_vless_request_header(parsed_uuid, &[], 0x01, &echo.addr().into()).unwrap();
    let chunk0 = vec![0x6au8; 2048];
    let chunk1 = vec![0x6bu8; 2048];
    let mut seq0_wire = hdr;
    seq0_wire.extend_from_slice(&chunk0);

    // Out-of-order within scMaxBufferedPosts=4: seq 1 before seq 0
    assert_eq!(client.post_chunk(1, &chunk1).await.unwrap(), 200);
    assert_eq!(client.post_chunk(0, &seq0_wire).await.unwrap(), 200);
    let resp = client.read_exact_downlink(2 + 4096).await.unwrap();
    assert_eq!(resp[0], 0x00);
    assert_eq!(&resp[2..2050], chunk0.as_slice());
    assert_eq!(&resp[2050..], chunk1.as_slice());
    drop(client);

    let pushed = wait_for_pushed_at_least(&panel, u1.id, 4096, Duration::from_secs(5)).await;
    assert_eq!(pushed, [4096, 4096]);

    // 2b. Streaming noGRPCHeader checks (stream-one: no_grpc_header=true with sid_a vs false with sid_b)
    for (sid, no_grpc, fill) in [(sid_a, true, 0x6cu8), (sid_b.clone(), false, 0x6du8)] {
        let tcp_s = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
        let r_s = connect_reality_with_alpn(
            Box::new(tcp_s),
            &RealityParams {
                sni: "xh19.t3.test".into(),
                server_pub_b64url: pub_b64.clone(),
                short_id_hex: sid,
                valid_auth: true,
                timestamp_override: None,
            },
            &[b"h2"],
        )
        .await
        .unwrap();
        if let Some(alpn) = r_s.negotiated_alpn() {
            assert_eq!(alpn, b"h2");
        }
        let (xh_s, meta_s) = connect_xhttp_stream(
            Box::new(r_s),
            None,
            &XhttpClientConfig {
                mode: "stream-one".into(),
                path: "/xh19".into(),
                host: "xh19.t3.test".into(),
                no_grpc_header: no_grpc,
                no_sse_header: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(meta_s.status, 200);
        assert!(
            meta_s
                .content_type
                .as_deref()
                .is_none_or(|ct| !ct.contains("text/event-stream")),
            "noSSEHeader: true must suppress text/event-stream in stream-one, got {:?}",
            meta_s.content_type
        );
        let mut vs = vless_connect(xh_s, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
            .await
            .unwrap();
        assert_stream_echo(&mut vs, &vec![fill; 1024]).await;
        drop(vs);
    }
    let pushed_after_stream =
        wait_for_pushed_at_least(&panel, u1.id, 6144, Duration::from_secs(5)).await;
    assert_eq!(pushed_after_stream, [6144, 6144]);

    // 3. Overflow test: posting seq=1..=6 without seq=0 exceeds scMaxBufferedPosts=4
    let tcp2 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let r2 = connect_reality_with_alpn(
        Box::new(tcp2),
        &RealityParams {
            sni: "xh19.t3.test".into(),
            server_pub_b64url: pub_b64,
            short_id_hex: sid_b,
            valid_auth: true,
            timestamp_override: None,
        },
        &[b"h2"],
    )
    .await
    .unwrap();
    if let Some(alpn) = r2.negotiated_alpn() {
        assert_eq!(alpn, b"h2");
    }
    let mut over_client = XhttpPacketUpClient::connect(
        Box::new(r2),
        None,
        XhttpClientConfig {
            mode: "packet-up".into(),
            path: "/xh19".into(),
            host: "xh19.t3.test".into(),
            no_grpc_header: true,
            no_sse_header: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let mut saw_rejection = false;
    for seq in 1u64..=6 {
        match over_client.post_chunk(seq, b"overflow").await {
            Ok(st) if !st.is_success() => {
                saw_rejection = true;
                break;
            }
            Err(_) => {
                saw_rejection = true;
                break;
            }
            Ok(_) => {}
        }
    }
    assert!(
        saw_rejection,
        "posting seq 1..=6 without seq=0 must exceed scMaxBufferedPosts=4 and reject"
    );
    assert_node_healthy(&mut node);
}

// ============================================================================
// Pair 20: 0-user startup -> hot-add users -> traffic -> SIGINT graceful flush before exit
// ============================================================================

#[tokio::test]
async fn t3_20_zero_user_startup_hot_add_traffic_sigint_graceful_flush() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t3-20").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "32000001-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .intervals(json!(60), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t3-20"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10))
        .await
        .unwrap();

    // Verify 0-user startup completed and unknown UUID is rejected
    panel
        .wait_for_requests(
            |rs| rs.iter().any(|r| r.path == "/api/v1/server/UniProxy/user" && r.status_returned == 200),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), b"before-add")
            .await
            .is_err()
    );

    // Hot-add u1
    let base_reqs = panel.requests_snapshot().len();
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    panel
        .wait_for_requests(
            |rs| {
                rs[base_reqs..]
                    .iter()
                    .any(|r| r.path == "/api/v1/server/UniProxy/user" && r.status_returned == 200)
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    let payload = vec![0x7au8; 4096];
    assert_eq!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), &payload)
            .await
            .unwrap(),
        payload
    );
    assert_eq!(
        panel.total_pushed_for_uid(u1.id),
        [0, 0],
        "push_interval=60 must not have fired yet"
    );

    #[cfg(unix)]
    {
        let status = node.shutdown_graceful(true, Duration::from_secs(5)).unwrap();
        assert!(status.success(), "SIGINT graceful exit failed: {status}");
        assert_eq!(panel.total_pushed_for_uid(u1.id), [4096, 4096]);
    }

    #[cfg(not(unix))]
    {
        // Windows cannot deliver POSIX SIGINT to a child process; verify forced teardown flush on port reload
        let port2 = alloc_tcp_port();
        let base_pushes = panel.pushes_snapshot().len();
        panel.set_v2_config(
            1,
            V2ConfigBuilder::new("vless", port2)
                .intervals(json!(60), json!(1))
                .build(),
        );
        let addr2: SocketAddr = format!("127.0.0.1:{port2}").parse().unwrap();
        node.wait_for_port_open(addr2, Duration::from_secs(10))
            .await
            .unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if panel.pushes_snapshot().len() > base_pushes
                && panel.total_pushed_for_uid(u1.id) == [4096, 4096]
            {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!(
                    "expected teardown flush [4096, 4096], got {:?}",
                    panel.pushes_snapshot()
                );
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}
