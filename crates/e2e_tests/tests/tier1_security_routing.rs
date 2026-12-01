use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use e2e_tests::clients::protocols::{
    Hysteria2Client, TuicClient, VlessOptions, VmessCipher, anytls_connect, encode_hy2_tcp_req,
    ss_tcp_connect, trojan_connect, vless_connect, vmess_aead_connect,
};
use e2e_tests::clients::proxy_proto::encode_v1_tcp4;
use e2e_tests::clients::ss_udp::SsUdpClient;
use e2e_tests::clients::transports::{connect_ws, wrap_tls};
use e2e_tests::clients::{
    BoxStream, DEFAULT_IO_TIMEOUT, TargetAddr, build_tls_config, tcp_connect_timeout,
};
use e2e_tests::fixtures::{
    PanelUser, V2ConfigBuilder, build_large_geodat_ips, build_large_geodat_sites,
    build_minimal_geodat_ips, build_minimal_geodat_sites_with_kinds,
    ss2022_server_key, ss2022_user_key, vless_tcp_echo,
};
use e2e_tests::mock_dns_acme::{
    AcmeDns01TestClient, CloudflareCredentials, DnsClientAuth, DnsProviderKind, MockAcmeServer,
    MockAliyunDnsServer, MockCloudflareServer, MockDnsStore, MockDohServer, MockTencentDnsServer,
    normalize_acme_challenge_fqdn,
};
use e2e_tests::mock_panel::{EndpointKind, MockPanel, PanelFault};
use e2e_tests::mock_upstream::{
    DnsUdpSink, HttpConnectStubServer, HttpSniProbeServer, Socks5StubServer, TcpEchoServer,
    UdpEchoServer,
};
use e2e_tests::node_runner::{
    NodeConfigBuilder, NodeProcess, NodeSpec, process_rss_bytes, resolve_node_bin,
};
use e2e_tests::{TempWorkspace, alloc_dual_port, alloc_tcp_port, alloc_udp_port};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UdpSocket;
use tokio_rustls::TlsConnector;
use x509_parser::extensions::GeneralName;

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

async fn capture_real_quic_initial(sni: &str) -> Vec<u8> {
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink.local_addr().unwrap();
    let tls_cfg = build_tls_config(None, &[b"h3"], None).unwrap();
    let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg).unwrap();
    let client_cfg = quinn::ClientConfig::new(Arc::new(quic_tls));
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(client_cfg);
    let _conn_fut = ep.connect(sink_addr, sni).unwrap();
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(DEFAULT_IO_TIMEOUT, sink.recv_from(&mut buf))
        .await
        .expect("capture quic initial")
        .unwrap();
    ep.close(0u32.into(), b"done");
    buf[..n].to_vec()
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

async fn tls_peer_leaf_der(addr: SocketAddr, sni: &str) -> anyhow::Result<Vec<u8>> {
    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await?;
    let cfg = build_tls_config(None, &[b"http/1.1", b"h2"], None)?;
    let connector = TlsConnector::from(Arc::new(cfg));
    let server_name = ServerName::try_from(sni.to_string())?;
    let tls = tokio::time::timeout(DEFAULT_IO_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .context("tls handshake timeout")??;
    let certs = tls
        .get_ref()
        .1
        .peer_certificates()
        .context("missing peer certs")?;
    Ok(certs[0].as_ref().to_vec())
}

fn quic_peer_leaf_der(conn: &quinn::Connection) -> anyhow::Result<Vec<u8>> {
    let id = conn.peer_identity().context("missing quic peer_identity")?;
    let certs = id
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| anyhow::anyhow!("unexpected peer_identity type"))?;
    Ok(certs[0].as_ref().to_vec())
}

// ============================================================================
// F5: Lazy streaming geoip.dat / geosite.dat (5 tests)
// ============================================================================

#[tokio::test]
async fn f5_t1_unconfigured_geo_loads_zero_bytes_rss_baseline() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f5-1").await.unwrap();
    let u1 = PanelUser::new(1, "15000001-0000-4000-8000-000000000001");
    let bin = resolve_node_bin(false).unwrap();

    // Node A: empty DataDir, no geo rules
    let p_a = alloc_tcp_port();
    let ws_a = TempWorkspace::new().unwrap();
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", p_a).build());
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws_a.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f5-1"))
        .write_to(&ws_a.config_path())
        .unwrap();
    let mut node_a = NodeProcess::spawn(&bin, &ws_a.config_path(), &[]).unwrap();
    let addr_a: SocketAddr = format!("127.0.0.1:{p_a}").parse().unwrap();
    node_a
        .wait_for_port_open(addr_a, Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(
        vless_tcp_echo(addr_a, &u1.uuid, echo.addr(), b"f5-rss-a")
            .await
            .unwrap(),
        b"f5-rss-a"
    );
    let rss_a = process_rss_bytes(node_a.pid()).expect("read RSS A");

    // Node B: ~25 MB geosite.dat + ~15 MB geoip.dat on disk, STILL no geo rules configured
    let p_b = alloc_tcp_port();
    let ws_b = TempWorkspace::new().unwrap();
    let big_site = build_large_geodat_sites("TARGET", &["blocked.test"], 35, 13_000);
    let big_ip = build_large_geodat_ips("TESTIP", &[(&[198, 51, 100, 0], 24)], 75, 20_000);
    assert!(big_site.len() > 20 * 1024 * 1024);
    assert!(big_ip.len() > 10 * 1024 * 1024);
    write_geo_files(&ws_b, Some(&big_site), Some(&big_ip));

    panel.set_v2_config(2, V2ConfigBuilder::new("vless", p_b).build());
    panel.set_users(2, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws_b.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f5-1"))
        .write_to(&ws_b.config_path())
        .unwrap();
    let t0 = Instant::now();
    let mut node_b = NodeProcess::spawn(&bin, &ws_b.config_path(), &[]).unwrap();
    let addr_b: SocketAddr = format!("127.0.0.1:{p_b}").parse().unwrap();
    node_b
        .wait_for_port_open(addr_b, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(t0.elapsed() < Duration::from_secs(5));
    assert_eq!(
        vless_tcp_echo(addr_b, &u1.uuid, echo.addr(), b"f5-rss-b")
            .await
            .unwrap(),
        b"f5-rss-b"
    );
    let rss_b = process_rss_bytes(node_b.pid()).expect("read RSS B");

    let delta = rss_b.saturating_sub(rss_a);
    assert!(
        delta < 8 * 1024 * 1024,
        "expected unconfigured geo RSS delta < 8 MiB (no 35MB eager dat load), got {delta} bytes (rss_a={rss_a}, rss_b={rss_b})"
    );
}

#[tokio::test]
async fn f5_t1_geosite_tag_blocks_matching_domain_only() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f5-2").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "15000002-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    let big_site = build_large_geodat_sites("TARGET", &["blocked-site.test"], 15, 2_000);
    write_geo_files(&ws, Some(&big_site), None);

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .routes(vec![json!({
                "id": 1,
                "match": ["geosite:target"],
                "action": "block",
                "action_value": null,
            })])
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f5-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    // Negative: sub.blocked-site.test matches geosite:target -> blocked
    let tcp_blk = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let blk_res = async {
        let mut s = vless_connect(
            Box::new(tcp_blk),
            &u1.uuid,
            &TargetAddr::Domain("sub.blocked-site.test".to_string(), echo.addr().port()),
            &VlessOptions::default(),
        )
        .await?;
        try_stream_echo(&mut s, b"should-block").await
    }
    .await;
    assert!(blk_res.is_err(), "geosite:target domain should be blocked");
    assert!(node.try_wait().unwrap().is_none());

    // Positive control on same node: localhost (not in TARGET) echoes cleanly
    let tcp_ok = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut ok_s = vless_connect(
        Box::new(tcp_ok),
        &u1.uuid,
        &TargetAddr::Domain("localhost".to_string(), echo.addr().port()),
        &VlessOptions::default(),
    )
    .await
    .unwrap();
    assert_stream_echo(&mut ok_s, b"geosite-ok").await;
}

#[tokio::test]
async fn f5_t1_geoip_tag_blocks_and_routes_matching_cidr() {
    let echo = TcpEchoServer::start().await.unwrap();
    let socks = Socks5StubServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f5-3").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "15000003-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    let ip_dat = build_minimal_geodat_ips(&[
        ("TESTBLOCK", &[(&[198, 51, 100, 0], 24)], false),
        ("TESTROUTE", &[(&[127, 0, 0, 1], 32)], false),
    ]);
    write_geo_files(&ws, None, Some(&ip_dat));

    let socks_out = json!({
        "tag": "socks-geo",
        "protocol": "socks",
        "settings": { "servers": [{ "address": "127.0.0.1", "port": socks.addr().port() }] }
    })
    .to_string();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .routes(vec![
                json!({ "id": 1, "match": ["geoip:testblock"], "action": "block_ip", "action_value": null }),
                json!({ "id": 2, "match": ["geoip:testroute"], "action": "route_ip", "action_value": socks_out }),
            ])
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f5-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let blk_target: SocketAddr = format!("198.51.100.42:{}", echo.addr().port())
        .parse()
        .unwrap();
    assert!(
        vless_tcp_echo(addr, &u1.uuid, blk_target, b"blk-ip")
            .await
            .is_err()
    );
    assert!(node.try_wait().unwrap().is_none());

    assert_eq!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), b"geoip-via-socks")
            .await
            .unwrap(),
        b"geoip-via-socks"
    );
    let dialed = socks.dialed_targets.lock().unwrap();
    assert!(
        dialed
            .iter()
            .any(|(h, p)| h == "127.0.0.1" && *p == echo.addr().port()),
        "expected geoip:testroute to dial via Socks5StubServer, got {dialed:?}"
    );
}

#[tokio::test]
async fn f5_t1_geosite_attribute_selector_filters_by_attr() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f5-4").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "15000004-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    let site_dat = build_minimal_geodat_sites_with_kinds(&[(
        "CN",
        &[
            (2, "ads-only.test", &["ads"]),
            (2, "localhost", &[]),
        ],
    )]);
    write_geo_files(&ws, Some(&site_dat), None);

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .routes(vec![json!({
                "id": 1,
                "match": ["geosite:cn@ads"],
                "action": "block",
                "action_value": null,
            })])
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f5-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let tcp_ads = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let ads_res = async {
        let mut s = vless_connect(
            Box::new(tcp_ads),
            &u1.uuid,
            &TargetAddr::Domain("ads-only.test".to_string(), echo.addr().port()),
            &VlessOptions::default(),
        )
        .await?;
        try_stream_echo(&mut s, b"ads").await
    }
    .await;
    assert!(ads_res.is_err(), "geosite:cn@ads entry must be blocked");
    assert!(node.try_wait().unwrap().is_none());

    // localhost is in geosite:cn WITHOUT @ads -> must succeed
    let tcp_ok = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut ok_s = vless_connect(
        Box::new(tcp_ok),
        &u1.uuid,
        &TargetAddr::Domain("localhost".to_string(), echo.addr().port()),
        &VlessOptions::default(),
    )
    .await
    .unwrap();
    assert_stream_echo(&mut ok_s, b"non-ads-ok").await;
}

#[tokio::test]
async fn f5_t1_geosite_reload_from_none_to_geo_rule_streams_tag() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f5-5").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "15000005-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    let big_site = build_large_geodat_sites("TARGET", &["reloaded-block.test"], 20, 3_000);
    write_geo_files(&ws, Some(&big_site), None);

    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f5-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    assert_eq!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), b"before-geo")
            .await
            .unwrap(),
        b"before-geo"
    );
    let baseline_rss = process_rss_bytes(node.pid()).expect("baseline RSS");

    let base_reqs = panel.requests_snapshot().len();
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .routes(vec![json!({
                "id": 1,
                "match": ["geosite:target"],
                "action": "block",
                "action_value": null,
            })])
            .build(),
    );
    panel
        .wait_for_requests(
            |reqs| {
                reqs.len() > base_reqs
                    && reqs[base_reqs..]
                        .iter()
                        .any(|r| r.path == "/api/v2/server/config" && r.status_returned == 200)
            },
            Duration::from_secs(6),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let tcp_blk = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let blk_res = async {
        let mut s = vless_connect(
            Box::new(tcp_blk),
            &u1.uuid,
            &TargetAddr::Domain("reloaded-block.test".to_string(), echo.addr().port()),
            &VlessOptions::default(),
        )
        .await?;
        try_stream_echo(&mut s, b"should-fail").await
    }
    .await;
    assert!(blk_res.is_err());
    assert!(node.try_wait().unwrap().is_none());
    assert_eq!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), b"after-geo")
            .await
            .unwrap(),
        b"after-geo"
    );

    let after_rss = process_rss_bytes(node.pid()).expect("after RSS");
    assert!(
        after_rss < baseline_rss + 12 * 1024 * 1024,
        "streaming tag reload should stay bounded: baseline={baseline_rss}, after={after_rss}"
    );
}

// ============================================================================
// F6: ACME DNS-01 (CF/Aliyun/DNSPod) & SANs (5 tests)
// ============================================================================

#[tokio::test]
async fn f6_t1_acme_dns01_cloudflare_live_node_wildcard_and_san() {
    let echo = TcpEchoServer::start().await.unwrap();
    let dns_store = MockDnsStore::new(&["e2e.test"]);
    let acme = MockAcmeServer::start(dns_store.clone()).await.unwrap();
    let cf = MockCloudflareServer::start(
        dns_store.clone(),
        CloudflareCredentials {
            api_token: Some("cf-e2e-tok".into()),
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

    let panel = MockPanel::start("tok-f6-1").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "16000001-0000-4000-8000-000000000001");
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .tls(
                1,
                json!({
                    "cert_mode": "dns",
                    "provider": "cloudflare",
                    "dns_env": "CF_DNS_API_TOKEN=cf-e2e-tok",
                    "server_name": "e2e.test",
                    "server_names": ["*.e2e.test", "e2e.test"],
                }),
            )
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .acme_email("acme@e2e.test")
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f6-1"))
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
    node.wait_for_port_open(addr, Duration::from_secs(35)).await.unwrap();

    // Verify TLS handshake for wildcard subdomain & apex using MockAcmeServer's CA
    for sni in ["sub.e2e.test", "e2e.test"] {
        let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
        let tls = wrap_tls(
            Box::new(tcp),
            sni,
            Some(acme.ca_cert_pem()),
            &[b"http/1.1"],
            None,
        )
        .await
        .unwrap();
        let mut s = vless_connect(tls, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
            .await
            .unwrap();
        assert_stream_echo(&mut s, b"acme-cf-live-ok").await;
    }

    // Verify wildcard TXT normalized to _acme-challenge.e2e.test (never _acme-challenge.*.e2e.test)
    let logs = dns_store.logs_snapshot();
    assert!(
        logs.iter().any(|l| {
            l.provider == DnsProviderKind::Cloudflare
                && l.action == "CreateTxt"
                && l.auth_verified
                && l.fqdn.as_deref() == Some("_acme-challenge.e2e.test")
        }),
        "expected CreateTxt for _acme-challenge.e2e.test, logs: {logs:?}"
    );
    assert!(
        logs.iter().all(|l| !l
            .fqdn
            .as_deref()
            .unwrap_or("")
            .contains("*")),
        "wildcard TXT must strip '*.' prefix: {logs:?}"
    );
    assert!(
        dns_store.txt_values("_acme-challenge.e2e.test").is_empty(),
        "TXT record must be cleaned up after issuance"
    );
}

#[tokio::test]
async fn f6_t1_acme_dns01_aliyun_hmac_sha1_signature_and_lifecycle() {
    let store = MockDnsStore::new(&["e2e.test"]);
    let acme = MockAcmeServer::start(store.clone()).await.unwrap();
    let ali = MockAliyunDnsServer::start(store.clone(), "ali-ak-1", "ali-sk-secret")
        .await
        .unwrap();

    let mut client = AcmeDns01TestClient::new(acme.directory_url(), acme.ca_cert_pem()).unwrap();
    let auth = DnsClientAuth::Aliyun {
        api_base: ali.api_base(),
        access_key_id: "ali-ak-1".into(),
        access_key_secret: "ali-sk-secret".into(),
    };
    let chain_pem = client
        .issue_certificate(&auth, "e2e.test", &["ali.e2e.test"])
        .await
        .unwrap();

    let (_, pem) = x509_parser::pem::parse_x509_pem(chain_pem.as_bytes()).unwrap();
    let x509 = pem.parse_x509().unwrap();
    let sans: Vec<String> = x509
        .subject_alternative_name()
        .unwrap()
        .unwrap()
        .value
        .general_names
        .iter()
        .filter_map(|g| match g {
            GeneralName::DNSName(d) => Some((*d).to_string()),
            _ => None,
        })
        .collect();
    assert_eq!(sans, vec!["ali.e2e.test"]);

    let logs = store.logs_snapshot();
    assert!(logs.iter().any(|l| {
        l.provider == DnsProviderKind::Aliyun && l.action == "AddDomainRecord" && l.auth_verified
    }));
    assert!(logs.iter().any(|l| {
        l.provider == DnsProviderKind::Aliyun
            && l.action == "DeleteDomainRecord"
            && l.auth_verified
    }));
    assert!(store.txt_values("_acme-challenge.ali.e2e.test").is_empty());

    // Live v2node ACME DNS-01 issuance via Aliyun provider
    let echo = TcpEchoServer::start().await.unwrap();
    let live_store = MockDnsStore::new(&["e2e.test"]);
    let live_acme = MockAcmeServer::start(live_store.clone()).await.unwrap();
    let live_ali = MockAliyunDnsServer::start(live_store.clone(), "ali-ak-1", "ali-sk-secret")
        .await
        .unwrap();
    let doh = MockDohServer::start(live_store.clone()).await.unwrap();
    let ws = TempWorkspace::new().unwrap();
    let ca_path = ws
        .write_file("acme_ca.pem", live_acme.ca_cert_pem().as_bytes())
        .unwrap();
    let ca_str = ca_path.to_string_lossy().into_owned();
    let dir_url = live_acme.directory_url();
    let doh_url = doh.url();
    let ali_base = live_ali.api_base();

    let panel = MockPanel::start("tok-f6-ali").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "16000002-0000-4000-8000-000000000001");
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .tls(
                1,
                json!({
                    "cert_mode": "dns",
                    "provider": "alidns",
                    "dns_env": "ALICLOUD_ACCESS_KEY=ali-ak-1,ALICLOUD_SECRET_KEY=ali-sk-secret",
                    "server_name": "ali-live.e2e.test",
                    "server_names": ["ali-live.e2e.test"],
                }),
            )
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .acme_email("acme@e2e.test")
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f6-ali"))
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
            ("TUNNIX_ALIDNS_API_BASE", &ali_base),
            ("V2NODE_ALIDNS_API_BASE", &ali_base),
        ],
    )
    .unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(35)).await.unwrap();

    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls = wrap_tls(
        Box::new(tcp),
        "ali-live.e2e.test",
        Some(live_acme.ca_cert_pem()),
        &[b"http/1.1"],
        None,
    )
    .await
    .unwrap();
    let mut s = vless_connect(tls, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    assert_stream_echo(&mut s, b"acme-ali-live-ok").await;

    let live_logs = live_store.logs_snapshot();
    assert!(live_logs.iter().any(|l| {
        l.provider == DnsProviderKind::Aliyun && l.action == "AddDomainRecord" && l.auth_verified
    }));
    assert!(live_logs.iter().any(|l| {
        l.provider == DnsProviderKind::Aliyun
            && l.action == "DeleteDomainRecord"
            && l.auth_verified
    }));
    assert!(live_store.txt_values("_acme-challenge.ali-live.e2e.test").is_empty());
}

#[tokio::test]
async fn f6_t1_acme_dns01_tencentcloud_tc3_hmac_sha256_and_lifecycle() {
    let store = MockDnsStore::new(&["e2e.test"]);
    let acme = MockAcmeServer::start(store.clone()).await.unwrap();
    let tc = MockTencentDnsServer::start(store.clone(), "tc-sid-1", "tc-skey-1", "1001,tok")
        .await
        .unwrap();

    let mut client = AcmeDns01TestClient::new(acme.directory_url(), acme.ca_cert_pem()).unwrap();
    let auth = DnsClientAuth::TencentCloudV3 {
        api_base: tc.api_base(),
        secret_id: "tc-sid-1".into(),
        secret_key: "tc-skey-1".into(),
    };
    let chain_pem = client
        .issue_certificate(&auth, "e2e.test", &["tc.e2e.test"])
        .await
        .unwrap();

    let (_, pem) = x509_parser::pem::parse_x509_pem(chain_pem.as_bytes()).unwrap();
    let x509 = pem.parse_x509().unwrap();
    let sans: Vec<String> = x509
        .subject_alternative_name()
        .unwrap()
        .unwrap()
        .value
        .general_names
        .iter()
        .filter_map(|g| match g {
            GeneralName::DNSName(d) => Some((*d).to_string()),
            _ => None,
        })
        .collect();
    assert_eq!(sans, vec!["tc.e2e.test"]);

    let logs = store.logs_snapshot();
    assert!(logs.iter().any(|l| {
        l.provider == DnsProviderKind::TencentCloud && l.action == "CreateRecord" && l.auth_verified
    }));
    assert!(logs.iter().any(|l| {
        l.provider == DnsProviderKind::TencentCloud && l.action == "DeleteRecord" && l.auth_verified
    }));
    assert!(store.txt_values("_acme-challenge.tc.e2e.test").is_empty());

    // Live v2node ACME DNS-01 issuance via TencentCloud TC3-HMAC-SHA256 provider
    let echo = TcpEchoServer::start().await.unwrap();
    let live_store = MockDnsStore::new(&["e2e.test"]);
    let live_acme = MockAcmeServer::start(live_store.clone()).await.unwrap();
    let live_tc =
        MockTencentDnsServer::start(live_store.clone(), "tc-sid-1", "tc-skey-1", "1001,tok")
            .await
            .unwrap();
    let doh = MockDohServer::start(live_store.clone()).await.unwrap();
    let ws = TempWorkspace::new().unwrap();
    let ca_path = ws
        .write_file("acme_ca.pem", live_acme.ca_cert_pem().as_bytes())
        .unwrap();
    let ca_str = ca_path.to_string_lossy().into_owned();
    let dir_url = live_acme.directory_url();
    let doh_url = doh.url();
    let tc_base = live_tc.api_base();

    let panel = MockPanel::start("tok-f6-tc").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "16000003-0000-4000-8000-000000000001");
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .tls(
                1,
                json!({
                    "cert_mode": "dns",
                    "provider": "tencentcloud",
                    "dns_env": "TENCENTCLOUD_SECRET_ID=tc-sid-1,TENCENTCLOUD_SECRET_KEY=tc-skey-1",
                    "server_name": "tc-live.e2e.test",
                    "server_names": ["tc-live.e2e.test"],
                }),
            )
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .acme_email("acme@e2e.test")
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f6-tc"))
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
            ("TUNNIX_TENCENTCLOUD_API_BASE", &tc_base),
            ("V2NODE_TENCENTCLOUD_API_BASE", &tc_base),
        ],
    )
    .unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(35)).await.unwrap();

    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls = wrap_tls(
        Box::new(tcp),
        "tc-live.e2e.test",
        Some(live_acme.ca_cert_pem()),
        &[b"http/1.1"],
        None,
    )
    .await
    .unwrap();
    let mut s = vless_connect(tls, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    assert_stream_echo(&mut s, b"acme-tc-live-ok").await;

    let live_logs = live_store.logs_snapshot();
    assert!(live_logs.iter().any(|l| {
        l.provider == DnsProviderKind::TencentCloud
            && (l.action == "CreateRecord" || l.action == "CreateTXTRecord")
            && l.auth_verified
    }));
    assert!(live_logs.iter().any(|l| {
        l.provider == DnsProviderKind::TencentCloud
            && l.action == "DeleteRecord"
            && l.auth_verified
    }));
    assert!(live_store.txt_values("_acme-challenge.tc-live.e2e.test").is_empty());
}

#[tokio::test]
async fn f6_t1_acme_dns01_dnspod_legacy_login_token_and_lifecycle() {
    let store = MockDnsStore::new(&["e2e.test"]);
    let acme = MockAcmeServer::start(store.clone()).await.unwrap();
    let tc = MockTencentDnsServer::start(store.clone(), "sid", "skey", "2024,legacy-dnspod-tok")
        .await
        .unwrap();

    let mut client = AcmeDns01TestClient::new(acme.directory_url(), acme.ca_cert_pem()).unwrap();
    let auth = DnsClientAuth::DnspodLegacy {
        api_base: tc.api_base(),
        login_token: "2024,legacy-dnspod-tok".into(),
    };
    let chain_pem = client
        .issue_certificate(&auth, "e2e.test", &["dp.e2e.test"])
        .await
        .unwrap();

    let (_, pem) = x509_parser::pem::parse_x509_pem(chain_pem.as_bytes()).unwrap();
    let x509 = pem.parse_x509().unwrap();
    assert!(x509.subject_alternative_name().unwrap().is_some());

    let logs = store.logs_snapshot();
    assert!(logs.iter().any(|l| {
        l.provider == DnsProviderKind::DnspodLegacy
            && l.action == "Record.Create"
            && l.auth_verified
    }));
    assert!(logs.iter().any(|l| {
        l.provider == DnsProviderKind::DnspodLegacy
            && l.action == "Record.Remove"
            && l.auth_verified
    }));
    assert!(store.txt_values("_acme-challenge.dp.e2e.test").is_empty());

    // Live v2node ACME DNS-01 issuance via legacy DNSPod provider
    let echo = TcpEchoServer::start().await.unwrap();
    let live_store = MockDnsStore::new(&["e2e.test"]);
    let live_acme = MockAcmeServer::start(live_store.clone()).await.unwrap();
    let live_tc =
        MockTencentDnsServer::start(live_store.clone(), "sid", "skey", "2024,legacy-dnspod-tok")
            .await
            .unwrap();
    let doh = MockDohServer::start(live_store.clone()).await.unwrap();
    let ws = TempWorkspace::new().unwrap();
    let ca_path = ws
        .write_file("acme_ca.pem", live_acme.ca_cert_pem().as_bytes())
        .unwrap();
    let ca_str = ca_path.to_string_lossy().into_owned();
    let dir_url = live_acme.directory_url();
    let doh_url = doh.url();
    let dp_base = live_tc.api_base();

    let panel = MockPanel::start("tok-f6-dp").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "16000004-0000-4000-8000-000000000001");
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .tls(
                1,
                json!({
                    "cert_mode": "dns",
                    "provider": "dnspod",
                    "dns_env": "DNSPOD_ID=2024,DNSPOD_TOKEN=legacy-dnspod-tok",
                    "server_name": "dp-live.e2e.test",
                    "server_names": ["dp-live.e2e.test"],
                }),
            )
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .acme_email("acme@e2e.test")
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f6-dp"))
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
            ("TUNNIX_DNSPOD_API_BASE", &dp_base),
            ("V2NODE_DNSPOD_API_BASE", &dp_base),
            ("DNSPOD_API_KEY", "2024,legacy-dnspod-tok"),
        ],
    )
    .unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(35)).await.unwrap();

    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls = wrap_tls(
        Box::new(tcp),
        "dp-live.e2e.test",
        Some(live_acme.ca_cert_pem()),
        &[b"http/1.1"],
        None,
    )
    .await
    .unwrap();
    let mut s = vless_connect(tls, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    assert_stream_echo(&mut s, b"acme-dnspod-live-ok").await;

    let live_logs = live_store.logs_snapshot();
    assert!(live_logs.iter().any(|l| {
        l.provider == DnsProviderKind::DnspodLegacy
            && l.action == "Record.Create"
            && l.auth_verified
    }));
    assert!(live_logs.iter().any(|l| {
        l.provider == DnsProviderKind::DnspodLegacy
            && l.action == "Record.Remove"
            && l.auth_verified
    }));
    assert!(live_store.txt_values("_acme-challenge.dp-live.e2e.test").is_empty());
}

#[tokio::test]
async fn f6_t1_acme_dns01_multi_san_ordering_and_wildcard_dedup() {
    assert_eq!(
        normalize_acme_challenge_fqdn("*.e2e.test"),
        "_acme-challenge.e2e.test"
    );
    let store = MockDnsStore::new(&["e2e.test"]);
    let acme = MockAcmeServer::start(store.clone()).await.unwrap();
    let cf = MockCloudflareServer::start(
        store.clone(),
        CloudflareCredentials {
            api_token: Some("cf-multi-tok".into()),
            email: None,
            api_key: None,
        },
    )
    .await
    .unwrap();

    let mut client = AcmeDns01TestClient::new(acme.directory_url(), acme.ca_cert_pem()).unwrap();
    let auth = DnsClientAuth::CloudflareBearer {
        api_base: cf.api_base(),
        token: "cf-multi-tok".into(),
    };
    let desired = ["a.e2e.test", "*.e2e.test", "e2e.test", "b.e2e.test"];
    let chain_pem = client
        .issue_certificate(&auth, "e2e.test", &desired)
        .await
        .unwrap();

    let (_, pem) = x509_parser::pem::parse_x509_pem(chain_pem.as_bytes()).unwrap();
    let x509 = pem.parse_x509().unwrap();
    let sans: Vec<String> = x509
        .subject_alternative_name()
        .unwrap()
        .unwrap()
        .value
        .general_names
        .iter()
        .filter_map(|g| match g {
            GeneralName::DNSName(d) => Some((*d).to_string()),
            _ => None,
        })
        .collect();
    assert_eq!(sans, desired);

    let orders = acme.issued_orders();
    assert_eq!(orders.len(), 1);
    assert_eq!(orders[0].csr_sans, desired);
    assert!(store.txt_values("_acme-challenge.e2e.test").is_empty());

    // Live v2node multi-SAN + wildcard issuance & TLS verification across all SANs
    let echo = TcpEchoServer::start().await.unwrap();
    let live_store = MockDnsStore::new(&["e2e.test"]);
    let live_acme = MockAcmeServer::start(live_store.clone()).await.unwrap();
    let live_cf = MockCloudflareServer::start(
        live_store.clone(),
        CloudflareCredentials {
            api_token: Some("cf-multi-tok".into()),
            email: None,
            api_key: None,
        },
    )
    .await
    .unwrap();
    let doh = MockDohServer::start(live_store.clone()).await.unwrap();
    let ws = TempWorkspace::new().unwrap();
    let ca_path = ws
        .write_file("acme_ca.pem", live_acme.ca_cert_pem().as_bytes())
        .unwrap();
    let ca_str = ca_path.to_string_lossy().into_owned();
    let dir_url = live_acme.directory_url();
    let doh_url = doh.url();
    let cf_base = live_cf.api_base();

    let panel = MockPanel::start("tok-f6-multi").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "16000005-0000-4000-8000-000000000001");
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .tls(
                1,
                json!({
                    "cert_mode": "dns",
                    "provider": "cloudflare",
                    "dns_env": "CF_DNS_API_TOKEN=cf-multi-tok",
                    "server_name": "e2e.test",
                    "server_names": ["a.e2e.test", "*.e2e.test", "e2e.test", "b.e2e.test"],
                }),
            )
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .acme_email("acme@e2e.test")
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f6-multi"))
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
    node.wait_for_port_open(addr, Duration::from_secs(35)).await.unwrap();

    for sni in ["a.e2e.test", "sub.e2e.test", "e2e.test", "b.e2e.test"] {
        let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
        let tls = wrap_tls(
            Box::new(tcp),
            sni,
            Some(live_acme.ca_cert_pem()),
            &[b"http/1.1"],
            None,
        )
        .await
        .unwrap();
        let mut s = vless_connect(tls, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
            .await
            .unwrap();
        assert_stream_echo(&mut s, b"acme-multi-san-ok").await;
    }

    let live_orders = live_acme.issued_orders();
    assert_eq!(live_orders.len(), 1);
    let issued_san_set: BTreeSet<String> = live_orders[0].csr_sans.iter().cloned().collect();
    let expected_san_set: BTreeSet<String> = desired.iter().map(|s| (*s).to_string()).collect();
    assert_eq!(issued_san_set, expected_san_set);
    assert!(live_store.txt_values("_acme-challenge.e2e.test").is_empty());
    assert!(
        live_store
            .logs_snapshot()
            .iter()
            .all(|l| !l.fqdn.as_deref().unwrap_or("").contains('*'))
    );
}

// ============================================================================
// F12: Routing, route_only sniffing & UDP:53 precedence (6 tests)
// ============================================================================

#[tokio::test]
async fn f12_t1_block_domain_block_ip_and_block_port() {
    let echo_ok = TcpEchoServer::start().await.unwrap();
    let echo_blk_port = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f12-1").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "11200001-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .routes(vec![
                json!({ "id": 1, "match": ["domain:deny.test"], "action": "block", "action_value": null }),
                json!({ "id": 2, "match": ["198.51.100.0/24"], "action": "block_ip", "action_value": null }),
                json!({ "id": 3, "match": [echo_blk_port.addr().port().to_string()], "action": "block_port", "action_value": null }),
            ])
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f12-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    // 1. Domain block
    let tcp1 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let r1 = async {
        let mut s = vless_connect(
            Box::new(tcp1),
            &u1.uuid,
            &TargetAddr::Domain("deny.test".into(), echo_ok.addr().port()),
            &VlessOptions::default(),
        )
        .await?;
        try_stream_echo(&mut s, b"deny").await
    }
    .await;
    assert!(r1.is_err());

    // 2. IP CIDR block
    let ip_blk: SocketAddr = format!("198.51.100.77:{}", echo_ok.addr().port())
        .parse()
        .unwrap();
    assert!(vless_tcp_echo(addr, &u1.uuid, ip_blk, b"ip-blk").await.is_err());

    // 3. Port block
    assert!(
        vless_tcp_echo(addr, &u1.uuid, echo_blk_port.addr(), b"port-blk")
            .await
            .is_err()
    );
    assert_eq!(echo_blk_port.total_rx_bytes.load(Ordering::SeqCst), 0);
    assert!(node.try_wait().unwrap().is_none());

    // 4. Positive control on same node
    assert_eq!(
        vless_tcp_echo(addr, &u1.uuid, echo_ok.addr(), b"f12-allow")
            .await
            .unwrap(),
        b"f12-allow"
    );
}

#[tokio::test]
async fn f12_t1_protocol_sniff_blocks_http_tls_quic_bittorrent() {
    let echo = TcpEchoServer::start().await.unwrap();
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let probe = HttpSniProbeServer::start_tls(vec!["sniff.e2e.test".into()])
        .await
        .unwrap();
    let panel = MockPanel::start("tok-f12-2").await.unwrap();
    let p_tcp = alloc_tcp_port();
    let p_ss = alloc_dual_port();
    let u1 = PanelUser::new(1, "11200002-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    // Node 1: block http & tls
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", p_tcp)
            .routes(vec![json!({
                "id": 1,
                "match": ["http", "tls"],
                "action": "protocol",
                "action_value": null,
            })])
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    // Node 2: SS-2022 blocking quic & bittorrent
    let sk = ss2022_server_key("1700000000", 16);
    let uk = ss2022_user_key(&u1.uuid, 16);
    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("shadowsocks", p_ss)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(sk.clone()))
            .routes(vec![json!({
                "id": 1,
                "match": ["quic", "bittorrent"],
                "action": "protocol",
                "action_value": null,
            })])
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f12-2"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f12-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr1: SocketAddr = format!("127.0.0.1:{p_tcp}").parse().unwrap();
    let addr2: SocketAddr = format!("127.0.0.1:{p_ss}").parse().unwrap();
    node.wait_for_port_open(addr1, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(addr2, Duration::from_secs(10)).await.unwrap();

    // HTTP sniffed & blocked
    let tcp_http = tcp_connect_timeout(addr1, DEFAULT_IO_TIMEOUT).await.unwrap();
    let http_res = async {
        let mut s = vless_connect(Box::new(tcp_http), &u1.uuid, &echo.addr().into(), &VlessOptions::default()).await?;
        try_stream_echo(&mut s, b"GET / HTTP/1.1\r\nHost: sniff.e2e.test\r\n\r\n").await
    }
    .await;
    assert!(http_res.is_err(), "HTTP traffic must be blocked by protocol:http");

    // TLS sniffed & blocked
    let tcp_tls = tcp_connect_timeout(addr1, DEFAULT_IO_TIMEOUT).await.unwrap();
    let s_tls = vless_connect(Box::new(tcp_tls), &u1.uuid, &probe.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    let tls_res = wrap_tls(
        s_tls,
        "sniff.e2e.test",
        probe.cert_pem.as_deref(),
        &[b"http/1.1"],
        None,
    )
    .await;
    assert!(tls_res.is_err(), "TLS handshake must be blocked by protocol:tls");

    // Opaque custom TCP allowed
    assert_eq!(
        vless_tcp_echo(addr1, &u1.uuid, echo.addr(), b"\x99\x88\x77opaque-tcp")
            .await
            .unwrap(),
        b"\x99\x88\x77opaque-tcp"
    );

    // BitTorrent TCP handshake sniffed & blocked on Node 2
    let tcp_bt = tcp_connect_timeout(addr2, DEFAULT_IO_TIMEOUT).await.unwrap();
    let bt_res = async {
        let mut s = ss_tcp_connect(
            Box::new(tcp_bt),
            "2022-blake3-aes-128-gcm",
            &uk,
            Some(&sk),
            &echo.addr().into(),
        )
        .await?;
        let mut bt = vec![19u8];
        bt.extend_from_slice(b"BitTorrent protocol\x00\x00\x00\x00\x00\x00\x00\x00");
        bt.extend_from_slice(&[0xaa; 40]);
        try_stream_echo(&mut s, &bt).await
    }
    .await;
    assert!(bt_res.is_err(), "BitTorrent traffic must be blocked by protocol:bittorrent");

    // QUIC Initial UDP sniffed & blocked on Node 2
    let ss_udp = SsUdpClient::new(addr2, "2022-blake3-aes-128-gcm", &uk, Some(&sk)).unwrap();
    let quic_init = capture_real_quic_initial("quic.e2e.test").await;
    ss_udp.send_to(&udp_echo.addr().into(), &quic_init).await.unwrap();
    assert!(
        ss_udp.recv_reply(Duration::from_millis(500)).await.is_err(),
        "QUIC Initial UDP must be blocked by protocol:quic"
    );
    assert!(node.try_wait().unwrap().is_none());

    // Opaque UDP allowed on Node 2
    let ok_udp = ss_udp
        .echo_udp(&udp_echo.addr().into(), b"\x01\x02\x03opaque-udp", DEFAULT_IO_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(ok_udp, b"\x01\x02\x03opaque-udp");
}

#[tokio::test]
async fn f12_t1_route_and_route_ip_select_socks5_and_http_outbounds() {
    let echo = TcpEchoServer::start().await.unwrap();
    let socks = Socks5StubServer::start().await.unwrap();
    let http_stub = HttpConnectStubServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f12-3").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "11200003-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    let socks_out = json!({
        "tag": "socks-rule",
        "protocol": "socks",
        "settings": { "servers": [{ "address": "127.0.0.1", "port": socks.addr().port() }] }
    })
    .to_string();
    let http_out = json!({
        "tag": "http-rule",
        "protocol": "http",
        "settings": { "servers": [{ "address": "127.0.0.1", "port": http_stub.addr().port() }] }
    })
    .to_string();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .routes(vec![
                json!({ "id": 1, "match": ["domain:localhost"], "action": "route", "action_value": socks_out }),
                json!({ "id": 2, "match": ["127.0.0.1/32"], "action": "route_ip", "action_value": http_out }),
            ])
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f12-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    // Domain route -> Socks5StubServer
    let tcp1 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut s1 = vless_connect(
        Box::new(tcp1),
        &u1.uuid,
        &TargetAddr::Domain("localhost".into(), echo.addr().port()),
        &VlessOptions::default(),
    )
    .await
    .unwrap();
    assert_stream_echo(&mut s1, b"via-route-socks").await;
    assert!(
        socks
            .dialed_targets
            .lock()
            .unwrap()
            .iter()
            .any(|(h, p)| h == "localhost" && *p == echo.addr().port())
    );

    // IP route -> HttpConnectStubServer
    assert_eq!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), b"via-route-http")
            .await
            .unwrap(),
        b"via-route-http"
    );
    assert!(
        http_stub
            .dialed_targets
            .lock()
            .unwrap()
            .iter()
            .any(|(h, p)| h == "127.0.0.1" && *p == echo.addr().port())
    );
}

#[tokio::test]
async fn f12_t1_default_out_supports_ss_and_vless_outbounds() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f12-4").await.unwrap();
    let p_ss_hop = alloc_tcp_port();
    let p_vless_hop = alloc_tcp_port();
    let p_in_ss = alloc_tcp_port();
    let p_in_vless = alloc_tcp_port();
    let u1 = PanelUser::new(1, "11200004-0000-4000-8000-000000000001");
    let u2 = PanelUser::new(2, "11200004-0000-4000-8000-000000000002");
    let u3 = PanelUser::new(3, "11200004-0000-4000-8000-000000000003");
    let ws = TempWorkspace::new().unwrap();

    // Downstream SS-2022 hop (node 2)
    let ss_sk = ss2022_server_key("1700000000", 16);
    let ss_uk = ss2022_user_key(&u2.uuid, 16);
    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("shadowsocks", p_ss_hop)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(ss_sk.clone()))
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u2.clone()]);

    // Downstream VLESS hop (node 3)
    panel.set_v2_config(3, V2ConfigBuilder::new("vless", p_vless_hop).build());
    panel.set_users(3, Some("v2node"), vec![u3.clone()]);

    // Ingress node 10 -> default_out SS outbound (using u2's combined multi-user password "sk:uk" or single user key)
    let ss_out = json!({
        "tag": "ss-hop",
        "protocol": "shadowsocks",
        "settings": {
            "servers": [{
                "address": "127.0.0.1",
                "port": p_ss_hop,
                "method": "2022-blake3-aes-128-gcm",
                "password": format!("{ss_sk}:{ss_uk}"),
            }]
        }
    })
    .to_string();
    panel.set_v2_config(
        10,
        V2ConfigBuilder::new("vless", p_in_ss)
            .routes(vec![json!({
                "id": 1,
                "match": [],
                "action": "default_out",
                "action_value": ss_out,
            })])
            .build(),
    );
    panel.set_users(10, Some("v2node"), vec![u1.clone()]);

    // Ingress node 11 -> default_out VLESS outbound
    let vless_out = json!({
        "tag": "vless-hop",
        "protocol": "vless",
        "settings": {
            "vnext": [{
                "address": "127.0.0.1",
                "port": p_vless_hop,
                "users": [{ "id": u3.uuid, "encryption": "none" }]
            }]
        }
    })
    .to_string();
    panel.set_v2_config(
        11,
        V2ConfigBuilder::new("vless", p_in_vless)
            .routes(vec![json!({
                "id": 2,
                "match": [],
                "action": "default_out",
                "action_value": vless_out,
            })])
            .build(),
    );
    panel.set_users(11, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f12-4"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 3, "tok-f12-4"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 10, "tok-f12-4"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 11, "tok-f12-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr_in_ss: SocketAddr = format!("127.0.0.1:{p_in_ss}").parse().unwrap();
    let addr_in_vl: SocketAddr = format!("127.0.0.1:{p_in_vless}").parse().unwrap();
    for p in [p_ss_hop, p_vless_hop, p_in_ss, p_in_vless] {
        node.wait_for_port_open(format!("127.0.0.1:{p}").parse().unwrap(), Duration::from_secs(10))
            .await
            .unwrap();
    }

    assert_eq!(
        vless_tcp_echo(addr_in_ss, &u1.uuid, echo.addr(), b"default-out-ss")
            .await
            .unwrap(),
        b"default-out-ss"
    );
    assert_eq!(
        vless_tcp_echo(addr_in_vl, &u1.uuid, echo.addr(), b"default-out-vless")
            .await
            .unwrap(),
        b"default-out-vless"
    );

    tokio::time::sleep(Duration::from_millis(1600)).await;
    let p_u2 = panel.total_pushed_for_uid(u2.id);
    let p_u3 = panel.total_pushed_for_uid(u3.id);
    assert!(p_u2[0] > 0 && p_u2[1] > 0, "SS hop node should record traffic: {p_u2:?}");
    assert!(p_u3[0] > 0 && p_u3[1] > 0, "VLESS hop node should record traffic: {p_u3:?}");
}

#[tokio::test]
async fn f12_t1_route_only_sniffs_sni_without_redirecting_dialed_ip() {
    let probe = HttpSniProbeServer::start_tls(vec!["allowed.e2e.test".into()])
        .await
        .unwrap();
    let panel = MockPanel::start("tok-f12-5").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "11200005-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .routes(vec![json!({
                "id": 1,
                "match": ["domain:blocked.e2e.test"],
                "action": "block",
                "action_value": null,
            })])
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .dns_hijack(false)
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f12-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    // Allowed unresolvable SNI: connects strictly to dialed probe.addr() without DNS override
    let tcp1 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let s1 = vless_connect(Box::new(tcp1), &u1.uuid, &probe.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    let mut tls1 = wrap_tls(
        s1,
        "allowed.e2e.test",
        probe.cert_pem.as_deref(),
        &[b"http/1.1"],
        None,
    )
    .await
    .unwrap();
    tls1.write_all(b"GET /ok HTTP/1.1\r\nHost: allowed.e2e.test\r\nConnection: close\r\n\r\n")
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
        Some("allowed.e2e.test")
    );

    // Blocked SNI -> blocked before reaching probe
    let tcp2 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let s2 = vless_connect(Box::new(tcp2), &u1.uuid, &probe.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    let res2 = wrap_tls(s2, "blocked.e2e.test", None, &[b"http/1.1"], None).await;
    assert!(res2.is_err(), "forged blocked SNI must be blocked");
    assert_eq!(probe.captures.lock().unwrap().len(), 1);
    assert!(node.try_wait().unwrap().is_none());
}

#[tokio::test]
async fn f12_t1_udp53_respects_block_port_53_and_default_out() {
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let dns_sink = DnsUdpSink::start().await.unwrap();
    let panel = MockPanel::start("tok-f12-6").await.unwrap();
    let p1 = alloc_dual_port();
    let p2 = alloc_dual_port();
    let p3 = alloc_dual_port();
    let u1 = PanelUser::new(1, "11200006-0000-4000-8000-000000000001");
    let sk = ss2022_server_key("1700000000", 16);
    let uk = ss2022_user_key(&u1.uuid, 16);
    let ws = TempWorkspace::new().unwrap();

    // Node 1: block_port: ["53"] paired with subsequent dns route -> DnsUdpSink and DnsHijack = true
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("shadowsocks", p1)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(sk.clone()))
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
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    // Node 2: default_out -> blackhole with DnsHijack = true (and subsequent reload to freedom positive control)
    let blackhole = json!({ "tag": "blk-all", "protocol": "blackhole" }).to_string();
    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("shadowsocks", p2)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(sk.clone()))
            .intervals(json!(1), json!(1))
            .routes(vec![json!({
                "id": 2,
                "match": [],
                "action": "default_out",
                "action_value": blackhole,
            })])
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u1.clone()]);

    // Node 3: Positive control WITHOUT block_port:["53"] -> DnsUdpSink DOES receive & answer UDP:53
    panel.set_v2_config(
        3,
        V2ConfigBuilder::new("shadowsocks", p3)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(sk.clone()))
            .routes(vec![json!({
                "id": 3,
                "match": [],
                "action": "dns",
                "action_value": format!("127.0.0.1:{}", dns_sink.addr().port()),
            })])
            .build(),
    );
    panel.set_users(3, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .dns_hijack(true)
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f12-6"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f12-6"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 3, "tok-f12-6"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr1: SocketAddr = format!("127.0.0.1:{p1}").parse().unwrap();
    let addr2: SocketAddr = format!("127.0.0.1:{p2}").parse().unwrap();
    let addr3: SocketAddr = format!("127.0.0.1:{p3}").parse().unwrap();
    node.wait_for_port_open(addr1, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(addr2, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(addr3, Duration::from_secs(10)).await.unwrap();

    let dns_target = TargetAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 53), 53));

    // Node 1: UDP:53 must NOT be hijacked or forwarded to dns_sink when block_port:["53"] is present
    let c1 = SsUdpClient::new(addr1, "2022-blake3-aes-128-gcm", &uk, Some(&sk)).unwrap();
    c1.send_to(&dns_target, &build_dns_a_query(0x1234, "blocked53.e2e.test"))
        .await
        .unwrap();
    assert!(
        c1.recv_reply(Duration::from_millis(600)).await.is_err(),
        "UDP:53 must be blocked by block_port:[\"53\"], not hijacked by dns_out"
    );
    assert!(
        dns_sink.queries.lock().unwrap().is_empty(),
        "DnsUdpSink must receive 0 queries when block_port:[\"53\"] blocks port 53"
    );
    // Positive control on Node 1: non-53 UDP echoes cleanly
    assert_eq!(
        c1.echo_udp(&udp_echo.addr().into(), b"non-53-ok", DEFAULT_IO_TIMEOUT)
            .await
            .unwrap(),
        b"non-53-ok"
    );

    // Node 2: UDP:53 must obey default_out -> blackhole
    let c2 = SsUdpClient::new(addr2, "2022-blake3-aes-128-gcm", &uk, Some(&sk)).unwrap();
    c2.send_to(&dns_target, &build_dns_a_query(0x1235, "blackhole53.e2e.test"))
        .await
        .unwrap();
    assert!(
        c2.recv_reply(Duration::from_millis(600)).await.is_err(),
        "UDP:53 must obey default_out->blackhole, not hijack"
    );
    assert!(dns_sink.queries.lock().unwrap().is_empty());

    // Positive control on Node 2: reload default_out -> freedom and verify UDP traffic to DnsUdpSink succeeds
    let freedom = json!({ "tag": "direct-all", "protocol": "freedom" }).to_string();
    let base_reqs = panel.requests_snapshot().len();
    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("shadowsocks", p2)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(sk.clone()))
            .intervals(json!(1), json!(1))
            .routes(vec![json!({
                "id": 2,
                "match": [],
                "action": "default_out",
                "action_value": freedom,
            })])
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
    tokio::time::sleep(Duration::from_millis(200)).await;
    c2.send_to(&dns_sink.addr().into(), &build_dns_a_query(0x1236, "default-out-pos.e2e.test"))
        .await
        .unwrap();
    let n2_reply = c2.recv_reply(DEFAULT_IO_TIMEOUT).await.unwrap();
    assert!(n2_reply.payload.len() >= 12);
    assert!(
        dns_sink
            .queries
            .lock()
            .unwrap()
            .iter()
            .any(|q| q.qname == "default-out-pos.e2e.test"),
        "Node 2 positive control default_out->freedom must forward UDP query to DnsUdpSink"
    );

    // Node 3 positive control: without block_port:["53"], UDP:53 to 198.51.100.53:53 IS answered by DnsUdpSink
    let c3 = SsUdpClient::new(addr3, "2022-blake3-aes-128-gcm", &uk, Some(&sk)).unwrap();
    c3.send_to(&dns_target, &build_dns_a_query(0x1237, "allowed53.e2e.test"))
        .await
        .unwrap();
    let n3_reply = c3.recv_reply(DEFAULT_IO_TIMEOUT).await.unwrap();
    assert!(n3_reply.payload.len() >= 12);
    assert!(
        dns_sink
            .queries
            .lock()
            .unwrap()
            .iter()
            .any(|q| q.qname == "allowed53.e2e.test"),
        "Node 3 without block_port:[\"53\"] must route UDP:53 to DnsUdpSink"
    );
    assert!(node.try_wait().unwrap().is_none());
}

// ============================================================================
// F13: ss_udp.rs security & performance (6 tests)
// ============================================================================

#[tokio::test]
async fn f13_t1_ss2022_aes128_and_aes256_udp_echo_and_session_reuse() {
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f13-1").await.unwrap();
    let p128 = alloc_dual_port();
    let p256 = alloc_dual_port();
    let u1 = PanelUser::new(1, "11300001-0000-4000-8000-000000000001");
    let sk128 = ss2022_server_key("1700000000", 16);
    let uk128 = ss2022_user_key(&u1.uuid, 16);
    let sk256 = ss2022_server_key("1700000000", 32);
    let uk256 = ss2022_user_key(&u1.uuid, 32);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("shadowsocks", p128)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(sk128.clone()))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("shadowsocks", p256)
            .cipher("2022-blake3-aes-256-gcm")
            .server_key_override(Some(sk256.clone()))
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f13-1"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f13-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let a128: SocketAddr = format!("127.0.0.1:{p128}").parse().unwrap();
    let a256: SocketAddr = format!("127.0.0.1:{p256}").parse().unwrap();
    node.wait_for_port_open(a128, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(a256, Duration::from_secs(10)).await.unwrap();

    for (addr, cipher, uk, sk) in [
        (a128, "2022-blake3-aes-128-gcm", uk128, sk128),
        (a256, "2022-blake3-aes-256-gcm", uk256, sk256),
    ] {
        let client = SsUdpClient::new(addr, cipher, &uk, Some(&sk)).unwrap();
        let mut srv_sid = None;
        for pid in 0..3u64 {
            let msg = format!("{cipher}-pkt-{pid}");
            client
                .send_to(&udp_echo.addr().into(), msg.as_bytes())
                .await
                .unwrap();
            let reply = client.recv_reply(DEFAULT_IO_TIMEOUT).await.unwrap();
            assert_eq!(reply.client_session_id, client.client_session_id());
            assert_eq!(reply.payload, msg.as_bytes());
            if let Some(prev) = srv_sid {
                assert_eq!(reply.session_id, prev, "server should reuse UDP session");
            } else {
                srv_sid = Some(reply.session_id);
            }
        }
    }
}

#[tokio::test]
async fn f13_t1_ss2022_chacha20_poly1305_udp_echo() {
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f13-2").await.unwrap();
    let port = alloc_dual_port();
    let u1 = PanelUser::new(1, "11300002-0000-4000-8000-000000000001");
    let uk = ss2022_user_key(&u1.uuid, 32);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("shadowsocks", port)
            .cipher("2022-blake3-chacha20-poly1305")
            .server_key_override(None)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f13-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let client = SsUdpClient::new(addr, "2022-blake3-chacha20-poly1305", &uk, None).unwrap();
    for pid in 0..3u64 {
        let msg = format!("chacha20-udp-{pid}");
        client
            .send_to(&udp_echo.addr().into(), msg.as_bytes())
            .await
            .unwrap();
        let reply = client.recv_reply(DEFAULT_IO_TIMEOUT).await.unwrap();
        assert_eq!(reply.client_session_id, client.client_session_id());
        assert_eq!(reply.payload, msg.as_bytes());
    }
}

#[tokio::test]
async fn f13_t1_legacy_aead_udp_aes_and_chacha20_echo() {
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f13-3").await.unwrap();
    let u1 = PanelUser::new(1, "11300003-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    let ciphers = [
        (1, alloc_dual_port(), "aes-128-gcm"),
        (2, alloc_dual_port(), "aes-256-gcm"),
        (3, alloc_dual_port(), "chacha20-ietf-poly1305"),
    ];
    let mut cfg = NodeConfigBuilder::new(ws.data_dir());
    for (nid, port, cipher) in &ciphers {
        panel.set_v2_config(
            *nid,
            V2ConfigBuilder::new("shadowsocks", *port)
                .cipher(*cipher)
                .build(),
        );
        panel.set_users(*nid, Some("v2node"), vec![u1.clone()]);
        cfg = cfg.add_node(NodeSpec::xiaoboard(panel.url(), *nid, "tok-f13-3"));
    }
    cfg.write_to(&ws.config_path()).unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    for (_, port, cipher) in &ciphers {
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();
        let client = SsUdpClient::new(addr, cipher, &u1.uuid, None).unwrap();
        let msg = format!("legacy-{cipher}");
        assert_eq!(
            client
                .echo_udp(&udp_echo.addr().into(), msg.as_bytes(), DEFAULT_IO_TIMEOUT)
                .await
                .unwrap(),
            msg.as_bytes()
        );
    }
}

#[tokio::test]
async fn f13_t1_ss2022_anti_replay_drops_duplicate_and_out_of_window() {
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f13-4").await.unwrap();
    let port = alloc_dual_port();
    let u1 = PanelUser::new(1, "11300004-0000-4000-8000-000000000001");
    let sk = ss2022_server_key("1700000000", 16);
    let uk = ss2022_user_key(&u1.uuid, 16);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("shadowsocks", port)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(sk.clone()))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f13-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let client = SsUdpClient::new(addr, "2022-blake3-aes-128-gcm", &uk, Some(&sk)).unwrap();
    let sid = client.client_session_id();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let pkt0 = client
        .send_with_params(sid, 0, now, &[], &udp_echo.addr().into(), b"pkt-0")
        .await
        .unwrap();
    assert_eq!(client.recv_reply(DEFAULT_IO_TIMEOUT).await.unwrap().payload, b"pkt-0");

    // Exact replay of packet_id = 0 must drop
    client.send_raw(&pkt0).await.unwrap();
    assert!(
        client.recv_reply(Duration::from_millis(400)).await.is_err(),
        "replayed packet_id=0 must be dropped"
    );

    // Advance sliding window to 100
    client
        .send_with_params(sid, 100, now, &[], &udp_echo.addr().into(), b"pkt-100")
        .await
        .unwrap();
    assert_eq!(client.recv_reply(DEFAULT_IO_TIMEOUT).await.unwrap().payload, b"pkt-100");

    // Out-of-window packet_id = 10 (< 100 - 63) must drop
    client
        .send_with_params(sid, 10, now, &[], &udp_echo.addr().into(), b"pkt-10")
        .await
        .unwrap();
    assert!(
        client.recv_reply(Duration::from_millis(400)).await.is_err(),
        "out-of-window packet_id=10 must be dropped"
    );

    // Within 64-bit window packet_id = 99 must succeed
    client
        .send_with_params(sid, 99, now, &[], &udp_echo.addr().into(), b"pkt-99")
        .await
        .unwrap();
    assert_eq!(client.recv_reply(DEFAULT_IO_TIMEOUT).await.unwrap().payload, b"pkt-99");
    assert!(node.try_wait().unwrap().is_none());
}

#[tokio::test]
async fn f13_t1_ss2022_replay_rejected_before_device_limit_and_billing() {
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f13-5").await.unwrap();
    let port = alloc_dual_port();
    let u1 = PanelUser::new(1, "11300005-0000-4000-8000-000000000001").with_device_limit(1);
    let sk = ss2022_server_key("1700000000", 16);
    let uk = ss2022_user_key(&u1.uuid, 16);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("shadowsocks", port)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(sk.clone()))
            .intervals(json!(1), json!(1))
            .min_traffic(0, 0)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f13-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let client = SsUdpClient::new(addr, "2022-blake3-aes-128-gcm", &uk, Some(&sk)).unwrap();
    let sid = client.client_session_id();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Send 10 stale/invalid packets first -> MUST NOT add u1 to /alive or bill /push
    for i in 0..10u64 {
        let mut bad = client
            .encode_packet(sid, i, now.saturating_sub(120), &[], &udp_echo.addr().into(), &[b'X'; 256])
            .unwrap();
        if i % 2 == 1 {
            let last = bad.len() - 1;
            bad[last] ^= 0x01;
        }
        client.send_raw(&bad).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(2200)).await;
    assert_eq!(panel.total_pushed_for_uid(u1.id), [0, 0]);
    assert!(
        !panel
            .alives_snapshot()
            .iter()
            .any(|a| a.ips.contains_key(&u1.id)),
        "invalid/stale packets must NOT trigger bind_user / /alive"
    );

    // Send 1 valid packet of 256 bytes -> must succeed (device_limit wasn't polluted)
    let payload = vec![b'V'; 256];
    let pkt0 = client
        .send_with_params(sid, 0, now, &[], &udp_echo.addr().into(), &payload)
        .await
        .unwrap();
    assert_eq!(client.recv_reply(DEFAULT_IO_TIMEOUT).await.unwrap().payload, payload);

    // Wait for first push
    let billed_once = wait_for_pushed_at_least(&panel, u1.id, 256, Duration::from_secs(5)).await;
    assert_eq!(billed_once, [256, 256]);

    // Replay pkt0 50 times -> must bill 0 extra bytes
    for _ in 0..50 {
        client.send_raw(&pkt0).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(1600)).await;
    assert_eq!(
        panel.total_pushed_for_uid(u1.id),
        billed_once,
        "replayed SS-2022 UDP packets must NOT inflate /push billing"
    );
    assert!(node.try_wait().unwrap().is_none());
}

#[tokio::test]
async fn f13_t1_legacy_aead_udp_nat_isolation_two_users_same_ip() {
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f13-6").await.unwrap();
    let port = alloc_dual_port();
    let u1 = PanelUser::new(1, "11300006-0000-4000-8000-000000000001");
    let u2 = PanelUser::new(2, "11300006-0000-4000-8000-000000000002");
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("shadowsocks", port)
            .cipher("aes-128-gcm")
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone(), u2.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f13-6"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let c1 = SsUdpClient::new(addr, "aes-128-gcm", &u1.uuid, None).unwrap();
    let c2 = SsUdpClient::new(addr, "aes-128-gcm", &u2.uuid, None).unwrap();

    let r1 = c1
        .echo_udp(&udp_echo.addr().into(), b"user1-nat", DEFAULT_IO_TIMEOUT)
        .await
        .unwrap();
    let r2 = c2
        .echo_udp(&udp_echo.addr().into(), b"user2-nat", DEFAULT_IO_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(r1, b"user1-nat");
    assert_eq!(r2, b"user2-nat");

    assert_eq!(
        wait_for_pushed_at_least(&panel, u1.id, 9, Duration::from_secs(5)).await,
        [9, 9]
    );
    assert_eq!(
        wait_for_pushed_at_least(&panel, u2.id, 9, Duration::from_secs(5)).await,
        [9, 9]
    );
}

// ============================================================================
// F14: Pre-transfer token-bucket rate limiting (5 tests)
// ============================================================================

#[tokio::test]
async fn f14_t1_tcp_user_rate_limit_enforces_mbps_cap() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f14-1").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "11400001-0000-4000-8000-000000000001").with_speed_limit(1);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f14-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let payload = vec![0x41u8; 512 * 1024];
    let t0 = Instant::now();
    let got = tokio::time::timeout(
        Duration::from_secs(15),
        vless_tcp_echo_raw_id_with_timeout_helper(addr, &u1.uuid, echo.addr(), &payload),
    )
    .await
    .expect("rate limited transfer timeout")
    .unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(got.len(), payload.len());
    assert!(
        elapsed >= Duration::from_millis(2500),
        "512 KB at 1 Mbps should take >= 2.5s, finished in {elapsed:?}"
    );
}

async fn vless_tcp_echo_raw_id_with_timeout_helper(
    proxy_addr: SocketAddr,
    uuid_str: &str,
    target: SocketAddr,
    payload: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let tcp = tcp_connect_timeout(proxy_addr, DEFAULT_IO_TIMEOUT).await?;
    let s = vless_connect(Box::new(tcp), uuid_str, &target.into(), &VlessOptions::default()).await?;
    let mut out = vec![0u8; payload.len()];
    let p_clone = payload.to_vec();
    let (mut rd, mut wr) = tokio::io::split(s);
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

#[tokio::test]
async fn f14_t1_ss_udp_pre_transfer_rate_limit_enforces_mbps_cap() {
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f14-2").await.unwrap();
    let port = alloc_dual_port();
    let u1 = PanelUser::new(1, "11400002-0000-4000-8000-000000000001").with_speed_limit(1);
    let sk = ss2022_server_key("1700000000", 16);
    let uk = ss2022_user_key(&u1.uuid, 16);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("shadowsocks", port)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(sk.clone()))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f14-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let client = SsUdpClient::new(addr, "2022-blake3-aes-128-gcm", &uk, Some(&sk)).unwrap();
    let dgram = vec![0x55u8; 1024];
    let t0 = Instant::now();
    for _ in 0..350 {
        let got = client
            .echo_udp(&udp_echo.addr().into(), &dgram, Duration::from_secs(10))
            .await
            .unwrap();
        assert_eq!(got.len(), 1024);
    }
    let elapsed = t0.elapsed();
    assert!(
        elapsed >= Duration::from_millis(1800),
        "350 x 1KB UDP at 1 Mbps should take >= 1.8s, took {elapsed:?}"
    );
}

#[tokio::test]
async fn f14_t1_hysteria2_udp_and_tcp_rate_limit_enforces_mbps_cap() {
    let echo = TcpEchoServer::start().await.unwrap();
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f14-3").await.unwrap();
    let port = alloc_udp_port();
    let u1 = PanelUser::new(1, "11400003-0000-4000-8000-000000000001").with_speed_limit(1);
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, _, _) = write_self_signed_tls_settings(&ws, "f14_3", "hy2rl.e2e.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("hysteria2", port)
            .tls(1, tls_settings)
            .bandwidth(0, 0)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f14-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    node.wait_for_log("started", Duration::from_secs(10)).await.ok();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    // Retry connect briefly until QUIC listener is ready
    let hy2 = {
        let mut last_err = None;
        let mut client = None;
        for _ in 0..30 {
            match Hysteria2Client::connect(addr, "hy2rl.e2e.test", &u1.uuid, None).await {
                Ok((c, st)) if st == 233 => {
                    client = Some(c);
                    break;
                }
                Ok((_, st)) => last_err = Some(anyhow::anyhow!("unexpected status {st}")),
                Err(e) => last_err = Some(e),
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        client.unwrap_or_else(|| panic!("hy2 connect failed: {last_err:?}"))
    };

    let t0 = Instant::now();
    // 384 KB TCP
    let stream = hy2.open_tcp(&echo.addr().into()).await.unwrap();
    let payload = vec![0x48u8; 384 * 1024];
    let mut out = vec![0u8; payload.len()];
    let p_clone = payload.clone();
    let (mut rd, mut wr) = tokio::io::split(stream);
    tokio::try_join!(
        async move {
            wr.write_all(&p_clone).await?;
            wr.flush().await?;
            Ok::<_, anyhow::Error>(())
        },
        async {
            rd.read_exact(&mut out).await?;
            Ok::<_, anyhow::Error>(())
        }
    )
    .unwrap();
    assert_eq!(out.len(), payload.len());

    // 150 KB UDP
    let dgram = vec![0x49u8; 1024];
    for pid in 0..150u16 {
        hy2.send_udp(1, pid, &udp_echo.addr().into(), &dgram).unwrap();
        let (_, _, _, _, _, r) = hy2.recv_udp().await.unwrap();
        assert_eq!(r.len(), 1024);
    }
    let elapsed = t0.elapsed();
    assert!(
        elapsed >= Duration::from_millis(2500),
        "Hy2 534 KB total at 1 Mbps should take >= 2.5s, took {elapsed:?}"
    );
}

#[tokio::test]
async fn f14_t1_tuic_udp_and_tcp_rate_limit_enforces_mbps_cap() {
    let echo = TcpEchoServer::start().await.unwrap();
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f14-4").await.unwrap();
    let port = alloc_udp_port();
    let u1 = PanelUser::new(1, "11400004-0000-4000-8000-000000000001").with_speed_limit(1);
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, _, _) = write_self_signed_tls_settings(&ws, "f14_4", "tuicrl.e2e.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("tuic", port)
            .tls(1, tls_settings)
            .congestion_control("bbr")
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f14-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    let tuic = {
        let mut last_err = None;
        let mut client = None;
        for _ in 0..30 {
            match TuicClient::connect(addr, "tuicrl.e2e.test", &u1.uuid, &u1.uuid, false).await {
                Ok(c) => {
                    client = Some(c);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        client.unwrap_or_else(|| panic!("tuic connect failed: {last_err:?}"))
    };

    let t0 = Instant::now();
    let stream = tuic.open_tcp(&echo.addr().into()).await.unwrap();
    let payload = vec![0x54u8; 384 * 1024];
    let mut out = vec![0u8; payload.len()];
    let p_clone = payload.clone();
    let (mut rd, mut wr) = tokio::io::split(stream);
    tokio::try_join!(
        async move {
            wr.write_all(&p_clone).await?;
            wr.flush().await?;
            Ok::<_, anyhow::Error>(())
        },
        async {
            rd.read_exact(&mut out).await?;
            Ok::<_, anyhow::Error>(())
        }
    )
    .unwrap();
    assert_eq!(out.len(), payload.len());

    let dgram = vec![0x55u8; 1024];
    for pid in 0..150u16 {
        tuic.send_udp_packet(1, pid, &udp_echo.addr().into(), &dgram)
            .unwrap();
        let (_, _, _, _, r) = tuic.recv_udp_packet().await.unwrap();
        assert_eq!(r.len(), 1024);
    }
    let elapsed = t0.elapsed();
    assert!(
        elapsed >= Duration::from_millis(2500),
        "TUIC 534 KB total at 1 Mbps should take >= 2.5s, took {elapsed:?}"
    );
    assert!(node.try_wait().unwrap().is_none());
}

#[tokio::test]
async fn f14_t1_min_nonzero_node_and_user_speed_limit_precedence() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f14-5").await.unwrap();
    let p_a = alloc_tcp_port();
    let p_b = alloc_tcp_port();
    let p_c = alloc_tcp_port();

    let u_a = PanelUser::new(1, "11400005-0000-4000-8000-000000000001").with_speed_limit(1);
    let u_b = PanelUser::new(2, "11400005-0000-4000-8000-000000000002").with_speed_limit(4);
    let u_c = PanelUser::new(3, "11400005-0000-4000-8000-000000000003").with_speed_limit(0);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(1, V2ConfigBuilder::new("vless", p_a).build());
    panel.set_users(1, Some("v2node"), vec![u_a.clone()]);
    panel.set_v2_config(2, V2ConfigBuilder::new("vless", p_b).build());
    panel.set_users(2, Some("v2node"), vec![u_b.clone()]);
    panel.set_v2_config(3, V2ConfigBuilder::new("vless", p_c).build());
    panel.set_users(3, Some("v2node"), vec![u_c.clone()]);

    let mut n1 = NodeSpec::xiaoboard(panel.url(), 1, "tok-f14-5");
    n1.speed_limit = 2; // node=2, user=1 -> min=1 Mbps
    let mut n2 = NodeSpec::xiaoboard(panel.url(), 2, "tok-f14-5");
    n2.speed_limit = 1; // node=1, user=4 -> min=1 Mbps
    let mut n3 = NodeSpec::xiaoboard(panel.url(), 3, "tok-f14-5");
    n3.speed_limit = 0; // node=0, user=0 -> unlimited

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(n1)
        .add_node(n2)
        .add_node(n3)
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let a_a: SocketAddr = format!("127.0.0.1:{p_a}").parse().unwrap();
    let a_b: SocketAddr = format!("127.0.0.1:{p_b}").parse().unwrap();
    let a_c: SocketAddr = format!("127.0.0.1:{p_c}").parse().unwrap();
    node.wait_for_port_open(a_a, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(a_b, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(a_c, Duration::from_secs(10)).await.unwrap();

    let payload = vec![0x61u8; 384 * 1024];
    let t_a = Instant::now();
    vless_tcp_echo_raw_id_with_timeout_helper(a_a, &u_a.uuid, echo.addr(), &payload)
        .await
        .unwrap();
    assert!(t_a.elapsed() >= Duration::from_millis(1800));

    let t_b = Instant::now();
    vless_tcp_echo_raw_id_with_timeout_helper(a_b, &u_b.uuid, echo.addr(), &payload)
        .await
        .unwrap();
    assert!(t_b.elapsed() >= Duration::from_millis(1800));

    let t_c = Instant::now();
    vless_tcp_echo_raw_id_with_timeout_helper(a_c, &u_c.uuid, echo.addr(), &payload)
        .await
        .unwrap();
    assert!(t_c.elapsed() < Duration::from_millis(1200));
}

// ============================================================================
// F15: Unified PayloadMeter billing, rollback & forced flush (6 tests)
// ============================================================================

#[tokio::test]
async fn f15_t1_payload_meter_vless_trojan_vmess_exact_bytes() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f15-1").await.unwrap();
    let p_vl = alloc_tcp_port();
    let p_tr = alloc_tcp_port();
    let p_vm = alloc_tcp_port();
    let u1 = PanelUser::new(1, "11500001-0000-4000-8000-000000000001");
    let u2 = PanelUser::new(2, "11500001-0000-4000-8000-000000000002");
    let u3 = PanelUser::new(3, "11500001-0000-4000-8000-000000000003");
    let ws = TempWorkspace::new().unwrap();
    let (tr_tls, tr_ca, _) = write_self_signed_tls_settings(&ws, "f15_1_tr", "tr15.e2e.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", p_vl)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("trojan", p_tr)
            .tls(1, tr_tls)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u2.clone()]);
    panel.set_v2_config(
        3,
        V2ConfigBuilder::new("vmess", p_vm)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(3, Some("v2node"), vec![u3.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f15-1"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f15-1"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 3, "tok-f15-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let a_vl: SocketAddr = format!("127.0.0.1:{p_vl}").parse().unwrap();
    let a_tr: SocketAddr = format!("127.0.0.1:{p_tr}").parse().unwrap();
    let a_vm: SocketAddr = format!("127.0.0.1:{p_vm}").parse().unwrap();
    node.wait_for_port_open(a_vl, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(a_tr, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(a_vm, Duration::from_secs(10)).await.unwrap();

    let payload = vec![0x7au8; 8192];
    assert_eq!(
        vless_tcp_echo(a_vl, &u1.uuid, echo.addr(), &payload)
            .await
            .unwrap(),
        payload
    );

    let tcp_tr = tcp_connect_timeout(a_tr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls_tr = wrap_tls(Box::new(tcp_tr), "tr15.e2e.test", Some(&tr_ca), &[b"http/1.1"], None)
        .await
        .unwrap();
    let mut s_tr = trojan_connect(tls_tr, &u2.uuid, &echo.addr().into()).await.unwrap();
    assert_stream_echo(&mut s_tr, &payload).await;
    drop(s_tr);

    let tcp_vm = tcp_connect_timeout(a_vm, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut s_vm = vmess_aead_connect(
        Box::new(tcp_vm),
        &u3.uuid,
        &echo.addr().into(),
        VmessCipher::Aes128Gcm,
    )
    .await
    .unwrap();
    assert_stream_echo(&mut s_vm, &payload).await;
    drop(s_vm);

    assert_eq!(
        wait_for_pushed_at_least(&panel, u1.id, 8192, Duration::from_secs(5)).await,
        [8192, 8192]
    );
    assert_eq!(
        wait_for_pushed_at_least(&panel, u2.id, 8192, Duration::from_secs(5)).await,
        [8192, 8192]
    );
    assert_eq!(
        wait_for_pushed_at_least(&panel, u3.id, 8192, Duration::from_secs(5)).await,
        [8192, 8192]
    );
}

#[tokio::test]
async fn f15_t1_payload_meter_hysteria2_tcp_first_packet_counted_padding_excluded() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f15-2").await.unwrap();
    let port = alloc_udp_port();
    let u1 = PanelUser::new(1, "11500002-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, _, _) = write_self_signed_tls_settings(&ws, "f15_2", "hy2pm.e2e.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("hysteria2", port)
            .tls(1, tls_settings)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f15-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    let hy2 = {
        let mut client = None;
        for _ in 0..30 {
            if let Ok((c, 233)) =
                Hysteria2Client::connect(addr, "hy2pm.e2e.test", &u1.uuid, None).await
            {
                client = Some(c);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        client.expect("hy2 connect")
    };

    // Coalesce 2048B request padding + 4096B payload into single initial write on bi-stream
    let (mut send, mut recv) = hy2.conn.open_bi().await.unwrap();
    let padding = vec![b'P'; 2048];
    let payload = vec![b'D'; 4096];
    let mut wire = encode_hy2_tcp_req(&echo.addr().to_string(), &padding);
    wire.extend_from_slice(&payload);
    send.write_all(&wire).await.unwrap();
    send.flush().await.unwrap();

    // Parse Hy2 TCP response header then read 4096B echoed payload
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
            && let Ok((msg_len, u1_len)) =
                e2e_tests::clients::protocols::decode_quic_varint(&resp_buf[1..])
        {
            let pad_off = 1 + u1_len + (msg_len as usize);
            if resp_buf.len() > pad_off
                && let Ok((pad_len, u2_len)) =
                    e2e_tests::clients::protocols::decode_quic_varint(&resp_buf[pad_off..])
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
    assert_eq!(&resp_buf[header_end..header_end + 4096], payload.as_slice());
    drop(send);
    drop(recv);

    let pushed = wait_for_pushed_at_least(&panel, u1.id, 4096, Duration::from_secs(5)).await;
    assert_eq!(
        pushed, [4096, 4096],
        "Hy2 coalesced first packet must bill exact 4096B net payload and exclude 2048B padding"
    );
    assert!(node.try_wait().unwrap().is_none());
}

#[tokio::test]
async fn f15_t1_payload_meter_anytls_and_vision_overhead_excluded() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f15-3").await.unwrap();
    let p_any = alloc_tcp_port();
    let p_vis = alloc_tcp_port();
    let u1 = PanelUser::new(1, "11500003-0000-4000-8000-000000000001");
    let u2 = PanelUser::new(2, "11500003-0000-4000-8000-000000000002");
    let ws = TempWorkspace::new().unwrap();
    let (tls_any, ca_any, _) = write_self_signed_tls_settings(&ws, "f15_3_any", "any15.e2e.test");
    let (tls_vis, ca_vis, _) = write_self_signed_tls_settings(&ws, "f15_3_vis", "vis15.e2e.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("anytls", p_any)
            .tls(1, tls_any)
            .padding_scheme(vec![
                "stop=4".into(),
                "0=200-400".into(),
                "1=400-800".into(),
            ])
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("vless", p_vis)
            .tls(1, tls_vis)
            .flow(Some("xtls-rprx-vision".into()))
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u2.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f15-3"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f15-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let a_any: SocketAddr = format!("127.0.0.1:{p_any}").parse().unwrap();
    let a_vis: SocketAddr = format!("127.0.0.1:{p_vis}").parse().unwrap();
    node.wait_for_port_open(a_any, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(a_vis, Duration::from_secs(10)).await.unwrap();

    let payload = vec![0x63u8; 4096];

    // AnyTLS
    let tcp1 = tcp_connect_timeout(a_any, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls1 = wrap_tls(Box::new(tcp1), "any15.e2e.test", Some(&ca_any), &[b"http/1.1"], None)
        .await
        .unwrap();
    let mut s_any = anytls_connect(tls1, &u1.uuid, &echo.addr().into(), 512)
        .await
        .unwrap();
    assert_stream_echo(&mut s_any, &payload).await;
    drop(s_any);

    // VLESS+Vision
    let tcp2 = tcp_connect_timeout(a_vis, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls2 = wrap_tls(Box::new(tcp2), "vis15.e2e.test", Some(&ca_vis), &[b"http/1.1"], None)
        .await
        .unwrap();
    let mut s_vis = vless_connect(
        tls2,
        &u2.uuid,
        &echo.addr().into(),
        &VlessOptions {
            flow: Some("xtls-rprx-vision".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_stream_echo(&mut s_vis, &payload).await;
    drop(s_vis);

    let p1 = wait_for_pushed_at_least(&panel, u1.id, 4096, Duration::from_secs(5)).await;
    let p2 = wait_for_pushed_at_least(&panel, u2.id, 4096, Duration::from_secs(5)).await;
    assert!(
        p1[0] >= 4096 && p1[0] < 4200 && p1[1] >= 4096 && p1[1] < 4200,
        "AnyTLS net payload must exclude padding: {p1:?}"
    );
    assert!(
        p2[0] >= 4096 && p2[0] < 4200 && p2[1] >= 4096 && p2[1] < 4200,
        "Vision net payload must exclude padding: {p2:?}"
    );
}

#[tokio::test]
async fn f15_t1_payload_meter_retired_user_traffic_flushed_on_kick() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f15-4").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "11500004-0000-4000-8000-000000000001");
    let u2 = PanelUser::new(2, "11500004-0000-4000-8000-000000000002");
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .intervals(json!(30), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone(), u2.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f15-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let payload = vec![0x7bu8; 4096];
    assert_eq!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), &payload)
            .await
            .unwrap(),
        payload
    );

    let base_pushes = panel.pushes_snapshot().len();
    panel.set_users(1, Some("v2node"), vec![u2.clone()]); // kick u1

    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    loop {
        if panel.pushes_snapshot().len() > base_pushes
            && panel.total_pushed_for_uid(u1.id) == [4096, 4096]
        {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "timed out waiting for kicked user u1 retired flush; pushes={:?}",
                panel.pushes_snapshot()
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn f15_t1_payload_meter_push_500_rollback_and_reconcile() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f15-5").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "11500005-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f15-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let base_reqs = panel.requests_snapshot().len();
    panel.inject_fault(EndpointKind::Push, PanelFault::Http500("push err".into()));
    assert_eq!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), &vec![0x11u8; 4096])
            .await
            .unwrap()
            .len(),
        4096
    );

    // Wait for the failed 500 push attempt
    panel
        .wait_for_requests(
            |reqs| {
                reqs[base_reqs..]
                    .iter()
                    .any(|r| r.path == "/api/v1/server/UniProxy/push" && r.status_returned == 500)
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(panel.total_pushed_for_uid(u1.id), [0, 0]);

    // Transfer 2048 more bytes and let next push succeed -> 4096 + 2048 = 6144
    assert_eq!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), &vec![0x22u8; 2048])
            .await
            .unwrap()
            .len(),
        2048
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if panel.total_pushed_for_uid(u1.id) == [6144, 6144] {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "expected rollback+reconcile [6144, 6144], got {:?}",
                panel.total_pushed_for_uid(u1.id)
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn f15_t1_payload_meter_forced_flush_on_sigint_and_sigterm() {
    let echo = TcpEchoServer::start().await.unwrap();
    let bin = resolve_node_bin(false).unwrap();

    #[cfg(unix)]
    {
        for use_sigint in [false, true] {
            let panel = MockPanel::start("tok-f15-6").await.unwrap();
            let port = alloc_tcp_port();
            let u1 = PanelUser::new(1, "11500006-0000-4000-8000-000000000001");
            let ws = TempWorkspace::new().unwrap();

            panel.set_v2_config(
                1,
                V2ConfigBuilder::new("vless", port)
                    .intervals(json!(60), json!(60))
                    .build(),
            );
            panel.set_users(1, Some("v2node"), vec![u1.clone()]);
            NodeConfigBuilder::new(ws.data_dir())
                .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f15-6"))
                .write_to(&ws.config_path())
                .unwrap();

            let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
            let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

            assert_eq!(
                vless_tcp_echo(addr, &u1.uuid, echo.addr(), &vec![0x33u8; 4096])
                    .await
                    .unwrap()
                    .len(),
                4096
            );

            let status = node
                .shutdown_graceful(use_sigint, Duration::from_secs(5))
                .unwrap();
            assert!(status.success(), "graceful exit failed: {status}");
            assert_eq!(
                panel.total_pushed_for_uid(u1.id),
                [4096, 4096],
                "signal flush (sigint={use_sigint}) must push pending traffic before exit"
            );
        }
    }

    #[cfg(not(unix))]
    {
        // On Windows (where TerminateProcess cannot deliver POSIX SIGINT/SIGTERM),
        // verify forced flush during node teardown on config port reload well before push_interval=60.
        let panel = MockPanel::start("tok-f15-6").await.unwrap();
        let port1 = alloc_tcp_port();
        let port2 = alloc_tcp_port();
        let u1 = PanelUser::new(1, "11500006-0000-4000-8000-000000000001");
        let ws = TempWorkspace::new().unwrap();

        panel.set_v2_config(
            1,
            V2ConfigBuilder::new("vless", port1)
                .intervals(json!(60), json!(1))
                .build(),
        );
        panel.set_users(1, Some("v2node"), vec![u1.clone()]);
        NodeConfigBuilder::new(ws.data_dir())
            .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f15-6"))
            .write_to(&ws.config_path())
            .unwrap();

        let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
        let addr1: SocketAddr = format!("127.0.0.1:{port1}").parse().unwrap();
        node.wait_for_port_open(addr1, Duration::from_secs(10)).await.unwrap();

        assert_eq!(
            vless_tcp_echo(addr1, &u1.uuid, echo.addr(), &vec![0x33u8; 4096])
                .await
                .unwrap()
                .len(),
            4096
        );
        let base_pushes = panel.pushes_snapshot().len();
        panel.set_v2_config(
            1,
            V2ConfigBuilder::new("vless", port2)
                .intervals(json!(60), json!(1))
                .build(),
        );
        let addr2: SocketAddr = format!("127.0.0.1:{port2}").parse().unwrap();
        node.wait_for_port_open(addr2, Duration::from_secs(10)).await.unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if panel.pushes_snapshot().len() > base_pushes
                && panel.total_pushed_for_uid(u1.id) == [4096, 4096]
            {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!("expected reload teardown flush [4096, 4096], got {:?}", panel.pushes_snapshot());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

// ============================================================================
// F16: device_limit (uid, IpAddr), admit() online.len(), decoupled thresholds (5 tests)
// ============================================================================

async fn vless_via_proxy_v1(
    proxy_addr: SocketAddr,
    spoof_ip: [u8; 4],
    uuid: &str,
    target: SocketAddr,
    payload: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let mut tcp = tcp_connect_timeout(proxy_addr, DEFAULT_IO_TIMEOUT).await?;
    let pp = encode_v1_tcp4(
        SocketAddrV4::new(Ipv4Addr::from(spoof_ip), 40000),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, proxy_addr.port()),
    );
    tcp.write_all(&pp).await?;
    let mut s = vless_connect(Box::new(tcp), uuid, &target.into(), &VlessOptions::default()).await?;
    let mut got = vec![0u8; payload.len()];
    s.write_all(payload).await?;
    s.flush().await?;
    tokio::time::timeout(DEFAULT_IO_TIMEOUT, s.read_exact(&mut got)).await??;
    Ok(got)
}

#[tokio::test]
async fn f16_t1_device_limit_allows_within_cap_and_rejects_excess() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f16-1").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "11600001-0000-4000-8000-000000000001").with_device_limit(1);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network_settings(json!({ "acceptProxyProtocol": true }))
            .intervals(json!(30), json!(30))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f16-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    assert_eq!(
        vless_via_proxy_v1(addr, [198, 51, 100, 1], &u1.uuid, echo.addr(), b"ip1-ok")
            .await
            .unwrap(),
        b"ip1-ok"
    );
    assert!(
        vless_via_proxy_v1(addr, [198, 51, 100, 2], &u1.uuid, echo.addr(), b"ip2-deny")
            .await
            .is_err(),
        "2nd IP must be rejected when device_limit=1"
    );
    assert!(node.try_wait().unwrap().is_none());

    // Same IP 198.51.100.1 continues working
    assert_eq!(
        vless_via_proxy_v1(addr, [198, 51, 100, 1], &u1.uuid, echo.addr(), b"ip1-again")
            .await
            .unwrap(),
        b"ip1-again"
    );
}

#[tokio::test]
async fn f16_t1_device_limit_dual_key_uid_ip_isolation() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f16-2").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "11600002-0000-4000-8000-000000000001").with_device_limit(1);
    let u2 = PanelUser::new(2, "11600002-0000-4000-8000-000000000002").with_device_limit(1);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network_settings(json!({ "acceptProxyProtocol": true }))
            .intervals(json!(30), json!(30))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone(), u2.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f16-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    // u1 and u2 share IP 198.51.100.1 -> both admitted via (uid, IpAddr) dual key
    assert_eq!(
        vless_via_proxy_v1(addr, [198, 51, 100, 1], &u1.uuid, echo.addr(), b"u1-ok")
            .await
            .unwrap(),
        b"u1-ok"
    );
    assert_eq!(
        vless_via_proxy_v1(addr, [198, 51, 100, 1], &u2.uuid, echo.addr(), b"u2-ok")
            .await
            .unwrap(),
        b"u2-ok"
    );

    // u1 from second IP must fail
    assert!(
        vless_via_proxy_v1(addr, [198, 51, 100, 2], &u1.uuid, echo.addr(), b"u1-ip2")
            .await
            .is_err()
    );
    assert!(node.try_wait().unwrap().is_none());
}

#[tokio::test]
async fn f16_t1_device_limit_admit_counts_current_window_online_len() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f16-3").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "11600003-0000-4000-8000-000000000001").with_device_limit(2);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network_settings(json!({ "acceptProxyProtocol": true }))
            .intervals(json!(30), json!(30))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    panel.set_alivelist(1, Some("v2node"), BTreeMap::from([(u1.id, 1)]));
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f16-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    // Ensure alivelist was pulled before testing
    panel
        .wait_for_requests(
            |reqs| reqs.iter().any(|r| r.path == "/api/v1/server/UniProxy/alivelist"),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    // 1 (alivelist) + 1 (198.51.100.10) == 2 <= device_limit -> admitted
    assert_eq!(
        vless_via_proxy_v1(addr, [198, 51, 100, 10], &u1.uuid, echo.addr(), b"win-1")
            .await
            .unwrap(),
        b"win-1"
    );

    // Immediately 198.51.100.11 before /alive fires -> 1 + 2 > 2 -> rejected immediately!
    assert!(
        vless_via_proxy_v1(addr, [198, 51, 100, 11], &u1.uuid, echo.addr(), b"win-2")
            .await
            .is_err()
    );
    assert!(node.try_wait().unwrap().is_none());

    // Positive control: 198.51.100.10 still works
    assert_eq!(
        vless_via_proxy_v1(addr, [198, 51, 100, 10], &u1.uuid, echo.addr(), b"win-1-ok")
            .await
            .unwrap(),
        b"win-1-ok"
    );
}

#[tokio::test]
async fn f16_t1_device_online_min_traffic_fires_alive_while_push_suppressed() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f16-4").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "11600004-0000-4000-8000-000000000001").with_device_limit(5);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .intervals(json!(1), json!(1))
            .min_traffic(100, 1) // push min = 100 KB, alive min = 1 KB
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f16-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    assert_eq!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), &vec![0x44u8; 4096])
            .await
            .unwrap()
            .len(),
        4096
    );
    panel
        .wait_for_requests(
            |reqs| {
                reqs.iter().any(|r| {
                    r.path == "/api/v1/server/UniProxy/alive" && r.status_returned == 200
                })
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        panel
            .alives_snapshot()
            .iter()
            .any(|a| a.ips.contains_key(&u1.id)),
        "expected /alive to fire when >= device_online_min_traffic (1 KB)"
    );
    assert_eq!(
        panel.total_pushed_for_uid(u1.id),
        [0, 0],
        "expected /push to be suppressed when < node_report_min_traffic (100 KB)"
    );
}

#[tokio::test]
async fn f16_t1_node_report_min_traffic_fires_push_while_alive_suppressed() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f16-5").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "11600005-0000-4000-8000-000000000001").with_device_limit(5);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .intervals(json!(1), json!(1))
            .min_traffic(1, 100) // push min = 1 KB, alive min = 100 KB
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f16-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    assert_eq!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), &vec![0x45u8; 4096])
            .await
            .unwrap()
            .len(),
        4096
    );
    assert_eq!(
        wait_for_pushed_at_least(&panel, u1.id, 4096, Duration::from_secs(5)).await,
        [4096, 4096],
        "expected /push to fire when >= node_report_min_traffic (1 KB)"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !panel
            .alives_snapshot()
            .iter()
            .any(|a| a.ips.contains_key(&u1.id)),
        "expected /alive to be suppressed when < device_online_min_traffic (100 KB)"
    );
}

// ============================================================================
// F17: Zero-downtime ArcSwap hot reload (5 tests)
// ============================================================================

#[tokio::test]
async fn f17_t1_hot_reload_tls_cert_zero_drop_on_active_ws_stream() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f17-1").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "11700001-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_a, ca_a, _der_a) = write_self_signed_tls_settings(&ws, "f17_1_a", "ws17.e2e.test");
    let (tls_b, _ca_b, der_b) = write_self_signed_tls_settings(&ws, "f17_1_b", "ws17.e2e.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("ws")
            .network_settings(json!({ "path": "/ws17", "host": "ws17.e2e.test" }))
            .tls(1, tls_a)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f17-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    // Establish persistent WS+TLS stream under Cert A
    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls = wrap_tls(Box::new(tcp), "ws17.e2e.test", Some(&ca_a), &[b"http/1.1"], None)
        .await
        .unwrap();
    let ws_stream = connect_ws(tls, "ws17.e2e.test", "/ws17", &[]).await.unwrap();
    let mut active = vless_connect(ws_stream, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    assert_stream_echo(&mut active, b"before-cert-swap").await;

    // Hot-rotate TLS cert to Cert B
    let base_reqs = panel.requests_snapshot().len();
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("ws")
            .network_settings(json!({ "path": "/ws17", "host": "ws17.e2e.test" }))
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

    // Poll until new connection observes Cert B
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(got_der) = tls_peer_leaf_der(addr, "ws17.e2e.test").await
            && got_der == der_b
        {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("new TLS handshakes did not switch to Cert B");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Active stream from before reload must still work with zero drops
    assert_stream_echo(&mut active, b"after-cert-swap").await;
}

#[tokio::test]
async fn f17_t1_hot_reload_quic_cert_zero_drop_on_active_hy2_stream() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f17-2").await.unwrap();
    let port = alloc_udp_port();
    let u1 = PanelUser::new(1, "11700002-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_a, _, _) = write_self_signed_tls_settings(&ws, "f17_2_a", "hy217.e2e.test");
    let (tls_b, _, der_b) = write_self_signed_tls_settings(&ws, "f17_2_b", "hy217.e2e.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("hysteria2", port)
            .tls(1, tls_a)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f17-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    let hy2 = {
        let mut client = None;
        for _ in 0..30 {
            if let Ok((c, 233)) =
                Hysteria2Client::connect(addr, "hy217.e2e.test", &u1.uuid, None).await
            {
                client = Some(c);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        client.expect("hy2 connect under Cert A")
    };
    let mut active = hy2.open_tcp(&echo.addr().into()).await.unwrap();
    assert_stream_echo(&mut active, b"hy2-before").await;

    let base_reqs = panel.requests_snapshot().len();
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("hysteria2", port)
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
            Hysteria2Client::connect(addr, "hy217.e2e.test", &u1.uuid, None).await
            && quic_peer_leaf_der(&c2.conn).ok().as_ref() == Some(&der_b)
        {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("new Hy2 QUIC connections did not switch to Cert B");
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    assert_stream_echo(&mut active, b"hy2-after").await;
    assert!(node.try_wait().unwrap().is_none());
}

#[tokio::test]
async fn f17_t1_hot_reload_quic_cert_zero_drop_on_active_tuic_stream() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f17-3").await.unwrap();
    let port = alloc_udp_port();
    let u1 = PanelUser::new(1, "11700003-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_a, _, _) = write_self_signed_tls_settings(&ws, "f17_3_a", "tuic17.e2e.test");
    let (tls_b, _, der_b) = write_self_signed_tls_settings(&ws, "f17_3_b", "tuic17.e2e.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("tuic", port)
            .tls(1, tls_a)
            .congestion_control("bbr")
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f17-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    let tuic = {
        let mut client = None;
        for _ in 0..30 {
            if let Ok(c) =
                TuicClient::connect(addr, "tuic17.e2e.test", &u1.uuid, &u1.uuid, false).await
            {
                client = Some(c);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        client.expect("tuic connect under Cert A")
    };
    let mut active = tuic.open_tcp(&echo.addr().into()).await.unwrap();
    assert_stream_echo(&mut active, b"tuic-before").await;

    let base_reqs = panel.requests_snapshot().len();
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("tuic", port)
            .tls(1, tls_b)
            .congestion_control("bbr")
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
        if let Ok(c2) =
            TuicClient::connect(addr, "tuic17.e2e.test", &u1.uuid, &u1.uuid, false).await
            && quic_peer_leaf_der(&c2.conn).ok().as_ref() == Some(&der_b)
        {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("new TUIC QUIC connections did not switch to Cert B");
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    assert_stream_echo(&mut active, b"tuic-after").await;
    assert!(node.try_wait().unwrap().is_none());
}

#[tokio::test]
async fn f17_t1_hot_reload_user_and_rate_limit_zero_drop() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f17-4").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "11700004-0000-4000-8000-000000000001");
    let u2 = PanelUser::new(2, "11700004-0000-4000-8000-000000000002").with_speed_limit(1);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f17-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut active = vless_connect(Box::new(tcp), &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    assert_stream_echo(&mut active, b"u1-before").await;

    let base_reqs = panel.requests_snapshot().len();
    let u1_limited = u1.clone().with_speed_limit(2);
    panel.set_users(1, Some("v2node"), vec![u1_limited, u2.clone()]);
    panel
        .wait_for_requests(
            |reqs| {
                reqs[base_reqs..]
                    .iter()
                    .any(|r| r.path == "/api/v1/server/UniProxy/user" && r.status_returned == 200)
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    assert_stream_echo(&mut active, b"u1-after").await;
    let t0 = Instant::now();
    vless_tcp_echo_raw_id_with_timeout_helper(addr, &u2.uuid, echo.addr(), &vec![0x72u8; 384 * 1024])
        .await
        .unwrap();
    assert!(t0.elapsed() >= Duration::from_millis(1800));
}

#[tokio::test]
async fn f17_t1_hot_reload_routes_zero_drop_on_active_stream() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f17-5").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "11700005-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f17-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut active = vless_connect(Box::new(tcp), &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    assert_stream_echo(&mut active, b"route-before").await;

    let base_reqs = panel.requests_snapshot().len();
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .routes(vec![json!({
                "id": 1,
                "match": ["domain:blocked-after.test"],
                "action": "block",
                "action_value": null,
            })])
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
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Active stream continues cleanly
    assert_stream_echo(&mut active, b"route-after").await;

    // New connection to newly blocked domain is blocked
    let tcp_blk = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let blk_res = async {
        let mut s = vless_connect(
            Box::new(tcp_blk),
            &u1.uuid,
            &TargetAddr::Domain("blocked-after.test".into(), echo.addr().port()),
            &VlessOptions::default(),
        )
        .await?;
        try_stream_echo(&mut s, b"should-block").await
    }
    .await;
    assert!(blk_res.is_err());
    assert!(node.try_wait().unwrap().is_none());
}
