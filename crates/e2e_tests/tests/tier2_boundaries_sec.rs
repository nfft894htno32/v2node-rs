use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Context as _;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL_NOPAD;
use e2e_tests::clients::protocols::{
    Hysteria2Client, TuicClient, VlessOptions, encode_tuic_packet, vless_connect,
};
use e2e_tests::clients::proxy_proto::{encode_v1_tcp4, encode_v1_tcp6};
use e2e_tests::clients::ss_udp::SsUdpClient;
use e2e_tests::clients::transports::{connect_ws, wrap_tls};
use e2e_tests::clients::{
    BoxStream, DEFAULT_IO_TIMEOUT, TargetAddr, build_tls_config, tcp_connect_timeout,
};
use e2e_tests::fixtures::{
    PanelUser, V2ConfigBuilder, build_minimal_geodat_ips, build_minimal_geodat_sites,
    build_minimal_geodat_sites_with_kinds, ss2022_server_key, ss2022_user_key, vless_tcp_echo,
};
use e2e_tests::mock_dns_acme::{
    AcmeDns01TestClient, CloudflareCredentials, DnsClientAuth, DnsFault, DnsProviderKind,
    MockAcmeServer, MockAliyunDnsServer, MockCloudflareServer, MockDnsStore, MockDohServer,
    MockTencentDnsServer, normalize_acme_challenge_fqdn,
};
use e2e_tests::mock_panel::{EndpointKind, MockPanel, PanelFault};
use e2e_tests::mock_upstream::{
    DnsUdpSink, HttpSniProbeServer, Socks5StubServer, TcpEchoServer, UdpEchoServer,
};
use e2e_tests::node_runner::{
    NodeConfigBuilder, NodeProcess, NodeSpec, process_rss_bytes, resolve_node_bin,
};
use e2e_tests::{TempWorkspace, alloc_dual_port, alloc_tcp_port, alloc_udp_port};
use http::StatusCode;
use rcgen::{CertificateParams, CertifiedKey, DistinguishedName, KeyPair, generate_simple_self_signed};
use rustls::pki_types::ServerName;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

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
        anyhow::ensure!(got == payload, "echo mismatch");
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

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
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

async fn vless_bulk_echo(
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
    )?;
    Ok(out)
}

async fn vless_via_proxy_v1_v4(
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

async fn vless_via_proxy_v1_v6(
    proxy_addr: SocketAddr,
    spoof_ip: Ipv6Addr,
    uuid: &str,
    target: SocketAddr,
    payload: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let mut tcp = tcp_connect_timeout(proxy_addr, DEFAULT_IO_TIMEOUT).await?;
    let pp = encode_v1_tcp6(
        SocketAddrV6::new(spoof_ip, 40001, 0, 0),
        SocketAddrV6::new(Ipv6Addr::LOCALHOST, proxy_addr.port(), 0, 0),
    );
    tcp.write_all(&pp).await?;
    let mut s = vless_connect(Box::new(tcp), uuid, &target.into(), &VlessOptions::default()).await?;
    let mut got = vec![0u8; payload.len()];
    s.write_all(payload).await?;
    s.flush().await?;
    tokio::time::timeout(DEFAULT_IO_TIMEOUT, s.read_exact(&mut got)).await??;
    Ok(got)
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

async fn wait_for_new_log_matching(
    node: &NodeProcess,
    start_idx: usize,
    keywords_lower: &[&str],
    timeout: Duration,
) -> anyhow::Result<String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let snap = node.logs_snapshot();
        if let Some(found) = snap.get(start_idx..).and_then(|slice| {
            slice.iter().find(|line| {
                let lower = line.to_ascii_lowercase();
                keywords_lower.iter().any(|kw| lower.contains(kw))
            })
        }) {
            return Ok(found.clone());
        }
        if tokio::time::Instant::now() >= deadline {
            anyhow::bail!(
                "timed out waiting for new log matching {keywords_lower:?} (from idx {start_idx}):\n{}",
                snap.join("\n")
            );
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

// ============================================================================
// F5: GeoData boundaries & error resilience (5 tests)
// ============================================================================

#[tokio::test]
async fn f5_t2_nonexistent_geosite_or_geoip_tag_safe_handling() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f5-t2-1").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "25000001-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    write_geo_files(
        &ws,
        Some(&build_minimal_geodat_sites(&[("EXISTING", &["a.test"])])),
        Some(&build_minimal_geodat_ips(&[("EXISTING", &[(&[10, 0, 0, 0], 8)], false)])),
    );
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f5-t2-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();
    assert_eq!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), b"pre-missing-tag")
            .await
            .unwrap(),
        b"pre-missing-tag"
    );

    let base_reqs = panel.requests_snapshot().len();
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .routes(vec![
                json!({ "id": 1, "match": ["geosite:does_not_exist"], "action": "block", "action_value": null }),
                json!({ "id": 2, "match": ["geoip:zz"], "action": "block_ip", "action_value": null }),
            ])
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

    assert!(node.try_wait().unwrap().is_none(), "node must not crash on missing geo tag");
    assert!(!node.logs_snapshot().iter().any(|l| l.contains("panicked at")));
    assert_eq!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), b"post-missing-tag")
            .await
            .unwrap(),
        b"post-missing-tag"
    );
}

#[tokio::test]
async fn f5_t2_corrupt_geodat_file_rejected_without_panic() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f5-t2-2").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "25000002-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    write_geo_files(&ws, Some(b"\xff\xff\xff\x0a\x7fcorrupt"), Some(b"\x08\xff\xff"));
    let baseline_routes = vec![json!({
        "id": 99,
        "match": ["domain:baseline-blocked.test"],
        "action": "block",
        "action_value": null,
    })];
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .routes(baseline_routes)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f5-t2-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let base_reqs = panel.requests_snapshot().len();
    let base_logs = node.logs_snapshot().len();
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .routes(vec![json!({
                "id": 1,
                "match": ["geosite:test", "geoip:test"],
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
    wait_for_new_log_matching(
        &node,
        base_logs,
        &["error", "warn", "failed", "not applied", "invalid", "corrupt"],
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    assert!(node.try_wait().unwrap().is_none(), "corrupt geodat must not crash node");
    assert!(!node.logs_snapshot().iter().any(|l| l.contains("panicked at")));
    // Prior baseline rule must remain active after rejected reload
    let tcp_blk = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let blk_res = async {
        let mut s = vless_connect(
            Box::new(tcp_blk),
            &u1.uuid,
            &TargetAddr::Domain("baseline-blocked.test".into(), echo.addr().port()),
            &VlessOptions::default(),
        )
        .await?;
        try_stream_echo(&mut s, b"must-stay-blocked").await
    }
    .await;
    assert!(blk_res.is_err(), "prior active block rule must remain intact after corrupt geodat rejection");
    assert_eq!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), b"after-corrupt-geo")
            .await
            .unwrap(),
        b"after-corrupt-geo"
    );
}

#[tokio::test]
async fn f5_t2_missing_geodat_file_when_geo_rule_configured_safe_error() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f5-t2-3").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "25000003-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .routes(vec![json!({
                "id": 99,
                "match": ["domain:baseline-blocked.test"],
                "action": "block",
                "action_value": null,
            })])
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f5-t2-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let base_reqs = panel.requests_snapshot().len();
    let base_logs = node.logs_snapshot().len();
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .routes(vec![json!({
                "id": 1,
                "match": ["geosite:test"],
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
    wait_for_new_log_matching(
        &node,
        base_logs,
        &["error", "warn", "failed", "not applied", "missing", "not found"],
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    assert!(node.try_wait().unwrap().is_none(), "missing geodat file must not crash node");
    assert!(!node.logs_snapshot().iter().any(|l| l.contains("panicked at")));
    let tcp_blk = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let blk_res = async {
        let mut s = vless_connect(
            Box::new(tcp_blk),
            &u1.uuid,
            &TargetAddr::Domain("baseline-blocked.test".into(), echo.addr().port()),
            &VlessOptions::default(),
        )
        .await?;
        try_stream_echo(&mut s, b"must-stay-blocked").await
    }
    .await;
    assert!(blk_res.is_err(), "prior active block rule must remain intact after missing geodat rejection");
    assert_eq!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), b"missing-geodat-ok")
            .await
            .unwrap(),
        b"missing-geodat-ok"
    );
}

#[tokio::test]
async fn f5_t2_geoip_inverse_match_and_ipv6_cidr_boundary() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f5-t2-4").await.unwrap();
    let p_inv = alloc_tcp_port();
    let p_v6 = alloc_tcp_port();
    let u1 = PanelUser::new(1, "25000004-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    let v6_lo = Ipv6Addr::LOCALHOST.octets();
    let ip_dat = build_minimal_geodat_ips(&[
        ("INV4", &[(&[127, 0, 0, 1], 32)], true),
        ("LOCAL6", &[(&v6_lo, 128)], false),
    ]);
    write_geo_files(&ws, None, Some(&ip_dat));

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", p_inv)
            .routes(vec![json!({
                "id": 1,
                "match": ["geoip:inv4"],
                "action": "block_ip",
                "action_value": null,
            })])
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("vless", p_v6)
            .routes(vec![json!({
                "id": 2,
                "match": ["geoip:local6"],
                "action": "block_ip",
                "action_value": null,
            })])
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f5-t2-4"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f5-t2-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let a_inv: SocketAddr = format!("127.0.0.1:{p_inv}").parse().unwrap();
    let a_v6: SocketAddr = format!("127.0.0.1:{p_v6}").parse().unwrap();
    node.wait_for_port_open(a_inv, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(a_v6, Duration::from_secs(10)).await.unwrap();

    // INV4 inverse_match=true on 127.0.0.1/32 -> 127.0.0.1 is NOT blocked, 198.51.100.5 IS blocked
    assert_eq!(
        vless_tcp_echo(a_inv, &u1.uuid, echo.addr(), b"inv-allow-127")
            .await
            .unwrap(),
        b"inv-allow-127"
    );
    let non_127: SocketAddr = format!("198.51.100.5:{}", echo.addr().port())
        .parse()
        .unwrap();
    assert!(
        vless_tcp_echo(a_inv, &u1.uuid, non_127, b"inv-block-other")
            .await
            .is_err()
    );

    // LOCAL6 ::1/128 -> ::1 blocked, 127.0.0.1 allowed
    let v6_target = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, echo.addr().port(), 0, 0));
    assert!(vless_tcp_echo(a_v6, &u1.uuid, v6_target, b"blk-v6").await.is_err());
    assert!(node.try_wait().unwrap().is_none());
    assert_eq!(
        vless_tcp_echo(a_v6, &u1.uuid, echo.addr(), b"allow-v4")
            .await
            .unwrap(),
        b"allow-v4"
    );
}

#[tokio::test]
async fn f5_t2_geosite_domain_kinds_plain_regex_full_and_case_insensitive() {
    let probe = HttpSniProbeServer::start_tls(vec![
        "sub.exact.test".into(),
        "allowed.e2e.test".into(),
    ])
    .await
    .unwrap();
    let panel = MockPanel::start("tok-f5-t2-5").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "25000005-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    let site_dat = build_minimal_geodat_sites_with_kinds(&[(
        "MIXEDCASE",
        &[
            (0, "plainhit", &[]),               // Plain
            (1, r"^trk-[0-9]+\.test$", &[]),    // Regex
            (3, "exact.test", &[]),             // Full
            (2, "root.test", &[]),              // Domain
        ],
    )]);
    write_geo_files(&ws, Some(&site_dat), None);

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .routes(vec![json!({
                "id": 1,
                "match": ["geosite:mixedcase"],
                "action": "block",
                "action_value": null,
            })])
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .dns_hijack(false)
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f5-t2-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    // All 4 kinds must block via route_only SNI sniffing
    for blocked_sni in [
        "host-plainhit-sub.test",
        "trk-42.test",
        "exact.test",
        "sub.root.test",
    ] {
        let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
        let s = vless_connect(Box::new(tcp), &u1.uuid, &probe.addr().into(), &VlessOptions::default())
            .await
            .unwrap();
        let res = wrap_tls(s, blocked_sni, None, &[b"http/1.1"], None).await;
        assert!(res.is_err(), "expected {blocked_sni} to be blocked by geosite:mixedcase");
    }
    assert_eq!(probe.captures.lock().unwrap().len(), 0);
    assert!(node.try_wait().unwrap().is_none());

    // Positive controls: sub.exact.test (Full does NOT match subdomain!) and allowed.e2e.test succeed
    for allowed_sni in ["sub.exact.test", "allowed.e2e.test"] {
        let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
        let s = vless_connect(Box::new(tcp), &u1.uuid, &probe.addr().into(), &VlessOptions::default())
            .await
            .unwrap();
        let mut tls = wrap_tls(
            s,
            allowed_sni,
            probe.cert_pem.as_deref(),
            &[b"http/1.1"],
            None,
        )
        .await
        .unwrap();
        tls.write_all(
            format!("GET / HTTP/1.1\r\nHost: {allowed_sni}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(DEFAULT_IO_TIMEOUT, tls.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"));
    }
}

// ============================================================================
// F6: ACME DNS-01 boundaries & adversarial errors (5 tests)
// ============================================================================

#[tokio::test]
async fn f6_t2_acme_dns01_missing_provider_or_missing_env_fails_cleanly() {
    let bin = resolve_node_bin(false).unwrap();
    for (tag, tls_settings, expected_sub) in [
        (
            "no-prov",
            json!({
                "cert_mode": "dns",
                "provider": "",
                "dns_env": "",
                "server_name": "e2e.test",
            }),
            "provider",
        ),
        (
            "no-cf-env",
            json!({
                "cert_mode": "dns",
                "provider": "cloudflare",
                "dns_env": "",
                "server_name": "e2e.test",
            }),
            "CF_DNS_API_TOKEN",
        ),
    ] {
        let store = MockDnsStore::new(&["e2e.test"]);
        let acme = MockAcmeServer::start(store.clone()).await.unwrap();
        let doh = MockDohServer::start(store).await.unwrap();
        let panel = MockPanel::start(format!("tok-f6-t2-{tag}")).await.unwrap();
        let port = alloc_tcp_port();
        let u1 = PanelUser::new(1, "26000001-0000-4000-8000-000000000001");
        let ws = TempWorkspace::new().unwrap();
        let ca_path = ws
            .write_file("acme_ca.pem", acme.ca_cert_pem().as_bytes())
            .unwrap();
        let ca_str = ca_path.to_string_lossy().into_owned();
        let dir_url = acme.directory_url();
        let doh_url = doh.url();

        panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).tls(1, tls_settings).build());
        panel.set_users(1, Some("v2node"), vec![u1]);
        NodeConfigBuilder::new(ws.data_dir())
            .acme_email("acme@e2e.test")
            .add_node(NodeSpec::xiaoboard(
                panel.url(),
                1,
                format!("tok-f6-t2-{tag}"),
            ))
            .write_to(&ws.config_path())
            .unwrap();

        let node = NodeProcess::spawn(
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
                ("CF_DNS_API_TOKEN", ""),
                ("CLOUDFLARE_DNS_API_TOKEN", ""),
                ("CF_API_EMAIL", ""),
                ("CF_API_KEY", ""),
                ("CLOUDFLARE_EMAIL", ""),
                ("CLOUDFLARE_API_KEY", ""),
            ],
        )
        .unwrap();
        let failure_keywords = ["error", "missing", "unsupported", "unknown", "failed", "self-signed"];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        let mut saw_expected = false;
        while tokio::time::Instant::now() < deadline {
            let snap = node.logs_snapshot();
            assert!(
                !snap.iter().any(|l| l.contains("panicked at")),
                "must not panic: {snap:?}"
            );
            if snap.iter().any(|line| {
                let lower = line.to_ascii_lowercase();
                line.contains(expected_sub)
                    && failure_keywords.iter().any(|kw| lower.contains(kw))
            }) {
                saw_expected = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            saw_expected,
            "expected clean ACME/DNS error log containing {expected_sub:?} and failure keyword for {tag}, got: {:?}",
            node.logs_snapshot()
        );
    }
}

#[tokio::test]
async fn f6_t2_acme_dns01_api_http_500_or_provider_error_fails_closed() {
    let store = MockDnsStore::new(&["e2e.test"]);
    let acme = MockAcmeServer::start(store.clone()).await.unwrap();
    let cf = MockCloudflareServer::start(
        store.clone(),
        CloudflareCredentials {
            api_token: Some("cf-tok".into()),
            email: None,
            api_key: None,
        },
    )
    .await
    .unwrap();
    let ali = MockAliyunDnsServer::start(store.clone(), "ak", "sk").await.unwrap();
    let tc = MockTencentDnsServer::start(store.clone(), "sid", "skey", "1,tok")
        .await
        .unwrap();

    let mut client = AcmeDns01TestClient::new(acme.directory_url(), acme.ca_cert_pem()).unwrap();

    // 1. Cloudflare HTTP 500 -> fails closed
    store.inject_fault(
        DnsProviderKind::Cloudflare,
        DnsFault::HttpStatus(500, "cf internal error".into()),
    );
    let cf_auth = DnsClientAuth::CloudflareBearer {
        api_base: cf.api_base(),
        token: "cf-tok".into(),
    };
    assert!(
        client
            .issue_certificate(&cf_auth, "e2e.test", &["cf500.e2e.test"])
            .await
            .is_err()
    );

    // 2. Aliyun provider error JSON -> fails closed
    store.inject_fault(
        DnsProviderKind::Aliyun,
        DnsFault::ProviderErrorJson(r#"{"Code":"DomainRecordConflict","Message":"dup"}"#.into()),
    );
    let ali_auth = DnsClientAuth::Aliyun {
        api_base: ali.api_base(),
        access_key_id: "ak".into(),
        access_key_secret: "sk".into(),
    };
    assert!(
        client
            .issue_certificate(&ali_auth, "e2e.test", &["alierr.e2e.test"])
            .await
            .is_err()
    );

    // 3. TencentCloud provider error JSON -> fails closed
    store.inject_fault(
        DnsProviderKind::TencentCloud,
        DnsFault::ProviderErrorJson(
            r#"{"Response":{"Error":{"Code":"FailedOperation","Message":"injected"}}}"#.into(),
        ),
    );
    let tc_auth = DnsClientAuth::TencentCloudV3 {
        api_base: tc.api_base(),
        secret_id: "sid".into(),
        secret_key: "skey".into(),
    };
    assert!(
        client
            .issue_certificate(&tc_auth, "e2e.test", &["tcerr.e2e.test"])
            .await
            .is_err()
    );

    // 4. Finalize error AFTER TXT creation -> fails closed AND TXT cleanup still runs!
    acme.inject_finalize_error("urn:ietf:params:acme:error:serverInternal", "ca busy");
    assert!(
        client
            .issue_certificate(&cf_auth, "e2e.test", &["finerr.e2e.test"])
            .await
            .is_err()
    );
    assert!(
        store.txt_values("_acme-challenge.finerr.e2e.test").is_empty(),
        "TXT record must be cleaned up even when ACME finalize fails"
    );

    // 5. Live v2node fails closed when DNS provider returns HTTP 500 (no panic, no open listener)
    let live_store = MockDnsStore::new(&["e2e.test"]);
    live_store.inject_fault(
        DnsProviderKind::Cloudflare,
        DnsFault::HttpStatus(500, "cf internal error".into()),
    );
    let live_acme = MockAcmeServer::start(live_store.clone()).await.unwrap();
    let live_cf = MockCloudflareServer::start(
        live_store.clone(),
        CloudflareCredentials {
            api_token: Some("cf-tok".into()),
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

    let panel = MockPanel::start("tok-f6-t2-500").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "26000002-0000-4000-8000-000000000001");
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .tls(
                1,
                json!({
                    "cert_mode": "dns",
                    "provider": "cloudflare",
                    "dns_env": "CF_DNS_API_TOKEN=cf-tok",
                    "server_name": "cf500-live.e2e.test",
                    "server_names": ["cf500-live.e2e.test"],
                }),
            )
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1]);
    NodeConfigBuilder::new(ws.data_dir())
        .acme_email("acme@e2e.test")
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f6-t2-500"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let node = NodeProcess::spawn(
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
    wait_for_new_log_matching(
        &node,
        0,
        &["error", "failed", "http 500", "self-signed"],
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    assert!(!node.logs_snapshot().iter().any(|l| l.contains("panicked at")));
    assert!(
        !live_acme.issued_orders().is_empty(),
        "v2node should have initiated an ACME order before Cloudflare returned HTTP 500"
    );
    assert!(
        live_acme.issued_orders().iter().all(|o| o.cert_pem.is_none()),
        "ACME server must not have issued any certificate when DNS-01 failed with HTTP 500"
    );
    assert!(
        live_store
            .txt_values("_acme-challenge.cf500-live.e2e.test")
            .is_empty(),
        "no TXT record should exist when Cloudflare returned HTTP 500"
    );
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    if let Ok(tcp) = tcp_connect_timeout(addr, Duration::from_millis(500)).await {
        let tls_res = wrap_tls(
            Box::new(tcp),
            "cf500-live.e2e.test",
            Some(live_acme.ca_cert_pem()),
            &[b"http/1.1"],
            None,
        )
        .await;
        assert!(
            tls_res.is_err(),
            "node must never serve an ACME-CA-signed certificate when Cloudflare returns HTTP 500"
        );
    }
}

#[tokio::test]
async fn f6_t2_acme_dns01_bad_hmac_or_tc3_signature_rejected() {
    let store = MockDnsStore::new(&["e2e.test"]);
    let ali = MockAliyunDnsServer::start(store.clone(), "ak-id", "ak-secret")
        .await
        .unwrap();
    let tc = MockTencentDnsServer::start(store.clone(), "tc-sid", "tc-skey", "1,legacy")
        .await
        .unwrap();
    let http = reqwest::Client::new();

    // Aliyun bogus signature -> 400 SignatureDoesNotMatch
    let ali_resp = http
        .get(ali.api_base())
        .query(&[
            ("Action", "AddDomainRecord"),
            ("DomainName", "e2e.test"),
            ("RR", "_acme-challenge"),
            ("Type", "TXT"),
            ("Value", "evil"),
            ("AccessKeyId", "ak-id"),
            ("SignatureMethod", "HMAC-SHA1"),
            ("SignatureVersion", "1.0"),
            ("Signature", "bad-sig=="),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(ali_resp.status(), StatusCode::BAD_REQUEST);
    let ali_json: Value = ali_resp.json().await.unwrap();
    assert_eq!(ali_json["Code"], "SignatureDoesNotMatch");

    // TencentCloud bogus TC3 signature -> AuthFailure.SignatureFailure
    let tc_resp: Value = http
        .post(tc.api_base())
        .header("Content-Type", "application/json")
        .header("Host", "dnspod.tencentcloudapi.com")
        .header("X-TC-Action", "CreateRecord")
        .header("X-TC-Timestamp", unix_secs().to_string())
        .header(
            "Authorization",
            "TC3-HMAC-SHA256 Credential=tc-sid/2026-11-30/dnspod/tc3_request, SignedHeaders=content-type;host, Signature=0000",
        )
        .body(r#"{"Domain":"e2e.test","SubDomain":"_acme-challenge","RecordType":"TXT","Value":"evil"}"#)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        tc_resp["Response"]["Error"]["Code"],
        "AuthFailure.SignatureFailure"
    );
    assert!(store.all_txt_fqdns().is_empty());
}

#[tokio::test]
async fn f6_t2_acme_dns01_wildcard_never_prefixes_asterisk_to_txt_name() {
    let store = MockDnsStore::new(&["e2e.test", "sub.e2e.test"]);
    let acme = MockAcmeServer::start(store.clone()).await.unwrap();
    let cf = MockCloudflareServer::start(
        store.clone(),
        CloudflareCredentials {
            api_token: Some("cf-wc-tok".into()),
            email: None,
            api_key: None,
        },
    )
    .await
    .unwrap();

    // Verify MockAcmeServer rejects challenge when TXT is placed at bogus _acme-challenge.*.sub.e2e.test
    store.insert_txt(
        "sub.e2e.test",
        "_acme-challenge.*.sub.e2e.test",
        "wrong-name",
        60,
    );
    let mut client = AcmeDns01TestClient::new(acme.directory_url(), acme.ca_cert_pem()).unwrap();
    let dir = client.register_account().await.unwrap();
    let new_nonce = dir["newNonce"].as_str().unwrap();
    let new_order = dir["newOrder"].as_str().unwrap();
    let ord_body = serde_json::to_vec(&json!({
        "identifiers": [{ "type": "dns", "value": "*.sub.e2e.test" }]
    }))
    .unwrap();
    let (_, _, obytes) = client.post_jws(new_nonce, new_order, &ord_body, false).await.unwrap();
    let ord: Value = serde_json::from_slice(&obytes).unwrap();
    let az_url = ord["authorizations"][0].as_str().unwrap();
    let (_, _, abytes) = client.post_jws(new_nonce, az_url, &[], false).await.unwrap();
    let az: Value = serde_json::from_slice(&abytes).unwrap();
    let chal_url = az["challenges"][0]["url"].as_str().unwrap();
    let (_, _, cbytes) = client.post_jws(new_nonce, chal_url, b"{}", false).await.unwrap();
    let cjson: Value = serde_json::from_slice(&cbytes).unwrap();
    assert_eq!(cjson["status"], "invalid");

    // Now full normalized issuance for *.sub.e2e.test succeeds and logs _acme-challenge.sub.e2e.test
    let auth = DnsClientAuth::CloudflareBearer {
        api_base: cf.api_base(),
        token: "cf-wc-tok".into(),
    };
    let chain = client
        .issue_certificate(&auth, "sub.e2e.test", &["*.sub.e2e.test"])
        .await
        .unwrap();
    assert!(chain.contains("BEGIN CERTIFICATE"));
    let logs = store.logs_snapshot();
    assert!(logs.iter().any(|l| {
        l.action == "CreateTxt" && l.fqdn.as_deref() == Some("_acme-challenge.sub.e2e.test")
    }));
    assert!(!logs.iter().any(|l| {
        l.fqdn
            .as_deref()
            .unwrap_or("")
            .contains("_acme-challenge.*.")
    }));

    // Live v2node wildcard issuance for *.sub.e2e.test -> TXT must be _acme-challenge.sub.e2e.test
    let echo = TcpEchoServer::start().await.unwrap();
    let live_store = MockDnsStore::new(&["e2e.test", "sub.e2e.test"]);
    let live_acme = MockAcmeServer::start(live_store.clone()).await.unwrap();
    let live_cf = MockCloudflareServer::start(
        live_store.clone(),
        CloudflareCredentials {
            api_token: Some("cf-wc-tok".into()),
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

    let panel = MockPanel::start("tok-f6-t2-wc").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "26000004-0000-4000-8000-000000000001");
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .tls(
                1,
                json!({
                    "cert_mode": "dns",
                    "provider": "cloudflare",
                    "dns_env": "CF_DNS_API_TOKEN=cf-wc-tok",
                    "server_name": "sub.e2e.test",
                    "server_names": ["*.sub.e2e.test"],
                }),
            )
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .acme_email("acme@e2e.test")
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f6-t2-wc"))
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

    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls = wrap_tls(
        Box::new(tcp),
        "deep.sub.e2e.test",
        Some(live_acme.ca_cert_pem()),
        &[b"http/1.1"],
        None,
    )
    .await
    .unwrap();
    let mut s = vless_connect(tls, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    assert_stream_echo(&mut s, b"wildcard-live-ok").await;

    let live_logs = live_store.logs_snapshot();
    assert!(live_logs.iter().any(|l| {
        l.action == "CreateTxt" && l.fqdn.as_deref() == Some("_acme-challenge.sub.e2e.test")
    }));
    assert!(!live_logs.iter().any(|l| {
        l.fqdn
            .as_deref()
            .unwrap_or("")
            .contains("_acme-challenge.*.")
    }));
}

#[tokio::test]
async fn f6_t2_acme_server_bad_nonce_retry_and_csr_san_mismatch_rejected() {
    let store = MockDnsStore::new(&["e2e.test"]);
    let acme = MockAcmeServer::start(store.clone()).await.unwrap();
    let cf = MockCloudflareServer::start(
        store.clone(),
        CloudflareCredentials {
            api_token: Some("cf-tok".into()),
            email: None,
            api_key: None,
        },
    )
    .await
    .unwrap();

    let mut client = AcmeDns01TestClient::new(acme.directory_url(), acme.ca_cert_pem()).unwrap();
    client.inject_stale_nonce("invalid-nonce-value");
    let err = client.register_account().await.unwrap_err();
    assert!(format!("{err:#}").contains("badNonce"));

    // Retry with Replay-Nonce captured from badNonce response
    let dir = client.register_account().await.unwrap();
    let new_nonce = dir["newNonce"].as_str().unwrap();
    let new_order = dir["newOrder"].as_str().unwrap();

    let ord_body = serde_json::to_vec(&json!({
        "identifiers": [
            { "type": "dns", "value": "a.e2e.test" },
            { "type": "dns", "value": "b.e2e.test" },
        ]
    }))
    .unwrap();
    let (_, _, obytes) = client.post_jws(new_nonce, new_order, &ord_body, false).await.unwrap();
    let ord: Value = serde_json::from_slice(&obytes).unwrap();
    let finalize_url = ord["finalize"].as_str().unwrap();
    let auth = DnsClientAuth::CloudflareBearer {
        api_base: cf.api_base(),
        token: "cf-tok".into(),
    };
    let mut cleanup_handles = Vec::new();
    for az_val in ord["authorizations"].as_array().unwrap() {
        let az_url = az_val.as_str().unwrap();
        let (ast, _, abytes) = client.post_jws(new_nonce, az_url, &[], false).await.unwrap();
        assert!(ast.is_success());
        let az: Value = serde_json::from_slice(&abytes).unwrap();
        let ident = az["identifier"]["value"].as_str().unwrap();
        let chal_url = az["challenges"][0]["url"].as_str().unwrap();
        let token = az["challenges"][0]["token"].as_str().unwrap();
        let txt_val = client.dns_01_txt_value(token);
        let fqdn = normalize_acme_challenge_fqdn(ident);
        let handle = client
            .create_dns_txt(&auth, "e2e.test", &fqdn, &txt_val)
            .await
            .unwrap();
        cleanup_handles.push(handle);
        let (cst, _, cbytes) = client.post_jws(new_nonce, chal_url, b"{}", false).await.unwrap();
        assert!(cst.is_success());
        let cjson: Value = serde_json::from_slice(&cbytes).unwrap();
        assert_eq!(cjson["status"], "valid");
    }

    // Order is now "ready"; submit CSR missing b.e2e.test -> rejected specifically with 400 badCSR
    let mut csr_params = CertificateParams::new(vec!["a.e2e.test".to_string()]).unwrap();
    csr_params.distinguished_name = DistinguishedName::new();
    let csr_key = KeyPair::generate().unwrap();
    let csr = csr_params.serialize_request(&csr_key).unwrap();
    let fin_payload =
        serde_json::to_vec(&json!({ "csr": B64_URL_NOPAD.encode(csr.der()) })).unwrap();
    let (fst, _, fbytes) = client
        .post_jws(new_nonce, finalize_url, &fin_payload, false)
        .await
        .unwrap();
    assert_eq!(fst, StatusCode::BAD_REQUEST);
    let ferr: Value = serde_json::from_slice(&fbytes).unwrap();
    assert_eq!(ferr["type"], "urn:ietf:params:acme:error:badCSR");
    assert!(acme.issued_orders().iter().all(|o| o.cert_pem.is_none()));
    for handle in cleanup_handles {
        let _ = client.delete_dns_txt(&auth, &handle).await;
    }
}

// ============================================================================
// F12: Routing, route_only & UDP:53 boundaries (6 tests)
// ============================================================================

#[tokio::test]
async fn f12_t2_block_port_ranges_and_comma_lists() {
    let e_range_mid = TcpEchoServer::start().await.unwrap();
    let e_comma1 = TcpEchoServer::start().await.unwrap();
    let e_comma2 = TcpEchoServer::start().await.unwrap();
    let e_allow = TcpEchoServer::start().await.unwrap();

    let p_mid = e_range_mid.addr().port();
    let range_str = format!("{}-{}", p_mid.saturating_sub(1), p_mid.saturating_add(1));
    let comma_str = format!("{},{}", e_comma1.addr().port(), e_comma2.addr().port());

    let panel = MockPanel::start("tok-f12-t2-1").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "21200001-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .routes(vec![json!({
                "id": 1,
                "match": [range_str, comma_str],
                "action": "block_port",
                "action_value": null,
            })])
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f12-t2-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    for blocked in [e_range_mid.addr(), e_comma1.addr(), e_comma2.addr()] {
        assert!(
            vless_tcp_echo(addr, &u1.uuid, blocked, b"blk")
                .await
                .is_err(),
            "expected {blocked} to be blocked by block_port"
        );
    }
    assert!(node.try_wait().unwrap().is_none());

    // Positive control on same node
    if e_allow.addr().port().abs_diff(p_mid) > 1 {
        assert_eq!(
            vless_tcp_echo(addr, &u1.uuid, e_allow.addr(), b"allow-port")
                .await
                .unwrap(),
            b"allow-port"
        );
    }
}

#[tokio::test]
async fn f12_t2_forged_sni_cannot_bypass_route_only_with_fake_host_or_port() {
    let http_probe = HttpSniProbeServer::start_http().await.unwrap();
    let tls_probe = HttpSniProbeServer::start_tls(vec!["allowed.e2e.test".into()])
        .await
        .unwrap();
    let panel = MockPanel::start("tok-f12-t2-2").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "21200002-0000-4000-8000-000000000001");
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
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f12-t2-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    // 1. Forged HTTP Host: blocked.e2e.test:9999 -> blocked
    let tcp1 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let r1 = async {
        let mut s = vless_connect(Box::new(tcp1), &u1.uuid, &http_probe.addr().into(), &VlessOptions::default()).await?;
        try_stream_echo(&mut s, b"GET / HTTP/1.1\r\nHost: blocked.e2e.test:9999\r\n\r\n").await
    }
    .await;
    assert!(r1.is_err());

    // 2. Forged TLS SNI: blocked.e2e.test -> blocked
    let tcp2 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let s2 = vless_connect(Box::new(tcp2), &u1.uuid, &tls_probe.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    assert!(wrap_tls(s2, "blocked.e2e.test", None, &[b"http/1.1"], None).await.is_err());
    assert_eq!(tls_probe.captures.lock().unwrap().len(), 0);
    assert!(node.try_wait().unwrap().is_none());

    // 3. Positive control: Host: allowed.e2e.test:9999 connects strictly to dialed http_probe.addr(), NOT port 9999
    let tcp3 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut s3 = vless_connect(Box::new(tcp3), &u1.uuid, &http_probe.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    s3.write_all(b"GET /ok HTTP/1.1\r\nHost: allowed.e2e.test:9999\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    tokio::time::timeout(DEFAULT_IO_TIMEOUT, s3.read_to_end(&mut resp))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&resp).contains("200 OK"));
    assert_eq!(
        http_probe.captures.lock().unwrap()[0].host.as_deref(),
        Some("allowed.e2e.test:9999")
    );
}

#[tokio::test]
async fn f12_t2_udp53_with_route_and_block_rules_never_hijacked_blindly() {
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let dns_sink = DnsUdpSink::start().await.unwrap();
    let panel = MockPanel::start("tok-f12-t2-3").await.unwrap();
    let p1 = alloc_dual_port();
    let p2 = alloc_dual_port();
    let u1 = PanelUser::new(1, "21200003-0000-4000-8000-000000000001");
    let sk = ss2022_server_key("1700000000", 16);
    let uk = ss2022_user_key(&u1.uuid, 16);
    let ws = TempWorkspace::new().unwrap();

    // Node 1: block_port:["53"] precedes dns rule -> DnsUdpSink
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

    // Node 2: Positive control without block_port:["53"] -> DnsUdpSink receives & answers UDP:53
    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("shadowsocks", p2)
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
    panel.set_users(2, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .dns_hijack(true)
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f12-t2-3"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f12-t2-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr1: SocketAddr = format!("127.0.0.1:{p1}").parse().unwrap();
    let addr2: SocketAddr = format!("127.0.0.1:{p2}").parse().unwrap();
    node.wait_for_port_open(addr1, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(addr2, Duration::from_secs(10)).await.unwrap();

    let dns_target = TargetAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 53), 53));
    let client = SsUdpClient::new(addr1, "2022-blake3-aes-128-gcm", &uk, Some(&sk)).unwrap();
    let dns_pkt = build_dns_a_query(0x5353, "blocked-dns.test");
    client.send_to(&dns_target, &dns_pkt).await.unwrap();
    assert!(client.recv_reply(Duration::from_millis(500)).await.is_err());
    assert!(
        dns_sink.queries.lock().unwrap().is_empty(),
        "DnsUdpSink must receive 0 queries when block_port:[\"53\"] precedes dns route"
    );
    assert!(node.try_wait().unwrap().is_none());

    assert_eq!(
        client
            .echo_udp(&udp_echo.addr().into(), b"non53-ok", DEFAULT_IO_TIMEOUT)
            .await
            .unwrap(),
        b"non53-ok"
    );

    // Positive control on Node 2: UDP:53 to 198.51.100.53:53 reaches DnsUdpSink
    let pos_client = SsUdpClient::new(addr2, "2022-blake3-aes-128-gcm", &uk, Some(&sk)).unwrap();
    pos_client
        .send_to(&dns_target, &build_dns_a_query(0x5354, "allowed-dns.test"))
        .await
        .unwrap();
    let reply = pos_client.recv_reply(DEFAULT_IO_TIMEOUT).await.unwrap();
    assert!(reply.payload.len() >= 12);
    assert!(
        dns_sink
            .queries
            .lock()
            .unwrap()
            .iter()
            .any(|q| q.qname == "allowed-dns.test"),
        "positive control node without block_port:[\"53\"] must route UDP:53 to DnsUdpSink"
    );
}

#[tokio::test]
async fn f12_t2_invalid_route_action_value_json_safe_handling() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f12-t2-4").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "21200004-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .routes(vec![json!({
                "id": 99,
                "match": ["domain:baseline-blocked.test"],
                "action": "block",
                "action_value": null,
            })])
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f12-t2-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let base_reqs = panel.requests_snapshot().len();
    let base_logs = node.logs_snapshot().len();
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .routes(vec![json!({
                "id": 1,
                "match": ["domain:bad.test"],
                "action": "route",
                "action_value": "{not-valid-json",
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
    wait_for_new_log_matching(
        &node,
        base_logs,
        &["error", "warn", "failed", "not applied", "invalid", "json"],
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    assert!(node.try_wait().unwrap().is_none());
    assert!(!node.logs_snapshot().iter().any(|l| l.contains("panicked at")));
    let tcp_blk = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let blk_res = async {
        let mut s = vless_connect(
            Box::new(tcp_blk),
            &u1.uuid,
            &TargetAddr::Domain("baseline-blocked.test".into(), echo.addr().port()),
            &VlessOptions::default(),
        )
        .await?;
        try_stream_echo(&mut s, b"must-stay-blocked").await
    }
    .await;
    assert!(blk_res.is_err(), "prior active block rule must remain intact after invalid route JSON");
    assert_eq!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), b"after-bad-route-json")
            .await
            .unwrap(),
        b"after-bad-route-json"
    );
}

#[tokio::test]
async fn f12_t2_route_priority_block_precedes_default_out() {
    let echo = TcpEchoServer::start().await.unwrap();
    let socks = Socks5StubServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f12-t2-5").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "21200005-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    let socks_out = json!({
        "tag": "default-socks",
        "protocol": "socks",
        "settings": { "servers": [{ "address": "127.0.0.1", "port": socks.addr().port() }] }
    })
    .to_string();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .routes(vec![
                json!({ "id": 1, "match": ["domain:secret.test"], "action": "block", "action_value": null }),
                json!({ "id": 2, "match": [], "action": "default_out", "action_value": socks_out }),
            ])
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f12-t2-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let tcp_blk = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let r = async {
        let mut s = vless_connect(
            Box::new(tcp_blk),
            &u1.uuid,
            &TargetAddr::Domain("secret.test".into(), echo.addr().port()),
            &VlessOptions::default(),
        )
        .await?;
        try_stream_echo(&mut s, b"secret").await
    }
    .await;
    assert!(r.is_err());
    assert!(socks.dialed_targets.lock().unwrap().is_empty());
    assert!(node.try_wait().unwrap().is_none());

    // Non-blocked target falls through to default_out (Socks5StubServer)
    assert_eq!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), b"via-default-socks")
            .await
            .unwrap(),
        b"via-default-socks"
    );
    assert_eq!(socks.dialed_targets.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn f12_t2_dns_route_action_with_domain_list_and_null_action_value() {
    let echo = TcpEchoServer::start().await.unwrap();
    let dns_sink = DnsUdpSink::start().await.unwrap();
    let panel = MockPanel::start("tok-f12-t2-6").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "21200006-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .routes(vec![
                json!({ "id": 1, "match": ["domain:null-dns.test"], "action": "dns", "action_value": null }),
                json!({
                    "id": 2,
                    "match": ["domain:custom-dns.test"],
                    "action": "dns",
                    "action_value": format!("127.0.0.1:{}", dns_sink.addr().port()),
                }),
            ])
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f12-t2-6"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut s = vless_connect(
        Box::new(tcp),
        &u1.uuid,
        &TargetAddr::Domain("custom-dns.test".into(), echo.addr().port()),
        &VlessOptions::default(),
    )
    .await
    .unwrap();
    assert_stream_echo(&mut s, b"via-custom-dns").await;
    assert!(
        dns_sink
            .queries
            .lock()
            .unwrap()
            .iter()
            .any(|q| q.qname.eq_ignore_ascii_case("custom-dns.test")),
        "expected DnsUdpSink to receive query for custom-dns.test"
    );

    // Exercise Rule 1 (domain:null-dns.test with action_value: null):
    // must handle safely without crashing or routing to Rule 2's dns_sink
    let tcp_null = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let null_res = async {
        let mut s_null = vless_connect(
            Box::new(tcp_null),
            &u1.uuid,
            &TargetAddr::Domain("null-dns.test".into(), echo.addr().port()),
            &VlessOptions::default(),
        )
        .await?;
        try_stream_echo(&mut s_null, b"via-null-dns").await
    }
    .await;
    let _ = null_res;
    assert!(
        !dns_sink
            .queries
            .lock()
            .unwrap()
            .iter()
            .any(|q| q.qname.eq_ignore_ascii_case("null-dns.test")),
        "null-dns.test must not hit custom-dns.test's DnsUdpSink"
    );
    assert!(!node.logs_snapshot().iter().any(|l| l.contains("panicked at")));
    assert!(node.try_wait().unwrap().is_none());
}

// ============================================================================
// F13: ss_udp.rs security & edge boundaries (6 tests)
// ============================================================================

#[tokio::test]
async fn f13_t2_ss2022_udp_stale_and_future_timestamp_rejected_before_session() {
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f13-t2-1").await.unwrap();
    let port = alloc_dual_port();
    let u1 = PanelUser::new(1, "21300001-0000-4000-8000-000000000001");
    let sk = ss2022_server_key("1700000000", 16);
    let uk = ss2022_user_key(&u1.uuid, 16);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("shadowsocks", port)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(sk.clone()))
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f13-t2-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let client = SsUdpClient::new(addr, "2022-blake3-aes-128-gcm", &uk, Some(&sk)).unwrap();
    let sid = client.client_session_id();
    let now = unix_secs();

    client
        .send_with_params(sid, 0, now.saturating_sub(60), &[], &udp_echo.addr().into(), &[b'S'; 128])
        .await
        .unwrap();
    assert!(client.recv_reply(Duration::from_millis(400)).await.is_err());

    client
        .send_with_params(sid, 1, now + 60, &[], &udp_echo.addr().into(), &[b'F'; 128])
        .await
        .unwrap();
    assert!(client.recv_reply(Duration::from_millis(400)).await.is_err());

    tokio::time::sleep(Duration::from_millis(1600)).await;
    assert_eq!(panel.total_pushed_for_uid(u1.id), [0, 0]);
    assert!(node.try_wait().unwrap().is_none());

    // Positive control on same node & client
    assert_eq!(
        client
            .echo_udp(&udp_echo.addr().into(), b"fresh-ts-ok", DEFAULT_IO_TIMEOUT)
            .await
            .unwrap(),
        b"fresh-ts-ok"
    );
}

#[tokio::test]
async fn f13_t2_ss2022_udp_corrupted_aead_tag_and_wrong_eih_rejected() {
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f13-t2-2").await.unwrap();
    let port = alloc_dual_port();
    let u1 = PanelUser::new(1, "21300002-0000-4000-8000-000000000001");
    let sk = ss2022_server_key("1700000000", 16);
    let uk = ss2022_user_key(&u1.uuid, 16);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("shadowsocks", port)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(sk.clone()))
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f13-t2-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let client = SsUdpClient::new(addr, "2022-blake3-aes-128-gcm", &uk, Some(&sk)).unwrap();
    let valid = client
        .encode_packet(
            client.client_session_id(),
            0,
            unix_secs(),
            &[],
            &udp_echo.addr().into(),
            &[b'Z'; 128],
        )
        .unwrap();

    // Corrupt AEAD tag (last byte)
    let mut bad_tag = valid.clone();
    let last = bad_tag.len() - 1;
    bad_tag[last] ^= 0x80;
    client.send_raw(&bad_tag).await.unwrap();
    assert!(client.recv_reply(Duration::from_millis(350)).await.is_err());

    // Corrupt EIH byte (offset 16..32)
    let mut bad_eih = valid.clone();
    bad_eih[16] ^= 0x01;
    client.send_raw(&bad_eih).await.unwrap();
    assert!(client.recv_reply(Duration::from_millis(350)).await.is_err());

    tokio::time::sleep(Duration::from_millis(1600)).await;
    assert_eq!(panel.total_pushed_for_uid(u1.id), [0, 0]);
    assert!(node.try_wait().unwrap().is_none());

    // Positive control: valid packet still echoes cleanly
    assert_eq!(
        client
            .echo_udp(&udp_echo.addr().into(), b"valid-after-corrupt", DEFAULT_IO_TIMEOUT)
            .await
            .unwrap(),
        b"valid-after-corrupt"
    );
}

#[tokio::test]
async fn f13_t2_ss_udp_bounded_lru_eviction_under_session_flood() {
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f13-t2-3").await.unwrap();
    let port = alloc_dual_port();
    let u1 = PanelUser::new(1, "21300003-0000-4000-8000-000000000001");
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
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f13-t2-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let rss_before = process_rss_bytes(node.pid()).unwrap_or(0);
    // 1. Establish sid = 1 and record its server-assigned session_id
    let victim = SsUdpClient::new(addr, "2022-blake3-aes-128-gcm", &uk, Some(&sk))
        .unwrap()
        .with_session_id(1);
    victim
        .send_with_params(1, 0, unix_secs(), &[], &udp_echo.addr().into(), b"init-s1")
        .await
        .unwrap();
    let reply1 = victim.recv_reply(DEFAULT_IO_TIMEOUT).await.unwrap();
    assert_eq!(reply1.payload, b"init-s1");
    let s1 = reply1.session_id;

    // 2. Flood > cap distinct sessions across multiple sockets with periodic reply confirmation
    let flooders: Vec<SsUdpClient> = (0..8)
        .map(|_| SsUdpClient::new(addr, "2022-blake3-aes-128-gcm", &uk, Some(&sk)).unwrap())
        .collect();
    let now = unix_secs();
    for sid in 2u64..=4300 {
        let flooder = &flooders[(sid as usize) % flooders.len()];
        let pkt = flooder
            .encode_packet(sid, 0, now, &[], &udp_echo.addr().into(), b"f")
            .unwrap();
        flooder.send_raw(&pkt).await.unwrap();
        if sid % 128 == 0 {
            for f in &flooders {
                while f.recv_reply(Duration::from_millis(1)).await.is_ok() {}
            }
        }
    }
    for (idx, f) in flooders.iter().enumerate() {
        let probe_sid = 5000u64 + idx as u64;
        f.send_with_params(probe_sid, 0, unix_secs(), &[], &udp_echo.addr().into(), b"sync")
            .await
            .unwrap();
        loop {
            let r = f.recv_reply(DEFAULT_IO_TIMEOUT).await.unwrap();
            if r.payload == b"sync" {
                break;
            }
        }
    }
    assert!(node.try_wait().unwrap().is_none());

    // 3. Re-send under sid = 1 (packet_id = 1) -> must be evicted & recreated with a new server session_id
    victim
        .send_with_params(
            1,
            1,
            unix_secs(),
            &[],
            &udp_echo.addr().into(),
            b"after-evict-s1",
        )
        .await
        .unwrap();
    let reply2 = victim.recv_reply(DEFAULT_IO_TIMEOUT).await.unwrap();
    assert_eq!(reply2.payload, b"after-evict-s1");
    assert_ne!(
        reply2.session_id, s1,
        "sid=1 must have been evicted by bounded LRU and recreated with a distinct server session_id"
    );

    let rss_after = process_rss_bytes(node.pid()).unwrap_or(0);
    assert!(
        rss_after < rss_before + 64 * 1024 * 1024,
        "session flood RSS grew unbounded: before={rss_before}, after={rss_after}"
    );

    // Fresh valid client echoes cleanly after LRU eviction
    let clean = SsUdpClient::new(addr, "2022-blake3-aes-128-gcm", &uk, Some(&sk)).unwrap();
    assert_eq!(
        clean
            .echo_udp(&udp_echo.addr().into(), b"post-flood-ok", DEFAULT_IO_TIMEOUT)
            .await
            .unwrap(),
        b"post-flood-ok"
    );
}

#[tokio::test]
async fn f13_t2_ss_udp_unreachable_send_to_error_deletes_session_no_bill() {
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f13-t2-4").await.unwrap();
    let port = alloc_dual_port();
    let u1 = PanelUser::new(1, "21300004-0000-4000-8000-000000000001");
    let sk = ss2022_server_key("1700000000", 16);
    let uk = ss2022_user_key(&u1.uuid, 16);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("shadowsocks", port)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(sk.clone()))
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f13-t2-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let client = SsUdpClient::new(addr, "2022-blake3-aes-128-gcm", &uk, Some(&sk)).unwrap();
    // Target 0.0.0.0:0 so OS send_to fails deterministically on both Windows and Linux
    let bad_target = TargetAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
    client.send_to(&bad_target, &[b'E'; 256]).await.unwrap();
    assert!(client.recv_reply(Duration::from_millis(350)).await.is_err());

    tokio::time::sleep(Duration::from_millis(1600)).await;
    assert_eq!(
        panel.total_pushed_for_uid(u1.id),
        [0, 0],
        "failed send_to must delete session and bill 0 bytes"
    );
    assert!(node.try_wait().unwrap().is_none());

    // Same client socket recovers cleanly on valid UdpEchoServer target
    assert_eq!(
        client
            .echo_udp(&udp_echo.addr().into(), b"recover-after-send-err", DEFAULT_IO_TIMEOUT)
            .await
            .unwrap(),
        b"recover-after-send-err"
    );
}

#[tokio::test]
async fn f13_t2_legacy_aead_udp_nat_port_change_does_not_hijack_other_user() {
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f13-t2-5").await.unwrap();
    let port = alloc_dual_port();
    let u1 = PanelUser::new(1, "21300005-0000-4000-8000-000000000001");
    let u2 = PanelUser::new(2, "21300005-0000-4000-8000-000000000002");
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("shadowsocks", port)
            .cipher("chacha20-ietf-poly1305")
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone(), u2.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f13-t2-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let mut c1 = SsUdpClient::new(addr, "chacha20-ietf-poly1305", &u1.uuid, None).unwrap();
    let c2 = SsUdpClient::new(addr, "chacha20-ietf-poly1305", &u2.uuid, None).unwrap();

    assert_eq!(
        c1.echo_udp(&udp_echo.addr().into(), b"u1-portA", DEFAULT_IO_TIMEOUT)
            .await
            .unwrap(),
        b"u1-portA"
    );
    assert_eq!(
        c2.echo_udp(&udp_echo.addr().into(), b"u2-portB", DEFAULT_IO_TIMEOUT)
            .await
            .unwrap(),
        b"u2-portB"
    );

    // Rotate u1's NAT source port
    let old_port = c1.local_addr().unwrap().port();
    c1.reset_socket().unwrap();
    assert_ne!(c1.local_addr().unwrap().port(), old_port);

    assert_eq!(
        c1.echo_udp(&udp_echo.addr().into(), b"u1-portC", DEFAULT_IO_TIMEOUT)
            .await
            .unwrap(),
        b"u1-portC"
    );
    assert_eq!(
        c2.echo_udp(&udp_echo.addr().into(), b"u2-still", DEFAULT_IO_TIMEOUT)
            .await
            .unwrap(),
        b"u2-still"
    );

    assert_eq!(
        wait_for_pushed_at_least(&panel, u1.id, 16, Duration::from_secs(5)).await,
        [16, 16]
    );
    assert_eq!(
        wait_for_pushed_at_least(&panel, u2.id, 16, Duration::from_secs(5)).await,
        [16, 16]
    );
}

#[tokio::test]
async fn f13_t2_ss_udp_multi_worker_concurrent_throughput() {
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f13-t2-6").await.unwrap();
    let port = alloc_dual_port();
    let u1 = PanelUser::new(1, "21300006-0000-4000-8000-000000000001");
    let sk = ss2022_server_key("1700000000", 16);
    let uk = ss2022_user_key(&u1.uuid, 16);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("shadowsocks", port)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(sk.clone()))
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f13-t2-6"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let target: TargetAddr = udp_echo.addr().into();
    let mut tasks = Vec::new();
    for worker_idx in 0..16u8 {
        let uk = uk.clone();
        let sk = sk.clone();
        let target = target.clone();
        tasks.push(tokio::spawn(async move {
            let client =
                SsUdpClient::new(addr, "2022-blake3-aes-128-gcm", &uk, Some(&sk)).unwrap();
            for seq in 0..20u8 {
                let mut msg = vec![worker_idx; 128];
                msg[1] = seq;
                let got = client
                    .echo_udp(&target, &msg, Duration::from_secs(8))
                    .await
                    .unwrap();
                assert_eq!(got, msg);
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }

    let pushed = wait_for_pushed_at_least(&panel, u1.id, 16 * 20 * 128, Duration::from_secs(5)).await;
    assert_eq!(pushed, [16 * 20 * 128, 16 * 20 * 128]);
}

// ============================================================================
// F14: Rate limit boundary conditions (5 tests)
// ============================================================================

#[tokio::test]
async fn f14_t2_rate_limit_zero_initial_unthrottled_burst() {
    let echo = TcpEchoServer::start().await.unwrap();
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f14-t2-1").await.unwrap();
    let p_tcp = alloc_tcp_port();
    let p_udp = alloc_dual_port();
    let u1 = PanelUser::new(1, "21400001-0000-4000-8000-000000000001").with_speed_limit(1);
    let sk = ss2022_server_key("1700000000", 16);
    let uk = ss2022_user_key(&u1.uuid, 16);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(1, V2ConfigBuilder::new("vless", p_tcp).build());
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("shadowsocks", p_udp)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(sk.clone()))
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f14-t2-1"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f14-t2-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let a_tcp: SocketAddr = format!("127.0.0.1:{p_tcp}").parse().unwrap();
    let a_udp: SocketAddr = format!("127.0.0.1:{p_udp}").parse().unwrap();
    node.wait_for_port_open(a_tcp, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(a_udp, Duration::from_secs(10)).await.unwrap();

    let t_tcp = Instant::now();
    vless_bulk_echo(a_tcp, &u1.uuid, echo.addr(), &vec![0x1au8; 256 * 1024])
        .await
        .unwrap();
    assert!(
        t_tcp.elapsed() >= Duration::from_millis(1000),
        "TCP 256 KB burst at 1 Mbps took {:?} (< 1.0s)",
        t_tcp.elapsed()
    );

    let client = SsUdpClient::new(a_udp, "2022-blake3-aes-128-gcm", &uk, Some(&sk)).unwrap();
    let dg = vec![0x1bu8; 1024];
    let t_udp = Instant::now();
    for _ in 0..220 {
        client
            .echo_udp(&udp_echo.addr().into(), &dg, Duration::from_secs(8))
            .await
            .unwrap();
    }
    assert!(
        t_udp.elapsed() >= Duration::from_millis(1000),
        "UDP 220 KB burst at 1 Mbps took {:?} (< 1.0s)",
        t_udp.elapsed()
    );
}

#[tokio::test]
async fn f14_t2_rate_limit_dynamic_update_applies_to_new_and_existing_users() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f14-t2-2").await.unwrap();
    let port = alloc_tcp_port();
    let u1_fast = PanelUser::new(1, "21400002-0000-4000-8000-000000000001").with_speed_limit(0);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1_fast.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f14-t2-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let payload = vec![0x2au8; 256 * 1024];
    let t0 = Instant::now();
    vless_bulk_echo(addr, &u1_fast.uuid, echo.addr(), &payload)
        .await
        .unwrap();
    assert!(t0.elapsed() < Duration::from_millis(1000));

    let base_reqs = panel.requests_snapshot().len();
    panel.set_users(1, Some("v2node"), vec![u1_fast.with_speed_limit(1)]);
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

    let t1 = Instant::now();
    vless_bulk_echo(addr, "21400002-0000-4000-8000-000000000001", echo.addr(), &payload)
        .await
        .unwrap();
    assert!(
        t1.elapsed() >= Duration::from_millis(1100),
        "updated 1 Mbps limit should throttle 256 KB to >= 1.1s, got {:?}",
        t1.elapsed()
    );
}

#[tokio::test]
async fn f14_t2_rate_limit_multiple_concurrent_users_isolated() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f14-t2-3").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "21400003-0000-4000-8000-000000000001").with_speed_limit(1);
    let u2 = PanelUser::new(2, "21400003-0000-4000-8000-000000000002").with_speed_limit(0);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), vec![u1.clone(), u2.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f14-t2-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let payload = vec![0x3au8; 512 * 1024];
    let echo_addr = echo.addr();
    let p1 = payload.clone();
    let p2 = payload;
    let f1 = async {
        let t = Instant::now();
        vless_bulk_echo(addr, &u1.uuid, echo_addr, &p1).await.unwrap();
        Ok::<_, anyhow::Error>(t.elapsed())
    };
    let f2 = async {
        let t = Instant::now();
        vless_bulk_echo(addr, &u2.uuid, echo_addr, &p2).await.unwrap();
        Ok::<_, anyhow::Error>(t.elapsed())
    };
    let (d1, d2) = tokio::try_join!(f1, f2).unwrap();
    assert!(d1 >= Duration::from_millis(2200), "u1 1 Mbps took {d1:?}");
    assert!(d2 < Duration::from_millis(1200), "u2 unlimited took {d2:?}");
}

#[tokio::test]
async fn f14_t2_hysteria2_up_down_mbps_and_ignore_client_bandwidth_interaction() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f14-t2-4").await.unwrap();
    let port = alloc_udp_port();
    let u1 = PanelUser::new(1, "21400004-0000-4000-8000-000000000001").with_speed_limit(1);
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, _, _) = write_self_signed_tls_settings(&ws, "f14_t2_4", "hy2bw.e2e.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("hysteria2", port)
            .tls(1, tls_settings)
            .bandwidth(2, 2)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f14-t2-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    let hy2 = {
        let mut client = None;
        for _ in 0..30 {
            if let Ok((c, 233)) =
                Hysteria2Client::connect(addr, "hy2bw.e2e.test", &u1.uuid, None).await
            {
                client = Some(c);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        client.expect("hy2 connect")
    };
    let stream = hy2.open_tcp(&echo.addr().into()).await.unwrap();
    let payload = vec![0x4au8; 384 * 1024];
    let mut out = vec![0u8; payload.len()];
    let p_clone = payload.clone();
    let (mut rd, mut wr) = tokio::io::split(stream);
    let t0 = Instant::now();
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
    let elapsed = t0.elapsed();
    assert!(elapsed >= Duration::from_millis(1800), "took {elapsed:?}");
    assert!(node.try_wait().unwrap().is_none());
}

#[tokio::test]
async fn f14_t2_rate_limit_small_mtu_packets_accumulate_accurately() {
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f14-t2-5").await.unwrap();
    let port = alloc_dual_port();
    let u1 = PanelUser::new(1, "21400005-0000-4000-8000-000000000001").with_speed_limit(1);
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
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f14-t2-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let client = SsUdpClient::new(addr, "2022-blake3-aes-128-gcm", &uk, Some(&sk)).unwrap();
    let small = vec![0x5au8; 128];
    let t0 = Instant::now();
    for _ in 0..1600 {
        client
            .echo_udp(&udp_echo.addr().into(), &small, Duration::from_secs(8))
            .await
            .unwrap();
    }
    let elapsed = t0.elapsed();
    assert!(
        elapsed >= Duration::from_millis(900),
        "1600 x 128B (204.8 KB) at 1 Mbps must accumulate without underflow, took {elapsed:?}"
    );
}

// ============================================================================
// F15: PayloadMeter boundary & recovery cases (6 tests)
// ============================================================================

#[tokio::test]
async fn f15_t2_payload_meter_xudp_and_ss_udp_net_payload_only() {
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f15-t2-1").await.unwrap();
    let p_ss = alloc_dual_port();
    let p_tuic = alloc_udp_port();
    let u1 = PanelUser::new(1, "21500001-0000-4000-8000-000000000001");
    let u2 = PanelUser::new(2, "21500001-0000-4000-8000-000000000002");
    let sk = ss2022_server_key("1700000000", 16);
    let uk = ss2022_user_key(&u1.uuid, 16);
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, _, _) = write_self_signed_tls_settings(&ws, "f15_t2_1", "tuicpm.e2e.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("shadowsocks", p_ss)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(sk.clone()))
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("tuic", p_tuic)
            .tls(1, tls_settings)
            .congestion_control("bbr")
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u2.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f15-t2-1"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f15-t2-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let a_ss: SocketAddr = format!("127.0.0.1:{p_ss}").parse().unwrap();
    let a_tuic: SocketAddr = format!("127.0.0.1:{p_tuic}").parse().unwrap();
    node.wait_for_port_open(a_ss, Duration::from_secs(10)).await.unwrap();

    // SS-2022 UDP: 16 x 256B payload WITH 256B SIP022 padding per packet
    let ss_client = SsUdpClient::new(a_ss, "2022-blake3-aes-128-gcm", &uk, Some(&sk)).unwrap();
    let sid = ss_client.client_session_id();
    let pad_256 = vec![0xaau8; 256];
    let net_256 = vec![0x6bu8; 256];
    let now = unix_secs();
    for pid in 0..16u64 {
        ss_client
            .send_with_params(sid, pid, now, &pad_256, &udp_echo.addr().into(), &net_256)
            .await
            .unwrap();
        let reply = ss_client.recv_reply(DEFAULT_IO_TIMEOUT).await.unwrap();
        assert_eq!(reply.payload, net_256);
    }

    // TUIC UDP: 16 x 256B payload
    let tuic = {
        let mut client = None;
        for _ in 0..30 {
            if let Ok(c) =
                TuicClient::connect(a_tuic, "tuicpm.e2e.test", &u2.uuid, &u2.uuid, false).await
            {
                client = Some(c);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        client.expect("tuic connect")
    };
    for pid in 0..16u16 {
        let pkt = encode_tuic_packet(1, pid, 1, 0, &udp_echo.addr().into(), &net_256).unwrap();
        tuic.conn.send_datagram(pkt.into()).unwrap();
        let (_, _, _, _, r) = tuic.recv_udp_packet().await.unwrap();
        assert_eq!(r, net_256);
    }

    assert_eq!(
        wait_for_pushed_at_least(&panel, u1.id, 4096, Duration::from_secs(5)).await,
        [4096, 4096],
        "SS-2022 UDP padding must be excluded from PayloadMeter billing"
    );
    let p_u2 = wait_for_pushed_at_least(&panel, u2.id, 4096, Duration::from_secs(5)).await;
    assert!(
        p_u2[0] >= 4096 && p_u2[0] < 4400 && p_u2[1] >= 4096 && p_u2[1] < 4400,
        "TUIC UDP net payload expected ~4096, got {p_u2:?}"
    );
}

#[tokio::test]
async fn f15_t2_payload_meter_consecutive_push_failures_then_recovery() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f15-t2-2").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "21500002-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f15-t2-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let base_reqs = panel.requests_snapshot().len();
    panel.inject_fault(EndpointKind::Push, PanelFault::Http500("f1".into()));
    panel.inject_fault(EndpointKind::Push, PanelFault::Http400("f2".into()));
    panel.inject_fault(EndpointKind::Push, PanelFault::CloseConnection);

    for i in 0..3 {
        assert_eq!(
            vless_tcp_echo(addr, &u1.uuid, echo.addr(), &vec![0x70 + i; 2048])
                .await
                .unwrap()
                .len(),
            2048
        );
        tokio::time::sleep(Duration::from_millis(1100)).await;
    }

    // Wait for at least 3 failed pushes + 1 successful push reconciling 6144 bytes
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        if panel.total_pushed_for_uid(u1.id) == [6144, 6144] {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "expected 6144 bytes reconciled after 3 consecutive push faults, got {:?}, reqs={:?}",
                panel.total_pushed_for_uid(u1.id),
                &panel.requests_snapshot()[base_reqs..]
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn f15_t2_payload_meter_zero_traffic_user_not_spammed_to_push() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f15-t2-3").await.unwrap();
    let port = alloc_tcp_port();
    let users: Vec<PanelUser> = (1..=5u64)
        .map(|i| PanelUser::new(i, format!("21500003-0000-4000-8000-00000000000{i}")))
        .collect();
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), users.clone());
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f15-t2-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    assert_eq!(
        vless_tcp_echo(addr, &users[0].uuid, echo.addr(), &vec![0x71u8; 4096])
            .await
            .unwrap()
            .len(),
        4096
    );
    assert_eq!(
        wait_for_pushed_at_least(&panel, 1, 4096, Duration::from_secs(5)).await,
        [4096, 4096]
    );
    for uid in 2..=5u64 {
        assert_eq!(panel.total_pushed_for_uid(uid), [0, 0]);
        assert!(
            !panel.pushes_snapshot().iter().any(|p| p.deltas.contains_key(&uid)),
            "zero-traffic user {uid} should not appear in /push deltas"
        );
    }
}

#[tokio::test]
async fn f15_t2_payload_meter_empty_200_kick_flushes_all_active_users() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f15-t2-4").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "21500004-0000-4000-8000-000000000001");
    let u2 = PanelUser::new(2, "21500004-0000-4000-8000-000000000002");
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .intervals(json!(30), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone(), u2.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f15-t2-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    assert_eq!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), &vec![0x81u8; 2048])
            .await
            .unwrap()
            .len(),
        2048
    );
    assert_eq!(
        vless_tcp_echo(addr, &u2.uuid, echo.addr(), &vec![0x82u8; 3072])
            .await
            .unwrap()
            .len(),
        3072
    );

    let base_pushes = panel.pushes_snapshot().len();
    panel.set_users(1, Some("v2node"), vec![]); // empty HTTP 200 kick

    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    loop {
        if panel.pushes_snapshot().len() > base_pushes
            && panel.total_pushed_for_uid(u1.id) == [2048, 2048]
            && panel.total_pushed_for_uid(u2.id) == [3072, 3072]
        {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("empty 200 kick did not flush u1 & u2 traffic");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    assert!(vless_tcp_echo(addr, &u1.uuid, echo.addr(), b"kicked").await.is_err());
    assert!(vless_tcp_echo(addr, &u2.uuid, echo.addr(), b"kicked").await.is_err());
    assert!(node.try_wait().unwrap().is_none());
}

#[tokio::test]
async fn f15_t2_payload_meter_half_closed_and_aborted_stream_counts_transferred_bytes() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f15-t2-5").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "21500005-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, ca_pem, _) = write_self_signed_tls_settings(&ws, "f15_t2_5", "abort.e2e.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .tls(1, tls_settings)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f15-t2-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls = wrap_tls(Box::new(tcp), "abort.e2e.test", Some(&ca_pem), &[b"http/1.1"], None)
        .await
        .unwrap();
    let mut s = vless_connect(tls, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    assert_stream_echo(&mut s, &vec![0x91u8; 4096]).await;
    drop(s); // abrupt drop without TLS close_notify

    assert_eq!(
        wait_for_pushed_at_least(&panel, u1.id, 4096, Duration::from_secs(5)).await,
        [4096, 4096]
    );
}

#[tokio::test]
async fn f15_t2_payload_meter_config_reload_port_change_flushes_pending_traffic() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f15-t2-6").await.unwrap();
    let port1 = alloc_tcp_port();
    let port2 = alloc_tcp_port();
    let u1 = PanelUser::new(1, "21500006-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port1)
            .intervals(json!(60), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f15-t2-6"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr1: SocketAddr = format!("127.0.0.1:{port1}").parse().unwrap();
    node.wait_for_port_open(addr1, Duration::from_secs(10)).await.unwrap();

    assert_eq!(
        vless_tcp_echo(addr1, &u1.uuid, echo.addr(), &vec![0x99u8; 4096])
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

    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    loop {
        if panel.pushes_snapshot().len() > base_pushes
            && panel.total_pushed_for_uid(u1.id) == [4096, 4096]
        {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("port-change reload did not flush pending 4096B traffic");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// ============================================================================
// F16: device_limit boundaries (5 tests)
// ============================================================================

#[tokio::test]
async fn f16_t2_device_limit_zero_means_unlimited_many_ips() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f16-t2-1").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "21600001-0000-4000-8000-000000000001").with_device_limit(0);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network_settings(json!({ "acceptProxyProtocol": true }))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f16-t2-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    for last_octet in 1..=10u8 {
        let msg = format!("unlimited-{last_octet}");
        let got = vless_via_proxy_v1_v4(
            addr,
            [198, 51, 100, last_octet],
            &u1.uuid,
            echo.addr(),
            msg.as_bytes(),
        )
        .await
        .unwrap();
        assert_eq!(got, msg.as_bytes());
    }
}

#[tokio::test]
async fn f16_t2_device_limit_alivelist_already_at_cap_blocks_new_ip() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f16-t2-2").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "21600002-0000-4000-8000-000000000001").with_device_limit(2);
    let u2 = PanelUser::new(2, "21600002-0000-4000-8000-000000000002").with_device_limit(2);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network_settings(json!({ "acceptProxyProtocol": true }))
            .intervals(json!(30), json!(30))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone(), u2.clone()]);
    panel.set_alivelist(1, Some("v2node"), BTreeMap::from([(u1.id, 2)]));
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f16-t2-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    panel
        .wait_for_requests(
            |reqs| reqs.iter().any(|r| r.path == "/api/v1/server/UniProxy/alivelist"),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    assert!(
        vless_via_proxy_v1_v4(addr, [198, 51, 100, 99], &u1.uuid, echo.addr(), b"at-cap")
            .await
            .is_err(),
        "u1 with alivelist=2 and device_limit=2 must reject new IP immediately"
    );
    assert!(node.try_wait().unwrap().is_none());

    // Positive control on same node: u2 not in alivelist succeeds
    assert_eq!(
        vless_via_proxy_v1_v4(addr, [198, 51, 100, 99], &u2.uuid, echo.addr(), b"u2-ok")
            .await
            .unwrap(),
        b"u2-ok"
    );
}

#[tokio::test]
async fn f16_t2_device_limit_same_ip_reconnect_does_not_double_count() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f16-t2-3").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "21600003-0000-4000-8000-000000000001").with_device_limit(1);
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
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f16-t2-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    for i in 0..5 {
        let msg = format!("same-ip-{i}");
        assert_eq!(
            vless_via_proxy_v1_v4(addr, [198, 51, 100, 5], &u1.uuid, echo.addr(), msg.as_bytes())
                .await
                .unwrap(),
            msg.as_bytes()
        );
    }
    assert!(
        vless_via_proxy_v1_v4(addr, [198, 51, 100, 6], &u1.uuid, echo.addr(), b"diff-ip")
            .await
            .is_err()
    );
    assert!(node.try_wait().unwrap().is_none());
}

#[tokio::test]
async fn f16_t2_device_limit_ipv6_and_ipv4_distinct_ips_counted() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f16-t2-4").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "21600004-0000-4000-8000-000000000001").with_device_limit(1);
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
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f16-t2-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    assert_eq!(
        vless_via_proxy_v1_v4(addr, [198, 51, 100, 1], &u1.uuid, echo.addr(), b"v4-ok")
            .await
            .unwrap(),
        b"v4-ok"
    );
    let v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    assert!(
        vless_via_proxy_v1_v6(addr, v6, &u1.uuid, echo.addr(), b"v6-deny")
            .await
            .is_err(),
        "IPv6 address must be counted as distinct IP from IPv4 under device_limit=1"
    );
    assert!(node.try_wait().unwrap().is_none());
    assert_eq!(
        vless_via_proxy_v1_v4(addr, [198, 51, 100, 1], &u1.uuid, echo.addr(), b"v4-still")
            .await
            .unwrap(),
        b"v4-still"
    );
}

#[tokio::test]
async fn f16_t2_device_limit_udp_ss2022_enforces_ip_cap() {
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f16-t2-5").await.unwrap();
    let port = alloc_dual_port();
    let u1 = PanelUser::new(1, "21600005-0001-4000-8000-000000000001").with_device_limit(1);
    let u2 = PanelUser::new(2, "21600005-0002-4000-8000-000000000002").with_device_limit(2);
    let sk = ss2022_server_key("1700000000", 16);
    let uk1 = ss2022_user_key(&u1.uuid, 16);
    let uk2 = ss2022_user_key(&u2.uuid, 16);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("shadowsocks", port)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(sk.clone()))
            .intervals(json!(1), json!(30))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone(), u2.clone()]);
    panel.set_alivelist(1, Some("v2node"), BTreeMap::from([(u1.id, 1)]));
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f16-t2-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    panel
        .wait_for_requests(
            |reqs| reqs.iter().any(|r| r.path == "/api/v1/server/UniProxy/alivelist"),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    let c1 = SsUdpClient::new(addr, "2022-blake3-aes-128-gcm", &uk1, Some(&sk)).unwrap();
    c1.send_to(&udp_echo.addr().into(), &[b'D'; 128])
        .await
        .unwrap();
    assert!(c1.recv_reply(Duration::from_millis(450)).await.is_err());

    tokio::time::sleep(Duration::from_millis(1600)).await;
    assert_eq!(panel.total_pushed_for_uid(u1.id), [0, 0]);
    assert!(node.try_wait().unwrap().is_none());

    // Positive control: u2 not at cap echoes cleanly
    let c2 = SsUdpClient::new(addr, "2022-blake3-aes-128-gcm", &uk2, Some(&sk)).unwrap();
    assert_eq!(
        c2.echo_udp(&udp_echo.addr().into(), b"u2-udp-ok", DEFAULT_IO_TIMEOUT)
            .await
            .unwrap(),
        b"u2-udp-ok"
    );
}

// ============================================================================
// F17: Hot reload boundaries & rollback (5 tests)
// ============================================================================

#[tokio::test]
async fn f17_t2_hot_reload_listen_port_change_rebinds_cleanly() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f17-t2-1").await.unwrap();
    let port1 = alloc_tcp_port();
    let port2 = alloc_tcp_port();
    let u1 = PanelUser::new(1, "21700001-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port1)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f17-t2-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr1: SocketAddr = format!("127.0.0.1:{port1}").parse().unwrap();
    node.wait_for_port_open(addr1, Duration::from_secs(10)).await.unwrap();
    assert_eq!(
        vless_tcp_echo(addr1, &u1.uuid, echo.addr(), b"p1-ok")
            .await
            .unwrap(),
        b"p1-ok"
    );

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port2)
            .intervals(json!(1), json!(1))
            .build(),
    );
    let addr2: SocketAddr = format!("127.0.0.1:{port2}").parse().unwrap();
    node.wait_for_port_open(addr2, Duration::from_secs(10)).await.unwrap();

    assert_eq!(
        vless_tcp_echo(addr2, &u1.uuid, echo.addr(), b"p2-ok")
            .await
            .unwrap(),
        b"p2-ok"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        TcpStream::connect(addr1).await.is_err()
            || vless_tcp_echo(addr1, &u1.uuid, echo.addr(), b"p1-dead")
                .await
                .is_err(),
        "old port1 should stop serving after rebind to port2"
    );
}

#[tokio::test]
async fn f17_t2_hot_reload_transport_change_tcp_to_ws_rebinds_cleanly() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f17-t2-2").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "21700002-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("tcp")
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f17-t2-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();
    assert_eq!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), b"before-ws")
            .await
            .unwrap(),
        b"before-ws"
    );

    let base_reqs = panel.requests_snapshot().len();
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("ws")
            .network_settings(json!({ "path": "/ws-rebind", "host": "rebind.e2e.test" }))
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
    tokio::time::sleep(Duration::from_millis(400)).await;

    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let ws_s = connect_ws(Box::new(tcp), "rebind.e2e.test", "/ws-rebind", &[])
        .await
        .unwrap();
    let mut s = vless_connect(ws_s, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    assert_stream_echo(&mut s, b"after-ws-rebind").await;

    assert!(vless_tcp_echo(addr, &u1.uuid, echo.addr(), b"raw-tcp-dead").await.is_err());
    assert!(node.try_wait().unwrap().is_none());
}

#[tokio::test]
async fn f17_t2_hot_reload_invalid_tls_cert_rolls_back_without_dropping_stream() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f17-t2-3").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "21700003-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_a, ca_a, der_a) = write_self_signed_tls_settings(&ws, "f17_t2_3_a", "rb.e2e.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("ws")
            .network_settings(json!({ "path": "/ws-rb", "host": "rb.e2e.test" }))
            .tls(1, tls_a)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f17-t2-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls = wrap_tls(Box::new(tcp), "rb.e2e.test", Some(&ca_a), &[b"http/1.1"], None)
        .await
        .unwrap();
    let ws_s = connect_ws(tls, "rb.e2e.test", "/ws-rb", &[]).await.unwrap();
    let mut active = vless_connect(ws_s, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    assert_stream_echo(&mut active, b"before-bad-cert").await;

    let base_reqs = panel.requests_snapshot().len();
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("ws")
            .network_settings(json!({ "path": "/ws-rb", "host": "rb.e2e.test" }))
            .tls(
                1,
                json!({
                    "cert_mode": "file",
                    "cert_file": ws.root().join("nonexistent.cer"),
                    "key_file": ws.root().join("nonexistent.key"),
                    "server_name": "rb.e2e.test",
                }),
            )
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
    tokio::time::sleep(Duration::from_millis(350)).await;

    assert!(node.try_wait().unwrap().is_none());
    assert_stream_echo(&mut active, b"after-bad-cert").await;
    assert_eq!(tls_peer_leaf_der(addr, "rb.e2e.test").await.unwrap(), der_a);
}

#[tokio::test]
async fn f17_t2_hot_reload_multiple_rapid_rotations_zero_drop() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f17-t2-4").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "21700004-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_0, ca_0, _) = write_self_signed_tls_settings(&ws, "f17_t2_4_0", "rapid.e2e.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("ws")
            .network_settings(json!({ "path": "/ws-rapid", "host": "rapid.e2e.test" }))
            .tls(1, tls_0)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f17-t2-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls = wrap_tls(Box::new(tcp), "rapid.e2e.test", Some(&ca_0), &[b"http/1.1"], None)
        .await
        .unwrap();
    let ws_s = connect_ws(tls, "rapid.e2e.test", "/ws-rapid", &[])
        .await
        .unwrap();
    let mut active = vless_connect(ws_s, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();

    let mut latest_der = Vec::new();
    for rot in 1..=3 {
        let (tls_r, _, der_r) =
            write_self_signed_tls_settings(&ws, &format!("f17_t2_4_{rot}"), "rapid.e2e.test");
        latest_der = der_r;
        let base_reqs = panel.requests_snapshot().len();
        panel.set_v2_config(
            1,
            V2ConfigBuilder::new("vless", port)
                .network("ws")
                .network_settings(json!({ "path": "/ws-rapid", "host": "rapid.e2e.test" }))
                .tls(1, tls_r)
                .routes(vec![json!({
                    "id": rot,
                    "match": [format!("domain:rot-{rot}.test")],
                    "action": "block",
                    "action_value": null,
                })])
                .intervals(json!(1), json!(1))
                .build(),
        );
        panel.set_users(
            1,
            Some("v2node"),
            vec![
                u1.clone(),
                PanelUser::new(10 + rot, format!("21700004-0000-4000-8000-00000000001{rot}")),
            ],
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
        tokio::time::sleep(Duration::from_millis(400)).await;
        for chunk in 0..3 {
            let msg = format!("rapid-rot-{rot}-chunk-{chunk}");
            assert_stream_echo(&mut active, msg.as_bytes()).await;
        }
    }
    assert_stream_echo(&mut active, b"rapid-final-10").await;
    assert_eq!(tls_peer_leaf_der(addr, "rapid.e2e.test").await.unwrap(), latest_der);
}

#[tokio::test]
async fn f17_t2_hot_reload_304_unchanged_causes_zero_rebind_or_drop() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f17-t2-5").await.unwrap();
    let p_ws = alloc_tcp_port();
    let p_hy2 = alloc_udp_port();
    let u1 = PanelUser::new(1, "21700005-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_ws, ca_ws, _) = write_self_signed_tls_settings(&ws, "f17_t2_5_ws", "ws304.e2e.test");
    let (tls_hy, _, _) = write_self_signed_tls_settings(&ws, "f17_t2_5_hy", "hy304.e2e.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", p_ws)
            .network("ws")
            .network_settings(json!({ "path": "/ws304", "host": "ws304.e2e.test" }))
            .tls(1, tls_ws)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("hysteria2", p_hy2)
            .tls(1, tls_hy)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f17-t2-5"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f17-t2-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let a_ws: SocketAddr = format!("127.0.0.1:{p_ws}").parse().unwrap();
    let a_hy: SocketAddr = format!("127.0.0.1:{p_hy2}").parse().unwrap();
    node.wait_for_port_open(a_ws, Duration::from_secs(10)).await.unwrap();

    let tcp = tcp_connect_timeout(a_ws, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls = wrap_tls(Box::new(tcp), "ws304.e2e.test", Some(&ca_ws), &[b"http/1.1"], None)
        .await
        .unwrap();
    let ws_s = connect_ws(tls, "ws304.e2e.test", "/ws304", &[]).await.unwrap();
    let mut active_ws = vless_connect(ws_s, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();

    let hy2 = {
        let mut client = None;
        for _ in 0..30 {
            if let Ok((c, 233)) =
                Hysteria2Client::connect(a_hy, "hy304.e2e.test", &u1.uuid, None).await
            {
                client = Some(c);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        client.expect("hy2 connect")
    };
    let mut active_hy = hy2.open_tcp(&echo.addr().into()).await.unwrap();

    assert_stream_echo(&mut active_ws, b"ws-304-before").await;
    assert_stream_echo(&mut active_hy, b"hy-304-before").await;

    let base_reqs = panel.requests_snapshot().len();
    panel
        .wait_for_requests(
            |reqs| {
                let tail = &reqs[base_reqs..];
                tail.iter()
                    .filter(|r| r.path == "/api/v2/server/config" && r.status_returned == 304)
                    .count()
                    >= 3
                    && tail
                        .iter()
                        .filter(|r| {
                            r.path == "/api/v1/server/UniProxy/user" && r.status_returned == 304
                        })
                        .count()
                        >= 3
            },
            Duration::from_secs(8),
        )
        .await
        .unwrap();

    assert_stream_echo(&mut active_ws, b"ws-304-after").await;
    assert_stream_echo(&mut active_hy, b"hy-304-after").await;
}
