use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::process::Command;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL_NOPAD;
use e2e_tests::clients::protocols::{
    Hysteria2Client, TuicClient, VlessOptions, VmessCipher, anytls_connect, ss_tcp_connect,
    trojan_connect, vless_connect, vmess_aead_connect,
};
use e2e_tests::clients::proxy_proto::encode_v1_tcp4;
use e2e_tests::clients::ss_udp::SsUdpClient;
use e2e_tests::clients::transports::{
    RealityParams, XhttpClientConfig, connect_reality, connect_ws, connect_xhttp_stream, wrap_tls,
};
use e2e_tests::clients::{
    BoxStream, DEFAULT_IO_TIMEOUT, TargetAddr, build_tls_config, tcp_connect_timeout,
};
use e2e_tests::fixtures::{
    PanelUser, V2ConfigBuilder, build_minimal_geodat_sites, generate_reality_keypair,
    ss2022_server_key, ss2022_user_key, vless_tcp_echo,
};
use e2e_tests::mock_dns_acme::{
    CloudflareCredentials, DnsProviderKind, MockAcmeServer, MockAliyunDnsServer,
    MockCloudflareServer, MockDnsStore, MockDohServer, MockTencentDnsServer,
};
use e2e_tests::mock_panel::{EndpointKind, MockPanel, PanelFault};
use e2e_tests::mock_upstream::{
    DnsUdpSink, HttpSniProbeServer, Socks5StubServer, TcpEchoServer, UdpEchoServer,
};
use e2e_tests::node_runner::{
    InstallSha256Mode, NodeConfigBuilder, NodeProcess, NodeSpec, find_bash_exe, resolve_node_bin,
    run_cli, run_install_sh_sandboxed,
};
use e2e_tests::{TempWorkspace, alloc_dual_port, alloc_tcp_port, alloc_udp_port, repo_root};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::task::JoinSet;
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

async fn wait_for_node_pushed_at_least(
    panel: &MockPanel,
    node_id: i64,
    node_type: Option<&str>,
    uid: u64,
    min_up_down: i64,
    timeout: Duration,
) -> [i64; 2] {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let tot = panel.total_pushed_for_node(node_id, node_type, uid);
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
        .map_err(|_| anyhow::anyhow!("tls handshake timeout"))??;
    let certs = tls
        .get_ref()
        .1
        .peer_certificates()
        .ok_or_else(|| anyhow::anyhow!("missing peer certs"))?;
    Ok(certs[0].as_ref().to_vec())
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
    addr: SocketAddr,
    sni: &str,
    uuid: &str,
    zero_rtt: bool,
) -> TuicClient {
    for _ in 0..35 {
        if let Ok(c) = TuicClient::connect(addr, sni, uuid, uuid, zero_rtt).await {
            return c;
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

use std::sync::Arc;

// ============================================================================
// Scenario 1: Cold-start 0-user node -> provisioning -> 304 -> kick -> re-provision
// ============================================================================

#[tokio::test]
async fn t4_01_cold_start_zero_users_provision_kick_and_reprovision() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t4-01").await.unwrap();
    let port = alloc_tcp_port();
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .intervals(json!(60), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t4-01"))
        .write_to(&ws.config_path())
        .unwrap();

    let cfg_str = ws.config_path().display().to_string();
    let chk = run_cli(&["check", "-c", &cfg_str], &[]).unwrap();
    assert!(chk.success, "cli check failed: {}", chk.stderr);
    assert!(chk.stdout.contains("OK: 1 node(s)"), "stdout={}", chk.stdout);

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10))
        .await
        .unwrap();

    // 1. 0-user readiness & msgpack + UA verification
    let reqs = panel
        .wait_for_requests(
            |rs| rs.iter().any(|r| r.path == "/api/v1/server/UniProxy/user" && r.status_returned == 200),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert!(reqs.iter().any(|r| {
        r.path == "/api/v1/server/UniProxy/user"
            && r.headers
                .get("x-response-format")
                .is_some_and(|v| v.contains("msgpack"))
    }));
    assert_eq!(panel.ua_trap_hits(), 0);
    assert!(
        vless_tcp_echo(addr, "40100001-0000-4000-8000-000000000001", echo.addr(), b"unprovisioned")
            .await
            .is_err()
    );

    // 2. Provision 10 users (mix of explicit limits and omitted None limits)
    let users: Vec<PanelUser> = (1u64..=10)
        .map(|uid| {
            let u = PanelUser::new(uid, format!("40100001-0000-4000-8000-{uid:012}"));
            if uid % 3 == 0 {
                u.with_speed_limit(50).with_device_limit(4)
            } else if uid % 2 == 0 {
                u.with_device_limit(5)
            } else {
                u
            }
        })
        .collect();
    let base_reqs = panel.requests_snapshot().len();
    panel.set_users(1, Some("v2node"), users.clone());
    let users_rev = panel.state_revision();
    panel
        .wait_for_requests(
            |rs| {
                rs[base_reqs..]
                    .iter()
                    .any(|r| {
                        r.state_revision >= users_rev
                            && r.path == "/api/v1/server/UniProxy/user"
                            && r.status_returned == 200
                    })
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    let mut set = JoinSet::new();
    for u in users.iter().take(5).cloned() {
        let echo_addr = echo.addr();
        set.spawn(async move {
            let payload = vec![u.id as u8; (1024 * u.id) as usize];
            let got = vless_tcp_echo(addr, &u.uuid, echo_addr, &payload)
                .await
                .unwrap();
            assert_eq!(got, payload);
        });
    }
    while let Some(res) = set.join_next().await {
        res.unwrap();
    }

    // 3. Verify >= 2 HTTP 304 responses retain all 10 users
    let base_304 = panel.requests_snapshot().len();
    panel
        .wait_for_requests(
            |rs| {
                rs[base_304..]
                    .iter()
                    .filter(|r| r.path == "/api/v1/server/UniProxy/user" && r.status_returned == 304)
                    .count()
                    >= 2
            },
            Duration::from_secs(6),
        )
        .await
        .unwrap();
    for u in &users {
        assert_eq!(
            vless_tcp_echo(addr, &u.uuid, echo.addr(), b"under-304")
                .await
                .unwrap(),
            b"under-304"
        );
    }

    // 4. Empty 200 full kick -> forces retired /push flush (despite push_interval=60) and rejects old UUIDs
    let base_kick = panel.requests_snapshot().len();
    panel.set_users(1, Some("v2node"), vec![]);
    panel
        .wait_for_requests(
            |rs| {
                rs[base_kick..]
                    .iter()
                    .any(|r| r.path == "/api/v1/server/UniProxy/user" && r.status_returned == 200)
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();

    for uid in 1u64..=5 {
        let expected = (1024 * uid + b"under-304".len() as u64) as i64;
        let pushed = wait_for_pushed_at_least(&panel, uid, expected, Duration::from_secs(6)).await;
        assert_eq!(
            pushed, [expected, expected],
            "kicked uid {uid} retired flush mismatch"
        );
    }
    assert!(
        vless_tcp_echo(addr, &users[0].uuid, echo.addr(), b"kicked")
            .await
            .is_err()
    );

    // 5. Re-provision with rotated UUID for user 1
    let u1_new = PanelUser::new(1, "40100099-0000-4000-8000-000000000001");
    let u2_keep = users[1].clone();
    let base_reprov = panel.requests_snapshot().len();
    panel.set_users(1, Some("v2node"), vec![u1_new.clone(), u2_keep.clone()]);
    panel
        .wait_for_requests(
            |rs| {
                rs[base_reprov..]
                    .iter()
                    .any(|r| r.path == "/api/v1/server/UniProxy/user" && r.status_returned == 200)
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    assert!(
        vless_tcp_echo(addr, &users[0].uuid, echo.addr(), b"old-uuid-still-bad")
            .await
            .is_err()
    );
    assert_eq!(
        vless_tcp_echo(addr, &u1_new.uuid, echo.addr(), b"reprov-u1")
            .await
            .unwrap(),
        b"reprov-u1"
    );
    assert_eq!(
        vless_tcp_echo(addr, &u2_keep.uuid, echo.addr(), b"reprov-u2")
            .await
            .unwrap(),
        b"reprov-u2"
    );
    assert_node_healthy(&mut node);
}

// ============================================================================
// Scenario 2: Multi-protocol high-concurrency mixed workload (4 concurrent nodes)
// ============================================================================

#[tokio::test]
async fn t4_02_multi_protocol_high_concurrency_mixed_workload() {
    let echo = TcpEchoServer::start().await.unwrap();
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let fallback_probe = HttpSniProbeServer::start_tls(vec!["real-t4.e2e.test".into()])
        .await
        .unwrap();
    let panel = MockPanel::start("tok-t4-02").await.unwrap();
    let ws = TempWorkspace::new().unwrap();

    let p_vis = alloc_tcp_port();
    let p_xh = alloc_tcp_port();
    let p_hy2 = alloc_udp_port();
    let p_ss = alloc_dual_port();

    let (real_priv, real_pub, real_sid) = generate_reality_keypair();
    let (tls_xh, ca_xh, _) = write_self_signed_tls_settings(&ws, "t4_02_xh", "xh-t4.e2e.test");
    let (tls_hy, _, _) = write_self_signed_tls_settings(&ws, "t4_02_hy", "hy-t4.e2e.test");
    let ss_sk = ss2022_server_key("1700000000", 16);

    // 4 users per node + shared uid 999 across all 4 nodes to prove per-node isolation
    let n1_users: Vec<PanelUser> = (101..=104)
        .map(|id| PanelUser::new(id, format!("40200001-0000-4000-8000-{id:012}")))
        .chain([PanelUser::new(999, "40200999-0001-4000-8000-000000000999")])
        .collect();
    let n2_users: Vec<PanelUser> = (201..=204)
        .map(|id| PanelUser::new(id, format!("40200002-0000-4000-8000-{id:012}")))
        .chain([PanelUser::new(999, "40200999-0002-4000-8000-000000000999")])
        .collect();
    let n3_users: Vec<PanelUser> = (301..=304)
        .map(|id| PanelUser::new(id, format!("40200003-0000-4000-8000-{id:012}")))
        .chain([PanelUser::new(999, "40200999-0003-4000-8000-000000000999")])
        .collect();
    let n4_users: Vec<PanelUser> = (401..=404)
        .map(|id| PanelUser::new(id, format!("4020{id:04}-0004-4000-8000-{id:012}")))
        .chain([PanelUser::new(999, "40200999-0004-4000-8000-000000000999")])
        .collect();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", p_vis)
            .flow(Some("xtls-rprx-vision".into()))
            .tls(
                2,
                json!({
                    "server_names": ["real-t4.e2e.test"],
                    "dest": "127.0.0.1",
                    "server_port": fallback_probe.addr().port(),
                    "private_key": real_priv,
                    "short_ids": [real_sid.clone()],
                    "xver": "0"
                }),
            )
            .intervals(json!(1), json!(5))
            .build(),
    );
    panel.set_users(1, Some("v2node"), n1_users.clone());

    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("vless", p_xh)
            .network("xhttp")
            .network_settings(json!({
                "path": "/xh-t4",
                "host": "xh-t4.e2e.test",
                "mode": "stream-up",
                "extra": {
                    "xPaddingObfsMode": true,
                    "scMaxBufferedPosts": 30,
                    "xmux": { "hKeepAlivePeriod": 30 }
                }
            }))
            .tls(1, tls_xh)
            .intervals(json!(1), json!(5))
            .build(),
    );
    panel.set_users(2, Some("v2node"), n2_users.clone());

    panel.set_v2_config(
        3,
        V2ConfigBuilder::new("hysteria2", p_hy2)
            .bandwidth(100, 0)
            .obfs(Some("salamander".into()), Some("sal-t4-02".into()))
            .tls(1, tls_hy)
            .intervals(json!(1), json!(5))
            .build(),
    );
    panel.set_users(3, Some("v2node"), n3_users.clone());

    panel.set_v2_config(
        4,
        V2ConfigBuilder::new("shadowsocks", p_ss)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(ss_sk.clone()))
            .intervals(json!(1), json!(5))
            .build(),
    );
    panel.set_users(4, Some("v2node"), n4_users.clone());

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t4-02"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-t4-02"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 3, "tok-t4-02"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 4, "tok-t4-02"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let a_vis: SocketAddr = format!("127.0.0.1:{p_vis}").parse().unwrap();
    let a_xh: SocketAddr = format!("127.0.0.1:{p_xh}").parse().unwrap();
    let a_hy2: SocketAddr = format!("127.0.0.1:{p_hy2}").parse().unwrap();
    let a_ss: SocketAddr = format!("127.0.0.1:{p_ss}").parse().unwrap();
    for a in [a_vis, a_xh, a_ss] {
        node.wait_for_port_open(a, Duration::from_secs(10)).await.unwrap();
    }
    let _ = connect_hy2_ready(a_hy2, "hy-t4.e2e.test", &n3_users[0].uuid, Some("sal-t4-02")).await;

    let mut tasks: Vec<std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>> = Vec::new();

    // Node 1: VLESS+Vision+REALITY (4 workers + shared uid 999)
    for u in n1_users.iter().cloned() {
        let pub_k = real_pub.clone();
        let sid = real_sid.clone();
        let target = echo.addr();
        tasks.push(Box::pin(async move {
            let tcp = tcp_connect_timeout(a_vis, DEFAULT_IO_TIMEOUT).await.unwrap();
            let real = connect_reality(
                Box::new(tcp),
                &RealityParams {
                    sni: "real-t4.e2e.test".into(),
                    server_pub_b64url: pub_k,
                    short_id_hex: sid,
                    valid_auth: true,
                    timestamp_override: None,
                },
            )
            .await
            .unwrap();
            let mut s = vless_connect(
                Box::new(real),
                &u.uuid,
                &target.into(),
                &VlessOptions {
                    flow: Some("xtls-rprx-vision".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            let payload = vec![0x11u8; 8192];
            assert_stream_echo(&mut s, &payload).await;
        }));
    }

    // Node 2: XHTTP+extra (5 workers incl. shared uid=999)
    for u in n2_users.iter().cloned() {
        let ca = ca_xh.clone();
        let target = echo.addr();
        tasks.push(Box::pin(async move {
            let tcp = tcp_connect_timeout(a_xh, DEFAULT_IO_TIMEOUT).await.unwrap();
            let tls = wrap_tls(Box::new(tcp), "xh-t4.e2e.test", Some(&ca), &[b"h2"], None)
                .await
                .unwrap();
            let (xh, meta) = connect_xhttp_stream(
                tls,
                None,
                &XhttpClientConfig {
                    mode: "stream-up".into(),
                    path: "/xh-t4".into(),
                    host: "xh-t4.e2e.test".into(),
                    x_padding_obfs_mode: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            assert_eq!(meta.status, 200);
            let mut s = vless_connect(xh, &u.uuid, &target.into(), &VlessOptions::default())
                .await
                .unwrap();
            let payload = vec![0x22u8; 4096];
            assert_stream_echo(&mut s, &payload).await;
        }));
    }

    // Node 3: Hy2+salamander (5 workers incl. shared uid=999)
    for u in n3_users.iter().cloned() {
        let target = echo.addr();
        tasks.push(Box::pin(async move {
            let (hy2, st) =
                connect_hy2_ready(a_hy2, "hy-t4.e2e.test", &u.uuid, Some("sal-t4-02")).await;
            assert_eq!(st, 233);
            let mut s = hy2.open_tcp(&target.into()).await.unwrap();
            let payload = vec![0x33u8; 6144];
            assert_stream_echo(&mut s, &payload).await;
            drop(s);
            hy2.close();
        }));
    }

    // Node 4: SS-2022 UDP (5 workers incl. shared uid=999, 4x512B each = 2048B)
    for u in n4_users.iter().cloned() {
        let sk = ss_sk.clone();
        let target = udp_echo.addr();
        tasks.push(Box::pin(async move {
            let uk = ss2022_user_key(&u.uuid, 16);
            let c = SsUdpClient::new(a_ss, "2022-blake3-aes-128-gcm", &uk, Some(&sk)).unwrap();
            for i in 0..4u8 {
                let payload = vec![0x40 + i; 512];
                let rep = c.echo_udp(&target.into(), &payload, DEFAULT_IO_TIMEOUT).await.unwrap();
                assert_eq!(rep, payload);
            }
        }));
    }

    futures_util::future::join_all(tasks).await;

    // Assert exact per-node /push isolation
    for u in &n1_users {
        let p = wait_for_node_pushed_at_least(&panel, 1, Some("v2node"), u.id, 8192, Duration::from_secs(6)).await;
        assert!(p[0] >= 8192 && p[0] < 8350 && p[1] >= 8192 && p[1] < 8350, "n1 u{}={p:?}", u.id);
        if u.id != 999 {
            assert_eq!(panel.total_pushed_for_node(2, Some("v2node"), u.id), [0, 0]);
            assert_eq!(panel.total_pushed_for_node(3, Some("v2node"), u.id), [0, 0]);
            assert_eq!(panel.total_pushed_for_node(4, Some("v2node"), u.id), [0, 0]);
        }
    }
    for u in &n2_users {
        let p = wait_for_node_pushed_at_least(&panel, 2, Some("v2node"), u.id, 4096, Duration::from_secs(6)).await;
        assert_eq!(p, [4096, 4096], "n2 u{}={p:?}", u.id);
        if u.id != 999 {
            assert_eq!(panel.total_pushed_for_node(1, Some("v2node"), u.id), [0, 0]);
        }
    }
    for u in &n3_users {
        let p = wait_for_node_pushed_at_least(&panel, 3, Some("v2node"), u.id, 6144, Duration::from_secs(6)).await;
        assert_eq!(p, [6144, 6144], "n3 u{}={p:?}", u.id);
        if u.id != 999 {
            assert_eq!(panel.total_pushed_for_node(4, Some("v2node"), u.id), [0, 0]);
        }
    }
    for u in &n4_users {
        let p = wait_for_node_pushed_at_least(&panel, 4, Some("v2node"), u.id, 2048, Duration::from_secs(6)).await;
        assert_eq!(p, [2048, 2048], "n4 u{}={p:?}", u.id);
        if u.id != 999 {
            assert_eq!(panel.total_pushed_for_node(3, Some("v2node"), u.id), [0, 0]);
        }
    }
    // Confirm shared uid=999 remains strictly isolated per node
    let p1_999 = panel.total_pushed_for_node(1, Some("v2node"), 999);
    assert!(p1_999[0] >= 8192 && p1_999[0] < 8350 && p1_999[1] >= 8192 && p1_999[1] < 8350, "n1 u999={p1_999:?}");
    assert_eq!(panel.total_pushed_for_node(2, Some("v2node"), 999), [4096, 4096]);
    assert_eq!(panel.total_pushed_for_node(3, Some("v2node"), 999), [6144, 6144]);
    assert_eq!(panel.total_pushed_for_node(4, Some("v2node"), 999), [2048, 2048]);

    assert_node_healthy(&mut node);
}

// ============================================================================
// Scenario 3: Zero-downtime hot reload under continuous streaming
// ============================================================================

#[tokio::test]
async fn t4_03_zero_downtime_hot_reload_under_continuous_streaming() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t4-03").await.unwrap();
    let ws = TempWorkspace::new().unwrap();
    let p_ws = alloc_tcp_port();
    let p_hy2 = alloc_udp_port();

    let u1 = PanelUser::new(1, "40300001-0000-4000-8000-000000000001");
    let u2 = PanelUser::new(2, "40300002-0000-4000-8000-000000000002");
    let u3 = PanelUser::new(3, "40300003-0000-4000-8000-000000000003").with_speed_limit(2);

    let (tls_ws_a, ca_ws_a, _) = write_self_signed_tls_settings(&ws, "t4_03_ws_a", "ws-t4.e2e.test");
    let (tls_ws_b, _, der_ws_b) = write_self_signed_tls_settings(&ws, "t4_03_ws_b", "ws-t4.e2e.test");
    let (tls_hy_a, _, _) = write_self_signed_tls_settings(&ws, "t4_03_hy_a", "hy2-t4.e2e.test");
    let (tls_hy_b, _, der_hy_b) = write_self_signed_tls_settings(&ws, "t4_03_hy_b", "hy2-t4.e2e.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", p_ws)
            .network("ws")
            .network_settings(json!({ "path": "/ws-t4", "host": "ws-t4.e2e.test" }))
            .tls(1, tls_ws_a)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone(), u2.clone()]);

    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("hysteria2", p_hy2)
            .tls(1, tls_hy_a)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u1.clone(), u2.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t4-03"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-t4-03"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let a_ws: SocketAddr = format!("127.0.0.1:{p_ws}").parse().unwrap();
    let a_hy2: SocketAddr = format!("127.0.0.1:{p_hy2}").parse().unwrap();
    node.wait_for_port_open(a_ws, Duration::from_secs(10)).await.unwrap();

    let tcp = tcp_connect_timeout(a_ws, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls = wrap_tls(Box::new(tcp), "ws-t4.e2e.test", Some(&ca_ws_a), &[b"http/1.1"], None)
        .await
        .unwrap();
    let ws_stream = connect_ws(tls, "ws-t4.e2e.test", "/ws-t4", &[])
        .await
        .unwrap();
    let mut active_ws = vless_connect(ws_stream, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    assert_stream_echo(&mut active_ws, b"pre-reload-ws").await;

    let (hy2_client, st) = connect_hy2_ready(a_hy2, "hy2-t4.e2e.test", &u1.uuid, None).await;
    assert_eq!(st, 233);
    let mut active_hy2 = hy2_client.open_tcp(&echo.addr().into()).await.unwrap();
    assert_stream_echo(&mut active_hy2, b"pre-reload-hy2").await;

    // Reload 1: Rotate TLS & QUIC certs
    let base1 = panel.requests_snapshot().len();
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", p_ws)
            .network("ws")
            .network_settings(json!({ "path": "/ws-t4", "host": "ws-t4.e2e.test" }))
            .tls(1, tls_ws_b.clone())
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("hysteria2", p_hy2)
            .tls(1, tls_hy_b)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel
        .wait_for_requests(
            |rs| {
                rs[base1..]
                    .iter()
                    .filter(|r| r.path == "/api/v2/server/config" && r.status_returned == 200)
                    .count()
                    >= 2
            },
            Duration::from_secs(6),
        )
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let ws_ok = tls_peer_leaf_der(a_ws, "ws-t4.e2e.test").await.ok().as_ref() == Some(&der_ws_b);
        let hy_ok = Hysteria2Client::connect(a_hy2, "hy2-t4.e2e.test", &u1.uuid, None)
            .await
            .ok()
            .and_then(|(c, _)| quic_peer_leaf_der(&c.conn).ok())
            .as_ref()
            == Some(&der_hy_b);
        if ws_ok && hy_ok {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("certs did not rotate to Cert B (ws_ok={ws_ok}, hy_ok={hy_ok})");
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    assert_stream_echo(&mut active_ws, b"after-reload1-ws").await;
    assert_stream_echo(&mut active_hy2, b"after-reload1-hy2").await;

    // Reload 2: User churn + rate limit (remove u2, add u3 speed_limit=2)
    let base2 = panel.requests_snapshot().len();
    panel.set_users(1, Some("v2node"), vec![u1.clone(), u3.clone()]);
    panel.set_users(2, Some("v2node"), vec![u1.clone(), u3.clone()]);
    panel
        .wait_for_requests(
            |rs| {
                rs[base2..]
                    .iter()
                    .filter(|r| r.path == "/api/v1/server/UniProxy/user" && r.status_returned == 200)
                    .count()
                    >= 2
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    assert_stream_echo(&mut active_ws, b"after-reload2-ws").await;
    assert_stream_echo(&mut active_hy2, b"after-reload2-hy2").await;

    // u2 rejected on new WS connection
    let tcp_u2 = tcp_connect_timeout(a_ws, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls_u2 = wrap_tls(Box::new(tcp_u2), "ws-t4.e2e.test", None, &[b"http/1.1"], None)
        .await
        .unwrap();
    let ws_u2 = connect_ws(tls_u2, "ws-t4.e2e.test", "/ws-t4", &[])
        .await
        .unwrap();
    let u2_res = async {
        let mut s = vless_connect(ws_u2, &u2.uuid, &echo.addr().into(), &VlessOptions::default()).await?;
        try_stream_echo(&mut s, b"u2-kicked").await
    }
    .await;
    assert!(u2_res.is_err());

    // u3 enforces 2 Mbps rate limit
    let tcp_u3 = tcp_connect_timeout(a_ws, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls_u3 = wrap_tls(Box::new(tcp_u3), "ws-t4.e2e.test", None, &[b"http/1.1"], None)
        .await
        .unwrap();
    let ws_u3 = connect_ws(tls_u3, "ws-t4.e2e.test", "/ws-t4", &[])
        .await
        .unwrap();
    let s_u3 = vless_connect(ws_u3, &u3.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    let bulk = vec![0x38u8; 384 * 1024];
    let t0 = Instant::now();
    assert_eq!(stream_bulk_echo(s_u3, &bulk).await.unwrap(), bulk);
    assert!(
        t0.elapsed() >= Duration::from_millis(1000),
        "384 KiB at 2 Mbps must take >= 1.0s, took {:?}",
        t0.elapsed()
    );

    // Reload 3: Route table update on Node 1
    let base3 = panel.requests_snapshot().len();
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", p_ws)
            .network("ws")
            .network_settings(json!({ "path": "/ws-t4", "host": "ws-t4.e2e.test" }))
            .tls(1, tls_ws_b)
            .routes(vec![json!({
                "id": 1,
                "match": ["domain:blocked-hot.e2e.test"],
                "action": "block",
                "action_value": null,
            })])
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel
        .wait_for_requests(
            |rs| {
                rs[base3..]
                    .iter()
                    .any(|r| r.path == "/api/v2/server/config" && r.status_returned == 200)
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    assert_stream_echo(&mut active_ws, b"after-all-3-reloads").await;
    assert_stream_echo(&mut active_hy2, b"after-all-3-reloads-hy2").await;

    let tcp_blk = tcp_connect_timeout(a_ws, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls_blk = wrap_tls(Box::new(tcp_blk), "ws-t4.e2e.test", None, &[b"http/1.1"], None)
        .await
        .unwrap();
    let ws_blk = connect_ws(tls_blk, "ws-t4.e2e.test", "/ws-t4", &[])
        .await
        .unwrap();
    let blk_res = async {
        let mut s = vless_connect(
            ws_blk,
            &u1.uuid,
            &TargetAddr::Domain("blocked-hot.e2e.test".into(), echo.addr().port()),
            &VlessOptions::default(),
        )
        .await?;
        try_stream_echo(&mut s, b"blocked").await
    }
    .await;
    assert!(blk_res.is_err());
    assert_node_healthy(&mut node);
}

// ============================================================================
// Scenario 4: Panel outage, status:"fail", UAfilter trap & billing rollback recovery
// ============================================================================

#[tokio::test]
async fn t4_04_panel_outage_status_fail_trap_and_billing_rollback() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t4-04").await.unwrap();
    panel.set_ua_filter(true, true);
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "40400001-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t4-04"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10))
        .await
        .unwrap();

    // 1. Baseline normal push + UAfilter verification
    assert_eq!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), &vec![0x11u8; 4096])
            .await
            .unwrap()
            .len(),
        4096
    );
    assert_eq!(
        wait_for_pushed_at_least(&panel, u1.id, 4096, Duration::from_secs(5)).await,
        [4096, 4096]
    );
    assert_eq!(panel.ua_trap_hits(), 0);

    // Verify MockPanel UAfilter traps python-requests UA (contract baseline), then ensure node never triggers it
    let trap_resp = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .get(format!("{}/api/v2/server/config?token=tok-t4-04&node_id=1", panel.url()))
        .header("User-Agent", "python-requests/2.31.0")
        .send()
        .await
        .unwrap();
    assert_eq!(trap_resp.status(), 200);
    assert_eq!(trap_resp.text().await.unwrap(), "");
    assert_eq!(panel.ua_trap_hits(), 1);

    // 2. Inject V2 config status:"fail"
    let base_sf = panel.requests_snapshot().len();
    panel.inject_fault(
        EndpointKind::V2Config,
        PanelFault::StatusFail("token is error".into()),
    );
    panel
        .wait_for_requests(
            |rs| {
                rs[base_sf..]
                    .iter()
                    .any(|r| r.path == "/api/v2/server/config" && r.status_returned == 200)
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    node.wait_for_log("token is error", Duration::from_secs(5))
        .await
        .unwrap();
    assert_node_healthy(&mut node);
    assert_eq!(panel.ua_trap_hits(), 1);

    // 3. Inject 3 consecutive /push faults (Http500, Http400, CloseConnection) while transferring 3*2048 = 6144B
    let base_push = panel.requests_snapshot().len();
    panel.inject_fault(EndpointKind::Push, PanelFault::Http500("f1".into()));
    panel.inject_fault(EndpointKind::Push, PanelFault::Http400("f2".into()));
    panel.inject_fault(EndpointKind::Push, PanelFault::CloseConnection);

    for _ in 0..3 {
        assert_eq!(
            vless_tcp_echo(addr, &u1.uuid, echo.addr(), &vec![0x22u8; 2048])
                .await
                .unwrap()
                .len(),
            2048
        );
    }

    panel
        .wait_for_requests(
            |rs| {
                let tail = &rs[base_push..];
                tail.iter().any(|r| r.path == "/api/v1/server/UniProxy/push" && r.status_returned == 500)
                    && tail.iter().any(|r| r.path == "/api/v1/server/UniProxy/push" && r.status_returned == 400)
                    && tail.iter().any(|r| r.path == "/api/v1/server/UniProxy/push" && r.status_returned == 0)
            },
            Duration::from_secs(8),
        )
        .await
        .unwrap();
    assert_eq!(panel.total_pushed_for_uid(u1.id), [4096, 4096]);

    // 4. Recovery & exact reconciliation: 4096 + 6144 + 1024 = 11264
    assert_eq!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), &vec![0x33u8; 1024])
            .await
            .unwrap()
            .len(),
        1024
    );
    let reconciled = wait_for_pushed_at_least(&panel, u1.id, 11_264, Duration::from_secs(6)).await;
    assert_eq!(reconciled, [11_264, 11_264]);
    assert_eq!(panel.ua_trap_hits(), 1);
    assert_node_healthy(&mut node);
}

// ============================================================================
// Scenario 5: SS-2022 & Legacy UDP attack resilience + NAT sharing
// ============================================================================

#[tokio::test]
async fn t4_05_ss2022_and_legacy_udp_attack_resilience_and_nat_sharing() {
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t4-05").await.unwrap();
    let p_2022 = alloc_dual_port();
    let p_leg = alloc_dual_port();
    let ws = TempWorkspace::new().unwrap();

    let u1 = PanelUser::new(1, "40500001-0000-4000-8000-000000000001").with_device_limit(1);
    let u2 = PanelUser::new(2, "40500002-0000-4000-8000-000000000002").with_device_limit(2);
    let u3 = PanelUser::new(3, "40500003-0000-4000-8000-000000000003");
    let u4 = PanelUser::new(4, "40500004-0000-4000-8000-000000000004");

    let sk = ss2022_server_key("1700000000", 16);
    let uk1 = ss2022_user_key(&u1.uuid, 16);
    let uk2 = ss2022_user_key(&u2.uuid, 16);

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("shadowsocks", p_2022)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(sk.clone()))
            .intervals(json!(1), json!(10))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone(), u2.clone()]);

    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("shadowsocks", p_leg)
            .cipher("chacha20-ietf-poly1305")
            .intervals(json!(1), json!(10))
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u3.clone(), u4.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t4-05"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-t4-05"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let a_2022: SocketAddr = format!("127.0.0.1:{p_2022}").parse().unwrap();
    let a_leg: SocketAddr = format!("127.0.0.1:{p_leg}").parse().unwrap();
    node.wait_for_port_open(a_2022, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(a_leg, Duration::from_secs(10)).await.unwrap();

    // 1. Pre-auth attack burst on Node 1 (u1)
    let c1 = SsUdpClient::new(a_2022, "2022-blake3-aes-128-gcm", &uk1, Some(&sk)).unwrap();
    let now_s = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let udp_target: TargetAddr = udp_echo.addr().into();
    for i in 0..20u64 {
        let stale = c1
            .encode_packet(c1.client_session_id(), i, now_s - 120, &[], &udp_target, b"stale")
            .unwrap();
        c1.send_raw(&stale).await.unwrap();
        let future = c1
            .encode_packet(c1.client_session_id(), i + 100, now_s + 120, &[], &udp_target, b"future")
            .unwrap();
        c1.send_raw(&future).await.unwrap();
        let mut bad_tag = c1
            .encode_packet(c1.client_session_id(), i + 200, now_s, &[], &udp_target, b"badtag")
            .unwrap();
        let l = bad_tag.len() - 1;
        bad_tag[l] ^= 0xaa;
        c1.send_raw(&bad_tag).await.unwrap();
        c1.send_raw(&[0xffu8; 48]).await.unwrap();
    }
    assert!(c1.recv_reply(Duration::from_millis(400)).await.is_err());
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(panel.total_pushed_for_uid(u1.id), [0, 0]);
    assert!(
        panel
            .alives_snapshot()
            .iter()
            .all(|a| !a.ips.contains_key(&u1.id)),
        "pre-auth attacks must not occupy device_limit / alives"
    );

    // 2. Legitimate u1 session + 50x replay burst
    let pkt0_wire = c1
        .encode_packet(c1.client_session_id(), 0, now_s, &[], &udp_target, &vec![0x51u8; 256])
        .unwrap();
    c1.send_raw(&pkt0_wire).await.unwrap();
    assert_eq!(c1.recv_reply(DEFAULT_IO_TIMEOUT).await.unwrap().payload.len(), 256);
    assert_eq!(
        wait_for_pushed_at_least(&panel, u1.id, 256, Duration::from_secs(5)).await,
        [256, 256]
    );
    for _ in 0..50 {
        c1.send_raw(&pkt0_wire).await.unwrap();
    }
    assert!(c1.recv_reply(Duration::from_millis(400)).await.is_err());
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(panel.total_pushed_for_uid(u1.id), [256, 256]);

    // 3. send_to unreachable error removes session without billing, then valid send works
    let c2 = SsUdpClient::new(a_2022, "2022-blake3-aes-128-gcm", &uk2, Some(&sk)).unwrap();
    let unreach = TargetAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
    c2.send_to(&unreach, &vec![0x52u8; 256])
        .await
        .unwrap();
    assert!(c2.recv_reply(Duration::from_millis(400)).await.is_err());
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(panel.total_pushed_for_uid(u2.id), [0, 0]);

    let ok_u2 = vec![0x53u8; 128];
    assert_eq!(
        c2.echo_udp(&udp_target, &ok_u2, DEFAULT_IO_TIMEOUT)
            .await
            .unwrap(),
        ok_u2
    );
    assert_eq!(
        wait_for_pushed_at_least(&panel, u2.id, 128, Duration::from_secs(5)).await,
        [128, 128]
    );

    // 4. Legacy AEAD NAT sharing (u3 & u4 on 127.0.0.1 with u3 NAT port rotation)
    let mut c3 = SsUdpClient::new(a_leg, "chacha20-ietf-poly1305", &u3.uuid, None).unwrap();
    let c4 = SsUdpClient::new(a_leg, "chacha20-ietf-poly1305", &u4.uuid, None).unwrap();
    let p3_a = vec![0x61u8; 160];
    let p4_a = vec![0x62u8; 224];
    let (r3, r4) = tokio::join!(
        c3.echo_udp(&udp_target, &p3_a, DEFAULT_IO_TIMEOUT),
        c4.echo_udp(&udp_target, &p4_a, DEFAULT_IO_TIMEOUT),
    );
    assert_eq!(r3.unwrap(), p3_a);
    assert_eq!(r4.unwrap(), p4_a);

    c3.reset_socket().unwrap();
    let p3_b = vec![0x63u8; 160];
    assert_eq!(
        c3.echo_udp(&udp_echo.addr().into(), &p3_b, DEFAULT_IO_TIMEOUT)
            .await
            .unwrap(),
        p3_b
    );

    assert_eq!(
        wait_for_pushed_at_least(&panel, u3.id, 320, Duration::from_secs(5)).await,
        [320, 320]
    );
    assert_eq!(
        wait_for_pushed_at_least(&panel, u4.id, 224, Duration::from_secs(5)).await,
        [224, 224]
    );
    assert_node_healthy(&mut node);
}

// ============================================================================
// Scenario 6: Forged-SNI & UDP:53 routing security gauntlet
// ============================================================================

#[tokio::test]
async fn t4_06_forged_sni_and_udp53_routing_security_gauntlet() {
    let echo = TcpEchoServer::start().await.unwrap();
    let tls_probe = HttpSniProbeServer::start_tls(vec![
        "allowed.e2e.test".into(),
        "forged-blk.e2e.test".into(),
        "geo-blocked.e2e.test".into(),
    ])
    .await
    .unwrap();
    let dns_sink = DnsUdpSink::start().await.unwrap();
    let socks = Socks5StubServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t4-06").await.unwrap();
    let ws = TempWorkspace::new().unwrap();

    let geosite = build_minimal_geodat_sites(&[("blocked", &["geo-blocked.e2e.test"])]);
    write_geo_files(&ws, Some(&geosite), None);
    let geo_dir = ws.geo_dir().display().to_string();

    let p1 = alloc_tcp_port();
    let p2 = alloc_dual_port();
    let p3 = alloc_dual_port();
    let u1 = PanelUser::new(1, "40600001-0000-4000-8000-000000000001");
    let sk = ss2022_server_key("1700000000", 16);
    let uk = ss2022_user_key(&u1.uuid, 16);

    let socks_out = json!({
        "tag": "socks-def-t4-06",
        "protocol": "socks",
        "settings": { "servers": [{ "address": "127.0.0.1", "port": socks.addr().port() }] }
    })
    .to_string();
    let blackhole = json!({ "tag": "blk-t4-06", "protocol": "blackhole" }).to_string();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", p1)
            .routes(vec![
                json!({ "id": 1, "match": ["domain:forged-blk.e2e.test"], "action": "block", "action_value": null }),
                json!({ "id": 2, "match": ["geosite:blocked"], "action": "block", "action_value": null }),
                json!({ "id": 3, "match": ["bittorrent"], "action": "protocol", "action_value": null }),
                json!({ "id": 4, "match": [], "action": "default_out", "action_value": socks_out }),
            ])
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("shadowsocks", p2)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(sk.clone()))
            .routes(vec![
                json!({ "id": 1, "match": ["53"], "action": "block_port", "action_value": null }),
                json!({ "id": 2, "match": [], "action": "default_out", "action_value": blackhole }),
            ])
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u1.clone()]);

    panel.set_v2_config(
        3,
        V2ConfigBuilder::new("shadowsocks", p3)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(sk.clone()))
            .routes(vec![json!({
                "id": 1,
                "match": [],
                "action": "dns",
                "action_value": format!("127.0.0.1:{}", dns_sink.addr().port()),
            })])
            .build(),
    );
    panel.set_users(3, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .dns_hijack(true)
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t4-06"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-t4-06"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 3, "tok-t4-06"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(
        &bin,
        &ws.config_path(),
        &[("V2NODE_GEODATA_DIR", &geo_dir), ("TUNNIX_GEODATA_DIR", &geo_dir)],
    )
    .unwrap();
    let a1: SocketAddr = format!("127.0.0.1:{p1}").parse().unwrap();
    let a2: SocketAddr = format!("127.0.0.1:{p2}").parse().unwrap();
    let a3: SocketAddr = format!("127.0.0.1:{p3}").parse().unwrap();
    for a in [a1, a2, a3] {
        node.wait_for_port_open(a, Duration::from_secs(10)).await.unwrap();
    }

    // 1. Allowed forged SNI -> route_only preserves dialed tls_probe.addr() through default_out SOCKS5
    let tcp1 = tcp_connect_timeout(a1, DEFAULT_IO_TIMEOUT).await.unwrap();
    let s1 = vless_connect(Box::new(tcp1), &u1.uuid, &tls_probe.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    let mut tls1 = wrap_tls(
        s1,
        "allowed.e2e.test",
        tls_probe.cert_pem.as_deref(),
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
    assert_eq!(tls_probe.captures.lock().unwrap().len(), 1);
    assert_eq!(
        tls_probe.captures.lock().unwrap()[0].sni.as_deref(),
        Some("allowed.e2e.test")
    );
    assert!(
        socks
            .dialed_targets
            .lock()
            .unwrap()
            .iter()
            .any(|(_, p)| *p == tls_probe.addr().port())
    );

    // 2. Blocked forged SNIs (domain: and geosite:blocked)
    for bad_sni in ["forged-blk.e2e.test", "sub.geo-blocked.e2e.test"] {
        let tcp_b = tcp_connect_timeout(a1, DEFAULT_IO_TIMEOUT).await.unwrap();
        let s_b = vless_connect(
            Box::new(tcp_b),
            &u1.uuid,
            &tls_probe.addr().into(),
            &VlessOptions::default(),
        )
        .await
        .unwrap();
        assert!(
            wrap_tls(s_b, bad_sni, None, &[b"http/1.1"], None)
                .await
                .is_err(),
            "forged SNI {bad_sni} must be blocked"
        );
    }
    assert_eq!(tls_probe.captures.lock().unwrap().len(), 1);

    // 3. BitTorrent protocol sniff blocked
    let rx_before = echo.total_rx_bytes.load(Ordering::SeqCst);
    let tcp_bt = tcp_connect_timeout(a1, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut s_bt = vless_connect(Box::new(tcp_bt), &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    let mut bt_handshake = Vec::from(&b"\x13BitTorrent protocol"[..]);
    bt_handshake.extend_from_slice(&[0u8; 48]);
    let _ = s_bt.write_all(&bt_handshake).await;
    let _ = s_bt.flush().await;
    let mut dummy = [0u8; 64];
    let bt_read = tokio::time::timeout(Duration::from_millis(700), s_bt.read(&mut dummy)).await;
    assert!(matches!(bt_read, Ok(Ok(0)) | Ok(Err(_)) | Err(_)));
    assert_eq!(echo.total_rx_bytes.load(Ordering::SeqCst), rx_before);

    // 4. UDP:53 blocked by block_port: ["53"] on Node 2, allowed via dns_sink on Node 3
    let dns_target = TargetAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 53), 53));
    let c2 = SsUdpClient::new(a2, "2022-blake3-aes-128-gcm", &uk, Some(&sk)).unwrap();
    c2.send_to(&dns_target, &build_dns_a_query(0x5306, "blk53.e2e.test"))
        .await
        .unwrap();
    assert!(c2.recv_reply(Duration::from_millis(600)).await.is_err());
    assert!(dns_sink.queries.lock().unwrap().is_empty());

    let c3 = SsUdpClient::new(a3, "2022-blake3-aes-128-gcm", &uk, Some(&sk)).unwrap();
    let rep_dns = c3
        .echo_udp(
            &dns_target,
            &build_dns_a_query(0x5307, "ok53.e2e.test"),
            DEFAULT_IO_TIMEOUT,
        )
        .await
        .unwrap();
    assert!(!rep_dns.is_empty());
    assert!(
        dns_sink
            .queries
            .lock()
            .unwrap()
            .iter()
            .any(|q| q.qname == "ok53.e2e.test")
    );
    assert_node_healthy(&mut node);
}

// ============================================================================
// Scenario 7: Device limit & decoupled thresholds enforcement
// ============================================================================

#[tokio::test]
async fn t4_07_device_limit_and_decoupled_thresholds_enforcement() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t4-07").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "40700001-0000-4000-8000-000000000001").with_device_limit(2);
    let u2 = PanelUser::new(2, "40700002-0000-4000-8000-000000000002").with_device_limit(1);
    let ws = TempWorkspace::new().unwrap();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network_settings(json!({ "acceptProxyProtocol": true }))
            .intervals(json!(3), json!(30))
            .min_traffic(100, 1)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone(), u2.clone()]);
    panel.set_alivelist(1, Some("v2node"), BTreeMap::from([(u1.id, 1)]));

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t4-07"))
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
            |rs| rs.iter().any(|r| r.path == "/api/v1/server/UniProxy/alivelist" && r.status_returned == 200),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    let dst = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let ip_a = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 42001);
    let ip_b = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 11), 42002);

    // Phase A: u1 @ IP-A admitted (1 + 1 == 2), sends 5120B (5 KB)
    let mut tcp1 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    tcp1.write_all(&encode_v1_tcp4(ip_a, dst)).await.unwrap();
    let mut s1 = vless_connect(Box::new(tcp1), &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    assert_stream_echo(&mut s1, &[0x71u8; 5120]).await;
    drop(s1);

    // Immediately u1 @ IP-B rejected by admit() (1 + 2 > 2)
    let mut tcp1_b = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    tcp1_b.write_all(&encode_v1_tcp4(ip_b, dst)).await.unwrap();
    let res1_b = async {
        let mut s = vless_connect(Box::new(tcp1_b), &u1.uuid, &echo.addr().into(), &VlessOptions::default())
            .await?;
        try_stream_echo(&mut s, b"u1-ip-b-rejected").await
    }
    .await;
    assert!(res1_b.is_err(), "u1 second new IP must be rejected by admit()");

    // u2 @ IP-A admitted ((uid, IpAddr) dual-key isolation), u2 @ IP-B rejected
    let mut tcp2_a = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    tcp2_a.write_all(&encode_v1_tcp4(ip_a, dst)).await.unwrap();
    let mut s2_a = vless_connect(Box::new(tcp2_a), &u2.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    assert_stream_echo(&mut s2_a, b"u2-ip-a-ok").await;
    drop(s2_a);

    let mut tcp2_b = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    tcp2_b.write_all(&encode_v1_tcp4(ip_b, dst)).await.unwrap();
    let res2_b = async {
        let mut s = vless_connect(Box::new(tcp2_b), &u2.uuid, &echo.addr().into(), &VlessOptions::default())
            .await?;
        try_stream_echo(&mut s, b"u2-ip-b-rejected").await
    }
    .await;
    assert!(res2_b.is_err());
    assert!(
        !panel.alives_snapshot().iter().any(|a| a.ips.contains_key(&u1.id)),
        "Phase A ip_b admit() rejection must occur before /alive drains current-window online IPs"
    );

    // Phase B: /alive fires at >= 1KB while /push stays [0, 0] below 100KB
    let alive_deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        if panel
            .alives_snapshot()
            .iter()
            .any(|a| a.ips.get(&u1.id).is_some_and(|ips| ips.iter().any(|ip| ip == "198.51.100.10")))
        {
            break;
        }
        if tokio::time::Instant::now() >= alive_deadline {
            panic!(
                "timed out waiting for /alive containing u1 IP 198.51.100.10: {:?}",
                panel.alives_snapshot()
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(panel.total_pushed_for_uid(u1.id), [0, 0]);

    // Send 105 KiB from u1 @ IP-A -> /push reconciles full 5120 + 107520 = 112640
    let mut tcp3 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    tcp3.write_all(&encode_v1_tcp4(ip_a, dst)).await.unwrap();
    let s3 = vless_connect(Box::new(tcp3), &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    let big = vec![0x72u8; 105 * 1024];
    assert_eq!(stream_bulk_echo(s3, &big).await.unwrap().len(), big.len());
    assert_eq!(
        wait_for_pushed_at_least(&panel, u1.id, 112_640, Duration::from_secs(8)).await,
        [112_640, 112_640]
    );
    assert_node_healthy(&mut node);
}

// ============================================================================
// Scenario 8: ACME DNS-01 multi-provider wildcard & SAN issuance -> live TLS
// ============================================================================

#[tokio::test]
async fn t4_08_acme_dns01_multi_provider_wildcard_san_live_tls() {
    let echo = TcpEchoServer::start().await.unwrap();
    let dns_store = MockDnsStore::new(&["cf.e2e.test", "ali.e2e.test", "tc.e2e.test", "dp.e2e.test"]);
    let acme = MockAcmeServer::start(dns_store.clone()).await.unwrap();
    let doh = MockDohServer::start(dns_store.clone()).await.unwrap();
    let cf = MockCloudflareServer::start(
        dns_store.clone(),
        CloudflareCredentials {
            api_token: Some("cf-t4-08".into()),
            email: None,
            api_key: None,
        },
    )
    .await
    .unwrap();
    let ali = MockAliyunDnsServer::start(dns_store.clone(), "ali-ak-08", "ali-sk-08")
        .await
        .unwrap();
    let tc = MockTencentDnsServer::start(dns_store.clone(), "tc-sid-08", "tc-skey-08", "2024,legacy-dnspod-tok")
        .await
        .unwrap();

    let ws = TempWorkspace::new().unwrap();
    let ca_path = ws
        .write_file("acme_ca.pem", acme.ca_cert_pem().as_bytes())
        .unwrap();
    let ca_str = ca_path.to_string_lossy().into_owned();
    let dir_url = acme.directory_url();
    let doh_url = doh.url();
    let cf_base = cf.api_base();
    let ali_base = ali.api_base();
    let tc_base = tc.api_base();

    let panel = MockPanel::start("tok-t4-08").await.unwrap();
    let p_cf = alloc_tcp_port();
    let p_ali = alloc_tcp_port();
    let p_tc = alloc_tcp_port();
    let p_dp = alloc_tcp_port();
    let u1 = PanelUser::new(1, "40800001-0000-4000-8000-000000000001");

    let configs = [
        (1, p_cf, "cloudflare", "CF_DNS_API_TOKEN=cf-t4-08", "cf.e2e.test"),
        (2, p_ali, "alidns", "ALICLOUD_ACCESS_KEY=ali-ak-08,ALICLOUD_SECRET_KEY=ali-sk-08", "ali.e2e.test"),
        (3, p_tc, "tencentcloud", "TENCENTCLOUD_SECRET_ID=tc-sid-08,TENCENTCLOUD_SECRET_KEY=tc-skey-08", "tc.e2e.test"),
        (4, p_dp, "dnspod", "DNSPOD_API_KEY=2024,legacy-dnspod-tok", "dp.e2e.test"),
    ];
    for (nid, port, provider, dns_env, zone) in configs {
        panel.set_v2_config(
            nid,
            V2ConfigBuilder::new("vless", port)
                .tls(
                    1,
                    json!({
                        "cert_mode": "dns",
                        "provider": provider,
                        "dns_env": dns_env,
                        "server_name": zone,
                        "server_names": [format!("*.{zone}"), zone],
                    }),
                )
                .build(),
        );
        panel.set_users(nid, Some("v2node"), vec![u1.clone()]);
    }

    let mut cfg_builder = NodeConfigBuilder::new(ws.data_dir()).acme_email("acme@e2e.test");
    for (nid, _, _, _, _) in configs {
        cfg_builder = cfg_builder.add_node(NodeSpec::xiaoboard(panel.url(), nid, "tok-t4-08"));
    }
    cfg_builder.write_to(&ws.config_path()).unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(
        &bin,
        &ws.config_path(),
        &[
            ("RUST_MIN_STACK", "8388608"),
            ("TUNNIX_ACME_DIRECTORY", &dir_url),
            ("V2NODE_ACME_DIRECTORY", &dir_url),
            ("TUNNIX_ACME_CA_CERT", &ca_str),
            ("V2NODE_ACME_CA_CERT", &ca_str),
            ("SSL_CERT_FILE", &ca_str),
            ("TUNNIX_DOH_URL", &doh_url),
            ("V2NODE_DOH_URL", &doh_url),
            ("TUNNIX_CF_API_BASE", &cf_base),
            ("V2NODE_CF_API_BASE", &cf_base),
            ("TUNNIX_ALIDNS_API_BASE", &ali_base),
            ("V2NODE_ALIDNS_API_BASE", &ali_base),
            ("TUNNIX_TENCENTCLOUD_API_BASE", &tc_base),
            ("V2NODE_TENCENTCLOUD_API_BASE", &tc_base),
            ("TUNNIX_DNSPOD_API_BASE", &tc_base),
            ("V2NODE_DNSPOD_API_BASE", &tc_base),
        ],
    )
    .unwrap();

    for (_, port, _, _, zone) in configs {
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        node.wait_for_port_open(addr, Duration::from_secs(60))
            .await
            .unwrap();
        for sni in [format!("sub.{zone}"), zone.to_string()] {
            let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
            let tls = wrap_tls(
                Box::new(tcp),
                &sni,
                Some(acme.ca_cert_pem()),
                &[b"http/1.1"],
                None,
            )
            .await
            .unwrap();
            let mut s = vless_connect(tls, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
                .await
                .unwrap();
            assert_stream_echo(&mut s, format!("acme-ok-{sni}").as_bytes()).await;
        }
    }

    let orders = acme.issued_orders();
    assert_eq!(orders.len(), 4, "expected 4 issued ACME orders, got {orders:?}");
    for (_, _, _, _, zone) in configs {
        let expected_set = BTreeSet::from([format!("*.{zone}"), zone.to_string()]);
        assert!(
            orders.iter().any(|o| {
                o.cert_pem.is_some()
                    && o.csr_sans.iter().cloned().collect::<BTreeSet<_>>() == expected_set
            }),
            "missing wildcard+apex SAN order for {zone}: {orders:?}"
        );
        let challenge = format!("_acme-challenge.{zone}");
        assert!(dns_store.txt_values(&challenge).is_empty());
    }

    let logs = dns_store.logs_snapshot();
    assert!(logs.iter().all(|l| !l.fqdn.as_deref().unwrap_or("").contains('*')));
    for kind in [
        DnsProviderKind::Cloudflare,
        DnsProviderKind::Aliyun,
        DnsProviderKind::TencentCloud,
        DnsProviderKind::DnspodLegacy,
    ] {
        assert!(
            logs.iter().any(|l| l.provider == kind && l.auth_verified),
            "expected auth_verified log for {kind:?}"
        );
    }
    assert_node_healthy(&mut node);
}

// ============================================================================
// Scenario 9: Graceful SIGINT / SIGTERM shutdown & 7-protocol accounting integrity
// ============================================================================

#[tokio::test]
async fn t4_09_graceful_shutdown_sigint_sigterm_accounting_integrity() {
    let echo = TcpEchoServer::start().await.unwrap();
    let bin = resolve_node_bin(false).unwrap();

    #[cfg(unix)]
    let modes = [false, true]; // SIGTERM then SIGINT
    #[cfg(not(unix))]
    let modes = [false]; // Windows teardown flush fallback

    for use_sigint in modes {
        let panel = MockPanel::start("tok-t4-09").await.unwrap();
        let ws = TempWorkspace::new().unwrap();

        let p_vl = alloc_tcp_port();
        let p_vm = alloc_tcp_port();
        let p_tr = alloc_tcp_port();
        let p_any = alloc_tcp_port();
        let p_hy2 = alloc_udp_port();
        let p_tuic = alloc_udp_port();
        let p_ss = alloc_dual_port();

        let users: Vec<PanelUser> = (1u64..=7)
            .map(|uid| PanelUser::new(uid, format!("40900001-0000-4000-8000-{uid:012}")))
            .collect();
        let payloads_len = [4096usize, 3072, 2048, 2560, 3584, 1536, 1024];

        let (tls_tr, ca_tr, _) = write_self_signed_tls_settings(&ws, "t4_09_tr", "tr9.e2e.test");
        let (tls_any, ca_any, _) = write_self_signed_tls_settings(&ws, "t4_09_any", "any9.e2e.test");
        let (tls_hy, _, _) = write_self_signed_tls_settings(&ws, "t4_09_hy", "hy9.e2e.test");
        let (tls_tuic, _, _) = write_self_signed_tls_settings(&ws, "t4_09_tuic", "tuic9.e2e.test");
        let sk = ss2022_server_key("1700000000", 16);
        let uk7 = ss2022_user_key(&users[6].uuid, 16);

        let pull_sec = if cfg!(unix) { 60 } else { 1 };
        panel.set_v2_config(1, V2ConfigBuilder::new("vless", p_vl).intervals(json!(60), json!(pull_sec)).build());
        panel.set_v2_config(2, V2ConfigBuilder::new("vmess", p_vm).intervals(json!(60), json!(pull_sec)).build());
        panel.set_v2_config(3, V2ConfigBuilder::new("trojan", p_tr).tls(1, tls_tr).intervals(json!(60), json!(pull_sec)).build());
        panel.set_v2_config(
            4,
            V2ConfigBuilder::new("anytls", p_any)
                .tls(1, tls_any)
                .padding_scheme(vec!["stop=4".into(), "0=100-200".into()])
                .intervals(json!(60), json!(pull_sec))
                .build(),
        );
        panel.set_v2_config(5, V2ConfigBuilder::new("hysteria2", p_hy2).tls(1, tls_hy).intervals(json!(60), json!(pull_sec)).build());
        panel.set_v2_config(6, V2ConfigBuilder::new("tuic", p_tuic).tls(1, tls_tuic).intervals(json!(60), json!(pull_sec)).build());
        panel.set_v2_config(
            7,
            V2ConfigBuilder::new("shadowsocks", p_ss)
                .cipher("2022-blake3-aes-128-gcm")
                .server_key_override(Some(sk.clone()))
                .intervals(json!(60), json!(pull_sec))
                .build(),
        );
        for nid in 1i64..=7 {
            panel.set_users(nid, Some("v2node"), vec![users[(nid - 1) as usize].clone()]);
        }

        let mut cfg_builder = NodeConfigBuilder::new(ws.data_dir());
        for nid in 1i64..=7 {
            cfg_builder = cfg_builder.add_node(NodeSpec::xiaoboard(panel.url(), nid, "tok-t4-09"));
        }
        cfg_builder.write_to(&ws.config_path()).unwrap();

        let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
        let a_vl: SocketAddr = format!("127.0.0.1:{p_vl}").parse().unwrap();
        let a_vm: SocketAddr = format!("127.0.0.1:{p_vm}").parse().unwrap();
        let a_tr: SocketAddr = format!("127.0.0.1:{p_tr}").parse().unwrap();
        let a_any: SocketAddr = format!("127.0.0.1:{p_any}").parse().unwrap();
        let a_hy2: SocketAddr = format!("127.0.0.1:{p_hy2}").parse().unwrap();
        let a_tuic: SocketAddr = format!("127.0.0.1:{p_tuic}").parse().unwrap();
        let a_ss: SocketAddr = format!("127.0.0.1:{p_ss}").parse().unwrap();
        for a in [a_vl, a_vm, a_tr, a_any, a_ss] {
            node.wait_for_port_open(a, Duration::from_secs(10)).await.unwrap();
        }

        // 1. VLESS
        assert_eq!(
            vless_tcp_echo(a_vl, &users[0].uuid, echo.addr(), &vec![0x11u8; payloads_len[0]])
                .await
                .unwrap()
                .len(),
            payloads_len[0]
        );
        // 2. VMess
        let tcp_vm = tcp_connect_timeout(a_vm, DEFAULT_IO_TIMEOUT).await.unwrap();
        let mut s_vm = vmess_aead_connect(
            Box::new(tcp_vm),
            &users[1].uuid,
            &echo.addr().into(),
            VmessCipher::Aes128Gcm,
        )
        .await
        .unwrap();
        assert_stream_echo(&mut s_vm, &vec![0x22u8; payloads_len[1]]).await;
        drop(s_vm);
        // 3. Trojan
        let tcp_tr = tcp_connect_timeout(a_tr, DEFAULT_IO_TIMEOUT).await.unwrap();
        let tls_tr_s = wrap_tls(Box::new(tcp_tr), "tr9.e2e.test", Some(&ca_tr), &[b"http/1.1"], None)
            .await
            .unwrap();
        let mut s_tr = trojan_connect(tls_tr_s, &users[2].uuid, &echo.addr().into())
            .await
            .unwrap();
        assert_stream_echo(&mut s_tr, &vec![0x33u8; payloads_len[2]]).await;
        drop(s_tr);
        // 4. AnyTLS
        let tcp_any = tcp_connect_timeout(a_any, DEFAULT_IO_TIMEOUT).await.unwrap();
        let tls_any_s = wrap_tls(Box::new(tcp_any), "any9.e2e.test", Some(&ca_any), &[b"http/1.1"], None)
            .await
            .unwrap();
        let mut s_any = anytls_connect(tls_any_s, &users[3].uuid, &echo.addr().into(), 256)
            .await
            .unwrap();
        assert_stream_echo(&mut s_any, &vec![0x44u8; payloads_len[3]]).await;
        drop(s_any);
        // 5. Hysteria2
        let (hy2, _) = connect_hy2_ready(a_hy2, "hy9.e2e.test", &users[4].uuid, None).await;
        let mut s_hy = hy2.open_tcp(&echo.addr().into()).await.unwrap();
        assert_stream_echo(&mut s_hy, &vec![0x55u8; payloads_len[4]]).await;
        drop(s_hy);
        hy2.close();
        // 6. TUIC
        let tuic = connect_tuic_ready(a_tuic, "tuic9.e2e.test", &users[5].uuid, false).await;
        let mut s_tuic = tuic.open_tcp(&echo.addr().into()).await.unwrap();
        assert_stream_echo(&mut s_tuic, &vec![0x66u8; payloads_len[5]]).await;
        drop(s_tuic);
        tuic.close();
        // 7. Shadowsocks 2022 TCP
        let tcp_ss = tcp_connect_timeout(a_ss, DEFAULT_IO_TIMEOUT).await.unwrap();
        let mut s_ss = ss_tcp_connect(
            Box::new(tcp_ss),
            "2022-blake3-aes-128-gcm",
            &uk7,
            Some(&sk),
            &echo.addr().into(),
        )
        .await
        .unwrap();
        assert_stream_echo(&mut s_ss, &vec![0x77u8; payloads_len[6]]).await;
        drop(s_ss);

        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            panel.pushes_snapshot().is_empty(),
            "push_interval=60 must not have pushed before graceful shutdown"
        );

        #[cfg(unix)]
        {
            let status = node
                .shutdown_graceful(use_sigint, Duration::from_secs(10))
                .unwrap();
            assert!(status.success(), "graceful exit failed (sigint={use_sigint}): {status}");
        }

        #[cfg(not(unix))]
        {
            let _ = use_sigint;
            // Windows TerminateProcess cannot deliver POSIX SIGINT/SIGTERM; trigger forced teardown flush on port reload
            let new_ports = [
                alloc_tcp_port(),
                alloc_tcp_port(),
                alloc_tcp_port(),
                alloc_tcp_port(),
                alloc_udp_port(),
                alloc_udp_port(),
                alloc_dual_port(),
            ];
            panel.set_v2_config(1, V2ConfigBuilder::new("vless", new_ports[0]).intervals(json!(60), json!(1)).build());
            panel.set_v2_config(2, V2ConfigBuilder::new("vmess", new_ports[1]).intervals(json!(60), json!(1)).build());
            let (t_tr2, _, _) = write_self_signed_tls_settings(&ws, "t4_09_tr2", "tr9.e2e.test");
            let (t_any2, _, _) = write_self_signed_tls_settings(&ws, "t4_09_any2", "any9.e2e.test");
            let (t_hy2, _, _) = write_self_signed_tls_settings(&ws, "t4_09_hy2", "hy9.e2e.test");
            let (t_tuic2, _, _) = write_self_signed_tls_settings(&ws, "t4_09_tuic2", "tuic9.e2e.test");
            panel.set_v2_config(3, V2ConfigBuilder::new("trojan", new_ports[2]).tls(1, t_tr2).intervals(json!(60), json!(1)).build());
            panel.set_v2_config(4, V2ConfigBuilder::new("anytls", new_ports[3]).tls(1, t_any2).intervals(json!(60), json!(1)).build());
            panel.set_v2_config(5, V2ConfigBuilder::new("hysteria2", new_ports[4]).tls(1, t_hy2).intervals(json!(60), json!(1)).build());
            panel.set_v2_config(6, V2ConfigBuilder::new("tuic", new_ports[5]).tls(1, t_tuic2).intervals(json!(60), json!(1)).build());
            panel.set_v2_config(
                7,
                V2ConfigBuilder::new("shadowsocks", new_ports[6])
                    .cipher("2022-blake3-aes-128-gcm")
                    .server_key_override(Some(sk.clone()))
                    .intervals(json!(60), json!(1))
                    .build(),
            );
            for p in [new_ports[0], new_ports[1], new_ports[2], new_ports[3], new_ports[6]] {
                node.wait_for_port_open(
                    format!("127.0.0.1:{p}").parse().unwrap(),
                    Duration::from_secs(10),
                )
                .await
                .unwrap();
            }
        }

        for nid in 1i64..=7 {
            let uid = nid as u64;
            let expected = payloads_len[(nid - 1) as usize] as i64;
            let pushed = wait_for_node_pushed_at_least(
                &panel,
                nid,
                Some("v2node"),
                uid,
                expected,
                Duration::from_secs(5),
            )
            .await;
            if nid == 4 {
                assert!(
                    pushed[0] >= expected && pushed[0] < expected + 150
                        && pushed[1] >= expected && pushed[1] < expected + 150,
                    "node 4 (anytls) push={pushed:?}"
                );
            } else {
                assert_eq!(pushed, [expected, expected], "node {nid} push={pushed:?}");
            }
        }
    }
}

// ============================================================================
// Scenario 10: Hardened installer & CLI lifecycle E2E
// ============================================================================

#[tokio::test]
async fn t4_10_hardened_installer_and_cli_lifecycle_e2e() {
    // 1. CLI full lifecycle
    let ver = run_cli(&["version"], &[]).unwrap();
    assert!(ver.success, "version stderr={}", ver.stderr);
    assert!(ver.stdout.contains("(core "), "version stdout={}", ver.stdout);

    let ver_flag = run_cli(&["--version"], &[]).unwrap();
    assert!(ver_flag.success);
    assert_eq!(ver_flag.stdout, ver.stdout);

    let xk = run_cli(&["x25519"], &[]).unwrap();
    assert!(xk.success, "x25519 stderr={}", xk.stderr);
    let priv_line = xk
        .stdout
        .lines()
        .find(|l| l.starts_with("Private key:"))
        .expect("Private key line");
    let pub_line = xk
        .stdout
        .lines()
        .find(|l| l.starts_with("Public key:"))
        .expect("Public key line");
    assert_eq!(
        B64_URL_NOPAD
            .decode(priv_line.trim_start_matches("Private key:").trim())
            .unwrap()
            .len(),
        32
    );
    assert_eq!(
        B64_URL_NOPAD
            .decode(pub_line.trim_start_matches("Public key:").trim())
            .unwrap()
            .len(),
        32
    );

    let ws = TempWorkspace::new().unwrap();
    let cfg_str = ws.config_path().display().to_string();

    let add1 = run_cli(
        &[
            "add-node",
            "-c",
            &cfg_str,
            "--panel",
            "v2board",
            "--node-type",
            "vless",
            "--api-host",
            "https://panel-a.example",
            "--node-id",
            "10",
            "--api-key",
            "tok-a",
        ],
        &[],
    )
    .unwrap();
    assert!(add1.success, "add1 stderr={}", add1.stderr);

    let add2 = run_cli(
        &[
            "add-node",
            "-c",
            &cfg_str,
            "--panel",
            "xiaoboard",
            "--api-host",
            "https://panel-b.example",
            "--node-id",
            "20",
            "--api-key",
            "tok-b",
        ],
        &[],
    )
    .unwrap();
    assert!(add2.success, "add2 stderr={}", add2.stderr);

    let chk2 = run_cli(&["check", "-c", &cfg_str], &[]).unwrap();
    assert!(chk2.success);
    assert!(chk2.stdout.contains("OK: 2 node(s)"), "chk2={}", chk2.stdout);

    let rm1 = run_cli(
        &[
            "remove-node",
            "-c",
            &cfg_str,
            "--api-host",
            "https://panel-a.example",
            "--node-id",
            "10",
        ],
        &[],
    )
    .unwrap();
    assert!(rm1.success, "rm1 stderr={}", rm1.stderr);

    let chk1 = run_cli(&["check", "-c", &cfg_str], &[]).unwrap();
    assert!(chk1.success);
    assert!(chk1.stdout.contains("OK: 1 node(s)"), "chk1={}", chk1.stdout);

    let rm_again = run_cli(
        &[
            "remove-node",
            "-c",
            &cfg_str,
            "--api-host",
            "https://panel-a.example",
            "--node-id",
            "10",
        ],
        &[],
    )
    .unwrap();
    assert!(!rm_again.success, "removing already removed node must exit nonzero");

    // 2. Sandboxed scripts/install.sh verification
    let script_path = repo_root().join("scripts/install.sh");
    let bash = find_bash_exe().expect("bash executable not found");
    let syntax = Command::new(&bash)
        .args(["-n", &script_path.display().to_string()])
        .output()
        .unwrap();
    assert!(
        syntax.status.success(),
        "bash -n failed: {}",
        String::from_utf8_lossy(&syntax.stderr)
    );

    for fail_mode in [
        InstallSha256Mode::Missing404,
        InstallSha256Mode::Mismatch,
        InstallSha256Mode::TamperedTarball,
    ] {
        let res = run_install_sh_sandboxed(fail_mode)
            .await
            .expect("run sandboxed install.sh");
        assert!(
            !res.stderr.contains("must be run as root"),
            "sandbox must neutralize EUID check"
        );
        assert!(
            !res.success,
            "install.sh must fail closed under {fail_mode:?}"
        );
        assert!(
            res.curl_urls.iter().any(|u| u.ends_with(".sha256")),
            "install.sh must request .sha256 under {fail_mode:?}, urls={:?}",
            res.curl_urls
        );
        assert!(
            !res.tar_invoked && !res.installed_binary_exists,
            "install.sh must abort BEFORE tar/install under {fail_mode:?}"
        );
    }

    let valid = run_install_sh_sandboxed(InstallSha256Mode::Valid)
        .await
        .expect("run sandboxed install.sh valid");
    assert!(valid.success, "valid install failed: {}", valid.stderr);
    assert!(valid.sha256sum_invoked);
    assert!(valid.tar_invoked);
    assert!(valid.installed_binary_exists);
}
