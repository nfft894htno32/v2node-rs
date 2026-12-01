use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use e2e_tests::clients::protocols::{ss_tcp_connect, ss2022_encode_eih};
use e2e_tests::clients::proxy_proto::encode_v1_tcp4;
use e2e_tests::clients::ss_udp::SsUdpClient;
use e2e_tests::clients::{BoxStream, DEFAULT_IO_TIMEOUT, TargetAddr, tcp_connect_timeout};
use e2e_tests::fixtures::{
    PanelUser, V2ConfigBuilder, ss2022_server_key, ss2022_user_key, vless_tcp_echo,
};
use e2e_tests::mock_panel::{EndpointKind, MockPanel, PanelFault};
use e2e_tests::mock_upstream::{Socks5StubServer, TcpEchoServer};
use e2e_tests::node_runner::{
    InstallSha256Mode, NodeConfigBuilder, NodeProcess, NodeSpec, resolve_node_bin,
    run_install_sh_sandboxed,
};
use e2e_tests::{TempWorkspace, alloc_dual_port, alloc_tcp_port, repo_root};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::TcpStream;

async fn try_stream_echo(stream: &mut BoxStream, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
    tokio::time::timeout(DEFAULT_IO_TIMEOUT, async {
        stream.write_all(payload).await?;
        stream.flush().await?;
        let mut got = vec![0u8; payload.len()];
        stream.read_exact(&mut got).await?;
        anyhow::ensure!(got == payload, "echo mismatch");
        Ok(got)
    })
    .await?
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

struct WireTapStream {
    inner: TcpStream,
    captured: Arc<Mutex<Vec<u8>>>,
}

impl AsyncRead for WireTapStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for WireTapStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll {
            self.captured.lock().unwrap().extend_from_slice(&buf[..*n]);
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn t5_ss_tcp_replay_and_forged_eih_rejected_before_admit() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t5-ss-tcp").await.unwrap();
    let p_legacy = alloc_tcp_port();
    let p_2022_aes = alloc_tcp_port();
    let p_2022_chacha = alloc_tcp_port();

    let u_legacy = PanelUser::new(1, "550e8400-e29b-41d4-a716-446655440001").with_device_limit(1);
    let u_aes = PanelUser::new(2, "550e8400-e29b-41d4-a716-446655440002").with_device_limit(1);
    let u_chacha = PanelUser::new(3, "550e8400-e29b-41d4-a716-446655440003").with_device_limit(1);

    let sk_aes = ss2022_server_key("1700000001", 16);
    let sk_chacha = ss2022_server_key("1700000002", 32);
    let uk_aes = ss2022_user_key(&u_aes.uuid, 16);
    let uk_chacha = ss2022_user_key(&u_chacha.uuid, 32);

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("shadowsocks", p_legacy)
            .cipher("aes-128-gcm")
            .network_settings(json!({ "acceptProxyProtocol": true }))
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u_legacy.clone()]);

    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("shadowsocks", p_2022_aes)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(sk_aes.clone()))
            .network_settings(json!({ "acceptProxyProtocol": true }))
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u_aes.clone()]);

    panel.set_v2_config(
        3,
        V2ConfigBuilder::new("shadowsocks", p_2022_chacha)
            .cipher("2022-blake3-chacha20-poly1305")
            .server_key_override(Some(sk_chacha.clone()))
            .network_settings(json!({ "acceptProxyProtocol": true }))
            .intervals(json!(1), json!(1))
            .build(),
    );
    panel.set_users(3, Some("v2node"), vec![u_chacha.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t5-ss-tcp"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-t5-ss-tcp"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 3, "tok-t5-ss-tcp"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr_legacy: SocketAddr = format!("127.0.0.1:{p_legacy}").parse().unwrap();
    let addr_aes: SocketAddr = format!("127.0.0.1:{p_2022_aes}").parse().unwrap();
    let addr_chacha: SocketAddr = format!("127.0.0.1:{p_2022_chacha}").parse().unwrap();
    node.wait_for_port_open(addr_legacy, Duration::from_secs(10))
        .await
        .unwrap();
    node.wait_for_port_open(addr_aes, Duration::from_secs(10))
        .await
        .unwrap();
    node.wait_for_port_open(addr_chacha, Duration::from_secs(10))
        .await
        .unwrap();

    let ip1: SocketAddrV4 = "198.51.100.11:40001".parse().unwrap();
    let ip2: SocketAddrV4 = "203.0.113.22:40002".parse().unwrap();
    let dst_v4: SocketAddrV4 = "127.0.0.1:443".parse().unwrap();
    let target: TargetAddr = echo.addr().into();

    // Helper: connect with PROXY v1 ip1, capture SS wire handshake bytes, and verify echo.
    async fn capture_and_echo(
        node_addr: SocketAddr,
        src_ip: SocketAddrV4,
        dst_v4: SocketAddrV4,
        cipher: &str,
        secret: &str,
        sk: Option<&str>,
        target: &TargetAddr,
    ) -> Vec<u8> {
        let mut raw = tcp_connect_timeout(node_addr, DEFAULT_IO_TIMEOUT)
            .await
            .unwrap();
        raw.write_all(&encode_v1_tcp4(src_ip, dst_v4))
            .await
            .unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let tap = WireTapStream {
            inner: raw,
            captured: Arc::clone(&captured),
        };
        let mut s = ss_tcp_connect(Box::new(tap), cipher, secret, sk, target)
            .await
            .unwrap();
        let got = try_stream_echo(&mut s, b"t5-ip1-ok").await.unwrap();
        assert_eq!(got, b"t5-ip1-ok");
        captured.lock().unwrap().clone()
    }

    async fn replay_from_ip2(
        node_addr: SocketAddr,
        ip2: SocketAddrV4,
        dst_v4: SocketAddrV4,
        wire: &[u8],
    ) {
        let mut s = tcp_connect_timeout(node_addr, DEFAULT_IO_TIMEOUT)
            .await
            .unwrap();
        s.write_all(&encode_v1_tcp4(ip2, dst_v4)).await.unwrap();
        s.write_all(wire).await.unwrap();
        s.flush().await.unwrap();
        let mut buf = [0u8; 64];
        let res = tokio::time::timeout(Duration::from_millis(600), s.read(&mut buf)).await;
        match res {
            Ok(Ok(0)) | Ok(Err(_)) => {}
            other => panic!("replayed SS TCP handshake from ip2 must fail/EOF, got {other:?}"),
        }
    }

    // 1. Legacy AEAD replay from ip2 rejected before bind_user.
    let wire_legacy = capture_and_echo(
        addr_legacy,
        ip1,
        dst_v4,
        "aes-128-gcm",
        &u_legacy.uuid,
        None,
        &target,
    )
    .await;
    replay_from_ip2(addr_legacy, ip2, dst_v4, &wire_legacy).await;

    // 2. SS-2022 AES replay + forged EIH from ip2 rejected before bind_user.
    let wire_aes = capture_and_echo(
        addr_aes,
        ip1,
        dst_v4,
        "2022-blake3-aes-128-gcm",
        &uk_aes,
        Some(&sk_aes),
        &target,
    )
    .await;
    replay_from_ip2(addr_aes, ip2, dst_v4, &wire_aes).await;

    // Forged EIH (valid server PSK EIH for uid=2 + garbage fixed header) from ip2.
    let sk_bytes = B64_STD.decode(sk_aes.trim()).unwrap();
    let uk_bytes = B64_STD.decode(uk_aes.trim()).unwrap();
    let forged_salt = [0x7Au8; 16];
    let forged_eih = ss2022_encode_eih(&sk_bytes, &uk_bytes, &forged_salt).unwrap();
    let mut forged_wire = Vec::new();
    forged_wire.extend_from_slice(&forged_salt);
    forged_wire.extend_from_slice(&forged_eih);
    forged_wire.extend_from_slice(&[0xFFu8; 48]);
    replay_from_ip2(addr_aes, ip2, dst_v4, &forged_wire).await;

    // 3. SS-2022 ChaCha replay from ip2 rejected before bind_user.
    let wire_chacha = capture_and_echo(
        addr_chacha,
        ip1,
        dst_v4,
        "2022-blake3-chacha20-poly1305",
        &uk_chacha,
        None,
        &target,
    )
    .await;
    replay_from_ip2(addr_chacha, ip2, dst_v4, &wire_chacha).await;

    // Wait for /alive pushes across all 3 nodes and verify ip2 NEVER appears and ip1 keeps its slot.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let a1 = panel.alives_for_node(1, Some("v2node"));
        let a2 = panel.alives_for_node(2, Some("v2node"));
        let a3 = panel.alives_for_node(3, Some("v2node"));
        if !a1.is_empty() && !a2.is_empty() && !a3.is_empty() {
            for (nid, recs) in [(1, a1), (2, a2), (3, a3)] {
                let all_ips: Vec<String> = recs
                    .into_iter()
                    .flat_map(|r| r.ips.into_values().flatten())
                    .collect();
                assert!(
                    all_ips.iter().any(|ip| ip == "198.51.100.11"),
                    "node {nid} expected ip1 in alive records, got {all_ips:?}"
                );
                assert!(
                    !all_ips.iter().any(|ip| ip == "203.0.113.22"),
                    "node {nid} leaked unauthenticated ip2 into alive records: {all_ips:?}"
                );
            }
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for /alive pushes across 3 nodes"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Confirm ip1 still owns its device_limit = 1 slot on all 3 nodes.
    let _ = capture_and_echo(
        addr_legacy,
        ip1,
        dst_v4,
        "aes-128-gcm",
        &u_legacy.uuid,
        None,
        &target,
    )
    .await;
    let _ = capture_and_echo(
        addr_aes,
        ip1,
        dst_v4,
        "2022-blake3-aes-128-gcm",
        &uk_aes,
        Some(&sk_aes),
        &target,
    )
    .await;
    let _ = capture_and_echo(
        addr_chacha,
        ip1,
        dst_v4,
        "2022-blake3-chacha20-poly1305",
        &uk_chacha,
        None,
        &target,
    )
    .await;
}

#[tokio::test]
async fn t5_builder_xhttp_empty_string_coercion_and_scoped_ipv6_reality() {
    let panel = MockPanel::start("tok-t5-builder").await.unwrap();
    let p_xhttp = alloc_tcp_port();
    let p_reality = alloc_tcp_port();
    let u1 = PanelUser::new(1, "550e8400-e29b-41d4-a716-446655440010");

    // Node 1: xhttp inbound + xhttp detour outbound with "" in numeric/bool/range/xmux/limits/pool fields
    let detour_json = json!({
        "protocol": "vless",
        "address": "127.0.0.1",
        "port": 443,
        "network": "xhttp",
        "xhttp_settings": {
            "path": "/detour",
            "httpVersion": "",
            "xPaddingBytes": "",
            "noGRPCHeader": "",
            "scMaxEachPostBytes": "",
            "scMinPostsIntervalMs": "  ",
            "downloadIdleTimeoutSecs": "",
            "packetPipelineDepth": "",
            "limits": {
                "max_sessions": "",
                "max_requests_per_connection": "",
                "setup_timeout_secs": "  "
            },
            "pool": {
                "max_connections": "",
                "idle_timeout_secs": "",
                "h2_receive_admission": ""
            }
        }
    })
    .to_string();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", p_xhttp)
            .network("xhttp")
            .network_settings(json!({
                "path": "/xh-empty",
                "extra": {
                    "xPaddingBytes": "",
                    "xPaddingObfsMode": "  ",
                    "noSSEHeader": "",
                    "noGRPCHeader": "",
                    "scMaxEachPostBytes": "",
                    "scMaxBufferedPosts": " ",
                    "scMinPostsIntervalMs": "",
                    "scStreamUpServerSecs": "  ",
                    "serverMaxHeaderBytes": "",
                    "xmux": {
                        "maxConnections": "",
                        "cMaxReuseTimes": " ",
                        "hKeepAlivePeriod": ""
                    },
                    "downloadSettings": { "port": "" }
                }
            }))
            .routes(vec![json!({
                "id": 1,
                "match": ["example.com"],
                "action": "route",
                "action_value": detour_json
            })])
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    // Node 2: REALITY with scoped IPv6 dest "[fe80::1%12]:8443" (must not double-port!)
    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("vless", p_reality)
            .tls(
                2,
                json!({
                    "dest": "[fe80::1%12]:8443",
                    "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "server_names": ["www.example.com"],
                    "short_ids": [""]
                }),
            )
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u1]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t5-builder"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-t5-builder"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    node.wait_for_port_open(
        format!("127.0.0.1:{p_xhttp}").parse().unwrap(),
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    node.wait_for_port_open(
        format!("127.0.0.1:{p_reality}").parse().unwrap(),
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    assert!(node.try_wait().unwrap().is_none());
}

#[tokio::test]
async fn t5_install_sh_rejects_single_line_sha256_with_wrong_filename() {
    let res = run_install_sh_sandboxed(InstallSha256Mode::WrongFilename)
        .await
        .unwrap();
    assert!(
        !res.success,
        "install.sh must fail closed when single-line .sha256 names a different archive: stdout={}\nstderr={}",
        res.stdout,
        res.stderr
    );
    assert!(
        !res.tar_invoked,
        "tar must never execute when .sha256 filename validation fails"
    );
    assert!(!res.installed_binary_exists);
    assert!(
        res.stderr.contains("missing SHA256 checksum for"),
        "expected missing checksum filename error, got stderr={}",
        res.stderr
    );
}

#[test]
fn t5_gitattributes_enforces_lf_on_shell_scripts() {
    let root = repo_root();
    let gitattrs = root.join(".gitattributes");
    assert!(gitattrs.is_file(), "root .gitattributes must exist");
    let content = std::fs::read_to_string(&gitattrs).unwrap();
    assert!(
        content.lines().any(|l| l.trim() == "*.sh text eol=lf"),
        ".gitattributes must contain `*.sh text eol=lf`, got:\n{content}"
    );

    let out = Command::new("git")
        .args([
            "-C",
            &root.display().to_string(),
            "ls-files",
            "--eol",
            "scripts/install.sh",
        ])
        .output()
        .expect("git ls-files --eol scripts/install.sh");
    assert!(out.status.success());
    let line = String::from_utf8_lossy(&out.stdout);
    assert!(
        line.contains("i/lf") && line.contains("w/lf") && line.contains("eol=lf"),
        "scripts/install.sh must have LF EOL and eol=lf gitattribute, got: {line}"
    );
}

#[tokio::test]
async fn t5_push_alive_failure_preserves_online_ips_for_next_push() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t5-alive").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "550e8400-e29b-41d4-a716-446655440020");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .intervals(json!(1), json!(60))
            .min_traffic(0, 1) // device_online_min_traffic = 1 KB = 1000 B
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    panel.inject_fault(
        EndpointKind::Alive,
        PanelFault::Http500("transient alive failure".into()),
    );

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t5-alive"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10))
        .await
        .unwrap();

    // Send 2048 bytes (> 1000 B device_online_min_traffic) once.
    let payload = vec![0x42u8; 2048];
    assert_eq!(
        vless_tcp_echo(addr, &u1.uuid, echo.addr(), &payload)
            .await
            .unwrap(),
        payload
    );

    // Wait for the injected 500 failure on /alive, then the automatic recovery push with 200.
    panel
        .wait_for_requests(
            |rs| {
                let saw_500 = rs
                    .iter()
                    .any(|r| r.path == "/api/v1/server/UniProxy/alive" && r.status_returned == 500);
                let saw_200 = rs
                    .iter()
                    .any(|r| r.path == "/api/v1/server/UniProxy/alive" && r.status_returned == 200);
                saw_500 && saw_200
            },
            Duration::from_secs(6),
        )
        .await
        .unwrap();

    let alives = panel.alives_for_node(1, Some("v2node"));
    assert!(
        !alives.is_empty(),
        "expected preserved online IP to be delivered on retry push"
    );
    let ips = alives.last().unwrap().ips.get(&1).cloned().unwrap_or_default();
    assert!(
        ips.iter().any(|ip| ip == "127.0.0.1"),
        "expected 127.0.0.1 preserved across failed push_alive, got {ips:?}"
    );
}

#[tokio::test]
async fn t5_isolated_block_port_53_with_default_out_socks() {
    let tcp_echo = TcpEchoServer::start().await.unwrap();
    let socks = Socks5StubServer::start().await.unwrap();
    let panel = MockPanel::start("tok-t5-bp53").await.unwrap();
    let port = alloc_dual_port();
    let u1 = PanelUser::new(1, "550e8400-e29b-41d4-a716-446655440030");
    let sk = ss2022_server_key("1700000003", 16);
    let uk = ss2022_user_key(&u1.uuid, 16);

    let socks_out = json!({
        "tag": "default-socks",
        "protocol": "socks",
        "settings": { "servers": [{ "address": "127.0.0.1", "port": socks.addr().port() }] }
    })
    .to_string();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("shadowsocks", port)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(sk.clone()))
            .routes(vec![
                json!({ "id": 1, "match": ["53"], "action": "block_port", "action_value": null }),
                json!({ "id": 2, "match": [], "action": "default_out", "action_value": socks_out }),
            ])
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .dns_hijack(true)
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-t5-bp53"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10))
        .await
        .unwrap();

    // 1. UDP:53 must be blocked BEFORE default_out:socks (even with DnsHijack=true; Socks5StubServer untouched).
    let udp_cli = SsUdpClient::new(addr, "2022-blake3-aes-128-gcm", &uk, Some(&sk)).unwrap();
    let dns_target = TargetAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 53), 53));
    udp_cli
        .send_to(&dns_target, &build_dns_a_query(0x4321, "bp53.e2e.test"))
        .await
        .unwrap();
    assert!(
        udp_cli.recv_reply(Duration::from_millis(600)).await.is_err(),
        "UDP:53 must be blocked by block_port:[\"53\"]"
    );
    assert!(
        socks.dialed_targets.lock().unwrap().is_empty(),
        "Socks5StubServer must receive 0 dials for blocked UDP port 53"
    );

    // 2. TCP:53 must also be blocked BEFORE default_out:socks.
    let tcp_53_res = async {
        let raw = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await?;
        let mut s = ss_tcp_connect(
            Box::new(raw),
            "2022-blake3-aes-128-gcm",
            &uk,
            Some(&sk),
            &dns_target,
        )
        .await?;
        try_stream_echo(&mut s, b"tcp53").await
    }
    .await;
    assert!(tcp_53_res.is_err(), "TCP:53 must be blocked by block_port:[\"53\"]");
    assert!(
        socks.dialed_targets.lock().unwrap().is_empty(),
        "Socks5StubServer must receive 0 dials for blocked TCP port 53"
    );

    // 3. Non-53 TCP must forward via default_out:socks.
    let tcp_raw = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut tcp_s = ss_tcp_connect(
        Box::new(tcp_raw),
        "2022-blake3-aes-128-gcm",
        &uk,
        Some(&sk),
        &tcp_echo.addr().into(),
    )
    .await
    .unwrap();
    assert_eq!(
        try_stream_echo(&mut tcp_s, b"tcp-via-socks")
            .await
            .unwrap(),
        b"tcp-via-socks"
    );

    let dialed = socks.dialed_targets.lock().unwrap().clone();
    assert_eq!(dialed, vec![("127.0.0.1".to_string(), tcp_echo.addr().port())]);
    assert!(node.try_wait().unwrap().is_none());
}
