use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use e2e_tests::clients::protocols::{
    Hysteria2Client, TuicClient, VlessOptions, VmessCipher, anytls_connect, ss_tcp_connect,
    trojan_connect, vless_connect, vmess_aead_connect,
};
use e2e_tests::clients::proxy_proto::{ProxyV2Cmd, encode_v1_tcp4, encode_v2_tcp4};
use e2e_tests::clients::transports::{
    RealityParams, XhttpClientConfig, XhttpPacketUpClient, connect_grpc, connect_h2,
    connect_httpupgrade, connect_reality, connect_ws, connect_xhttp_stream, wrap_tcp_http_obfs,
    wrap_tls,
};
use e2e_tests::clients::{BoxStream, DEFAULT_IO_TIMEOUT, tcp_connect_timeout};
use e2e_tests::fixtures::{
    PanelUser, V1ConfigBuilder, V2ConfigBuilder, generate_ech_keypair, generate_reality_keypair,
    ss2022_server_key, ss2022_user_key,
};
use e2e_tests::mock_panel::MockPanel;
use e2e_tests::mock_upstream::{HttpSniProbeServer, TcpEchoServer, UdpEchoServer};
use e2e_tests::node_runner::{NodeConfigBuilder, NodeProcess, NodeSpec, resolve_node_bin};
use e2e_tests::{TempWorkspace, alloc_tcp_port, alloc_udp_port};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

fn write_self_signed_tls_settings(ws: &TempWorkspace, tag: &str, domain: &str) -> (Value, String) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec![domain.to_string(), "127.0.0.1".to_string()]).unwrap();
    let cert_pem = cert.pem();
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
    (settings, cert_pem)
}

async fn assert_stream_echo(stream: &mut BoxStream, payload: &[u8]) {
    tokio::time::timeout(DEFAULT_IO_TIMEOUT, async {
        stream.write_all(payload).await?;
        stream.flush().await?;
        let mut got = vec![0u8; payload.len()];
        stream.read_exact(&mut got).await?;
        anyhow::ensure!(
            got == payload,
            "echo mismatch: got {:?}, expected {:?}",
            String::from_utf8_lossy(&got),
            String::from_utf8_lossy(payload)
        );
        Ok::<_, anyhow::Error>(())
    })
    .await
    .expect("echo I/O timed out")
    .expect("echo I/O failed");
}

// ============================================================================
// F8: xhttp / splithttp extra parity (5 tests)
// ============================================================================

#[tokio::test]
async fn f8_t1_xhttp_stream_one_vless_tls_echo() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f8-1").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "10100000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, ca_pem) = write_self_signed_tls_settings(&ws, "f8_1", "xh1.example.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("xhttp")
            .network_settings(json!({
                "path": "/xh-one",
                "host": "xh1.example.test",
                "mode": "stream-one"
            }))
            .tls(1, tls_settings)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f8-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls = wrap_tls(
        Box::new(tcp),
        "xh1.example.test",
        Some(&ca_pem),
        &[b"h2"],
        None,
    )
    .await
    .unwrap();
    let (xh, meta) = connect_xhttp_stream(
        tls,
        None,
        &XhttpClientConfig {
            mode: "stream-one".to_string(),
            path: "/xh-one".to_string(),
            host: "xh1.example.test".to_string(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(meta.status, 200);
    let mut vless = vless_connect(xh, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    assert_stream_echo(&mut vless, b"f8-xhttp-stream-one").await;
}

#[tokio::test]
async fn f8_t1_xhttp_stream_up_headers_and_xpadding_obfs() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f8-2").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "10200000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, ca_pem) = write_self_signed_tls_settings(&ws, "f8_2", "xh2.example.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("xhttp")
            .network_settings(json!({
                "path": "/xh-up",
                "host": "xh2.example.test",
                "mode": "stream-up",
                "extra": {
                    "xPaddingObfsMode": true,
                    "xPaddingBytes": "16-64",
                    "headers": {
                        "X-Test-Client": "v2node-e2e"
                    }
                }
            }))
            .tls(1, tls_settings)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f8-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls = wrap_tls(
        Box::new(tcp),
        "xh2.example.test",
        Some(&ca_pem),
        &[b"h2"],
        None,
    )
    .await
    .unwrap();
    let (xh, meta) = connect_xhttp_stream(
        tls,
        None,
        &XhttpClientConfig {
            mode: "stream-up".to_string(),
            path: "/xh-up".to_string(),
            host: "xh2.example.test".to_string(),
            headers: vec![("X-Test-Client".to_string(), "v2node-e2e".to_string())],
            x_padding_obfs_mode: true,
            x_padding_len: 24,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(meta.status, 200);
    let mut vless = vless_connect(xh, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    assert_stream_echo(&mut vless, b"f8-xhttp-stream-up-obfs").await;
}

#[tokio::test]
async fn f8_t1_xhttp_packet_up_sc_max_buffered_posts_and_xmux() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f8-3").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "10300000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, ca_pem) = write_self_signed_tls_settings(&ws, "f8_3", "xh3.example.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("xhttp")
            .network_settings(json!({
                "path": "/xh-pkt",
                "host": "xh3.example.test",
                "mode": "packet-up",
                "extra": {
                    "scMaxBufferedPosts": 30,
                    "scMaxEachPostBytes": 1000000,
                    "scMinPostsIntervalMs": 0,
                    "xmux": {
                        "maxConcurrency": "8",
                        "hKeepAlivePeriod": 30
                    }
                }
            }))
            .tls(1, tls_settings)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f8-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls = wrap_tls(
        Box::new(tcp),
        "xh3.example.test",
        Some(&ca_pem),
        &[b"h2"],
        None,
    )
    .await
    .unwrap();
    let mut client = XhttpPacketUpClient::connect(
        tls,
        None,
        XhttpClientConfig {
            mode: "packet-up".to_string(),
            path: "/xh-pkt".to_string(),
            host: "xh3.example.test".to_string(),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let parsed_uuid = *uuid::Uuid::parse_str(&u1.uuid).unwrap().as_bytes();
    let mut vless_req = e2e_tests::clients::protocols::encode_vless_request_header(
        parsed_uuid,
        &[],
        0x01,
        &echo.addr().into(),
    )
    .unwrap();
    let payload = b"packet-up-echo-ok";
    vless_req.extend_from_slice(payload);

    let st = client.post_chunk(0, &vless_req).await.unwrap();
    assert_eq!(st, 200);
    let resp = client.read_exact_downlink(2 + payload.len()).await.unwrap();
    assert_eq!(resp[0], 0x00);
    assert_eq!(&resp[2..], payload);
}

#[tokio::test]
async fn f8_t1_xhttp_no_grpc_header_and_no_sse_header() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f8-4").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "10400000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, ca_pem) = write_self_signed_tls_settings(&ws, "f8_4", "xh4.example.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("xhttp")
            .network_settings(json!({
                "path": "/xh-nohdr",
                "host": "xh4.example.test",
                "mode": "stream-up",
                "extra": {
                    "noGRPCHeader": true,
                    "noSSEHeader": true
                }
            }))
            .tls(1, tls_settings)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f8-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls = wrap_tls(
        Box::new(tcp),
        "xh4.example.test",
        Some(&ca_pem),
        &[b"h2"],
        None,
    )
    .await
    .unwrap();
    let (xh, meta) = connect_xhttp_stream(
        tls,
        None,
        &XhttpClientConfig {
            mode: "stream-up".to_string(),
            path: "/xh-nohdr".to_string(),
            host: "xh4.example.test".to_string(),
            no_grpc_header: true,
            no_sse_header: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(meta.status, 200);
    assert!(
        meta.content_type
            .as_deref()
            .is_none_or(|ct| !ct.contains("text/event-stream")),
        "noSSEHeader: true must suppress text/event-stream Content-Type, got {:?}",
        meta.content_type
    );
    let mut vless = vless_connect(xh, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    assert_stream_echo(&mut vless, b"f8-no-sse-grpc").await;
}

#[tokio::test]
async fn f8_t1_xhttp_splithttp_alias_and_download_settings() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f8-5").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "10500000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, ca_pem) = write_self_signed_tls_settings(&ws, "f8_5", "xh5.example.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("splithttp")
            .network_settings(json!({
                "path": "/split-alias",
                "host": "xh5.example.test",
                "mode": "stream-up",
                "extra": {
                    "scStreamUpServerSecs": "10-20",
                    "downloadSettings": {
                        "address": "127.0.0.1",
                        "port": port,
                        "network": "xhttp",
                        "security": "tls",
                        "xhttpSettings": {
                            "path": "/split-alias"
                        }
                    }
                }
            }))
            .tls(1, tls_settings)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f8-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let tcp_up = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls_up = wrap_tls(
        Box::new(tcp_up),
        "xh5.example.test",
        Some(&ca_pem),
        &[b"h2"],
        None,
    )
    .await
    .unwrap();
    let tcp_dn = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls_dn = wrap_tls(
        Box::new(tcp_dn),
        "xh5.example.test",
        Some(&ca_pem),
        &[b"h2"],
        None,
    )
    .await
    .unwrap();

    let (xh, meta) = connect_xhttp_stream(
        tls_up,
        Some(tls_dn),
        &XhttpClientConfig {
            mode: "stream-up".to_string(),
            path: "/split-alias".to_string(),
            host: "xh5.example.test".to_string(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(meta.status, 200);
    let mut vless = vless_connect(xh, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    assert_stream_echo(&mut vless, b"f8-splithttp-download-settings").await;
}

// ============================================================================
// F9: Transports (ws/httpupgrade/http/tcp/grpc), PROXY protocol, ECH, REALITY (6 tests)
// ============================================================================

#[tokio::test]
async fn f9_t1_ws_and_httpupgrade_host_headers() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f9-1").await.unwrap();
    let p_ws = alloc_tcp_port();
    let p_upg = alloc_tcp_port();
    let u1 = PanelUser::new(1, "20100000-0000-4000-8000-000000000001");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vmess", p_ws)
            .network("ws")
            .network_settings(json!({
                "path": "/ws-path",
                "headers": {
                    "Host": "ws.example.test",
                    "X-Edge": "yes"
                }
            }))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("vless", p_upg)
            .network("httpupgrade")
            .network_settings(json!({
                "path": "/upg-path",
                "host": "upg.example.test"
            }))
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u1.clone()]);

    let ws_dir = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws_dir.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f9-1"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f9-1"))
        .write_to(&ws_dir.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws_dir.config_path(), &[]).unwrap();
    let addr_ws: SocketAddr = format!("127.0.0.1:{p_ws}").parse().unwrap();
    let addr_upg: SocketAddr = format!("127.0.0.1:{p_upg}").parse().unwrap();
    node.wait_for_port_open(addr_ws, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(addr_upg, Duration::from_secs(10)).await.unwrap();

    // 1. VMess over WebSocket
    let tcp1 = tcp_connect_timeout(addr_ws, DEFAULT_IO_TIMEOUT).await.unwrap();
    let ws_stream = connect_ws(
        Box::new(tcp1),
        "ws.example.test",
        "/ws-path",
        &[("X-Edge", "yes")],
    )
    .await
    .unwrap();
    let mut vmess = vmess_aead_connect(
        ws_stream,
        &u1.uuid,
        &echo.addr().into(),
        VmessCipher::Aes128Gcm,
    )
    .await
    .unwrap();
    assert_stream_echo(&mut vmess, b"f9-vmess-ws").await;

    // 2. VLESS over HTTPUpgrade
    let tcp2 = tcp_connect_timeout(addr_upg, DEFAULT_IO_TIMEOUT).await.unwrap();
    let upg_stream = connect_httpupgrade(Box::new(tcp2), "upg.example.test", "/upg-path", &[])
        .await
        .unwrap();
    let mut vless = vless_connect(
        upg_stream,
        &u1.uuid,
        &echo.addr().into(),
        &VlessOptions::default(),
    )
    .await
    .unwrap();
    assert_stream_echo(&mut vless, b"f9-vless-httpupgrade").await;
}

#[tokio::test]
async fn f9_t1_network_http_h2_and_tcp_http_obfs() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f9-2").await.unwrap();
    let p_h2 = alloc_tcp_port();
    let p_obfs = alloc_tcp_port();
    let u1 = PanelUser::new(1, "20200000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, ca_pem) = write_self_signed_tls_settings(&ws, "f9_2", "h2.example.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", p_h2)
            .network("http")
            .network_settings(json!({
                "host": ["h2.example.test"],
                "path": "/h2-tun"
            }))
            .tls(1, tls_settings)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("vmess", p_obfs)
            .network("tcp")
            .network_settings(json!({
                "header": {
                    "type": "http",
                    "request": {
                        "path": ["/tcp-obfs"],
                        "headers": {
                            "Host": ["obfs.example.test"]
                        }
                    }
                }
            }))
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f9-2"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f9-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr_h2: SocketAddr = format!("127.0.0.1:{p_h2}").parse().unwrap();
    let addr_obfs: SocketAddr = format!("127.0.0.1:{p_obfs}").parse().unwrap();
    node.wait_for_port_open(addr_h2, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(addr_obfs, Duration::from_secs(10)).await.unwrap();

    // 1. network: "http" (H2)
    let tcp1 = tcp_connect_timeout(addr_h2, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls1 = wrap_tls(
        Box::new(tcp1),
        "h2.example.test",
        Some(&ca_pem),
        &[b"h2"],
        None,
    )
    .await
    .unwrap();
    let h2 = connect_h2(tls1, "h2.example.test", "/h2-tun", &[])
        .await
        .unwrap();
    let mut vless = vless_connect(h2, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    assert_stream_echo(&mut vless, b"f9-network-http-h2").await;

    // 2. TCP with HTTP header obfs
    let tcp2 = tcp_connect_timeout(addr_obfs, DEFAULT_IO_TIMEOUT).await.unwrap();
    let obfs = wrap_tcp_http_obfs(Box::new(tcp2), "obfs.example.test", "/tcp-obfs");
    let mut vmess = vmess_aead_connect(
        obfs,
        &u1.uuid,
        &echo.addr().into(),
        VmessCipher::ChaCha20Poly1305,
    )
    .await
    .unwrap();
    assert_stream_echo(&mut vmess, b"f9-tcp-http-obfs").await;
}

#[tokio::test]
async fn f9_t1_grpc_trojan_and_anytls_padding_scheme() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f9-3").await.unwrap();
    let p_tr = alloc_tcp_port();
    let p_any = alloc_tcp_port();
    let u1 = PanelUser::new(1, "20300000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_tr, ca_tr) = write_self_signed_tls_settings(&ws, "f9_tr", "tr.example.test");
    let (tls_any, ca_any) = write_self_signed_tls_settings(&ws, "f9_any", "any.example.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("trojan", p_tr)
            .network("grpc")
            .network_settings(json!({
                "serviceName": "TrojanGrpc",
                "multiMode": false
            }))
            .tls(1, tls_tr)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("anytls", p_any)
            .network("tcp")
            .tls(1, tls_any)
            .padding_scheme(vec![
                "stop=8".to_string(),
                "0=30-30".to_string(),
                "1=100-400".to_string(),
            ])
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f9-3"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f9-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr_tr: SocketAddr = format!("127.0.0.1:{p_tr}").parse().unwrap();
    let addr_any: SocketAddr = format!("127.0.0.1:{p_any}").parse().unwrap();
    node.wait_for_port_open(addr_tr, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(addr_any, Duration::from_secs(10)).await.unwrap();

    // 1. Trojan over gRPC
    let tcp1 = tcp_connect_timeout(addr_tr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls1 = wrap_tls(
        Box::new(tcp1),
        "tr.example.test",
        Some(&ca_tr),
        &[b"h2"],
        None,
    )
    .await
    .unwrap();
    let grpc = connect_grpc(tls1, "tr.example.test", "TrojanGrpc", false)
        .await
        .unwrap();
    let mut trojan = trojan_connect(grpc, &u1.uuid, &echo.addr().into())
        .await
        .unwrap();
    assert_stream_echo(&mut trojan, b"f9-trojan-grpc").await;

    // 2. AnyTLS with padding_scheme
    let tcp2 = tcp_connect_timeout(addr_any, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls2 = wrap_tls(
        Box::new(tcp2),
        "any.example.test",
        Some(&ca_any),
        &[],
        None,
    )
    .await
    .unwrap();
    let mut any = anytls_connect(tls2, &u1.uuid, &echo.addr().into(), 30)
        .await
        .unwrap();
    assert_stream_echo(&mut any, b"f9-anytls-padding").await;
}

#[tokio::test]
async fn f9_t1_accept_proxy_protocol_v1_v2_and_trusted_xff() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f9-4").await.unwrap();
    let p_pp = alloc_tcp_port();
    let p_xff = alloc_tcp_port();
    let u1 = PanelUser::new(1, "20400000-0000-4000-8000-000000000001");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", p_pp)
            .network("tcp")
            .network_settings(json!({ "acceptProxyProtocol": true }))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("vless", p_xff)
            .network("ws")
            .network_settings(json!({ "path": "/xff" }))
            .extra_field("trusted_x_forwarded_for", json!(["127.0.0.1"]))
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u1.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f9-4"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f9-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr_pp: SocketAddr = format!("127.0.0.1:{p_pp}").parse().unwrap();
    let addr_xff: SocketAddr = format!("127.0.0.1:{p_xff}").parse().unwrap();
    node.wait_for_port_open(addr_pp, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(addr_xff, Duration::from_secs(10)).await.unwrap();

    let spoof_src = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 77), 43210);
    let dst = SocketAddrV4::new(Ipv4Addr::LOCALHOST, p_pp);

    // 1. PROXY protocol v1
    let mut tcp1 = tcp_connect_timeout(addr_pp, DEFAULT_IO_TIMEOUT).await.unwrap();
    tcp1.write_all(&encode_v1_tcp4(spoof_src, dst)).await.unwrap();
    let mut v1_stream = vless_connect(
        Box::new(tcp1),
        &u1.uuid,
        &echo.addr().into(),
        &VlessOptions::default(),
    )
    .await
    .unwrap();
    assert_stream_echo(&mut v1_stream, b"f9-proxy-v1").await;

    // 2. PROXY protocol v2
    let mut tcp2 = tcp_connect_timeout(addr_pp, DEFAULT_IO_TIMEOUT).await.unwrap();
    tcp2.write_all(&encode_v2_tcp4(ProxyV2Cmd::Proxy, spoof_src, dst, &[]))
        .await
        .unwrap();
    let mut v2_stream = vless_connect(
        Box::new(tcp2),
        &u1.uuid,
        &echo.addr().into(),
        &VlessOptions::default(),
    )
    .await
    .unwrap();
    assert_stream_echo(&mut v2_stream, b"f9-proxy-v2").await;

    // 3. WS with trusted_x_forwarded_for
    let tcp3 = tcp_connect_timeout(addr_xff, DEFAULT_IO_TIMEOUT).await.unwrap();
    let ws3 = connect_ws(
        Box::new(tcp3),
        "xff.example.test",
        "/xff",
        &[("X-Forwarded-For", "203.0.113.99")],
    )
    .await
    .unwrap();
    let mut vless_xff = vless_connect(
        ws3,
        &u1.uuid,
        &echo.addr().into(),
        &VlessOptions::default(),
    )
    .await
    .unwrap();
    assert_stream_echo(&mut vless_xff, b"f9-trusted-xff").await;

    // Verify /alive records trusted X-Forwarded-For IP (203.0.113.99) for node 2
    panel
        .wait_for_requests(
            |_| {
                panel
                    .alives_snapshot()
                    .iter()
                    .any(|r| r.node_id == 2 && !r.ips.is_empty())
            },
            Duration::from_secs(5),
        )
        .await
        .expect("node 2 must report /alive for trusted X-Forwarded-For connection");
    let alives = panel.alives_snapshot();
    assert!(!alives.is_empty(), "alives_snapshot must not be empty");
    let node2_ips: Vec<&str> = alives
        .iter()
        .filter(|r| r.node_id == 2)
        .flat_map(|r| r.ips.values().flat_map(|v| v.iter().map(String::as_str)))
        .collect();
    assert!(
        node2_ips.iter().any(|ip| ip.contains("203.0.113.99")),
        "trusted X-Forwarded-For IP 203.0.113.99 must be recorded in /alive, saw {node2_ips:?}"
    );
}

#[tokio::test]
async fn f9_t1_tls_ech_custom_keypair_handshake() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f9-5").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "20500000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (mut tls_settings, ca_pem) = write_self_signed_tls_settings(&ws, "f9_5", "inner.ech.test");
    let (ech_config_b64, ech_key_b64) = generate_ech_keypair("public.ech.test").unwrap();
    tls_settings["ech"] = json!("custom");
    tls_settings["ech_server_name"] = json!("public.ech.test");
    tls_settings["ech_config"] = json!(ech_config_b64);
    tls_settings["ech_key"] = json!(ech_key_b64);

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("tcp")
            .tls(1, tls_settings)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f9-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls = wrap_tls(
        Box::new(tcp),
        "inner.ech.test",
        Some(&ca_pem),
        &[],
        Some(&ech_config_b64),
    )
    .await
    .unwrap();
    let mut vless = vless_connect(tls, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    assert_stream_echo(&mut vless, b"f9-ech-custom").await;
}

#[tokio::test]
async fn f9_t1_vless_vision_and_reality_xver_handshake() {
    let echo = TcpEchoServer::start().await.unwrap();
    let fallback_dest = HttpSniProbeServer::start_tls(vec!["reality.example.test".into()])
        .await
        .unwrap();
    let panel = MockPanel::start("tok-f9-6").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "20600000-0000-4000-8000-000000000001");
    let (priv_b64, pub_b64, short_id) = generate_reality_keypair();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("tcp")
            .flow(Some("xtls-rprx-vision".to_string()))
            .tls(
                2,
                json!({
                    "server_names": ["reality.example.test"],
                    "dest": "127.0.0.1",
                    "server_port": fallback_dest.addr().port().to_string(),
                    "private_key": priv_b64,
                    "short_ids": [short_id.clone()],
                    "xver": "0"
                }),
            )
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f9-6"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let reality = connect_reality(
        Box::new(tcp),
        &RealityParams {
            sni: "reality.example.test".to_string(),
            server_pub_b64url: pub_b64,
            short_id_hex: short_id,
            valid_auth: true,
            timestamp_override: None,
        },
    )
    .await
    .unwrap();
    let mut vless = vless_connect(
        Box::new(reality),
        &u1.uuid,
        &echo.addr().into(),
        &VlessOptions {
            flow: Some("xtls-rprx-vision".to_string()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_stream_echo(&mut vless, b"f9-vless-vision-reality").await;
}

// ============================================================================
// F10: Hysteria2 bandwidth parity & Salamander obfs (5 tests)
// ============================================================================

#[tokio::test]
async fn f10_t1_hysteria2_ignore_client_bandwidth_both_zero() {
    let tcp_echo = TcpEchoServer::start().await.unwrap();
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f10-1").await.unwrap();
    let port = alloc_udp_port();
    let u1 = PanelUser::new(1, "30100000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, _) = write_self_signed_tls_settings(&ws, "f10_1", "hy1.example.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("hysteria2", port)
            .bandwidth(0, 0)
            .tls(1, tls_settings)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f10-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    node.wait_for_log("started", Duration::from_secs(10))
        .await
        .ok();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let (client, status) = Hysteria2Client::connect(addr, "hy1.example.test", &u1.uuid, None)
        .await
        .unwrap();
    assert_eq!(status, 233);

    let mut tcp_s = client.open_tcp(&tcp_echo.addr().into()).await.unwrap();
    assert_stream_echo(&mut tcp_s, b"f10-hy2-zero-bw-tcp").await;

    client
        .send_udp(1, 1, &udp_echo.addr().into(), b"f10-hy2-udp")
        .unwrap();
    let (_sid, _pid, _fid, _fc, _a, got_udp) = client.recv_udp().await.unwrap();
    assert_eq!(got_udp, b"f10-hy2-udp");
    client.close();
}

#[tokio::test]
async fn f10_t1_hysteria2_symmetric_up_down_mbps() {
    let tcp_echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f10-2").await.unwrap();
    let port = alloc_udp_port();
    let u1 = PanelUser::new(1, "30200000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, _) = write_self_signed_tls_settings(&ws, "f10_2", "hy2.example.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("hysteria2", port)
            .bandwidth(50, 50)
            .tls(1, tls_settings)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f10-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let _node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;

    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let (client, status) = Hysteria2Client::connect(addr, "hy2.example.test", &u1.uuid, None)
        .await
        .unwrap();
    assert_eq!(status, 233);
    let mut tcp_s = client.open_tcp(&tcp_echo.addr().into()).await.unwrap();
    assert_stream_echo(&mut tcp_s, b"f10-hy2-sym-50").await;
    client.close();
}

#[tokio::test]
async fn f10_t1_hysteria2_single_side_zero_up_only() {
    let tcp_echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f10-3").await.unwrap();
    let port = alloc_udp_port();
    let u1 = PanelUser::new(1, "30300000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, _) = write_self_signed_tls_settings(&ws, "f10_3", "hy3.example.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("hysteria2", port)
            .bandwidth(100, 0)
            .tls(1, tls_settings)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f10-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(node.try_wait().unwrap().is_none());

    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let (client, status) = Hysteria2Client::connect(addr, "hy3.example.test", &u1.uuid, None)
        .await
        .unwrap();
    assert_eq!(status, 233);
    let mut tcp_s = client.open_tcp(&tcp_echo.addr().into()).await.unwrap();
    assert_stream_echo(&mut tcp_s, b"f10-hy2-up100-down0").await;
    client.close();
}

#[tokio::test]
async fn f10_t1_hysteria2_single_side_zero_down_only() {
    let tcp_echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f10-4").await.unwrap();
    let port = alloc_udp_port();
    let u1 = PanelUser::new(1, "30400000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, _) = write_self_signed_tls_settings(&ws, "f10_4", "hy4.example.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("hysteria2", port)
            .bandwidth(0, 100)
            .tls(1, tls_settings)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f10-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(node.try_wait().unwrap().is_none());

    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let (client, status) = Hysteria2Client::connect(addr, "hy4.example.test", &u1.uuid, None)
        .await
        .unwrap();
    assert_eq!(status, 233);
    let mut tcp_s = client.open_tcp(&tcp_echo.addr().into()).await.unwrap();
    assert_stream_echo(&mut tcp_s, b"f10-hy2-up0-down100").await;
    client.close();
}

#[tokio::test]
async fn f10_t1_hysteria2_salamander_v2_and_v1_obfs_password_aliases() {
    let tcp_echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f10-5").await.unwrap();
    let p_v2 = alloc_udp_port();
    let p_v1 = alloc_udp_port();
    let u1 = PanelUser::new(1, "30500000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls1, _) = write_self_signed_tls_settings(&ws, "f10_5a", "sal1.example.test");
    let (tls2, _) = write_self_signed_tls_settings(&ws, "f10_5b", "sal2.example.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("hysteria2", p_v2)
            .obfs(Some("salamander".to_string()), Some("sal-secret-v2".to_string()))
            .tls(1, tls1)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    panel.set_v1_config(
        2,
        Some("hysteria"),
        V1ConfigBuilder::hysteria2(p_v1, "salamander", "sal-secret-v1")
            .field("tls", json!(1))
            .field("tls_settings", tls2)
            .build(),
    );
    panel.set_users(2, Some("hysteria"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f10-5"))
        .add_node(NodeSpec::v2board(panel.url(), 2, "tok-f10-5", "hysteria2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let _node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;

    let a_v2: SocketAddr = format!("127.0.0.1:{p_v2}").parse().unwrap();
    let (c1, st1) = Hysteria2Client::connect(a_v2, "sal1.example.test", &u1.uuid, Some("sal-secret-v2"))
        .await
        .unwrap();
    assert_eq!(st1, 233);
    let mut s1 = c1.open_tcp(&tcp_echo.addr().into()).await.unwrap();
    assert_stream_echo(&mut s1, b"f10-salamander-v2").await;
    c1.close();

    let a_v1: SocketAddr = format!("127.0.0.1:{p_v1}").parse().unwrap();
    let (c2, st2) = Hysteria2Client::connect(a_v1, "sal2.example.test", &u1.uuid, Some("sal-secret-v1"))
        .await
        .unwrap();
    assert_eq!(st2, 233);
    let mut s2 = c2.open_tcp(&tcp_echo.addr().into()).await.unwrap();
    assert_stream_echo(&mut s2, b"f10-salamander-v1").await;
    c2.close();
}

// ============================================================================
// F11: TUIC & SS-2022 full suite (5 tests)
// ============================================================================

#[tokio::test]
async fn f11_t1_tuic_v5_congestion_control_bbr_cubic_new_reno() {
    let tcp_echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f11-1").await.unwrap();
    let u1 = PanelUser::new(1, "40100000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let bin = resolve_node_bin(false).unwrap();

    for (idx, cc) in ["bbr", "cubic", "new_reno"].into_iter().enumerate() {
        let port = alloc_udp_port();
        let node_id = (idx + 1) as i64;
        let (tls_settings, _) =
            write_self_signed_tls_settings(&ws, &format!("f11_1_{cc}"), "tuic.example.test");
        panel.set_v2_config(
            node_id,
            V2ConfigBuilder::new("tuic", port)
                .congestion_control(cc)
                .tls(1, tls_settings)
                .build(),
        );
        panel.set_users(node_id, Some("v2node"), vec![u1.clone()]);

        let cfg_file = ws.root().join(format!("tuic_{cc}.json"));
        NodeConfigBuilder::new(ws.data_dir())
            .add_node(NodeSpec::xiaoboard(panel.url(), node_id, "tok-f11-1"))
            .write_to(&cfg_file)
            .unwrap();

        let _node = NodeProcess::spawn(&bin, &cfg_file, &[]).unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let client = TuicClient::connect(addr, "tuic.example.test", &u1.uuid, &u1.uuid, false)
            .await
            .unwrap();
        let mut stream = client.open_tcp(&tcp_echo.addr().into()).await.unwrap();
        assert_stream_echo(&mut stream, format!("f11-tuic-{cc}").as_bytes()).await;
        client.close();
    }
}

#[tokio::test]
async fn f11_t1_tuic_v5_zero_rtt_handshake_and_udp_packet() {
    let tcp_echo = TcpEchoServer::start().await.unwrap();
    let udp_echo = UdpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f11-2").await.unwrap();
    let port = alloc_udp_port();
    let u1 = PanelUser::new(1, "40200000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, _) = write_self_signed_tls_settings(&ws, "f11_2", "tuic0.example.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("tuic", port)
            .congestion_control("bbr")
            .zero_rtt_handshake(true)
            .tls(1, tls_settings)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f11-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(node.try_wait().unwrap().is_none());

    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let shared_ep = TuicClient::create_endpoint(true).unwrap();

    // 1. Initial 1-RTT connection on shared Endpoint to obtain TLS 1.3 NewSessionTicket
    let (init_client, init_0rtt) = TuicClient::connect_with_endpoint(
        &shared_ep,
        addr,
        "tuic0.example.test",
        &u1.uuid,
        &u1.uuid,
        false,
    )
    .await
    .unwrap();
    assert!(!init_0rtt);
    let mut init_stream = init_client.open_tcp(&tcp_echo.addr().into()).await.unwrap();
    assert_stream_echo(&mut init_stream, b"f11-tuic-1rtt-warmup").await;
    init_client.close();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 2. Genuine 0-RTT resumed connection via into_0rtt() on the same shared Endpoint
    let (mut client, used_0rtt) = TuicClient::connect_with_endpoint(
        &shared_ep,
        addr,
        "tuic0.example.test",
        &u1.uuid,
        &u1.uuid,
        true,
    )
    .await
    .unwrap();
    assert!(
        used_0rtt,
        "resumed TUIC connection on shared Endpoint must use genuine QUIC 0-RTT via into_0rtt()"
    );
    let mut stream = client.open_tcp(&tcp_echo.addr().into()).await.unwrap();
    assert_stream_echo(&mut stream, b"f11-tuic-0rtt-tcp").await;
    assert_eq!(
        client.await_zero_rtt_accepted().await,
        Some(true),
        "server must accept 0-RTT early data"
    );

    client
        .send_udp_packet(7, 1, &udp_echo.addr().into(), b"f11-tuic-udp")
        .unwrap();
    let (aid, pid, _ft, _fi, got) = client.recv_udp_packet().await.unwrap();
    assert_eq!(aid, 7);
    assert_eq!(pid, 0);
    assert_eq!(got, b"f11-tuic-udp");
    client.close();
    shared_ep.close(0u32.into(), b"done");
}

#[tokio::test]
async fn f11_t1_ss2022_aes_128_gcm_and_aes_256_gcm_tcp() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f11-3").await.unwrap();
    let p128 = alloc_tcp_port();
    let p256 = alloc_tcp_port();
    let u1 = PanelUser::new(1, "40300000-0000-4000-8000-000000000001");
    let sk128 = ss2022_server_key("1700000000", 16);
    let sk256 = ss2022_server_key("1700000000", 32);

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

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f11-3"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f11-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let a128: SocketAddr = format!("127.0.0.1:{p128}").parse().unwrap();
    let a256: SocketAddr = format!("127.0.0.1:{p256}").parse().unwrap();
    node.wait_for_port_open(a128, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(a256, Duration::from_secs(10)).await.unwrap();

    let tcp1 = tcp_connect_timeout(a128, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut s1 = ss_tcp_connect(
        Box::new(tcp1),
        "2022-blake3-aes-128-gcm",
        &ss2022_user_key(&u1.uuid, 16),
        Some(&sk128),
        &echo.addr().into(),
    )
    .await
    .unwrap();
    assert_stream_echo(&mut s1, b"f11-ss2022-aes128").await;

    let tcp2 = tcp_connect_timeout(a256, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut s2 = ss_tcp_connect(
        Box::new(tcp2),
        "2022-blake3-aes-256-gcm",
        &ss2022_user_key(&u1.uuid, 32),
        Some(&sk256),
        &echo.addr().into(),
    )
    .await
    .unwrap();
    assert_stream_echo(&mut s2, b"f11-ss2022-aes256").await;
}

#[tokio::test]
async fn f11_t1_ss2022_chacha20_poly1305_panel_and_omitted_server_key() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f11-4").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "40400000-0000-4000-8000-000000000001");

    let cfg = V2ConfigBuilder::new("shadowsocks", port)
        .cipher("2022-blake3-chacha20-poly1305")
        .build();
    assert!(cfg.get("server_key").is_none());
    panel.set_v2_config(1, cfg);
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f11-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut s = ss_tcp_connect(
        Box::new(tcp),
        "2022-blake3-chacha20-poly1305",
        &ss2022_user_key(&u1.uuid, 32),
        None,
        &echo.addr().into(),
    )
    .await
    .unwrap();
    assert_stream_echo(&mut s, b"f11-ss2022-chacha20").await;
}

#[tokio::test]
async fn f11_t1_ss_legacy_aead_and_http_header_obfs_tcp() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f11-5").await.unwrap();
    let p_aead = alloc_tcp_port();
    let p_obfs = alloc_tcp_port();
    let u1 = PanelUser::new(1, "40500000-0000-4000-8000-000000000001");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("shadowsocks", p_aead)
            .cipher("chacha20-ietf-poly1305")
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("shadowsocks", p_obfs)
            .cipher("aes-128-gcm")
            .network_settings(json!({
                "path": "/ss-http",
                "Host": "ss.example.test"
            }))
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u1.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f11-5"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f11-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let a1: SocketAddr = format!("127.0.0.1:{p_aead}").parse().unwrap();
    let a2: SocketAddr = format!("127.0.0.1:{p_obfs}").parse().unwrap();
    node.wait_for_port_open(a1, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(a2, Duration::from_secs(10)).await.unwrap();

    let tcp1 = tcp_connect_timeout(a1, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut s1 = ss_tcp_connect(
        Box::new(tcp1),
        "chacha20-ietf-poly1305",
        &u1.uuid,
        None,
        &echo.addr().into(),
    )
    .await
    .unwrap();
    assert_stream_echo(&mut s1, b"f11-legacy-chacha").await;

    let tcp2 = tcp_connect_timeout(a2, DEFAULT_IO_TIMEOUT).await.unwrap();
    let obfs = wrap_tcp_http_obfs(Box::new(tcp2), "ss.example.test", "/ss-http");
    let mut s2 = ss_tcp_connect(
        obfs,
        "aes-128-gcm",
        &u1.uuid,
        None,
        &echo.addr().into(),
    )
    .await
    .unwrap();
    assert_stream_echo(&mut s2, b"f11-legacy-http-obfs").await;
}
