use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use e2e_tests::clients::protocols::{
    Hysteria2Client, TuicClient, VlessOptions, VmessCipher, anytls_connect,
    encode_vless_request_header, parse_mlkem_config, ss_tcp_connect_with_params, trojan_connect,
    udp_send_raw_and_expect_no_reply, vless_connect, vmess_aead_connect,
};
use e2e_tests::clients::proxy_proto::{ProxyV2Cmd, encode_v2_tcp4};
use e2e_tests::clients::transports::{
    RealityParams, XhttpClientConfig, XhttpPacketUpClient, connect_h2, connect_httpupgrade,
    connect_reality, connect_ws, connect_xhttp_stream, wrap_tls,
};
use e2e_tests::clients::{BoxStream, DEFAULT_IO_TIMEOUT, tcp_connect_timeout};
use e2e_tests::fixtures::{
    PanelUser, V1ConfigBuilder, V2ConfigBuilder, generate_ech_keypair, generate_reality_keypair,
    ss2022_server_key, ss2022_user_key,
};
use e2e_tests::mock_panel::MockPanel;
use e2e_tests::mock_upstream::{HttpSniProbeServer, TcpEchoServer};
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

// ============================================================================
// F8: xhttp / splithttp extra boundaries (5 tests)
// ============================================================================

#[tokio::test]
async fn f8_t2_xhttp_uncoerced_string_extra_values() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f8-t2-1").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "50100000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, ca_pem) = write_self_signed_tls_settings(&ws, "f8_t2_1", "xhstr.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("xhttp")
            .network_settings(json!({
                "path": "/xh-str",
                "host": "xhstr.test",
                "mode": "stream-up",
                "extra": {
                    "xPaddingObfsMode": "true",
                    "noGRPCHeader": "true",
                    "noSSEHeader": "true",
                    "scMaxBufferedPosts": "20",
                    "xmux": {
                        "hKeepAlivePeriod": "15"
                    }
                }
            }))
            .tls(1, tls_settings)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f8-t2-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls = wrap_tls(Box::new(tcp), "xhstr.test", Some(&ca_pem), &[b"h2"], None)
        .await
        .unwrap();
    let (xh, meta) = connect_xhttp_stream(
        tls,
        None,
        &XhttpClientConfig {
            mode: "stream-up".to_string(),
            path: "/xh-str".to_string(),
            host: "xhstr.test".to_string(),
            x_padding_obfs_mode: true,
            no_grpc_header: true,
            no_sse_header: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(meta.status, 200);
    let mut vless = vless_connect(xh, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    try_stream_echo(&mut vless, b"f8-t2-str-extra").await.unwrap();
}

#[tokio::test]
async fn f8_t2_xhttp_mismatched_path_or_host_rejected() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f8-t2-2").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "50200000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, ca_pem) = write_self_signed_tls_settings(&ws, "f8_t2_2", "xhhost.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("xhttp")
            .network_settings(json!({
                "path": "/valid-xh",
                "host": "xhhost.test",
                "mode": "stream-one"
            }))
            .tls(1, tls_settings)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f8-t2-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    // Positive control on the same node
    let tcp_ok = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls_ok = wrap_tls(Box::new(tcp_ok), "xhhost.test", Some(&ca_pem), &[b"h2"], None)
        .await
        .unwrap();
    let (xh_ok, _) = connect_xhttp_stream(
        tls_ok,
        None,
        &XhttpClientConfig {
            mode: "stream-one".to_string(),
            path: "/valid-xh".to_string(),
            host: "xhhost.test".to_string(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let mut vless_ok = vless_connect(xh_ok, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    try_stream_echo(&mut vless_ok, b"xh-positive-ctrl").await.unwrap();

    // Wrong path
    let tcp1 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls1 = wrap_tls(Box::new(tcp1), "xhhost.test", Some(&ca_pem), &[b"h2"], None)
        .await
        .unwrap();
    assert!(
        connect_xhttp_stream(
            tls1,
            None,
            &XhttpClientConfig {
                mode: "stream-one".to_string(),
                path: "/wrong-xh".to_string(),
                host: "xhhost.test".to_string(),
                ..Default::default()
            },
        )
        .await
        .is_err(),
        "mismatched xhttp path must be rejected"
    );

    // Wrong host
    let tcp2 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls2 = wrap_tls(Box::new(tcp2), "xhhost.test", Some(&ca_pem), &[b"h2"], None)
        .await
        .unwrap();
    assert!(
        connect_xhttp_stream(
            tls2,
            None,
            &XhttpClientConfig {
                mode: "stream-one".to_string(),
                path: "/valid-xh".to_string(),
                host: "evil.test".to_string(),
                ..Default::default()
            },
        )
        .await
        .is_err(),
        "mismatched xhttp host must be rejected"
    );
    assert!(node.try_wait().unwrap().is_none());
}

#[tokio::test]
async fn f8_t2_xhttp_packet_up_out_of_order_and_buffered_posts_limit() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f8-t2-3").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "50300000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, ca_pem) = write_self_signed_tls_settings(&ws, "f8_t2_3", "xhpkt.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("xhttp")
            .network_settings(json!({
                "path": "/xh-buf",
                "host": "xhpkt.test",
                "mode": "packet-up",
                "extra": {
                    "scMaxBufferedPosts": 3
                }
            }))
            .tls(1, tls_settings)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f8-t2-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls = wrap_tls(Box::new(tcp), "xhpkt.test", Some(&ca_pem), &[b"h2"], None)
        .await
        .unwrap();
    let mut client = XhttpPacketUpClient::connect(
        tls,
        None,
        XhttpClientConfig {
            mode: "packet-up".to_string(),
            path: "/xh-buf".to_string(),
            host: "xhpkt.test".to_string(),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Send seq 50 (far exceeding scMaxBufferedPosts=3) -> must be rejected (non-200 or error)
    let over_res = client.post_chunk(50, b"too-far-ahead").await;
    if let Ok(st) = over_res {
        assert!(!st.is_success(), "seq beyond scMaxBufferedPosts must fail, got {st}");
    }

    // Reconnect and verify out-of-order within limit (seq 1 before seq 0) reassembles cleanly
    let tcp2 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls2 = wrap_tls(Box::new(tcp2), "xhpkt.test", Some(&ca_pem), &[b"h2"], None)
        .await
        .unwrap();
    let mut client2 = XhttpPacketUpClient::connect(
        tls2,
        None,
        XhttpClientConfig {
            mode: "packet-up".to_string(),
            path: "/xh-buf".to_string(),
            host: "xhpkt.test".to_string(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let parsed_uuid = *uuid::Uuid::parse_str(&u1.uuid).unwrap().as_bytes();
    let hdr = encode_vless_request_header(parsed_uuid, &[], 0x01, &echo.addr().into()).unwrap();
    let payload = b"ooo-reassembled";
    assert_eq!(client2.post_chunk(1, payload).await.unwrap(), 200);
    assert_eq!(client2.post_chunk(0, &hdr).await.unwrap(), 200);
    let resp = client2.read_exact_downlink(2 + payload.len()).await.unwrap();
    assert_eq!(&resp[2..], payload);
}

#[tokio::test]
async fn f8_t2_xhttp_custom_headers_and_max_each_post_bytes() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f8-t2-4").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "50400000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, ca_pem) = write_self_signed_tls_settings(&ws, "f8_t2_4", "xhmax.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("xhttp")
            .network_settings(json!({
                "path": "/xh-max",
                "host": "xhmax.test",
                "mode": "packet-up",
                "extra": {
                    "scMaxEachPostBytes": 64,
                    "headers": {
                        "X-Allowed": "1"
                    }
                }
            }))
            .tls(1, tls_settings)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f8-t2-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    // Server delivers configured extra.headers ("X-Allowed": "1") on HTTP responses
    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls = wrap_tls(Box::new(tcp), "xhmax.test", Some(&ca_pem), &[b"h2"], None)
        .await
        .unwrap();
    let mut client = XhttpPacketUpClient::connect(
        tls,
        None,
        XhttpClientConfig {
            mode: "packet-up".to_string(),
            path: "/xh-max".to_string(),
            host: "xhmax.test".to_string(),
            headers: vec![("X-Allowed".to_string(), "1".to_string())],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(client.meta.status, 200);
    assert!(
        client
            .meta
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("x-allowed") && v == "1"),
        "xhttp response must deliver configured extra.headers X-Allowed: 1, got {:?}",
        client.meta.headers
    );

    // Oversized POST > 64 bytes rejected
    let big = vec![b'A'; 256];
    if let Ok(st) = client.post_chunk(0, &big).await {
        assert!(!st.is_success(), "POST > scMaxEachPostBytes must fail, got {st}");
    }

    // Small POST <= 64 bytes succeeds
    let tcp2 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls2 = wrap_tls(Box::new(tcp2), "xhmax.test", Some(&ca_pem), &[b"h2"], None)
        .await
        .unwrap();
    let mut client2 = XhttpPacketUpClient::connect(
        tls2,
        None,
        XhttpClientConfig {
            mode: "packet-up".to_string(),
            path: "/xh-max".to_string(),
            host: "xhmax.test".to_string(),
            headers: vec![("X-Allowed".to_string(), "1".to_string())],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let parsed_uuid = *uuid::Uuid::parse_str(&u1.uuid).unwrap().as_bytes();
    let mut pkt =
        encode_vless_request_header(parsed_uuid, &[], 0x01, &echo.addr().into()).unwrap();
    pkt.extend_from_slice(b"small");
    assert!(pkt.len() <= 64);
    assert_eq!(client2.post_chunk(0, &pkt).await.unwrap(), 200);
    let resp = client2.read_exact_downlink(7).await.unwrap();
    assert_eq!(&resp[2..], b"small");
}

#[tokio::test]
async fn f8_t2_xhttp_null_and_empty_extra_defaults() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f8-t2-5").await.unwrap();
    let p1 = alloc_tcp_port();
    let p2 = alloc_tcp_port();
    let u1 = PanelUser::new(1, "50500000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls1, ca1) = write_self_signed_tls_settings(&ws, "f8_t2_5a", "xhnull.test");
    let (tls2, ca2) = write_self_signed_tls_settings(&ws, "f8_t2_5b", "xhempty.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", p1)
            .network("xhttp")
            .network_settings(json!({ "path": "/xh-null", "extra": null }))
            .tls(1, tls1)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("vless", p2)
            .network("xhttp")
            .network_settings(json!({ "path": "/xh-empty", "extra": {} }))
            .tls(1, tls2)
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f8-t2-5"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f8-t2-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let a1: SocketAddr = format!("127.0.0.1:{p1}").parse().unwrap();
    let a2: SocketAddr = format!("127.0.0.1:{p2}").parse().unwrap();
    node.wait_for_port_open(a1, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(a2, Duration::from_secs(10)).await.unwrap();

    for (addr, host, path, ca) in [
        (a1, "xhnull.test", "/xh-null", ca1),
        (a2, "xhempty.test", "/xh-empty", ca2),
    ] {
        let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
        let tls = wrap_tls(Box::new(tcp), host, Some(&ca), &[b"h2"], None)
            .await
            .unwrap();
        let (xh, _) = connect_xhttp_stream(
            tls,
            None,
            &XhttpClientConfig {
                mode: "stream-one".to_string(),
                path: path.to_string(),
                host: host.to_string(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let mut vless = vless_connect(xh, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
            .await
            .unwrap();
        try_stream_echo(&mut vless, b"null-empty-ok").await.unwrap();
    }
}

// ============================================================================
// F9: Transports, PROXY, ECH, REALITY boundaries (6 tests)
// ============================================================================

#[tokio::test]
async fn f9_t2_ws_httpupgrade_h2_wrong_host_or_path_rejected() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f9-t2-1").await.unwrap();
    let p_ws = alloc_tcp_port();
    let p_upg = alloc_tcp_port();
    let p_h2 = alloc_tcp_port();
    let u1 = PanelUser::new(1, "60100000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_h2, ca_h2) = write_self_signed_tls_settings(&ws, "f9_t2_1", "h2valid.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", p_ws)
            .network("ws")
            .network_settings(json!({ "path": "/ws-ok", "headers": { "Host": "wsok.test" } }))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("vless", p_upg)
            .network("httpupgrade")
            .network_settings(json!({ "path": "/upg-ok", "host": "upgok.test" }))
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u1.clone()]);

    panel.set_v2_config(
        3,
        V2ConfigBuilder::new("vless", p_h2)
            .network("http")
            .network_settings(json!({ "host": ["h2valid.test"], "path": "/h2-ok" }))
            .tls(1, tls_h2)
            .build(),
    );
    panel.set_users(3, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f9-t2-1"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f9-t2-1"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 3, "tok-f9-t2-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let a_ws: SocketAddr = format!("127.0.0.1:{p_ws}").parse().unwrap();
    let a_upg: SocketAddr = format!("127.0.0.1:{p_upg}").parse().unwrap();
    let a_h2: SocketAddr = format!("127.0.0.1:{p_h2}").parse().unwrap();
    node.wait_for_port_open(a_ws, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(a_upg, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(a_h2, Duration::from_secs(10)).await.unwrap();

    // Positive controls on the same active nodes
    let t_ws_ok = tcp_connect_timeout(a_ws, DEFAULT_IO_TIMEOUT).await.unwrap();
    let ws_ok = connect_ws(Box::new(t_ws_ok), "wsok.test", "/ws-ok", &[]).await.unwrap();
    let mut v_ws = vless_connect(ws_ok, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    try_stream_echo(&mut v_ws, b"ws-ok-ctrl").await.unwrap();

    let t_upg_ok = tcp_connect_timeout(a_upg, DEFAULT_IO_TIMEOUT).await.unwrap();
    let upg_ok = connect_httpupgrade(Box::new(t_upg_ok), "upgok.test", "/upg-ok", &[])
        .await
        .unwrap();
    let mut v_upg = vless_connect(upg_ok, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    try_stream_echo(&mut v_upg, b"upg-ok-ctrl").await.unwrap();

    let t_h2_ok = tcp_connect_timeout(a_h2, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls_h2_ok = wrap_tls(Box::new(t_h2_ok), "h2valid.test", Some(&ca_h2), &[b"h2"], None)
        .await
        .unwrap();
    let h2_ok = connect_h2(tls_h2_ok, "h2valid.test", "/h2-ok", &[]).await.unwrap();
    let mut v_h2 = vless_connect(h2_ok, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    try_stream_echo(&mut v_h2, b"h2-ok-ctrl").await.unwrap();

    // Negative rejections
    let t1 = tcp_connect_timeout(a_ws, DEFAULT_IO_TIMEOUT).await.unwrap();
    assert!(connect_ws(Box::new(t1), "wsok.test", "/wrong-ws", &[]).await.is_err());

    let t2 = tcp_connect_timeout(a_upg, DEFAULT_IO_TIMEOUT).await.unwrap();
    assert!(connect_httpupgrade(Box::new(t2), "wrong.test", "/upg-ok", &[]).await.is_err());

    let t3 = tcp_connect_timeout(a_h2, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls3 = wrap_tls(Box::new(t3), "h2valid.test", Some(&ca_h2), &[b"h2"], None)
        .await
        .unwrap();
    assert!(connect_h2(tls3, "h2valid.test", "/wrong-h2", &[]).await.is_err());
    assert!(node.try_wait().unwrap().is_none());
}

#[tokio::test]
async fn f9_t2_proxy_protocol_rejects_raw_and_malformed_and_untrusted_xff() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f9-t2-2").await.unwrap();
    let p_pp = alloc_tcp_port();
    let p_xff = alloc_tcp_port();
    let u1 = PanelUser::new(1, "60200000-0000-4000-8000-000000000001");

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
            .network_settings(json!({ "path": "/xff-strict" }))
            .extra_field("trusted_x_forwarded_for", json!(["198.51.100.1"])) // 127.0.0.1 is NOT trusted!
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u1.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f9-t2-2"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f9-t2-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let a_pp: SocketAddr = format!("127.0.0.1:{p_pp}").parse().unwrap();
    let a_xff: SocketAddr = format!("127.0.0.1:{p_xff}").parse().unwrap();
    node.wait_for_port_open(a_pp, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(a_xff, Duration::from_secs(10)).await.unwrap();

    // 1. Raw VLESS without PROXY protocol prefix must fail
    let raw_tcp = tcp_connect_timeout(a_pp, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut raw_vless = vless_connect(
        Box::new(raw_tcp),
        &u1.uuid,
        &echo.addr().into(),
        &VlessOptions::default(),
    )
    .await
    .unwrap();
    assert!(try_stream_echo(&mut raw_vless, b"no-pp").await.is_err());

    // 2. Malformed PROXY header must fail
    let mut bad_tcp = tcp_connect_timeout(a_pp, DEFAULT_IO_TIMEOUT).await.unwrap();
    bad_tcp.write_all(b"PROXY INVALID 1.2.3\r\n").await.unwrap();
    let mut bad_vless = vless_connect(
        Box::new(bad_tcp),
        &u1.uuid,
        &echo.addr().into(),
        &VlessOptions::default(),
    )
    .await
    .unwrap();
    assert!(try_stream_echo(&mut bad_vless, b"bad-pp").await.is_err());

    // 3. Valid PROXY v2 works, and untrusted XFF spoof header does not override peer 127.0.0.1
    let mut ok_tcp = tcp_connect_timeout(a_pp, DEFAULT_IO_TIMEOUT).await.unwrap();
    let src = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 55), 50000);
    let dst = SocketAddrV4::new(Ipv4Addr::LOCALHOST, p_pp);
    ok_tcp
        .write_all(&encode_v2_tcp4(ProxyV2Cmd::Proxy, src, dst, &[]))
        .await
        .unwrap();
    let mut ok_vless = vless_connect(
        Box::new(ok_tcp),
        &u1.uuid,
        &echo.addr().into(),
        &VlessOptions::default(),
    )
    .await
    .unwrap();
    try_stream_echo(&mut ok_vless, b"valid-pp").await.unwrap();

    let xff_tcp = tcp_connect_timeout(a_xff, DEFAULT_IO_TIMEOUT).await.unwrap();
    let ws_s = connect_ws(
        Box::new(xff_tcp),
        "xff.test",
        "/xff-strict",
        &[("X-Forwarded-For", "203.0.113.200")],
    )
    .await
    .unwrap();
    let mut xff_vless = vless_connect(
        ws_s,
        &u1.uuid,
        &echo.addr().into(),
        &VlessOptions::default(),
    )
    .await
    .unwrap();
    try_stream_echo(&mut xff_vless, b"untrusted-xff-ignored").await.unwrap();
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
        .expect("node 2 must push /alive for untrusted XFF connection");
    let alives = panel.alives_snapshot();
    assert!(!alives.is_empty(), "alives_snapshot must not be empty");
    let node2_ips: Vec<&str> = alives
        .iter()
        .filter(|r| r.node_id == 2)
        .flat_map(|r| r.ips.values().flat_map(|v| v.iter().map(String::as_str)))
        .collect();
    assert!(
        node2_ips.iter().any(|ip| ip.contains("127.0.0.1")),
        "untrusted XFF must fall back to peer IP 127.0.0.1, saw {node2_ips:?}"
    );
    assert!(
        !node2_ips.iter().any(|ip| ip.contains("203.0.113.200")),
        "untrusted peer must NOT trust X-Forwarded-For IP, saw {node2_ips:?}"
    );
}

#[tokio::test]
async fn f9_t2_ech_wrong_ech_config_rejected() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f9-t2-3").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "60300000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (mut tls_settings, ca_pem) = write_self_signed_tls_settings(&ws, "f9_t2_3", "inner.ech.test");
    let (ech_config_server, ech_key_server) = generate_ech_keypair("public.ech.test").unwrap();
    let (ech_config_wrong, _ech_key_wrong) = generate_ech_keypair("public.ech.test").unwrap();

    tls_settings["ech"] = json!("custom");
    tls_settings["ech_server_name"] = json!("public.ech.test");
    tls_settings["ech_config"] = json!(ech_config_server);
    tls_settings["ech_key"] = json!(ech_key_server);

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("tcp")
            .tls(1, tls_settings)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f9-t2-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    // Positive control with matching ech_config_server
    let tcp_ok = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls_ok = wrap_tls(
        Box::new(tcp_ok),
        "inner.ech.test",
        Some(&ca_pem),
        &[],
        Some(&ech_config_server),
    )
    .await
    .unwrap();
    let mut vless_ok = vless_connect(tls_ok, &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    try_stream_echo(&mut vless_ok, b"ech-valid-ctrl").await.unwrap();

    // Negative check with wrong ech_config
    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    assert!(
        wrap_tls(
            Box::new(tcp),
            "inner.ech.test",
            Some(&ca_pem),
            &[],
            Some(&ech_config_wrong),
        )
        .await
        .is_err(),
        "ECH handshake with mismatched ech_config HPKE key must fail"
    );
    assert!(node.try_wait().unwrap().is_none());
}

#[tokio::test]
async fn f9_t2_reality_invalid_short_id_or_stale_timestamp_falls_back_to_dest() {
    let fallback_dest = HttpSniProbeServer::start_tls(vec!["fallback.test".into()])
        .await
        .unwrap();
    let panel = MockPanel::start("tok-f9-t2-4").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "60400000-0000-4000-8000-000000000001");
    let (priv_b64, pub_b64, short_id) = generate_reality_keypair();

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .network("tcp")
            .tls(
                2,
                json!({
                    "server_names": ["fallback.test"],
                    "dest": "127.0.0.1",
                    "server_port": fallback_dest.addr().port().to_string(),
                    "private_key": priv_b64,
                    "short_ids": [short_id.clone()],
                    "max_time_diff": 60000,
                    "xver": 0
                }),
            )
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f9-t2-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    // 1. Invalid auth / wrong short_id -> falls back to HttpSniProbeServer dest
    let tcp1 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut s1 = connect_reality(
        Box::new(tcp1),
        &RealityParams {
            sni: "fallback.test".to_string(),
            server_pub_b64url: pub_b64.clone(),
            short_id_hex: "deadbeef".to_string(),
            valid_auth: true,
            timestamp_override: None,
        },
    )
    .await
    .expect("REALITY invalid short_id should transparently fall back to TLS dest");
    s1.write_all(b"GET /bad-sid HTTP/1.1\r\nHost: fallback.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp1 = Vec::new();
    let _ = tokio::time::timeout(DEFAULT_IO_TIMEOUT, s1.read_to_end(&mut resp1)).await;
    assert!(
        String::from_utf8_lossy(&resp1).contains("200 OK"),
        "expected HTTP 200 from fallback dest, got {:?}",
        String::from_utf8_lossy(&resp1)
    );

    // 2. Stale timestamp (> maxTimeDiff) -> also falls back to dest
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let tcp2 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut s2 = connect_reality(
        Box::new(tcp2),
        &RealityParams {
            sni: "fallback.test".to_string(),
            server_pub_b64url: pub_b64,
            short_id_hex: short_id,
            valid_auth: true,
            timestamp_override: Some(now_ts.saturating_sub(3600)),
        },
    )
    .await
    .expect("REALITY stale timestamp should fall back to TLS dest");
    s2.write_all(b"GET /stale-ts HTTP/1.1\r\nHost: fallback.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp2 = Vec::new();
    let _ = tokio::time::timeout(DEFAULT_IO_TIMEOUT, s2.read_to_end(&mut resp2)).await;
    assert!(String::from_utf8_lossy(&resp2).contains("200 OK"));
    assert!(fallback_dest.captures.lock().unwrap().len() >= 2);
}

#[tokio::test]
async fn f9_t2_reality_xver_int_str_empty_dest_and_mlkem768_variants() {
    let echo = TcpEchoServer::start().await.unwrap();
    let dest_probe = HttpSniProbeServer::start_tls(vec![
        "127.0.0.1".into(),
        "reality-empty-dest.example.test".into(),
    ])
    .await
    .unwrap();
    let panel = MockPanel::start("tok-f9-t2-5").await.unwrap();
    let p_real = alloc_tcp_port();
    let p_mlkem = alloc_tcp_port();
    let u1 = PanelUser::new(1, "60500000-0000-4000-8000-000000000001");
    let (priv_b64, pub_b64, short_id) = generate_reality_keypair();
    let (enc_priv_b64, enc_pub_b64, _) = generate_reality_keypair();

    // Test integer xver + empty dest (defaults dest to PrimaryServerName)
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", p_real)
            .network("tcp")
            .tls(
                2,
                json!({
                    "server_names": ["127.0.0.1"],
                    "dest": "",
                    "server_port": dest_probe.addr().port().to_string(),
                    "private_key": priv_b64,
                    "short_ids": [short_id.clone()],
                    "xver": 0
                }),
            )
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    // Test mlkem768x25519plus config parity (V2nodeController.php:129-149)
    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("vless", p_mlkem)
            .network("tcp")
            .encryption(
                Some("mlkem768x25519plus".to_string()),
                json!({
                    "mode": "native",
                    "rtt": "0rtt",
                    "ticket": "600s",
                    "private_key": enc_priv_b64,
                    "password": enc_pub_b64
                }),
            )
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u1.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f9-t2-5"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f9-t2-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let a_real: SocketAddr = format!("127.0.0.1:{p_real}").parse().unwrap();
    let a_mlkem: SocketAddr = format!("127.0.0.1:{p_mlkem}").parse().unwrap();
    node.wait_for_port_open(a_real, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(a_mlkem, Duration::from_secs(10)).await.unwrap();

    // 1. REALITY with xver=0 int + empty dest succeeds for valid client
    let tcp1 = tcp_connect_timeout(a_real, DEFAULT_IO_TIMEOUT).await.unwrap();
    let reality = connect_reality(
        Box::new(tcp1),
        &RealityParams {
            sni: "127.0.0.1".to_string(),
            server_pub_b64url: pub_b64,
            short_id_hex: short_id,
            valid_auth: true,
            timestamp_override: None,
        },
    )
    .await
    .unwrap();
    let mut vless1 = vless_connect(
        Box::new(reality),
        &u1.uuid,
        &echo.addr().into(),
        &VlessOptions::default(),
    )
    .await
    .unwrap();
    try_stream_echo(&mut vless1, b"f9-t2-reality-int-xver").await.unwrap();

    // 2. mlkem768x25519plus variants parse and connect cleanly
    let enc_str = format!("mlkem768x25519plus.native.0rtt.{enc_pub_b64}");
    assert!(parse_mlkem_config(&enc_str).is_ok());
    assert!(parse_mlkem_config(&format!("mlkem768x25519plus.xorpub.1rtt.{enc_pub_b64}")).is_ok());
    assert!(parse_mlkem_config(&format!("mlkem768x25519plus.random.0rtt.100-35-35.{enc_pub_b64}")).is_ok());

    let tcp2 = tcp_connect_timeout(a_mlkem, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut vless2 = vless_connect(
        Box::new(tcp2),
        &u1.uuid,
        &echo.addr().into(),
        &VlessOptions {
            encryption: Some(enc_str),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    try_stream_echo(&mut vless2, b"f9-t2-mlkem768").await.unwrap();
}

#[tokio::test]
async fn f9_t2_vmess_trojan_anytls_invalid_credentials_rejected() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f9-t2-6").await.unwrap();
    let p_vm = alloc_tcp_port();
    let p_tr = alloc_tcp_port();
    let p_any = alloc_tcp_port();
    let u1 = PanelUser::new(1, "60600000-0000-4000-8000-000000000001");
    let bad_uuid = "99999999-9999-4999-8999-999999999999";
    let ws = TempWorkspace::new().unwrap();
    let (tls_tr, ca_tr) = write_self_signed_tls_settings(&ws, "f9_t2_6a", "trbad.test");
    let (tls_any, ca_any) = write_self_signed_tls_settings(&ws, "f9_t2_6b", "anybad.test");

    panel.set_v2_config(1, V2ConfigBuilder::new("vmess", p_vm).network("tcp").build());
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("trojan", p_tr)
            .network("tcp")
            .tls(1, tls_tr)
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u1.clone()]);

    panel.set_v2_config(
        3,
        V2ConfigBuilder::new("anytls", p_any)
            .network("tcp")
            .tls(1, tls_any)
            .build(),
    );
    panel.set_users(3, Some("v2node"), vec![u1]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f9-t2-6"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f9-t2-6"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 3, "tok-f9-t2-6"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let a_vm: SocketAddr = format!("127.0.0.1:{p_vm}").parse().unwrap();
    let a_tr: SocketAddr = format!("127.0.0.1:{p_tr}").parse().unwrap();
    let a_any: SocketAddr = format!("127.0.0.1:{p_any}").parse().unwrap();
    node.wait_for_port_open(a_vm, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(a_tr, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(a_any, Duration::from_secs(10)).await.unwrap();

    let t1 = tcp_connect_timeout(a_vm, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut vm = vmess_aead_connect(Box::new(t1), bad_uuid, &echo.addr().into(), VmessCipher::Aes128Gcm)
        .await
        .unwrap();
    assert!(try_stream_echo(&mut vm, b"bad-vmess").await.is_err());

    let t2 = tcp_connect_timeout(a_tr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls2 = wrap_tls(Box::new(t2), "trbad.test", Some(&ca_tr), &[], None)
        .await
        .unwrap();
    let mut tr = trojan_connect(tls2, bad_uuid, &echo.addr().into()).await.unwrap();
    assert!(try_stream_echo(&mut tr, b"bad-trojan").await.is_err());

    let t3 = tcp_connect_timeout(a_any, DEFAULT_IO_TIMEOUT).await.unwrap();
    let tls3 = wrap_tls(Box::new(t3), "anybad.test", Some(&ca_any), &[], None)
        .await
        .unwrap();
    let mut any = anytls_connect(tls3, bad_uuid, &echo.addr().into(), 16).await.unwrap();
    assert!(try_stream_echo(&mut any, b"bad-anytls").await.is_err());
}

// ============================================================================
// F10: Hysteria2 boundaries (5 tests)
// ============================================================================

#[tokio::test]
async fn f10_t2_hysteria2_wrong_auth_returns_non_233_and_blocks_relay() {
    let tcp_echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f10-t2-1").await.unwrap();
    let port = alloc_udp_port();
    let u1 = PanelUser::new(1, "70100000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, _) = write_self_signed_tls_settings(&ws, "f10_t2_1", "hybad.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("hysteria2", port)
            .tls(1, tls_settings)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f10-t2-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let _node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;

    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let (client, status) =
        Hysteria2Client::connect(addr, "hybad.test", "00000000-0000-0000-0000-000000000000", None)
            .await
            .unwrap();
    assert_ne!(status, 233, "wrong auth must NOT return Hysteria2 status 233");
    assert!(client.open_tcp(&tcp_echo.addr().into()).await.is_err());
    client.close();
}

#[tokio::test]
async fn f10_t2_hysteria2_salamander_wrong_password_or_plain_quic_dropped() {
    let tcp_echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f10-t2-2").await.unwrap();
    let port = alloc_udp_port();
    let u1 = PanelUser::new(1, "70200000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, _) = write_self_signed_tls_settings(&ws, "f10_t2_2", "hysal.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("hysteria2", port)
            .obfs(Some("salamander".to_string()), Some("correct-sal".to_string()))
            .tls(1, tls_settings)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f10-t2-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(node.try_wait().unwrap().is_none(), "salamander node must stay alive");

    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    // Positive control with matching "correct-sal" Salamander password
    let (ok_client, ok_status) =
        Hysteria2Client::connect(addr, "hysal.test", &u1.uuid, Some("correct-sal"))
            .await
            .expect("valid Salamander Hy2 control must succeed");
    assert_eq!(ok_status, 233);
    let mut ok_stream = ok_client.open_tcp(&tcp_echo.addr().into()).await.unwrap();
    try_stream_echo(&mut ok_stream, b"hy2-sal-positive-ctrl").await.unwrap();
    ok_client.close();

    // 1. Plain QUIC (no Salamander) must fail/timeout
    assert!(
        tokio::time::timeout(
            Duration::from_millis(1200),
            Hysteria2Client::connect(addr, "hysal.test", &u1.uuid, None)
        )
        .await
        .is_err()
    );
    // 2. Wrong Salamander password must fail/timeout
    assert!(
        tokio::time::timeout(
            Duration::from_millis(1200),
            Hysteria2Client::connect(addr, "hysal.test", &u1.uuid, Some("wrong-sal"))
        )
        .await
        .is_err()
    );
    assert!(node.try_wait().unwrap().is_none(), "salamander node must stay alive after rejected probes");
}

#[tokio::test]
async fn f10_t2_hysteria2_bandwidth_zero_and_high_mbps_boundaries() {
    let tcp_echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f10-t2-3").await.unwrap();
    let p_zero = alloc_udp_port();
    let p_high = alloc_udp_port();
    let u1 = PanelUser::new(1, "70300000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls1, _) = write_self_signed_tls_settings(&ws, "f10_t2_3a", "hyz.test");
    let (tls2, _) = write_self_signed_tls_settings(&ws, "f10_t2_3b", "hyhi.test");

    // Explicitly override ignore_client_bandwidth=false even when both are 0
    let mut cfg_zero = V2ConfigBuilder::new("hysteria2", p_zero)
        .bandwidth(0, 0)
        .tls(1, tls1)
        .build();
    cfg_zero["ignore_client_bandwidth"] = json!(false);
    panel.set_v2_config(1, cfg_zero);
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("hysteria2", p_high)
            .bandwidth(10_000, 10_000)
            .tls(1, tls2)
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f10-t2-3"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f10-t2-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(node.try_wait().unwrap().is_none());

    for (port, host) in [(p_zero, "hyz.test"), (p_high, "hyhi.test")] {
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let (c, st) = Hysteria2Client::connect(addr, host, &u1.uuid, None)
            .await
            .unwrap();
        assert_eq!(st, 233);
        let mut s = c.open_tcp(&tcp_echo.addr().into()).await.unwrap();
        try_stream_echo(&mut s, b"hy2-bw-boundary").await.unwrap();
        c.close();
    }
}

#[tokio::test]
async fn f10_t2_hysteria2_malformed_tcp_frame_and_udp_bad_frag() {
    let tcp_echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f10-t2-4").await.unwrap();
    let port = alloc_udp_port();
    let u1 = PanelUser::new(1, "70400000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, _) = write_self_signed_tls_settings(&ws, "f10_t2_4", "hymal.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("hysteria2", port)
            .tls(1, tls_settings)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f10-t2-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;

    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let (client, status) = Hysteria2Client::connect(addr, "hymal.test", &u1.uuid, None)
        .await
        .unwrap();
    assert_eq!(status, 233);

    // Send malformed TCP request frame & malformed UDP datagram (short/bad frag)
    let (mut bad_send, _bad_recv) = client.conn.open_bi().await.unwrap();
    let _ = bad_send.write_all(&[0x01, 0xff, 0xff]).await;
    let _ = bad_send.finish();
    let _ = client.conn.send_datagram(bytes::Bytes::from_static(&[0x00, 0x01, 0x02]));
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Node must remain healthy for legitimate TCP streams
    assert!(node.try_wait().unwrap().is_none());
    let mut good = client.open_tcp(&tcp_echo.addr().into()).await.unwrap();
    try_stream_echo(&mut good, b"hy2-still-healthy").await.unwrap();
    client.close();
}

#[tokio::test]
async fn f10_t2_hysteria2_v1_uniproxy_schema_compatibility() {
    let tcp_echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f10-t2-5").await.unwrap();
    let port = alloc_udp_port();
    let u1 = PanelUser::new(1, "70500000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, _) = write_self_signed_tls_settings(&ws, "f10_t2_5", "hyv1.test");

    panel.set_v1_config(
        1,
        Some("hysteria"),
        V1ConfigBuilder::hysteria2(port, "salamander", "v1-sal-pw")
            .field("tls", json!(1))
            .field("tls_settings", tls_settings)
            .build(),
    );
    panel.set_users(1, Some("hysteria"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::v2board(panel.url(), 1, "tok-f10-t2-5", "hysteria2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let _node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;

    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let (client, status) =
        Hysteria2Client::connect(addr, "hyv1.test", &u1.uuid, Some("v1-sal-pw"))
            .await
            .unwrap();
    assert_eq!(status, 233);
    let mut s = client.open_tcp(&tcp_echo.addr().into()).await.unwrap();
    try_stream_echo(&mut s, b"hy2-v1-uniproxy").await.unwrap();
    client.close();
}

// ============================================================================
// F11: TUIC & SS-2022 boundaries (5 tests)
// ============================================================================

#[tokio::test]
async fn f11_t2_tuic_v5_bad_token_or_unknown_uuid_rejected() {
    let tcp_echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f11-t2-1").await.unwrap();
    let port = alloc_udp_port();
    let u1 = PanelUser::new(1, "80100000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls_settings, _) = write_self_signed_tls_settings(&ws, "f11_t2_1", "tuicbad.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("tuic", port)
            .congestion_control("bbr")
            .tls(1, tls_settings)
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f11-t2-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(node.try_wait().unwrap().is_none(), "TUIC node must stay alive");

    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    // Positive control on the same port proving TUIC listener is up and accepting valid auth
    let good = TuicClient::connect(addr, "tuicbad.test", &u1.uuid, &u1.uuid, false)
        .await
        .expect("valid TUIC control must connect");
    let mut good_s = good.open_tcp(&tcp_echo.addr().into()).await.unwrap();
    try_stream_echo(&mut good_s, b"tuic-valid-ctrl").await.unwrap();
    good.close();

    // 1. Unknown UUID: auth/relay MUST fail (never succeed)
    let bad_uuid_res: anyhow::Result<()> = async {
        let c1 = TuicClient::connect(
            addr,
            "tuicbad.test",
            "99999999-9999-4999-8999-999999999999",
            "wrong",
            false,
        )
        .await?;
        let res = async {
            let mut s1 = c1.open_tcp(&tcp_echo.addr().into()).await?;
            try_stream_echo(&mut s1, b"bad-tuic").await
        }
        .await;
        c1.close();
        res
    }
    .await;
    assert!(bad_uuid_res.is_err(), "unknown TUIC UUID must NOT relay traffic");

    // 2. Known UUID with wrong password -> wrong ExportKeyingMaterial token -> relay MUST fail
    let bad_tok_res: anyhow::Result<()> = async {
        let c2 = TuicClient::connect(addr, "tuicbad.test", &u1.uuid, "wrong-pass", false).await?;
        let res = async {
            let mut s2 = c2.open_tcp(&tcp_echo.addr().into()).await?;
            try_stream_echo(&mut s2, b"bad-tok").await
        }
        .await;
        c2.close();
        res
    }
    .await;
    assert!(bad_tok_res.is_err(), "bad TUIC ExportKeyingMaterial token must NOT relay traffic");

    // Also verify raw non-QUIC UDP datagram is ignored cleanly and node remains healthy
    assert!(udp_send_raw_and_expect_no_reply(addr, b"not-quic", Duration::from_millis(200)).unwrap());
    assert!(node.try_wait().unwrap().is_none(), "TUIC node must remain alive after bad auth probes");
}

#[tokio::test]
async fn f11_t2_tuic_v5_null_or_unknown_congestion_control_safe_handling() {
    let tcp_echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f11-t2-2").await.unwrap();
    let p_null = alloc_udp_port();
    let p_unk = alloc_udp_port();
    let u1 = PanelUser::new(1, "80200000-0000-4000-8000-000000000001");
    let ws = TempWorkspace::new().unwrap();
    let (tls1, _) = write_self_signed_tls_settings(&ws, "f11_t2_2a", "tuicnull.test");
    let (tls2, _) = write_self_signed_tls_settings(&ws, "f11_t2_2b", "tuicunk.test");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("tuic", p_null).tls(1, tls1).build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    panel.set_v2_config(
        2,
        V2ConfigBuilder::new("tuic", p_unk)
            .congestion_control("unknown_cc_algo")
            .tls(1, tls2)
            .build(),
    );
    panel.set_users(2, Some("v2node"), vec![u1.clone()]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f11-t2-2"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f11-t2-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(node.try_wait().unwrap().is_none(), "null/unknown congestion_control must not panic");

    for (port, sni, msg) in [
        (p_null, "tuicnull.test", b"tuic-null-cc".as_slice()),
        (p_unk, "tuicunk.test", b"tuic-unk-cc".as_slice()),
    ] {
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let client = TuicClient::connect(addr, sni, &u1.uuid, &u1.uuid, false)
            .await
            .unwrap();
        let mut s = client.open_tcp(&tcp_echo.addr().into()).await.unwrap();
        try_stream_echo(&mut s, msg).await.unwrap();
        client.close();
    }
    assert!(node.try_wait().unwrap().is_none());
}

#[tokio::test]
async fn f11_t2_ss2022_malformed_server_key_length_rejected_without_panic() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f11-t2-3").await.unwrap();
    let p_bad = alloc_tcp_port();
    let p_good = alloc_tcp_port();
    let u1 = PanelUser::new(1, "80300000-0000-4000-8000-000000000001");

    // Node 1: 2022-blake3-aes-256-gcm with 16-byte key (invalid length!)
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("shadowsocks", p_bad)
            .cipher("2022-blake3-aes-256-gcm")
            .server_key_override(Some(ss2022_server_key("1700000000", 16)))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    // Node 2: healthy VLESS node proving process stays alive and isolated
    panel.set_v2_config(2, V2ConfigBuilder::new("vless", p_good).build());
    panel.set_users(2, Some("v2node"), vec![u1.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f11-t2-3"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f11-t2-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let a_good: SocketAddr = format!("127.0.0.1:{p_good}").parse().unwrap();
    node.wait_for_port_open(a_good, Duration::from_secs(10)).await.unwrap();

    assert!(node.try_wait().unwrap().is_none(), "malformed SS-2022 server_key must not panic");
    let tcp = tcp_connect_timeout(a_good, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut s = vless_connect(Box::new(tcp), &u1.uuid, &echo.addr().into(), &VlessOptions::default())
        .await
        .unwrap();
    try_stream_echo(&mut s, b"isolated-healthy").await.unwrap();
}

#[tokio::test]
async fn f11_t2_ss2022_short_user_uuid_rejected_without_panic() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f11-t2-4").await.unwrap();
    let port = alloc_tcp_port();
    let sk = ss2022_server_key("1700000000", 32);
    let short_user = PanelUser::new(1, "short");
    let valid_user = PanelUser::new(2, "80400000-0000-4000-8000-000000000002");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("shadowsocks", port)
            .cipher("2022-blake3-aes-256-gcm")
            .server_key_override(Some(sk.clone()))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![short_user, valid_user.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f11-t2-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();
    assert!(node.try_wait().unwrap().is_none(), "short user UUID must not panic SS-2022");

    let tcp = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut s = ss_tcp_connect_with_params(
        Box::new(tcp),
        "2022-blake3-aes-256-gcm",
        &ss2022_user_key(&valid_user.uuid, 32),
        Some(&sk),
        &echo.addr().into(),
        vec![0x42; 32],
        0,
    )
    .await
    .unwrap();
    try_stream_echo(&mut s, b"valid-user-survives").await.unwrap();
}

#[tokio::test]
async fn f11_t2_ss2022_tcp_stale_timestamp_and_salt_replay_rejected() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f11-t2-5").await.unwrap();
    let port = alloc_tcp_port();
    let sk = ss2022_server_key("1700000000", 16);
    let u1 = PanelUser::new(1, "80500000-0000-4000-8000-000000000001");

    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("shadowsocks", port)
            .cipher("2022-blake3-aes-128-gcm")
            .server_key_override(Some(sk.clone()))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f11-t2-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let user_key = ss2022_user_key(&u1.uuid, 16);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();

    // 1. Stale timestamp (> 30s skew) rejected
    let tcp1 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut s_stale = ss_tcp_connect_with_params(
        Box::new(tcp1),
        "2022-blake3-aes-128-gcm",
        &user_key,
        Some(&sk),
        &echo.addr().into(),
        vec![0x11; 16],
        now.saturating_sub(120),
    )
    .await
    .unwrap();
    assert!(try_stream_echo(&mut s_stale, b"stale-ts").await.is_err());

    // 2. First connection with fresh salt succeeds; replaying the exact same salt fails
    let fixed_salt = vec![0x77; 16];
    let tcp2 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut s_ok = ss_tcp_connect_with_params(
        Box::new(tcp2),
        "2022-blake3-aes-128-gcm",
        &user_key,
        Some(&sk),
        &echo.addr().into(),
        fixed_salt.clone(),
        now,
    )
    .await
    .unwrap();
    try_stream_echo(&mut s_ok, b"first-salt").await.unwrap();

    let tcp3 = tcp_connect_timeout(addr, DEFAULT_IO_TIMEOUT).await.unwrap();
    let mut s_replay = ss_tcp_connect_with_params(
        Box::new(tcp3),
        "2022-blake3-aes-128-gcm",
        &user_key,
        Some(&sk),
        &echo.addr().into(),
        fixed_salt,
        now,
    )
    .await
    .unwrap();
    assert!(
        try_stream_echo(&mut s_replay, b"replayed-salt").await.is_err(),
        "replayed SS-2022 TCP salt must be rejected"
    );
}
