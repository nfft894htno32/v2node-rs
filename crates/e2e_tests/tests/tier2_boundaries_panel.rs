use std::net::SocketAddr;
use std::process::Command;
use std::time::Duration;

use e2e_tests::fixtures::{
    PanelUser, V1ConfigBuilder, V2ConfigBuilder, vless_tcp_echo, vless_tcp_echo_raw_id,
};
use e2e_tests::mock_panel::{EndpointKind, MockPanel, PanelFault};
use e2e_tests::mock_upstream::TcpEchoServer;
use e2e_tests::node_runner::{
    InstallSha256Mode, NodeConfigBuilder, NodeProcess, NodeSpec, find_bash_exe, resolve_node_bin,
    run_cli, run_install_sh_sandboxed,
};
use e2e_tests::{TempWorkspace, alloc_tcp_port, alloc_udp_port, repo_root};
use serde_json::json;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

fn all_workspace_manifests() -> Vec<std::path::PathBuf> {
    let root = repo_root();
    let mut manifests = vec![root.join("Cargo.toml")];
    if let Ok(raw) = std::fs::read_to_string(root.join("Cargo.toml"))
        && let Ok(val) = toml::from_str::<toml::Value>(&raw)
        && let Some(members) = val
            .get("workspace")
            .and_then(|w| w.get("members"))
            .and_then(|m| m.as_array())
    {
        for m in members {
            if let Some(rel) = m.as_str() {
                let p = root.join(rel).join("Cargo.toml");
                if !manifests.contains(&p) {
                    manifests.push(p);
                }
            }
        }
    }
    let e2e_manifest = root.join("crates/e2e_tests/Cargo.toml");
    if !manifests.contains(&e2e_manifest) {
        manifests.push(e2e_manifest);
    }
    manifests
}

// ============================================================================
// F1: Repo / Config validation boundaries (5 tests)
// ============================================================================

#[test]
fn f1_t2_empty_nodes_rejected_by_check_cli() {
    let ws = TempWorkspace::new().unwrap();
    let cfg = ws
        .write_file("empty_nodes.json", br#"{"Log":{"Level":"info"},"Nodes":[]}"#)
        .unwrap();
    let out = run_cli(&["check", "-c", &cfg.display().to_string()], &[]).unwrap();
    assert!(!out.success, "empty Nodes must be rejected by check CLI");
}

#[test]
fn f1_t2_duplicate_api_host_and_node_id_rejected() {
    let ws = TempWorkspace::new().unwrap();
    let cfg = ws
        .write_file(
            "dup_nodes.json",
            br#"{"Nodes":[
                {"ApiHost":"https://p.example/","NodeID":1,"ApiKey":"k1"},
                {"ApiHost":"https://p.example","NodeID":1,"ApiKey":"k2"}
            ]}"#,
        )
        .unwrap();
    let out = run_cli(&["check", "-c", &cfg.display().to_string()], &[]).unwrap();
    assert!(!out.success, "duplicate (ApiHost, NodeID) with trailing slash must fail");
}

#[test]
fn f1_t2_v2board_panel_requires_node_type() {
    let ws = TempWorkspace::new().unwrap();
    let cfg = ws
        .write_file(
            "v2board_no_type.json",
            br#"{"Nodes":[{"PanelType":"v2board","ApiHost":"https://p.example","NodeID":1,"ApiKey":"k"}]}"#,
        )
        .unwrap();
    let out = run_cli(&["check", "-c", &cfg.display().to_string()], &[]).unwrap();
    assert!(!out.success, "PanelType=v2board without NodeType must fail");
}

#[test]
fn f1_t2_empty_api_host_or_api_key_rejected() {
    let ws = TempWorkspace::new().unwrap();
    let cfg1 = ws
        .write_file(
            "empty_host.json",
            br#"{"Nodes":[{"ApiHost":"   ","NodeID":1,"ApiKey":"k"}]}"#,
        )
        .unwrap();
    assert!(!run_cli(&["check", "-c", &cfg1.display().to_string()], &[]).unwrap().success);

    let cfg2 = ws
        .write_file(
            "empty_key.json",
            br#"{"Nodes":[{"ApiHost":"https://p.example","NodeID":1,"ApiKey":"  "}]}"#,
        )
        .unwrap();
    assert!(!run_cli(&["check", "-c", &cfg2.display().to_string()], &[]).unwrap().success);
}

#[test]
fn f1_t2_legacy_node_id_alias_and_panel_aliases_accepted() {
    let ws = TempWorkspace::new().unwrap();
    let cfg = ws
        .write_file(
            "aliases.json",
            br#"{"Nodes":[
                {"PanelType":"v2node","ApiHost":"https://p1.example","NodeId":1,"ApiKey":"k1"},
                {"PanelType":"wyx2685","ApiHost":"https://p2.example","NodeId":2,"ApiKey":"k2"},
                {"PanelType":"xboard","ApiHost":"https://p3.example","NodeID":3,"ApiKey":"k3"}
            ]}"#,
        )
        .unwrap();
    let out = run_cli(&["check", "-c", &cfg.display().to_string()], &[]).unwrap();
    assert!(out.success, "panel/NodeId aliases failed: {}", out.stderr);
    assert!(out.stdout.contains("OK: 3 node(s)"));
}

// ============================================================================
// F2: Dependency pinning, edition, lockfile & release profile boundaries (5 tests)
// ============================================================================

#[test]
fn f2_t2_no_unpinned_git_branches_without_rev_in_cargo_tomls() {
    for manifest in all_workspace_manifests() {
        let raw = std::fs::read_to_string(&manifest).unwrap();
        let val: toml::Value = toml::from_str(&raw).unwrap();
        if let Some(patch) = val.get("patch").and_then(|p| p.get("crates-io")).and_then(|c| c.as_table()) {
            for (name, spec) in patch {
                if let Some(tbl) = spec.as_table()
                    && tbl.contains_key("git")
                {
                    assert!(
                        tbl.contains_key("rev") || tbl.contains_key("tag"),
                        "git patch {name} in {} must pin rev or tag",
                        manifest.display()
                    );
                }
            }
        }
    }
}

#[test]
fn f2_t2_rust_edition_2024_and_msrv_consistent() {
    let root_toml: toml::Value =
        toml::from_str(&std::fs::read_to_string(repo_root().join("Cargo.toml")).unwrap()).unwrap();
    assert_eq!(root_toml["workspace"]["package"]["edition"].as_str(), Some("2024"));
    assert_eq!(
        root_toml["workspace"]["package"]["rust-version"].as_str(),
        Some("1.99.1")
    );

    let e2e_toml: toml::Value =
        toml::from_str(&std::fs::read_to_string(repo_root().join("crates/e2e_tests/Cargo.toml")).unwrap())
            .unwrap();
    assert_eq!(e2e_toml["package"]["edition"].as_str(), Some("2024"));
    assert_eq!(e2e_toml["package"]["rust-version"].as_str(), Some("1.99.1"));
}

#[test]
fn f2_t2_cargo_lock_exists_and_contains_no_forbidden_crates() {
    let lock_path = repo_root().join("Cargo.lock");
    assert!(lock_path.is_file(), "root Cargo.lock must exist");
    let raw = std::fs::read_to_string(&lock_path).unwrap();
    assert!(raw.len() > 1000, "Cargo.lock unexpectedly small");
    let lock_toml: toml::Value = toml::from_str(&raw).unwrap();
    let pkgs = lock_toml["package"].as_array().unwrap();
    for pkg in pkgs {
        let name = pkg["name"].as_str().unwrap();
        assert!(
            !["tun", "smoltcp", "gotatun", "rtnetlink", "boringtun"].contains(&name),
            "forbidden crate {name} in Cargo.lock"
        );
    }
}

#[test]
fn f2_t2_log_levels_accepted_by_check() {
    let ws = TempWorkspace::new().unwrap();
    for level in ["trace", "debug", "info", "warn", "error"] {
        let p = ws.root().join(format!("cfg_{level}.json"));
        NodeConfigBuilder::new(ws.data_dir())
            .log_level(level)
            .add_node(NodeSpec::xiaoboard("https://p.example", 1, "k"))
            .write_to(&p)
            .unwrap();
        let out = run_cli(&["check", "-c", &p.display().to_string()], &[]).unwrap();
        assert!(out.success, "log level {level} failed check: {}", out.stderr);
    }
}

#[test]
fn f2_t2_release_profile_retains_panic_unwind_and_lto() {
    let root_toml: toml::Value =
        toml::from_str(&std::fs::read_to_string(repo_root().join("Cargo.toml")).unwrap()).unwrap();
    let rel = &root_toml["profile"]["release"];
    assert_eq!(rel["panic"].as_str(), Some("unwind"));
    assert_eq!(rel["lto"].as_str(), Some("fat"));
    assert_eq!(rel["opt-level"].as_integer(), Some(3));
}

// ============================================================================
// F3: UniProxy msgpack & sync boundary/negative cases (6 tests) [M2-TARGET]
// ============================================================================

#[tokio::test]
async fn f3_t2_msgpack_omitted_null_speed_and_device_limit_default_zero() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f3-t2-1").await.unwrap();
    let port = alloc_tcp_port();
    // speed_limit and device_limit are None -> omitted in MsgPack wire payload
    let u1 = PanelUser::new(11, "11111111-1111-4111-8111-000000000011");
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f3-t2-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(proxy_addr, Duration::from_secs(10)).await.unwrap();

    assert_eq!(
        vless_tcp_echo(proxy_addr, &u1.uuid, echo.addr(), b"omitted-limits-ok")
            .await
            .unwrap(),
        b"omitted-limits-ok"
    );
}

#[tokio::test]
async fn f3_t2_msgpack_1000_users_streaming_decode() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f3-t2-2").await.unwrap();
    let port = alloc_tcp_port();
    let users: Vec<PanelUser> = (1..=1000u64)
        .map(|i| PanelUser::new(i, format!("a0000000-0000-4000-8000-{i:012}")))
        .collect();
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), users.clone());

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f3-t2-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(proxy_addr, Duration::from_secs(10)).await.unwrap();

    assert_eq!(
        vless_tcp_echo(proxy_addr, &users[0].uuid, echo.addr(), b"first")
            .await
            .unwrap(),
        b"first"
    );
    assert_eq!(
        vless_tcp_echo(proxy_addr, &users[999].uuid, echo.addr(), b"last")
            .await
            .unwrap(),
        b"last"
    );
}

#[tokio::test]
async fn f3_t2_v1_http_500_auth_error_handled_gracefully() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f3-t2-3").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "b0000000-0000-4000-8000-000000000001");
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f3-t2-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(proxy_addr, Duration::from_secs(10)).await.unwrap();

    let base = panel.requests_snapshot().len();
    panel.inject_fault(
        EndpointKind::User,
        PanelFault::Http500("token is error".into()),
    );
    panel
        .wait_for_requests(
            |reqs| reqs[base..].iter().any(|r| r.path == "/api/v1/server/UniProxy/user" && r.status_returned == 500),
            Duration::from_secs(6),
        )
        .await
        .unwrap();

    // Must retain existing user and stay alive
    assert!(node.try_wait().unwrap().is_none());
    assert_eq!(
        vless_tcp_echo(proxy_addr, &u1.uuid, echo.addr(), b"after-500")
            .await
            .unwrap(),
        b"after-500"
    );
}

#[tokio::test]
async fn f3_t2_ua_filter_trap_never_triggered_by_node_client() {
    let panel = MockPanel::start("tok-f3-t2-4").await.unwrap();
    panel.set_ua_filter(true, true);
    let port = alloc_tcp_port();
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), vec![]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f3-t2-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(proxy_addr, Duration::from_secs(10)).await.unwrap();

    panel
        .wait_for_requests(|r| r.len() >= 2, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(
        panel.ua_trap_hits(),
        0,
        "node HTTP client must never trigger UAfilter trap"
    );
    for req in panel.requests_snapshot() {
        let ua = req.headers.get("user-agent").map(String::as_str).unwrap_or("");
        assert!(!ua.is_empty(), "User-Agent must be explicitly set, got empty on {}", req.path);
        assert!(!ua.contains("python-requests"), "User-Agent must not contain python-requests: {ua}");
    }
}

#[tokio::test]
async fn f3_t2_base_config_string_and_float_intervals_accepted() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f3-t2-5").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "c0000000-0000-4000-8000-000000000001");
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", port)
            .intervals(json!("2"), json!(1.5))
            .build(),
    );
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f3-t2-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(proxy_addr, Duration::from_secs(10)).await.unwrap();

    assert_eq!(
        vless_tcp_echo(proxy_addr, &u1.uuid, echo.addr(), b"intervals-ok")
            .await
            .unwrap(),
        b"intervals-ok"
    );
}

#[tokio::test]
async fn f3_t2_v1_legacy_config_aliases_network_settings_and_obfs_password() {
    let panel = MockPanel::start("tok-f3-t2-6").await.unwrap();
    let p_vmess = alloc_tcp_port();
    let p_hy2 = alloc_udp_port();

    panel.set_v1_config(
        1,
        Some("vmess"),
        V1ConfigBuilder::vmess(
            p_vmess,
            "ws",
            json!({"path": "/v1ws", "headers": {"Host": "v1.example.test"}}),
        )
        .build(),
    );
    panel.set_users(1, Some("vmess"), vec![PanelUser::new(1, "d0000000-0000-4000-8000-000000000001")]);

    panel.set_v1_config(
        2,
        Some("hysteria2"),
        V1ConfigBuilder::hysteria2(p_hy2, "salamander", "v1-sal-pass").build(),
    );
    panel.set_users(2, Some("hysteria2"), vec![PanelUser::new(2, "d0000000-0000-4000-8000-000000000002")]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::v2board(panel.url(), 1, "tok-f3-t2-6", "vmess"))
        .add_node(NodeSpec::v2board(panel.url(), 2, "tok-f3-t2-6", "hysteria2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let vmess_addr: SocketAddr = format!("127.0.0.1:{p_vmess}").parse().unwrap();
    node.wait_for_port_open(vmess_addr, Duration::from_secs(10))
        .await
        .expect("V1 vmess config with networkSettings must start listener");

    // Verify MockPanel received requests for BOTH node_type=vmess and node_type=hysteria2
    panel
        .wait_for_requests(
            |reqs| {
                let has_vmess = reqs
                    .iter()
                    .any(|r| r.query.contains("node_type=vmess") && r.status_returned == 200);
                let has_hy2 = reqs
                    .iter()
                    .any(|r| r.query.contains("node_type=hysteria2") && r.status_returned == 200);
                has_vmess && has_hy2
            },
            Duration::from_secs(10),
        )
        .await
        .expect("both vmess and hysteria2 nodes must fetch V1 config/users");

    // Verify hysteria2 UDP socket on p_hy2 is actually bound (AddrInUse on bind probe)
    let hy2_deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut hy2_bound = false;
    while std::time::Instant::now() < hy2_deadline {
        assert!(
            node.try_wait().unwrap().is_none(),
            "node exited prematurely:\n{}",
            node.logs_snapshot().join("\n")
        );
        match std::net::UdpSocket::bind(("0.0.0.0", p_hy2)) {
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                hy2_bound = true;
                break;
            }
            Ok(sock) => drop(sock),
            Err(_) => {}
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(
        hy2_bound,
        "hysteria2 UDP socket on port {p_hy2} must be bound; logs:\n{}",
        node.logs_snapshot().join("\n")
    );

    // Verify WebSocket /v1ws + Host: v1.example.test from networkSettings on p_vmess
    let mut ws_stream = tokio::net::TcpStream::connect(vmess_addr).await.unwrap();
    ws_stream
        .write_all(
            b"GET /v1ws HTTP/1.1\r\n\
            Host: v1.example.test\r\n\
            Upgrade: websocket\r\n\
            Connection: Upgrade\r\n\
            Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
            Sec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
    let mut resp_buf = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(3), ws_stream.read(&mut resp_buf))
        .await
        .expect("WS handshake timeout")
        .unwrap();
    let resp_str = String::from_utf8_lossy(&resp_buf[..n]);
    assert!(
        resp_str.contains("101 Switching Protocols"),
        "expected 101 Switching Protocols for WS /v1ws Host: v1.example.test, got:\n{resp_str}"
    );

    let logs = node.logs_snapshot().join("\n");
    assert!(
        !logs.contains("not applied") && !logs.contains("start failed") && !logs.contains("ERROR"),
        "unexpected config/apply errors in logs:\n{logs}"
    );
    assert!(node.try_wait().unwrap().is_none());
}

// ============================================================================
// F4: UserStore boundary & negative cases (5 tests) [M2-TARGET]
// ============================================================================

#[tokio::test]
async fn f4_t2_uppercase_uuid_or_non_canonical_rejected_safely() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f4-t2-1").await.unwrap();
    let port = alloc_tcp_port();
    let good = PanelUser::new(1, "e0000000-0000-4000-8000-000000000001");
    let upper = PanelUser::new(2, "E0000000-0000-4000-8000-000000000002");
    let short_non_canonical = PanelUser::new(3, "e0000000-0000-4000-8000-00000000000");
    let bad = PanelUser::new(4, "not-a-valid-uuid-at-all");
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(
        1,
        Some("v2node"),
        vec![bad, short_non_canonical, upper.clone(), good.clone()],
    );

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f4-t2-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(proxy_addr, Duration::from_secs(10)).await.unwrap();

    assert_eq!(
        vless_tcp_echo(proxy_addr, &good.uuid, echo.addr(), b"good-survives")
            .await
            .unwrap(),
        b"good-survives"
    );
    // Uppercase UUID normalizes to 16-byte key cleanly without poisoning UserStore
    assert_eq!(
        vless_tcp_echo(proxy_addr, &upper.uuid, echo.addr(), b"upper-normalized")
            .await
            .unwrap(),
        b"upper-normalized"
    );
    // Malformed / non-canonical entries must NOT authenticate on VLESS wire
    assert!(
        vless_tcp_echo_raw_id(proxy_addr, *b"not-a-valid-uuid", echo.addr(), b"bad-raw")
            .await
            .is_err(),
        "malformed non-UUID entry must be rejected on VLESS wire"
    );
    assert!(
        vless_tcp_echo(
            proxy_addr,
            "e0000000-0000-4000-8000-000000000000",
            echo.addr(),
            b"short-zero-padded",
        )
        .await
        .is_err(),
        "short non-canonical UUID must not match zero-padded ID"
    );
    assert!(node.try_wait().unwrap().is_none());
}

#[tokio::test]
async fn f4_t2_rapid_churn_user_add_remove_under_concurrent_load() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f4-t2-2").await.unwrap();
    let port = alloc_tcp_port();
    let stable = PanelUser::new(1, "f0000000-0000-4000-8000-000000000001");
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), vec![stable.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f4-t2-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(proxy_addr, Duration::from_secs(10)).await.unwrap();

    let churn_panel = panel.clone();
    let churn = tokio::spawn(async move {
        for round in 0..5u64 {
            let extra = PanelUser::new(100 + round, format!("f1000000-0000-4000-8000-{round:012}"));
            churn_panel.set_users(1, Some("v2node"), vec![stable.clone(), extra]);
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    });

    for i in 0..10 {
        let msg = format!("churn-{i}");
        let res = vless_tcp_echo(
            proxy_addr,
            "f0000000-0000-4000-8000-000000000001",
            echo.addr(),
            msg.as_bytes(),
        )
        .await
        .expect("stable user must not drop during rapid user churn");
        assert_eq!(res, msg.as_bytes());
    }
    churn.await.unwrap();
    assert!(node.try_wait().unwrap().is_none());
}

#[tokio::test]
async fn f4_t2_duplicate_uuid_or_empty_uuid_entry_safe_handling() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f4-t2-3").await.unwrap();
    let port = alloc_tcp_port();
    let uuid = "12000000-0000-4000-8000-000000000001";
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(
        1,
        Some("v2node"),
        vec![
            PanelUser::new(1, ""),
            PanelUser::new(2, uuid),
            PanelUser::new(3, uuid),
        ],
    );

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f4-t2-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(proxy_addr, Duration::from_secs(10)).await.unwrap();

    assert_eq!(
        vless_tcp_echo(proxy_addr, uuid, echo.addr(), b"dup-safe")
            .await
            .unwrap(),
        b"dup-safe"
    );
}

#[tokio::test]
async fn f4_t2_zero_to_n_to_zero_user_transitions() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f4-t2-4").await.unwrap();
    let port = alloc_tcp_port();
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), vec![]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f4-t2-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(proxy_addr, Duration::from_secs(10)).await.unwrap();

    let batch50: Vec<PanelUser> = (1..=50u64)
        .map(|i| PanelUser::new(i, format!("22000000-0000-4000-8000-{i:012}")))
        .collect();
    let b1 = panel.requests_snapshot().len();
    panel.set_users(1, Some("v2node"), batch50.clone());
    panel
        .wait_for_requests(
            |r| r[b1..].iter().any(|x| x.path == "/api/v1/server/UniProxy/user" && x.status_returned == 200),
            Duration::from_secs(6),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        vless_tcp_echo(proxy_addr, &batch50[49].uuid, echo.addr(), b"50")
            .await
            .unwrap(),
        b"50"
    );

    let b2 = panel.requests_snapshot().len();
    panel.set_users(1, Some("v2node"), vec![]);
    panel
        .wait_for_requests(
            |r| r[b2..].iter().any(|x| x.path == "/api/v1/server/UniProxy/user" && x.status_returned == 200),
            Duration::from_secs(6),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        vless_tcp_echo(proxy_addr, &batch50[49].uuid, echo.addr(), b"kicked")
            .await
            .is_err()
    );

    let batch10: Vec<PanelUser> = (1..=10u64)
        .map(|i| PanelUser::new(100 + i, format!("23000000-0000-4000-8000-{i:012}")))
        .collect();
    let b3 = panel.requests_snapshot().len();
    panel.set_users(1, Some("v2node"), batch10.clone());
    panel
        .wait_for_requests(
            |r| r[b3..].iter().any(|x| x.path == "/api/v1/server/UniProxy/user" && x.status_returned == 200),
            Duration::from_secs(6),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        vless_tcp_echo(proxy_addr, &batch10[0].uuid, echo.addr(), b"reprovisioned")
            .await
            .unwrap(),
        b"reprovisioned"
    );
}

#[tokio::test]
async fn f4_t2_uuid_last_byte_collision_distinct_users() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f4-t2-5").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "33000000-0000-4000-8000-000000000001");
    let u2 = PanelUser::new(2, "33000000-0000-4000-8000-000000000002");
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), vec![u1.clone(), u2.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f4-t2-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(proxy_addr, Duration::from_secs(10)).await.unwrap();

    assert_eq!(vless_tcp_echo(proxy_addr, &u1.uuid, echo.addr(), b"b1").await.unwrap(), b"b1");
    assert_eq!(vless_tcp_echo(proxy_addr, &u2.uuid, echo.addr(), b"b2").await.unwrap(), b"b2");
    assert!(
        vless_tcp_echo(
            proxy_addr,
            "33000000-0000-4000-8000-000000000003",
            echo.addr(),
            b"b3",
        )
        .await
        .is_err()
    );
}

// ============================================================================
// F7: REGISTRY / host_tag & apply() rollback boundary cases (5 tests) [M2-TARGET]
// ============================================================================

#[tokio::test]
async fn f7_t2_trailing_slash_in_api_host_normalized_consistently() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f7-t2-1").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "44000000-0000-4000-8000-000000000001");
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(format!("{}/", panel.url()), 1, "tok-f7-t2-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(proxy_addr, Duration::from_secs(10)).await.unwrap();

    assert_eq!(vless_tcp_echo(proxy_addr, &u1.uuid, echo.addr(), b"slash").await.unwrap(), b"slash");
}

#[tokio::test]
async fn f7_t2_same_host_different_ports_never_collide() {
    let echo = TcpEchoServer::start().await.unwrap();
    let pa = MockPanel::start("tok-a").await.unwrap();
    let pb = MockPanel::start("tok-b").await.unwrap();
    let p1 = alloc_tcp_port();
    let p2 = alloc_tcp_port();
    let u1 = PanelUser::new(1, "55000000-0000-4000-8000-000000000001");
    let u2 = PanelUser::new(2, "55000000-0000-4000-8000-000000000002");
    pa.set_v2_config(10, V2ConfigBuilder::new("vless", p1).build());
    pa.set_users(10, Some("v2node"), vec![u1.clone()]);
    pb.set_v2_config(10, V2ConfigBuilder::new("vless", p2).build());
    pb.set_users(10, Some("v2node"), vec![u2.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(pa.url(), 10, "tok-a"))
        .add_node(NodeSpec::xiaoboard(pb.url(), 10, "tok-b"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let a1: SocketAddr = format!("127.0.0.1:{p1}").parse().unwrap();
    let a2: SocketAddr = format!("127.0.0.1:{p2}").parse().unwrap();
    node.wait_for_port_open(a1, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(a2, Duration::from_secs(10)).await.unwrap();

    assert_eq!(vless_tcp_echo(a1, &u1.uuid, echo.addr(), b"p1").await.unwrap(), b"p1");
    assert_eq!(vless_tcp_echo(a2, &u2.uuid, echo.addr(), b"p2").await.unwrap(), b"p2");
}

#[tokio::test]
async fn f7_t2_apply_rollback_then_subsequent_valid_config_recovers() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f7-t2-3").await.unwrap();
    let p1 = alloc_tcp_port();
    let p2 = alloc_tcp_port();
    let u1 = PanelUser::new(1, "66000000-0000-4000-8000-000000000001");
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", p1).build());
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f7-t2-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let a1: SocketAddr = format!("127.0.0.1:{p1}").parse().unwrap();
    node.wait_for_port_open(a1, Duration::from_secs(10)).await.unwrap();

    // Inject invalid config failing inside apply()/core.update() -> rollback
    let b1 = panel.requests_snapshot().len();
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", alloc_tcp_port())
            .listen_ip("not-a-valid-ip")
            .build(),
    );
    panel
        .wait_for_requests(
            |r| r[b1..].iter().any(|x| x.path == "/api/v2/server/config" && x.status_returned == 200),
            Duration::from_secs(6),
        )
        .await
        .unwrap();
    node.wait_for_log("new config not applied, keeping the old one", Duration::from_secs(6))
        .await
        .expect("expected apply() rollback log");
    assert_eq!(vless_tcp_echo(a1, &u1.uuid, echo.addr(), b"kept").await.unwrap(), b"kept");

    // Push valid new port p2 -> recovers cleanly
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", p2).build());
    let a2: SocketAddr = format!("127.0.0.1:{p2}").parse().unwrap();
    node.wait_for_port_open(a2, Duration::from_secs(10)).await.unwrap();
    assert_eq!(vless_tcp_echo(a2, &u1.uuid, echo.addr(), b"recovered").await.unwrap(), b"recovered");
}

#[tokio::test]
async fn f7_t2_corrupted_panel_json_mid_run_does_not_drop_node() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f7-t2-4").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "77000000-0000-4000-8000-000000000001");
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f7-t2-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(addr, Duration::from_secs(10)).await.unwrap();

    let base = panel.requests_snapshot().len();
    panel.inject_fault(
        EndpointKind::V2Config,
        PanelFault::CorruptJson("{truncated-bad-json".into()),
    );
    panel
        .wait_for_requests(
            |r| r[base..].iter().any(|x| x.path == "/api/v2/server/config"),
            Duration::from_secs(6),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert!(node.try_wait().unwrap().is_none());
    assert_eq!(vless_tcp_echo(addr, &u1.uuid, echo.addr(), b"ok").await.unwrap(), b"ok");
}

#[tokio::test]
async fn f7_t2_node_failure_isolated_across_concurrent_nodes() {
    let echo = TcpEchoServer::start().await.unwrap();
    let p1_panel = MockPanel::start("tok-1").await.unwrap();
    let p2_panel = MockPanel::start("tok-2").await.unwrap();
    let p1 = alloc_tcp_port();
    let p2 = alloc_tcp_port();
    let u1 = PanelUser::new(1, "88000000-0000-4000-8000-000000000001");
    let u2 = PanelUser::new(2, "88000000-0000-4000-8000-000000000002");

    p1_panel.set_v2_config(1, V2ConfigBuilder::new("vless", p1).build());
    p1_panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    p2_panel.set_v2_config(2, V2ConfigBuilder::new("vless", p2).build());
    p2_panel.set_users(2, Some("v2node"), vec![u2.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(p1_panel.url(), 1, "tok-1"))
        .add_node(NodeSpec::xiaoboard(p2_panel.url(), 2, "tok-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let a1: SocketAddr = format!("127.0.0.1:{p1}").parse().unwrap();
    let a2: SocketAddr = format!("127.0.0.1:{p2}").parse().unwrap();
    node.wait_for_port_open(a1, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(a2, Duration::from_secs(10)).await.unwrap();

    let base = p1_panel.requests_snapshot().len();
    p1_panel.inject_fault(EndpointKind::User, PanelFault::Http500("node1 down".into()));
    p1_panel.inject_fault(EndpointKind::V2Config, PanelFault::CloseConnection);
    p1_panel
        .wait_for_requests(
            |reqs| {
                let slice = &reqs[base..];
                slice.iter().any(|r| r.path == "/api/v1/server/UniProxy/user" && r.status_returned == 500)
                    && slice.iter().any(|r| r.path == "/api/v2/server/config" && r.status_returned == 0)
            },
            Duration::from_secs(6),
        )
        .await
        .expect("both injected faults on node 1 must actually be served before asserting node 2 health");

    assert!(node.try_wait().unwrap().is_none());
    assert_eq!(vless_tcp_echo(a2, &u2.uuid, echo.addr(), b"n2-healthy").await.unwrap(), b"n2-healthy");
}

// ============================================================================
// F18: CLI & install.sh boundary/negative cases (5 tests)
// ============================================================================

#[test]
fn f18_t2_cli_help_and_unknown_command_exit_2() {
    for arg in ["help", "-h", "--help", "nonexistent-subcommand"] {
        let out = run_cli(&[arg], &[]).unwrap();
        assert_eq!(
            out.status_code,
            Some(2),
            "{arg} expected exit code 2, got {:?}, stderr={}",
            out.status_code,
            out.stderr
        );
        assert!(out.stderr.contains("Usage:"));
    }
}

#[test]
fn f18_t2_cli_add_node_rejects_invalid_panel_or_non_numeric_id() {
    let ws = TempWorkspace::new().unwrap();
    let cfg_str = ws.config_path().display().to_string();

    let bad_panel = run_cli(
        &[
            "add-node",
            "-c",
            &cfg_str,
            "--panel",
            "remnawave",
            "--api-host",
            "https://p.example",
            "--node-id",
            "1",
            "--api-key",
            "k",
        ],
        &[],
    )
    .unwrap();
    assert!(!bad_panel.success, "invalid --panel remnawave must fail");

    let bad_id = run_cli(
        &[
            "add-node",
            "-c",
            &cfg_str,
            "--panel",
            "xiaoboard",
            "--api-host",
            "https://p.example",
            "--node-id",
            "abc",
            "--api-key",
            "k",
        ],
        &[],
    )
    .unwrap();
    assert!(!bad_id.success, "non-numeric --node-id must fail");
}

#[test]
fn f18_t2_cli_remove_node_nonexistent_exits_nonzero() {
    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard("https://p.example", 1, "k"))
        .write_to(&ws.config_path())
        .unwrap();

    let out = run_cli(
        &[
            "remove-node",
            "-c",
            &ws.config_path().display().to_string(),
            "--api-host",
            "https://p.example",
            "--node-id",
            "999",
        ],
        &[],
    )
    .unwrap();
    assert!(!out.success, "removing nonexistent node must exit nonzero");
}

#[test]
fn f18_t2_cli_env_var_config_override_works() {
    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard("https://p.example", 88, "tok"))
        .write_to(&ws.config_path())
        .unwrap();

    let cfg_str = ws.config_path().display().to_string();
    let out = run_cli(&["check"], &[("TUNNIX_CONFIG", &cfg_str)]).unwrap();
    assert!(
        out.success,
        "TUNNIX_CONFIG env override failed: {}",
        out.stderr
    );
    assert!(out.stdout.contains("OK: 1 node(s)"));
}

#[tokio::test]
async fn f18_t2_install_sh_fails_closed_on_missing_or_mismatched_sha256() {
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

    // 1. Missing .sha256 (HTTP 404 / curl exit 22) must abort non-zero BEFORE unpacking/installing
    let missing = run_install_sh_sandboxed(InstallSha256Mode::Missing404)
        .await
        .expect("run sandboxed install.sh with 404 .sha256");
    assert!(
        !missing.stderr.contains("must be run as root"),
        "sandbox must neutralize EUID check; got stderr:\n{}",
        missing.stderr
    );
    assert!(
        !missing.success,
        "install.sh must fail closed when .sha256 returns HTTP 404 (exited 0!)"
    );
    assert!(
        missing.curl_urls.iter().any(|u| u.ends_with(".sha256")),
        "install.sh must attempt to download .sha256, curl urls: {:?}",
        missing.curl_urls
    );
    assert!(
        !missing.tar_invoked && !missing.installed_binary_exists,
        "install.sh must abort BEFORE tar unpack / binary install when .sha256 is missing"
    );

    // 2. Mismatched .sha256 must abort non-zero BEFORE unpacking/installing
    let mismatch = run_install_sh_sandboxed(InstallSha256Mode::Mismatch)
        .await
        .expect("run sandboxed install.sh with mismatched .sha256");
    assert!(
        !mismatch.stderr.contains("must be run as root"),
        "sandbox must neutralize EUID check; got stderr:\n{}",
        mismatch.stderr
    );
    assert!(
        !mismatch.success,
        "install.sh must fail closed on .sha256 mismatch (exited 0!)"
    );
    assert!(
        !mismatch.tar_invoked && !mismatch.installed_binary_exists,
        "install.sh must abort BEFORE tar unpack / binary install on .sha256 mismatch"
    );
}
