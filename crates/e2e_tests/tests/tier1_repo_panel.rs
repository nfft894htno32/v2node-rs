use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::process::Command;
use std::time::Duration;

use e2e_tests::fixtures::{PanelUser, V2ConfigBuilder, vless_tcp_echo};
use e2e_tests::mock_panel::{EndpointKind, MockPanel, PanelFault};
use e2e_tests::mock_upstream::TcpEchoServer;
use e2e_tests::node_runner::{
    InstallSha256Mode, NodeConfigBuilder, NodeProcess, NodeSpec, find_bash_exe, resolve_node_bin,
    run_cli, run_install_sh_sandboxed,
};
use e2e_tests::{TempWorkspace, alloc_tcp_port, e2e_target_dir, ref_repo_dir, repo_root};
use serde_json::json;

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

fn collect_dep_tables(val: &toml::Value) -> Vec<(String, &toml::map::Map<String, toml::Value>)> {
    let mut out = Vec::new();
    if let Some(ws) = val.get("workspace").and_then(|v| v.as_table())
        && let Some(tbl) = ws.get("dependencies").and_then(|v| v.as_table())
    {
        out.push(("workspace.dependencies".to_string(), tbl));
    }
    for key in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(tbl) = val.get(key).and_then(|v| v.as_table()) {
            out.push((key.to_string(), tbl));
        }
    }
    if let Some(targets) = val.get("target").and_then(|v| v.as_table()) {
        for (target_name, target_val) in targets {
            for key in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(tbl) = target_val.get(key).and_then(|v| v.as_table()) {
                    out.push((format!("target.{target_name}.{key}"), tbl));
                }
            }
        }
    }
    out
}

// ============================================================================
// F1: Repo bootstrap, pruning & clean reference repositories (5 tests)
// ============================================================================

#[test]
fn f1_t1_independent_git_repo_and_clean_ref_repos() {
    let root = repo_root();
    assert!(root.join(".git").exists(), "v2node-rs must be an independent git repo");

    let head_rs = Command::new("git")
        .args(["-C", &root.display().to_string(), "rev-parse", "--show-toplevel"])
        .output()
        .expect("git rev-parse v2node-rs");
    assert!(head_rs.status.success());

    for clean_ref in ["tunnix-node", "v2node"] {
        let dir = ref_repo_dir(clean_ref);
        if dir.join(".git").exists() {
            let st = Command::new("git")
                .args(["-C", &dir.display().to_string(), "status", "--porcelain"])
                .output()
                .expect("git status ref repo");
            assert!(st.status.success());
            assert!(
                String::from_utf8_lossy(&st.stdout).trim().is_empty(),
                "ref repo {} has dirty git status:\n{}",
                clean_ref,
                String::from_utf8_lossy(&st.stdout)
            );
        }
    }

    // v2board contract PHP files must be unmodified when sibling reference repo is present
    let v2board = ref_repo_dir("v2board");
    if v2board.join(".git").exists() {
        let contract_files = [
            "app/Http/Controllers/V2/Server/ServerController.php",
            "app/Http/Controllers/V1/Server/UniProxyController.php",
            "app/Http/Controllers/V1/Admin/Server/V2nodeController.php",
            "app/Http/Controllers/V1/Admin/Server/RouteController.php",
        ];
        let st = Command::new("git")
            .args(["-C", &v2board.display().to_string(), "status", "--porcelain", "--"])
            .args(contract_files)
            .output()
            .expect("git status v2board contracts");
        assert!(st.status.success());
        assert!(
            String::from_utf8_lossy(&st.stdout).trim().is_empty(),
            "v2board contract PHP files modified:\n{}",
            String::from_utf8_lossy(&st.stdout)
        );
    }
}

#[test]
fn f1_t1_pruned_rw_directory_and_modules() {
    let root = repo_root();
    assert!(
        !root.join("crates/node/src/rw").exists(),
        "crates/node/src/rw must be removed"
    );
    let main_rs = std::fs::read_to_string(root.join("crates/node/src/main.rs")).unwrap();
    assert!(
        !main_rs.contains("mod rw;"),
        "crates/node/src/main.rs must not declare mod rw"
    );
    let config_rs = std::fs::read_to_string(root.join("crates/node/src/config.rs")).unwrap();
    assert!(
        !config_rs.contains("Remnawave"),
        "crates/node/src/config.rs must not contain Remnawave"
    );
}

#[test]
fn f1_t1_no_forbidden_tunnel_wireguard_deps_in_manifests() {
    let forbidden: BTreeSet<&str> = [
        "tun",
        "smoltcp",
        "rtnetlink",
        "gotatun",
        "wireguard",
        "boringtun",
        "etherparse",
    ]
    .into_iter()
    .collect();

    for manifest in all_workspace_manifests() {
        let raw = std::fs::read_to_string(&manifest).unwrap();
        let val: toml::Value = toml::from_str(&raw).unwrap();
        for (tbl_name, tbl) in collect_dep_tables(&val) {
            for dep_name in tbl.keys() {
                assert!(
                    !forbidden.contains(dep_name.as_str()),
                    "forbidden dependency {dep_name} found in {} [{tbl_name}]",
                    manifest.display()
                );
            }
        }
    }
}

#[test]
fn f1_t1_workspace_excludes_desktop_ffi_clash_and_lock_clean() {
    let root = repo_root();
    for removed_crate in ["crates/desktop", "crates/ffi", "crates/clash_api", "crates/tun"] {
        assert!(
            !root.join(removed_crate).exists(),
            "{removed_crate} should not exist"
        );
    }

    let root_toml: toml::Value =
        toml::from_str(&std::fs::read_to_string(root.join("Cargo.toml")).unwrap()).unwrap();
    let members = root_toml["workspace"]["members"].as_array().unwrap();
    for m in members {
        let s = m.as_str().unwrap();
        assert!(
            !s.contains("desktop") && !s.contains("ffi") && !s.contains("clash"),
            "unexpected workspace member {s}"
        );
    }

    let lock_toml: toml::Value =
        toml::from_str(&std::fs::read_to_string(root.join("Cargo.lock")).unwrap()).unwrap();
    let pkgs = lock_toml["package"].as_array().unwrap();
    let forbidden_pkgs = ["smoltcp", "tun", "gotatun", "rtnetlink", "boringtun"];
    for pkg in pkgs {
        let name = pkg["name"].as_str().unwrap();
        assert!(
            !forbidden_pkgs.contains(&name),
            "forbidden crate {name} found in Cargo.lock"
        );
    }
}

#[test]
fn f1_t1_remnawave_config_only_rejected_by_check() {
    let ws = TempWorkspace::new().unwrap();
    let cfg = ws
        .write_file(
            "remnawave_only.json",
            br#"{"Log":{"Level":"info"},"Remnawave":{"Port":443,"Secret":"abc"}}"#,
        )
        .unwrap();
    let out = run_cli(&["check", "-c", &cfg.display().to_string()], &[]).unwrap();
    assert!(
        !out.success,
        "Remnawave-only config without Nodes must be rejected; got stdout={}",
        out.stdout
    );
}

// ============================================================================
// F2: Dependency pinning, no smoltcp patch, release debug logs (5 tests)
// ============================================================================

#[test]
fn f2_t1_zero_wildcard_dependencies_across_all_cargo_tomls() {
    for manifest in all_workspace_manifests() {
        let raw = std::fs::read_to_string(&manifest).unwrap();
        let val: toml::Value = toml::from_str(&raw).unwrap();
        for (tbl_name, tbl) in collect_dep_tables(&val) {
            for (dep_name, spec) in tbl {
                let ver_opt = match spec {
                    toml::Value::String(s) => Some(s.as_str()),
                    toml::Value::Table(t) => t.get("version").and_then(|v| v.as_str()),
                    _ => None,
                };
                if let Some(ver) = ver_opt {
                    assert!(
                        !ver.contains('*'),
                        "wildcard version {ver:?} on {dep_name} in {} [{tbl_name}]",
                        manifest.display()
                    );
                }
            }
        }
    }
}

#[test]
fn f2_t1_no_smoltcp_patch_in_root_cargo_toml() {
    let root_toml: toml::Value =
        toml::from_str(&std::fs::read_to_string(repo_root().join("Cargo.toml")).unwrap()).unwrap();
    if let Some(patch) = root_toml
        .get("patch")
        .and_then(|p| p.get("crates-io"))
        .and_then(|c| c.as_table())
    {
        assert!(
            !patch.contains_key("smoltcp"),
            "root Cargo.toml must not patch smoltcp"
        );
    }
}

#[test]
fn f2_t1_no_release_max_level_info_in_manifests() {
    for manifest in all_workspace_manifests() {
        let raw = std::fs::read_to_string(&manifest).unwrap();
        let val: toml::Value = toml::from_str(&raw).unwrap();
        for (tbl_name, tbl) in collect_dep_tables(&val) {
            for dep in ["log", "tracing"] {
                if let Some(toml::Value::Table(t)) = tbl.get(dep)
                    && let Some(features) = t.get("features").and_then(|f| f.as_array())
                {
                    for feat in features {
                        let fs = feat.as_str().unwrap_or("");
                        assert!(
                            !fs.starts_with("release_max_level_"),
                            "forbidden feature {fs} on {dep} in {} [{tbl_name}]",
                            manifest.display()
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn f2_t1_cargo_check_workspace_passes() {
    let out = Command::new("cargo")
        .arg("check")
        .arg("--workspace")
        .arg("--all-targets")
        .arg("--locked")
        .arg("--target-dir")
        .arg(e2e_target_dir())
        .arg("--manifest-path")
        .arg(repo_root().join("Cargo.toml"))
        .output()
        .expect("run cargo check on v2node-rs");
    assert!(
        out.status.success(),
        "cargo check failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
async fn f2_t1_release_binary_emits_debug_logs_when_configured() {
    let release_bin = resolve_node_bin(true).expect("build/resolve release binary");
    let panel = MockPanel::start("tok-rel").await.unwrap();
    let port = alloc_tcp_port();
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(
        1,
        Some("v2node"),
        vec![PanelUser::new(1, "11111111-1111-1111-1111-111111111111")],
    );

    let ws = TempWorkspace::new().unwrap();
    let cfg_path = ws.config_path();
    NodeConfigBuilder::new(ws.data_dir())
        .log_level("debug")
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-rel"))
        .write_to(&cfg_path)
        .unwrap();

    let mut node = NodeProcess::spawn(&release_bin, &cfg_path, &[]).unwrap();
    let line = node
        .wait_for_log("DEBUG", Duration::from_secs(10))
        .await
        .expect("release binary with Log.Level=debug must emit DEBUG logs");
    assert!(line.contains("DEBUG"));
}

// ============================================================================
// F3: UniProxy msgpack & sync edge cases (6 tests) [M2-TARGET]
// ============================================================================

#[tokio::test]
async fn f3_t1_v2_config_and_msgpack_user_sync_happy_path() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f3-1").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(101, "11111111-2222-3333-4444-555555555551");
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f3-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(proxy_addr, Duration::from_secs(10)).await.unwrap();

    let user_reqs = panel
        .wait_for_requests(
            |reqs| reqs.iter().any(|r| r.path == "/api/v1/server/UniProxy/user" && r.status_returned == 200),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    let user_req = user_reqs
        .iter()
        .find(|r| r.path == "/api/v1/server/UniProxy/user")
        .unwrap();
    assert!(
        user_req
            .headers
            .get("x-response-format")
            .is_some_and(|v| v.contains("msgpack")),
        "node must send case-sensitive X-Response-Format: msgpack, got headers: {:?}",
        user_req.headers
    );
    assert_eq!(panel.ua_trap_hits(), 0);

    let echoed = vless_tcp_echo(proxy_addr, &u1.uuid, echo.addr(), b"f3-msgpack-ok")
        .await
        .expect("synced msgpack user must authenticate");
    assert_eq!(echoed, b"f3-msgpack-ok");
}

#[tokio::test]
async fn f3_t1_zero_user_startup_succeeds() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f3-2").await.unwrap();
    let port = alloc_tcp_port();
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), vec![]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f3-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(proxy_addr, Duration::from_secs(10))
        .await
        .expect("0-user startup must bind inbound listener");

    let u1 = PanelUser::new(102, "11111111-2222-3333-4444-555555555552");
    assert!(
        vless_tcp_echo(proxy_addr, &u1.uuid, echo.addr(), b"denied")
            .await
            .is_err()
    );

    let base_reqs = panel.requests_snapshot().len();
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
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
    tokio::time::sleep(Duration::from_millis(100)).await;

    let echoed = vless_tcp_echo(proxy_addr, &u1.uuid, echo.addr(), b"provisioned")
        .await
        .expect("newly added user after 0-user boot must work");
    assert_eq!(echoed, b"provisioned");
}

#[tokio::test]
async fn f3_t1_http_304_preserves_existing_users() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f3-3").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(103, "11111111-2222-3333-4444-555555555553");
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f3-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(proxy_addr, Duration::from_secs(10)).await.unwrap();

    panel
        .wait_for_requests(
            |reqs| reqs.iter().any(|r| r.path == "/api/v1/server/UniProxy/user" && r.status_returned == 304),
            Duration::from_secs(6),
        )
        .await
        .expect("expected 304 on unchanged /user");

    let echoed = vless_tcp_echo(proxy_addr, &u1.uuid, echo.addr(), b"still-active")
        .await
        .expect("304 must preserve active users");
    assert_eq!(echoed, b"still-active");
}

#[tokio::test]
async fn f3_t1_empty_200_users_kicks_all_active_users() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f3-4").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(104, "11111111-2222-3333-4444-555555555554");
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f3-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(proxy_addr, Duration::from_secs(10)).await.unwrap();

    assert_eq!(
        vless_tcp_echo(proxy_addr, &u1.uuid, echo.addr(), b"before-kick")
            .await
            .unwrap(),
        b"before-kick"
    );

    // Clear all users -> MockPanel sends HTTP 200 {"users":[]}
    let base_reqs = panel.requests_snapshot().len();
    panel.set_users(1, Some("v2node"), vec![]);
    panel
        .wait_for_requests(
            |reqs| {
                reqs[base_reqs..]
                    .iter()
                    .any(|r| r.path == "/api/v1/server/UniProxy/user" && r.status_returned == 200)
            },
            Duration::from_secs(6),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    assert!(
        vless_tcp_echo(proxy_addr, &u1.uuid, echo.addr(), b"after-kick")
            .await
            .is_err(),
        "empty 200 users list must kick previously active user"
    );
}

#[tokio::test]
async fn f3_t1_v2_config_status_fail_json_rejected() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f3-5").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(105, "11111111-2222-3333-4444-555555555555");
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    // Startup-time HTTP 200 {"status":"fail","message":"startup token is error"}
    panel.inject_fault(
        EndpointKind::V2Config,
        PanelFault::StatusFail("startup token is error".into()),
    );

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f3-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    node.wait_for_log("startup token is error", Duration::from_secs(6))
        .await
        .expect("startup status:fail must log exact panel message");
    assert!(node.try_wait().unwrap().is_none(), "node must retry rather than exit on startup status:fail");

    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(proxy_addr, Duration::from_secs(12)).await.unwrap();

    // Mid-run HTTP 200 {"status":"fail","message":"token is error"} on next V2Config poll
    let base_reqs = panel.requests_snapshot().len();
    panel.inject_fault(
        EndpointKind::V2Config,
        PanelFault::StatusFail("token is error".into()),
    );
    panel
        .wait_for_requests(
            |reqs| {
                reqs[base_reqs..]
                    .iter()
                    .any(|r| r.path == "/api/v2/server/config" && r.status_returned == 200)
            },
            Duration::from_secs(6),
        )
        .await
        .unwrap();
    node.wait_for_log("token is error", Duration::from_secs(3))
        .await
        .expect("expected node logs to record exact V2 status:fail message 'token is error'");

    assert!(node.try_wait().unwrap().is_none(), "node must stay alive on status:fail");
    assert_eq!(
        vless_tcp_echo(proxy_addr, &u1.uuid, echo.addr(), b"still-alive")
            .await
            .unwrap(),
        b"still-alive"
    );
    let logs = node.logs_snapshot().join("\n");
    assert!(
        logs.contains("token is error"),
        "expected node logs to contain exact panel message 'token is error', got:\n{logs}"
    );
}

#[tokio::test]
async fn f3_t1_unquoted_if_none_match_etag_triggers_304() {
    let panel = MockPanel::start("tok-f3-6").await.unwrap();
    let port = alloc_tcp_port();
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), vec![]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f3-6"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(proxy_addr, Duration::from_secs(10)).await.unwrap();

    let reqs = panel
        .wait_for_requests(
            |reqs| reqs.iter().any(|r| r.path == "/api/v2/server/config" && r.status_returned == 304),
            Duration::from_secs(6),
        )
        .await
        .expect("V2 config poll must send unquoted If-None-Match and receive 304");

    let req304 = reqs
        .iter()
        .find(|r| r.path == "/api/v2/server/config" && r.status_returned == 304)
        .unwrap();
    let inm = req304.headers.get("if-none-match").unwrap();
    assert!(!inm.contains('"'), "If-None-Match must be unquoted, got {inm}");
}

// ============================================================================
// F4: Compact ArcSwap UserStore (5 tests) [M2-TARGET]
// ============================================================================

#[tokio::test]
async fn f4_t1_uuid_auth_accepts_valid_and_rejects_unknown() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f4-1").await.unwrap();
    let port = alloc_tcp_port();
    let valid = PanelUser::new(1, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), vec![valid.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f4-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(proxy_addr, Duration::from_secs(10)).await.unwrap();

    assert_eq!(
        vless_tcp_echo(proxy_addr, &valid.uuid, echo.addr(), b"ok")
            .await
            .unwrap(),
        b"ok"
    );
    assert!(
        vless_tcp_echo(
            proxy_addr,
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            echo.addr(),
            b"no",
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn f4_t1_hot_add_user_without_restart() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f4-2").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "10000000-0000-4000-8000-000000000001");
    let u2 = PanelUser::new(2, "10000000-0000-4000-8000-000000000002");
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f4-2"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(proxy_addr, Duration::from_secs(10)).await.unwrap();

    assert_eq!(
        vless_tcp_echo(proxy_addr, &u1.uuid, echo.addr(), b"u1")
            .await
            .unwrap(),
        b"u1"
    );

    let base = panel.requests_snapshot().len();
    panel.set_users(1, Some("v2node"), vec![u1.clone(), u2.clone()]);
    panel
        .wait_for_requests(
            |reqs| reqs[base..].iter().any(|r| r.path == "/api/v1/server/UniProxy/user" && r.status_returned == 200),
            Duration::from_secs(6),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert_eq!(
        vless_tcp_echo(proxy_addr, &u1.uuid, echo.addr(), b"u1-again")
            .await
            .unwrap(),
        b"u1-again"
    );
    assert_eq!(
        vless_tcp_echo(proxy_addr, &u2.uuid, echo.addr(), b"u2-new")
            .await
            .unwrap(),
        b"u2-new"
    );
}

#[tokio::test]
async fn f4_t1_hot_remove_single_user_keeps_others() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f4-3").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "20000000-0000-4000-8000-000000000001");
    let u2 = PanelUser::new(2, "20000000-0000-4000-8000-000000000002");
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), vec![u1.clone(), u2.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f4-3"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(proxy_addr, Duration::from_secs(10)).await.unwrap();

    let base = panel.requests_snapshot().len();
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    panel
        .wait_for_requests(
            |reqs| reqs[base..].iter().any(|r| r.path == "/api/v1/server/UniProxy/user" && r.status_returned == 200),
            Duration::from_secs(6),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert_eq!(
        vless_tcp_echo(proxy_addr, &u1.uuid, echo.addr(), b"u1-stays")
            .await
            .unwrap(),
        b"u1-stays"
    );
    assert!(
        vless_tcp_echo(proxy_addr, &u2.uuid, echo.addr(), b"u2-gone")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn f4_t1_concurrent_auth_burst_across_many_users() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f4-4").await.unwrap();
    let port = alloc_tcp_port();
    let users: Vec<PanelUser> = (1..=20u64)
        .map(|i| PanelUser::new(i, format!("30000000-0000-4000-8000-{i:012}")))
        .collect();
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), users.clone());

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f4-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(proxy_addr, Duration::from_secs(10)).await.unwrap();

    let futs = users.iter().map(|u| {
        let uuid = u.uuid.clone();
        let target = echo.addr();
        async move {
            let msg = format!("burst-{}", uuid);
            let res = vless_tcp_echo(proxy_addr, &uuid, target, msg.as_bytes()).await?;
            anyhow::ensure!(res == msg.as_bytes(), "mismatch for {uuid}");
            Ok::<_, anyhow::Error>(())
        }
    });
    for res in futures_util::future::join_all(futs).await {
        res.expect("concurrent user auth must succeed");
    }
}

#[tokio::test]
async fn f4_t1_user_update_preserves_uuid_changes_limits() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f4-5").await.unwrap();
    let port = alloc_tcp_port();
    let uuid = "40000000-0000-4000-8000-000000000001";
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), vec![PanelUser::new(1, uuid)]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f4-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(proxy_addr, Duration::from_secs(10)).await.unwrap();

    let base = panel.requests_snapshot().len();
    panel.set_users(
        1,
        Some("v2node"),
        vec![PanelUser::new(1, uuid).with_speed_limit(50).with_device_limit(4)],
    );
    panel
        .wait_for_requests(
            |reqs| reqs[base..].iter().any(|r| r.path == "/api/v1/server/UniProxy/user" && r.status_returned == 200),
            Duration::from_secs(6),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert_eq!(
        vless_tcp_echo(proxy_addr, uuid, echo.addr(), b"updated-limits")
            .await
            .unwrap(),
        b"updated-limits"
    );
}

// ============================================================================
// F7: REGISTRY / host_tag isolation & apply() rollback (5 tests) [M2-TARGET]
// ============================================================================

#[tokio::test]
async fn f7_t1_two_nodes_same_host_different_node_ids_isolated() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f7-1").await.unwrap();
    let p1 = alloc_tcp_port();
    let p2 = alloc_tcp_port();
    let u1 = PanelUser::new(1, "50000000-0000-4000-8000-000000000001");
    let u2 = PanelUser::new(2, "50000000-0000-4000-8000-000000000002");
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", p1).build());
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    panel.set_v2_config(2, V2ConfigBuilder::new("vless", p2).build());
    panel.set_users(2, Some("v2node"), vec![u2.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f7-1"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f7-1"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr1: SocketAddr = format!("127.0.0.1:{p1}").parse().unwrap();
    let addr2: SocketAddr = format!("127.0.0.1:{p2}").parse().unwrap();
    node.wait_for_port_open(addr1, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(addr2, Duration::from_secs(10)).await.unwrap();

    assert_eq!(vless_tcp_echo(addr1, &u1.uuid, echo.addr(), b"n1").await.unwrap(), b"n1");
    assert_eq!(vless_tcp_echo(addr2, &u2.uuid, echo.addr(), b"n2").await.unwrap(), b"n2");
    assert!(vless_tcp_echo(addr1, &u2.uuid, echo.addr(), b"cross").await.is_err());
    assert!(vless_tcp_echo(addr2, &u1.uuid, echo.addr(), b"cross").await.is_err());
}

#[tokio::test]
async fn f7_t1_two_panels_same_node_id_different_ports_isolated() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel_a = MockPanel::start("tok-a").await.unwrap();
    let panel_b = MockPanel::start("tok-b").await.unwrap();
    let p1 = alloc_tcp_port();
    let p2 = alloc_tcp_port();
    let u1 = PanelUser::new(1, "60000000-0000-4000-8000-000000000001");
    let u2 = PanelUser::new(2, "60000000-0000-4000-8000-000000000002");

    panel_a.set_v2_config(1, V2ConfigBuilder::new("vless", p1).build());
    panel_a.set_users(1, Some("v2node"), vec![u1.clone()]);
    panel_b.set_v2_config(1, V2ConfigBuilder::new("vless", p2).build());
    panel_b.set_users(1, Some("v2node"), vec![u2.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel_a.url(), 1, "tok-a"))
        .add_node(NodeSpec::xiaoboard(panel_b.url(), 1, "tok-b"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr1: SocketAddr = format!("127.0.0.1:{p1}").parse().unwrap();
    let addr2: SocketAddr = format!("127.0.0.1:{p2}").parse().unwrap();
    node.wait_for_port_open(addr1, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(addr2, Duration::from_secs(10)).await.unwrap();

    assert_eq!(vless_tcp_echo(addr1, &u1.uuid, echo.addr(), b"pa").await.unwrap(), b"pa");
    assert_eq!(vless_tcp_echo(addr2, &u2.uuid, echo.addr(), b"pb").await.unwrap(), b"pb");
    assert!(vless_tcp_echo(addr1, &u2.uuid, echo.addr(), b"x").await.is_err());
    assert!(vless_tcp_echo(addr2, &u1.uuid, echo.addr(), b"x").await.is_err());
}

#[tokio::test]
async fn f7_t1_same_host_same_id_different_node_types_isolated() {
    let ws = TempWorkspace::new().unwrap();
    let panel = MockPanel::start("tok-f7-3").await.unwrap();
    let p_vmess = alloc_tcp_port();
    let p_trojan = alloc_tcp_port();

    panel.set_v1_config(
        1,
        Some("vmess"),
        json!({
            "server_port": p_vmess,
            "network": "tcp",
            "tls": 0,
            "base_config": { "push_interval": 1, "pull_interval": 1 }
        }),
    );
    panel.set_users(1, Some("vmess"), vec![PanelUser::new(1, "70000000-0000-4000-8000-000000000001")]);

    panel.set_v1_config(
        1,
        Some("trojan"),
        json!({
            "server_port": p_trojan,
            "network": "tcp",
            "host": "trojan.example.test",
            "tls": 0,
            "base_config": { "push_interval": 1, "pull_interval": 1 }
        }),
    );
    panel.set_users(1, Some("trojan"), vec![PanelUser::new(2, "70000000-0000-4000-8000-000000000002")]);

    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::v2board(panel.url(), 1, "tok-f7-3", "vmess"))
        .add_node(NodeSpec::v2board(panel.url(), 1, "tok-f7-3", "trojan"))
        .write_to(&ws.config_path())
        .unwrap();

    let out = run_cli(&["check", "-c", &ws.config_path().display().to_string()], &[]).unwrap();
    assert!(
        out.success,
        "distinct node_type on same (api_host, node_id) must be accepted: {}",
        out.stderr
    );
    assert!(out.stdout.contains("OK: 2 node(s)"));

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let vmess_addr: SocketAddr = format!("127.0.0.1:{p_vmess}").parse().unwrap();
    let trojan_addr: SocketAddr = format!("127.0.0.1:{p_trojan}").parse().unwrap();
    node.wait_for_port_open(vmess_addr, Duration::from_secs(10))
        .await
        .expect("vmess node listener must open");
    node.wait_for_port_open(trojan_addr, Duration::from_secs(10))
        .await
        .expect("trojan node listener must open simultaneously without REGISTRY/host_tag collision");
    // Re-verify vmess remains reachable after trojan bound
    assert!(
        tokio::net::TcpStream::connect(vmess_addr).await.is_ok(),
        "vmess port must remain open simultaneously with trojan port"
    );

    let reqs = panel
        .wait_for_requests(
            |reqs| {
                let has_vmess = reqs.iter().any(|r| r.query.contains("node_type=vmess"));
                let has_trojan = reqs.iter().any(|r| r.query.contains("node_type=trojan"));
                has_vmess && has_trojan
            },
            Duration::from_secs(10),
        )
        .await
        .expect("both vmess and trojan nodes must poll independently");
    assert!(reqs.len() >= 2);
    let logs = node.logs_snapshot().join("\n");
    assert!(
        !logs.contains("not applied") && !logs.contains("start failed") && !logs.contains("ERROR"),
        "unexpected apply/runtime errors in logs:\n{logs}"
    );
    assert!(node.try_wait().unwrap().is_none());
}

#[tokio::test]
async fn f7_t1_apply_rollback_preserves_active_node_on_invalid_reload() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f7-4").await.unwrap();
    let port = alloc_tcp_port();
    let u1 = PanelUser::new(1, "80000000-0000-4000-8000-000000000001");
    panel.set_v2_config(1, V2ConfigBuilder::new("vless", port).build());
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f7-4"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    node.wait_for_port_open(proxy_addr, Duration::from_secs(10)).await.unwrap();

    assert_eq!(
        vless_tcp_echo(proxy_addr, &u1.uuid, echo.addr(), b"before-bad-reload")
            .await
            .unwrap(),
        b"before-bad-reload"
    );

    // Push config that passes NodeInfo::parse but fails inside apply()/core.update()
    let bad_port = alloc_tcp_port();
    let base = panel.requests_snapshot().len();
    panel.set_v2_config(
        1,
        V2ConfigBuilder::new("vless", bad_port)
            .listen_ip("not-a-valid-ip")
            .build(),
    );
    panel
        .wait_for_requests(
            |reqs| reqs[base..].iter().any(|r| r.path == "/api/v2/server/config" && r.status_returned == 200),
            Duration::from_secs(6),
        )
        .await
        .unwrap();
    node.wait_for_log("new config not applied, keeping the old one", Duration::from_secs(6))
        .await
        .expect("expected apply() rollback log on invalid core config");

    assert!(node.try_wait().unwrap().is_none());
    assert_eq!(
        vless_tcp_echo(proxy_addr, &u1.uuid, echo.addr(), b"after-rollback")
            .await
            .unwrap(),
        b"after-rollback"
    );
}

#[tokio::test]
async fn f7_t1_apply_rollback_isolates_failing_node_from_healthy_node() {
    let echo = TcpEchoServer::start().await.unwrap();
    let panel = MockPanel::start("tok-f7-5").await.unwrap();
    let p1 = alloc_tcp_port();
    let p2 = alloc_tcp_port();
    let u1 = PanelUser::new(1, "90000000-0000-4000-8000-000000000001");
    let u2 = PanelUser::new(2, "90000000-0000-4000-8000-000000000002");

    panel.set_v2_config(1, V2ConfigBuilder::new("vless", p1).build());
    panel.set_users(1, Some("v2node"), vec![u1.clone()]);
    panel.set_v2_config(2, V2ConfigBuilder::new("vless", p2).build());
    panel.set_users(2, Some("v2node"), vec![u2.clone()]);

    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard(panel.url(), 1, "tok-f7-5"))
        .add_node(NodeSpec::xiaoboard(panel.url(), 2, "tok-f7-5"))
        .write_to(&ws.config_path())
        .unwrap();

    let bin = resolve_node_bin(false).unwrap();
    let mut node = NodeProcess::spawn(&bin, &ws.config_path(), &[]).unwrap();
    let addr1: SocketAddr = format!("127.0.0.1:{p1}").parse().unwrap();
    let addr2: SocketAddr = format!("127.0.0.1:{p2}").parse().unwrap();
    node.wait_for_port_open(addr1, Duration::from_secs(10)).await.unwrap();
    node.wait_for_port_open(addr2, Duration::from_secs(10)).await.unwrap();

    // Break Node 2 config on reload
    let base = panel.requests_snapshot().len();
    panel.set_v2_config(2, V2ConfigBuilder::new("broken_proto", alloc_tcp_port()).build());
    panel
        .wait_for_requests(
            |reqs| {
                reqs[base..]
                    .iter()
                    .any(|r| r.path == "/api/v2/server/config" && r.query.contains("node_id=2") && r.status_returned == 200)
            },
            Duration::from_secs(6),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    assert_eq!(vless_tcp_echo(addr1, &u1.uuid, echo.addr(), b"n1-ok").await.unwrap(), b"n1-ok");
    assert_eq!(vless_tcp_echo(addr2, &u2.uuid, echo.addr(), b"n2-rolled-back").await.unwrap(), b"n2-rolled-back");
}

// ============================================================================
// F18: CLI lifecycle & hardened install.sh (5 tests)
// ============================================================================

#[test]
fn f18_t1_cli_version_flag_outputs_name_and_core_version() {
    for flag in ["version", "-v", "--version"] {
        let out = run_cli(&[flag], &[]).unwrap();
        assert!(out.success, "{flag} failed: {}", out.stderr);
        assert!(
            out.stdout.contains("(core "),
            "{flag} stdout missing core version: {}",
            out.stdout
        );
    }
}

#[test]
fn f18_t1_cli_x25519_outputs_valid_base64url_keypair() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let out = run_cli(&["x25519"], &[]).unwrap();
    assert!(out.success, "x25519 failed: {}", out.stderr);
    let priv_line = out
        .stdout
        .lines()
        .find(|l| l.starts_with("Private key:"))
        .expect("Private key line");
    let pub_line = out
        .stdout
        .lines()
        .find(|l| l.starts_with("Public key:"))
        .expect("Public key line");
    let priv_b64 = priv_line.trim_start_matches("Private key:").trim();
    let pub_b64 = pub_line.trim_start_matches("Public key:").trim();
    assert_eq!(URL_SAFE_NO_PAD.decode(priv_b64).unwrap().len(), 32);
    assert_eq!(URL_SAFE_NO_PAD.decode(pub_b64).unwrap().len(), 32);
}

#[test]
fn f18_t1_cli_check_valid_config_prints_ok_node_count() {
    let ws = TempWorkspace::new().unwrap();
    NodeConfigBuilder::new(ws.data_dir())
        .add_node(NodeSpec::xiaoboard("https://panel.example.com", 7, "tok"))
        .write_to(&ws.config_path())
        .unwrap();

    let out = run_cli(&["check", "-c", &ws.config_path().display().to_string()], &[]).unwrap();
    assert!(out.success, "check failed: {}", out.stderr);
    assert!(out.stdout.contains("OK: 1 node(s)"), "stdout: {}", out.stdout);
}

#[test]
fn f18_t1_cli_add_and_remove_node_roundtrip() {
    let ws = TempWorkspace::new().unwrap();
    let cfg_str = ws.config_path().display().to_string();

    let add1 = run_cli(
        &[
            "add-node",
            "-c",
            &cfg_str,
            "--panel",
            "xiaoboard",
            "--api-host",
            "https://panel.example.com",
            "--node-id",
            "10",
            "--api-key",
            "k1",
        ],
        &[],
    )
    .unwrap();
    assert!(add1.success, "add-node 1 failed: {}", add1.stderr);

    let add2 = run_cli(
        &[
            "add-node",
            "-c",
            &cfg_str,
            "--panel",
            "xboard",
            "--api-host",
            "https://panel2.example.com",
            "--node-id",
            "20",
            "--api-key",
            "k2",
        ],
        &[],
    )
    .unwrap();
    assert!(add2.success, "add-node 2 failed: {}", add2.stderr);

    let chk = run_cli(&["check", "-c", &cfg_str], &[]).unwrap();
    assert!(chk.success);
    assert!(chk.stdout.contains("OK: 2 node(s)"));

    let rem = run_cli(
        &[
            "remove-node",
            "-c",
            &cfg_str,
            "--api-host",
            "https://panel.example.com",
            "--node-id",
            "10",
        ],
        &[],
    )
    .unwrap();
    assert!(rem.success, "remove-node failed: {}", rem.stderr);

    let chk2 = run_cli(&["check", "-c", &cfg_str], &[]).unwrap();
    assert!(chk2.success);
    assert!(chk2.stdout.contains("OK: 1 node(s)"));
}

#[tokio::test]
async fn f18_t1_install_sh_accepts_valid_sha256_tarball() {
    let script_path = repo_root().join("scripts/install.sh");
    assert!(script_path.is_file(), "scripts/install.sh must exist");

    // Verify bash syntax passes on actual scripts/install.sh
    let bash = find_bash_exe().expect("bash must be available");
    let syntax = Command::new(&bash)
        .args(["-n", &script_path.display().to_string()])
        .output()
        .expect("bash -n scripts/install.sh");
    assert!(
        syntax.status.success(),
        "install.sh syntax error:\n{}",
        String::from_utf8_lossy(&syntax.stderr)
    );

    // Execute real download + sha256 verification flow in sandbox against local HTTP server
    let res = run_install_sh_sandboxed(InstallSha256Mode::Valid)
        .await
        .expect("run sandboxed install.sh");
    assert!(
        res.success,
        "valid .sha256 install.sh run must exit 0 (got {:?}):\nstdout:\n{}\nstderr:\n{}",
        res.status_code, res.stdout, res.stderr
    );
    assert!(
        res.curl_urls.iter().any(|u| u.ends_with(".tar.gz")),
        "install.sh must download release tarball, curl urls: {:?}",
        res.curl_urls
    );
    assert!(
        res.curl_urls.iter().any(|u| u.ends_with(".sha256")),
        "install.sh must download .sha256 checksum, curl urls: {:?}",
        res.curl_urls
    );
    assert!(res.sha256sum_invoked, "install.sh must invoke sha256sum/shasum");
    assert!(res.tar_invoked, "install.sh must unpack verified tarball with tar");
    assert!(
        res.installed_binary_exists,
        "install.sh must install unpacked binary"
    );
}
