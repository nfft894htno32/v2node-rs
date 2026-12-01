use std::io::{BufRead as _, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};

use crate::{e2e_target_dir, repo_root};

static DEBUG_BIN: OnceLock<std::result::Result<PathBuf, String>> = OnceLock::new();
static RELEASE_BIN: OnceLock<std::result::Result<PathBuf, String>> = OnceLock::new();

#[derive(Debug, Clone)]
pub struct CliOutput {
    pub status_code: Option<i32>,
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone)]
pub struct NodeSpec {
    pub panel_type: String,
    pub api_host: String,
    pub node_id: i64,
    pub api_key: String,
    pub node_type: Option<String>,
    pub timeout: u64,
    pub speed_limit: u32,
}

impl NodeSpec {
    pub fn xiaoboard(api_host: impl Into<String>, node_id: i64, api_key: impl Into<String>) -> Self {
        Self {
            panel_type: "xiaoboard".to_string(),
            api_host: api_host.into(),
            node_id,
            api_key: api_key.into(),
            node_type: None,
            timeout: 5,
            speed_limit: 0,
        }
    }

    pub fn v2board(
        api_host: impl Into<String>,
        node_id: i64,
        api_key: impl Into<String>,
        node_type: impl Into<String>,
    ) -> Self {
        Self {
            panel_type: "v2board".to_string(),
            api_host: api_host.into(),
            node_id,
            api_key: api_key.into(),
            node_type: Some(node_type.into()),
            timeout: 5,
            speed_limit: 0,
        }
    }

    pub fn to_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("PanelType".into(), json!(self.panel_type));
        obj.insert("ApiHost".into(), json!(self.api_host));
        obj.insert("NodeID".into(), json!(self.node_id));
        obj.insert("ApiKey".into(), json!(self.api_key));
        if let Some(nt) = &self.node_type {
            obj.insert("NodeType".into(), json!(nt));
        }
        obj.insert("Timeout".into(), json!(self.timeout));
        obj.insert("SpeedLimit".into(), json!(self.speed_limit));
        Value::Object(obj)
    }
}

#[derive(Debug, Clone)]
pub struct NodeConfigBuilder {
    pub log_level: String,
    pub nodes: Vec<NodeSpec>,
    pub data_dir: PathBuf,
    pub acme_email: Option<String>,
    pub dns_hijack: bool,
}

impl NodeConfigBuilder {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            log_level: "info".to_string(),
            nodes: Vec::new(),
            data_dir: data_dir.into(),
            acme_email: None,
            dns_hijack: true,
        }
    }

    pub fn log_level(mut self, level: impl Into<String>) -> Self {
        self.log_level = level.into();
        self
    }

    pub fn add_node(mut self, node: NodeSpec) -> Self {
        self.nodes.push(node);
        self
    }

    pub fn acme_email(mut self, email: impl Into<String>) -> Self {
        self.acme_email = Some(email.into());
        self
    }

    pub fn dns_hijack(mut self, enabled: bool) -> Self {
        self.dns_hijack = enabled;
        self
    }

    pub fn to_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("Log".into(), json!({ "Level": self.log_level }));
        obj.insert(
            "Nodes".into(),
            Value::Array(self.nodes.iter().map(NodeSpec::to_json).collect()),
        );
        obj.insert("DataDir".into(), json!(self.data_dir));
        if let Some(email) = &self.acme_email {
            obj.insert("AcmeEmail".into(), json!(email));
        }
        obj.insert("DnsHijack".into(), json!(self.dns_hijack));
        Value::Object(obj)
    }

    pub fn write_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let text = serde_json::to_string_pretty(&self.to_json())?;
        std::fs::write(path, text)?;
        Ok(())
    }
}

/// Reads `[package].name` and `[[bin]][0].name` from `crates/node/Cargo.toml`.
pub fn read_node_package_and_bin_name() -> Result<(String, String)> {
    let manifest_path = repo_root().join("crates/node/Cargo.toml");
    let raw = std::fs::read_to_string(&manifest_path)
        .with_context(|| format!("read {}", manifest_path.display()))?;
    let val: toml::Value = toml::from_str(&raw)?;
    let pkg_name = val
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(|n| n.as_str())
        .unwrap_or("tunnix-node")
        .to_string();
    let bin_name = val
        .get("bin")
        .and_then(|b| b.as_array())
        .and_then(|arr| arr.first())
        .and_then(|entry| entry.get("name"))
        .and_then(|n| n.as_str())
        .unwrap_or(&pkg_name)
        .to_string();
    Ok((pkg_name, bin_name))
}

fn exe_candidates(dir: &Path, custom_bin: Option<&str>) -> Vec<PathBuf> {
    let suffix = std::env::consts::EXE_SUFFIX;
    match custom_bin {
        Some(b) => vec![dir.join(format!("{b}{suffix}"))],
        None => vec![
            dir.join(format!("v2node{suffix}")),
            dir.join(format!("tunnix-node{suffix}")),
        ],
    }
}

fn default_target_roots() -> Vec<PathBuf> {
    let mut target_roots = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(target_root) = exe
            .parent()
            .and_then(|p| if p.ends_with("deps") { p.parent() } else { Some(p) })
            .and_then(|p| p.parent())
    {
        target_roots.push(target_root.to_path_buf());
    }
    let e2e_td = e2e_target_dir();
    if !target_roots.contains(&e2e_td) {
        target_roots.push(e2e_td);
    }
    let root_td = repo_root().join("target");
    if !target_roots.contains(&root_td) {
        target_roots.push(root_td);
    }
    target_roots
}

fn find_existing_binary_in_roots(
    release_only: bool,
    custom_bin: Option<&str>,
    target_roots: &[PathBuf],
) -> Option<PathBuf> {
    let profiles: &[&str] = if release_only {
        &["release"]
    } else {
        &["debug"]
    };

    for td in target_roots {
        for profile in profiles {
            let dir = td.join(profile);
            for cand in exe_candidates(&dir, custom_bin) {
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling_is_release = dir.components().any(|c| c.as_os_str() == "release");
        if sibling_is_release == release_only {
            for cand in exe_candidates(dir, custom_bin) {
                if cand.is_file() {
                    return Some(cand);
                }
            }
            if let Some(parent_dir) = dir.parent() {
                for cand in exe_candidates(parent_dir, custom_bin) {
                    if cand.is_file() {
                        return Some(cand);
                    }
                }
            }
        }
    }
    None
}

#[cfg(test)]
fn find_existing_binary(release_only: bool, custom_bin: Option<&str>) -> Option<PathBuf> {
    let env_key = if release_only {
        "V2NODE_E2E_RELEASE_BIN"
    } else {
        "V2NODE_E2E_BIN"
    };
    if let Some(val) = std::env::var_os(env_key) {
        let p = PathBuf::from(val);
        if p.is_file() {
            return Some(p);
        }
    }

    find_existing_binary_in_roots(release_only, custom_bin, &default_target_roots())
}

fn run_cargo_build(release: bool, target_dir: &Path, pkg_name: &str) -> std::result::Result<(), String> {
    let root_manifest = repo_root().join("Cargo.toml");
    let mut cmd = Command::new("cargo");
    cmd.arg("build")
        .arg("--locked")
        .arg("--target-dir")
        .arg(target_dir)
        .arg("--manifest-path")
        .arg(&root_manifest)
        .arg("-p")
        .arg(pkg_name);
    if release {
        cmd.arg("--release");
    }

    let output = cmd
        .output()
        .map_err(|e| format!("spawn cargo build: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(format!(
            "cargo build failed (exit {:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status.code()
        ));
    }
    Ok(())
}

fn build_node_binary_impl<FEnv, FBuild>(
    release: bool,
    target_dir: &Path,
    target_roots: &[PathBuf],
    pkg_name: &str,
    bin_name: &str,
    env_get: FEnv,
    run_build: FBuild,
) -> std::result::Result<PathBuf, String>
where
    FEnv: Fn(&str) -> Option<std::ffi::OsString>,
    FBuild: FnOnce(bool, &Path, &str) -> std::result::Result<(), String>,
{
    let env_key = if release {
        "V2NODE_E2E_RELEASE_BIN"
    } else {
        "V2NODE_E2E_BIN"
    };
    if let Some(val) = env_get(env_key).filter(|v| !v.is_empty()) {
        let p = PathBuf::from(val);
        if p.is_file() {
            return Ok(p);
        }
        return Err(format!("{env_key} points to nonexistent file: {}", p.display()));
    }

    if let Some(no_build) = env_get("V2NODE_E2E_NO_BUILD") {
        let s = no_build.to_string_lossy();
        if s == "1" || s.eq_ignore_ascii_case("true") {
            return find_existing_binary_in_roots(release, Some(bin_name), target_roots)
                .ok_or_else(|| {
                    format!(
                        "V2NODE_E2E_NO_BUILD is set but no existing binary found for {bin_name} (release={release})"
                    )
                });
        }
    }

    run_build(release, target_dir, pkg_name)?;

    let profile = if release { "release" } else { "debug" };
    let expected = target_dir
        .join(profile)
        .join(format!("{bin_name}{}", std::env::consts::EXE_SUFFIX));
    if expected.is_file() {
        Ok(expected)
    } else {
        Err(format!(
            "cargo build succeeded but binary not found at {}",
            expected.display()
        ))
    }
}

fn build_node_binary(release: bool) -> std::result::Result<PathBuf, String> {
    let (pkg_name, bin_name) =
        read_node_package_and_bin_name().map_err(|e| format!("read node manifest: {e:#}"))?;
    let target_dir = e2e_target_dir();
    let target_roots = default_target_roots();
    build_node_binary_impl(
        release,
        &target_dir,
        &target_roots,
        &pkg_name,
        &bin_name,
        |k| std::env::var_os(k),
        run_cargo_build,
    )
}

/// Resolves (and builds if missing, under `--locked --target-dir <e2e_target_dir>`) the node binary.
pub fn resolve_node_bin(release_only: bool) -> Result<PathBuf> {
    let cell = if release_only {
        &RELEASE_BIN
    } else {
        &DEBUG_BIN
    };
    let res = cell.get_or_init(|| build_node_binary(release_only));
    match res {
        Ok(p) => Ok(p.clone()),
        Err(msg) => bail!("{msg}"),
    }
}

/// Runs a CLI subcommand against the resolved debug node binary.
pub fn run_cli(args: &[&str], env: &[(&str, &str)]) -> Result<CliOutput> {
    let bin = resolve_node_bin(false)?;
    run_cli_with_bin(&bin, args, env)
}

/// Runs a CLI subcommand against an explicit node binary path.
pub fn run_cli_with_bin(bin: &Path, args: &[&str], env: &[(&str, &str)]) -> Result<CliOutput> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd
        .output()
        .with_context(|| format!("execute {} {:?}", bin.display(), args))?;
    Ok(CliOutput {
        status_code: out.status.code(),
        success: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

/// Managed child `v2node` / `tunnix-node` server process with async log capture & Drop cleanup.
pub struct NodeProcess {
    child: Child,
    pub logs: Arc<Mutex<Vec<String>>>,
    _readers: Vec<JoinHandle<()>>,
}

fn build_node_command(bin: &Path, config_path: &Path, extra_env: &[(&str, &str)]) -> Command {
    let mut cmd = Command::new(bin);
    cmd.arg("server")
        .arg("-c")
        .arg(config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("TUNNIX_ALLOW_PRIVATE", "1")
        .env("V2NODE_ALLOW_PRIVATE", "1");
    #[cfg(windows)]
    {
        cmd.env("RUST_MIN_STACK", "8388608");
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd
}

impl NodeProcess {
    pub fn spawn(bin: &Path, config_path: &Path, extra_env: &[(&str, &str)]) -> Result<Self> {
        let mut cmd = build_node_command(bin, config_path, extra_env);
        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawn {} server -c {}", bin.display(), config_path.display()))?;

        let logs = Arc::new(Mutex::new(Vec::new()));
        let mut readers = Vec::new();

        if let Some(stdout) = child.stdout.take() {
            let l = Arc::clone(&logs);
            readers.push(std::thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(std::result::Result::ok) {
                    l.lock().unwrap().push(line);
                }
            }));
        }
        if let Some(stderr) = child.stderr.take() {
            let l = Arc::clone(&logs);
            readers.push(std::thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(std::result::Result::ok) {
                    l.lock().unwrap().push(line);
                }
            }));
        }

        Ok(Self {
            child,
            logs,
            _readers: readers,
        })
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn try_wait(&mut self) -> Result<Option<ExitStatus>> {
        Ok(self.child.try_wait()?)
    }

    pub fn logs_snapshot(&self) -> Vec<String> {
        self.logs.lock().unwrap().clone()
    }

    pub async fn wait_for_port_open(&mut self, addr: SocketAddr, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.child.try_wait()? {
                let logs = self.logs_snapshot().join("\n");
                bail!("node exited prematurely with {status} while waiting for {addr}:\n{logs}");
            }
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                let logs = self.logs_snapshot().join("\n");
                bail!("timed out waiting for TCP port {addr} after {timeout:?}:\n{logs}");
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }

    pub async fn wait_for_log(&mut self, substr: &str, timeout: Duration) -> Result<String> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(found) = self
                .logs
                .lock()
                .unwrap()
                .iter()
                .find(|line| line.contains(substr))
                .cloned()
            {
                return Ok(found);
            }
            if let Some(status) = self.child.try_wait()? {
                let logs = self.logs_snapshot().join("\n");
                bail!(
                    "node exited with {status} before emitting log {substr:?}:\n{logs}"
                );
            }
            if Instant::now() >= deadline {
                let logs = self.logs_snapshot().join("\n");
                bail!("timed out waiting for log {substr:?} after {timeout:?}:\n{logs}");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    pub fn shutdown_graceful(&mut self, use_sigint: bool, timeout: Duration) -> Result<ExitStatus> {
        if let Some(status) = self.child.try_wait()? {
            return Ok(status);
        }

        #[cfg(unix)]
        {
            let sig = if use_sigint {
                libc::SIGINT
            } else {
                libc::SIGTERM
            };
            unsafe {
                libc::kill(self.child.id() as libc::pid_t, sig);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = use_sigint;
            let _ = self.child.kill();
        }

        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                return Ok(self.child.wait()?);
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for NodeProcess {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Returns resident set size (RSS / WorkingSet64) in bytes for the given OS process ID.
pub fn process_rss_bytes(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
                return Some(kb.saturating_mul(1024));
            }
        }
        None
    }
    #[cfg(windows)]
    {
        let out = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!("(Get-Process -Id {pid} -ErrorAction SilentlyContinue).WorkingSet64"),
            ])
            .stdin(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u64>()
            .ok()
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let out = Command::new("ps")
            .args(["-o", "rss=", "-p", &pid.to_string()])
            .stdin(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let kb = String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u64>()
            .ok()?;
        Some(kb.saturating_mul(1024))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempWorkspace;

    #[test]
    fn config_json_serializes_pascal_case() {
        let ws = TempWorkspace::new().unwrap();
        let cfg = NodeConfigBuilder::new(ws.data_dir())
            .log_level("debug")
            .acme_email("ops@example.com")
            .dns_hijack(false)
            .add_node(NodeSpec::xiaoboard("http://127.0.0.1:8080", 42, "secret"))
            .to_json();
        assert_eq!(cfg["Log"]["Level"], "debug");
        assert_eq!(cfg["Nodes"][0]["PanelType"], "xiaoboard");
        assert_eq!(cfg["Nodes"][0]["ApiHost"], "http://127.0.0.1:8080");
        assert_eq!(cfg["Nodes"][0]["NodeID"], 42);
        assert_eq!(cfg["Nodes"][0]["ApiKey"], "secret");
        assert_eq!(cfg["AcmeEmail"], "ops@example.com");
        assert_eq!(cfg["DnsHijack"], false);
    }

    #[test]
    fn cli_version_and_x25519_work() {
        let ver = run_cli(&["version"], &[]).unwrap();
        assert!(ver.success, "version failed: {}", ver.stderr);
        assert!(ver.stdout.contains("core "), "unexpected version output: {}", ver.stdout);

        let kp = run_cli(&["x25519"], &[]).unwrap();
        assert!(kp.success, "x25519 failed: {}", kp.stderr);
        assert!(kp.stdout.contains("Private key:"));
        assert!(kp.stdout.contains("Public key:"));
    }

    #[test]
    fn cli_help_exits_2() {
        let help = run_cli(&["help"], &[]).unwrap();
        assert_eq!(help.status_code, Some(2));
        assert!(help.stderr.contains("Usage:"));
    }

    #[test]
    fn node_process_drop_terminates_child() {
        let ws = TempWorkspace::new().unwrap();
        let cfg_path = ws.config_path();
        NodeConfigBuilder::new(ws.data_dir())
            .add_node(NodeSpec::xiaoboard("http://127.0.0.1:1", 1, "k"))
            .write_to(&cfg_path)
            .unwrap();
        let bin = resolve_node_bin(false).unwrap();
        let mut proc = NodeProcess::spawn(&bin, &cfg_path, &[]).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let status = proc.shutdown_graceful(false, Duration::from_secs(2)).unwrap();
        let _ = status;
        assert!(proc.try_wait().unwrap().is_some());
    }

    #[test]
    fn find_existing_binary_never_picks_release_for_debug() {
        let ws = TempWorkspace::new().unwrap();
        let td = ws.root().join("mock-target");
        let suffix = std::env::consts::EXE_SUFFIX;
        let rel_bin = td.join("release").join(format!("my-node{suffix}"));
        let other_dbg_bin = td.join("debug").join(format!("tunnix-node{suffix}"));
        std::fs::create_dir_all(rel_bin.parent().unwrap()).unwrap();
        std::fs::create_dir_all(other_dbg_bin.parent().unwrap()).unwrap();
        std::fs::write(&rel_bin, b"release-bin").unwrap();
        std::fs::write(&other_dbg_bin, b"other-bin").unwrap();

        let roots = vec![td.clone()];
        assert_eq!(
            find_existing_binary_in_roots(false, Some("my-node"), &roots),
            None,
            "debug lookup must never return a release binary or mismatched bin name"
        );
        assert_eq!(
            find_existing_binary_in_roots(true, Some("my-node"), &roots),
            Some(rel_bin)
        );
        assert_eq!(
            find_existing_binary(false, Some("nonexistent-release-check-bin")),
            None
        );
    }

    #[test]
    fn build_node_binary_only_bypasses_cargo_build_under_explicit_env_override() {
        use std::cell::Cell;
        use std::ffi::OsString;

        let ws = TempWorkspace::new().unwrap();
        let td = ws.root().join("mock-target");
        let suffix = std::env::consts::EXE_SUFFIX;
        let dbg_bin = td.join("debug").join(format!("v2node{suffix}"));
        let rel_bin = td.join("release").join(format!("v2node{suffix}"));
        let override_bin = ws.root().join(format!("custom-v2node{suffix}"));
        std::fs::create_dir_all(dbg_bin.parent().unwrap()).unwrap();
        std::fs::create_dir_all(rel_bin.parent().unwrap()).unwrap();
        std::fs::write(&dbg_bin, b"stale-debug").unwrap();
        std::fs::write(&rel_bin, b"stale-release").unwrap();
        std::fs::write(&override_bin, b"explicit-override").unwrap();

        let roots = vec![td.clone()];

        // 1. No explicit env override -> MUST invoke cargo build even when binary exists on disk.
        let calls = Cell::new(0usize);
        let res = build_node_binary_impl(
            false,
            &td,
            &roots,
            "tunnix-node",
            "v2node",
            |_| None,
            |is_rel, _dir, _pkg| {
                assert!(!is_rel);
                calls.set(calls.get() + 1);
                Ok(())
            },
        );
        assert_eq!(calls.get(), 1);
        assert_eq!(res.unwrap(), dbg_bin);

        // 2. Explicit V2NODE_E2E_BIN -> bypasses cargo build.
        let calls = Cell::new(0usize);
        let res = build_node_binary_impl(
            false,
            &td,
            &roots,
            "tunnix-node",
            "v2node",
            |k| (k == "V2NODE_E2E_BIN").then(|| OsString::from(&override_bin)),
            |_, _, _| {
                calls.set(calls.get() + 1);
                Ok(())
            },
        );
        assert_eq!(calls.get(), 0);
        assert_eq!(res.unwrap(), override_bin);

        // 3. Explicit V2NODE_E2E_NO_BUILD=1 -> bypasses cargo build using existing debug binary.
        let calls = Cell::new(0usize);
        let res = build_node_binary_impl(
            false,
            &td,
            &roots,
            "tunnix-node",
            "v2node",
            |k| (k == "V2NODE_E2E_NO_BUILD").then(|| OsString::from("1")),
            |_, _, _| {
                calls.set(calls.get() + 1);
                Ok(())
            },
        );
        assert_eq!(calls.get(), 0);
        assert_eq!(res.unwrap(), dbg_bin);

        // 4. V2NODE_E2E_NO_BUILD=1 with missing debug binary must fail rather than pick release.
        std::fs::remove_file(&dbg_bin).unwrap();
        let res = build_node_binary_impl(
            false,
            &td,
            &roots,
            "tunnix-node",
            "v2node",
            |k| (k == "V2NODE_E2E_NO_BUILD").then(|| OsString::from("1")),
            |_, _, _| panic!("cargo build must not run under V2NODE_E2E_NO_BUILD=1"),
        );
        assert!(res.is_err());
    }

    #[test]
    fn node_spawn_command_defaults_allow_private_and_permits_override() {
        use std::collections::HashMap;

        let default_cmd = build_node_command(Path::new("v2node"), Path::new("cfg.json"), &[]);
        let default_envs: HashMap<_, _> = default_cmd
            .get_envs()
            .map(|(k, v)| (k.to_string_lossy().into_owned(), v.map(|x| x.to_string_lossy().into_owned())))
            .collect();
        assert_eq!(default_envs.get("TUNNIX_ALLOW_PRIVATE").and_then(|v| v.as_deref()), Some("1"));
        assert_eq!(default_envs.get("V2NODE_ALLOW_PRIVATE").and_then(|v| v.as_deref()), Some("1"));
        #[cfg(windows)]
        assert_eq!(default_envs.get("RUST_MIN_STACK").and_then(|v| v.as_deref()), Some("8388608"));

        let override_cmd = build_node_command(
            Path::new("v2node"),
            Path::new("cfg.json"),
            &[
                ("TUNNIX_ALLOW_PRIVATE", "0"),
                ("V2NODE_ALLOW_PRIVATE", "0"),
                ("RUST_MIN_STACK", "16777216"),
            ],
        );
        let override_envs: HashMap<_, _> = override_cmd
            .get_envs()
            .map(|(k, v)| (k.to_string_lossy().into_owned(), v.map(|x| x.to_string_lossy().into_owned())))
            .collect();
        assert_eq!(override_envs.get("TUNNIX_ALLOW_PRIVATE").and_then(|v| v.as_deref()), Some("0"));
        assert_eq!(override_envs.get("V2NODE_ALLOW_PRIVATE").and_then(|v| v.as_deref()), Some("0"));
        assert_eq!(override_envs.get("RUST_MIN_STACK").and_then(|v| v.as_deref()), Some("16777216"));
    }

    #[test]
    fn tampered_tarball_bytes_invalidate_original_sha256() {
        use sha2::{Digest as _, Sha256};

        let (tar_gz, valid_sha) = build_mock_release_tar_gz().unwrap();
        let tampered = tamper_tarball_bytes(&tar_gz);
        assert_ne!(tampered, tar_gz);
        let tampered_sha = hex::encode(Sha256::digest(&tampered));
        assert_ne!(tampered_sha, valid_sha);
        assert_eq!(InstallSha256Mode::TamperedTarball, InstallSha256Mode::TamperedTarball);
    }
}

// ============================================================================
// Sandboxed bash harness for behavioral `scripts/install.sh` verification
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallSha256Mode {
    Valid,
    Missing404,
    Mismatch,
    TamperedTarball,
    WrongFilename,
}

fn tamper_tarball_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    if let Some(last) = out.last_mut() {
        *last ^= 0xff;
    } else {
        out.push(0xff);
    }
    out
}

#[derive(Debug)]
pub struct InstallRunResult {
    pub status_code: Option<i32>,
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
    pub curl_urls: Vec<String>,
    pub tar_invoked: bool,
    pub sha256sum_invoked: bool,
    pub installed_binary_exists: bool,
}

pub fn find_bash_exe() -> Option<String> {
    if Command::new("bash")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        return Some("bash".to_string());
    }
    let git_bash = Path::new(r"C:\Program Files\Git\bin\bash.exe");
    if git_bash.is_file() {
        return Some(git_bash.display().to_string());
    }
    None
}

fn to_bash_path(p: &Path) -> String {
    let s = p.display().to_string();
    let bytes = s.as_bytes();
    if cfg!(windows) && bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let rest = s[2..].replace('\\', "/");
        format!("/{drive}{rest}")
    } else {
        s.replace('\\', "/")
    }
}

fn append_tar_entry(tar_buf: &mut Vec<u8>, name: &str, mode: u32, content: &[u8]) {
    let mut header = [0u8; 512];
    let name_bytes = name.as_bytes();
    header[..name_bytes.len()].copy_from_slice(name_bytes);
    let mode_str = format!("{mode:07o}\0");
    header[100..108].copy_from_slice(mode_str.as_bytes());
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size_str = format!("{:011o}\0", content.len());
    header[124..136].copy_from_slice(size_str.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let csum_str = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(csum_str.as_bytes());

    tar_buf.extend_from_slice(&header);
    tar_buf.extend_from_slice(content);
    let rem = content.len() % 512;
    if rem != 0 {
        tar_buf.resize(tar_buf.len() + (512 - rem), 0);
    }
}

fn build_mock_release_tar_gz() -> Result<(Vec<u8>, String)> {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use sha2::{Digest as _, Sha256};
    use std::io::Write as _;

    let mut tar_buf = Vec::new();
    let stub = b"#!/usr/bin/env bash\nexit 0\n";
    append_tar_entry(&mut tar_buf, "tunnix-node", 0o755, stub);
    append_tar_entry(&mut tar_buf, "v2node", 0o755, stub);
    tar_buf.resize(tar_buf.len() + 1024, 0);

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&tar_buf)?;
    let gz_bytes = gz.finish()?;
    let sha_hex = hex::encode(Sha256::digest(&gz_bytes));
    Ok((gz_bytes, sha_hex))
}

fn sanitize_install_script_for_sandbox(raw: &str, sandbox_bash_path: &str) -> String {
    let mut s = raw.replace("\r\n", "\n");
    s = s.replace("$EUID", "0").replace("${EUID}", "0");
    for target in [
        "/usr/local/tunnix-node",
        "/usr/local/v2node",
        "/etc/systemd/system",
        "/etc/tunnix-node",
        "/etc/v2node",
        "/var/lib/tunnix-node",
        "/var/lib/v2node",
        "/opt/tunnix-node",
        "/opt/v2node",
        "/usr/bin/tunnix",
        "/usr/bin/v2node",
    ] {
        let replacement = format!("{sandbox_bash_path}{target}");
        s = s.replace(target, &replacement);
    }
    s
}

/// Runs `scripts/install.sh` inside a sandboxed `TempWorkspace` against a local HTTP release server
/// with shimmed `curl`, `tar`, `sha256sum`, `shasum`, `systemctl`, `uname`, `id`, and `sleep`.
pub async fn run_install_sh_sandboxed(mode: InstallSha256Mode) -> Result<InstallRunResult> {
    use bytes::Bytes;
    use http::{Response, StatusCode};
    use http_body_util::Full;
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as HyperAutoBuilder;

    let bash = find_bash_exe().context("bash executable must be available")?;
    let script_path = repo_root().join("scripts/install.sh");
    let raw_script = std::fs::read_to_string(&script_path)
        .with_context(|| format!("read {}", script_path.display()))?;

    let (tar_gz, valid_sha) = build_mock_release_tar_gz()?;
    let tar_gz = Arc::new(tar_gz);
    let requested_paths = Arc::new(Mutex::new(Vec::<String>::new()));
    let req_paths_srv = Arc::clone(&requested_paths);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let srv_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let tar_gz = Arc::clone(&tar_gz);
            let valid_sha = valid_sha.clone();
            let req_paths = Arc::clone(&req_paths_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<Incoming>| {
                    let tar_gz = Arc::clone(&tar_gz);
                    let valid_sha = valid_sha.clone();
                    let req_paths = Arc::clone(&req_paths);
                    async move {
                        let p = req.uri().path().to_string();
                        req_paths.lock().unwrap().push(p.clone());
                        let resp = if p.ends_with(".sha256") {
                            match mode {
                                InstallSha256Mode::Valid | InstallSha256Mode::TamperedTarball => {
                                    let fname = p
                                        .trim_end_matches(".sha256")
                                        .rsplit('/')
                                        .next()
                                        .unwrap_or("tunnix-node-linux-amd64.tar.gz");
                                    let body = format!("{valid_sha}  {fname}\n");
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from(body)))
                                        .unwrap()
                                }
                                InstallSha256Mode::Missing404 => Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::from_static(b"not found")))
                                    .unwrap(),
                                InstallSha256Mode::Mismatch => {
                                    let fname = p
                                        .trim_end_matches(".sha256")
                                        .rsplit('/')
                                        .next()
                                        .unwrap_or("tunnix-node-linux-amd64.tar.gz");
                                    let body = format!("{:064x}  {fname}\n", 0u8);
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from(body)))
                                        .unwrap()
                                }
                                InstallSha256Mode::WrongFilename => {
                                    let body = format!("{valid_sha}  wrong-archive.tar.gz\n");
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from(body)))
                                        .unwrap()
                                }
                            }
                        } else if p.ends_with(".tar.gz") {
                            let body_bytes = if mode == InstallSha256Mode::TamperedTarball {
                                Bytes::from(tamper_tarball_bytes(&tar_gz))
                            } else {
                                Bytes::copy_from_slice(&tar_gz)
                            };
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(body_bytes))
                                .unwrap()
                        } else {
                            Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Full::new(Bytes::from_static(b"not found")))
                                .unwrap()
                        };
                        Ok::<_, hyper::Error>(resp)
                    }
                });
                let _ = HyperAutoBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let ws = crate::TempWorkspace::new()?;
    let sandbox = ws.root().join("sandbox");
    for rel in ["etc/systemd/system", "usr/bin", "bin", "tmp"] {
        std::fs::create_dir_all(sandbox.join(rel))?;
    }
    let sandbox_posix = to_bash_path(&sandbox);
    let sanitized = sanitize_install_script_for_sandbox(&raw_script, &sandbox_posix);
    let sandbox_script = sandbox.join("install.sh");
    std::fs::write(&sandbox_script, sanitized)?;

    let bin_dir = sandbox.join("bin");
    let curl_shim = format!(
        "#!/usr/bin/env bash\n\
        set -e\n\
        args=()\n\
        for a in \"$@\"; do\n\
          if [[ \"$a\" == https://* || \"$a\" == http://* ]]; then\n\
            path=\"${{a#*://*/}}\"\n\
            printf '%s\\n' \"$a\" >> \"{sandbox_posix}/curl_urls.log\"\n\
            args+=(\"http://127.0.0.1:{port}/$path\")\n\
          else\n\
            args+=(\"$a\")\n\
          fi\n\
        done\n\
        exec \"$REAL_CURL\" --noproxy '*' \"${{args[@]}}\"\n"
    );
    let tar_shim = format!(
        "#!/usr/bin/env bash\n\
        printf '%s\\n' \"$*\" >> \"{sandbox_posix}/tar_invoked.log\"\n\
        exec \"$REAL_TAR\" \"$@\"\n"
    );
    let sha256sum_shim = format!(
        "#!/usr/bin/env bash\n\
        printf '%s\\n' \"$*\" >> \"{sandbox_posix}/sha256sum_invoked.log\"\n\
        exec \"$REAL_SHA256SUM\" \"$@\"\n"
    );
    let shasum_shim = format!(
        "#!/usr/bin/env bash\n\
        printf '%s\\n' \"$*\" >> \"{sandbox_posix}/sha256sum_invoked.log\"\n\
        if [[ \"${{1:-}}\" == \"-a\" ]]; then shift 2; fi\n\
        exec \"$REAL_SHA256SUM\" \"$@\"\n"
    );
    let systemctl_shim = format!(
        "#!/usr/bin/env bash\n\
        printf '%s\\n' \"$*\" >> \"{sandbox_posix}/systemctl.log\"\n\
        exit 0\n"
    );
    let uname_shim = "#!/usr/bin/env bash\nif [[ \"${1:-}\" == \"-m\" ]]; then echo x86_64; exit 0; fi\nexec \"$REAL_UNAME\" \"$@\"\n";
    let id_shim = "#!/usr/bin/env bash\nif [[ \"${1:-}\" == \"-u\" ]]; then echo 0; exit 0; fi\nexec \"$REAL_ID\" \"$@\"\n";
    let sleep_shim = "#!/usr/bin/env bash\nexit 0\n";

    for (name, body) in [
        ("curl", curl_shim.as_str()),
        ("tar", tar_shim.as_str()),
        ("sha256sum", sha256sum_shim.as_str()),
        ("shasum", shasum_shim.as_str()),
        ("systemctl", systemctl_shim.as_str()),
        ("uname", uname_shim),
        ("id", id_shim),
        ("sleep", sleep_shim),
    ] {
        let p = bin_dir.join(name);
        std::fs::write(&p, body)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mut perms = std::fs::metadata(&p)?.permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&p, perms)?;
        }
    }

    let script_posix = to_bash_path(&sandbox_script);
    let bin_posix = to_bash_path(&bin_dir);
    let tmp_posix = to_bash_path(&sandbox.join("tmp"));
    let runner_cmd = format!(
        "export REAL_CURL=\"$(command -v curl)\"; \
        export REAL_TAR=\"$(command -v tar)\"; \
        export REAL_SHA256SUM=\"$(command -v sha256sum)\"; \
        export REAL_UNAME=\"$(command -v uname)\"; \
        export REAL_ID=\"$(command -v id)\"; \
        export TMPDIR=\"{tmp_posix}\"; \
        export PATH=\"{bin_posix}:$PATH\"; \
        bash \"{script_posix}\" --panel xiaoboard --api-host https://panel.example.com --node-id 1 --api-key tok --mode systemd --version v0.1.0 -y"
    );

    let out = tokio::task::spawn_blocking(move || {
        Command::new(&bash)
            .args(["-c", &runner_cmd])
            .env_remove("TUNNIX_LOCAL_TARBALL")
            .output()
    })
    .await??;

    srv_task.abort();

    let curl_urls = std::fs::read_to_string(sandbox.join("curl_urls.log"))
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect();
    let tar_invoked = sandbox.join("tar_invoked.log").is_file();
    let sha256sum_invoked = sandbox.join("sha256sum_invoked.log").is_file();
    let installed_binary_exists = sandbox.join("usr/local/tunnix-node/tunnix-node").is_file()
        || sandbox.join("usr/local/v2node/v2node").is_file();

    let _ = requested_paths;
    Ok(InstallRunResult {
        status_code: out.status.code(),
        success: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        curl_urls,
        tar_invoked,
        sha256sum_invoked,
        installed_binary_exists,
    })
}
