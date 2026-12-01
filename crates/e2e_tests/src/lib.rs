pub mod clients;
pub mod fixtures;
pub mod mock_dns_acme;
pub mod mock_panel;
pub mod mock_upstream;
pub mod node_runner;

use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

/// Returns the workspace root directory of `v2node-rs`.
pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/ dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

/// Returns the sibling reference repository directory (`v2board`, `v2node`, `tunnix-node`).
pub fn ref_repo_dir(name: &str) -> PathBuf {
    repo_root()
        .parent()
        .expect("parent of v2node-rs")
        .join(name)
}

/// Returns the safe non-deadlocking nested target directory for E2E `cargo` sub-invocations
/// (`<CARGO_TARGET_DIR>/e2e-nested` if set, else `<repo_root>/target/e2e-nested`).
pub fn e2e_target_dir() -> PathBuf {
    let base = match std::env::var_os("CARGO_TARGET_DIR") {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => repo_root().join("target"),
    };
    base.join("e2e-nested")
}

/// Allocates an available ephemeral TCP port on `127.0.0.1`.
pub fn alloc_tcp_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral tcp port");
    listener.local_addr().expect("tcp local_addr").port()
}

/// Allocates an available ephemeral UDP port on `127.0.0.1`.
pub fn alloc_udp_port() -> u16 {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral udp port");
    sock.local_addr().expect("udp local_addr").port()
}

/// Allocates a port free on both TCP and UDP (`127.0.0.1`).
pub fn alloc_dual_port() -> u16 {
    for _ in 0..64 {
        let tcp = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral tcp");
        let port = tcp.local_addr().expect("tcp local_addr").port();
        if UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], port))).is_ok() {
            return port;
        }
    }
    panic!("failed to allocate dual TCP+UDP port after 64 attempts");
}

/// RAII temporary workspace owning config, data, and geo directories.
pub struct TempWorkspace {
    dir: TempDir,
}

impl TempWorkspace {
    pub fn new() -> anyhow::Result<Self> {
        let dir = TempDir::new()?;
        std::fs::create_dir_all(dir.path().join("data"))?;
        std::fs::create_dir_all(dir.path().join("geo"))?;
        Ok(Self { dir })
    }

    pub fn root(&self) -> &Path {
        self.dir.path()
    }

    pub fn config_path(&self) -> PathBuf {
        self.dir.path().join("config.json")
    }

    pub fn data_dir(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    pub fn geo_dir(&self) -> PathBuf {
        self.dir.path().join("geo")
    }

    pub fn write_file(&self, rel: &str, content: &[u8]) -> anyhow::Result<PathBuf> {
        let path = self.dir.path().join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, content)?;
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_root_contains_root_cargo_toml() {
        let root = repo_root();
        assert!(
            root.join("Cargo.toml").is_file(),
            "expected Cargo.toml in {}",
            root.display()
        );
        assert!(root.join("crates/node/Cargo.toml").is_file());
    }

    #[test]
    fn ephemeral_port_allocator_returns_distinct_ports() {
        let p1 = alloc_tcp_port();
        let p2 = alloc_udp_port();
        let p3 = alloc_dual_port();
        assert!(p1 > 0);
        assert!(p2 > 0);
        assert!(p3 > 0);
    }

    #[test]
    fn temp_workspace_cleans_up_on_drop() {
        let root_path = {
            let ws = TempWorkspace::new().expect("create TempWorkspace");
            assert!(ws.data_dir().is_dir());
            assert!(ws.geo_dir().is_dir());
            ws.write_file("nested/test.txt", b"hello").unwrap();
            assert!(ws.root().join("nested/test.txt").is_file());
            ws.root().to_path_buf()
        };
        assert!(
            !root_path.exists(),
            "TempWorkspace directory should be removed on Drop: {}",
            root_path.display()
        );
    }
}
