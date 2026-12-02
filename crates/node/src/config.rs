//! Node configuration file (`/etc/tunnix-node/config.json`).
//!
//! Field names follow v2node's `config.json` so an existing v2node install can be
//! migrated by copying the file and adding `PanelType`.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

pub const DEFAULT_CONFIG_PATH: &str = "/etc/tunnix-node/config.json";
pub const DEFAULT_DATA_DIR: &str = "/var/lib/tunnix-node";

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Config {
    #[serde(default)]
    pub log: LogConfig,
    #[serde(default)]
    pub nodes: Vec<NodeConfig>,
    /// Where generated core configs and certificates are written.
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    /// Contact e-mail for ACME (optional).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acme_email: Option<String>,
    /// Answer client DNS queries (UDP/TCP port 53) with this server's resolver,
    /// as v2node does. Default true.
    #[serde(default = "default_true")]
    pub dns_hijack: bool,
    /// Directory containing geoip.dat and geosite.dat (optional).
    #[serde(default, alias = "asset_dir", skip_serializing_if = "Option::is_none")]
    pub asset_dir: Option<PathBuf>,
    /// Explicit path to geoip.dat (optional).
    #[serde(default, alias = "geoip_path", skip_serializing_if = "Option::is_none")]
    pub geoip_path: Option<PathBuf>,
    /// Explicit path to geosite.dat (optional).
    #[serde(default, alias = "geosite_path", skip_serializing_if = "Option::is_none")]
    pub geosite_path: Option<PathBuf>,
    /// Global resource protection limits forwarded to shoes `global_settings` (optional).
    #[serde(default, alias = "limits", alias = "global_limits", skip_serializing_if = "Option::is_none")]
    pub limits: Option<LimitsConfig>,
}

/// Optional process-wide resource limits exposed from `shoes::config::GlobalLimits`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct LimitsConfig {
    #[serde(default, alias = "max_connections", skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<usize>,
    #[serde(default, alias = "max_connections_per_ip", skip_serializing_if = "Option::is_none")]
    pub max_connections_per_ip: Option<usize>,
    #[serde(default, alias = "max_streams", skip_serializing_if = "Option::is_none")]
    pub max_streams: Option<usize>,
    #[serde(default, alias = "max_streams_per_connection", skip_serializing_if = "Option::is_none")]
    pub max_streams_per_connection: Option<usize>,
    #[serde(default, alias = "max_udp_destinations", skip_serializing_if = "Option::is_none")]
    pub max_udp_destinations: Option<usize>,
    #[serde(default, alias = "quic_memory_bytes", skip_serializing_if = "Option::is_none")]
    pub quic_memory_bytes: Option<usize>,
    #[serde(default, alias = "quic_receive_window", skip_serializing_if = "Option::is_none")]
    pub quic_receive_window: Option<usize>,
    #[serde(default, alias = "quic_send_window", skip_serializing_if = "Option::is_none")]
    pub quic_send_window: Option<usize>,
    #[serde(default, alias = "quic_stream_window", skip_serializing_if = "Option::is_none")]
    pub quic_stream_window: Option<usize>,
    #[serde(default, alias = "quic_socket_buffer", skip_serializing_if = "Option::is_none")]
    pub quic_socket_buffer: Option<usize>,
    #[serde(default, alias = "reload_grace_secs", skip_serializing_if = "Option::is_none")]
    pub reload_grace_secs: Option<u64>,
}

impl LimitsConfig {
    pub fn validate(&self) -> Result<()> {
        let mut gl = shoes::config::GlobalLimits {
            max_connections: self.max_connections,
            max_connections_per_ip: self.max_connections_per_ip,
            max_streams: self.max_streams,
            max_streams_per_connection: self.max_streams_per_connection,
            max_udp_destinations: self.max_udp_destinations,
            quic_memory_bytes: self.quic_memory_bytes,
            ..Default::default()
        };
        if let Some(v) = self.quic_receive_window {
            gl.quic_receive_window = v;
        }
        if let Some(v) = self.quic_send_window {
            gl.quic_send_window = v;
        }
        if let Some(v) = self.quic_stream_window {
            gl.quic_stream_window = v;
        }
        if let Some(v) = self.quic_socket_buffer {
            gl.quic_socket_buffer = v;
        }
        if let Some(v) = self.reload_grace_secs {
            gl.reload_grace_secs = v;
        }
        gl.validate().context("invalid Limits configuration")
    }

    pub fn to_global_settings_json(&self) -> Option<serde_json::Value> {
        let mut map = serde_json::Map::new();
        if let Some(v) = self.max_connections {
            map.insert("max_connections".into(), serde_json::json!(v));
        }
        if let Some(v) = self.max_connections_per_ip {
            map.insert("max_connections_per_ip".into(), serde_json::json!(v));
        }
        if let Some(v) = self.max_streams {
            map.insert("max_streams".into(), serde_json::json!(v));
        }
        if let Some(v) = self.max_streams_per_connection {
            map.insert("max_streams_per_connection".into(), serde_json::json!(v));
        }
        if let Some(v) = self.max_udp_destinations {
            map.insert("max_udp_destinations".into(), serde_json::json!(v));
        }
        if let Some(v) = self.quic_memory_bytes {
            map.insert("quic_memory_bytes".into(), serde_json::json!(v));
        }
        if let Some(v) = self.quic_receive_window {
            map.insert("quic_receive_window".into(), serde_json::json!(v));
        }
        if let Some(v) = self.quic_send_window {
            map.insert("quic_send_window".into(), serde_json::json!(v));
        }
        if let Some(v) = self.quic_stream_window {
            map.insert("quic_stream_window".into(), serde_json::json!(v));
        }
        if let Some(v) = self.quic_socket_buffer {
            map.insert("quic_socket_buffer".into(), serde_json::json!(v));
        }
        if let Some(v) = self.reload_grace_secs {
            map.insert("reload_grace_secs".into(), serde_json::json!(v));
        }
        if map.is_empty() {
            None
        } else {
            Some(serde_json::json!({ "global_settings": map }))
        }
    }
}

/// Optional local certificate override per node (essential for original V2Board 1.7.x
/// which does not return cert_mode/cert_file/key_file in its node API).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct LocalCertConfig {
    /// self | file | http | tls | dns | none
    #[serde(default, alias = "cert_mode", skip_serializing_if = "Option::is_none")]
    pub cert_mode: Option<String>,
    #[serde(default, alias = "cert_domain", alias = "server_name", skip_serializing_if = "Option::is_none")]
    pub cert_domain: Option<String>,
    #[serde(default, alias = "cert_file", alias = "cert_path", skip_serializing_if = "Option::is_none")]
    pub cert_file: Option<String>,
    #[serde(default, alias = "key_file", alias = "key_path", skip_serializing_if = "Option::is_none")]
    pub key_file: Option<String>,
    #[serde(default, alias = "provider", alias = "dns_provider", skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, alias = "dns_env", skip_serializing_if = "Option::is_none")]
    pub dns_env: Option<String>,
    #[serde(default, alias = "reject_unknown_sni", skip_serializing_if = "Option::is_none")]
    pub reject_unknown_sni: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct LogConfig {
    #[serde(default = "default_level")]
    pub level: String,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: default_level(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PanelType {
    /// wyx2685/v2board (the panel v2node targets).
    #[default]
    #[serde(alias = "v2node", alias = "wyx2685")]
    Xiaoboard,
    /// cedar2025/Xboard.
    Xboard,
    /// Original v2board/v2board 1.7.x (vmess, trojan, shadowsocks only).
    V2board,
}

impl std::fmt::Display for PanelType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Xiaoboard => "xiaoboard",
            Self::Xboard => "xboard",
            Self::V2board => "v2board",
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct NodeConfig {
    #[serde(rename = "PanelType", default)]
    pub panel_type: PanelType,
    #[serde(rename = "ApiHost")]
    pub api_host: String,
    #[serde(rename = "NodeID", alias = "NodeId")]
    pub node_id: i64,
    #[serde(rename = "ApiKey")]
    pub api_key: String,
    /// Only for the original V2Board: vmess | trojan | shadowsocks.
    #[serde(rename = "NodeType", default, skip_serializing_if = "Option::is_none")]
    pub node_type: Option<String>,
    /// HTTP timeout in seconds.
    #[serde(rename = "Timeout", default = "default_timeout")]
    pub timeout: u64,
    /// Node-wide speed limit in Mbps (0 = none), applied on top of per-user limits.
    #[serde(rename = "SpeedLimit", default)]
    pub speed_limit: u32,
    /// Optional local certificate override (e.g. for original V2Board 1.7.x nodes).
    #[serde(rename = "CertConfig", alias = "cert_config", default, skip_serializing_if = "Option::is_none")]
    pub cert_config: Option<LocalCertConfig>,
}

impl NodeConfig {
    pub fn effective_node_type(&self) -> &str {
        match self.panel_type {
            PanelType::Xiaoboard | PanelType::Xboard => "v2node",
            PanelType::V2board => self
                .node_type
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("v2board"),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_data_dir() -> PathBuf {
    std::env::var_os("TUNNIX_DATA_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR))
}

fn default_level() -> String {
    "info".into()
}

fn default_timeout() -> u64 {
    15
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read config {}", path.display()))?;
        let config: Config = serde_json::from_str(&text)
            .with_context(|| format!("parse config {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(limits) = &self.limits {
            limits.validate()?;
        }
        if self.nodes.is_empty() {
            bail!("config has no Nodes");
        }
        let mut seen = std::collections::HashSet::new();
        for node in &self.nodes {
            if node.api_host.trim().is_empty() || node.api_key.trim().is_empty() {
                bail!("node {}: ApiHost and ApiKey are required", node.node_id);
            }
            if !seen.insert((
                node.api_host.trim_end_matches('/').to_string(),
                node.panel_type.to_string(),
                node.effective_node_type().to_ascii_lowercase(),
                node.node_id,
            )) {
                bail!(
                    "node {} ({}) of {} is listed twice",
                    node.node_id,
                    node.effective_node_type(),
                    node.api_host
                );
            }
            if node.panel_type == PanelType::V2board && node.node_type.is_none() {
                bail!(
                    "node {}: PanelType v2board needs NodeType (vmess | trojan | shadowsocks)",
                    node.node_id
                );
            }
        }
        Ok(())
    }
}

/// Adds/updates (`add`) or removes a node in the config file, creating it if needed.
pub fn edit_nodes(
    path: &Path,
    add: bool,
    opts: &std::collections::HashMap<String, String>,
) -> Result<String> {
    let get = |k: &str| {
        opts.get(k)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let api_host = get("api-host").context("--api-host is required")?;
    let api_host = api_host.trim_end_matches('/').to_string();
    let node_id: i64 = get("node-id")
        .context("--node-id is required")?
        .parse()
        .context("--node-id must be a number")?;
    let mut config = if path.exists() {
        let text = std::fs::read_to_string(path)?;
        serde_json::from_str::<Config>(&text)
            .with_context(|| format!("parse {}", path.display()))?
    } else {
        Config {
            log: LogConfig::default(),
            nodes: Vec::new(),
            data_dir: default_data_dir(),
            acme_email: None,
            dns_hijack: true,
            asset_dir: None,
            geoip_path: None,
            geosite_path: None,
            limits: None,
        }
    };
    let req_node_type = get("node-type").map(|s| s.to_ascii_lowercase());
    let same = |n: &NodeConfig| {
        if n.api_host.trim_end_matches('/') != api_host || n.node_id != node_id {
            return false;
        }
        if let Some(nt) = &req_node_type {
            return n.effective_node_type().eq_ignore_ascii_case(nt);
        }
        true
    };
    let before = config.nodes.len();
    let preserved_cert = if add {
        config
            .nodes
            .iter()
            .filter(|n| same(n))
            .find_map(|n| n.cert_config.clone())
    } else {
        None
    };
    config.nodes.retain(|n| !same(n));
    let msg = if add {
        let panel_type: PanelType = match get("panel").as_deref().unwrap_or("xiaoboard") {
            "xboard" => PanelType::Xboard,
            "v2board" => PanelType::V2board,
            "xiaoboard" | "v2node" | "wyx2685" => PanelType::Xiaoboard,
            other => bail!("unknown --panel {other:?} (xiaoboard | xboard | v2board)"),
        };
        config.nodes.push(NodeConfig {
            panel_type,
            api_host: api_host.clone(),
            node_id,
            api_key: get("api-key").context("--api-key is required")?,
            node_type: get("node-type"),
            timeout: get("timeout")
                .and_then(|t| t.parse().ok())
                .unwrap_or_else(default_timeout),
            speed_limit: get("speed-limit").and_then(|t| t.parse().ok()).unwrap_or(0),
            cert_config: preserved_cert,
        });
        config.validate()?;
        if config.nodes.len() == before {
            format!("updated node {node_id} ({panel_type}) of {api_host}")
        } else {
            format!("added node {node_id} ({panel_type}) of {api_host}")
        }
    } else {
        if config.nodes.len() == before {
            bail!("node {node_id} of {api_host} is not in {}", path.display());
        }
        format!("removed node {node_id} of {api_host}")
    };
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(&config)? + "\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_v2node_style_config() {
        let c: Config = serde_json::from_str(
            r#"{"Log":{"Level":"warning"},"Nodes":[
                {"ApiHost":"https://p.example","NodeID":3,"ApiKey":"k","Timeout":30},
                {"PanelType":"xboard","ApiHost":"https://x.example","NodeID":4,"ApiKey":"k"}]}"#,
        )
        .unwrap();
        c.validate().unwrap();
        assert_eq!(c.nodes[0].panel_type, PanelType::Xiaoboard);
        assert_eq!(c.nodes[1].panel_type, PanelType::Xboard);
        assert_eq!(c.nodes[1].timeout, 15);
        assert_eq!(c.log.level, "warning");
    }

    #[test]
    fn add_update_remove_node() {
        let dir = std::env::temp_dir().join(format!("tn-cfg-{}", std::process::id()));
        let path = dir.join("config.json");
        let opts = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        let a = opts(&[
            ("panel", "xboard"),
            ("api-host", "https://p.x/"),
            ("node-id", "5"),
            ("api-key", "k"),
        ]);
        assert!(edit_nodes(&path, true, &a).unwrap().starts_with("added"));
        assert!(edit_nodes(&path, true, &a).unwrap().starts_with("updated"));
        let b = opts(&[
            ("api-host", "https://p.x"),
            ("node-id", "6"),
            ("api-key", "k"),
        ]);
        edit_nodes(&path, true, &b).unwrap();
        let c = Config::load(&path).unwrap();
        assert_eq!(c.nodes.len(), 2);
        assert_eq!(c.nodes[0].api_host, "https://p.x");
        edit_nodes(
            &path,
            false,
            &opts(&[("api-host", "https://p.x"), ("node-id", "5")]),
        )
        .unwrap();
        assert_eq!(Config::load(&path).unwrap().nodes.len(), 1);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn validate_allows_distinct_v2board_node_types_same_id() {
        let c: Config = serde_json::from_str(
            r#"{
                "AssetDir": "/opt/geo",
                "GeoipPath": "/opt/geo/custom-ip.dat",
                "GeositePath": "/opt/geo/custom-site.dat",
                "Nodes": [
                    {"PanelType":"v2board","NodeType":"vmess","ApiHost":"https://p.example","NodeID":1,"ApiKey":"k"},
                    {"PanelType":"v2board","NodeType":"trojan","ApiHost":"https://p.example","NodeID":1,"ApiKey":"k"}
                ]
            }"#,
        )
        .unwrap();
        c.validate().unwrap();
        assert_eq!(c.asset_dir.as_deref(), Some(Path::new("/opt/geo")));
        assert_eq!(c.geoip_path.as_deref(), Some(Path::new("/opt/geo/custom-ip.dat")));
        assert_eq!(
            c.geosite_path.as_deref(),
            Some(Path::new("/opt/geo/custom-site.dat"))
        );

        let dup: Config = serde_json::from_str(
            r#"{"Nodes": [
                {"PanelType":"v2board","NodeType":"vmess","ApiHost":"https://p.example/","NodeID":1,"ApiKey":"k"},
                {"PanelType":"v2board","NodeType":"VMESS","ApiHost":"https://p.example","NodeID":1,"ApiKey":"k"}
            ]}"#,
        )
        .unwrap();
        assert!(dup.validate().is_err());
    }

    #[test]
    fn limits_and_local_cert_config_parse_and_validate() {
        let c: Config = serde_json::from_str(
            r#"{
                "Limits": {
                    "MaxConnections": 2048,
                    "MaxConnectionsPerIp": 64,
                    "QuicMemoryBytes": 67108864
                },
                "Nodes": [{
                    "PanelType": "v2board",
                    "NodeType": "trojan",
                    "ApiHost": "https://v2b.example",
                    "NodeID": 9,
                    "ApiKey": "k",
                    "CertConfig": {
                        "CertMode": "file",
                        "CertDomain": "node.example.com",
                        "CertFile": "/etc/v2node/trojan9.cer",
                        "KeyFile": "/etc/v2node/trojan9.key"
                    }
                }]
            }"#,
        )
        .unwrap();
        c.validate().unwrap();
        let gs = c.limits.as_ref().unwrap().to_global_settings_json().unwrap();
        assert_eq!(gs["global_settings"]["max_connections"], 2048);
        assert_eq!(gs["global_settings"]["max_connections_per_ip"], 64);
        assert_eq!(gs["global_settings"]["quic_memory_bytes"], 67108864);
        let cert = c.nodes[0].cert_config.as_ref().unwrap();
        assert_eq!(cert.cert_mode.as_deref(), Some("file"));
        assert_eq!(cert.cert_file.as_deref(), Some("/etc/v2node/trojan9.cer"));

        let bad_limits: Config = serde_json::from_str(
            r#"{
                "Limits": {"MaxConnections": 0},
                "Nodes": [{"ApiHost":"https://p.example","NodeID":1,"ApiKey":"k"}]
            }"#,
        )
        .unwrap();
        assert!(bad_limits.validate().is_err());
    }

    #[test]
    fn edit_nodes_preserves_existing_cert_config_on_update() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.json");
        std::fs::write(
            &cfg_path,
            r#"{
                "Nodes": [
                    {
                        "PanelType": "v2board",
                        "NodeType": "trojan",
                        "ApiHost": "https://v2b.example",
                        "NodeID": 9,
                        "ApiKey": "old-key",
                        "CertConfig": {
                            "CertMode": "file",
                            "CertDomain": "tr.example.com",
                            "CertFile": "/etc/v2node/trojan9.cer",
                            "KeyFile": "/etc/v2node/trojan9.key"
                        }
                    },
                    {
                        "PanelType": "v2board",
                        "NodeType": "vmess",
                        "ApiHost": "https://v2b.example",
                        "NodeID": 9,
                        "ApiKey": "vm-key",
                        "CertConfig": {
                            "CertMode": "http",
                            "CertDomain": "vm.example.com"
                        }
                    }
                ]
            }"#,
        )
        .unwrap();

        // Update trojan node 9: api_key changes, existing CertConfig MUST be preserved, vmess untouched.
        let mut opts = std::collections::HashMap::new();
        opts.insert("panel".into(), "v2board".into());
        opts.insert("api-host".into(), "https://v2b.example/".into());
        opts.insert("node-id".into(), "9".into());
        opts.insert("node-type".into(), "trojan".into());
        opts.insert("api-key".into(), "new-key".into());
        let msg = edit_nodes(&cfg_path, true, &opts).unwrap();
        assert!(msg.contains("updated node 9"), "{msg}");

        let reloaded = Config::load(&cfg_path).unwrap();
        assert_eq!(reloaded.nodes.len(), 2);
        let tr = reloaded
            .nodes
            .iter()
            .find(|n| n.node_type.as_deref() == Some("trojan"))
            .unwrap();
        assert_eq!(tr.api_key, "new-key");
        let tr_cert = tr.cert_config.as_ref().expect("trojan CertConfig must be preserved");
        assert_eq!(tr_cert.cert_mode.as_deref(), Some("file"));
        assert_eq!(tr_cert.cert_file.as_deref(), Some("/etc/v2node/trojan9.cer"));
        assert_eq!(tr_cert.key_file.as_deref(), Some("/etc/v2node/trojan9.key"));

        let vm = reloaded
            .nodes
            .iter()
            .find(|n| n.node_type.as_deref() == Some("vmess"))
            .unwrap();
        assert_eq!(
            vm.cert_config.as_ref().and_then(|c| c.cert_domain.as_deref()),
            Some("vm.example.com")
        );

        // Adding a brand-new node sets cert_config = None.
        let mut new_opts = std::collections::HashMap::new();
        new_opts.insert("panel".into(), "xiaoboard".into());
        new_opts.insert("api-host".into(), "https://xb.example".into());
        new_opts.insert("node-id".into(), "10".into());
        new_opts.insert("api-key".into(), "xb-key".into());
        edit_nodes(&cfg_path, true, &new_opts).unwrap();
        let reloaded2 = Config::load(&cfg_path).unwrap();
        let xb = reloaded2.nodes.iter().find(|n| n.node_id == 10).unwrap();
        assert!(xb.cert_config.is_none());
    }
}
