//! Translates a normalised panel [`NodeInfo`] into shoes server config entries.
//!
//! Users are not written into the config. The inbound gets a random placeholder
//! credential under which the node registers its live `UserStore`.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use log::warn;
use serde_json::{Value, json};

use crate::panel::{NodeInfo, Protocol, Security};

/// Private and special-purpose ranges a client must never reach through the node.
const BLOCKED_RANGES: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

pub struct BuildContext<'a> {
    /// Unique per node, e.g. `node-3`.
    pub tag: &'a str,
    pub placeholder: &'a str,
    pub cert_dir: &'a Path,
    /// Certificate obtained by ACME for cert_mode http/dns: (cert, key).
    pub acme: Option<(String, String)>,
    pub data_dir: Option<&'a Path>,
    pub asset_dir: Option<&'a Path>,
    pub geoip_path: Option<&'a Path>,
    pub geosite_path: Option<&'a Path>,
}

/// Returns the server entries for one panel node.
pub fn build_servers(info: &NodeInfo, ctx: &BuildContext<'_>) -> Result<Vec<Value>> {
    let inner = inner_protocol(info, ctx)?;
    let vision = info.flow.as_deref() == Some("xtls-rprx-vision");
    if info.protocol == Protocol::AnyTls && info.security == Security::None {
        bail!("AnyTLS needs TLS");
    }
    if vision && info.protocol != Protocol::Vless {
        bail!("flow xtls-rprx-vision requires VLESS");
    }
    let rules = rules(info, ctx);
    let address = bind_address(&info.listen_ip, info.port);

    let server = match info.protocol {
        Protocol::Hysteria2 | Protocol::Tuic => {
            let (cert, key) = certificate(info, ctx)?;
            let mut quic_settings = json!({"cert": cert, "key": key, "alpn_protocols": ["h3"]});
            attach_ech_settings(&mut quic_settings, info);
            json!({
                "name": ctx.tag,
                "address": address,
                "transport": "quic",
                "quic_settings": quic_settings,
                "protocol": inner,
                "rules": rules,
            })
        }
        _ => {
            let transported = wrap_transport(info, inner)?;
            let protocol = match info.security {
                Security::None => transported,
                Security::Reality => reality(info, transported, vision)?,
                Security::Tls => {
                    let (cert, key) = certificate(info, ctx)?;
                    let mut target = json!({
                        "cert": cert,
                        "key": key,
                        "vision": vision && info.network == "tcp" && info.decryption.is_none(),
                        "protocol": transported,
                    });
                    attach_ech_settings(&mut target, info);
                    if info.tls.reject_unknown_sni && !info.tls.server_names.is_empty() {
                        let targets: serde_json::Map<String, Value> = info
                            .tls
                            .server_names
                            .iter()
                            .map(|n| (n.clone(), target.clone()))
                            .collect();
                        json!({"type": "tls", "tls_targets": targets})
                    } else {
                        json!({"type": "tls", "default_tls_target": target})
                    }
                }
            };
            let mut entry = json!({
                "name": ctx.tag,
                "address": address,
                "transport": "tcp",
                "protocol": protocol,
                "rules": rules,
            });
            if setting_bool(&info.network_settings, &["acceptProxyProtocol", "accept_proxy_protocol"]) {
                entry["tcp_settings"] = json!({"accept_proxy_protocol": true});
            }
            entry
        }
    };
    let mut servers = vec![server];
    // Shadowsocks clients send UDP natively on the same port unless HTTP obfs is active.
    if info.protocol == Protocol::Shadowsocks && ss_http_obfs(info).is_none() {
        let mut udp = servers[0].clone();
        udp["name"] = json!(format!("{}-udp", ctx.tag));
        udp["transport"] = json!("udp");
        if let Some(obj) = udp.as_object_mut() {
            obj.remove("tcp_settings");
        }
        servers.push(udp);
    }
    Ok(servers)
}

fn attach_ech_settings(obj: &mut Value, info: &NodeInfo) {
    let disabled = info.tls.ech.as_deref().is_some_and(|e| {
        matches!(
            e.trim().to_ascii_lowercase().as_str(),
            "" | "false" | "0" | "off" | "none"
        )
    });
    if disabled {
        return;
    }
    if let Some(ech_key) = &info.tls.ech_key {
        obj["ech_key"] = json!(ech_key);
        if let Some(ech_config) = &info.tls.ech_config {
            obj["ech_config"] = json!(ech_config);
        }
    } else if info.tls.ech.is_some() {
        warn!("ECH enabled on node {} but tls_settings.ech_key is missing", info.port);
    }
}

fn bind_address(listen_ip: &str, port: u16) -> String {
    let ip = listen_ip
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let ip = if ip.is_empty() { "0.0.0.0" } else { ip };
    if ip.contains(':') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

fn inner_protocol(info: &NodeInfo, ctx: &BuildContext<'_>) -> Result<Value> {
    let p = ctx.placeholder;
    Ok(match info.protocol {
        Protocol::Vless => {
            let mut v = json!({"type": "vless", "user_id": p, "udp_enabled": true});
            if let Some(decryption) = &info.decryption {
                v["decryption"] = json!(decryption);
                // With native encryption, Vision lives on the VLESS layer itself.
                v["vision"] = json!(info.flow.as_deref() == Some("xtls-rprx-vision") && info.network == "tcp");
            }
            v
        }
        Protocol::Vmess => {
            json!({"type": "vmess", "cipher": "any", "user_id": p, "udp_enabled": true})
        }
        Protocol::Trojan => json!({"type": "trojan", "password": p}),
        Protocol::Shadowsocks => {
            let cipher = ss_cipher(info.cipher.as_deref().unwrap_or("aes-128-gcm"))?;
            let password = ss_server_password(info, cipher, p)?;
            let udp_enabled = ss_http_obfs(info).is_none();
            json!({"type": "shadowsocks", "cipher": cipher, "password": password, "udp_enabled": udp_enabled})
        }
        Protocol::Hysteria2 => {
            if let Some(obfs) = info
                .obfs
                .as_deref()
                .filter(|o| !o.is_empty() && *o != "none")
            {
                if obfs != "salamander" {
                    bail!("Hysteria2 obfs {obfs:?} is not supported (only salamander)");
                }
                if info.obfs_password.as_deref().unwrap_or("").is_empty() {
                    bail!("Hysteria2 salamander obfs without a password");
                }
            }
            json!({
                "type": "hysteria2",
                "password": p,
                "udp_enabled": true,
                "up_mbps": info.up_mbps,
                "down_mbps": info.down_mbps,
                "ignore_client_bandwidth": info.ignore_client_bandwidth,
            })
        }
        Protocol::Tuic => {
            let mut v = json!({
                "type": "tuic",
                "uuid": p,
                "password": p,
                "zero_rtt_handshake": info.zero_rtt_handshake,
            });
            if let Some(cc) = info
                .congestion_control
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                v["congestion_control"] = json!(cc);
            }
            v
        }
        Protocol::AnyTls => {
            let mut v = json!({
                "type": "anytls",
                "users": [{"name": "panel", "password": p}],
                "udp_enabled": true,
            });
            if !info.padding_scheme.is_empty() {
                v["padding_scheme"] = json!(info.padding_scheme);
            }
            v
        }
    })
}

fn ss_cipher(name: &str) -> Result<&'static str> {
    Ok(match name.trim().to_ascii_lowercase().as_str() {
        "aes-128-gcm" | "aead_aes_128_gcm" => "aes-128-gcm",
        "aes-192-gcm" | "aead_aes_192_gcm" => "aes-192-gcm",
        "aes-256-gcm" | "aead_aes_256_gcm" => "aes-256-gcm",
        "chacha20-poly1305" | "chacha20-ietf-poly1305" | "aead_chacha20_poly1305" => {
            "chacha20-ietf-poly1305"
        }
        "2022-blake3-aes-128-gcm" => "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm" => "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305" => "2022-blake3-chacha20-poly1305",
        other => bail!("Shadowsocks cipher {other:?} is not supported"),
    })
}

fn ss2022_expected_key_len(cipher: &str) -> Option<usize> {
    match cipher {
        "2022-blake3-aes-128-gcm" => Some(16),
        "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => Some(32),
        _ => None,
    }
}

fn canonicalize_ss2022_key(raw: &str, expected_len: usize) -> Result<String> {
    use base64::Engine as _;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(raw.trim())
        .map_err(|_| anyhow::anyhow!("Shadowsocks 2022 server_key is not valid base64"))?;
    if decoded.len() != expected_len {
        bail!("Shadowsocks 2022 server_key must decode to {expected_len} bytes");
    }
    Ok(base64::engine::general_purpose::STANDARD.encode(decoded))
}

fn ss2022_chacha_placeholder_key(placeholder: &str) -> String {
    use base64::Engine as _;
    let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, placeholder.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(hash.as_ref())
}

fn ss_server_password(info: &NodeInfo, cipher: &str, placeholder: &str) -> Result<String> {
    let Some(expected_len) = ss2022_expected_key_len(cipher) else {
        return Ok(placeholder.to_string());
    };
    if let Some(raw) = info.server_key.as_deref() {
        return canonicalize_ss2022_key(raw, expected_len);
    }
    if cipher == "2022-blake3-chacha20-poly1305" {
        return Ok(ss2022_chacha_placeholder_key(placeholder));
    }
    bail!("Shadowsocks 2022 node without server_key");
}

/// Hysteria2 Salamander obfuscation: (listen address, password).
pub fn salamander(info: &NodeInfo) -> Option<(std::net::SocketAddr, String)> {
    if info.protocol != Protocol::Hysteria2 || info.obfs.as_deref() != Some("salamander") {
        return None;
    }
    let addr = bind_address(&info.listen_ip, info.port).parse().ok()?;
    Some((addr, info.obfs_password.clone()?))
}

/// Extra credentials the node must register its user store under.
pub fn extra_store_keys(info: &NodeInfo, placeholder: &str) -> Vec<String> {
    if info.protocol != Protocol::Shadowsocks {
        return Vec::new();
    }
    let Some(raw_cipher) = info.cipher.as_deref() else {
        return Vec::new();
    };
    let Ok(cipher) = ss_cipher(raw_cipher) else {
        return Vec::new();
    };
    let Some(expected_len) = ss2022_expected_key_len(cipher) else {
        return Vec::new();
    };
    match &info.server_key {
        Some(key) => vec![
            canonicalize_ss2022_key(key, expected_len).unwrap_or_else(|_| key.clone()),
        ],
        None if cipher == "2022-blake3-chacha20-poly1305" => {
            vec![ss2022_chacha_placeholder_key(placeholder)]
        }
        None => Vec::new(),
    }
}

fn map_str<'a>(map: &'a serde_json::Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .filter_map(|k| map.get(*k))
        .find_map(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn setting_str<'a>(info: &'a NodeInfo, keys: &[&str]) -> Option<&'a str> {
    map_str(&info.network_settings, keys)
}

fn setting_bool(map: &serde_json::Map<String, Value>, keys: &[&str]) -> bool {
    keys.iter()
        .filter_map(|k| map.get(*k))
        .any(|v| match v {
            Value::Bool(b) => *b,
            Value::Number(n) => n.as_u64() == Some(1),
            Value::String(s) => matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true"),
            _ => false,
        })
}

fn header_host_from_map(map: &serde_json::Map<String, Value>) -> Option<String> {
    let headers = map.get("headers").and_then(Value::as_object)?;
    for key in ["Host", "host"] {
        if let Some(val) = headers.get(key) {
            if let Some(s) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                return Some(s.to_string());
            }
            if let Some(arr) = val.as_array()
                && let Some(first) = arr.iter().find_map(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
            {
                return Some(first.to_string());
            }
        }
    }
    None
}

fn string_or_array(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => s
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect(),
        Value::Array(arr) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn string_map(v: &Value) -> serde_json::Map<String, Value> {
    let mut out = serde_json::Map::new();
    let Some(obj) = v.as_object() else {
        return out;
    };
    for (k, val) in obj {
        if let Some(s) = val.as_str() {
            out.insert(k.clone(), json!(s));
        } else if let Some(arr) = val.as_array() {
            let joined = arr
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            if !joined.is_empty() {
                out.insert(k.clone(), json!(joined));
            }
        }
    }
    out
}

fn ss_http_obfs(info: &NodeInfo) -> Option<(Vec<String>, Option<String>)> {
    if info.protocol != Protocol::Shadowsocks {
        return None;
    }
    let ns_path = setting_str(info, &["path"]);
    let ns_host = setting_str(info, &["Host", "host"])
        .map(str::to_string)
        .or_else(|| header_host_from_map(&info.network_settings));
    let obfs_http = info.obfs.as_deref() == Some("http");
    let obfs_path = map_str(&info.obfs_settings, &["path"]);
    let obfs_host = map_str(&info.obfs_settings, &["Host", "host"])
        .map(str::to_string)
        .or_else(|| header_host_from_map(&info.obfs_settings));
    let active = obfs_http || ns_path.is_some() || ns_host.is_some();
    if !active {
        return None;
    }
    let path = ns_path.or(obfs_path).unwrap_or("/").to_string();
    let host = ns_host.or(obfs_host);
    Some((vec![path], host))
}

fn wrap_transport(info: &NodeInfo, inner: Value) -> Result<Value> {
    if let Some((paths, host)) = ss_http_obfs(info) {
        let mut v = json!({
            "type": "tcp_http_obfs",
            "paths": paths,
            "protocol": inner,
        });
        if let Some(host) = host {
            v["host"] = json!(host);
        }
        return Ok(v);
    }
    Ok(match info.network.as_str() {
        "tcp" | "raw" | "" => {
            if let Some(header) = info.network_settings.get("header")
                && let Some(htype) = header.get("type").and_then(Value::as_str)
                && htype != "none"
            {
                if htype != "http" {
                    bail!("TCP header obfuscation type {htype:?} is not supported");
                }
                let req = header.get("request").and_then(Value::as_object);
                let paths = req
                    .and_then(|r| r.get("path"))
                    .map(string_or_array)
                    .unwrap_or_default();
                let host = req.and_then(header_host_from_map);
                let resp_headers = header
                    .get("response")
                    .and_then(Value::as_object)
                    .and_then(|r| r.get("headers"))
                    .map(string_map)
                    .unwrap_or_default();
                let mut v = json!({
                    "type": "tcp_http_obfs",
                    "paths": paths,
                    "protocol": inner,
                });
                if let Some(host) = host {
                    v["host"] = json!(host);
                }
                if !resp_headers.is_empty() {
                    v["response_headers"] = Value::Object(resp_headers);
                }
                return Ok(v);
            }
            inner
        }
        "ws" | "websocket" | "httpupgrade" => {
            let (path, early) = split_early_data(setting_str(info, &["path"]).unwrap_or("/"));
            let mut target = json!({"matching_path": path, "protocol": inner});
            if let Some(host) = setting_str(info, &["host", "Host"])
                .map(str::to_string)
                .or_else(|| header_host_from_map(&info.network_settings))
            {
                target["matching_host"] = json!(host);
            }
            if !info.trusted_x_forwarded_for.is_empty() {
                target["trusted_x_forwarded_for"] = json!(info.trusted_x_forwarded_for);
            }
            if info.network == "httpupgrade" {
                target["mode"] = json!("httpupgrade");
            }
            if let Some(max) = early {
                target["max_early_data"] = json!(max);
                target["early_data_header_name"] = json!("sec-websocket-protocol");
            }
            json!({"type": "websocket", "targets": [target]})
        }
        "grpc" | "gun" => {
            let service = setting_str(info, &["serviceName", "service_name"]).unwrap_or("");
            let mut target = json!({"matching_path": service, "mode": "grpc", "protocol": inner});
            if !info.trusted_x_forwarded_for.is_empty() {
                target["trusted_x_forwarded_for"] = json!(info.trusted_x_forwarded_for);
            }
            json!({
                "type": "websocket",
                "targets": [target],
            })
        }
        "http" | "h2" => {
            let path = setting_str(info, &["path"]).unwrap_or("/");
            let mut hosts = info
                .network_settings
                .get("host")
                .or_else(|| info.network_settings.get("Host"))
                .map(string_or_array)
                .unwrap_or_default();
            if hosts.is_empty()
                && let Some(h) = header_host_from_map(&info.network_settings)
            {
                hosts.push(h);
            }
            let headers = info
                .network_settings
                .get("headers")
                .map(string_map)
                .unwrap_or_default();
            let mut v = json!({
                "type": "http2",
                "path": path,
                "hosts": hosts,
                "protocol": inner,
            });
            if !headers.is_empty() {
                v["headers"] = Value::Object(headers);
            }
            if !info.trusted_x_forwarded_for.is_empty() {
                v["trusted_x_forwarded_for"] = json!(info.trusted_x_forwarded_for);
            }
            v
        }
        "xhttp" | "splithttp" => build_xhttp_config(info, inner),
        other => bail!("transport {other:?} is not supported by this build yet"),
    })
}

fn build_xhttp_config(info: &NodeInfo, inner: Value) -> Value {
    let extra = match info.network_settings.get("extra") {
        Some(Value::Object(m)) => m.clone(),
        Some(Value::String(s)) => serde_json::from_str::<serde_json::Map<String, Value>>(s).unwrap_or_default(),
        _ => serde_json::Map::new(),
    };
    let path = setting_str(info, &["path"])
        .or_else(|| map_str(&extra, &["path"]))
        .unwrap_or("/");
    let host = setting_str(info, &["host", "Host"])
        .map(str::to_string)
        .or_else(|| header_host_from_map(&info.network_settings))
        .or_else(|| map_str(&extra, &["host", "Host"]).map(str::to_string))
        .or_else(|| header_host_from_map(&extra));
    let mode = setting_str(info, &["mode"]).or_else(|| map_str(&extra, &["mode"]));

    let mut v = json!({"type": "xhttp", "path": path, "protocol": inner});
    if let Some(host) = host {
        v["host"] = json!(host);
    }
    if let Some(mode) = mode {
        v["mode"] = json!(mode);
    }
    for (dst, keys) in [
        ("x_padding_bytes", &["xPaddingBytes", "x_padding_bytes"][..]),
        ("x_padding_obfs_mode", &["xPaddingObfsMode", "x_padding_obfs_mode"][..]),
        ("x_padding_placement", &["xPaddingPlacement", "x_padding_placement"][..]),
        ("x_padding_key", &["xPaddingKey", "x_padding_key"][..]),
        ("x_padding_header", &["xPaddingHeader", "x_padding_header"][..]),
        ("x_padding_method", &["xPaddingMethod", "x_padding_method"][..]),
        ("no_sse_header", &["noSSEHeader", "no_sse_header"][..]),
        ("no_grpc_header", &["noGRPCHeader", "no_grpc_header"][..]),
        ("sc_max_each_post_bytes", &["scMaxEachPostBytes", "sc_max_each_post_bytes"][..]),
        ("sc_max_buffered_posts", &["scMaxBufferedPosts", "sc_max_buffered_posts"][..]),
        ("sc_min_posts_interval_ms", &["scMinPostsIntervalMs", "sc_min_posts_interval_ms"][..]),
        ("sc_stream_up_server_secs", &["scStreamUpServerSecs", "sc_stream_up_server_secs"][..]),
        ("server_max_header_bytes", &["serverMaxHeaderBytes", "server_max_header_bytes"][..]),
        ("xmux", &["xmux"][..]),
        ("download_settings", &["downloadSettings", "download_settings"][..]),
    ] {
        if let Some(val) = keys.iter().filter_map(|k| extra.get(*k)).find(|val| !val.is_null()) {
            v[dst] = val.clone();
        }
    }
    if let Some(headers) = extra.get("headers") {
        let map = string_map(headers);
        if !map.is_empty() {
            v["headers"] = Value::Object(map);
        }
    }
    if !info.trusted_x_forwarded_for.is_empty() {
        v["trusted_x_forwarded_for"] = json!(info.trusted_x_forwarded_for);
    }
    v
}

/// Splits Xray's `/path?ed=2048` into the path and the early-data size.
fn split_early_data(path: &str) -> (String, Option<usize>) {
    let Some((base, query)) = path.split_once('?') else {
        return (path.to_string(), None);
    };
    let ed = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("ed="))
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|v| *v > 0);
    let base = if base.is_empty() { "/" } else { base };
    (base.to_string(), ed)
}

fn reality(info: &NodeInfo, protocol: Value, vision: bool) -> Result<Value> {
    let tls = &info.tls;
    let private_key = tls
        .private_key
        .as_deref()
        .context("REALITY node without private_key")?;
    if tls.xver > 2 {
        bail!("REALITY xver must be 0, 1, or 2 (got {})", tls.xver);
    }
    let dest_host = tls
        .dest
        .as_deref()
        .or(tls.server_names.first().map(String::as_str))
        .context("REALITY node without dest/server_name")?;
    let dest = if dest_host
        .rsplit_once(':')
        .is_some_and(|(_, p)| p.parse::<u16>().is_ok())
        && !dest_host.ends_with(']')
    {
        dest_host.to_string()
    } else {
        format!("{dest_host}:{}", tls.dest_port.unwrap_or(443))
    };
    let mut short_ids = tls.short_ids.clone();
    if short_ids.is_empty() {
        short_ids.push(String::new());
    }
    let mut target = json!({
        "private_key": private_key,
        "short_ids": short_ids,
        "dest": dest,
        "vision": vision && info.network == "tcp" && info.decryption.is_none(),
        "protocol": protocol,
    });
    if tls.xver > 0 {
        target["xver"] = json!(tls.xver);
    }
    if let Some(seed) = &tls.mldsa65_seed {
        target["mldsa65_seed"] = json!(seed);
    }
    // Xray checks the client clock only when maxTimeDiff is set; the core default is one
    // minute, which would reject clients with a skewed clock that v2node accepts.
    target["max_time_diff"] = match tls.max_time_diff {
        Some(ms) if ms > 0 => json!(ms),
        _ => Value::Null,
    };
    let names = if tls.server_names.is_empty() {
        vec![dest_host.to_string()]
    } else {
        tls.server_names.clone()
    };
    let targets: serde_json::Map<String, Value> =
        names.into_iter().map(|n| (n, target.clone())).collect();
    Ok(json!({"type": "tls", "reality_targets": targets}))
}

/// Resolves the certificate files for a TLS/QUIC inbound.
fn certificate(info: &NodeInfo, ctx: &BuildContext<'_>) -> Result<(String, String)> {
    let tls = &info.tls;
    let names: Vec<String> = if tls.server_names.is_empty() {
        vec!["localhost".into()]
    } else {
        tls.server_names.clone()
    };
    let name = &names[0];
    let default_paths = || -> (PathBuf, PathBuf) {
        (
            ctx.cert_dir.join(format!("{}.crt", ctx.tag)),
            ctx.cert_dir.join(format!("{}.key", ctx.tag)),
        )
    };
    match tls.cert_mode.as_str() {
        "file" => {
            let (c, k) = default_paths();
            let cert = tls
                .cert_file
                .clone()
                .unwrap_or_else(|| c.display().to_string());
            let key = tls
                .key_file
                .clone()
                .unwrap_or_else(|| k.display().to_string());
            if !Path::new(&cert).exists() || !Path::new(&key).exists() {
                bail!("cert_mode=file but {cert} / {key} not found on this server");
            }
            Ok((cert, key))
        }
        "remote" => {
            let (c, k) = default_paths();
            let (Some(cert), Some(key)) = (&tls.cert_pem, &tls.key_pem) else {
                bail!("cert_mode=remote but the panel sent no tls_cert/tls_key");
            };
            write_if_changed(&c, cert)?;
            write_private(&k, key)?;
            Ok((c.display().to_string(), k.display().to_string()))
        }
        "self" | "none" | "" => {
            let (c, k) = default_paths();
            self_signed(&names, &c, &k)?;
            Ok((c.display().to_string(), k.display().to_string()))
        }
        "http" | "dns" | "tls" if ctx.acme.is_some() => Ok(ctx.acme.clone().unwrap()),
        other => {
            // ACME failed or the mode is unknown: keep the node up with a self-signed
            // certificate until the next attempt.
            warn!(
                "{}: no certificate for cert_mode={other} yet, using a self-signed one for {name}",
                ctx.tag
            );
            let (c, k) = default_paths();
            self_signed(&names, &c, &k)?;
            Ok((c.display().to_string(), k.display().to_string()))
        }
    }
}

fn self_signed(names: &[String], cert_path: &Path, key_path: &Path) -> Result<()> {
    let marker_value = names.join(",");
    let marker = cert_path.with_extension("name");
    if cert_path.exists()
        && key_path.exists()
        && std::fs::read_to_string(&marker).is_ok_and(|n| n == marker_value)
    {
        return Ok(());
    }
    let generated = rcgen::generate_simple_self_signed(names.to_vec())
        .context("generate self-signed certificate")?;
    write_if_changed(cert_path, &generated.cert.pem())?;
    write_private(key_path, &generated.signing_key.serialize_pem())?;
    std::fs::write(&marker, &marker_value)?;
    Ok(())
}

fn write_if_changed(path: &Path, content: &str) -> Result<()> {
    if std::fs::read_to_string(path).is_ok_and(|c| c == content) {
        return Ok(());
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, content).with_context(|| format!("write {}", tmp.display()))?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn write_private(path: &Path, content: &str) -> Result<()> {
    write_if_changed(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn rules(info: &NodeInfo, ctx: &BuildContext<'_>) -> Value {
    // TUNNIX_ALLOW_PRIVATE=1 lifts the private-range block (local testing only).
    let allow_private = std::env::var("TUNNIX_ALLOW_PRIVATE").is_ok_and(|v| v == "1");
    let mut rules = if allow_private {
        Vec::new()
    } else {
        vec![json!({"masks": BLOCKED_RANGES, "action": "block"})]
    };
    let block = block_conditions(&info.routes, ctx);
    if !block.is_empty() {
        rules.push(json!({"conditions": {"any": block}, "action": "block"}));
    }
    rules.push(json!({
        "conditions": {"any_destination": true},
        "action": "allow",
        "client_chain": {"protocol": {"type": "direct"}},
    }));
    Value::Array(rules)
}

fn resolve_geo_path(filename: &str, is_geoip: bool, ctx: &BuildContext<'_>) -> PathBuf {
    if is_geoip
        && filename == "geoip.dat"
        && let Some(p) = ctx.geoip_path
    {
        return p.to_path_buf();
    }
    if !is_geoip
        && filename == "geosite.dat"
        && let Some(p) = ctx.geosite_path
    {
        return p.to_path_buf();
    }
    let req_path = Path::new(filename);
    if req_path.is_absolute() {
        return req_path.to_path_buf();
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(dir) = ctx.asset_dir {
        candidates.push(dir.join(filename));
    }
    for env_key in [
        "TUNNIX_ASSET_DIR",
        "XRAY_LOCATION_ASSET",
        "V2RAY_LOCATION_ASSET",
    ] {
        if let Some(dir) = std::env::var_os(env_key).filter(|d| !d.is_empty()) {
            candidates.push(PathBuf::from(dir).join(filename));
        }
    }
    if let Some(dir) = ctx.data_dir {
        candidates.push(dir.join(filename));
    }
    for dir in [
        "/etc/tunnix-node",
        "/etc/v2node",
        "/usr/local/share/xray",
        "/usr/share/xray",
    ] {
        candidates.push(Path::new(dir).join(filename));
    }
    for candidate in &candidates {
        if candidate.is_file() {
            return candidate.clone();
        }
    }
    candidates
        .into_iter()
        .next()
        .unwrap_or_else(|| PathBuf::from(filename))
}

/// Translates `geosite:<tag>[@attr...]`, `geoip:<tag>`, or `ext:<file>:<tag>[@attr...]`
/// into a streaming `RuleSource` condition validated against the `.dat` file on disk.
fn parse_geo_match(m: &str, is_geoip: bool, ctx: &BuildContext<'_>) -> Option<Value> {
    let (file, raw_tag) = if !is_geoip && let Some(rest) = m.strip_prefix("geosite:") {
        ("geosite.dat", rest)
    } else if is_geoip && let Some(rest) = m.strip_prefix("geoip:") {
        ("geoip.dat", rest)
    } else if let Some(rest) = m.strip_prefix("ext:") {
        let (file, tag) = rest.split_once(':')?;
        if file.trim().is_empty() {
            return None;
        }
        (file.trim(), tag)
    } else {
        return None;
    };

    let raw_tag = raw_tag.trim();
    let (negate, tag_spec) = if let Some(stripped) = raw_tag.strip_prefix('!') {
        (true, stripped)
    } else {
        (false, raw_tag)
    };
    if tag_spec.is_empty() {
        return None;
    }

    let (code, attrs): (&str, Vec<&str>) = if is_geoip {
        if tag_spec.contains('@') {
            return None;
        }
        (tag_spec, Vec::new())
    } else {
        let mut parts = tag_spec.split('@');
        let code = parts.next()?.trim();
        let attrs: Vec<&str> = parts.map(str::trim).filter(|a| !a.is_empty()).collect();
        (code, attrs)
    };
    if code.is_empty() {
        return None;
    }

    let path = resolve_geo_path(file, is_geoip, ctx);
    let mut src = json!({
        "path": path.display().to_string(),
        "format": if is_geoip { "geoip_dat" } else { "geosite_dat" },
        "code": code,
    });
    if !attrs.is_empty() {
        src["attributes"] = json!(attrs);
    }
    let expr = if negate { json!({"not": src}) } else { src };
    shoes::tunnix::is_valid_condition(&expr).then_some(expr)
}

/// Translates panel block routes into core rule conditions, following Xray semantics as v2node
/// does: `block` matches domains, `block_ip` addresses, `block_port` ports and `protocol`
/// sniffed protocols. Entries the core cannot express are skipped with a warning, so an
/// unsupported rule never prevents the node from starting.
fn block_conditions(routes: &[crate::panel::Route], ctx: &BuildContext<'_>) -> Vec<Value> {
    let mut lists: std::collections::BTreeMap<&'static str, Vec<Value>> = Default::default();
    let mut extra_conditions: Vec<Value> = Vec::new();
    let skip = |action: &str, m: &str| {
        warn!("route rule ({action}) match {m:?} is not supported; skipped");
    };
    for route in routes {
        let action = route.action.as_str();
        for m in route
            .matches
            .iter()
            .map(|m| m.trim())
            .filter(|m| !m.is_empty())
        {
            let entry: Option<(&'static str, Value)> = match action {
                "block" => {
                    if let Some(v) = m.strip_prefix("domain:") {
                        Some(("domain_suffix", json!(v)))
                    } else if let Some(v) = m.strip_prefix("full:") {
                        Some(("domain", json!(v)))
                    } else if let Some(v) = m.strip_prefix("keyword:") {
                        Some(("domain_keyword", json!(v)))
                    } else if let Some(v) = m.strip_prefix("regexp:") {
                        Some(("domain_regex", json!(v)))
                    } else if m.starts_with("geosite:") || m.starts_with("ext:") {
                        if let Some(expr) = parse_geo_match(m, false, ctx) {
                            extra_conditions.push(expr);
                        } else {
                            skip(action, m);
                        }
                        continue;
                    } else if m.contains(':') {
                        None
                    } else {
                        // Xray treats a bare string as a substring match.
                        Some(("domain_keyword", json!(m)))
                    }
                }
                "block_ip" => {
                    if (m.starts_with("geoip:") || m.starts_with("ext:"))
                        && m.parse::<std::net::Ipv6Addr>().is_err()
                        && !m.contains('/')
                    {
                        if let Some(expr) = parse_geo_match(m, true, ctx) {
                            extra_conditions.push(expr);
                        } else {
                            skip(action, m);
                        }
                        continue;
                    } else if m.contains(':')
                        && m.parse::<std::net::Ipv6Addr>().is_err()
                        && !m.contains('/')
                    {
                        None
                    } else if let Ok(ip) = m.parse::<std::net::IpAddr>() {
                        let bits = if ip.is_ipv4() { 32 } else { 128 };
                        Some(("ip_cidr", json!(format!("{ip}/{bits}"))))
                    } else {
                        Some(("ip_cidr", json!(m)))
                    }
                }
                "block_port" => {
                    for part in m.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                        match part.parse::<u16>() {
                            Ok(port) => lists
                                .entry("destination_port")
                                .or_default()
                                .push(json!(port)),
                            Err(_) => push_checked(
                                &mut lists,
                                "destination_port_range",
                                json!(part.replace('-', ":")),
                                action,
                                part,
                            ),
                        }
                    }
                    continue;
                }
                // QUIC is UDP to port 443; other sniffed protocols are not available.
                "protocol" if m.eq_ignore_ascii_case("quic") => {
                    lists.entry("quic").or_default().push(json!(true));
                    continue;
                }
                "protocol" => None,
                "dns" => continue,
                _ => {
                    skip(action, m);
                    continue;
                }
            };
            match entry {
                Some((key, value)) => push_checked(&mut lists, key, value, action, m),
                None => skip(action, m),
            }
        }
        if !matches!(
            action,
            "block" | "block_ip" | "block_port" | "protocol" | "dns" | ""
        ) && route.matches.is_empty()
        {
            warn!("route action {action:?} is not supported; skipped");
        }
    }

    let mut conditions = Vec::new();
    for (key, values) in lists {
        if key == "quic" {
            conditions.push(json!({"all": [{"network": "udp"}, {"destination_port": [443]}]}));
        } else {
            conditions.push(json!({ key: values }));
        }
    }
    conditions.extend(extra_conditions);
    conditions
}

/// Adds `value` to the `key` list only if the core accepts it on its own.
fn push_checked(
    lists: &mut std::collections::BTreeMap<&'static str, Vec<Value>>,
    key: &'static str,
    value: Value,
    action: &str,
    m: &str,
) {
    if shoes::tunnix::is_valid_condition(&json!({ key: [value.clone()] })) {
        lists.entry(key).or_default().push(value);
    } else {
        warn!("route rule ({action}) match {m:?} is not valid; skipped");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PanelType;

    fn node(v: Value) -> NodeInfo {
        NodeInfo::parse(&v, PanelType::Xiaoboard, "v2node").unwrap()
    }

    #[test]
    fn vless_reality_vision() {
        let info = node(json!({"protocol": "vless", "server_port": 443, "tls": 2,
            "flow": "xtls-rprx-vision", "network": "tcp",
            "tls_settings": {"server_name": "www.apple.com", "private_key": "PK", "short_id": "ab"}}));
        let dir = std::env::temp_dir();
        let ctx = BuildContext {
            tag: "node-1",
            placeholder: "11111111-1111-1111-1111-111111111111",
            cert_dir: &dir,
            acme: None,
            data_dir: None,
            asset_dir: None,
            geoip_path: None,
            geosite_path: None,
        };
        let s = &build_servers(&info, &ctx).unwrap()[0];
        assert_eq!(s["address"], "0.0.0.0:443");
        let t = &s["protocol"]["reality_targets"]["www.apple.com"];
        assert_eq!(t["dest"], "www.apple.com:443");
        assert_eq!(t["vision"], true);
        assert!(t["max_time_diff"].is_null());
        assert_eq!(t["protocol"]["type"], "vless");
        assert_eq!(t["protocol"]["user_id"], ctx.placeholder);
    }

    #[tokio::test]
    async fn routes_follow_xray_semantics_and_skip_unsupported() {
        let info = node(json!({"protocol": "vless", "server_port": 8443, "tls": 0,
        "network": "tcp",
        "routes": [
            {"id": 1, "action": "protocol", "match": ["quic", "bittorrent"]},
            {"id": 2, "action": "route", "match": ["geosite:google", "domain:gemini.google.com"],
             "action_value": "{\"tag\":\"ai\",\"protocol\":\"socks\"}"},
            {"id": 3, "action": "block", "match": ["domain:ads.example.com", "full:x.example",
             "keyword:tracker", "regexp:^bad\\.", "regexp:(", "geosite:category-ads",
             "*.wild.example", "doubleclick", " "]},
            {"id": 4, "action": "block_ip", "match": ["10.1.0.0/16", "1.2.3.4", "2001:db8::1",
             "geoip:cn", "1.2.3.0/abc"]},
            {"id": 5, "action": "block_port", "match": ["25,465", "6881-6889", "x"]},
            {"id": 6, "action": "default_out", "match": []},
            {"id": 7, "action": "dns", "match": ["example.com"], "action_value": "1.1.1.1"},
        ]}));
        let r = rules(&info, &ctx(&std::env::temp_dir()));
        let block = r
            .as_array()
            .unwrap()
            .iter()
            .find(|rule| {
                rule.get("conditions")
                    .is_some_and(|c| c.get("any").is_some())
            })
            .unwrap();
        assert_eq!(
            block["conditions"]["any"],
            json!([
                {"destination_port": [25, 465]},
                {"destination_port_range": ["6881:6889"]},
                {"domain": ["x.example"]},
                {"domain_keyword": ["tracker", "*.wild.example", "doubleclick"]},
                {"domain_regex": ["^bad\\."]},
                {"domain_suffix": ["ads.example.com"]},
                {"ip_cidr": ["10.1.0.0/16", "1.2.3.4/32", "2001:db8::1/128"]},
                {"all": [{"network": "udp"}, {"destination_port": [443]}]},
            ])
        );

        let dir = std::env::temp_dir().join(format!("tunnix-routes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ctx = BuildContext {
            placeholder: "11111111-1111-4111-8111-111111111111",
            ..ctx(&dir)
        };
        let servers = build_servers(&info, &ctx).unwrap();
        let path = dir.join("config.json");
        std::fs::write(&path, serde_json::to_string(&servers).unwrap()).unwrap();
        let checked = shoes::tunnix::check_config(vec![path.display().to_string()]).await;
        std::fs::remove_dir_all(&dir).ok();
        checked.unwrap();
    }

    #[test]
    fn no_routes_adds_no_block_rule() {
        let info =
            node(json!({"protocol": "vless", "server_port": 8443, "tls": 0, "network": "tcp"}));
        assert!(block_conditions(&info.routes, &ctx(&std::env::temp_dir())).is_empty());
    }

    fn ctx(dir: &Path) -> BuildContext<'_> {
        BuildContext {
            tag: "node-t",
            placeholder: "11111111-1111-1111-1111-111111111111",
            cert_dir: dir,
            acme: None,
            data_dir: None,
            asset_dir: None,
            geoip_path: None,
            geosite_path: None,
        }
    }

    #[test]
    fn grpc_httpupgrade_and_early_data() {
        let dir = std::env::temp_dir();
        let g = node(
            json!({"protocol": "vless", "server_port": 1, "tls": 0, "network": "grpc", "network_settings": {"serviceName": "svc"}}),
        );
        let s = &build_servers(&g, &ctx(&dir)).unwrap()[0];
        assert_eq!(s["protocol"]["targets"][0]["mode"], "grpc");
        assert_eq!(s["protocol"]["targets"][0]["matching_path"], "svc");
        let h = node(
            json!({"protocol": "vmess", "server_port": 2, "tls": 0, "network": "httpupgrade", "network_settings": {"path": "/up?ed=2048"}}),
        );
        let s = &build_servers(&h, &ctx(&dir)).unwrap()[0];
        let t = &s["protocol"]["targets"][0];
        assert_eq!(t["mode"], "httpupgrade");
        assert_eq!(t["matching_path"], "/up");
        assert_eq!(t["max_early_data"], 2048);
    }

    #[test]
    fn every_protocol_builds() {
        let dir = std::env::temp_dir().join(format!("tn-all-{}", std::process::id()));
        let cases = [
            json!({"protocol": "vmess", "server_port": 1, "tls": 0, "network": "ws", "network_settings": {"path": "/v"}}),
            json!({"protocol": "trojan", "server_port": 2, "tls_settings": {"server_name": "t.example.com"}}),
            json!({"protocol": "shadowsocks", "server_port": 3, "cipher": "aes-256-gcm"}),
            json!({"protocol": "shadowsocks", "server_port": 4, "cipher": "2022-blake3-aes-128-gcm", "server_key": "AAAAAAAAAAAAAAAAAAAAAA=="}),
            json!({"protocol": "hysteria2", "server_port": 5, "tls_settings": {"server_name": "h.example.com"}}),
            json!({"protocol": "tuic", "server_port": 6, "tls_settings": {"server_name": "u.example.com"}}),
            json!({"protocol": "anytls", "server_port": 7, "padding_scheme": ["stop=8"], "tls_settings": {"server_name": "a.example.com"}}),
        ];
        for case in cases {
            let info = node(case.clone());
            let servers =
                build_servers(&info, &ctx(&dir)).unwrap_or_else(|e| panic!("{case}: {e}"));
            let expected = if info.protocol == Protocol::Shadowsocks {
                2
            } else {
                1
            };
            assert_eq!(servers.len(), expected);
        }
        let ss = node(
            json!({"protocol": "shadowsocks", "server_port": 4, "cipher": "2022-blake3-aes-128-gcm", "server_key": "K"}),
        );
        assert_eq!(extra_store_keys(&ss, "ph"), vec!["K".to_string()]);
        let hy = node(
            json!({"protocol": "hysteria2", "server_port": 5, "obfs": "salamander", "obfs_password": "x"}),
        );
        assert!(build_servers(&hy, &ctx(&dir)).is_ok());
        assert_eq!(salamander(&hy).unwrap().1, "x");
        let bad = node(
            json!({"protocol": "hysteria2", "server_port": 5, "obfs": "gecko", "obfs_password": "x"}),
        );
        assert!(build_servers(&bad, &ctx(&dir)).is_err());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn vless_ws_tls_self_signed() {
        let info = node(
            json!({"protocol": "vless", "server_port": 8443, "tls": 1, "network": "ws",
            "network_settings": {"path": "/ws"}, "listen_ip": "::",
            "tls_settings": {"server_name": "a.example.com", "cert_mode": "self"}}),
        );
        let dir = std::env::temp_dir().join(format!("tn-test-{}", std::process::id()));
        let ctx = BuildContext {
            tag: "node-2",
            placeholder: "11111111-1111-1111-1111-111111111111",
            cert_dir: &dir,
            acme: None,
            data_dir: None,
            asset_dir: None,
            geoip_path: None,
            geosite_path: None,
        };
        let s = &build_servers(&info, &ctx).unwrap()[0];
        assert_eq!(s["address"], "[::]:8443");
        let t = &s["protocol"]["default_tls_target"];
        assert_eq!(t["protocol"]["type"], "websocket");
        assert!(Path::new(t["cert"].as_str().unwrap()).exists());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn geo_rules_unconfigured_loads_zero_bytes_and_configured_streams() {
        // Without geo rules, even pointing asset_dir at a nonexistent dir succeeds and reads 0 bytes.
        let dir = tempfile::tempdir().unwrap();
        let missing_geo = dir.path().join("nonexistent_geo");
        let info_no_geo = node(json!({
            "protocol": "vless", "server_port": 8443, "tls": 0, "network": "tcp",
            "routes": [{"id": 1, "action": "block", "match": ["domain:ads.example"]}]
        }));
        let ctx_no_geo = BuildContext {
            tag: "node-nogeo",
            placeholder: "11111111-1111-1111-1111-111111111111",
            cert_dir: dir.path(),
            acme: None,
            data_dir: Some(&missing_geo),
            asset_dir: Some(&missing_geo),
            geoip_path: None,
            geosite_path: None,
        };
        let s = build_servers(&info_no_geo, &ctx_no_geo).unwrap();
        assert!(!s[0]["rules"].to_string().contains("geosite_dat"));
        assert!(!s[0]["rules"].to_string().contains("geoip_dat"));

        // With real minimal .dat files, geosite:<tag>@<attr>, geoip:<tag>, and ext:<file>:<tag> wire cleanly.
        // Encode minimal protobuf GeoSiteList { entry: [GeoSite { country_code: "ADS", domain: [Domain { type: 2, value: "ad.example", attribute: [{key: "cn", bool_value: true}] }] }] }
        fn encode_len(tag: u32, payload: &[u8], out: &mut Vec<u8>) {
            let key = ((tag as u64) << 3) | 2;
            encode_varint(key, out);
            encode_varint(payload.len() as u64, out);
            out.extend_from_slice(payload);
        }
        fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
            loop {
                let b = (v & 0x7f) as u8;
                v >>= 7;
                if v == 0 {
                    out.push(b);
                    break;
                }
                out.push(b | 0x80);
            }
        }
        let mut attr = Vec::new();
        encode_len(1, b"cn", &mut attr);
        encode_varint((2 << 3) | 0, &mut attr);
        encode_varint(1, &mut attr);

        let mut dom = Vec::new();
        encode_varint((1 << 3) | 0, &mut dom);
        encode_varint(2, &mut dom); // DomainSuffix
        encode_len(2, b"ad.example", &mut dom);
        encode_len(3, &attr, &mut dom);

        let mut site = Vec::new();
        encode_len(1, b"ADS", &mut site);
        encode_len(2, &dom, &mut site);

        let mut sites = Vec::new();
        encode_len(1, &site, &mut sites);
        std::fs::write(dir.path().join("geosite.dat"), &sites).unwrap();

        let mut cidr = Vec::new();
        encode_len(1, &[203, 0, 113, 0], &mut cidr);
        encode_varint((2 << 3) | 0, &mut cidr);
        encode_varint(24, &mut cidr);
        let mut geoip = Vec::new();
        encode_len(1, b"CN", &mut geoip);
        encode_len(2, &cidr, &mut geoip);
        let mut geoips = Vec::new();
        encode_len(1, &geoip, &mut geoips);
        std::fs::write(dir.path().join("geoip.dat"), &geoips).unwrap();
        std::fs::write(dir.path().join("custom.dat"), &sites).unwrap();

        let info_geo = node(json!({
            "protocol": "vless", "server_port": 8443, "tls": 0, "network": "tcp",
            "routes": [
                {"id": 1, "action": "block", "match": ["geosite:ads@cn", "ext:custom.dat:ads"]},
                {"id": 2, "action": "block_ip", "match": ["geoip:cn"]}
            ]
        }));
        let ctx_geo = BuildContext {
            tag: "node-geo",
            placeholder: "11111111-1111-1111-1111-111111111111",
            cert_dir: dir.path(),
            acme: None,
            data_dir: Some(dir.path()),
            asset_dir: Some(dir.path()),
            geoip_path: None,
            geosite_path: None,
        };
        let servers = build_servers(&info_geo, &ctx_geo).unwrap();
        let block_any = servers[0]["rules"][1]["conditions"]["any"]
            .as_array()
            .unwrap();
        assert_eq!(block_any.len(), 3);
        assert_eq!(block_any[0]["format"], "geosite_dat");
        assert_eq!(block_any[0]["code"], "ads");
        assert_eq!(block_any[0]["attributes"], json!(["cn"]));
        assert_eq!(block_any[1]["format"], "geosite_dat");
        assert_eq!(block_any[2]["format"], "geoip_dat");
        assert_eq!(block_any[2]["code"], "cn");
    }

    #[test]
    fn m3_builder_parity_all_transports_and_protocols() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};

        let dir = tempfile::tempdir().unwrap();
        let mut ctx = ctx(dir.path());
        ctx.placeholder = "550e8400-e29b-41d4-a716-446655440000";
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let validate_cfg = |name: &str, servers: &[Value]| {
            let path = dir.path().join(format!("{name}.json"));
            std::fs::write(&path, serde_json::to_string(servers).unwrap()).unwrap();
            rt.block_on(shoes::tunnix::check_config(vec![
                path.to_string_lossy().into_owned(),
            ]))
            .unwrap();
        };

        // 1. R2.1 full xhttp extra (including camelCase, stringified extra, top-level precedence, headers, xmux, downloadSettings)
        let xhttp_node = node(json!({
            "protocol": "vless",
            "server_port": 8443,
            "tls": 1,
            "network": "xhttp",
            "trusted_x_forwarded_for": ["127.0.0.1"],
            "tls_settings": {"server_name": "x.example.com"},
            "network_settings": {
                "path": "/top-path",
                "host": "top.example.com",
                "mode": "stream-up",
                "acceptProxyProtocol": true,
                "extra": serde_json::to_string(&json!({
                    "path": "/ignored",
                    "host": "ignored.example.com",
                    "mode": "auto",
                    "headers": {"Host": "hdr.example.com", "User-Agent": "custom", "Referer": "https://ref"},
                    "xPaddingBytes": "100-500",
                    "xPaddingObfsMode": true,
                    "xPaddingPlacement": "cookie",
                    "xPaddingKey": "pad",
                    "xPaddingHeader": "X-Pad",
                    "xPaddingMethod": "tokenish",
                    "noGRPCHeader": true,
                    "noSSEHeader": true,
                    "scMaxEachPostBytes": 1000000,
                    "scMinPostsIntervalMs": 30,
                    "scMaxBufferedPosts": 30,
                    "scStreamUpServerSecs": "20-40",
                    "xmux": {
                        "maxConcurrency": "16-32",
                        "maxConnections": 0,
                        "cMaxReuseTimes": 0,
                        "hMaxRequestTimes": "600-900",
                        "hMaxReusableSecs": "1800-3000",
                        "hKeepAlivePeriod": 15
                    },
                    "downloadSettings": {
                        "address": "dl.example.com",
                        "port": 443,
                        "network": "xhttp",
                        "security": "tls"
                    }
                })).unwrap()
            }
        }));
        let servers = build_servers(&xhttp_node, &ctx).unwrap();
        assert_eq!(servers[0]["tcp_settings"]["accept_proxy_protocol"], true);
        let xcfg = &servers[0]["protocol"]["default_tls_target"]["protocol"];
        assert_eq!(xcfg["type"], "xhttp");
        assert_eq!(xcfg["path"], "/top-path");
        assert_eq!(xcfg["host"], "top.example.com");
        assert_eq!(xcfg["mode"], "stream-up");
        assert_eq!(xcfg["x_padding_obfs_mode"], true);
        assert_eq!(xcfg["x_padding_placement"], "cookie");
        assert_eq!(xcfg["x_padding_method"], "tokenish");
        assert_eq!(xcfg["no_grpc_header"], true);
        assert_eq!(xcfg["no_sse_header"], true);
        assert_eq!(xcfg["sc_min_posts_interval_ms"], 30);
        assert_eq!(xcfg["xmux"]["maxConcurrency"], "16-32");
        assert_eq!(xcfg["download_settings"]["address"], "dl.example.com");
        assert_eq!(xcfg["trusted_x_forwarded_for"], json!(["127.0.0.1"]));
        validate_cfg("xhttp", &servers);

        // 2. VLESS + mlkem768x25519plus 1rtt + vision on tcp: vision moves to VLESS layer, TLS vision is false
        let pq_vless = node(json!({
            "protocol": "vless",
            "server_port": 8444,
            "tls": 1,
            "network": "tcp",
            "flow": "xtls-rprx-vision",
            "encryption": "mlkem768x25519plus",
            "encryption_settings": {"rtt": "1rtt", "private_key": "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
            "tls_settings": {"server_name": "pq.example.com"}
        }));
        let pq_srv = build_servers(&pq_vless, &ctx).unwrap();
        let tls_t = &pq_srv[0]["protocol"]["default_tls_target"];
        assert_eq!(tls_t["vision"], false);
        assert_eq!(tls_t["protocol"]["vision"], true);
        assert_eq!(
            tls_t["protocol"]["decryption"],
            "mlkem768x25519plus.native.0s.CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        );
        validate_cfg("pq_vless", &pq_srv);

        // 3. Shadowsocks HTTP obfs suppresses UDP listener and wraps TCP in tcp_http_obfs; aes-192-gcm & 2022-blake3-chacha20-poly1305
        let ss_obfs = node(json!({
            "protocol": "shadowsocks",
            "server_port": 8388,
            "cipher": "aes-192-gcm",
            "network": "tcp",
            "network_settings": {"path": "/ss", "Host": "ss.example.com"}
        }));
        let ss_obfs_srv = build_servers(&ss_obfs, &ctx).unwrap();
        assert_eq!(ss_obfs_srv.len(), 1, "HTTP obfs must suppress UDP listener");
        assert_eq!(ss_obfs_srv[0]["protocol"]["type"], "tcp_http_obfs");
        assert_eq!(ss_obfs_srv[0]["protocol"]["protocol"]["udp_enabled"], false);
        validate_cfg("ss_obfs", &ss_obfs_srv);

        // SS-2022 ChaCha20 without server_key derives deterministic 32-byte placeholder key, rejects invalid length
        let ss22_auto = node(json!({
            "protocol": "shadowsocks",
            "server_port": 8389,
            "cipher": "2022-blake3-chacha20-poly1305"
        }));
        let keys = extra_store_keys(&ss22_auto, "placeholder-secret");
        assert_eq!(keys.len(), 1);
        assert_eq!(STANDARD.decode(&keys[0]).unwrap().len(), 32);
        let ss22_srv = build_servers(&ss22_auto, &ctx).unwrap();
        assert_eq!(ss22_srv.len(), 2);
        validate_cfg("ss22", &ss22_srv);

        let ss22_bad = node(json!({
            "protocol": "shadowsocks",
            "server_port": 8390,
            "cipher": "2022-blake3-aes-256-gcm",
            "server_key": "AAAAAAAAAAAAAAAAAAAAAA==" // 16 bytes instead of 32
        }));
        assert!(build_servers(&ss22_bad, &ctx).is_err());

        // 4. H2 (network: "http"), WS matching_host + XFF, REALITY xver, Hysteria2 bandwidth, TUIC congestion_control
        let h2_node = node(json!({
            "protocol": "vmess",
            "server_port": 8445,
            "tls": 1,
            "network": "http",
            "trusted_x_forwarded_for": ["10.0.0.0/8"],
            "tls_settings": {"server_name": "h2.example.com"},
            "network_settings": {"path": "/h2", "host": ["h2.example.com", "alt.example.com"]}
        }));
        let h2_srv = build_servers(&h2_node, &ctx).unwrap();
        assert_eq!(h2_srv[0]["protocol"]["default_tls_target"]["protocol"]["type"], "http2");
        validate_cfg("h2", &h2_srv);

        let hy2_node = node(json!({
            "protocol": "hysteria2",
            "server_port": 8446,
            "up_mbps": 100,
            "down_mbps": 0,
            "ignore_client_bandwidth": true,
            "tls_settings": {"server_name": "hy.example.com"}
        }));
        let hy2_srv = build_servers(&hy2_node, &ctx).unwrap();
        assert_eq!(hy2_srv[0]["protocol"]["up_mbps"], 100);
        assert_eq!(hy2_srv[0]["protocol"]["down_mbps"], 0);
        assert_eq!(hy2_srv[0]["protocol"]["ignore_client_bandwidth"], true);
        validate_cfg("hy2", &hy2_srv);

        let tuic_node = node(json!({
            "protocol": "tuic",
            "server_port": 8447,
            "congestion_control": "bbr",
            "zero_rtt_handshake": true,
            "tls_settings": {"server_name": "tuic.example.com"}
        }));
        let tuic_srv = build_servers(&tuic_node, &ctx).unwrap();
        assert_eq!(tuic_srv[0]["protocol"]["congestion_control"], "bbr");
        assert_eq!(tuic_srv[0]["protocol"]["zero_rtt_handshake"], true);
        validate_cfg("tuic", &tuic_srv);
    }
}
