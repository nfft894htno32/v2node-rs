//! Translates a normalised panel [`NodeInfo`] into shoes server config entries.
//!
//! Users are not written into the config. The inbound gets a random placeholder
//! credential under which the node registers its live `UserStore`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use log::{error, warn};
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
    /// Panel node ID (used for legacy Go v2node `/etc/v2node/{protocol}{node_id}.cer/.key` fallback).
    pub node_id: Option<i64>,
    pub placeholder: &'a str,
    pub cert_dir: &'a Path,
    /// Certificate obtained by ACME for cert_mode http/tls/dns: (cert, key).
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
    let (rules, outbounds) = rules_and_outbounds(info, ctx)?;
    let dns = build_dns_config(&info.routes, ctx)?;
    let address = bind_address(&info.listen_ip, info.port)?;

    let mut server = match info.protocol {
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
                "sniff": true,
                "route_only": true,
                "rules": rules,
            })
        }
        _ => {
            let transported = wrap_transport(info, inner)?;
            let protocol = match info.security {
                Security::None => transported,
                Security::Reality => reality(info, transported, vision)?,
                Security::Tls if matches!(info.tls.cert_mode.as_str(), "none" | "") => {
                    // Reverse-proxy TLS termination (Nginx/Caddy/Cloudflare):
                    // panel sets tls=1 for client subscriptions while cert_mode="none"/""
                    // keeps the node inbound plaintext (matching Go v2node core/inbound.go).
                    transported
                }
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
                "sniff": true,
                "route_only": true,
                "rules": rules,
            });
            if setting_bool(&info.network_settings, &["acceptProxyProtocol", "accept_proxy_protocol"]) {
                entry["tcp_settings"] = json!({"accept_proxy_protocol": true});
            }
            entry
        }
    };
    if let Some(dns_cfg) = dns {
        server["dns"] = dns_cfg;
    }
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
    servers.extend(outbounds);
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

fn bind_address(listen_ip: &str, port: u16) -> Result<String> {
    let trimmed = listen_ip.trim();
    let ip = if trimmed.is_empty() {
        "0.0.0.0"
    } else if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner
    } else {
        trimmed
    };
    let formatted = if ip.contains(':') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    };
    if formatted.parse::<std::net::SocketAddr>().is_err()
        && formatted.parse::<std::net::SocketAddrV6>().is_err()
    {
        bail!("invalid listen_ip {listen_ip:?}");
    }
    Ok(formatted)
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
                match cc.to_ascii_lowercase().as_str() {
                    "bbr" => v["congestion_control"] = json!("bbr"),
                    "cubic" => v["congestion_control"] = json!("cubic"),
                    "new_reno" | "newreno" => v["congestion_control"] = json!("new_reno"),
                    _ => {
                        warn!(
                            "TUIC congestion_control {cc:?} is not supported; falling back to default"
                        );
                    }
                }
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
    let addr = bind_address(&info.listen_ip, info.port).ok()?.parse().ok()?;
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
    for (key, val) in headers {
        if !key.eq_ignore_ascii_case("host") {
            continue;
        }
        if let Some(s) = val
            .as_str()
            .map(|s| s.trim_matches([' ', '\t']))
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_string());
        }
        if let Some(arr) = val.as_array()
            && let Some(first) = arr
                .iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim_matches([' ', '\t']))
                .find(|s| !s.is_empty())
        {
            return Some(first.to_string());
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
            out.insert(k.clone(), json!(s.trim_matches([' ', '\t'])));
        } else if let Some(arr) = val.as_array() {
            let joined = arr
                .iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim_matches([' ', '\t']))
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(", ");
            if !joined.is_empty() {
                out.insert(k.clone(), json!(joined));
            }
        }
    }
    out
}

fn check_http_headers(context: &str, v: &Value) -> Result<()> {
    let Some(obj) = v.as_object() else {
        return Ok(());
    };
    let mut seen = HashSet::with_capacity(obj.len());
    for (k, val) in obj {
        if val.is_null() {
            continue;
        }
        if k.trim().is_empty() {
            bail!("{context} header name must not be empty");
        }
        let name = http::header::HeaderName::from_bytes(k.as_bytes())
            .with_context(|| format!("invalid {context} header name {k:?}"))?;
        if !seen.insert(name) {
            bail!("duplicate {context} header {k:?}");
        }
        if let Some(s) = val.as_str() {
            http::HeaderValue::from_str(s.trim_matches([' ', '\t']))
                .with_context(|| format!("invalid {context} header value for {k:?}"))?;
        } else if let Some(arr) = val.as_array() {
            let mut parts = Vec::new();
            for item in arr {
                if let Some(s) = item.as_str() {
                    let trimmed = s.trim_matches([' ', '\t']);
                    http::HeaderValue::from_str(trimmed)
                        .with_context(|| format!("invalid {context} header value for {k:?}"))?;
                    if !trimmed.is_empty() {
                        parts.push(trimmed);
                    }
                }
            }
            if !parts.is_empty() {
                let joined = parts.join(", ");
                http::HeaderValue::from_str(&joined)
                    .with_context(|| format!("invalid {context} header value for {k:?}"))?;
            }
        }
    }
    Ok(())
}

fn check_ws_headers(v: &Value) -> Result<()> {
    check_http_headers("WebSocket", v)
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
                if let Some(raw_req_headers) = req.and_then(|r| r.get("headers")) {
                    check_http_headers("TCP HTTP obfs request", raw_req_headers)?;
                }
                let paths = req
                    .and_then(|r| r.get("path"))
                    .map(string_or_array)
                    .unwrap_or_default();
                let host = req.and_then(header_host_from_map);
                let raw_resp_headers = header
                    .get("response")
                    .and_then(Value::as_object)
                    .and_then(|r| r.get("headers"));
                if let Some(raw_headers) = raw_resp_headers {
                    check_http_headers("TCP HTTP obfs response", raw_headers)?;
                }
                let resp_headers = raw_resp_headers.map(string_map).unwrap_or_default();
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
            if let Some(raw_headers) = info.network_settings.get("headers") {
                check_ws_headers(raw_headers)?;
            }
            if let Some(host) = setting_str(info, &["host", "Host"])
                .map(str::to_string)
                .or_else(|| header_host_from_map(&info.network_settings))
            {
                target["matching_host"] = json!(host);
            }
            let mut matching_headers = info
                .network_settings
                .get("headers")
                .map(string_map)
                .unwrap_or_default();
            matching_headers.retain(|k, _| !k.eq_ignore_ascii_case("host"));
            if !matching_headers.is_empty() {
                target["matching_headers"] = Value::Object(matching_headers);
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
            if let Some(raw_headers) = info.network_settings.get("headers") {
                check_http_headers("HTTP/2", raw_headers)?;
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
        "xhttp" | "splithttp" => build_xhttp_config(info, inner)?,
        other => bail!("transport {other:?} is not supported by this build yet"),
    })
}

fn coerce_bool(val: &Value) -> Option<Value> {
    match val {
        Value::Bool(b) => Some(Value::Bool(*b)),
        Value::Number(n) => match n.as_u64() {
            Some(1) => Some(Value::Bool(true)),
            Some(0) => Some(Value::Bool(false)),
            _ => None,
        },
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Some(Value::Bool(true)),
            "false" | "0" => Some(Value::Bool(false)),
            _ => None,
        },
        _ => None,
    }
}

fn coerce_u64(val: &Value) -> Option<Value> {
    match val {
        Value::Number(n) if n.as_u64().is_some() => Some(val.clone()),
        Value::String(s) => s.trim().parse::<u64>().ok().map(|n| json!(n)),
        _ => None,
    }
}

fn coerce_i64(val: &Value) -> Option<Value> {
    match val {
        Value::Number(n) if n.as_i64().is_some() => Some(val.clone()),
        Value::String(s) => s.trim().parse::<i64>().ok().map(|n| json!(n)),
        _ => None,
    }
}

fn coerce_xmux(val: &Value) -> Value {
    let Some(obj) = val.as_object() else {
        return val.clone();
    };
    let mut out = obj.clone();
    for key in [
        "maxConnections",
        "max_connections",
        "cMaxReuseTimes",
        "c_max_reuse_times",
        "hKeepAlivePeriod",
        "h_keep_alive_period",
    ] {
        if let Some(raw) = out.get(key) {
            if let Some(coerced) = coerce_i64(raw) {
                out.insert(key.to_string(), coerced);
            } else if raw.is_null() || is_empty_string_value(raw) {
                out.remove(key);
            }
        }
    }
    Value::Object(out)
}

fn coerce_download_settings(val: &Value) -> Value {
    let Some(obj) = val.as_object() else {
        return val.clone();
    };
    let mut out = obj.clone();
    if let Some(raw) = out.get("port") {
        if let Some(port) = coerce_u64(raw) {
            out.insert("port".to_string(), port);
        } else if raw.is_null() || is_empty_string_value(raw) {
            out.remove("port");
        }
    }
    Value::Object(out)
}

fn coerce_xhttp_limits(val: &Value) -> Value {
    let Some(obj) = val.as_object() else {
        return val.clone();
    };
    let mut out = obj.clone();
    for key in [
        "max_sessions",
        "max_pending_sessions",
        "max_buffered_bytes",
        "max_session_buffered_bytes",
        "max_requests_per_connection",
        "max_requests_per_session",
        "max_requests",
        "h2_stream_window_bytes",
        "h2_connection_window_bytes",
        "setup_timeout_secs",
        "packet_timeout_secs",
        "response_header_timeout_secs",
    ] {
        if let Some(raw) = out.get(key) {
            if let Some(coerced) = coerce_u64(raw) {
                out.insert(key.to_string(), coerced);
            } else if raw.is_null() || is_empty_string_value(raw) {
                out.remove(key);
            }
        }
    }
    Value::Object(out)
}

fn coerce_xhttp_pool(val: &Value) -> Value {
    let Some(obj) = val.as_object() else {
        return val.clone();
    };
    let mut out = obj.clone();
    for key in ["max_connections", "max_h1_connections", "idle_timeout_secs"] {
        if let Some(raw) = out.get(key) {
            if let Some(coerced) = coerce_u64(raw) {
                out.insert(key.to_string(), coerced);
            } else if raw.is_null() || is_empty_string_value(raw) {
                out.remove(key);
            }
        }
    }
    if let Some(raw) = out.get("h2_receive_admission") {
        if let Some(coerced) = coerce_bool(raw) {
            out.insert("h2_receive_admission".to_string(), coerced);
        } else if raw.is_null() || is_empty_string_value(raw) {
            out.remove("h2_receive_admission");
        }
    }
    Value::Object(out)
}

fn is_empty_string_value(val: &Value) -> bool {
    val.as_str().is_some_and(|s| s.trim().is_empty())
}

fn check_xpadding_key(key: &str) -> Result<()> {
    if key.is_empty()
        || key.bytes().any(|b| {
            !b.is_ascii()
                || b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b';' | b'=' | b'&' | b'?' | b'#')
        })
        || http::HeaderValue::from_str(key).is_err()
    {
        bail!(
            "invalid XHTTP xPaddingKey {key:?}: must be non-empty ASCII without whitespace, control chars, or ';', '=', '&', '?', '#'"
        );
    }
    Ok(())
}

fn build_xhttp_config(info: &NodeInfo, inner: Value) -> Result<Value> {
    if let Some(headers) = info.network_settings.get("headers") {
        check_http_headers("XHTTP", headers)?;
    }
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
            match dst {
                "x_padding_obfs_mode" | "no_sse_header" | "no_grpc_header" => {
                    if let Some(b) = coerce_bool(val) {
                        v[dst] = b;
                    } else if !is_empty_string_value(val) {
                        v[dst] = val.clone();
                    }
                }
                "sc_max_buffered_posts" | "server_max_header_bytes" => {
                    if let Some(n) = coerce_u64(val) {
                        v[dst] = n;
                    } else if !is_empty_string_value(val) {
                        v[dst] = val.clone();
                    }
                }
                "sc_max_each_post_bytes" => {
                    if let Some(n) = coerce_i64(val) {
                        v[dst] = n;
                    } else if !is_empty_string_value(val) {
                        v[dst] = val.clone();
                    }
                }
                "x_padding_key" => {
                    let s = val
                        .as_str()
                        .context("invalid XHTTP xPaddingKey: expected string")?;
                    check_xpadding_key(s)?;
                    v[dst] = json!(s);
                }
                "x_padding_header" => {
                    let s = val
                        .as_str()
                        .context("invalid XHTTP xPaddingHeader: expected string")?;
                    http::header::HeaderName::from_bytes(s.as_bytes())
                        .with_context(|| format!("invalid XHTTP xPaddingHeader {s:?}"))?;
                    v[dst] = json!(s);
                }
                "xmux" => {
                    v[dst] = coerce_xmux(val);
                }
                "download_settings" => {
                    v[dst] = coerce_download_settings(val);
                }
                _ => {
                    if !is_empty_string_value(val) {
                        v[dst] = val.clone();
                    }
                }
            }
        }
    }
    if let Some(headers) = extra.get("headers") {
        check_http_headers("XHTTP", headers)?;
        let map = string_map(headers);
        if !map.is_empty() {
            v["headers"] = Value::Object(map);
        }
    }
    if !info.trusted_x_forwarded_for.is_empty() {
        v["trusted_x_forwarded_for"] = json!(info.trusted_x_forwarded_for);
    }
    Ok(v)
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

fn is_ipv6_literal(s: &str) -> bool {
    let addr = match s.split_once('%') {
        Some((ip, zone)) if !zone.is_empty() => ip,
        Some(_) => return false,
        None => s,
    };
    addr.parse::<std::net::Ipv6Addr>().is_ok()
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
    let default_port = tls.dest_port.unwrap_or(443);
    let dest = if is_ipv6_literal(dest_host) {
        format!("[{dest_host}]:{default_port}")
    } else if dest_host.starts_with('[') && dest_host.ends_with(']') {
        format!("{dest_host}:{default_port}")
    } else if dest_host
        .strip_prefix('[')
        .and_then(|s| s.rsplit_once("]:"))
        .is_some_and(|(h, p)| is_ipv6_literal(h) && p.parse::<u16>().is_ok())
        || (!dest_host.starts_with('[')
            && dest_host
                .rsplit_once(':')
                .is_some_and(|(_, p)| p.parse::<u16>().is_ok()))
    {
        dest_host.to_string()
    } else {
        format!("{dest_host}:{default_port}")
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

/// Candidate `(cert, key)` paths for pre-existing node certificates (e.g., `/etc/v2node/{protocol}{node_id}.cer/.key`).
fn existing_cert_candidates(info: &NodeInfo, ctx: &BuildContext<'_>) -> Vec<(PathBuf, PathBuf)> {
    let mut candidates = Vec::new();
    if let Some(nid) = ctx.node_id {
        let mut bases = vec![format!("{}{}", info.protocol, nid)];
        if info.protocol == Protocol::Hysteria2 {
            bases.push(format!("hysteria{nid}"));
        }
        for base in bases {
            for dir in [
                Path::new("/etc/v2node"),
                Path::new("/etc/tunnix-node"),
                ctx.cert_dir,
            ] {
                candidates.push((
                    dir.join(format!("{base}.cer")),
                    dir.join(format!("{base}.key")),
                ));
                candidates.push((
                    dir.join(format!("{base}.crt")),
                    dir.join(format!("{base}.key")),
                ));
            }
        }
    }
    candidates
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
            let (default_c, default_k) = default_paths();
            let (cert, key) = match (&tls.cert_file, &tls.key_file) {
                (Some(c), Some(k)) => (c.clone(), k.clone()),
                (c_opt, k_opt) => {
                    let mut candidates: Vec<(PathBuf, PathBuf)> =
                        vec![(default_c.clone(), default_k.clone())];
                    candidates.extend(existing_cert_candidates(info, ctx));
                    let resolved = candidates.into_iter().find_map(|(cand_c, cand_k)| {
                        let c = c_opt
                            .as_ref()
                            .map(PathBuf::from)
                            .unwrap_or(cand_c);
                        let k = k_opt
                            .as_ref()
                            .map(PathBuf::from)
                            .unwrap_or(cand_k);
                        (c.exists() && k.exists()).then(|| (c.display().to_string(), k.display().to_string()))
                    });
                    match resolved {
                        Some(pair) => pair,
                        None => (
                            c_opt
                                .clone()
                                .unwrap_or_else(|| default_c.display().to_string()),
                            k_opt
                                .clone()
                                .unwrap_or_else(|| default_k.display().to_string()),
                        ),
                    }
                }
            };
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
        "self" => {
            let explicit_cert = tls
                .cert_file
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let explicit_key = tls
                .key_file
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match (explicit_cert, explicit_key) {
                (Some(cert), Some(key)) => {
                    if !Path::new(cert).is_file() || !Path::new(key).is_file() {
                        bail!(
                            "cert_mode=self specifies cert_file/key_file but {cert} / {key} not found on this server"
                        );
                    }
                    Ok((cert.to_string(), key.to_string()))
                }
                (Some(cert), None) => {
                    bail!("cert_mode=self specifies cert_file ({cert}) without key_file");
                }
                (None, Some(key)) => {
                    bail!("cert_mode=self specifies key_file ({key}) without cert_file");
                }
                (None, None) => {
                    if let Some((c, k)) = existing_cert_candidates(info, ctx)
                        .into_iter()
                        .find(|(c, k)| c.is_file() && k.is_file())
                    {
                        return Ok((c.display().to_string(), k.display().to_string()));
                    }
                    let (c, k) = default_paths();
                    self_signed(&names, &c, &k)?;
                    Ok((c.display().to_string(), k.display().to_string()))
                }
            }
        }
        "none" | "" => {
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

enum DetourTarget {
    Block,
    Direct {
        tag: Option<String>,
        override_address: Option<String>,
        bind_address: Option<String>,
    },
    Client {
        tag: Option<String>,
        config: Value,
    },
}

#[cfg(test)]
tokio::task_local! {
    pub(crate) static TEST_ALLOW_PRIVATE: bool;
}

fn rules_and_outbounds(info: &NodeInfo, ctx: &BuildContext<'_>) -> Result<(Value, Vec<Value>)> {
    // TUNNIX_ALLOW_PRIVATE=1 lifts the private-range block (local testing only).
    let allow_private = std::env::var("TUNNIX_ALLOW_PRIVATE").is_ok_and(|v| v == "1")
        || {
            #[cfg(test)]
            {
                TEST_ALLOW_PRIVATE.try_with(|v| *v).unwrap_or(false)
            }
            #[cfg(not(test))]
            {
                false
            }
        };
    let mut rules = if allow_private {
        Vec::new()
    } else {
        vec![json!({"masks": BLOCKED_RANGES, "action": "block"})]
    };
    let mut outbounds: Vec<Value> = Vec::new();
    let mut seen_tags: std::collections::HashMap<String, Value> = std::collections::HashMap::new();

    for route in &info.routes {
        let action = route.action.as_str();
        match action {
            "block" => {
                let has_entries = route.matches.iter().any(|m| !m.trim().is_empty());
                if let Some(cond) = combine_conditions(domain_conditions(&route.matches, action, ctx)?) {
                    rules.push(json!({
                        "conditions": cond,
                        "action": "block",
                        "overrides_dns_interception": true,
                    }));
                } else if has_entries {
                    bail!(
                        "route rule (block) has non-empty matches {:?} but none are valid or supported; refusing fail-open",
                        route.matches
                    );
                }
            }
            "block_ip" => {
                let has_entries = route.matches.iter().any(|m| !m.trim().is_empty());
                if let Some(cond) = combine_conditions(ip_conditions(&route.matches, action, ctx)?) {
                    rules.push(json!({
                        "conditions": cond,
                        "no_resolve": true,
                        "action": "block",
                        "overrides_dns_interception": true,
                    }));
                } else if has_entries {
                    bail!(
                        "route rule (block_ip) has non-empty matches {:?} but none are valid or supported; refusing fail-open",
                        route.matches
                    );
                }
            }
            "block_port" => {
                if let Some(cond) = combine_conditions(port_conditions(&route.matches, action)) {
                    rules.push(json!({
                        "conditions": cond,
                        "action": "block",
                        "overrides_dns_interception": true,
                    }));
                }
            }
            "protocol" => {
                if let Some(cond) = combine_conditions(protocol_conditions(&route.matches, action)) {
                    rules.push(json!({
                        "conditions": cond,
                        "action": "block",
                        "overrides_dns_interception": true,
                    }));
                }
            }
            "dns" | "" => {}
            "route" => {
                let Some(cond) = combine_conditions(domain_conditions(&route.matches, action, ctx)?)
                else {
                    continue;
                };
                let detour = match route.action_value.as_deref() {
                    Some(raw) => match parse_outbound_detour(raw, action) {
                        Some(d) => d,
                        None => {
                            error!(
                                "route rule (route) outbound is unsupported or invalid; blocking matched traffic (fail-closed)"
                            );
                            DetourTarget::Block
                        }
                    },
                    None => {
                        error!(
                            "route rule (route) missing action_value; blocking matched traffic (fail-closed)"
                        );
                        DetourTarget::Block
                    }
                };
                emit_detour_rule(
                    cond,
                    false,
                    detour,
                    &mut rules,
                    &mut outbounds,
                    &mut seen_tags,
                );
            }
            "route_ip" => {
                let Some(cond) = combine_conditions(ip_conditions(&route.matches, action, ctx)?) else {
                    continue;
                };
                let detour = match route.action_value.as_deref() {
                    Some(raw) => match parse_outbound_detour(raw, action) {
                        Some(d) => d,
                        None => {
                            error!(
                                "route rule (route_ip) outbound is unsupported or invalid; blocking matched traffic (fail-closed)"
                            );
                            DetourTarget::Block
                        }
                    },
                    None => {
                        error!(
                            "route rule (route_ip) missing action_value; blocking matched traffic (fail-closed)"
                        );
                        DetourTarget::Block
                    }
                };
                emit_detour_rule(
                    cond,
                    true,
                    detour,
                    &mut rules,
                    &mut outbounds,
                    &mut seen_tags,
                );
            }
            "default_out" => {
                let detour = match route.action_value.as_deref() {
                    Some(raw) => match parse_outbound_detour(raw, action) {
                        Some(d) => d,
                        None => {
                            error!(
                                "route rule (default_out) outbound is unsupported or invalid; blocking unmatched traffic (fail-closed)"
                            );
                            DetourTarget::Block
                        }
                    },
                    None => {
                        error!(
                            "route rule (default_out) missing action_value; blocking unmatched traffic (fail-closed)"
                        );
                        DetourTarget::Block
                    }
                };
                emit_detour_rule(
                    json!({"any_destination": true}),
                    false,
                    detour,
                    &mut rules,
                    &mut outbounds,
                    &mut seen_tags,
                );
            }
            other => {
                warn!("route action {other:?} is not supported; skipped");
            }
        }
    }

    rules.push(json!({
        "conditions": {"any_destination": true},
        "action": "allow",
        "client_chain": {"protocol": {"type": "direct"}},
    }));
    Ok((Value::Array(rules), outbounds))
}

fn register_client_group(
    base_tag: String,
    chains: Value,
    outbounds: &mut Vec<Value>,
    seen_tags: &mut std::collections::HashMap<String, Value>,
) -> String {
    if let Some(existing) = seen_tags.get(&base_tag) {
        if *existing == chains {
            return base_tag;
        }
        let mut idx = 2usize;
        loop {
            let candidate = format!("{base_tag}__{idx}");
            match seen_tags.get(&candidate) {
                Some(existing_cand) if *existing_cand == chains => return candidate,
                Some(_) => idx += 1,
                None => {
                    seen_tags.insert(candidate.clone(), chains.clone());
                    outbounds.push(json!({
                        "client_group": candidate,
                        "client_chains": chains,
                    }));
                    return candidate;
                }
            }
        }
    }
    seen_tags.insert(base_tag.clone(), chains.clone());
    outbounds.push(json!({
        "client_group": base_tag,
        "client_chains": chains,
    }));
    base_tag
}

fn emit_detour_rule(
    conditions: Value,
    no_resolve: bool,
    detour: DetourTarget,
    rules: &mut Vec<Value>,
    outbounds: &mut Vec<Value>,
    seen_tags: &mut std::collections::HashMap<String, Value>,
) {
    let mut rule = match detour {
        DetourTarget::Block => json!({
            "conditions": conditions,
            "action": "block",
            "overrides_dns_interception": true,
        }),
        DetourTarget::Direct {
            tag,
            override_address,
            bind_address,
        } => {
            let mut direct_chain = json!({"protocol": {"type": "direct"}});
            if let Some(ip) = bind_address {
                direct_chain["bind_address"] = json!(ip);
            }
            let client_chain = match tag {
                Some(t) if t != "direct" => {
                    let group_name = register_client_group(
                        t,
                        json!([direct_chain]),
                        outbounds,
                        seen_tags,
                    );
                    json!(group_name)
                }
                _ => direct_chain,
            };
            let mut r = json!({
                "conditions": conditions,
                "action": "allow",
                "client_chain": client_chain,
                "overrides_dns_interception": true,
            });
            if let Some(addr) = override_address {
                r["override_address"] = json!(addr);
            }
            r
        }
        DetourTarget::Client { tag, config } => {
            let client_chain = match tag {
                Some(mut t) => {
                    if t == "direct" {
                        t = "__detour_direct".to_string();
                    }
                    let group_name =
                        register_client_group(t, json!([config]), outbounds, seen_tags);
                    json!(group_name)
                }
                None => config,
            };
            json!({
                "conditions": conditions,
                "action": "allow",
                "client_chain": client_chain,
                "overrides_dns_interception": true,
            })
        }
    };
    if no_resolve {
        rule["no_resolve"] = json!(true);
    }
    rules.push(rule);
}

fn combine_conditions(mut conds: Vec<Value>) -> Option<Value> {
    match conds.len() {
        0 => None,
        1 => conds.pop(),
        _ => Some(json!({"any": conds})),
    }
}

fn build_dns_config(
    routes: &[crate::panel::Route],
    ctx: &BuildContext<'_>,
) -> Result<Option<Value>> {
    let mut default_servers: Vec<String> = Vec::new();
    let mut dns_routes: Vec<Value> = Vec::new();
    for route in routes {
        if route.action != "dns" {
            continue;
        }
        let Some(raw) = route.action_value.as_deref() else {
            warn!("route rule (dns) missing action_value; skipped");
            continue;
        };
        let Some(server_url) = normalize_dns_server(raw) else {
            warn!("route rule (dns) server {raw:?} is not supported; skipped");
            continue;
        };
        if route.matches.is_empty() {
            if !default_servers.contains(&server_url) {
                default_servers.push(server_url);
            }
        } else if let Some(cond) =
            combine_conditions(domain_conditions(&route.matches, "dns", ctx)?)
        {
            dns_routes.push(json!({
                "conditions": cond,
                "servers": [server_url],
                "skip_fallback": true,
            }));
        }
    }
    if default_servers.is_empty() && dns_routes.is_empty() {
        return Ok(None);
    }
    if default_servers.is_empty() {
        default_servers.push("system".to_string());
    }
    let mut cfg = json!({"servers": default_servers});
    if !dns_routes.is_empty() {
        cfg["routes"] = Value::Array(dns_routes);
    }
    Ok(Some(cfg))
}

fn normalize_dns_server(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if s.eq_ignore_ascii_case("localhost") || s.eq_ignore_ascii_case("system") {
        return Some("system".to_string());
    }
    let candidate = if let Some(rest) = s.strip_prefix("tcp+local://") {
        format!("tcp://{rest}")
    } else if let Some(rest) = s.strip_prefix("udp+local://") {
        format!("udp://{rest}")
    } else if let Some(rest) = s.strip_prefix("tls+local://") {
        format!("tls://{rest}")
    } else if let Some(rest) = s.strip_prefix("https+local://") {
        format!("https://{rest}")
    } else if let Some(rest) = s.strip_prefix("h3+local://") {
        format!("h3://{rest}")
    } else if let Some(rest) = s.strip_prefix("quic+local://") {
        format!("h3://{rest}")
    } else if s.contains("://") {
        s.to_string()
    } else if let Ok(addr) = s.parse::<std::net::SocketAddr>() {
        format!("udp://{addr}")
    } else if let Ok(ip) = s.parse::<std::net::IpAddr>() {
        if ip.is_ipv6() {
            format!("udp://[{ip}]")
        } else {
            format!("udp://{ip}")
        }
    } else {
        return None;
    };
    shoes::dns::ParsedDnsUrl::parse(&candidate)
        .ok()
        .map(|_| candidate)
}

fn format_host_port(address: &str, port: u16) -> String {
    let address = address.trim();
    if address.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{address}]:{port}")
    } else {
        format!("{address}:{port}")
    }
}

fn is_allowed_shoes_client_proxy(val: &Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    let Some(kind) = obj.get("type").and_then(Value::as_str) else {
        return false;
    };
    match kind.to_ascii_lowercase().as_str() {
        "direct" | "http" | "socks" | "socks5" | "shadowsocks" | "ss" | "vless" | "trojan"
        | "vmess" => true,
        "tls" | "reality" | "websocket" | "ws" | "xhttp" | "splithttp" => obj
            .get("protocol")
            .is_some_and(is_allowed_shoes_client_proxy),
        _ => false,
    }
}

fn extract_send_through(
    obj: &serde_json::Map<String, Value>,
    action: &str,
) -> std::result::Result<Option<String>, ()> {
    let Some(raw) = map_str(obj, &["sendThrough", "send_through", "bind_address"]) else {
        return Ok(None);
    };
    if raw.eq_ignore_ascii_case("origin") {
        return Ok(None);
    }
    match raw.parse::<std::net::IpAddr>() {
        Ok(ip) => Ok(Some(ip.to_string())),
        Err(_) => {
            error!("route rule ({action}) invalid sendThrough IP {raw:?}");
            Err(())
        }
    }
}

fn parse_outbound_detour(raw: &str, action: &str) -> Option<DetourTarget> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        warn!("route rule ({action}) has empty action_value; skipped");
        return None;
    }
    let mut value: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(e) => {
            warn!("route rule ({action}) invalid action_value JSON ({e}); skipped");
            return None;
        }
    };
    let Some(obj) = value.as_object_mut() else {
        warn!("route rule ({action}) action_value must be a JSON object; skipped");
        return None;
    };

    // Form A: shoes-native ClientConfig JSON (`{"address": ..., "protocol": {"type": ...}}`).
    if obj.get("protocol").is_some_and(|p| p.is_object()) {
        if !is_allowed_shoes_client_proxy(&obj["protocol"]) {
            warn!("route rule ({action}) shoes outbound protocol is not allowed; skipped");
            return None;
        }
        let tag = obj
            .remove("tag")
            .and_then(|v| v.as_str().map(str::trim).map(str::to_string))
            .filter(|s| !s.is_empty())
            .or_else(|| {
                obj.get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            });
        let is_plain_direct = obj
            .get("protocol")
            .and_then(|p| p.get("type"))
            .and_then(Value::as_str)
            .is_some_and(|t| t.eq_ignore_ascii_case("direct"))
            && obj.get("bind_interface").is_none()
            && obj.get("bind_address").is_none()
            && obj.get("send_through").is_none();
        if let Err(e) = serde_json::from_value::<shoes::config::ClientConfig>(value.clone()) {
            warn!("route rule ({action}) invalid shoes ClientConfig JSON ({e}); skipped");
            return None;
        }
        if is_plain_direct {
            return Some(DetourTarget::Direct {
                tag,
                override_address: None,
                bind_address: None,
            });
        }
        return Some(DetourTarget::Client { tag, config: value });
    }

    // Form B: Xray OutboundDetourConfig JSON (`{"tag": ..., "protocol": ..., "settings": ..., "streamSettings": ...}`).
    let tag = obj
        .get("tag")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let send_through = extract_send_through(obj, action).ok()?;
    let Some(proto) = obj.get("protocol").and_then(Value::as_str) else {
        warn!("route rule ({action}) outbound missing protocol; skipped");
        return None;
    };
    let settings = obj.get("settings").and_then(Value::as_object);
    let stream = obj
        .get("streamSettings")
        .or_else(|| obj.get("stream_settings"))
        .and_then(Value::as_object);

    match proto.to_ascii_lowercase().as_str() {
        "blackhole" | "block" => Some(DetourTarget::Block),
        "freedom" | "direct" => {
            let override_address = settings
                .and_then(|s| s.get("redirect"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            Some(DetourTarget::Direct {
                tag,
                override_address,
                bind_address: send_through,
            })
        }
        "socks" | "socks5" => {
            let server = extract_xray_server(settings, "servers")?;
            let (addr, port) = extract_addr_port(server, action, "socks")?;
            let (username, password) = extract_user_pass(server);
            let mut inner = json!({"type": "socks"});
            if let Some(u) = username {
                inner["username"] = json!(u);
            }
            if let Some(p) = password {
                inner["password"] = json!(p);
            }
            let wrapped = wrap_detour_stream(inner, stream, false, action)?;
            validate_detour_client(tag, format_host_port(&addr, port), wrapped, send_through, action)
        }
        "http" => {
            let server = extract_xray_server(settings, "servers")?;
            let (addr, port) = extract_addr_port(server, action, "http")?;
            let (username, password) = extract_user_pass(server);
            let mut inner = json!({"type": "http"});
            if let Some(u) = username {
                inner["username"] = json!(u);
            }
            if let Some(p) = password {
                inner["password"] = json!(p);
            }
            let wrapped = wrap_detour_stream(inner, stream, false, action)?;
            validate_detour_client(tag, format_host_port(&addr, port), wrapped, send_through, action)
        }
        "shadowsocks" | "ss" => {
            let server = extract_xray_server(settings, "servers")?;
            let (addr, port) = extract_addr_port(server, action, "shadowsocks")?;
            let Some(cipher) = map_str(server, &["method", "cipher"]) else {
                warn!("route rule ({action}) shadowsocks outbound missing method/cipher; skipped");
                return None;
            };
            let Some(password) = map_str(server, &["password"]) else {
                warn!("route rule ({action}) shadowsocks outbound missing password; skipped");
                return None;
            };
            let udp_enabled = server
                .get("uot")
                .and_then(Value::as_bool)
                .or_else(|| server.get("udp_enabled").and_then(Value::as_bool))
                .unwrap_or(true);
            let inner = json!({
                "type": "shadowsocks",
                "cipher": cipher,
                "password": password,
                "udp_enabled": udp_enabled,
            });
            let wrapped = wrap_detour_stream(inner, stream, false, action)?;
            validate_detour_client(tag, format_host_port(&addr, port), wrapped, send_through, action)
        }
        "trojan" => {
            let server = extract_xray_server(settings, "servers")?;
            let (addr, port) = extract_addr_port(server, action, "trojan")?;
            let Some(password) = map_str(server, &["password"]) else {
                warn!("route rule ({action}) trojan outbound missing password");
                return None;
            };
            let udp_enabled = server
                .get("udp_enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let inner = json!({
                "type": "trojan",
                "password": password,
                "udp_enabled": udp_enabled,
            });
            let wrapped = wrap_detour_stream(inner, stream, false, action)?;
            validate_detour_client(tag, format_host_port(&addr, port), wrapped, send_through, action)
        }
        "vmess" => {
            let server = extract_xray_server(settings, "vnext")
                .or_else(|| extract_xray_server(settings, "servers"))?;
            let (addr, port) = extract_addr_port(server, action, "vmess")?;
            let user = server
                .get("users")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_object)
                .unwrap_or(server);
            let Some(user_id) = map_str(user, &["id", "user_id"]) else {
                warn!("route rule ({action}) vmess outbound missing user id");
                return None;
            };
            let cipher = map_str(user, &["security", "cipher"]).unwrap_or("aes-128-gcm");
            if cipher.eq_ignore_ascii_case("none") || cipher.eq_ignore_ascii_case("zero") {
                warn!(
                    "route rule ({action}) vmess outbound uses cipher {cipher:?}; Xray-core v26+ removed VMess SecurityType_NONE (5) and will reject it — use \"aes-128-gcm\" or \"chacha20-poly1305\" for Xray v26+ upstreams (v2fly/tunnix/sing-box remain supported)"
                );
            }
            let udp_enabled = server
                .get("udp_enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let inner = json!({
                "type": "vmess",
                "user_id": user_id,
                "cipher": cipher,
                "udp_enabled": udp_enabled,
            });
            let wrapped = wrap_detour_stream(inner, stream, false, action)?;
            validate_detour_client(tag, format_host_port(&addr, port), wrapped, send_through, action)
        }
        "vless" => {
            let server = extract_xray_server(settings, "vnext")
                .or_else(|| extract_xray_server(settings, "servers"))?;
            let (addr, port) = extract_addr_port(server, action, "vless")?;
            let user = server
                .get("users")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_object)
                .unwrap_or(server);
            let Some(user_id) = map_str(user, &["id", "user_id"]) else {
                warn!("route rule ({action}) vless outbound missing user id; skipped");
                return None;
            };
            let encryption = map_str(user, &["encryption"])
                .filter(|e| !e.is_empty() && !e.eq_ignore_ascii_case("none"));
            let flow = map_str(user, &["flow"]);
            let vision = flow.is_some_and(|f| f.eq_ignore_ascii_case("xtls-rprx-vision"));
            let network = stream
                .and_then(|s| map_str(s, &["network"]))
                .unwrap_or("tcp")
                .to_ascii_lowercase();
            let security = stream
                .and_then(|s| map_str(s, &["security"]))
                .unwrap_or("none")
                .to_ascii_lowercase();
            let vision_on_tls = vision
                && matches!(network.as_str(), "tcp" | "raw" | "")
                && encryption.is_none()
                && matches!(security.as_str(), "tls" | "reality");
            let vision_on_vless = vision && encryption.is_some();

            let mut inner = json!({
                "type": "vless",
                "user_id": user_id,
                "udp_enabled": true,
            });
            if let Some(enc) = encryption {
                inner["encryption"] = json!(enc);
            }
            if vision_on_vless {
                inner["vision"] = json!(true);
            }
            let wrapped = wrap_detour_stream(inner, stream, vision_on_tls, action)?;
            validate_detour_client(tag, format_host_port(&addr, port), wrapped, send_through, action)
        }
        other => {
            error!(
                "route rule ({action}) outbound protocol {other:?} is not supported (hint: for WireGuard/WARP, use a local SOCKS5/HTTP proxy or kernel WireGuard + sendThrough)"
            );
            None
        }
    }
}

fn validate_detour_client(
    tag: Option<String>,
    address: String,
    protocol: Value,
    bind_address: Option<String>,
    action: &str,
) -> Option<DetourTarget> {
    let mut config = json!({
        "address": address,
        "protocol": protocol,
    });
    if let Some(ip) = bind_address {
        config["bind_address"] = json!(ip);
    }
    if let Err(e) = serde_json::from_value::<shoes::config::ClientConfig>(config.clone()) {
        error!("route rule ({action}) generated invalid ClientConfig ({e})");
        return None;
    }
    Some(DetourTarget::Client { tag, config })
}

fn extract_xray_server<'a>(
    settings: Option<&'a serde_json::Map<String, Value>>,
    list_key: &str,
) -> Option<&'a serde_json::Map<String, Value>> {
    let s = settings?;
    if let Some(arr) = s.get(list_key).and_then(Value::as_array) {
        return arr.first().and_then(Value::as_object);
    }
    if s.contains_key("address") {
        return Some(s);
    }
    None
}

fn extract_addr_port(
    server: &serde_json::Map<String, Value>,
    action: &str,
    proto: &str,
) -> Option<(String, u16)> {
    let Some(addr) = map_str(server, &["address"]) else {
        warn!("route rule ({action}) {proto} outbound missing address; skipped");
        return None;
    };
    let port_u64 = server
        .get("port")
        .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()));
    let Some(port) = port_u64.and_then(|p| u16::try_from(p).ok()).filter(|&p| p > 0) else {
        warn!("route rule ({action}) {proto} outbound missing valid port; skipped");
        return None;
    };
    Some((addr.to_string(), port))
}

fn extract_user_pass(server: &serde_json::Map<String, Value>) -> (Option<String>, Option<String>) {
    let user_obj = server
        .get("users")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(Value::as_object)
        .unwrap_or(server);
    let user = map_str(user_obj, &["user", "username"]).map(str::to_string);
    let pass = map_str(user_obj, &["pass", "password"]).map(str::to_string);
    (user, pass)
}

fn wrap_detour_stream(
    inner: Value,
    stream: Option<&serde_json::Map<String, Value>>,
    vision_on_tls: bool,
    action: &str,
) -> Option<Value> {
    let Some(stream) = stream else {
        return Some(inner);
    };
    let network = map_str(stream, &["network"])
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    let transported = match network.as_str() {
        "tcp" | "raw" | "" => inner,
        "ws" | "websocket" | "httpupgrade" => {
            let ws = stream
                .get("wsSettings")
                .or_else(|| stream.get("ws_settings"))
                .or_else(|| stream.get("httpupgradeSettings"))
                .or_else(|| stream.get("httpupgrade_settings"))
                .and_then(Value::as_object);
            let raw_path = ws
                .and_then(|m| map_str(m, &["path"]))
                .unwrap_or("/");
            let (path, early) = if network == "httpupgrade" {
                (raw_path.to_string(), None)
            } else {
                split_early_data(raw_path)
            };
            let mut headers = ws
                .and_then(|m| m.get("headers"))
                .map(string_map)
                .unwrap_or_default();
            if let Some(host) = ws.and_then(|m| map_str(m, &["host", "Host"]))
                && !headers.keys().any(|k| k.eq_ignore_ascii_case("host"))
            {
                headers.insert("Host".to_string(), json!(host));
            }
            let mut v = json!({
                "type": "websocket",
                "matching_path": path,
                "protocol": inner,
            });
            if network == "httpupgrade" {
                v["mode"] = json!("httpupgrade");
            }
            if !headers.is_empty() {
                v["matching_headers"] = Value::Object(headers);
            }
            if let Some(max) = early {
                v["max_early_data"] = json!(max);
                v["early_data_header_name"] = json!("sec-websocket-protocol");
            }
            v
        }
        "grpc" | "gun" => {
            let grpc = stream
                .get("grpcSettings")
                .or_else(|| stream.get("grpc_settings"))
                .and_then(Value::as_object);
            let service = grpc
                .and_then(|m| map_str(m, &["serviceName", "service_name"]))
                .unwrap_or("");
            let mut v = json!({
                "type": "websocket",
                "mode": "grpc",
                "matching_path": service,
                "protocol": inner,
            });
            if let Some(authority) = grpc.and_then(|m| map_str(m, &["authority"])) {
                v["matching_headers"] = json!({"Host": authority});
            }
            v
        }
        "xhttp" | "splithttp" => {
            let xh = stream
                .get("xhttpSettings")
                .or_else(|| stream.get("splithttpSettings"))
                .or_else(|| stream.get("xhttp_settings"))
                .and_then(Value::as_object);
            let extra = xh
                .and_then(|m| match m.get("extra") {
                    Some(Value::Object(obj)) => Some(obj.clone()),
                    Some(Value::String(s)) => {
                        serde_json::from_str::<serde_json::Map<String, Value>>(s).ok()
                    }
                    _ => None,
                })
                .unwrap_or_default();
            let path = xh
                .and_then(|m| map_str(m, &["path"]))
                .or_else(|| map_str(&extra, &["path"]))
                .unwrap_or("/");
            let mut v = json!({
                "type": "xhttp",
                "path": path,
                "protocol": inner,
            });
            if let Some(host) = xh
                .and_then(|m| map_str(m, &["host", "Host"]))
                .or_else(|| map_str(&extra, &["host", "Host"]))
            {
                v["host"] = json!(host);
            }
            if let Some(mode) = xh
                .and_then(|m| map_str(m, &["mode"]))
                .or_else(|| map_str(&extra, &["mode"]))
            {
                v["mode"] = json!(mode);
            }
            let mut headers = extra
                .get("headers")
                .map(string_map)
                .unwrap_or_default();
            if let Some(xh_headers) = xh.and_then(|m| m.get("headers")) {
                for (k, val) in string_map(xh_headers) {
                    headers.insert(k, val);
                }
            }
            if !headers.is_empty() {
                v["headers"] = Value::Object(headers);
            }
            for (dst, keys) in [
                ("http_version", &["httpVersion", "http_version"][..]),
                ("x_padding_bytes", &["xPaddingBytes", "x_padding_bytes"][..]),
                ("no_grpc_header", &["noGRPCHeader", "no_grpc_header"][..]),
                ("sc_max_each_post_bytes", &["scMaxEachPostBytes", "sc_max_each_post_bytes"][..]),
                ("sc_min_posts_interval_ms", &["scMinPostsIntervalMs", "sc_min_posts_interval_ms"][..]),
                ("download_idle_timeout_secs", &["downloadIdleTimeoutSecs", "download_idle_timeout_secs"][..]),
                ("packet_pipeline_depth", &["packetPipelineDepth", "packet_pipeline_depth"][..]),
                ("limits", &["limits"][..]),
                ("pool", &["pool"][..]),
            ] {
                if let Some(val) = keys
                    .iter()
                    .filter_map(|k| xh.and_then(|m| m.get(*k)).or_else(|| extra.get(*k)))
                    .find(|val| !val.is_null())
                {
                    if dst == "http_version"
                        && let Some(raw_ver) = val.as_str()
                    {
                        let lower = raw_ver.trim().to_ascii_lowercase();
                        if !lower.is_empty() {
                            let norm = match lower.as_str() {
                                "1" | "1.1" | "http/1.1" | "h1" => "h1",
                                "2" | "http/2" | "h2" => "h2",
                                "3" | "http/3" | "h3" => "h3",
                                "auto" => "auto",
                                other => other,
                            };
                            v[dst] = json!(norm);
                        }
                    } else if dst == "no_grpc_header" {
                        if let Some(b) = coerce_bool(val) {
                            v[dst] = b;
                        } else if !is_empty_string_value(val) {
                            v[dst] = val.clone();
                        }
                    } else if matches!(dst, "download_idle_timeout_secs" | "packet_pipeline_depth") {
                        if let Some(n) = coerce_u64(val) {
                            v[dst] = n;
                        } else if !is_empty_string_value(val) {
                            v[dst] = val.clone();
                        }
                    } else if dst == "sc_max_each_post_bytes" {
                        if let Some(n) = coerce_i64(val) {
                            v[dst] = n;
                        } else if !is_empty_string_value(val) {
                            v[dst] = val.clone();
                        }
                    } else if dst == "limits" {
                        v[dst] = coerce_xhttp_limits(val);
                    } else if dst == "pool" {
                        v[dst] = coerce_xhttp_pool(val);
                    } else if !is_empty_string_value(val) {
                        v[dst] = val.clone();
                    }
                }
            }
            v
        }
        other => {
            warn!("route rule ({action}) outbound stream network {other:?} is not supported; skipped");
            return None;
        }
    };

    let security = map_str(stream, &["security"])
        .unwrap_or("none")
        .to_ascii_lowercase();
    match security.as_str() {
        "none" | "" => Some(transported),
        "tls" => {
            let tls = stream
                .get("tlsSettings")
                .or_else(|| stream.get("tls_settings"))
                .and_then(Value::as_object);
            let allow_insecure = tls
                .map(|m| setting_bool(m, &["allowInsecure", "allow_insecure"]))
                .unwrap_or(false);
            let mut v = json!({
                "type": "tls",
                "verify": !allow_insecure,
                "protocol": transported,
            });
            if vision_on_tls {
                v["vision"] = json!(true);
            }
            if let Some(tls) = tls {
                if let Some(sni) = map_str(tls, &["serverName", "server_name"]) {
                    v["sni_hostname"] = json!(sni);
                }
                if let Some(alpn) = tls.get("alpn").or_else(|| tls.get("alpn_protocols")) {
                    let list = string_or_array(alpn);
                    if !list.is_empty() {
                        v["alpn_protocols"] = json!(list);
                    }
                }
            }
            if matches!(network.as_str(), "grpc" | "gun") && v.get("alpn_protocols").is_none() {
                v["alpn_protocols"] = json!(["h2"]);
            }
            Some(v)
        }
        "reality" => {
            let reality = stream
                .get("realitySettings")
                .or_else(|| stream.get("reality_settings"))
                .and_then(Value::as_object);
            let Some(reality) = reality else {
                warn!("route rule ({action}) REALITY outbound missing realitySettings; skipped");
                return None;
            };
            let Some(public_key) = map_str(reality, &["publicKey", "public_key", "password"]) else {
                warn!("route rule ({action}) REALITY outbound missing publicKey; skipped");
                return None;
            };
            let short_id = map_str(reality, &["shortId", "short_id"]).unwrap_or("");
            let mut v = json!({
                "type": "reality",
                "public_key": public_key,
                "short_id": short_id,
                "protocol": transported,
            });
            if vision_on_tls {
                v["vision"] = json!(true);
            }
            if let Some(sni) = map_str(reality, &["serverName", "server_name"]) {
                v["sni_hostname"] = json!(sni);
            }
            if let Some(pq) = map_str(reality, &["mldsa65Verify", "mldsa65_verify"]) {
                v["mldsa65_verify"] = json!(pq);
            }
            Some(v)
        }
        other => {
            warn!("route rule ({action}) outbound stream security {other:?} is not supported; skipped");
            None
        }
    }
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
        "/etc/v2node-rs",
        "/var/lib/v2node-rs",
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
/// Returns `Err` (fail-closed) when a geo rule's `.dat` file is missing, unreadable,
/// corrupt, or fails validation, so audit/geo-blocking rules never silently degrade to fail-open.
fn parse_geo_match(m: &str, is_geoip: bool, ctx: &BuildContext<'_>) -> Result<Option<Value>> {
    let (file, raw_tag) = if !is_geoip && let Some(rest) = m.strip_prefix("geosite:") {
        ("geosite.dat", rest)
    } else if is_geoip && let Some(rest) = m.strip_prefix("geoip:") {
        ("geoip.dat", rest)
    } else if let Some(rest) = m.strip_prefix("ext:") {
        let Some((file, tag)) = rest.split_once(':') else {
            bail!("invalid ext geo rule {m:?}: expected ext:<file>:<tag>");
        };
        if file.trim().is_empty() {
            bail!("invalid ext geo rule {m:?}: missing filename");
        }
        (file.trim(), tag)
    } else {
        return Ok(None);
    };

    let raw_tag = raw_tag.trim();
    let (negate, tag_spec) = if let Some(stripped) = raw_tag.strip_prefix('!') {
        (true, stripped)
    } else {
        (false, raw_tag)
    };
    if tag_spec.is_empty() {
        bail!("invalid geo rule {m:?}: missing tag");
    }

    let (code, attrs): (&str, Vec<&str>) = if is_geoip {
        if tag_spec.contains('@') {
            bail!("invalid geoip rule {m:?}: attributes are only supported on geosite");
        }
        (tag_spec, Vec::new())
    } else {
        let mut parts = tag_spec.split('@');
        let Some(code) = parts.next().map(str::trim) else {
            bail!("invalid geosite rule {m:?}: missing tag");
        };
        let attrs: Vec<&str> = parts.map(str::trim).filter(|a| !a.is_empty()).collect();
        (code, attrs)
    };
    if code.is_empty() {
        bail!("invalid geo rule {m:?}: empty code");
    }

    let path = resolve_geo_path(file, is_geoip, ctx);
    if !path.is_file() {
        bail!(
            "geo rule {m:?} requires {file} (not found at {} or standard asset paths); refusing fail-open",
            path.display()
        );
    }
    let mut src = json!({
        "path": path.display().to_string(),
        "format": if is_geoip { "geoip_dat" } else { "geosite_dat" },
        "code": code,
    });
    if !attrs.is_empty() {
        src["attributes"] = json!(attrs);
    }
    let expr = if negate { json!({"not": src}) } else { src };
    if !shoes::tunnix::is_valid_condition(&expr) {
        bail!(
            "geo rule {m:?} failed validation against {} (corrupt .dat or unknown tag {code:?}); refusing fail-open",
            path.display()
        );
    }
    Ok(Some(expr))
}

fn domain_conditions(
    matches: &[String],
    action: &str,
    ctx: &BuildContext<'_>,
) -> Result<Vec<Value>> {
    let mut lists: std::collections::BTreeMap<&'static str, Vec<Value>> = Default::default();
    let mut extra_conditions: Vec<Value> = Vec::new();
    for m in matches.iter().map(|m| m.trim()).filter(|m| !m.is_empty()) {
        let entry: Option<(&'static str, Value)> = if let Some(v) = m.strip_prefix("domain:") {
            Some(("domain_suffix", json!(v)))
        } else if let Some(v) = m.strip_prefix("full:") {
            Some(("domain", json!(v)))
        } else if let Some(v) = m.strip_prefix("keyword:") {
            Some(("domain_keyword", json!(v)))
        } else if let Some(v) = m.strip_prefix("regexp:") {
            Some(("domain_regex", json!(v)))
        } else if m.starts_with("geosite:") || m.starts_with("ext:") {
            if let Some(expr) = parse_geo_match(m, false, ctx)? {
                extra_conditions.push(expr);
            }
            continue;
        } else if m.contains(':') {
            None
        } else {
            // Xray treats a bare string as a substring match.
            Some(("domain_keyword", json!(m)))
        };
        match entry {
            Some((key, value)) => push_checked(&mut lists, key, value, action, m),
            None => warn!("route rule ({action}) match {m:?} is not supported; skipped"),
        }
    }
    let mut conditions: Vec<Value> = lists
        .into_iter()
        .map(|(key, values)| json!({ key: values }))
        .collect();
    conditions.extend(extra_conditions);
    Ok(conditions)
}

fn ip_conditions(
    matches: &[String],
    action: &str,
    ctx: &BuildContext<'_>,
) -> Result<Vec<Value>> {
    let mut lists: std::collections::BTreeMap<&'static str, Vec<Value>> = Default::default();
    let mut extra_conditions: Vec<Value> = Vec::new();
    for m in matches.iter().map(|m| m.trim()).filter(|m| !m.is_empty()) {
        if (m.starts_with("geoip:") || m.starts_with("ext:"))
            && m.parse::<std::net::Ipv6Addr>().is_err()
            && !m.contains('/')
        {
            if let Some(expr) = parse_geo_match(m, true, ctx)? {
                extra_conditions.push(expr);
            }
            continue;
        }
        let entry: Option<(&'static str, Value)> =
            if m.contains(':') && m.parse::<std::net::Ipv6Addr>().is_err() && !m.contains('/') {
                None
            } else if let Ok(ip) = m.parse::<std::net::IpAddr>() {
                let bits = if ip.is_ipv4() { 32 } else { 128 };
                Some(("ip_cidr", json!(format!("{ip}/{bits}"))))
            } else {
                Some(("ip_cidr", json!(m)))
            };
        match entry {
            Some((key, value)) => push_checked(&mut lists, key, value, action, m),
            None => warn!("route rule ({action}) match {m:?} is not supported; skipped"),
        }
    }
    let mut conditions: Vec<Value> = lists
        .into_iter()
        .map(|(key, values)| json!({ key: values }))
        .collect();
    conditions.extend(extra_conditions);
    Ok(conditions)
}

fn port_conditions(matches: &[String], action: &str) -> Vec<Value> {
    let mut lists: std::collections::BTreeMap<&'static str, Vec<Value>> = Default::default();
    for m in matches.iter().map(|m| m.trim()).filter(|m| !m.is_empty()) {
        for part in m.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            match part.parse::<u16>() {
                Ok(port) if port > 0 => lists
                    .entry("destination_port")
                    .or_default()
                    .push(json!(port)),
                Ok(_) => warn!("route rule ({action}) match {part:?} is not valid; skipped"),
                Err(_) => push_checked(
                    &mut lists,
                    "destination_port_range",
                    json!(part.replace('-', ":")),
                    action,
                    part,
                ),
            }
        }
    }
    lists
        .into_iter()
        .map(|(key, values)| json!({ key: values }))
        .collect()
}

fn protocol_conditions(matches: &[String], action: &str) -> Vec<Value> {
    let mut protos: Vec<Value> = Vec::new();
    for m in matches.iter().map(|m| m.trim()).filter(|m| !m.is_empty()) {
        let normalized = m.to_ascii_lowercase();
        match normalized.as_str() {
            "http" | "tls" | "quic" | "bittorrent" | "stun" | "dtls" => {
                let val = json!(normalized);
                if !protos.contains(&val) {
                    protos.push(val);
                }
            }
            _ => warn!("route rule ({action}) match {m:?} is not supported; skipped"),
        }
    }
    if protos.is_empty() {
        Vec::new()
    } else {
        vec![json!({"protocol": protos})]
    }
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
            node_id: None,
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
        let socks_out = json!({
            "tag": "ai",
            "protocol": "socks",
            "settings": {"servers": [{"address": "198.51.100.10", "port": 1080}]}
        })
        .to_string();
        let info = node(json!({"protocol": "vless", "server_port": 8443, "tls": 0,
        "network": "tcp",
        "routes": [
            {"id": 1, "action": "protocol", "match": ["quic", "bittorrent", "http", "tls", "unknown_proto"]},
            {"id": 2, "action": "route", "match": ["domain:gemini.google.com"], "action_value": socks_out},
            {"id": 3, "action": "block", "match": ["domain:ads.example.com", "full:x.example",
             "keyword:tracker", "regexp:^bad\\.", "regexp:(",
             "*.wild.example", "doubleclick", " "]},
            {"id": 4, "action": "block_ip", "match": ["10.1.0.0/16", "1.2.3.4", "2001:db8::1", "1.2.3.0/abc"]},
            {"id": 5, "action": "block_port", "match": ["25,465", "6881-6889", "x"]},
            {"id": 6, "action": "route", "match": ["domain:bad.example"], "action_value": "{\"tag\":\"wg\",\"protocol\":\"wireguard\"}"},
            {"id": 7, "action": "default_out", "match": [], "action_value": "{bad json"},
            {"id": 8, "action": "dns", "match": ["example.com"], "action_value": "1.1.1.1"},
        ]}));
        let (r, outbounds) = rules_and_outbounds(&info, &ctx(&std::env::temp_dir())).unwrap();
        let arr = r.as_array().unwrap();
        // Rule 0: BLOCKED_RANGES; Rule 1: protocol; Rule 2: route(ai); Rule 3: block; Rule 4: block_ip;
        // Rule 5: block_port; Rule 6: fail-closed block for unsupported wireguard;
        // Rule 7: fail-closed block for invalid default_out JSON; Rule 8: fallback direct.
        assert_eq!(arr.len(), 9);
        assert_eq!(
            arr[1]["conditions"],
            json!({"protocol": ["quic", "bittorrent", "http", "tls"]})
        );
        assert_eq!(arr[1]["action"], "block");
        assert_eq!(arr[1]["overrides_dns_interception"], true);

        assert_eq!(arr[2]["conditions"], json!({"domain_suffix": ["gemini.google.com"]}));
        assert_eq!(arr[2]["action"], "allow");
        assert_eq!(arr[2]["client_chain"], "ai");
        assert_eq!(arr[2]["overrides_dns_interception"], true);

        assert_eq!(
            arr[3]["conditions"]["any"],
            json!([
                {"domain": ["x.example"]},
                {"domain_keyword": ["tracker", "*.wild.example", "doubleclick"]},
                {"domain_regex": ["^bad\\."]},
                {"domain_suffix": ["ads.example.com"]},
            ])
        );
        assert_eq!(arr[3]["action"], "block");
        assert_eq!(
            arr[4]["conditions"],
            json!({"ip_cidr": ["10.1.0.0/16", "1.2.3.4/32", "2001:db8::1/128"]})
        );
        assert_eq!(arr[4]["no_resolve"], true);
        assert_eq!(
            arr[5]["conditions"]["any"],
            json!([
                {"destination_port": [25, 465]},
                {"destination_port_range": ["6881:6889"]},
            ])
        );
        assert_eq!(arr[6]["conditions"], json!({"domain_suffix": ["bad.example"]}));
        assert_eq!(arr[6]["action"], "block");
        assert_eq!(arr[7]["conditions"], json!({"any_destination": true}));
        assert_eq!(arr[7]["action"], "block");
        assert_eq!(arr[8]["conditions"], json!({"any_destination": true}));
        assert_eq!(arr[8]["action"], "allow");
        assert!(arr[8].get("overrides_dns_interception").is_none());

        assert_eq!(outbounds.len(), 1);
        assert_eq!(outbounds[0]["client_group"], "ai");

        let dir = std::env::temp_dir().join(format!("tunnix-routes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ctx = BuildContext {
            placeholder: "11111111-1111-4111-8111-111111111111",
            ..ctx(&dir)
        };
        let servers = build_servers(&info, &ctx).unwrap();
        assert_eq!(servers[0]["sniff"], true);
        assert_eq!(servers[0]["route_only"], true);
        assert_eq!(servers[0]["dns"]["servers"], json!(["system"]));
        assert_eq!(servers[0]["dns"]["routes"][0]["servers"], json!(["udp://1.1.1.1"]));
        assert_eq!(servers[0]["dns"]["routes"][0]["skip_fallback"], true);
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
        let (r, outbounds) = rules_and_outbounds(&info, &ctx(&std::env::temp_dir())).unwrap();
        assert!(outbounds.is_empty());
        assert_eq!(r.as_array().unwrap().len(), 2); // BLOCKED_RANGES + fallback direct
        assert!(build_dns_config(&info.routes, &ctx(&std::env::temp_dir())).unwrap().is_none());
    }

    fn ctx(dir: &Path) -> BuildContext<'_> {
        BuildContext {
            tag: "node-t",
            node_id: None,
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
            node_id: None,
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
            node_id: None,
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
        encode_varint(2 << 3, &mut attr);
        encode_varint(1, &mut attr);

        let mut dom = Vec::new();
        encode_varint(1 << 3, &mut dom);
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
        encode_varint(2 << 3, &mut cidr);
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
            node_id: None,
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
        assert_eq!(block_any.len(), 2);
        assert_eq!(block_any[0]["format"], "geosite_dat");
        assert_eq!(block_any[0]["code"], "ads");
        assert_eq!(block_any[0]["attributes"], json!(["cn"]));
        assert_eq!(block_any[1]["format"], "geosite_dat");
        let block_ip = &servers[0]["rules"][2];
        assert_eq!(block_ip["no_resolve"], true);
        assert_eq!(block_ip["conditions"]["format"], "geoip_dat");
        assert_eq!(block_ip["conditions"]["code"], "cn");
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

    #[test]
    fn m4_all_eight_route_actions_outbounds_and_dns_routes() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = ctx(dir.path());
        ctx.placeholder = "550e8400-e29b-41d4-a716-446655440000";
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let vless_reality_vision = json!({
            "tag": "proxy-vless",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "198.51.100.1",
                    "port": 443,
                    "users": [{"id": "550e8400-e29b-41d4-a716-446655440000", "flow": "xtls-rprx-vision"}]
                }]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "publicKey": "k7vB4a1I9dO4R2pZ0H_V6dZ2xX3cE5sM8uI9nL2jM1U",
                    "shortId": "ab",
                    "serverName": "www.apple.com"
                }
            }
        });
        let vless_ws_tls = json!({
            "tag": "proxy-vless-ws",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "198.51.100.2",
                    "port": 443,
                    "users": [{"id": "550e8400-e29b-41d4-a716-446655440000"}]
                }]
            },
            "streamSettings": {
                "network": "ws",
                "security": "tls",
                "wsSettings": {"path": "/ws?ed=2048", "headers": {"Host": "ws.example.com"}},
                "tlsSettings": {"serverName": "ws.example.com", "allowInsecure": true, "alpn": ["http/1.1"]}
            }
        });
        let ss_2022 = json!({
            "tag": "proxy-ss22",
            "protocol": "shadowsocks",
            "settings": {
                "servers": [{
                    "address": "198.51.100.3",
                    "port": 8388,
                    "method": "2022-blake3-aes-128-gcm",
                    "password": "AAAAAAAAAAAAAAAAAAAAAA==",
                    "uot": true
                }]
            }
        });
        let http_out = json!({
            "tag": "proxy-http",
            "protocol": "http",
            "settings": {"servers": [{"address": "198.51.100.4", "port": 8080, "users": [{"user": "u", "pass": "p"}]}]}
        });
        let socks_out = json!({
            "tag": "proxy-socks",
            "protocol": "socks",
            "settings": {"servers": [{"address": "198.51.100.5", "port": 1080, "users": [{"user": "su", "pass": "sp"}]}]}
        });
        let shoes_native_xhttp = json!({
            "tag": "proxy-shoes-xhttp",
            "address": "198.51.100.6:443",
            "protocol": {
                "type": "tls",
                "sni_hostname": "x.example.com",
                "protocol": {
                    "type": "xhttp",
                    "path": "/xh",
                    "host": "x.example.com",
                    "protocol": {
                        "type": "vless",
                        "user_id": "550e8400-e29b-41d4-a716-446655440000"
                    }
                }
            }
        });
        let freedom_out = json!({"tag": "direct-out", "protocol": "freedom"});
        let blackhole_out = json!({"tag": "bh", "protocol": "blackhole"});

        let info = node(json!({
            "protocol": "vless",
            "server_port": 8443,
            "tls": 0,
            "network": "tcp",
            "routes": [
                {"id": 1, "action": "block", "match": ["domain:ads.example"]},
                {"id": 2, "action": "block_ip", "match": ["192.0.2.0/24"]},
                {"id": 3, "action": "block_port", "match": ["53", "25,465"]},
                {"id": 4, "action": "protocol", "match": ["http", "tls", "quic", "bittorrent"]},
                {"id": 5, "action": "dns", "match": ["domain:cn.example"], "action_value": "223.5.5.5"},
                {"id": 6, "action": "dns", "match": [], "action_value": "localhost"},
                {"id": 7, "action": "route", "match": ["domain:vless.example"], "action_value": vless_reality_vision.to_string()},
                {"id": 8, "action": "route", "match": ["full:ws.example"], "action_value": vless_ws_tls.to_string()},
                {"id": 9, "action": "route", "match": ["keyword:ss22"], "action_value": ss_2022.to_string()},
                {"id": 10, "action": "route", "match": ["regexp:^http\\."], "action_value": http_out.to_string()},
                {"id": 11, "action": "route", "match": ["domain:xhttp.example"], "action_value": shoes_native_xhttp.to_string()},
                {"id": 12, "action": "route_ip", "match": ["203.0.113.0/24"], "action_value": socks_out.to_string()},
                {"id": 13, "action": "route", "match": ["domain:bh.example"], "action_value": blackhole_out.to_string()},
                {"id": 14, "action": "route", "match": ["domain:bypass.example"], "action_value": freedom_out.to_string()},
                {"id": 15, "action": "route", "match": ["domain:skip1.example"], "action_value": "{\"tag\":\"vm\",\"protocol\":\"vmess\"}"},
                {"id": 16, "action": "route", "match": ["domain:skip2.example"], "action_value": "{\"tag\":\"tr\",\"protocol\":\"trojan\"}"},
                {"id": 17, "action": "route", "match": ["domain:skip3.example"], "action_value": "{\"tag\":\"wg\",\"protocol\":\"wireguard\"}"},
                {"id": 18, "action": "route", "match": ["domain:skip4.example"], "action_value": "{\"address\":\"1.2.3.4:443\",\"protocol\":{\"type\":\"trojan\",\"password\":\"x\"}}"},
                {"id": 19, "action": "default_out", "match": [], "action_value": socks_out.to_string()}
            ]
        }));

        let servers = build_servers(&info, &ctx).unwrap();
        let srv = &servers[0];
        assert_eq!(srv["sniff"], true);
        assert_eq!(srv["route_only"], true);
        assert_eq!(srv["dns"]["servers"], json!(["system"]));
        assert_eq!(
            srv["dns"]["routes"][0],
            json!({
                "conditions": {"domain_suffix": ["cn.example"]},
                "servers": ["udp://223.5.5.5"],
                "skip_fallback": true,
            })
        );

        let rules = srv["rules"].as_array().unwrap();
        // BLOCKED_RANGES + 13 valid rules + 3 fail-closed blocks (incomplete vm/tr + unsupported wg)
        // + 1 allowed Form A trojan (#18) + fallback direct = 19
        assert_eq!(rules.len(), 19);
        assert_eq!(rules[1]["action"], "block");
        assert_eq!(rules[1]["overrides_dns_interception"], true);
        assert_eq!(rules[2]["no_resolve"], true);
        assert_eq!(rules[3]["conditions"], json!({"destination_port": [53, 25, 465]}));
        assert_eq!(rules[4]["conditions"], json!({"protocol": ["http", "tls", "quic", "bittorrent"]}));
        assert_eq!(rules[5]["client_chain"], "proxy-vless");
        assert_eq!(rules[6]["client_chain"], "proxy-vless-ws");
        assert_eq!(rules[7]["client_chain"], "proxy-ss22");
        assert_eq!(rules[8]["client_chain"], "proxy-http");
        assert_eq!(rules[9]["client_chain"], "proxy-shoes-xhttp");
        assert_eq!(rules[10]["client_chain"], "proxy-socks");
        assert_eq!(rules[10]["no_resolve"], true);
        assert_eq!(rules[11]["action"], "block"); // blackhole
        assert_eq!(rules[12]["client_chain"], "direct-out"); // freedom
        assert_eq!(rules[13]["action"], "block"); // fail-closed incomplete vmess
        assert_eq!(rules[14]["action"], "block"); // fail-closed incomplete trojan
        assert_eq!(rules[15]["action"], "block"); // fail-closed unsupported wireguard
        assert_eq!(rules[16]["action"], "allow"); // valid Form A trojan
        assert_eq!(rules[16]["client_chain"]["protocol"]["type"], "trojan");
        assert_eq!(rules[17]["conditions"], json!({"any_destination": true})); // default_out -> proxy-socks
        assert_eq!(rules[17]["client_chain"], "proxy-socks");
        assert_eq!(rules[17]["overrides_dns_interception"], true);

        // proxy-socks was referenced by both route_ip (#12) and default_out (#19) -> deduplicated to 1 client_group!
        let sock_groups = servers
            .iter()
            .filter(|v| v.get("client_group").and_then(Value::as_str) == Some("proxy-socks"))
            .count();
        assert_eq!(sock_groups, 1);

        let path = dir.path().join("m4_full.json");
        std::fs::write(&path, serde_json::to_string(&servers).unwrap()).unwrap();
        rt.block_on(shoes::tunnix::check_config(vec![
            path.to_string_lossy().into_owned(),
        ]))
        .unwrap();
    }

    #[test]
    fn m4_intra_node_colliding_tags_dns_schemes_and_xhttp_extra() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = ctx(dir.path());
        ctx.placeholder = "550e8400-e29b-41d4-a716-446655440000";
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        assert_eq!(
            normalize_dns_server("tls+local://1.1.1.1").as_deref(),
            Some("tls://1.1.1.1")
        );
        assert_eq!(
            normalize_dns_server("quic+local://dns.adguard-dns.com/dns-query").as_deref(),
            Some("h3://dns.adguard-dns.com/dns-query")
        );

        let proxy_a = json!({
            "tag": "shared-tag",
            "protocol": "socks",
            "settings": {"servers": [{"address": "198.51.100.1", "port": 1080}]}
        });
        let proxy_b_diff = json!({
            "tag": "shared-tag",
            "protocol": "socks",
            "settings": {"servers": [{"address": "198.51.100.2", "port": 1080}]}
        });
        let xhttp_extra_out = json!({
            "tag": "xh-extra",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "198.51.100.9",
                    "port": 443,
                    "users": [{"id": "550e8400-e29b-41d4-a716-446655440000"}]
                }]
            },
            "streamSettings": {
                "network": "xhttp",
                "security": "tls",
                "tlsSettings": {"serverName": "xh.example.com"},
                "xhttpSettings": {
                    "path": "/xh",
                    "mode": "stream-one",
                    "extra": {
                        "httpVersion": "2",
                        "xPaddingBytes": "100-200",
                        "noGRPCHeader": true,
                        "packetPipelineDepth": 16,
                        "headers": {"X-Custom": "1"}
                    }
                }
            }
        });

        let info = node(json!({
            "protocol": "vless",
            "server_port": 8444,
            "tls": 0,
            "network": "tcp",
            "routes": [
                {"id": 1, "action": "dns", "match": ["domain:dot.example"], "action_value": "tls+local://1.1.1.1"},
                {"id": 2, "action": "dns", "match": ["domain:doq.example"], "action_value": "quic+local://dns.adguard-dns.com/dns-query"},
                {"id": 3, "action": "route", "match": ["domain:a1.example"], "action_value": proxy_a.to_string()},
                {"id": 4, "action": "route", "match": ["domain:a2.example"], "action_value": proxy_a.to_string()},
                {"id": 5, "action": "route", "match": ["domain:b.example"], "action_value": proxy_b_diff.to_string()},
                {"id": 6, "action": "route", "match": ["domain:xh.example"], "action_value": xhttp_extra_out.to_string()}
            ]
        }));

        let servers = build_servers(&info, &ctx).unwrap();
        let rules = servers[0]["rules"].as_array().unwrap();
        // BLOCKED_RANGES + 4 route rules + fallback direct = 6
        assert_eq!(rules.len(), 6);
        assert_eq!(rules[1]["client_chain"], "shared-tag");
        assert_eq!(rules[2]["client_chain"], "shared-tag");
        assert_eq!(rules[3]["client_chain"], "shared-tag__2");
        assert_eq!(rules[4]["client_chain"], "xh-extra");

        let groups: Vec<&Value> = servers
            .iter()
            .filter(|v| v.get("client_group").is_some())
            .collect();
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[0]["client_group"], "shared-tag");
        assert_eq!(groups[1]["client_group"], "shared-tag__2");
        assert_eq!(groups[2]["client_group"], "xh-extra");
        assert_eq!(groups[2]["client_chains"][0]["protocol"]["protocol"]["http_version"], "h2");
        assert_eq!(groups[2]["client_chains"][0]["protocol"]["protocol"]["packet_pipeline_depth"], 16);
        assert_eq!(groups[2]["client_chains"][0]["protocol"]["protocol"]["x_padding_bytes"], "100-200");
        assert_eq!(groups[2]["client_chains"][0]["protocol"]["protocol"]["no_grpc_header"], true);
        assert_eq!(groups[2]["client_chains"][0]["protocol"]["protocol"]["headers"]["X-Custom"], "1");

        let path = dir.path().join("m4_intra.json");
        std::fs::write(&path, serde_json::to_string(&servers).unwrap()).unwrap();
        rt.block_on(shoes::tunnix::check_config(vec![
            path.to_string_lossy().into_owned(),
        ]))
        .unwrap();
    }

    #[test]
    fn bind_address_validates_ip_literals_and_rejects_hostnames() {
        assert_eq!(bind_address("", 443).unwrap(), "0.0.0.0:443");
        assert_eq!(bind_address("  127.0.0.1 ", 8443).unwrap(), "127.0.0.1:8443");
        assert_eq!(bind_address("::", 443).unwrap(), "[::]:443");
        assert_eq!(bind_address("[2001:db8::1]", 443).unwrap(), "[2001:db8::1]:443");
        assert_eq!(bind_address("fe80::1%2", 443).unwrap(), "[fe80::1%2]:443");
        assert_eq!(bind_address("[fe80::1%2]", 443).unwrap(), "[fe80::1%2]:443");
        assert!(bind_address("not-a-valid-ip", 443).is_err());
        assert!(bind_address("example.com", 443).is_err());
        assert!(bind_address("[", 443).is_err());
        assert!(bind_address("]", 443).is_err());
        assert!(bind_address("[]", 443).is_err());
    }

    #[test]
    fn m_t2_xhttp_string_coercion_tuic_fallback_and_reality_ipv6_dest() {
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

        // 1. xhttp inbound & outbound stringified booleans/integers in extra
        let xhttp_out = json!({
            "tag": "xh-str-out",
            "protocol": "vless",
            "settings": {"vnext": [{"address": "198.51.100.10", "port": 443, "users": [{"id": "550e8400-e29b-41d4-a716-446655440000"}]}]},
            "streamSettings": {
                "network": "xhttp",
                "security": "tls",
                "xhttpSettings": {
                    "path": "/out",
                    "extra": {
                        "noGRPCHeader": "1",
                        "scMaxEachPostBytes": "512000",
                        "downloadIdleTimeoutSecs": "120",
                        "packetPipelineDepth": "8",
                        "pool": {"max_connections": "4", "h2_receive_admission": "TRUE"}
                    }
                }
            }
        })
        .to_string();
        let xhttp_node = node(json!({
            "protocol": "vless",
            "server_port": 8443,
            "tls": 1,
            "network": "xhttp",
            "tls_settings": {"server_name": "xstr.example.com"},
            "network_settings": {
                "path": "/in",
                "mode": "stream-up",
                "extra": {
                    "xPaddingObfsMode": "TRUE",
                    "noGRPCHeader": "1",
                    "noSSEHeader": "false",
                    "scMaxBufferedPosts": "20",
                    "scMaxEachPostBytes": "1000000",
                    "serverMaxHeaderBytes": "16384",
                    "xmux": {"maxConnections": "0", "cMaxReuseTimes": "5", "hKeepAlivePeriod": "15"},
                    "downloadSettings": {"address": "dl.example.com", "port": "8443"}
                }
            },
            "routes": [{"id": 1, "action": "route", "match": ["domain:out.example.com"], "action_value": xhttp_out}]
        }));
        let servers = build_servers(&xhttp_node, &ctx).unwrap();
        let xcfg = &servers[0]["protocol"]["default_tls_target"]["protocol"];
        assert_eq!(xcfg["x_padding_obfs_mode"], true);
        assert_eq!(xcfg["no_grpc_header"], true);
        assert_eq!(xcfg["no_sse_header"], false);
        assert_eq!(xcfg["sc_max_buffered_posts"], 20);
        assert_eq!(xcfg["sc_max_each_post_bytes"], 1000000);
        assert_eq!(xcfg["server_max_header_bytes"], 16384);
        assert_eq!(xcfg["xmux"]["maxConnections"], 0);
        assert_eq!(xcfg["xmux"]["cMaxReuseTimes"], 5);
        assert_eq!(xcfg["xmux"]["hKeepAlivePeriod"], 15);
        assert_eq!(xcfg["download_settings"]["port"], 8443);

        let out_xh = &servers[1]["client_chains"][0]["protocol"]["protocol"];
        assert_eq!(out_xh["no_grpc_header"], true);
        assert_eq!(out_xh["sc_max_each_post_bytes"], 512000);
        assert_eq!(out_xh["download_idle_timeout_secs"], 120);
        assert_eq!(out_xh["packet_pipeline_depth"], 8);
        assert_eq!(out_xh["pool"]["max_connections"], 4);
        assert_eq!(out_xh["pool"]["h2_receive_admission"], true);
        validate_cfg("xhttp_coerced", &servers);

        // 2. TUIC congestion_control normalization and unknown fallback
        for (raw, expected) in [
            ("BBR", Some("bbr")),
            ("Cubic", Some("cubic")),
            ("NewReno", Some("new_reno")),
            ("new_reno", Some("new_reno")),
            ("unknown_cc_algo", None),
        ] {
            let tuic_node = node(json!({
                "protocol": "tuic",
                "server_port": 9443,
                "congestion_control": raw,
                "tls_settings": {"server_name": "tuic.example.com"}
            }));
            let built = build_servers(&tuic_node, &ctx).unwrap();
            assert_eq!(built[0]["protocol"].get("congestion_control").and_then(Value::as_str), expected);
            validate_cfg(&format!("tuic_{raw}"), &built);
        }

        // 3. REALITY IPv6 dest formatting (unbracketed, bracketed, bracketed+port)
        for (raw_dest, port_opt, expected) in [
            ("::1", None, "[::1]:443"),
            ("2001:db8::", Some(8443), "[2001:db8::]:8443"),
            ("[::1]", Some(8443), "[::1]:8443"),
            ("[2001:db8::1]:9443", Some(443), "[2001:db8::1]:9443"),
            ("127.0.0.1:7443", Some(443), "127.0.0.1:7443"),
            ("127.0.0.1", Some(7443), "127.0.0.1:7443"),
        ] {
            let mut tls_settings = json!({
                "server_names": ["r.example.com"],
                "dest": raw_dest,
                "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                "short_id": "ab"
            });
            if let Some(p) = port_opt {
                tls_settings["server_port"] = json!(p);
            }
            let r_node = node(json!({
                "protocol": "vless",
                "server_port": 443,
                "tls": 2,
                "network": "tcp",
                "tls_settings": tls_settings
            }));
            let built = build_servers(&r_node, &ctx).unwrap();
            assert_eq!(
                built[0]["protocol"]["reality_targets"]["r.example.com"]["dest"],
                expected
            );
            validate_cfg("reality_dest", &built);
        }
    }

    #[test]
    fn ws_and_httpupgrade_forward_non_host_matching_headers() {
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
        for net in ["ws", "httpupgrade"] {
            let n = node(json!({
                "protocol": "vmess",
                "server_port": 8450,
                "tls": 0,
                "network": net,
                "network_settings": {
                    "path": "/ws4",
                    "headers": {
                        "Host": "ws4.example.com",
                        "X-Edge": "t3",
                        "X-Custom": "val"
                    }
                }
            }));
            let built = build_servers(&n, &ctx).unwrap();
            let target = &built[0]["protocol"]["targets"][0];
            assert_eq!(target["matching_path"], "/ws4");
            assert_eq!(target["matching_host"], "ws4.example.com");
            let headers = target["matching_headers"].as_object().unwrap();
            assert!(!headers.contains_key("Host"));
            assert!(!headers.contains_key("host"));
            assert_eq!(headers.get("X-Edge").and_then(Value::as_str), Some("t3"));
            assert_eq!(headers.get("X-Custom").and_then(Value::as_str), Some("val"));
            validate_cfg(&format!("ws_headers_{net}"), &built);
        }

        let host_only = node(json!({
            "protocol": "vmess",
            "server_port": 8451,
            "tls": 0,
            "network": "ws",
            "network_settings": {
                "path": "/ws-host-only",
                "headers": {
                    "host": "only.example.com"
                }
            }
        }));
        let built_host_only = build_servers(&host_only, &ctx).unwrap();
        let target_host_only = &built_host_only[0]["protocol"]["targets"][0];
        assert_eq!(target_host_only["matching_host"], "only.example.com");
        assert!(target_host_only.get("matching_headers").is_none());
        validate_cfg("ws_host_only", &built_host_only);
    }

    #[test]
    fn ws_and_httpupgrade_header_case_normalization_and_validation() {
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

        for (net, host_key, host_val) in [
            ("ws", "HOST", "expected.probe.test"),
            ("httpupgrade", "hOsT", "  mixed.probe.test  "),
        ] {
            let n = node(json!({
                "protocol": "vmess",
                "server_port": 8452,
                "tls": 0,
                "network": net,
                "network_settings": {
                    "path": "/ws",
                    "headers": {
                        host_key: host_val,
                        "X-Space": "  val  ",
                        "X-Empty": ""
                    }
                }
            }));
            let built = build_servers(&n, &ctx).unwrap();
            let target = &built[0]["protocol"]["targets"][0];
            assert_eq!(target["matching_host"], host_val.trim());
            let headers = target["matching_headers"].as_object().unwrap();
            assert!(!headers.keys().any(|k| k.eq_ignore_ascii_case("host")));
            assert_eq!(headers.get("X-Space").and_then(Value::as_str), Some("val"));
            assert_eq!(headers.get("X-Empty").and_then(Value::as_str), Some(""));
            validate_cfg(&format!("ws_norm_{net}"), &built);
        }

        for bad_headers in [
            json!({"x-edge": "v1", "X-Edge": "v2"}),
            json!({"Host": "a.test", "HOST": "b.test"}),
            json!({"": "v"}),
            json!({"   ": "v"}),
        ] {
            for net in ["ws", "httpupgrade"] {
                let n = node(json!({
                    "protocol": "vmess",
                    "server_port": 8453,
                    "tls": 0,
                    "network": net,
                    "network_settings": {
                        "path": "/ws",
                        "headers": bad_headers
                    }
                }));
                assert!(
                    build_servers(&n, &ctx).is_err(),
                    "expected error for {net} with headers {bad_headers}"
                );
            }
        }
    }

    #[test]
    fn http2_and_tcp_http_obfs_and_xhttp_header_validation() {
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

        // Valid H2 headers (including HOST extraction, space trimming, explicit empty value)
        let h2_ok = node(json!({
            "protocol": "vmess",
            "server_port": 8460,
            "tls": 0,
            "network": "http",
            "network_settings": {
                "path": "/h2",
                "headers": {
                    "HOST": "h2.probe.test",
                    "X-Resp": "  rval  ",
                    "X-Empty": ""
                }
            }
        }));
        let h2_built = build_servers(&h2_ok, &ctx).unwrap();
        assert_eq!(h2_built[0]["protocol"]["hosts"], json!(["h2.probe.test"]));
        assert_eq!(h2_built[0]["protocol"]["headers"]["X-Resp"], "rval");
        assert_eq!(h2_built[0]["protocol"]["headers"]["X-Empty"], "");
        validate_cfg("h2_headers_ok", &h2_built);

        // Valid tcp_http_obfs response headers
        let obfs_ok = node(json!({
            "protocol": "vmess",
            "server_port": 8461,
            "tls": 0,
            "network": "tcp",
            "network_settings": {
                "header": {
                    "type": "http",
                    "request": {
                        "path": ["/obfs"],
                        "headers": {"HOST": "obfs.probe.test"}
                    },
                    "response": {
                        "headers": {
                            "X-Resp": "  ok  ",
                            "X-Empty": ""
                        }
                    }
                }
            }
        }));
        let obfs_built = build_servers(&obfs_ok, &ctx).unwrap();
        assert_eq!(obfs_built[0]["protocol"]["host"], "obfs.probe.test");
        assert_eq!(obfs_built[0]["protocol"]["response_headers"]["X-Resp"], "ok");
        assert_eq!(obfs_built[0]["protocol"]["response_headers"]["X-Empty"], "");
        validate_cfg("obfs_headers_ok", &obfs_built);

        // Invalid headers rejected for H2, tcp_http_obfs response, and xhttp extra.headers
        for bad_headers in [
            json!({"": "v"}),
            json!({"   ": "v"}),
            json!({"bad name": "v"}),
            json!({"X-Bad": "a\r\nb"}),
            json!({"X-Bad": "a\r\n"}),
            json!({"X-Bad": ["ok", "bad\r\n"]}),
            json!({"X-Resp": "ok\r\nX-Injected: pwn"}),
            json!({"x-resp": "v1", "X-Resp": "v2"}),
        ] {
            let bad_h2 = node(json!({
                "protocol": "vmess",
                "server_port": 8462,
                "tls": 0,
                "network": "http",
                "network_settings": {
                    "path": "/h2",
                    "headers": bad_headers
                }
            }));
            assert!(
                build_servers(&bad_h2, &ctx).is_err(),
                "H2 must reject {bad_headers}"
            );

            let bad_obfs = node(json!({
                "protocol": "vmess",
                "server_port": 8463,
                "tls": 0,
                "network": "tcp",
                "network_settings": {
                    "header": {
                        "type": "http",
                        "response": {
                            "headers": bad_headers
                        }
                    }
                }
            }));
            assert!(
                build_servers(&bad_obfs, &ctx).is_err(),
                "tcp_http_obfs must reject {bad_headers}"
            );

            let bad_xhttp = node(json!({
                "protocol": "vless",
                "server_port": 8464,
                "tls": 0,
                "network": "xhttp",
                "network_settings": {
                    "path": "/xh",
                    "extra": {
                        "headers": bad_headers
                    }
                }
            }));
            assert!(
                build_servers(&bad_xhttp, &ctx).is_err(),
                "xhttp extra.headers must reject {bad_headers}"
            );
        }

        for obfs_mode in [false, true] {
            for (key, valid) in [
                (json!("x_padding"), true),
                (json!("xp-key_1"), true),
                (json!("token"), true),
                (json!(""), false),
                (json!("   "), false),
                (json!("xp\r\nX-Evil: pwn"), false),
                (json!("xp\n"), false),
                (json!("xp;Secure"), false),
                (json!("xp=1"), false),
                (json!("xp&a=1"), false),
                (json!("xp?a=1"), false),
                (json!("xp#frag"), false),
                (json!("xp key"), false),
                (json!(123), false),
            ] {
                let n = node(json!({
                    "protocol": "vless",
                    "server_port": 8465,
                    "tls": 0,
                    "network": "xhttp",
                    "network_settings": {
                        "path": "/xh",
                        "extra": {
                            "xPaddingObfsMode": obfs_mode,
                            "xPaddingKey": key
                        }
                    }
                }));
                let built = build_servers(&n, &ctx);
                assert_eq!(
                    built.is_ok(),
                    valid,
                    "obfs={obfs_mode}, xPaddingKey={key}"
                );
                if let Ok(servers) = built {
                    validate_cfg("xhttp_xpadding_key_ok", &servers);
                }
            }

            for (header, valid) in [
                (json!("X-Pad"), true),
                (json!(""), false),
                (json!("bad header"), false),
                (json!("X-Bad\r\n"), false),
                (json!(123), false),
            ] {
                let n = node(json!({
                    "protocol": "vless",
                    "server_port": 8466,
                    "tls": 0,
                    "network": "xhttp",
                    "network_settings": {
                        "path": "/xh",
                        "extra": {
                            "xPaddingObfsMode": obfs_mode,
                            "xPaddingHeader": header
                        }
                    }
                }));
                let built = build_servers(&n, &ctx);
                assert_eq!(
                    built.is_ok(),
                    valid,
                    "obfs={obfs_mode}, xPaddingHeader={header}"
                );
                if let Ok(servers) = built {
                    validate_cfg("xhttp_xpadding_header_ok", &servers);
                }
            }
        }
    }

    #[test]
    fn t5_builder_xhttp_empty_string_coercion_and_scoped_ipv6_reality() {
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

        // 1. Inbound xhttp with empty/whitespace strings across all numeric/bool/range/xmux fields
        let n_in = node(json!({
            "protocol": "vless",
            "server_port": 8470,
            "tls": 0,
            "network": "xhttp",
            "network_settings": {
                "path": "/xh",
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
                    "downloadSettings": {
                        "port": ""
                    }
                }
            }
        }));
        let servers_in = build_servers(&n_in, &ctx).expect("empty string xhttp extra fields must coerce cleanly");
        validate_cfg("t5_xhttp_inbound_empty_strings", &servers_in);

        // 2. Outbound xhttp detour route with empty strings across limits/pool/ranges
        let n_out = node(json!({
            "protocol": "vless",
            "server_port": 8471,
            "tls": 0,
            "network": "tcp",
            "routes": [
                {
                    "id": 1,
                    "match": ["example.com"],
                    "action": "route",
                    "action_value": serde_json::to_string(&json!({
                        "protocol": "vless",
                        "address": "127.0.0.1",
                        "port": 443,
                        "network": "xhttp",
                        "xhttp_settings": {
                            "path": "/out-xh",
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
                    })).unwrap()
                }
            ]
        }));
        let servers_out = build_servers(&n_out, &ctx).expect("empty string outbound xhttp fields must coerce cleanly");
        validate_cfg("t5_xhttp_outbound_empty_strings", &servers_out);

        // 3. Scoped IPv6 in reality() dest (with explicit port, bracketed without port, and unbracketed)
        let priv_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        for (idx, (raw_dest, expected_dest)) in [
            ("[fe80::1%12]:8443", "[fe80::1%12]:8443"),
            ("[fe80::1%12]", "[fe80::1%12]:443"),
            ("fe80::1%12", "[fe80::1%12]:443"),
        ]
        .into_iter()
        .enumerate()
        {
            let n_rel = node(json!({
                "protocol": "vless",
                "server_port": 8472,
                "tls": 2,
                "network": "tcp",
                "tls_settings": {
                    "dest": raw_dest,
                    "private_key": priv_key,
                    "server_names": ["www.example.com"],
                    "short_ids": [""]
                }
            }));
            let servers_rel = build_servers(&n_rel, &ctx).expect("scoped IPv6 reality dest must build");
            let target_dest = servers_rel[0]["protocol"]["reality_targets"]["www.example.com"]["dest"]
                .as_str()
                .expect("reality target dest");
            assert_eq!(target_dest, expected_dest, "raw_dest={raw_dest}");
            validate_cfg(&format!("t5_reality_scoped_ipv6_{idx}"), &servers_rel);
        }
    }

    #[test]
    fn audit_remediation_p1_p2_builder_contracts() {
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

        // 1. P1-2: tls=1 + cert_mode="none" or "" on non-QUIC listens plaintext (no TLS wrapper).
        for cm in ["none", ""] {
            let rev = node(json!({
                "protocol": "vless",
                "server_port": 10080,
                "tls": 1,
                "network": "ws",
                "network_settings": {"path": "/ws"},
                "tls_settings": {"server_name": "cdn.example.com", "cert_mode": cm}
            }));
            let built = build_servers(&rev, &ctx).unwrap();
            assert_eq!(
                built[0]["protocol"]["type"], "websocket",
                "cert_mode={cm:?} must listen plaintext for reverse proxy TLS termination"
            );
            validate_cfg(&format!("rev_proxy_{}", if cm.is_empty() { "empty" } else { cm }), &built);
        }

        // 2. P2-1: AnyTLS + REALITY builds reality_targets wrapping anytls and passes check_config.
        let anytls_rel = node(json!({
            "protocol": "anytls",
            "server_port": 8443,
            "tls": 2,
            "tls_settings": {
                "server_names": ["www.apple.com"],
                "dest": "www.apple.com:443",
                "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "short_ids": ["ab"]
            }
        }));
        let built_rel = build_servers(&anytls_rel, &ctx).unwrap();
        assert_eq!(
            built_rel[0]["protocol"]["reality_targets"]["www.apple.com"]["protocol"]["type"],
            "anytls"
        );
        validate_cfg("anytls_reality", &built_rel);

        // 3. P1-3: Missing geoip.dat / geosite.dat fails closed (Err instead of silently skipping).
        let missing_dir = dir.path().join("no_geo_here");
        let missing_ctx = BuildContext {
            tag: "node-geo-fail",
            node_id: None,
            placeholder: "550e8400-e29b-41d4-a716-446655440000",
            cert_dir: dir.path(),
            acme: None,
            data_dir: Some(&missing_dir),
            asset_dir: Some(&missing_dir),
            geoip_path: Some(&missing_dir.join("geoip.dat")),
            geosite_path: Some(&missing_dir.join("geosite.dat")),
        };
        let geo_ip_node = node(json!({
            "protocol": "vless",
            "server_port": 8444,
            "tls": 0,
            "routes": [{"id": 1, "action": "block_ip", "match": ["geoip:cn"]}]
        }));
        assert!(build_servers(&geo_ip_node, &missing_ctx).is_err());
        let geo_site_node = node(json!({
            "protocol": "vless",
            "server_port": 8445,
            "tls": 0,
            "routes": [{"id": 1, "action": "block", "match": ["geosite:category-ads"]}]
        }));
        assert!(build_servers(&geo_site_node, &missing_ctx).is_err());

        // 4. P1-4: Trojan, VMess, gRPC, HTTPUpgrade, and sendThrough outbounds compile cleanly.
        let trojan_grpc = json!({
            "tag": "out-trojan-grpc",
            "protocol": "trojan",
            "sendThrough": "127.0.0.1",
            "settings": {"servers": [{"address": "198.51.100.11", "port": 443, "password": "secret"}]},
            "streamSettings": {
                "network": "grpc",
                "security": "tls",
                "grpcSettings": {"serviceName": "gun-svc", "authority": "tr.example.com"},
                "tlsSettings": {"serverName": "tr.example.com"}
            }
        });
        let vmess_hu = json!({
            "tag": "out-vmess-hu",
            "protocol": "vmess",
            "settings": {"vnext": [{"address": "198.51.100.12", "port": 443, "users": [{"id": "550e8400-e29b-41d4-a716-446655440000", "security": "chacha20-poly1305"}]}]},
            "streamSettings": {
                "network": "httpupgrade",
                "security": "tls",
                "httpupgradeSettings": {"path": "/hu", "host": "vm.example.com"},
                "tlsSettings": {"serverName": "vm.example.com"}
            }
        });
        let direct_bind = json!({
            "tag": "out-egress-ip",
            "protocol": "freedom",
            "sendThrough": "198.51.100.55"
        });
        let out_node = node(json!({
            "protocol": "vless",
            "server_port": 8446,
            "tls": 0,
            "routes": [
                {"id": 1, "action": "route", "match": ["domain:tr.example"], "action_value": trojan_grpc.to_string()},
                {"id": 2, "action": "route", "match": ["domain:vm.example"], "action_value": vmess_hu.to_string()},
                {"id": 3, "action": "route", "match": ["domain:egress.example"], "action_value": direct_bind.to_string()}
            ]
        }));
        let built_out = build_servers(&out_node, &ctx).unwrap();
        assert_eq!(built_out[1]["client_chains"][0]["bind_address"], "127.0.0.1");
        assert_eq!(
            built_out[1]["client_chains"][0]["protocol"]["alpn_protocols"],
            json!(["h2"]),
            "gRPC + TLS outbound must default ALPN to h2"
        );
        assert_eq!(built_out[1]["client_chains"][0]["protocol"]["protocol"]["mode"], "grpc");
        assert_eq!(built_out[1]["client_chains"][0]["protocol"]["protocol"]["protocol"]["type"], "trojan");
        assert_eq!(built_out[2]["client_chains"][0]["protocol"]["protocol"]["mode"], "httpupgrade");
        assert_eq!(built_out[2]["client_chains"][0]["protocol"]["protocol"]["protocol"]["type"], "vmess");
        assert_eq!(built_out[3]["client_chains"][0]["bind_address"], "198.51.100.55");
        validate_cfg("p1_4_outbounds", &built_out);

        // 5. P1-6: cert_mode="file" with empty paths discovers {protocol}{node_id}.cer/.key in cert_dir.
        let cert_dir = dir.path().join("legacy_certs");
        std::fs::create_dir_all(&cert_dir).unwrap();
        let generated = rcgen::generate_simple_self_signed(vec!["legacy.example.com".into()]).unwrap();
        let cer_path = cert_dir.join("trojan42.cer");
        let key_path = cert_dir.join("trojan42.key");
        std::fs::write(&cer_path, generated.cert.pem()).unwrap();
        std::fs::write(&key_path, generated.signing_key.serialize_pem()).unwrap();
        let legacy_ctx = BuildContext {
            tag: "node-legacy-42",
            node_id: Some(42),
            placeholder: "550e8400-e29b-41d4-a716-446655440000",
            cert_dir: &cert_dir,
            acme: None,
            data_dir: None,
            asset_dir: None,
            geoip_path: None,
            geosite_path: None,
        };
        let legacy_node = node(json!({
            "protocol": "trojan",
            "server_port": 8447,
            "tls": 1,
            "tls_settings": {"server_name": "legacy.example.com", "cert_mode": "file"}
        }));
        let built_legacy = build_servers(&legacy_node, &legacy_ctx).unwrap();
        assert_eq!(
            built_legacy[0]["protocol"]["default_tls_target"]["cert"],
            cer_path.display().to_string()
        );
        validate_cfg("p1_6_legacy_cert", &built_legacy);
    }

    #[test]
    fn self_cert_mode_honors_explicit_files_and_reuses_existing_certs() {
        let dir = tempfile::tempdir().unwrap();
        let cert_dir = dir.path().join("certs");
        std::fs::create_dir_all(&cert_dir).unwrap();

        let generated =
            rcgen::generate_simple_self_signed(vec!["custom.example.com".into()]).unwrap();
        let custom_cert = dir.path().join("custom.pem");
        let custom_key = dir.path().join("custom.key");
        std::fs::write(&custom_cert, generated.cert.pem()).unwrap();
        std::fs::write(&custom_key, generated.signing_key.serialize_pem()).unwrap();

        let test_ctx = BuildContext {
            tag: "node-self-11",
            node_id: Some(11),
            placeholder: "550e8400-e29b-41d4-a716-446655440000",
            cert_dir: &cert_dir,
            acme: None,
            data_dir: None,
            asset_dir: None,
            geoip_path: None,
            geosite_path: None,
        };

        // 1. Explicit cert_file + key_file both exist -> returned verbatim (no self-signed fallback).
        let explicit_ok = node(json!({
            "protocol": "trojan",
            "server_port": 8443,
            "tls": 1,
            "tls_settings": {
                "server_name": "custom.example.com",
                "cert_mode": "self",
                "cert_file": custom_cert.display().to_string(),
                "key_file": custom_key.display().to_string()
            }
        }));
        let (c, k) = certificate(&explicit_ok, &test_ctx).unwrap();
        assert_eq!(c, custom_cert.display().to_string());
        assert_eq!(k, custom_key.display().to_string());

        // 2. Only cert_file without key_file -> Err (never silently falls back to self-signed).
        let only_cert = node(json!({
            "protocol": "trojan",
            "server_port": 8443,
            "tls": 1,
            "tls_settings": {
                "server_name": "custom.example.com",
                "cert_mode": "self",
                "cert_file": custom_cert.display().to_string()
            }
        }));
        assert!(certificate(&only_cert, &test_ctx).is_err());

        // 3. Only key_file without cert_file -> Err.
        let only_key = node(json!({
            "protocol": "trojan",
            "server_port": 8443,
            "tls": 1,
            "tls_settings": {
                "server_name": "custom.example.com",
                "cert_mode": "self",
                "key_file": custom_key.display().to_string()
            }
        }));
        assert!(certificate(&only_key, &test_ctx).is_err());

        // 4. Both specified but file missing -> Err (never silently falls back to self-signed).
        let missing_explicit = node(json!({
            "protocol": "trojan",
            "server_port": 8443,
            "tls": 1,
            "tls_settings": {
                "server_name": "custom.example.com",
                "cert_mode": "self",
                "cert_file": dir.path().join("nope.pem").display().to_string(),
                "key_file": custom_key.display().to_string()
            }
        }));
        assert!(certificate(&missing_explicit, &test_ctx).is_err());

        // 5. Neither specified & no existing {protocol}{id} -> generates self-signed in default_paths.
        let fresh_self = node(json!({
            "protocol": "trojan",
            "server_port": 8443,
            "tls": 1,
            "tls_settings": {"server_name": "fresh.example.com", "cert_mode": "self"}
        }));
        let (sc, sk) = certificate(&fresh_self, &test_ctx).unwrap();
        assert_eq!(sc, cert_dir.join("node-self-11.crt").display().to_string());
        assert_eq!(sk, cert_dir.join("node-self-11.key").display().to_string());
        assert!(Path::new(&sc).is_file() && Path::new(&sk).is_file());

        // 6. Existing {protocol}{node_id}.cer/.key -> reused directly under cert_mode="self".
        let legacy_cer = cert_dir.join("trojan11.cer");
        let legacy_key = cert_dir.join("trojan11.key");
        std::fs::write(&legacy_cer, generated.cert.pem()).unwrap();
        std::fs::write(&legacy_key, generated.signing_key.serialize_pem()).unwrap();
        let (rc, rk) = certificate(&fresh_self, &test_ctx).unwrap();
        assert_eq!(rc, legacy_cer.display().to_string());
        assert_eq!(rk, legacy_key.display().to_string());

        // 7. Hysteria2 reuses hysteria{node_id}.crt/.key alias under cert_mode="self".
        let hy_crt = cert_dir.join("hysteria11.crt");
        let hy_key = cert_dir.join("hysteria11.key");
        std::fs::write(&hy_crt, generated.cert.pem()).unwrap();
        std::fs::write(&hy_key, generated.signing_key.serialize_pem()).unwrap();
        let hy_node = node(json!({
            "protocol": "hysteria2",
            "server_port": 8444,
            "tls": 1,
            "tls_settings": {"server_name": "hy.example.com", "cert_mode": "self"}
        }));
        let (hc, hk) = certificate(&hy_node, &test_ctx).unwrap();
        assert_eq!(hc, hy_crt.display().to_string());
        assert_eq!(hk, hy_key.display().to_string());
    }

    #[test]
    fn block_and_block_ip_fail_closed_when_all_matches_are_unsupported_or_invalid() {
        let dir = tempfile::tempdir().unwrap();
        let c = ctx(dir.path());

        let bad_block_syntax = node(json!({
            "protocol": "vless", "server_port": 8443, "tls": 0, "network": "tcp",
            "routes": [{"id": 1, "action": "block", "match": ["unsupported:foo", "unknown:bar"]}]
        }));
        let err = rules_and_outbounds(&bad_block_syntax, &c).unwrap_err();
        assert!(err.to_string().contains("refusing fail-open"), "{err}");

        let bad_block_regex = node(json!({
            "protocol": "vless", "server_port": 8443, "tls": 0, "network": "tcp",
            "routes": [{"id": 1, "action": "block", "match": ["regexp:("]}]
        }));
        assert!(rules_and_outbounds(&bad_block_regex, &c).is_err());

        let bad_block_ip = node(json!({
            "protocol": "vless", "server_port": 8443, "tls": 0, "network": "tcp",
            "routes": [{"id": 1, "action": "block_ip", "match": ["unsupported:cn", "1.2.3.0/abc"]}]
        }));
        let err = rules_and_outbounds(&bad_block_ip, &c).unwrap_err();
        assert!(err.to_string().contains("refusing fail-open"), "{err}");

        // Effectively empty match list must remain allowed (no-op).
        let empty_block = node(json!({
            "protocol": "vless", "server_port": 8443, "tls": 0, "network": "tcp",
            "routes": [
                {"id": 1, "action": "block", "match": []},
                {"id": 2, "action": "block_ip", "match": ["   "]}
            ]
        }));
        assert!(rules_and_outbounds(&empty_block, &c).is_ok());
    }
}
