//! Panel API client for XiaoBoard (wyx2685/v2board), Xboard and original V2Board,
//! and normalisation of their node config payloads into [`NodeInfo`].

use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use aws_lc_rs::digest::{SHA256, digest};
use bytes::Bytes;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::{Map, Value};
use shoes::tunnix::UserSpec;

use crate::config::{NodeConfig, PanelType};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserSyncResult {
    Unchanged,
    Updated(Vec<UserSpec>),
}

pub struct PanelClient {
    http: reqwest::Client,
    base: String,
    pub kind: PanelType,
    node_id: i64,
    token: String,
    node_type: String,
    config_etag: Option<String>,
    config_sha256: Option<[u8; 32]>,
    user_etag: Option<String>,
}

impl PanelClient {
    pub fn new(cfg: &NodeConfig) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(cfg.timeout.max(1)))
            .user_agent(concat!("v2node-rs/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let node_type = match cfg.panel_type {
            PanelType::Xiaoboard | PanelType::Xboard => "v2node".to_string(),
            PanelType::V2board => cfg.node_type.clone().unwrap_or_default(),
        };
        Ok(Self {
            http,
            base: cfg.api_host.trim_end_matches('/').to_string(),
            kind: cfg.panel_type,
            node_id: cfg.node_id,
            token: cfg.api_key.clone(),
            node_type,
            config_etag: None,
            config_sha256: None,
            user_etag: None,
        })
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let node_id = self.node_id.to_string();
        self.http
            .request(method, format!("{}{}", self.base, path))
            .query(&[
                ("node_type", self.node_type.as_str()),
                ("node_id", node_id.as_str()),
                ("token", self.token.as_str()),
            ])
            .header("Accept", "application/json")
    }

    /// Forgets cached config/user state so the next poll returns full data.
    pub fn reset_cache(&mut self) {
        self.config_etag = None;
        self.config_sha256 = None;
        self.user_etag = None;
    }

    /// Returns `None` when the config did not change since the last call.
    pub async fn get_config(&mut self) -> Result<Option<NodeInfo>> {
        let path = match self.kind {
            PanelType::Xiaoboard | PanelType::Xboard => "/api/v2/server/config",
            PanelType::V2board => "/api/v1/server/UniProxy/config",
        };
        let mut req = self.request(reqwest::Method::GET, path);
        if let Some(etag) = &self.config_etag {
            req = req.header("If-None-Match", etag);
        }
        let resp = req.send().await?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(None);
        }
        let etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .and_then(normalize_etag);
        let body = resp.bytes().await?;
        if !status.is_success() {
            bail!("config: HTTP {status}: {}", snippet(&body));
        }
        let sha = sha256_bytes(&body);
        if self.config_sha256 == Some(sha) {
            if let Some(etag) = etag {
                self.config_etag = Some(etag);
            }
            return Ok(None);
        }
        let value: Value = serde_json::from_slice(&body)
            .with_context(|| format!("config is not JSON: {}", snippet(&body)))?;
        check_panel_fail(&value, "config")?;
        // Xboard wraps nothing, XiaoBoard wraps nothing; tolerate {"data": {...}} anyway.
        let value = match value.get("data") {
            Some(inner @ Value::Object(_)) if value.get("server_port").is_none() => inner.clone(),
            _ => value,
        };
        let info = NodeInfo::parse(&value, self.kind, &self.node_type)?;
        self.config_sha256 = Some(sha);
        self.config_etag = etag;
        Ok(Some(info))
    }

    /// Returns [`UserSyncResult::Unchanged`] on HTTP 304, or [`UserSyncResult::Updated`]
    /// with the full decoded user list (including `vec![]` when all users were cleared).
    pub async fn get_users(&mut self) -> Result<UserSyncResult> {
        let mut req = self
            .request(reqwest::Method::GET, "/api/v1/server/UniProxy/user")
            .header("X-Response-Format", "msgpack")
            .header("Accept", "application/x-msgpack, application/json");
        if let Some(etag) = &self.user_etag {
            req = req.header("If-None-Match", etag);
        }
        let mut resp = req.send().await?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(UserSyncResult::Unchanged);
        }
        let etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .and_then(normalize_etag);
        let is_msgpack = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("msgpack"));
        if !status.is_success() {
            let body = resp.bytes().await.unwrap_or_default();
            bail!("user: HTTP {status}: {}", snippet(&body));
        }

        let (tx, rx) =
            tokio::sync::mpsc::channel::<std::result::Result<Bytes, reqwest::Error>>(4);
        let decode_task = tokio::task::spawn_blocking(move || -> Result<UserPayload> {
            let mut reader = std::io::BufReader::with_capacity(
                16 * 1024,
                ChunkReader {
                    rx,
                    current: Bytes::new(),
                    pos: 0,
                },
            );
            if is_msgpack {
                rmp_serde::from_read(&mut reader).context("user list is not valid msgpack")
            } else {
                serde_json::from_reader(&mut reader).context("user list is not valid JSON")
            }
        });

        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    if tx.send(Ok(chunk)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let _ = tx.send(Err(e)).await;
                    break;
                }
            }
        }
        drop(tx);

        let payload = decode_task.await.context("user decode task failed")??;
        if payload.status.as_deref() == Some("fail") {
            bail!(
                "user rejected by panel: {}",
                payload.message.as_deref().unwrap_or("?")
            );
        }
        let users = payload
            .users
            .ok_or_else(|| anyhow!("user response missing 'users' field"))?;
        self.user_etag = etag;
        Ok(UserSyncResult::Updated(users))
    }

    pub fn supports_device_limit(&self) -> bool {
        self.kind != PanelType::V2board
    }

    /// Panel-wide online IP count per user.
    pub async fn get_alive_list(&self) -> Result<HashMap<i64, u32>> {
        let resp = self
            .request(reqwest::Method::GET, "/api/v1/server/UniProxy/alivelist")
            .send()
            .await?;
        let status = resp.status();
        let body = resp.bytes().await?;
        if !status.is_success() {
            bail!("alivelist: HTTP {status}: {}", snippet(&body));
        }
        let value: Value = serde_json::from_slice(&body)
            .with_context(|| format!("alivelist is not JSON: {}", snippet(&body)))?;
        check_panel_fail(&value, "alivelist")?;
        let mut out = HashMap::new();
        if let Some(map) = value.get("alive").and_then(Value::as_object) {
            for (uid, n) in map {
                if let (Ok(uid), Some(n)) = (uid.parse::<i64>(), value_u64(n)) {
                    out.insert(uid, n as u32);
                }
            }
        }
        Ok(out)
    }

    /// `{uid: [upload, download]}` in bytes.
    pub async fn push_traffic(&self, traffic: &[shoes::tunnix::Traffic]) -> Result<()> {
        if traffic.is_empty() {
            return Ok(());
        }
        let mut body: HashMap<String, [u64; 2]> = HashMap::with_capacity(traffic.len());
        for t in traffic {
            body.entry(t.uid.to_string())
                .and_modify(|e| {
                    e[0] = e[0].saturating_add(t.up);
                    e[1] = e[1].saturating_add(t.down);
                })
                .or_insert([t.up, t.down]);
        }
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/server/UniProxy/push")
            .json(&body)
            .send()
            .await?;
        check_ok(resp, "push").await
    }

    /// `{uid: ["ip", ...]}`.
    pub async fn push_alive(&self, alive: &HashMap<i64, Vec<String>>) -> Result<()> {
        if alive.is_empty() || !self.supports_device_limit() {
            return Ok(());
        }
        let body: HashMap<String, &Vec<String>> =
            alive.iter().map(|(k, v)| (k.to_string(), v)).collect();
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/server/UniProxy/alive")
            .json(&body)
            .send()
            .await?;
        check_ok(resp, "alive").await
    }

    /// Xboard load report (CPU/memory/disk); ignored by other panels.
    pub async fn push_status(&self, status: &Value) -> Result<()> {
        if self.kind != PanelType::Xboard {
            return Ok(());
        }
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/server/UniProxy/status")
            .json(status)
            .send()
            .await?;
        check_ok(resp, "status").await
    }
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    digest(&SHA256, data)
        .as_ref()
        .try_into()
        .expect("SHA-256 digest is 32 bytes")
}

fn normalize_etag(raw: &str) -> Option<String> {
    let s = raw.trim();
    let s = s.strip_prefix("W/").or_else(|| s.strip_prefix("w/")).unwrap_or(s);
    let s = s.trim().trim_matches('"').trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

fn check_panel_fail(value: &Value, what: &str) -> Result<()> {
    if value.get("status").and_then(Value::as_str) == Some("fail") {
        bail!(
            "{what} rejected by panel: {}",
            value.get("message").and_then(Value::as_str).unwrap_or("?")
        );
    }
    Ok(())
}

async fn check_ok(resp: reqwest::Response, what: &str) -> Result<()> {
    let status = resp.status();
    let body = resp.bytes().await.unwrap_or_default();
    if !status.is_success() {
        bail!("{what}: HTTP {status}: {}", snippet(&body));
    }
    if !body.is_empty()
        && let Ok(value) = serde_json::from_slice::<Value>(&body)
    {
        check_panel_fail(&value, what)?;
    }
    Ok(())
}

struct ChunkReader {
    rx: tokio::sync::mpsc::Receiver<std::result::Result<Bytes, reqwest::Error>>,
    current: Bytes,
    pos: usize,
}

impl std::io::Read for ChunkReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.pos >= self.current.len() {
            match self.rx.blocking_recv() {
                Some(Ok(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    self.current = chunk;
                    self.pos = 0;
                }
                Some(Err(e)) => {
                    return Err(std::io::Error::other(e));
                }
                None => return Ok(0),
            }
        }
        let avail = &self.current[self.pos..];
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.pos += n;
        if self.pos >= self.current.len() {
            self.current = Bytes::new();
            self.pos = 0;
        }
        Ok(n)
    }
}

#[derive(Deserialize)]
struct UserPayload {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_users")]
    users: Option<Vec<UserSpec>>,
}

fn deserialize_opt_users<'de, D>(deserializer: D) -> std::result::Result<Option<Vec<UserSpec>>, D::Error>
where
    D: Deserializer<'de>,
{
    struct OptUsersVisitor;
    impl<'de> Visitor<'de> for OptUsersVisitor {
        type Value = Option<Vec<UserSpec>>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("optional sequence of user records")
        }
        fn visit_none<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_some<D2: Deserializer<'de>>(self, d: D2) -> std::result::Result<Self::Value, D2::Error> {
            d.deserialize_seq(UsersSeqVisitor).map(Some)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> std::result::Result<Self::Value, A::Error> {
            UsersSeqVisitor.visit_seq(seq).map(Some)
        }
    }
    struct UsersSeqVisitor;
    impl<'de> Visitor<'de> for UsersSeqVisitor {
        type Value = Vec<UserSpec>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("sequence of user records")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error> {
            let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(65_536));
            while let Some(DirectUserSpec(spec)) = seq.next_element()? {
                out.push(spec);
            }
            Ok(out)
        }
    }
    deserializer.deserialize_option(OptUsersVisitor)
}

struct DirectUserSpec(UserSpec);

enum UserField {
    Id,
    Uuid,
    SpeedLimit,
    DeviceLimit,
    Ignore,
}

impl<'de> Deserialize<'de> for UserField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct FieldVisitor;
        impl<'de> Visitor<'de> for FieldVisitor {
            type Value = UserField;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("user field key")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                Ok(match v {
                    "id" => UserField::Id,
                    "uuid" => UserField::Uuid,
                    "speed_limit" => UserField::SpeedLimit,
                    "device_limit" => UserField::DeviceLimit,
                    _ => UserField::Ignore,
                })
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> std::result::Result<Self::Value, E> {
                Ok(match v {
                    b"id" => UserField::Id,
                    b"uuid" => UserField::Uuid,
                    b"speed_limit" => UserField::SpeedLimit,
                    b"device_limit" => UserField::DeviceLimit,
                    _ => UserField::Ignore,
                })
            }
        }
        deserializer.deserialize_identifier(FieldVisitor)
    }
}

impl<'de> Deserialize<'de> for DirectUserSpec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct UserMapVisitor;
        impl<'de> Visitor<'de> for UserMapVisitor {
            type Value = DirectUserSpec;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("user object")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> std::result::Result<Self::Value, M::Error> {
                let mut uid: Option<i64> = None;
                let mut uuid: Option<String> = None;
                let mut speed_limit: u32 = 0;
                let mut device_limit: u32 = 0;
                while let Some(key) = map.next_key::<UserField>()? {
                    match key {
                        UserField::Id => uid = Some(map.next_value::<FlexibleI64>()?.0),
                        UserField::Uuid => uuid = Some(map.next_value::<FlexibleString>()?.0),
                        UserField::SpeedLimit => speed_limit = map.next_value::<FlexibleOptU32>()?.0,
                        UserField::DeviceLimit => device_limit = map.next_value::<FlexibleOptU32>()?.0,
                        UserField::Ignore => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }
                let uid = uid.ok_or_else(|| de::Error::missing_field("id"))?;
                let uuid = uuid.ok_or_else(|| de::Error::missing_field("uuid"))?;
                Ok(DirectUserSpec(UserSpec {
                    uid,
                    uuid,
                    speed_limit,
                    device_limit,
                }))
            }
        }
        deserializer.deserialize_map(UserMapVisitor)
    }
}

struct FlexibleI64(i64);

impl<'de> Deserialize<'de> for FlexibleI64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FlexibleI64;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("integer or numeric string id")
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                Ok(FlexibleI64(v))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                i64::try_from(v)
                    .map(FlexibleI64)
                    .map_err(|_| E::custom("id overflows i64"))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
                Ok(FlexibleI64(v as i64))
            }
            fn visit_str<E: de::Error>(self, s: &str) -> std::result::Result<Self::Value, E> {
                s.trim()
                    .parse::<i64>()
                    .map(FlexibleI64)
                    .map_err(|_| E::custom("invalid numeric id string"))
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct FlexibleString(String);

impl<'de> Deserialize<'de> for FlexibleString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FlexibleString;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("string uuid/password")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                Ok(FlexibleString(v.to_string()))
            }
            fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<Self::Value, E> {
                Ok(FlexibleString(v))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                Ok(FlexibleString(v.to_string()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(FlexibleString(v.to_string()))
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct FlexibleOptU32(u32);

impl<'de> Deserialize<'de> for FlexibleOptU32 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FlexibleOptU32;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("nullable u32/string/bool limit")
            }
            fn visit_none<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(FlexibleOptU32(0))
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(FlexibleOptU32(0))
            }
            fn visit_some<D2: Deserializer<'de>>(self, d: D2) -> std::result::Result<Self::Value, D2::Error> {
                d.deserialize_any(Self)
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(FlexibleOptU32(v.min(u64::from(u32::MAX)) as u32))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                if v <= 0 {
                    Ok(FlexibleOptU32(0))
                } else {
                    Ok(FlexibleOptU32((v as u64).min(u64::from(u32::MAX)) as u32))
                }
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
                if v <= 0.0 || !v.is_finite() {
                    Ok(FlexibleOptU32(0))
                } else {
                    Ok(FlexibleOptU32(v.min(f64::from(u32::MAX)) as u32))
                }
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Self::Value, E> {
                Ok(FlexibleOptU32(u32::from(v)))
            }
            fn visit_str<E: de::Error>(self, s: &str) -> std::result::Result<Self::Value, E> {
                let s = s.trim();
                if s.is_empty() {
                    return Ok(FlexibleOptU32(0));
                }
                Ok(FlexibleOptU32(s.parse::<u32>().unwrap_or(0)))
            }
        }
        deserializer.deserialize_option(V)
    }
}

fn snippet(body: &[u8]) -> String {
    let s = String::from_utf8_lossy(&body[..body.len().min(300)]);
    s.replace('\n', " ")
}

fn value_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64().or_else(|| n.as_f64().map(|f| f.max(0.0) as u64)),
        Value::String(s) => s.trim().parse().ok(),
        Value::Bool(b) => Some(u64::from(*b)),
        _ => None,
    }
}

fn get<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a Value> {
    keys.iter()
        .filter_map(|k| obj.get(*k))
        .find(|v| !v.is_null())
}

fn get_str(obj: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    get(obj, keys).and_then(|v| match v {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    })
}

fn get_u64(obj: &Map<String, Value>, keys: &[&str]) -> Option<u64> {
    get(obj, keys).and_then(value_u64)
}

fn get_bool(obj: &Map<String, Value>, keys: &[&str]) -> bool {
    get(obj, keys).is_some_and(|v| match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_u64() == Some(1),
        Value::String(s) => matches!(s.as_str(), "1" | "true"),
        _ => false,
    })
}

fn get_str_list(obj: &Map<String, Value>, keys: &[&str]) -> Vec<String> {
    match get(obj, keys) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|v| match v {
                Value::String(s) => {
                    let trimmed = s.trim();
                    (!trimmed.is_empty()).then(|| trimmed.to_string())
                }
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .collect(),
        Some(Value::String(s)) if !s.trim().is_empty() => s
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        Some(Value::Number(n)) => vec![n.to_string()],
        _ => Vec::new(),
    }
}

fn get_padding_scheme(obj: &Map<String, Value>, keys: &[&str]) -> Vec<String> {
    match get(obj, keys) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
            .map(str::to_string)
            .collect(),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Vec::new();
            }
            if trimmed.starts_with('[')
                && let Ok(items) = serde_json::from_str::<Vec<String>>(trimmed)
            {
                return items
                    .into_iter()
                    .map(|item| item.trim().to_string())
                    .filter(|item| !item.is_empty())
                    .collect();
            }
            // AnyTLS rules frequently contain commas inside a single line (e.g. "2=400-500,c,500-1000"),
            // so string schemes must split on newlines only, never commas.
            trimmed
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_string)
                .collect()
        }
        _ => Vec::new(),
    }
}

fn get_obj_map(obj: &Map<String, Value>, keys: &[&str]) -> Map<String, Value> {
    match get(obj, keys) {
        Some(Value::Object(m)) => m.clone(),
        Some(Value::String(s)) => {
            serde_json::from_str::<Map<String, Value>>(s).unwrap_or_default()
        }
        _ => Map::new(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Hysteria2,
    Tuic,
    AnyTls,
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Vless => "vless",
            Self::Vmess => "vmess",
            Self::Trojan => "trojan",
            Self::Shadowsocks => "shadowsocks",
            Self::Hysteria2 => "hysteria2",
            Self::Tuic => "tuic",
            Self::AnyTls => "anytls",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    None,
    Tls,
    Reality,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct TlsInfo {
    pub server_names: Vec<String>,
    /// self | file | remote | http | dns | none
    pub cert_mode: String,
    pub cert_file: Option<String>,
    pub key_file: Option<String>,
    pub cert_pem: Option<String>,
    pub key_pem: Option<String>,
    pub reject_unknown_sni: bool,
    /// lego DNS provider name for cert_mode=dns.
    pub provider: Option<String>,
    /// lego-style "KEY=value,KEY2=value".
    pub dns_env: Option<String>,
    // REALITY
    pub dest: Option<String>,
    pub dest_port: Option<u16>,
    pub private_key: Option<String>,
    pub short_ids: Vec<String>,
    pub xver: u64,
    pub mldsa65_seed: Option<String>,
    /// Allowed client clock skew in milliseconds; `None` or 0 disables the check (Xray default).
    pub max_time_diff: Option<u64>,
    // ECH
    pub ech: Option<String>,
    pub ech_server_name: Option<String>,
    pub ech_key: Option<String>,
    pub ech_config: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Route {
    pub action: String,
    pub matches: Vec<String>,
    pub action_value: Option<String>,
}

/// Panel node config normalised across panels.
#[derive(Debug, Clone, PartialEq)]
pub struct NodeInfo {
    pub protocol: Protocol,
    pub listen_ip: String,
    pub port: u16,
    pub network: String,
    pub network_settings: Map<String, Value>,
    pub security: Security,
    pub tls: TlsInfo,
    pub flow: Option<String>,
    /// Full Xray VLESS `decryption` string, when VLESS encryption is on.
    pub decryption: Option<String>,
    pub cipher: Option<String>,
    pub server_key: Option<String>,
    pub congestion_control: Option<String>,
    pub zero_rtt_handshake: bool,
    pub up_mbps: u64,
    pub down_mbps: u64,
    pub ignore_client_bandwidth: bool,
    pub obfs: Option<String>,
    pub obfs_password: Option<String>,
    pub obfs_settings: Map<String, Value>,
    pub padding_scheme: Vec<String>,
    pub trusted_x_forwarded_for: Vec<String>,
    pub push_interval: Duration,
    pub pull_interval: Duration,
    /// Bytes (panel value is KB); users below are not reported this round.
    pub report_min_traffic: u64,
    /// Bytes; users below are left out of the online report.
    pub device_online_min_traffic: u64,
    pub routes: Vec<Route>,
}

impl NodeInfo {
    pub fn parse(value: &Value, kind: PanelType, node_type: &str) -> Result<Self> {
        let obj = value
            .as_object()
            .ok_or_else(|| anyhow!("config is not an object"))?;
        let proto_name = get_str(obj, &["protocol"])
            .unwrap_or_else(|| node_type.to_string())
            .to_ascii_lowercase();
        let version = get_u64(obj, &["version"]).unwrap_or(2);
        let protocol = match proto_name.as_str() {
            "vless" => Protocol::Vless,
            "vmess" | "v2ray" => Protocol::Vmess,
            "trojan" => Protocol::Trojan,
            "shadowsocks" | "ss" => Protocol::Shadowsocks,
            "hysteria2" | "hy2" => Protocol::Hysteria2,
            "hysteria" if version == 2 => Protocol::Hysteria2,
            "hysteria" => bail!("Hysteria v1 is not supported, switch the node to Hysteria2"),
            "tuic" => Protocol::Tuic,
            "anytls" => Protocol::AnyTls,
            other => bail!("unsupported protocol {other:?}"),
        };
        let port = get_u64(obj, &["server_port"])
            .filter(|p| (1..=65535).contains(p))
            .ok_or_else(|| anyhow!("missing server_port"))? as u16;
        let listen_ip = get_str(obj, &["listen_ip"]).unwrap_or_else(|| "0.0.0.0".into());
        let network = get_str(obj, &["network"])
            .unwrap_or_else(|| "tcp".into())
            .to_ascii_lowercase();
        let network_settings = get_obj_map(obj, &["network_settings", "networkSettings"]);
        let obfs_settings = get_obj_map(obj, &["obfs_settings", "obfsSettings"]);

        let empty = Map::new();
        let tls_obj = match get(obj, &["tls_settings", "tlsSettings"]) {
            Some(Value::Object(m)) => m,
            _ => &empty,
        };
        let cert_obj = match get(obj, &["cert_config"]) {
            Some(Value::Object(m)) => m,
            _ => tls_obj,
        };

        let tls_flag = get_u64(obj, &["tls"]);
        let security = match (protocol, tls_flag) {
            (Protocol::Hysteria2 | Protocol::Tuic, _) => Security::Tls,
            (Protocol::Shadowsocks, _) => Security::None,
            (_, Some(2)) => Security::Reality,
            (Protocol::AnyTls, _) => Security::Tls,
            (Protocol::Trojan, None) => Security::Tls,
            (_, Some(1)) => Security::Tls,
            _ => Security::None,
        };

        let mut server_names = get_str_list(tls_obj, &["server_names"]);
        if server_names.is_empty() {
            server_names = get_str_list(tls_obj, &["server_name"]);
        }
        if server_names.is_empty()
            && let Some(sn) = get_str(obj, &["server_name", "host"])
        {
            server_names.push(sn);
        }
        let mut short_ids = get_str_list(tls_obj, &["short_ids"]);
        if short_ids.is_empty() {
            short_ids = match tls_obj.get("short_id") {
                Some(Value::String(s)) => vec![s.trim().to_string()],
                _ => Vec::new(),
            };
        }
        let dest = get_str(tls_obj, &["dest"]).or_else(|| server_names.first().cloned());
        // Preserve explicit empty string `cert_mode: ""` so reverse-proxy TLS termination
        // (tls=1, cert_mode=""|"none") is not coerced into self-signed TLS.
        let explicit_cert_mode = get(cert_obj, &["cert_mode", "mode"]).and_then(|v| match v {
            Value::String(s) => Some(s.trim().to_ascii_lowercase()),
            _ => None,
        });
        let cert_mode = explicit_cert_mode.unwrap_or_else(|| match kind {
            PanelType::Xboard => "none".into(),
            _ => "self".into(),
        });
        let tls = TlsInfo {
            server_names,
            cert_mode,
            cert_file: get_str(cert_obj, &["cert_file", "cert_path"]),
            key_file: get_str(cert_obj, &["key_file", "key_path"]),
            cert_pem: get_str(cert_obj, &["tls_cert", "cert_content"]),
            key_pem: get_str(cert_obj, &["tls_key", "key_content"]),
            reject_unknown_sni: get_bool(tls_obj, &["reject_unknown_sni"]),
            provider: get_str(cert_obj, &["provider", "dns_provider"]),
            dns_env: match get(cert_obj, &["dns_env", "env"]) {
                Some(Value::Object(m)) => Some(
                    m.iter()
                        .filter_map(|(k, v)| v.as_str().map(|v| format!("{k}={v}")))
                        .collect::<Vec<_>>()
                        .join(","),
                ),
                Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
                _ => None,
            },
            dest,
            dest_port: get_u64(tls_obj, &["server_port"]).map(|p| p as u16),
            private_key: get_str(tls_obj, &["private_key"]),
            short_ids,
            xver: get_u64(tls_obj, &["xver"]).unwrap_or(0),
            mldsa65_seed: get_str(tls_obj, &["mldsa65Seed", "mldsa65_seed"]),
            max_time_diff: get_u64(tls_obj, &["max_time_diff", "maxTimeDiff"]),
            ech: match get(tls_obj, &["ech"]) {
                Some(Value::Bool(b)) => Some(if *b { "true" } else { "false" }.to_string()),
                Some(Value::String(s)) if s.trim().is_empty() => Some("false".to_string()),
                Some(Value::String(s)) => Some(s.trim().to_string()),
                Some(Value::Number(n)) => Some(n.to_string()),
                _ => None,
            },
            ech_server_name: get_str(tls_obj, &["ech_server_name", "echServerName"]),
            ech_key: get_str(tls_obj, &["ech_key", "echKey"]),
            ech_config: get_str(tls_obj, &["ech_config", "echConfig"]),
        };

        let decryption = match get_str(obj, &["decryption"]) {
            Some(d) if d != "none" => Some(d),
            _ => match get_str(obj, &["encryption"]).as_deref() {
                Some("mlkem768x25519plus") => {
                    let enc = match get(obj, &["encryption_settings"]) {
                        Some(Value::Object(m)) => m,
                        _ => &empty,
                    };
                    let default_ticket = if get_str(enc, &["rtt"]).as_deref() == Some("1rtt") {
                        "0s"
                    } else {
                        "600s"
                    };
                    let mut parts = vec![
                        "mlkem768x25519plus".to_string(),
                        get_str(enc, &["mode"]).unwrap_or_else(|| "native".into()),
                        get_str(enc, &["ticket"]).unwrap_or_else(|| default_ticket.into()),
                    ];
                    if let Some(p) = get_str(enc, &["server_padding"]) {
                        parts.push(p);
                    }
                    parts.push(
                        get_str(enc, &["private_key"])
                            .ok_or_else(|| anyhow!("VLESS encryption without private_key"))?,
                    );
                    Some(parts.join("."))
                }
                Some(other) if other != "none" => bail!("unsupported VLESS encryption {other:?}"),
                _ => None,
            },
        };

        let base = match get(obj, &["base_config"]) {
            Some(Value::Object(m)) => m,
            _ => &empty,
        };
        let interval =
            |key: &str| Duration::from_secs(get_u64(base, &[key]).filter(|s| *s > 0).unwrap_or(60));

        let routes = match get(obj, &["routes"]) {
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(Value::as_object)
                .map(|r| Route {
                    action: get_str(r, &["action"]).unwrap_or_default(),
                    matches: get_str_list(r, &["match"]),
                    action_value: get_str(r, &["action_value"]),
                })
                .collect(),
            _ => Vec::new(),
        };

        let up_mbps = get_u64(obj, &["up_mbps"]).unwrap_or(0);
        let down_mbps = get_u64(obj, &["down_mbps"]).unwrap_or(0);
        let ignore_client_bandwidth = match get(obj, &["ignore_client_bandwidth"]) {
            Some(_) => get_bool(obj, &["ignore_client_bandwidth"]) || (up_mbps == 0 && down_mbps == 0),
            None => up_mbps == 0 && down_mbps == 0,
        };

        Ok(Self {
            protocol,
            listen_ip,
            port,
            network,
            network_settings,
            security,
            tls,
            flow: get_str(obj, &["flow"]).filter(|f| !f.is_empty() && f != "none"),
            decryption,
            cipher: get_str(obj, &["cipher"]),
            server_key: get_str(obj, &["server_key"]),
            congestion_control: get_str(obj, &["congestion_control"]),
            zero_rtt_handshake: get_bool(obj, &["zero_rtt_handshake"]),
            up_mbps,
            down_mbps,
            ignore_client_bandwidth,
            obfs: get_str(obj, &["obfs"]),
            obfs_password: get_str(obj, &["obfs_password", "obfs-password"]),
            obfs_settings,
            padding_scheme: get_padding_scheme(obj, &["padding_scheme"]),
            trusted_x_forwarded_for: get_str_list(
                obj,
                &["trusted_x_forwarded_for", "trustedXForwardedFor"],
            ),
            push_interval: interval("push_interval"),
            pull_interval: interval("pull_interval"),
            // KB, as in v2node (`mintraffic * 1000`).
            report_min_traffic: get_u64(base, &["node_report_min_traffic"]).unwrap_or(0) * 1000,
            device_online_min_traffic: get_u64(base, &["device_online_min_traffic"]).unwrap_or(0)
                * 1000,
            routes,
        })
    }

    /// Applies optional local `CertConfig` overrides from `config.json` (used for
    /// original V2Board 1.7.x nodes that do not return certificate settings via API).
    pub fn apply_local_cert(&mut self, local: &crate::config::LocalCertConfig) {
        if let Some(mode) = &local.cert_mode {
            self.tls.cert_mode = mode.trim().to_ascii_lowercase();
        }
        if let Some(domain) = local
            .cert_domain
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !self
                .tls
                .server_names
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(domain))
        {
            self.tls.server_names.insert(0, domain.to_string());
        }
        if let Some(cf) = local
            .cert_file
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            self.tls.cert_file = Some(cf.to_string());
        }
        if let Some(kf) = local
            .key_file
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            self.tls.key_file = Some(kf.to_string());
        }
        if let Some(provider) = local
            .provider
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            self.tls.provider = Some(provider.to_string());
        }
        if let Some(env) = local
            .dns_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            self.tls.dns_env = Some(env.to_string());
        }
        if let Some(reject) = local.reject_unknown_sni {
            self.tls.reject_unknown_sni = reject;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn xiaoboard_vless_reality() {
        let v = json!({
            "listen_ip": "0.0.0.0", "server_port": 443, "network": "tcp", "network_settings": null,
            "protocol": "vless", "tls": 2, "flow": "xtls-rprx-vision",
            "tls_settings": {"server_name": "www.apple.com", "server_port": "443", "dest": "",
                "xver": "0", "private_key": "PK", "public_key": "PUB", "short_id": "ab12"},
            "encryption": null,
            "base_config": {"push_interval": "30", "pull_interval": 45,
                "node_report_min_traffic": 1024, "device_online_min_traffic": 10}
        });
        let n = NodeInfo::parse(&v, PanelType::Xiaoboard, "v2node").unwrap();
        assert_eq!(n.protocol, Protocol::Vless);
        assert_eq!(n.security, Security::Reality);
        assert_eq!(n.tls.server_names, vec!["www.apple.com"]);
        assert_eq!(n.tls.dest.as_deref(), Some("www.apple.com"));
        assert_eq!(n.tls.dest_port, Some(443));
        assert_eq!(n.tls.short_ids, vec!["ab12"]);
        assert_eq!(n.flow.as_deref(), Some("xtls-rprx-vision"));
        assert_eq!(n.push_interval, Duration::from_secs(30));
        assert_eq!(n.pull_interval, Duration::from_secs(45));
        assert_eq!(n.device_online_min_traffic, 10_000);
        assert_eq!(n.report_min_traffic, 1_024_000);
    }

    #[test]
    fn xboard_quirks() {
        let v = json!({
            "protocol": "hysteria", "version": 2, "listen_ip": "0.0.0.0", "server_port": 8443,
            "network": null, "networkSettings": null, "server_name": "hy.example.com",
            "tls_settings": {"server_name": "hy.example.com", "allow_insecure": false},
            "up_mbps": 100, "down_mbps": 100, "obfs": "salamander", "obfs-password": "pw",
            "cert_config": {"cert_mode": "file", "cert_path": "/c.pem", "key_path": "/k.pem"},
            "base_config": {"push_interval": 60, "pull_interval": 60}
        });
        let n = NodeInfo::parse(&v, PanelType::Xboard, "v2node").unwrap();
        assert_eq!(n.protocol, Protocol::Hysteria2);
        assert_eq!(n.security, Security::Tls);
        assert_eq!(n.obfs_password.as_deref(), Some("pw"));
        assert_eq!(n.tls.cert_mode, "file");
        assert_eq!(n.tls.cert_file.as_deref(), Some("/c.pem"));

        let v = json!({"protocol": "vless", "server_port": 443, "network": "ws",
            "networkSettings": {"path": "/x"}, "tls": 1,
            "decryption": "mlkem768x25519plus.native.600s.KEY",
            "tls_settings": {"server_name": "a.com"}});
        let n = NodeInfo::parse(&v, PanelType::Xboard, "v2node").unwrap();
        assert_eq!(n.network_settings["path"], "/x");
        assert_eq!(
            n.decryption.as_deref(),
            Some("mlkem768x25519plus.native.600s.KEY")
        );
    }

    #[test]
    fn xiaoboard_vless_encryption_string() {
        let v = json!({"protocol": "vless", "server_port": 443, "tls": 0,
            "encryption": "mlkem768x25519plus",
            "encryption_settings": {"mode": "xorpub", "ticket": "0s", "private_key": "PRIV"}});
        let n = NodeInfo::parse(&v, PanelType::Xiaoboard, "v2node").unwrap();
        assert_eq!(
            n.decryption.as_deref(),
            Some("mlkem768x25519plus.xorpub.0s.PRIV")
        );
    }

    async fn spawn_mock_panel<F, Fut>(
        handler: F,
    ) -> (String, tokio::task::JoinHandle<()>)
    where
        F: Fn(String, String, HashMap<String, String>, Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = (u16, Vec<(String, String)>, Vec<u8>)> + Send,
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = std::sync::Arc::new(handler);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = handler.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end;
                    loop {
                        let n = stream.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let mut lines = head.split("\r\n");
                    let req_line = lines.next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let path = parts.next().unwrap_or("").to_string();
                    let mut headers = HashMap::new();
                    let mut content_len = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            let kl = k.trim().to_ascii_lowercase();
                            let vt = v.trim().to_string();
                            if kl == "content-length" {
                                content_len = vt.parse().unwrap_or(0);
                            }
                            headers.insert(kl, vt);
                        }
                    }
                    while buf.len() < header_end + content_len {
                        let n = stream.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body = buf[header_end..header_end + content_len].to_vec();
                    let (status, resp_headers, resp_body) = handler(method, path, headers, body).await;
                    let reason = match status {
                        200 => "OK",
                        304 => "Not Modified",
                        500 => "Internal Server Error",
                        _ => "Status",
                    };
                    let mut resp = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                        resp_body.len()
                    );
                    for (k, v) in resp_headers {
                        resp.push_str(&format!("{k}: {v}\r\n"));
                    }
                    resp.push_str("\r\n");
                    let _ = stream.write_all(resp.as_bytes()).await;
                    if !resp_body.is_empty() {
                        let _ = stream.write_all(&resp_body).await;
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });
        (format!("http://{addr}"), task)
    }

    fn test_node_cfg(base: String) -> NodeConfig {
        NodeConfig {
            panel_type: PanelType::Xiaoboard,
            api_host: base,
            node_id: 1,
            api_key: "secret".into(),
            node_type: None,
            timeout: 5,
            speed_limit: 0,
            cert_config: None,
        }
    }

    #[tokio::test]
    async fn panel_client_ua_etag_sha256_and_msgpack_streaming() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let cfg_calls = std::sync::Arc::new(AtomicUsize::new(0));
        let user_calls = std::sync::Arc::new(AtomicUsize::new(0));
        let cfg_calls_c = cfg_calls.clone();
        let user_calls_c = user_calls.clone();

        let (base, task) = spawn_mock_panel(move |_method, path, headers, _body| {
            let cfg_calls = cfg_calls_c.clone();
            let user_calls = user_calls_c.clone();
            async move {
                let ua = headers.get("user-agent").cloned().unwrap_or_default();
                assert!(ua.starts_with("v2node-rs/"), "unexpected UA: {ua}");
                assert!(!ua.contains("python-requests"));

                if path.starts_with("/api/v2/server/config") {
                    let n = cfg_calls.fetch_add(1, Ordering::SeqCst);
                    let inm = headers.get("if-none-match").cloned();
                    let cfg_json = serde_json::to_vec(&json!({
                        "protocol": "vless",
                        "server_port": 443,
                        "network": "tcp",
                        "tls": 0
                    }))
                    .unwrap();
                    match n {
                        0 => (
                            200,
                            vec![("ETag".into(), "\"cfg-tag-1\"".into())],
                            cfg_json,
                        ),
                        1 => {
                            assert_eq!(inm.as_deref(), Some("cfg-tag-1"));
                            // Return 200 with identical body -> SHA-256 deduplicates to Ok(None).
                            (
                                200,
                                vec![("ETag".into(), "\"cfg-tag-2\"".into())],
                                cfg_json,
                            )
                        }
                        _ => {
                            assert_eq!(inm.as_deref(), Some("cfg-tag-2"));
                            (304, vec![], vec![])
                        }
                    }
                } else if path.starts_with("/api/v1/server/UniProxy/user") {
                    assert_eq!(
                        headers.get("x-response-format").map(String::as_str),
                        Some("msgpack")
                    );
                    let n = user_calls.fetch_add(1, Ordering::SeqCst);
                    let inm = headers.get("if-none-match").cloned();
                    match n {
                        0 => {
                            // Omitted speed_limit/device_limit (PHP array_filter), null, string "50", int 3.
                            let payload = rmp_serde::to_vec(&json!({
                                "users": [
                                    {"id": 1, "uuid": "u-1"},
                                    {"id": 2, "uuid": "u-2", "speed_limit": null, "device_limit": "3"},
                                    {"id": "3", "uuid": "u-3", "speed_limit": "50", "device_limit": 2}
                                ]
                            }))
                            .unwrap();
                            (
                                200,
                                vec![
                                    ("Content-Type".into(), "application/x-msgpack".into()),
                                    ("ETag".into(), "\"usr-1\"".into()),
                                ],
                                payload,
                            )
                        }
                        1 => {
                            assert_eq!(inm.as_deref(), Some("usr-1"));
                            (304, vec![], vec![])
                        }
                        _ => {
                            assert_eq!(inm.as_deref(), Some("usr-1"));
                            (
                                200,
                                vec![
                                    ("Content-Type".into(), "application/json".into()),
                                    ("ETag".into(), "\"usr-empty\"".into()),
                                ],
                                br#"{"users":[]}"#.to_vec(),
                            )
                        }
                    }
                } else {
                    (404, vec![], vec![])
                }
            }
        })
        .await;

        let mut client = PanelClient::new(&test_node_cfg(base)).unwrap();
        assert!(client.get_config().await.unwrap().is_some());
        assert!(client.get_config().await.unwrap().is_none());
        assert!(client.get_config().await.unwrap().is_none());

        match client.get_users().await.unwrap() {
            UserSyncResult::Updated(users) => {
                assert_eq!(users.len(), 3);
                assert_eq!(users[0], UserSpec { uid: 1, uuid: "u-1".into(), speed_limit: 0, device_limit: 0 });
                assert_eq!(users[1], UserSpec { uid: 2, uuid: "u-2".into(), speed_limit: 0, device_limit: 3 });
                assert_eq!(users[2], UserSpec { uid: 3, uuid: "u-3".into(), speed_limit: 50, device_limit: 2 });
            }
            UserSyncResult::Unchanged => panic!("expected Updated"),
        }
        assert_eq!(client.get_users().await.unwrap(), UserSyncResult::Unchanged);
        assert_eq!(
            client.get_users().await.unwrap(),
            UserSyncResult::Updated(vec![])
        );
        task.abort();
    }

    #[tokio::test]
    async fn panel_client_rejects_http_errors_and_status_fail_across_all_endpoints() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let fail_200 = std::sync::Arc::new(AtomicBool::new(true));
        let fail_200_c = fail_200.clone();

        let (base, task) = spawn_mock_panel(move |_method, _path, _headers, _body| {
            let mode_200 = fail_200_c.load(Ordering::SeqCst);
            async move {
                if mode_200 {
                    (
                        200,
                        vec![("Content-Type".into(), "application/json".into())],
                        br#"{"status":"fail","message":"token is error"}"#.to_vec(),
                    )
                } else {
                    (500, vec![], b"server boom".to_vec())
                }
            }
        })
        .await;

        let mut cfg = test_node_cfg(base);
        cfg.panel_type = PanelType::Xboard;
        let mut client = PanelClient::new(&cfg).unwrap();

        for mode in [true, false] {
            fail_200.store(mode, Ordering::SeqCst);
            assert!(client.get_config().await.is_err());
            assert!(client.get_users().await.is_err());
            assert!(client.get_alive_list().await.is_err());
            assert!(
                client
                    .push_traffic(&[shoes::tunnix::Traffic {
                        uid: 1,
                        up: 10,
                        down: 20
                    }])
                    .await
                    .is_err()
            );
            assert!(
                client
                    .push_alive(&HashMap::from([(1, vec!["1.1.1.1".to_string()])]))
                    .await
                    .is_err()
            );
            assert!(client.push_status(&json!({"cpu": 1})).await.is_err());
        }
        task.abort();
    }

    #[test]
    fn m3_panel_config_parity_fields() {
        // 1. AnyTLS padding_scheme must NOT split on commas inside rules
        let anytls = NodeInfo::parse(
            &json!({
                "protocol": "anytls",
                "server_port": 443,
                "tls": 1,
                "padding_scheme": "stop=8\n0=30-30\n2=400-500,c,500-1000\n",
                "tls_settings": {"server_name": "a.example.com"}
            }),
            PanelType::V2board,
            "",
        )
        .unwrap();
        assert_eq!(
            anytls.padding_scheme,
            vec!["stop=8", "0=30-30", "2=400-500,c,500-1000"]
        );

        // 2. mlkem768x25519plus 1rtt ticket defaults to "0s", and ECH + XFF + Hy2 ignore_client_bandwidth parse cleanly
        let vless = NodeInfo::parse(
            &json!({
                "protocol": "vless",
                "server_port": 443,
                "tls": 1,
                "network": "xhttp",
                "flow": "xtls-rprx-vision",
                "encryption": "mlkem768x25519plus",
                "encryption_settings": {"rtt": "1rtt", "private_key": "abc"},
                "trusted_x_forwarded_for": ["10.0.0.1", "10.0.0.0/8"],
                "tls_settings": {
                    "server_name": "inner.example.com",
                    "ech": "custom",
                    "ech_server_name": "public.example.com",
                    "ech_key": "KEYB64",
                    "ech_config": "CFGB64"
                }
            }),
            PanelType::V2board,
            "",
        )
        .unwrap();
        assert_eq!(
            vless.decryption.as_deref(),
            Some("mlkem768x25519plus.native.0s.abc")
        );
        assert_eq!(
            vless.trusted_x_forwarded_for,
            vec!["10.0.0.1", "10.0.0.0/8"]
        );
        assert_eq!(vless.tls.ech.as_deref(), Some("custom"));
        assert_eq!(vless.tls.ech_server_name.as_deref(), Some("public.example.com"));
        assert_eq!(vless.tls.ech_key.as_deref(), Some("KEYB64"));
        assert_eq!(vless.tls.ech_config.as_deref(), Some("CFGB64"));

        // 3. Hysteria2 ignore_client_bandwidth & SS obfs_settings
        let hy2 = NodeInfo::parse(
            &json!({
                "protocol": "hysteria2",
                "server_port": 8443,
                "up_mbps": "100",
                "down_mbps": 0,
                "ignore_client_bandwidth": true,
                "tls_settings": {"server_name": "hy.example.com"}
            }),
            PanelType::V2board,
            "",
        )
        .unwrap();
        assert_eq!(hy2.up_mbps, 100);
        assert_eq!(hy2.down_mbps, 0);
        assert!(hy2.ignore_client_bandwidth);
    }

    #[test]
    fn route_match_accepts_numeric_ports() {
        let info = NodeInfo::parse(
            &json!({
                "protocol": "vless",
                "server_port": 443,
                "tls": 0,
                "network": "tcp",
                "routes": [
                    {"id": 1, "action": "block_port", "match": [53, 8080, "6881-6889"]}
                ]
            }),
            PanelType::V2board,
            "",
        )
        .unwrap();
        assert_eq!(info.routes.len(), 1);
        assert_eq!(info.routes[0].matches, vec!["53", "8080", "6881-6889"]);
    }

    #[tokio::test]
    async fn push_traffic_aggregates_duplicate_uids() {
        let seen = std::sync::Arc::new(tokio::sync::Mutex::new(None));
        let seen_c = seen.clone();
        let (base, task) = spawn_mock_panel(move |_method, path, _headers, body| {
            let seen = seen_c.clone();
            async move {
                assert!(path.starts_with("/api/v1/server/UniProxy/push"));
                let parsed: Value = serde_json::from_slice(&body).unwrap();
                *seen.lock().await = Some(parsed);
                (200, vec![], br#"{"data":true}"#.to_vec())
            }
        })
        .await;

        let cfg = test_node_cfg(base);
        let client = PanelClient::new(&cfg).unwrap();
        client
            .push_traffic(&[
                shoes::tunnix::Traffic {
                    uid: 42,
                    up: 100,
                    down: 200,
                },
                shoes::tunnix::Traffic {
                    uid: 42,
                    up: 50,
                    down: 75,
                },
            ])
            .await
            .unwrap();
        let body = seen.lock().await.clone().unwrap();
        assert_eq!(body["42"], json!([150, 275]));
        task.abort();
    }

    #[test]
    fn anytls_reality_and_explicit_empty_cert_mode_and_local_cert_override() {
        let anytls_rel = NodeInfo::parse(
            &json!({
                "protocol": "anytls",
                "server_port": 443,
                "tls": 2,
                "tls_settings": {
                    "server_name": "www.apple.com",
                    "private_key": "PK",
                    "short_id": "ab"
                }
            }),
            PanelType::Xiaoboard,
            "v2node",
        )
        .unwrap();
        assert_eq!(anytls_rel.protocol, Protocol::AnyTls);
        assert_eq!(anytls_rel.security, Security::Reality);

        let rev_proxy = NodeInfo::parse(
            &json!({
                "protocol": "vless",
                "server_port": 10000,
                "network": "ws",
                "tls": 1,
                "tls_settings": {"server_name": "cdn.example.com", "cert_mode": ""}
            }),
            PanelType::Xiaoboard,
            "v2node",
        )
        .unwrap();
        assert_eq!(rev_proxy.security, Security::Tls);
        assert_eq!(rev_proxy.tls.cert_mode, "");

        let mut v2b = NodeInfo::parse(
            &json!({
                "server_port": 443,
                "host": "v2b.example.com"
            }),
            PanelType::V2board,
            "trojan",
        )
        .unwrap();
        v2b.apply_local_cert(&crate::config::LocalCertConfig {
            cert_mode: Some("file".into()),
            cert_domain: Some("override.example.com".into()),
            cert_file: Some("/etc/v2node/trojan1.cer".into()),
            key_file: Some("/etc/v2node/trojan1.key".into()),
            provider: None,
            dns_env: None,
            reject_unknown_sni: Some(true),
        });
        assert_eq!(v2b.tls.cert_mode, "file");
        assert_eq!(v2b.tls.cert_file.as_deref(), Some("/etc/v2node/trojan1.cer"));
        assert_eq!(v2b.tls.server_names[0], "override.example.com");
        assert!(v2b.tls.reject_unknown_sni);
    }
}
