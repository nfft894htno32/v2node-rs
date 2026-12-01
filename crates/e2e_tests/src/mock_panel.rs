use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as HyperAutoBuilder;
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use sha1::{Digest as _, Sha1};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use crate::fixtures::{PanelUser, encode_users_json, encode_users_msgpack};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndpointKind {
    V2Config,
    V1Config,
    User,
    Push,
    Alive,
    AliveList,
}

#[derive(Debug, Clone)]
pub enum PanelFault {
    Http500(String),
    Http400(String),
    StatusFail(String),
    CloseConnection,
    CorruptJson(String),
    UaEmpty200,
}

#[derive(Debug, Clone, Default)]
pub struct NodePanelData {
    pub v2_config: Option<Value>,
    pub v1_config: Option<Value>,
    pub users: Vec<PanelUser>,
    pub alivelist: BTreeMap<u64, u64>,
}

#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub timestamp_ms: u128,
    pub state_revision: u64,
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub status_returned: u16,
}

#[derive(Debug, Clone)]
pub struct PushRecord {
    pub timestamp_ms: u128,
    pub node_id: i64,
    pub node_type: Option<String>,
    pub deltas: BTreeMap<u64, [i64; 2]>,
}

#[derive(Debug, Clone)]
pub struct AliveRecord {
    pub timestamp_ms: u128,
    pub node_id: i64,
    pub node_type: Option<String>,
    pub ips: BTreeMap<u64, Vec<String>>,
}

pub struct PanelState {
    pub valid_token: String,
    pub ua_filter_enabled: bool,
    pub ua_strict_mode: bool,
    pub ua_trap_hits: Arc<AtomicUsize>,
    pub state_revision: u64,
    pub nodes: BTreeMap<(i64, Option<String>), NodePanelData>,
    pub requests: Vec<RecordedRequest>,
    pub pushes: Vec<PushRecord>,
    pub alives: Vec<AliveRecord>,
    pub faults: HashMap<EndpointKind, VecDeque<PanelFault>>,
}

impl PanelState {
    fn new(valid_token: String) -> Self {
        Self {
            valid_token,
            ua_filter_enabled: true,
            ua_strict_mode: true,
            ua_trap_hits: Arc::new(AtomicUsize::new(0)),
            state_revision: 0,
            nodes: BTreeMap::new(),
            requests: Vec::new(),
            pushes: Vec::new(),
            alives: Vec::new(),
            faults: HashMap::new(),
        }
    }

    fn lookup_node(&self, node_id: i64, node_type: Option<&str>) -> Option<&NodePanelData> {
        if let Some(nt) = node_type {
            let norm = normalize_node_type(nt);
            return self.nodes.get(&(node_id, Some(norm)));
        }
        if let Some(found) = self.nodes.get(&(node_id, Some("v2node".to_string()))) {
            return Some(found);
        }
        if let Some(found) = self.nodes.get(&(node_id, None)) {
            return Some(found);
        }
        self.nodes
            .iter()
            .find(|((id, _), data)| *id == node_id && data.v2_config.is_some())
            .map(|(_, data)| data)
    }

    fn pop_fault(&mut self, endpoint: EndpointKind) -> Option<PanelFault> {
        self.faults.get_mut(&endpoint).and_then(|q| q.pop_front())
    }
}

pub fn normalize_node_type(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "v2ray" => "vmess".to_string(),
        "hysteria2" => "hysteria".to_string(),
        other => other.to_string(),
    }
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// Mock `wyx2685/v2board` HTTP/HTTPS panel implementing V2 `/api/v2/server/config`
/// and V1 `/api/v1/server/UniProxy/{user,push,alive,alivelist,config}`.
#[derive(Clone)]
pub struct MockPanel {
    addr: SocketAddr,
    is_tls: bool,
    pub state: Arc<RwLock<PanelState>>,
    task: Arc<JoinHandle<()>>,
}

impl MockPanel {
    pub async fn start(valid_token: impl Into<String>) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let state = Arc::new(RwLock::new(PanelState::new(valid_token.into())));
        let state_clone = Arc::clone(&state);

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                let state = Arc::clone(&state_clone);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        handle_panel_request(req, Arc::clone(&state))
                    });
                    let _ = HyperAutoBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        Ok(Self {
            addr,
            is_tls: false,
            state,
            task: Arc::new(task),
        })
    }

    pub async fn start_tls(valid_token: impl Into<String>) -> Result<(Self, String)> {
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["127.0.0.1".into(), "localhost".into()])?;
        let cert_pem = cert.pem();
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)?;
        server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let state = Arc::new(RwLock::new(PanelState::new(valid_token.into())));
        let state_clone = Arc::clone(&state);

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                let state = Arc::clone(&state_clone);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let svc = service_fn(move |req: Request<Incoming>| {
                        handle_panel_request(req, Arc::clone(&state))
                    });
                    let _ = HyperAutoBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                });
            }
        });

        Ok((
            Self {
                addr,
                is_tls: true,
                state,
                task: Arc::new(task),
            },
            cert_pem,
        ))
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn url(&self) -> String {
        let scheme = if self.is_tls { "https" } else { "http" };
        format!("{scheme}://127.0.0.1:{}", self.addr.port())
    }

    pub fn set_v2_config(&self, node_id: i64, cfg: Value) {
        let mut s = self.state.write().unwrap();
        s.state_revision = s.state_revision.saturating_add(1);
        let entry = s.nodes.entry((node_id, Some("v2node".to_string()))).or_default();
        entry.v2_config = Some(cfg);
    }

    pub fn set_v1_config(&self, node_id: i64, node_type: Option<&str>, cfg: Value) {
        let key = (node_id, node_type.map(normalize_node_type));
        let mut s = self.state.write().unwrap();
        s.state_revision = s.state_revision.saturating_add(1);
        let entry = s.nodes.entry(key).or_default();
        entry.v1_config = Some(cfg);
    }

    pub fn set_users(&self, node_id: i64, node_type: Option<&str>, users: Vec<PanelUser>) {
        let key = (
            node_id,
            Some(normalize_node_type(node_type.unwrap_or("v2node"))),
        );
        let mut s = self.state.write().unwrap();
        s.state_revision = s.state_revision.saturating_add(1);
        let entry = s.nodes.entry(key).or_default();
        entry.users = users;
    }

    pub fn set_alivelist(
        &self,
        node_id: i64,
        node_type: Option<&str>,
        alivelist: BTreeMap<u64, u64>,
    ) {
        let key = (
            node_id,
            Some(normalize_node_type(node_type.unwrap_or("v2node"))),
        );
        let mut s = self.state.write().unwrap();
        s.state_revision = s.state_revision.saturating_add(1);
        let entry = s.nodes.entry(key).or_default();
        entry.alivelist = alivelist;
    }

    pub fn inject_fault(&self, endpoint: EndpointKind, fault: PanelFault) {
        let mut s = self.state.write().unwrap();
        s.state_revision = s.state_revision.saturating_add(1);
        s.faults.entry(endpoint).or_default().push_back(fault);
    }

    pub fn state_revision(&self) -> u64 {
        self.state.read().unwrap().state_revision
    }

    pub fn set_ua_filter(&self, enabled: bool, strict_mode: bool) {
        let mut s = self.state.write().unwrap();
        s.ua_filter_enabled = enabled;
        s.ua_strict_mode = strict_mode;
    }

    pub fn ua_trap_hits(&self) -> usize {
        self.state.read().unwrap().ua_trap_hits.load(Ordering::SeqCst)
    }

    pub fn requests_snapshot(&self) -> Vec<RecordedRequest> {
        self.state.read().unwrap().requests.clone()
    }

    pub fn pushes_snapshot(&self) -> Vec<PushRecord> {
        self.state.read().unwrap().pushes.clone()
    }

    pub fn alives_snapshot(&self) -> Vec<AliveRecord> {
        self.state.read().unwrap().alives.clone()
    }

    pub fn total_pushed_for_uid(&self, uid: u64) -> [i64; 2] {
        let s = self.state.read().unwrap();
        let mut total = [0i64; 2];
        for p in &s.pushes {
            if let Some(d) = p.deltas.get(&uid) {
                total[0] += d[0];
                total[1] += d[1];
            }
        }
        total
    }

    pub fn total_pushed_for_node(
        &self,
        node_id: i64,
        node_type: Option<&str>,
        uid: u64,
    ) -> [i64; 2] {
        let norm_nt = node_type.map(normalize_node_type);
        let s = self.state.read().unwrap();
        let mut total = [0i64; 2];
        for p in &s.pushes {
            if p.node_id == node_id
                && norm_nt.as_ref().is_none_or(|nt| p.node_type.as_ref() == Some(nt))
                && let Some(d) = p.deltas.get(&uid)
            {
                total[0] += d[0];
                total[1] += d[1];
            }
        }
        total
    }

    pub fn alives_for_node(&self, node_id: i64, node_type: Option<&str>) -> Vec<AliveRecord> {
        let norm_nt = node_type.map(normalize_node_type);
        self.state
            .read()
            .unwrap()
            .alives
            .iter()
            .filter(|a| {
                a.node_id == node_id
                    && norm_nt.as_ref().is_none_or(|nt| a.node_type.as_ref() == Some(nt))
            })
            .cloned()
            .collect()
    }

    pub async fn wait_for_push(&self, timeout: Duration) -> Result<PushRecord> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(last) = self.state.read().unwrap().pushes.last().cloned() {
                return Ok(last);
            }
            if tokio::time::Instant::now() >= deadline {
                bail!("timed out waiting for /UniProxy/push after {timeout:?}");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    pub async fn wait_for_requests<F>(
        &self,
        predicate: F,
        timeout: Duration,
    ) -> Result<Vec<RecordedRequest>>
    where
        F: Fn(&[RecordedRequest]) -> bool,
    {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let snap = self.requests_snapshot();
            if predicate(&snap) {
                return Ok(snap);
            }
            if tokio::time::Instant::now() >= deadline {
                bail!(
                    "timed out waiting for mock panel request predicate after {timeout:?} (saw {} requests)",
                    snap.len()
                );
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

impl Drop for MockPanel {
    fn drop(&mut self) {
        if Arc::strong_count(&self.task) == 1 {
            self.task.abort();
        }
    }
}

fn extract_params(query: &str, body: &[u8]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        map.insert(k.into_owned(), v.into_owned());
    }
    if let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(body) {
        for (k, v) in obj {
            let s = match v {
                Value::String(s) => s,
                Value::Number(n) => n.to_string(),
                _ => continue,
            };
            map.entry(k).or_insert(s);
        }
    }
    map
}

fn sha1_hex(bytes: &[u8]) -> String {
    hex::encode(Sha1::digest(bytes))
}

fn json_response(status: StatusCode, body: &[u8], etag: Option<&str>) -> Response<Full<Bytes>> {
    let mut builder = Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json");
    if let Some(tag) = etag {
        builder = builder.header(http::header::ETAG, format!("\"{tag}\""));
    }
    builder
        .body(Full::new(Bytes::copy_from_slice(body)))
        .unwrap()
}

fn endpoint_for_path(path: &str) -> Option<EndpointKind> {
    match path {
        "/api/v2/server/config" => Some(EndpointKind::V2Config),
        "/api/v1/server/UniProxy/config" => Some(EndpointKind::V1Config),
        "/api/v1/server/UniProxy/user" => Some(EndpointKind::User),
        "/api/v1/server/UniProxy/push" => Some(EndpointKind::Push),
        "/api/v1/server/UniProxy/alive" => Some(EndpointKind::Alive),
        "/api/v1/server/UniProxy/alivelist" => Some(EndpointKind::AliveList),
        _ => None,
    }
}

async fn handle_panel_request(
    req: Request<Incoming>,
    state: Arc<RwLock<PanelState>>,
) -> std::result::Result<Response<Full<Bytes>>, std::io::Error> {
    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let mut headers = BTreeMap::new();
    for (k, v) in req.headers() {
        if let Ok(s) = v.to_str() {
            headers.insert(k.as_str().to_ascii_lowercase(), s.to_string());
        }
    }

    let body_bytes = match req.into_body().collect().await {
        Ok(collected) => collected.to_bytes().to_vec(),
        Err(e) => return Err(std::io::Error::other(e)),
    };

    let endpoint = endpoint_for_path(&path);
    let params = extract_params(&query, &body_bytes);

    let mut close_conn = false;
    let request_revision;
    let resp = {
        let mut s = state.write().unwrap();
        request_revision = s.state_revision;

        // 1. UAfilter check
        if s.ua_filter_enabled {
            let ua = headers.get("user-agent").map(String::as_str).unwrap_or("");
            let hit = if s.ua_strict_mode {
                ua.contains("python-requests")
            } else {
                ua.find("python-requests").is_some_and(|idx| idx >= 1)
            };
            if hit {
                s.ua_trap_hits.fetch_add(1, Ordering::SeqCst);
                let resp = Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::new()))
                    .unwrap();
                s.requests.push(RecordedRequest {
                    timestamp_ms: now_ms(),
                    state_revision: request_revision,
                    method,
                    path,
                    query,
                    headers,
                    body: body_bytes,
                    status_returned: 200,
                });
                return Ok(resp);
            }
        }

        // 2. Injected faults
        let fault = endpoint.and_then(|ep| s.pop_fault(ep));
        if let Some(f) = fault {
            match f {
                PanelFault::CloseConnection => {
                    close_conn = true;
                    Response::builder()
                        .status(StatusCode::INTERNAL_SERVER_ERROR)
                        .body(Full::new(Bytes::new()))
                        .unwrap()
                }
                PanelFault::Http500(msg) => {
                    let b = serde_json::to_vec(&json!({ "message": msg })).unwrap();
                    json_response(StatusCode::INTERNAL_SERVER_ERROR, &b, None)
                }
                PanelFault::Http400(msg) => {
                    let b = serde_json::to_vec(&json!({ "error": msg })).unwrap();
                    json_response(StatusCode::BAD_REQUEST, &b, None)
                }
                PanelFault::StatusFail(msg) => {
                    let b = serde_json::to_vec(&json!({ "status": "fail", "message": msg })).unwrap();
                    json_response(StatusCode::OK, &b, None)
                }
                PanelFault::CorruptJson(raw) => {
                    json_response(StatusCode::OK, raw.as_bytes(), None)
                }
                PanelFault::UaEmpty200 => Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            }
        } else {
            let token = params.get("token").map(String::as_str).unwrap_or("");
            let node_id: Option<i64> = params.get("node_id").and_then(|v| v.parse().ok());
            let node_type = params.get("node_type").map(String::as_str);
            let if_none_match = headers.get("if-none-match").map(String::as_str);

            match endpoint {
                Some(EndpointKind::V2Config) => {
                    if token.is_empty() {
                        let b = serde_json::to_vec(&json!({ "status": "fail", "message": "token is null" })).unwrap();
                        json_response(StatusCode::OK, &b, None)
                    } else if token != s.valid_token {
                        let b = serde_json::to_vec(&json!({ "status": "fail", "message": "token is error" })).unwrap();
                        json_response(StatusCode::OK, &b, None)
                    } else if let Some(nid) = node_id
                        && let Some(node) = s.lookup_node(nid, node_type)
                        && let Some(cfg) = &node.v2_config
                    {
                        let body = serde_json::to_vec(cfg).unwrap();
                        let etag = sha1_hex(&body);
                        // V2 ServerController.php:105 strictly compares unquoted header === $eTag
                        if if_none_match.is_some_and(|h| h == etag) {
                            Response::builder()
                                .status(StatusCode::NOT_MODIFIED)
                                .header(http::header::ETAG, format!("\"{etag}\""))
                                .body(Full::new(Bytes::new()))
                                .unwrap()
                        } else {
                            json_response(StatusCode::OK, &body, Some(&etag))
                        }
                    } else {
                        let b = serde_json::to_vec(&json!({ "status": "fail", "message": "server is not exist" })).unwrap();
                        json_response(StatusCode::OK, &b, None)
                    }
                }
                Some(ep @ (EndpointKind::V1Config | EndpointKind::User | EndpointKind::Push | EndpointKind::Alive | EndpointKind::AliveList)) => {
                    if token.is_empty() {
                        let b = serde_json::to_vec(&json!({ "message": "token is null" })).unwrap();
                        json_response(StatusCode::INTERNAL_SERVER_ERROR, &b, None)
                    } else if token != s.valid_token {
                        let b = serde_json::to_vec(&json!({ "message": "token is error" })).unwrap();
                        json_response(StatusCode::INTERNAL_SERVER_ERROR, &b, None)
                    } else {
                        let Some(nid) = node_id else {
                            let b = serde_json::to_vec(&json!({ "message": "server is not exist" })).unwrap();
                            let r = json_response(StatusCode::INTERNAL_SERVER_ERROR, &b, None);
                            s.requests.push(RecordedRequest {
                                timestamp_ms: now_ms(),
                                state_revision: request_revision,
                                method,
                                path,
                                query,
                                headers,
                                body: body_bytes,
                                status_returned: r.status().as_u16(),
                            });
                            return Ok(r);
                        };
                        let node_opt = s.lookup_node(nid, node_type).cloned();
                        let Some(node) = node_opt else {
                            let b = serde_json::to_vec(&json!({ "message": "server is not exist" })).unwrap();
                            let r = json_response(StatusCode::INTERNAL_SERVER_ERROR, &b, None);
                            s.requests.push(RecordedRequest {
                                timestamp_ms: now_ms(),
                                state_revision: request_revision,
                                method,
                                path,
                                query,
                                headers,
                                body: body_bytes,
                                status_returned: r.status().as_u16(),
                            });
                            return Ok(r);
                        };

                        match ep {
                            EndpointKind::User => {
                                let wants_msgpack = headers
                                    .get("x-response-format")
                                    .is_some_and(|v| v.contains("msgpack"));
                                let (wire, content_type) = if wants_msgpack {
                                    (
                                        encode_users_msgpack(&node.users).unwrap(),
                                        "application/x-msgpack",
                                    )
                                } else {
                                    (
                                        serde_json::to_vec(&encode_users_json(&node.users)).unwrap(),
                                        "application/json",
                                    )
                                };
                                let etag = sha1_hex(&wire);
                                if if_none_match.is_some_and(|h| h.contains(&etag)) {
                                    Response::builder()
                                        .status(StatusCode::NOT_MODIFIED)
                                        .header(http::header::ETAG, format!("\"{etag}\""))
                                        .body(Full::new(Bytes::new()))
                                        .unwrap()
                                } else {
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(http::header::CONTENT_TYPE, content_type)
                                        .header(http::header::ETAG, format!("\"{etag}\""))
                                        .body(Full::new(Bytes::from(wire)))
                                        .unwrap()
                                }
                            }
                            EndpointKind::Push => {
                                match serde_json::from_slice::<BTreeMap<String, [i64; 2]>>(&body_bytes) {
                                    Ok(raw_map) => {
                                        let mut deltas = BTreeMap::new();
                                        for (k, v) in raw_map {
                                            if let Ok(uid) = k.parse::<u64>() {
                                                deltas.insert(uid, v);
                                            }
                                        }
                                        s.pushes.push(PushRecord {
                                            timestamp_ms: now_ms(),
                                            node_id: nid,
                                            node_type: node_type.map(normalize_node_type),
                                            deltas,
                                        });
                                        let b = serde_json::to_vec(&json!({ "data": true })).unwrap();
                                        json_response(StatusCode::OK, &b, None)
                                    }
                                    Err(_) => {
                                        let b = serde_json::to_vec(&json!({ "error": "Invalid traffic data" })).unwrap();
                                        json_response(StatusCode::BAD_REQUEST, &b, None)
                                    }
                                }
                            }
                            EndpointKind::Alive => {
                                match serde_json::from_slice::<BTreeMap<String, Vec<String>>>(&body_bytes) {
                                    Ok(raw_map) => {
                                        let mut ips = BTreeMap::new();
                                        for (k, v) in raw_map {
                                            if let Ok(uid) = k.parse::<u64>() {
                                                ips.insert(uid, v);
                                            }
                                        }
                                        s.alives.push(AliveRecord {
                                            timestamp_ms: now_ms(),
                                            node_id: nid,
                                            node_type: node_type.map(normalize_node_type),
                                            ips,
                                        });
                                        let b = serde_json::to_vec(&json!({ "data": true })).unwrap();
                                        json_response(StatusCode::OK, &b, None)
                                    }
                                    Err(_) => {
                                        let b = serde_json::to_vec(&json!({ "error": "Invalid online data format" })).unwrap();
                                        json_response(StatusCode::BAD_REQUEST, &b, None)
                                    }
                                }
                            }
                            EndpointKind::AliveList => {
                                let alive_obj: serde_json::Map<String, Value> = node
                                    .alivelist
                                    .iter()
                                    .map(|(k, v)| (k.to_string(), json!(v)))
                                    .collect();
                                let b = serde_json::to_vec(&json!({ "alive": Value::Object(alive_obj) })).unwrap();
                                json_response(StatusCode::OK, &b, None)
                            }
                            EndpointKind::V1Config => {
                                if let Some(cfg) = node.v1_config.as_ref().or(node.v2_config.as_ref()) {
                                    let body = serde_json::to_vec(cfg).unwrap();
                                    let etag = sha1_hex(&body);
                                    if if_none_match.is_some_and(|h| h.contains(&etag)) {
                                        Response::builder()
                                            .status(StatusCode::NOT_MODIFIED)
                                            .header(http::header::ETAG, format!("\"{etag}\""))
                                            .body(Full::new(Bytes::new()))
                                            .unwrap()
                                    } else {
                                        json_response(StatusCode::OK, &body, Some(&etag))
                                    }
                                } else {
                                    let b = serde_json::to_vec(&json!({ "message": "server is not exist" })).unwrap();
                                    json_response(StatusCode::INTERNAL_SERVER_ERROR, &b, None)
                                }
                            }
                            EndpointKind::V2Config => unreachable!(),
                        }
                    }
                }
                None => {
                    let b = serde_json::to_vec(&json!({ "message": "not found" })).unwrap();
                    json_response(StatusCode::NOT_FOUND, &b, None)
                }
            }
        }
        };

    let status_returned = if close_conn { 0 } else { resp.status().as_u16() };
    {
        let mut s = state.write().unwrap();
        s.requests.push(RecordedRequest {
            timestamp_ms: now_ms(),
            state_revision: request_revision,
            method,
            path,
            query,
            headers,
            body: body_bytes,
            status_returned,
        });
    }

    if close_conn {
        return Err(std::io::Error::other("injected connection close"));
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{V2ConfigBuilder, decode_users_msgpack};

    fn http_client() -> reqwest::Client {
        reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn ua_filter_traps_python_requests_with_empty_200() {
        let panel = MockPanel::start("tok").await.unwrap();
        panel.set_v2_config(1, V2ConfigBuilder::new("vless", 10001).build());
        let resp = http_client()
            .get(format!("{}/api/v2/server/config?token=tok&node_id=1", panel.url()))
            .header("User-Agent", "python-requests/2.31.0")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "");
        assert_eq!(panel.ua_trap_hits(), 1);
    }

    #[tokio::test]
    async fn v2_config_auth_errors_return_http_200_status_fail() {
        let panel = MockPanel::start("secret").await.unwrap();
        let resp = http_client()
            .get(format!("{}/api/v2/server/config?token=wrong&node_id=1", panel.url()))
            .header("User-Agent", "v2node-rs/test")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["status"], "fail");
        assert_eq!(body["message"], "token is error");
    }

    #[tokio::test]
    async fn v2_config_etag_requires_unquoted_if_none_match() {
        let panel = MockPanel::start("tok").await.unwrap();
        panel.set_v2_config(1, V2ConfigBuilder::new("vless", 10001).build());
        let url = format!("{}/api/v2/server/config?token=tok&node_id=1", panel.url());
        let r1 = http_client()
            .get(&url)
            .header("User-Agent", "v2node-rs/test")
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), 200);
        let quoted_etag = r1.headers().get("etag").unwrap().to_str().unwrap().to_string();
        assert!(quoted_etag.starts_with('"') && quoted_etag.ends_with('"'));
        let unquoted = quoted_etag.trim_matches('"');

        // Quoted If-None-Match does NOT match ServerController.php === $eTag -> 200
        let r_quoted = http_client()
            .get(&url)
            .header("User-Agent", "v2node-rs/test")
            .header("If-None-Match", &quoted_etag)
            .send()
            .await
            .unwrap();
        assert_eq!(r_quoted.status(), 200);

        // Unquoted If-None-Match triggers 304
        let r_unquoted = http_client()
            .get(&url)
            .header("User-Agent", "v2node-rs/test")
            .header("If-None-Match", unquoted)
            .send()
            .await
            .unwrap();
        assert_eq!(r_unquoted.status(), 304);
    }

    #[tokio::test]
    async fn v1_auth_error_returns_http_500() {
        let panel = MockPanel::start("tok").await.unwrap();
        let resp = http_client()
            .get(format!("{}/api/v1/server/UniProxy/user?token=bad&node_id=1&node_type=v2node", panel.url()))
            .header("User-Agent", "v2node-rs/test")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 500);
    }

    #[tokio::test]
    async fn v1_user_msgpack_and_empty_vs_304() {
        let panel = MockPanel::start("tok").await.unwrap();
        panel.set_users(
            1,
            Some("v2node"),
            vec![PanelUser::new(7, "11111111-1111-1111-1111-111111111111")],
        );
        let url = format!(
            "{}/api/v1/server/UniProxy/user?token=tok&node_id=1&node_type=v2node",
            panel.url()
        );
        let r1 = http_client()
            .get(&url)
            .header("User-Agent", "v2node-rs/test")
            .header("X-Response-Format", "msgpack")
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), 200);
        assert_eq!(
            r1.headers().get("content-type").unwrap().to_str().unwrap(),
            "application/x-msgpack"
        );
        let etag = r1
            .headers()
            .get("etag")
            .unwrap()
            .to_str()
            .unwrap()
            .trim_matches('"')
            .to_string();
        let bytes = r1.bytes().await.unwrap();
        let users = decode_users_msgpack(&bytes).unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].id, 7);

        let r304 = http_client()
            .get(&url)
            .header("User-Agent", "v2node-rs/test")
            .header("X-Response-Format", "msgpack")
            .header("If-None-Match", &etag)
            .send()
            .await
            .unwrap();
        assert_eq!(r304.status(), 304);

        // Clearing users returns HTTP 200 empty users list (different ETag)
        panel.set_users(1, Some("v2node"), vec![]);
        let r_empty = http_client()
            .get(&url)
            .header("User-Agent", "v2node-rs/test")
            .header("X-Response-Format", "msgpack")
            .header("If-None-Match", &etag)
            .send()
            .await
            .unwrap();
        assert_eq!(r_empty.status(), 200);
        let empty_users = decode_users_msgpack(&r_empty.bytes().await.unwrap()).unwrap();
        assert!(empty_users.is_empty());
    }

    #[tokio::test]
    async fn push_fault_injection_validation_and_alivelist_empty_object() {
        let panel = MockPanel::start("tok").await.unwrap();
        panel.set_v2_config(1, V2ConfigBuilder::new("vless", 10001).build());

        panel.inject_fault(EndpointKind::Push, PanelFault::Http500("boom".into()));
        let r_err = http_client()
            .post(format!("{}/api/v1/server/UniProxy/push?token=tok&node_id=1&node_type=v2node", panel.url()))
            .header("User-Agent", "v2node-rs/test")
            .json(&json!({"1": [100, 200]}))
            .send()
            .await
            .unwrap();
        assert_eq!(r_err.status(), 500);

        let r_bad = http_client()
            .post(format!("{}/api/v1/server/UniProxy/push?token=tok&node_id=1&node_type=v2node", panel.url()))
            .header("User-Agent", "v2node-rs/test")
            .body("not-json")
            .send()
            .await
            .unwrap();
        assert_eq!(r_bad.status(), 400);

        let r_ok = http_client()
            .post(format!("{}/api/v1/server/UniProxy/push?token=tok&node_id=1&node_type=v2node", panel.url()))
            .header("User-Agent", "v2node-rs/test")
            .json(&json!({"1": [100, 200]}))
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok.status(), 200);
        assert_eq!(panel.total_pushed_for_uid(1), [100, 200]);

        let r_alive_list = http_client()
            .get(format!("{}/api/v1/server/UniProxy/alivelist?token=tok&node_id=1&node_type=v2node", panel.url()))
            .header("User-Agent", "v2node-rs/test")
            .send()
            .await
            .unwrap();
        assert_eq!(r_alive_list.status(), 200);
        let text = r_alive_list.text().await.unwrap();
        assert_eq!(text, r#"{"alive":{}}"#);
    }

    #[tokio::test]
    async fn v1_user_response_format_msgpack_is_case_sensitive() {
        let panel = MockPanel::start("tok").await.unwrap();
        panel.set_users(
            1,
            Some("v2node"),
            vec![PanelUser::new(1, "11111111-1111-1111-1111-111111111111")],
        );
        let url = format!(
            "{}/api/v1/server/UniProxy/user?token=tok&node_id=1&node_type=v2node",
            panel.url()
        );
        let r_wrong_case = http_client()
            .get(&url)
            .header("User-Agent", "v2node-rs/test")
            .header("X-Response-Format", "MsgPack")
            .send()
            .await
            .unwrap();
        assert_eq!(r_wrong_case.status(), 200);
        assert_eq!(
            r_wrong_case.headers().get("content-type").unwrap().to_str().unwrap(),
            "application/json"
        );

        let r_exact = http_client()
            .get(&url)
            .header("User-Agent", "v2node-rs/test")
            .header("X-Response-Format", "msgpack")
            .send()
            .await
            .unwrap();
        assert_eq!(r_exact.status(), 200);
        assert_eq!(
            r_exact.headers().get("content-type").unwrap().to_str().unwrap(),
            "application/x-msgpack"
        );
    }

    #[tokio::test]
    async fn unified_v2_node_lookup_shares_alivelist_and_rejects_wrong_node_type() {
        let panel = MockPanel::start("tok").await.unwrap();
        panel.set_v2_config(1, V2ConfigBuilder::new("vless", 10001).build());
        panel.set_users(
            1,
            Some("v2node"),
            vec![PanelUser::new(9, "11111111-1111-1111-1111-111111111111")],
        );
        let mut alive = BTreeMap::new();
        alive.insert(9, 2);
        panel.set_alivelist(1, None, alive);

        let ok = http_client()
            .get(format!("{}/api/v1/server/UniProxy/alivelist?token=tok&node_id=1&node_type=v2node", panel.url()))
            .header("User-Agent", "v2node-rs/test")
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), 200);
        let v: Value = ok.json().await.unwrap();
        assert_eq!(v["alive"]["9"], 2);

        let wrong_type = http_client()
            .get(format!("{}/api/v1/server/UniProxy/user?token=tok&node_id=1&node_type=trojan", panel.url()))
            .header("User-Agent", "v2node-rs/test")
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_type.status(), 500);
    }

    #[tokio::test]
    async fn per_node_push_and_alive_aggregation_isolates_nodes() {
        use crate::fixtures::V1ConfigBuilder;

        let panel = MockPanel::start("tok").await.unwrap();
        panel.set_v2_config(1, V2ConfigBuilder::new("vless", 10001).build());
        panel.set_v1_config(
            1,
            Some("hysteria"),
            V1ConfigBuilder::hysteria2(10003, "salamander", "pw").build(),
        );
        panel.set_v1_config(
            2,
            Some("hysteria2"),
            V1ConfigBuilder::hysteria2(10002, "salamander", "pw").build(),
        );

        for (nid, nt, up, down) in [
            (1, "v2node", 100, 200),
            (2, "hysteria2", 300, 400),
            (2, "hysteria", 50, 60),
        ] {
            let r = http_client()
                .post(format!(
                    "{}/api/v1/server/UniProxy/push?token=tok&node_id={nid}&node_type={nt}",
                    panel.url()
                ))
                .header("User-Agent", "v2node-rs/test")
                .json(&json!({ "7": [up, down] }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 200);
        }

        for (nid, nt, ip) in [
            (1, "v2node", "198.51.100.1"),
            (1, "hysteria", "198.51.100.3"),
            (2, "hysteria2", "198.51.100.2"),
        ] {
            let r = http_client()
                .post(format!(
                    "{}/api/v1/server/UniProxy/alive?token=tok&node_id={nid}&node_type={nt}",
                    panel.url()
                ))
                .header("User-Agent", "v2node-rs/test")
                .json(&json!({ "7": [ip] }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 200);
        }

        assert_eq!(panel.total_pushed_for_node(1, Some("v2node"), 7), [100, 200]);
        assert_eq!(panel.total_pushed_for_node(2, Some("hysteria2"), 7), [350, 460]);
        assert_eq!(panel.total_pushed_for_node(2, None, 7), [350, 460]);
        assert_eq!(panel.total_pushed_for_node(1, Some("hysteria2"), 7), [0, 0]);
        assert_eq!(panel.total_pushed_for_uid(7), [450, 660]);

        let a1_v2 = panel.alives_for_node(1, Some("v2node"));
        assert_eq!(a1_v2.len(), 1);
        assert_eq!(a1_v2[0].ips.get(&7).unwrap(), &vec!["198.51.100.1".to_string()]);
        let a1_hy = panel.alives_for_node(1, Some("hysteria2"));
        assert_eq!(a1_hy.len(), 1);
        assert_eq!(a1_hy[0].ips.get(&7).unwrap(), &vec!["198.51.100.3".to_string()]);
        assert_eq!(panel.alives_for_node(1, Some("hysteria")).len(), 1);
        assert_eq!(panel.alives_for_node(1, None).len(), 2);

        let a2 = panel.alives_for_node(2, Some("hysteria2"));
        assert_eq!(a2.len(), 1);
        assert_eq!(a2[0].ips.get(&7).unwrap(), &vec!["198.51.100.2".to_string()]);
        assert!(panel.alives_for_node(2, Some("v2node")).is_empty());
    }
}
