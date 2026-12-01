use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _,
    RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL_NOPAD};
use bytes::Bytes;
use hmac::{Hmac, Mac as _};
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as HyperAutoBuilder;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use rand::RngExt as _;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName, DnType,
    IsCa, Issuer, KeyPair, SanType,
};
use rustls::ServerConfig;
use rustls::pki_types::{
    CertificateDer, CertificateSigningRequestDer, PrivateKeyDer, PrivatePkcs8KeyDer,
};
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::{Digest as _, Sha256};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::FromDer as _;

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;

/// RFC 3986 unreserved characters are `A-Z a-z 0-9 - _ . ~`.
const RFC3986_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

pub fn pct_encode_rfc3986(s: &str) -> String {
    utf8_percent_encode(s, RFC3986_ENCODE_SET).to_string()
}

pub fn normalize_fqdn(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Normalizes a domain (including wildcards like `*.example.com`) to `_acme-challenge.<base>`.
pub fn normalize_acme_challenge_fqdn(domain: &str) -> String {
    let d = normalize_fqdn(domain);
    let base = d.strip_prefix("*.").unwrap_or(&d);
    format!("_acme-challenge.{base}")
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Converts Unix days since 1970-01-01 to `(year, month, day)` UTC (Howard Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

fn utc_date_from_timestamp(ts_secs: i64) -> String {
    let days = ts_secs.div_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

fn const_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ============================================================================
// Shared Mock DNS Store
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxtRecordEntry {
    pub id: String,
    pub zone: String,
    pub fqdn: String,
    pub value: String,
    pub ttl: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DnsProviderKind {
    Cloudflare,
    Aliyun,
    TencentCloud,
    DnspodLegacy,
}

#[derive(Debug, Clone)]
pub struct DnsApiRequestLog {
    pub provider: DnsProviderKind,
    pub method: String,
    pub path: String,
    pub action: String,
    pub auth_verified: bool,
    pub fqdn: Option<String>,
    pub value: Option<String>,
}

#[derive(Debug, Clone)]
pub enum DnsFault {
    HttpStatus(u16, String),
    ProviderErrorJson(String),
}

#[derive(Default)]
struct DnsStoreInner {
    zones: Vec<String>,
    txt_records: BTreeMap<String, Vec<TxtRecordEntry>>,
    request_logs: Vec<DnsApiRequestLog>,
    faults: HashMap<DnsProviderKind, VecDeque<DnsFault>>,
    next_id: u64,
}

#[derive(Clone, Default)]
pub struct MockDnsStore {
    inner: Arc<RwLock<DnsStoreInner>>,
}

impl MockDnsStore {
    pub fn new(zones: &[&str]) -> Self {
        let mut inner = DnsStoreInner::default();
        for z in zones {
            inner.zones.push(normalize_fqdn(z));
        }
        Self {
            inner: Arc::new(RwLock::new(inner)),
        }
    }

    pub fn add_zone(&self, zone: &str) {
        let norm = normalize_fqdn(zone);
        let mut g = self.inner.write().unwrap();
        if !g.zones.contains(&norm) {
            g.zones.push(norm);
        }
    }

    pub fn find_zone_for_fqdn(&self, fqdn: &str) -> Option<String> {
        let norm = normalize_fqdn(fqdn);
        let g = self.inner.read().unwrap();
        g.zones
            .iter()
            .filter(|z| norm == **z || norm.ends_with(&format!(".{z}")))
            .max_by_key(|z| z.len())
            .cloned()
    }

    pub fn has_zone(&self, zone: &str) -> bool {
        let norm = normalize_fqdn(zone);
        self.inner.read().unwrap().zones.contains(&norm)
    }

    pub fn insert_txt(&self, zone: &str, fqdn: &str, value: &str, ttl: u32) -> TxtRecordEntry {
        let mut g = self.inner.write().unwrap();
        g.next_id += 1;
        let id = g.next_id.to_string();
        let norm_fqdn = normalize_fqdn(fqdn);
        let entry = TxtRecordEntry {
            id,
            zone: normalize_fqdn(zone),
            fqdn: norm_fqdn.clone(),
            value: value.to_string(),
            ttl,
        };
        g.txt_records
            .entry(norm_fqdn)
            .or_default()
            .push(entry.clone());
        entry
    }

    pub fn delete_txt_by_id(&self, id: &str) -> bool {
        let mut g = self.inner.write().unwrap();
        let mut deleted = false;
        g.txt_records.retain(|_, list| {
            let before = list.len();
            list.retain(|r| r.id != id);
            if list.len() != before {
                deleted = true;
            }
            !list.is_empty()
        });
        deleted
    }

    pub fn list_txt_in_zone(&self, zone: &str) -> Vec<TxtRecordEntry> {
        let norm_zone = normalize_fqdn(zone);
        let g = self.inner.read().unwrap();
        g.txt_records
            .values()
            .flatten()
            .filter(|r| r.zone == norm_zone)
            .cloned()
            .collect()
    }

    pub fn txt_values(&self, fqdn: &str) -> Vec<String> {
        let norm = normalize_fqdn(fqdn);
        self.inner
            .read()
            .unwrap()
            .txt_records
            .get(&norm)
            .map(|list| list.iter().map(|r| r.value.clone()).collect())
            .unwrap_or_default()
    }

    pub fn all_txt_fqdns(&self) -> Vec<String> {
        self.inner
            .read()
            .unwrap()
            .txt_records
            .keys()
            .cloned()
            .collect()
    }

    pub fn inject_fault(&self, provider: DnsProviderKind, fault: DnsFault) {
        self.inner
            .write()
            .unwrap()
            .faults
            .entry(provider)
            .or_default()
            .push_back(fault);
    }

    fn pop_fault(&self, provider: DnsProviderKind) -> Option<DnsFault> {
        self.inner
            .write()
            .unwrap()
            .faults
            .get_mut(&provider)
            .and_then(|q| q.pop_front())
    }

    fn record_log(&self, log: DnsApiRequestLog) {
        self.inner.write().unwrap().request_logs.push(log);
    }

    pub fn logs_snapshot(&self) -> Vec<DnsApiRequestLog> {
        self.inner.read().unwrap().request_logs.clone()
    }
}

// ============================================================================
// Mock DoH Server (RFC 8484 JSON API)
// ============================================================================

pub struct MockDohServer {
    addr: SocketAddr,
    is_tls: bool,
    task: JoinHandle<()>,
}

impl MockDohServer {
    pub async fn start(store: MockDnsStore) -> Result<Self> {
        Self::start_inner(store, None).await
    }

    pub async fn start_with_tls(store: MockDnsStore, tls_cfg: Arc<ServerConfig>) -> Result<Self> {
        Self::start_inner(store, Some(TlsAcceptor::from(tls_cfg))).await
    }

    async fn start_inner(store: MockDnsStore, acceptor: Option<TlsAcceptor>) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let is_tls = acceptor.is_some();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let store = store.clone();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        handle_doh_request(req, store.clone())
                    });
                    if let Some(acc) = acceptor {
                        if let Ok(tls) = acc.accept(stream).await {
                            let _ = HyperAutoBuilder::new(TokioExecutor::new())
                                .serve_connection(TokioIo::new(tls), svc)
                                .await;
                        }
                    } else {
                        let _ = HyperAutoBuilder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    }
                });
            }
        });
        Ok(Self { addr, is_tls, task })
    }

    pub fn url(&self) -> String {
        let scheme = if self.is_tls { "https" } else { "http" };
        format!("{scheme}://127.0.0.1:{}/dns-query", self.addr.port())
    }
}

impl Drop for MockDohServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn handle_doh_request(
    req: Request<Incoming>,
    store: MockDnsStore,
) -> std::result::Result<Response<Full<Bytes>>, hyper::Error> {
    let query = req.uri().query().unwrap_or("");
    let mut name = String::new();
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        if k == "name" {
            name = normalize_fqdn(&v);
        }
    }
    let values = store.txt_values(&name);
    let answers: Vec<Value> = values
        .into_iter()
        .map(|val| {
            json!({
                "name": name,
                "type": 16,
                "TTL": 60,
                "data": format!("\"{val}\""),
            })
        })
        .collect();
    let body = json!({
        "Status": 0,
        "Answer": answers,
    })
    .to_string();
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, "application/dns-json")
        .body(Full::new(Bytes::from(body)))
        .unwrap())
}

// ============================================================================
// Mock ACME RFC 8555 Server
// ============================================================================

#[derive(Debug, Clone)]
pub struct OrderSnapshot {
    pub id: String,
    pub identifiers: Vec<String>,
    pub status: String,
    pub csr_sans: Vec<String>,
    pub cert_pem: Option<String>,
}

struct AcmeAccount {
    kid: String,
    jwk: Value,
    thumbprint: String,
}

struct AcmeAuthz {
    #[allow(dead_code)]
    id: String,
    domain: String,
    wildcard: bool,
    status: String,
    challenge_id: String,
    token: String,
    challenge_status: String,
}

struct AcmeOrder {
    id: String,
    account_kid: String,
    identifiers: Vec<String>,
    authz_ids: Vec<String>,
    status: String,
    csr_sans: Vec<String>,
    cert_pem: Option<String>,
}

struct AcmeInner {
    base_url: String,
    ca_cert_pem: String,
    ca_issuer: Issuer<'static, KeyPair>,
    active_nonces: HashSet<String>,
    accounts: HashMap<String, AcmeAccount>,
    orders: HashMap<String, AcmeOrder>,
    authzs: HashMap<String, AcmeAuthz>,
    challenge_to_authz: HashMap<String, String>,
    injected_finalize_error: VecDeque<(String, String)>,
    next_id: u64,
}

pub struct MockAcmeServer {
    addr: SocketAddr,
    ca_cert_pem: String,
    server_tls_cfg: Arc<ServerConfig>,
    inner: Arc<RwLock<AcmeInner>>,
    task: JoinHandle<()>,
}

impl MockAcmeServer {
    pub async fn start(dns_store: MockDnsStore) -> Result<Self> {
        let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "E2E Mock ACME Root CA");
        ca_params.distinguished_name = dn;
        let ca_key = KeyPair::generate()?;
        let ca_cert = ca_params.self_signed(&ca_key)?;
        let ca_cert_pem = ca_cert.pem();
        let ca_issuer = Issuer::new(ca_params, ca_key);

        let mut srv_params =
            CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".to_string()])?;
        srv_params.subject_alt_names.push(SanType::IpAddress(
            "127.0.0.1".parse().unwrap(),
        ));
        let srv_key = KeyPair::generate()?;
        let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer)?;

        let cert_der = CertificateDer::from(srv_cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der()));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)?;
        server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let server_tls_cfg = Arc::new(server_cfg);
        let acceptor = TlsAcceptor::from(Arc::clone(&server_tls_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let base_url = format!("https://127.0.0.1:{}", addr.port());

        let inner = Arc::new(RwLock::new(AcmeInner {
            base_url,
            ca_cert_pem: ca_cert_pem.clone(),
            ca_issuer,
            active_nonces: HashSet::new(),
            accounts: HashMap::new(),
            orders: HashMap::new(),
            authzs: HashMap::new(),
            challenge_to_authz: HashMap::new(),
            injected_finalize_error: VecDeque::new(),
            next_id: 0,
        }));

        let inner_clone = Arc::clone(&inner);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let inner = Arc::clone(&inner_clone);
                let dns_store = dns_store.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let svc = service_fn(move |req: Request<Incoming>| {
                        handle_acme_request(req, Arc::clone(&inner), dns_store.clone())
                    });
                    let _ = HyperAutoBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                });
            }
        });

        Ok(Self {
            addr,
            ca_cert_pem,
            server_tls_cfg,
            inner,
            task,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn base_url(&self) -> String {
        format!("https://127.0.0.1:{}", self.addr.port())
    }

    pub fn directory_url(&self) -> String {
        format!("{}/directory", self.base_url())
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    pub fn server_tls_config(&self) -> Arc<ServerConfig> {
        Arc::clone(&self.server_tls_cfg)
    }

    pub fn inject_finalize_error(&self, urn_type: impl Into<String>, detail: impl Into<String>) {
        self.inner
            .write()
            .unwrap()
            .injected_finalize_error
            .push_back((urn_type.into(), detail.into()));
    }

    pub fn issued_orders(&self) -> Vec<OrderSnapshot> {
        self.inner
            .read()
            .unwrap()
            .orders
            .values()
            .map(|o| OrderSnapshot {
                id: o.id.clone(),
                identifiers: o.identifiers.clone(),
                status: o.status.clone(),
                csr_sans: o.csr_sans.clone(),
                cert_pem: o.cert_pem.clone(),
            })
            .collect()
    }
}

impl Drop for MockAcmeServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn mint_nonce(inner: &mut AcmeInner) -> String {
    let mut rnd = [0u8; 16];
    rand::rng().fill(&mut rnd);
    let nonce = B64_URL_NOPAD.encode(rnd);
    inner.active_nonces.insert(nonce.clone());
    nonce
}

fn acme_error_response(
    status: StatusCode,
    err_type: &str,
    detail: &str,
    nonce: &str,
) -> Response<Full<Bytes>> {
    let body = json!({
        "type": err_type,
        "detail": detail,
        "status": status.as_u16(),
    })
    .to_string();
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/problem+json")
        .header("Replay-Nonce", nonce)
        .header(http::header::CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

fn jwk_thumbprint(jwk: &Value) -> Result<String> {
    let kty = jwk["kty"].as_str().context("JWK missing kty")?;
    let canonical = match kty {
        "EC" => {
            let crv = jwk["crv"].as_str().context("EC JWK missing crv")?;
            let x = jwk["x"].as_str().context("EC JWK missing x")?;
            let y = jwk["y"].as_str().context("EC JWK missing y")?;
            json!({ "crv": crv, "kty": "EC", "x": x, "y": y }).to_string()
        }
        "RSA" => {
            let e = jwk["e"].as_str().context("RSA JWK missing e")?;
            let n = jwk["n"].as_str().context("RSA JWK missing n")?;
            json!({ "e": e, "kty": "RSA", "n": n }).to_string()
        }
        other => bail!("unsupported JWK kty: {other}"),
    };
    Ok(B64_URL_NOPAD.encode(Sha256::digest(canonical.as_bytes())))
}

fn encode_der_integer_unsigned(bytes: &[u8]) -> Vec<u8> {
    let trimmed = match bytes.iter().position(|&b| b != 0) {
        Some(idx) => &bytes[idx..],
        None => &[0u8],
    };
    let mut out = Vec::with_capacity(trimmed.len() + 4);
    out.push(0x02);
    let needs_pad = (trimmed[0] & 0x80) != 0;
    let total_len = trimmed.len() + usize::from(needs_pad);
    encode_der_len(total_len, &mut out);
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
    out
}

fn encode_der_len(len: usize, out: &mut Vec<u8>) {
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
}

fn verify_jws_signature(alg: &str, jwk: &Value, signing_input: &[u8], sig: &[u8]) -> Result<()> {
    match alg {
        "ES256" => {
            let x = B64_URL_NOPAD
                .decode(jwk["x"].as_str().context("EC JWK x")?)
                .context("decode EC x")?;
            let y = B64_URL_NOPAD
                .decode(jwk["y"].as_str().context("EC JWK y")?)
                .context("decode EC y")?;
            if x.len() != 32 || y.len() != 32 {
                bail!("unexpected P-256 coordinate lengths");
            }
            let mut pub_uncompressed = Vec::with_capacity(65);
            pub_uncompressed.push(0x04);
            pub_uncompressed.extend_from_slice(&x);
            pub_uncompressed.extend_from_slice(&y);
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &pub_uncompressed)
                .verify(signing_input, sig)
                .map_err(|_| anyhow::anyhow!("ES256 signature verification failed"))
        }
        "RS256" => {
            let n = B64_URL_NOPAD
                .decode(jwk["n"].as_str().context("RSA JWK n")?)
                .context("decode RSA n")?;
            let e = B64_URL_NOPAD
                .decode(jwk["e"].as_str().context("RSA JWK e")?)
                .context("decode RSA e")?;
            let mut inner_der = encode_der_integer_unsigned(&n);
            inner_der.extend_from_slice(&encode_der_integer_unsigned(&e));
            let mut rsa_pub_der = Vec::with_capacity(inner_der.len() + 4);
            rsa_pub_der.push(0x30);
            encode_der_len(inner_der.len(), &mut rsa_pub_der);
            rsa_pub_der.extend_from_slice(&inner_der);
            UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &rsa_pub_der)
                .verify(signing_input, sig)
                .map_err(|_| anyhow::anyhow!("RS256 signature verification failed"))
        }
        other => bail!("unsupported JWS alg: {other}"),
    }
}

struct VerifiedJws {
    kid: Option<String>,
    jwk: Value,
    thumbprint: String,
    payload: Vec<u8>,
}

fn verify_jws_request(
    inner: &mut AcmeInner,
    expected_url: &str,
    body: &[u8],
) -> std::result::Result<VerifiedJws, (StatusCode, String, String)> {
    let jws: Value = serde_json::from_slice(body).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:acme:error:malformed".to_string(),
            format!("invalid JWS JSON: {e}"),
        )
    })?;
    let prot_b64 = jws["protected"].as_str().ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:acme:error:malformed".to_string(),
            "missing protected header".to_string(),
        )
    })?;
    let payload_b64 = jws["payload"].as_str().ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:acme:error:malformed".to_string(),
            "missing payload".to_string(),
        )
    })?;
    let sig_b64 = jws["signature"].as_str().ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:acme:error:malformed".to_string(),
            "missing signature".to_string(),
        )
    })?;

    let prot_bytes = B64_URL_NOPAD.decode(prot_b64).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:acme:error:malformed".to_string(),
            format!("decode protected b64: {e}"),
        )
    })?;
    let prot: Value = serde_json::from_slice(&prot_bytes).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:acme:error:malformed".to_string(),
            format!("parse protected JSON: {e}"),
        )
    })?;

    let nonce = prot["nonce"].as_str().unwrap_or("");
    if nonce.is_empty() || !inner.active_nonces.remove(nonce) {
        return Err((
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:acme:error:badNonce".to_string(),
            "missing or stale Replay-Nonce".to_string(),
        ));
    }

    let url = prot["url"].as_str().unwrap_or("");
    if url != expected_url {
        return Err((
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:acme:error:malformed".to_string(),
            format!("JWS url {url:?} != expected {expected_url:?}"),
        ));
    }

    let alg = prot["alg"].as_str().unwrap_or("");
    let (kid, jwk, thumbprint) = if let Some(kid_str) = prot["kid"].as_str() {
        let acct = inner.accounts.get(kid_str).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "urn:ietf:params:acme:error:accountDoesNotExist".to_string(),
                format!("unknown kid {kid_str}"),
            )
        })?;
        (
            Some(acct.kid.clone()),
            acct.jwk.clone(),
            acct.thumbprint.clone(),
        )
    } else if !prot["jwk"].is_null() {
        let jwk = prot["jwk"].clone();
        let tp = jwk_thumbprint(&jwk).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                "urn:ietf:params:acme:error:malformed".to_string(),
                format!("invalid JWK: {e}"),
            )
        })?;
        (None, jwk, tp)
    } else {
        return Err((
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:acme:error:malformed".to_string(),
            "JWS missing kid and jwk".to_string(),
        ));
    };

    let sig = B64_URL_NOPAD.decode(sig_b64).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:acme:error:malformed".to_string(),
            format!("decode signature: {e}"),
        )
    })?;
    let signing_input = format!("{prot_b64}.{payload_b64}");
    verify_jws_signature(alg, &jwk, signing_input.as_bytes(), &sig).map_err(|e| {
        (
            StatusCode::FORBIDDEN,
            "urn:ietf:params:acme:error:unauthorized".to_string(),
            format!("JWS signature invalid: {e}"),
        )
    })?;

    let payload = if payload_b64.is_empty() {
        Vec::new()
    } else {
        B64_URL_NOPAD.decode(payload_b64).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                "urn:ietf:params:acme:error:malformed".to_string(),
                format!("decode payload: {e}"),
            )
        })?
    };

    Ok(VerifiedJws {
        kid,
        jwk,
        thumbprint,
        payload,
    })
}

fn extract_csr_dns_sans(csr_der: &[u8]) -> Result<Vec<String>> {
    let (_, csr) = X509CertificationRequest::from_der(csr_der)
        .map_err(|e| anyhow::anyhow!("parse CSR DER: {e:?}"))?;
    csr.verify_signature()
        .map_err(|e| anyhow::anyhow!("CSR signature invalid: {e:?}"))?;
    let mut sans = Vec::new();
    if let Some(exts) = csr.requested_extensions() {
        for ext in exts {
            if let ParsedExtension::SubjectAlternativeName(san) = ext {
                for name in &san.general_names {
                    if let GeneralName::DNSName(dns) = name {
                        sans.push(normalize_fqdn(dns));
                    }
                }
            }
        }
    }
    Ok(sans)
}

async fn handle_acme_request(
    req: Request<Incoming>,
    inner_lock: Arc<RwLock<AcmeInner>>,
    dns_store: MockDnsStore,
) -> std::result::Result<Response<Full<Bytes>>, hyper::Error> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let body_bytes = match req.into_body().collect().await {
        Ok(b) => b.to_bytes().to_vec(),
        Err(_) => Vec::new(),
    };

    let mut inner = inner_lock.write().unwrap();
    let base = inner.base_url.clone();

    if method == http::Method::GET && path == "/directory" {
        let doc = json!({
            "newNonce": format!("{base}/new-nonce"),
            "newAccount": format!("{base}/new-account"),
            "newOrder": format!("{base}/new-order"),
            "revokeCert": format!("{base}/revoke-cert"),
            "keyChange": format!("{base}/key-change"),
        })
        .to_string();
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(doc)))
            .unwrap());
    }

    if (method == http::Method::HEAD || method == http::Method::GET) && path == "/new-nonce" {
        let nonce = mint_nonce(&mut inner);
        let status = if method == http::Method::HEAD {
            StatusCode::OK
        } else {
            StatusCode::NO_CONTENT
        };
        return Ok(Response::builder()
            .status(status)
            .header("Replay-Nonce", nonce)
            .header(http::header::CACHE_CONTROL, "no-store")
            .body(Full::new(Bytes::new()))
            .unwrap());
    }

    if method != http::Method::POST {
        let nonce = mint_nonce(&mut inner);
        return Ok(acme_error_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "urn:ietf:params:acme:error:malformed",
            "expected POST",
            &nonce,
        ));
    }

    let expected_url = format!("{base}{path}");
    let verified = match verify_jws_request(&mut inner, &expected_url, &body_bytes) {
        Ok(v) => v,
        Err((status, err_type, detail)) => {
            let nonce = mint_nonce(&mut inner);
            return Ok(acme_error_response(status, &err_type, &detail, &nonce));
        }
    };
    let next_nonce = mint_nonce(&mut inner);

    if path == "/new-account" {
        inner.next_id += 1;
        let id = inner.next_id;
        let kid = format!("{base}/acct/{id}");
        inner.accounts.insert(
            kid.clone(),
            AcmeAccount {
                kid: kid.clone(),
                jwk: verified.jwk,
                thumbprint: verified.thumbprint,
            },
        );
        let resp_body = json!({
            "status": "valid",
            "orders": format!("{kid}/orders"),
        })
        .to_string();
        return Ok(Response::builder()
            .status(StatusCode::CREATED)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::LOCATION, kid)
            .header("Replay-Nonce", next_nonce)
            .body(Full::new(Bytes::from(resp_body)))
            .unwrap());
    }

    if path == "/new-order" {
        let Some(account_kid) = verified.kid else {
            return Ok(acme_error_response(
                StatusCode::BAD_REQUEST,
                "urn:ietf:params:acme:error:malformed",
                "new-order requires kid",
                &next_nonce,
            ));
        };
        let Ok(payload_json) = serde_json::from_slice::<Value>(&verified.payload) else {
            return Ok(acme_error_response(
                StatusCode::BAD_REQUEST,
                "urn:ietf:params:acme:error:malformed",
                "invalid new-order JSON",
                &next_nonce,
            ));
        };
        let Some(idents) = payload_json["identifiers"].as_array() else {
            return Ok(acme_error_response(
                StatusCode::BAD_REQUEST,
                "urn:ietf:params:acme:error:malformed",
                "missing identifiers",
                &next_nonce,
            ));
        };
        inner.next_id += 1;
        let oid = format!("ord-{}", inner.next_id);
        let mut identifiers = Vec::new();
        let mut authz_ids = Vec::new();
        let mut authz_urls = Vec::new();
        for item in idents {
            let raw_val = item["value"].as_str().unwrap_or("");
            let norm = normalize_fqdn(raw_val);
            if norm.is_empty() {
                continue;
            }
            let wildcard = norm.starts_with("*.");
            let authz_domain = norm.strip_prefix("*.").unwrap_or(&norm).to_string();
            identifiers.push(norm);
            inner.next_id += 1;
            let aid = format!("authz-{}", inner.next_id);
            inner.next_id += 1;
            let cid = format!("chal-{}", inner.next_id);
            let mut tok = [0u8; 24];
            rand::rng().fill(&mut tok);
            let token = B64_URL_NOPAD.encode(tok);
            inner.authzs.insert(
                aid.clone(),
                AcmeAuthz {
                    id: aid.clone(),
                    domain: authz_domain,
                    wildcard,
                    status: "pending".to_string(),
                    challenge_id: cid.clone(),
                    token,
                    challenge_status: "pending".to_string(),
                },
            );
            inner.challenge_to_authz.insert(cid, aid.clone());
            authz_urls.push(format!("{base}/authz/{aid}"));
            authz_ids.push(aid);
        }
        let resp_idents: Vec<Value> = identifiers
            .iter()
            .map(|d| json!({ "type": "dns", "value": d }))
            .collect();
        let finalize_url = format!("{base}/order/{oid}/finalize");
        let order_url = format!("{base}/order/{oid}");
        inner.orders.insert(
            oid.clone(),
            AcmeOrder {
                id: oid.clone(),
                account_kid,
                identifiers,
                authz_ids,
                status: "pending".to_string(),
                csr_sans: Vec::new(),
                cert_pem: None,
            },
        );
        let resp_body = json!({
            "status": "pending",
            "identifiers": resp_idents,
            "authorizations": authz_urls,
            "finalize": finalize_url,
        })
        .to_string();
        return Ok(Response::builder()
            .status(StatusCode::CREATED)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::LOCATION, order_url)
            .header("Replay-Nonce", next_nonce)
            .body(Full::new(Bytes::from(resp_body)))
            .unwrap());
    }

    if let Some(aid) = path.strip_prefix("/authz/") {
        let Some(az) = inner.authzs.get(aid) else {
            return Ok(acme_error_response(
                StatusCode::NOT_FOUND,
                "urn:ietf:params:acme:error:malformed",
                "authz not found",
                &next_nonce,
            ));
        };
        let resp_body = json!({
            "status": az.status,
            "identifier": { "type": "dns", "value": az.domain },
            "wildcard": az.wildcard,
            "challenges": [
                {
                    "type": "dns-01",
                    "url": format!("{base}/challenge/{}", az.challenge_id),
                    "status": az.challenge_status,
                    "token": az.token,
                }
            ]
        })
        .to_string();
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header("Replay-Nonce", next_nonce)
            .body(Full::new(Bytes::from(resp_body)))
            .unwrap());
    }

    if let Some(cid) = path.strip_prefix("/challenge/") {
        let Some(aid) = inner.challenge_to_authz.get(cid).cloned() else {
            return Ok(acme_error_response(
                StatusCode::NOT_FOUND,
                "urn:ietf:params:acme:error:malformed",
                "challenge not found",
                &next_nonce,
            ));
        };
        let (domain, token, chal_url) = {
            let az = inner.authzs.get(&aid).unwrap();
            (
                az.domain.clone(),
                az.token.clone(),
                format!("{base}/challenge/{}", az.challenge_id),
            )
        };
        let key_authz = format!("{token}.{}", verified.thumbprint);
        let expected_txt = B64_URL_NOPAD.encode(Sha256::digest(key_authz.as_bytes()));
        let challenge_fqdn = format!("_acme-challenge.{domain}");
        let txt_vals = dns_store.txt_values(&challenge_fqdn);
        let matched = txt_vals.iter().any(|v| v == &expected_txt);

        if let Some(az) = inner.authzs.get_mut(&aid) {
            if matched {
                az.challenge_status = "valid".to_string();
                az.status = "valid".to_string();
            } else {
                az.challenge_status = "invalid".to_string();
                az.status = "invalid".to_string();
            }
        }

        // Update any orders containing this authz
        let authz_statuses: HashMap<String, String> = inner
            .authzs
            .iter()
            .map(|(k, v)| (k.clone(), v.status.clone()))
            .collect();
        for order in inner.orders.values_mut() {
            if order.authz_ids.contains(&aid) {
                if !matched {
                    order.status = "invalid".to_string();
                } else if order
                    .authz_ids
                    .iter()
                    .all(|id| authz_statuses.get(id).map(String::as_str) == Some("valid"))
                {
                    order.status = "ready".to_string();
                }
            }
        }

        let az = inner.authzs.get(&aid).unwrap();
        let resp_body = if matched {
            json!({
                "type": "dns-01",
                "url": chal_url,
                "status": az.challenge_status,
                "token": az.token,
            })
        } else {
            json!({
                "type": "dns-01",
                "url": chal_url,
                "status": "invalid",
                "token": az.token,
                "error": {
                    "type": "urn:ietf:params:acme:error:unauthorized",
                    "detail": format!("DNS TXT record missing/mismatched at {challenge_fqdn}; got {:?}", txt_vals),
                }
            })
        };

        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header("Link", format!("<{base}/authz/{aid}>;rel=\"up\""))
            .header("Replay-Nonce", next_nonce)
            .body(Full::new(Bytes::from(resp_body.to_string())))
            .unwrap());
    }

    if let Some(rest) = path.strip_prefix("/order/") {
        if let Some(oid) = rest.strip_suffix("/finalize") {
            if let Some((err_type, detail)) = inner.injected_finalize_error.pop_front() {
                return Ok(acme_error_response(
                    StatusCode::BAD_REQUEST,
                    &err_type,
                    &detail,
                    &next_nonce,
                ));
            }
            let Some(order_snap) = inner.orders.get(oid).map(|o| {
                (
                    o.status.clone(),
                    o.identifiers.clone(),
                    o.account_kid.clone(),
                )
            }) else {
                return Ok(acme_error_response(
                    StatusCode::NOT_FOUND,
                    "urn:ietf:params:acme:error:malformed",
                    "order not found",
                    &next_nonce,
                ));
            };
            if verified.kid.as_deref() != Some(order_snap.2.as_str()) {
                return Ok(acme_error_response(
                    StatusCode::FORBIDDEN,
                    "urn:ietf:params:acme:error:unauthorized",
                    "order belongs to different account",
                    &next_nonce,
                ));
            }
            if order_snap.0 != "ready" {
                return Ok(acme_error_response(
                    StatusCode::FORBIDDEN,
                    "urn:ietf:params:acme:error:orderNotReady",
                    &format!("order status is {}, expected ready", order_snap.0),
                    &next_nonce,
                ));
            }
            let Ok(payload_json) = serde_json::from_slice::<Value>(&verified.payload) else {
                return Ok(acme_error_response(
                    StatusCode::BAD_REQUEST,
                    "urn:ietf:params:acme:error:malformed",
                    "invalid finalize JSON",
                    &next_nonce,
                ));
            };
            let Some(csr_b64) = payload_json["csr"].as_str() else {
                return Ok(acme_error_response(
                    StatusCode::BAD_REQUEST,
                    "urn:ietf:params:acme:error:badCSR",
                    "missing csr field",
                    &next_nonce,
                ));
            };
            let Ok(csr_der) = B64_URL_NOPAD.decode(csr_b64) else {
                return Ok(acme_error_response(
                    StatusCode::BAD_REQUEST,
                    "urn:ietf:params:acme:error:badCSR",
                    "invalid base64url CSR",
                    &next_nonce,
                ));
            };
            let csr_sans = match extract_csr_dns_sans(&csr_der) {
                Ok(s) => s,
                Err(e) => {
                    return Ok(acme_error_response(
                        StatusCode::BAD_REQUEST,
                        "urn:ietf:params:acme:error:badCSR",
                        &format!("CSR invalid: {e}"),
                        &next_nonce,
                    ));
                }
            };
            let csr_set: BTreeSet<String> = csr_sans.iter().cloned().collect();
            let order_set: BTreeSet<String> = order_snap.1.iter().cloned().collect();
            if csr_set != order_set {
                return Ok(acme_error_response(
                    StatusCode::BAD_REQUEST,
                    "urn:ietf:params:acme:error:badCSR",
                    &format!(
                        "CSR SANs {:?} do not match order identifiers {:?}",
                        csr_sans, order_snap.1
                    ),
                    &next_nonce,
                ));
            }
            let csr_der_typed = CertificateSigningRequestDer::from(csr_der.as_slice());
            let csr_params = match CertificateSigningRequestParams::from_der(&csr_der_typed) {
                Ok(p) => p,
                Err(e) => {
                    return Ok(acme_error_response(
                        StatusCode::BAD_REQUEST,
                        "urn:ietf:params:acme:error:badCSR",
                        &format!("rcgen CSR parse failed: {e}"),
                        &next_nonce,
                    ));
                }
            };
            let signed = match csr_params.signed_by(&inner.ca_issuer) {
                Ok(c) => c,
                Err(e) => {
                    return Ok(acme_error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "urn:ietf:params:acme:error:serverInternal",
                        &format!("signing failed: {e}"),
                        &next_nonce,
                    ));
                }
            };
            let chain_pem = format!("{}{}", signed.pem(), inner.ca_cert_pem);
            let order = inner.orders.get_mut(oid).unwrap();
            order.csr_sans = csr_sans;
            order.cert_pem = Some(chain_pem);
            order.status = "valid".to_string();

            let resp_idents: Vec<Value> = order
                .identifiers
                .iter()
                .map(|d| json!({ "type": "dns", "value": d }))
                .collect();
            let authz_urls: Vec<String> = order
                .authz_ids
                .iter()
                .map(|aid| format!("{base}/authz/{aid}"))
                .collect();
            let resp_body = json!({
                "status": "valid",
                "identifiers": resp_idents,
                "authorizations": authz_urls,
                "finalize": format!("{base}/order/{oid}/finalize"),
                "certificate": format!("{base}/cert/{oid}"),
            })
            .to_string();
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .header("Replay-Nonce", next_nonce)
                .body(Full::new(Bytes::from(resp_body)))
                .unwrap());
        } else if let Some(order) = inner.orders.get(rest) {
            let resp_idents: Vec<Value> = order
                .identifiers
                .iter()
                .map(|d| json!({ "type": "dns", "value": d }))
                .collect();
            let authz_urls: Vec<String> = order
                .authz_ids
                .iter()
                .map(|aid| format!("{base}/authz/{aid}"))
                .collect();
            let mut obj = json!({
                "status": order.status,
                "identifiers": resp_idents,
                "authorizations": authz_urls,
                "finalize": format!("{base}/order/{}/finalize", order.id),
            });
            if order.cert_pem.is_some() {
                obj["certificate"] = json!(format!("{base}/cert/{}", order.id));
            }
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .header("Replay-Nonce", next_nonce)
                .body(Full::new(Bytes::from(obj.to_string())))
                .unwrap());
        }
    }

    if let Some(oid) = path.strip_prefix("/cert/")
        && let Some(order) = inner.orders.get(oid)
        && let Some(pem) = &order.cert_pem
    {
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(http::header::CONTENT_TYPE, "application/pem-certificate-chain")
            .header("Replay-Nonce", next_nonce)
            .body(Full::new(Bytes::from(pem.clone())))
            .unwrap());
    }

    Ok(acme_error_response(
        StatusCode::NOT_FOUND,
        "urn:ietf:params:acme:error:malformed",
        &format!("unknown ACME path {path}"),
        &next_nonce,
    ))
}

// ============================================================================
// Mock Cloudflare DNS-01 Server
// ============================================================================

#[derive(Clone)]
pub struct CloudflareCredentials {
    pub api_token: Option<String>,
    pub email: Option<String>,
    pub api_key: Option<String>,
}

pub struct MockCloudflareServer {
    addr: SocketAddr,
    is_tls: bool,
    task: JoinHandle<()>,
}

impl MockCloudflareServer {
    pub async fn start(store: MockDnsStore, creds: CloudflareCredentials) -> Result<Self> {
        Self::start_inner(store, creds, None).await
    }

    pub async fn start_tls(
        store: MockDnsStore,
        creds: CloudflareCredentials,
        tls_cfg: Arc<ServerConfig>,
    ) -> Result<Self> {
        Self::start_inner(store, creds, Some(TlsAcceptor::from(tls_cfg))).await
    }

    async fn start_inner(
        store: MockDnsStore,
        creds: CloudflareCredentials,
        acceptor: Option<TlsAcceptor>,
    ) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let is_tls = acceptor.is_some();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let store = store.clone();
                let creds = creds.clone();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        handle_cloudflare_request(req, store.clone(), creds.clone())
                    });
                    if let Some(acc) = acceptor {
                        if let Ok(tls) = acc.accept(stream).await {
                            let _ = HyperAutoBuilder::new(TokioExecutor::new())
                                .serve_connection(TokioIo::new(tls), svc)
                                .await;
                        }
                    } else {
                        let _ = HyperAutoBuilder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    }
                });
            }
        });
        Ok(Self { addr, is_tls, task })
    }

    pub fn api_base(&self) -> String {
        let scheme = if self.is_tls { "https" } else { "http" };
        format!("{scheme}://127.0.0.1:{}/client/v4", self.addr.port())
    }
}

impl Drop for MockCloudflareServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn check_cloudflare_auth(headers: &HeaderMap, creds: &CloudflareCredentials) -> bool {
    if let Some(expected_tok) = &creds.api_token
        && let Some(auth_hdr) = headers.get(http::header::AUTHORIZATION)
        && let Ok(auth_str) = auth_hdr.to_str()
        && let Some(tok) = auth_str.strip_prefix("Bearer ")
        && const_time_eq(tok.trim().as_bytes(), expected_tok.as_bytes())
    {
        return true;
    }
    if let (Some(exp_email), Some(exp_key)) = (&creds.email, &creds.api_key)
        && let (Some(em), Some(key)) = (
            headers.get("x-auth-email").and_then(|v| v.to_str().ok()),
            headers.get("x-auth-key").and_then(|v| v.to_str().ok()),
        )
        && em.trim() == exp_email
        && const_time_eq(key.trim().as_bytes(), exp_key.as_bytes())
    {
        return true;
    }
    false
}

async fn handle_cloudflare_request(
    req: Request<Incoming>,
    store: MockDnsStore,
    creds: CloudflareCredentials,
) -> std::result::Result<Response<Full<Bytes>>, hyper::Error> {
    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let headers = req.headers().clone();
    let body = match req.into_body().collect().await {
        Ok(b) => b.to_bytes().to_vec(),
        Err(_) => Vec::new(),
    };

    let auth_ok = check_cloudflare_auth(&headers, &creds);
    if !auth_ok {
        store.record_log(DnsApiRequestLog {
            provider: DnsProviderKind::Cloudflare,
            method,
            path,
            action: "auth_failed".to_string(),
            auth_verified: false,
            fqdn: None,
            value: None,
        });
        let err = json!({
            "success": false,
            "errors": [{"code": 10000, "message": "Authentication error"}],
        })
        .to_string();
        return Ok(Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(err)))
            .unwrap());
    }

    if let Some(fault) = store.pop_fault(DnsProviderKind::Cloudflare) {
        store.record_log(DnsApiRequestLog {
            provider: DnsProviderKind::Cloudflare,
            method,
            path,
            action: "fault_injected".to_string(),
            auth_verified: true,
            fqdn: None,
            value: None,
        });
        return Ok(match fault {
            DnsFault::HttpStatus(code, msg) => Response::builder()
                .status(StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(msg)))
                .unwrap(),
            DnsFault::ProviderErrorJson(msg) => Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(msg)))
                .unwrap(),
        });
    }

    let api_path = path.strip_prefix("/client/v4").unwrap_or(&path);

    if method == "GET" && api_path == "/zones" {
        let mut zone_name = String::new();
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            if k == "name" {
                zone_name = normalize_fqdn(&v);
            }
        }
        let result = if !zone_name.is_empty() && store.has_zone(&zone_name) {
            vec![json!({ "id": format!("zone-{zone_name}"), "name": zone_name })]
        } else {
            vec![]
        };
        store.record_log(DnsApiRequestLog {
            provider: DnsProviderKind::Cloudflare,
            method,
            path,
            action: "ListZones".to_string(),
            auth_verified: true,
            fqdn: if zone_name.is_empty() { None } else { Some(zone_name) },
            value: None,
        });
        let resp = json!({ "success": true, "result": result }).to_string();
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(resp)))
            .unwrap());
    }

    if let Some(rest) = api_path.strip_prefix("/zones/") {
        if let Some(zid) = rest.strip_suffix("/dns_records") {
            let zone_name = zid.strip_prefix("zone-").unwrap_or(zid).to_string();
            if method == "POST" {
                let Ok(v) = serde_json::from_slice::<Value>(&body) else {
                    return Ok(Response::builder()
                        .status(StatusCode::BAD_REQUEST)
                        .body(Full::new(Bytes::from("{\"success\":false}")))
                        .unwrap());
                };
                let rtype = v["type"].as_str().unwrap_or("");
                let name = normalize_fqdn(v["name"].as_str().unwrap_or(""));
                let content = v["content"].as_str().unwrap_or("").to_string();
                let ttl = v["ttl"].as_u64().unwrap_or(120) as u32;
                if rtype != "TXT" || name.is_empty() {
                    return Ok(Response::builder()
                        .status(StatusCode::BAD_REQUEST)
                        .body(Full::new(Bytes::from("{\"success\":false}")))
                        .unwrap());
                }
                let entry = store.insert_txt(&zone_name, &name, &content, ttl);
                store.record_log(DnsApiRequestLog {
                    provider: DnsProviderKind::Cloudflare,
                    method,
                    path,
                    action: "CreateTxt".to_string(),
                    auth_verified: true,
                    fqdn: Some(entry.fqdn.clone()),
                    value: Some(entry.value.clone()),
                });
                let resp = json!({
                    "success": true,
                    "result": {
                        "id": entry.id,
                        "type": "TXT",
                        "name": entry.fqdn,
                        "content": entry.value,
                        "ttl": entry.ttl,
                    }
                })
                .to_string();
                return Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(resp)))
                    .unwrap());
            } else if method == "GET" {
                let mut filter_name = None;
                for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
                    if k == "name" {
                        filter_name = Some(normalize_fqdn(&v));
                    }
                }
                let list: Vec<Value> = store
                    .list_txt_in_zone(&zone_name)
                    .into_iter()
                    .filter(|r| filter_name.as_ref().is_none_or(|n| &r.fqdn == n))
                    .map(|r| {
                        json!({
                            "id": r.id,
                            "type": "TXT",
                            "name": r.fqdn,
                            "content": r.value,
                            "ttl": r.ttl,
                        })
                    })
                    .collect();
                let resp = json!({ "success": true, "result": list }).to_string();
                return Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(resp)))
                    .unwrap());
            }
        } else if let Some((_zid, rid)) = rest.split_once("/dns_records/")
            && method == "DELETE"
        {
            let rid = rid.to_string();
            let deleted = store.delete_txt_by_id(&rid);
            store.record_log(DnsApiRequestLog {
                provider: DnsProviderKind::Cloudflare,
                method,
                path: path.clone(),
                action: "DeleteTxt".to_string(),
                auth_verified: true,
                fqdn: None,
                value: Some(rid.clone()),
            });
            let resp = json!({ "success": deleted, "result": { "id": rid } }).to_string();
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(resp)))
                .unwrap());
        }
    }

    Ok(Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(Full::new(Bytes::from("{\"success\":false}")))
        .unwrap())
}

// ============================================================================
// Mock Aliyun DNS-01 Server (HMAC-SHA1 RPC 2015-01-09)
// ============================================================================

/// Computes Aliyun RPC `SignatureMethod=HMAC-SHA1` (`SignatureVersion=1.0`) Base64 signature.
pub fn sign_alidns_query(
    method: &str,
    params: &[(String, String)],
    access_key_secret: &str,
) -> String {
    let mut pairs: Vec<(String, String)> = params
        .iter()
        .filter(|(k, _)| k != "Signature")
        .map(|(k, v)| (pct_encode_rfc3986(k), pct_encode_rfc3986(v)))
        .collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let canonical_query = pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let string_to_sign = format!(
        "{}&%2F&{}",
        method.to_ascii_uppercase(),
        pct_encode_rfc3986(&canonical_query)
    );
    let key = format!("{access_key_secret}&");
    let mut mac = HmacSha1::new_from_slice(key.as_bytes()).expect("HMAC-SHA1 key");
    mac.update(string_to_sign.as_bytes());
    B64_STD.encode(mac.finalize().into_bytes())
}

pub fn verify_alidns_hmac_sha1(
    method: &str,
    params: &[(String, String)],
    expected_access_key_id: &str,
    access_key_secret: &str,
) -> std::result::Result<(), String> {
    let get = |name: &str| -> Option<&str> {
        params
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    if get("AccessKeyId") != Some(expected_access_key_id) {
        return Err("invalid AccessKeyId".to_string());
    }
    if get("SignatureMethod") != Some("HMAC-SHA1") {
        return Err("SignatureMethod must be HMAC-SHA1".to_string());
    }
    if get("SignatureVersion") != Some("1.0") {
        return Err("SignatureVersion must be 1.0".to_string());
    }
    let sig = get("Signature").ok_or_else(|| "missing Signature".to_string())?;
    let expected = sign_alidns_query(method, params, access_key_secret);
    if !const_time_eq(sig.as_bytes(), expected.as_bytes()) {
        return Err(format!("Signature mismatch: got {sig:?}, expected {expected:?}"));
    }
    Ok(())
}

pub struct MockAliyunDnsServer {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl MockAliyunDnsServer {
    pub async fn start(
        store: MockDnsStore,
        access_key_id: impl Into<String>,
        access_key_secret: impl Into<String>,
    ) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let ak_id = access_key_id.into();
        let ak_sec = access_key_secret.into();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let store = store.clone();
                let ak_id = ak_id.clone();
                let ak_sec = ak_sec.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        handle_aliyun_request(req, store.clone(), ak_id.clone(), ak_sec.clone())
                    });
                    let _ = HyperAutoBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        Ok(Self { addr, task })
    }

    pub fn api_base(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }
}

impl Drop for MockAliyunDnsServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn handle_aliyun_request(
    req: Request<Incoming>,
    store: MockDnsStore,
    expected_ak_id: String,
    ak_secret: String,
) -> std::result::Result<Response<Full<Bytes>>, hyper::Error> {
    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let body = match req.into_body().collect().await {
        Ok(b) => b.to_bytes().to_vec(),
        Err(_) => Vec::new(),
    };

    let mut params: Vec<(String, String)> = Vec::new();
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        params.push((k.into_owned(), v.into_owned()));
    }
    if method.eq_ignore_ascii_case("POST") && !body.is_empty() {
        for (k, v) in url::form_urlencoded::parse(&body) {
            params.push((k.into_owned(), v.into_owned()));
        }
    }

    let get_param = |name: &str| -> Option<String> {
        params
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    };
    let action = get_param("Action").unwrap_or_default();

    if let Err(reason) = verify_alidns_hmac_sha1(&method, &params, &expected_ak_id, &ak_secret) {
        store.record_log(DnsApiRequestLog {
            provider: DnsProviderKind::Aliyun,
            method,
            path,
            action,
            auth_verified: false,
            fqdn: None,
            value: Some(reason.clone()),
        });
        let err = json!({
            "Code": "SignatureDoesNotMatch",
            "Message": format!("Specified signature is not matched with our calculation: {reason}"),
        })
        .to_string();
        return Ok(Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(err)))
            .unwrap());
    }

    if let Some(fault) = store.pop_fault(DnsProviderKind::Aliyun) {
        store.record_log(DnsApiRequestLog {
            provider: DnsProviderKind::Aliyun,
            method,
            path,
            action: if action.is_empty() {
                "fault_injected".to_string()
            } else {
                action
            },
            auth_verified: true,
            fqdn: get_param("DomainName").map(|d| normalize_fqdn(&d)),
            value: None,
        });
        return Ok(match fault {
            DnsFault::HttpStatus(code, msg) => Response::builder()
                .status(StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(msg)))
                .unwrap(),
            DnsFault::ProviderErrorJson(msg) => Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(msg)))
                .unwrap(),
        });
    }

    match action.as_str() {
        "AddDomainRecord" => {
            let domain = normalize_fqdn(&get_param("DomainName").unwrap_or_default());
            let rr = get_param("RR").unwrap_or_else(|| "@".to_string());
            let rtype = get_param("Type").unwrap_or_default();
            let value = get_param("Value").unwrap_or_default();
            if rtype != "TXT" || domain.is_empty() {
                return Ok(Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .body(Full::new(Bytes::from("{\"Code\":\"InvalidParameter\"}")))
                    .unwrap());
            }
            let fqdn = if rr == "@" {
                domain.clone()
            } else {
                format!("{}.{domain}", rr.to_ascii_lowercase())
            };
            let entry = store.insert_txt(&domain, &fqdn, &value, 600);
            store.record_log(DnsApiRequestLog {
                provider: DnsProviderKind::Aliyun,
                method,
                path,
                action,
                auth_verified: true,
                fqdn: Some(entry.fqdn.clone()),
                value: Some(entry.value.clone()),
            });
            let resp = json!({
                "RecordId": entry.id,
                "RequestId": "e2e-alidns-add",
            })
            .to_string();
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(resp)))
                .unwrap())
        }
        "DescribeDomainRecords" => {
            let domain = normalize_fqdn(&get_param("DomainName").unwrap_or_default());
            if !store.has_zone(&domain) {
                store.record_log(DnsApiRequestLog {
                    provider: DnsProviderKind::Aliyun,
                    method,
                    path,
                    action,
                    auth_verified: true,
                    fqdn: Some(domain.clone()),
                    value: Some("InvalidDomainName.NoExist".to_string()),
                });
                let err = json!({
                    "Code": "InvalidDomainName.NoExist",
                    "Message": "The specified domain does not exist.",
                    "RequestId": "e2e-alidns-noexist",
                })
                .to_string();
                return Ok(Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(err)))
                    .unwrap());
            }
            let rr_kw = get_param("RRKeyWord").map(|s| s.to_ascii_lowercase());
            let records: Vec<Value> = store
                .list_txt_in_zone(&domain)
                .into_iter()
                .filter(|r| {
                    let rr = r
                        .fqdn
                        .strip_suffix(&format!(".{}", r.zone))
                        .unwrap_or("@");
                    rr_kw.as_ref().is_none_or(|kw| rr == kw)
                })
                .map(|r| {
                    let rr = r
                        .fqdn
                        .strip_suffix(&format!(".{}", r.zone))
                        .unwrap_or("@");
                    json!({
                        "RecordId": r.id,
                        "RR": rr,
                        "Type": "TXT",
                        "Value": r.value,
                    })
                })
                .collect();
            store.record_log(DnsApiRequestLog {
                provider: DnsProviderKind::Aliyun,
                method,
                path,
                action,
                auth_verified: true,
                fqdn: Some(domain),
                value: None,
            });
            let resp = json!({
                "DomainRecords": { "Record": records },
                "RequestId": "e2e-alidns-desc",
            })
            .to_string();
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(resp)))
                .unwrap())
        }
        "DeleteDomainRecord" => {
            let rid = get_param("RecordId").unwrap_or_default();
            store.delete_txt_by_id(&rid);
            store.record_log(DnsApiRequestLog {
                provider: DnsProviderKind::Aliyun,
                method,
                path,
                action,
                auth_verified: true,
                fqdn: None,
                value: Some(rid.clone()),
            });
            let resp = json!({
                "RecordId": rid,
                "RequestId": "e2e-alidns-del",
            })
            .to_string();
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(resp)))
                .unwrap())
        }
        _ => Ok(Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Full::new(Bytes::from("{\"Code\":\"UnsupportedAction\"}")))
            .unwrap()),
    }
}

// ============================================================================
// Mock TencentCloud v3 (TC3-HMAC-SHA256) & Legacy DNSPod Server
// ============================================================================

/// Builds `TC3-HMAC-SHA256` `Authorization` header value for service `"dnspod"`.
pub fn sign_tc3_request(
    secret_id: &str,
    secret_key: &str,
    timestamp: i64,
    headers: &[(String, String)],
    body: &[u8],
) -> String {
    let date = utc_date_from_timestamp(timestamp);
    let mut hdr_map: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in headers {
        hdr_map.insert(k.trim().to_ascii_lowercase(), v.trim().to_ascii_lowercase());
    }
    let signed_headers = hdr_map.keys().cloned().collect::<Vec<_>>().join(";");
    let mut canonical_headers = String::new();
    for (k, v) in &hdr_map {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
    }
    let hashed_payload = hex::encode(Sha256::digest(body));
    let canonical_request = format!(
        "POST\n/\n\n{canonical_headers}\n{signed_headers}\n{hashed_payload}"
    );
    let credential_scope = format!("{date}/dnspod/tc3_request");
    let hashed_canonical = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!(
        "TC3-HMAC-SHA256\n{timestamp}\n{credential_scope}\n{hashed_canonical}"
    );

    let mut k_date_mac = HmacSha256::new_from_slice(format!("TC3{secret_key}").as_bytes()).unwrap();
    k_date_mac.update(date.as_bytes());
    let k_date = k_date_mac.finalize().into_bytes();

    let mut k_svc_mac = HmacSha256::new_from_slice(&k_date).unwrap();
    k_svc_mac.update(b"dnspod");
    let k_svc = k_svc_mac.finalize().into_bytes();

    let mut k_sign_mac = HmacSha256::new_from_slice(&k_svc).unwrap();
    k_sign_mac.update(b"tc3_request");
    let k_sign = k_sign_mac.finalize().into_bytes();

    let mut sig_mac = HmacSha256::new_from_slice(&k_sign).unwrap();
    sig_mac.update(string_to_sign.as_bytes());
    let sig = hex::encode(sig_mac.finalize().into_bytes());

    format!(
        "TC3-HMAC-SHA256 Credential={secret_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={sig}"
    )
}

pub fn verify_tc3_hmac_sha256(
    headers: &HeaderMap,
    body: &[u8],
    expected_secret_id: &str,
    secret_key: &str,
) -> std::result::Result<(), String> {
    verify_tc3_hmac_sha256_with_authority(headers, None, body, expected_secret_id, secret_key)
}

pub fn verify_tc3_hmac_sha256_with_authority(
    headers: &HeaderMap,
    uri_authority: Option<&str>,
    body: &[u8],
    expected_secret_id: &str,
    secret_key: &str,
) -> std::result::Result<(), String> {
    let auth = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| "missing Authorization header".to_string())?;
    let rest = auth
        .strip_prefix("TC3-HMAC-SHA256 ")
        .ok_or_else(|| "Authorization must start with TC3-HMAC-SHA256".to_string())?;
    let mut credential = None;
    let mut signed_headers = None;
    let mut signature = None;
    for part in rest.split(',') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix("Credential=") {
            credential = Some(v);
        } else if let Some(v) = part.strip_prefix("SignedHeaders=") {
            signed_headers = Some(v);
        } else if let Some(v) = part.strip_prefix("Signature=") {
            signature = Some(v);
        }
    }
    let credential = credential.ok_or_else(|| "missing Credential".to_string())?;
    let signed_headers_str = signed_headers.ok_or_else(|| "missing SignedHeaders".to_string())?;
    let signature = signature.ok_or_else(|| "missing Signature".to_string())?;

    let cred_parts: Vec<&str> = credential.split('/').collect();
    if cred_parts.len() != 4 || cred_parts[2] != "dnspod" || cred_parts[3] != "tc3_request" {
        return Err(format!("invalid Credential scope: {credential}"));
    }
    if cred_parts[0] != expected_secret_id {
        return Err("invalid SecretId".to_string());
    }
    let ts_str = headers
        .get("x-tc-timestamp")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| "missing X-TC-Timestamp".to_string())?;
    let ts: i64 = ts_str
        .parse()
        .map_err(|_| "invalid X-TC-Timestamp".to_string())?;
    if utc_date_from_timestamp(ts) != cred_parts[1] {
        return Err("Credential date mismatches X-TC-Timestamp".to_string());
    }

    let mut hdr_pairs = Vec::new();
    for hname in signed_headers_str.split(';') {
        let h_lower = hname.trim().to_ascii_lowercase();
        let val = headers
            .get(h_lower.as_str())
            .and_then(|v| v.to_str().ok())
            .or_else(|| {
                if h_lower == "host" {
                    uri_authority
                } else {
                    None
                }
            })
            .ok_or_else(|| format!("missing signed header {h_lower}"))?;
        hdr_pairs.push((h_lower, val.to_string()));
    }
    let expected_auth = sign_tc3_request(expected_secret_id, secret_key, ts, &hdr_pairs, body);
    let expected_sig = expected_auth
        .split("Signature=")
        .nth(1)
        .unwrap_or("");
    if !const_time_eq(signature.as_bytes(), expected_sig.as_bytes()) {
        return Err(format!(
            "TC3 signature mismatch: got {signature}, expected {expected_sig}"
        ));
    }
    Ok(())
}

pub struct MockTencentDnsServer {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl MockTencentDnsServer {
    pub async fn start(
        store: MockDnsStore,
        secret_id: impl Into<String>,
        secret_key: impl Into<String>,
        legacy_login_token: impl Into<String>,
    ) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let sid = secret_id.into();
        let skey = secret_key.into();
        let ltok = legacy_login_token.into();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let store = store.clone();
                let sid = sid.clone();
                let skey = skey.clone();
                let ltok = ltok.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        handle_tencent_request(
                            req,
                            store.clone(),
                            sid.clone(),
                            skey.clone(),
                            ltok.clone(),
                        )
                    });
                    let _ = HyperAutoBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        Ok(Self { addr, task })
    }

    pub fn api_base(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }
}

impl Drop for MockTencentDnsServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn handle_tencent_request(
    req: Request<Incoming>,
    store: MockDnsStore,
    expected_sid: String,
    secret_key: String,
    expected_legacy_token: String,
) -> std::result::Result<Response<Full<Bytes>>, hyper::Error> {
    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let authority = req.uri().authority().map(|a| a.as_str().to_string());
    let headers = req.headers().clone();
    let body = match req.into_body().collect().await {
        Ok(b) => b.to_bytes().to_vec(),
        Err(_) => Vec::new(),
    };

    // Legacy DNSPod endpoints: /Domain.Info, /Record.Create, /Record.Remove, /Record.List
    if path.starts_with("/Record.") || path == "/Domain.Info" {
        let mut params = BTreeMap::new();
        for (k, v) in url::form_urlencoded::parse(&body) {
            params.insert(k.into_owned(), v.into_owned());
        }
        let token = params.get("login_token").map(String::as_str).unwrap_or("");
        if !const_time_eq(token.as_bytes(), expected_legacy_token.as_bytes()) {
            store.record_log(DnsApiRequestLog {
                provider: DnsProviderKind::DnspodLegacy,
                method,
                path,
                action: "auth_failed".to_string(),
                auth_verified: false,
                fqdn: None,
                value: None,
            });
            let resp = json!({
                "status": { "code": "-1", "message": "Login failed" }
            })
            .to_string();
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(resp)))
                .unwrap());
        }
        if let Some(fault) = store.pop_fault(DnsProviderKind::DnspodLegacy) {
            store.record_log(DnsApiRequestLog {
                provider: DnsProviderKind::DnspodLegacy,
                method,
                path: path.clone(),
                action: path.trim_start_matches('/').to_string(),
                auth_verified: true,
                fqdn: params.get("domain").map(|d| normalize_fqdn(d)),
                value: None,
            });
            return Ok(match fault {
                DnsFault::HttpStatus(code, msg) => Response::builder()
                    .status(StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
                    .body(Full::new(Bytes::from(msg)))
                    .unwrap(),
                DnsFault::ProviderErrorJson(msg) => Response::builder()
                    .status(StatusCode::OK)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(msg)))
                    .unwrap(),
            });
        }
        match path.as_str() {
            "/Domain.Info" => {
                let domain = normalize_fqdn(params.get("domain").map(String::as_str).unwrap_or(""));
                store.record_log(DnsApiRequestLog {
                    provider: DnsProviderKind::DnspodLegacy,
                    method,
                    path,
                    action: "Domain.Info".to_string(),
                    auth_verified: true,
                    fqdn: Some(domain.clone()),
                    value: None,
                });
                let resp = if store.has_zone(&domain) {
                    json!({
                        "status": { "code": "1", "message": "Action completed successful" },
                        "domain": { "id": 1, "name": domain }
                    })
                } else {
                    json!({
                        "status": { "code": "6", "message": "Domain id invalid or domain does not exist" }
                    })
                }
                .to_string();
                return Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(resp)))
                    .unwrap());
            }
            "/Record.Create" => {
                let domain = normalize_fqdn(params.get("domain").map(String::as_str).unwrap_or(""));
                let sub = params
                    .get("sub_domain")
                    .map(String::as_str)
                    .unwrap_or("@");
                let value = params.get("value").cloned().unwrap_or_default();
                let fqdn = if sub.is_empty() || sub == "@" {
                    domain.clone()
                } else {
                    format!("{}.{domain}", sub.to_ascii_lowercase())
                };
                let entry = store.insert_txt(&domain, &fqdn, &value, 600);
                store.record_log(DnsApiRequestLog {
                    provider: DnsProviderKind::DnspodLegacy,
                    method,
                    path,
                    action: "Record.Create".to_string(),
                    auth_verified: true,
                    fqdn: Some(entry.fqdn.clone()),
                    value: Some(entry.value.clone()),
                });
                let resp = json!({
                    "status": { "code": "1", "message": "Action completed successful" },
                    "record": { "id": entry.id, "name": sub }
                })
                .to_string();
                return Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(resp)))
                    .unwrap());
            }
            "/Record.List" => {
                let domain = normalize_fqdn(params.get("domain").map(String::as_str).unwrap_or(""));
                let sub_filter = params.get("sub_domain").map(|s| s.to_ascii_lowercase());
                let records: Vec<Value> = store
                    .list_txt_in_zone(&domain)
                    .into_iter()
                    .filter(|r| {
                        let sub = r
                            .fqdn
                            .strip_suffix(&format!(".{}", r.zone))
                            .unwrap_or("@");
                        sub_filter.as_ref().is_none_or(|f| sub == f)
                    })
                    .map(|r| {
                        let sub = r
                            .fqdn
                            .strip_suffix(&format!(".{}", r.zone))
                            .unwrap_or("@");
                        json!({
                            "id": r.id,
                            "name": sub,
                            "type": "TXT",
                            "value": r.value,
                        })
                    })
                    .collect();
                store.record_log(DnsApiRequestLog {
                    provider: DnsProviderKind::DnspodLegacy,
                    method,
                    path,
                    action: "Record.List".to_string(),
                    auth_verified: true,
                    fqdn: Some(domain),
                    value: None,
                });
                let resp = json!({
                    "status": { "code": "1", "message": "Action completed successful" },
                    "records": records
                })
                .to_string();
                return Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(resp)))
                    .unwrap());
            }
            "/Record.Remove" => {
                let rid = params.get("record_id").cloned().unwrap_or_default();
                store.delete_txt_by_id(&rid);
                store.record_log(DnsApiRequestLog {
                    provider: DnsProviderKind::DnspodLegacy,
                    method,
                    path,
                    action: "Record.Remove".to_string(),
                    auth_verified: true,
                    fqdn: None,
                    value: Some(rid),
                });
                let resp = json!({
                    "status": { "code": "1", "message": "Action completed successful" }
                })
                .to_string();
                return Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(resp)))
                    .unwrap());
            }
            _ => {
                let resp = json!({
                    "status": { "code": "-15", "message": format!("Unsupported DNSPod path {path}") }
                })
                .to_string();
                return Ok(Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(resp)))
                    .unwrap());
            }
        }
    }

    // TencentCloud v3 TC3-HMAC-SHA256
    let action = headers
        .get("x-tc-action")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    if let Err(reason) = verify_tc3_hmac_sha256_with_authority(
        &headers,
        authority.as_deref(),
        &body,
        &expected_sid,
        &secret_key,
    ) {
        store.record_log(DnsApiRequestLog {
            provider: DnsProviderKind::TencentCloud,
            method,
            path,
            action,
            auth_verified: false,
            fqdn: None,
            value: Some(reason.clone()),
        });
        let resp = json!({
            "Response": {
                "Error": {
                    "Code": "AuthFailure.SignatureFailure",
                    "Message": reason,
                },
                "RequestId": "e2e-tc3-auth-err",
            }
        })
        .to_string();
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(resp)))
            .unwrap());
    }

    if let Some(fault) = store.pop_fault(DnsProviderKind::TencentCloud) {
        store.record_log(DnsApiRequestLog {
            provider: DnsProviderKind::TencentCloud,
            method,
            path,
            action: if action.is_empty() {
                "fault_injected".to_string()
            } else {
                action
            },
            auth_verified: true,
            fqdn: None,
            value: None,
        });
        return Ok(match fault {
            DnsFault::HttpStatus(code, msg) => Response::builder()
                .status(StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
                .body(Full::new(Bytes::from(msg)))
                .unwrap(),
            DnsFault::ProviderErrorJson(msg) => Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(msg)))
                .unwrap(),
        });
    }

    let req_json: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    match action.as_str() {
        "DescribeDomain" => {
            let domain = normalize_fqdn(req_json["Domain"].as_str().unwrap_or(""));
            let has = store.has_zone(&domain);
            store.record_log(DnsApiRequestLog {
                provider: DnsProviderKind::TencentCloud,
                method,
                path,
                action,
                auth_verified: true,
                fqdn: Some(domain.clone()),
                value: if has {
                    None
                } else {
                    Some("InvalidParameter.DomainNotExist".to_string())
                },
            });
            let resp = if has {
                json!({
                    "Response": {
                        "DomainInfo": { "Domain": domain },
                        "RequestId": "e2e-tc3-describe-domain",
                    }
                })
            } else {
                json!({
                    "Response": {
                        "Error": {
                            "Code": "InvalidParameter.DomainNotExist",
                            "Message": format!("Domain {domain} does not exist"),
                        },
                        "RequestId": "e2e-tc3-describe-domain-err",
                    }
                })
            }
            .to_string();
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(resp)))
                .unwrap())
        }
        "CreateRecord" | "CreateTXTRecord" => {
            let domain = normalize_fqdn(req_json["Domain"].as_str().unwrap_or(""));
            let sub = req_json["SubDomain"].as_str().unwrap_or("@");
            let value = req_json["Value"].as_str().unwrap_or("").to_string();
            let fqdn = if sub.is_empty() || sub == "@" {
                domain.clone()
            } else {
                format!("{}.{domain}", sub.to_ascii_lowercase())
            };
            let entry = store.insert_txt(&domain, &fqdn, &value, 600);
            store.record_log(DnsApiRequestLog {
                provider: DnsProviderKind::TencentCloud,
                method,
                path,
                action,
                auth_verified: true,
                fqdn: Some(entry.fqdn.clone()),
                value: Some(entry.value.clone()),
            });
            let rid_num: u64 = entry.id.parse().unwrap_or(1);
            let resp = json!({
                "Response": {
                    "RecordId": rid_num,
                    "RequestId": "e2e-tc3-create",
                }
            })
            .to_string();
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(resp)))
                .unwrap())
        }
        "DescribeRecordList" => {
            let domain = normalize_fqdn(req_json["Domain"].as_str().unwrap_or(""));
            let sub_filter = req_json["Subdomain"].as_str().map(|s| s.to_ascii_lowercase());
            let list: Vec<Value> = store
                .list_txt_in_zone(&domain)
                .into_iter()
                .filter(|r| {
                    let sub = r
                        .fqdn
                        .strip_suffix(&format!(".{}", r.zone))
                        .unwrap_or("@");
                    sub_filter.as_ref().is_none_or(|f| sub == f)
                })
                .map(|r| {
                    let sub = r
                        .fqdn
                        .strip_suffix(&format!(".{}", r.zone))
                        .unwrap_or("@");
                    json!({
                        "RecordId": r.id.parse::<u64>().unwrap_or(1),
                        "Name": sub,
                        "Type": "TXT",
                        "Value": r.value,
                    })
                })
                .collect();
            let resp = json!({
                "Response": {
                    "RecordList": list,
                    "RequestId": "e2e-tc3-list",
                }
            })
            .to_string();
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(resp)))
                .unwrap())
        }
        "DeleteRecord" => {
            let rid = match &req_json["RecordId"] {
                Value::Number(n) => n.to_string(),
                Value::String(s) => s.clone(),
                _ => String::new(),
            };
            store.delete_txt_by_id(&rid);
            store.record_log(DnsApiRequestLog {
                provider: DnsProviderKind::TencentCloud,
                method,
                path,
                action,
                auth_verified: true,
                fqdn: None,
                value: Some(rid),
            });
            let resp = json!({
                "Response": { "RequestId": "e2e-tc3-delete" }
            })
            .to_string();
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(resp)))
                .unwrap())
        }
        _ => Ok(Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Full::new(Bytes::from("{\"Response\":{\"Error\":{\"Code\":\"InvalidAction\"}}}")))
            .unwrap()),
    }
}

// ============================================================================
// Opaque-Box ACME DNS-01 Test Client (ES256 JWS + CF/Aliyun/TC3/DNSPod)
// ============================================================================

#[derive(Debug, Clone)]
pub enum DnsClientAuth {
    CloudflareBearer {
        api_base: String,
        token: String,
    },
    CloudflareGlobalKey {
        api_base: String,
        email: String,
        api_key: String,
    },
    Aliyun {
        api_base: String,
        access_key_id: String,
        access_key_secret: String,
    },
    TencentCloudV3 {
        api_base: String,
        secret_id: String,
        secret_key: String,
    },
    DnspodLegacy {
        api_base: String,
        login_token: String,
    },
}

pub struct AcmeDns01TestClient {
    http: reqwest::Client,
    directory_url: String,
    key_pair: EcdsaKeyPair,
    jwk: Value,
    thumbprint: String,
    kid: Option<String>,
    nonce: Option<String>,
}

static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

impl AcmeDns01TestClient {
    pub fn new(directory_url: impl Into<String>, ca_pem: &str) -> Result<Self> {
        let cert = reqwest::Certificate::from_pem(ca_pem.as_bytes())?;
        let http = reqwest::Client::builder()
            .add_root_certificate(cert)
            .build()?;
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|e| anyhow::anyhow!("generate ES256 key: {e}"))?;
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
                .map_err(|e| anyhow::anyhow!("parse ES256 pkcs8: {e}"))?;
        let pub_bytes = key_pair.public_key().as_ref();
        if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
            bail!("unexpected P-256 uncompressed public key");
        }
        let jwk = json!({
            "kty": "EC",
            "crv": "P-256",
            "x": B64_URL_NOPAD.encode(&pub_bytes[1..33]),
            "y": B64_URL_NOPAD.encode(&pub_bytes[33..65]),
        });
        let thumbprint = jwk_thumbprint(&jwk)?;
        Ok(Self {
            http,
            directory_url: directory_url.into(),
            key_pair,
            jwk,
            thumbprint,
            kid: None,
            nonce: None,
        })
    }

    pub fn inject_stale_nonce(&mut self, stale: &str) {
        self.nonce = Some(stale.to_string());
    }

    pub fn thumbprint(&self) -> &str {
        &self.thumbprint
    }

    pub fn dns_01_txt_value(&self, token: &str) -> String {
        let key_authz = format!("{token}.{}", self.thumbprint);
        B64_URL_NOPAD.encode(Sha256::digest(key_authz.as_bytes()))
    }

    fn sign_jws(&self, url: &str, nonce: &str, payload: &[u8], use_jwk: bool) -> Result<Vec<u8>> {
        let mut prot = json!({
            "alg": "ES256",
            "nonce": nonce,
            "url": url,
        });
        if use_jwk {
            prot["jwk"] = self.jwk.clone();
        } else {
            prot["kid"] = json!(self.kid.as_ref().context("account kid not set")?);
        }
        let prot_b64 = B64_URL_NOPAD.encode(serde_json::to_vec(&prot)?);
        let payload_b64 = if payload.is_empty() {
            String::new()
        } else {
            B64_URL_NOPAD.encode(payload)
        };
        let signing_input = format!("{prot_b64}.{payload_b64}");
        let rng = SystemRandom::new();
        let sig = self
            .key_pair
            .sign(&rng, signing_input.as_bytes())
            .map_err(|e| anyhow::anyhow!("sign ES256 JWS: {e}"))?;
        let body = json!({
            "protected": prot_b64,
            "payload": payload_b64,
            "signature": B64_URL_NOPAD.encode(sig.as_ref()),
        });
        Ok(serde_json::to_vec(&body)?)
    }

    async fn fetch_directory(&self) -> Result<Value> {
        let dir: Value = self.http.get(&self.directory_url).send().await?.json().await?;
        Ok(dir)
    }

    async fn ensure_nonce(&mut self, new_nonce_url: &str) -> Result<String> {
        if let Some(n) = self.nonce.take() {
            return Ok(n);
        }
        let resp = self.http.head(new_nonce_url).send().await?;
        let n = resp
            .headers()
            .get("Replay-Nonce")
            .and_then(|v| v.to_str().ok())
            .context("missing Replay-Nonce header")?
            .to_string();
        Ok(n)
    }

    pub async fn post_jws(
        &mut self,
        new_nonce_url: &str,
        url: &str,
        payload: &[u8],
        use_jwk: bool,
    ) -> Result<(StatusCode, HeaderMap, Vec<u8>)> {
        let nonce = self.ensure_nonce(new_nonce_url).await?;
        let body = self.sign_jws(url, &nonce, payload, use_jwk)?;
        let resp = self
            .http
            .post(url)
            .header(http::header::CONTENT_TYPE, "application/jose+json")
            .body(body)
            .send()
            .await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        if let Some(next_n) = headers.get("Replay-Nonce").and_then(|v| v.to_str().ok()) {
            self.nonce = Some(next_n.to_string());
        }
        let bytes = resp.bytes().await?.to_vec();
        Ok((status, headers, bytes))
    }

    pub async fn register_account(&mut self) -> Result<Value> {
        let dir = self.fetch_directory().await?;
        let new_nonce = dir["newNonce"].as_str().context("newNonce")?.to_string();
        let new_acct = dir["newAccount"].as_str().context("newAccount")?.to_string();
        let payload = serde_json::to_vec(&json!({ "termsOfServiceAgreed": true }))?;
        let (status, headers, bytes) = self.post_jws(&new_nonce, &new_acct, &payload, true).await?;
        if !status.is_success() {
            bail!(
                "newAccount failed ({status}): {}",
                String::from_utf8_lossy(&bytes)
            );
        }
        let kid = headers
            .get(http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .context("newAccount missing Location")?
            .to_string();
        self.kid = Some(kid);
        Ok(dir)
    }

    pub async fn create_dns_txt(
        &self,
        auth: &DnsClientAuth,
        zone: &str,
        fqdn: &str,
        value: &str,
    ) -> Result<String> {
        let fqdn = normalize_fqdn(fqdn);
        let zone = normalize_fqdn(zone);
        let sub = fqdn
            .strip_suffix(&format!(".{zone}"))
            .unwrap_or("@")
            .to_string();
        match auth {
            DnsClientAuth::CloudflareBearer { api_base, token } => {
                let z: Value = self
                    .http
                    .get(format!("{api_base}/zones"))
                    .query(&[("name", zone.as_str())])
                    .bearer_auth(token)
                    .send()
                    .await?
                    .json()
                    .await?;
                let zid = z["result"][0]["id"]
                    .as_str()
                    .context("cloudflare zone not found")?;
                let r: Value = self
                    .http
                    .post(format!("{api_base}/zones/{zid}/dns_records"))
                    .bearer_auth(token)
                    .json(&json!({ "type": "TXT", "name": fqdn, "content": value, "ttl": 120 }))
                    .send()
                    .await?
                    .json()
                    .await?;
                if r["success"].as_bool() != Some(true) {
                    bail!("cloudflare create failed: {r}");
                }
                let rid = r["result"]["id"].as_str().context("missing cf record id")?;
                Ok(format!("{zid}/{rid}"))
            }
            DnsClientAuth::CloudflareGlobalKey {
                api_base,
                email,
                api_key,
            } => {
                let z: Value = self
                    .http
                    .get(format!("{api_base}/zones"))
                    .query(&[("name", zone.as_str())])
                    .header("X-Auth-Email", email)
                    .header("X-Auth-Key", api_key)
                    .send()
                    .await?
                    .json()
                    .await?;
                let zid = z["result"][0]["id"]
                    .as_str()
                    .context("cloudflare zone not found")?;
                let r: Value = self
                    .http
                    .post(format!("{api_base}/zones/{zid}/dns_records"))
                    .header("X-Auth-Email", email)
                    .header("X-Auth-Key", api_key)
                    .json(&json!({ "type": "TXT", "name": fqdn, "content": value, "ttl": 120 }))
                    .send()
                    .await?
                    .json()
                    .await?;
                if r["success"].as_bool() != Some(true) {
                    bail!("cloudflare create failed: {r}");
                }
                let rid = r["result"]["id"].as_str().context("missing cf record id")?;
                Ok(format!("{zid}/{rid}"))
            }
            DnsClientAuth::Aliyun {
                api_base,
                access_key_id,
                access_key_secret,
            } => {
                let nonce = NONCE_COUNTER.fetch_add(1, AtomicOrdering::SeqCst).to_string();
                let mut params = vec![
                    ("Action".into(), "AddDomainRecord".into()),
                    ("DomainName".into(), zone.clone()),
                    ("RR".into(), sub),
                    ("Type".into(), "TXT".into()),
                    ("Value".into(), value.to_string()),
                    ("AccessKeyId".into(), access_key_id.clone()),
                    ("SignatureMethod".into(), "HMAC-SHA1".into()),
                    ("SignatureVersion".into(), "1.0".into()),
                    ("SignatureNonce".into(), nonce),
                    ("Timestamp".into(), "2026-11-30T12:00:00Z".into()),
                    ("Version".into(), "2015-01-09".into()),
                    ("Format".into(), "JSON".into()),
                ];
                let sig = sign_alidns_query("GET", &params, access_key_secret);
                params.push(("Signature".into(), sig));
                let resp = self.http.get(api_base).query(&params).send().await?;
                let status = resp.status();
                let v: Value = resp.json().await?;
                if !status.is_success() || v.get("Code").is_some() {
                    bail!("alidns create failed ({status}): {v}");
                }
                Ok(v["RecordId"].as_str().context("alidns RecordId")?.to_string())
            }
            DnsClientAuth::TencentCloudV3 {
                api_base,
                secret_id,
                secret_key,
            } => {
                let body = serde_json::to_vec(&json!({
                    "Domain": zone,
                    "SubDomain": sub,
                    "RecordType": "TXT",
                    "RecordLine": "默认",
                    "Value": value,
                }))?;
                let ts = unix_secs() as i64;
                let sign_hdrs = vec![
                    ("content-type".into(), "application/json".into()),
                    ("host".into(), "dnspod.tencentcloudapi.com".into()),
                ];
                let auth_hdr = sign_tc3_request(secret_id, secret_key, ts, &sign_hdrs, &body);
                let resp = self
                    .http
                    .post(api_base)
                    .header("Content-Type", "application/json")
                    .header("Host", "dnspod.tencentcloudapi.com")
                    .header("X-TC-Action", "CreateRecord")
                    .header("X-TC-Version", "2021-03-23")
                    .header("X-TC-Timestamp", ts.to_string())
                    .header("Authorization", auth_hdr)
                    .body(body)
                    .send()
                    .await?;
                let status = resp.status();
                let v: Value = resp.json().await?;
                if !status.is_success() || !v["Response"]["Error"].is_null() {
                    bail!("tencentcloud CreateRecord failed ({status}): {v}");
                }
                let rid = v["Response"]["RecordId"]
                    .as_u64()
                    .context("tencentcloud RecordId")?;
                Ok(format!("{zone}/{rid}"))
            }
            DnsClientAuth::DnspodLegacy {
                api_base,
                login_token,
            } => {
                let form_body = url::form_urlencoded::Serializer::new(String::new())
                    .extend_pairs([
                        ("login_token", login_token.as_str()),
                        ("format", "json"),
                        ("domain", zone.as_str()),
                        ("sub_domain", sub.as_str()),
                        ("record_type", "TXT"),
                        ("record_line", "默认"),
                        ("value", value),
                    ])
                    .finish();
                let resp = self
                    .http
                    .post(format!("{api_base}/Record.Create"))
                    .header(
                        http::header::CONTENT_TYPE,
                        "application/x-www-form-urlencoded",
                    )
                    .body(form_body)
                    .send()
                    .await?;
                let status = resp.status();
                let v: Value = resp.json().await?;
                if !status.is_success() || v["status"]["code"].as_str() != Some("1") {
                    bail!("dnspod Record.Create failed ({status}): {v}");
                }
                let rid = v["record"]["id"]
                    .as_str()
                    .context("dnspod record.id")?
                    .to_string();
                Ok(format!("{zone}/{rid}"))
            }
        }
    }

    pub async fn delete_dns_txt(&self, auth: &DnsClientAuth, handle: &str) -> Result<()> {
        match auth {
            DnsClientAuth::CloudflareBearer { api_base, token } => {
                let (zid, rid) = handle.split_once('/').context("cf handle")?;
                self.http
                    .delete(format!("{api_base}/zones/{zid}/dns_records/{rid}"))
                    .bearer_auth(token)
                    .send()
                    .await?
                    .error_for_status()?;
            }
            DnsClientAuth::CloudflareGlobalKey {
                api_base,
                email,
                api_key,
            } => {
                let (zid, rid) = handle.split_once('/').context("cf handle")?;
                self.http
                    .delete(format!("{api_base}/zones/{zid}/dns_records/{rid}"))
                    .header("X-Auth-Email", email)
                    .header("X-Auth-Key", api_key)
                    .send()
                    .await?
                    .error_for_status()?;
            }
            DnsClientAuth::Aliyun {
                api_base,
                access_key_id,
                access_key_secret,
            } => {
                let nonce = NONCE_COUNTER.fetch_add(1, AtomicOrdering::SeqCst).to_string();
                let mut params = vec![
                    ("Action".into(), "DeleteDomainRecord".into()),
                    ("RecordId".into(), handle.to_string()),
                    ("AccessKeyId".into(), access_key_id.clone()),
                    ("SignatureMethod".into(), "HMAC-SHA1".into()),
                    ("SignatureVersion".into(), "1.0".into()),
                    ("SignatureNonce".into(), nonce),
                    ("Timestamp".into(), "2026-11-30T12:00:00Z".into()),
                    ("Version".into(), "2015-01-09".into()),
                    ("Format".into(), "JSON".into()),
                ];
                let sig = sign_alidns_query("GET", &params, access_key_secret);
                params.push(("Signature".into(), sig));
                self.http
                    .get(api_base)
                    .query(&params)
                    .send()
                    .await?
                    .error_for_status()?;
            }
            DnsClientAuth::TencentCloudV3 {
                api_base,
                secret_id,
                secret_key,
            } => {
                let (zone, rid) = handle.split_once('/').context("tc3 handle")?;
                let rid_num: u64 = rid.parse()?;
                let body = serde_json::to_vec(&json!({
                    "Domain": zone,
                    "RecordId": rid_num,
                }))?;
                let ts = unix_secs() as i64;
                let sign_hdrs = vec![
                    ("content-type".into(), "application/json".into()),
                    ("host".into(), "dnspod.tencentcloudapi.com".into()),
                ];
                let auth_hdr = sign_tc3_request(secret_id, secret_key, ts, &sign_hdrs, &body);
                self.http
                    .post(api_base)
                    .header("Content-Type", "application/json")
                    .header("Host", "dnspod.tencentcloudapi.com")
                    .header("X-TC-Action", "DeleteRecord")
                    .header("X-TC-Version", "2021-03-23")
                    .header("X-TC-Timestamp", ts.to_string())
                    .header("Authorization", auth_hdr)
                    .body(body)
                    .send()
                    .await?
                    .error_for_status()?;
            }
            DnsClientAuth::DnspodLegacy {
                api_base,
                login_token,
            } => {
                let (zone, rid) = handle.split_once('/').context("dnspod handle")?;
                let form_body = url::form_urlencoded::Serializer::new(String::new())
                    .extend_pairs([
                        ("login_token", login_token.as_str()),
                        ("format", "json"),
                        ("domain", zone),
                        ("record_id", rid),
                    ])
                    .finish();
                self.http
                    .post(format!("{api_base}/Record.Remove"))
                    .header(
                        http::header::CONTENT_TYPE,
                        "application/x-www-form-urlencoded",
                    )
                    .body(form_body)
                    .send()
                    .await?
                    .error_for_status()?;
            }
        }
        Ok(())
    }

    /// Executes full RFC 8555 + DNS-01 issuance and guaranteed TXT cleanup for `domains` under `zone`.
    pub async fn issue_certificate(
        &mut self,
        auth: &DnsClientAuth,
        zone: &str,
        domains: &[&str],
    ) -> Result<String> {
        let dir = self.register_account().await?;
        let new_nonce = dir["newNonce"].as_str().context("newNonce")?.to_string();
        let new_order = dir["newOrder"].as_str().context("newOrder")?.to_string();

        let idents: Vec<Value> = domains
            .iter()
            .map(|d| json!({ "type": "dns", "value": d }))
            .collect();
        let ord_payload = serde_json::to_vec(&json!({ "identifiers": idents }))?;
        let (st, _hdrs, bytes) = self.post_jws(&new_nonce, &new_order, &ord_payload, false).await?;
        if !st.is_success() {
            bail!("newOrder failed ({st}): {}", String::from_utf8_lossy(&bytes));
        }
        let ord: Value = serde_json::from_slice(&bytes)?;
        let finalize_url = ord["finalize"].as_str().context("finalize")?.to_string();
        let authzs = ord["authorizations"]
            .as_array()
            .context("authorizations")?
            .clone();

        let mut cleanup_handles = Vec::new();
        let flow_res: Result<String> = async {
            for az_val in authzs {
                let az_url = az_val.as_str().context("authz url")?;
                let (st, _, abytes) = self.post_jws(&new_nonce, az_url, &[], false).await?;
                if !st.is_success() {
                    bail!("authz fetch failed ({st})");
                }
                let az: Value = serde_json::from_slice(&abytes)?;
                let ident_val = az["identifier"]["value"].as_str().context("ident value")?;
                let dns_chal = az["challenges"]
                    .as_array()
                    .context("challenges")?
                    .iter()
                    .find(|c| c["type"].as_str() == Some("dns-01"))
                    .context("dns-01 challenge missing")?;
                let chal_url = dns_chal["url"].as_str().context("chal url")?.to_string();
                let token = dns_chal["token"].as_str().context("chal token")?;
                let txt_val = self.dns_01_txt_value(token);
                let fqdn = normalize_acme_challenge_fqdn(ident_val);
                let handle = self.create_dns_txt(auth, zone, &fqdn, &txt_val).await?;
                cleanup_handles.push(handle);

                let (cst, _, cbytes) = self.post_jws(&new_nonce, &chal_url, b"{}", false).await?;
                if !cst.is_success() {
                    bail!(
                        "challenge trigger failed ({cst}): {}",
                        String::from_utf8_lossy(&cbytes)
                    );
                }
                let cjson: Value = serde_json::from_slice(&cbytes)?;
                if cjson["status"].as_str() != Some("valid") {
                    bail!("challenge rejected: {cjson}");
                }
            }

            let mut csr_params =
                CertificateParams::new(domains.iter().map(|s| (*s).to_string()).collect::<Vec<_>>())?;
            let csr_key = KeyPair::generate()?;
            csr_params.distinguished_name = DistinguishedName::new();
            let csr = csr_params.serialize_request(&csr_key)?;
            let fin_payload =
                serde_json::to_vec(&json!({ "csr": B64_URL_NOPAD.encode(csr.der()) }))?;
            let (fst, _, fbytes) =
                self.post_jws(&new_nonce, &finalize_url, &fin_payload, false).await?;
            if !fst.is_success() {
                bail!(
                    "finalize failed ({fst}): {}",
                    String::from_utf8_lossy(&fbytes)
                );
            }
            let fin_json: Value = serde_json::from_slice(&fbytes)?;
            let cert_url = fin_json["certificate"]
                .as_str()
                .context("certificate url")?;
            let (dl_st, _, cert_bytes) = self.post_jws(&new_nonce, cert_url, &[], false).await?;
            if !dl_st.is_success() {
                bail!("cert download failed ({dl_st})");
            }
            Ok(String::from_utf8(cert_bytes)?)
        }
        .await;

        for handle in cleanup_handles {
            let _ = self.delete_dns_txt(auth, &handle).await;
        }
        flow_res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cloudflare_bearer_and_global_key_auth_and_txt_lifecycle() {
        let store = MockDnsStore::new(&["e2e.test"]);
        let creds = CloudflareCredentials {
            api_token: Some("cf-secret-tok".into()),
            email: Some("ops@e2e.test".into()),
            api_key: Some("global-key-123".into()),
        };
        let cf = MockCloudflareServer::start(store.clone(), creds).await.unwrap();
        let http = reqwest::Client::new();

        // Wrong token rejected with 403
        let bad = http
            .get(format!("{}/zones", cf.api_base()))
            .query(&[("name", "e2e.test")])
            .bearer_auth("wrong")
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::FORBIDDEN);

        // Bearer auth create + list + delete
        let acme = MockAcmeServer::start(store.clone()).await.unwrap();
        let client = AcmeDns01TestClient::new(acme.directory_url(), acme.ca_cert_pem()).unwrap();
        let auth_bearer = DnsClientAuth::CloudflareBearer {
            api_base: cf.api_base(),
            token: "cf-secret-tok".into(),
        };
        let h1 = client
            .create_dns_txt(&auth_bearer, "e2e.test", "_acme-challenge.e2e.test", "val-1")
            .await
            .unwrap();
        assert_eq!(store.txt_values("_acme-challenge.e2e.test"), vec!["val-1"]);
        client.delete_dns_txt(&auth_bearer, &h1).await.unwrap();
        assert!(store.txt_values("_acme-challenge.e2e.test").is_empty());

        // Global API key create + delete
        let auth_key = DnsClientAuth::CloudflareGlobalKey {
            api_base: cf.api_base(),
            email: "ops@e2e.test".into(),
            api_key: "global-key-123".into(),
        };
        let h2 = client
            .create_dns_txt(&auth_key, "e2e.test", "_acme-challenge.e2e.test", "val-2")
            .await
            .unwrap();
        assert_eq!(store.txt_values("_acme-challenge.e2e.test"), vec!["val-2"]);
        client.delete_dns_txt(&auth_key, &h2).await.unwrap();
        assert!(store.txt_values("_acme-challenge.e2e.test").is_empty());
    }

    #[tokio::test]
    async fn alidns_hmac_sha1_canonical_signing_and_tamper_rejection() {
        let store = MockDnsStore::new(&["e2e.test"]);
        let ali = MockAliyunDnsServer::start(store.clone(), "ak-id-1", "ak-secret-1")
            .await
            .unwrap();

        let params = vec![
            ("Action".into(), "AddDomainRecord".into()),
            ("DomainName".into(), "e2e.test".into()),
            ("RR".into(), "_acme-challenge".into()),
            ("Type".into(), "TXT".into()),
            ("Value".into(), "hello*world ~1".into()),
            ("AccessKeyId".into(), "ak-id-1".into()),
            ("SignatureMethod".into(), "HMAC-SHA1".into()),
            ("SignatureVersion".into(), "1.0".into()),
            ("SignatureNonce".into(), "nonce-99".into()),
            ("Timestamp".into(), "2026-11-30T12:00:00Z".into()),
        ];
        let sig = sign_alidns_query("GET", &params, "ak-secret-1");
        let mut valid_params = params.clone();
        valid_params.push(("Signature".into(), sig.clone()));

        let http = reqwest::Client::new();
        let ok_resp = http
            .get(ali.api_base())
            .query(&valid_params)
            .send()
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let ok_json: Value = ok_resp.json().await.unwrap();
        let rid = ok_json["RecordId"].as_str().unwrap().to_string();
        assert_eq!(
            store.txt_values("_acme-challenge.e2e.test"),
            vec!["hello*world ~1"]
        );

        // Tamper Value while keeping original Signature -> rejected
        let mut tampered = valid_params.clone();
        tampered[4].1 = "tampered".into();
        let bad_resp = http.get(ali.api_base()).query(&tampered).send().await.unwrap();
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);
        let bad_json: Value = bad_resp.json().await.unwrap();
        assert_eq!(bad_json["Code"], "SignatureDoesNotMatch");

        // Cleanup via signed DeleteDomainRecord
        let mut del_params = vec![
            ("Action".into(), "DeleteDomainRecord".into()),
            ("RecordId".into(), rid),
            ("AccessKeyId".into(), "ak-id-1".into()),
            ("SignatureMethod".into(), "HMAC-SHA1".into()),
            ("SignatureVersion".into(), "1.0".into()),
            ("SignatureNonce".into(), "nonce-100".into()),
            ("Timestamp".into(), "2026-11-30T12:00:01Z".into()),
        ];
        let del_sig = sign_alidns_query("GET", &del_params, "ak-secret-1");
        del_params.push(("Signature".into(), del_sig));
        assert_eq!(
            http.get(ali.api_base())
                .query(&del_params)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert!(store.txt_values("_acme-challenge.e2e.test").is_empty());
    }

    #[tokio::test]
    async fn tencentcloud_tc3_hmac_sha256_signing_and_tamper_rejection() {
        let store = MockDnsStore::new(&["e2e.test"]);
        let tc = MockTencentDnsServer::start(store.clone(), "tc-sid", "tc-skey", "1001,legacy")
            .await
            .unwrap();
        let http = reqwest::Client::new();
        let body = serde_json::to_vec(&json!({
            "Domain": "e2e.test",
            "SubDomain": "_acme-challenge",
            "RecordType": "TXT",
            "Value": "tc3-val"
        }))
        .unwrap();
        let ts = 1_764_504_000i64;
        let auth = sign_tc3_request(
            "tc-sid",
            "tc-skey",
            ts,
            &[
                ("content-type".into(), "application/json".into()),
                ("host".into(), "dnspod.tencentcloudapi.com".into()),
            ],
            &body,
        );
        let ok: Value = http
            .post(tc.api_base())
            .header("Content-Type", "application/json")
            .header("Host", "dnspod.tencentcloudapi.com")
            .header("X-TC-Action", "CreateRecord")
            .header("X-TC-Timestamp", ts.to_string())
            .header("Authorization", &auth)
            .body(body)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(ok["Response"]["Error"].is_null());
        assert_eq!(store.txt_values("_acme-challenge.e2e.test"), vec!["tc3-val"]);

        // Tamper body with same TC3 signature -> rejected
        let bad_body = b"{\"Domain\":\"evil.test\"}".to_vec();
        let bad: Value = http
            .post(tc.api_base())
            .header("Content-Type", "application/json")
            .header("Host", "dnspod.tencentcloudapi.com")
            .header("X-TC-Action", "CreateRecord")
            .header("X-TC-Timestamp", ts.to_string())
            .header("Authorization", &auth)
            .body(bad_body)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            bad["Response"]["Error"]["Code"],
            "AuthFailure.SignatureFailure"
        );
    }

    #[tokio::test]
    async fn dnspod_legacy_record_create_and_remove() {
        let store = MockDnsStore::new(&["e2e.test"]);
        let tc = MockTencentDnsServer::start(store.clone(), "tc-sid", "tc-skey", "1001,legacy-tok")
            .await
            .unwrap();
        let acme = MockAcmeServer::start(store.clone()).await.unwrap();
        let client = AcmeDns01TestClient::new(acme.directory_url(), acme.ca_cert_pem()).unwrap();
        let auth = DnsClientAuth::DnspodLegacy {
            api_base: tc.api_base(),
            login_token: "1001,legacy-tok".into(),
        };
        let handle = client
            .create_dns_txt(&auth, "e2e.test", "_acme-challenge.e2e.test", "dp-val")
            .await
            .unwrap();
        assert_eq!(store.txt_values("_acme-challenge.e2e.test"), vec!["dp-val"]);
        client.delete_dns_txt(&auth, &handle).await.unwrap();
        assert!(store.txt_values("_acme-challenge.e2e.test").is_empty());
    }

    #[tokio::test]
    async fn acme_server_es256_wildcard_multi_san_issuance_and_bad_nonce_recovery() {
        let store = MockDnsStore::new(&["e2e.test"]);
        let cf = MockCloudflareServer::start(
            store.clone(),
            CloudflareCredentials {
                api_token: Some("cf-tok".into()),
                email: None,
                api_key: None,
            },
        )
        .await
        .unwrap();
        let acme = MockAcmeServer::start(store.clone()).await.unwrap();
        let mut client =
            AcmeDns01TestClient::new(acme.directory_url(), acme.ca_cert_pem()).unwrap();

        // Trigger badNonce once on register_account -> receive fresh Replay-Nonce and retry
        let dir: Value = reqwest::Client::builder()
            .add_root_certificate(
                reqwest::Certificate::from_pem(acme.ca_cert_pem().as_bytes()).unwrap(),
            )
            .build()
            .unwrap()
            .get(acme.directory_url())
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let new_nonce = dir["newNonce"].as_str().unwrap();
        let new_acct = dir["newAccount"].as_str().unwrap();
        client.inject_stale_nonce("bogus-stale-nonce");
        let (st, _hdrs, bytes) = client
            .post_jws(new_nonce, new_acct, b"{\"termsOfServiceAgreed\":true}", true)
            .await
            .unwrap();
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(String::from_utf8_lossy(&bytes).contains("badNonce"));

        // Retry with fresh Replay-Nonce returned from badNonce response
        let auth = DnsClientAuth::CloudflareBearer {
            api_base: cf.api_base(),
            token: "cf-tok".into(),
        };
        let chain_pem = client
            .issue_certificate(&auth, "e2e.test", &["*.e2e.test", "e2e.test"])
            .await
            .unwrap();
        let (_, pem) = x509_parser::pem::parse_x509_pem(chain_pem.as_bytes()).unwrap();
        let x509 = pem.parse_x509().unwrap();
        let san_ext = x509.subject_alternative_name().unwrap().unwrap();
        let sans: Vec<String> = san_ext
            .value
            .general_names
            .iter()
            .filter_map(|g| match g {
                GeneralName::DNSName(d) => Some((*d).to_string()),
                _ => None,
            })
            .collect();
        assert_eq!(sans, vec!["*.e2e.test", "e2e.test"]);
        assert!(store.txt_values("_acme-challenge.e2e.test").is_empty());
    }

    #[tokio::test]
    async fn tencentcloud_http2_authority_tc3_describe_domain_create_txt_and_legacy_domain_info() {
        let store = MockDnsStore::new(&["e2e.test"]);
        let tc = MockTencentDnsServer::start(store.clone(), "tc-sid", "tc-skey", "1001,legacy-tok")
            .await
            .unwrap();
        let h2 = reqwest::Client::builder()
            .http2_prior_knowledge()
            .build()
            .unwrap();
        let authority = tc.api_base().strip_prefix("http://").unwrap().to_string();
        let ts = 1_764_504_000i64;

        // 1. HTTP/2 DescribeDomain over :authority (no explicit Host header) -> present zone vs missing zone
        for (domain, expect_present) in [("e2e.test", true), ("missing.test", false)] {
            let body = serde_json::to_vec(&json!({ "Domain": domain })).unwrap();
            let auth = sign_tc3_request(
                "tc-sid",
                "tc-skey",
                ts,
                &[
                    ("content-type".into(), "application/json".into()),
                    ("host".into(), authority.clone()),
                ],
                &body,
            );
            let resp: Value = h2
                .post(tc.api_base())
                .header("Content-Type", "application/json")
                .header("X-TC-Action", "DescribeDomain")
                .header("X-TC-Timestamp", ts.to_string())
                .header("Authorization", &auth)
                .body(body)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            if expect_present {
                assert_eq!(resp["Response"]["DomainInfo"]["Domain"], "e2e.test");
            } else {
                assert!(resp["Response"]["Error"]["Code"].is_string());
            }
        }

        // 2. HTTP/2 CreateTXTRecord (alias of CreateRecord)
        let create_body = serde_json::to_vec(&json!({
            "Domain": "e2e.test",
            "SubDomain": "_acme-challenge.h2",
            "Value": "h2-tc3-txt",
            "RecordLine": "默认"
        }))
        .unwrap();
        let create_auth = sign_tc3_request(
            "tc-sid",
            "tc-skey",
            ts,
            &[
                ("content-type".into(), "application/json".into()),
                ("host".into(), authority.clone()),
            ],
            &create_body,
        );
        let create_resp: Value = h2
            .post(tc.api_base())
            .header("Content-Type", "application/json")
            .header("X-TC-Action", "CreateTXTRecord")
            .header("X-TC-Timestamp", ts.to_string())
            .header("Authorization", &create_auth)
            .body(create_body)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(create_resp["Response"]["RecordId"].as_u64().is_some());
        assert_eq!(
            store.txt_values("_acme-challenge.h2.e2e.test"),
            vec!["h2-tc3-txt"]
        );

        // 3. Legacy DNSPod POST /Domain.Info (present vs missing + invalid token)
        let h1 = reqwest::Client::new();
        let ok_info: Value = h1
            .post(format!("{}/Domain.Info", tc.api_base()))
            .body("login_token=1001,legacy-tok&format=json&domain=e2e.test")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ok_info["status"]["code"], "1");
        assert_eq!(ok_info["domain"]["name"], "e2e.test");

        let miss_info: Value = h1
            .post(format!("{}/Domain.Info", tc.api_base()))
            .body("login_token=1001,legacy-tok&format=json&domain=sub.e2e.test")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_ne!(miss_info["status"]["code"], "1");

        let bad_tok: Value = h1
            .post(format!("{}/Domain.Info", tc.api_base()))
            .body("login_token=wrong&format=json&domain=e2e.test")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bad_tok["status"]["code"], "-1");
    }

    #[tokio::test]
    async fn alidns_describe_domain_records_rejects_unknown_subzone_and_accepts_parent() {
        let store = MockDnsStore::new(&["e2e.test"]);
        store.insert_txt("e2e.test", "_acme-challenge.sub.e2e.test", "ali-sub-val", 600);
        let ali = MockAliyunDnsServer::start(store.clone(), "ak-id-1", "ak-secret-1")
            .await
            .unwrap();
        let http = reqwest::Client::new();

        for (domain, expect_ok) in [("sub.e2e.test", false), ("e2e.test", true)] {
            let mut params = vec![
                ("Action".into(), "DescribeDomainRecords".into()),
                ("DomainName".into(), domain.into()),
                ("AccessKeyId".into(), "ak-id-1".into()),
                ("SignatureMethod".into(), "HMAC-SHA1".into()),
                ("SignatureVersion".into(), "1.0".into()),
                ("SignatureNonce".into(), format!("nonce-{domain}")),
                ("Timestamp".into(), "2026-11-30T12:00:00Z".into()),
            ];
            let sig = sign_alidns_query("GET", &params, "ak-secret-1");
            params.push(("Signature".into(), sig));
            let resp = http.get(ali.api_base()).query(&params).send().await.unwrap();
            let status = resp.status();
            let body: Value = resp.json().await.unwrap();
            if expect_ok {
                assert_eq!(status, StatusCode::OK);
                assert_eq!(
                    body["DomainRecords"]["Record"][0]["Value"],
                    "ali-sub-val"
                );
            } else {
                assert_eq!(status, StatusCode::BAD_REQUEST);
                assert_eq!(body["Code"], "InvalidDomainName.NoExist");
            }
        }
    }

    #[tokio::test]
    async fn acme_server_rs256_jws_and_normalized_san_order() {
        use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
        use aws_lc_rs::signature::RSA_PKCS1_SHA256;

        let store = MockDnsStore::new(&["e2e.test"]);
        let acme = MockAcmeServer::start(store.clone()).await.unwrap();
        let http = reqwest::Client::builder()
            .add_root_certificate(
                reqwest::Certificate::from_pem(acme.ca_cert_pem().as_bytes()).unwrap(),
            )
            .build()
            .unwrap();

        let dir: Value = http.get(acme.directory_url()).send().await.unwrap().json().await.unwrap();
        let new_nonce = dir["newNonce"].as_str().unwrap();
        let new_acct = dir["newAccount"].as_str().unwrap();
        let new_order = dir["newOrder"].as_str().unwrap();

        let rsa_kp = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let rsa_pub = rsa_kp.public_key();
        let jwk = json!({
            "kty": "RSA",
            "n": B64_URL_NOPAD.encode(rsa_pub.modulus().big_endian_without_leading_zero()),
            "e": B64_URL_NOPAD.encode(rsa_pub.exponent().big_endian_without_leading_zero()),
        });
        let tp = jwk_thumbprint(&jwk).unwrap();

        let sign_rs256 = |url: &str, nonce: &str, payload: &[u8], kid: Option<&str>| -> Vec<u8> {
            let mut prot = json!({ "alg": "RS256", "nonce": nonce, "url": url });
            if let Some(k) = kid {
                prot["kid"] = json!(k);
            } else {
                prot["jwk"] = jwk.clone();
            }
            let prot_b64 = B64_URL_NOPAD.encode(serde_json::to_vec(&prot).unwrap());
            let payload_b64 = if payload.is_empty() {
                String::new()
            } else {
                B64_URL_NOPAD.encode(payload)
            };
            let signing_input = format!("{prot_b64}.{payload_b64}");
            let mut sig = vec![0u8; rsa_kp.public_modulus_len()];
            rsa_kp
                .sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), signing_input.as_bytes(), &mut sig)
                .unwrap();
            serde_json::to_vec(&json!({
                "protected": prot_b64,
                "payload": payload_b64,
                "signature": B64_URL_NOPAD.encode(&sig),
            }))
            .unwrap()
        };

        let n0 = http
            .head(new_nonce)
            .send()
            .await
            .unwrap()
            .headers()
            .get("Replay-Nonce")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let acct_resp = http
            .post(new_acct)
            .header(http::header::CONTENT_TYPE, "application/jose+json")
            .body(sign_rs256(new_acct, &n0, b"{\"termsOfServiceAgreed\":true}", None))
            .send()
            .await
            .unwrap();
        assert_eq!(acct_resp.status(), StatusCode::CREATED);
        let kid = acct_resp
            .headers()
            .get(http::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let mut nonce = acct_resp
            .headers()
            .get("Replay-Nonce")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        // Create order with ["*.e2e.test", "e2e.test"]
        let ord_payload = serde_json::to_vec(&json!({
            "identifiers": [
                { "type": "dns", "value": "*.e2e.test" },
                { "type": "dns", "value": "e2e.test" },
            ]
        }))
        .unwrap();
        let ord_resp = http
            .post(new_order)
            .header(http::header::CONTENT_TYPE, "application/jose+json")
            .body(sign_rs256(new_order, &nonce, &ord_payload, Some(&kid)))
            .send()
            .await
            .unwrap();
        assert_eq!(ord_resp.status(), StatusCode::CREATED);
        nonce = ord_resp
            .headers()
            .get("Replay-Nonce")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let ord: Value = ord_resp.json().await.unwrap();
        let finalize_url = ord["finalize"].as_str().unwrap().to_string();

        for az_val in ord["authorizations"].as_array().unwrap() {
            let az_url = az_val.as_str().unwrap();
            let az_resp = http
                .post(az_url)
                .header(http::header::CONTENT_TYPE, "application/jose+json")
                .body(sign_rs256(az_url, &nonce, &[], Some(&kid)))
                .send()
                .await
                .unwrap();
            nonce = az_resp
                .headers()
                .get("Replay-Nonce")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            let az: Value = az_resp.json().await.unwrap();
            let token = az["challenges"][0]["token"].as_str().unwrap();
            let chal_url = az["challenges"][0]["url"].as_str().unwrap();
            let txt = B64_URL_NOPAD.encode(Sha256::digest(format!("{token}.{tp}").as_bytes()));
            store.insert_txt("e2e.test", "_acme-challenge.e2e.test", &txt, 60);

            let chal_resp = http
                .post(chal_url)
                .header(http::header::CONTENT_TYPE, "application/jose+json")
                .body(sign_rs256(chal_url, &nonce, b"{}", Some(&kid)))
                .send()
                .await
                .unwrap();
            assert_eq!(chal_resp.status(), StatusCode::OK);
            nonce = chal_resp
                .headers()
                .get("Replay-Nonce")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
        }

        // Submit CSR with reversed SAN order ["e2e.test", "*.e2e.test"] -> accepted per RFC 8555 §7.4
        let mut csr_params =
            CertificateParams::new(vec!["e2e.test".to_string(), "*.e2e.test".to_string()]).unwrap();
        csr_params.distinguished_name = DistinguishedName::new();
        let csr_key = KeyPair::generate().unwrap();
        let csr = csr_params.serialize_request(&csr_key).unwrap();
        let fin_payload =
            serde_json::to_vec(&json!({ "csr": B64_URL_NOPAD.encode(csr.der()) })).unwrap();
        let fin_resp = http
            .post(&finalize_url)
            .header(http::header::CONTENT_TYPE, "application/jose+json")
            .body(sign_rs256(&finalize_url, &nonce, &fin_payload, Some(&kid)))
            .send()
            .await
            .unwrap();
        assert_eq!(fin_resp.status(), StatusCode::OK);
        let fin_json: Value = fin_resp.json().await.unwrap();
        assert_eq!(fin_json["status"], "valid");
        let orders = acme.issued_orders();
        assert_eq!(orders[0].csr_sans, vec!["e2e.test", "*.e2e.test"]);
    }

    #[tokio::test]
    async fn fault_injected_dns_requests_still_record_auth_verified_logs() {
        let store = MockDnsStore::new(&["e2e.test"]);
        let acme = MockAcmeServer::start(store.clone()).await.unwrap();
        let cf = MockCloudflareServer::start(
            store.clone(),
            CloudflareCredentials {
                api_token: Some("cf-tok".into()),
                email: None,
                api_key: None,
            },
        )
        .await
        .unwrap();
        let ali = MockAliyunDnsServer::start(store.clone(), "ak", "sk")
            .await
            .unwrap();
        let tc = MockTencentDnsServer::start(store.clone(), "sid", "skey", "1001,tok")
            .await
            .unwrap();

        let client = AcmeDns01TestClient::new(acme.directory_url(), acme.ca_cert_pem()).unwrap();

        store.inject_fault(
            DnsProviderKind::Cloudflare,
            DnsFault::HttpStatus(500, r#"{"success":false}"#.into()),
        );
        assert!(
            client
                .create_dns_txt(
                    &DnsClientAuth::CloudflareBearer {
                        api_base: cf.api_base(),
                        token: "cf-tok".into(),
                    },
                    "e2e.test",
                    "_acme-challenge.e2e.test",
                    "v",
                )
                .await
                .is_err()
        );

        store.inject_fault(
            DnsProviderKind::Aliyun,
            DnsFault::HttpStatus(500, r#"{"Code":"InternalError"}"#.into()),
        );
        assert!(
            client
                .create_dns_txt(
                    &DnsClientAuth::Aliyun {
                        api_base: ali.api_base(),
                        access_key_id: "ak".into(),
                        access_key_secret: "sk".into(),
                    },
                    "e2e.test",
                    "_acme-challenge.e2e.test",
                    "v",
                )
                .await
                .is_err()
        );

        store.inject_fault(
            DnsProviderKind::TencentCloud,
            DnsFault::HttpStatus(500, r#"{"Response":{"Error":{"Code":"InternalError"}}}"#.into()),
        );
        assert!(
            client
                .create_dns_txt(
                    &DnsClientAuth::TencentCloudV3 {
                        api_base: tc.api_base(),
                        secret_id: "sid".into(),
                        secret_key: "skey".into(),
                    },
                    "e2e.test",
                    "_acme-challenge.e2e.test",
                    "v",
                )
                .await
                .is_err()
        );

        store.inject_fault(
            DnsProviderKind::DnspodLegacy,
            DnsFault::HttpStatus(500, "err".into()),
        );
        assert!(
            client
                .create_dns_txt(
                    &DnsClientAuth::DnspodLegacy {
                        api_base: tc.api_base(),
                        login_token: "1001,tok".into(),
                    },
                    "e2e.test",
                    "_acme-challenge.e2e.test",
                    "v",
                )
                .await
                .is_err()
        );

        let logs = store.logs_snapshot();
        for kind in [
            DnsProviderKind::Cloudflare,
            DnsProviderKind::Aliyun,
            DnsProviderKind::TencentCloud,
            DnsProviderKind::DnspodLegacy,
        ] {
            assert!(
                logs.iter().any(|l| l.provider == kind && l.auth_verified),
                "expected auth_verified log for faulted {kind:?}, logs={logs:?}"
            );
        }
    }
}
