//! ACME certificates shared by every node in the process.
//!
//! One HTTP-01 responder on port 80 serves all pending tokens, so several nodes on
//! the same server do not fight over the port. DNS-01 is done through the DNS
//! provider's API (Cloudflare for now, env names as in lego/v2node).
//! Certificates are written to `<data_dir>/acme/<domain>/` and renewed 30 days
//! before expiry.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac;
use base64::Engine as _;
use bytes::Bytes;
use http_body_util::BodyExt;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType,
    HttpClient, Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use log::{info, warn};
use parking_lot::Mutex;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
/// Renew when fewer than this many days remain (`TUNNIX_ACME_RENEW_DAYS` overrides, for tests).
fn renew_before_days() -> i64 {
    std::env::var("TUNNIX_ACME_RENEW_DAYS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Challenge {
    Http,
    TlsAlpn,
    Dns {
        provider: String,
        env: HashMap<String, String>,
    },
}

#[derive(Debug, Clone)]
pub struct Issued {
    pub cert: PathBuf,
    pub key: PathBuf,
    /// True when a new certificate was written by this call.
    pub renewed: bool,
}

pub struct AcmeManager {
    dir: PathBuf,
    directory_url: String,
    email: Option<String>,
    http_port: u16,
    tls_port: u16,
    http: reqwest::Client,
    tokens: Arc<Mutex<HashMap<String, String>>>,
    tls_alpn_tokens: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    order_lock: tokio::sync::Mutex<()>,
}

impl AcmeManager {
    pub fn new(data_dir: &Path, email: Option<String>) -> Result<Arc<Self>> {
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent(concat!("v2node-rs/", env!("CARGO_PKG_VERSION")));
        // Test CAs (Pebble) use their own root.
        if let Ok(path) = std::env::var("TUNNIX_ACME_CA_CERT") {
            let pem = std::fs::read(&path).with_context(|| format!("read {path}"))?;
            builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
        }
        Ok(Arc::new(Self {
            dir: data_dir.join("acme"),
            directory_url: std::env::var("TUNNIX_ACME_DIRECTORY")
                .unwrap_or_else(|_| LETS_ENCRYPT.to_string()),
            email: email.filter(|e| !e.trim().is_empty()),
            http_port: std::env::var("TUNNIX_ACME_HTTP_PORT")
                .ok()
                .and_then(|p| p.parse().ok())
                .unwrap_or(80),
            tls_port: std::env::var("TUNNIX_ACME_TLS_PORT")
                .ok()
                .and_then(|p| p.parse().ok())
                .unwrap_or(443),
            http: builder.build()?,
            tokens: Arc::new(Mutex::new(HashMap::new())),
            tls_alpn_tokens: Arc::new(Mutex::new(HashMap::new())),
            order_lock: tokio::sync::Mutex::new(()),
        }))
    }

    fn paths(&self, domains: &[String]) -> (PathBuf, PathBuf) {
        let key = if domains.len() == 1 {
            sanitize(&domains[0])
        } else {
            let joined = domains.join(",");
            let hash = hex_lower(digest(&SHA256, joined.as_bytes()).as_ref());
            format!("{}-{}", sanitize(&domains[0]), &hash[..8])
        };
        let dir = self.dir.join(key);
        (dir.join("cert.pem"), dir.join("key.pem"))
    }

    /// Returns a valid certificate covering all `domains`, issuing or renewing it if needed.
    pub async fn ensure(&self, domains: &[String], challenge: &Challenge) -> Result<Issued> {
        let domains = normalize_domains(domains)?;
        let display = domains.join(", ");
        let (cert, key) = self.paths(&domains);
        if cert_covers_domains(&cert, &domains)
            && days_left(&cert).is_some_and(|d| d > renew_before_days())
            && key.exists()
        {
            return Ok(Issued {
                cert,
                key,
                renewed: false,
            });
        }
        let _serial = self.order_lock.lock().await;
        // Another caller may have issued it while we waited.
        if cert_covers_domains(&cert, &domains)
            && days_left(&cert).is_some_and(|d| d > renew_before_days())
            && key.exists()
        {
            return Ok(Issued {
                cert,
                key,
                renewed: false,
            });
        }
        info!(
            "ACME: requesting a certificate for [{display}] via {}",
            challenge_name(challenge)
        );
        let (chain, private_key) = self.issue(&domains, challenge).await.map_err(|e| {
            // Keep serving the old certificate if it is still valid.
            anyhow!("ACME for [{display}] failed: {e:#}")
        })?;
        write_atomic(&cert, chain.as_bytes(), 0o644)?;
        write_atomic(&key, private_key.as_bytes(), 0o600)?;
        info!(
            "ACME: certificate for [{display}] saved ({} days valid)",
            days_left(&cert).unwrap_or(0)
        );
        Ok(Issued {
            cert,
            key,
            renewed: true,
        })
    }

    async fn account(&self) -> Result<Account> {
        let path = self.dir.join("account.json");
        let http = || -> Box<dyn HttpClient> { Box::new(ReqwestClient(self.http.clone())) };
        if let Ok(text) = std::fs::read_to_string(&path)
            && let Ok(saved) = serde_json::from_str::<SavedAccount>(&text)
            && saved.directory == self.directory_url
        {
            return Account::builder_with_http(http())
                .from_credentials(saved.credentials)
                .await
                .context("load ACME account");
        }
        let contact: Vec<String> = self.email.iter().map(|e| format!("mailto:{e}")).collect();
        let contact_refs: Vec<&str> = contact.iter().map(String::as_str).collect();
        // Choosing cert_mode http/dns on the panel means accepting the CA's terms,
        // as with v2node/lego.
        let (account, credentials) = Account::builder_with_http(http())
            .create(
                &NewAccount {
                    contact: &contact_refs,
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                self.directory_url.clone(),
                None,
            )
            .await
            .context("create ACME account")?;
        let saved = SavedAccount {
            directory: self.directory_url.clone(),
            credentials,
        };
        write_atomic(
            &path,
            serde_json::to_string_pretty(&saved)?.as_bytes(),
            0o600,
        )?;
        Ok(account)
    }

    async fn issue(&self, domains: &[String], challenge: &Challenge) -> Result<(String, String)> {
        let account = self.account().await?;
        let identifiers: Vec<Identifier> =
            domains.iter().map(|d| Identifier::Dns(d.clone())).collect();
        let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;
        let mut cleanup = Cleanup::default();
        let result = async {
            let mut dns_client: Option<DnsProvider> = None;
            let mut authorizations = order.authorizations();
            while let Some(authz) = authorizations.next().await {
                let mut authz = authz?;
                match authz.status {
                    AuthorizationStatus::Valid => continue,
                    AuthorizationStatus::Pending => {}
                    other => bail!("authorization is {other:?}"),
                }
                let authz_domain = authz.identifier().to_string();
                let is_wildcard = authz.wildcard || authz_domain.starts_with("*.");
                match challenge {
                    Challenge::Http => {
                        if is_wildcard {
                            bail!(
                                "HTTP-01 cannot validate wildcard domain {authz_domain}; use cert_mode=dns"
                            );
                        }
                        let mut ch = authz
                            .challenge(ChallengeType::Http01)
                            .context("CA offered no http-01 challenge")?;
                        let token = ch.token.clone();
                        self.tokens
                            .lock()
                            .insert(token.clone(), ch.key_authorization().as_str().to_string());
                        cleanup.tokens.push(token);
                        if cleanup.server.is_none() {
                            cleanup.server = Some(self.start_http_responder().await?);
                        }
                        ch.set_ready().await?;
                    }
                    Challenge::TlsAlpn => {
                        if is_wildcard {
                            bail!(
                                "TLS-ALPN-01 cannot validate wildcard domain {authz_domain}; use cert_mode=dns"
                            );
                        }
                        let mut ch = authz
                            .challenge(ChallengeType::TlsAlpn01)
                            .context("CA offered no tls-alpn-01 challenge")?;
                        let key_auth = ch.key_authorization();
                        let digest_bytes =
                            digest(&SHA256, key_auth.as_str().as_bytes()).as_ref().to_vec();
                        let domain_key = authz_domain.to_ascii_lowercase();
                        self.tls_alpn_tokens
                            .lock()
                            .insert(domain_key.clone(), digest_bytes.clone());
                        shoes::tunnix::register_tls_alpn01(&domain_key, digest_bytes);
                        cleanup.tls_alpn_domains.push(domain_key);
                        if !cleanup.tls_server_attempted {
                            cleanup.tls_server_attempted = true;
                            let port = self.tls_port;
                            match shoes::tunnix::start_tls_alpn01_responder(
                                port,
                                self.tls_alpn_tokens.clone(),
                            )
                            .await
                            {
                                Ok(handle) => cleanup.tls_server = Some(handle),
                                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                                    info!(
                                        "ACME: port {port} already bound; answering tls-alpn-01 via live TLS listener"
                                    );
                                }
                                Err(e) => {
                                    return Err(anyhow::Error::new(e)).with_context(|| {
                                        format!("ACME tls-alpn-01 responder failed on port {port}")
                                    });
                                }
                            }
                        }
                        ch.set_ready().await?;
                    }
                    Challenge::Dns { provider, env } => {
                        if dns_client.is_none() {
                            dns_client = Some(DnsProvider::new(provider, env, self.http.clone())?);
                        }
                        let dns = dns_client.as_ref().expect("initialized");
                        let mut ch = authz
                            .challenge(ChallengeType::Dns01)
                            .context("CA offered no dns-01 challenge")?;
                        let name = acme_challenge_fqdn(&authz_domain);
                        let value = ch.key_authorization().dns_value();
                        let record = dns.create_txt(&name, &value).await?;
                        cleanup.dns.push((dns.clone(), record));
                        wait_for_txt(&self.http, provider, &name, &value).await;
                        ch.set_ready().await?;
                    }
                }
            }
            let retry = RetryPolicy::default().timeout(Duration::from_secs(120));
            let status = order.poll_ready(&retry).await?;
            if status != OrderStatus::Ready {
                bail!("order status {status:?}");
            }
            let private_key = order.finalize().await?;
            let chain = order.poll_certificate(&retry).await?;
            Ok((chain, private_key))
        }
        .await;
        for token in &cleanup.tokens {
            self.tokens.lock().remove(token);
        }
        for domain in &cleanup.tls_alpn_domains {
            self.tls_alpn_tokens.lock().remove(domain);
            shoes::tunnix::unregister_tls_alpn01(domain);
        }
        if let Some(server) = cleanup.server.take() {
            server.abort();
        }
        if let Some(server) = cleanup.tls_server.take() {
            server.abort();
        }
        for (dns, record) in cleanup.dns.drain(..) {
            if let Err(e) = dns.delete_txt(&record).await {
                warn!("ACME: could not remove TXT record: {e:#}");
            }
        }
        result
    }

    /// Serves `/.well-known/acme-challenge/<token>` on port 80 while an order runs.
    async fn start_http_responder(&self) -> Result<tokio::task::JoinHandle<()>> {
        let port = self.http_port;
        let listener = shoes::tunnix::bind_dual_stack_tcp_listener(port)
            .with_context(|| format!("ACME http-01 needs port {port} free"))?;
        let tokens = self.tokens.clone();
        Ok(tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    continue;
                };
                let tokens = tokens.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n =
                        match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
                            .await
                        {
                            Ok(Ok(n)) => n,
                            _ => return,
                        };
                    let request = String::from_utf8_lossy(&buf[..n]);
                    let path = request.split_whitespace().nth(1).unwrap_or("");
                    let body = path
                        .strip_prefix("/.well-known/acme-challenge/")
                        .and_then(|t| tokens.lock().get(t).cloned());
                    let response = match body {
                        Some(b) => format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len()
                        ),
                        None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
                    };
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        }))
    }
}

#[derive(Default)]
struct Cleanup {
    tokens: Vec<String>,
    tls_alpn_domains: Vec<String>,
    server: Option<tokio::task::JoinHandle<()>>,
    tls_server: Option<tokio::task::JoinHandle<()>>,
    tls_server_attempted: bool,
    dns: Vec<(DnsProvider, String)>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct SavedAccount {
    directory: String,
    credentials: AccountCredentials,
}

fn challenge_name(c: &Challenge) -> String {
    match c {
        Challenge::Http => "http-01".into(),
        Challenge::TlsAlpn => "tls-alpn-01".into(),
        Challenge::Dns { provider, .. } => format!("dns-01 ({provider})"),
    }
}

fn sanitize(domain: &str) -> String {
    domain
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Normalizes, validates, and deduplicates ACME domain names while preserving order.
pub fn normalize_domains(domains: &[String]) -> Result<Vec<String>> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in domains {
        let d = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if d.is_empty() {
            continue;
        }
        if d.parse::<std::net::IpAddr>().is_ok() {
            bail!("ACME needs domain names in server_names, got IP {d:?}");
        }
        let base = d.strip_prefix("*.").unwrap_or(&d);
        if base.is_empty() || base.contains('*') || !base.contains('.') {
            bail!("invalid ACME domain name {raw:?}");
        }
        if seen.insert(d.clone()) {
            out.push(d);
        }
    }
    if out.is_empty() {
        bail!("ACME needs a domain name in server_names");
    }
    Ok(out)
}

/// Computes the DNS-01 TXT record FQDN for `domain`, stripping any `*.` wildcard prefix.
pub fn acme_challenge_fqdn(domain: &str) -> String {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let base = d.strip_prefix("*.").unwrap_or(&d);
    format!("_acme-challenge.{base}")
}

/// Returns true if the PEM certificate at `cert` exists, parses cleanly, and includes
/// every requested domain in its Subject Alternative Name (SAN) DNS entries.
pub fn cert_covers_domains(cert: &Path, domains: &[String]) -> bool {
    let Ok(pem) = std::fs::read(cert) else {
        return false;
    };
    let Ok((_, pem)) = x509_parser::pem::parse_x509_pem(&pem) else {
        return false;
    };
    let Ok(x509) = pem.parse_x509() else {
        return false;
    };
    let Ok(Some(san)) = x509.subject_alternative_name() else {
        return false;
    };
    let present: HashSet<String> = san
        .value
        .general_names
        .iter()
        .filter_map(|gn| match gn {
            x509_parser::extensions::GeneralName::DNSName(name) => Some(name.to_ascii_lowercase()),
            _ => None,
        })
        .collect();
    domains
        .iter()
        .all(|d| present.contains(&d.to_ascii_lowercase()))
}

/// Days until the certificate expires, `None` if missing or unreadable.
pub fn days_left(cert: &Path) -> Option<i64> {
    let pem = std::fs::read(cert).ok()?;
    let (_, pem) = x509_parser::pem::parse_x509_pem(&pem).ok()?;
    let x509 = pem.parse_x509().ok()?;
    let not_after = x509.validity().not_after.timestamp();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    Some((not_after - now) / 86_400)
}

fn write_atomic(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Waits until a public DoH resolver sees the TXT value, with bounded per-request
/// timeout, provider-aware DoH fallbacks (China-reachable endpoints first for CN DNS
/// providers), and early exit if all DoH resolvers are unreachable.
async fn wait_for_txt(http: &reqwest::Client, provider: &str, name: &str, value: &str) {
    let urls = doh_urls_for_provider(provider);
    let max_wait = Duration::from_secs(
        std::env::var("TUNNIX_ACME_TXT_WAIT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(90),
    );
    let per_req_timeout = Duration::from_secs(5);
    let deadline = tokio::time::Instant::now() + max_wait;
    let mut consecutive_network_failures = 0u32;

    while tokio::time::Instant::now() < deadline {
        let mut any_reachable = false;
        let mut seen = false;
        for url in &urls {
            let res = http
                .get(url)
                .timeout(per_req_timeout)
                .query(&[("name", name), ("type", "TXT")])
                .header("Accept", "application/dns-json")
                .send()
                .await;
            let Ok(resp) = res else {
                continue;
            };
            if !resp.status().is_success() {
                continue;
            }
            let Ok(json) = resp.json::<serde_json::Value>().await else {
                continue;
            };
            if json.get("Status").is_none() && json.get("Answer").is_none() {
                continue;
            }
            any_reachable = true;
            if json
                .get("Answer")
                .and_then(|a| a.as_array())
                .is_some_and(|answers| {
                    answers.iter().any(|a| {
                        a.get("data")
                            .and_then(|d| d.as_str())
                            .is_some_and(|d| d.trim_matches('"') == value)
                    })
                })
            {
                seen = true;
                break;
            }
            // Resolver answered cleanly; don't hammer fallback endpoints in the same poll.
            break;
        }
        if seen {
            tokio::time::sleep(Duration::from_secs(5)).await;
            return;
        }
        if any_reachable {
            consecutive_network_failures = 0;
        } else {
            consecutive_network_failures += 1;
            if consecutive_network_failures >= 3 {
                warn!(
                    "ACME: all DoH endpoints unreachable for TXT {name}, pausing briefly then asking CA directly"
                );
                tokio::time::sleep(Duration::from_secs(5)).await;
                return;
            }
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_secs(5).min(deadline - now)).await;
    }
    warn!("ACME: TXT {name} not visible yet, asking the CA anyway");
}

fn doh_urls_for_provider(provider: &str) -> Vec<String> {
    if let Ok(explicit) = std::env::var("TUNNIX_DOH_URL") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return vec![trimmed.to_string()];
        }
    }
    match provider.trim().to_ascii_lowercase().as_str() {
        "alidns" | "aliyun" | "dnspod" | "tencentcloud" | "tencentclouddnspod" => vec![
            "https://dns.alidns.com/resolve".into(),
            "https://doh.pub/resolve".into(),
            "https://cloudflare-dns.com/dns-query".into(),
        ],
        _ => vec![
            "https://cloudflare-dns.com/dns-query".into(),
            "https://dns.google/resolve".into(),
            "https://dns.alidns.com/resolve".into(),
        ],
    }
}

fn cf_api() -> String {
    std::env::var("TUNNIX_CF_API_BASE")
        .unwrap_or_else(|_| "https://api.cloudflare.com/client/v4".into())
}

fn alidns_api() -> String {
    std::env::var("TUNNIX_ALIDNS_API_BASE")
        .unwrap_or_else(|_| "https://alidns.aliyuncs.com/".into())
}

fn tencentcloud_api() -> String {
    std::env::var("TUNNIX_TENCENTCLOUD_API_BASE")
        .unwrap_or_else(|_| "https://dnspod.tencentcloudapi.com".into())
}

fn dnspod_api() -> String {
    std::env::var("TUNNIX_DNSPOD_API_BASE").unwrap_or_else(|_| "https://dnsapi.cn".into())
}

const POP_ASCII_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

fn pop_encode(s: &str) -> String {
    utf8_percent_encode(s, POP_ASCII_SET).to_string()
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&k, data)
        .as_ref()
        .try_into()
        .expect("HMAC-SHA256 is 32 bytes")
}

/// Signs Aliyun RPC v1 parameters (`HMAC-SHA1`) returning `(canonical_query, base64_signature)`.
fn sign_alidns(method: &str, params: &[(String, String)], secret_key: &str) -> (String, String) {
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (pop_encode(k), pop_encode(v)))
        .collect();
    encoded.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let canonical_query = encoded
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let string_to_sign = format!("{method}&%2F&{}", pop_encode(&canonical_query));
    let signing_key = format!("{secret_key}&");
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, signing_key.as_bytes());
    let tag = hmac::sign(&key, string_to_sign.as_bytes());
    let signature = base64::engine::general_purpose::STANDARD.encode(tag.as_ref());
    (canonical_query, signature)
}

/// Signs a Tencent Cloud API v3 request (`TC3-HMAC-SHA256`), returning the `Authorization` header value.
#[allow(clippy::too_many_arguments)]
fn sign_tc3(
    host: &str,
    service: &str,
    action: &str,
    payload: &str,
    secret_id: &str,
    secret_key: &str,
    timestamp_secs: i64,
) -> String {
    let date = chrono::DateTime::from_timestamp(timestamp_secs, 0)
        .unwrap_or_else(chrono::Utc::now)
        .format("%Y-%m-%d")
        .to_string();
    let hashed_payload = hex_lower(digest(&SHA256, payload.as_bytes()).as_ref());
    let canonical_headers = format!(
        "content-type:application/json; charset=utf-8\nhost:{host}\nx-tc-action:{}\n",
        action.to_ascii_lowercase()
    );
    let signed_headers = "content-type;host;x-tc-action";
    let canonical_request =
        format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{hashed_payload}");
    let credential_scope = format!("{date}/{service}/tc3_request");
    let hashed_canonical = hex_lower(digest(&SHA256, canonical_request.as_bytes()).as_ref());
    let string_to_sign =
        format!("TC3-HMAC-SHA256\n{timestamp_secs}\n{credential_scope}\n{hashed_canonical}");

    let secret_date = hmac_sha256(format!("TC3{secret_key}").as_bytes(), date.as_bytes());
    let secret_service = hmac_sha256(&secret_date, service.as_bytes());
    let secret_signing = hmac_sha256(&secret_service, b"tc3_request");
    let signature = hex_lower(&hmac_sha256(&secret_signing, string_to_sign.as_bytes()));
    format!(
        "TC3-HMAC-SHA256 Credential={secret_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
}

fn api_authority(base_url: &str, default_host: &str) -> String {
    base_url
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .filter(|h| !h.is_empty())
        .unwrap_or(default_host)
        .to_string()
}

/// DNS-01 providers. Env names follow lego (as entered in the panel's dns_env).
#[derive(Clone)]
enum DnsProvider {
    Cloudflare {
        http: reqwest::Client,
        zone_auth: CloudflareAuth,
        dns_auth: CloudflareAuth,
    },
    Aliyun {
        http: reqwest::Client,
        access_key: String,
        secret_key: String,
        security_token: Option<String>,
    },
    TencentCloud {
        http: reqwest::Client,
        secret_id: String,
        secret_key: String,
        session_token: Option<String>,
    },
    DnspodLegacy {
        http: reqwest::Client,
        login_token: String,
    },
}

#[derive(Clone)]
enum CloudflareAuth {
    Token(String),
    Key { email: String, key: String },
}

impl DnsProvider {
    fn new(provider: &str, env: &HashMap<String, String>, http: reqwest::Client) -> Result<Self> {
        let get = |k: &str| {
            env.get(k)
                .cloned()
                .or_else(|| std::env::var(k).ok())
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        match provider.trim().to_ascii_lowercase().as_str() {
            "cloudflare" | "cf" => {
                let dns_auth = if let Some(token) =
                    get("CF_DNS_API_TOKEN").or_else(|| get("CLOUDFLARE_DNS_API_TOKEN"))
                {
                    CloudflareAuth::Token(token)
                } else if let (Some(email), Some(key)) = (
                    get("CF_API_EMAIL").or_else(|| get("CLOUDFLARE_EMAIL")),
                    get("CF_API_KEY").or_else(|| get("CLOUDFLARE_API_KEY")),
                ) {
                    CloudflareAuth::Key { email, key }
                } else {
                    bail!(
                        "Cloudflare DNS needs CF_DNS_API_TOKEN (or CF_API_EMAIL + CF_API_KEY) in dns_env"
                    );
                };
                let zone_auth = if let Some(ztoken) =
                    get("CF_ZONE_API_TOKEN").or_else(|| get("CLOUDFLARE_ZONE_API_TOKEN"))
                {
                    CloudflareAuth::Token(ztoken)
                } else {
                    dns_auth.clone()
                };
                Ok(Self::Cloudflare {
                    http,
                    zone_auth,
                    dns_auth,
                })
            }
            "alidns" | "aliyun" => {
                let access_key = get("ALICLOUD_ACCESS_KEY")
                    .or_else(|| get("ALICLOUD_ACCESS_KEY_ID"))
                    .or_else(|| get("ALIBABA_CLOUD_ACCESS_KEY_ID"))
                    .context("Aliyun DNS needs ALICLOUD_ACCESS_KEY and ALICLOUD_SECRET_KEY in dns_env")?;
                let secret_key = get("ALICLOUD_SECRET_KEY")
                    .or_else(|| get("ALICLOUD_ACCESS_KEY_SECRET"))
                    .or_else(|| get("ALIBABA_CLOUD_ACCESS_KEY_SECRET"))
                    .context("Aliyun DNS needs ALICLOUD_SECRET_KEY in dns_env")?;
                let security_token = get("ALICLOUD_SECURITY_TOKEN")
                    .or_else(|| get("ALIBABA_CLOUD_SECURITY_TOKEN"));
                Ok(Self::Aliyun {
                    http,
                    access_key,
                    secret_key,
                    security_token,
                })
            }
            "tencentcloud" | "tencentclouddnspod" => {
                let secret_id = get("TENCENTCLOUD_SECRET_ID")
                    .context("Tencent Cloud DNS needs TENCENTCLOUD_SECRET_ID and TENCENTCLOUD_SECRET_KEY in dns_env")?;
                let secret_key = get("TENCENTCLOUD_SECRET_KEY")
                    .context("Tencent Cloud DNS needs TENCENTCLOUD_SECRET_KEY in dns_env")?;
                let session_token =
                    get("TENCENTCLOUD_SESSION_TOKEN").or_else(|| get("TENCENTCLOUD_TOKEN"));
                Ok(Self::TencentCloud {
                    http,
                    secret_id,
                    secret_key,
                    session_token,
                })
            }
            "dnspod" => {
                if let (Some(secret_id), Some(secret_key)) =
                    (get("TENCENTCLOUD_SECRET_ID"), get("TENCENTCLOUD_SECRET_KEY"))
                {
                    let session_token =
                        get("TENCENTCLOUD_SESSION_TOKEN").or_else(|| get("TENCENTCLOUD_TOKEN"));
                    Ok(Self::TencentCloud {
                        http,
                        secret_id,
                        secret_key,
                        session_token,
                    })
                } else if let Some(login_token) = get("DNSPOD_API_KEY") {
                    if !login_token.contains(',') {
                        bail!("DNSPOD_API_KEY must be formatted as \"id,token\"");
                    }
                    Ok(Self::DnspodLegacy { http, login_token })
                } else {
                    bail!(
                        "DNSPod DNS needs TENCENTCLOUD_SECRET_ID + TENCENTCLOUD_SECRET_KEY or legacy DNSPOD_API_KEY in dns_env"
                    );
                }
            }
            "" => bail!("cert_mode=dns but no DNS provider is set on the panel"),
            other => bail!(
                "DNS provider {other:?} is not supported yet (supported: cloudflare, alidns, dnspod, tencentcloud)"
            ),
        }
    }

    fn apply_cf_auth(auth: &CloudflareAuth, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match auth {
            CloudflareAuth::Token(t) => req.bearer_auth(t),
            CloudflareAuth::Key { email, key } => {
                req.header("X-Auth-Email", email).header("X-Auth-Key", key)
            }
        }
    }

    async fn aliyun_rpc(
        http: &reqwest::Client,
        access_key: &str,
        secret_key: &str,
        security_token: Option<&str>,
        action: &str,
        extra: &[(&str, &str)],
    ) -> Result<serde_json::Value> {
        let timestamp = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let nonce = uuid::Uuid::new_v4().to_string();
        let mut params = vec![
            ("Format".to_string(), "JSON".to_string()),
            ("Version".to_string(), "2015-01-09".to_string()),
            ("AccessKeyId".to_string(), access_key.to_string()),
            ("SignatureMethod".to_string(), "HMAC-SHA1".to_string()),
            ("Timestamp".to_string(), timestamp),
            ("SignatureVersion".to_string(), "1.0".to_string()),
            ("SignatureNonce".to_string(), nonce),
            ("Action".to_string(), action.to_string()),
        ];
        if let Some(tok) = security_token {
            params.push(("SecurityToken".to_string(), tok.to_string()));
        }
        for (k, v) in extra {
            params.push(((*k).to_string(), (*v).to_string()));
        }
        let (canonical_query, sig) = sign_alidns("POST", &params, secret_key);
        let body = format!("{canonical_query}&Signature={}", pop_encode(&sig));
        let resp = http
            .post(alidns_api())
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await?;
        let status = resp.status();
        let json: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
        if !status.is_success() || json.get("Code").is_some() {
            let code = json.get("Code").and_then(|v| v.as_str()).unwrap_or("Error");
            let msg = json
                .get("Message")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error");
            bail!("Aliyun {action} failed ({status}, {code}): {msg}");
        }
        Ok(json)
    }

    async fn tc3_call(
        http: &reqwest::Client,
        secret_id: &str,
        secret_key: &str,
        session_token: Option<&str>,
        action: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        let endpoint = tencentcloud_api();
        let host = api_authority(&endpoint, "dnspod.tencentcloudapi.com");
        let payload_str = serde_json::to_string(payload)?;
        let ts = chrono::Utc::now().timestamp();
        let auth = sign_tc3(
            &host,
            "dnspod",
            action,
            &payload_str,
            secret_id,
            secret_key,
            ts,
        );
        let mut req = http
            .post(endpoint)
            .header("Content-Type", "application/json; charset=utf-8")
            .header("Host", &host)
            .header("X-TC-Action", action)
            .header("X-TC-Version", "2021-03-23")
            .header("X-TC-Timestamp", ts.to_string())
            .header("Authorization", auth)
            .body(payload_str);
        if let Some(tok) = session_token {
            req = req.header("X-TC-Token", tok);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let json: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
        if !status.is_success() {
            bail!("Tencent Cloud {action} HTTP {status}: {json}");
        }
        if let Some(err) = json.pointer("/Response/Error").filter(|e| !e.is_null()) {
            let code = err.get("Code").and_then(|v| v.as_str()).unwrap_or("Error");
            let msg = err
                .get("Message")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error");
            bail!("Tencent Cloud {action} failed ({code}): {msg}");
        }
        Ok(json)
    }

    async fn dnspod_legacy_call(
        http: &reqwest::Client,
        login_token: &str,
        endpoint_path: &str,
        extra: &[(&str, &str)],
    ) -> Result<serde_json::Value> {
        let mut form = vec![("login_token", login_token), ("format", "json")];
        form.extend_from_slice(extra);
        let base = dnspod_api();
        let url = format!("{}/{endpoint_path}", base.trim_end_matches('/'));
        let body = form
            .iter()
            .map(|(k, v)| format!("{}={}", pop_encode(k), pop_encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        let resp = http
            .post(url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await?;
        let status = resp.status();
        let json: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
        let code = json.pointer("/status/code").and_then(|v| v.as_str());
        if !status.is_success() || code != Some("1") {
            let msg = json
                .pointer("/status/message")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error");
            bail!("DNSPod {endpoint_path} failed ({status}, code={code:?}): {msg}");
        }
        Ok(json)
    }

    /// Returns an opaque record handle for deletion.
    async fn create_txt(&self, name: &str, value: &str) -> Result<String> {
        let labels: Vec<&str> = name.split('.').collect();
        match self {
            Self::Cloudflare {
                http,
                zone_auth,
                dns_auth,
            } => {
                let mut zone_id = None;
                for i in 1..labels.len().saturating_sub(1) {
                    let zone = labels[i..].join(".");
                    let resp: serde_json::Value = Self::apply_cf_auth(
                        zone_auth,
                        http.get(format!("{}/zones", cf_api()))
                            .query(&[("name", zone.as_str())]),
                    )
                    .send()
                    .await?
                    .json()
                    .await?;
                    if let Some(id) = resp["result"][0]["id"].as_str() {
                        zone_id = Some(id.to_string());
                        break;
                    }
                }
                let zone_id =
                    zone_id.with_context(|| format!("no Cloudflare zone found for {name}"))?;
                let resp: serde_json::Value = Self::apply_cf_auth(
                    dns_auth,
                    http.post(format!("{}/zones/{zone_id}/dns_records", cf_api())),
                )
                .json(&serde_json::json!({"type": "TXT", "name": name, "content": value, "ttl": 120}))
                .send()
                .await?
                .json()
                .await?;
                if resp.get("success").and_then(|v| v.as_bool()) == Some(false) {
                    bail!("Cloudflare refused the TXT record: {}", resp["errors"]);
                }
                let id = resp["result"]["id"].as_str().with_context(|| {
                    format!("Cloudflare refused the TXT record: {}", resp["errors"])
                })?;
                Ok(format!("{zone_id}/{id}"))
            }
            Self::Aliyun {
                http,
                access_key,
                secret_key,
                security_token,
            } => {
                let mut found = None;
                for i in 1..labels.len().saturating_sub(1) {
                    let zone = labels[i..].join(".");
                    let rr = labels[..i].join(".");
                    if Self::aliyun_rpc(
                        http,
                        access_key,
                        secret_key,
                        security_token.as_deref(),
                        "DescribeDomainRecords",
                        &[("DomainName", zone.as_str()), ("PageSize", "1")],
                    )
                    .await
                    .is_ok()
                    {
                        found = Some((zone, rr));
                        break;
                    }
                }
                let (zone, rr) =
                    found.with_context(|| format!("no Aliyun DNS zone found for {name}"))?;
                let resp = Self::aliyun_rpc(
                    http,
                    access_key,
                    secret_key,
                    security_token.as_deref(),
                    "AddDomainRecord",
                    &[
                        ("DomainName", zone.as_str()),
                        ("RR", rr.as_str()),
                        ("Type", "TXT"),
                        ("Value", value),
                        ("TTL", "600"),
                    ],
                )
                .await?;
                let record_id = resp
                    .get("RecordId")
                    .and_then(|v| {
                        v.as_str()
                            .map(str::to_string)
                            .or_else(|| v.as_u64().map(|n| n.to_string()))
                    })
                    .with_context(|| format!("Aliyun AddDomainRecord missing RecordId: {resp}"))?;
                Ok(record_id)
            }
            Self::TencentCloud {
                http,
                secret_id,
                secret_key,
                session_token,
            } => {
                let mut found = None;
                for i in 1..labels.len().saturating_sub(1) {
                    let zone = labels[i..].join(".");
                    let rr = labels[..i].join(".");
                    if Self::tc3_call(
                        http,
                        secret_id,
                        secret_key,
                        session_token.as_deref(),
                        "DescribeDomain",
                        &serde_json::json!({ "Domain": zone }),
                    )
                    .await
                    .is_ok()
                    {
                        found = Some((zone, rr));
                        break;
                    }
                }
                let (zone, rr) =
                    found.with_context(|| format!("no Tencent Cloud DNS zone found for {name}"))?;
                let resp = Self::tc3_call(
                    http,
                    secret_id,
                    secret_key,
                    session_token.as_deref(),
                    "CreateTXTRecord",
                    &serde_json::json!({
                        "Domain": zone,
                        "SubDomain": rr,
                        "RecordLine": "默认",
                        "Value": value,
                        "TTL": 600,
                    }),
                )
                .await?;
                let record_id = resp
                    .pointer("/Response/RecordId")
                    .and_then(|v| {
                        v.as_u64()
                            .map(|n| n.to_string())
                            .or_else(|| v.as_str().map(str::to_string))
                    })
                    .with_context(|| format!("Tencent Cloud CreateTXTRecord missing RecordId: {resp}"))?;
                Ok(format!("{zone}/{record_id}"))
            }
            Self::DnspodLegacy { http, login_token } => {
                let mut found = None;
                for i in 1..labels.len().saturating_sub(1) {
                    let zone = labels[i..].join(".");
                    let rr = labels[..i].join(".");
                    if Self::dnspod_legacy_call(
                        http,
                        login_token,
                        "Domain.Info",
                        &[("domain", zone.as_str())],
                    )
                    .await
                    .is_ok()
                    {
                        found = Some((zone, rr));
                        break;
                    }
                }
                let (zone, rr) =
                    found.with_context(|| format!("no DNSPod zone found for {name}"))?;
                let resp = Self::dnspod_legacy_call(
                    http,
                    login_token,
                    "Record.Create",
                    &[
                        ("domain", zone.as_str()),
                        ("sub_domain", rr.as_str()),
                        ("record_type", "TXT"),
                        ("record_line", "默认"),
                        ("value", value),
                        ("ttl", "600"),
                    ],
                )
                .await?;
                let record_id = resp
                    .pointer("/record/id")
                    .and_then(|v| {
                        v.as_str()
                            .map(str::to_string)
                            .or_else(|| v.as_u64().map(|n| n.to_string()))
                    })
                    .with_context(|| format!("DNSPod Record.Create missing record.id: {resp}"))?;
                Ok(format!("{zone}/{record_id}"))
            }
        }
    }

    async fn delete_txt(&self, record: &str) -> Result<()> {
        match self {
            Self::Cloudflare {
                http, dns_auth, ..
            } => {
                let (zone, id) = record.split_once('/').context("bad record handle")?;
                Self::apply_cf_auth(
                    dns_auth,
                    http.delete(format!("{}/zones/{zone}/dns_records/{id}", cf_api())),
                )
                .send()
                .await?
                .error_for_status()?;
                Ok(())
            }
            Self::Aliyun {
                http,
                access_key,
                secret_key,
                security_token,
            } => {
                Self::aliyun_rpc(
                    http,
                    access_key,
                    secret_key,
                    security_token.as_deref(),
                    "DeleteDomainRecord",
                    &[("RecordId", record)],
                )
                .await?;
                Ok(())
            }
            Self::TencentCloud {
                http,
                secret_id,
                secret_key,
                session_token,
            } => {
                let (zone, id_str) = record.split_once('/').context("bad record handle")?;
                let record_id: u64 = id_str.parse().context("invalid Tencent Cloud RecordId")?;
                Self::tc3_call(
                    http,
                    secret_id,
                    secret_key,
                    session_token.as_deref(),
                    "DeleteRecord",
                    &serde_json::json!({
                        "Domain": zone,
                        "RecordId": record_id,
                    }),
                )
                .await?;
                Ok(())
            }
            Self::DnspodLegacy { http, login_token } => {
                let (zone, id_str) = record.split_once('/').context("bad record handle")?;
                Self::dnspod_legacy_call(
                    http,
                    login_token,
                    "Record.Remove",
                    &[("domain", zone), ("record_id", id_str)],
                )
                .await?;
                Ok(())
            }
        }
    }
}

/// instant-acme HTTP client on top of reqwest (shares the node's TLS stack).
struct ReqwestClient(reqwest::Client);

impl HttpClient for ReqwestClient {
    fn request(
        &self,
        req: http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>>
    {
        let client = self.0.clone();
        Box::pin(async move {
            let (parts, body) = req.into_parts();
            let body = body
                .collect()
                .await
                .map(|b| b.to_bytes())
                .unwrap_or_default();
            let mut builder = client.request(parts.method, parts.uri.to_string());
            for (name, value) in parts.headers.iter() {
                builder = builder.header(name, value);
            }
            let resp = builder
                .body(body)
                .send()
                .await
                .map_err(|e| instant_acme::Error::Other(Box::new(e)))?;
            let mut out = http::Response::builder().status(resp.status());
            for (name, value) in resp.headers() {
                out = out.header(name, value);
            }
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| instant_acme::Error::Other(Box::new(e)))?;
            let response = out
                .body(http_body_util::Full::new(bytes))
                .map_err(|e| instant_acme::Error::Other(Box::new(e)))?;
            Ok(BytesResponse::from(response))
        })
    }
}

fn split_quote_aware<'a>(input: &'a str, delims: &[char]) -> Vec<&'a str> {
    let mut parts = Vec::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut start = 0usize;
    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && quote == Some('"') {
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if delims.contains(&ch) {
            parts.push(&input[start..idx]);
            start = idx + ch.len_utf8();
        }
    }
    parts.push(&input[start..]);
    parts
}

fn strip_outer_quotes(s: &str) -> &str {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"'))
            || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

/// Parses lego-style `dns_env` ("KEY=value,KEY2=value2").
/// Quote-aware on `'\n'`, `';'`, and `','`, strips matching outer `"` / `'` quotes,
/// and joins unquoted comma-separated segments lacking `=` (such as `DNSPOD_API_KEY=12345,abcdef`)
/// back onto the preceding `KEY=VALUE` entry on the same line/semicolon item.
pub fn parse_dns_env(raw: Option<&str>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in split_quote_aware(raw.unwrap_or(""), &['\n', ';']) {
        let mut last_key: Option<String> = None;
        for part in split_quote_aware(line, &[',']) {
            if let Some((k, v)) = part.split_once('=') {
                let k = k.trim();
                let v = strip_outer_quotes(v.trim());
                if !k.is_empty() {
                    let key = k.to_string();
                    map.insert(key.clone(), v.to_string());
                    last_key = Some(key);
                } else {
                    last_key = None;
                }
            } else {
                let seg = strip_outer_quotes(part.trim());
                if !seg.is_empty()
                    && let Some(key) = &last_key
                    && let Some(val) = map.get_mut(key)
                {
                    val.push(',');
                    val.push_str(seg);
                }
            }
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_env_parsing() {
        let env = parse_dns_env(Some("CF_DNS_API_TOKEN=abc, OTHER = x=y"));
        assert_eq!(env["CF_DNS_API_TOKEN"], "abc");
        assert_eq!(env["OTHER"], "x=y");

        let dnspod = parse_dns_env(Some("DNSPOD_API_KEY=12345,abcdef"));
        assert_eq!(dnspod.len(), 1);
        assert_eq!(dnspod["DNSPOD_API_KEY"], "12345,abcdef");

        let double_quoted = parse_dns_env(Some(r#"DNSPOD_API_KEY="12345,abcdef""#));
        assert_eq!(double_quoted.len(), 1);
        assert_eq!(double_quoted["DNSPOD_API_KEY"], "12345,abcdef");

        let single_quoted = parse_dns_env(Some("CF_DNS_API_TOKEN='abc'"));
        assert_eq!(single_quoted.len(), 1);
        assert_eq!(single_quoted["CF_DNS_API_TOKEN"], "abc");

        let eq_and_comma = parse_dns_env(Some("KEY=val=with=eq,part2"));
        assert_eq!(eq_and_comma["KEY"], "val=with=eq,part2");

        let leading_comma = parse_dns_env(Some("KEY=,part2"));
        assert_eq!(leading_comma["KEY"], ",part2");

        let multi = parse_dns_env(Some(
            "CF_DNS_API_TOKEN='abc', DNSPOD_API_KEY=\"12345,abcdef\", SEMI=\"a;b\nc\", OTHER = x=y,\nBAD_NO_EQ;ALICLOUD_ACCESS_KEY=ak,ALICLOUD_SECRET_KEY='sk',",
        ));
        assert_eq!(multi["CF_DNS_API_TOKEN"], "abc");
        assert_eq!(multi["DNSPOD_API_KEY"], "12345,abcdef");
        assert_eq!(multi["SEMI"], "a;b\nc");
        assert_eq!(multi["OTHER"], "x=y");
        assert!(!multi.contains_key("BAD_NO_EQ"));
        assert_eq!(multi["ALICLOUD_ACCESS_KEY"], "ak");
        assert_eq!(multi["ALICLOUD_SECRET_KEY"], "sk");
        assert_eq!(multi.len(), 6);
    }

    #[test]
    fn days_left_reads_self_signed() {
        let dir = std::env::temp_dir().join(format!("tn-acme-{}", std::process::id()));
        let cert = rcgen::generate_simple_self_signed(vec!["a.example.com".into()]).unwrap();
        let path = dir.join("cert.pem");
        write_atomic(&path, cert.cert.pem().as_bytes(), 0o644).unwrap();
        let days = days_left(&path).unwrap();
        assert!(days > 300, "{days}");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn provider_env_validation() {
        let err = DnsProvider::new("unknown_dns", &HashMap::new(), reqwest::Client::new())
            .err()
            .unwrap();
        assert!(err.to_string().contains("not supported"));
        assert!(DnsProvider::new("cloudflare", &HashMap::new(), reqwest::Client::new()).is_err());
        assert!(DnsProvider::new("alidns", &HashMap::new(), reqwest::Client::new()).is_err());
        assert!(DnsProvider::new("dnspod", &HashMap::new(), reqwest::Client::new()).is_err());
        assert!(DnsProvider::new("tencentcloud", &HashMap::new(), reqwest::Client::new()).is_err());

        let cf_env = HashMap::from([("CF_DNS_API_TOKEN".to_string(), "t".to_string())]);
        assert!(DnsProvider::new("cloudflare", &cf_env, reqwest::Client::new()).is_ok());

        let ali_env = HashMap::from([
            ("ALICLOUD_ACCESS_KEY".to_string(), "ak".to_string()),
            ("ALICLOUD_SECRET_KEY".to_string(), "sk".to_string()),
        ]);
        assert!(DnsProvider::new("alidns", &ali_env, reqwest::Client::new()).is_ok());

        let tc_env = HashMap::from([
            ("TENCENTCLOUD_SECRET_ID".to_string(), "sid".to_string()),
            ("TENCENTCLOUD_SECRET_KEY".to_string(), "skey".to_string()),
        ]);
        assert!(DnsProvider::new("dnspod", &tc_env, reqwest::Client::new()).is_ok());
        assert!(DnsProvider::new("tencentcloud", &tc_env, reqwest::Client::new()).is_ok());

        let dp_env = HashMap::from([("DNSPOD_API_KEY".to_string(), "123,tok".to_string())]);
        assert!(DnsProvider::new("dnspod", &dp_env, reqwest::Client::new()).is_ok());
    }

    #[test]
    fn wildcard_fqdn_san_normalization_and_cert_coverage() {
        assert_eq!(
            acme_challenge_fqdn("*.example.com"),
            "_acme-challenge.example.com"
        );
        assert_eq!(
            acme_challenge_fqdn("*.SUB.Example.COM."),
            "_acme-challenge.sub.example.com"
        );
        assert_eq!(
            acme_challenge_fqdn("sub.example.com"),
            "_acme-challenge.sub.example.com"
        );
        assert_eq!(
            normalize_domains(&[
                "Example.COM.".into(),
                "*.example.com".into(),
                "example.com".into(),
                "  ".into(),
            ])
            .unwrap(),
            vec!["example.com", "*.example.com"]
        );
        assert!(normalize_domains(&["1.2.3.4".into()]).is_err());

        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("san.pem");
        let generated = rcgen::generate_simple_self_signed(vec![
            "example.com".to_string(),
            "*.example.com".to_string(),
        ])
        .unwrap();
        write_atomic(&cert_path, generated.cert.pem().as_bytes(), 0o644).unwrap();
        assert!(cert_covers_domains(
            &cert_path,
            &["example.com".into(), "*.example.com".into()]
        ));
        assert!(!cert_covers_domains(
            &cert_path,
            &["example.com".into(), "other.example.com".into()]
        ));
    }

    #[test]
    fn aliyun_pop_and_tc3_signing_golden_vectors() {
        assert_eq!(pop_encode("a b*~/"), "a%20b%2A~%2F");
        let params = vec![
            ("Format".to_string(), "JSON".to_string()),
            ("Version".to_string(), "2015-01-09".to_string()),
            ("AccessKeyId".to_string(), "testid".to_string()),
            ("SignatureMethod".to_string(), "HMAC-SHA1".to_string()),
            (
                "Timestamp".to_string(),
                "2016-03-24T16:41:54Z".to_string(),
            ),
            ("SignatureVersion".to_string(), "1.0".to_string()),
            (
                "SignatureNonce".to_string(),
                "f59ed6a9-83fc-473b-9cc6-99c95df3856e".to_string(),
            ),
            ("Action".to_string(), "DescribeDomainRecords".to_string()),
            ("DomainName".to_string(), "example.com".to_string()),
        ];
        let (canonical, sig) = sign_alidns("POST", &params, "testsecret");
        assert!(canonical.starts_with("AccessKeyId=testid&Action=DescribeDomainRecords&"));
        assert_eq!(sig, "SoKZvCRymAsnFAqG8sK1u49BlVg=");

        let auth = sign_tc3(
            "dnspod.tencentcloudapi.com",
            "dnspod",
            "DescribeDomain",
            r#"{"Domain":"example.com"}"#,
            "sid",
            "skey",
            1_700_000_000,
        );
        assert_eq!(
            auth,
            "TC3-HMAC-SHA256 Credential=sid/2023-11-14/dnspod/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature=ec77e8e452219f3f5748eb0169936e2def2fb0937e62b253d2cc7df346105119"
        );
    }

    async fn spawn_dns_mock<F>(handler: F) -> (String, tokio::task::JoinHandle<()>)
    where
        F: Fn(String, String, HashMap<String, String>, String) -> (u16, serde_json::Value)
            + Send
            + Sync
            + 'static,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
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
                    let body = String::from_utf8_lossy(&buf[header_end..header_end + content_len])
                        .to_string();
                    let (status, json_body) = handler(method, path, headers, body);
                    let payload = serde_json::to_vec(&json_body).unwrap();
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(&payload).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (format!("http://{addr}"), task)
    }

    #[tokio::test]
    async fn dns_providers_mock_lifecycle_and_dual_txt_records() {
        let state: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let seq = Arc::new(std::sync::atomic::AtomicU64::new(1));

        // 1. Cloudflare mock (supports zone_token vs dns_token, multi-TXT at _acme-challenge.example.com)
        let st_cf = state.clone();
        let seq_cf = seq.clone();
        let (cf_base, cf_task) = spawn_dns_mock(move |method, path, headers, body| {
            let auth = headers.get("authorization").cloned().unwrap_or_default();
            if method == "GET" && path.starts_with("/zones") {
                assert_eq!(auth, "Bearer ztok");
                if path.contains("name=example.com") {
                    (200, serde_json::json!({"success": true, "result": [{"id": "Z1"}]}))
                } else {
                    (200, serde_json::json!({"success": true, "result": []}))
                }
            } else if method == "POST" && path == "/zones/Z1/dns_records" {
                assert_eq!(auth, "Bearer dtok");
                let v: serde_json::Value = serde_json::from_str(&body).unwrap();
                let id = format!("cf-{}", seq_cf.fetch_add(1, std::sync::atomic::Ordering::SeqCst));
                st_cf.lock().push((
                    id.clone(),
                    v["name"].as_str().unwrap().to_string(),
                    v["content"].as_str().unwrap().to_string(),
                ));
                (200, serde_json::json!({"success": true, "result": {"id": id}}))
            } else if method == "DELETE" && path.starts_with("/zones/Z1/dns_records/") {
                assert_eq!(auth, "Bearer dtok");
                let id = path.rsplit('/').next().unwrap();
                st_cf.lock().retain(|(rid, _, _)| rid != id);
                (200, serde_json::json!({"success": true}))
            } else {
                (404, serde_json::json!({"success": false}))
            }
        })
        .await;

        // 2. Aliyun mock
        let st_ali = state.clone();
        let seq_ali = seq.clone();
        let (ali_base, ali_task) = spawn_dns_mock(move |method, _path, _headers, body| {
            assert_eq!(method, "POST");
            assert!(body.contains("Signature="));
            assert!(body.contains("SignatureMethod=HMAC-SHA1"));
            let form: HashMap<String, String> = body
                .split('&')
                .filter_map(|kv| kv.split_once('='))
                .map(|(k, v)| {
                    (
                        percent_encoding::percent_decode_str(k)
                            .decode_utf8_lossy()
                            .to_string(),
                        percent_encoding::percent_decode_str(v)
                            .decode_utf8_lossy()
                            .to_string(),
                    )
                })
                .collect();
            match form.get("Action").map(String::as_str) {
                Some("DescribeDomainRecords") => {
                    if form.get("DomainName").map(String::as_str) == Some("example.com") {
                        (200, serde_json::json!({"TotalCount": 0}))
                    } else {
                        (400, serde_json::json!({"Code": "InvalidDomainName.NoExist", "Message": "no"}))
                    }
                }
                Some("AddDomainRecord") => {
                    let id = format!("ali-{}", seq_ali.fetch_add(1, std::sync::atomic::Ordering::SeqCst));
                    st_ali.lock().push((
                        id.clone(),
                        format!("{}.{}", form["RR"], form["DomainName"]),
                        form["Value"].clone(),
                    ));
                    (200, serde_json::json!({"RecordId": id}))
                }
                Some("DeleteDomainRecord") => {
                    let id = &form["RecordId"];
                    st_ali.lock().retain(|(rid, _, _)| rid != id);
                    (200, serde_json::json!({"RecordId": id}))
                }
                _ => (400, serde_json::json!({"Code": "InvalidAction"})),
            }
        })
        .await;

        // 3. Tencent Cloud TC3 mock
        let st_tc = state.clone();
        let seq_tc = seq.clone();
        let (tc_base, tc_task) = spawn_dns_mock(move |_method, _path, headers, body| {
            let auth = headers.get("authorization").cloned().unwrap_or_default();
            assert!(auth.starts_with("TC3-HMAC-SHA256 Credential=sid/"));
            let action = headers.get("x-tc-action").map(String::as_str).unwrap_or("");
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            match action {
                "DescribeDomain" => {
                    if v["Domain"] == "example.com" {
                        (200, serde_json::json!({"Response": {"DomainInfo": {}}}))
                    } else {
                        (200, serde_json::json!({"Response": {"Error": {"Code": "InvalidParameter", "Message": "no"}}}))
                    }
                }
                "CreateTXTRecord" => {
                    let id_num = seq_tc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let id = id_num.to_string();
                    st_tc.lock().push((
                        id.clone(),
                        format!("{}.{}", v["SubDomain"].as_str().unwrap(), v["Domain"].as_str().unwrap()),
                        v["Value"].as_str().unwrap().to_string(),
                    ));
                    (200, serde_json::json!({"Response": {"RecordId": id_num}}))
                }
                "DeleteRecord" => {
                    let id = v["RecordId"].as_u64().unwrap().to_string();
                    st_tc.lock().retain(|(rid, _, _)| rid != &id);
                    (200, serde_json::json!({"Response": {}}))
                }
                _ => (400, serde_json::json!({})),
            }
        })
        .await;

        // 4. Legacy DNSPod mock
        let st_dp = state.clone();
        let seq_dp = seq.clone();
        let (dp_base, dp_task) = spawn_dns_mock(move |_method, path, _headers, body| {
            let form: HashMap<String, String> = body
                .split('&')
                .filter_map(|kv| kv.split_once('='))
                .map(|(k, v)| {
                    (
                        percent_encoding::percent_decode_str(k)
                            .decode_utf8_lossy()
                            .to_string(),
                        percent_encoding::percent_decode_str(v)
                            .decode_utf8_lossy()
                            .to_string(),
                    )
                })
                .collect();
            assert_eq!(form.get("login_token").map(String::as_str), Some("100,legtok"));
            match path.as_str() {
                "/Domain.Info" => {
                    if form.get("domain").map(String::as_str) == Some("example.com") {
                        (200, serde_json::json!({"status": {"code": "1"}}))
                    } else {
                        (200, serde_json::json!({"status": {"code": "6", "message": "not found"}}))
                    }
                }
                "/Record.Create" => {
                    let id = format!("dp-{}", seq_dp.fetch_add(1, std::sync::atomic::Ordering::SeqCst));
                    st_dp.lock().push((
                        id.clone(),
                        format!("{}.{}", form["sub_domain"], form["domain"]),
                        form["value"].clone(),
                    ));
                    (200, serde_json::json!({"status": {"code": "1"}, "record": {"id": id}}))
                }
                "/Record.Remove" => {
                    let id = &form["record_id"];
                    st_dp.lock().retain(|(rid, _, _)| rid != id);
                    (200, serde_json::json!({"status": {"code": "1"}}))
                }
                _ => (404, serde_json::json!({})),
            }
        })
        .await;

        // SAFETY: test runs all 4 provider sub-checks sequentially under a single test function.
        unsafe {
            std::env::set_var("TUNNIX_CF_API_BASE", &cf_base);
            std::env::set_var("TUNNIX_ALIDNS_API_BASE", &ali_base);
            std::env::set_var("TUNNIX_TENCENTCLOUD_API_BASE", &tc_base);
            std::env::set_var("TUNNIX_DNSPOD_API_BASE", &dp_base);
        }

        let http = reqwest::Client::new();
        let providers = [
            DnsProvider::new(
                "cf",
                &HashMap::from([
                    ("CF_DNS_API_TOKEN".into(), "dtok".into()),
                    ("CF_ZONE_API_TOKEN".into(), "ztok".into()),
                ]),
                http.clone(),
            )
            .unwrap(),
            DnsProvider::new(
                "alidns",
                &HashMap::from([
                    ("ALICLOUD_ACCESS_KEY".into(), "ak".into()),
                    ("ALICLOUD_SECRET_KEY".into(), "sk".into()),
                ]),
                http.clone(),
            )
            .unwrap(),
            DnsProvider::new(
                "dnspod",
                &HashMap::from([
                    ("TENCENTCLOUD_SECRET_ID".into(), "sid".into()),
                    ("TENCENTCLOUD_SECRET_KEY".into(), "skey".into()),
                ]),
                http.clone(),
            )
            .unwrap(),
            DnsProvider::new(
                "dnspod",
                &HashMap::from([("DNSPOD_API_KEY".into(), "100,legtok".into())]),
                http,
            )
            .unwrap(),
        ];

        for p in &providers {
            let fqdn_apex = acme_challenge_fqdn("example.com");
            let fqdn_wild = acme_challenge_fqdn("*.example.com");
            assert_eq!(fqdn_apex, "_acme-challenge.example.com");
            assert_eq!(fqdn_wild, "_acme-challenge.example.com");

            // Simulate apex + wildcard creating two distinct TXT records on the same FQDN, plus a subdomain RR split.
            let r1 = p.create_txt(&fqdn_apex, "val-apex").await.unwrap();
            let r2 = p.create_txt(&fqdn_wild, "val-wild").await.unwrap();
            let r3 = p
                .create_txt(&acme_challenge_fqdn("sub.example.com"), "val-sub")
                .await
                .unwrap();
            assert_ne!(r1, r2);
            assert_eq!(state.lock().len(), 3);
            assert!(state.lock().iter().any(|(_, n, v)| n == "_acme-challenge.example.com" && v == "val-apex"));
            assert!(state.lock().iter().any(|(_, n, v)| n == "_acme-challenge.example.com" && v == "val-wild"));
            assert!(state.lock().iter().any(|(_, n, v)| n == "_acme-challenge.sub.example.com" && v == "val-sub"));

            p.delete_txt(&r1).await.unwrap();
            p.delete_txt(&r2).await.unwrap();
            p.delete_txt(&r3).await.unwrap();
            assert!(state.lock().is_empty());
        }

        unsafe {
            std::env::remove_var("TUNNIX_CF_API_BASE");
            std::env::remove_var("TUNNIX_ALIDNS_API_BASE");
            std::env::remove_var("TUNNIX_TENCENTCLOUD_API_BASE");
            std::env::remove_var("TUNNIX_DNSPOD_API_BASE");
        }
        cf_task.abort();
        ali_task.abort();
        tc_task.abort();
        dp_task.abort();
    }

    #[test]
    fn doh_urls_prioritize_cn_endpoints_for_cn_providers() {
        let ali = doh_urls_for_provider("alidns");
        assert!(ali[0].contains("alidns.com/resolve"), "got {ali:?}");
        assert!(ali[1].contains("doh.pub/resolve"), "got {ali:?}");
        let dp = doh_urls_for_provider("dnspod");
        assert!(dp[0].contains("alidns.com/resolve"), "got {dp:?}");
        let cf = doh_urls_for_provider("cloudflare");
        assert!(cf[0].contains("cloudflare-dns.com"), "got {cf:?}");
    }
}
