//! TunnixNode extensions to the shoes core: multi-user inbounds, per-user traffic
//! accounting, speed and device limits, and an embedding entry point.
//!
//! Kept in one module so upstream shoes updates can be merged with few conflicts.
//! Hooks in upstream files are marked `// tunnix:`.

pub mod grpc;
pub mod meter;
pub mod ss_udp;
pub mod users;
pub mod xff;

use std::io;
use std::sync::Arc;

use subtle::ConstantTimeEq;

pub use meter::{ConnMeter, MeteredStream, bind_user};
pub use users::{
    SyncStats, Traffic, User, UserSpec, UserStore, lookup_store, register_store, unregister_store,
    unregister_store_if_same,
};

/// UUID credential check used by VLESS handlers: either the single configured UUID
/// (upstream behaviour) or a lookup in the registered [`UserStore`].
#[derive(Clone)]
pub(crate) enum UuidAuth {
    Single(Box<[u8]>),
    Multi(Arc<UserStore>),
}

impl std::fmt::Debug for UuidAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Single(_) => f.write_str("UuidAuth::Single"),
            Self::Multi(store) => {
                write!(f, "UuidAuth::Multi({}, {} users)", store.tag, store.len())
            }
        }
    }
}

impl UuidAuth {
    pub(crate) fn from_config(user_id: &str) -> io::Result<Self> {
        if let Some(store) = lookup_store(user_id) {
            return Ok(Self::Multi(store));
        }
        Ok(Self::Single(
            crate::uuid_util::parse_uuid(user_id)?.into_boxed_slice(),
        ))
    }

    /// `Ok(true)`: authenticated (and bound to the connection meter).
    /// `Ok(false)`: unknown credential (caller may fall back).
    /// `Err`: known user rejected (device limit, removed).
    pub(crate) fn verify(&self, id: &[u8]) -> io::Result<bool> {
        match self {
            Self::Single(expected) => Ok(expected.ct_eq(id).unwrap_u8() == 1),
            Self::Multi(store) => match store.find_by_uuid_bytes(id) {
                Some(user) => {
                    bind_user(store, &user)?;
                    Ok(true)
                }
                None => Ok(false),
            },
        }
    }
}

static DNS_HIJACK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// Answers client DNS (port 53) with the server's resolver, like v2node does.
/// Whether a finished connection failed only because the client went away (closed before
/// sending a request, reset, timed out). Such endings are routine (abandoned pre-connections,
/// latency probes, mobile handovers) and are logged at debug level, as Xray does.
pub fn is_client_gone(e: &io::Error) -> bool {
    use io::ErrorKind::*;
    match e.kind() {
        UnexpectedEof | ConnectionReset | BrokenPipe | NotConnected | TimedOut => true,
        ConnectionAborted => {
            let msg = e.to_string();
            msg.contains("EOF") || msg.contains("reset by peer") || msg.contains("Broken pipe")
        }
        _ => false,
    }
}

/// Whether `value` is a rule condition the core accepts, e.g. `{"domain_regex": ["^ads\\."]}`.
pub fn is_valid_condition(value: &serde_json::Value) -> bool {
    crate::rules::Expression::from_config(value.clone())
        .and_then(|expression| crate::rules::Compiler::default().compile(expression))
        .is_ok()
}

pub fn set_dns_hijack(enabled: bool) {
    DNS_HIJACK.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn dns_hijack() -> bool {
    DNS_HIJACK.load(std::sync::atomic::Ordering::Relaxed)
}

static SALAMANDER: std::sync::LazyLock<
    parking_lot::RwLock<std::collections::HashMap<std::net::SocketAddr, String>>,
> = std::sync::LazyLock::new(Default::default);

/// Enables Hysteria2 Salamander obfuscation for the QUIC listener bound at `addr`.
pub fn set_salamander(addr: std::net::SocketAddr, password: Option<String>) {
    let mut map = SALAMANDER.write();
    match password.filter(|p| !p.is_empty()) {
        Some(p) => {
            map.insert(addr, p);
        }
        None => {
            map.remove(&addr);
        }
    }
}

pub(crate) fn salamander_for(addr: &std::net::SocketAddr) -> Option<String> {
    SALAMANDER.read().get(addr).cloned()
}

/// Installs the stderr logger. `RUST_LOG` overrides `level` when set.
pub fn init_logging(level: &str) -> Result<(), log::SetLoggerError> {
    let directives = if std::env::var_os("RUST_LOG").is_some() {
        crate::logging::resolve_directives()
    } else {
        vec![crate::logging::Directive {
            name: None,
            level: crate::logging::parse_log_level(level).unwrap_or(log::LevelFilter::Info),
        }]
    };
    let writers: Vec<Box<dyn crate::logging::LogWriter>> = vec![
        Box::new(crate::control::logs::Writer),
        Box::new(crate::logging::StderrWriter),
    ];
    crate::logging::init_multi_logger(writers, directives)
}

/// Core version string.
pub fn core_version() -> &'static str {
    let v = env!("SHOES_VERSION");
    v.split('+').next().unwrap_or(v)
}

/// Runs the shoes server runtime on the given YAML config files until a shutdown
/// signal. Config files are watched and hot-reloaded; SIGHUP forces a reload.
pub async fn run_server(config_paths: Vec<String>) -> io::Result<()> {
    crate::process::run(config_paths, false, false).await
}

/// Runs the shoes server runtime with an explicit cross-platform watch reload channel.
pub async fn run_server_with_reload(
    config_paths: Vec<String>,
    reload: tokio::sync::watch::Receiver<u64>,
) -> io::Result<()> {
    crate::process::run_with_reload(config_paths, false, false, Some(reload)).await
}

/// Validates config files without starting servers.
pub async fn check_config(config_paths: Vec<String>) -> io::Result<()> {
    crate::process::run(config_paths, true, false).await
}

/// Generates a REALITY X25519 key pair: (private, public), base64url.
pub fn generate_reality_keypair() -> io::Result<(String, String)> {
    crate::reality::generate_keypair()
}

/// Process-wide active ACME TLS-ALPN-01 (`acme-tls/1`) challenge registry.
/// Allows live `TlsServerHandler` listeners (e.g. occupying port 443) to answer
/// `acme-tls/1` validation handshakes during zero-downtime certificate renewal.
static TLS_ALPN01_CHALLENGES: std::sync::LazyLock<
    parking_lot::Mutex<std::collections::HashMap<String, Vec<u8>>>,
> = std::sync::LazyLock::new(Default::default);

/// Registers an active ACME TLS-ALPN-01 challenge (`domain` -> 32-byte SHA-256 digest).
pub fn register_tls_alpn01(domain: &str, digest: Vec<u8>) {
    TLS_ALPN01_CHALLENGES
        .lock()
        .insert(domain.to_ascii_lowercase(), digest);
}

/// Removes a registered ACME TLS-ALPN-01 challenge.
pub fn unregister_tls_alpn01(domain: &str) {
    TLS_ALPN01_CHALLENGES
        .lock()
        .remove(&domain.to_ascii_lowercase());
}

/// Builds the temporary `acme-tls/1` `rustls::ServerConfig` if a challenge is registered for `sni`.
pub(crate) fn tls_alpn01_challenge_config(sni: Option<&str>) -> Option<Arc<rustls::ServerConfig>> {
    let key = sni?.to_ascii_lowercase();
    let digest = TLS_ALPN01_CHALLENGES.lock().get(&key).cloned()?;
    crate::certificates::challenge::tls_config(&key, &digest).ok()
}

/// Binds a dual-stack TCP listener on `[::]:port` with `IPV6_V6ONLY = false` so IPv4
/// connections are accepted even when `net.ipv6.bindv6only=1`. Falls back to `0.0.0.0:port`
/// when IPv6 or dual-stack sockets are unavailable.
pub fn bind_dual_stack_tcp_listener(port: u16) -> io::Result<tokio::net::TcpListener> {
    let try_v6 = || -> io::Result<tokio::net::TcpListener> {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        socket.set_only_v6(false)?;
        socket.set_nonblocking(true)?;
        #[cfg(not(windows))]
        socket.set_reuse_address(true)?;
        let addr = std::net::SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            port,
        );
        socket.bind(&socket2::SockAddr::from(addr))?;
        socket.listen(1024)?;
        let std_listener: std::net::TcpListener = socket.into();
        tokio::net::TcpListener::from_std(std_listener)
    };
    match try_v6() {
        Ok(l) => Ok(l),
        Err(_) => {
            let socket = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::STREAM,
                Some(socket2::Protocol::TCP),
            )?;
            socket.set_nonblocking(true)?;
            #[cfg(not(windows))]
            socket.set_reuse_address(true)?;
            let addr = std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                port,
            );
            socket.bind(&socket2::SockAddr::from(addr))?;
            socket.listen(1024)?;
            let std_listener: std::net::TcpListener = socket.into();
            tokio::net::TcpListener::from_std(std_listener)
        }
    }
}

/// Starts a standalone ACME TLS-ALPN-01 (`acme-tls/1`) responder on `port`.
/// `challenges` maps lowercased domain name -> 32-byte SHA-256 key-authorization digest.
pub async fn start_tls_alpn01_responder(
    port: u16,
    challenges: Arc<parking_lot::Mutex<std::collections::HashMap<String, Vec<u8>>>>,
) -> io::Result<tokio::task::JoinHandle<()>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = bind_dual_stack_tcp_listener(port)?;
    Ok(tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let challenges = challenges.clone();
            tokio::spawn(async move {
                let _ = tokio::time::timeout(std::time::Duration::from_secs(10), async move {
                    let mut acceptor = rustls::server::Acceptor::default();
                    let mut buf = [0u8; 4096];
                    let accepted = loop {
                        let Ok(n) = stream.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        let mut slice = &buf[..n];
                        while !slice.is_empty() {
                            if acceptor.read_tls(&mut slice).is_err() {
                                return;
                            }
                        }
                        match acceptor.accept() {
                            Ok(Some(accepted)) => break accepted,
                            Ok(None) => continue,
                            Err(_) => return,
                        }
                    };
                    let hello = accepted.client_hello();
                    let is_acme_alpn = hello
                        .alpn()
                        .is_some_and(|mut alpns| alpns.any(|a| a == b"acme-tls/1"));
                    if !is_acme_alpn {
                        return;
                    }
                    let Some(sni) = hello.server_name().map(|s| s.to_ascii_lowercase()) else {
                        return;
                    };
                    let Some(digest) = challenges.lock().get(&sni).cloned() else {
                        return;
                    };
                    let Ok(cfg) = crate::certificates::challenge::tls_config(&sni, &digest) else {
                        return;
                    };
                    let Ok(mut conn) = accepted.into_connection(cfg) else {
                        return;
                    };
                    let mut out = Vec::new();
                    loop {
                        while conn.wants_write() {
                            out.clear();
                            if conn.write_tls(&mut out).is_err() || out.is_empty() {
                                break;
                            }
                            if stream.write_all(&out).await.is_err() {
                                return;
                            }
                        }
                        let _ = stream.flush().await;
                        if !conn.is_handshaking() {
                            break;
                        }
                        let Ok(n) = stream.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        let mut slice = &buf[..n];
                        while !slice.is_empty() {
                            if conn.read_tls(&mut slice).is_err() {
                                return;
                            }
                        }
                        if conn.process_new_packets().is_err() {
                            return;
                        }
                    }
                    let _ = stream.shutdown().await;
                })
                .await;
            });
        }
    }))
}

#[cfg(test)]
mod dual_stack_tests {
    use super::*;

    #[tokio::test]
    async fn bind_dual_stack_tcp_listener_accepts_ipv4_connections() {
        let listener = bind_dual_stack_tcp_listener(0).unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let _client = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("dual-stack listener must accept IPv4 connections");
        let _ = accept.await.unwrap();
    }
}
