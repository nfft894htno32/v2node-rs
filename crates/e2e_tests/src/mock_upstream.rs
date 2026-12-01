use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as HyperAutoBuilder;
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio_rustls::LazyConfigAcceptor;

/// Local TCP echo server tracking active connections, byte counts, and peers.
pub struct TcpEchoServer {
    addr: SocketAddr,
    pub active_connections: Arc<AtomicUsize>,
    pub total_rx_bytes: Arc<AtomicU64>,
    pub total_tx_bytes: Arc<AtomicU64>,
    pub accepted_peers: Arc<Mutex<Vec<SocketAddr>>>,
    task: JoinHandle<()>,
}

impl TcpEchoServer {
    pub async fn start() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let active_connections = Arc::new(AtomicUsize::new(0));
        let total_rx_bytes = Arc::new(AtomicU64::new(0));
        let total_tx_bytes = Arc::new(AtomicU64::new(0));
        let accepted_peers = Arc::new(Mutex::new(Vec::new()));

        let ac = Arc::clone(&active_connections);
        let rx_total = Arc::clone(&total_rx_bytes);
        let tx_total = Arc::clone(&total_tx_bytes);
        let peers = Arc::clone(&accepted_peers);

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, peer)) = listener.accept().await else {
                    break;
                };
                peers.lock().unwrap().push(peer);
                let ac = Arc::clone(&ac);
                let rx_total = Arc::clone(&rx_total);
                let tx_total = Arc::clone(&tx_total);
                ac.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 16384];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                rx_total.fetch_add(n as u64, Ordering::SeqCst);
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                                tx_total.fetch_add(n as u64, Ordering::SeqCst);
                            }
                        }
                    }
                    ac.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });

        Ok(Self {
            addr,
            active_connections,
            total_rx_bytes,
            total_tx_bytes,
            accepted_peers,
            task,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for TcpEchoServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Local UDP echo server tracking packet and byte counts.
pub struct UdpEchoServer {
    addr: SocketAddr,
    pub packets_rx: Arc<AtomicU64>,
    pub bytes_rx: Arc<AtomicU64>,
    task: JoinHandle<()>,
}

impl UdpEchoServer {
    pub async fn start() -> Result<Self> {
        let sock = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = sock.local_addr()?;
        let packets_rx = Arc::new(AtomicU64::new(0));
        let bytes_rx = Arc::new(AtomicU64::new(0));
        let pkts = Arc::clone(&packets_rx);
        let bytes = Arc::clone(&bytes_rx);

        let task = tokio::spawn(async move {
            let mut buf = [0u8; 65535];
            loop {
                match sock.recv_from(&mut buf).await {
                    Ok((n, peer)) => {
                        pkts.fetch_add(1, Ordering::SeqCst);
                        bytes.fetch_add(n as u64, Ordering::SeqCst);
                        let _ = sock.send_to(&buf[..n], peer).await;
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            addr,
            packets_rx,
            bytes_rx,
            task,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for UdpEchoServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Debug, Clone)]
pub struct CapturedProbe {
    pub sni: Option<String>,
    pub method: String,
    pub path: String,
    pub host: Option<String>,
    pub x_forwarded_for: Option<String>,
    pub peer_addr: SocketAddr,
}

/// HTTP & TLS SNI probe server capturing `ClientHello` SNI, `Host`, path, and `X-Forwarded-For`.
pub struct HttpSniProbeServer {
    addr: SocketAddr,
    pub cert_pem: Option<String>,
    pub captures: Arc<Mutex<Vec<CapturedProbe>>>,
    task: JoinHandle<()>,
}

impl HttpSniProbeServer {
    pub async fn start_http() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let captures = Arc::new(Mutex::new(Vec::new()));
        let cap_clone = Arc::clone(&captures);

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, peer_addr)) = listener.accept().await else {
                    break;
                };
                let captures = Arc::clone(&cap_clone);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let captures = Arc::clone(&captures);
                        async move {
                            let probe = CapturedProbe {
                                sni: None,
                                method: req.method().to_string(),
                                path: req.uri().path().to_string(),
                                host: req
                                    .headers()
                                    .get(http::header::HOST)
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_string),
                                x_forwarded_for: req
                                    .headers()
                                    .get("x-forwarded-for")
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_string),
                                peer_addr,
                            };
                            let body = serde_json::json!({
                                "method": probe.method,
                                "path": probe.path,
                                "host": probe.host,
                                "x_forwarded_for": probe.x_forwarded_for,
                            })
                            .to_string();
                            captures.lock().unwrap().push(probe);
                            Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(http::header::CONTENT_TYPE, "application/json")
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = HyperAutoBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        Ok(Self {
            addr,
            cert_pem: None,
            captures,
            task,
        })
    }

    pub async fn start_tls(subject_alt_names: Vec<String>) -> Result<Self> {
        let CertifiedKey { cert, signing_key } = generate_simple_self_signed(subject_alt_names)?;
        let cert_pem = cert.pem();
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)?;
        server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let server_cfg = Arc::new(server_cfg);

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let captures = Arc::new(Mutex::new(Vec::new()));
        let cap_clone = Arc::clone(&captures);

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, peer_addr)) = listener.accept().await else {
                    break;
                };
                let captures = Arc::clone(&cap_clone);
                let cfg = Arc::clone(&server_cfg);
                tokio::spawn(async move {
                    let acceptor = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream);
                    let Ok(start_hs) = acceptor.await else {
                        return;
                    };
                    let sni = start_hs.client_hello().server_name().map(str::to_string);
                    let Ok(tls_stream) = start_hs.into_stream(cfg).await else {
                        return;
                    };
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let captures = Arc::clone(&captures);
                        let sni = sni.clone();
                        async move {
                            let probe = CapturedProbe {
                                sni: sni.clone(),
                                method: req.method().to_string(),
                                path: req.uri().path().to_string(),
                                host: req
                                    .headers()
                                    .get(http::header::HOST)
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_string),
                                x_forwarded_for: req
                                    .headers()
                                    .get("x-forwarded-for")
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_string),
                                peer_addr,
                            };
                            let body = serde_json::json!({
                                "sni": probe.sni,
                                "host": probe.host,
                                "path": probe.path,
                            })
                            .to_string();
                            captures.lock().unwrap().push(probe);
                            Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(http::header::CONTENT_TYPE, "application/json")
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = HyperAutoBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls_stream), svc)
                        .await;
                });
            }
        });

        Ok(Self {
            addr,
            cert_pem: Some(cert_pem),
            captures,
            task,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for HttpSniProbeServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Minimal SOCKS5 no-auth CONNECT stub server recording dialed targets and relaying TCP.
pub struct Socks5StubServer {
    addr: SocketAddr,
    pub dialed_targets: Arc<Mutex<Vec<(String, u16)>>>,
    task: JoinHandle<()>,
}

impl Socks5StubServer {
    pub async fn start() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let dialed_targets = Arc::new(Mutex::new(Vec::new()));
        let dt = Arc::clone(&dialed_targets);

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    break;
                };
                let dt = Arc::clone(&dt);
                tokio::spawn(async move {
                    if handle_socks5_conn(&mut client, &dt).await.is_err() {
                        let _ = client.shutdown().await;
                    }
                });
            }
        });

        Ok(Self {
            addr,
            dialed_targets,
            task,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

async fn handle_socks5_conn(
    client: &mut TcpStream,
    dialed_targets: &Mutex<Vec<(String, u16)>>,
) -> Result<()> {
    let mut hdr = [0u8; 2];
    client.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        bail!("invalid socks version {}", hdr[0]);
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    client.read_exact(&mut methods).await?;
    client.write_all(&[0x05, 0x00]).await?; // No auth

    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 0x05 || (req[1] != 0x01 && req[1] != 0x03) {
        bail!("unsupported socks cmd {}", req[1]);
    }
    let cmd = req[1];
    let host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            client.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).to_string()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip).await?;
            IpAddr::from(ip).to_string()
        }
        other => bail!("unsupported socks atyp {other}"),
    };
    let mut port_buf = [0u8; 2];
    client.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);

    if cmd == 0x03 {
        let udp_relay = UdpSocket::bind("127.0.0.1:0").await?;
        let relay_port = udp_relay.local_addr()?.port();
        let mut reply = [0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0];
        reply[8..10].copy_from_slice(&relay_port.to_be_bytes());
        client.write_all(&reply).await?;

        let upstream_udp = UdpSocket::bind("127.0.0.1:0").await?;
        let mut tcp_buf = [0u8; 64];
        let mut udp_buf = [0u8; 65535];
        let mut up_buf = [0u8; 65535];
        let mut client_udp_addr: Option<SocketAddr> = None;

        loop {
            tokio::select! {
                res = client.read(&mut tcp_buf) => {
                    match res {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                res = udp_relay.recv_from(&mut udp_buf) => {
                    let Ok((n, src)) = res else { break };
                    client_udp_addr = Some(src);
                    if n < 10 || udp_buf[2] != 0 {
                        continue;
                    }
                    let (dst_host, off) = match udp_buf[3] {
                        0x01 if n >= 10 => {
                            let ip = Ipv4Addr::new(udp_buf[4], udp_buf[5], udp_buf[6], udp_buf[7]);
                            (ip.to_string(), 8usize)
                        }
                        0x03 if n >= 7 => {
                            let dlen = udp_buf[4] as usize;
                            if n < 5 + dlen + 2 {
                                continue;
                            }
                            (String::from_utf8_lossy(&udp_buf[5..5 + dlen]).to_string(), 5 + dlen)
                        }
                        0x04 if n >= 22 => {
                            let ip_bytes: [u8; 16] = udp_buf[4..20].try_into().unwrap();
                            (IpAddr::from(ip_bytes).to_string(), 20usize)
                        }
                        _ => continue,
                    };
                    let dst_port = u16::from_be_bytes([udp_buf[off], udp_buf[off + 1]]);
                    let payload = &udp_buf[off + 2..n];
                    dialed_targets.lock().unwrap().push((dst_host.clone(), dst_port));
                    let _ = upstream_udp.send_to(payload, (dst_host.as_str(), dst_port)).await;
                }
                res = upstream_udp.recv_from(&mut up_buf) => {
                    let Ok((n, from)) = res else { break };
                    if let Some(peer) = client_udp_addr {
                        let mut pkt = Vec::with_capacity(24 + n);
                        pkt.extend_from_slice(&[0x00, 0x00, 0x00]);
                        match from {
                            SocketAddr::V4(v4) => {
                                pkt.push(0x01);
                                pkt.extend_from_slice(&v4.ip().octets());
                                pkt.extend_from_slice(&v4.port().to_be_bytes());
                            }
                            SocketAddr::V6(v6) => {
                                pkt.push(0x04);
                                pkt.extend_from_slice(&v6.ip().octets());
                                pkt.extend_from_slice(&v6.port().to_be_bytes());
                            }
                        }
                        pkt.extend_from_slice(&up_buf[..n]);
                        let _ = udp_relay.send_to(&pkt, peer).await;
                    }
                }
            }
        }
        return Ok(());
    }

    dialed_targets.lock().unwrap().push((host.clone(), port));
    let mut upstream = TcpStream::connect((host.as_str(), port))
        .await
        .with_context(|| format!("socks5 connect {host}:{port}"))?;
    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    let _ = tokio::io::copy_bidirectional(client, &mut upstream).await;
    Ok(())
}

impl Drop for Socks5StubServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Minimal HTTP CONNECT proxy stub server recording dialed targets and relaying TCP.
pub struct HttpConnectStubServer {
    addr: SocketAddr,
    pub dialed_targets: Arc<Mutex<Vec<(String, u16)>>>,
    task: JoinHandle<()>,
}

impl HttpConnectStubServer {
    pub async fn start() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let dialed_targets = Arc::new(Mutex::new(Vec::new()));
        let dt = Arc::clone(&dialed_targets);

        let task = tokio::spawn(async move {
            loop {
                let Ok((client, _)) = listener.accept().await else {
                    break;
                };
                let dt = Arc::clone(&dt);
                tokio::spawn(async move {
                    let _ = handle_http_connect(client, &dt).await;
                });
            }
        });

        Ok(Self {
            addr,
            dialed_targets,
            task,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

async fn handle_http_connect(
    client: TcpStream,
    dialed_targets: &Mutex<Vec<(String, u16)>>,
) -> Result<()> {
    let mut reader = BufReader::new(client);
    let mut first_line = String::new();
    reader.read_line(&mut first_line).await?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if !method.eq_ignore_ascii_case("CONNECT") {
        bail!("expected CONNECT, got {method}");
    }
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
    }
    let (host, port_str) = target
        .rsplit_once(':')
        .context("invalid CONNECT host:port")?;
    let port: u16 = port_str.parse()?;
    let host_clean = host.trim_matches(|c| c == '[' || c == ']').to_string();
    dialed_targets
        .lock()
        .unwrap()
        .push((host_clean.clone(), port));

    let mut upstream = TcpStream::connect((host_clean.as_str(), port)).await?;
    let buffered = reader.buffer().to_vec();
    let mut client = reader.into_inner();
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    if !buffered.is_empty() {
        upstream.write_all(&buffered).await?;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

impl Drop for HttpConnectStubServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Debug, Clone)]
pub struct DnsQueryRecord {
    pub txid: u16,
    pub qname: String,
    pub qtype: u16,
    pub peer: SocketAddr,
}

/// UDP DNS sink responder recording queries and returning `127.0.0.1` for `A` queries.
pub struct DnsUdpSink {
    addr: SocketAddr,
    pub queries: Arc<Mutex<Vec<DnsQueryRecord>>>,
    task: JoinHandle<()>,
}

impl DnsUdpSink {
    pub async fn start() -> Result<Self> {
        let sock = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = sock.local_addr()?;
        let queries = Arc::new(Mutex::new(Vec::new()));
        let q_clone = Arc::clone(&queries);

        let task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                if let Some((rec, resp)) = parse_and_build_dns_response(&buf[..n], peer) {
                    q_clone.lock().unwrap().push(rec);
                    let _ = sock.send_to(&resp, peer).await;
                }
            }
        });

        Ok(Self {
            addr,
            queries,
            task,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for DnsUdpSink {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn parse_and_build_dns_response(pkt: &[u8], peer: SocketAddr) -> Option<(DnsQueryRecord, Vec<u8>)> {
    if pkt.len() < 17 {
        return None;
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    let mut pos = 12;
    let mut labels = Vec::new();
    while pos < pkt.len() {
        let len = pkt[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if pos + len > pkt.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&pkt[pos..pos + len]).to_string());
        pos += len;
    }
    if pos + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    let q_end = pos + 4;
    let qname = labels.join(".");

    let mut resp = Vec::with_capacity(q_end + 16);
    resp.extend_from_slice(&pkt[0..2]); // TXID
    resp.extend_from_slice(&[0x81, 0x80]); // QR=1, RD=1, RA=1, NOERROR
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    if qtype == 1 && qclass == 1 {
        resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    } else {
        resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    }
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    resp.extend_from_slice(&pkt[12..q_end]); // Question section
    if qtype == 1 && qclass == 1 {
        resp.extend_from_slice(&[0xc0, 0x0c]); // Name pointer to offset 12
        resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL 60
        resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH 4
        resp.extend_from_slice(&[127, 0, 0, 1]); // 127.0.0.1
    }

    Some((
        DnsQueryRecord {
            txid,
            qname,
            qtype,
            peer,
        },
        resp,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;
    use tokio_rustls::TlsConnector;

    #[tokio::test]
    async fn tcp_echo_server_echoes_and_tracks_bytes() {
        let echo = TcpEchoServer::start().await.unwrap();
        let mut s = TcpStream::connect(echo.addr()).await.unwrap();
        s.write_all(b"hello-v2node").await.unwrap();
        let mut buf = [0u8; 12];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello-v2node");
        assert_eq!(echo.total_rx_bytes.load(Ordering::SeqCst), 12);
        assert_eq!(echo.total_tx_bytes.load(Ordering::SeqCst), 12);
    }

    #[tokio::test]
    async fn udp_echo_server_echoes_datagram() {
        let echo = UdpEchoServer::start().await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"udp-ping", echo.addr()).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"udp-ping");
        assert_eq!(echo.packets_rx.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn tls_sni_probe_captures_sni_and_host() {
        let probe = HttpSniProbeServer::start_tls(vec!["probe.example.test".into()])
            .await
            .unwrap();
        let pem = probe.cert_pem.as_ref().unwrap().as_bytes();
        let mut roots = rustls::RootCertStore::empty();
        for item in x509_parser::pem::Pem::iter_from_buffer(pem) {
            let p = item.unwrap();
            roots.add(CertificateDer::from(p.contents)).unwrap();
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(cfg));
        let tcp = TcpStream::connect(probe.addr()).await.unwrap();
        let sni = ServerName::try_from("probe.example.test").unwrap();
        let mut tls = connector.connect(sni, tcp).await.unwrap();
        tls.write_all(b"GET /hello HTTP/1.1\r\nHost: probe.example.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.contains("200 OK"));
        let captures = probe.captures.lock().unwrap();
        assert_eq!(captures.len(), 1);
        assert_eq!(captures[0].sni.as_deref(), Some("probe.example.test"));
        assert_eq!(captures[0].host.as_deref(), Some("probe.example.test"));
    }

    #[tokio::test]
    async fn socks5_stub_connects_and_relays() {
        let echo = TcpEchoServer::start().await.unwrap();
        let socks = Socks5StubServer::start().await.unwrap();
        let mut s = TcpStream::connect(socks.addr()).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut auth_resp = [0u8; 2];
        s.read_exact(&mut auth_resp).await.unwrap();
        assert_eq!(auth_resp, [0x05, 0x00]);

        let port_be = echo.addr().port().to_be_bytes();
        s.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, port_be[0], port_be[1]])
            .await
            .unwrap();
        let mut conn_resp = [0u8; 10];
        s.read_exact(&mut conn_resp).await.unwrap();
        assert_eq!(conn_resp[1], 0x00);

        s.write_all(b"via-socks5").await.unwrap();
        let mut out = [0u8; 10];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"via-socks5");
        assert_eq!(
            socks.dialed_targets.lock().unwrap().as_slice(),
            &[("127.0.0.1".to_string(), echo.addr().port())]
        );
    }

    #[tokio::test]
    async fn http_connect_stub_relays() {
        let echo = TcpEchoServer::start().await.unwrap();
        let proxy = HttpConnectStubServer::start().await.unwrap();
        let mut s = TcpStream::connect(proxy.addr()).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            echo.addr().port(),
            echo.addr().port()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).await.unwrap();
        let hdr = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(hdr.contains("200 Connection Established"));
        s.write_all(b"via-http").await.unwrap();
        let mut out = [0u8; 8];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"via-http");
    }

    #[tokio::test]
    async fn http_connect_stub_preserves_pipelined_bytes() {
        let echo = TcpEchoServer::start().await.unwrap();
        let proxy = HttpConnectStubServer::start().await.unwrap();
        let mut s = TcpStream::connect(proxy.addr()).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\npipelined-payload",
            echo.addr().port(),
            echo.addr().port()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 39];
        s.read_exact(&mut resp).await.unwrap();
        assert!(std::str::from_utf8(&resp).unwrap().contains("200 Connection Established"));
        let mut out = [0u8; 17];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"pipelined-payload");
    }

    #[tokio::test]
    async fn dns_udp_sink_answers_a_query() {
        let sink = DnsUdpSink::start().await.unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Minimal DNS query for example.com A IN
        let mut pkt = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        pkt.extend_from_slice(&[7]);
        pkt.extend_from_slice(b"example");
        pkt.extend_from_slice(&[3]);
        pkt.extend_from_slice(b"com");
        pkt.extend_from_slice(&[0, 0, 1, 0, 1]);
        sock.send_to(&pkt, sink.addr()).await.unwrap();
        let mut resp = [0u8; 512];
        let (n, _) = sock.recv_from(&mut resp).await.unwrap();
        assert!(n > pkt.len());
        assert_eq!(&resp[0..2], &[0x12, 0x34]);
        assert_eq!(&resp[n - 4..n], &[127, 0, 0, 1]);
        let qs = sink.queries.lock().unwrap();
        assert_eq!(qs.len(), 1);
        assert_eq!(qs[0].qname, "example.com");
    }
}
