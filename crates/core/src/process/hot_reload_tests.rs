use super::*;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aws_lc_rs::digest::{SHA224, SHA256, digest};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustls::client::{EchConfig, EchMode};
use rustls::crypto::aws_lc_rs as rustls_aws;
use rustls::crypto::aws_lc_rs::hpke::{ALL_SUPPORTED_SUITES, DH_KEM_X25519_HKDF_SHA256_AES_128};
use rustls::crypto::hpke::Hpke;
use rustls::pki_types::{CertificateDer, EchConfigListBytes, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

struct CertPair {
    cert: rcgen::CertifiedKey<rcgen::KeyPair>,
}

fn gen_cert(cn: &str) -> CertPair {
    let cert = rcgen::generate_simple_self_signed(vec![
        cn.to_string(),
        "public.example".to_string(),
        "localhost".to_string(),
    ])
    .unwrap();
    CertPair { cert }
}

fn write_cert_pair(dir: &Path, pair: &CertPair) -> (PathBuf, PathBuf) {
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, pair.cert.cert.pem()).unwrap();
    std::fs::write(&key_path, pair.cert.signing_key.serialize_pem()).unwrap();
    (cert_path, key_path)
}

fn gen_ech_helper_and_list(config_id: u8, public_name: &str) -> (String, Vec<u8>) {
    let (kp_pub, kp_priv) = DH_KEM_X25519_HKDF_SHA256_AES_128
        .generate_key_pair()
        .unwrap();
    let mut contents = Vec::new();
    contents.push(config_id);
    contents.extend_from_slice(&0x0020u16.to_be_bytes());
    contents.extend_from_slice(&(kp_pub.0.len() as u16).to_be_bytes());
    contents.extend_from_slice(&kp_pub.0);
    let suites: [u8; 12] = [
        0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00, 0x03,
    ];
    contents.extend_from_slice(&(suites.len() as u16).to_be_bytes());
    contents.extend_from_slice(&suites);
    contents.push(0);
    contents.push(public_name.len() as u8);
    contents.extend_from_slice(public_name.as_bytes());
    contents.extend_from_slice(&0u16.to_be_bytes());

    let mut cfg = Vec::new();
    cfg.extend_from_slice(&0xfe0du16.to_be_bytes());
    cfg.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    cfg.extend_from_slice(&contents);

    let mut raw = Vec::new();
    raw.extend_from_slice(&(cfg.len() as u16).to_be_bytes());
    raw.extend_from_slice(&cfg);
    raw.extend_from_slice(&1u16.to_be_bytes());
    raw.push(config_id);
    let priv_bytes = kp_priv.secret_bytes();
    raw.extend_from_slice(&(priv_bytes.len() as u16).to_be_bytes());
    raw.extend_from_slice(priv_bytes);
    let ech_key = STANDARD.encode(raw);

    let mut list = Vec::new();
    list.extend_from_slice(&(cfg.len() as u16).to_be_bytes());
    list.extend_from_slice(&cfg);
    (ech_key, list)
}

async fn free_tcp_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

async fn free_udp_port() -> u16 {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.local_addr().unwrap().port()
}

async fn wait_tcp_ready(addr: SocketAddr) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "TCP listener {addr} did not become ready in time"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn spawn_tcp_echo() -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = hits.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            hits_c.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                            let _ = s.flush().await;
                        }
                    }
                }
            });
        }
    });
    (addr, hits, task)
}

async fn spawn_udp_echo() -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = hits.clone();
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                break;
            };
            hits_c.fetch_add(1, Ordering::Relaxed);
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    (addr, hits, task)
}

fn tls_client_config(
    trusted: &[&CertPair],
    alpn: &[&[u8]],
    ech_list: Option<&[u8]>,
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for pair in trusted {
        roots
            .add(CertificateDer::from(pair.cert.cert.der().to_vec()))
            .unwrap();
    }
    let provider = Arc::new(rustls_aws::default_provider());
    let mut cfg = if let Some(list) = ech_list {
        let ech = EchConfig::new(EchConfigListBytes::from(list), ALL_SUPPORTED_SUITES).unwrap();
        ClientConfig::builder_with_provider(provider)
            .with_ech(EchMode::Enable(ech))
            .unwrap()
            .with_root_certificates(Arc::new(roots))
            .with_no_client_auth()
    } else {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(Arc::new(roots))
            .with_no_client_auth()
    };
    if !alpn.is_empty() {
        cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    }
    Arc::new(cfg)
}

fn trojan_header(password: &str, target: SocketAddr) -> Vec<u8> {
    let d = digest(&SHA224, password.as_bytes());
    let mut out = Vec::with_capacity(64);
    for b in d.as_ref() {
        out.extend_from_slice(format!("{b:02x}").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.push(1); // CMD_CONNECT
    match target {
        SocketAddr::V4(v4) => {
            out.push(1);
            out.extend_from_slice(&v4.ip().octets());
        }
        SocketAddr::V6(v6) => {
            out.push(4);
            out.extend_from_slice(&v6.ip().octets());
        }
    }
    out.extend_from_slice(&target.port().to_be_bytes());
    out.extend_from_slice(b"\r\n");
    out
}

fn encode_anytls_frame(cmd: u8, stream_id: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + data.len());
    out.push(cmd);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn encode_socks_addr(target: SocketAddr) -> Vec<u8> {
    let mut out = Vec::new();
    match target {
        SocketAddr::V4(v4) => {
            out.push(1);
            out.extend_from_slice(&v4.ip().octets());
        }
        SocketAddr::V6(v6) => {
            out.push(4);
            out.extend_from_slice(&v6.ip().octets());
        }
    }
    out.extend_from_slice(&target.port().to_be_bytes());
    out
}

async fn read_anytls_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(u8, u32, Vec<u8>)> {
    let mut hdr = [0u8; 7];
    r.read_exact(&mut hdr).await?;
    let cmd = hdr[0];
    let stream_id = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
    let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
    let mut data = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut data).await?;
    }
    Ok((cmd, stream_id, data))
}

fn quic_varint(val: u64) -> Vec<u8> {
    if val < (1 << 6) {
        vec![val as u8]
    } else if val < (1 << 14) {
        let mut b = ((val as u16) | 0x4000).to_be_bytes().to_vec();
        b.truncate(2);
        b
    } else {
        panic!("test varint overflow");
    }
}

async fn read_quic_varint<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<u64> {
    let first = r.read_u8().await?;
    let len_log = first >> 6;
    let val = match len_log {
        0 => u64::from(first & 0x3f),
        1 => {
            let second = r.read_u8().await?;
            u64::from(u16::from_be_bytes([first & 0x3f, second]))
        }
        _ => return Err(io::Error::other("unexpected varint len in test")),
    };
    Ok(val)
}

async fn hy2_connect_and_auth(
    client: &quinn::Endpoint,
    addr: SocketAddr,
    password: &str,
) -> (quinn::Connection, h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>) {
    let conn = client.connect(addr, "proxy.test").unwrap().await.unwrap();
    let h3_conn = h3_quinn::Connection::new(conn.clone());
    let (mut driver, mut send_req) = h3::client::new(h3_conn).await.unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let req = http::Request::builder()
        .method("POST")
        .uri("https://hysteria/auth")
        .header("hysteria-auth", password)
        .header("hysteria-cc-rx", "0")
        .body(())
        .unwrap();
    let mut req_stream = send_req.send_request(req).await.unwrap();
    req_stream.finish().await.unwrap();
    let resp = req_stream.recv_response().await.unwrap();
    assert_eq!(resp.status().as_u16(), 233);
    (conn, send_req)
}

async fn hy2_open_tcp(
    conn: &quinn::Connection,
    target: SocketAddr,
) -> (quinn::SendStream, quinn::RecvStream) {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let addr_str = target.to_string();
    let mut hdr = Vec::new();
    hdr.extend_from_slice(&quic_varint(0x401));
    hdr.extend_from_slice(&quic_varint(addr_str.len() as u64));
    hdr.extend_from_slice(addr_str.as_bytes());
    hdr.extend_from_slice(&quic_varint(0));
    send.write_all(&hdr).await.unwrap();
    let status = recv.read_u8().await.unwrap();
    assert_eq!(status, 0, "expected hy2 tcp status 0");
    let msg_len = read_quic_varint(&mut recv).await.unwrap() as usize;
    let mut skip = vec![0u8; msg_len];
    if msg_len > 0 {
        recv.read_exact(&mut skip).await.unwrap();
    }
    let pad_len = read_quic_varint(&mut recv).await.unwrap() as usize;
    let mut pad = vec![0u8; pad_len];
    if pad_len > 0 {
        recv.read_exact(&mut pad).await.unwrap();
    }
    (send, recv)
}

#[tokio::test]
async fn tcp_cert_and_ech_rotation_zero_drops_via_run_with_reload() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let dir = tempfile::tempdir().unwrap();
        let (echo_addr, _hits, echo_task) = spawn_tcp_echo().await;
        let port = free_tcp_port().await;
        let listen_addr = SocketAddr::from(([127, 0, 0, 1], port));

        let cert1 = gen_cert("secret.internal");
        let cert2 = gen_cert("secret.internal");
        let (cert_path, key_path) = write_cert_pair(dir.path(), &cert1);
        let (ech_key1, ech_list1) = gen_ech_helper_and_list(11, "public.example");
        let (ech_key2, ech_list2) = gen_ech_helper_and_list(22, "public.example");

        let cfg_path = dir.path().join("tls_ech.yaml");
        let write_cfg = |ech: &str| {
            let yaml = format!(
                "- address: 127.0.0.1:{port}\n  protocol:\n    type: tls\n    tls_targets:\n      \"secret.internal\":\n        cert: \"{}\"\n        key: \"{}\"\n        ech_key: \"{ech}\"\n        protocol:\n          type: trojan\n          password: \"trojan-pw\"\n",
                cert_path.to_string_lossy().replace('\\', "/"),
                key_path.to_string_lossy().replace('\\', "/"),
            );
            std::fs::write(&cfg_path, yaml).unwrap();
        };
        write_cfg(&ech_key1);

        let (reload_tx, reload_rx) = watch::channel(0u64);
        let stop = CancellationToken::new();
        let path_str = cfg_path.to_string_lossy().to_string();
        let runtime = tokio::spawn(run_for_test(vec![path_str], reload_rx, stop.clone()));
        wait_tcp_ready(listen_addr).await;

        let c1_cfg = tls_client_config(&[&cert1, &cert2], &[], Some(&ech_list1));
        let tcp1 = TcpStream::connect(listen_addr).await.unwrap();
        let mut s1 = TlsConnector::from(c1_cfg)
            .connect(ServerName::try_from("secret.internal").unwrap(), tcp1)
            .await
            .unwrap();
        assert_eq!(
            s1.get_ref().1.peer_certificates().unwrap()[0],
            *cert1.cert.cert.der()
        );
        s1.write_all(&trojan_header("trojan-pw", echo_addr))
            .await
            .unwrap();
        s1.write_all(b"frame-0").await.unwrap();
        s1.flush().await.unwrap();
        let mut buf = [0u8; 7];
        s1.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"frame-0");

        // Rotate both cert files and ECH key, then trigger watch reload.
        write_cert_pair(dir.path(), &cert2);
        write_cfg(&ech_key2);
        reload_tx.send_modify(|v| *v += 1);

        // Wait until a new connection with ECH2 sees cert2.
        let c2_cfg = tls_client_config(&[&cert1, &cert2], &[], Some(&ech_list2));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(tcp) = TcpStream::connect(listen_addr).await
                && let Ok(mut s2) = TlsConnector::from(c2_cfg.clone())
                    .connect(ServerName::try_from("secret.internal").unwrap(), tcp)
                    .await
                && s2.get_ref().1.peer_certificates().unwrap()[0] == *cert2.cert.cert.der()
            {
                s2.write_all(&trojan_header("trojan-pw", echo_addr))
                    .await
                    .unwrap();
                s2.write_all(b"newconn").await.unwrap();
                s2.flush().await.unwrap();
                s2.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"newconn");
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "cert2+ech2 did not activate");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Client trusting ONLY cert1 must be rejected post-reload.
        let cert1_only = tls_client_config(&[&cert1], &[], Some(&ech_list2));
        let tcp3 = TcpStream::connect(listen_addr).await.unwrap();
        assert!(
            TlsConnector::from(cert1_only)
                .connect(ServerName::try_from("secret.internal").unwrap(), tcp3)
                .await
                .is_err()
        );

        // Original continuous stream s1 must remain unbroken across cert+ECH reload (0 disconnects).
        for msg in [b"frame-1", b"frame-2", b"frame-3"] {
            s1.write_all(msg).await.unwrap();
            s1.flush().await.unwrap();
            s1.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, msg);
        }

        drop(s1);
        stop.cancel();
        runtime.await.unwrap().unwrap();
        echo_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_user_sync_and_rate_limit_zero_drops_and_eviction() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let dir = tempfile::tempdir().unwrap();
        let (echo_addr, _hits, echo_task) = spawn_tcp_echo().await;
        let port = free_tcp_port().await;
        let listen_addr = SocketAddr::from(([127, 0, 0, 1], port));
        let cert = gen_cert("users.test");
        let (cert_path, key_path) = write_cert_pair(dir.path(), &cert);

        let store_key = "hr-tcp-user-store-key";
        let store = crate::tunnix::UserStore::new("hr-tcp-users");
        crate::tunnix::register_store(store_key, store.clone());
        store.sync(&[
            crate::tunnix::UserSpec {
                uid: 1,
                uuid: "keep-pw".into(),
                speed_limit: 0,
                device_limit: 0,
            },
            crate::tunnix::UserSpec {
                uid: 2,
                uuid: "drop-pw".into(),
                speed_limit: 0,
                device_limit: 0,
            },
        ]);

        let cfg_path = dir.path().join("users.yaml");
        let yaml = format!(
            "- address: 127.0.0.1:{port}\n  protocol:\n    type: tls\n    tls_targets:\n      \"users.test\":\n        cert: \"{}\"\n        key: \"{}\"\n        protocol:\n          type: trojan\n          password: \"{store_key}\"\n",
            cert_path.to_string_lossy().replace('\\', "/"),
            key_path.to_string_lossy().replace('\\', "/"),
        );
        std::fs::write(&cfg_path, yaml).unwrap();

        let (reload_tx, reload_rx) = watch::channel(0u64);
        let stop = CancellationToken::new();
        let runtime = tokio::spawn(run_for_test(
            vec![cfg_path.to_string_lossy().to_string()],
            reload_rx,
            stop.clone(),
        ));
        wait_tcp_ready(listen_addr).await;

        let tls_cfg = tls_client_config(&[&cert], &[], None);
        let connect_user = |pw: &str| {
            let tls_cfg = tls_cfg.clone();
            let pw = pw.to_string();
            async move {
                let tcp = TcpStream::connect(listen_addr).await.unwrap();
                let mut s = TlsConnector::from(tls_cfg)
                    .connect(ServerName::try_from("users.test").unwrap(), tcp)
                    .await
                    .unwrap();
                s.write_all(&trojan_header(&pw, echo_addr)).await.unwrap();
                s.flush().await.unwrap();
                s
            }
        };

        let mut keep_stream = connect_user("keep-pw").await;
        keep_stream.write_all(b"keep0").await.unwrap();
        keep_stream.flush().await.unwrap();
        let mut b = [0u8; 5];
        keep_stream.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"keep0");

        let mut drop_stream = connect_user("drop-pw").await;
        drop_stream.write_all(b"drop0").await.unwrap();
        drop_stream.flush().await.unwrap();
        drop_stream.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"drop0");

        // Sync: retain keep-pw with 1 Mbps rate limit, remove drop-pw, add new-pw; reload config too.
        store.sync(&[
            crate::tunnix::UserSpec {
                uid: 1,
                uuid: "keep-pw".into(),
                speed_limit: 1,
                device_limit: 0,
            },
            crate::tunnix::UserSpec {
                uid: 3,
                uuid: "new-pw".into(),
                speed_limit: 0,
                device_limit: 0,
            },
        ]);
        reload_tx.send_modify(|v| *v += 1);

        // Retained user stream stays open (0 disconnects) and reflects updated rate limit.
        let keep_user = store.find_by_password("keep-pw").unwrap();
        assert!(keep_user.is_rate_limited());
        keep_stream.write_all(b"keep1").await.unwrap();
        keep_stream.flush().await.unwrap();
        keep_stream.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"keep1");

        // Removed user's active stream aborts cleanly on next transfer or close.
        let evicted = tokio::time::timeout(Duration::from_secs(3), async {
            let mut tmp = [0u8; 8];
            loop {
                if drop_stream.write_all(b"x").await.is_err() {
                    return true;
                }
                match drop_stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => return true,
                    Ok(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                }
            }
        })
        .await
        .unwrap_or(false);
        assert!(evicted, "removed user stream should terminate");

        // New user connects immediately.
        let mut new_stream = connect_user("new-pw").await;
        new_stream.write_all(b"new1!").await.unwrap();
        new_stream.flush().await.unwrap();
        new_stream.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"new1!");

        drop(keep_stream);
        drop(new_stream);
        stop.cancel();
        runtime.await.unwrap().unwrap();
        crate::tunnix::unregister_store_if_same(store_key, &store);
        echo_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_anytls_mux_live_route_update_zero_drops() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let dir = tempfile::tempdir().unwrap();
        let (echo1, _hits1, echo1_task) = spawn_tcp_echo().await;
        let (echo2, hits2, echo2_task) = spawn_tcp_echo().await;
        let port = free_tcp_port().await;
        let listen_addr = SocketAddr::from(([127, 0, 0, 1], port));
        let cert = gen_cert("mux.test");
        let (cert_path, key_path) = write_cert_pair(dir.path(), &cert);
        let cfg_path = dir.path().join("anytls.yaml");

        let write_cfg = |block_target2: bool| {
            let rules = if block_target2 {
                format!(
                    "  rules:\n    - masks: \"127.0.0.1:{}\"\n      action: block\n    - masks: 0.0.0.0/0\n      action: allow\n",
                    echo2.port()
                )
            } else {
                "  rules:\n    - masks: 0.0.0.0/0\n      action: allow\n".to_string()
            };
            let yaml = format!(
                "- address: 127.0.0.1:{port}\n  protocol:\n    type: tls\n    tls_targets:\n      \"mux.test\":\n        cert: \"{}\"\n        key: \"{}\"\n        protocol:\n          type: anytls\n          users:\n            - name: u1\n              password: \"anytls-pw\"\n{rules}",
                cert_path.to_string_lossy().replace('\\', "/"),
                key_path.to_string_lossy().replace('\\', "/"),
            );
            std::fs::write(&cfg_path, yaml).unwrap();
        };
        write_cfg(false);

        let (reload_tx, reload_rx) = watch::channel(0u64);
        let stop = CancellationToken::new();
        let runtime = tokio::spawn(run_for_test(
            vec![cfg_path.to_string_lossy().to_string()],
            reload_rx,
            stop.clone(),
        ));
        wait_tcp_ready(listen_addr).await;

        let tls_cfg = tls_client_config(&[&cert], &[], None);
        let open_anytls = || {
            let tls_cfg = tls_cfg.clone();
            async move {
                let tcp = TcpStream::connect(listen_addr).await.unwrap();
                let mut s = TlsConnector::from(tls_cfg)
                    .connect(ServerName::try_from("mux.test").unwrap(), tcp)
                    .await
                    .unwrap();
                let pw_hash = digest(&SHA256, b"anytls-pw");
                s.write_all(pw_hash.as_ref()).await.unwrap();
                s.write_all(&0u16.to_be_bytes()).await.unwrap();
                s.write_all(&encode_anytls_frame(4, 0, b"v=2")).await.unwrap(); // Settings
                s.flush().await.unwrap();
                s
            }
        };

        let mut mux = open_anytls().await;
        // Open Stream 1 -> echo1
        mux.write_all(&encode_anytls_frame(1, 1, &[])).await.unwrap();
        mux.write_all(&encode_anytls_frame(2, 1, &encode_socks_addr(echo1)))
            .await
            .unwrap();
        mux.write_all(&encode_anytls_frame(2, 1, b"mux-s1-a"))
            .await
            .unwrap();
        mux.flush().await.unwrap();

        // Read until Psh(stream=1, "mux-s1-a")
        loop {
            let (cmd, sid, data) = read_anytls_frame(&mut mux).await.unwrap();
            if cmd == 2 && sid == 1 {
                assert_eq!(&data, b"mux-s1-a");
                break;
            }
        }

        // Reload route table: block echo2, keep echo1 allowed.
        write_cfg(true);
        reload_tx.send_modify(|v| *v += 1);

        // Wait until a fresh connection observes the updated block rule for echo2.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let mut probe = open_anytls().await;
            probe.write_all(&encode_anytls_frame(1, 1, &[])).await.unwrap();
            probe
                .write_all(&encode_anytls_frame(2, 1, &encode_socks_addr(echo2)))
                .await
                .unwrap();
            probe.flush().await.unwrap();
            let mut saw_error = false;
            while let Ok(Ok((cmd, sid, data))) =
                tokio::time::timeout(Duration::from_millis(500), read_anytls_frame(&mut probe)).await
            {
                if sid == 1 && ((cmd == 7 && !data.is_empty()) || cmd == 3) {
                    saw_error = true;
                    break;
                }
            }
            if saw_error {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "route reload did not take effect");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Stream 1 on ORIGINAL mux session stays alive (0 disconnects).
        mux.write_all(&encode_anytls_frame(2, 1, b"mux-s1-b"))
            .await
            .unwrap();
        mux.flush().await.unwrap();
        loop {
            let (cmd, sid, data) = read_anytls_frame(&mut mux).await.unwrap();
            if cmd == 2 && sid == 1 {
                assert_eq!(&data, b"mux-s1-b");
                break;
            }
        }

        // Stream 2 opened on the SAME EXISTING mux session to echo2 must now be blocked!
        let hits2_before = hits2.load(Ordering::Relaxed);
        mux.write_all(&encode_anytls_frame(1, 2, &[])).await.unwrap();
        mux.write_all(&encode_anytls_frame(2, 2, &encode_socks_addr(echo2)))
            .await
            .unwrap();
        mux.write_all(&encode_anytls_frame(2, 2, b"blocked"))
            .await
            .unwrap();
        mux.flush().await.unwrap();
        let mut s2_blocked = false;
        while let Ok(Ok((cmd, sid, data))) =
            tokio::time::timeout(Duration::from_secs(2), read_anytls_frame(&mut mux)).await
        {
            if sid == 2 && ((cmd == 7 && !data.is_empty()) || cmd == 3) {
                s2_blocked = true;
                break;
            }
        }
        assert!(s2_blocked, "Stream 2 on existing mux session must follow updated block rule");
        assert_eq!(hits2.load(Ordering::Relaxed), hits2_before);

        drop(mux);
        stop.cancel();
        runtime.await.unwrap().unwrap();
        echo1_task.abort();
        echo2_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn quic_hysteria2_cert_user_limit_revocation_and_route_hot_reload() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let dir = tempfile::tempdir().unwrap();
        let (echo1, _hits1, echo1_task) = spawn_tcp_echo().await;
        let (echo2, hits2, echo2_task) = spawn_tcp_echo().await;
        let (udp_echo, _uhits, udp_task) = spawn_udp_echo().await;
        let quic_port = free_udp_port().await;
        let quic_addr = SocketAddr::from(([127, 0, 0, 1], quic_port));

        let cert1 = gen_cert("proxy.test");
        let cert2 = gen_cert("proxy.test");
        let (cert_path, key_path) = write_cert_pair(dir.path(), &cert1);

        let store_key = "hr-hy2-store-key";
        let store = crate::tunnix::UserStore::new("hr-hy2");
        crate::tunnix::register_store(store_key, store.clone());
        store.sync(&[
            crate::tunnix::UserSpec {
                uid: 10,
                uuid: "hy-keep".into(),
                speed_limit: 0,
                device_limit: 0,
            },
            crate::tunnix::UserSpec {
                uid: 11,
                uuid: "hy-revoke".into(),
                speed_limit: 0,
                device_limit: 0,
            },
        ]);

        let cfg_path = dir.path().join("hy2.yaml");
        let write_cfg = |block_echo2: bool| {
            let rules = if block_echo2 {
                format!(
                    "  rules:\n    - masks: \"127.0.0.1:{}\"\n      action: block\n    - masks: 0.0.0.0/0\n      action: allow\n",
                    echo2.port()
                )
            } else {
                "  rules:\n    - masks: 0.0.0.0/0\n      action: allow\n".to_string()
            };
            let yaml = format!(
                "- address: 127.0.0.1:{quic_port}\n  transport: quic\n  quic_settings:\n    cert: \"{}\"\n    key: \"{}\"\n    num_endpoints: 1\n    alpn_protocols: [h3]\n  protocol:\n    type: hysteria2\n    password: \"{store_key}\"\n    udp_enabled: true\n{rules}",
                cert_path.to_string_lossy().replace('\\', "/"),
                key_path.to_string_lossy().replace('\\', "/"),
            );
            std::fs::write(&cfg_path, yaml).unwrap();
        };
        write_cfg(false);

        let (reload_tx, reload_rx) = watch::channel(0u64);
        let stop = CancellationToken::new();
        let runtime = tokio::spawn(run_for_test(
            vec![cfg_path.to_string_lossy().to_string()],
            reload_rx,
            stop.clone(),
        ));

        let make_quic_client = |trusted: &[&CertPair]| {
            let tls = tls_client_config(trusted, &[b"h3"], None);
            let crypto = quinn::crypto::rustls::QuicClientConfig::try_from((*tls).clone()).unwrap();
            let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
            ep
        };

        let c_keep = make_quic_client(&[&cert1, &cert2]);
        // Retry initial connect briefly until QUIC listener is bound.
        let (keep_conn, _keep_h3) = {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                match tokio::time::timeout(
                    Duration::from_millis(400),
                    c_keep.connect(quic_addr, "proxy.test").unwrap(),
                )
                .await
                {
                    Ok(Ok(conn)) => {
                        let h3_conn = h3_quinn::Connection::new(conn.clone());
                        let (mut driver, mut send_req) = h3::client::new(h3_conn).await.unwrap();
                        tokio::spawn(async move {
                            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
                        });
                        let req = http::Request::builder()
                            .method("POST")
                            .uri("https://hysteria/auth")
                            .header("hysteria-auth", "hy-keep")
                            .header("hysteria-cc-rx", "0")
                            .body(())
                            .unwrap();
                        let mut rs = send_req.send_request(req).await.unwrap();
                        rs.finish().await.unwrap();
                        assert_eq!(rs.recv_response().await.unwrap().status().as_u16(), 233);
                        break (conn, send_req);
                    }
                    _ => {
                        assert!(tokio::time::Instant::now() < deadline, "hy2 not ready");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
        };

        let c_revoke = make_quic_client(&[&cert1, &cert2]);
        let (revoke_conn, _revoke_h3) = hy2_connect_and_auth(&c_revoke, quic_addr, "hy-revoke").await;

        let (mut keep_s1_send, mut keep_s1_recv) = hy2_open_tcp(&keep_conn, echo1).await;
        keep_s1_send.write_all(b"hy-before").await.unwrap();
        let mut rbuf = [0u8; 9];
        keep_s1_recv.read_exact(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf, b"hy-before");

        // Also verify UDP datagram on keep_conn before reload.
        let build_hy2_udp = |pkt_id: u16, target: SocketAddr, payload: &[u8]| {
            let addr_s = target.to_string();
            let mut pkt = Vec::new();
            pkt.extend_from_slice(&1u32.to_be_bytes());
            pkt.extend_from_slice(&pkt_id.to_be_bytes());
            pkt.push(0);
            pkt.push(1);
            pkt.extend_from_slice(&quic_varint(addr_s.len() as u64));
            pkt.extend_from_slice(addr_s.as_bytes());
            pkt.extend_from_slice(payload);
            pkt
        };
        keep_conn
            .send_datagram(build_hy2_udp(1, udp_echo, b"hy-udp1").into())
            .unwrap();
        let udp_resp1 = keep_conn.read_datagram().await.unwrap();
        assert!(udp_resp1.ends_with(b"hy-udp1"));

        // Rotate cert1 -> cert2, block echo2, sync users (keep hy-keep w/ speed_limit=2, revoke hy-revoke), trigger reload!
        write_cert_pair(dir.path(), &cert2);
        write_cfg(true);
        store.sync(&[crate::tunnix::UserSpec {
            uid: 10,
            uuid: "hy-keep".into(),
            speed_limit: 2,
            device_limit: 0,
        }]);
        reload_tx.send_modify(|v| *v += 1);

        // 1. Revoked user QUIC connection must close immediately (< 1s via User::revoked_notify).
        let revoked_closed = tokio::time::timeout(Duration::from_millis(1000), revoke_conn.closed())
            .await
            .is_ok();
        assert!(revoked_closed, "revoked user QUIC connection must close immediately");

        // 2. Wait until a new QUIC connection observes cert2.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let c_new = make_quic_client(&[&cert1, &cert2]);
            if let Ok(conn_new) = c_new.connect(quic_addr, "proxy.test").unwrap().await {
                let peer = conn_new
                    .peer_identity()
                    .unwrap()
                    .downcast::<Vec<CertificateDer<'static>>>()
                    .unwrap();
                if peer[0] == *cert2.cert.cert.der() {
                    conn_new.close(0u32.into(), b"probe-ok");
                    break;
                }
                conn_new.close(0u32.into(), b"retry");
            }
            assert!(tokio::time::Instant::now() < deadline, "cert2 did not activate on QUIC endpoint");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // 3. Retained user's existing QUIC connection + TCP Stream 1 + UDP echo have 0 disconnects!
        assert!(store.find_by_password("hy-keep").unwrap().is_rate_limited());
        keep_s1_send.write_all(b"hy-after!").await.unwrap();
        keep_s1_recv.read_exact(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf, b"hy-after!");
        keep_conn
            .send_datagram(build_hy2_udp(2, udp_echo, b"hy-udp2").into())
            .unwrap();
        let udp_resp2 = keep_conn.read_datagram().await.unwrap();
        assert!(udp_resp2.ends_with(b"hy-udp2"));

        // 4. Stream 2 opened on EXISTING QUIC connection to echo2 must follow updated block rule!
        // Note: when `sniff` is true (default), Hysteria2 sends status=0 optimistically before
        // reading sniff bytes and then closes the stream with EOF without dialing echo2.
        let hits2_before = hits2.load(Ordering::Relaxed);
        let (mut s2_send, mut s2_recv) = keep_conn.open_bi().await.unwrap();
        let addr_s = echo2.to_string();
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&quic_varint(0x401));
        hdr.extend_from_slice(&quic_varint(addr_s.len() as u64));
        hdr.extend_from_slice(addr_s.as_bytes());
        hdr.extend_from_slice(&quic_varint(0));
        s2_send.write_all(&hdr).await.unwrap();
        s2_send.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let _ = s2_send.finish();
        let s2_status = tokio::time::timeout(Duration::from_secs(2), s2_recv.read_u8()).await;
        match s2_status {
            Ok(Ok(0)) => {
                let msg_len = read_quic_varint(&mut s2_recv).await.unwrap() as usize;
                let mut skip = vec![0u8; msg_len];
                if msg_len > 0 {
                    s2_recv.read_exact(&mut skip).await.unwrap();
                }
                let pad_len = read_quic_varint(&mut s2_recv).await.unwrap() as usize;
                let mut pad = vec![0u8; pad_len];
                if pad_len > 0 {
                    s2_recv.read_exact(&mut pad).await.unwrap();
                }
                let tail = tokio::time::timeout(Duration::from_secs(2), s2_recv.read_to_end(1024))
                    .await
                    .unwrap();
                assert!(
                    matches!(tail, Err(_)) || matches!(tail, Ok(ref b) if b.is_empty()),
                    "hy2 blocked stream unexpectedly forwarded payload: {tail:?}"
                );
            }
            Ok(Ok(_)) | Ok(Err(_)) => {}
            Err(_) => panic!("timed out waiting for blocked hy2 stream response"),
        }
        assert_eq!(hits2.load(Ordering::Relaxed), hits2_before);

        keep_conn.close(0u32.into(), b"done");
        stop.cancel();
        runtime.await.unwrap().unwrap();
        crate::tunnix::unregister_store_if_same(store_key, &store);
        echo1_task.abort();
        echo2_task.abort();
        udp_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn quic_tuic_cert_and_route_hot_reload_zero_drops() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let dir = tempfile::tempdir().unwrap();
        let (echo1, _hits1, echo1_task) = spawn_tcp_echo().await;
        let (echo2, hits2, echo2_task) = spawn_tcp_echo().await;
        let quic_port = free_udp_port().await;
        let quic_addr = SocketAddr::from(([127, 0, 0, 1], quic_port));

        let cert1 = gen_cert("tuic.test");
        let cert2 = gen_cert("tuic.test");
        let (cert_path, key_path) = write_cert_pair(dir.path(), &cert1);
        let uuid_str = "b85798ef-e9dc-46a4-9a87-8da4499d36d0";
        let uuid = crate::uuid_util::parse_uuid(uuid_str).unwrap();
        let password = "tuic-hr-password";

        let cfg_path = dir.path().join("tuic.yaml");
        let write_cfg = |block_echo2: bool| {
            let rules = if block_echo2 {
                format!(
                    "  rules:\n    - masks: \"127.0.0.1:{}\"\n      action: block\n    - masks: 0.0.0.0/0\n      action: allow\n",
                    echo2.port()
                )
            } else {
                "  rules:\n    - masks: 0.0.0.0/0\n      action: allow\n".to_string()
            };
            let yaml = format!(
                "- address: 127.0.0.1:{quic_port}\n  transport: quic\n  quic_settings:\n    cert: \"{}\"\n    key: \"{}\"\n    num_endpoints: 1\n    alpn_protocols: [h3]\n  protocol:\n    type: tuic\n    uuid: \"{uuid_str}\"\n    password: \"{password}\"\n{rules}",
                cert_path.to_string_lossy().replace('\\', "/"),
                key_path.to_string_lossy().replace('\\', "/"),
            );
            std::fs::write(&cfg_path, yaml).unwrap();
        };
        write_cfg(false);

        let (reload_tx, reload_rx) = watch::channel(0u64);
        let stop = CancellationToken::new();
        let runtime = tokio::spawn(run_for_test(
            vec![cfg_path.to_string_lossy().to_string()],
            reload_rx,
            stop.clone(),
        ));

        let make_client = |trusted: &[&CertPair]| {
            let tls = tls_client_config(trusted, &[b"h3"], None);
            let crypto = quinn::crypto::rustls::QuicClientConfig::try_from((*tls).clone()).unwrap();
            let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
            ep
        };

        let c1 = make_client(&[&cert1, &cert2]);
        let conn1 = {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                if let Ok(Ok(conn)) = tokio::time::timeout(
                    Duration::from_millis(400),
                    c1.connect(quic_addr, "tuic.test").unwrap(),
                )
                .await
                {
                    break conn;
                }
                assert!(tokio::time::Instant::now() < deadline, "tuic not ready");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };

        // Authenticate TUIC v5
        let mut token = [0u8; 32];
        conn1
            .export_keying_material(&mut token, &uuid, password.as_bytes())
            .unwrap();
        let mut auth = vec![5u8, 0u8];
        auth.extend_from_slice(&uuid);
        auth.extend_from_slice(&token);
        let mut uni = conn1.open_uni().await.unwrap();
        uni.write_all(&auth).await.unwrap();
        uni.finish().unwrap();

        let serialize_tuic_addr = |addr: SocketAddr| {
            let mut out = vec![1u8]; // IPv4
            match addr {
                SocketAddr::V4(v4) => out.extend_from_slice(&v4.ip().octets()),
                _ => unreachable!(),
            }
            out.extend_from_slice(&addr.port().to_be_bytes());
            out
        };

        let (mut s1_send, mut s1_recv) = conn1.open_bi().await.unwrap();
        let mut hdr = vec![5u8, 1u8]; // CONNECT
        hdr.extend_from_slice(&serialize_tuic_addr(echo1));
        hdr.extend_from_slice(b"tuic-1");
        s1_send.write_all(&hdr).await.unwrap();
        let mut buf = [0u8; 6];
        s1_recv.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"tuic-1");

        // Rotate cert1 -> cert2 and block echo2.
        write_cert_pair(dir.path(), &cert2);
        write_cfg(true);
        reload_tx.send_modify(|v| *v += 1);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let probe = make_client(&[&cert1, &cert2]);
            if let Ok(c_new) = probe.connect(quic_addr, "tuic.test").unwrap().await {
                let peer = c_new
                    .peer_identity()
                    .unwrap()
                    .downcast::<Vec<CertificateDer<'static>>>()
                    .unwrap();
                if peer[0] == *cert2.cert.cert.der() {
                    c_new.close(0u32.into(), b"ok");
                    break;
                }
                c_new.close(0u32.into(), b"retry");
            }
            assert!(tokio::time::Instant::now() < deadline, "tuic cert2 did not activate");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Stream 1 on conn1 stays open with 0 disconnects.
        s1_send.write_all(b"tuic-2").await.unwrap();
        s1_recv.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"tuic-2");

        // Stream 2 on conn1 to echo2 must be blocked by updated route table.
        let hits2_before = hits2.load(Ordering::Relaxed);
        let (mut s2_send, mut s2_recv) = conn1.open_bi().await.unwrap();
        let mut hdr2 = vec![5u8, 1u8];
        hdr2.extend_from_slice(&serialize_tuic_addr(echo2));
        hdr2.extend_from_slice(b"denied");
        s2_send.write_all(&hdr2).await.unwrap();
        let _ = s2_send.finish();
        let res = tokio::time::timeout(Duration::from_secs(2), s2_recv.read_to_end(1024))
            .await
            .unwrap();
        assert!(
            matches!(res, Err(_)) || matches!(res, Ok(ref b) if b.is_empty()),
            "tuic s2_recv unexpected res={res:?}, hits2_before={hits2_before}, hits2_now={}",
            hits2.load(Ordering::Relaxed)
        );
        assert_eq!(hits2.load(Ordering::Relaxed), hits2_before);

        conn1.close(0u32.into(), b"done");
        stop.cancel();
        runtime.await.unwrap().unwrap();
        echo1_task.abort();
        echo2_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ss_udp_route_and_user_hot_reload_zero_drops() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let dir = tempfile::tempdir().unwrap();
        let (udp1, _uhits1, udp1_task) = spawn_udp_echo().await;
        let (udp2, uhits2, udp2_task) = spawn_udp_echo().await;
        let ss_port = free_udp_port().await;
        let ss_addr = SocketAddr::from(([127, 0, 0, 1], ss_port));

        let psk = [0x42u8; 32];
        let psk_b64 = STANDARD.encode(psk);
        let store = crate::tunnix::UserStore::new("hr-ss-udp");
        crate::tunnix::register_store(&psk_b64, store.clone());
        let uuid_keep = "11111111-e29b-41d4-a716-446655440001";
        let uuid_drop = "22222222-e29b-41d4-a716-446655440002";
        store.sync(&[
            crate::tunnix::UserSpec {
                uid: 1,
                uuid: uuid_keep.into(),
                speed_limit: 0,
                device_limit: 0,
            },
            crate::tunnix::UserSpec {
                uid: 2,
                uuid: uuid_drop.into(),
                speed_limit: 0,
                device_limit: 0,
            },
        ]);

        let cfg_path = dir.path().join("ss_udp.yaml");
        let write_cfg = |block_udp2: bool| {
            let rules = if block_udp2 {
                format!(
                    "  rules:\n    - masks: \"127.0.0.1:{}\"\n      action: block\n    - masks: 0.0.0.0/0\n      action: allow\n",
                    udp2.port()
                )
            } else {
                "  rules:\n    - masks: 0.0.0.0/0\n      action: allow\n".to_string()
            };
            let yaml = format!(
                "- address: 127.0.0.1:{ss_port}\n  transport: udp\n  protocol:\n    type: shadowsocks\n    cipher: 2022-blake3-chacha20-poly1305\n    password: \"{psk_b64}\"\n{rules}",
            );
            std::fs::write(&cfg_path, yaml).unwrap();
        };
        write_cfg(false);

        let (reload_tx, reload_rx) = watch::channel(0u64);
        let stop = CancellationToken::new();
        let runtime = tokio::spawn(run_for_test(
            vec![cfg_path.to_string_lossy().to_string()],
            reload_rx,
            stop.clone(),
        ));

        let build_ss_pkt = |upsk: &[u8], client_session: u64, pkt_id: u64, dest: SocketAddr, payload: &[u8]| {
            let nonce: [u8; 24] = rand::random();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let mut body = Vec::new();
            body.extend_from_slice(&client_session.to_be_bytes());
            body.extend_from_slice(&pkt_id.to_be_bytes());
            body.push(0);
            body.extend_from_slice(&now.to_be_bytes());
            body.extend_from_slice(&0u16.to_be_bytes());
            let mut addr = vec![0u8; 32];
            let alen = crate::uot::socks_addr::write_socks_packet_address(
                &mut addr,
                &NetLocation::from_ip_addr(dest.ip(), dest.port()),
            )
            .unwrap();
            body.extend_from_slice(&addr[..alen]);
            body.extend_from_slice(payload);
            crate::tunnix::ss_udp::xchacha20_poly1305_seal(upsk, &nonce, &mut body).unwrap();
            let mut out = nonce.to_vec();
            out.extend_from_slice(&body);
            out
        };

        let sock_keep = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_drop = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upsk_keep = &uuid_keep.as_bytes()[..32];
        let upsk_drop = &uuid_drop.as_bytes()[..32];

        // Retry first packet briefly until ss_udp socket binds.
        let mut reply = [0u8; 2048];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let pkt = build_ss_pkt(upsk_keep, 0x1111, 1, udp1, b"ss-before");
            let _ = sock_keep.send_to(&pkt, ss_addr).await;
            if let Ok(Ok((n, _))) =
                tokio::time::timeout(Duration::from_millis(150), sock_keep.recv_from(&mut reply)).await
            {
                let plain = crate::tunnix::ss_udp::xchacha20_poly1305_open(
                    upsk_keep,
                    reply[..24].try_into().unwrap(),
                    &reply[24..n],
                )
                .unwrap();
                assert!(plain.ends_with(b"ss-before"));
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "ss_udp did not become ready");
        }

        // Removed user works before reload.
        sock_drop
            .send_to(&build_ss_pkt(upsk_drop, 0x2222, 1, udp1, b"drop-ok"), ss_addr)
            .await
            .unwrap();
        let (n, _) = sock_drop.recv_from(&mut reply).await.unwrap();
        assert!(crate::tunnix::ss_udp::xchacha20_poly1305_open(
            upsk_drop,
            reply[..24].try_into().unwrap(),
            &reply[24..n]
        )
        .unwrap()
        .ends_with(b"drop-ok"));

        // Reload routes (block udp2) and remove uuid_drop.
        write_cfg(true);
        store.sync(&[crate::tunnix::UserSpec {
            uid: 1,
            uuid: uuid_keep.into(),
            speed_limit: 0,
            device_limit: 0,
        }]);
        reload_tx.send_modify(|v| *v += 1);

        // Wait until udp2 packet is blocked by the reloaded LiveSelector using a fresh probe session
        // (so sock_keep's existing session 0x1111 does not cache an allow session to udp2 pre-reload).
        let sock_probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut seq = 100u64;
        loop {
            seq += 1;
            let _ = sock_probe
                .send_to(&build_ss_pkt(upsk_keep, 0x9000 + seq, 1, udp2, b"probe-block"), ss_addr)
                .await;
            if tokio::time::timeout(Duration::from_millis(200), sock_probe.recv_from(&mut reply))
                .await
                .is_err()
            {
                let before_hits = uhits2.load(Ordering::Relaxed);
                sock_keep
                    .send_to(&build_ss_pkt(upsk_keep, 0x1111, 2, udp2, b"must-drop"), ss_addr)
                    .await
                    .unwrap();
                assert!(
                    tokio::time::timeout(Duration::from_millis(250), sock_keep.recv_from(&mut reply))
                        .await
                        .is_err()
                );
                assert_eq!(uhits2.load(Ordering::Relaxed), before_hits);
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "ss_udp block rule did not activate");
        }

        // Retained user's existing session (0x1111) still echoes via udp1 without rebind!
        sock_keep
            .send_to(&build_ss_pkt(upsk_keep, 0x1111, 3, udp1, b"ss-after"), ss_addr)
            .await
            .unwrap();
        let (n, _) = sock_keep.recv_from(&mut reply).await.unwrap();
        assert!(crate::tunnix::ss_udp::xchacha20_poly1305_open(
            upsk_keep,
            reply[..24].try_into().unwrap(),
            &reply[24..n]
        )
        .unwrap()
        .ends_with(b"ss-after"));

        // Removed user is evicted and receives no reply.
        sock_drop
            .send_to(&build_ss_pkt(upsk_drop, 0x2222, 2, udp1, b"revoked"), ss_addr)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(250), sock_drop.recv_from(&mut reply))
                .await
                .is_err()
        );

        stop.cancel();
        runtime.await.unwrap().unwrap();
        crate::tunnix::unregister_store_if_same(&psk_b64, &store);
        udp1_task.abort();
        udp2_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn multi_node_listener_diff_zero_drops() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let dir = tempfile::tempdir().unwrap();
        let (echo_addr, _hits, echo_task) = spawn_tcp_echo().await;
        let port_a = free_tcp_port().await;
        let port_b = free_tcp_port().await;
        let port_c = free_tcp_port().await;
        let addr_a = SocketAddr::from(([127, 0, 0, 1], port_a));
        let addr_b = SocketAddr::from(([127, 0, 0, 1], port_b));
        let addr_c = SocketAddr::from(([127, 0, 0, 1], port_c));

        let cert = gen_cert("multi.test");
        let (cert_path, key_path) = write_cert_pair(dir.path(), &cert);
        let cfg_path = dir.path().join("multi.yaml");
        let write_cfg = |b_port: u16| {
            let yaml = format!(
                "- address: 127.0.0.1:{port_a}\n  protocol:\n    type: tls\n    tls_targets:\n      \"multi.test\":\n        cert: \"{}\"\n        key: \"{}\"\n        protocol:\n          type: trojan\n          password: \"pw-a\"\n- address: 127.0.0.1:{b_port}\n  protocol: {{type: socks}}\n",
                cert_path.to_string_lossy().replace('\\', "/"),
                key_path.to_string_lossy().replace('\\', "/"),
            );
            std::fs::write(&cfg_path, yaml).unwrap();
        };
        write_cfg(port_b);

        let (reload_tx, reload_rx) = watch::channel(0u64);
        let stop = CancellationToken::new();
        let runtime = tokio::spawn(run_for_test(
            vec![cfg_path.to_string_lossy().to_string()],
            reload_rx,
            stop.clone(),
        ));
        wait_tcp_ready(addr_a).await;
        wait_tcp_ready(addr_b).await;

        let tls_cfg = tls_client_config(&[&cert], &[], None);
        let tcp_a = TcpStream::connect(addr_a).await.unwrap();
        let mut s_a = TlsConnector::from(tls_cfg)
            .connect(ServerName::try_from("multi.test").unwrap(), tcp_a)
            .await
            .unwrap();
        s_a.write_all(&trojan_header("pw-a", echo_addr)).await.unwrap();
        s_a.write_all(b"node-a1").await.unwrap();
        s_a.flush().await.unwrap();
        let mut buf = [0u8; 7];
        s_a.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"node-a1");

        // Move Node B from port_b -> port_c while Node A stays on port_a.
        write_cfg(port_c);
        reload_tx.send_modify(|v| *v += 1);
        wait_tcp_ready(addr_c).await;
        assert!(TcpStream::connect(addr_b).await.is_err());

        // Node A stream has 0 disconnects.
        s_a.write_all(b"node-a2").await.unwrap();
        s_a.flush().await.unwrap();
        s_a.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"node-a2");

        drop(s_a);
        stop.cancel();
        runtime.await.unwrap().unwrap();
        echo_task.abort();
    })
    .await
    .unwrap();
}
