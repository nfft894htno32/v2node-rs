pub mod protocols;
pub mod proxy_proto;
pub mod ss_udp;
pub mod transports;

use std::io;
use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{EchConfig, EchMode};
use rustls::pki_types::{CertificateDer, EchConfigListBytes, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(5);

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any;
}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncStream for T {
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
}

pub type BoxStream = Box<dyn AsyncStream>;

/// Target destination address encoded in SOCKS5, VLESS, or TUIC wire formats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    V4(SocketAddrV4),
    V6(SocketAddrV6),
    Domain(String, u16),
}

impl From<SocketAddr> for TargetAddr {
    fn from(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(v4) => Self::V4(v4),
            SocketAddr::V6(v6) => Self::V6(v6),
        }
    }
}

impl TargetAddr {
    pub fn port(&self) -> u16 {
        match self {
            Self::V4(v4) => v4.port(),
            Self::V6(v6) => v6.port(),
            Self::Domain(_, p) => *p,
        }
    }

    pub fn to_host_port_string(&self) -> String {
        match self {
            Self::V4(v4) => v4.to_string(),
            Self::V6(v6) => v6.to_string(),
            Self::Domain(host, port) => format!("{host}:{port}"),
        }
    }

    /// Encodes as SOCKS5 address: `[ATYP(0x01|0x03|0x04), addr..., port_be]`.
    pub fn to_socks5_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(32);
        match self {
            Self::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            Self::Domain(host, port) => {
                let bytes = host.as_bytes();
                if bytes.is_empty() || bytes.len() > u8::MAX as usize {
                    bail!("domain length out of range for SOCKS5: {}", bytes.len());
                }
                out.push(0x03);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::V6(v6) => {
                out.push(0x04);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
        }
        Ok(out)
    }

    /// Encodes as VLESS destination: `[port_be, ATYP(0x01|0x02|0x03), addr...]`.
    pub fn to_vless_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(32);
        out.extend_from_slice(&self.port().to_be_bytes());
        match self {
            Self::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.ip().octets());
            }
            Self::Domain(host, _) => {
                let bytes = host.as_bytes();
                if bytes.is_empty() || bytes.len() > u8::MAX as usize {
                    bail!("domain length out of range for VLESS: {}", bytes.len());
                }
                out.push(0x02);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
            }
            Self::V6(v6) => {
                out.push(0x03);
                out.extend_from_slice(&v6.ip().octets());
            }
        }
        Ok(out)
    }

    /// Encodes as TUIC v5 address: `[ATYP(0x00 Domain | 0x01 IPv4 | 0x02 IPv6), addr..., port_be]`.
    pub fn to_tuic_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(32);
        match self {
            Self::Domain(host, port) => {
                let bytes = host.as_bytes();
                if bytes.is_empty() || bytes.len() > u8::MAX as usize {
                    bail!("domain length out of range for TUIC: {}", bytes.len());
                }
                out.push(0x00);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            Self::V6(v6) => {
                out.push(0x02);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
        }
        Ok(out)
    }
}

/// Stream wrapper preserving already-read prefix bytes before delegating to `inner`.
pub struct PrefixedStream<S> {
    inner: S,
    prefix: Vec<u8>,
    pos: usize,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            inner,
            prefix,
            pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let avail = &self.prefix[self.pos..];
            let take = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..take]);
            self.pos += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Test-only certificate verifier accepting self-signed/ephemeral certs when no explicit CA PEM is provided.
#[derive(Debug)]
pub struct NoCertVerify;

impl ServerCertVerifier for NoCertVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

/// Builds a `rustls::ClientConfig` with optional CA PEM verification, ALPN protocols,
/// and optional `wyx2685/v2board`-formatted `ech_config` (single ECHConfig without 2-byte list prefix).
pub fn build_tls_config(
    ca_pem: Option<&str>,
    alpn: &[&[u8]],
    ech_config_b64: Option<&str>,
) -> Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = if let Some(b64) = ech_config_b64 {
        let raw = B64_STD
            .decode(b64.trim())
            .context("decode base64 ech_config")?;
        if raw.len() > u16::MAX as usize {
            bail!("ech_config exceeds 65535 bytes");
        }
        // Helper::generateEchKeyPair omits the 2-byte ECHConfigList outer length prefix.
        let mut list_bytes = Vec::with_capacity(2 + raw.len());
        list_bytes.extend_from_slice(&(raw.len() as u16).to_be_bytes());
        list_bytes.extend_from_slice(&raw);
        let ech_cfg = EchConfig::new(
            EchConfigListBytes::from(list_bytes),
            rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
        )
        .context("parse ECHConfigList in rustls")?;
        rustls::ClientConfig::builder_with_provider(provider)
            .with_ech(EchMode::Enable(ech_cfg))
            .context("enable ECH mode on ClientConfig")?
    } else {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .context("select default TLS protocol versions")?
    };

    let mut cfg = if let Some(pem) = ca_pem {
        let mut roots = RootCertStore::empty();
        for item in x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes()) {
            let parsed = item.context("parse CA PEM certificate")?;
            roots
                .add(CertificateDer::from(parsed.contents))
                .context("add CA certificate to RootCertStore")?;
        }
        builder
            .with_root_certificates(roots)
            .with_no_client_auth()
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerify))
            .with_no_client_auth()
    };

    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(cfg)
}

/// Connects a TCP stream with an explicit connection timeout.
pub async fn tcp_connect_timeout(addr: SocketAddr, timeout: Duration) -> Result<TcpStream> {
    tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .with_context(|| format!("timed out connecting TCP to {addr} after {timeout:?}"))?
        .with_context(|| format!("connect TCP to {addr}"))
}
