//! Trusted `X-Forwarded-For` handling and stream peer-address override.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};

use http::HeaderMap;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::async_stream::{AsyncPing, AsyncStream};

/// Resolves the effective peer address using `X-Forwarded-For` (supporting both
/// trusted proxy IP/CIDR entries such as `"10.0.0.0/8"` / `"127.0.0.1"` with rightmost
/// untrusted traversal, AND Xray-style trusted header names such as `"Cf-Connecting-Ip"`).
pub fn apply_trusted_x_forwarded_for(
    headers: &HeaderMap,
    trusted: &[String],
    peer: Option<SocketAddr>,
) -> Option<SocketAddr> {
    if trusted.is_empty() {
        return peer;
    }
    let port = peer.map_or(0, |p| p.port());
    let (cidrs, header_names) = split_trusted_entries(trusted);
    if cidrs.is_empty() && header_names.is_empty() {
        return peer;
    }

    // If trusted CIDRs are configured, peer MUST be in those CIDRs (otherwise ignore all headers).
    if !cidrs.is_empty() {
        let Some(peer_ip) = peer.map(|p| p.ip()) else {
            return peer;
        };
        if !cidrs.iter().any(|net| net.contains(peer_ip)) {
            return peer;
        }
    }

    if !header_names.is_empty() {
        for hdr_name in &header_names {
            let values: Vec<&str> = headers
                .get_all(hdr_name.as_str())
                .iter()
                .filter_map(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .collect();
            if values.is_empty() {
                continue;
            }
            let joined = values.join(",");
            let ip = if hdr_name.eq_ignore_ascii_case("x-forwarded-for") {
                if cidrs.is_empty() {
                    parse_first_xff_ip(&joined)
                } else {
                    rightmost_untrusted_xff_ip(&joined, &cidrs)
                }
            } else {
                parse_first_xff_ip(&joined)
            };
            if let Some(ip) = ip {
                return Some(SocketAddr::new(ip, port));
            }
        }
        return peer;
    }

    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(ip) = rightmost_untrusted_xff_ip(xff, &cidrs)
    {
        return Some(SocketAddr::new(ip, port));
    }

    peer
}

/// Same as [`apply_trusted_x_forwarded_for`], for lowercased header maps.
pub fn apply_trusted_x_forwarded_for_map(
    headers: &std::collections::HashMap<String, String>,
    trusted: &[String],
    peer: Option<SocketAddr>,
) -> Option<SocketAddr> {
    if trusted.is_empty() {
        return peer;
    }
    let port = peer.map_or(0, |p| p.port());
    let (cidrs, header_names) = split_trusted_entries(trusted);
    if cidrs.is_empty() && header_names.is_empty() {
        return peer;
    }

    // If trusted CIDRs are configured, peer MUST be in those CIDRs (otherwise ignore all headers).
    if !cidrs.is_empty() {
        let Some(peer_ip) = peer.map(|p| p.ip()) else {
            return peer;
        };
        if !cidrs.iter().any(|net| net.contains(peer_ip)) {
            return peer;
        }
    }

    if !header_names.is_empty() {
        for hdr_name in &header_names {
            let key = hdr_name.trim().to_ascii_lowercase();
            let val = headers
                .get(&key)
                .or_else(|| {
                    headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(hdr_name))
                        .map(|(_, v)| v)
                })
                .map(|s| s.trim())
                .filter(|s| !s.is_empty());
            let Some(val) = val else {
                continue;
            };
            let ip = if hdr_name.eq_ignore_ascii_case("x-forwarded-for") {
                if cidrs.is_empty() {
                    parse_first_xff_ip(val)
                } else {
                    rightmost_untrusted_xff_ip(val, &cidrs)
                }
            } else {
                parse_first_xff_ip(val)
            };
            if let Some(ip) = ip {
                return Some(SocketAddr::new(ip, port));
            }
        }
        return peer;
    }

    if let Some(xff) = headers.get("x-forwarded-for")
        && let Some(ip) = rightmost_untrusted_xff_ip(xff, &cidrs)
    {
        return Some(SocketAddr::new(ip, port));
    }

    peer
}

fn split_trusted_entries(trusted: &[String]) -> (Vec<ipnetwork::IpNetwork>, Vec<String>) {
    let mut cidrs = Vec::new();
    let mut headers = Vec::new();
    for entry in trusted {
        let t = entry.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(net) = t.parse::<ipnetwork::IpNetwork>() {
            cidrs.push(net);
        } else if let Ok(ip) = t.parse::<IpAddr>() {
            cidrs.push(ipnetwork::IpNetwork::from(ip));
        } else {
            headers.push(t.to_string());
        }
    }
    (cidrs, headers)
}

fn parse_ip_token(raw: &str) -> Option<IpAddr> {
    let token = raw.trim();
    if let Ok(ip) = token.parse::<IpAddr>() {
        return Some(ip);
    }
    token.parse::<SocketAddr>().ok().map(|sa| sa.ip())
}

fn parse_first_xff_ip(xff: &str) -> Option<IpAddr> {
    xff.split(',').find_map(parse_ip_token)
}

fn rightmost_untrusted_xff_ip(xff: &str, trusted_cidrs: &[ipnetwork::IpNetwork]) -> Option<IpAddr> {
    let ips: Vec<IpAddr> = xff.split(',').filter_map(parse_ip_token).collect();
    if ips.is_empty() {
        return None;
    }
    for &ip in ips.iter().rev() {
        if !trusted_cidrs.iter().any(|net| net.contains(ip)) {
            return Some(ip);
        }
    }
    ips.first().copied()
}

/// Wraps an [`AsyncStream`] to override `peer_addr()`.
pub struct PeerOverrideStream<S> {
    pub inner: S,
    pub peer: Option<SocketAddr>,
}

impl<S> PeerOverrideStream<S> {
    pub fn new(inner: S, peer: Option<SocketAddr>) -> Self {
        Self { inner, peer }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PeerOverrideStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PeerOverrideStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: AsyncPing + Unpin> AsyncPing for PeerOverrideStream<S> {
    fn supports_ping(&self) -> bool {
        self.inner.supports_ping()
    }

    fn poll_write_ping(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Pin::new(&mut self.get_mut().inner).poll_write_ping(cx)
    }
}

impl<S: AsyncStream> AsyncStream for PeerOverrideStream<S> {
    fn local_addr(&self) -> Option<SocketAddr> {
        self.inner.local_addr()
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer.or_else(|| self.inner.peer_addr())
    }

    fn flow(&self) -> Option<&std::sync::Arc<crate::control::flows::FlowEntry>> {
        self.inner.flow()
    }

    fn preferred_write_size(&self) -> Option<std::num::NonZeroUsize> {
        self.inner.preferred_write_size()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_xff_rightmost_untrusted_and_ignores_untrusted_peer() {
        let trusted = vec!["10.0.0.0/8".to_string(), "127.0.0.1".to_string()];
        let proxy_peer: SocketAddr = "127.0.0.1:41234".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "1.1.1.1, 203.0.113.9, 10.1.2.3".parse().unwrap(),
        );
        let resolved = apply_trusted_x_forwarded_for(
            &headers,
            &trusted,
            Some(proxy_peer),
        )
        .unwrap();
        assert_eq!(
            resolved,
            "203.0.113.9:41234".parse::<SocketAddr>().unwrap()
        );

        // Untrusted peer cannot spoof XFF
        let direct_peer: SocketAddr = "198.51.100.5:55555".parse().unwrap();
        let mut spoof = HeaderMap::new();
        spoof.insert("x-forwarded-for", "203.0.113.9".parse().unwrap());
        let unchanged = apply_trusted_x_forwarded_for(
            &spoof,
            &trusted,
            Some(direct_peer),
        );
        assert_eq!(unchanged, Some(direct_peer));

        // Xray-style trusted header name mode also works
        let mut cf = HeaderMap::new();
        cf.insert("cf-connecting-ip", "198.51.100.77".parse().unwrap());
        cf.insert("x-forwarded-for", "198.51.100.77, 10.0.0.1".parse().unwrap());
        let cf_resolved = apply_trusted_x_forwarded_for(
            &cf,
            &["Cf-Connecting-Ip".to_string()],
            Some(direct_peer),
        );
        assert_eq!(
            cf_resolved,
            Some("198.51.100.77:55555".parse::<SocketAddr>().unwrap())
        );

        // PeerOverrideStream reports new peer_addr
        let (io, _) = tokio::io::duplex(16);
        let wrapped = PeerOverrideStream::new(Box::new(io), Some(resolved));
        assert_eq!(wrapped.peer_addr(), Some(resolved));
    }

    #[test]
    fn header_name_precedence_prevents_xff_override_and_enforces_cidr_pair() {
        let untrusted_peer: SocketAddr = "198.51.100.99:1234".parse().unwrap();
        let trusted_peer: SocketAddr = "10.0.0.1:1234".parse().unwrap();

        // 1. ["Cf-Connecting-Ip"] with forged X-Forwarded-For: 9.9.9.9 + Cf-Connecting-Ip: 8.8.8.8 -> 8.8.8.8
        let mut headers = HeaderMap::new();
        headers.insert("cf-connecting-ip", "8.8.8.8".parse().unwrap());
        headers.insert("x-forwarded-for", "9.9.9.9".parse().unwrap());
        assert_eq!(
            apply_trusted_x_forwarded_for(
                &headers,
                &["Cf-Connecting-Ip".to_string()],
                Some(untrusted_peer),
            ),
            Some("8.8.8.8:1234".parse().unwrap())
        );

        let mut map = std::collections::HashMap::new();
        map.insert("cf-connecting-ip".to_string(), "8.8.8.8".to_string());
        map.insert("x-forwarded-for".to_string(), "9.9.9.9".to_string());
        assert_eq!(
            apply_trusted_x_forwarded_for_map(
                &map,
                &["Cf-Connecting-Ip".to_string()],
                Some(untrusted_peer),
            ),
            Some("8.8.8.8:1234".parse().unwrap())
        );

        // 2. ["10.0.0.0/8", "Cf-Connecting-Ip"] with untrusted peer -> returns peer (ignores headers)
        let mixed_trusted = vec!["10.0.0.0/8".to_string(), "Cf-Connecting-Ip".to_string()];
        assert_eq!(
            apply_trusted_x_forwarded_for(&headers, &mixed_trusted, Some(untrusted_peer)),
            Some(untrusted_peer)
        );
        assert_eq!(
            apply_trusted_x_forwarded_for_map(&map, &mixed_trusted, Some(untrusted_peer)),
            Some(untrusted_peer)
        );

        // 3. ["10.0.0.0/8", "Cf-Connecting-Ip"] with trusted peer -> returns Cf-Connecting-Ip (8.8.8.8), NOT XFF
        assert_eq!(
            apply_trusted_x_forwarded_for(&headers, &mixed_trusted, Some(trusted_peer)),
            Some("8.8.8.8:1234".parse().unwrap())
        );
        assert_eq!(
            apply_trusted_x_forwarded_for_map(&map, &mixed_trusted, Some(trusted_peer)),
            Some("8.8.8.8:1234".parse().unwrap())
        );

        // 4. ["10.0.0.0/8", "Cf-Connecting-Ip"] with trusted peer and ONLY X-Forwarded-For -> returns peer (no XFF fallback)
        let mut xff_only = HeaderMap::new();
        xff_only.insert("x-forwarded-for", "9.9.9.9".parse().unwrap());
        assert_eq!(
            apply_trusted_x_forwarded_for(&xff_only, &mixed_trusted, Some(trusted_peer)),
            Some(trusted_peer)
        );
        let mut xff_only_map = std::collections::HashMap::new();
        xff_only_map.insert("x-forwarded-for".to_string(), "9.9.9.9".to_string());
        assert_eq!(
            apply_trusted_x_forwarded_for_map(&xff_only_map, &mixed_trusted, Some(trusted_peer)),
            Some(trusted_peer)
        );
    }
}
