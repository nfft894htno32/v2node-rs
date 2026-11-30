//! PROXY protocol v1 and v2 parser and encoder.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::io::AsyncReadExt;

use crate::async_stream::AsyncStream;
use crate::tunnix::xff::PeerOverrideStream;

const PROXY_PROTOCOL_TIMEOUT: Duration = Duration::from_secs(5);
const V1_PREFIX: &[u8; 6] = b"PROXY ";
const V1_MAX_LEN: usize = 108;
const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
const V2_MAX_PAYLOAD_LEN: usize = 4096;

fn invalid_data(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Reads and parses a PROXY protocol v1 or v2 header from `stream`, returning
/// `(parsed_src_addr, wrapped_stream)`. If `LOCAL` / `UNKNOWN` is sent,
/// `parsed_src_addr` is `None` (retaining the underlying socket peer address).
pub async fn accept_proxy_protocol<S: AsyncStream + 'static>(
    mut stream: S,
) -> io::Result<(Option<SocketAddr>, Box<dyn AsyncStream>)> {
    let parsed_addr = tokio::time::timeout(PROXY_PROTOCOL_TIMEOUT, async {
        let mut head = [0u8; 6];
        stream.read_exact(&mut head).await?;

        if &head == V1_PREFIX {
            let mut line = Vec::with_capacity(64);
            line.extend_from_slice(&head);
            loop {
                if line.len() >= V1_MAX_LEN {
                    return Err(invalid_data("PROXY protocol v1 header too long"));
                }
                let mut byte = [0u8; 1];
                stream.read_exact(&mut byte).await?;
                line.push(byte[0]);
                if line.ends_with(b"\r\n") {
                    break;
                }
            }
            parse_v1_header(&line)
        } else if head == V2_SIGNATURE[..6] {
            let mut rest = [0u8; 10];
            stream.read_exact(&mut rest).await?;
            let mut hdr = [0u8; 16];
            hdr[..6].copy_from_slice(&head);
            hdr[6..16].copy_from_slice(&rest);
            if &hdr[..12] != V2_SIGNATURE {
                return Err(invalid_data("invalid PROXY protocol v2 signature"));
            }
            let ver_cmd = hdr[12];
            if (ver_cmd >> 4) != 0x02 {
                return Err(invalid_data("invalid PROXY protocol v2 version"));
            }
            let cmd = ver_cmd & 0x0f;
            if cmd > 0x01 {
                return Err(invalid_data("invalid PROXY protocol v2 command"));
            }
            let fam_proto = hdr[13];
            let payload_len = u16::from_be_bytes([hdr[14], hdr[15]]) as usize;
            if payload_len > V2_MAX_PAYLOAD_LEN {
                return Err(invalid_data("PROXY protocol v2 payload too large"));
            }
            let mut payload = vec![0u8; payload_len];
            if payload_len > 0 {
                stream.read_exact(&mut payload).await?;
            }
            parse_v2_payload(cmd, fam_proto, &payload)
        } else {
            Err(invalid_data("missing PROXY protocol v1/v2 signature"))
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "PROXY protocol header timed out"))??;

    let wrapped: Box<dyn AsyncStream> = match parsed_addr {
        Some(addr) => Box::new(PeerOverrideStream::new(stream, Some(addr))),
        None => Box::new(stream),
    };
    Ok((parsed_addr, wrapped))
}

fn parse_v1_header(line: &[u8]) -> io::Result<Option<SocketAddr>> {
    let text = std::str::from_utf8(line)
        .map_err(|_| invalid_data("PROXY protocol v1 header is not UTF-8"))?;
    let body = text
        .strip_suffix("\r\n")
        .ok_or_else(|| invalid_data("PROXY protocol v1 header missing CRLF"))?;
    let parts: Vec<&str> = body.split(' ').collect();
    if parts.len() < 2 || parts[0] != "PROXY" {
        return Err(invalid_data("invalid PROXY protocol v1 line"));
    }
    match parts[1] {
        "UNKNOWN" => Ok(None),
        "TCP4" => {
            if parts.len() != 6 {
                return Err(invalid_data("invalid PROXY protocol v1 TCP4 fields"));
            }
            let src_ip: Ipv4Addr = parts[2]
                .parse()
                .map_err(|_| invalid_data("invalid PROXY v1 IPv4 src"))?;
            let _dst_ip: Ipv4Addr = parts[3]
                .parse()
                .map_err(|_| invalid_data("invalid PROXY v1 IPv4 dst"))?;
            let src_port: u16 = parts[4]
                .parse()
                .map_err(|_| invalid_data("invalid PROXY v1 src port"))?;
            let _dst_port: u16 = parts[5]
                .parse()
                .map_err(|_| invalid_data("invalid PROXY v1 dst port"))?;
            Ok(Some(SocketAddr::new(IpAddr::V4(src_ip), src_port)))
        }
        "TCP6" => {
            if parts.len() != 6 {
                return Err(invalid_data("invalid PROXY protocol v1 TCP6 fields"));
            }
            let src_ip: Ipv6Addr = parts[2]
                .parse()
                .map_err(|_| invalid_data("invalid PROXY v1 IPv6 src"))?;
            let _dst_ip: Ipv6Addr = parts[3]
                .parse()
                .map_err(|_| invalid_data("invalid PROXY v1 IPv6 dst"))?;
            let src_port: u16 = parts[4]
                .parse()
                .map_err(|_| invalid_data("invalid PROXY v1 src port"))?;
            let _dst_port: u16 = parts[5]
                .parse()
                .map_err(|_| invalid_data("invalid PROXY v1 dst port"))?;
            Ok(Some(SocketAddr::new(IpAddr::V6(src_ip), src_port)))
        }
        _ => Err(invalid_data("unsupported PROXY protocol v1 family")),
    }
}

fn parse_v2_payload(cmd: u8, fam_proto: u8, payload: &[u8]) -> io::Result<Option<SocketAddr>> {
    if cmd == 0x00 {
        return Ok(None);
    }
    let family = fam_proto >> 4;
    match family {
        0x0 => Ok(None), // AF_UNSPEC
        0x1 => {
            if payload.len() < 12 {
                return Err(invalid_data("truncated PROXY v2 IPv4 addresses"));
            }
            let src_ip = Ipv4Addr::from(<[u8; 4]>::try_from(&payload[0..4]).unwrap());
            let src_port = u16::from_be_bytes([payload[8], payload[9]]);
            Ok(Some(SocketAddr::new(IpAddr::V4(src_ip), src_port)))
        }
        0x2 => {
            if payload.len() < 36 {
                return Err(invalid_data("truncated PROXY v2 IPv6 addresses"));
            }
            let src_ip = Ipv6Addr::from(<[u8; 16]>::try_from(&payload[0..16]).unwrap());
            let src_port = u16::from_be_bytes([payload[32], payload[33]]);
            Ok(Some(SocketAddr::new(IpAddr::V6(src_ip), src_port)))
        }
        _ => Err(invalid_data("unsupported PROXY protocol v2 address family")),
    }
}

/// Encodes a PROXY protocol v1 header for forwarding client source/dest addresses.
pub fn encode_proxy_protocol_v1(src: Option<SocketAddr>, dst: Option<SocketAddr>) -> Vec<u8> {
    match (src, dst) {
        (Some(SocketAddr::V4(s)), Some(SocketAddr::V4(d))) => {
            format!("PROXY TCP4 {} {} {} {}\r\n", s.ip(), d.ip(), s.port(), d.port()).into_bytes()
        }
        (Some(SocketAddr::V6(s)), Some(SocketAddr::V6(d))) => {
            format!("PROXY TCP6 {} {} {} {}\r\n", s.ip(), d.ip(), s.port(), d.port()).into_bytes()
        }
        (Some(SocketAddr::V4(s)), _) => {
            format!("PROXY TCP4 {} 0.0.0.0 {} 0\r\n", s.ip(), s.port()).into_bytes()
        }
        (Some(SocketAddr::V6(s)), _) => {
            format!("PROXY TCP6 {} :: {} 0\r\n", s.ip(), s.port()).into_bytes()
        }
        _ => b"PROXY UNKNOWN\r\n".to_vec(),
    }
}

/// Encodes a PROXY protocol v2 header for forwarding client source/dest addresses.
pub fn encode_proxy_protocol_v2(src: Option<SocketAddr>, dst: Option<SocketAddr>) -> Vec<u8> {
    let mut out = Vec::with_capacity(52);
    out.extend_from_slice(V2_SIGNATURE);
    match (src, dst) {
        (Some(SocketAddr::V4(s)), Some(SocketAddr::V4(d))) => {
            out.push(0x21); // v2 PROXY
            out.push(0x11); // AF_INET + STREAM
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&s.ip().octets());
            out.extend_from_slice(&d.ip().octets());
            out.extend_from_slice(&s.port().to_be_bytes());
            out.extend_from_slice(&d.port().to_be_bytes());
        }
        (Some(SocketAddr::V4(s)), _) => {
            out.push(0x21);
            out.push(0x11);
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&s.ip().octets());
            out.extend_from_slice(&[0; 4]);
            out.extend_from_slice(&s.port().to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
        }
        (Some(SocketAddr::V6(s)), Some(SocketAddr::V6(d))) => {
            out.push(0x21);
            out.push(0x21); // AF_INET6 + STREAM
            out.extend_from_slice(&36u16.to_be_bytes());
            out.extend_from_slice(&s.ip().octets());
            out.extend_from_slice(&d.ip().octets());
            out.extend_from_slice(&s.port().to_be_bytes());
            out.extend_from_slice(&d.port().to_be_bytes());
        }
        (Some(SocketAddr::V6(s)), _) => {
            out.push(0x21);
            out.push(0x21);
            out.extend_from_slice(&36u16.to_be_bytes());
            out.extend_from_slice(&s.ip().octets());
            out.extend_from_slice(&[0; 16]);
            out.extend_from_slice(&s.port().to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
        }
        _ => {
            out.push(0x20); // v2 LOCAL
            out.push(0x00);
            out.extend_from_slice(&0u16.to_be_bytes());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn proxy_protocol_v1_and_v2_parse_and_preserve_trailing_bytes() {
        // v1 TCP4 + trailing payload
        let (srv, mut cli) = tokio::io::duplex(256);
        cli.write_all(b"PROXY TCP4 203.0.113.5 198.51.100.2 54321 443\r\nHELLO")
            .await
            .unwrap();
        let (peer, mut stream) = accept_proxy_protocol(Box::new(srv)).await.unwrap();
        let expected_v1: SocketAddr = "203.0.113.5:54321".parse().unwrap();
        assert_eq!(peer, Some(expected_v1));
        assert_eq!(stream.peer_addr(), Some(expected_v1));
        let mut tail = [0u8; 5];
        stream.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"HELLO");

        // v1 TCP6
        let (srv, mut cli) = tokio::io::duplex(256);
        cli.write_all(b"PROXY TCP6 2001:db8::1 ::1 40000 443\r\n")
            .await
            .unwrap();
        let (peer, _) = accept_proxy_protocol(Box::new(srv)).await.unwrap();
        assert_eq!(peer, Some("[2001:db8::1]:40000".parse::<SocketAddr>().unwrap()));

        // v1 UNKNOWN preserves None (retains underlying socket peer)
        let (srv, mut cli) = tokio::io::duplex(256);
        cli.write_all(b"PROXY UNKNOWN\r\nOK").await.unwrap();
        let (peer, mut stream) = accept_proxy_protocol(Box::new(srv)).await.unwrap();
        assert_eq!(peer, None);
        let mut ok = [0u8; 2];
        stream.read_exact(&mut ok).await.unwrap();
        assert_eq!(&ok, b"OK");

        // v2 IPv4 + trailing bytes (encoded by encode_proxy_protocol_v1/v2)
        let src4: SocketAddr = "198.51.100.77:33333".parse().unwrap();
        let dst4: SocketAddr = "10.0.0.1:443".parse().unwrap();
        let mut hdr = encode_proxy_protocol_v2(Some(src4), Some(dst4));
        hdr.extend_from_slice(b"TLS");
        let (srv, mut cli) = tokio::io::duplex(256);
        cli.write_all(&hdr).await.unwrap();
        let (peer, mut stream) = accept_proxy_protocol(Box::new(srv)).await.unwrap();
        assert_eq!(peer, Some(src4));
        assert_eq!(stream.peer_addr(), Some(src4));
        let mut t = [0u8; 3];
        stream.read_exact(&mut t).await.unwrap();
        assert_eq!(&t, b"TLS");

        // v2 LOCAL preserves None
        let (srv, mut cli) = tokio::io::duplex(256);
        cli.write_all(&encode_proxy_protocol_v2(None, None))
            .await
            .unwrap();
        let (peer, _) = accept_proxy_protocol(Box::new(srv)).await.unwrap();
        assert_eq!(peer, None);

        // Invalid signature rejected
        let (srv, mut cli) = tokio::io::duplex(64);
        cli.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        assert!(accept_proxy_protocol(Box::new(srv)).await.is_err());
    }
}
