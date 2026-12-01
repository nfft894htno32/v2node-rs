use std::net::{SocketAddrV4, SocketAddrV6};

const V2_SIGNATURE: [u8; 12] = [
    0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ProxyV2Cmd {
    Local = 0x20,
    Proxy = 0x21,
}

/// Encodes HAProxy PROXY protocol v1 TCP4 header (`<= 107` bytes).
pub fn encode_v1_tcp4(src: SocketAddrV4, dst: SocketAddrV4) -> Vec<u8> {
    let hdr = format!(
        "PROXY TCP4 {} {} {} {}\r\n",
        src.ip(),
        dst.ip(),
        src.port(),
        dst.port()
    );
    debug_assert!(hdr.len() <= 107);
    hdr.into_bytes()
}

/// Encodes HAProxy PROXY protocol v1 TCP6 header (`<= 107` bytes).
pub fn encode_v1_tcp6(src: SocketAddrV6, dst: SocketAddrV6) -> Vec<u8> {
    let hdr = format!(
        "PROXY TCP6 {} {} {} {}\r\n",
        src.ip(),
        dst.ip(),
        src.port(),
        dst.port()
    );
    debug_assert!(hdr.len() <= 107);
    hdr.into_bytes()
}

/// Encodes HAProxy PROXY protocol v1 UNKNOWN header.
pub fn encode_v1_unknown() -> Vec<u8> {
    b"PROXY UNKNOWN\r\n".to_vec()
}

/// Encodes HAProxy PROXY protocol v2 binary TCP4 header (`fam_proto = 0x11`).
pub fn encode_v2_tcp4(
    cmd: ProxyV2Cmd,
    src: SocketAddrV4,
    dst: SocketAddrV4,
    tlvs: &[u8],
) -> Vec<u8> {
    let addr_len = 12usize + tlvs.len();
    let mut out = Vec::with_capacity(16 + addr_len);
    out.extend_from_slice(&V2_SIGNATURE);
    out.push(cmd as u8);
    out.push(0x11); // AF_INET + STREAM
    out.extend_from_slice(&(addr_len as u16).to_be_bytes());
    out.extend_from_slice(&src.ip().octets());
    out.extend_from_slice(&dst.ip().octets());
    out.extend_from_slice(&src.port().to_be_bytes());
    out.extend_from_slice(&dst.port().to_be_bytes());
    out.extend_from_slice(tlvs);
    out
}

/// Encodes HAProxy PROXY protocol v2 binary TCP6 header (`fam_proto = 0x21`).
pub fn encode_v2_tcp6(
    cmd: ProxyV2Cmd,
    src: SocketAddrV6,
    dst: SocketAddrV6,
    tlvs: &[u8],
) -> Vec<u8> {
    let addr_len = 36usize + tlvs.len();
    let mut out = Vec::with_capacity(16 + addr_len);
    out.extend_from_slice(&V2_SIGNATURE);
    out.push(cmd as u8);
    out.push(0x21); // AF_INET6 + STREAM
    out.extend_from_slice(&(addr_len as u16).to_be_bytes());
    out.extend_from_slice(&src.ip().octets());
    out.extend_from_slice(&dst.ip().octets());
    out.extend_from_slice(&src.port().to_be_bytes());
    out.extend_from_slice(&dst.port().to_be_bytes());
    out.extend_from_slice(tlvs);
    out
}

/// Encodes HAProxy PROXY protocol v2 LOCAL healthcheck header (`cmd = 0x20, fam = 0x00, len = 0`).
pub fn encode_v2_local() -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&V2_SIGNATURE);
    out.push(ProxyV2Cmd::Local as u8);
    out.push(0x00); // AF_UNSPEC
    out.extend_from_slice(&0u16.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn proxy_v1_tcp4_tcp6_unknown_format_and_length_bounds() {
        let src4 = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 42), 54321);
        let dst4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 443);
        let v1_4 = encode_v1_tcp4(src4, dst4);
        assert_eq!(
            std::str::from_utf8(&v1_4).unwrap(),
            "PROXY TCP4 198.51.100.42 203.0.113.10 54321 443\r\n"
        );
        assert!(v1_4.len() <= 107);

        let src6 = SocketAddrV6::new(
            "2001:db8:85a3::8a2e:370:7334".parse::<Ipv6Addr>().unwrap(),
            12345,
            0,
            0,
        );
        let dst6 = SocketAddrV6::new(
            "2001:db8:85a3::1".parse::<Ipv6Addr>().unwrap(),
            8443,
            0,
            0,
        );
        let v1_6 = encode_v1_tcp6(src6, dst6);
        assert!(v1_6.starts_with(b"PROXY TCP6 "));
        assert!(v1_6.ends_with(b"\r\n"));
        assert!(v1_6.len() <= 107);

        let unk = encode_v1_unknown();
        assert_eq!(unk, b"PROXY UNKNOWN\r\n");
    }

    #[test]
    fn proxy_v2_binary_signature_commands_and_tlvs() {
        let src4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 5), 40000);
        let dst4 = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 8080);
        let tlv = [0x20u8, 0x00, 0x05, 0x01, 0, 0, 0, 0];
        let pkt4 = encode_v2_tcp4(ProxyV2Cmd::Proxy, src4, dst4, &tlv);
        assert_eq!(&pkt4[..12], &V2_SIGNATURE);
        assert_eq!(pkt4[12], 0x21);
        assert_eq!(pkt4[13], 0x11);
        assert_eq!(u16::from_be_bytes([pkt4[14], pkt4[15]]), 12 + 8);
        assert_eq!(&pkt4[16..20], &[192, 0, 2, 5]);
        assert_eq!(&pkt4[20..24], &[127, 0, 0, 1]);
        assert_eq!(u16::from_be_bytes([pkt4[24], pkt4[25]]), 40000);
        assert_eq!(u16::from_be_bytes([pkt4[26], pkt4[27]]), 8080);
        assert_eq!(&pkt4[28..], &tlv);

        let src6 = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 1111, 0, 0);
        let dst6 = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 2222, 0, 0);
        let pkt6 = encode_v2_tcp6(ProxyV2Cmd::Proxy, src6, dst6, &[]);
        assert_eq!(pkt6[12], 0x21);
        assert_eq!(pkt6[13], 0x21);
        assert_eq!(u16::from_be_bytes([pkt6[14], pkt6[15]]), 36);
        assert_eq!(pkt6.len(), 16 + 36);

        let local = encode_v2_local();
        assert_eq!(&local[..12], &V2_SIGNATURE);
        assert_eq!(local[12], 0x20);
        assert_eq!(local[13], 0x00);
        assert_eq!(u16::from_be_bytes([local[14], local[15]]), 0);
        assert_eq!(local.len(), 16);
    }
}
