# v2node-rs

v2node-rs is a lightweight, high-compatibility proxy node backend written in Rust for `wyx2685/v2board` (XiaoBoard), Xboard, and V2Board panels. It builds on a pruned fork of [tunnix-node](https://github.com/huzgnm/tunnix-node) / [shoes](https://github.com/cfal/shoes) with no Go runtime and no garbage collector.

## Supported panels

| Panel | Mode | Notes |
|---|---|---|
| [XiaoBoard](https://github.com/wyx2685/v2board) (`wyx2685/v2board`) | pull | `/api/v2/server/config`, UniProxy user/push/alive/alivelist |
| [Xboard](https://github.com/cedar2025/Xboard) | pull | Device limit, online IPs, node load status |
| [V2Board](https://github.com/v2board/v2board) 1.7.x | pull | VMess, Trojan, Shadowsocks |

## Protocols and transports

- **Inbounds**: VLESS (TLS, REALITY, Vision, ML-KEM-768), VMess (AEAD), Trojan, Shadowsocks (AEAD & SS-2022), Hysteria2 (QUIC + Salamander), TUIC v5, AnyTLS.
- **Transports**: TCP/RAW, WebSocket, gRPC, HTTPUpgrade, HTTP/2, XHTTP (SplitHTTP).
- **Outbounds**: Direct, Block, SOCKS5, HTTP, Shadowsocks, VLESS.

## Quick start

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/nfft894htno32/v2node-rs/main/scripts/install.sh) \
    --panel xiaoboard \
    --api-host 'https://panel.example.com' \
    --node-id 1 \
    --api-key 'YOUR_TOKEN'
```

Existing `v2node` configuration files can be validated directly before cutover:

```bash
tunnix-node check -c /etc/v2node/config.json
```

## Building from source

Requires Rust 1.99.1 or newer:

```bash
# Native release build
cargo build --release --locked -p tunnix-node

# Static Linux musl build via Docker
docker build -f docker/Dockerfile.source -t v2node-rs .
```

## License

Licensed under the MIT License. See [LICENSE](LICENSE), [crates/core/LICENSE](crates/core/LICENSE), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
