//! Structural lowering after source settings validation.

use super::resolved::*;
use super::{ClientConfig, ClientProxyConfig};

pub(super) fn client(
    source: ClientConfig,
    _carrier: Option<ResolvedClientChain>,
) -> ResolvedClientConfig {
    ResolvedClientConfig {
        name: source.name,
        control: source.control,
        bind_interface: source.bind_interface,
        bind_address: source.bind_address,
        address: source.address,
        protocol: client_protocol(source.protocol),
        transport: source.transport,
        tcp_settings: source.tcp_settings,
        quic_settings: source.quic_settings,
    }
}

fn client_protocol(source: ClientProxyConfig) -> ResolvedClientProxyConfig {
    match source {
        ClientProxyConfig::Direct => ResolvedClientProxyConfig::Direct,
        ClientProxyConfig::Http {
            username,
            password,
            resolve_hostname,
            http_version,
        } => ResolvedClientProxyConfig::Http {
            username,
            password,
            resolve_hostname,
            http_version,
        },
        ClientProxyConfig::Socks { username, password } => {
            ResolvedClientProxyConfig::Socks { username, password }
        }
        ClientProxyConfig::Shadowsocks {
            config,
            udp_enabled,
        } => ResolvedClientProxyConfig::Shadowsocks {
            config,
            udp_enabled,
        },
        ClientProxyConfig::Vless {
            user_id,
            encryption,
            _invalid_decryption,
            vision,
            udp_enabled,
            h2mux,
        } => ResolvedClientProxyConfig::Vless {
            user_id,
            encryption,
            _invalid_decryption,
            vision,
            udp_enabled,
            h2mux,
        },
        ClientProxyConfig::Trojan {
            password,
            udp_enabled,
        } => ResolvedClientProxyConfig::Trojan {
            password,
            udp_enabled,
        },
        ClientProxyConfig::Vmess {
            user_id,
            cipher,
            udp_enabled,
        } => ResolvedClientProxyConfig::Vmess {
            user_id,
            cipher,
            udp_enabled,
        },
        ClientProxyConfig::Reality {
            mldsa65_verify,
            public_key,
            short_id,
            sni_hostname,
            cipher_suites,
            vision,
            protocol,
        } => ResolvedClientProxyConfig::Reality {
            mldsa65_verify,
            public_key,
            short_id,
            sni_hostname,
            cipher_suites,
            vision,
            protocol: Box::new(client_protocol(*protocol)),
        },
        ClientProxyConfig::Tls(config) => ResolvedClientProxyConfig::Tls(ResolvedTlsClientConfig {
            key_exchange_groups: config.key_exchange_groups,
            verify: config.verify,
            server_fingerprints: config.server_fingerprints,
            sni_hostname: config.sni_hostname,
            alpn_protocols: config.alpn_protocols,
            tls_buffer_size: config.tls_buffer_size,
            key: config.key,
            cert: config.cert,
            vision: config.vision,
            protocol: Box::new(client_protocol(*config.protocol)),
        }),
        ClientProxyConfig::Websocket(config) => {
            ResolvedClientProxyConfig::Websocket(ResolvedWebsocketClientConfig {
                matching_path: config.matching_path,
                matching_headers: config.matching_headers,
                max_early_data: config.max_early_data,
                early_data_header_name: config.early_data_header_name,
                ping_type: config.ping_type,
                mode: config.mode,
                protocol: Box::new(client_protocol(*config.protocol)),
            })
        }
        ClientProxyConfig::Xhttp(config) => {
            ResolvedClientProxyConfig::Xhttp(ResolvedXhttpClientConfig {
                path: config.path,
                host: config.host,
                mode: config.mode,
                http_version: config.http_version,
                x_padding_bytes: config.x_padding_bytes,
                sc_max_each_post_bytes: config.sc_max_each_post_bytes,
                sc_min_posts_interval_ms: config.sc_min_posts_interval_ms,
                no_grpc_header: config.no_grpc_header,
                download_idle_timeout_secs: config.download_idle_timeout_secs,
                packet_pipeline_depth: config.packet_pipeline_depth,
                headers: config.headers,
                limits: config.limits,
                pool: config.pool,
                protocol: Box::new(client_protocol(*config.protocol)),
            })
        }
    }
}
