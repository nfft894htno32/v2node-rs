//! Inline fixtures for factory tests that intentionally bypass semantic validation.
//! Named routing references still go through the real configuration compiler.

use super::resolved::*;
use super::{
    ClientChain, ClientChainHop, ClientConfig, ClientProxyConfig, ConfigSelection,
    RuleActionConfig, RuleConfig, ServerProxyConfig,
};
use crate::option_util::{NoneOrSome, OneOrSome};
use serde::de::DeserializeOwned;

pub(crate) trait Inline: Sized {
    type Source: DeserializeOwned;
    fn inline(source: Self::Source) -> Self;
}

pub(crate) fn from_json<T: Inline>(value: serde_json::Value) -> Result<T, serde_json::Error> {
    serde_json::from_value(value).map(T::inline)
}

pub(crate) fn from_yaml<T: Inline>(value: &str) -> Result<T, serde_yaml::Error> {
    serde_yaml::from_str(value).map(T::inline)
}

fn one<T, U>(value: OneOrSome<T>, mut f: impl FnMut(T) -> U) -> OneOrSome<U> {
    match value {
        OneOrSome::One(value) => OneOrSome::One(f(value)),
        OneOrSome::Some(values) => OneOrSome::Some(values.into_iter().map(f).collect()),
    }
}

fn rules(value: NoneOrSome<ConfigSelection<RuleConfig>>) -> NoneOrSome<ResolvedRuleConfig> {
    value.map(|rule| ResolvedRuleConfig::inline(rule.unwrap_config()))
}

impl Inline for ResolvedClientConfig {
    type Source = ClientConfig;
    fn inline(source: ClientConfig) -> Self {
        super::lower::client(source, None)
    }
}

impl Inline for ResolvedClientProxyConfig {
    type Source = ClientProxyConfig;
    fn inline(protocol: Self::Source) -> Self {
        ResolvedClientConfig::inline(ClientConfig {
            protocol,
            ..ClientConfig::default()
        })
        .protocol
    }
}

impl Inline for ResolvedClientChain {
    type Source = ClientChain;
    fn inline(source: ClientChain) -> Self {
        Self {
            hops: one(source.hops, ResolvedClientHop::inline),
        }
    }
}

impl Inline for ResolvedClientHop {
    type Source = ClientChainHop;
    fn inline(source: ClientChainHop) -> Self {
        fn client(selection: ConfigSelection<ClientConfig>) -> ResolvedClientConfig {
            ResolvedClientConfig::inline(selection.unwrap_config())
        }
        match source {
            ClientChainHop::Single(selection) => Self::Single(client(selection)),
            ClientChainHop::Pool(pool) => super::composition::pool_choice(
                pool.into_vec()
                    .into_iter()
                    .map(|selection| ResolvedClientChain {
                        hops: OneOrSome::One(Self::Single(client(selection))),
                    })
                    .collect(),
            ),
        }
    }
}

impl Inline for ResolvedRuleConfig {
    type Source = RuleConfig;
    fn inline(source: RuleConfig) -> Self {
        Self {
            criteria: source.criteria,
            action: match source.action {
                RuleActionConfig::Block => ResolvedRuleActionConfig::Block,
                RuleActionConfig::Allow {
                    override_address,
                    client_chains,
                } => ResolvedRuleActionConfig::Allow {
                    override_address,
                    client_chains: client_chains.map(ResolvedClientChain::inline),
                },
            },
        }
    }
}

impl Inline for ResolvedDnsConfig {
    type Source = super::DnsConfig;
    fn inline(source: Self::Source) -> Self {
        Self {
            group: source.resolved_group().map(str::to_owned),
        }
    }
}

impl Inline for ResolvedServerProxyConfig {
    type Source = ServerProxyConfig;
    fn inline(source: Self::Source) -> Self {
        match source {
            ServerProxyConfig::Xhttp(config) => {
                Self::Xhttp(ResolvedXhttpServerConfig::inline(config))
            }
            ServerProxyConfig::Tls {
                tls_targets,
                default_tls_target,
                shadowtls_targets,
                reality_targets,
                tls_buffer_size,
            } => Self::Tls {
                tls_targets: tls_targets
                    .into_iter()
                    .map(|(name, config)| (name, ResolvedTlsServerConfig::inline(config)))
                    .collect(),
                default_tls_target: default_tls_target
                    .map(|config| Box::new(ResolvedTlsServerConfig::inline(*config))),
                shadowtls_targets: shadowtls_targets
                    .into_iter()
                    .map(|(name, config)| (name, ResolvedShadowTlsServerConfig::inline(config)))
                    .collect(),
                reality_targets: reality_targets
                    .into_iter()
                    .map(|(name, config)| (name, ResolvedRealityServerConfig::inline(config)))
                    .collect(),
                tls_buffer_size,
            },
            ServerProxyConfig::Websocket { targets } => Self::Websocket {
                targets: Box::new(one(*targets, ResolvedWebsocketServerConfig::inline)),
            },
            ServerProxyConfig::TcpHttpObfs {
                paths,
                host,
                response_headers,
                protocol,
            } => Self::TcpHttpObfs {
                paths,
                host,
                response_headers,
                protocol: Box::new(Self::inline(*protocol)),
            },
            ServerProxyConfig::Http2 {
                path,
                hosts,
                headers,
                trusted_x_forwarded_for,
                protocol,
            } => Self::Http2 {
                path,
                hosts,
                headers,
                trusted_x_forwarded_for,
                protocol: Box::new(Self::inline(*protocol)),
            },
            ServerProxyConfig::Http { username, password } => Self::Http { username, password },
            ServerProxyConfig::Socks {
                username,
                password,
                udp_enabled,
            } => Self::Socks {
                username,
                password,
                udp_enabled,
            },
            ServerProxyConfig::Shadowsocks {
                config,
                udp_enabled,
            } => Self::Shadowsocks {
                config,
                udp_enabled,
            },
            ServerProxyConfig::Vless {
                user_id,
                decryption,
                _invalid_encryption,
                vision,
                encryption_limits,
                udp_enabled,
                fallback,
            } => Self::Vless {
                user_id,
                decryption,
                _invalid_encryption,
                vision,
                encryption_limits,
                udp_enabled,
                fallback,
            },
            ServerProxyConfig::Trojan {
                password,
                shadowsocks,
            } => Self::Trojan {
                password,
                shadowsocks,
            },
            ServerProxyConfig::Vmess {
                cipher,
                user_id,
                udp_enabled,
            } => Self::Vmess {
                cipher,
                user_id,
                udp_enabled,
            },
            ServerProxyConfig::Anytls {
                users,
                padding_scheme,
                udp_enabled,
                fallback,
            } => Self::Anytls {
                users,
                padding_scheme,
                udp_enabled,
                fallback,
            },
            ServerProxyConfig::PortForward { targets } => Self::PortForward { targets },
            ServerProxyConfig::Hysteria2 {
                password,
                udp_enabled,
                up_mbps,
                down_mbps,
                ignore_client_bandwidth,
            } => Self::Hysteria2 {
                password,
                udp_enabled,
                up_mbps,
                down_mbps,
                ignore_client_bandwidth,
            },
            ServerProxyConfig::TuicV5 {
                uuid,
                password,
                zero_rtt_handshake,
                congestion_control,
            } => Self::TuicV5 {
                uuid,
                password,
                zero_rtt_handshake,
                congestion_control,
            },
            ServerProxyConfig::Mixed {
                username,
                password,
                udp_enabled,
            } => Self::Mixed {
                username,
                password,
                udp_enabled,
            },
            ServerProxyConfig::Naiveproxy {
                users,
                padding,
                fallback,
                udp_enabled,
            } => Self::Naiveproxy {
                users,
                padding,
                fallback,
                udp_enabled,
            },
        }
    }
}

impl Inline for ResolvedServerConfig {
    type Source = super::ServerConfig;
    fn inline(source: Self::Source) -> Self {
        Self {
            name: source.name,
            sniff: source.sniff,
            route_only: source.route_only,
            bind_location: source.bind_location,
            protocol: ResolvedServerProxyConfig::inline(source.protocol),
            transport: source.transport,
            tcp_settings: source.tcp_settings,
            quic_settings: source.quic_settings,
            rules: rules(source.rules),
            dns: source.dns.map(ResolvedDnsConfig::inline),
        }
    }
}

impl Inline for ResolvedTlsServerConfig {
    type Source = super::TlsServerConfig;
    fn inline(source: Self::Source) -> Self {
        Self {
            certificate_source: source.certificate_source,
            certificate_binding: source.certificate_binding,
            key_exchange_groups: source.key_exchange_groups,
            cert: source.cert,
            key: source.key,
            alpn_protocols: source.alpn_protocols,
            client_ca_certs: source.client_ca_certs,
            client_fingerprints: source.client_fingerprints,
            vision: source.vision,
            protocol: ResolvedServerProxyConfig::inline(source.protocol),
            ech_key: source.ech_key,
            ech_config: source.ech_config,
            override_rules: rules(source.override_rules),
        }
    }
}

impl Inline for ResolvedWebsocketServerConfig {
    type Source = super::WebsocketServerConfig;
    fn inline(source: Self::Source) -> Self {
        Self {
            matching_path: source.matching_path,
            matching_host: source.matching_host,
            matching_headers: source.matching_headers,
            trusted_x_forwarded_for: source.trusted_x_forwarded_for,
            max_early_data: source.max_early_data,
            early_data_header_name: source.early_data_header_name,
            protocol: ResolvedServerProxyConfig::inline(source.protocol),
            ping_type: source.ping_type,
            mode: source.mode,
            override_rules: rules(source.override_rules),
        }
    }
}

impl Inline for ResolvedShadowTlsServerConfig {
    type Source = super::ShadowTlsServerConfig;
    fn inline(source: Self::Source) -> Self {
        Self {
            password: source.password,
            handshake: match source.handshake {
                super::ShadowTlsServerHandshakeConfig::Local(local) => {
                    ResolvedShadowTlsServerHandshakeConfig::Local(local)
                }
                super::ShadowTlsServerHandshakeConfig::Remote(remote) => {
                    ResolvedShadowTlsServerHandshakeConfig::Remote(
                        ResolvedShadowTlsRemoteHandshake {
                            address: remote.address,
                            client_chain: one(remote.client_chain, ResolvedClientHop::inline),
                        },
                    )
                }
            },
            protocol: ResolvedServerProxyConfig::inline(source.protocol),
            override_rules: rules(source.override_rules),
        }
    }
}

impl Inline for ResolvedRealityServerConfig {
    type Source = super::RealityServerConfig;
    fn inline(source: Self::Source) -> Self {
        Self {
            mldsa65_seed: source.mldsa65_seed,
            private_key: source.private_key,
            short_ids: source.short_ids,
            dest: source.dest,
            xver: source.xver,
            max_time_diff: source.max_time_diff,
            min_client_version: source.min_client_version,
            max_client_version: source.max_client_version,
            cipher_suites: source.cipher_suites,
            vision: source.vision,
            protocol: ResolvedServerProxyConfig::inline(source.protocol),
            dest_client_chain: source.dest_client_chain.map(ResolvedClientHop::inline),
            override_rules: rules(source.override_rules),
        }
    }
}

impl Inline for ResolvedXhttpClientConfig {
    type Source = super::xhttp::XhttpClientConfig;
    fn inline(source: Self::Source) -> Self {
        Self {
            path: source.path,
            host: source.host,
            mode: source.mode,
            http_version: source.http_version,
            x_padding_bytes: source.x_padding_bytes,
            sc_max_each_post_bytes: source.sc_max_each_post_bytes,
            sc_min_posts_interval_ms: source.sc_min_posts_interval_ms,
            no_grpc_header: source.no_grpc_header,
            download_idle_timeout_secs: source.download_idle_timeout_secs,
            packet_pipeline_depth: source.packet_pipeline_depth,
            headers: source.headers,
            limits: source.limits,
            pool: source.pool,
            protocol: Box::new(ResolvedClientProxyConfig::inline(*source.protocol)),
        }
    }
}

impl Inline for ResolvedXhttpServerConfig {
    type Source = super::xhttp::XhttpServerConfig;
    fn inline(source: Self::Source) -> Self {
        Self {
            path: source.path,
            host: source.host,
            matching_headers: source.matching_headers,
            mode: source.mode,
            http_version: source.http_version,
            x_padding_bytes: source.x_padding_bytes,
            x_padding_obfs_mode: source.x_padding_obfs_mode,
            x_padding_placement: source.x_padding_placement,
            x_padding_key: source.x_padding_key,
            x_padding_header: source.x_padding_header,
            x_padding_method: source.x_padding_method,
            sc_max_each_post_bytes: source.sc_max_each_post_bytes,
            sc_max_buffered_posts: source.sc_max_buffered_posts,
            sc_min_posts_interval_ms: source.sc_min_posts_interval_ms,
            sc_stream_up_server_secs: source.sc_stream_up_server_secs,
            server_max_header_bytes: source.server_max_header_bytes,
            no_sse_header: source.no_sse_header,
            no_grpc_header: source.no_grpc_header,
            headers: source.headers,
            xmux: source.xmux,
            download_settings: source.download_settings,
            trusted_x_forwarded_for: source.trusted_x_forwarded_for,
            limits: source.limits,
            protocol: Box::new(ResolvedServerProxyConfig::inline(*source.protocol)),
        }
    }
}

impl Inline for ResolvedConfig {
    type Source = super::Config;
    fn inline(source: Self::Source) -> Self {
        match source {
            super::Config::Server(server) => Self::Server(ResolvedServerConfig::inline(server)),
            _ => panic!("inline runtime fixture requires a listener"),
        }
    }
}
impl Inline for Vec<ResolvedConfig> {
    type Source = Vec<super::Config>;
    fn inline(source: Self::Source) -> Self {
        source.into_iter().map(ResolvedConfig::inline).collect()
    }
}
impl Inline for Vec<ResolvedRuleConfig> {
    type Source = Vec<RuleConfig>;
    fn inline(source: Self::Source) -> Self {
        source.into_iter().map(ResolvedRuleConfig::inline).collect()
    }
}

pub(crate) fn client(source: ClientConfig) -> ResolvedClientConfig {
    ResolvedClientConfig::inline(source)
}
pub(crate) fn chain(source: ClientChain) -> ResolvedClientChain {
    ResolvedClientChain::inline(source)
}

impl Inline for NoneOrSome<ResolvedRuleConfig> {
    type Source = NoneOrSome<RuleConfig>;
    fn inline(source: Self::Source) -> Self {
        source.map(ResolvedRuleConfig::inline)
    }
}
