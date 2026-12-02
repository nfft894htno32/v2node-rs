//! Factory functions for creating TCP client handlers from config.

use std::sync::Arc;

use log::debug;

use crate::address::NetLocation;
use crate::client_proxy_selector::{ClientProxySelector, ConnectAction, ConnectRule};
use crate::config::{
    ResolvedClientProxyConfig, ResolvedRuleActionConfig, ResolvedRuleConfig,
    ResolvedTlsClientConfig, ResolvedWebsocketClientConfig, ShadowsocksConfig,
};
use crate::h2mux::H2MuxClientHandler;
use crate::http_handler::HttpTcpClientHandler;
use crate::reality::RealityClientHandler;
use crate::resolver::Resolver;
use crate::rustls_config_util::try_create_client_config;
use crate::shadowsocks::ShadowsocksTcpHandler;
use crate::socks_handler::SocksTcpClientHandler;
use crate::tcp::chain_builder::try_build_client_chain_group;
use crate::tcp::tcp_handler::TcpClientHandler;
use crate::tls_client_handler::TlsClientHandler;
use crate::trojan_handler::TrojanTcpClientHandler;
use crate::uuid_util::parse_uuid;
use crate::vless::vless_client_handler::VlessTcpClientHandler;
use crate::vmess::VmessTcpClientHandler;
use crate::websocket::WebsocketTcpClientHandler;

fn create_auth_credentials(
    username: Option<String>,
    password: Option<String>,
) -> Option<(String, String)> {
    match (&username, &password) {
        (None, None) => None,
        _ => Some((username.unwrap_or_default(), password.unwrap_or_default())),
    }
}

pub fn create_tcp_client_handler(
    client_proxy_config: ResolvedClientProxyConfig,
    hop_location: &NetLocation,
    resolver: Arc<dyn Resolver>,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    let default_sni_hostname = hop_location.address().hostname().map(str::to_owned);
    create_with_hop_context(
        client_proxy_config,
        hop_location,
        default_sni_hostname,
        resolver,
    )
}

pub(crate) fn tls_verification_name(
    sni: Option<String>,
    hop: &NetLocation,
) -> std::io::Result<rustls::pki_types::ServerName<'static>> {
    let identity = sni.unwrap_or_else(|| hop.address().to_string());
    rustls::pki_types::ServerName::try_from(identity).map_err(std::io::Error::other)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn create_reality_wrapper(
    public_key: &str,
    mldsa65_verify: Option<&str>,
    short_id: &str,
    sni_hostname: Option<String>,
    cipher_suites: Vec<crate::reality::CipherSuite>,
    default_sni_hostname: Option<String>,
    _hop_location: &NetLocation,
    inner_handler: Box<dyn TcpClientHandler>,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    let public_key_bytes =
        crate::reality::decode_public_key(public_key).map_err(std::io::Error::other)?;
    let mldsa65_verify = mldsa65_verify
        .map(crate::reality::decode_mldsa65_verify)
        .transpose()?;
    let short_id_bytes =
        crate::reality::decode_short_id(short_id).map_err(std::io::Error::other)?;
    let Some(sni_hostname) = sni_hostname.or(default_sni_hostname) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "REALITY client requires sni_hostname",
        ));
    };
    let server_name = crate::reality::parse_server_name(&sni_hostname)?;
    Ok(Box::new(
        RealityClientHandler::new(
            public_key_bytes,
            short_id_bytes,
            server_name,
            cipher_suites,
            inner_handler,
        )
        .with_mldsa65_verify(mldsa65_verify),
    ))
}

pub(crate) fn create_with_hop_context(
    client_proxy_config: ResolvedClientProxyConfig,
    hop_location: &NetLocation,
    default_sni_hostname: Option<String>,
    resolver: Arc<dyn Resolver>,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    Ok(match client_proxy_config {
        ResolvedClientProxyConfig::Xhttp(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "XHTTP requires a connector-level carrier dialer",
            ));
        }
        ResolvedClientProxyConfig::Direct => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "direct cannot be used as an inner proxy protocol",
            ));
        }
        ResolvedClientProxyConfig::Http {
            username,
            password,
            resolve_hostname,
            http_version,
        } => {
            let http_resolver = if resolve_hostname {
                Some(resolver.clone())
            } else {
                None
            };
            Box::new(HttpTcpClientHandler::new(
                create_auth_credentials(username, password),
                http_resolver,
                http_version,
            ))
        }
        ResolvedClientProxyConfig::Socks { username, password } => Box::new(
            SocksTcpClientHandler::new(create_auth_credentials(username, password)),
        ),
        ResolvedClientProxyConfig::Shadowsocks {
            config,
            udp_enabled,
        } => match config {
            ShadowsocksConfig::Legacy { cipher, password } => Box::new(
                ShadowsocksTcpHandler::new_client(cipher, &password, udp_enabled),
            ),
            ShadowsocksConfig::Aead2022 {
                cipher,
                key_bytes,
                identity_keys,
            } => Box::new(ShadowsocksTcpHandler::new_aead2022_client(
                cipher,
                &key_bytes,
                identity_keys,
                udp_enabled,
            )),
        },
        ResolvedClientProxyConfig::Vless {
            user_id,
            udp_enabled,
            h2mux,
            encryption,
            vision,
            ..
        } => {
            if vision && h2mux.is_some() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Native VLESS Vision does not support H2MUX",
                ));
            }
            let encryption = if encryption.is_disabled() {
                None
            } else {
                Some(crate::vless::encryption::ClientEncryption::new(
                    encryption.as_str(),
                )?)
            };
            let handler: Box<dyn TcpClientHandler> = Box::new(VlessTcpClientHandler::new(
                &user_id,
                udp_enabled,
                encryption,
                vision,
            )?);
            if let Some(h2mux_config) = h2mux {
                Box::new(H2MuxClientHandler::new(
                    Arc::from(handler),
                    h2mux_config.to_options(),
                ))
            } else {
                handler
            }
        }
        ResolvedClientProxyConfig::Trojan {
            password,
            udp_enabled,
        } => Box::new(TrojanTcpClientHandler::new(&password, udp_enabled)),
        ResolvedClientProxyConfig::Vmess {
            user_id,
            cipher,
            udp_enabled,
        } => Box::new(VmessTcpClientHandler::new(&cipher, &user_id, udp_enabled)?),
        ResolvedClientProxyConfig::Tls(tls_client_config) => {
            let ResolvedTlsClientConfig {
                key_exchange_groups,
                verify,
                server_fingerprints,
                sni_hostname,
                alpn_protocols,
                tls_buffer_size,
                protocol,
                key,
                cert,
                vision,
            } = tls_client_config;
            key_exchange_groups.validate_vision(vision)?;
            crate::config::validate_resolved_client_vision_protocol(vision, &protocol, "TLS")?;

            let sni_hostname = if sni_hostname.is_unspecified() {
                if let Some(ref hostname) = default_sni_hostname {
                    debug!(
                        "Using default sni hostname for TLS client connection: {}",
                        hostname
                    );
                }
                default_sni_hostname
            } else {
                sni_hostname.into_option()
            };

            let key_and_cert_bytes = key.zip(cert).map(|(key, cert)| {
                // Certificates are already embedded as PEM data during config validation
                let cert_bytes = cert.as_bytes().to_vec();
                let key_bytes = key.as_bytes().to_vec();

                (key_bytes, cert_bytes)
            });

            let client_config = Arc::new(try_create_client_config(
                verify,
                server_fingerprints.into_vec(),
                alpn_protocols.into_vec(),
                sni_hostname.is_some(),
                key_and_cert_bytes,
                false, // tls13_only
                &key_exchange_groups,
            )?);

            let server_name = tls_verification_name(sni_hostname, hop_location)?;

            if vision {
                let ResolvedClientProxyConfig::Vless {
                    user_id,
                    udp_enabled,
                    ..
                } = protocol.as_ref()
                else {
                    // Validated when loading config
                    unreachable!();
                };
                let user_id_bytes = parse_uuid(user_id)
                    .expect("Invalid user_id UUID")
                    .into_boxed_slice();
                Box::new(TlsClientHandler::new_vision_vless(
                    client_config,
                    tls_buffer_size,
                    server_name,
                    user_id_bytes,
                    *udp_enabled,
                ))
            } else {
                let handler =
                    create_with_hop_context(*protocol, hop_location, None, resolver.clone())?;

                Box::new(TlsClientHandler::new(
                    client_config,
                    tls_buffer_size,
                    server_name,
                    handler,
                ))
            }
        }
        ResolvedClientProxyConfig::Reality {
            public_key,
            mldsa65_verify,
            short_id,
            sni_hostname,
            cipher_suites,
            vision,
            protocol,
        } => {
            crate::config::validate_resolved_client_vision_protocol(vision, &protocol, "REALITY")?;
            let public_key_bytes =
                crate::reality::decode_public_key(&public_key).map_err(std::io::Error::other)?;
            let mldsa65_verify = mldsa65_verify
                .as_deref()
                .map(crate::reality::decode_mldsa65_verify)
                .transpose()?;
            let short_id_bytes =
                crate::reality::decode_short_id(&short_id).map_err(std::io::Error::other)?;
            let Some(sni_hostname) = sni_hostname.or(default_sni_hostname) else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "REALITY client requires sni_hostname",
                ));
            };
            let server_name = crate::reality::parse_server_name(&sni_hostname)?;

            let cipher_suites = cipher_suites.into_vec();

            if vision {
                let ResolvedClientProxyConfig::Vless {
                    user_id,
                    udp_enabled,
                    ..
                } = protocol.as_ref()
                else {
                    unreachable!("Vision requires VLESS (should be validated during config load)")
                };
                let user_id_bytes = parse_uuid(user_id)
                    .expect("Invalid user_id UUID")
                    .into_boxed_slice();
                Box::new(
                    RealityClientHandler::new_vision_vless(
                        public_key_bytes,
                        short_id_bytes,
                        server_name,
                        cipher_suites,
                        user_id_bytes,
                        *udp_enabled,
                    )
                    .with_mldsa65_verify(mldsa65_verify),
                )
            } else {
                let inner_handler =
                    create_with_hop_context(*protocol, hop_location, None, resolver.clone())?;
                Box::new(
                    RealityClientHandler::new(
                        public_key_bytes,
                        short_id_bytes,
                        server_name,
                        cipher_suites,
                        inner_handler,
                    )
                    .with_mldsa65_verify(mldsa65_verify),
                )
            }
        }
        ResolvedClientProxyConfig::Websocket(websocket_client_config) => {
            let authority = crate::http2::client::format_authority(hop_location);
            let ResolvedWebsocketClientConfig {
                matching_path,
                matching_headers,
                max_early_data,
                early_data_header_name,
                ping_type,
                mode,
                protocol,
            } = websocket_client_config;

            let handler = create_with_hop_context(*protocol, hop_location, None, resolver.clone())?;

            if mode == crate::config::WebsocketMode::Grpc {
                let effective_authority = matching_headers
                    .as_ref()
                    .and_then(|headers| {
                        headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                            .map(|(_, v)| v.clone())
                    })
                    .unwrap_or(authority);
                return Ok(Box::new(crate::tunnix::grpc::GrpcClientHandler::new(
                    effective_authority,
                    matching_path,
                    handler,
                )));
            }

            crate::websocket::validate_early_data(
                matching_path.as_deref(),
                matching_headers.as_ref(),
                max_early_data,
                early_data_header_name.as_deref(),
                false,
            )?;

            Box::new(
                WebsocketTcpClientHandler::new(
                    authority,
                    matching_path,
                    matching_headers.map(|h| h.into_iter().collect()),
                    ping_type,
                    handler,
                )
                .with_mode(mode)
                .with_early_data(max_early_data, early_data_header_name.as_deref()),
            )
        }
    })
}

pub fn create_tcp_client_proxy_selector(
    rules: Vec<ResolvedRuleConfig>,
    resolver: Arc<dyn Resolver>,
) -> std::io::Result<ClientProxySelector> {
    let rules = rules
        .into_iter()
        .map(|rule_config| {
            let ResolvedRuleConfig {
                criteria, action, ..
            } = rule_config;
            let connect_action = match action {
                ResolvedRuleActionConfig::Allow {
                    override_address,
                    client_chains,
                } => {
                    let chain_group =
                        try_build_client_chain_group(client_chains, resolver.clone())?
                            .with_description(criteria.description.clone());
                    ConnectAction::new_allow(override_address, chain_group)
                }
                ResolvedRuleActionConfig::Block => ConnectAction::new_block(),
            };
            Ok(ConnectRule::compiled(
                criteria.compiled.ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "routing predicates must be compiled during config preparation",
                    )
                })?,
                criteria.no_resolve,
                connect_action,
            )
            .with_overrides_dns_interception(criteria.overrides_dns_interception))
        })
        .collect::<std::io::Result<Vec<_>>>()?;
    ClientProxySelector::new(rules).with_fake_dns_context(resolver.fake_dns_context())
}

#[cfg(test)]
pub(crate) fn create_test_selector(
    mut rules: Vec<ResolvedRuleConfig>,
    resolver: Arc<dyn Resolver>,
) -> std::io::Result<ClientProxySelector> {
    for rule in &mut rules {
        rule.compile(&mut crate::rules::Compiler::default())?;
    }
    create_tcp_client_proxy_selector(rules, resolver)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_requires_precompiled_rules() {
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let mut rule = ResolvedRuleConfig::default();
        let error =
            create_tcp_client_proxy_selector(vec![rule.clone()], resolver.clone()).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            "routing predicates must be compiled during config preparation"
        );
        rule.compile(&mut crate::rules::Compiler::default())
            .unwrap();
        create_tcp_client_proxy_selector(vec![rule], resolver).unwrap();
    }
}
