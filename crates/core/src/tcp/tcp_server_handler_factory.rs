//! Factory functions for creating TCP server handlers from config.

use std::net::IpAddr;
use std::sync::Arc;

use rustc_hash::FxHashMap;

use crate::anytls::{AnyTlsServerHandler, PaddingFactory};
use crate::client_proxy_selector::{ClientProxySelector, LiveResolver, LiveSelector};
use crate::config::{ResolvedClientConfig, ResolvedClientHop};
use crate::config::{
    ResolvedRealityServerConfig, ResolvedRuleConfig, ResolvedServerProxyConfig,
    ResolvedShadowTlsServerConfig, ResolvedShadowTlsServerHandshakeConfig, ResolvedTlsServerConfig,
    ResolvedWebsocketServerConfig, ShadowsocksConfig,
};
use crate::http_handler::HttpTcpServerHandler;
use crate::mixed_handler::MixedTcpServerHandler;
use crate::naiveproxy::UserLookup;
use crate::option_util::{NoneOrSome, OneOrSome};
use crate::port_forward_handler::PortForwardServerHandler;
use crate::reality::RealityServerTarget;
use crate::resolver::Resolver;
use crate::rustls_config_util::try_create_server_config;
use crate::shadow_tls::{ShadowTlsServerTarget, ShadowTlsServerTargetHandshake};
use crate::shadowsocks::ShadowsocksTcpHandler;
use crate::socks_handler::SocksTcpServerHandler;
use crate::tcp::chain_builder::try_build_client_proxy_chain;
use crate::tcp::tcp_handler::TcpServerHandler;
use crate::tls_server_handler::NaiveConfig;
use crate::tls_server_handler::{
    InnerProtocol, TlsServerHandler, TlsServerTarget, VisionVlessConfig,
};
use crate::trojan_handler::TrojanTcpHandler;
use crate::vless::vless_server_handler::VlessTcpServerHandler;
use crate::vmess::VmessTcpServerHandler;
use crate::websocket::{WebsocketServerTarget, WebsocketTcpServerHandler};

use super::tcp_client_handler_factory::create_tcp_client_proxy_selector;

#[derive(Default)]
pub(crate) struct HandlerServices {
    xhttp: std::collections::HashMap<Vec<String>, crate::xhttp::XhttpServer>,
    vless: std::collections::HashMap<Vec<String>, Arc<crate::vless::encryption::ServerEncryption>>,
    selectors: std::collections::HashMap<Vec<String>, LiveSelector>,
    live_resolver: Option<LiveResolver>,
}

impl HandlerServices {
    pub(crate) fn new_live(resolver: Arc<dyn Resolver>) -> Self {
        Self {
            xhttp: std::collections::HashMap::new(),
            vless: std::collections::HashMap::new(),
            selectors: std::collections::HashMap::new(),
            live_resolver: Some(LiveResolver::new(resolver)),
        }
    }

    pub(crate) fn live_resolver(&self) -> Option<LiveResolver> {
        self.live_resolver.clone()
    }
}

pub(crate) struct StagedHandlerBuild {
    pub(crate) handler: Arc<dyn TcpServerHandler>,
    selector_updates: Vec<(LiveSelector, Arc<ClientProxySelector>)>,
    xhttp_updates: Vec<(
        crate::xhttp::XhttpServer,
        crate::config::xhttp::ResolvedXhttpServerConfig,
        Arc<dyn TcpServerHandler>,
        Arc<dyn Resolver>,
    )>,
    next_services: HandlerServices,
    next_resolver: Arc<dyn Resolver>,
}

impl StagedHandlerBuild {
    pub(crate) fn commit(self, services: &mut HandlerServices) -> Arc<dyn TcpServerHandler> {
        for (live, selector) in self.selector_updates {
            live.store(selector);
        }
        for (xhttp, config, inner, resolver) in self.xhttp_updates {
            let updated = xhttp.try_update(config, inner, resolver);
            debug_assert!(updated.is_ok());
        }
        if let Some(live_resolver) = &self.next_services.live_resolver {
            live_resolver.store(self.next_resolver);
        }
        *services = self.next_services;
        self.handler
    }
}

struct ServiceScope<'a> {
    previous: Option<&'a HandlerServices>,
    services: &'a mut HandlerServices,
    selector_updates: &'a mut Vec<(LiveSelector, Arc<ClientProxySelector>)>,
    xhttp_updates: &'a mut Vec<(
        crate::xhttp::XhttpServer,
        crate::config::xhttp::ResolvedXhttpServerConfig,
        Arc<dyn TcpServerHandler>,
        Arc<dyn Resolver>,
    )>,
    path: Vec<String>,
}

impl ServiceScope<'_> {
    fn child(&mut self, key: String) -> ServiceScope<'_> {
        let mut path = self.path.clone();
        path.push(key);
        ServiceScope {
            previous: self.previous,
            services: self.services,
            selector_updates: self.selector_updates,
            xhttp_updates: self.xhttp_updates,
            path,
        }
    }

    fn live_resolver(&self) -> Option<LiveResolver> {
        self.services.live_resolver.clone()
    }

    fn live_selector(&mut self, selector: &Arc<ClientProxySelector>) -> Option<LiveSelector> {
        if self.services.live_resolver.is_none() {
            return None;
        }
        if let Some(existing) = self.services.selectors.get(&self.path) {
            return Some(existing.clone());
        }
        let live = if let Some(prev) = self
            .previous
            .and_then(|previous| previous.selectors.get(&self.path))
        {
            self.selector_updates.push((prev.clone(), selector.clone()));
            prev.clone()
        } else {
            LiveSelector::new(selector.clone())
        };
        self.services.selectors.insert(self.path.clone(), live.clone());
        Some(live)
    }
}

fn create_auth_credentials(
    username: Option<String>,
    password: Option<String>,
) -> Option<(String, String)> {
    match (&username, &password) {
        (None, None) => None,
        _ => Some((username.unwrap_or_default(), password.unwrap_or_default())),
    }
}

fn create_override_selector(
    override_rules: NoneOrSome<ResolvedRuleConfig>,
    parent: &Arc<ClientProxySelector>,
    resolver: &Arc<dyn Resolver>,
) -> std::io::Result<Arc<ClientProxySelector>> {
    let rules = override_rules.into_vec();
    Ok(Arc::new(
        create_tcp_client_proxy_selector(rules, resolver.clone())?
            .inherit_inbound_policy(parent)?,
    ))
}

/// Create a TCP server handler from config.
///
/// # Arguments
/// * `server_proxy_config` - The protocol configuration
/// * `client_proxy_selector` - Selector for outbound proxy routing
/// * `resolver` - DNS resolver
/// * `bind_ip` - Optional bind IP for handlers that need it (e.g., Socks5 UDP, Mixed)
///
/// The `bind_ip` is required for:
/// - `Socks` with `udp_enabled: true` (for UDP ASSOCIATE)
/// - `Mixed` with `udp_enabled: true` (for UDP ASSOCIATE)
pub fn create_tcp_server_handler(
    server_proxy_config: ResolvedServerProxyConfig,
    client_proxy_selector: &Arc<ClientProxySelector>,
    resolver: &Arc<dyn Resolver>,
    bind_ip: Option<IpAddr>,
) -> std::io::Result<Box<dyn TcpServerHandler>> {
    create_tcp_server_handler_shared(
        server_proxy_config,
        client_proxy_selector,
        resolver,
        bind_ip,
        &mut HandlerServices::default(),
    )
}

pub(crate) fn create_tcp_server_handler_shared(
    config: ResolvedServerProxyConfig,
    selector: &Arc<ClientProxySelector>,
    resolver: &Arc<dyn Resolver>,
    bind_ip: Option<IpAddr>,
    services: &mut HandlerServices,
) -> std::io::Result<Box<dyn TcpServerHandler>> {
    let mut selector_updates = Vec::new();
    let mut xhttp_updates = Vec::new();
    create_handler(
        config,
        selector,
        resolver,
        bind_ip,
        &mut ServiceScope {
            previous: None,
            services,
            selector_updates: &mut selector_updates,
            xhttp_updates: &mut xhttp_updates,
            path: Vec::new(),
        },
    )
}

pub(crate) fn stage_tcp_server_handler_update(
    config: ResolvedServerProxyConfig,
    selector: &Arc<ClientProxySelector>,
    resolver: &Arc<dyn Resolver>,
    bind_ip: Option<IpAddr>,
    previous: &HandlerServices,
) -> std::io::Result<StagedHandlerBuild> {
    let mut next_services = HandlerServices {
        xhttp: std::collections::HashMap::new(),
        vless: std::collections::HashMap::new(),
        selectors: std::collections::HashMap::new(),
        live_resolver: previous.live_resolver.clone(),
    };
    let mut selector_updates = Vec::new();
    let mut xhttp_updates = Vec::new();
    let handler: Arc<dyn TcpServerHandler> = create_handler(
        config,
        selector,
        resolver,
        bind_ip,
        &mut ServiceScope {
            previous: Some(previous),
            services: &mut next_services,
            selector_updates: &mut selector_updates,
            xhttp_updates: &mut xhttp_updates,
            path: Vec::new(),
        },
    )?
    .into();
    Ok(StagedHandlerBuild {
        handler,
        selector_updates,
        xhttp_updates,
        next_services,
        next_resolver: resolver.clone(),
    })
}

fn create_handler(
    server_proxy_config: ResolvedServerProxyConfig,
    client_proxy_selector: &Arc<ClientProxySelector>,
    resolver: &Arc<dyn Resolver>,
    bind_ip: Option<IpAddr>,
    scope: &mut ServiceScope<'_>,
) -> std::io::Result<Box<dyn TcpServerHandler>> {
    Ok(match server_proxy_config {
        ResolvedServerProxyConfig::Xhttp(config) => {
            if let Some(existing) = scope.services.xhttp.get(&scope.path) {
                Box::new(existing.clone())
            } else if let Some(prev) = scope
                .previous
                .and_then(|previous| previous.xhttp.get(&scope.path))
                && crate::xhttp::wire::Path::new(&config.path)
                    .is_ok_and(|path| path == *prev.path())
            {
                config.validate()?;
                let inner: Arc<dyn TcpServerHandler> = create_handler(
                    *config.protocol.clone(),
                    client_proxy_selector,
                    resolver,
                    bind_ip,
                    &mut scope.child("xhttp".into()),
                )?
                .into();
                scope
                    .xhttp_updates
                    .push((prev.clone(), config, inner, resolver.clone()));
                scope
                    .services
                    .xhttp
                    .insert(scope.path.clone(), prev.clone());
                Box::new(prev.clone())
            } else {
                config.validate()?;
                let inner: Arc<dyn TcpServerHandler> = create_handler(
                    *config.protocol.clone(),
                    client_proxy_selector,
                    resolver,
                    bind_ip,
                    &mut scope.child("xhttp".into()),
                )?
                .into();
                let service =
                    crate::xhttp::XhttpServer::from_inner(config, inner, resolver.clone())?;
                scope
                    .services
                    .xhttp
                    .insert(scope.path.clone(), service.clone());
                Box::new(service)
            }
        }
        ResolvedServerProxyConfig::Http { username, password } => {
            Box::new(HttpTcpServerHandler::new(
                create_auth_credentials(username, password),
                client_proxy_selector.clone(),
                resolver.clone(),
            ))
        }
        ResolvedServerProxyConfig::Socks {
            username,
            password,
            udp_enabled,
        } => {
            // Use 0.0.0.0 as default if bind_ip not provided
            let ip = bind_ip.unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
            let live_selector = scope.live_selector(client_proxy_selector);
            let live_resolver = scope.live_resolver();
            Box::new(
                SocksTcpServerHandler::new(
                    create_auth_credentials(username, password),
                    udp_enabled,
                    ip,
                    client_proxy_selector.clone(),
                    resolver.clone(),
                )
                .with_live(live_selector, live_resolver),
            )
        }
        ResolvedServerProxyConfig::Mixed {
            username,
            password,
            udp_enabled,
        } => {
            // Use 0.0.0.0 as default if bind_ip not provided
            let ip = bind_ip.unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
            Box::new(MixedTcpServerHandler::new(
                create_auth_credentials(username, password),
                udp_enabled,
                ip,
                client_proxy_selector.clone(),
                resolver.clone(),
            ))
        }
        ResolvedServerProxyConfig::Shadowsocks {
            config,
            udp_enabled,
        } => {
            let live_selector = scope.live_selector(client_proxy_selector);
            let live_resolver = scope.live_resolver();
            let handler = match config {
                ShadowsocksConfig::Legacy { cipher, password } => ShadowsocksTcpHandler::new_server(
                    cipher,
                    &password,
                    udp_enabled,
                    client_proxy_selector.clone(),
                    resolver.clone(),
                ),
                ShadowsocksConfig::Aead2022 {
                    cipher, key_bytes, ..
                } => ShadowsocksTcpHandler::new_aead2022_server(
                    cipher,
                    &key_bytes,
                    udp_enabled,
                    client_proxy_selector.clone(),
                    resolver.clone(),
                ),
            };
            Box::new(handler.with_live(live_selector, live_resolver))
        }
        ResolvedServerProxyConfig::Vless {
            user_id,
            udp_enabled,
            fallback,
            decryption,
            vision,
            encryption_limits,
            ..
        } => {
            let encryption = if decryption.is_disabled() {
                if encryption_limits.is_some() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "VLESS encryption_limits requires native decryption",
                    ));
                }
                None
            } else {
                let service = match scope.services.vless.entry(scope.path.clone()) {
                    std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(Arc::new(crate::vless::encryption::ServerEncryption::new(
                            decryption.as_str(),
                            encryption_limits.unwrap_or_default(),
                        )?))
                    }
                };
                Some(service.clone())
            };
            let live_selector = scope.live_selector(client_proxy_selector);
            let live_resolver = scope.live_resolver();
            Box::new(
                VlessTcpServerHandler::new(
                    &user_id,
                    udp_enabled,
                    client_proxy_selector.clone(),
                    resolver.clone(),
                    fallback,
                    encryption,
                    vision,
                )?
                .with_live(live_selector, live_resolver),
            )
        }
        ResolvedServerProxyConfig::Trojan {
            password,
            shadowsocks,
        } => {
            let live_selector = scope.live_selector(client_proxy_selector);
            let live_resolver = scope.live_resolver();
            Box::new(
                TrojanTcpHandler::new_server(
                    &password,
                    &shadowsocks,
                    client_proxy_selector.clone(),
                    resolver.clone(),
                )
                .with_live(live_selector, live_resolver),
            )
        }
        ResolvedServerProxyConfig::Tls {
            tls_targets,
            default_tls_target,
            shadowtls_targets,
            reality_targets,
            tls_buffer_size,
        } => {
            let mut all_targets = tls_targets
                .into_iter()
                .map(|(sni, config)| {
                    Ok((
                        sni.clone(),
                        create_tls_server_target(
                            config,
                            client_proxy_selector,
                            resolver,
                            bind_ip,
                            &mut scope.child(format!("tls:{sni}")),
                        )?,
                    ))
                })
                .collect::<std::io::Result<FxHashMap<String, TlsServerTarget>>>()?;
            let default_tls_target = default_tls_target
                .map(|config| {
                    create_tls_server_target(
                        *config,
                        client_proxy_selector,
                        resolver,
                        bind_ip,
                        &mut scope.child("default".into()),
                    )
                })
                .transpose()?;
            let shadowtls_targets = shadowtls_targets
                .into_iter()
                .map(|(sni, config)| {
                    Ok((
                        sni.clone(),
                        create_shadow_tls_server_target(
                            config,
                            client_proxy_selector,
                            resolver,
                            bind_ip,
                            &mut scope.child(format!("shadowtls:{sni}")),
                        )?,
                    ))
                })
                .collect::<std::io::Result<FxHashMap<String, TlsServerTarget>>>()?;
            all_targets.extend(shadowtls_targets);
            let reality_server_targets = reality_targets
                .into_iter()
                .map(|(sni, config)| {
                    Ok((
                        sni.clone(),
                        create_reality_server_target(
                            config,
                            client_proxy_selector,
                            resolver,
                            bind_ip,
                            &mut scope.child(format!("reality:{sni}")),
                        )?,
                    ))
                })
                .collect::<std::io::Result<FxHashMap<String, TlsServerTarget>>>()?;
            all_targets.extend(reality_server_targets);
            Box::new(TlsServerHandler::new(
                all_targets,
                default_tls_target,
                tls_buffer_size,
                resolver.clone(),
            ))
        }
        ResolvedServerProxyConfig::Vmess {
            cipher,
            user_id,
            udp_enabled,
        } => {
            let live_selector = scope.live_selector(client_proxy_selector);
            let live_resolver = scope.live_resolver();
            Box::new(
                VmessTcpServerHandler::new(
                    &cipher,
                    &user_id,
                    udp_enabled,
                    client_proxy_selector.clone(),
                    resolver.clone(),
                )?
                .with_live(live_selector, live_resolver),
            )
        }
        ResolvedServerProxyConfig::Websocket { targets } => {
            let server_targets: Vec<WebsocketServerTarget> = targets
                .into_vec()
                .into_iter()
                .enumerate()
                .map(|(index, config)| {
                    create_websocket_server_target(
                        config,
                        client_proxy_selector,
                        resolver,
                        bind_ip,
                        &mut scope.child(format!("ws:{index}")),
                    )
                })
                .collect::<std::io::Result<Vec<_>>>()?;
            // tunnix: gRPC targets run on their own HTTP/2 handler.
            if server_targets
                .iter()
                .any(|t| t.mode == crate::config::WebsocketMode::Grpc)
            {
                let mut server_targets = server_targets;
                if server_targets.len() != 1 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "a gRPC listener takes exactly one target",
                    ));
                }
                let target = server_targets.remove(0);
                return Ok(Box::new(crate::tunnix::grpc::GrpcServerHandler::with_trusted_xff(
                    target.matching_path,
                    target.trusted_x_forwarded_for,
                    std::sync::Arc::from(target.handler),
                    resolver.clone(),
                )));
            }
            Box::new(WebsocketTcpServerHandler::new(server_targets))
        }
        ResolvedServerProxyConfig::TcpHttpObfs {
            paths,
            host,
            response_headers,
            protocol,
        } => {
            let inner = create_handler(*protocol, client_proxy_selector, resolver, bind_ip, scope)?;
            Box::new(crate::tcp::http_obfs::TcpHttpObfsServerHandler::new(
                paths,
                host,
                response_headers,
                inner,
            ))
        }
        ResolvedServerProxyConfig::Http2 {
            path,
            hosts,
            headers,
            trusted_x_forwarded_for,
            protocol,
        } => {
            let inner = Arc::from(create_handler(
                *protocol,
                client_proxy_selector,
                resolver,
                bind_ip,
                scope,
            )?);
            Box::new(crate::http2::inbound::Http2StreamServerHandler::new(
                path,
                hosts,
                headers,
                trusted_x_forwarded_for,
                inner,
                resolver.clone(),
            ))
        }
        ResolvedServerProxyConfig::PortForward { targets } => {
            let targets = targets.into_vec();
            Box::new(PortForwardServerHandler::new(
                targets,
                client_proxy_selector.clone(),
            ))
        }
        ResolvedServerProxyConfig::Anytls {
            users,
            padding_scheme,
            udp_enabled,
            fallback,
        } => {
            let users: Vec<(String, String)> = users
                .into_vec()
                .into_iter()
                .map(|u| (u.name, u.password))
                .collect();

            let padding = if let Some(scheme_lines) = padding_scheme {
                let scheme_str = scheme_lines.join("\n");
                Arc::new(PaddingFactory::new(scheme_str.as_bytes()).map_err(std::io::Error::other)?)
            } else {
                PaddingFactory::default_factory()
            };

            // AnyTLS handles its logical streams internally, so it needs the proxy
            // provider directly (it won't inherit from outer handler through TcpForward)
            let selector_source = scope
                .live_selector(client_proxy_selector)
                .map(crate::client_proxy_selector::SelectorSource::Live)
                .unwrap_or_else(|| {
                    crate::client_proxy_selector::SelectorSource::Static(Arc::clone(
                        client_proxy_selector,
                    ))
                });
            let resolver_source = scope
                .live_resolver()
                .map(crate::client_proxy_selector::ResolverSource::Live)
                .unwrap_or_else(|| {
                    crate::client_proxy_selector::ResolverSource::Static(resolver.clone())
                });
            Box::new(AnyTlsServerHandler::new_with_sources(
                users,
                padding,
                resolver_source,
                selector_source,
                udp_enabled,
                fallback,
            ))
        }
        ResolvedServerProxyConfig::Naiveproxy { .. } => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "NaiveProxy must be used inside a TLS or Reality protocol",
            ));
        }
        unknown_config => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                format!("Unsupported TCP proxy protocol: {unknown_config}"),
            ));
        }
    })
}

fn create_vision_vless_config(
    protocol: &ResolvedServerProxyConfig,
    live_selector: Option<LiveSelector>,
) -> std::io::Result<VisionVlessConfig> {
    crate::config::validate_resolved_server_vision(true, protocol)?;
    let ResolvedServerProxyConfig::Vless {
        user_id,
        udp_enabled,
        fallback,
        ..
    } = protocol
    else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Vision requires VLESS",
        ));
    };

    Ok(VisionVlessConfig {
        user_id: crate::tunnix::UuidAuth::from_config(user_id)?,
        udp_enabled: *udp_enabled,
        fallback: fallback.clone(),
        live_selector,
    })
}

fn resolve_tls_alpn(
    protocol: &ResolvedServerProxyConfig,
    alpn_protocols: NoneOrSome<String>,
) -> std::io::Result<Vec<String>> {
    if matches!(protocol, ResolvedServerProxyConfig::Naiveproxy { .. }) {
        let naive_alpn = vec!["h2".to_string(), "http/1.1".to_string()];
        let user_alpn = alpn_protocols.into_vec();
        if user_alpn != naive_alpn {
            log::warn!(
                "NaiveProxy requires ALPN [\"h2\", \"http/1.1\"], ignoring user-specified {:?}",
                user_alpn
            );
        }
        return Ok(naive_alpn);
    }
    if let ResolvedServerProxyConfig::Xhttp(config) = protocol {
        return config.tls_alpn(&alpn_protocols);
    }
    let needs_h2 = matches!(protocol, ResolvedServerProxyConfig::Http2 { .. })
        || matches!(
            protocol,
            ResolvedServerProxyConfig::Websocket { targets }
                if targets
                    .iter()
                    .all(|t| t.mode == crate::config::WebsocketMode::Grpc)
        );
    if needs_h2 && alpn_protocols.is_unspecified() {
        return Ok(vec!["h2".to_string()]);
    }
    Ok(alpn_protocols.into_vec())
}

fn create_tls_server_target(
    tls_server_config: ResolvedTlsServerConfig,
    client_proxy_selector: &Arc<ClientProxySelector>,
    resolver: &Arc<dyn Resolver>,
    bind_ip: Option<IpAddr>,
    scope: &mut ServiceScope<'_>,
) -> std::io::Result<TlsServerTarget> {
    let ResolvedTlsServerConfig {
        certificate_source: _,
        certificate_binding,
        key_exchange_groups,
        cert,
        key,
        alpn_protocols,
        client_ca_certs,
        client_fingerprints,
        vision,
        protocol,
        ech_key,
        ech_config,
        override_rules,
    } = tls_server_config;
    key_exchange_groups.validate_vision(vision)?;

    if vision && !matches!(protocol, ResolvedServerProxyConfig::Vless { .. }) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Vision requires VLESS",
        ));
    }

    // Certificates are already embedded as PEM data during config validation
    let cert_bytes = cert.as_bytes().to_vec();
    let key_bytes = key.as_bytes().to_vec();

    let client_ca_certs = client_ca_certs
        .into_iter()
        .map(|cert| cert.as_bytes().to_vec())
        .collect();

    let effective_alpn = resolve_tls_alpn(&protocol, alpn_protocols)?;

    let mut server_config = crate::rustls_config_util::try_create_server_config_with_source(
        &cert_bytes,
        &key_bytes,
        client_ca_certs,
        &effective_alpn,
        &client_fingerprints.into_vec(),
        &key_exchange_groups,
        certificate_binding.as_ref(),
    )?;
    server_config.ech_configs = crate::certificates::ech::parse_server_ech_configs(
        ech_key.as_deref(),
        ech_config.as_deref(),
    )?;
    let server_config = Arc::new(server_config);

    let effective_selector = if !override_rules.is_empty() {
        create_override_selector(override_rules, client_proxy_selector, resolver)?
    } else {
        client_proxy_selector.clone()
    };

    // Create inner_protocol based on protocol type
    let inner_protocol = if let ResolvedServerProxyConfig::Naiveproxy {
        users,
        padding,
        fallback,
        udp_enabled,
    } = protocol
    {
        // NaiveProxy uses hyper-based handler
        let users_vec: Vec<(String, String, String)> = users
            .into_vec()
            .into_iter()
            .map(|u| (u.name, u.username, u.password))
            .collect();

        InnerProtocol::Naive(NaiveConfig {
            users: Arc::new(UserLookup::new(users_vec)),
            fallback_path: fallback.map(|f| f.0),
            udp_enabled,
            padding_enabled: padding,
        })
    } else if vision {
        let live_selector = scope.live_selector(&effective_selector);
        InnerProtocol::VisionVless(create_vision_vless_config(&protocol, live_selector)?)
    } else {
        let handler = create_handler(protocol, &effective_selector, resolver, bind_ip, scope)?;
        InnerProtocol::Normal(handler)
    };

    Ok(TlsServerTarget::Tls {
        certificate_source: certificate_binding,
        server_config,
        effective_selector,
        inner_protocol,
    })
}

fn create_shadow_tls_server_target(
    shadow_tls_server_config: ResolvedShadowTlsServerConfig,
    client_proxy_selector: &Arc<ClientProxySelector>,
    resolver: &Arc<dyn Resolver>,
    bind_ip: Option<IpAddr>,
    scope: &mut ServiceScope<'_>,
) -> std::io::Result<TlsServerTarget> {
    let ResolvedShadowTlsServerConfig {
        password,
        handshake,
        protocol,
        override_rules,
    } = shadow_tls_server_config;

    let target_handshake = match handshake {
        ResolvedShadowTlsServerHandshakeConfig::Local(handshake) => {
            // Certificates are already embedded as PEM data during config validation
            let cert_bytes = handshake.cert.as_bytes().to_vec();
            let key_bytes = handshake.key.as_bytes().to_vec();

            let client_ca_certs = handshake
                .client_ca_certs
                .into_iter()
                .map(|cert| cert.as_bytes().to_vec())
                .collect();

            let server_config = Arc::new(try_create_server_config(
                &cert_bytes,
                &key_bytes,
                client_ca_certs,
                &handshake.alpn_protocols.into_vec(),
                &handshake.client_fingerprints.into_vec(),
                &Default::default(),
            )?);

            ShadowTlsServerTargetHandshake::new_local(server_config)
        }
        ResolvedShadowTlsServerHandshakeConfig::Remote(handshake) => {
            // Build ClientProxyChain from client_chain
            // client_chain is guaranteed to be non-empty (defaults to direct hop)
            let client_chain =
                try_build_client_proxy_chain(handshake.client_chain, resolver.clone())?;
            ShadowTlsServerTargetHandshake::new_remote(handshake.address, client_chain)
        }
    };

    let effective_selector = if !override_rules.is_empty() {
        create_override_selector(override_rules, client_proxy_selector, resolver)?
    } else {
        client_proxy_selector.clone()
    };

    let handler = create_handler(protocol, &effective_selector, resolver, bind_ip, scope)?;

    Ok(TlsServerTarget::ShadowTls(ShadowTlsServerTarget::new(
        password,
        target_handshake,
        handler,
    )))
}

fn create_reality_server_target(
    reality_server_config: ResolvedRealityServerConfig,
    client_proxy_selector: &Arc<ClientProxySelector>,
    resolver: &Arc<dyn Resolver>,
    bind_ip: Option<IpAddr>,
    scope: &mut ServiceScope<'_>,
) -> std::io::Result<TlsServerTarget> {
    let ResolvedRealityServerConfig {
        mldsa65_seed,
        private_key,
        short_ids,
        dest,
        xver,
        max_time_diff,
        min_client_version,
        max_client_version,
        cipher_suites,
        vision,
        protocol,
        dest_client_chain,
        override_rules,
    } = reality_server_config;

    if vision && !matches!(protocol, ResolvedServerProxyConfig::Vless { .. }) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Vision requires VLESS",
        ));
    }

    // Decode private key from base64url (validated during config load)
    let private_key_bytes = crate::reality::decode_private_key(&private_key)?;

    // Decode short IDs from hex strings (validated during config load)
    // OneOrSome ensures at least one short_id is always present (default is all zeros)
    let short_id_bytes: Vec<[u8; 8]> = short_ids
        .into_vec()
        .into_iter()
        .map(|s| crate::reality::decode_short_id(&s))
        .collect::<std::io::Result<_>>()?;

    let effective_selector = if !override_rules.is_empty() {
        create_override_selector(override_rules, client_proxy_selector, resolver)?
    } else {
        client_proxy_selector.clone()
    };

    // Create inner_protocol based on protocol type
    let inner_protocol = if let ResolvedServerProxyConfig::Naiveproxy {
        users,
        padding,
        fallback,
        udp_enabled,
    } = protocol
    {
        // NaiveProxy uses hyper-based handler
        let users_vec: Vec<(String, String, String)> = users
            .into_vec()
            .into_iter()
            .map(|u| (u.name, u.username, u.password))
            .collect();

        InnerProtocol::Naive(NaiveConfig {
            users: Arc::new(UserLookup::new(users_vec)),
            fallback_path: fallback.map(|f| f.0),
            udp_enabled,
            padding_enabled: padding,
        })
    } else if vision {
        let live_selector = scope.live_selector(&effective_selector);
        InnerProtocol::VisionVless(create_vision_vless_config(&protocol, live_selector)?)
    } else {
        let handler = create_handler(protocol, &effective_selector, resolver, bind_ip, scope)?;
        InnerProtocol::Normal(handler)
    };

    // Build dest client chain: if specified use it, otherwise default to direct
    let dest_client_chain = {
        let hops = dest_client_chain.into_vec();
        if hops.is_empty() {
            // Default to direct connection
            try_build_client_proxy_chain(
                OneOrSome::One(ResolvedClientHop::Single(ResolvedClientConfig::default())),
                resolver.clone(),
            )
        } else {
            try_build_client_proxy_chain(OneOrSome::Some(hops), resolver.clone())
        }
    }?;

    Ok(TlsServerTarget::Reality(RealityServerTarget {
        mldsa65_key: mldsa65_seed
            .as_deref()
            .map(crate::reality::mldsa65_signing_key)
            .transpose()?,
        private_key: private_key_bytes,
        short_ids: short_id_bytes,
        dest,
        xver,
        max_time_diff,
        min_client_version,
        max_client_version,
        cipher_suites: cipher_suites.into_vec(),
        effective_selector,
        inner_protocol,
        dest_client_chain,
    }))
}

fn create_websocket_server_target(
    websocket_server_config: ResolvedWebsocketServerConfig,
    client_proxy_selector: &Arc<ClientProxySelector>,
    resolver: &Arc<dyn Resolver>,
    bind_ip: Option<IpAddr>,
    scope: &mut ServiceScope<'_>,
) -> std::io::Result<WebsocketServerTarget> {
    crate::websocket::validate_early_data(
        websocket_server_config.matching_path.as_deref(),
        websocket_server_config.matching_headers.as_ref(),
        websocket_server_config.max_early_data,
        websocket_server_config.early_data_header_name.as_deref(),
        true,
    )?;
    let ResolvedWebsocketServerConfig {
        matching_path,
        matching_host,
        matching_headers,
        trusted_x_forwarded_for,
        max_early_data,
        early_data_header_name,
        ping_type,
        mode,
        protocol,
        override_rules,
    } = websocket_server_config;

    let matching_headers = matching_headers.map(|h| {
        h.into_iter()
            .map(|(mut key, val)| {
                key.make_ascii_lowercase();
                (key, val)
            })
            .collect::<FxHashMap<_, _>>()
    });

    let effective_selector = if !override_rules.is_empty() {
        create_override_selector(override_rules, client_proxy_selector, resolver)?
    } else {
        client_proxy_selector.clone()
    };

    let handler = create_handler(protocol, &effective_selector, resolver, bind_ip, scope)?;

    Ok(WebsocketServerTarget {
        matching_path,
        matching_host,
        matching_headers,
        trusted_x_forwarded_for,
        early_data: crate::websocket::EarlyData::new(
            max_early_data,
            early_data_header_name.as_deref(),
        ),
        ping_type,
        mode,
        handler,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::ErrorKind;

    #[test]
    fn override_selectors_inherit_context_and_sniff_but_keep_their_own_rules() {
        use crate::address::{NetLocation, NetLocationMask};
        use crate::client_proxy_selector::IngressTarget;
        use crate::config::ResolvedRuleActionConfig;
        use crate::dns::DnsContext;

        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let context = Arc::new(DnsContext::new(Default::default(), resolver.clone()).unwrap());
        let parent = Arc::new(
            ClientProxySelector::new(vec![])
                .with_sniff(true)
                .with_fake_dns_context(Some(context.clone()))
                .unwrap(),
        );
        for (mask, should_sniff) in [("0.0.0.0/0", false), ("child.example", true)] {
            let mut rule = ResolvedRuleConfig {
                criteria: crate::config::rules::RuleCriteria {
                    expression: crate::rules::Expression::Legacy(OneOrSome::One(
                        NetLocationMask::from(mask).unwrap(),
                    )),
                    ..Default::default()
                },
                ..Default::default()
            };
            rule.compile(&mut crate::rules::Compiler::default())
                .unwrap();
            let rules = NoneOrSome::One(rule);
            let child = create_override_selector(rules, &parent, &resolver).unwrap();
            assert!(!Arc::ptr_eq(&child, &parent));
            let IngressTarget::LocalDns {
                context: inherited, ..
            } = child
                .prepare(NetLocation::from_str("198.18.0.9:53", None).unwrap().into())
                .unwrap()
            else {
                panic!("DNS was not intercepted");
            };
            assert!(Arc::ptr_eq(&inherited, &context));
            let IngressTarget::Forward(target) = child
                .prepare(
                    NetLocation::from_str("203.0.113.7:443", None)
                        .unwrap()
                        .into(),
                )
                .unwrap()
            else {
                panic!("not a forward target");
            };
            assert_eq!(child.should_sniff(&target), should_sniff);
        }

        let mut rule = ResolvedRuleConfig::default();
        let ResolvedRuleActionConfig::Allow {
            override_address, ..
        } = &mut rule.action
        else {
            panic!("default rule is not Allow");
        };
        *override_address = Some(NetLocation::from_str("198.18.0.9:53", None).unwrap());
        rule.compile(&mut crate::rules::Compiler::default())
            .unwrap();
        let error =
            create_override_selector(NoneOrSome::One(rule), &parent, &resolver).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            "synthetic address cannot be an outbound target"
        );
    }

    #[test]
    fn native_vless_services_share_only_within_one_generation_and_protocol_path() {
        let selector = Arc::new(ClientProxySelector::new(vec![]));
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let value = json!({
            "type": "vless", "user_id": "550e8400-e29b-41d4-a716-446655440000",
            "decryption": "mlkem768x25519plus.native.600s.CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        });
        let config: ResolvedServerProxyConfig =
            crate::config::test_support::from_json(value).unwrap();
        let path: Vec<String> = Vec::new();
        let mut services = HandlerServices::default();
        let first = create_tcp_server_handler_shared(
            config.clone(),
            &selector,
            &resolver,
            Some("127.0.0.1".parse().unwrap()),
            &mut services,
        )
        .unwrap();
        let session = services.vless[&path].clone();
        let second = create_tcp_server_handler_shared(
            config.clone(),
            &selector,
            &resolver,
            Some("127.0.0.2".parse().unwrap()),
            &mut services,
        )
        .unwrap();
        assert_eq!(services.vless.len(), 1);
        assert!(Arc::ptr_eq(&session, &services.vless[&path]));
        assert_eq!(Arc::strong_count(&session), 4);
        let mut selector_updates = Vec::new();
        let mut xhttp_updates = Vec::new();
        let scoped = create_handler(
            config.clone(),
            &selector,
            &resolver,
            None,
            &mut ServiceScope {
                previous: None,
                services: &mut services,
                selector_updates: &mut selector_updates,
                xhttp_updates: &mut xhttp_updates,
                path: vec!["other-target".into()],
            },
        )
        .unwrap();
        let other_path = vec!["other-target".into()];
        assert!(!Arc::ptr_eq(&session, &services.vless[&other_path]));
        let mut next_generation = HandlerServices::default();
        let next = create_tcp_server_handler_shared(
            config,
            &selector,
            &resolver,
            None,
            &mut next_generation,
        )
        .unwrap();
        assert!(!Arc::ptr_eq(&session, &next_generation.vless[&path]));
        drop((first, second, scoped, next, services, next_generation));
        assert_eq!(Arc::strong_count(&session), 1);
    }

    #[test]
    fn unsupported_protocols_return_errors_without_credentials() {
        let selector = Arc::new(ClientProxySelector::new(vec![]));
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        for (value, expected_kind, expected_message) in [
            (
                json!({"type": "hysteria2", "password": "do-not-log"}),
                ErrorKind::Unsupported,
                "Unsupported TCP proxy protocol: Hysteria2",
            ),
            (
                json!({"type": "tuic", "uuid": "550e8400-e29b-41d4-a716-446655440000", "password": "do-not-log"}),
                ErrorKind::Unsupported,
                "Unsupported TCP proxy protocol: TuicV5",
            ),
            (
                json!({"type": "naive", "users": [{"username": "user", "password": "do-not-log"}]}),
                ErrorKind::InvalidInput,
                "NaiveProxy must be used inside a TLS or Reality protocol",
            ),
            (
                json!({"type": "tls", "default_target": {"cert": "unused", "key": "unused", "vision": true, "protocol": {"type": "trojan", "password": "do-not-log"}}}),
                ErrorKind::InvalidInput,
                "Vision requires VLESS",
            ),
            (
                json!({"type": "tls", "reality_targets": {"localhost": {"private_key": "unused", "dest": "localhost:443", "vision": true, "protocol": {"type": "trojan", "password": "do-not-log"}}}}),
                ErrorKind::InvalidInput,
                "Vision requires VLESS",
            ),
        ] {
            let protocol = crate::config::test_support::from_json(value).unwrap();
            let error =
                create_tcp_server_handler(protocol, &selector, &resolver, None).unwrap_err();
            assert_eq!(error.kind(), expected_kind);
            assert_eq!(error.to_string(), expected_message);
            assert!(!error.to_string().contains("do-not-log"));
        }
    }

    #[test]
    fn grpc_tls_defaults_unspecified_alpn_to_h2() {
        let grpc_proto: ResolvedServerProxyConfig = crate::config::test_support::from_json(json!({
            "type": "websocket",
            "targets": [{"matching_path": "svc", "mode": "grpc", "protocol": {"type": "http"}}]
        }))
        .unwrap();
        assert_eq!(
            resolve_tls_alpn(&grpc_proto, NoneOrSome::Unspecified).unwrap(),
            vec!["h2".to_string()]
        );
        assert_eq!(
            resolve_tls_alpn(&grpc_proto, NoneOrSome::One("http/1.1".into())).unwrap(),
            vec!["http/1.1".to_string()]
        );

        let ws_proto: ResolvedServerProxyConfig = crate::config::test_support::from_json(json!({
            "type": "websocket",
            "targets": [{"matching_path": "/ws", "mode": "websocket", "protocol": {"type": "http"}}]
        }))
        .unwrap();
        assert!(
            resolve_tls_alpn(&ws_proto, NoneOrSome::Unspecified)
                .unwrap()
                .is_empty()
        );
    }
}
