use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use log::{debug, error};
use tokio::task::JoinHandle;

use crate::client_proxy_selector::{
    ClientProxySelector, LiveResolver, LiveSelector, ResolverSource,
};
use crate::config::{
    BindLocation, ResolvedServerConfig, ResolvedServerProxyConfig, ServerQuicConfig,
};
use crate::quic_stream::QuicStream;
use crate::resolver::Resolver;
use crate::rustls_config_util::try_create_server_config_with_source;
use crate::tcp::tcp_client_handler_factory::create_tcp_client_proxy_selector;
use crate::tcp::tcp_handler::TcpServerHandler;
use crate::tcp::tcp_server_handler_factory::{
    HandlerServices, StagedHandlerBuild, create_tcp_server_handler_shared,
    stage_tcp_server_handler_update,
};
use crate::uuid_util::parse_uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum QuicVariant {
    Xhttp,
    Hysteria2,
    TuicV5,
    Stream,
}

impl QuicVariant {
    pub(crate) fn from_protocol(protocol: &ResolvedServerProxyConfig) -> Self {
        match protocol {
            ResolvedServerProxyConfig::Xhttp(_) => Self::Xhttp,
            ResolvedServerProxyConfig::Hysteria2 { .. } => Self::Hysteria2,
            ResolvedServerProxyConfig::TuicV5 { .. } => Self::TuicV5,
            _ => Self::Stream,
        }
    }
}

struct HandlerBox(Arc<dyn TcpServerHandler>);

enum PersistentQuicState {
    Xhttp {
        service: Arc<arc_swap::ArcSwap<crate::xhttp::XhttpServer>>,
        services: HandlerServices,
    },
    Hysteria2(Arc<arc_swap::ArcSwap<crate::hysteria2_server::Hysteria2LiveConfig>>),
    TuicV5(Arc<arc_swap::ArcSwap<crate::tuic_server::TuicLiveConfig>>),
    Stream {
        handler: Arc<arc_swap::ArcSwap<HandlerBox>>,
        services: HandlerServices,
    },
}

pub(crate) struct PersistentQuicHandle {
    endpoints: Vec<Arc<crate::listener_tasks::QuicListener>>,
    tasks: Vec<JoinHandle<()>>,
    retirements: crate::listener_tasks::QuicRetirements,
    selector: LiveSelector,
    resolver: LiveResolver,
    state: PersistentQuicState,
}

#[allow(clippy::large_enum_variant)]
enum StagedQuicVariant {
    Xhttp {
        config: crate::config::xhttp::ResolvedXhttpServerConfig,
        staged_inner: StagedHandlerBuild,
        resolver: Arc<dyn Resolver>,
    },
    Hysteria2(crate::hysteria2_server::Hysteria2LiveConfig),
    TuicV5(crate::tuic_server::TuicLiveConfig),
    Stream(StagedHandlerBuild),
}

pub(crate) struct StagedQuicUpdate {
    server_config: quinn::ServerConfig,
    memory_bytes: usize,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    variant: StagedQuicVariant,
}

fn build_quic_crypto_and_selector(
    config: &ResolvedServerConfig,
    resolver: &Arc<dyn Resolver>,
) -> std::io::Result<(
    Arc<dyn quinn::crypto::ServerConfig>,
    Arc<ClientProxySelector>,
    usize,
)> {
    let quic = config
        .quic_settings
        .as_ref()
        .ok_or_else(|| std::io::Error::other("QUIC listener requires quic_settings"))?;
    if let ResolvedServerProxyConfig::TuicV5 {
        zero_rtt_handshake, ..
    } = &config.protocol
    {
        quic.key_exchange_groups
            .validate_zero_rtt(*zero_rtt_handshake)?;
    }
    let cert_bytes = quic.cert.as_bytes().to_vec();
    let key_bytes = quic.key.as_bytes().to_vec();
    let mut processed_ca_certs = Vec::with_capacity(quic.client_ca_certs.len());
    for cert in quic.client_ca_certs.iter() {
        processed_ca_certs.push(cert.as_bytes().to_vec());
    }
    let alpn_protocols = if matches!(config.protocol, ResolvedServerProxyConfig::Xhttp(_))
        && quic.alpn_protocols.is_unspecified()
    {
        vec!["h3".to_owned()]
    } else {
        quic.alpn_protocols.clone().into_vec()
    };
    if let ResolvedServerProxyConfig::Xhttp(xhttp) = &config.protocol {
        if !matches!(
            xhttp.http_version,
            crate::config::xhttp::XhttpVersion::Auto | crate::config::xhttp::XhttpVersion::H3
        ) {
            return Err(std::io::Error::other("QUIC XHTTP requires HTTP/3"));
        }
        if alpn_protocols != ["h3"] {
            return Err(std::io::Error::other("QUIC XHTTP ALPN must be h3"));
        }
    }
    let mut server_config = try_create_server_config_with_source(
        &cert_bytes,
        &key_bytes,
        processed_ca_certs,
        &alpn_protocols,
        &quic.client_fingerprints.clone().into_vec(),
        &quic.key_exchange_groups,
        quic.certificate_binding.as_ref(),
    )?;
    server_config.ech_configs = crate::certificates::ech::parse_server_ech_configs(
        quic.ech_key.as_deref(),
        quic.ech_config.as_deref(),
    )?;
    if !quic.key_exchange_groups.requires_hybrid() {
        server_config.max_early_data_size = u32::MAX;
    }
    let quic_crypto =
        crate::certificates::quic_config(Arc::new(server_config), quic.certificate_binding.clone())?;
    let rules = config.rules.clone().into_vec();
    assert!(!rules.is_empty());
    let selector = Arc::new(
        create_tcp_client_proxy_selector(rules, resolver.clone())?
            .with_sniff(config.sniff)
            .with_route_only(config.route_only)
            .with_dns_interception(resolver.clone(), crate::tunnix::dns_hijack()),
    );
    Ok((quic_crypto, selector, quic.num_endpoints))
}

fn build_variant_server_config(
    protocol: &ResolvedServerProxyConfig,
    quic_crypto: Arc<dyn quinn::crypto::ServerConfig>,
) -> std::io::Result<(
    quinn::ServerConfig,
    usize,
    Option<crate::tuic_server::pre_auth::Settings>,
)> {
    match protocol {
        ResolvedServerProxyConfig::Xhttp(xhttp) => {
            let max_requests = xhttp.limits.request_limit().min(u32::MAX as usize) as u32;
            let mut config = quinn::ServerConfig::with_crypto(quic_crypto);
            let memory_bytes = crate::resources::configure_quic(&mut config, max_requests, 16);
            let transport = Arc::get_mut(&mut config.transport).unwrap();
            transport
                .max_concurrent_bidi_streams(max_requests.into())
                .max_concurrent_uni_streams(16u32.into())
                .datagram_receive_buffer_size(None)
                .datagram_send_buffer_size(0);
            Ok((config, memory_bytes, None))
        }
        ResolvedServerProxyConfig::Hysteria2 {
            up_mbps,
            down_mbps,
            ignore_client_bandwidth,
            ..
        } => {
            let bandwidth = crate::hysteria2_server::Hysteria2Bandwidth {
                up_mbps: *up_mbps,
                down_mbps: *down_mbps,
                ignore_client_bandwidth: *ignore_client_bandwidth,
            };
            let (cfg, mem) =
                crate::hysteria2_server::build_hysteria2_server_config(quic_crypto, bandwidth);
            Ok((cfg, mem, None))
        }
        ResolvedServerProxyConfig::TuicV5 {
            congestion_control, ..
        } => {
            let (cfg, mem, settings) = crate::tuic_server::build_tuic_server_config(
                quic_crypto,
                congestion_control.as_deref(),
            )?;
            Ok((cfg, mem, Some(settings)))
        }
        _ => {
            let mut server_config = quinn::ServerConfig::with_crypto(quic_crypto);
            let memory_bytes = crate::resources::configure_quic(&mut server_config, 100, 0);
            Ok((server_config, memory_bytes, None))
        }
    }
}

impl PersistentQuicHandle {
    pub(crate) fn spawn(
        bind_address: SocketAddr,
        config: &ResolvedServerConfig,
        resolver: Arc<dyn Resolver>,
        admission: Option<tokio_util::sync::CancellationToken>,
    ) -> std::io::Result<Self> {
        let (quic_crypto, selector_arc, num_endpoints) =
            build_quic_crypto_and_selector(config, &resolver)?;
        let (server_config, memory_bytes, pre_auth_settings) =
            build_variant_server_config(&config.protocol, quic_crypto)?;

        let retirements = crate::listener_tasks::QuicRetirements::default();
        let endpoints: Vec<Arc<crate::listener_tasks::QuicListener>> = retirements
            .track_sync(|| {
                crate::listener_tasks::QuicListener::bind_all(
                    bind_address,
                    server_config,
                    num_endpoints,
                    memory_bytes,
                )
            })?
            .into_iter()
            .map(Arc::new)
            .collect();

        let selector = LiveSelector::new(selector_arc.clone());
        let live_resolver = LiveResolver::new(resolver.clone());
        let mut tasks = Vec::with_capacity(endpoints.len());

        let state = match &config.protocol {
            ResolvedServerProxyConfig::Xhttp(xhttp) => {
                xhttp.validate()?;
                let mut services = HandlerServices::new_live(resolver.clone());
                let staged = stage_tcp_server_handler_update(
                    *xhttp.protocol.clone(),
                    &selector_arc,
                    &resolver,
                    None,
                    &services,
                )?;
                let inner = staged.commit(&mut services);
                let service = crate::xhttp::XhttpServer::from_inner(
                    xhttp.clone(),
                    inner,
                    resolver.clone(),
                )?;
                let service_swap = Arc::new(arc_swap::ArcSwap::from_pointee(service));
                for endpoint in &endpoints {
                    let endpoint = endpoint.clone();
                    let service_swap = service_swap.clone();
                    let admission = admission.clone();
                    tasks.push(crate::network_tasks::spawn(async move {
                        if let Some(admission) = admission {
                            admission.cancelled().await;
                        }
                        let mut tasks = crate::listener_tasks::ListenerTasks::immediate();
                        loop {
                            let incoming = tokio::select! {
                                incoming = endpoint.accept() => incoming,
                                _ = tasks.join_next(), if !tasks.is_empty() => continue,
                            };
                            let Some(incoming) = incoming else {
                                break;
                            };
                            let Some(permit) = crate::resources::try_connection(Some(
                                incoming.remote_address().ip(),
                            )) else {
                                incoming.refuse();
                                continue;
                            };
                            let service = service_swap.load_full();
                            tasks.spawn(async move {
                                let _permit = permit;
                                if let Ok(connecting) = incoming.accept()
                                    && let Ok(connection) = connecting.await
                                    && let Err(error) = service.serve_h3(connection).await
                                {
                                    log::debug!("XHTTP H3 carrier ended: {error}");
                                }
                            });
                        }
                    }));
                }
                PersistentQuicState::Xhttp {
                    service: service_swap,
                    services,
                }
            }
            ResolvedServerProxyConfig::Hysteria2 {
                password,
                udp_enabled,
                up_mbps,
                down_mbps,
                ignore_client_bandwidth,
            } => {
                let live = Arc::new(arc_swap::ArcSwap::from_pointee(
                    crate::hysteria2_server::Hysteria2LiveConfig {
                        password: password.clone().into(),
                        udp_enabled: *udp_enabled,
                        bandwidth: crate::hysteria2_server::Hysteria2Bandwidth {
                            up_mbps: *up_mbps,
                            down_mbps: *down_mbps,
                            ignore_client_bandwidth: *ignore_client_bandwidth,
                        },
                    },
                ));
                for endpoint in &endpoints {
                    tasks.push(crate::hysteria2_server::spawn_hysteria2_endpoint_loop(
                        endpoint.clone(),
                        selector.clone(),
                        live_resolver.clone(),
                        live.clone(),
                        admission.clone(),
                    ));
                }
                PersistentQuicState::Hysteria2(live)
            }
            ResolvedServerProxyConfig::TuicV5 {
                uuid,
                password,
                zero_rtt_handshake,
                ..
            } => {
                let uuid: Arc<[u8]> = parse_uuid(uuid)?.into();
                let live = Arc::new(arc_swap::ArcSwap::from_pointee(
                    crate::tuic_server::TuicLiveConfig {
                        uuid,
                        password: password.clone().into(),
                        zero_rtt_handshake: *zero_rtt_handshake,
                        pre_auth_settings: pre_auth_settings
                            .expect("TUIC pre_auth_settings built"),
                    },
                ));
                for endpoint in &endpoints {
                    tasks.push(crate::tuic_server::spawn_tuic_endpoint_loop(
                        endpoint.clone(),
                        selector.clone(),
                        live_resolver.clone(),
                        live.clone(),
                        admission.clone(),
                    ));
                }
                PersistentQuicState::TuicV5(live)
            }
            tcp_protocol => {
                let mut services = HandlerServices::new_live(resolver.clone());
                let staged = stage_tcp_server_handler_update(
                    tcp_protocol.clone(),
                    &selector_arc,
                    &resolver,
                    Some(bind_address.ip()),
                    &services,
                )?;
                let handler = staged.commit(&mut services);
                let handler_swap = Arc::new(arc_swap::ArcSwap::from_pointee(HandlerBox(handler)));
                for endpoint in &endpoints {
                    let endpoint = endpoint.clone();
                    let handler_swap = handler_swap.clone();
                    let live_resolver = live_resolver.clone();
                    let admission = admission.clone();
                    tasks.push(crate::network_tasks::spawn(async move {
                        if let Some(admission) = admission {
                            admission.cancelled().await;
                        }
                        let mut tasks = crate::listener_tasks::ListenerTasks::immediate();
                        loop {
                            let conn = tokio::select! {
                                conn = endpoint.accept() => conn,
                                _ = tasks.join_next(), if !tasks.is_empty() => continue,
                            };
                            let Some(conn) = conn else { break };
                            let Some(permit) = crate::resources::try_connection(Some(
                                conn.remote_address().ip(),
                            )) else {
                                conn.refuse();
                                continue;
                            };
                            let conn = match conn.accept() {
                                Ok(conn) => conn,
                                Err(e) => {
                                    debug!("QUIC accept failed: {e}");
                                    continue;
                                }
                            };
                            let handler = handler_swap.load_full().0.clone();
                            let resolver = live_resolver.clone();
                            tasks.spawn(async move {
                                let _permit = permit;
                                if let Err(e) =
                                    process_connection_live(resolver, handler, conn).await
                                {
                                    error!("Connection ended with error: {e}");
                                }
                            });
                        }
                    }));
                }
                PersistentQuicState::Stream {
                    handler: handler_swap,
                    services,
                }
            }
        };

        Ok(Self {
            endpoints,
            tasks,
            retirements,
            selector,
            resolver: live_resolver,
            state,
        })
    }

    pub(crate) fn prepare_update(
        &self,
        bind_address: SocketAddr,
        config: &ResolvedServerConfig,
        resolver: Arc<dyn Resolver>,
    ) -> std::io::Result<StagedQuicUpdate> {
        let (quic_crypto, selector_arc, _) = build_quic_crypto_and_selector(config, &resolver)?;
        let (server_config, memory_bytes, pre_auth_settings) =
            build_variant_server_config(&config.protocol, quic_crypto)?;

        let variant = match (&self.state, &config.protocol) {
            (
                PersistentQuicState::Xhttp { services, .. },
                ResolvedServerProxyConfig::Xhttp(xhttp),
            ) => {
                xhttp.validate()?;
                let staged_inner = stage_tcp_server_handler_update(
                    *xhttp.protocol.clone(),
                    &selector_arc,
                    &resolver,
                    None,
                    services,
                )?;
                StagedQuicVariant::Xhttp {
                    config: xhttp.clone(),
                    staged_inner,
                    resolver: resolver.clone(),
                }
            }
            (
                PersistentQuicState::Hysteria2(_),
                ResolvedServerProxyConfig::Hysteria2 {
                    password,
                    udp_enabled,
                    up_mbps,
                    down_mbps,
                    ignore_client_bandwidth,
                },
            ) => StagedQuicVariant::Hysteria2(crate::hysteria2_server::Hysteria2LiveConfig {
                password: password.clone().into(),
                udp_enabled: *udp_enabled,
                bandwidth: crate::hysteria2_server::Hysteria2Bandwidth {
                    up_mbps: *up_mbps,
                    down_mbps: *down_mbps,
                    ignore_client_bandwidth: *ignore_client_bandwidth,
                },
            }),
            (
                PersistentQuicState::TuicV5(_),
                ResolvedServerProxyConfig::TuicV5 {
                    uuid,
                    password,
                    zero_rtt_handshake,
                    ..
                },
            ) => {
                let uuid: Arc<[u8]> = parse_uuid(uuid)?.into();
                StagedQuicVariant::TuicV5(crate::tuic_server::TuicLiveConfig {
                    uuid,
                    password: password.clone().into(),
                    zero_rtt_handshake: *zero_rtt_handshake,
                    pre_auth_settings: pre_auth_settings.expect("TUIC pre_auth_settings built"),
                })
            }
            (PersistentQuicState::Stream { services, .. }, tcp_protocol) => {
                let staged = stage_tcp_server_handler_update(
                    tcp_protocol.clone(),
                    &selector_arc,
                    &resolver,
                    Some(bind_address.ip()),
                    services,
                )?;
                StagedQuicVariant::Stream(staged)
            }
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "QUIC variant mismatch during live update",
                ));
            }
        };

        Ok(StagedQuicUpdate {
            server_config,
            memory_bytes,
            selector: selector_arc,
            resolver,
            variant,
        })
    }

    pub(crate) fn commit_update(&mut self, update: StagedQuicUpdate) {
        for endpoint in &self.endpoints {
            endpoint.set_memory_bytes(update.memory_bytes);
            endpoint.set_server_config(Some(update.server_config.clone()));
        }
        self.selector.store(update.selector);
        self.resolver.store(update.resolver);
        match (&mut self.state, update.variant) {
            (
                PersistentQuicState::Xhttp { service, services },
                StagedQuicVariant::Xhttp {
                    config,
                    staged_inner,
                    resolver,
                },
            ) => {
                let inner = staged_inner.commit(services);
                let current = service.load_full();
                if matches!(current.try_update(config.clone(), inner.clone(), resolver.clone()), Ok(true)) {
                    // Reused in-place preserving active XHTTP sessions.
                } else if let Ok(replacement) =
                    crate::xhttp::XhttpServer::from_inner(config, inner, resolver)
                {
                    service.store(Arc::new(replacement));
                }
            }
            (PersistentQuicState::Hysteria2(live), StagedQuicVariant::Hysteria2(cfg)) => {
                live.store(Arc::new(cfg));
            }
            (PersistentQuicState::TuicV5(live), StagedQuicVariant::TuicV5(cfg)) => {
                live.store(Arc::new(cfg));
            }
            (
                PersistentQuicState::Stream { handler, services },
                StagedQuicVariant::Stream(staged),
            ) => {
                let next_handler = staged.commit(services);
                handler.store(Arc::new(HandlerBox(next_handler)));
            }
            _ => unreachable!("prepared QUIC variant mismatch"),
        }
    }

    pub(crate) async fn stop(mut self) {
        for endpoint in &self.endpoints {
            endpoint.close(0u32.into(), b"server listener stopped");
        }
        for task in &self.tasks {
            task.abort();
        }
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
        self.endpoints.clear();
        if let Err(error) = self.retirements.wait().await {
            log::debug!("QUIC listener retirement wait ended: {error}");
        }
    }
}

impl Drop for PersistentQuicHandle {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn start_quic_server(
    bind_address: SocketAddr,
    quic_server_config: Arc<dyn quinn::crypto::ServerConfig>,
    resolver: Arc<dyn Resolver>,
    server_handler: Arc<dyn TcpServerHandler>,
    num_endpoints: usize,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    let mut join_handles = vec![];
    let mut server_config = quinn::ServerConfig::with_crypto(quic_server_config);
    let memory_bytes = crate::resources::configure_quic(&mut server_config, 100, 0);
    for endpoint in crate::listener_tasks::QuicListener::bind_all(
        bind_address,
        server_config,
        num_endpoints,
        memory_bytes,
    )? {
        let resolver = resolver.clone();
        let server_handler = server_handler.clone();
        let join_handle = crate::network_tasks::spawn(async move {
            let mut tasks = crate::listener_tasks::ListenerTasks::immediate();
            loop {
                let conn = tokio::select! {
                    conn = endpoint.accept() => conn,
                    _ = tasks.join_next(), if !tasks.is_empty() => continue,
                };
                let Some(conn) = conn else { break };
                let Some(permit) =
                    crate::resources::try_connection(Some(conn.remote_address().ip()))
                else {
                    conn.refuse();
                    continue;
                };
                let conn = match conn.accept() {
                    Ok(conn) => conn,
                    Err(e) => {
                        debug!("QUIC accept failed: {e}");
                        continue;
                    }
                };
                let resolver = resolver.clone();
                let server_handler = server_handler.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(e) = process_connection(resolver, server_handler, conn).await {
                        error!("Connection ended with error: {e}");
                    }
                });
            }
        });

        join_handles.push(join_handle);
    }

    Ok(join_handles)
}

async fn process_connection(
    resolver: Arc<dyn Resolver>,
    server_handler: Arc<dyn TcpServerHandler>,
    conn: quinn::Connecting,
) -> std::io::Result<()> {
    let connection = conn.await?;
    let mut tasks = tokio::task::JoinSet::new();

    loop {
        let accepted = tokio::select! {
            result = connection.accept_bi() => result,
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
        };
        let stream = match accepted {
            Err(quinn::ConnectionError::ApplicationClosed { .. }) => {
                debug!("Connection closed");
                break;
            }
            Err(e) => {
                return Err(std::io::Error::other(format!("quic connection error: {e}")));
            }
            Ok(s) => s,
        };
        if crate::resources::limits()
            .max_streams_per_connection
            .is_some_and(|limit| tasks.len() >= limit)
        {
            continue;
        }
        let cloned_resolver = resolver.clone();
        let cloned_handler = server_handler.clone();
        let peer = connection.remote_address();
        crate::network_tasks::spawn_in(&mut tasks, async move {
            if let Err(e) = process_streams(cloned_resolver, cloned_handler, stream, peer).await {
                error!("Failed to process streams: {e}");
            }
        });
    }

    Ok(())
}

async fn process_connection_live(
    resolver: LiveResolver,
    server_handler: Arc<dyn TcpServerHandler>,
    conn: quinn::Connecting,
) -> std::io::Result<()> {
    let connection = conn.await?;
    let mut tasks = tokio::task::JoinSet::new();

    loop {
        let accepted = tokio::select! {
            result = connection.accept_bi() => result,
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
        };
        let stream = match accepted {
            Err(quinn::ConnectionError::ApplicationClosed { .. }) => {
                debug!("Connection closed");
                break;
            }
            Err(e) => {
                return Err(std::io::Error::other(format!("quic connection error: {e}")));
            }
            Ok(s) => s,
        };
        if crate::resources::limits()
            .max_streams_per_connection
            .is_some_and(|limit| tasks.len() >= limit)
        {
            continue;
        }
        let cloned_resolver = resolver.clone();
        let cloned_handler = server_handler.clone();
        let peer = connection.remote_address();
        crate::network_tasks::spawn_in(&mut tasks, async move {
            if let Err(e) = crate::tcp::tcp_server::process_stream_live(
                QuicStream::from(stream.0, stream.1).with_peer(peer),
                cloned_handler,
                ResolverSource::Live(cloned_resolver),
            )
            .await
            {
                error!("Failed to process streams: {e}");
            }
        });
    }

    Ok(())
}

async fn process_streams(
    resolver: Arc<dyn Resolver>,
    server_handler: Arc<dyn TcpServerHandler>,
    (send, recv): (quinn::SendStream, quinn::RecvStream),
    peer: std::net::SocketAddr,
) -> std::io::Result<()> {
    crate::tcp::tcp_server::process_stream(
        QuicStream::from(send, recv).with_peer(peer),
        server_handler,
        resolver,
    )
    .await
}

pub async fn start_quic_servers(
    config: ResolvedServerConfig,
    resolver: Arc<dyn Resolver>,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    let ResolvedServerConfig {
        bind_location,
        quic_settings,
        protocol,
        rules,
        sniff,
        route_only,
        ..
    } = config;

    println!("Starting {} QUIC server at {}", protocol, bind_location);

    let rules = rules.into_vec();
    // A direct entry must always exist
    assert!(!rules.is_empty());

    let bind_addresses = match bind_location {
        BindLocation::Unspecified {} => {
            return Err(std::io::Error::other("QUIC listener requires an address"));
        }
        // TODO: switch to non-blocking resolve?
        BindLocation::Address(addresses) => {
            let mut bind_addresses = Vec::new();
            for address in addresses.into_vec() {
                bind_addresses.extend(address.to_socket_addrs()?);
            }
            bind_addresses
        }
        BindLocation::Path(_) => {
            return Err(std::io::Error::other(
                "Cannot listen on path, QUIC does not have unix domain socket support",
            ));
        }
    };

    let ServerQuicConfig {
        certificate_source: _,
        certificate_binding,
        key_exchange_groups,
        cert,
        key,
        client_ca_certs,
        alpn_protocols,
        client_fingerprints,
        ech_key,
        ech_config,
        num_endpoints,
    } = quic_settings.unwrap();
    if let ResolvedServerProxyConfig::TuicV5 {
        zero_rtt_handshake, ..
    } = &protocol
    {
        key_exchange_groups.validate_zero_rtt(*zero_rtt_handshake)?;
    }

    // Certificates are already embedded as PEM data during config validation
    let cert_bytes = cert.as_bytes().to_vec();
    let key_bytes = key.as_bytes().to_vec();

    let mut processed_ca_certs = Vec::with_capacity(client_ca_certs.len());
    for cert in client_ca_certs.into_iter() {
        processed_ca_certs.push(cert.as_bytes().to_vec());
    }

    let alpn_protocols = if matches!(protocol, ResolvedServerProxyConfig::Xhttp(_))
        && alpn_protocols.is_unspecified()
    {
        vec!["h3".to_owned()]
    } else {
        alpn_protocols.into_vec()
    };
    let mut server_config = try_create_server_config_with_source(
        &cert_bytes,
        &key_bytes,
        processed_ca_certs,
        &alpn_protocols,
        &client_fingerprints.into_vec(),
        &key_exchange_groups,
        certificate_binding.as_ref(),
    )?;
    server_config.ech_configs =
        crate::certificates::ech::parse_server_ech_configs(ech_key.as_deref(), ech_config.as_deref())?;
    // QUIC manages early data separately; its TLS limit must be zero or u32::MAX.
    if !key_exchange_groups.requires_hybrid() {
        server_config.max_early_data_size = u32::MAX;
    }
    let server_config = Arc::new(server_config);

    let quic_server_config = crate::certificates::quic_config(server_config, certificate_binding)?;

    let client_proxy_selector = Arc::new(
        create_tcp_client_proxy_selector(rules.clone(), resolver.clone())?
            .with_sniff(sniff)
            .with_route_only(route_only)
            // tunnix: client DNS is answered by the server's resolver.
            .with_dns_interception(resolver.clone(), crate::tunnix::dns_hijack()),
    );

    let mut handles = vec![];

    match protocol {
        ResolvedServerProxyConfig::Xhttp(config) => {
            if !matches!(
                config.http_version,
                crate::config::xhttp::XhttpVersion::Auto | crate::config::xhttp::XhttpVersion::H3
            ) {
                return Err(std::io::Error::other("QUIC XHTTP requires HTTP/3"));
            }
            if alpn_protocols != ["h3"] {
                return Err(std::io::Error::other("QUIC XHTTP ALPN must be h3"));
            }
            let max_requests = config.limits.request_limit().min(u32::MAX as usize) as u32;
            let service = Arc::new(crate::xhttp::XhttpServer::new(
                config,
                &client_proxy_selector,
                &resolver,
                None,
            )?);
            let mut endpoints = Vec::new();
            for address in bind_addresses {
                let mut config = quinn::ServerConfig::with_crypto(quic_server_config.clone());
                let memory_bytes = crate::resources::configure_quic(&mut config, max_requests, 16);
                let transport = Arc::get_mut(&mut config.transport).unwrap();
                transport
                    .max_concurrent_bidi_streams(max_requests.into())
                    .max_concurrent_uni_streams(16u32.into())
                    .datagram_receive_buffer_size(None)
                    .datagram_send_buffer_size(0);
                endpoints.extend(crate::listener_tasks::QuicListener::bind_all(
                    address,
                    config,
                    num_endpoints,
                    memory_bytes,
                )?);
            }
            for endpoint in endpoints {
                let service = service.clone();
                handles.push(crate::network_tasks::spawn(async move {
                    let mut tasks = crate::listener_tasks::ListenerTasks::immediate();
                    loop {
                        let incoming = tokio::select! {
                            incoming = endpoint.accept() => incoming,
                            _ = tasks.join_next(), if !tasks.is_empty() => continue,
                        };
                        let Some(incoming) = incoming else {
                            break;
                        };
                        let Some(permit) =
                            crate::resources::try_connection(Some(incoming.remote_address().ip()))
                        else {
                            incoming.refuse();
                            continue;
                        };
                        let service = service.clone();
                        tasks.spawn(async move {
                            let _permit = permit;
                            if let Ok(connecting) = incoming.accept()
                                && let Ok(connection) = connecting.await
                                && let Err(error) = service.serve_h3(connection).await
                            {
                                log::debug!("XHTTP H3 carrier ended: {error}");
                            }
                        });
                    }
                }));
            }
        }
        ResolvedServerProxyConfig::Hysteria2 {
            password,
            udp_enabled,
            up_mbps,
            down_mbps,
            ignore_client_bandwidth,
        } => {
            // TODO: hash password instead of passing directly
            let hysteria2_password: Arc<str> = password.into();
            let bandwidth = crate::hysteria2_server::Hysteria2Bandwidth {
                up_mbps,
                down_mbps,
                ignore_client_bandwidth,
            };

            for bind_address in bind_addresses.into_iter() {
                let quic_server_config = quic_server_config.clone();
                let client_proxy_selector = client_proxy_selector.clone();
                let resolver = resolver.clone();
                let result = crate::hysteria2_server::start_hysteria2_server(
                    bind_address,
                    quic_server_config,
                    hysteria2_password.clone(),
                    client_proxy_selector,
                    resolver,
                    num_endpoints,
                    udp_enabled,
                    bandwidth,
                )
                .await;
                collect_started_listeners(&mut handles, result).await?;
            }
        }
        ResolvedServerProxyConfig::TuicV5 {
            uuid,
            password,
            zero_rtt_handshake,
            congestion_control,
        } => {
            let uuid: Arc<[u8]> = parse_uuid(&uuid)?.into();
            let password: Arc<str> = password.into();
            for bind_address in bind_addresses.into_iter() {
                let quic_server_config = quic_server_config.clone();
                let client_proxy_selector = client_proxy_selector.clone();
                let resolver = resolver.clone();
                let result = crate::tuic_server::start_tuic_server(
                    bind_address,
                    quic_server_config,
                    uuid.clone(),
                    password.clone(),
                    client_proxy_selector,
                    resolver,
                    num_endpoints,
                    zero_rtt_handshake,
                    congestion_control.clone(),
                )
                .await;
                collect_started_listeners(&mut handles, result).await?;
            }
        }
        tcp_protocol => {
            // Shares protocol state across ports without reusing an interface-specific UDP bind IP.
            let mut handlers: HashMap<IpAddr, Arc<dyn TcpServerHandler>> = HashMap::new();
            let mut services = HandlerServices::default();
            // Construct every handler before spawning listeners so errors cannot detach tasks.
            for bind_address in &bind_addresses {
                if let std::collections::hash_map::Entry::Vacant(entry) =
                    handlers.entry(bind_address.ip())
                {
                    entry.insert(
                        create_tcp_server_handler_shared(
                            tcp_protocol.clone(),
                            &client_proxy_selector,
                            &resolver,
                            Some(bind_address.ip()),
                            &mut services,
                        )?
                        .into(),
                    );
                }
            }
            for bind_address in bind_addresses.into_iter() {
                let tcp_handler = handlers[&bind_address.ip()].clone();
                let quic_server_config = quic_server_config.clone();
                let resolver = resolver.clone();
                let result = start_quic_server(
                    bind_address,
                    quic_server_config,
                    resolver,
                    tcp_handler,
                    num_endpoints,
                )
                .await;

                collect_started_listeners(&mut handles, result).await?;
            }
        }
    }

    Ok(handles)
}

async fn collect_started_listeners(
    handles: &mut Vec<JoinHandle<()>>,
    result: std::io::Result<Vec<JoinHandle<()>>>,
) -> std::io::Result<()> {
    match result {
        Ok(started) => {
            handles.extend(started);
            Ok(())
        }
        Err(error) => {
            for handle in handles.iter() {
                handle.abort();
            }
            for handle in handles.drain(..) {
                let _ = handle.await;
            }
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::NetLocation;
    use crate::config::{ResolvedRuleConfig, Transport};
    use crate::option_util::{NoneOrSome, OneOrSome};
    use crate::resolver::NativeResolver;
    use std::time::Duration;

    async fn assert_partial_startup_cleanup(protocol: ResolvedServerProxyConfig) {
        let first = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let first_addr = first.local_addr().unwrap();
        let occupied = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let occupied_addr = occupied.local_addr().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut rule = ResolvedRuleConfig::default();
        rule.compile(&mut crate::rules::Compiler::default())
            .unwrap();
        let config = ResolvedServerConfig {
            name: None,
            sniff: false,
            route_only: false,
            bind_location: BindLocation::Address(OneOrSome::Some(
                [first_addr, occupied_addr]
                    .into_iter()
                    .map(|addr| NetLocation::from_ip_addr(addr.ip(), addr.port()).into())
                    .collect(),
            )),
            protocol,
            transport: Transport::Quic,
            tcp_settings: None,
            quic_settings: Some(ServerQuicConfig {
                certificate_source: None,
                certificate_binding: None,
                key_exchange_groups: Default::default(),
                cert: cert.cert.pem(),
                key: cert.signing_key.serialize_pem(),
                alpn_protocols: NoneOrSome::One("h3".into()),
                client_ca_certs: NoneOrSome::None,
                client_fingerprints: NoneOrSome::None,
                ech_key: None,
                ech_config: None,
                num_endpoints: 2,
            }),
            rules: NoneOrSome::One(rule),
            dns: None,
        };
        drop(first);
        let error = start_quic_servers(config, Arc::new(NativeResolver::new()))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if let Ok(socket) = std::net::UdpSocket::bind(first_addr) {
                    break socket;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("partial startup left the first QUIC address bound");
    }

    #[tokio::test]
    async fn partial_hysteria2_startup_releases_earlier_listeners() {
        assert_partial_startup_cleanup(ResolvedServerProxyConfig::Hysteria2 {
            password: "password".into(),
            udp_enabled: true,
            up_mbps: 0,
            down_mbps: 0,
            ignore_client_bandwidth: true,
        })
        .await;
    }

    #[tokio::test]
    async fn partial_tuic_startup_releases_earlier_listeners() {
        assert_partial_startup_cleanup(ResolvedServerProxyConfig::TuicV5 {
            uuid: "550e8400-e29b-41d4-a716-446655440000".into(),
            password: "password".into(),
            zero_rtt_handshake: false,
            congestion_control: None,
        })
        .await;
    }

    #[tokio::test]
    async fn partial_generic_quic_startup_releases_earlier_listeners() {
        assert_partial_startup_cleanup(ResolvedServerProxyConfig::Http {
            username: None,
            password: None,
        })
        .await;
    }
}
