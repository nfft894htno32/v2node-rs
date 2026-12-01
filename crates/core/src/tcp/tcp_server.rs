use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::Duration;

use log::{debug, error, warn};
use tokio::io::AsyncWriteExt;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::tcp_client_handler_factory::create_tcp_client_proxy_selector;

use crate::async_stream::{AsyncFlushMessage, AsyncMessageStream, AsyncStream};
use crate::client_proxy_selector::ResolverSource;
use crate::config::{BindLocation, ResolvedConfig, ResolvedServerConfig, TcpConfig, Transport};
use crate::copy_bidirectional::copy_bidirectional;
use crate::copy_bidirectional_message::copy_bidirectional_message;
use crate::quic_server::start_quic_servers;
use crate::resolver::Resolver;
use crate::routing::{ServerStream, run_udp_routing_live_with_meter};
use crate::socket_util::{new_tcp_listener, set_tcp_keepalive};
use crate::tcp::tcp_handler::{TcpClientSetupResult, TcpServerHandler, TcpServerSetupResult};
use crate::util::write_all;

async fn send_connect_failure(
    stream: &mut Box<dyn AsyncStream>,
    response: Option<fn(std::io::ErrorKind) -> Vec<u8>>,
    kind: std::io::ErrorKind,
) {
    let _ = timeout(crate::util::SHUTDOWN_TIMEOUT, async {
        if let Some(response) = response
            && stream.write_all(&response(kind)).await.is_ok()
        {
            let _ = stream.flush().await;
        }
        stream.shutdown().await
    })
    .await;
}

pub(crate) struct TcpListenerLive {
    pub tcp_config: TcpConfig,
    pub resolver: ResolverSource,
    pub handler: Arc<dyn TcpServerHandler>,
}

pub(crate) struct PersistentTcpHandle {
    #[allow(dead_code)]
    listener: Arc<tokio::net::TcpListener>,
    live: Arc<arc_swap::ArcSwap<TcpListenerLive>>,
    services: super::tcp_server_handler_factory::HandlerServices,
    task: Option<JoinHandle<()>>,
}

pub(crate) struct StagedTcpUpdate {
    staged: super::tcp_server_handler_factory::StagedHandlerBuild,
    tcp_config: TcpConfig,
    #[allow(dead_code)]
    resolver: Arc<dyn Resolver>,
}

impl PersistentTcpHandle {
    pub(crate) fn spawn(
        listener: Arc<tokio::net::TcpListener>,
        config: &ResolvedServerConfig,
        bind_ip: IpAddr,
        resolver: Arc<dyn Resolver>,
        admission: Option<tokio_util::sync::CancellationToken>,
    ) -> std::io::Result<Self> {
        let mut services = super::tcp_server_handler_factory::HandlerServices::new_live(resolver.clone());
        let tcp_config = config.tcp_settings.clone().unwrap_or_default();
        let selector = Arc::new(
            create_tcp_client_proxy_selector(config.rules.clone().into_vec(), resolver.clone())?
                .with_sniff(config.sniff)
                .with_route_only(config.route_only)
                .with_dns_interception(resolver.clone(), crate::tunnix::dns_hijack()),
        );
        let staged = super::tcp_server_handler_factory::stage_tcp_server_handler_update(
            config.protocol.clone(),
            &selector,
            &resolver,
            Some(bind_ip),
            &services,
        )?;
        let handler = staged.commit(&mut services);
        let live_resolver = services
            .live_resolver()
            .map(ResolverSource::Live)
            .unwrap_or_else(|| ResolverSource::Static(resolver));
        let live = Arc::new(arc_swap::ArcSwap::from_pointee(TcpListenerLive {
            tcp_config,
            resolver: live_resolver,
            handler,
        }));
        let listener_cloned = listener.clone();
        let live_cloned = live.clone();
        let task = crate::network_tasks::spawn(async move {
            if let Some(admission) = admission {
                admission.cancelled().await;
            }
            if let Err(error) = run_tcp_server_live(listener_cloned, live_cloned).await {
                error!("TCP listener stopped: {error}");
            }
        });
        Ok(Self {
            listener,
            live,
            services,
            task: Some(task),
        })
    }

    pub(crate) fn prepare_update(
        &self,
        config: &ResolvedServerConfig,
        bind_ip: IpAddr,
        resolver: Arc<dyn Resolver>,
    ) -> std::io::Result<StagedTcpUpdate> {
        let tcp_config = config.tcp_settings.clone().unwrap_or_default();
        let selector = Arc::new(
            create_tcp_client_proxy_selector(config.rules.clone().into_vec(), resolver.clone())?
                .with_sniff(config.sniff)
                .with_route_only(config.route_only)
                .with_dns_interception(resolver.clone(), crate::tunnix::dns_hijack()),
        );
        let staged = super::tcp_server_handler_factory::stage_tcp_server_handler_update(
            config.protocol.clone(),
            &selector,
            &resolver,
            Some(bind_ip),
            &self.services,
        )?;
        Ok(StagedTcpUpdate {
            staged,
            tcp_config,
            resolver,
        })
    }

    pub(crate) fn commit_update(&mut self, update: StagedTcpUpdate) {
        let handler = update.staged.commit(&mut self.services);
        let live_resolver = self.live.load().resolver.clone();
        self.live.store(Arc::new(TcpListenerLive {
            tcp_config: update.tcp_config,
            resolver: live_resolver,
            handler,
        }));
    }

    #[allow(dead_code)]
    pub(crate) fn listener(&self) -> &Arc<tokio::net::TcpListener> {
        &self.listener
    }

    pub(crate) async fn stop(mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for PersistentTcpHandle {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

async fn run_tcp_server_live(
    listener: Arc<tokio::net::TcpListener>,
    live: Arc<arc_swap::ArcSwap<TcpListenerLive>>,
) -> std::io::Result<()> {
    let mut tasks = crate::listener_tasks::ListenerTasks::new();

    loop {
        let accepted = tokio::select! {
            result = listener.accept() => result,
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
        };
        let (stream, addr) = match accepted {
            Ok(v) => v,
            Err(e) => {
                error!("Accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(permit) = crate::resources::try_connection(Some(addr.ip())) else {
            continue;
        };

        let snap = live.load_full();
        if let Err(e) = set_tcp_keepalive(
            &stream,
            std::time::Duration::from_secs(300),
            std::time::Duration::from_secs(60),
        ) {
            error!("Failed to set TCP keepalive: {e}");
        }

        if snap.tcp_config.no_delay && let Err(e) = stream.set_nodelay(true) {
            error!("Failed to set TCP nodelay: {e}");
        }

        let accept_proxy_protocol = snap.tcp_config.accept_proxy_protocol;
        let cloned_resolver = snap.resolver.clone();
        let cloned_handler = snap.handler.clone();
        tasks.spawn(async move {
            let _permit = permit;
            let (effective_addr, wrapped_stream): (SocketAddr, Box<dyn AsyncStream>) =
                if accept_proxy_protocol {
                    match super::proxy_protocol::accept_proxy_protocol(stream).await {
                        Ok((parsed, wrapped)) => (parsed.unwrap_or(addr), wrapped),
                        Err(e) => {
                            if crate::tunnix::is_client_gone(&e) {
                                debug!("{}:{} closed during PROXY header: {}", addr.ip(), addr.port(), e);
                            } else {
                                warn!("{}:{} invalid PROXY protocol header: {}", addr.ip(), addr.port(), e);
                            }
                            return;
                        }
                    }
                } else {
                    (addr, Box::new(stream))
                };
            let meter = crate::tunnix::ConnMeter::new(Some(effective_addr));
            let stream = crate::tunnix::MeteredStream::new(wrapped_stream, meter.clone());
            let result = crate::tunnix::meter::scope(
                meter,
                process_stream_live(stream, cloned_handler, cloned_resolver),
            )
            .await;
            if let Err(e) = result {
                if crate::tunnix::is_client_gone(&e) {
                    debug!("{}:{} closed by client: {}", effective_addr.ip(), effective_addr.port(), e);
                } else {
                    warn!("{}:{} finished with error: {}", effective_addr.ip(), effective_addr.port(), e);
                }
            } else {
                debug!("{}:{} finished successfully", effective_addr.ip(), effective_addr.port());
            }
        });
    }
}

async fn run_tcp_server(
    listener: Arc<tokio::net::TcpListener>,
    tcp_config: TcpConfig,
    resolver: Arc<dyn Resolver>,
    server_handler: Arc<dyn TcpServerHandler>,
) -> std::io::Result<()> {
    let TcpConfig {
        no_delay,
        accept_proxy_protocol,
    } = tcp_config;

    let mut tasks = crate::listener_tasks::ListenerTasks::new();

    loop {
        let accepted = tokio::select! {
            result = listener.accept() => result,
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
        };
        let (stream, addr) = match accepted {
            Ok(v) => v,
            Err(e) => {
                error!("Accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(permit) = crate::resources::try_connection(Some(addr.ip())) else {
            continue;
        };

        if let Err(e) = set_tcp_keepalive(
            &stream,
            std::time::Duration::from_secs(300),
            std::time::Duration::from_secs(60),
        ) {
            error!("Failed to set TCP keepalive: {e}");
        }

        if no_delay && let Err(e) = stream.set_nodelay(true) {
            error!("Failed to set TCP nodelay: {e}");
        }

        let cloned_resolver = resolver.clone();
        let cloned_handler = server_handler.clone();
        tasks.spawn(async move {
            let _permit = permit;
            let (effective_addr, wrapped_stream): (SocketAddr, Box<dyn AsyncStream>) =
                if accept_proxy_protocol {
                    match super::proxy_protocol::accept_proxy_protocol(stream).await {
                        Ok((parsed, wrapped)) => (parsed.unwrap_or(addr), wrapped),
                        Err(e) => {
                            if crate::tunnix::is_client_gone(&e) {
                                debug!("{}:{} closed during PROXY header: {}", addr.ip(), addr.port(), e);
                            } else {
                                warn!("{}:{} invalid PROXY protocol header: {}", addr.ip(), addr.port(), e);
                            }
                            return;
                        }
                    }
                } else {
                    (addr, Box::new(stream))
                };
            // tunnix: meter every accepted connection; handlers bind the user after auth.
            let meter = crate::tunnix::ConnMeter::new(Some(effective_addr));
            let stream = crate::tunnix::MeteredStream::new(wrapped_stream, meter.clone());
            let result = crate::tunnix::meter::scope(
                meter,
                process_stream(stream, cloned_handler, cloned_resolver),
            )
            .await;
            // tunnix: routine client disconnects at debug level, other failures as warnings.
            if let Err(e) = result {
                if crate::tunnix::is_client_gone(&e) {
                    debug!("{}:{} closed by client: {}", effective_addr.ip(), effective_addr.port(), e);
                } else {
                    warn!("{}:{} finished with error: {}", effective_addr.ip(), effective_addr.port(), e);
                }
            } else {
                debug!("{}:{} finished successfully", effective_addr.ip(), effective_addr.port());
            }
        });
    }
}

#[cfg(target_family = "unix")]
async fn run_unix_server(
    listener: tokio::net::UnixListener,
    resolver: Arc<dyn Resolver>,
    server_handler: Arc<dyn TcpServerHandler>,
) -> std::io::Result<()> {
    let mut tasks = crate::listener_tasks::ListenerTasks::new();

    loop {
        let accepted = tokio::select! {
            result = listener.accept() => result,
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
        };
        let (stream, addr) = match accepted {
            Ok(v) => v,
            Err(e) => {
                error!("Accept failed: {e:?}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(permit) = crate::resources::try_connection(None) else {
            continue;
        };

        let cloned_resolver = resolver.clone();
        let cloned_handler = server_handler.clone();
        tasks.spawn(async move {
            let _permit = permit;
            if let Err(e) = process_stream(stream, cloned_handler, cloned_resolver).await {
                // tunnix: routine client disconnects at debug level, other failures as warnings.
                if crate::tunnix::is_client_gone(&e) {
                    debug!("{addr:?} closed by client: {e}");
                } else {
                    warn!("{addr:?} finished with error: {e}");
                }
            } else {
                debug!("{addr:?} finished successfully");
            }
        });
    }
}

async fn setup_server_stream<AS>(
    stream: AS,
    server_handler: Arc<dyn TcpServerHandler>,
) -> std::io::Result<TcpServerSetupResult>
where
    AS: AsyncStream + 'static,
{
    let server_stream = Box::new(stream);
    server_handler.setup_server_stream(server_stream).await
}

pub async fn process_stream<AS>(
    stream: AS,
    server_handler: Arc<dyn TcpServerHandler>,
    resolver: Arc<dyn Resolver>,
) -> std::io::Result<()>
where
    AS: AsyncStream + 'static,
{
    process_stream_live(stream, server_handler, ResolverSource::Static(resolver)).await
}

pub(crate) async fn process_stream_live<AS>(
    stream: AS,
    server_handler: Arc<dyn TcpServerHandler>,
    resolver: ResolverSource,
) -> std::io::Result<()>
where
    AS: AsyncStream + 'static,
{
    let permit = crate::resources::try_stream().ok_or_else(crate::resources::exhausted)?;
    process_stream_with_permit_live(
        stream,
        server_handler,
        resolver,
        permit,
        Duration::from_secs(60),
    )
    .await
}

pub(crate) async fn process_stream_with_permit<AS: AsyncStream + 'static>(
    stream: AS,
    server_handler: Arc<dyn TcpServerHandler>,
    resolver: Arc<dyn Resolver>,
    permit: crate::resources::BudgetPermit,
    setup_timeout: Duration,
) -> std::io::Result<()> {
    process_stream_with_permit_live(
        stream,
        server_handler,
        ResolverSource::Static(resolver),
        permit,
        setup_timeout,
    )
    .await
}

async fn process_stream_with_permit_live<AS: AsyncStream + 'static>(
    stream: AS,
    server_handler: Arc<dyn TcpServerHandler>,
    resolver_source: ResolverSource,
    _permit: crate::resources::BudgetPermit,
    setup_timeout: Duration,
) -> std::io::Result<()> {
    let resolver = resolver_source.load_full();
    let source = stream.peer_addr();
    let setup_server_stream_future =
        timeout(setup_timeout, setup_server_stream(stream, server_handler));

    let setup_result = match setup_server_stream_future.await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            return Err(std::io::Error::new(
                e.kind(),
                format!("failed to setup server stream: {e}"),
            ));
        }
        Err(elapsed) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("server setup timed out: {elapsed}"),
            ));
        }
    };

    match setup_result {
        TcpServerSetupResult::TcpForward {
            remote_location,
            stream: mut server_stream,
            need_initial_flush: server_need_initial_flush,
            proxy_selector,
            mut connection_success_response,
            mut connection_failure_response,
            initial_remote_data,
        } => {
            let setup_client_stream_future = async {
                let route = timeout(setup_timeout, async {
                    let prepared = super::ingress::PreparedTcp::new(
                        &proxy_selector,
                        remote_location.clone(),
                        initial_remote_data.map_or_else(Vec::new, |data| data.into_vec()),
                    )?
                    .with_source(server_stream.peer_addr().or(source));
                    if prepared.needs_sniff_read() {
                        crate::util::timeout_stream_setup(async {
                            let response = connection_success_response.take();
                            connection_failure_response = None;
                            let flush = response.is_some() || server_need_initial_flush;
                            if let Some(data) = response {
                                write_all(&mut server_stream, &data).await?;
                            }
                            if flush {
                                server_stream.flush().await?;
                            }
                            Ok(())
                        })
                        .await?;
                    }
                    prepared
                        .route(&mut server_stream, &proxy_selector, &resolver)
                        .await
                })
                .await?;
                match route {
                    Ok(route) => timeout(setup_timeout, route.connect(&resolver)).await,
                    Err(error) => Ok(Err(error)),
                }
            };

            let routed = match setup_client_stream_future.await {
                Ok(Ok(routed)) => routed,
                Ok(Err(e)) => {
                    send_connect_failure(&mut server_stream, connection_failure_response, e.kind())
                        .await;
                    return Err(std::io::Error::new(
                        e.kind(),
                        format!("failed to setup client stream to {remote_location}: {e}"),
                    ));
                }
                Err(elapsed) => {
                    send_connect_failure(
                        &mut server_stream,
                        connection_failure_response,
                        std::io::ErrorKind::TimedOut,
                    )
                    .await;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("client setup to {remote_location} timed out: {elapsed}"),
                    ));
                }
            };
            drop(proxy_selector);
            drop(resolver);
            drop(resolver_source);
            let Some(TcpClientSetupResult {
                mut client_stream,
                early_data,
            }) = routed.setup
            else {
                send_connect_failure(
                    &mut server_stream,
                    connection_failure_response,
                    std::io::ErrorKind::PermissionDenied,
                )
                .await;
                return Ok(());
            };
            log::debug!("TCP setup completed for {}", routed.wire_destination);

            // tunnix: bill the payload exchanged with the destination, as Xray does.
            let meter = crate::tunnix::meter::current_bound();
            if let Some(meter) = &meter {
                client_stream = crate::tunnix::meter::payload_stream(client_stream, meter);
            }

            let flow = client_stream.flow().cloned();
            crate::control::tracked_stream::during_flow(
                flow.as_deref(),
                crate::util::timeout_stream_setup(async {
                    let flush_server = server_need_initial_flush || early_data.is_some();
                    if let Some(data) = connection_success_response {
                        write_all(&mut server_stream, &data).await?;
                    }
                    if let Some(data) = early_data {
                        let len = data.len();
                        write_all(&mut server_stream, &data).await?;
                        if let Some(meter) = &meter {
                            meter.count_down(len);
                        }
                    }
                    if flush_server {
                        server_stream.flush().await?;
                    }
                    if !routed.is_local_dns && !routed.prefix.is_empty() {
                        write_all(&mut client_stream, &routed.prefix).await?;
                        client_stream.flush().await?;
                    }
                    Ok(())
                }),
            )
            .await?;
            // Local DNS can produce replies before it consumes a pipelined prefix.
            if routed.is_local_dns {
                server_stream = Box::new(crate::prepend_stream::PrependStream::new(
                    server_stream,
                    Some(routed.prefix.into_boxed_slice()),
                ));
            } else {
                drop(routed.prefix);
            }

            let copy_result =
                copy_bidirectional(&mut server_stream, &mut client_stream, false, false).await;

            crate::util::shutdown_stream_pair(&mut server_stream, &mut client_stream).await;

            copy_result?;
            Ok(())
        }
        TcpServerSetupResult::BidirectionalUdp {
            remote_location,
            stream: server_stream,
            need_initial_flush: mut server_need_initial_flush,
            proxy_selector,
        } => {
            let mut server_stream = crate::routing::ingress::PeekMessageStream::new(server_stream);
            let setup = crate::util::timeout_stream_setup(async {
                let prepared =
                    crate::routing::ingress::PreparedUdp::new(&proxy_selector, remote_location)?;
                if prepared.needs_sniff(&proxy_selector) && server_need_initial_flush {
                    futures::future::poll_fn(|cx| {
                        std::pin::Pin::new(&mut server_stream).poll_flush_message(cx)
                    })
                    .await?;
                    server_need_initial_flush = false;
                }
                let source = crate::tunnix::meter::current()
                    .and_then(|m| m.peer())
                    .or(source);
                prepared
                    .route(&mut server_stream, &proxy_selector, &resolver)
                    .await?
                    .with_source(source)
                    .connect(&resolver)
                    .await
                    .map(|setup| setup.stream)
            })
            .await
            .map_err(|error| {
                if crate::routing::ingress::is_policy_block(&error) {
                    std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "Blocked bidirectional udp forward",
                    )
                } else {
                    error
                }
            });
            let client_stream = match setup {
                Ok(stream) => match crate::tunnix::meter::current_bound() {
                    Some(meter) => crate::tunnix::meter::payload_message_stream(stream, &meter),
                    None => stream,
                },
                Err(error) => {
                    crate::util::shutdown_message_stream(&mut server_stream).await;
                    return Err(error);
                }
            };
            drop(proxy_selector);
            drop(resolver);
            drop(resolver_source);
            run_udp_copy(
                server_stream,
                client_stream,
                server_need_initial_flush,
                false,
            )
            .await
        }
        TcpServerSetupResult::MultiDirectionalUdp {
            stream: server_stream,
            need_initial_flush,
            proxy_selector,
        } => {
            // Per-destination routing: each packet is routed based on its destination
            run_udp_routing_live_with_meter(
                ServerStream::Targeted(server_stream),
                proxy_selector,
                resolver_source,
                need_initial_flush,
                crate::tunnix::meter::current_bound(),
            )
            .await
        }
        TcpServerSetupResult::SessionBasedUdp {
            stream: server_stream,
            need_initial_flush,
            proxy_selector,
        } => {
            // Per-destination routing: each session is routed based on its destination
            run_udp_routing_live_with_meter(
                ServerStream::Session(server_stream),
                proxy_selector,
                resolver_source,
                need_initial_flush,
                crate::tunnix::meter::current_bound(),
            )
            .await
        }
        TcpServerSetupResult::Session(session) => {
            drop(resolver);
            drop(resolver_source);
            session.await;
            Ok(())
        }
    }
}

/// Unified function to run the appropriate UDP copy based on the setup result.
/// Copy messages bidirectionally between server and client message streams.
///
/// After the copy completes (whether successfully or with an error), both streams
/// are shut down to ensure proper cleanup and FIN frames are sent.
#[inline]
pub async fn run_udp_copy<S: AsyncMessageStream, C: AsyncMessageStream>(
    mut server_stream: S,
    mut client_stream: C,
    server_need_initial_flush: bool,
    client_need_initial_flush: bool,
) -> std::io::Result<()> {
    let server_flow = server_stream.flow().cloned();
    let client_flow = client_stream.flow().cloned();
    let copy_result = crate::control::tracked_stream::during_flows(
        server_flow.as_deref(),
        client_flow.as_deref(),
        copy_bidirectional_message(
            &mut server_stream,
            &mut client_stream,
            server_need_initial_flush,
            client_need_initial_flush,
        ),
    )
    .await;

    crate::control::tracked_stream::finish_shutdown(
        server_flow.as_deref(),
        client_flow.as_deref(),
        async {
            futures::join!(
                crate::util::shutdown_message_stream(&mut server_stream),
                crate::util::shutdown_message_stream(&mut client_stream),
            );
        },
    )
    .await;

    copy_result
}

#[cfg(any(test, target_os = "android", target_os = "ios"))]
pub async fn start_servers(
    config: ResolvedConfig,
    resolver: Arc<dyn Resolver>,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    start_servers_with_listeners(config, resolver, &mut TcpListeners::default()).await
}

/// Socket ownership is independent of handlers and routing generations.
#[derive(Default)]
pub(crate) struct TcpListeners {
    sockets: HashMap<SocketAddr, Arc<tokio::net::TcpListener>>,
    // Automatic ports participate in overlap checks without extending socket ownership.
    automatic_sockets: Vec<Weak<tokio::net::TcpListener>>,
    pub(crate) admission: Option<tokio_util::sync::CancellationToken>,
}

impl TcpListeners {
    #[allow(dead_code)]
    pub(crate) fn prepare(
        configs: &[ResolvedConfig],
        previous: &Self,
        retiring_http: &[SocketAddr],
    ) -> std::io::Result<Self> {
        let mut next = Self::default();
        next.defer_admission();
        let mut seen = std::collections::HashSet::new();
        for config in configs {
            let ResolvedConfig::Server(server) = config;
            if server.transport != Transport::Tcp {
                continue;
            }
            let BindLocation::Address(addresses) = &server.bind_location else {
                continue;
            };
            for address in addresses.iter() {
                for address in address.to_socket_addrs()? {
                    if address.port() == 0 {
                        continue;
                    }
                    if !seen.insert(address) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::AddrInUse,
                            format!("duplicate TCP listener at {address}"),
                        ));
                    }
                    if let Some(listener) = previous.sockets.get(&address) {
                        next.sockets.insert(address, listener.clone());
                        continue;
                    }
                    let automatic_addresses = previous
                        .automatic_sockets
                        .iter()
                        .filter_map(Weak::upgrade)
                        .filter_map(|listener| listener.local_addr().ok());
                    let overlaps_retiring_listener = previous
                        .sockets
                        .values()
                        .filter_map(|listener| listener.local_addr().ok())
                        .chain(automatic_addresses)
                        .chain(retiring_http.iter().copied())
                        .any(|bound| {
                            let bound_ip = bound.ip().to_canonical();
                            let requested_ip = address.ip().to_canonical();
                            bound.port() == address.port()
                                && (bound_ip == requested_ip
                                    || bound_ip.is_unspecified()
                                    || requested_ip.is_unspecified())
                        });
                    // SO_REUSEADDR may permit overlapping binds before the old socket retires.
                    if overlaps_retiring_listener {
                        continue;
                    }
                    next.bind(address)?;
                }
            }
        }
        Ok(next)
    }

    #[allow(dead_code)]
    pub(crate) fn retain_shared(&mut self, next: &Self) {
        self.sockets.retain(|address, listener| {
            next.sockets
                .get(address)
                .is_some_and(|next| Arc::ptr_eq(listener, next))
        });
    }

    /// Gates subsequently started listeners without affecting already draining flows.
    pub(crate) fn defer_admission(&mut self) {
        self.admission = Some(tokio_util::sync::CancellationToken::new());
    }

    pub(crate) fn activate(&self) {
        if let Some(admission) = &self.admission {
            admission.cancel();
        }
    }

    fn bind(&mut self, address: SocketAddr) -> std::io::Result<Arc<tokio::net::TcpListener>> {
        if let Some(listener) = self.sockets.get(&address) {
            return Ok(listener.clone());
        }
        let listener = Arc::new(new_tcp_listener(address, 4096, None)?);
        if address.port() != 0 {
            self.sockets.insert(address, listener.clone());
        } else {
            self.automatic_sockets
                .retain(|listener| listener.strong_count() > 0);
            self.automatic_sockets.push(Arc::downgrade(&listener));
        }
        Ok(listener)
    }
}

pub(crate) async fn start_servers_with_listeners(
    config: ResolvedConfig,
    resolver: Arc<dyn Resolver>,
    listeners: &mut TcpListeners,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    match config {
        ResolvedConfig::Server(server_config) => {
            start_tcp_or_quic_servers(server_config, resolver, listeners).await
        }
    }
}

async fn start_tcp_or_quic_servers(
    config: ResolvedServerConfig,
    resolver: Arc<dyn Resolver>,
    listeners: &mut TcpListeners,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    let bind_location = config.bind_location.to_string();
    let join_handles = match config.transport {
        Transport::Tcp => start_tcp_servers(config, resolver, listeners).await?,
        Transport::Quic => start_quic_servers(config, resolver).await?,
        // tunnix: native Shadowsocks UDP
        Transport::Udp => crate::tunnix::ss_udp::start(config, resolver).await?,
    };

    if join_handles.is_empty() {
        return Err(std::io::Error::other(format!(
            "failed to start servers at {}",
            bind_location
        )));
    }

    Ok(join_handles)
}

async fn start_tcp_servers(
    config: ResolvedServerConfig,
    resolver: Arc<dyn Resolver>,
    sockets: &mut TcpListeners,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    let ResolvedServerConfig {
        bind_location,
        tcp_settings,
        protocol,
        rules,
        sniff,
        route_only,
        ..
    } = config;

    println!("Starting {} TCP server at {}", protocol, bind_location);

    let rules = rules.into_vec();
    // We should always have a direct entry.
    assert!(!rules.is_empty());

    let tcp_config = tcp_settings.unwrap_or_else(TcpConfig::default);

    let client_proxy_selector = Arc::new(
        create_tcp_client_proxy_selector(rules.clone(), resolver.clone())?
            .with_sniff(sniff)
            .with_route_only(route_only)
            // tunnix: client DNS is answered by the server's resolver.
            .with_dns_interception(resolver.clone(), crate::tunnix::dns_hijack()),
    );

    let mut handles = vec![];

    match bind_location {
        BindLocation::Unspecified {} => {
            return Err(std::io::Error::other("TCP listener requires an address"));
        }
        BindLocation::Address(addresses) => {
            // Shares protocol state across ports without reusing an interface-specific UDP bind IP.
            let mut handlers: HashMap<IpAddr, Arc<dyn TcpServerHandler>> = HashMap::new();
            let mut services = super::tcp_server_handler_factory::HandlerServices::default();
            let mut listeners = Vec::new();
            let mut seen = std::collections::HashSet::new();
            for address in addresses.into_vec() {
                for socket_addr in address.to_socket_addrs()? {
                    if socket_addr.port() != 0 && !seen.insert(socket_addr) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::AddrInUse,
                            format!("duplicate TCP listener at {socket_addr}"),
                        ));
                    }
                    let listener = sockets.bind(socket_addr)?;
                    let tcp_handler = match handlers.entry(socket_addr.ip()) {
                        std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                        std::collections::hash_map::Entry::Vacant(entry) => entry.insert(
                            super::tcp_server_handler_factory::create_tcp_server_handler_shared(
                                protocol.clone(),
                                &client_proxy_selector,
                                &resolver,
                                Some(socket_addr.ip()),
                                &mut services,
                            )?
                            .into(),
                        ),
                    }
                    .clone();
                    listeners.push((listener, tcp_handler));
                }
            }
            for (listener, tcp_handler) in listeners {
                let tcp_config = tcp_config.clone();
                let resolver = resolver.clone();
                let admission = sockets.admission.clone();
                handles.push(crate::network_tasks::spawn(async move {
                    // Uncommitted flows must not outlive rollback through graceful draining.
                    if let Some(admission) = admission {
                        admission.cancelled().await;
                    }
                    if let Err(error) =
                        run_tcp_server(listener, tcp_config, resolver, tcp_handler).await
                    {
                        error!("TCP listener stopped: {error}");
                    }
                }));
            }
        }
        BindLocation::Path(_path_buf) => {
            #[cfg(target_family = "unix")]
            {
                let path_buf = _path_buf;
                if tokio::fs::symlink_metadata(&path_buf).await.is_ok() {
                    println!(
                        "WARNING: replacing file at socket path {}",
                        path_buf.display()
                    );
                    tokio::fs::remove_file(&path_buf).await?;
                }
                let listener = crate::socket_util::new_unix_listener(path_buf, 4096)?;
                let tcp_handler: Arc<dyn TcpServerHandler> =
                    super::tcp_server_handler_factory::create_tcp_server_handler(
                        protocol,
                        &client_proxy_selector,
                        &resolver,
                        None,
                    )?
                    .into();
                let admission = sockets.admission.clone();
                let handle = crate::network_tasks::spawn(async move {
                    if let Some(admission) = admission {
                        admission.cancelled().await;
                    }
                    if let Err(error) = run_unix_server(listener, resolver, tcp_handler).await {
                        error!("Unix listener stopped: {error}");
                    }
                });
                handles.push(handle);
            }
            #[cfg(not(target_family = "unix"))]
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    "Unix sockets are not supported on this platform",
                ));
            }
        }
    }

    Ok(handles)
}

#[cfg(test)]
mod lifetime_tests;

#[cfg(test)]
mod payload_tests {
    use super::*;
    use crate::address::NetLocation;
    use crate::client_proxy_selector::ClientProxySelector;
    use crate::tcp::tcp_handler::TcpServerHandler;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn tcp_forward_sniff_does_not_double_count_prefix() {
        #[derive(Debug)]
        struct SniffMockHandler {
            store: Arc<crate::tunnix::UserStore>,
            selector: Arc<ClientProxySelector>,
            target: NetLocation,
        }
        #[async_trait::async_trait]
        impl TcpServerHandler for SniffMockHandler {
            async fn setup_server_stream(
                &self,
                mut server_stream: Box<dyn AsyncStream>,
            ) -> std::io::Result<TcpServerSetupResult> {
                // Simulate reading 4-byte protocol auth/header before bind_user + 2-byte response
                let mut hdr = [0u8; 4];
                server_stream.read_exact(&mut hdr).await?;
                let user = self.store.find_by_password("u1").unwrap();
                crate::tunnix::bind_user(&self.store, &user)?;
                Ok(TcpServerSetupResult::TcpForward {
                    remote_location: self.target.clone(),
                    stream: server_stream,
                    need_initial_flush: false,
                    proxy_selector: self.selector.clone(),
                    connection_success_response: Some(vec![0x00, 0x00].into_boxed_slice()),
                    connection_failure_response: None,
                    initial_remote_data: None,
                })
            }
        }

        let store = crate::tunnix::UserStore::new("tcp-sniff-meter");
        store.sync(&[crate::tunnix::UserSpec {
            uid: 12,
            uuid: "u1".into(),
            speed_limit: 0,
            device_limit: 0,
        }]);

        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut s, _) = echo.accept().await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            s.shutdown().await.unwrap();
            buf
        });

        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let rules = crate::config::test_support::from_yaml(
            "- mask: \"example.com\"\n  action: allow\n- mask: \"0.0.0.0/0\"\n  action: allow\n",
        )
        .unwrap();
        let selector = Arc::new(
            crate::tcp::tcp_client_handler_factory::create_test_selector(rules, resolver.clone())
                .unwrap()
                .with_sniff(true)
                .with_route_only(true),
        );
        let handler: Arc<dyn TcpServerHandler> = Arc::new(SniffMockHandler {
            store: store.clone(),
            selector,
            target: NetLocation::from_ip_addr(echo_addr.ip(), echo_addr.port()),
        });

        let (server_io, mut client_io) = tokio::io::duplex(8192);
        let meter = crate::tunnix::ConnMeter::new(Some("127.0.0.1:5555".parse().unwrap()));
        let metered = crate::tunnix::MeteredStream::new(Box::new(server_io) as Box<dyn AsyncStream>, meter.clone());
        let srv = tokio::spawn(crate::tunnix::meter::scope(
            meter,
            process_stream(metered, handler, resolver),
        ));

        let http_req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        client_io.write_all(b"AUTH").await.unwrap();
        client_io.write_all(http_req).await.unwrap();
        client_io.shutdown().await.unwrap();

        let mut resp = Vec::new();
        client_io.read_to_end(&mut resp).await.unwrap();
        assert_eq!(&resp[..2], &[0x00, 0x00]); // 2-byte protocol header MUST NOT be billed!
        assert_eq!(&resp[2..], b"HTTP/1.1 200 OK\r\n\r\n");

        let received = echo_task.await.unwrap();
        assert_eq!(&received, http_req);
        srv.await.unwrap().unwrap();

        let traffic = store.take_traffic(0);
        assert_eq!(traffic.len(), 1);
        assert_eq!(
            (traffic[0].up, traffic[0].down),
            (http_req.len() as u64, b"HTTP/1.1 200 OK\r\n\r\n".len() as u64)
        );
    }
}
