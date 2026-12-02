use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use notify::RecommendedWatcher;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::address::NetLocation;
use crate::config::{
    self, BindLocation, Config, ResolvedConfig, ResolvedServerConfig, ValidatedConfigs,
};
use crate::dns::{self, DnsRegistry};
use crate::option_util::OneOrSome;
use crate::resources;
use crate::tcp::tcp_server::TcpListeners;

#[cfg(unix)]
use crate::rule_updater::CacheLease;
#[cfg(not(unix))]
type CacheLease = std::fs::File;

const RELOAD_DEBOUNCE: Duration = Duration::from_secs(5);

type DiscoverDependencies<'a> = dyn FnMut(&[PathBuf], &[PathBuf], Option<&Path>) + Send + 'a;

async fn validate_configs(
    paths: &[String],
    configs: Vec<Config>,
    discovered: &mut DiscoverDependencies<'_>,
) -> io::Result<ValidatedConfigs> {
    load_candidate(paths, configs, discovered, false, None, &mut None, &[])
        .await
        .map(|(validated, _, _)| validated)
}

async fn load_candidate(
    paths: &[String],
    mut configs: Vec<Config>,
    discovered: &mut DiscoverDependencies<'_>,
    for_runtime: bool,
    previous_servers: Option<&PreparedServers>,
    cache_lease: &mut Option<std::sync::Arc<CacheLease>>,
    retained_ranges: &[ipnetwork::IpNetwork],
) -> io::Result<(
    ValidatedConfigs,
    Vec<Config>,
    crate::rule_set::MemorySources,
)> {
    async {
        let expected_cache_dir =
            previous_servers.map(|previous| &previous.validated.rule_cache_dir);
        let cache_dir = crate::rule_set::cache_directory(&configs)?;
        let mut dependencies = crate::rule_set::dependencies(&mut configs)?;
        let mut recovery_dependencies = config::pem_candidate_dependencies(&mut configs)?;
        dependencies.extend(config::pem_reload_dependencies(&mut configs)?);
        recovery_dependencies.retain(|path| !dependencies.contains(path));
        discovered(
            &dependencies,
            &recovery_dependencies,
            expected_cache_dir.unwrap_or(&cache_dir).as_deref(),
        );
        let config_files: Vec<_> = paths.iter().map(PathBuf::from).collect();
        crate::rule_set::validate_remote_paths(&mut configs, &config_files)?;
        if let Some(expected) = expected_cache_dir
            && &cache_dir != expected
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "changing rule_cache_dir requires a restart",
            ));
        }
        #[cfg(unix)]
        if for_runtime
            && cache_lease.is_none()
            && let Some(directory) = cache_dir
        {
            *cache_lease = Some(std::sync::Arc::new(
                tokio::task::spawn_blocking(move || {
                    crate::rule_updater::create_cache_directory(&directory)?;
                    crate::rule_updater::cache_lease(&directory)
                })
                .await
                .map_err(io::Error::other)??,
            ));
        }
        #[cfg(not(unix))]
        let _ = (cache_lease, retained_ranges);
        #[cfg_attr(not(unix), allow(unused_mut))]
        let (mut configs, _) = config::convert_cert_paths(configs).await?;
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut memory = crate::rule_set::MemorySources::new();
        #[cfg(unix)]
        if for_runtime {
            (configs, memory) = crate::rule_updater::bootstrap(
                configs,
                retained_ranges,
                previous_servers
                    .map(|previous| previous.remote_rules.memory.clone())
                    .unwrap_or_default(),
                cache_lease.clone(),
            )
            .await?;
        }
        let snapshot = if memory.is_empty() {
            Vec::new()
        } else {
            configs.clone()
        };
        let mut validated =
            config::compile_configs_with_memory(configs, for_runtime.then(|| memory.clone()))
                .await?;
        validated.reload_files = dependencies;
        tokio::task::spawn_blocking(move || {
            if validated.catalog.is_some() {
                crate::control::validation::validate_resources(&validated)?;
            }
            Ok((validated, snapshot, memory))
        })
        .await
        .map_err(io::Error::other)?
    }
    .await
    .map_err(|error: io::Error| {
        io::Error::new(
            error.kind(),
            format!("Could not validate config files {paths:?}: {error}"),
        )
    })
}

struct PreparedServers {
    ntp: crate::ntp::Prepared,
    cache_lease: Option<std::sync::Arc<CacheLease>>,
    #[cfg(unix)]
    remote_rules: crate::rule_updater::Refresh,
    generation: Option<std::sync::Arc<crate::control::runtime::Generation>>,
    certificates: crate::certificates::Registry,
    validated: ValidatedConfigs,
    dns: DnsRegistry,
    tcp: TcpListeners,
}

#[cfg(test)]
async fn prepare(paths: &[String], previous: Option<&DnsRegistry>) -> io::Result<PreparedServers> {
    prepare_tracking(
        paths,
        config::load_config_files(paths).await?,
        previous,
        None,
        &mut |_, _, _| {},
        &mut None,
    )
    .await
}

async fn build_runtime_dns(
    validated: &ValidatedConfigs,
    previous: Option<&DnsRegistry>,
) -> io::Result<DnsRegistry> {
    dns::build_dns_registry_for_runtime(
        validated.dns_groups.clone(),
        validated.global_limits,
        previous,
        &[],
        false,
    )
    .await
}

async fn prepare_tracking(
    paths: &[String],
    configs: Vec<Config>,
    previous: Option<&DnsRegistry>,
    previous_servers: Option<&PreparedServers>,
    discovered: &mut DiscoverDependencies<'_>,
    control: &mut Option<crate::control::runtime::ControlService>,
) -> io::Result<PreparedServers> {
    let mut cache_lease = previous_servers.and_then(|previous| previous.cache_lease.clone());
    #[cfg_attr(not(unix), allow(unused_variables))]
    let (mut validated, snapshot, memory) = load_candidate(
        paths,
        configs,
        discovered,
        true,
        previous_servers,
        &mut cache_lease,
        previous.map_or(&[], DnsRegistry::forbidden_ranges),
    )
    .await?;
    if control.is_none() && validated.catalog.is_some() {
        *control = Some(crate::control::runtime::ControlService::new(
            validated.control.clone(),
        )?);
    }
    let control_generation = match control {
        Some(control) => Some(control.runtime.prepare(&mut validated).await?),
        None => None,
    };
    if let Some(previous) = previous {
        validated
            .validate_network_endpoints(previous.forbidden_ranges())
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("{error}; guard retained from the running configuration until restart"),
                )
            })?;
    }
    for config in &mut validated.configs {
        let ResolvedConfig::Server(server) = config;
        let BindLocation::Address(addresses) = &server.bind_location else {
            continue;
        };
        let addresses = addresses.clone();
        let resolved = tokio::task::spawn_blocking(move || {
            let mut resolved = Vec::new();
            for address in addresses.iter() {
                let socket_addrs = address.to_socket_addrs()?;
                // NetLocation has no scope ID; retain scoped literals in their original form.
                if socket_addrs.iter().any(
                    |addr| matches!(addr, std::net::SocketAddr::V6(addr) if addr.scope_id() != 0),
                ) {
                    resolved.push(address.clone());
                    continue;
                }
                for socket_addr in socket_addrs {
                    resolved.push(
                        NetLocation::from_ip_addr(socket_addr.ip(), socket_addr.port()).into(),
                    );
                }
            }
            Ok::<_, io::Error>(resolved)
        })
        .await
        .map_err(io::Error::other)??;
        if resolved.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "listener address resolved to no addresses",
            ));
        }
        server.bind_location = BindLocation::Address(OneOrSome::Some(resolved));
    }
    validated.refresh_catalog()?;
    let mut dns = build_runtime_dns(&validated, previous)
        .await
        .map_err(|error| {
            let live = resources::limits().quic_memory_bytes;
            let candidate = validated.global_limits.quic_memory_bytes;
            if live == candidate {
                error
            } else {
                io::Error::new(error.kind(), format!(
                    "{error}; DNS preparation uses the live QUIC cap {live:?}, not the candidate cap {candidate:?}"
                ))
            }
        })?;
    let certificates = match previous_servers {
        Some(previous) => {
            crate::certificates::Registry::prepare_with_retiring(
                &mut validated,
                Some(&previous.certificates),
                &previous.validated.configs,
            )
            .await?
        }
        None => crate::certificates::Registry::prepare(&mut validated, None).await?,
    };
    let generation = if let (Some((id, rules)), Some(catalog)) =
        (control_generation, validated.catalog.take())
    {
        let generation = std::sync::Arc::new(crate::control::runtime::Generation {
            id,
            catalog,
            rules,
            leaf_udp_support: Default::default(),
            probes: crate::control::probes::ProbeState::new(
                dns.get_or_create_default(),
                dns.forbidden_ranges().to_vec(),
            ),
        });
        Some(generation)
    } else {
        None
    };
    Ok(PreparedServers {
        ntp: crate::ntp::Prepared::new(
            validated.ntp.clone(),
            previous_servers.map(|previous| &previous.ntp),
        ),
        cache_lease: cache_lease.clone(),
        #[cfg(unix)]
        remote_rules: crate::rule_updater::Refresh::new(
            snapshot,
            &validated.remote_rules,
            memory,
            previous_servers.map(|servers| &servers.remote_rules),
            cache_lease,
        )?,
        generation,
        certificates,
        validated,
        dns,
        tcp: TcpListeners::default(),
    })
}

#[derive(Default)]
struct RunningServers {
    ntp: Option<crate::ntp::Running>,
    listeners: Vec<JoinHandle<()>>,
    reporter: Option<resources::ResourceReporter>,
    dns_snapshots: Option<dns::DnsSnapshotTask>,
    quic_retirements: crate::listener_tasks::QuicRetirements,
}

impl RunningServers {
    async fn shutdown(&mut self, registries: &[&PreparedServers]) -> io::Result<()> {
        self.stop().await;
        self.ntp = None;
        let mut result = Ok(());
        for registry in registries {
            registry.certificates.stop().await;
            if let Err(error) = registry.dns.shutdown_checkpoint().await {
                log::warn!("Final Fake DNS checkpoint failed: {error}");
                if result.is_ok() {
                    result = Err(error);
                }
            }
        }
        result
    }

    async fn stop(&mut self) {
        if let Some(ntp) = &mut self.ntp {
            ntp.stop().await;
        }
        for task in &self.listeners {
            task.abort();
        }
        for task in self.listeners.drain(..) {
            let _ = task.await;
        }
        self.reporter = None;
        self.dns_snapshots = None;
    }

    async fn configure_runtime(&mut self, prepared: &PreparedServers) -> io::Result<()> {
        resources::configure(prepared.validated.global_limits)?;
        self.ntp = Some(
            prepared
                .ntp
                .start(prepared.dns.forbidden_ranges().to_vec().into())
                .await,
        );
        Ok(())
    }

    async fn start(&mut self, prepared: &mut PreparedServers) -> io::Result<()> {
        // Synchronize before retryable binds, including deferred HTTP-01 listeners.
        self.configure_runtime(prepared).await?;
        prepared.certificates.bind_pending().await?;
        self.reporter = Some(resources::ResourceReporter::start());
        self.dns_snapshots = Some(prepared.dns.snapshot_task());
        for config in &prepared.validated.configs {
            let ResolvedConfig::Server(server) = config;
            let resolver = prepared.dns.get_for_server(server.dns.as_ref());
            let startup = crate::tcp::tcp_server::start_servers_with_listeners(
                config.clone(),
                resolver,
                &mut prepared.tcp,
            );
            match self.quic_retirements.track(startup).await {
                Ok(tasks) => self.listeners.extend(tasks),
                Err(error) => {
                    self.stop().await;
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    #[cfg_attr(not(all(test, unix)), allow(dead_code))]
    async fn start_retry(&mut self, prepared: &mut PreparedServers) -> io::Result<()> {
        // Initial synchronization must not consume the listener rebind budget.
        let mut deadline = None;
        loop {
            let error = match self.start(prepared).await {
                Ok(()) => return Ok(()),
                Err(error) => error,
            };
            self.stop().await;
            if error.kind() != io::ErrorKind::AddrInUse {
                return Err(error);
            }
            let now = tokio::time::Instant::now();
            let retry_deadline = *deadline
                .get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_secs(3));
            if now >= retry_deadline {
                return Err(error);
            }
            self.quic_retirements.wait().await?;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn commit_activation(
        &self,
        prepared: &PreparedServers,
        control: Option<&crate::control::runtime::ControlService>,
    ) -> io::Result<()> {
        if let (Some(control), Some(generation)) = (control, &prepared.generation) {
            control.runtime.publish(generation.clone()).await?;
        }
        self.finish_activation(prepared, control).await
    }

    async fn finish_activation(
        &self,
        prepared: &PreparedServers,
        control: Option<&crate::control::runtime::ControlService>,
    ) -> io::Result<()> {
        if let Some(control) = control {
            control.runtime.resume().await?;
        }
        // Workers can update durable ACME state, so activation starts them last.
        prepared.certificates.start().await;
        prepared.tcp.activate();
        Ok(())
    }

    #[cfg_attr(not(all(test, unix)), allow(dead_code))]
    async fn discard_candidate(
        &mut self,
        previous: &mut PreparedServers,
        candidate: &mut PreparedServers,
    ) -> io::Result<()> {
        self.stop().await;
        candidate
            .certificates
            .retire_unused(&previous.certificates)
            .await;
        candidate.certificates.shutdown().await;
        // Candidate-only sockets can overlap addresses the previous listeners rebind.
        candidate.tcp = TcpListeners::default();
        self.quic_retirements.wait().await?;
        // Pools may be shared with the live registry: rejection is not terminal shutdown.
        if let Err(error) = candidate.dns.checkpoint().await {
            log::warn!("Rejected candidate Fake DNS checkpoint failed: {error}");
        }
        previous.tcp.defer_admission();
        Ok(())
    }
}

impl Drop for RunningServers {
    fn drop(&mut self) {
        for task in &self.listeners {
            task.abort();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum ListenerKey {
    Tcp(SocketAddr),
    TcpEphemeral(u64),
    Unix(PathBuf),
    Quic {
        addr: SocketAddr,
        variant: crate::quic_server::QuicVariant,
        salamander: Option<String>,
        num_endpoints: usize,
    },
    SsUdp {
        addr: SocketAddr,
        cipher_name: &'static str,
        psk_digest: [u8; 32],
    },
}

#[derive(Clone)]
enum BindTarget {
    Addr(SocketAddr),
    Unix(PathBuf),
}

struct DesiredListener<'a> {
    key: ListenerKey,
    config: &'a ResolvedServerConfig,
    target: BindTarget,
    resolver: std::sync::Arc<dyn crate::resolver::Resolver>,
}

enum ActiveListener {
    Tcp(crate::tcp::tcp_server::PersistentTcpHandle),
    #[cfg(unix)]
    Unix(JoinHandle<()>),
    Quic(crate::quic_server::PersistentQuicHandle),
    SsUdp(crate::tunnix::ss_udp::SsUdpLiveHandle),
}

impl ActiveListener {
    async fn stop(self) {
        match self {
            Self::Tcp(handle) => handle.stop().await,
            #[cfg(unix)]
            Self::Unix(task) => {
                task.abort();
                let _ = task.await;
            }
            Self::Quic(handle) => handle.stop().await,
            Self::SsUdp(handle) => handle.stop().await,
        }
    }
}

#[allow(clippy::large_enum_variant)]
enum StagedUpdate {
    Tcp(ListenerKey, crate::tcp::tcp_server::StagedTcpUpdate),
    Quic(ListenerKey, crate::quic_server::StagedQuicUpdate),
    SsUdp(ListenerKey, crate::tunnix::ss_udp::StagedSsUdpUpdate),
}

struct PlannedDiff {
    reused_updates: Vec<StagedUpdate>,
    removed_keys: Vec<ListenerKey>,
    new_keys: HashSet<ListenerKey>,
}

#[derive(Default)]
struct ActiveListeners {
    entries: HashMap<ListenerKey, ActiveListener>,
    next_ephemeral_id: u64,
}

impl ActiveListeners {
    fn collect_desired<'a>(
        &mut self,
        prepared: &'a mut PreparedServers,
    ) -> io::Result<Vec<DesiredListener<'a>>> {
        let mut desired = Vec::new();
        let mut seen = HashSet::new();
        for resolved in &prepared.validated.configs {
            let ResolvedConfig::Server(server) = resolved;
            let resolver = prepared.dns.get_for_server(server.dns.as_ref());
            match (&server.transport, &server.bind_location) {
                (config::Transport::Tcp, BindLocation::Address(addresses)) => {
                    for address in addresses.iter() {
                        for addr in address.to_socket_addrs()? {
                            let key = if addr.port() == 0 {
                                self.next_ephemeral_id = self.next_ephemeral_id.wrapping_add(1);
                                ListenerKey::TcpEphemeral(self.next_ephemeral_id)
                            } else {
                                ListenerKey::Tcp(addr)
                            };
                            if !seen.insert(key.clone()) {
                                return Err(io::Error::new(
                                    io::ErrorKind::AddrInUse,
                                    format!("duplicate TCP listener at {addr}"),
                                ));
                            }
                            desired.push(DesiredListener {
                                key,
                                config: server,
                                target: BindTarget::Addr(addr),
                                resolver: resolver.clone(),
                            });
                        }
                    }
                }
                (config::Transport::Tcp, BindLocation::Path(path)) => {
                    let key = ListenerKey::Unix(path.clone());
                    if !seen.insert(key.clone()) {
                        return Err(io::Error::new(
                            io::ErrorKind::AddrInUse,
                            format!("duplicate Unix listener at {}", path.display()),
                        ));
                    }
                    desired.push(DesiredListener {
                        key,
                        config: server,
                        target: BindTarget::Unix(path.clone()),
                        resolver,
                    });
                }
                (config::Transport::Quic, BindLocation::Address(addresses)) => {
                    let variant = crate::quic_server::QuicVariant::from_protocol(&server.protocol);
                    let raw_endpoints = server
                        .quic_settings
                        .as_ref()
                        .map_or(1, |q| q.num_endpoints);
                    let reuse_port = cfg!(all(
                        unix,
                        not(any(target_os = "solaris", target_os = "illumos"))
                    ));
                    let num_endpoints = if reuse_port {
                        raw_endpoints
                    } else {
                        raw_endpoints.min(1)
                    };
                    for address in addresses.iter() {
                        for addr in address.to_socket_addrs()? {
                            let salamander = crate::tunnix::salamander_for(&addr);
                            let key = ListenerKey::Quic {
                                addr,
                                variant,
                                salamander,
                                num_endpoints,
                            };
                            if !seen.insert(key.clone()) {
                                return Err(io::Error::new(
                                    io::ErrorKind::AddrInUse,
                                    format!("duplicate QUIC listener at {addr}"),
                                ));
                            }
                            desired.push(DesiredListener {
                                key,
                                config: server,
                                target: BindTarget::Addr(addr),
                                resolver: resolver.clone(),
                            });
                        }
                    }
                }
                (config::Transport::Udp, BindLocation::Address(addresses)) => {
                    let (cipher, psk_digest) = crate::tunnix::ss_udp::listener_key_parts(server)?;
                    let cipher_name = cipher.name();
                    for address in addresses.iter() {
                        for addr in address.to_socket_addrs()? {
                            let key = ListenerKey::SsUdp {
                                addr,
                                cipher_name,
                                psk_digest,
                            };
                            if !seen.insert(key.clone()) {
                                return Err(io::Error::new(
                                    io::ErrorKind::AddrInUse,
                                    format!("duplicate Shadowsocks UDP listener at {addr}"),
                                ));
                            }
                            desired.push(DesiredListener {
                                key,
                                config: server,
                                target: BindTarget::Addr(addr),
                                resolver: resolver.clone(),
                            });
                        }
                    }
                }
                (_, BindLocation::Unspecified {}) => {
                    return Err(io::Error::other("listener requires an address"));
                }
                (config::Transport::Quic, BindLocation::Path(_)) => {
                    return Err(io::Error::other(
                        "Cannot listen on path, QUIC does not have unix domain socket support",
                    ));
                }
                (config::Transport::Udp, BindLocation::Path(_)) => {
                    return Err(io::Error::other("Shadowsocks UDP needs an address"));
                }
            }
        }
        Ok(desired)
    }

    fn plan_diff(&self, desired: &[DesiredListener<'_>]) -> io::Result<PlannedDiff> {
        let desired_keys: HashSet<ListenerKey> =
            desired.iter().map(|entry| entry.key.clone()).collect();
        let mut reused_updates = Vec::new();
        let mut new_keys = HashSet::new();

        for item in desired {
            match self.entries.get(&item.key) {
                Some(ActiveListener::Tcp(handle)) => {
                    let BindTarget::Addr(addr) = item.target else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "TCP listener target mismatch",
                        ));
                    };
                    let staged = handle.prepare_update(item.config, addr.ip(), item.resolver.clone())?;
                    reused_updates.push(StagedUpdate::Tcp(item.key.clone(), staged));
                }
                Some(ActiveListener::Quic(handle)) => {
                    let BindTarget::Addr(addr) = item.target else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "QUIC listener target mismatch",
                        ));
                    };
                    let staged = handle.prepare_update(addr, item.config, item.resolver.clone())?;
                    reused_updates.push(StagedUpdate::Quic(item.key.clone(), staged));
                }
                Some(ActiveListener::SsUdp(handle)) => {
                    let staged = handle.prepare_update(item.config, item.resolver.clone())?;
                    reused_updates.push(StagedUpdate::SsUdp(item.key.clone(), staged));
                }
                #[cfg(unix)]
                Some(ActiveListener::Unix(_)) => {
                    // Unix socket listeners rebind when their config changes.
                    new_keys.insert(item.key.clone());
                }
                None => {
                    new_keys.insert(item.key.clone());
                }
            }
        }

        let removed_keys = self
            .entries
            .keys()
            .filter(|key| !desired_keys.contains(*key) || new_keys.contains(*key))
            .cloned()
            .collect();

        Ok(PlannedDiff {
            reused_updates,
            removed_keys,
            new_keys,
        })
    }

    async fn stop_keys(&mut self, keys: &[ListenerKey]) {
        for key in keys {
            if let Some(listener) = self.entries.remove(key) {
                listener.stop().await;
            }
        }
    }

    async fn stop_all(&mut self) {
        let drained: Vec<_> = self.entries.drain().map(|(_, listener)| listener).collect();
        for listener in drained {
            listener.stop().await;
        }
    }

    async fn spawn_one(
        item: &DesiredListener<'_>,
        admission: CancellationToken,
        quic_retirements: &crate::listener_tasks::QuicRetirements,
    ) -> io::Result<ActiveListener> {
        match (&item.key, &item.target) {
            (ListenerKey::Tcp(_) | ListenerKey::TcpEphemeral(_), BindTarget::Addr(addr)) => {
                let listener = std::sync::Arc::new(crate::socket_util::new_tcp_listener(
                    *addr, 4096, None,
                )?);
                let handle = crate::tcp::tcp_server::PersistentTcpHandle::spawn(
                    listener,
                    item.config,
                    addr.ip(),
                    item.resolver.clone(),
                    Some(admission),
                )?;
                Ok(ActiveListener::Tcp(handle))
            }
            (ListenerKey::Unix(_), BindTarget::Unix(path)) => {
                #[cfg(unix)]
                {
                    let mut config = item.config.clone();
                    config.bind_location = BindLocation::Path(path.clone());
                    let mut dummy = TcpListeners::default();
                    dummy.admission = Some(admission);
                    let mut handles = quic_retirements
                        .track(crate::tcp::tcp_server::start_servers_with_listeners(
                            ResolvedConfig::Server(config),
                            item.resolver.clone(),
                            &mut dummy,
                        ))
                        .await?;
                    let handle = handles.pop().ok_or_else(|| {
                        io::Error::other(format!("failed to start unix listener {}", path.display()))
                    })?;
                    Ok(ActiveListener::Unix(handle))
                }
                #[cfg(not(unix))]
                {
                    let _ = (path, admission, quic_retirements);
                    Err(io::Error::other(
                        "Unix sockets are not supported on this platform",
                    ))
                }
            }
            (ListenerKey::Quic { .. }, BindTarget::Addr(addr)) => {
                let _ = quic_retirements;
                let handle = crate::quic_server::PersistentQuicHandle::spawn(
                    *addr,
                    item.config,
                    item.resolver.clone(),
                    Some(admission),
                )?;
                Ok(ActiveListener::Quic(handle))
            }
            (ListenerKey::SsUdp { .. }, BindTarget::Addr(addr)) => {
                let handle = crate::tunnix::ss_udp::SsUdpLiveHandle::spawn(
                    *addr,
                    item.config,
                    item.resolver.clone(),
                    Some(admission),
                )
                .await?;
                Ok(ActiveListener::SsUdp(handle))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "listener key/target mismatch",
            )),
        }
    }

    async fn bind_subset(
        desired: &[DesiredListener<'_>],
        keys: &HashSet<ListenerKey>,
        admission: &CancellationToken,
        quic_retirements: &crate::listener_tasks::QuicRetirements,
    ) -> io::Result<HashMap<ListenerKey, ActiveListener>> {
        let mut bound = HashMap::new();
        for item in desired {
            if !keys.contains(&item.key) {
                continue;
            }
            match Self::spawn_one(item, admission.clone(), quic_retirements).await {
                Ok(listener) => {
                    bound.insert(item.key.clone(), listener);
                }
                Err(error) => {
                    for (_, listener) in bound.drain() {
                        listener.stop().await;
                    }
                    return Err(error);
                }
            }
        }
        Ok(bound)
    }

    async fn bind_subset_retry(
        desired: &[DesiredListener<'_>],
        keys: &HashSet<ListenerKey>,
        admission: &CancellationToken,
        quic_retirements: &crate::listener_tasks::QuicRetirements,
    ) -> io::Result<HashMap<ListenerKey, ActiveListener>> {
        let mut deadline = None;
        loop {
            let error = match Self::bind_subset(desired, keys, admission, quic_retirements).await {
                Ok(bound) => return Ok(bound),
                Err(error) => error,
            };
            if error.kind() != io::ErrorKind::AddrInUse {
                return Err(error);
            }
            let now = tokio::time::Instant::now();
            let retry_deadline = *deadline
                .get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_secs(3));
            if now >= retry_deadline {
                return Err(error);
            }
            quic_retirements.wait().await?;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn commit(&mut self, updates: Vec<StagedUpdate>, newly_bound: HashMap<ListenerKey, ActiveListener>) {
        for update in updates {
            match update {
                StagedUpdate::Tcp(key, staged) => {
                    if let Some(ActiveListener::Tcp(handle)) = self.entries.get_mut(&key) {
                        handle.commit_update(staged);
                    }
                }
                StagedUpdate::Quic(key, staged) => {
                    if let Some(ActiveListener::Quic(handle)) = self.entries.get_mut(&key) {
                        handle.commit_update(staged);
                    }
                }
                StagedUpdate::SsUdp(key, staged) => {
                    if let Some(ActiveListener::SsUdp(handle)) = self.entries.get_mut(&key) {
                        handle.commit_update(staged);
                    }
                }
            }
        }
        self.entries.extend(newly_bound);
    }
}

async fn shutdown_active(
    active: &mut ActiveListeners,
    running: &mut RunningServers,
    registries: &[&PreparedServers],
) -> io::Result<()> {
    active.stop_all().await;
    let _ = running.quic_retirements.wait().await;
    running.shutdown(registries).await
}

struct ConfigWatches {
    cache_dir: Option<PathBuf>,
    configs: Vec<PathBuf>,
    active: Vec<PathBuf>,
    candidate: Vec<PathBuf>,
    recovery: Vec<PathBuf>,
    watcher: Option<RecommendedWatcher>,
    recovery_watcher: Option<RecommendedWatcher>,
    events: crate::file_watcher::EventFilter,
    recovery_events: crate::file_watcher::EventFilter,
    tx: mpsc::Sender<()>,
    recovery_tx: mpsc::Sender<()>,
    recovery_changes: mpsc::Receiver<()>,
    disabled: bool,
}

impl ConfigWatches {
    fn new(paths: &[String], tx: mpsc::Sender<()>, disabled: bool) -> io::Result<Self> {
        let (recovery_tx, recovery_changes) = mpsc::channel(1);
        let mut state = Self {
            cache_dir: None,
            configs: paths.iter().map(PathBuf::from).collect(),
            active: Vec::new(),
            candidate: Vec::new(),
            recovery: Vec::new(),
            watcher: None,
            recovery_watcher: None,
            events: crate::file_watcher::EventFilter::default(),
            recovery_events: crate::file_watcher::EventFilter::default(),
            tx,
            recovery_tx,
            recovery_changes,
            disabled,
        };
        state.refresh()?;
        Ok(state)
    }

    fn refresh(&mut self) -> io::Result<()> {
        if !self.disabled {
            let paths: Vec<_> = self
                .configs
                .iter()
                .chain(&self.active)
                .chain(&self.candidate)
                .collect();
            // Construct the replacement before dropping the old watches.
            self.watcher = Some(crate::file_watcher::watch_excluding(
                &paths,
                self.tx.clone(),
                self.cache_dir.as_deref(),
                cfg!(target_os = "macos").then_some(&self.events),
            )?);
            self.recovery_watcher = if self.recovery.is_empty() {
                None
            } else {
                Some(crate::file_watcher::watch_excluding(
                    &self.recovery,
                    self.recovery_tx.clone(),
                    self.cache_dir.as_deref(),
                    cfg!(target_os = "macos").then_some(&self.recovery_events),
                )?)
            };
        }
        Ok(())
    }

    fn discovered(&mut self, paths: &[PathBuf], recovery: &[PathBuf], cache_dir: Option<&Path>) {
        self.cache_dir = cache_dir.map(Path::to_path_buf);
        self.candidate = paths.to_vec();
        self.recovery = recovery.to_vec();
        if let Err(error) = self.refresh() {
            log::warn!("Could not refresh config dependency watches: {error}");
        }
    }

    fn activated(&mut self, paths: &[PathBuf]) {
        self.active = paths.to_vec();
        self.candidate.clear();
        self.recovery.clear();
        self.recovery_watcher = None;
        // Late callbacks and queued identity-only events belong to the candidate,
        // not the active generation. Preserve the separate config/reload queue.
        (self.recovery_tx, self.recovery_changes) = mpsc::channel(1);
        self.recovery_events = crate::file_watcher::EventFilter::default();
        if let Err(error) = self.refresh() {
            log::warn!("Could not refresh config dependency watches: {error}");
        }
    }

    async fn changed(&mut self, changes: &mut mpsc::Receiver<()>) {
        tokio::select! {
            _ = changes.recv() => {},
            _ = self.recovery_changes.recv() => {},
        }
    }

    async fn debounce(&mut self, changes: &mut mpsc::Receiver<()>) {
        loop {
            tokio::select! {
                biased;
                _ = self.changed(changes) => {},
                _ = tokio::time::sleep(RELOAD_DEBOUNCE) => return,
            }
        }
    }
}

#[cfg(unix)]
struct ShutdownSignals {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
    #[cfg(test)]
    stop: Option<CancellationToken>,
}

#[cfg(unix)]
impl ShutdownSignals {
    fn new() -> io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
            #[cfg(test)]
            stop: None,
        })
    }

    #[cfg(test)]
    fn new_with_stop(stop: CancellationToken) -> io::Result<Self> {
        let mut s = Self::new()?;
        s.stop = Some(stop);
        Ok(s)
    }

    async fn recv(&mut self) {
        #[cfg(test)]
        if let Some(stop) = &self.stop {
            tokio::select! {
                _ = self.interrupt.recv() => {},
                _ = self.terminate.recv() => {},
                _ = stop.cancelled() => {},
            }
            return;
        }
        tokio::select! {
            _ = self.interrupt.recv() => {},
            _ = self.terminate.recv() => {},
        }
    }
}

#[cfg(windows)]
struct ShutdownSignals {
    ctrl_c: tokio::signal::windows::CtrlC,
    #[cfg(test)]
    stop: Option<CancellationToken>,
}

#[cfg(windows)]
impl ShutdownSignals {
    fn new() -> io::Result<Self> {
        Ok(Self {
            ctrl_c: tokio::signal::windows::ctrl_c()?,
            #[cfg(test)]
            stop: None,
        })
    }

    #[cfg(test)]
    fn new_with_stop(stop: CancellationToken) -> io::Result<Self> {
        let mut s = Self::new()?;
        s.stop = Some(stop);
        Ok(s)
    }

    async fn recv(&mut self) {
        #[cfg(test)]
        if let Some(stop) = &self.stop {
            tokio::select! {
                _ = self.ctrl_c.recv() => {},
                _ = stop.cancelled() => {},
            }
            return;
        }
        self.ctrl_c.recv().await;
    }
}

struct ReloadSignal {
    #[cfg(unix)]
    signal: tokio::signal::unix::Signal,
}

impl ReloadSignal {
    fn new() -> io::Result<Self> {
        Ok(Self {
            #[cfg(unix)]
            signal: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?,
        })
    }

    async fn recv(&mut self) {
        #[cfg(unix)]
        {
            self.signal.recv().await;
        }
        #[cfg(not(unix))]
        std::future::pending::<()>().await;
    }
}

pub async fn run(paths: Vec<String>, dry_run: bool, no_reload: bool) -> io::Result<()> {
    run_with_reload(paths, dry_run, no_reload, None).await
}

pub async fn run_with_reload(
    paths: Vec<String>,
    dry_run: bool,
    no_reload: bool,
    reload_rx: Option<tokio::sync::watch::Receiver<u64>>,
) -> io::Result<()> {
    if dry_run {
        let configs = config::load_config_files(&paths).await?;
        validate_configs(&paths, configs, &mut |_, _, _| {}).await?;
        println!("Configuration valid");
        return Ok(());
    }
    let mut shutdown = ShutdownSignals::new()?;
    let mut reload = ReloadSignal::new()?;
    let mut control = None;
    let result = run_inner(
        paths,
        no_reload,
        &mut control,
        &mut shutdown,
        &mut reload,
        reload_rx,
    )
    .await;
    if let Some(control) = &mut control {
        control.shutdown().await;
    }
    drop(control);
    result
}

#[cfg(test)]
pub(crate) async fn run_for_test(
    paths: Vec<String>,
    reload_rx: tokio::sync::watch::Receiver<u64>,
    stop: CancellationToken,
) -> io::Result<()> {
    let mut shutdown = ShutdownSignals::new_with_stop(stop)?;
    let mut reload = ReloadSignal::new()?;
    let mut control = None;
    let result = run_inner(
        paths,
        true,
        &mut control,
        &mut shutdown,
        &mut reload,
        Some(reload_rx),
    )
    .await;
    if let Some(control) = &mut control {
        control.shutdown().await;
    }
    drop(control);
    result
}

async fn recv_watch_reload(reload_rx: &mut Option<tokio::sync::watch::Receiver<u64>>) {
    match reload_rx {
        Some(rx) => {
            if rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
        None => std::future::pending::<()>().await,
    }
}

async fn run_inner(
    paths: Vec<String>,
    no_reload: bool,
    control: &mut Option<crate::control::runtime::ControlService>,
    shutdown: &mut ShutdownSignals,
    reload: &mut ReloadSignal,
    mut reload_rx: Option<tokio::sync::watch::Receiver<u64>>,
) -> io::Result<()> {
    let (change_tx, mut changes) = mpsc::channel(1);
    let mut watches = ConfigWatches::new(&paths, change_tx, no_reload)?;
    let configs = tokio::select! {
        biased;
        _ = shutdown.recv() => return Ok(()),
        result = config::load_config_files(&paths) => result?,
    };
    let lifetime = crate::network_tasks::NetworkLifetime::untracked();
    let mut discovered = |paths: &[PathBuf], recovery: &[PathBuf], root: Option<&Path>| {
        watches.discovered(paths, recovery, root)
    };
    let mut prepared = tokio::select! {
        biased;
        _ = shutdown.recv() => return Ok(()),
        result = lifetime.scope(prepare_tracking(&paths, configs, None, None, &mut discovered, control)) => result?,
    };
    watches.activated(&prepared.validated.reload_files);
    let mut running = RunningServers::default();
    let mut active = ActiveListeners::default();
    if let (Some(control), Some(generation)) = (control.as_ref(), prepared.generation.as_ref()) {
        control.runtime.begin_activation(generation).await?;
        control.runtime.publish(generation.clone()).await?;
    }
    let initial_admission = CancellationToken::new();
    let initial_startup = async {
        running.configure_runtime(&prepared).await?;
        prepared.certificates.bind_pending().await?;
        running.reporter = Some(resources::ResourceReporter::start());
        running.dns_snapshots = Some(prepared.dns.snapshot_task());
        let desired = active.collect_desired(&mut prepared)?;
        let keys: HashSet<_> = desired.iter().map(|item| item.key.clone()).collect();
        let bound = ActiveListeners::bind_subset(
            &desired,
            &keys,
            &initial_admission,
            &running.quic_retirements,
        )
        .await?;
        active.entries.extend(bound);
        Ok::<(), io::Error>(())
    };
    tokio::select! {
        biased;
        _ = shutdown.recv() => return shutdown_active(&mut active, &mut running, &[&prepared]).await,
        result = lifetime.scope(initial_startup) => if let Err(error) = result {
            let _ = shutdown_active(&mut active, &mut running, &[&prepared]).await;
            return Err(error);
        },
    }
    tokio::select! {
        biased;
        _ = shutdown.recv() => return shutdown_active(&mut active, &mut running, &[&prepared]).await,
        result = lifetime.scope(running.finish_activation(&prepared, control.as_ref())) => if let Err(error) = result {
            let cleanup = shutdown_active(&mut active, &mut running, &[&prepared]).await;
            return Err(io::Error::other(format!(
                "controller activation failed: {error}; shutdown: {cleanup:?}"
            )));
        },
    }
    initial_admission.cancel();
    println!("Servers ready");
    loop {
        enum Change {
            Shutdown,
            Reload { debounce: bool },
        }
        let change = tokio::select! {
            biased;
            _ = shutdown.recv() => Change::Shutdown,
            _ = recv_watch_reload(&mut reload_rx) => Change::Reload { debounce: false },
            _ = reload.recv() => Change::Reload { debounce: false },
            _ = lifetime.scope(remote_rule_change(&mut prepared)) => Change::Reload { debounce: false },
            _ = watches.changed(&mut changes) => Change::Reload { debounce: true },
        };
        let debounce = match change {
            Change::Shutdown => {
                return shutdown_active(&mut active, &mut running, &[&prepared]).await;
            }
            Change::Reload { debounce } => debounce,
        };
        if debounce {
            tokio::select! {
                biased;
                _ = shutdown.recv() => return shutdown_active(&mut active, &mut running, &[&prepared]).await,
                _ = recv_watch_reload(&mut reload_rx) => {},
                _ = reload.recv() => {},
                _ = watches.debounce(&mut changes) => {},
            }
        }
        while changes.try_recv().is_ok() {}
        while watches.recovery_changes.try_recv().is_ok() {}
        // Refresh symlink targets even when the candidate's YAML is invalid.
        if let Err(error) = watches.refresh() {
            log::warn!("Could not refresh config watches: {error}");
        }
        let mut discovered = |paths: &[PathBuf], recovery: &[PathBuf], root: Option<&Path>| {
            watches.discovered(paths, recovery, root)
        };
        let candidate = tokio::select! {
            biased;
            _ = shutdown.recv() => return shutdown_active(&mut active, &mut running, &[&prepared]).await,
            result = async {
                let configs = config::load_config_files(&paths).await?;
                lifetime.scope(prepare_tracking(&paths, configs, Some(&prepared.dns), Some(&prepared), &mut discovered, control)).await
            } => result,
        };
        let mut candidate = match candidate {
            Ok(candidate) => candidate,
            Err(error) => {
                report_reload_rejection(&error);
                continue;
            }
        };
        let planned = {
            let desired = match active.collect_desired(&mut candidate) {
                Ok(desired) => desired,
                Err(error) => {
                    report_reload_rejection(&error);
                    continue;
                }
            };
            match active.plan_diff(&desired) {
                Ok(planned) => planned,
                Err(error) => {
                    report_reload_rejection(&error);
                    continue;
                }
            }
        };
        if let (Some(control), Some(generation)) = (control.as_ref(), candidate.generation.as_ref())
            && let Err(error) = control.runtime.begin_activation(generation).await
        {
            report_reload_rejection(&error);
            continue;
        }
        let retirement = async {
            active.stop_keys(&planned.removed_keys).await;
            prepared
                .certificates
                .retire_unused(&candidate.certificates)
                .await;
            if let Err(error) = prepared.dns.checkpoint().await {
                log::warn!("Reload Fake DNS checkpoint failed; continuing reload: {error}");
            }
            running.quic_retirements.wait().await
        };
        tokio::select! {
            biased;
            _ = shutdown.recv() => return shutdown_active(&mut active, &mut running, &[&prepared, &candidate]).await,
            result = retirement => if let Err(error) = result {
                let _ = shutdown_active(&mut active, &mut running, &[&prepared, &candidate]).await;
                return Err(error);
            },
        }
        let admission = CancellationToken::new();
        let activate_candidate = async {
            running.configure_runtime(&candidate).await?;
            candidate.certificates.bind_pending().await?;
            running.dns_snapshots = Some(candidate.dns.snapshot_task());
            let desired = active.collect_desired(&mut candidate)?;
            let newly_bound = ActiveListeners::bind_subset_retry(
                &desired,
                &planned.new_keys,
                &admission,
                &running.quic_retirements,
            )
            .await?;
            if let Err(error) = running.commit_activation(&candidate, control.as_ref()).await {
                for (_, listener) in newly_bound {
                    listener.stop().await;
                }
                return Err(error);
            }
            Ok::<_, io::Error>(newly_bound)
        };
        let result = tokio::select! {
            biased;
            _ = shutdown.recv() => return shutdown_active(&mut active, &mut running, &[&prepared, &candidate]).await,
            result = lifetime.scope(activate_candidate) => result,
        };
        match result {
            Ok(newly_bound) => {
                active.commit(planned.reused_updates, newly_bound);
                admission.cancel();
            }
            Err(error) => {
                let removed_set: HashSet<_> = planned.removed_keys.iter().cloned().collect();
                let fallback = async {
                    candidate
                        .certificates
                        .retire_unused(&prepared.certificates)
                        .await;
                    candidate.certificates.shutdown().await;
                    running.quic_retirements.wait().await?;
                    if let Err(err) = candidate.dns.checkpoint().await {
                        log::warn!("Rejected candidate Fake DNS checkpoint failed: {err}");
                    }
                    running.configure_runtime(&prepared).await?;
                    prepared.certificates.bind_pending().await?;
                    running.dns_snapshots = Some(prepared.dns.snapshot_task());
                    let prev_desired = active.collect_desired(&mut prepared)?;
                    let restore_keys: HashSet<_> = prev_desired
                        .iter()
                        .filter(|item| removed_set.contains(&item.key))
                        .map(|item| item.key.clone())
                        .collect();
                    let restore_admission = CancellationToken::new();
                    let restored = ActiveListeners::bind_subset_retry(
                        &prev_desired,
                        &restore_keys,
                        &restore_admission,
                        &running.quic_retirements,
                    )
                    .await?;
                    running.commit_activation(&prepared, control.as_ref()).await?;
                    active.entries.extend(restored);
                    restore_admission.cancel();
                    Ok::<(), io::Error>(())
                };
                let fallback_result = tokio::select! {
                    biased;
                    _ = shutdown.recv() => return shutdown_active(&mut active, &mut running, &[&prepared, &candidate]).await,
                    result = lifetime.scope(fallback) => result,
                };
                if let Err(fallback_error) = fallback_result {
                    let cleanup = shutdown_active(&mut active, &mut running, &[&prepared, &candidate]).await;
                    return Err(io::Error::other(format!(
                        "Reload activation failed: {error}; rollback failed: {fallback_error}; shutdown: {cleanup:?}"
                    )));
                }
                eprintln!("Reload rejected; previous servers restored: {error}");
                continue;
            }
        }
        watches.activated(&candidate.validated.reload_files);
        let mut retired = std::mem::replace(&mut prepared, candidate);
        retired.certificates.shutdown().await;
        println!("Servers ready");
    }
}

fn report_reload_rejection(error: &io::Error) {
    eprintln!("Reload rejected; current servers retained: {error}");
}

async fn remote_rule_change(prepared: &mut PreparedServers) {
    #[cfg(unix)]
    prepared
        .remote_rules
        .changed(&prepared.dns, prepared.validated.global_limits)
        .await;
    #[cfg(not(unix))]
    {
        let _ = prepared;
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
#[path = "../tests/cases/retention/process.rs"]
mod retention_tests;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod hot_reload_tests;
