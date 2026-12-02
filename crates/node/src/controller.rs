//! Per-node control loop: pulls config and users from the panel, keeps the
//! inbound's `UserStore` in sync, and pushes traffic and online IPs back.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use log::{debug, error, info, warn};
use serde_json::Value;
use shoes::tunnix::{UserStore, register_store, unregister_store_if_same};
use tokio::sync::{Mutex, Notify, watch};
use tokio::time::{Instant, MissedTickBehavior, interval_at};

use crate::builder::{BuildContext, build_servers};
use crate::config::NodeConfig;
use crate::panel::{NodeInfo, PanelClient, UserSyncResult};

#[derive(Debug, Clone, Default)]
pub struct GeoPaths {
    pub data_dir: Option<PathBuf>,
    pub asset_dir: Option<PathBuf>,
    pub geoip_path: Option<PathBuf>,
    pub geosite_path: Option<PathBuf>,
}

/// Owns the generated core config file shared by all nodes.
pub struct CoreConfig {
    path: PathBuf,
    candidate: PathBuf,
    global_settings: Option<Value>,
    servers: Mutex<BTreeMap<String, Vec<Value>>>,
    reload_tx: watch::Sender<u64>,
    started: std::sync::atomic::AtomicBool,
    pub ready: Notify,
}

impl CoreConfig {
    #[cfg(test)]
    pub fn new(data_dir: &std::path::Path) -> Arc<Self> {
        Self::with_global_settings(data_dir, None)
    }

    pub fn with_global_settings(
        data_dir: &std::path::Path,
        global_settings: Option<Value>,
    ) -> Arc<Self> {
        let (reload_tx, _) = watch::channel(0);
        Arc::new(Self {
            path: data_dir.join("core.yaml"),
            candidate: data_dir.join("core.candidate.yaml"),
            global_settings,
            servers: Mutex::new(BTreeMap::new()),
            reload_tx,
            started: std::sync::atomic::AtomicBool::new(false),
            ready: Notify::new(),
        })
    }

    pub fn subscribe_reload(&self) -> watch::Receiver<u64> {
        self.reload_tx.subscribe()
    }

    pub fn mark_started(&self) {
        self.started
            .store(true, std::sync::atomic::Ordering::Release);
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Replaces one node's servers. The combined file is validated before it
    /// replaces the live one, so a bad node never takes the others down.
    pub async fn update(&self, tag: &str, servers: Vec<Value>) -> Result<()> {
        self.update_many(vec![(tag.to_string(), servers)], &[])
            .await
    }

    /// Replaces several entries and removes others in one validated write.
    pub async fn update_many(
        &self,
        set: Vec<(String, Vec<Value>)>,
        remove: &[String],
    ) -> Result<()> {
        let mut all = self.servers.lock().await;
        let before = all.clone();
        for (tag, servers) in set {
            all.insert(tag, servers);
        }
        for tag in remove {
            all.remove(tag);
        }
        if *all == before && self.path.exists() {
            return Ok(());
        }
        if all.is_empty() {
            // Nothing to serve; keep the last good file so the core stays valid.
            return Ok(());
        }
        let mut seen_groups: HashMap<String, Value> = HashMap::new();
        let mut combined: Vec<Value> = Vec::new();
        if let Some(gs) = &self.global_settings {
            combined.push(gs.clone());
        }
        for (node_tag, entries) in all.iter() {
            let mut rewrites: HashMap<String, String> = HashMap::new();
            let mut node_entries: Vec<Option<Value>> = Vec::with_capacity(entries.len());

            for entry in entries {
                if let Some(group_name) = entry.get("client_group").and_then(Value::as_str) {
                    let chains = entry.get("client_chains").cloned().unwrap_or(Value::Null);
                    match seen_groups.get(group_name) {
                        None => {
                            seen_groups.insert(group_name.to_string(), chains);
                            node_entries.push(Some(entry.clone()));
                        }
                        Some(existing) if *existing == chains => {
                            node_entries.push(None);
                        }
                        Some(_) => {
                            let mut candidate = format!("{group_name}__{node_tag}");
                            let mut idx = 2usize;
                            let mut emit = false;
                            loop {
                                match seen_groups.get(&candidate) {
                                    None => {
                                        seen_groups.insert(candidate.clone(), chains);
                                        emit = true;
                                        break;
                                    }
                                    Some(existing) if *existing == chains => {
                                        break;
                                    }
                                    Some(_) => {
                                        candidate = format!("{group_name}__{node_tag}__{idx}");
                                        idx += 1;
                                    }
                                }
                            }
                            rewrites.insert(group_name.to_string(), candidate.clone());
                            if emit {
                                let mut cloned = entry.clone();
                                cloned["client_group"] = Value::String(candidate);
                                node_entries.push(Some(cloned));
                            } else {
                                node_entries.push(None);
                            }
                        }
                    }
                } else {
                    node_entries.push(Some(entry.clone()));
                }
            }

            for mut entry in node_entries.into_iter().flatten() {
                if !rewrites.is_empty()
                    && entry.get("client_group").is_none()
                    && let Some(rules) = entry.get_mut("rules")
                {
                    rewrite_rule_client_chains(rules, &rewrites);
                }
                combined.push(entry);
            }
        }
        if let Err(e) = check_listen_conflicts(&combined) {
            *all = before;
            return Err(e);
        }
        let text = serde_json::to_string_pretty(&combined)?;
        if let Some(dir) = self.candidate.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&self.candidate, &text)?;
        let candidate = self.candidate.display().to_string();
        if let Err(e) = shoes::tunnix::check_config(vec![candidate]).await {
            *all = before;
            return Err(anyhow::anyhow!("generated config rejected: {e}"));
        }
        if let Err(e) = std::fs::rename(&self.candidate, &self.path) {
            *all = before;
            return Err(e.into());
        }
        self.ready.notify_waiters();
        self.ready.notify_one();
        if self.started.load(std::sync::atomic::Ordering::Acquire) {
            self.reload();
        }
        Ok(())
    }

    /// Forces the core to hot-reload handlers and certificates without dropping unchanged listeners.
    pub fn reload(&self) {
        self.reload_tx
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    pub async fn remove(&self, tag: &str) {
        self.servers.lock().await.remove(tag);
    }
}

/// Detects cross-node / duplicate listen address & port conflicts before writing `core.yaml`.
/// TCP and UDP/QUIC occupy separate socket namespaces, while UDP and QUIC share UDP sockets.
fn check_listen_conflicts(entries: &[Value]) -> Result<()> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum SocketProto {
        Tcp,
        Udp,
    }
    let mut binds: Vec<(SocketProto, std::net::SocketAddr, String)> = Vec::new();
    for entry in entries {
        let Some(addr_str) = entry.get("address").and_then(Value::as_str) else {
            continue;
        };
        let Ok(addr) = addr_str.parse::<std::net::SocketAddr>() else {
            continue;
        };
        if addr.port() == 0 {
            continue;
        }
        let proto = match entry
            .get("transport")
            .and_then(Value::as_str)
            .unwrap_or("tcp")
            .to_ascii_lowercase()
            .as_str()
        {
            "udp" | "quic" => SocketProto::Udp,
            _ => SocketProto::Tcp,
        };
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("unnamed")
            .to_string();
        for (prev_proto, prev_addr, prev_name) in &binds {
            if *prev_proto != proto || prev_addr.port() != addr.port() {
                continue;
            }
            if listen_ips_conflict(prev_addr.ip(), addr.ip()) {
                let kind = match proto {
                    SocketProto::Tcp => "TCP",
                    SocketProto::Udp => "UDP/QUIC",
                };
                anyhow::bail!(
                    "listen port conflict on {kind} port {}: {prev_name} ({prev_addr}) conflicts with {name} ({addr})",
                    addr.port()
                );
            }
        }
        binds.push((proto, addr, name));
    }
    Ok(())
}

fn listen_ips_conflict(a: std::net::IpAddr, b: std::net::IpAddr) -> bool {
    let a = a.to_canonical();
    let b = b.to_canonical();
    if a == b {
        return true;
    }
    use std::net::IpAddr;
    match (a, b) {
        (IpAddr::V4(va), IpAddr::V4(vb)) => va.is_unspecified() || vb.is_unspecified(),
        (IpAddr::V6(va), IpAddr::V6(vb)) => va.is_unspecified() || vb.is_unspecified(),
        // Dual-stack `[::]` wildcard conflicts with IPv4 binds on Linux/default dual-stack sockets.
        (IpAddr::V6(v6), IpAddr::V4(_)) | (IpAddr::V4(_), IpAddr::V6(v6)) => v6.is_unspecified(),
    }
}

fn acme_retry_backoff(fail_count: u32) -> Duration {
    const STEPS_SECS: &[u64] = &[60, 120, 300, 900, 1800, 3600];
    let idx = (fail_count.saturating_sub(1) as usize).min(STEPS_SECS.len() - 1);
    Duration::from_secs(STEPS_SECS[idx])
}

fn rewrite_rule_client_chains(rules: &mut Value, rewrites: &HashMap<String, String>) {
    let Some(arr) = rules.as_array_mut() else {
        return;
    };
    for rule in arr {
        let Some(obj) = rule.as_object_mut() else {
            continue;
        };
        if let Some(Value::String(chain_name)) = obj.get_mut("client_chain")
            && let Some(new_name) = rewrites.get(chain_name.as_str())
        {
            *chain_name = new_name.clone();
        }
        if let Some(nested) = obj.get_mut("rules") {
            rewrite_rule_client_chains(nested, rewrites);
        }
    }
}

pub struct NodeController {
    cfg: NodeConfig,
    tag: String,
    client: PanelClient,
    store: Arc<UserStore>,
    placeholder: String,
    core: Arc<CoreConfig>,
    cert_dir: PathBuf,
    geo: GeoPaths,
    info: Option<NodeInfo>,
    /// Extra registry keys (Shadowsocks 2022 server key).
    extra_keys: Vec<String>,
    acme: Arc<crate::acme::AcmeManager>,
    /// ACME certificate in use: (domains, challenge, cert, key).
    acme_cert: Option<(Vec<String>, crate::acme::Challenge, String, String)>,
    /// When ACME failed: retry at this instant.
    acme_retry: Option<Instant>,
    /// Consecutive ACME issuance failures (drives exponential retry backoff).
    acme_fail_count: u32,
    /// Hysteria2 Salamander listener registered by this node: (addr, password).
    salamander: Option<(std::net::SocketAddr, String)>,
    cpu_prev: parking_lot::Mutex<Option<(u64, u64)>>,
}

impl NodeController {
    pub fn new(
        cfg: NodeConfig,
        core: Arc<CoreConfig>,
        data_dir: &std::path::Path,
        acme: Arc<crate::acme::AcmeManager>,
        geo: GeoPaths,
    ) -> Result<Self> {
        let tag = node_tag(&cfg);
        let client = PanelClient::new(&cfg).context("create panel client")?;
        let store = UserStore::new(tag.clone());
        store.set_node_speed_limit(cfg.speed_limit);
        let placeholder = uuid::Uuid::new_v4().to_string();
        register_store(&placeholder, store.clone());
        Ok(Self {
            tag,
            client,
            store,
            placeholder,
            core,
            cert_dir: data_dir.join("certs"),
            geo,
            info: None,
            extra_keys: Vec::new(),
            acme,
            acme_cert: None,
            acme_retry: None,
            acme_fail_count: 0,
            salamander: None,
            cpu_prev: parking_lot::Mutex::new(None),
            cfg,
        })
    }

    pub async fn run(mut self, mut shutdown: watch::Receiver<bool>) {
        info!(
            "[{}] panel {} ({}), node {}",
            self.tag, self.cfg.api_host, self.client.kind, self.cfg.node_id
        );
        // Users first, so the inbound never starts with an empty store.
        let mut delay = Duration::from_secs(5);
        loop {
            match self.bootstrap().await {
                Ok(()) => break,
                Err(e) => {
                    error!(
                        "[{}] start failed: {e:#}; retry in {}s",
                        self.tag,
                        delay.as_secs()
                    );
                    self.client.reset_cache();
                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {}
                        _ = shutdown.changed() => return,
                    }
                    delay = (delay * 2).min(Duration::from_secs(60));
                }
            }
        }

        let (mut pull, mut push) = self.tickers();
        let check_every = Duration::from_secs(
            std::env::var("TUNNIX_ACME_CHECK_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(3600),
        );
        let mut cert_check = tokio::time::interval_at(Instant::now() + check_every, check_every);
        loop {
            let acme_retry_deadline = self.acme_retry;
            tokio::select! {
                _ = cert_check.tick() => self.check_certificate().await,
                _ = async {
                    if let Some(at) = acme_retry_deadline {
                        tokio::time::sleep_until(at).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => self.check_certificate().await,
                _ = pull.tick() => {
                    if self.pull().await {
                        (pull, push) = self.tickers();
                    }
                }
                _ = push.tick() => self.push().await,
                _ = shutdown.changed() => {
                    info!("[{}] shutting down, reporting remaining traffic", self.tag);
                    self.store.revoke_all();
                    let _ = tokio::time::timeout(Duration::from_secs(8), async {
                        if let Err(e) = self.push_with_min(0).await {
                            warn!("[{}] shutdown traffic flush failed, retrying: {e:#}", self.tag);
                            tokio::time::sleep(Duration::from_millis(500)).await;
                            if let Err(e2) = self.flush_traffic_all().await {
                                warn!("[{}] shutdown traffic flush retry failed: {e2:#}", self.tag);
                            }
                        }
                    })
                    .await;
                    unregister_store_if_same(&self.placeholder, &self.store);
                    for key in &self.extra_keys {
                        unregister_store_if_same(key, &self.store);
                    }
                    if let Some((addr, _)) = self.salamander.take() {
                        shoes::tunnix::set_salamander(addr, None);
                    }
                    self.core.remove(&self.tag).await;
                    return;
                }
            }
        }
    }

    fn tickers(&self) -> (tokio::time::Interval, tokio::time::Interval) {
        let info = self.info.as_ref().expect("bootstrapped");
        let mut pull = interval_at(Instant::now() + info.pull_interval, info.pull_interval);
        let mut push = interval_at(Instant::now() + info.push_interval, info.push_interval);
        pull.set_missed_tick_behavior(MissedTickBehavior::Delay);
        push.set_missed_tick_behavior(MissedTickBehavior::Delay);
        (pull, push)
    }

    async fn bootstrap(&mut self) -> Result<()> {
        let info = self
            .client
            .get_config()
            .await?
            .context("panel returned no config")?;
        match self.client.get_users().await? {
            UserSyncResult::Updated(users) => {
                let s = self.store.sync(&users);
                info!("[{}] {} users loaded", self.tag, s.added);
            }
            UserSyncResult::Unchanged => {}
        }
        if self.client.supports_device_limit() {
            match self.client.get_alive_list().await {
                Ok(alive) => self.store.set_alive(alive),
                Err(e) => warn!("[{}] alivelist: {e:#}", self.tag),
            }
        }
        self.apply(info).await
    }

    /// Wanted ACME job for this config, if any.
    fn acme_job(info: &NodeInfo) -> Option<(Vec<String>, crate::acme::Challenge)> {
        use crate::panel::{Protocol, Security};
        let tls = info.security == Security::Tls
            || matches!(info.protocol, Protocol::Hysteria2 | Protocol::Tuic);
        if !tls {
            return None;
        }
        if info.tls.server_names.is_empty() {
            return None;
        }
        let domains = crate::acme::normalize_domains(&info.tls.server_names)
            .unwrap_or_else(|_| info.tls.server_names.clone());
        let challenge = match info.tls.cert_mode.as_str() {
            "http" => crate::acme::Challenge::Http,
            "tls" => crate::acme::Challenge::TlsAlpn,
            "dns" => crate::acme::Challenge::Dns {
                provider: info.tls.provider.clone().unwrap_or_default(),
                env: crate::acme::parse_dns_env(info.tls.dns_env.as_deref()),
            },
            _ => return None,
        };
        Some((domains, challenge))
    }

    /// Resolves the ACME certificate for `info` without committing `self.acme_cert`
    /// or clearing existing retry backoff before `apply()` succeeds.
    /// Returns `(cert_pair_for_build, next_acme_cert_to_commit, clear_retry_on_commit)`.
    async fn resolve_acme(
        &mut self,
        info: &NodeInfo,
    ) -> (
        Option<(String, String)>,
        Option<(Vec<String>, crate::acme::Challenge, String, String)>,
        bool,
    ) {
        let Some((domains, challenge)) = Self::acme_job(info) else {
            return (None, None, true);
        };
        if let Some((d, c, cert, key)) = &self.acme_cert
            && *d == domains
            && *c == challenge
        {
            return (
                Some((cert.clone(), key.clone())),
                self.acme_cert.clone(),
                true,
            );
        }
        if self.acme_retry.is_some_and(|at| Instant::now() < at) {
            return (None, None, false);
        }
        match self.acme.ensure(&domains, &challenge).await {
            Ok(issued) => {
                let cert = issued.cert.display().to_string();
                let key = issued.key.display().to_string();
                let next = Some((domains, challenge, cert.clone(), key.clone()));
                (Some((cert, key)), next, true)
            }
            Err(e) => {
                self.acme_fail_count = self.acme_fail_count.saturating_add(1);
                let backoff = acme_retry_backoff(self.acme_fail_count);
                error!(
                    "[{}] {e:#}; using a self-signed certificate, retry in {}s (attempt #{})",
                    self.tag,
                    backoff.as_secs(),
                    self.acme_fail_count
                );
                self.acme_retry = Some(Instant::now() + backoff);
                (None, None, false)
            }
        }
    }

    #[cfg(test)]
    async fn acme_for(&mut self, info: &NodeInfo) -> Option<(String, String)> {
        let (pair, _, clear_retry) = self.resolve_acme(info).await;
        if clear_retry {
            self.acme_retry = None;
            self.acme_fail_count = 0;
        }
        pair
    }

    /// Hourly (or on retry backoff): renew the ACME certificate when due, or retry a failed issuance.
    async fn check_certificate(&mut self) {
        let Some(info) = self.info.clone() else {
            self.acme_retry = None;
            return;
        };
        let Some((domains, challenge)) = Self::acme_job(&info) else {
            self.acme_cert = None;
            self.acme_retry = None;
            self.acme_fail_count = 0;
            return;
        };
        let has_matching_cert = self
            .acme_cert
            .as_ref()
            .is_some_and(|(d, c, _, _)| *d == domains && *c == challenge);
        if !has_matching_cert {
            // Issuance failed earlier (or domain/challenge changed): retry, then rebuild with the real certificate.
            if self.acme_retry.is_some_and(|at| Instant::now() < at) {
                return;
            }
            self.acme_retry = None;
            if let Err(e) = self.apply(info).await {
                error!("[{}] apply after ACME retry: {e:#}", self.tag);
            }
            return;
        }
        self.acme_retry = None;
        match self.acme.ensure(&domains, &challenge).await {
            Ok(issued) if issued.renewed => {
                info!("[{}] certificate renewed, reloading core", self.tag);
                if let Err(e) = self.flush_traffic_all().await {
                    warn!(
                        "[{}] pre-cert-reload traffic flush failed, preserved for retry: {e:#}",
                        self.tag
                    );
                }
                self.core.reload();
            }
            Ok(_) => {}
            Err(e) => warn!("[{}] certificate renewal: {e:#} (will retry)", self.tag),
        }
    }

    async fn apply(&mut self, mut info: NodeInfo) -> Result<()> {
        if let Some(local_cert) = &self.cfg.cert_config {
            info.apply_local_cert(local_cert);
        }
        let (acme, next_acme_cert, clear_acme_retry) = self.resolve_acme(&info).await;
        let cert_backup = FileBackup::capture(&[
            self.cert_dir.join(format!("{}.crt", self.tag)),
            self.cert_dir.join(format!("{}.key", self.tag)),
            self.cert_dir.join(format!("{}.name", self.tag)),
        ]);
        let ctx = BuildContext {
            tag: &self.tag,
            node_id: Some(self.cfg.node_id),
            placeholder: &self.placeholder,
            cert_dir: &self.cert_dir,
            acme,
            data_dir: self.geo.data_dir.as_deref(),
            asset_dir: self.geo.asset_dir.as_deref(),
            geoip_path: self.geo.geoip_path.as_deref(),
            geosite_path: self.geo.geosite_path.as_deref(),
        };
        let servers = match build_servers(&info, &ctx) {
            Ok(s) => s,
            Err(e) => {
                cert_backup.restore();
                return Err(e);
            }
        };
        let prev_salamander = self.salamander.clone();
        let next_salamander = crate::builder::salamander(&info);
        if let Some((old_addr, _)) = &prev_salamander
            && next_salamander.as_ref().is_none_or(|(addr, _)| addr != old_addr)
        {
            shoes::tunnix::set_salamander(*old_addr, None);
        }
        if let Some((addr, password)) = &next_salamander {
            shoes::tunnix::set_salamander(*addr, Some(password.clone()));
        }
        self.salamander = next_salamander.clone();

        let extra = crate::builder::extra_store_keys(&info, &self.placeholder);
        let mut prev_registry: Vec<(String, Option<Arc<UserStore>>)> =
            Vec::with_capacity(extra.len());
        for key in &extra {
            let prev = register_store(key, self.store.clone());
            prev_registry.push((key.clone(), prev));
        }

        if let Err(e) = self.core.update(&self.tag, servers).await {
            for (key, prev) in prev_registry.into_iter().rev() {
                match prev {
                    Some(old_store) => {
                        register_store(&key, old_store);
                    }
                    None => {
                        unregister_store_if_same(&key, &self.store);
                    }
                }
            }
            if let Some((new_addr, _)) = &next_salamander {
                shoes::tunnix::set_salamander(*new_addr, None);
            }
            if let Some((old_addr, old_pw)) = &prev_salamander {
                shoes::tunnix::set_salamander(*old_addr, Some(old_pw.clone()));
            }
            self.salamander = prev_salamander;
            cert_backup.restore();
            return Err(e);
        }

        for old in self.extra_keys.iter().filter(|k| !extra.contains(k)) {
            unregister_store_if_same(old, &self.store);
        }
        self.extra_keys = extra;
        info!(
            "[{}] serving {} {:?} on {}:{} ({})",
            self.tag,
            info.protocol,
            info.security,
            info.listen_ip,
            info.port,
            match info.protocol {
                crate::panel::Protocol::Hysteria2 | crate::panel::Protocol::Tuic => "quic",
                _ => info.network.as_str(),
            }
        );
        self.acme_cert = next_acme_cert;
        if clear_acme_retry {
            self.acme_retry = None;
            self.acme_fail_count = 0;
        }
        self.info = Some(info);
        Ok(())
    }

    /// Returns true when the intervals changed.
    async fn pull(&mut self) -> bool {
        let mut intervals_changed = false;
        match self.client.get_config().await {
            Ok(Some(info)) => {
                let old = self
                    .info
                    .as_ref()
                    .map(|i| (i.pull_interval, i.push_interval));
                let new = (info.pull_interval, info.push_interval);
                info!("[{}] node config changed, reloading", self.tag);
                if let Err(e) = self.flush_traffic_all().await {
                    warn!(
                        "[{}] pre-reload traffic flush failed, preserved for retry: {e:#}",
                        self.tag
                    );
                }
                match self.apply(info).await {
                    Ok(()) => intervals_changed = old != Some(new),
                    Err(e) => {
                        error!(
                            "[{}] new config not applied, keeping the old one: {e:#}",
                            self.tag
                        );
                        // Retry the same config on the next pull.
                        self.client.reset_cache();
                    }
                }
            }
            Ok(None) => debug!("[{}] node config unchanged", self.tag),
            Err(e) => warn!("[{}] get config: {e:#}", self.tag),
        }
        match self.client.get_users().await {
            Ok(UserSyncResult::Updated(users)) => {
                let s = self.store.sync(&users);
                if s.added + s.removed + s.modified > 0 {
                    info!(
                        "[{}] users: {} added, {} removed, {} modified ({} total)",
                        self.tag,
                        s.added,
                        s.removed,
                        s.modified,
                        self.store.len()
                    );
                }
                if s.removed > 0 {
                    self.flush_retired().await;
                }
            }
            Ok(UserSyncResult::Unchanged) => debug!("[{}] user list unchanged", self.tag),
            Err(e) => warn!("[{}] get users: {e:#}", self.tag),
        }
        if self.client.supports_device_limit() {
            match self.client.get_alive_list().await {
                Ok(alive) => self.store.set_alive(alive),
                Err(e) => warn!("[{}] alivelist: {e:#}", self.tag),
            }
        }
        intervals_changed
    }

    async fn flush_traffic_all(&mut self) -> Result<()> {
        let traffic = self.store.take_traffic(0);
        if traffic.is_empty() {
            return Ok(());
        }
        match self.client.push_traffic(&traffic).await {
            Ok(()) => {
                info!("[{}] flushed traffic of {} users", self.tag, traffic.len());
                Ok(())
            }
            Err(e) => {
                self.store.restore_traffic(&traffic);
                Err(e)
            }
        }
    }

    async fn flush_retired(&mut self) {
        let traffic = self.store.take_retired_traffic();
        if traffic.is_empty() {
            return;
        }
        match self.client.push_traffic(&traffic).await {
            Ok(()) => info!(
                "[{}] flushed retired traffic of {} users",
                self.tag,
                traffic.len()
            ),
            Err(e) => {
                warn!(
                    "[{}] flush retired traffic failed, will retry: {e:#}",
                    self.tag
                );
                self.store.restore_traffic(&traffic);
            }
        }
    }

    async fn push(&mut self) {
        let Some(min_report) = self.info.as_ref().map(|info| info.report_min_traffic) else {
            return;
        };
        if let Err(e) = self.push_with_min(min_report).await {
            warn!("[{}] push traffic failed, will retry: {e:#}", self.tag);
        }
    }

    async fn push_with_min(&mut self, min_report: u64) -> Result<()> {
        let Some(info) = self.info.as_ref() else {
            return Ok(());
        };
        let min_online = info.device_online_min_traffic;
        let traffic = self.store.take_traffic(min_report);
        let mut traffic_err = None;
        if !traffic.is_empty() {
            match self.client.push_traffic(&traffic).await {
                Ok(()) => info!("[{}] reported traffic of {} users", self.tag, traffic.len()),
                Err(e) => {
                    self.store.restore_traffic(&traffic);
                    traffic_err = Some(e);
                }
            }
        }
        let online = self.store.take_online_above(min_online);
        if !online.is_empty()
            && let Err(e) = self.client.push_alive(&online).await
        {
            self.store.restore_online(&online, min_online);
            warn!("[{}] push online IPs: {e:#}", self.tag);
        }
        if self.client.kind == crate::config::PanelType::Xboard {
            let status = crate::system::xboard_status(&self.cpu_prev);
            if let Err(e) = self.client.push_status(&status).await {
                debug!("[{}] push status: {e:#}", self.tag);
            }
        }
        if let Some(e) = traffic_err {
            return Err(e);
        }
        Ok(())
    }
}

struct FileBackup(Vec<(PathBuf, Option<Vec<u8>>)>);

impl FileBackup {
    fn capture(paths: &[PathBuf]) -> Self {
        Self(
            paths
                .iter()
                .map(|p| (p.clone(), std::fs::read(p).ok()))
                .collect(),
        )
    }

    fn restore(self) {
        for (path, data) in self.0 {
            match data {
                Some(bytes) => {
                    let _ = std::fs::write(&path, bytes);
                }
                None => {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
    }
}

fn host_tag(api_host: &str) -> String {
    let trimmed = api_host.trim();
    let lower = trimmed.to_ascii_lowercase();
    let no_scheme = if lower.starts_with("https://") {
        &trimmed[8..]
    } else if lower.starts_with("http://") {
        &trimmed[7..]
    } else {
        trimmed
    };
    let authority = no_scheme
        .split(['/', '?', '#'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("panel");
    authority
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

fn node_tag(cfg: &NodeConfig) -> String {
    let effective_type = cfg.effective_node_type();
    let sanitized_type: String = effective_type
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let canonical = format!(
        "{}\0{}\0{}\0{}",
        cfg.api_host.trim().trim_end_matches('/'),
        cfg.panel_type,
        effective_type.to_ascii_lowercase(),
        cfg.node_id
    );
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, canonical.as_bytes());
    let hash8: String = digest.as_ref()[..4]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!(
        "node-{}-{}-{}-{}",
        host_tag(&cfg.api_host),
        sanitized_type,
        cfg.node_id,
        hash8
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PanelType;
    use serde_json::json;
    use shoes::tunnix::lookup_store;

    fn cfg(api_host: &str, panel_type: PanelType, node_type: Option<&str>, node_id: i64) -> NodeConfig {
        NodeConfig {
            panel_type,
            api_host: api_host.into(),
            node_id,
            api_key: "secret".into(),
            node_type: node_type.map(str::to_string),
            timeout: 5,
            speed_limit: 0,
            cert_config: None,
        }
    }

    #[test]
    fn host_tag_and_node_tag_isolation() {
        assert_eq!(host_tag("https://panel.example:8443/v2"), "panel_example_8443");
        assert_eq!(host_tag("https://panel.example:9443/v2"), "panel_example_9443");
        assert_ne!(
            node_tag(&cfg("https://panel.example:8443", PanelType::Xiaoboard, None, 1)),
            node_tag(&cfg("https://panel.example:9443", PanelType::Xiaoboard, None, 1))
        );
        assert_ne!(
            node_tag(&cfg("https://panel.example", PanelType::V2board, Some("vmess"), 1)),
            node_tag(&cfg("https://panel.example", PanelType::V2board, Some("trojan"), 1))
        );
        assert_ne!(
            node_tag(&cfg("http://[::1]:8443", PanelType::Xiaoboard, None, 1)),
            node_tag(&cfg("http://[::1]:9443", PanelType::Xiaoboard, None, 1))
        );
        assert_ne!(
            node_tag(&cfg("https://panel.example/a", PanelType::Xiaoboard, None, 1)),
            node_tag(&cfg("https://panel.example/b", PanelType::Xiaoboard, None, 1))
        );
    }

    #[test]
    fn acme_job_forwards_all_san_domains() {
        let info = NodeInfo::parse(
            &json!({
                "protocol": "vless",
                "server_port": 443,
                "tls": 1,
                "tls_settings": {
                    "server_names": ["example.com", "*.example.com"],
                    "cert_mode": "dns",
                    "provider": "alidns"
                }
            }),
            PanelType::Xiaoboard,
            "v2node",
        )
        .unwrap();
        let (domains, challenge) = NodeController::acme_job(&info).unwrap();
        assert_eq!(domains, vec!["example.com", "*.example.com"]);
        assert!(matches!(challenge, crate::acme::Challenge::Dns { provider, .. } if provider == "alidns"));
    }

    #[tokio::test]
    async fn apply_rollback_restores_salamander_registry_and_core_config() {
        let dir = tempfile::tempdir().unwrap();
        let core = CoreConfig::new(dir.path());
        let acme = crate::acme::AcmeManager::new(dir.path(), None).unwrap();
        let mut ctl = NodeController::new(
            cfg("http://127.0.0.1:9999", PanelType::Xiaoboard, None, 77),
            core.clone(),
            dir.path(),
            acme,
            GeoPaths::default(),
        )
        .unwrap();

        // Step 1: apply a valid Hysteria2 node with Salamander pw1 on a unique port.
        let ok_info = NodeInfo::parse(
            &json!({
                "protocol": "hysteria2",
                "listen_ip": "127.0.0.1",
                "server_port": 49101,
                "obfs": "salamander",
                "obfs_password": "pw1",
                "tls_settings": {"server_name": "hy.example", "cert_mode": "self"}
            }),
            PanelType::Xiaoboard,
            "v2node",
        )
        .unwrap();
        ctl.apply(ok_info.clone()).await.unwrap();
        let addr1: std::net::SocketAddr = "127.0.0.1:49101".parse().unwrap();
        assert_eq!(ctl.salamander, Some((addr1, "pw1".to_string())));
        let core_before = std::fs::read_to_string(core.path()).unwrap();

        // Register a foreign store under key "K_FOREIGN" to ensure rollback never deletes foreign keys.
        let foreign_key = "K_FOREIGN_ROLLBACK_TEST";
        let foreign_store = UserStore::new("foreign");
        register_store(foreign_key, foreign_store.clone());

        // Step 2: apply an SS-2022 config that changes salamander and registers keys,
        // but fails core validation (invalid server_key base64 length causes shoes check_config failure).
        let bad_info = NodeInfo::parse(
            &json!({
                "protocol": "shadowsocks",
                "listen_ip": "127.0.0.1",
                "server_port": 49102,
                "cipher": "2022-blake3-aes-128-gcm",
                "server_key": "not-valid-base64-key"
            }),
            PanelType::Xiaoboard,
            "v2node",
        )
        .unwrap();
        assert!(ctl.apply(bad_info).await.is_err());

        // Verify full rollback of salamander, extra key, foreign store, core config, and info.
        assert_eq!(ctl.salamander, Some((addr1, "pw1".to_string())));
        assert!(lookup_store("not-valid-base64-key").is_none());
        assert!(Arc::ptr_eq(&lookup_store(foreign_key).unwrap(), &foreign_store));
        assert_eq!(std::fs::read_to_string(core.path()).unwrap(), core_before);
        assert_eq!(ctl.info.as_ref().unwrap().port, 49101);

        // Clean up global state.
        shoes::tunnix::set_salamander(addr1, None);
        unregister_store_if_same(&ctl.placeholder, &ctl.store);
        unregister_store_if_same(foreign_key, &foreign_store);
    }

    #[tokio::test]
    async fn zero_user_bootstrap_and_304_vs_empty_200_kick() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let user_step = Arc::new(AtomicUsize::new(0));
        let user_step_c = user_step.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let user_step = user_step_c.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("");
                    let (status, ct, body): (u16, &str, Vec<u8>) =
                        if path.starts_with("/api/v2/server/config") {
                            (
                                200,
                                "application/json",
                                serde_json::to_vec(&json!({
                                    "protocol": "vless",
                                    "listen_ip": "127.0.0.1",
                                    "server_port": 49103,
                                    "network": "tcp",
                                    "tls": 0
                                }))
                                .unwrap(),
                            )
                        } else if path.starts_with("/api/v1/server/UniProxy/user") {
                            match user_step.fetch_add(1, Ordering::SeqCst) {
                                0 => (200, "application/json", br#"{"users":[]}"#.to_vec()),
                                1 => (
                                    200,
                                    "application/x-msgpack",
                                    rmp_serde::to_vec(&json!({
                                        "users": [{"id": 1, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}]
                                    }))
                                    .unwrap(),
                                ),
                                2 => (304, "application/json", vec![]),
                                _ => (200, "application/json", br#"{"users":[]}"#.to_vec()),
                            }
                        } else if path.starts_with("/api/v1/server/UniProxy/alivelist") {
                            (200, "application/json", br#"{"alive":{}}"#.to_vec())
                        } else {
                            (404, "application/json", vec![])
                        };
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let core = CoreConfig::new(dir.path());
        let acme = crate::acme::AcmeManager::new(dir.path(), None).unwrap();
        let mut ctl = NodeController::new(
            cfg(&format!("http://{addr}"), PanelType::Xiaoboard, None, 10),
            core,
            dir.path(),
            acme,
            GeoPaths::default(),
        )
        .unwrap();

        // 0-user startup succeeds cleanly.
        ctl.bootstrap().await.unwrap();
        assert_eq!(ctl.store.len(), 0);

        // Step 1: pull adds 1 user via msgpack.
        ctl.pull().await;
        assert_eq!(ctl.store.len(), 1);
        let u = ctl
            .store
            .find_by_password("b831381d-6324-4d53-ad4f-8cda48b30811")
            .unwrap();

        // Step 2: HTTP 304 keeps the user active.
        ctl.pull().await;
        assert_eq!(ctl.store.len(), 1);
        assert!(!u.is_revoked());

        // Step 3: HTTP 200 {"users":[]} kicks/revokes all users.
        ctl.pull().await;
        assert_eq!(ctl.store.len(), 0);
        assert!(u.is_revoked());

        unregister_store_if_same(&ctl.placeholder, &ctl.store);
        server.abort();
    }

    #[tokio::test]
    async fn update_many_deduplicates_client_groups_and_isolates_node_rules() {
        let dir = tempfile::tempdir().unwrap();
        let core = CoreConfig::new(dir.path());
        let shared_socks = json!({
            "tag": "shared-socks",
            "protocol": "socks",
            "settings": {"servers": [{"address": "198.51.100.20", "port": 1080}]}
        })
        .to_string();
        let n1 = crate::panel::NodeInfo::parse(
            &json!({
                "protocol": "vless",
                "server_port": 49201,
                "tls": 0,
                "network": "tcp",
                "routes": [
                    {"id": 1, "action": "route", "match": ["domain:only-node1.example"], "action_value": shared_socks},
                    {"id": 2, "action": "block", "match": ["domain:blocked-on-node1.example"]}
                ]
            }),
            crate::config::PanelType::Xiaoboard,
            "v2node",
        )
        .unwrap();
        let n2 = crate::panel::NodeInfo::parse(
            &json!({
                "protocol": "vless",
                "server_port": 49202,
                "tls": 0,
                "network": "tcp",
                "routes": [
                    {"id": 1, "action": "default_out", "match": [], "action_value": shared_socks}
                ]
            }),
            crate::config::PanelType::Xiaoboard,
            "v2node",
        )
        .unwrap();
        let ctx1 = BuildContext {
            tag: "node-1",
            node_id: None,
            placeholder: "11111111-1111-4111-8111-111111111111",
            cert_dir: dir.path(),
            acme: None,
            data_dir: None,
            asset_dir: None,
            geoip_path: None,
            geosite_path: None,
        };
        let ctx2 = BuildContext {
            tag: "node-2",
            node_id: None,
            placeholder: "22222222-2222-4222-8222-222222222222",
            cert_dir: dir.path(),
            acme: None,
            data_dir: None,
            asset_dir: None,
            geoip_path: None,
            geosite_path: None,
        };
        let s1 = build_servers(&n1, &ctx1).unwrap();
        let s2 = build_servers(&n2, &ctx2).unwrap();
        core.update_many(
            vec![("node-1".to_string(), s1), ("node-2".to_string(), s2)],
            &[],
        )
        .await
        .unwrap();

        let written: Vec<Value> =
            serde_json::from_str(&std::fs::read_to_string(core.path()).unwrap()).unwrap();
        let group_count = written
            .iter()
            .filter(|v| v.get("client_group").and_then(Value::as_str) == Some("shared-socks"))
            .count();
        assert_eq!(group_count, 1, "shared client_group must be deduplicated");
        let server_entries: Vec<&Value> = written
            .iter()
            .filter(|v| v.get("address").is_some())
            .collect();
        assert_eq!(server_entries.len(), 2);
        // Node 1 has blocked-on-node1.example; Node 2 does not.
        assert!(server_entries[0]["rules"]
            .to_string()
            .contains("blocked-on-node1.example"));
        assert!(!server_entries[1]["rules"]
            .to_string()
            .contains("blocked-on-node1.example"));
    }

    #[tokio::test]
    async fn update_many_disambiguates_conflicting_client_groups_and_preserves_isolation() {
        let dir = tempfile::tempdir().unwrap();
        let core = CoreConfig::new(dir.path());
        let socks_1 = json!({
            "tag": "shared-proxy",
            "protocol": "socks",
            "settings": {"servers": [{"address": "198.51.100.1", "port": 1080}]}
        })
        .to_string();
        let socks_2 = json!({
            "tag": "shared-proxy",
            "protocol": "socks",
            "settings": {"servers": [{"address": "198.51.100.2", "port": 1080}]}
        })
        .to_string();

        let n1 = crate::panel::NodeInfo::parse(
            &json!({
                "protocol": "vless",
                "server_port": 49211,
                "tls": 0,
                "network": "tcp",
                "routes": [
                    {"id": 1, "action": "route", "match": ["domain:n1.example"], "action_value": socks_1}
                ]
            }),
            crate::config::PanelType::Xiaoboard,
            "v2node",
        )
        .unwrap();
        let n2 = crate::panel::NodeInfo::parse(
            &json!({
                "protocol": "vless",
                "server_port": 49212,
                "tls": 0,
                "network": "tcp",
                "routes": [
                    {"id": 1, "action": "default_out", "match": [], "action_value": socks_2}
                ]
            }),
            crate::config::PanelType::Xiaoboard,
            "v2node",
        )
        .unwrap();

        let ctx1 = BuildContext {
            tag: "node-1",
            node_id: None,
            placeholder: "11111111-1111-4111-8111-111111111111",
            cert_dir: dir.path(),
            acme: None,
            data_dir: None,
            asset_dir: None,
            geoip_path: None,
            geosite_path: None,
        };
        let ctx2 = BuildContext {
            tag: "node-2",
            node_id: None,
            placeholder: "22222222-2222-4222-8222-222222222222",
            cert_dir: dir.path(),
            acme: None,
            data_dir: None,
            asset_dir: None,
            geoip_path: None,
            geosite_path: None,
        };
        let s1 = build_servers(&n1, &ctx1).unwrap();
        let s2 = build_servers(&n2, &ctx2).unwrap();
        core.update_many(
            vec![("node-1".to_string(), s1), ("node-2".to_string(), s2)],
            &[],
        )
        .await
        .unwrap();

        let written: Vec<Value> =
            serde_json::from_str(&std::fs::read_to_string(core.path()).unwrap()).unwrap();
        let groups: Vec<&Value> = written
            .iter()
            .filter(|v| v.get("client_group").is_some())
            .collect();
        assert_eq!(groups.len(), 2, "both conflicting outbounds must be preserved");
        assert_eq!(groups[0]["client_group"], "shared-proxy");
        assert_eq!(
            groups[0]["client_chains"][0]["address"],
            "198.51.100.1:1080"
        );
        assert_eq!(groups[1]["client_group"], "shared-proxy__node-2");
        assert_eq!(
            groups[1]["client_chains"][0]["address"],
            "198.51.100.2:1080"
        );

        let servers: Vec<&Value> = written
            .iter()
            .filter(|v| v.get("address").is_some())
            .collect();
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0]["rules"][1]["client_chain"], "shared-proxy");
        assert_eq!(servers[1]["rules"][1]["client_chain"], "shared-proxy__node-2");
    }

    #[tokio::test]
    async fn controller_flushes_on_user_delete_reload_and_shutdown_with_zero_min_threshold() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let pushed: Arc<tokio::sync::Mutex<Vec<Value>>> = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let pushed_c = pushed.clone();
        let config_step = Arc::new(AtomicUsize::new(0));
        let config_step_c = config_step.clone();
        let user_step = Arc::new(AtomicUsize::new(0));
        let user_step_c = user_step.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let pushed = pushed_c.clone();
                let config_step = config_step_c.clone();
                let user_step = user_step_c.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        let n = stream.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..pos]);
                            let cl: usize = head
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            if buf.len() >= pos + 4 + cl {
                                break;
                            }
                        }
                    }
                    let req = String::from_utf8_lossy(&buf);
                    let first = req.lines().next().unwrap_or("");
                    let path = first.split_whitespace().nth(1).unwrap_or("");
                    let body_bytes = buf
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .map(|p| &buf[p + 4..])
                        .unwrap_or(&[]);

                    let (status, ct, body): (u16, &str, Vec<u8>) =
                        if path.starts_with("/api/v2/server/config") {
                            let port = if config_step.load(Ordering::SeqCst) == 0 {
                                49301
                            } else {
                                49302
                            };
                            (
                                200,
                                "application/json",
                                serde_json::to_vec(&json!({
                                    "protocol": "vless",
                                    "listen_ip": "127.0.0.1",
                                    "server_port": port,
                                    "network": "tcp",
                                    "tls": 0,
                                    "base_config": {
                                        "push_interval": 60,
                                        "pull_interval": 60,
                                        "node_report_min_traffic": 10, // 10_000 bytes
                                        "device_online_min_traffic": 0
                                    }
                                }))
                                .unwrap(),
                            )
                        } else if path.starts_with("/api/v1/server/UniProxy/user") {
                            match user_step.load(Ordering::SeqCst) {
                                0 => (
                                    200,
                                    "application/json",
                                    serde_json::to_vec(&json!({
                                        "users": [
                                            {"id": 1, "uuid": "11111111-1111-4111-8111-111111111111"},
                                            {"id": 2, "uuid": "22222222-2222-4222-8222-222222222222"}
                                        ]
                                    }))
                                    .unwrap(),
                                ),
                                _ => (
                                    200,
                                    "application/json",
                                    serde_json::to_vec(&json!({
                                        "users": [
                                            {"id": 2, "uuid": "22222222-2222-4222-8222-222222222222"}
                                        ]
                                    }))
                                    .unwrap(),
                                ),
                            }
                        } else if path.starts_with("/api/v1/server/UniProxy/alivelist") {
                            (200, "application/json", br#"{"alive":{}}"#.to_vec())
                        } else if path.starts_with("/api/v1/server/UniProxy/push") {
                            if let Ok(v) = serde_json::from_slice::<Value>(body_bytes) {
                                pushed.lock().await.push(v);
                            }
                            (200, "application/json", br#"{"data":true}"#.to_vec())
                        } else {
                            (200, "application/json", br#"{"data":true}"#.to_vec())
                        };
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let core = CoreConfig::new(dir.path());
        let acme = crate::acme::AcmeManager::new(dir.path(), None).unwrap();
        let mut ctl = NodeController::new(
            cfg(&format!("http://{addr}"), PanelType::Xiaoboard, None, 20),
            core,
            dir.path(),
            acme,
            GeoPaths::default(),
        )
        .unwrap();

        ctl.bootstrap().await.unwrap();
        let u1 = ctl
            .store
            .find_by_password("11111111-1111-4111-8111-111111111111")
            .unwrap();
        let u2 = ctl
            .store
            .find_by_password("22222222-2222-4222-8222-222222222222")
            .unwrap();
        u1.add_up(500);
        u2.add_up(400);

        // Below node_report_min_traffic (10_000): normal push() sends nothing.
        ctl.push().await;
        assert!(pushed.lock().await.is_empty());

        // User 1 deleted on pull() -> immediate flush of retired uid=1 (500 bytes), uid=2 stays buffered.
        user_step.store(1, Ordering::SeqCst);
        ctl.pull().await;
        {
            let p = pushed.lock().await;
            assert_eq!(p.len(), 1);
            assert_eq!(p[0], json!({"1": [500, 0]}));
        }

        // Config change on pull() -> immediate pre-reload flush of uid=2 (400 bytes < 10_000).
        config_step.store(1, Ordering::SeqCst);
        ctl.pull().await;
        {
            let p = pushed.lock().await;
            assert_eq!(p.len(), 2);
            assert_eq!(p[1], json!({"2": [400, 0]}));
        }

        // Shutdown flush reports remaining 300 bytes (< 10_000) and revokes users.
        u2.add_down(300);
        let store = ctl.store.clone();
        let placeholder = ctl.placeholder.clone();
        let core = ctl.core.clone();
        // Reset PanelClient cache so run()'s initial bootstrap receives config cleanly.
        ctl.client.reset_cache();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let handle = tokio::spawn(ctl.run(rx));
        tokio::time::timeout(Duration::from_secs(5), core.ready.notified())
            .await
            .unwrap();
        // Yield once so run() enters its main select! loop after bootstrap().
        tokio::time::sleep(Duration::from_millis(20)).await;
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .unwrap()
            .unwrap();
        assert!(u2.is_revoked());
        let p = pushed.lock().await;
        assert!(p.iter().any(|v| v.get("2") == Some(&json!([0, 300]))), "pushed: {p:?}");

        unregister_store_if_same(&placeholder, &store);
        server.abort();
    }

    #[tokio::test]
    async fn decoupled_thresholds_push_alive_even_when_report_min_suppresses_push() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let pushed_traffic: Arc<tokio::sync::Mutex<Vec<Value>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let pushed_alive: Arc<tokio::sync::Mutex<Vec<Value>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let pt = pushed_traffic.clone();
        let pa = pushed_alive.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let pt = pt.clone();
                let pa = pa.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        let n = stream.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..pos]);
                            let cl: usize = head
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            if buf.len() >= pos + 4 + cl {
                                break;
                            }
                        }
                    }
                    let req = String::from_utf8_lossy(&buf);
                    let path = req.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("");
                    let body_bytes = buf
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .map(|p| &buf[p + 4..])
                        .unwrap_or(&[]);

                    let body: Vec<u8> = if path.starts_with("/api/v2/server/config") {
                        serde_json::to_vec(&json!({
                            "protocol": "vless",
                            "listen_ip": "127.0.0.1",
                            "server_port": 49309,
                            "network": "tcp",
                            "tls": 0,
                            "base_config": {
                                "push_interval": 60,
                                "pull_interval": 60,
                                "node_report_min_traffic": 100, // 100_000 bytes
                                "device_online_min_traffic": 10 // 10_000 bytes
                            }
                        }))
                        .unwrap()
                    } else if path.starts_with("/api/v1/server/UniProxy/user") {
                        serde_json::to_vec(&json!({
                            "users": [
                                {"id": 1, "uuid": "11111111-1111-4111-8111-111111111111", "device_limit": 2}
                            ]
                        }))
                        .unwrap()
                    } else if path.starts_with("/api/v1/server/UniProxy/alivelist") {
                        br#"{"alive":{}}"#.to_vec()
                    } else if path.starts_with("/api/v1/server/UniProxy/push") {
                        if let Ok(v) = serde_json::from_slice::<Value>(body_bytes) {
                            pt.lock().await.push(v);
                        }
                        br#"{"data":true}"#.to_vec()
                    } else if path.starts_with("/api/v1/server/UniProxy/alive") {
                        if let Ok(v) = serde_json::from_slice::<Value>(body_bytes) {
                            pa.lock().await.push(v);
                        }
                        br#"{"data":true}"#.to_vec()
                    } else {
                        br#"{"data":true}"#.to_vec()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let core = CoreConfig::new(dir.path());
        let acme = crate::acme::AcmeManager::new(dir.path(), None).unwrap();
        let mut ctl = NodeController::new(
            cfg(&format!("http://{addr}"), PanelType::Xiaoboard, None, 21),
            core,
            dir.path(),
            acme,
            GeoPaths::default(),
        )
        .unwrap();

        ctl.bootstrap().await.unwrap();
        let u = ctl
            .store
            .find_by_password("11111111-1111-4111-8111-111111111111")
            .unwrap();
        let ip1: std::net::IpAddr = "1.2.3.4".parse().unwrap();
        assert!(ctl.store.admit(&u, Some(ip1)));
        u.add_up(50_000); // > 10_000 (online min) AND <= 100_000 (report min)

        ctl.push().await;
        assert!(pushed_traffic.lock().await.is_empty(), "traffic <= 100KB must not /push");
        {
            let pa_guard = pushed_alive.lock().await;
            assert_eq!(pa_guard.len(), 1);
            assert_eq!(pa_guard[0], json!({"1": ["1.2.3.4"]}));
        }

        // Next window: 5_000 bytes (< 10_000 online min) must NOT trigger /alive even though cumulative is 55KB.
        assert!(ctl.store.admit(&u, Some(ip1)));
        u.add_down(5_000);
        ctl.push().await;
        assert!(pushed_traffic.lock().await.is_empty());
        assert_eq!(pushed_alive.lock().await.len(), 1);
        // Cumulative 55_000 bytes must still be intact in UserStore.
        assert_eq!(ctl.store.take_traffic(0)[0].up, 50_000);

        unregister_store_if_same(&ctl.placeholder, &ctl.store);
        server.abort();
    }

    #[tokio::test]
    async fn node_controller_pull_triggers_watch_reload_with_zero_drops() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let probe1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node_port = probe1.local_addr().unwrap().port();
        drop(probe1);
        let listen_addr: std::net::SocketAddr = format!("127.0.0.1:{node_port}").parse().unwrap();

        let echo1_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo1_addr = echo1_listener.local_addr().unwrap();
        let echo1_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo1_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let echo2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo2_addr = echo2_listener.local_addr().unwrap();
        let echo2_hits = Arc::new(AtomicUsize::new(0));
        let echo2_hits_c = echo2_hits.clone();
        let echo2_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo2_listener.accept().await else {
                    break;
                };
                echo2_hits_c.fetch_add(1, Ordering::Relaxed);
                let mut buf = [0u8; 64];
                let _ = s.read(&mut buf).await;
            }
        });

        let panel_gen = Arc::new(AtomicUsize::new(0));
        let panel_gen_c = panel_gen.clone();
        let panel_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let panel_addr = panel_listener.local_addr().unwrap();
        let user_uuid = "11111111-1111-4111-8111-111111111111";

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = panel_listener.accept().await else {
                    break;
                };
                let g = panel_gen_c.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let generation = g.load(Ordering::Relaxed);
                    let body = if path.starts_with("/api/v2/server/config") {
                        let routes = if generation == 0 {
                            json!([])
                        } else {
                            json!([{
                                "id": 1,
                                "match": [echo2_addr.port().to_string()],
                                "action": "block_port"
                            }])
                        };
                        serde_json::to_vec(&json!({
                            "protocol": "vless",
                            "listen_ip": "127.0.0.1",
                            "server_port": node_port,
                            "tls": 0,
                            "routes": routes
                        }))
                        .unwrap()
                    } else if path.starts_with("/api/v1/server/UniProxy/user") {
                        serde_json::to_vec(&json!({
                            "users": [{
                                "id": 1,
                                "uuid": user_uuid,
                                "speed_limit": 0,
                                "device_limit": 0
                            }]
                        }))
                        .unwrap()
                    } else {
                        br#"{"data":true}"#.to_vec()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let core = CoreConfig::new(dir.path());
        let mut reload_rx = core.subscribe_reload();
        let acme = crate::acme::AcmeManager::new(dir.path(), None).unwrap();
        let mut ctl = NodeController::new(
            cfg(&format!("http://{panel_addr}"), PanelType::Xiaoboard, None, 99),
            core.clone(),
            dir.path(),
            acme,
            GeoPaths::default(),
        )
        .unwrap();

        crate::builder::TEST_ALLOW_PRIVATE
            .scope(true, async {
                ctl.bootstrap().await.unwrap();
                core.mark_started();
                let runtime = tokio::spawn(shoes::tunnix::run_server_with_reload(
                    vec![core.path().display().to_string()],
                    core.subscribe_reload(),
                ));

                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
                while tokio::net::TcpStream::connect(listen_addr).await.is_err() {
                    assert!(tokio::time::Instant::now() < deadline, "vless listener not ready");
                    tokio::time::sleep(std::time::Duration::from_millis(15)).await;
                }

                let vless_connect = |target: std::net::SocketAddr| async move {
                    let mut s = tokio::net::TcpStream::connect(listen_addr).await.unwrap();
                    let mut hdr = Vec::new();
                    hdr.push(0); // version
                    let uuid = uuid::Uuid::parse_str(user_uuid).unwrap();
                    hdr.extend_from_slice(uuid.as_bytes());
                    hdr.push(0); // addon len
                    hdr.push(1); // CMD TCP
                    hdr.extend_from_slice(&target.port().to_be_bytes());
                    hdr.push(1); // IPv4
                    let std::net::SocketAddr::V4(v4) = target else { unreachable!() };
                    hdr.extend_from_slice(&v4.ip().octets());
                    s.write_all(&hdr).await.unwrap();
                    s
                };

                let mut keep = vless_connect(echo1_addr).await;
                keep.write_all(b"ctl-before").await.unwrap();
                keep.flush().await.unwrap();
                // VLESS response header is 2 bytes: [version=0, addon_len=0]
                let mut r = [0u8; 12];
                keep.read_exact(&mut r).await.unwrap();
                assert_eq!(&r[..2], &[0, 0]);
                assert_eq!(&r[2..], b"ctl-before");

                // Trigger panel config change -> pull() -> apply() -> CoreConfig::reload()
                panel_gen.store(1, Ordering::Relaxed);
                ctl.pull().await;
                assert!(reload_rx.has_changed().unwrap(), "pull() must bump reload_tx");
                let _ = reload_rx.borrow_and_update();

                // Wait until new connection to echo2 is rejected by updated route rule.
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
                loop {
                    let mut probe = vless_connect(echo2_addr).await;
                    let _ = probe.write_all(b"x").await;
                    let mut b = [0u8; 8];
                    let res = tokio::time::timeout(
                        std::time::Duration::from_millis(300),
                        probe.read(&mut b),
                    )
                    .await;
                    if matches!(res, Ok(Ok(0)) | Ok(Err(_))) {
                        break;
                    }
                    assert!(tokio::time::Instant::now() < deadline, "pull() route block did not take effect");
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                let hits_at_block = echo2_hits.load(Ordering::Relaxed);
                let mut post = vless_connect(echo2_addr).await;
                let _ = post.write_all(b"y").await;
                let mut post_buf = [0u8; 8];
                let post_res = tokio::time::timeout(
                    std::time::Duration::from_millis(300),
                    post.read(&mut post_buf),
                )
                .await;
                assert!(
                    matches!(post_res, Ok(Ok(0)) | Ok(Err(_))),
                    "post-reload echo2 connection should be blocked, got {post_res:?}"
                );
                assert_eq!(
                    echo2_hits.load(Ordering::Relaxed),
                    hits_at_block,
                    "post-reload echo2 connection must be blocked"
                );

                // Existing stream to echo1 stayed open across pull() reload (0 disconnects).
                keep.write_all(b"ctl-after!").await.unwrap();
                keep.flush().await.unwrap();
                let mut r2 = [0u8; 10];
                keep.read_exact(&mut r2).await.unwrap();
                assert_eq!(&r2, b"ctl-after!");

                // Simulate ACME renewal calling core.reload().
                core.reload();
                assert!(reload_rx.has_changed().unwrap(), "core.reload() must bump reload_tx");

                drop(keep);
                runtime.abort();
            })
            .await;
        unregister_store_if_same(&ctl.placeholder, &ctl.store);
        server.abort();
        echo1_task.abort();
        echo2_task.abort();
    }

    #[tokio::test]
    async fn core_config_prechecks_port_conflicts_and_emits_global_settings() {
        let dir = tempfile::tempdir().unwrap();
        let gs = json!({"global_settings": {"max_connections": 512, "max_connections_per_ip": 32}});
        let core = CoreConfig::with_global_settings(dir.path(), Some(gs));

        let tcp_a = vec![json!({
            "name": "node-a",
            "address": "0.0.0.0:18443",
            "transport": "tcp",
            "protocol": {"type": "vless", "user_id": "550e8400-e29b-41d4-a716-446655440000"}
        })];
        core.update("node-a", tcp_a).await.unwrap();
        let written: Vec<Value> =
            serde_json::from_str(&std::fs::read_to_string(core.path()).unwrap()).unwrap();
        assert_eq!(written[0]["global_settings"]["max_connections"], 512);

        // Same port, TCP conflict with wildcard 0.0.0.0 -> rejected, node-a preserved!
        let tcp_b_conflict = vec![json!({
            "name": "node-b",
            "address": "127.0.0.1:18443",
            "transport": "tcp",
            "protocol": {"type": "vless", "user_id": "550e8400-e29b-41d4-a716-446655440000"}
        })];
        let err = core.update("node-b", tcp_b_conflict).await.unwrap_err();
        assert!(err.to_string().contains("listen port conflict"), "{err}");

        // Same port on UDP/QUIC does NOT conflict with TCP!
        let udp_ok = vec![json!({
            "name": "node-c-udp",
            "address": "0.0.0.0:18443",
            "transport": "udp",
            "protocol": {"type": "shadowsocks", "cipher": "aes-128-gcm", "password": "pw"}
        })];
        core.update("node-c", udp_ok).await.unwrap();

        // QUIC on same port DOES conflict with UDP!
        assert!(check_listen_conflicts(&[
            json!({"name": "u1", "address": "0.0.0.0:443", "transport": "udp"}),
            json!({"name": "q1", "address": "[::]:443", "transport": "quic"}),
        ]).is_err());

        // Ephemeral port 0 must NOT trigger a false conflict!
        assert!(check_listen_conflicts(&[
            json!({"name": "e1", "address": "127.0.0.1:0", "transport": "tcp"}),
            json!({"name": "e2", "address": "0.0.0.0:0", "transport": "tcp"}),
        ]).is_ok());
    }

    #[tokio::test]
    async fn acme_retry_clears_when_switching_off_acme_or_changing_domain() {
        let dir = tempfile::tempdir().unwrap();
        let node_cfg = cfg("https://panel.example", PanelType::Xiaoboard, None, 99);
        let core = CoreConfig::new(dir.path());
        let acme = crate::acme::AcmeManager::new(dir.path(), None).unwrap();
        let mut ctrl =
            NodeController::new(node_cfg, core, dir.path(), acme, GeoPaths::default()).unwrap();

        // Simulate a failed ACME attempt that scheduled a retry in the past.
        ctrl.acme_retry = Some(Instant::now() - Duration::from_secs(1));
        ctrl.acme_fail_count = 3;

        // Switching to cert_mode="self" must clear acme_retry & acme_fail_count (no busy loop).
        let self_info = NodeInfo::parse(
            &json!({
                "protocol": "vless",
                "server_port": 18444,
                "tls": 1,
                "tls_settings": {"server_name": "self.example.com", "cert_mode": "self"}
            }),
            PanelType::Xiaoboard,
            "v2node",
        )
        .unwrap();
        assert!(ctrl.acme_for(&self_info).await.is_none());
        assert!(ctrl.acme_retry.is_none());
        assert_eq!(ctrl.acme_fail_count, 0);

        // Even if check_certificate runs directly with stale acme_retry and non-ACME info,
        // it must clear acme_retry so select! never busy-loops.
        ctrl.info = Some(self_info);
        ctrl.acme_retry = Some(Instant::now() - Duration::from_secs(1));
        ctrl.check_certificate().await;
        assert!(ctrl.acme_retry.is_none());
    }

    #[test]
    fn acme_tls_mode_maps_to_tls_alpn_and_backoff_scales() {
        let info = NodeInfo::parse(
            &json!({
                "protocol": "vless",
                "server_port": 443,
                "tls": 1,
                "tls_settings": {"server_name": "tls.example.com", "cert_mode": "tls"}
            }),
            PanelType::Xiaoboard,
            "v2node",
        )
        .unwrap();
        let (_, ch) = NodeController::acme_job(&info).unwrap();
        assert_eq!(ch, crate::acme::Challenge::TlsAlpn);
        assert_eq!(acme_retry_backoff(1), Duration::from_secs(60));
        assert_eq!(acme_retry_backoff(2), Duration::from_secs(120));
        assert_eq!(acme_retry_backoff(3), Duration::from_secs(300));
        assert_eq!(acme_retry_backoff(10), Duration::from_secs(3600));
    }

    #[test]
    fn listen_ips_conflict_canonicalizes_ipv4_mapped_ipv6() {
        let mapped_loopback: std::net::IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let ipv4_loopback: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let ipv4_any: std::net::IpAddr = "0.0.0.0".parse().unwrap();
        let mapped_any: std::net::IpAddr = "::ffff:0.0.0.0".parse().unwrap();
        let ipv4_other: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        let ipv6_loopback: std::net::IpAddr = "::1".parse().unwrap();

        assert!(listen_ips_conflict(mapped_loopback, ipv4_loopback));
        assert!(listen_ips_conflict(ipv4_loopback, mapped_loopback));
        assert!(listen_ips_conflict(mapped_loopback, ipv4_any));
        assert!(listen_ips_conflict(mapped_any, ipv4_other));
        assert!(!listen_ips_conflict(mapped_loopback, ipv4_other));
        assert!(!listen_ips_conflict(ipv6_loopback, ipv4_loopback));
    }

    #[tokio::test]
    async fn apply_rollback_does_not_commit_acme_cert_so_check_certificate_reapplies() {
        let dir = tempfile::tempdir().unwrap();
        let core = CoreConfig::new(dir.path());
        let acme = crate::acme::AcmeManager::new(dir.path(), None).unwrap();

        // Pre-seed a valid cached ACME certificate so acme.ensure() succeeds offline.
        let domain = "retry-atomic.example.com";
        let generated = rcgen::generate_simple_self_signed(vec![domain.into()]).unwrap();
        let acme_cert_dir = dir.path().join("acme").join(domain);
        std::fs::create_dir_all(&acme_cert_dir).unwrap();
        let acme_cert_path = acme_cert_dir.join("cert.pem");
        let acme_key_path = acme_cert_dir.join("key.pem");
        std::fs::write(&acme_cert_path, generated.cert.pem()).unwrap();
        std::fs::write(&acme_key_path, generated.signing_key.serialize_pem()).unwrap();

        let acme_info = NodeInfo::parse(
            &json!({
                "protocol": "vless",
                "listen_ip": "127.0.0.1",
                "server_port": 18448,
                "tls": 1,
                "tls_settings": {"server_name": domain, "cert_mode": "http"}
            }),
            PanelType::Xiaoboard,
            "v2node",
        )
        .unwrap();

        let node_cfg = cfg("https://panel.example", PanelType::Xiaoboard, None, 77);
        let mut ctrl =
            NodeController::new(node_cfg, core.clone(), dir.path(), acme, GeoPaths::default())
                .unwrap();
        // Simulate node previously started on self-signed cert (acme_cert = None).
        ctrl.info = Some(acme_info.clone());
        ctrl.acme_cert = None;

        // Block port 18448 with another server so core.update() fails and rolls back.
        core.update(
            "blocker",
            vec![json!({
                "name": "blocker",
                "address": "127.0.0.1:18448",
                "transport": "tcp",
                "protocol": {"type": "vless", "user_id": "550e8400-e29b-41d4-a716-446655440000"}
            })],
        )
        .await
        .unwrap();

        let err = ctrl.apply(acme_info).await.unwrap_err();
        assert!(err.to_string().contains("listen port conflict"), "{err}");
        assert!(
            ctrl.acme_cert.is_none(),
            "failed apply() must NOT commit self.acme_cert"
        );

        // Once the conflict clears, check_certificate() must see !has_matching_cert and re-apply.
        core.remove("blocker").await;
        ctrl.check_certificate().await;
        let committed = ctrl
            .acme_cert
            .as_ref()
            .expect("check_certificate() must apply and commit ACME cert after conflict clears");
        assert_eq!(committed.2, acme_cert_path.display().to_string());
        assert_eq!(committed.3, acme_key_path.display().to_string());

        let written: Vec<Value> =
            serde_json::from_str(&std::fs::read_to_string(core.path()).unwrap()).unwrap();
        let node_entry = written
            .iter()
            .find(|v| v.get("address").and_then(Value::as_str) == Some("127.0.0.1:18448"))
            .unwrap();
        assert_eq!(
            node_entry["protocol"]["default_tls_target"]["cert"],
            acme_cert_path.display().to_string()
        );

        // Switching to a broken non-ACME config must roll back without clearing existing acme_cert or retry state.
        ctrl.acme_retry = Some(Instant::now() + Duration::from_secs(120));
        ctrl.acme_fail_count = 2;
        let broken_non_acme = NodeInfo::parse(
            &json!({
                "protocol": "vless",
                "listen_ip": "127.0.0.1",
                "server_port": 18448,
                "tls": 1,
                "tls_settings": {
                    "server_name": domain,
                    "cert_mode": "self",
                    "cert_file": dir.path().join("missing.cer").display().to_string(),
                    "key_file": dir.path().join("missing.key").display().to_string()
                }
            }),
            PanelType::Xiaoboard,
            "v2node",
        )
        .unwrap();
        assert!(ctrl.apply(broken_non_acme).await.is_err());
        assert!(
            ctrl.acme_cert.is_some(),
            "failed non-ACME apply() must preserve previous committed acme_cert"
        );
        assert!(
            ctrl.acme_retry.is_some() && ctrl.acme_fail_count == 2,
            "failed non-ACME apply() must preserve existing ACME retry backoff"
        );
    }
}
