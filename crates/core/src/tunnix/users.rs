//! Multi-user store shared between the panel controller and protocol handlers.
//!
//! Upstream shoes binds one credential to each inbound. TunnixNode registers a
//! `UserStore` under the inbound's placeholder credential (a random UUID that the
//! node writes into the generated config). Handlers that find a store for their
//! configured credential switch to multi-user lookup.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Weak};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use parking_lot::{Mutex, RwLock};

/// One panel user as served by this node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserSpec {
    /// Panel user id (reported back with traffic).
    pub uid: i64,
    /// Panel credential: UUID for VLESS/VMess/TUIC, password for Trojan/Hysteria2/AnyTLS.
    pub uuid: String,
    /// Mbps, 0 = unlimited.
    pub speed_limit: u32,
    /// Max concurrent IPs, 0 = unlimited.
    pub device_limit: u32,
}

#[derive(Debug)]
pub struct User {
    pub uid: i64,
    pub uuid: String,
    uuid_bytes: Option<[u8; 16]>,
    /// Bytes client -> node.
    up: AtomicU64,
    /// Bytes node -> client.
    down: AtomicU64,
    /// Bytes transferred during the current `/alive` reporting window.
    window_bytes: AtomicU64,
    /// Effective rate in bytes per second, 0 = unlimited.
    rate: AtomicU64,
    /// Per-user speed limit from panel spec (Mbps, 0 = unlimited).
    spec_speed_limit: AtomicU32,
    device_limit: AtomicU32,
    revoked: AtomicBool,
    revoked_notify: tokio::sync::Notify,
    bucket: Mutex<Bucket>,
    /// IPs seen in the current `/alive` window -> `true` if admitted via `previous_online` grace.
    online: Mutex<HashMap<IpAddr, bool>>,
    /// Incremented after every `take_online_above` drain so live connections refresh `online` once per window.
    online_epoch: AtomicU64,
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl User {
    fn new(spec: &UserSpec, node_limit: u32) -> Self {
        let user = Self {
            uid: spec.uid,
            uuid: spec.uuid.clone(),
            uuid_bytes: parse_uuid_bytes(&spec.uuid),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            window_bytes: AtomicU64::new(0),
            rate: AtomicU64::new(0),
            spec_speed_limit: AtomicU32::new(spec.speed_limit),
            device_limit: AtomicU32::new(spec.device_limit),
            revoked: AtomicBool::new(false),
            revoked_notify: tokio::sync::Notify::new(),
            bucket: Mutex::new(Bucket {
                tokens: 0.0,
                last: Instant::now(),
            }),
            online: Mutex::new(HashMap::new()),
            online_epoch: AtomicU64::new(1),
        };
        user.apply(spec, node_limit);
        user
    }

    fn apply(&self, spec: &UserSpec, node_limit: u32) {
        self.spec_speed_limit
            .store(spec.speed_limit, Ordering::Relaxed);
        self.device_limit
            .store(spec.device_limit, Ordering::Relaxed);
        self.apply_node_limit(node_limit);
    }

    fn apply_node_limit(&self, node_limit: u32) {
        let user_limit = self.spec_speed_limit.load(Ordering::Relaxed);
        let mbps = effective_limit(node_limit, user_limit);
        let rate = u64::from(mbps) * 1_000_000 / 8;
        if self.rate.swap(rate, Ordering::Relaxed) != rate {
            // One second of burst, like v2node's token bucket.
            let mut bucket = self.bucket.lock();
            bucket.tokens = rate as f64;
            bucket.last = Instant::now();
        }
    }

    fn matches_spec(&self, spec: &UserSpec) -> bool {
        self.uid == spec.uid
            && self.spec_speed_limit.load(Ordering::Relaxed) == spec.speed_limit
            && self.device_limit.load(Ordering::Relaxed) == spec.device_limit
    }

    fn to_spec(&self) -> UserSpec {
        UserSpec {
            uid: self.uid,
            uuid: self.uuid.clone(),
            speed_limit: self.spec_speed_limit.load(Ordering::Relaxed),
            device_limit: self.device_limit.load(Ordering::Relaxed),
        }
    }

    pub fn uuid_bytes(&self) -> Option<[u8; 16]> {
        self.uuid_bytes
    }

    #[inline]
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Relaxed)
    }

    pub(crate) fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
        self.revoked_notify.notify_waiters();
    }

    pub(crate) async fn notified_revoked(&self) {
        if self.is_revoked() {
            return;
        }
        let notified = self.revoked_notify.notified();
        if self.is_revoked() {
            return;
        }
        notified.await;
    }

    #[inline]
    pub fn add_up(&self, n: u64) {
        self.up.fetch_add(n, Ordering::Relaxed);
        self.window_bytes.fetch_add(n, Ordering::Relaxed);
    }

    #[inline]
    pub fn add_down(&self, n: u64) {
        self.down.fetch_add(n, Ordering::Relaxed);
        self.window_bytes.fetch_add(n, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn online_epoch(&self) -> u64 {
        self.online_epoch.load(Ordering::Acquire)
    }

    #[inline]
    fn restore_counters(&self, up: u64, down: u64) {
        self.up.fetch_add(up, Ordering::Relaxed);
        self.down.fetch_add(down, Ordering::Relaxed);
    }

    #[inline]
    pub fn is_rate_limited(&self) -> bool {
        self.rate.load(Ordering::Relaxed) != 0
    }

    /// Pre-transfer token bucket reservation. Returns how long the caller must
    /// wait BEFORE transferring `n` bytes when the bucket goes into debt.
    pub fn reserve(&self, n: usize) -> Option<Duration> {
        let rate = self.rate.load(Ordering::Relaxed);
        if rate == 0 || n == 0 {
            return None;
        }
        let rate_f = rate as f64;
        let mut bucket = self.bucket.lock();
        let now = Instant::now();
        let elapsed = now.duration_since(bucket.last).as_secs_f64();
        bucket.last = now;
        let max_tokens = bucket.tokens.max(rate_f);
        bucket.tokens = (bucket.tokens + elapsed * rate_f).min(max_tokens);
        bucket.tokens -= n as f64;
        if bucket.tokens < 0.0 {
            Some(Duration::from_secs_f64(-bucket.tokens / rate_f))
        } else {
            None
        }
    }

    /// Bounded pre-transfer token bucket reservation for datagram paths.
    /// Returns `Err(())` (drop datagram) if the bucket is already in debt and
    /// adding `n` bytes would exceed `max_debt_secs` seconds of debt.
    #[allow(clippy::result_unit_err)]
    pub fn reserve_bounded(&self, n: usize, max_debt_secs: f64) -> Result<Option<Duration>, ()> {
        let rate = self.rate.load(Ordering::Relaxed);
        if rate == 0 || n == 0 {
            return Ok(None);
        }
        let rate_f = rate as f64;
        let mut bucket = self.bucket.lock();
        let now = Instant::now();
        let elapsed = now.duration_since(bucket.last).as_secs_f64();
        bucket.last = now;
        let max_tokens = bucket.tokens.max(rate_f);
        bucket.tokens = (bucket.tokens + elapsed * rate_f).min(max_tokens);
        let min_tokens = -max_debt_secs * rate_f;
        if bucket.tokens < 0.0 && bucket.tokens - (n as f64) < min_tokens {
            return Err(());
        }
        bucket.tokens -= n as f64;
        if bucket.tokens < 0.0 {
            Ok(Some(Duration::from_secs_f64(-bucket.tokens / rate_f)))
        } else {
            Ok(None)
        }
    }

    /// Refunds unused reserved tokens (e.g. partial I/O, errors, dropped futures).
    pub fn refund(&self, n: usize) {
        let rate = self.rate.load(Ordering::Relaxed);
        if rate == 0 || n == 0 {
            return;
        }
        let rate_f = rate as f64;
        let mut bucket = self.bucket.lock();
        let now = Instant::now();
        let elapsed = now.duration_since(bucket.last).as_secs_f64();
        bucket.last = now;
        let ceil = bucket.tokens.max(rate_f);
        bucket.tokens = (bucket.tokens + elapsed * rate_f).min(ceil) + n as f64;
    }

    /// Takes `n` bytes from the shared bucket. Returns how long the caller must
    /// pause when the bucket went into debt.
    pub fn consume(&self, n: usize) -> Option<Duration> {
        self.reserve(n)
    }
}

fn effective_limit(node: u32, user: u32) -> u32 {
    match (node, user) {
        (0, u) => u,
        (n, 0) => n,
        (n, u) => n.min(u),
    }
}

fn parse_uuid_bytes(s: &str) -> Option<[u8; 16]> {
    let mut hex = [0u8; 32];
    let mut len = 0usize;
    for b in s.bytes() {
        if b == b'-' {
            continue;
        }
        if !b.is_ascii_hexdigit() || len >= 32 {
            return None;
        }
        hex[len] = b;
        len += 1;
    }
    if len != 32 {
        return None;
    }
    let hex_val = |b: u8| -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => unreachable!(),
        }
    };
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = (hex_val(hex[i * 2]) << 4) | hex_val(hex[i * 2 + 1]);
    }
    Some(out)
}

#[derive(Debug, Default)]
struct Index {
    by_uuid: HashMap<Box<str>, Arc<User>>,
    by_bytes: HashMap<[u8; 16], Arc<User>>,
}

impl Index {
    fn clone_shallow(&self) -> Self {
        Self {
            by_uuid: self.by_uuid.clone(),
            by_bytes: self.by_bytes.clone(),
        }
    }
}

/// Result of [`UserStore::sync`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SyncStats {
    pub added: usize,
    pub removed: usize,
    pub modified: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Traffic {
    pub uid: i64,
    pub up: u64,
    pub down: u64,
}

/// Derives a protocol-specific lookup key from a user credential.
pub type Derive = fn(&User) -> Option<Vec<u8>>;

/// Users keyed by a derived credential, rebuilt after each sync.
#[derive(Debug, Default)]
pub struct DerivedIndex {
    pub map: HashMap<Vec<u8>, Arc<User>>,
    pub list: Vec<(Vec<u8>, Arc<User>)>,
}

/// Users of one inbound.
#[derive(Debug)]
pub struct UserStore {
    self_weak: Weak<UserStore>,
    generation: AtomicU64,
    derived: Mutex<HashMap<&'static str, (u64, Arc<DerivedIndex>)>>,
    pub tag: String,
    node_speed_limit: AtomicU32,
    index: ArcSwap<Index>,
    /// Serializes mutations to `index` (`sync`, `kick`, `revoke_all`, `set_node_speed_limit`).
    sync_lock: Mutex<()>,
    /// Serializes `take_traffic`, `take_retired_traffic`, and `restore_traffic`.
    traffic_lock: Mutex<()>,
    /// Removed users whose traffic is not reported yet or whose Arc is still live.
    retired: Mutex<Vec<Arc<User>>>,
    /// Panel-wide online IP count per uid (from `alivelist`).
    alive: RwLock<HashMap<i64, u32>>,
    /// `(uid, ip)` pairs reported in the previous window (dual-key NAT-safe grace).
    previous_online: Mutex<HashMap<i64, HashSet<IpAddr>>>,
}

impl UserStore {
    pub fn new(tag: impl Into<String>) -> Arc<Self> {
        Arc::new_cyclic(|weak| Self {
            self_weak: weak.clone(),
            generation: AtomicU64::new(0),
            derived: Mutex::new(HashMap::new()),
            tag: tag.into(),
            node_speed_limit: AtomicU32::new(0),
            index: ArcSwap::from_pointee(Index::default()),
            sync_lock: Mutex::new(()),
            traffic_lock: Mutex::new(()),
            retired: Mutex::new(Vec::new()),
            alive: RwLock::new(HashMap::new()),
            previous_online: Mutex::new(HashMap::new()),
        })
    }

    pub(crate) fn weak_ref(&self) -> Weak<UserStore> {
        self.self_weak.clone()
    }

    pub fn set_node_speed_limit(&self, mbps: u32) {
        let _guard = self.sync_lock.lock();
        self.node_speed_limit.store(mbps, Ordering::Relaxed);
        let index = self.index.load();
        for user in index.by_uuid.values() {
            user.apply_node_limit(mbps);
        }
    }

    /// Replaces the user list. Existing users keep their counters and live
    /// connections; removed users are revoked, which closes their connections.
    pub fn sync(&self, users: &[UserSpec]) -> SyncStats {
        let _guard = self.sync_lock.lock();
        let node_limit = self.node_speed_limit.load(Ordering::Relaxed);
        let old = self.index.load();
        let mut next = Index {
            by_uuid: HashMap::with_capacity(users.len()),
            by_bytes: HashMap::with_capacity(users.len()),
        };
        let mut stats = SyncStats::default();
        let mut seen = HashSet::with_capacity(users.len());
        for spec in users {
            if !seen.insert(spec.uuid.as_str()) {
                continue;
            }
            let user = match old.by_uuid.get(spec.uuid.as_str()) {
                Some(existing) if existing.uid == spec.uid => {
                    if !existing.matches_spec(spec) {
                        existing.apply(spec, node_limit);
                        stats.modified += 1;
                    }
                    existing.clone()
                }
                _ => {
                    stats.added += 1;
                    Arc::new(User::new(spec, node_limit))
                }
            };
            if let Some(bytes) = user.uuid_bytes {
                next.by_bytes.insert(bytes, user.clone());
            }
            next.by_uuid
                .insert(spec.uuid.clone().into_boxed_str(), user);
        }
        let mut retired = Vec::new();
        for (uuid, user) in old.by_uuid.iter() {
            let kept = next
                .by_uuid
                .get(uuid.as_ref())
                .is_some_and(|u| Arc::ptr_eq(u, user));
            if !kept {
                user.revoke();
                retired.push(user.clone());
                if !next.by_uuid.contains_key(uuid.as_ref()) {
                    stats.removed += 1;
                }
            }
        }
        self.index.store(Arc::new(next));
        self.generation.fetch_add(1, Ordering::Release);
        drop(_guard);
        if !retired.is_empty() {
            self.retired.lock().extend(retired);
        }
        stats
    }

    /// Index of users by a protocol-specific derived key (password hash, PSK...).
    /// Cached per `name` until the next sync.
    pub fn derived(&self, name: &'static str, derive: Derive) -> Arc<DerivedIndex> {
        let generation = self.generation.load(Ordering::Acquire);
        let mut cache = self.derived.lock();
        if let Some((built, index)) = cache.get(name)
            && *built == generation
        {
            return index.clone();
        }
        let users = self.index.load();
        let mut index = DerivedIndex::default();
        for user in users.by_uuid.values() {
            if let Some(key) = derive(user) {
                index.map.insert(key.clone(), user.clone());
                index.list.push((key, user.clone()));
            }
        }
        let index = Arc::new(index);
        cache.insert(name, (generation, index.clone()));
        index
    }

    pub fn len(&self) -> usize {
        self.index.load().by_uuid.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn find_by_uuid_bytes(&self, id: &[u8]) -> Option<Arc<User>> {
        let key: [u8; 16] = id.try_into().ok()?;
        self.index.load().by_bytes.get(&key).cloned()
    }

    pub fn find_by_password(&self, password: &str) -> Option<Arc<User>> {
        self.index.load().by_uuid.get(password).cloned()
    }

    /// Visits every user; used by protocols that must try each key (VMess, SS).
    pub fn for_each(&self, mut f: impl FnMut(&Arc<User>) -> bool) {
        let index = self.index.load();
        for user in index.by_uuid.values() {
            if !f(user) {
                break;
            }
        }
    }

    pub fn set_alive(&self, alive: HashMap<i64, u32>) {
        *self.alive.write() = alive;
    }

    /// Device-limit admission for a new connection from `ip` (mirrors v2node's limiter).
    pub fn admit(&self, user: &User, ip: Option<IpAddr>) -> bool {
        let Some(ip) = ip.map(canonical_ip) else {
            return true;
        };
        let mut online = user.online.lock();
        if online.contains_key(&ip) {
            return true;
        }
        let pending_prev = {
            let mut previous = self.previous_online.lock();
            if let Some(prev_ips) = previous.get_mut(&user.uid) {
                if prev_ips.remove(&ip) {
                    if prev_ips.is_empty() {
                        previous.remove(&user.uid);
                    }
                    online.insert(ip, true);
                    return true;
                }
                prev_ips.len() as u64
            } else {
                0
            }
        };
        let limit = u64::from(user.device_limit.load(Ordering::Relaxed));
        if limit > 0 {
            let graced = online.values().filter(|&&from_prev| from_prev).count() as u64;
            let new_in_window = online.values().filter(|&&from_prev| !from_prev).count() as u64;
            let alive = u64::from(self.alive.read().get(&user.uid).copied().unwrap_or(0));
            if alive.max(graced + pending_prev) + new_in_window >= limit {
                return false;
            }
        }
        online.insert(ip, false);
        true
    }

    /// Re-registers an already-admitted live connection's `ip` in the current
    /// `/alive` reporting window (for long-lived or multiplexed sessions that
    /// span multiple `push_interval` windows).
    pub fn refresh_online(&self, user: &User, ip: Option<IpAddr>) {
        if user.is_revoked() {
            return;
        }
        let Some(ip) = ip.map(canonical_ip) else {
            return;
        };
        let mut online = user.online.lock();
        if online.contains_key(&ip) {
            return;
        }
        let from_prev = {
            let mut previous = self.previous_online.lock();
            if let Some(prev_ips) = previous.get_mut(&user.uid) {
                let removed = prev_ips.remove(&ip);
                if prev_ips.is_empty() {
                    previous.remove(&user.uid);
                }
                removed
            } else {
                false
            }
        };
        online.insert(ip, from_prev);
    }

    /// Drains counters. Active users below `min_bytes` keep accumulating;
    /// retired users are always drained and retained while live streams hold an `Arc`.
    pub fn take_traffic(&self, min_bytes: u64) -> Vec<Traffic> {
        let _guard = self.traffic_lock.lock();
        let mut totals: HashMap<i64, (u64, u64)> = HashMap::new();
        let drain_user = |user: &User, force: bool, totals: &mut HashMap<i64, (u64, u64)>| {
            let up = user.up.load(Ordering::Relaxed);
            let down = user.down.load(Ordering::Relaxed);
            if up + down == 0 || (!force && up + down <= min_bytes) {
                return;
            }
            user.up.fetch_sub(up, Ordering::Relaxed);
            user.down.fetch_sub(down, Ordering::Relaxed);
            let entry = totals.entry(user.uid).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(up);
            entry.1 = entry.1.saturating_add(down);
        };
        let index = self.index.load();
        for user in index.by_uuid.values() {
            drain_user(user, false, &mut totals);
        }
        {
            let mut retired = self.retired.lock();
            retired.retain(|user| {
                drain_user(user, true, &mut totals);
                Arc::strong_count(user) > 1
                    || user.up.load(Ordering::Relaxed) > 0
                    || user.down.load(Ordering::Relaxed) > 0
            });
        }
        totals
            .into_iter()
            .map(|(uid, (up, down))| Traffic { uid, up, down })
            .collect()
    }

    /// Drains only retired users' traffic (e.g. immediate flush on mid-interval deletion).
    pub fn take_retired_traffic(&self) -> Vec<Traffic> {
        let _guard = self.traffic_lock.lock();
        let mut totals: HashMap<i64, (u64, u64)> = HashMap::new();
        let mut retired = self.retired.lock();
        retired.retain(|user| {
            let up = user.up.load(Ordering::Relaxed);
            let down = user.down.load(Ordering::Relaxed);
            if up + down > 0 {
                user.up.fetch_sub(up, Ordering::Relaxed);
                user.down.fetch_sub(down, Ordering::Relaxed);
                let entry = totals.entry(user.uid).or_insert((0, 0));
                entry.0 = entry.0.saturating_add(up);
                entry.1 = entry.1.saturating_add(down);
            }
            Arc::strong_count(user) > 1
                || user.up.load(Ordering::Relaxed) > 0
                || user.down.load(Ordering::Relaxed) > 0
        });
        totals
            .into_iter()
            .map(|(uid, (up, down))| Traffic { uid, up, down })
            .collect()
    }

    /// Puts back traffic that could not be delivered to the panel, so it is
    /// reported on the next push instead of being lost.
    pub fn restore_traffic(&self, traffic: &[Traffic]) {
        if traffic.is_empty() {
            return;
        }
        let _guard = self.traffic_lock.lock();
        let index = self.index.load();
        let mut by_uid: HashMap<i64, &Arc<User>> = HashMap::with_capacity(index.by_uuid.len());
        for user in index.by_uuid.values() {
            by_uid.insert(user.uid, user);
        }
        let mut orphans: HashMap<i64, (u64, u64)> = HashMap::new();
        for t in traffic {
            if t.up == 0 && t.down == 0 {
                continue;
            }
            match by_uid.get(&t.uid) {
                Some(user) => user.restore_counters(t.up, t.down),
                None => {
                    let entry = orphans.entry(t.uid).or_insert((0, 0));
                    entry.0 = entry.0.saturating_add(t.up);
                    entry.1 = entry.1.saturating_add(t.down);
                }
            }
        }
        if !orphans.is_empty() {
            let mut retired = self.retired.lock();
            let mut retired_by_uid: HashMap<i64, usize> = HashMap::with_capacity(retired.len());
            for (idx, u) in retired.iter().enumerate() {
                retired_by_uid.entry(u.uid).or_insert(idx);
            }
            for (uid, (up, down)) in orphans {
                if let Some(&idx) = retired_by_uid.get(&uid) {
                    retired[idx].restore_counters(up, down);
                } else {
                    let user = Arc::new(User::new(
                        &UserSpec {
                            uid,
                            uuid: String::new(),
                            speed_limit: 0,
                            device_limit: 0,
                        },
                        0,
                    ));
                    user.revoked.store(true, Ordering::Relaxed);
                    user.restore_counters(up, down);
                    retired_by_uid.insert(uid, retired.len());
                    retired.push(user);
                }
            }
        }
    }

    /// Drains the IPs seen since the last call for users transferring at least
    /// `min_online_bytes` in the current window: `uid -> ips`.
    pub fn take_online_above(&self, min_online_bytes: u64) -> HashMap<i64, Vec<String>> {
        let index = self.index.load();
        let mut out: HashMap<i64, Vec<String>> = HashMap::new();
        let mut previous: HashMap<i64, HashSet<IpAddr>> = HashMap::new();
        for user in index.by_uuid.values() {
            let window = user.window_bytes.swap(0, Ordering::Relaxed);
            let ips = std::mem::take(&mut *user.online.lock());
            if ips.is_empty() || (min_online_bytes > 0 && window < min_online_bytes) {
                continue;
            }
            let prev_ips = previous.entry(user.uid).or_default();
            let entry = out.entry(user.uid).or_default();
            for (ip, _) in ips {
                prev_ips.insert(ip);
                entry.push(ip.to_string());
            }
        }
        *self.previous_online.lock() = previous;
        // Bump epoch AFTER `previous_online` is updated so active connections
        // observing the new epoch always consume their `previous_online` grace
        // slot cleanly instead of racing with the old window's set.
        for user in index.by_uuid.values() {
            user.online_epoch.fetch_add(1, Ordering::Release);
        }
        out
    }

    /// Drains the IPs seen since the last call: uid -> ips.
    pub fn take_online(&self) -> HashMap<i64, Vec<String>> {
        self.take_online_above(0)
    }

    /// Restores drained online IPs after a failed `/alive` push so active devices
    /// are retried on the next reporting window without distorting `device_limit`.
    pub fn restore_online(&self, online: &HashMap<i64, Vec<String>>, min_online_bytes: u64) {
        if online.is_empty() {
            return;
        }
        let index = self.index.load();
        let mut by_uid: HashMap<i64, Vec<&Arc<User>>> = HashMap::new();
        for user in index.by_uuid.values() {
            by_uid.entry(user.uid).or_default().push(user);
        }
        {
            let mut previous = self.previous_online.lock();
            for (&uid, ip_strs) in online {
                if !by_uid.contains_key(&uid) {
                    continue;
                }
                if let Some(prev_ips) = previous.get_mut(&uid) {
                    for ip in ip_strs
                        .iter()
                        .filter_map(|s| s.parse::<IpAddr>().ok().map(canonical_ip))
                    {
                        prev_ips.remove(&ip);
                    }
                    if prev_ips.is_empty() {
                        previous.remove(&uid);
                    }
                }
            }
        }
        for (&uid, ip_strs) in online {
            let Some(users) = by_uid.get(&uid) else {
                continue;
            };
            let parsed_ips: Vec<IpAddr> = ip_strs
                .iter()
                .filter_map(|s| s.parse::<IpAddr>().ok().map(canonical_ip))
                .collect();
            if parsed_ips.is_empty() {
                continue;
            }
            for user in users {
                if min_online_bytes > 0 {
                    user.window_bytes.fetch_max(min_online_bytes, Ordering::Relaxed);
                }
                let mut user_online = user.online.lock();
                for &ip in &parsed_ips {
                    user_online.entry(ip).or_insert(true);
                }
            }
        }
    }

    /// Closes the live connections of `uid` while keeping the user (fresh counters object).
    pub fn kick(&self, uid: i64) -> bool {
        let _guard = self.sync_lock.lock();
        let node_limit = self.node_speed_limit.load(Ordering::Relaxed);
        let old = self.index.load();
        if !old.by_uuid.values().any(|u| u.uid == uid) {
            return false;
        }
        let mut index = old.clone_shallow();
        let mut retired = Vec::new();
        for user in index.by_uuid.values_mut() {
            if user.uid != uid {
                continue;
            }
            user.revoke();
            retired.push(user.clone());
            let fresh = Arc::new(User::new(&user.to_spec(), node_limit));
            if let Some(bytes) = fresh.uuid_bytes {
                index.by_bytes.insert(bytes, fresh.clone());
            }
            *user = fresh;
        }
        if !retired.is_empty() {
            self.index.store(Arc::new(index));
            self.generation.fetch_add(1, Ordering::Release);
            drop(_guard);
            self.retired.lock().extend(retired);
            true
        } else {
            false
        }
    }

    /// Revokes every user (inbound removed).
    pub fn revoke_all(&self) {
        let _guard = self.sync_lock.lock();
        let old = self.index.swap(Arc::new(Index::default()));
        self.generation.fetch_add(1, Ordering::Release);
        drop(_guard);
        for user in old.by_uuid.values() {
            user.revoke();
        }
        if !old.by_uuid.is_empty() {
            self.retired.lock().extend(old.by_uuid.values().cloned());
        }
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

static REGISTRY: LazyLock<RwLock<HashMap<String, Arc<UserStore>>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

fn registry_key(credential: &str) -> String {
    credential.trim().to_ascii_lowercase()
}

/// Registers `store` under the placeholder credential written into the inbound config,
/// returning the previous store registered under the same key if any.
pub fn register_store(credential: &str, store: Arc<UserStore>) -> Option<Arc<UserStore>> {
    REGISTRY.write().insert(registry_key(credential), store)
}

pub fn unregister_store(credential: &str) -> Option<Arc<UserStore>> {
    REGISTRY.write().remove(&registry_key(credential))
}

/// Unregisters `credential` only if the currently registered store is `Arc::ptr_eq` to `store`.
pub fn unregister_store_if_same(credential: &str, store: &Arc<UserStore>) -> bool {
    let key = registry_key(credential);
    let mut map = REGISTRY.write();
    if map
        .get(&key)
        .is_some_and(|existing| Arc::ptr_eq(existing, store))
    {
        map.remove(&key);
        true
    } else {
        false
    }
}

pub fn lookup_store(credential: &str) -> Option<Arc<UserStore>> {
    REGISTRY.read().get(&registry_key(credential)).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(uid: i64, uuid: &str, speed: u32, dev: u32) -> UserSpec {
        UserSpec {
            uid,
            uuid: uuid.into(),
            speed_limit: speed,
            device_limit: dev,
        }
    }

    const A: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
    const B: &str = "550e8400-e29b-41d4-a716-446655440000";

    #[test]
    fn sync_diff_and_traffic() {
        let store = UserStore::new("t");
        let s = store.sync(&[spec(1, A, 0, 0), spec(2, B, 0, 0)]);
        assert_eq!((s.added, s.removed, s.modified), (2, 0, 0));
        let a = store
            .find_by_uuid_bytes(&parse_uuid_bytes(A).unwrap())
            .unwrap();
        a.add_up(100);
        a.add_down(900);
        let s = store.sync(&[spec(1, A, 10, 0)]);
        assert_eq!((s.added, s.removed, s.modified), (0, 1, 1));
        let b = store.find_by_password(B);
        assert!(b.is_none());
        // Same Arc survives a modification.
        assert!(Arc::ptr_eq(&a, &store.find_by_password(A).unwrap()));
        assert!(a.is_rate_limited());
        let t = store.take_traffic(0);
        assert_eq!(
            t,
            vec![Traffic {
                uid: 1,
                up: 100,
                down: 900
            }]
        );
        assert!(store.take_traffic(0).is_empty());
    }

    #[test]
    fn removed_user_is_revoked_and_reported() {
        let store = UserStore::new("t");
        store.sync(&[spec(7, A, 0, 0)]);
        let a = store.find_by_password(A).unwrap();
        a.add_down(5);
        store.sync(&[]);
        assert!(a.is_revoked());
        assert_eq!(
            store.take_traffic(1000),
            vec![Traffic {
                uid: 7,
                up: 0,
                down: 5
            }]
        );
    }

    #[test]
    fn min_traffic_threshold_keeps_accumulating() {
        let store = UserStore::new("t");
        store.sync(&[spec(1, A, 0, 0)]);
        let a = store.find_by_password(A).unwrap();
        a.add_up(10);
        assert!(store.take_traffic(100).is_empty());
        a.add_up(200);
        assert_eq!(store.take_traffic(100)[0].up, 210);
    }

    #[test]
    fn device_limit() {
        let store = UserStore::new("t");
        store.sync(&[spec(1, A, 0, 1)]);
        let a = store.find_by_password(A).unwrap();
        let ip1: IpAddr = "1.1.1.1".parse().unwrap();
        let ip2: IpAddr = "2.2.2.2".parse().unwrap();
        // Panel says 1 device already online elsewhere.
        store.set_alive(HashMap::from([(1, 1)]));
        assert!(!store.admit(&a, Some(ip1)));
        store.set_alive(HashMap::new());
        assert!(store.admit(&a, Some(ip1)));
        assert!(store.admit(&a, Some(ip1)));
        let online = store.take_online();
        assert_eq!(online[&1], vec!["1.1.1.1".to_string()]);
        // Previously reported IP is let back in even when the panel counts it.
        store.set_alive(HashMap::from([(1, 1)]));
        assert!(store.admit(&a, Some(ip1)));
        assert!(!store.admit(&a, Some(ip2)));
    }

    #[test]
    fn rate_bucket_debt() {
        let store = UserStore::new("t");
        store.sync(&[spec(1, A, 8, 0)]); // 8 Mbps = 1_000_000 B/s
        let a = store.find_by_password(A).unwrap();
        assert!(a.consume(500_000).is_none());
        let wait = a.consume(1_000_000).unwrap();
        assert!(wait > Duration::from_millis(400) && wait < Duration::from_millis(600));
    }

    #[test]
    fn derived_index_follows_sync() {
        let store = UserStore::new("t");
        store.sync(&[spec(1, A, 0, 0)]);
        let d = |u: &User| Some(u.uuid.as_bytes().to_vec());
        assert_eq!(store.derived("x", d).map.len(), 1);
        store.sync(&[spec(1, A, 0, 0), spec(2, B, 0, 0)]);
        let idx = store.derived("x", d);
        assert_eq!(idx.map.len(), 2);
        assert_eq!(idx.map[B.as_bytes()].uid, 2);
    }

    #[test]
    fn kick_closes_connections_keeps_user() {
        let store = UserStore::new("t");
        store.sync(&[spec(9, A, 0, 0)]);
        let old = store.find_by_password(A).unwrap();
        old.add_up(7);
        assert!(store.kick(9));
        assert!(old.is_revoked());
        let new = store.find_by_password(A).unwrap();
        assert!(!new.is_revoked());
        assert!(
            store
                .find_by_uuid_bytes(&parse_uuid_bytes(A).unwrap())
                .is_some()
        );
        assert_eq!(
            store.take_traffic(0),
            vec![Traffic {
                uid: 9,
                up: 7,
                down: 0
            }]
        );
    }

    #[test]
    fn registry_case_insensitive() {
        let store = UserStore::new("t");
        assert!(register_store(&A.to_uppercase(), store.clone()).is_none());
        assert!(lookup_store(A).is_some());
        let other = UserStore::new("other");
        // Foreign store must not be removed by unregister_store_if_same(&other).
        assert!(!unregister_store_if_same(A, &other));
        assert!(lookup_store(A).is_some());
        // Restoring/overwriting returns previous store.
        let prev = register_store(A, other.clone()).unwrap();
        assert!(Arc::ptr_eq(&prev, &store));
        assert!(unregister_store_if_same(A, &other));
        assert!(lookup_store(A).is_none());
    }

    #[test]
    fn parse_uuid_bytes_zero_alloc_edge_cases() {
        let expected = [
            0xb8, 0x31, 0x38, 0x1d, 0x63, 0x24, 0x4d, 0x53, 0xad, 0x4f, 0x8c, 0xda, 0x48, 0xb3,
            0x08, 0x11,
        ];
        assert_eq!(parse_uuid_bytes(A), Some(expected));
        assert_eq!(parse_uuid_bytes(&A.to_uppercase()), Some(expected));
        assert_eq!(parse_uuid_bytes(&A.replace('-', "")), Some(expected));
        assert_eq!(parse_uuid_bytes("not-a-uuid"), None);
        assert_eq!(parse_uuid_bytes("b831381d-6324-4d53-ad4f-8cda48b3081g"), None);
        assert_eq!(parse_uuid_bytes("b831381d-6324-4d53-ad4f-8cda48b3081100"), None);
        assert_eq!(parse_uuid_bytes(""), None);
    }

    #[test]
    fn zero_user_sync_and_reload() {
        let store = UserStore::new("t");
        assert!(store.is_empty());
        let s0 = store.sync(&[]);
        assert_eq!((s0.added, s0.removed, s0.modified), (0, 0, 0));
        assert!(store.is_empty());
        assert!(store.find_by_password(A).is_none());

        let s1 = store.sync(&[spec(1, A, 10, 2)]);
        assert_eq!((s1.added, s1.removed, s1.modified), (1, 0, 0));
        let u = store.find_by_password(A).unwrap();
        u.add_up(42);

        let s2 = store.sync(&[]);
        assert_eq!((s2.added, s2.removed, s2.modified), (0, 1, 0));
        assert!(store.is_empty());
        assert!(u.is_revoked());
        assert_eq!(
            store.take_traffic(1000),
            vec![Traffic {
                uid: 1,
                up: 42,
                down: 0
            }]
        );
    }

    #[test]
    fn concurrent_arcswap_reads_and_sync_kick_revoke() {
        use std::sync::atomic::AtomicBool;
        let store = UserStore::new("concurrent");
        store.sync(&[spec(1, A, 5, 1), spec(2, B, 0, 0)]);
        let stop = Arc::new(AtomicBool::new(false));
        let mut readers = Vec::new();
        for _ in 0..4 {
            let st = store.clone();
            let flag = stop.clone();
            readers.push(std::thread::spawn(move || {
                let bytes_a = parse_uuid_bytes(A).unwrap();
                while !flag.load(Ordering::Relaxed) {
                    let _ = st.find_by_uuid_bytes(&bytes_a);
                    let _ = st.find_by_password(B);
                    let _ = st.len();
                    let _ = st.is_empty();
                    st.for_each(|u| u.uid > 0);
                }
            }));
        }

        for round in 0..50u32 {
            store.set_node_speed_limit((round % 4) * 10);
            store.sync(&[spec(1, A, round % 20, 1), spec(2, B, 0, 0)]);
            assert!(store.kick(1));
            let a = store.find_by_password(A).unwrap();
            assert!(!a.is_revoked());
            a.add_down(1);
        }
        store.revoke_all();
        assert!(store.is_empty());
        assert!(!store.kick(1));
        let drained = store.take_traffic(0);
        assert!(drained.iter().any(|t| t.uid == 1 && t.down > 0));

        stop.store(true, Ordering::Relaxed);
        for h in readers {
            h.join().unwrap();
        }
    }

    #[test]
    fn take_traffic_aggregates_duplicate_uids_and_retains_in_flight_retired() {
        let store = UserStore::new("retired-retain");
        store.sync(&[spec(1, A, 0, 0)]);
        let old = store.find_by_password(A).unwrap();
        old.add_up(100);
        assert!(store.kick(1));
        let new = store.find_by_password(A).unwrap();
        new.add_up(50);
        new.add_down(25);

        // Single merged Traffic entry for uid=1 while `old` Arc is still held.
        let drained = store.take_traffic(0);
        assert_eq!(
            drained,
            vec![Traffic {
                uid: 1,
                up: 150,
                down: 25
            }]
        );

        // Trailing bytes added to `old` after take_traffic MUST NOT be lost while Arc is held!
        old.add_down(77);
        let trailing = store.take_retired_traffic();
        assert_eq!(
            trailing,
            vec![Traffic {
                uid: 1,
                up: 0,
                down: 77
            }]
        );
        assert!(store.retired.lock().len() == 1);

        // Once `old` drops, next drain removes the retired entry.
        drop(old);
        assert!(store.take_traffic(0).is_empty());
        assert!(store.retired.lock().is_empty());
    }

    #[test]
    fn restore_traffic_merges_orphans_and_does_not_inflate_window_bytes() {
        let store = UserStore::new("restore-merge");
        store.sync(&[spec(1, A, 0, 0), spec(2, B, 0, 0)]);
        let u1 = store.find_by_password(A).unwrap();
        let u2 = store.find_by_password(B).unwrap();
        let ip1: IpAddr = "1.2.3.4".parse().unwrap();
        assert!(store.admit(&u2, Some(ip1)));
        u1.add_up(100);
        u2.add_up(10);

        // Remove u1 so it becomes an orphan on restore.
        store.sync(&[spec(2, B, 0, 0)]);
        let drained = store.take_traffic(0);
        // Drain window_bytes of u2 -> 10 bytes.
        assert_eq!(store.take_online_above(0)[&2], vec!["1.2.3.4".to_string()]);

        // Simulate two consecutive push failures restoring u1 and u2 twice.
        store.restore_traffic(&drained);
        store.restore_traffic(&[Traffic {
            uid: 1,
            up: 50,
            down: 20,
        }]);
        assert_eq!(store.retired.lock().len(), 1);

        // Restoring traffic onto active u2 must NOT inflate window_bytes for take_online_above.
        assert!(store.admit(&u2, Some(ip1)));
        assert!(store.take_online_above(5).is_empty());

        let recovered = store.take_traffic(0);
        let by_uid: HashMap<i64, (u64, u64)> =
            recovered.into_iter().map(|t| (t.uid, (t.up, t.down))).collect();
        assert_eq!(by_uid[&1], (150, 20));
        assert_eq!(by_uid[&2], (10, 0));
    }

    #[test]
    fn previous_online_dual_key_isolates_shared_nat_ip_across_users() {
        let store = UserStore::new("nat-dual-key");
        store.sync(&[spec(1, A, 0, 1), spec(2, B, 0, 1)]);
        let u1 = store.find_by_password(A).unwrap();
        let u2 = store.find_by_password(B).unwrap();
        let shared_nat: IpAddr = "203.0.113.5".parse().unwrap();

        assert!(store.admit(&u1, Some(shared_nat)));
        assert!(store.admit(&u2, Some(shared_nat)));
        let online = store.take_online();
        assert_eq!(online[&1], vec!["203.0.113.5".to_string()]);
        assert_eq!(online[&2], vec!["203.0.113.5".to_string()]);

        // Both uid=1 and uid=2 have 1 device reported by panel; both must be graced on shared NAT.
        store.set_alive(HashMap::from([(1, 1), (2, 1)]));
        assert!(store.admit(&u1, Some(shared_nat)));
        assert!(store.admit(&u2, Some(shared_nat)));
    }

    #[test]
    fn admit_enforces_device_limit_real_time_within_window_and_avoids_double_count() {
        let ip1: IpAddr = "10.0.0.1".parse().unwrap();
        let ip2: IpAddr = "10.0.0.2".parse().unwrap();
        let ip3: IpAddr = "10.0.0.3".parse().unwrap();

        // Case 1: limit=1, alive=0 -> ip1 admitted, ip2 rejected immediately in same window.
        let store = UserStore::new("limit-rt-1");
        store.sync(&[spec(1, A, 0, 1)]);
        let u = store.find_by_password(A).unwrap();
        assert!(store.admit(&u, Some(ip1)));
        assert!(!store.admit(&u, Some(ip2)));

        // Case 2: limit=2, alive=1 (ip1), previous_online=(1, ip1) -> ip1 grace, ip2 allowed, ip3 rejected.
        let store2 = UserStore::new("limit-rt-2");
        store2.sync(&[spec(1, A, 0, 2)]);
        let u2 = store2.find_by_password(A).unwrap();
        assert!(store2.admit(&u2, Some(ip1)));
        let _ = store2.take_online();
        store2.set_alive(HashMap::from([(1, 1)]));
        assert!(store2.admit(&u2, Some(ip1)));
        assert!(store2.admit(&u2, Some(ip2)));
        assert!(!store2.admit(&u2, Some(ip3)));

        // Case 3: limit=1, alive=0, previous_online=(1, ip1) -> ip1 grace, ip2 rejected (0.max(1)+0 >= 1).
        let store3 = UserStore::new("limit-rt-3");
        store3.sync(&[spec(1, A, 0, 1)]);
        let u3 = store3.find_by_password(A).unwrap();
        assert!(store3.admit(&u3, Some(ip1)));
        let _ = store3.take_online();
        store3.set_alive(HashMap::new());
        assert!(store3.admit(&u3, Some(ip1)));
        assert!(!store3.admit(&u3, Some(ip2)));
    }

    #[test]
    fn reserve_bounded_and_refund_behavior() {
        let store = UserStore::new("bucket-refund");
        store.sync(&[spec(1, A, 8, 0)]); // 8 Mbps = 1_000_000 B/s
        let u = store.find_by_password(A).unwrap();
        // Drain initial 1s burst + enter 1.5s debt.
        assert!(u.reserve_bounded(1_000_000, 2.0).unwrap().is_none());
        let w = u.reserve_bounded(1_500_000, 2.0).unwrap().unwrap();
        assert!(w > Duration::from_millis(1400));
        // Exceeding max_debt_secs (2.0s) rejects datagram without further debt.
        assert!(u.reserve_bounded(600_000, 2.0).is_err());
        // Refunding restores capacity.
        u.refund(1_500_000);
        assert!(u.reserve_bounded(500_000, 2.0).unwrap().is_some());
    }

    #[test]
    fn refund_preserves_tokens_above_rate_across_subsequent_reserve() {
        let store = UserStore::new("refund-above-rate");
        store.sync(&[spec(1, A, 1, 0)]); // 1 Mbps = 125_000 B/s
        let u = store.find_by_password(A).unwrap();

        // Reserve 300_000 B (> rate_f = 125_000): tokens go to -175_000.
        let wait = u.reserve(300_000).unwrap();
        assert!(wait >= Duration::from_millis(1300));

        // Simulate waiting past debt clearance (zero tokens) then refunding 250_000 B (> rate_f).
        {
            let mut b = u.bucket.lock();
            b.tokens = 0.0;
            b.last = Instant::now();
        }
        u.refund(250_000);
        {
            let b = u.bucket.lock();
            assert!(b.tokens >= 250_000.0 - 1.0, "tokens={}", b.tokens);
        }

        // Subsequent reserve of 240_000 B (> rate_f) must succeed with ZERO wait!
        assert!(u.reserve(240_000).is_none());

        // Idle elapsed time when tokens are already <= rate_f must still never exceed rate_f.
        {
            let mut b = u.bucket.lock();
            b.tokens = 10_000.0;
            b.last = Instant::now() - Duration::from_secs(10);
        }
        assert!(u.reserve(125_000).is_none());
        assert!(u.reserve(1_000).is_some());
    }

    #[test]
    fn restore_online_preserves_ips_above_min_and_respects_device_limit() {
        let store = UserStore::new("restore-online");
        store.sync(&[spec(1, A, 0, 1)]);
        let u = store.find_by_password(A).unwrap();
        let ip1: IpAddr = "198.51.100.1".parse().unwrap();
        let ip2: IpAddr = "198.51.100.2".parse().unwrap();
        assert!(store.admit(&u, Some(ip1)));
        u.add_up(1500);

        let drained = store.take_online_above(1000);
        assert_eq!(drained.get(&1).map(Vec::as_slice), Some(&[ip1.to_string()][..]));

        // Simulate push_alive failure -> restore online IPs with min_online_bytes = 1000.
        store.restore_online(&drained, 1000);

        // Device limit = 1 must still admit ip1 and block ip2.
        assert!(store.admit(&u, Some(ip1)));
        assert!(!store.admit(&u, Some(ip2)));

        // Next window with 0 new bytes still reports ip1!
        let retried = store.take_online_above(1000);
        assert_eq!(retried.get(&1).map(Vec::as_slice), Some(&[ip1.to_string()][..]));
    }

    #[test]
    fn admit_blocks_extra_ip_during_post_drain_grace_window_before_reclaim() {
        let ip1: IpAddr = "10.1.0.1".parse().unwrap();
        let ip2: IpAddr = "10.1.0.2".parse().unwrap();
        let ip3: IpAddr = "10.1.0.3".parse().unwrap();

        // 1. Full limit (limit=2, alive=0): drain moves ip1 & ip2 to previous_online.
        // Before either reclaims, ip3 must be rejected; ip1 & ip2 must still reclaim.
        let store = UserStore::new("post-drain-full");
        store.sync(&[spec(1, A, 0, 2)]);
        let u = store.find_by_password(A).unwrap();
        assert!(store.admit(&u, Some(ip1)));
        assert!(store.admit(&u, Some(ip2)));
        let _ = store.take_online();
        assert!(!store.admit(&u, Some(ip3)));
        assert!(store.admit(&u, Some(ip1)));
        // 2. Partial reclaim (graced=1, pending_prev=1): ip3 still rejected; ip2 still reclaims.
        assert!(!store.admit(&u, Some(ip3)));
        assert!(store.admit(&u, Some(ip2)));
        assert!(!store.admit(&u, Some(ip3)));

        // 3. Headroom (limit=2, alive=0, prev={ip1}): ip2 admitted before ip1 reclaims,
        // then ip3 rejected, and ip1 still reclaims cleanly.
        let store2 = UserStore::new("post-drain-headroom");
        store2.sync(&[spec(1, A, 0, 2)]);
        let u2 = store2.find_by_password(A).unwrap();
        assert!(store2.admit(&u2, Some(ip1)));
        let _ = store2.take_online();
        assert!(store2.admit(&u2, Some(ip2)));
        assert!(!store2.admit(&u2, Some(ip3)));
        assert!(store2.admit(&u2, Some(ip1)));
    }
}
