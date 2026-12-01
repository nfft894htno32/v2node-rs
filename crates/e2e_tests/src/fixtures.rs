use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL_NOPAD};
use md5::{Digest as _, Md5};
use prost::encoding::{WireType, encode_key, encode_varint};
use rand::RngExt as _;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PanelUser {
    pub id: u64,
    pub uuid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_limit: Option<u64>,
}

impl PanelUser {
    pub fn new(id: u64, uuid: impl Into<String>) -> Self {
        Self {
            id,
            uuid: uuid.into(),
            speed_limit: None,
            device_limit: None,
        }
    }

    pub fn with_speed_limit(mut self, speed_limit: u64) -> Self {
        self.speed_limit = Some(speed_limit);
        self
    }

    pub fn with_device_limit(mut self, device_limit: u64) -> Self {
        self.device_limit = Some(device_limit);
        self
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct UsersEnvelopeOwned {
    users: Vec<PanelUser>,
}

#[derive(Debug, Serialize)]
struct UsersEnvelopeRef<'a> {
    users: &'a [PanelUser],
}

pub fn encode_users_json(users: &[PanelUser]) -> Value {
    json!({ "users": users })
}

pub fn encode_users_msgpack(users: &[PanelUser]) -> Result<Vec<u8>> {
    rmp_serde::to_vec_named(&UsersEnvelopeRef { users })
        .context("encode users envelope as msgpack")
}

pub fn decode_users_msgpack(bytes: &[u8]) -> Result<Vec<PanelUser>> {
    let env: UsersEnvelopeOwned =
        rmp_serde::from_slice(bytes).context("decode msgpack users envelope")?;
    Ok(env.users)
}

/// Builder for `/api/v2/server/config` payloads matching `wyx2685/v2board` `ServerController.php`.
#[derive(Debug, Clone)]
pub struct V2ConfigBuilder {
    listen_ip: String,
    server_port: u16,
    network: String,
    network_settings: Value,
    protocol: String,
    tls: u8,
    tls_settings: Value,
    encryption: Option<String>,
    encryption_settings: Value,
    flow: Option<String>,
    cipher: Option<String>,
    congestion_control: Option<String>,
    zero_rtt_handshake: bool,
    up_mbps: u64,
    down_mbps: u64,
    obfs: Option<String>,
    obfs_password: Option<String>,
    padding_scheme: Option<Vec<String>>,
    server_key_override: Option<Option<String>>,
    push_interval: Value,
    pull_interval: Value,
    node_report_min_traffic: u64,
    device_online_min_traffic: u64,
    routes: Option<Vec<Value>>,
    extra_fields: Map<String, Value>,
}

impl V2ConfigBuilder {
    pub fn new(protocol: impl Into<String>, server_port: u16) -> Self {
        let protocol = protocol.into();
        let encryption = if protocol == "vless" {
            Some("none".to_string())
        } else {
            None
        };
        Self {
            listen_ip: "127.0.0.1".to_string(),
            server_port,
            network: "tcp".to_string(),
            network_settings: Value::Null,
            protocol,
            tls: 0,
            tls_settings: Value::Null,
            encryption,
            encryption_settings: Value::Null,
            flow: None,
            cipher: None,
            congestion_control: None,
            zero_rtt_handshake: false,
            up_mbps: 0,
            down_mbps: 0,
            obfs: None,
            obfs_password: None,
            padding_scheme: None,
            server_key_override: None,
            push_interval: json!(1),
            pull_interval: json!(1),
            node_report_min_traffic: 0,
            device_online_min_traffic: 0,
            routes: None,
            extra_fields: Map::new(),
        }
    }

    pub fn listen_ip(mut self, ip: impl Into<String>) -> Self {
        self.listen_ip = ip.into();
        self
    }

    pub fn network(mut self, network: impl Into<String>) -> Self {
        self.network = network.into();
        self
    }

    pub fn network_settings(mut self, settings: Value) -> Self {
        self.network_settings = settings;
        self
    }

    pub fn tls(mut self, tls: u8, settings: Value) -> Self {
        self.tls = tls;
        self.tls_settings = settings;
        self
    }

    pub fn encryption(mut self, enc: Option<String>, settings: Value) -> Self {
        self.encryption = enc;
        self.encryption_settings = settings;
        self
    }

    pub fn flow(mut self, flow: Option<String>) -> Self {
        self.flow = flow;
        self
    }

    pub fn cipher(mut self, cipher: impl Into<String>) -> Self {
        self.cipher = Some(cipher.into());
        self
    }

    pub fn congestion_control(mut self, cc: impl Into<String>) -> Self {
        self.congestion_control = Some(cc.into());
        self
    }

    pub fn zero_rtt_handshake(mut self, enabled: bool) -> Self {
        self.zero_rtt_handshake = enabled;
        self
    }

    pub fn bandwidth(mut self, up_mbps: u64, down_mbps: u64) -> Self {
        self.up_mbps = up_mbps;
        self.down_mbps = down_mbps;
        self
    }

    pub fn obfs(mut self, obfs: Option<String>, password: Option<String>) -> Self {
        self.obfs = obfs;
        self.obfs_password = password;
        self
    }

    pub fn padding_scheme(mut self, scheme: Vec<String>) -> Self {
        self.padding_scheme = Some(scheme);
        self
    }

    pub fn server_key_override(mut self, key: Option<String>) -> Self {
        self.server_key_override = Some(key);
        self
    }

    pub fn intervals(mut self, push: Value, pull: Value) -> Self {
        self.push_interval = push;
        self.pull_interval = pull;
        self
    }

    pub fn min_traffic(mut self, node_report_kb: u64, device_online_kb: u64) -> Self {
        self.node_report_min_traffic = node_report_kb;
        self.device_online_min_traffic = device_online_kb;
        self
    }

    pub fn routes(mut self, routes: Vec<Value>) -> Self {
        self.routes = Some(routes);
        self
    }

    pub fn extra_field(mut self, k: impl Into<String>, v: Value) -> Self {
        self.extra_fields.insert(k.into(), v);
        self
    }

    pub fn build(self) -> Value {
        let mut obj = Map::new();
        obj.insert("listen_ip".into(), json!(self.listen_ip));
        obj.insert("server_port".into(), json!(self.server_port));
        obj.insert("network".into(), json!(self.network));
        obj.insert("network_settings".into(), self.network_settings);
        obj.insert("protocol".into(), json!(self.protocol));
        obj.insert("tls".into(), json!(self.tls));
        obj.insert("tls_settings".into(), self.tls_settings);
        obj.insert("encryption".into(), json!(self.encryption));
        obj.insert("encryption_settings".into(), self.encryption_settings);
        obj.insert("flow".into(), json!(self.flow));
        obj.insert("cipher".into(), json!(self.cipher));
        obj.insert("congestion_control".into(), json!(self.congestion_control));
        obj.insert("zero_rtt_handshake".into(), json!(self.zero_rtt_handshake));
        obj.insert("up_mbps".into(), json!(self.up_mbps));
        obj.insert("down_mbps".into(), json!(self.down_mbps));
        obj.insert("obfs".into(), json!(self.obfs));
        obj.insert("obfs_password".into(), json!(self.obfs_password));
        obj.insert("padding_scheme".into(), json!(self.padding_scheme));
        obj.insert(
            "ignore_client_bandwidth".into(),
            json!(self.up_mbps == 0 && self.down_mbps == 0),
        );

        let computed_server_key = match self.cipher.as_deref() {
            Some("2022-blake3-aes-128-gcm") => Some(ss2022_server_key("1700000000", 16)),
            Some("2022-blake3-aes-256-gcm") => Some(ss2022_server_key("1700000000", 32)),
            _ => None,
        };
        let final_server_key = self.server_key_override.unwrap_or(computed_server_key);
        if let Some(sk) = final_server_key {
            obj.insert("server_key".into(), json!(sk));
        }

        obj.insert(
            "base_config".into(),
            json!({
                "push_interval": self.push_interval,
                "pull_interval": self.pull_interval,
                "node_report_min_traffic": self.node_report_min_traffic,
                "device_online_min_traffic": self.device_online_min_traffic,
            }),
        );

        if let Some(routes) = self.routes {
            obj.insert("routes".into(), Value::Array(routes));
        }

        for (k, v) in self.extra_fields {
            obj.insert(k, v);
        }

        Value::Object(obj)
    }
}

/// Builder for legacy V1 `/api/v1/server/UniProxy/config` payloads.
#[derive(Debug, Clone)]
pub struct V1ConfigBuilder {
    fields: Map<String, Value>,
}

impl V1ConfigBuilder {
    pub fn vmess(server_port: u16, network: &str, network_settings: Value) -> Self {
        let mut fields = Map::new();
        fields.insert("server_port".into(), json!(server_port));
        fields.insert("network".into(), json!(network));
        fields.insert("networkSettings".into(), network_settings);
        fields.insert("tls".into(), json!(0));
        fields.insert(
            "base_config".into(),
            json!({ "push_interval": 1, "pull_interval": 1 }),
        );
        Self { fields }
    }

    pub fn hysteria2(server_port: u16, obfs: &str, obfs_password: &str) -> Self {
        let mut fields = Map::new();
        fields.insert("server_port".into(), json!(server_port));
        fields.insert("version".into(), json!(2));
        fields.insert("up_mbps".into(), json!(0));
        fields.insert("down_mbps".into(), json!(0));
        fields.insert("ignore_client_bandwidth".into(), json!(true));
        fields.insert("obfs".into(), json!(obfs));
        fields.insert("obfs-password".into(), json!(obfs_password));
        fields.insert(
            "base_config".into(),
            json!({ "push_interval": 1, "pull_interval": 1 }),
        );
        Self { fields }
    }

    pub fn field(mut self, k: impl Into<String>, v: Value) -> Self {
        self.fields.insert(k.into(), v);
        self
    }

    pub fn build(self) -> Value {
        Value::Object(self.fields)
    }
}

// ---------- Curve25519 (RFC 7748) for REALITY & ECH keypairs ----------

type Fe = [i64; 16];

fn fe_carry(o: &mut Fe) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += 38 * (c - 1);
        }
        o[i] -= c << 16;
    }
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = [0i64; 16];
    o.copy_from_slice(&t[..16]);
    fe_carry(&mut o);
    fe_carry(&mut o);
    o
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_inv(a: &Fe) -> Fe {
    let mut c = *a;
    for b in (0..=253).rev() {
        c = fe_sq(&c);
        if b != 2 && b != 4 {
            c = fe_mul(&c, a);
        }
    }
    c
}

fn fe_sel(p: &mut Fe, q: &mut Fe, b: i64) {
    let c = !(b - 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn fe_from_bytes(s: &[u8; 32]) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = i64::from(s[2 * i]) + (i64::from(s[2 * i + 1]) << 8);
    }
    o[15] &= 0x7fff;
    o
}

fn fe_to_bytes(h: &Fe) -> [u8; 32] {
    let mut t = *h;
    fe_carry(&mut t);
    fe_carry(&mut t);
    fe_carry(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        fe_sel(&mut t, &mut m, 1 - b);
    }
    let mut o = [0u8; 32];
    for i in 0..16 {
        o[2 * i] = (t[i] & 0xff) as u8;
        o[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
    o
}

pub fn x25519(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    let mut z = *scalar;
    z[0] &= 248;
    z[31] &= 127;
    z[31] |= 64;
    let x = fe_from_bytes(u_coord);
    let mut a = [0i64; 16];
    a[0] = 1;
    let mut b = x;
    let mut c = [0i64; 16];
    let mut d = [0i64; 16];
    d[0] = 1;
    let mut f = [0i64; 16];
    f[0] = 0xdb41;
    f[1] = 1;

    for i in (0..=254).rev() {
        let r = i64::from((z[i >> 3] >> (i & 7)) & 1);
        fe_sel(&mut a, &mut b, r);
        fe_sel(&mut c, &mut d, r);
        let mut e = fe_add(&a, &c);
        a = fe_sub(&a, &c);
        c = fe_add(&b, &d);
        b = fe_sub(&b, &d);
        d = fe_sq(&e);
        let g = fe_sq(&a);
        a = fe_mul(&c, &a);
        c = fe_mul(&b, &e);
        e = fe_add(&a, &c);
        a = fe_sub(&a, &c);
        b = fe_sq(&a);
        c = fe_sub(&d, &g);
        a = fe_mul(&c, &f);
        a = fe_add(&a, &d);
        c = fe_mul(&c, &a);
        a = fe_mul(&d, &g);
        d = fe_mul(&b, &x);
        b = e;
        b = fe_sq(&b);
        fe_sel(&mut a, &mut b, r);
        fe_sel(&mut c, &mut d, r);
    }
    let inv = fe_inv(&c);
    let res = fe_mul(&a, &inv);
    fe_to_bytes(&res)
}

pub fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(scalar, &base)
}

/// Generates `(private_b64url, public_b64url, short_id_hex)` for REALITY.
pub fn generate_reality_keypair() -> (String, String, String) {
    let mut rng = rand::rng();
    let mut priv_bytes = [0u8; 32];
    rng.fill(&mut priv_bytes);
    priv_bytes[0] &= 248;
    priv_bytes[31] &= 127;
    priv_bytes[31] |= 64;
    let pub_bytes = x25519_base(&priv_bytes);
    let mut short_id = [0u8; 4];
    rng.fill(&mut short_id);
    (
        B64_URL_NOPAD.encode(priv_bytes),
        B64_URL_NOPAD.encode(pub_bytes),
        hex::encode(short_id),
    )
}

/// Generates `(ech_config_b64, ech_key_b64)` matching `wyx2685/v2board` `Helper::generateEchKeyPair`.
pub fn generate_ech_keypair(outer_sni: &str) -> Result<(String, String)> {
    let name_bytes = outer_sni.as_bytes();
    if name_bytes.is_empty() || name_bytes.len() > u8::MAX as usize {
        bail!("outer_sni length must be 1..=255 bytes");
    }
    let mut rng = rand::rng();
    let config_id: u8 = rng.random();
    let mut priv_bytes = [0u8; 32];
    rng.fill(&mut priv_bytes);
    priv_bytes[0] &= 248;
    priv_bytes[31] &= 127;
    priv_bytes[31] |= 64;
    let pub_bytes = x25519_base(&priv_bytes);

    let mut config_data = Vec::with_capacity(64 + name_bytes.len());
    config_data.push(config_id);
    config_data.extend_from_slice(&0x0020u16.to_be_bytes()); // KEM: DHKEM(X25519, HKDF-SHA256)
    config_data.extend_from_slice(&(pub_bytes.len() as u16).to_be_bytes());
    config_data.extend_from_slice(&pub_bytes);
    // 3 cipher suites: (0x0001,0x0001), (0x0001,0x0002), (0x0001,0x0003)
    config_data.extend_from_slice(&12u16.to_be_bytes());
    for aead_id in [0x0001u16, 0x0002, 0x0003] {
        config_data.extend_from_slice(&0x0001u16.to_be_bytes());
        config_data.extend_from_slice(&aead_id.to_be_bytes());
    }
    config_data.push(0); // max_name_length
    config_data.push(name_bytes.len() as u8);
    config_data.extend_from_slice(name_bytes);
    config_data.extend_from_slice(&0u16.to_be_bytes()); // extensions len

    let mut ech_config = Vec::with_capacity(4 + config_data.len());
    ech_config.extend_from_slice(&0xfe0du16.to_be_bytes());
    ech_config.extend_from_slice(&(config_data.len() as u16).to_be_bytes());
    ech_config.extend_from_slice(&config_data);

    let mut ech_key = Vec::with_capacity(2 + ech_config.len() + 5 + priv_bytes.len());
    ech_key.extend_from_slice(&(ech_config.len() as u16).to_be_bytes());
    ech_key.extend_from_slice(&ech_config);
    ech_key.extend_from_slice(&1u16.to_be_bytes()); // key count = 1
    ech_key.push(config_id);
    ech_key.extend_from_slice(&(priv_bytes.len() as u16).to_be_bytes());
    ech_key.extend_from_slice(&priv_bytes);

    Ok((B64_STD.encode(&ech_config), B64_STD.encode(&ech_key)))
}

/// Derives `server_key` matching `Helper.php`: `base64(substr(md5(created_at), 0, len))`.
pub fn ss2022_server_key(created_at: &str, len: usize) -> String {
    let md5_hex = hex::encode(Md5::digest(created_at.as_bytes()));
    let slice = &md5_hex.as_bytes()[..len];
    B64_STD.encode(slice)
}

/// Derives `user_key` matching `Helper.php`: `base64(substr(uuid, 0, len))` (ASCII bytes of UUID).
pub fn ss2022_user_key(uuid: &str, len: usize) -> String {
    let bytes = uuid.as_bytes();
    let take = len.min(bytes.len());
    B64_STD.encode(&bytes[..take])
}

fn encode_pb_string(field: u32, s: &str, buf: &mut Vec<u8>) {
    encode_key(field, WireType::LengthDelimited, buf);
    encode_varint(s.len() as u64, buf);
    buf.extend_from_slice(s.as_bytes());
}

fn encode_pb_bytes(field: u32, data: &[u8], buf: &mut Vec<u8>) {
    encode_key(field, WireType::LengthDelimited, buf);
    encode_varint(data.len() as u64, buf);
    buf.extend_from_slice(data);
}

/// Builds a minimal valid V2Ray `GeoSiteList` protobuf blob for `(tag, &[domain_or_root])`.
pub fn build_minimal_geodat_sites(entries: &[(&str, &[&str])]) -> Vec<u8> {
    let mut list_buf = Vec::new();
    for (tag, domains) in entries {
        let mut geosite_buf = Vec::new();
        encode_pb_string(1, &tag.to_ascii_uppercase(), &mut geosite_buf);
        for d in *domains {
            let mut domain_buf = Vec::new();
            // Domain::Type::Domain (RootDomain) = 2
            encode_key(1, WireType::Varint, &mut domain_buf);
            encode_varint(2, &mut domain_buf);
            encode_pb_string(2, d, &mut domain_buf);
            encode_pb_bytes(2, &domain_buf, &mut geosite_buf);
        }
        encode_pb_bytes(1, &geosite_buf, &mut list_buf);
    }
    list_buf
}

/// Builds a V2Ray `GeoSiteList` protobuf blob with explicit domain kinds (`0=Plain, 1=Regex, 2=Domain, 3=Full`)
/// and boolean attributes (e.g. `ads` for `geosite:cn@ads`).
pub fn build_minimal_geodat_sites_with_kinds(
    entries: &[(&str, &[(i32, &str, &[&str])])],
) -> Vec<u8> {
    let mut list_buf = Vec::new();
    for (tag, domains) in entries {
        let mut geosite_buf = Vec::new();
        encode_pb_string(1, &tag.to_ascii_uppercase(), &mut geosite_buf);
        for &(kind, value, attrs) in *domains {
            let mut domain_buf = Vec::new();
            encode_key(1, WireType::Varint, &mut domain_buf);
            encode_varint(kind as u64, &mut domain_buf);
            encode_pb_string(2, value, &mut domain_buf);
            for attr_key in attrs {
                let mut attr_buf = Vec::new();
                encode_pb_string(1, attr_key, &mut attr_buf);
                encode_key(2, WireType::Varint, &mut attr_buf);
                encode_varint(1, &mut attr_buf);
                encode_pb_bytes(3, &attr_buf, &mut domain_buf);
            }
            encode_pb_bytes(2, &domain_buf, &mut geosite_buf);
        }
        encode_pb_bytes(1, &geosite_buf, &mut list_buf);
    }
    list_buf
}

/// Builds a minimal valid V2Ray `GeoIPList` protobuf blob for `(country_code, &[(ip_bytes, prefix_len)], inverse_match)`.
pub fn build_minimal_geodat_ips(entries: &[(&str, &[(&[u8], u32)], bool)]) -> Vec<u8> {
    let mut list_buf = Vec::new();
    for &(cc, cidrs, inverse_match) in entries {
        let mut geoip_buf = Vec::new();
        encode_pb_string(1, &cc.to_ascii_uppercase(), &mut geoip_buf);
        for &(ip, prefix) in cidrs {
            let mut cidr_buf = Vec::new();
            encode_pb_bytes(1, ip, &mut cidr_buf);
            encode_key(2, WireType::Varint, &mut cidr_buf);
            encode_varint(u64::from(prefix), &mut cidr_buf);
            encode_pb_bytes(2, &cidr_buf, &mut geoip_buf);
        }
        if inverse_match {
            encode_key(3, WireType::Varint, &mut geoip_buf);
            encode_varint(1, &mut geoip_buf);
        }
        encode_pb_bytes(1, &geoip_buf, &mut list_buf);
    }
    list_buf
}

/// Builds a large deterministic `GeoSiteList` protobuf blob containing `target_tag` plus `noise_categories`
/// categories of `domains_per_cat` entries each, for lazy-loading and 0-MB RSS tests.
pub fn build_large_geodat_sites(
    target_tag: &str,
    target_domains: &[&str],
    noise_categories: usize,
    domains_per_cat: usize,
) -> Vec<u8> {
    let mut list_buf = Vec::with_capacity(
        noise_categories.saturating_mul(domains_per_cat).saturating_mul(44) + 1024,
    );
    let mut encode_cat = |tag: &str, domains: &[String]| {
        let mut geosite_buf = Vec::with_capacity(domains.len() * 40 + 32);
        encode_pb_string(1, &tag.to_ascii_uppercase(), &mut geosite_buf);
        for d in domains {
            let mut domain_buf = Vec::with_capacity(d.len() + 8);
            encode_key(1, WireType::Varint, &mut domain_buf);
            encode_varint(2, &mut domain_buf);
            encode_pb_string(2, d, &mut domain_buf);
            encode_pb_bytes(2, &domain_buf, &mut geosite_buf);
        }
        encode_pb_bytes(1, &geosite_buf, &mut list_buf);
    };

    for c in 0..noise_categories {
        let tag = format!("NOISECAT_{c:04}");
        let mut domains = Vec::with_capacity(domains_per_cat);
        for i in 0..domains_per_cat {
            domains.push(format!("filler-host-{i:06}-cat-{c:04}.noise.invalid"));
        }
        encode_cat(&tag, &domains);
    }
    let target_owned: Vec<String> = target_domains.iter().map(|s| (*s).to_string()).collect();
    encode_cat(target_tag, &target_owned);
    list_buf
}

/// Builds a large deterministic `GeoIPList` protobuf blob containing `target_cc` plus `noise_categories`
/// categories of `cidrs_per_cat` entries each.
pub fn build_large_geodat_ips(
    target_cc: &str,
    target_cidrs: &[(&[u8], u32)],
    noise_categories: usize,
    cidrs_per_cat: usize,
) -> Vec<u8> {
    let mut list_buf = Vec::with_capacity(
        noise_categories.saturating_mul(cidrs_per_cat).saturating_mul(14) + 1024,
    );
    for c in 0..noise_categories {
        let mut geoip_buf = Vec::with_capacity(cidrs_per_cat * 12 + 32);
        let tag = format!("IPNOISE_{c:04}");
        encode_pb_string(1, &tag, &mut geoip_buf);
        for i in 0..cidrs_per_cat {
            let ip = [
                10u8,
                ((c >> 4) & 0xff) as u8,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8,
            ];
            let mut cidr_buf = Vec::with_capacity(10);
            encode_pb_bytes(1, &ip, &mut cidr_buf);
            encode_key(2, WireType::Varint, &mut cidr_buf);
            encode_varint(32, &mut cidr_buf);
            encode_pb_bytes(2, &cidr_buf, &mut geoip_buf);
        }
        encode_pb_bytes(1, &geoip_buf, &mut list_buf);
    }

    let mut target_buf = Vec::new();
    encode_pb_string(1, &target_cc.to_ascii_uppercase(), &mut target_buf);
    for &(ip, prefix) in target_cidrs {
        let mut cidr_buf = Vec::new();
        encode_pb_bytes(1, ip, &mut cidr_buf);
        encode_key(2, WireType::Varint, &mut cidr_buf);
        encode_varint(u64::from(prefix), &mut cidr_buf);
        encode_pb_bytes(2, &cidr_buf, &mut target_buf);
    }
    encode_pb_bytes(1, &target_buf, &mut list_buf);
    list_buf
}

/// Minimal opaque-box VLESS v0 TCP client probe (standard wire format: `tls=0, encryption="none"`).
pub async fn vless_tcp_echo(
    proxy_addr: SocketAddr,
    uuid_str: &str,
    target_addr: SocketAddr,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let parsed = uuid::Uuid::parse_str(uuid_str).context("parse UUID")?;
    vless_tcp_echo_raw_id_with_timeout(
        proxy_addr,
        *parsed.as_bytes(),
        target_addr,
        payload,
        Duration::from_secs(5),
    )
    .await
}

/// Raw 16-byte ID variant of [`vless_tcp_echo`] with explicit I/O timeout for wire-level negative tests.
pub async fn vless_tcp_echo_raw_id(
    proxy_addr: SocketAddr,
    id_bytes: [u8; 16],
    target_addr: SocketAddr,
    payload: &[u8],
) -> Result<Vec<u8>> {
    vless_tcp_echo_raw_id_with_timeout(
        proxy_addr,
        id_bytes,
        target_addr,
        payload,
        Duration::from_secs(5),
    )
    .await
}

pub async fn vless_tcp_echo_raw_id_with_timeout(
    proxy_addr: SocketAddr,
    id_bytes: [u8; 16],
    target_addr: SocketAddr,
    payload: &[u8],
    io_timeout: Duration,
) -> Result<Vec<u8>> {
    let mut stream = tokio::time::timeout(io_timeout, TcpStream::connect(proxy_addr))
        .await
        .with_context(|| format!("timed out connecting to proxy {proxy_addr}"))?
        .with_context(|| format!("connect to proxy {proxy_addr}"))?;

    let mut req = Vec::with_capacity(32 + payload.len());
    req.push(0x00); // VLESS version 0
    req.extend_from_slice(&id_bytes);
    req.push(0x00); // addons length = 0
    req.push(0x01); // command = TCP
    req.extend_from_slice(&target_addr.port().to_be_bytes());
    match target_addr {
        SocketAddr::V4(v4) => {
            req.push(0x01);
            req.extend_from_slice(&v4.ip().octets());
        }
        SocketAddr::V6(v6) => {
            req.push(0x03);
            req.extend_from_slice(&v6.ip().octets());
        }
    }
    req.extend_from_slice(payload);

    tokio::time::timeout(io_timeout, async {
        stream.write_all(&req).await.context("write VLESS request")?;
        stream.flush().await?;

        let mut resp_hdr = [0u8; 2];
        stream
            .read_exact(&mut resp_hdr)
            .await
            .context("read VLESS response header")?;
        if resp_hdr[0] != 0x00 {
            bail!("unexpected VLESS response version: {}", resp_hdr[0]);
        }
        if resp_hdr[1] > 0 {
            let mut addons = vec![0u8; resp_hdr[1] as usize];
            stream.read_exact(&mut addons).await?;
        }

        let mut echoed = vec![0u8; payload.len()];
        stream
            .read_exact(&mut echoed)
            .await
            .context("read echoed payload")?;
        Ok(echoed)
    })
    .await
    .with_context(|| format!("timed out on VLESS I/O with proxy {proxy_addr}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7748_x25519_test_vector() {
        // RFC 7748 Section 6.1 vector 1
        let scalar: [u8; 32] = hex::decode(
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let u_coord: [u8; 32] = hex::decode(
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let out = x25519(&scalar, &u_coord);
        assert_eq!(
            hex::encode(out),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );
    }

    #[test]
    fn ech_keypair_has_fe0d_prefix_and_valid_lengths() {
        let (cfg_b64, key_b64) = generate_ech_keypair("public.example.com").unwrap();
        let cfg = B64_STD.decode(&cfg_b64).unwrap();
        let key = B64_STD.decode(&key_b64).unwrap();
        assert_eq!(&cfg[0..2], &[0xfe, 0x0d]);
        let cfg_len = u16::from_be_bytes([cfg[2], cfg[3]]) as usize;
        assert_eq!(cfg_len + 4, cfg.len());
        let embedded_len = u16::from_be_bytes([key[0], key[1]]) as usize;
        assert_eq!(embedded_len, cfg.len());
        assert_eq!(&key[2..2 + embedded_len], cfg.as_slice());
    }

    #[test]
    fn ss2022_keys_match_helper_php_derivation() {
        let sk16 = ss2022_server_key("1700000000", 16);
        assert_eq!(B64_STD.decode(&sk16).unwrap().len(), 16);
        let sk32 = ss2022_server_key("1700000000", 32);
        assert_eq!(B64_STD.decode(&sk32).unwrap().len(), 32);

        let uuid = "11111111-2222-3333-4444-555555555555";
        let uk16 = ss2022_user_key(uuid, 16);
        assert_eq!(B64_STD.decode(&uk16).unwrap(), b"11111111-2222-33");
        let uk32 = ss2022_user_key(uuid, 32);
        assert_eq!(
            B64_STD.decode(&uk32).unwrap(),
            b"11111111-2222-3333-4444-55555555"
        );
    }

    #[test]
    fn reality_keypair_lengths_valid() {
        let (priv_b64, pub_b64, short_id) = generate_reality_keypair();
        assert_eq!(B64_URL_NOPAD.decode(&priv_b64).unwrap().len(), 32);
        assert_eq!(B64_URL_NOPAD.decode(&pub_b64).unwrap().len(), 32);
        assert_eq!(short_id.len(), 8);
    }

    #[test]
    fn msgpack_omits_none_limit_fields() {
        let users = vec![
            PanelUser::new(1, "11111111-1111-1111-1111-111111111111"),
            PanelUser::new(2, "22222222-2222-2222-2222-222222222222")
                .with_speed_limit(50)
                .with_device_limit(3),
        ];
        let packed = encode_users_msgpack(&users).unwrap();
        let decoded = decode_users_msgpack(&packed).unwrap();
        assert_eq!(decoded, users);

        let raw_val: serde_json::Value = rmp_serde::from_slice(&packed).unwrap();
        let u0 = raw_val["users"][0].as_object().unwrap();
        assert!(!u0.contains_key("speed_limit"));
        assert!(!u0.contains_key("device_limit"));
    }

    #[test]
    fn minimal_geodat_sites_non_empty() {
        let blob = build_minimal_geodat_sites(&[("test", &["example.com"])]);
        assert!(!blob.is_empty());
        assert!(blob.windows(4).any(|w| w == b"TEST"));
    }

    #[tokio::test]
    async fn vless_tcp_echo_times_out_on_silent_drop_listener() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _accept_hold = tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(10)).await;
        });

        let err = vless_tcp_echo_raw_id_with_timeout(
            addr,
            [0x11; 16],
            addr,
            b"silent-drop",
            Duration::from_millis(200),
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("timed out"),
            "expected timeout error, got: {err:#}"
        );
    }
}
