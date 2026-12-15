use std::borrow::Cow;
use std::sync::{Arc, Mutex, OnceLock, Weak};

use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{json, Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    #[default]
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Hysteria2,
    Tuic,
    /// WireGuard, and with it Cloudflare WARP. Unlike every other protocol here
    /// it is not an outbound but an *endpoint* — see [`ServerNode::is_endpoint`].
    Wireguard,
    /// AmneziaWG: WireGuard with DPI-evasion obfuscation ([`AwgParams`]). The
    /// same `wireguard` endpoint plus fields only the sing-box-lx build reads —
    /// see [`ServerNode::needs_awg_core`].
    Amneziawg,
    /// MASQUE: IP packets over HTTP/3 or HTTP/2 (RFC 9484 CONNECT-IP). Only
    /// Xray dials it, so it always takes the loopback hand-off.
    Masque,
    /// Veil, Aurora's own tunnel: HTTP/2 POST streams to a real website behind
    /// Caddy or nginx. Only aura-engine speaks it; see [`ServerNode::needs_aura`].
    Veil,
}

impl Protocol {
    pub fn as_singbox(self) -> &'static str {
        match self {
            Protocol::Vless => "vless",
            Protocol::Vmess => "vmess",
            Protocol::Trojan => "trojan",
            Protocol::Shadowsocks => "shadowsocks",
            Protocol::Hysteria2 => "hysteria2",
            Protocol::Tuic => "tuic",
            Protocol::Wireguard => "wireguard",
            Protocol::Amneziawg => "amneziawg",
            Protocol::Masque => "masque",
            Protocol::Veil => "veil",
        }
    }
}

/// AmneziaWG obfuscation, as the server's `.conf` states it.
///
/// Both ends must agree on the server-side values or the handshake is silently
/// dropped, so nothing here is normalised: ranges and tag strings travel to the
/// core verbatim. Field names follow the `.conf` keys; the core's own names
/// are applied in [`ServerNode::to_endpoint`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AwgParams {
    /// Junk packets before the handshake, and their size range.
    pub jc: u16,
    pub jmin: u16,
    pub jmax: u16,
    /// Padding of the init, response, cookie-reply and data messages.
    pub s1: u16,
    pub s2: u16,
    pub s3: u16,
    pub s4: u16,
    /// Message-type magic: one number or a `low-high` range; empty is
    /// WireGuard's own 1–4.
    pub h1: String,
    pub h2: String,
    pub h3: String,
    pub h4: String,
    /// Signature packets sent ahead of the handshake, in the tag format
    /// (`<b 0x…><r 12>`).
    pub i1: String,
    pub i2: String,
    pub i3: String,
    pub i4: String,
    pub i5: String,
    // ---- AmneziaWG 3.x ----
    /// The one 3.x value the server must share; base64, 32 bytes.
    pub header_protection_key: String,
    /// The rest are local timing and size randomisation: a number or a
    /// `low-high` range, empty for WireGuard's default.
    pub content_padding_addition: String,
    pub rekey_after_time: String,
    pub rekey_timeout: String,
    pub reject_after_time: String,
    pub keepalive_timeout: String,
    pub max_handshake_attempts: String,
    pub random_trailers: bool,
    pub disable_cookies: bool,
    /// `PersistentKeepalive` given as a range (`15-25`); a single number lives
    /// in [`ServerNode::keepalive`] as it does for WireGuard.
    pub keepalive_range: String,
}

impl AwgParams {
    pub fn is_empty(&self) -> bool {
        *self == AwgParams::default()
    }
}

/// Transport layer, named after the `network` field 3x-ui writes into share links.
///
/// `Xhttp` exists only in Xray; a node using it is routed through the Xray
/// engine rather than handled by sing-box directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    #[default]
    Tcp,
    Ws,
    Grpc,
    Http,
    Httpupgrade,
    Xhttp,
}

impl Network {
    #[cfg_attr(target_os = "android", allow(dead_code))]
    pub fn as_xray(self) -> &'static str {
        match self {
            Network::Tcp => "tcp",
            Network::Ws => "ws",
            Network::Grpc => "grpc",
            Network::Http => "http",
            Network::Httpupgrade => "httpupgrade",
            Network::Xhttp => "xhttp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Security {
    #[default]
    None,
    Tls,
    Reality,
}

/// RFC 3986 unreserved characters are left unescaped in reconstructed links.
const URI_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

fn empty_awg() -> Arc<AwgParams> {
    static EMPTY_AWG: OnceLock<Arc<AwgParams>> = OnceLock::new();
    EMPTY_AWG.get_or_init(Arc::default).clone()
}

fn empty_awg_ref() -> &'static AwgParams {
    static EMPTY_AWG_VAL: OnceLock<AwgParams> = OnceLock::new();
    EMPTY_AWG_VAL.get_or_init(AwgParams::default)
}

/// Share a single `Arc<str>` across all nodes belonging to the same subscription
/// (e.g. ~5 000 FREE nodes). Entries self-prune once no node holds them.
pub fn intern_sub_id(id: &str) -> Arc<str> {
    static SUB_IDS: OnceLock<Mutex<Vec<Weak<str>>>> = OnceLock::new();
    let mut list = SUB_IDS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut found: Option<Arc<str>> = None;
    list.retain(|weak| match weak.upgrade() {
        Some(arc) => {
            if &*arc == id {
                found = Some(arc);
            }
            true
        }
        None => false,
    });
    if let Some(arc) = found {
        return arc;
    }
    let arc: Arc<str> = Arc::from(id);
    list.push(Arc::downgrade(&arc));
    arc
}

/// Avoid per-node heap allocations for the 11 standard uTLS fingerprints.
pub fn intern_fingerprint(raw: &str) -> Cow<'static, str> {
    if raw.is_empty() {
        return Cow::Borrowed("");
    }
    if let Some(&known) = KNOWN_FINGERPRINTS.iter().find(|&&k| k == raw) {
        return Cow::Borrowed(known);
    }
    Cow::Owned(raw.to_string())
}

/// Avoid per-node heap allocations for standard XTLS flow names.
pub fn intern_flow(raw: &str) -> Cow<'static, str> {
    match raw {
        "" => Cow::Borrowed(""),
        "xtls-rprx-vision" => Cow::Borrowed("xtls-rprx-vision"),
        "xtls-rprx-vision-udp443" => Cow::Borrowed("xtls-rprx-vision-udp443"),
        other => Cow::Owned(other.to_string()),
    }
}

/// WireGuard / WARP / AmneziaWG-only fields, boxed so VLESS/Trojan/VMess/SS
/// nodes pay zero bytes for them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgExtra {
    pub private_key: String,
    pub peer_public_key: String,
    pub local_v4: String,
    pub local_v6: String,
    pub reserved: Vec<u8>,
    pub mtu: u16,
    pub keepalive: u16,
    pub pre_shared_key: String,
    pub awg: Arc<AwgParams>,
}

impl Default for WgExtra {
    fn default() -> Self {
        Self {
            private_key: String::new(),
            peer_public_key: String::new(),
            local_v4: String::new(),
            local_v6: String::new(),
            reserved: Vec::new(),
            // WARP's own client advertises 1280: the tunnel rides inside UDP that
            // itself crosses networks of unknown MTU, and 1420 fragments there.
            mtu: 1280,
            keepalive: 30,
            pre_shared_key: String::new(),
            awg: empty_awg(),
        }
    }
}

impl WgExtra {
    fn is_default(&self) -> bool {
        self.private_key.is_empty()
            && self.peer_public_key.is_empty()
            && self.local_v4.is_empty()
            && self.local_v6.is_empty()
            && self.reserved.is_empty()
            && self.mtu == 1280
            && self.keepalive == 30
            && self.pre_shared_key.is_empty()
            && self.awg.is_empty()
    }
}

/// Hysteria2-only fields (salamander obfuscation and port hopping).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hy2Extra {
    pub obfs: String,
    pub obfs_password: String,
    pub hop_ports: Vec<String>,
}

impl Hy2Extra {
    fn is_empty(&self) -> bool {
        self.obfs.is_empty() && self.obfs_password.is_empty() && self.hop_ports.is_empty()
    }
}

/// Cold / protocol-specific fields stored out-of-line so a standard VLESS
/// Reality node takes ~320 bytes instead of ~768 bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeExtra {
    /// shadowsocks cipher
    pub method: Box<str>,
    /// vmess legacy field, kept because old 3x-ui inbounds still emit it
    pub alter_id: u16,
    /// vmess `scy` (empty means `"auto"`)
    pub vmess_security: Box<str>,
    pub service_name: Box<str>,
    pub alpn: Box<[String]>,
    /// REALITY `spx` when other than `""` or `"/"` (used only by Xray).
    pub spider_x: Box<str>,
    /// VLESS Encryption (`mlkem768x25519plus…`).
    pub encryption: Box<str>,
    /// MASQUE HTTP Basic user.
    pub username: Box<str>,
    /// Verbatim source text for formats that cannot be reconstructed into a
    /// standard URI (WireGuard/AmneziaWG `.conf`, `vpn://`, MASQUE JSON).
    pub raw_link: Box<str>,
    pub wg: Option<Box<WgExtra>>,
    pub hy2: Option<Box<Hy2Extra>>,
}

impl NodeExtra {
    fn is_empty(&self) -> bool {
        self.method.is_empty()
            && self.alter_id == 0
            && self.vmess_security.is_empty()
            && self.service_name.is_empty()
            && self.alpn.is_empty()
            && self.spider_x.is_empty()
            && self.encryption.is_empty()
            && self.username.is_empty()
            && self.raw_link.is_empty()
            && self.wg.as_ref().is_none_or(|w| w.is_default())
            && self.hy2.as_ref().is_none_or(|h| h.is_empty())
    }
}

/// Whether `raw_link` must be kept verbatim because it carries information that
/// [`ServerNode::share_link`] cannot reconstruct (e.g. `.conf`, `vpn://`, MASQUE JSON).
fn must_keep_raw_link(protocol: Protocol, raw: &str) -> bool {
    if raw.is_empty() {
        return false;
    }
    match protocol {
        Protocol::Amneziawg | Protocol::Masque => true,
        Protocol::Wireguard => {
            raw.starts_with("[Interface]")
                || raw.starts_with("[interface]")
                || raw.starts_with("vpn://")
                || raw.starts_with("warp://")
        }
        _ => false,
    }
}

#[derive(Debug, Clone)]
pub struct ServerNode {
    pub id: String,
    pub name: String,
    pub protocol: Protocol,
    pub address: String,
    pub port: u16,

    // ---- hot credentials ----
    pub uuid: String,
    pub password: String,

    // ---- hot transport ----
    pub network: Network,
    pub path: String,
    pub host: String,

    // ---- hot security ----
    pub security: Security,
    pub sni: String,
    /// uTLS fingerprint (chrome, firefox, safari, randomized, ...)
    pub fingerprint: Cow<'static, str>,
    /// REALITY public key (`pbk`)
    pub public_key: String,
    /// REALITY short id (`sid`)
    pub short_id: String,
    pub allow_insecure: bool,
    /// `xtls-rprx-vision` and friends
    pub flow: Cow<'static, str>,
    pub mux: bool,
    /// Compact flag for the ubiquitous `spx=/` on 3x-ui REALITY links so it
    /// does not force a heap `Box<NodeExtra>` on every node.
    pub(crate) spider_x_root: bool,

    /// Set when the node came from a subscription, so refreshes can replace it.
    /// Interned via [`intern_sub_id`] so thousands of nodes share one allocation.
    pub subscription_id: Option<Arc<str>>,
    pub(crate) extra: Option<Box<NodeExtra>>,
}

impl Default for ServerNode {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            protocol: Protocol::default(),
            address: String::new(),
            port: 443,
            uuid: String::new(),
            password: String::new(),
            network: Network::default(),
            path: String::new(),
            host: String::new(),
            security: Security::default(),
            sni: String::new(),
            fingerprint: Cow::Borrowed(""),
            public_key: String::new(),
            short_id: String::new(),
            allow_insecure: false,
            flow: Cow::Borrowed(""),
            mux: false,
            spider_x_root: false,
            subscription_id: None,
            extra: None,
        }
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

fn is_default_mtu(v: &u16) -> bool {
    *v == 1280
}

fn is_default_keepalive(v: &u16) -> bool {
    *v == 30
}

fn is_default_network(n: &Network) -> bool {
    *n == Network::Tcp
}

fn is_default_security(s: &Security) -> bool {
    *s == Security::None
}

/// Flat on-disk JSON representation, identical to the original schema but
/// omitting empty/default fields so `servers.json` stays compact.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SerServerNode<'a> {
    id: &'a str,
    name: &'a str,
    protocol: Protocol,
    address: &'a str,
    port: u16,
    #[serde(skip_serializing_if = "str::is_empty")]
    uuid: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    password: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    method: &'a str,
    #[serde(skip_serializing_if = "is_zero_u16")]
    alter_id: u16,
    #[serde(skip_serializing_if = "str::is_empty")]
    vmess_security: &'a str,
    #[serde(skip_serializing_if = "is_default_network")]
    network: Network,
    #[serde(skip_serializing_if = "str::is_empty")]
    path: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    host: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    service_name: &'a str,
    #[serde(skip_serializing_if = "is_default_security")]
    security: Security,
    #[serde(skip_serializing_if = "str::is_empty")]
    sni: &'a str,
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    alpn: &'a [String],
    #[serde(skip_serializing_if = "str::is_empty")]
    fingerprint: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    public_key: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    short_id: &'a str,
    #[serde(skip_serializing_if = "is_false")]
    allow_insecure: bool,
    #[serde(skip_serializing_if = "str::is_empty")]
    flow: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    spider_x: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    encryption: &'a str,
    #[serde(skip_serializing_if = "is_false")]
    mux: bool,
    #[serde(skip_serializing_if = "str::is_empty")]
    obfs: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    obfs_password: &'a str,
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    hop_ports: &'a [String],
    #[serde(skip_serializing_if = "str::is_empty")]
    private_key: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    peer_public_key: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    local_v4: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    local_v6: &'a str,
    #[serde(skip_serializing_if = "<[u8]>::is_empty")]
    reserved: &'a [u8],
    #[serde(skip_serializing_if = "is_default_mtu")]
    mtu: u16,
    #[serde(skip_serializing_if = "is_default_keepalive")]
    keepalive: u16,
    #[serde(skip_serializing_if = "str::is_empty")]
    pre_shared_key: &'a str,
    #[serde(skip_serializing_if = "AwgParams::is_empty")]
    awg: &'a AwgParams,
    #[serde(skip_serializing_if = "str::is_empty")]
    username: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    subscription_id: Option<&'a str>,
    #[serde(skip_serializing_if = "str::is_empty")]
    raw_link: &'a str,
}

impl Serialize for ServerNode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let view = SerServerNode {
            id: &self.id,
            name: &self.name,
            protocol: self.protocol,
            address: &self.address,
            port: self.port,
            uuid: &self.uuid,
            password: &self.password,
            method: self.method(),
            alter_id: self.alter_id(),
            vmess_security: self.vmess_security(),
            network: self.network,
            path: &self.path,
            host: &self.host,
            service_name: self.service_name(),
            security: self.security,
            sni: &self.sni,
            alpn: self.alpn(),
            fingerprint: self.fingerprint.as_ref(),
            public_key: &self.public_key,
            short_id: &self.short_id,
            allow_insecure: self.allow_insecure,
            flow: self.flow.as_ref(),
            spider_x: self.spider_x(),
            encryption: self.encryption(),
            mux: self.mux,
            obfs: self.obfs(),
            obfs_password: self.obfs_password(),
            hop_ports: self.hop_ports(),
            private_key: self.private_key(),
            peer_public_key: self.peer_public_key(),
            local_v4: self.local_v4(),
            local_v6: self.local_v6(),
            reserved: self.reserved(),
            mtu: self.mtu(),
            keepalive: self.keepalive(),
            pre_shared_key: self.pre_shared_key(),
            awg: self.awg(),
            username: self.username(),
            subscription_id: self.subscription_id.as_deref(),
            raw_link: self.raw_link(),
        };
        view.serialize(serializer)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct RawServerNode {
    id: String,
    name: String,
    protocol: Protocol,
    address: String,
    port: u16,
    uuid: String,
    password: String,
    method: String,
    alter_id: u16,
    vmess_security: String,
    network: Network,
    path: String,
    host: String,
    service_name: String,
    security: Security,
    sni: String,
    alpn: Vec<String>,
    fingerprint: String,
    public_key: String,
    short_id: String,
    allow_insecure: bool,
    flow: String,
    spider_x: String,
    encryption: String,
    mux: bool,
    obfs: String,
    obfs_password: String,
    hop_ports: Vec<String>,
    private_key: String,
    peer_public_key: String,
    local_v4: String,
    local_v6: String,
    reserved: Vec<u8>,
    mtu: u16,
    keepalive: u16,
    pre_shared_key: String,
    awg: Option<Arc<AwgParams>>,
    username: String,
    subscription_id: Option<String>,
    raw_link: String,
}

impl Default for RawServerNode {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            protocol: Protocol::default(),
            address: String::new(),
            port: 443,
            uuid: String::new(),
            password: String::new(),
            method: String::new(),
            alter_id: 0,
            vmess_security: String::new(),
            network: Network::default(),
            path: String::new(),
            host: String::new(),
            service_name: String::new(),
            security: Security::default(),
            sni: String::new(),
            alpn: Vec::new(),
            fingerprint: String::new(),
            public_key: String::new(),
            short_id: String::new(),
            allow_insecure: false,
            flow: String::new(),
            spider_x: String::new(),
            encryption: String::new(),
            mux: false,
            obfs: String::new(),
            obfs_password: String::new(),
            hop_ports: Vec::new(),
            private_key: String::new(),
            peer_public_key: String::new(),
            local_v4: String::new(),
            local_v6: String::new(),
            reserved: Vec::new(),
            mtu: 1280,
            keepalive: 30,
            pre_shared_key: String::new(),
            awg: None,
            username: String::new(),
            subscription_id: None,
            raw_link: String::new(),
        }
    }
}

impl<'de> Deserialize<'de> for ServerNode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawServerNode::deserialize(deserializer)?;
        // Plain TCP has no transport Host header; drop copies of `sni` written
        // by older versions so legacy `servers.json` files compact on first load.
        let host = if raw.network == Network::Tcp && !raw.sni.is_empty() && raw.host == raw.sni {
            String::new()
        } else {
            raw.host
        };
        let mut node = ServerNode {
            id: raw.id,
            name: raw.name,
            protocol: raw.protocol,
            address: raw.address,
            port: raw.port,
            uuid: raw.uuid,
            password: raw.password,
            network: raw.network,
            path: raw.path,
            host,
            security: raw.security,
            sni: raw.sni,
            fingerprint: intern_fingerprint(&raw.fingerprint),
            public_key: raw.public_key,
            short_id: raw.short_id,
            allow_insecure: raw.allow_insecure,
            flow: intern_flow(&raw.flow),
            mux: raw.mux,
            spider_x_root: false,
            subscription_id: raw.subscription_id.as_deref().map(intern_sub_id),
            extra: None,
        };
        node.set_method(raw.method);
        node.set_alter_id(raw.alter_id);
        node.set_vmess_security(raw.vmess_security);
        node.set_service_name(raw.service_name);
        node.set_alpn(raw.alpn);
        node.set_spider_x(raw.spider_x);
        node.set_encryption(raw.encryption);
        node.set_obfs(raw.obfs);
        node.set_obfs_password(raw.obfs_password);
        node.set_hop_ports(raw.hop_ports);
        node.set_private_key(raw.private_key);
        node.set_peer_public_key(raw.peer_public_key);
        node.set_local_v4(raw.local_v4);
        node.set_local_v6(raw.local_v6);
        node.set_reserved(raw.reserved);
        node.set_mtu(raw.mtu);
        node.set_keepalive(raw.keepalive);
        node.set_pre_shared_key(raw.pre_shared_key);
        if let Some(awg) = raw.awg {
            if !awg.is_empty() {
                node.set_awg(awg);
            }
        }
        node.set_username(raw.username);
        if must_keep_raw_link(node.protocol, &raw.raw_link) {
            node.set_raw_link(raw.raw_link);
        }
        Ok(node)
    }
}

/// Flow, который понимает sing-box: только Vision. Вариант Xray
/// `xtls-rprx-vision-udp443` для клиента тот же Vision — суффикс лишь снимает
/// блокировку QUIC внутри самого Xray. Любое другое значение sing-box отверг
/// бы вместе со всем документом («unsupported flow»), и из-за одного узла из
/// бесплатного пула не подключался бы ни один сервер. Такой узел уходит без
/// flow: он сам не заработает, но остальных не уронит.
fn core_flow(flow: &str) -> Option<&'static str> {
    match flow {
        "xtls-rprx-vision" | "xtls-rprx-vision-udp443" => Some("xtls-rprx-vision"),
        _ => None,
    }
}

/// Отпечатки uTLS, которые понимает ядро.
///
/// Список фильтруется не для красоты: на незнакомом отпечатке sing-box
/// отвергает не узел, а весь конфиг целиком — «initialize outbound[6]: unknown
/// uTLS fingerprint», и подключения нет вообще. А приносят подписки что
/// угодно: `unsafe`, `random_hello`, пустые строки. Незнакомое просто
/// выбрасывается: ядро подставит своё, и узел останется рабочим.
const KNOWN_FINGERPRINTS: [&str; 11] = [
    "chrome",
    "firefox",
    "edge",
    "safari",
    "360",
    "qq",
    "ios",
    "android",
    "random",
    "randomized",
    "randomizednoalpn",
];

impl ServerNode {
    fn extra_mut(&mut self) -> &mut NodeExtra {
        self.extra.get_or_insert_with(|| Box::new(NodeExtra::default()))
    }

    fn wg_mut(&mut self) -> &mut WgExtra {
        self.extra_mut()
            .wg
            .get_or_insert_with(|| Box::new(WgExtra::default()))
    }

    fn hy2_mut(&mut self) -> &mut Hy2Extra {
        self.extra_mut()
            .hy2
            .get_or_insert_with(|| Box::new(Hy2Extra::default()))
    }

    fn prune_extra(&mut self) {
        if let Some(extra) = self.extra.as_mut() {
            if extra.wg.as_ref().is_some_and(|w| w.is_default()) {
                extra.wg = None;
            }
            if extra.hy2.as_ref().is_some_and(|h| h.is_empty()) {
                extra.hy2 = None;
            }
            if extra.is_empty() {
                self.extra = None;
            }
        }
    }

    pub fn method(&self) -> &str {
        self.extra.as_deref().map_or("", |e| &e.method)
    }

    pub fn set_method(&mut self, value: impl Into<String>) {
        let value = value.into();
        if value.is_empty() {
            if let Some(e) = self.extra.as_mut() {
                e.method = Box::from("");
                self.prune_extra();
            }
        } else {
            self.extra_mut().method = value.into_boxed_str();
        }
    }

    pub fn alter_id(&self) -> u16 {
        self.extra.as_deref().map_or(0, |e| e.alter_id)
    }

    pub fn set_alter_id(&mut self, value: u16) {
        if value == 0 {
            if let Some(e) = self.extra.as_mut() {
                e.alter_id = 0;
                self.prune_extra();
            }
        } else {
            self.extra_mut().alter_id = value;
        }
    }

    pub fn vmess_security(&self) -> &str {
        self.extra.as_deref().map_or("", |e| &e.vmess_security)
    }

    pub fn set_vmess_security(&mut self, value: impl Into<String>) {
        let value = value.into();
        if value.is_empty() || value.eq_ignore_ascii_case("auto") {
            if let Some(e) = self.extra.as_mut() {
                e.vmess_security = Box::from("");
                self.prune_extra();
            }
        } else {
            self.extra_mut().vmess_security = value.into_boxed_str();
        }
    }

    pub fn service_name(&self) -> &str {
        self.extra.as_deref().map_or("", |e| &e.service_name)
    }

    pub fn set_service_name(&mut self, value: impl Into<String>) {
        let value = value.into();
        if value.is_empty() {
            if let Some(e) = self.extra.as_mut() {
                e.service_name = Box::from("");
                self.prune_extra();
            }
        } else {
            self.extra_mut().service_name = value.into_boxed_str();
        }
    }

    pub fn alpn(&self) -> &[String] {
        self.extra.as_deref().map_or(&[], |e| &e.alpn)
    }

    pub fn set_alpn(&mut self, value: Vec<String>) {
        if value.is_empty() {
            if let Some(e) = self.extra.as_mut() {
                e.alpn = Box::from([]);
                self.prune_extra();
            }
        } else {
            self.extra_mut().alpn = value.into_boxed_slice();
        }
    }

    pub fn spider_x(&self) -> &str {
        if self.spider_x_root {
            "/"
        } else {
            self.extra.as_deref().map_or("", |e| &e.spider_x)
        }
    }

    pub fn set_spider_x(&mut self, value: impl Into<String>) {
        let value = value.into();
        if value == "/" {
            self.spider_x_root = true;
            if let Some(e) = self.extra.as_mut() {
                e.spider_x = Box::from("");
                self.prune_extra();
            }
        } else if value.is_empty() {
            self.spider_x_root = false;
            if let Some(e) = self.extra.as_mut() {
                e.spider_x = Box::from("");
                self.prune_extra();
            }
        } else {
            self.spider_x_root = false;
            self.extra_mut().spider_x = value.into_boxed_str();
        }
    }

    pub fn encryption(&self) -> &str {
        self.extra.as_deref().map_or("", |e| &e.encryption)
    }

    pub fn set_encryption(&mut self, value: impl Into<String>) {
        let value = value.into();
        if value.is_empty() || value.eq_ignore_ascii_case("none") {
            if let Some(e) = self.extra.as_mut() {
                e.encryption = Box::from("");
                self.prune_extra();
            }
        } else {
            self.extra_mut().encryption = value.into_boxed_str();
        }
    }

    pub fn obfs(&self) -> &str {
        self.extra
            .as_deref()
            .and_then(|e| e.hy2.as_deref())
            .map_or("", |h| h.obfs.as_str())
    }

    pub fn set_obfs(&mut self, value: impl Into<String>) {
        let value = value.into();
        if value.is_empty() {
            if let Some(h) = self.extra.as_mut().and_then(|e| e.hy2.as_mut()) {
                h.obfs.clear();
                self.prune_extra();
            }
        } else {
            self.hy2_mut().obfs = value;
        }
    }

    pub fn obfs_password(&self) -> &str {
        self.extra
            .as_deref()
            .and_then(|e| e.hy2.as_deref())
            .map_or("", |h| h.obfs_password.as_str())
    }

    pub fn set_obfs_password(&mut self, value: impl Into<String>) {
        let value = value.into();
        if value.is_empty() {
            if let Some(h) = self.extra.as_mut().and_then(|e| e.hy2.as_mut()) {
                h.obfs_password.clear();
                self.prune_extra();
            }
        } else {
            self.hy2_mut().obfs_password = value;
        }
    }

    pub fn hop_ports(&self) -> &[String] {
        self.extra
            .as_deref()
            .and_then(|e| e.hy2.as_deref())
            .map_or(&[], |h| h.hop_ports.as_slice())
    }

    pub fn set_hop_ports(&mut self, value: Vec<String>) {
        if value.is_empty() {
            if let Some(h) = self.extra.as_mut().and_then(|e| e.hy2.as_mut()) {
                h.hop_ports.clear();
                self.prune_extra();
            }
        } else {
            self.hy2_mut().hop_ports = value;
        }
    }

    pub fn private_key(&self) -> &str {
        self.extra
            .as_deref()
            .and_then(|e| e.wg.as_deref())
            .map_or("", |w| w.private_key.as_str())
    }

    pub fn set_private_key(&mut self, value: impl Into<String>) {
        let value = value.into();
        if value.is_empty() {
            if let Some(w) = self.extra.as_mut().and_then(|e| e.wg.as_mut()) {
                w.private_key.clear();
                self.prune_extra();
            }
        } else {
            self.wg_mut().private_key = value;
        }
    }

    pub fn peer_public_key(&self) -> &str {
        self.extra
            .as_deref()
            .and_then(|e| e.wg.as_deref())
            .map_or("", |w| w.peer_public_key.as_str())
    }

    pub fn set_peer_public_key(&mut self, value: impl Into<String>) {
        let value = value.into();
        if value.is_empty() {
            if let Some(w) = self.extra.as_mut().and_then(|e| e.wg.as_mut()) {
                w.peer_public_key.clear();
                self.prune_extra();
            }
        } else {
            self.wg_mut().peer_public_key = value;
        }
    }

    pub fn local_v4(&self) -> &str {
        self.extra
            .as_deref()
            .and_then(|e| e.wg.as_deref())
            .map_or("", |w| w.local_v4.as_str())
    }

    pub fn set_local_v4(&mut self, value: impl Into<String>) {
        let value = value.into();
        if value.is_empty() {
            if let Some(w) = self.extra.as_mut().and_then(|e| e.wg.as_mut()) {
                w.local_v4.clear();
                self.prune_extra();
            }
        } else {
            self.wg_mut().local_v4 = value;
        }
    }

    pub fn local_v6(&self) -> &str {
        self.extra
            .as_deref()
            .and_then(|e| e.wg.as_deref())
            .map_or("", |w| w.local_v6.as_str())
    }

    pub fn set_local_v6(&mut self, value: impl Into<String>) {
        let value = value.into();
        if value.is_empty() {
            if let Some(w) = self.extra.as_mut().and_then(|e| e.wg.as_mut()) {
                w.local_v6.clear();
                self.prune_extra();
            }
        } else {
            self.wg_mut().local_v6 = value;
        }
    }

    pub fn reserved(&self) -> &[u8] {
        self.extra
            .as_deref()
            .and_then(|e| e.wg.as_deref())
            .map_or(&[], |w| w.reserved.as_slice())
    }

    pub fn set_reserved(&mut self, value: Vec<u8>) {
        if value.is_empty() {
            if let Some(w) = self.extra.as_mut().and_then(|e| e.wg.as_mut()) {
                w.reserved.clear();
                self.prune_extra();
            }
        } else {
            self.wg_mut().reserved = value;
        }
    }

    pub fn mtu(&self) -> u16 {
        self.extra
            .as_deref()
            .and_then(|e| e.wg.as_deref())
            .map_or(1280, |w| w.mtu)
    }

    pub fn set_mtu(&mut self, value: u16) {
        if value == 1280 {
            if let Some(w) = self.extra.as_mut().and_then(|e| e.wg.as_mut()) {
                w.mtu = 1280;
                self.prune_extra();
            }
        } else {
            self.wg_mut().mtu = value;
        }
    }

    pub fn keepalive(&self) -> u16 {
        self.extra
            .as_deref()
            .and_then(|e| e.wg.as_deref())
            .map_or(30, |w| w.keepalive)
    }

    pub fn set_keepalive(&mut self, value: u16) {
        if value == 30 {
            if let Some(w) = self.extra.as_mut().and_then(|e| e.wg.as_mut()) {
                w.keepalive = 30;
                self.prune_extra();
            }
        } else {
            self.wg_mut().keepalive = value;
        }
    }

    pub fn pre_shared_key(&self) -> &str {
        self.extra
            .as_deref()
            .and_then(|e| e.wg.as_deref())
            .map_or("", |w| w.pre_shared_key.as_str())
    }

    pub fn set_pre_shared_key(&mut self, value: impl Into<String>) {
        let value = value.into();
        if value.is_empty() {
            if let Some(w) = self.extra.as_mut().and_then(|e| e.wg.as_mut()) {
                w.pre_shared_key.clear();
                self.prune_extra();
            }
        } else {
            self.wg_mut().pre_shared_key = value;
        }
    }

    pub fn awg(&self) -> &AwgParams {
        match self.extra.as_deref().and_then(|e| e.wg.as_deref()) {
            Some(w) => &w.awg,
            None => empty_awg_ref(),
        }
    }

    pub fn set_awg(&mut self, value: Arc<AwgParams>) {
        if value.is_empty() {
            if let Some(w) = self.extra.as_mut().and_then(|e| e.wg.as_mut()) {
                w.awg = empty_awg();
                self.prune_extra();
            }
        } else {
            self.wg_mut().awg = value;
        }
    }

    pub fn awg_mut(&mut self) -> &mut AwgParams {
        Arc::make_mut(&mut self.wg_mut().awg)
    }

    pub fn username(&self) -> &str {
        self.extra.as_deref().map_or("", |e| &e.username)
    }

    pub fn set_username(&mut self, value: impl Into<String>) {
        let value = value.into();
        if value.is_empty() {
            if let Some(e) = self.extra.as_mut() {
                e.username = Box::from("");
                self.prune_extra();
            }
        } else {
            self.extra_mut().username = value.into_boxed_str();
        }
    }

    pub fn raw_link(&self) -> &str {
        self.extra.as_deref().map_or("", |e| &e.raw_link)
    }

    pub fn set_raw_link(&mut self, value: impl Into<String>) {
        let value = value.into();
        if value.is_empty() {
            if let Some(e) = self.extra.as_mut() {
                e.raw_link = Box::from("");
                self.prune_extra();
            }
        } else {
            self.extra_mut().raw_link = value.into_boxed_str();
        }
    }

    /// Shareable URI or verbatim source config for "Copy link".
    ///
    /// Standard URI protocols (`vless://`, `vmess://`, `trojan://`, `ss://`,
    /// `hysteria2://`, `tuic://`, `veil://`, `warp://`, `wireguard://`) do not
    /// keep their raw link in RAM and are reconstructed on demand here;
    /// `.conf`, `vpn://` and MASQUE JSON nodes return their stored `raw_link`.
    pub fn share_link(&self) -> String {
        if !self.raw_link().is_empty() {
            return self.raw_link().to_string();
        }
        let enc = |s: &str| utf8_percent_encode(s, URI_ENCODE_SET).to_string();
        let hostport = |addr: &str, port: u16| -> String {
            if addr.contains(':') && !addr.starts_with('[') {
                format!("[{addr}]:{port}")
            } else {
                format!("{addr}:{port}")
            }
        };
        let push_common_params = |params: &mut Vec<(String, String)>, include_encryption: bool| {
            params.push(("type".into(), self.network.as_xray().into()));
            if include_encryption {
                let enc_val = if self.encryption().is_empty() {
                    "none"
                } else {
                    self.encryption()
                };
                params.push(("encryption".into(), enc_val.into()));
            }
            let sec = match self.security {
                Security::None => "none",
                Security::Tls => "tls",
                Security::Reality => "reality",
            };
            params.push(("security".into(), sec.into()));
            if !self.sni.is_empty() {
                params.push(("sni".into(), self.sni.clone()));
            }
            if !self.fingerprint.is_empty() {
                params.push(("fp".into(), self.fingerprint.to_string()));
            }
            if !self.public_key.is_empty() {
                params.push(("pbk".into(), self.public_key.clone()));
            }
            if !self.short_id.is_empty() {
                params.push(("sid".into(), self.short_id.clone()));
            }
            if !self.spider_x().is_empty() {
                params.push(("spx".into(), self.spider_x().to_string()));
            }
            if !self.flow.is_empty() {
                params.push(("flow".into(), self.flow.to_string()));
            }
            if !self.path.is_empty() {
                params.push(("path".into(), self.path.clone()));
            }
            if !self.host.is_empty() {
                params.push(("host".into(), self.host.clone()));
            }
            if !self.service_name().is_empty() {
                params.push(("serviceName".into(), self.service_name().to_string()));
            }
            if !self.alpn().is_empty() {
                params.push(("alpn".into(), self.alpn().join(",")));
            }
            if self.allow_insecure {
                params.push(("allowInsecure".into(), "1".into()));
            }
        };
        let format_query = |params: Vec<(String, String)>| -> String {
            if params.is_empty() {
                return String::new();
            }
            let mut out = String::from("?");
            for (i, (k, v)) in params.into_iter().enumerate() {
                if i > 0 {
                    out.push('&');
                }
                out.push_str(&k);
                out.push('=');
                out.push_str(&enc(&v));
            }
            out
        };
        let frag = if self.name.is_empty() {
            String::new()
        } else {
            format!("#{}", enc(&self.name))
        };

        match self.protocol {
            Protocol::Vless => {
                if self.address.is_empty() || self.uuid.is_empty() {
                    return String::new();
                }
                let mut params = Vec::new();
                push_common_params(&mut params, true);
                format!(
                    "vless://{}@{}{}{}",
                    enc(&self.uuid),
                    hostport(&self.address, self.port),
                    format_query(params),
                    frag
                )
            }
            Protocol::Trojan => {
                if self.address.is_empty() || self.password.is_empty() {
                    return String::new();
                }
                let mut params = Vec::new();
                push_common_params(&mut params, false);
                format!(
                    "trojan://{}@{}{}{}",
                    enc(&self.password),
                    hostport(&self.address, self.port),
                    format_query(params),
                    frag
                )
            }
            Protocol::Vmess => {
                if self.address.is_empty() || self.uuid.is_empty() {
                    return String::new();
                }
                let mut obj = Map::new();
                obj.insert("v".into(), json!("2"));
                obj.insert("ps".into(), json!(self.name));
                obj.insert("add".into(), json!(self.address));
                obj.insert("port".into(), json!(self.port));
                obj.insert("id".into(), json!(self.uuid));
                obj.insert("aid".into(), json!(self.alter_id()));
                obj.insert(
                    "scy".into(),
                    json!(if self.vmess_security().is_empty() {
                        "auto"
                    } else {
                        self.vmess_security()
                    }),
                );
                obj.insert("net".into(), json!(self.network.as_xray()));
                obj.insert("type".into(), json!("none"));
                if !self.host.is_empty() {
                    obj.insert("host".into(), json!(self.host));
                }
                if !self.path.is_empty() {
                    obj.insert("path".into(), json!(self.path));
                } else if !self.service_name().is_empty() {
                    obj.insert("path".into(), json!(self.service_name()));
                }
                if self.security == Security::Tls {
                    obj.insert("tls".into(), json!("tls"));
                }
                if !self.sni.is_empty() {
                    obj.insert("sni".into(), json!(self.sni));
                }
                if !self.alpn().is_empty() {
                    obj.insert("alpn".into(), json!(self.alpn().join(",")));
                }
                if !self.fingerprint.is_empty() {
                    obj.insert("fp".into(), json!(self.fingerprint.as_ref()));
                }
                let payload = Value::Object(obj).to_string();
                format!("vmess://{}", STANDARD_NO_PAD.encode(payload))
            }
            Protocol::Shadowsocks => {
                if self.address.is_empty() || self.method().is_empty() {
                    return String::new();
                }
                let creds = URL_SAFE_NO_PAD.encode(format!("{}:{}", self.method(), self.password));
                format!("ss://{creds}@{}{frag}", hostport(&self.address, self.port))
            }
            Protocol::Hysteria2 => {
                if self.address.is_empty() {
                    return String::new();
                }
                let mut params = Vec::new();
                if !self.sni.is_empty() {
                    params.push(("sni".into(), self.sni.clone()));
                }
                if self.allow_insecure {
                    params.push(("insecure".into(), "1".into()));
                }
                if !self.alpn().is_empty() {
                    params.push(("alpn".into(), self.alpn().join(",")));
                }
                if !self.obfs().is_empty() {
                    params.push(("obfs".into(), self.obfs().to_string()));
                }
                if !self.obfs_password().is_empty() {
                    params.push(("obfs-password".into(), self.obfs_password().to_string()));
                }
                if !self.hop_ports().is_empty() {
                    let mport = self
                        .hop_ports()
                        .iter()
                        .map(|r| r.replace(':', "-"))
                        .collect::<Vec<_>>()
                        .join(",");
                    params.push(("mport".into(), mport));
                }
                format!(
                    "hysteria2://{}@{}{}{}",
                    enc(&self.password),
                    hostport(&self.address, self.port),
                    format_query(params),
                    frag
                )
            }
            Protocol::Tuic => {
                if self.address.is_empty() {
                    return String::new();
                }
                let mut params = Vec::new();
                if !self.sni.is_empty() {
                    params.push(("sni".into(), self.sni.clone()));
                }
                if self.allow_insecure {
                    params.push(("allow_insecure".into(), "1".into()));
                }
                if !self.alpn().is_empty() {
                    params.push(("alpn".into(), self.alpn().join(",")));
                }
                format!(
                    "tuic://{}:{}@{}{}{}",
                    enc(&self.uuid),
                    enc(&self.password),
                    hostport(&self.address, self.port),
                    format_query(params),
                    frag
                )
            }
            Protocol::Veil => {
                if self.address.is_empty() || self.password.is_empty() {
                    return String::new();
                }
                let mut params = Vec::new();
                params.push(("path".into(), self.path.clone()));
                if !self.sni.is_empty() {
                    params.push(("sni".into(), self.sni.clone()));
                }
                if !self.fingerprint.is_empty() {
                    params.push(("fp".into(), self.fingerprint.to_string()));
                }
                if self.allow_insecure {
                    params.push(("insecure".into(), "1".into()));
                }
                format!(
                    "veil://{}@{}{}{}",
                    enc(&self.password),
                    hostport(&self.address, self.port),
                    format_query(params),
                    frag
                )
            }
            Protocol::Wireguard => {
                if self.private_key().is_empty() {
                    if self.address.is_empty() {
                        format!("warp://auto{frag}")
                    } else {
                        format!("warp://{}{frag}", hostport(&self.address, self.port))
                    }
                } else {
                    let mut params = Vec::new();
                    params.push(("publickey".into(), self.peer_public_key().to_string()));
                    let mut addrs = Vec::new();
                    if !self.local_v4().is_empty() {
                        addrs.push(with_prefix(self.local_v4(), 32));
                    }
                    if !self.local_v6().is_empty() {
                        addrs.push(with_prefix(self.local_v6(), 128));
                    }
                    if !addrs.is_empty() {
                        params.push(("address".into(), addrs.join(",")));
                    }
                    if !self.reserved().is_empty() {
                        let r = self
                            .reserved()
                            .iter()
                            .map(|b| b.to_string())
                            .collect::<Vec<_>>()
                            .join(",");
                        params.push(("reserved".into(), r));
                    }
                    if self.mtu() != 1280 {
                        params.push(("mtu".into(), self.mtu().to_string()));
                    }
                    if self.keepalive() != 30 {
                        params.push(("keepalive".into(), self.keepalive().to_string()));
                    }
                    format!(
                        "wireguard://{}@{}{}{}",
                        enc(self.private_key()),
                        hostport(&self.address, self.port),
                        format_query(params),
                        frag
                    )
                }
            }
            Protocol::Amneziawg | Protocol::Masque => String::new(),
        }
    }

    /// Whether this node can only be carried by the Xray engine.
    ///
    /// Three features force it: VLESS Encryption, which sing-box does not
    /// implement at all, the XHTTP transport, and MASQUE, both Xray-only. Such
    /// a node is dialled by Xray and handed to sing-box over a loopback SOCKS
    /// hop, so routing and split tunnelling keep working unchanged.
    pub fn needs_xray(&self) -> bool {
        // An endpoint has no transport and no TLS layer, so neither of the two
        // Xray-only features below can apply — whatever a hand-edited file says.
        if self.is_endpoint() {
            return false;
        }
        let enc = self.encryption();
        let encrypted = !enc.is_empty() && !enc.eq_ignore_ascii_case("none");
        (self.protocol == Protocol::Vless && encrypted)
            || self.network == Network::Xhttp
            || self.protocol == Protocol::Masque
    }

    /// Whether only aura-engine can dial this node. sing-box would refuse the
    /// unknown outbound type along with the whole document, so callers either
    /// run aura-engine or leave the node out.
    pub fn needs_aura(&self) -> bool {
        self.protocol == Protocol::Veil
    }

    /// Whether the node renders into `endpoints` rather than `outbounds`.
    ///
    /// sing-box dropped the `wireguard` outbound in 1.13; the protocol lives on
    /// as an endpoint — a thing with both inbound and outbound behaviour. It is
    /// still addressed by tag everywhere else, so selectors, the Clash API and
    /// the latency probes cannot tell the difference.
    pub fn is_endpoint(&self) -> bool {
        matches!(self.protocol, Protocol::Wireguard | Protocol::Amneziawg)
    }

    /// Whether the node needs the sing-box-lx build of the core.
    ///
    /// Upstream sing-box refuses an unknown endpoint field with the whole
    /// document, so an AmneziaWG node handed to it would take every other
    /// server down too; callers leave such nodes out instead.
    pub fn needs_awg_core(&self) -> bool {
        self.protocol == Protocol::Amneziawg
    }

    /// Whether the Xray-only part of this node is negotiable.
    ///
    /// VLESS Encryption is an optional layer bolted onto classic VLESS — a
    /// server that has not enabled it still speaks the classic protocol, so
    /// the node can be retried on the sing-box engine with the layer dropped.
    /// An XHTTP transport has no such degraded form, and neither has MASQUE:
    /// without them there is no connection at all.
    pub fn can_fall_back_to_singbox(&self) -> bool {
        self.needs_xray() && self.protocol == Protocol::Vless && self.network != Network::Xhttp
    }

    /// Stable identity of a node as advertised by the server, used to keep
    /// user edits (and latency history) attached across subscription refreshes.
    pub fn fingerprint_key(&self) -> String {
        let credential = match self.protocol {
            // Every client of one AmneziaWG server shares its address and port;
            // only the client's own key tells two of them apart.
            Protocol::Amneziawg => Cow::Borrowed(self.private_key()),
            // A MASQUE client is its user; the password alone may repeat.
            Protocol::Masque => Cow::Owned(format!("{}:{}", self.username(), self.password)),
            _ if self.uuid.is_empty() => Cow::Borrowed(self.password.as_str()),
            _ => Cow::Borrowed(self.uuid.as_str()),
        };
        format!(
            "{}|{}|{}|{}|{}",
            self.protocol.as_singbox(),
            self.address,
            self.port,
            credential,
            self.path
        )
    }

    /// The hostname TLS should be validated against, falling back the same way
    /// Xray does: explicit SNI → transport Host header → connect address.
    fn effective_sni(&self) -> String {
        if !self.sni.is_empty() {
            self.sni.clone()
        } else if !self.host.is_empty() {
            // `Host` may carry a comma-separated list; TLS only wants one name.
            self.host.split(',').next().unwrap_or("").trim().to_string()
        } else {
            self.address.clone()
        }
    }

    fn tls_block(&self) -> Option<Value> {
        // hysteria2/tuic are QUIC-based and always need a TLS block, even when
        // the share link omits `security=tls`.
        // Veil is HTTP/2 to a website; MASQUE always rides over TLS (H3/H2).
        let forced = matches!(
            self.protocol,
            Protocol::Hysteria2 | Protocol::Tuic | Protocol::Veil | Protocol::Masque
        );
        if self.security == Security::None && !forced {
            return None;
        }

        let mut tls = Map::new();
        tls.insert("enabled".into(), json!(true));

        let sni = self.effective_sni();
        if !sni.is_empty() {
            tls.insert("server_name".into(), json!(sni));
        }
        if self.allow_insecure {
            tls.insert("insecure".into(), json!(true));
        }
        if !self.alpn().is_empty() {
            tls.insert("alpn".into(), json!(self.alpn()));
        }
        if KNOWN_FINGERPRINTS.contains(&self.fingerprint.as_ref()) {
            tls.insert(
                "utls".into(),
                json!({ "enabled": true, "fingerprint": self.fingerprint.as_ref() }),
            );
        }
        if self.security == Security::Reality && !self.public_key.is_empty() {
            // REALITY forges a real TLS handshake, so uTLS is mandatory; default
            // to chrome when the link did not pin a fingerprint.
            if !tls.contains_key("utls") {
                tls.insert(
                    "utls".into(),
                    json!({ "enabled": true, "fingerprint": "chrome" }),
                );
            }
            let mut reality = Map::new();
            reality.insert("enabled".into(), json!(true));
            reality.insert("public_key".into(), json!(self.public_key));
            if !self.short_id.is_empty() {
                reality.insert("short_id".into(), json!(self.short_id));
            }
            tls.insert("reality".into(), Value::Object(reality));
            // REALITY pins its own certificate chain; `insecure` would be a no-op
            // that only weakens the fallback path.
            tls.remove("insecure");
        }

        Some(Value::Object(tls))
    }

    fn transport_block_for(&self, aura_native: bool) -> Option<Value> {
        match self.network {
            Network::Tcp => None,
            Network::Ws => {
                let mut t = Map::new();
                t.insert("type".into(), json!("ws"));

                // v2rayN/3x-ui encode WebSocket early-data as `?ed=<bytes>` glued
                // onto the path. sing-box wants it as separate options.
                let (path, early) = split_early_data(&self.path);
                t.insert("path".into(), json!(core_path(&path)));
                if !self.host.is_empty() {
                    t.insert("headers".into(), json!({ "Host": self.host }));
                }
                if let Some(bytes) = early {
                    t.insert("max_early_data".into(), json!(bytes));
                    t.insert(
                        "early_data_header_name".into(),
                        json!("Sec-WebSocket-Protocol"),
                    );
                }
                Some(Value::Object(t))
            }
            Network::Grpc => {
                let name = if self.service_name().is_empty() {
                    self.path.trim_start_matches('/').to_string()
                } else {
                    self.service_name().to_string()
                };
                Some(json!({ "type": "grpc", "service_name": name }))
            }
            Network::Http => {
                let mut t = Map::new();
                t.insert("type".into(), json!("http"));
                t.insert("path".into(), json!(core_path(&self.path)));
                if !self.host.is_empty() {
                    let hosts: Vec<String> = self
                        .host
                        .split(',')
                        .map(|h| h.trim().to_string())
                        .filter(|h| !h.is_empty())
                        .collect();
                    if !hosts.is_empty() {
                        t.insert("host".into(), json!(hosts));
                    }
                }
                Some(Value::Object(t))
            }
            // sing-box не знает `xhttp` и требует сайдкар Xray; aura-engine
            // поднимает XHTTP нативно без внешнего процесса.
            Network::Xhttp => {
                if !aura_native {
                    return None;
                }
                let mut t = Map::new();
                t.insert("type".into(), json!("xhttp"));
                t.insert("path".into(), json!(core_path(&self.path)));
                if !self.host.is_empty() {
                    t.insert("host".into(), json!(self.host));
                }
                Some(Value::Object(t))
            }
            Network::Httpupgrade => {
                let mut t = Map::new();
                t.insert("type".into(), json!("httpupgrade"));
                t.insert("path".into(), json!(core_path(&self.path)));
                if !self.host.is_empty() {
                    t.insert("host".into(), json!(self.host));
                }
                Some(Value::Object(t))
            }
        }
    }

    /// Render this node as a sing-box outbound.
    ///
    /// `domain_resolver` is pinned to the direct DNS server: without it the core
    /// would try to resolve the proxy's own hostname through the proxy itself.
    #[allow(dead_code)]
    pub fn to_outbound(&self, tag: &str, domain_resolver: &str) -> Value {
        self.to_outbound_for(tag, domain_resolver, false)
    }

    /// То же самое, но с флагом `aura_native`: для встроенного `aura-engine`
    /// напрямую отдаются VLESS Encryption, транспорт `xhttp` и протокол `masque`
    /// без запуска внешнего `xray.exe`.
    pub fn to_outbound_for(&self, tag: &str, domain_resolver: &str, aura_native: bool) -> Value {
        let mut o = Map::new();
        o.insert("type".into(), json!(self.protocol.as_singbox()));
        o.insert("tag".into(), json!(tag));
        o.insert("server".into(), json!(self.address));
        o.insert("server_port".into(), json!(self.port));

        match self.protocol {
            Protocol::Vless => {
                o.insert("uuid".into(), json!(self.uuid));
                let enc = self.encryption();
                let has_enc = aura_native
                    && !enc.is_empty()
                    && !enc.eq_ignore_ascii_case("none");
                if has_enc {
                    o.insert("encryption".into(), json!(enc));
                }
                // `flow` is only meaningful over TLS/REALITY or VLESS Encryption.
                if self.security != Security::None || has_enc {
                    if let Some(flow) = core_flow(&self.flow) {
                        o.insert("flow".into(), json!(flow));
                    }
                }
                o.insert("packet_encoding".into(), json!("xudp"));
            }
            Protocol::Vmess => {
                o.insert("uuid".into(), json!(self.uuid));
                o.insert("alter_id".into(), json!(self.alter_id()));
                // Шифрование VMess выбирает клиент, сервер примет любое, а
                // незнакомое sing-box слово (`"null"` из публичных списков,
                // `AUTO`) отвергло бы весь документ. Так что всё прочее — auto.
                let sec = self.vmess_security().trim().to_ascii_lowercase();
                let sec = if VMESS_SECURITIES.contains(&sec.as_str()) {
                    sec.as_str()
                } else {
                    "auto"
                };
                o.insert("security".into(), json!(sec));
                o.insert("packet_encoding".into(), json!("xudp"));
            }
            Protocol::Trojan => {
                o.insert("password".into(), json!(self.password));
            }
            Protocol::Shadowsocks => {
                let raw_method = self.method();
                let method = ss_method(raw_method).unwrap_or(raw_method);
                o.insert("method".into(), json!(method));
                o.insert("password".into(), json!(self.password));
            }
            Protocol::Hysteria2 => {
                o.insert("password".into(), json!(self.password));
                if !self.obfs().is_empty() {
                    o.insert(
                        "obfs".into(),
                        json!({ "type": self.obfs(), "password": self.obfs_password() }),
                    );
                }
                if !self.hop_ports().is_empty() {
                    // `server_port` остаётся: первый удар идёт по основному
                    // порту, диапазоны — для прыжков.
                    o.insert("server_ports".into(), json!(self.hop_ports()));
                }
            }
            Protocol::Tuic => {
                o.insert("uuid".into(), json!(self.uuid));
                o.insert("password".into(), json!(self.password));
                o.insert("congestion_control".into(), json!("bbr"));
            }
            // Never reached: `is_endpoint` sends these nodes to `to_endpoint`
            // before an outbound is ever built for them.
            Protocol::Wireguard | Protocol::Amneziawg => {}
            // На sing-box MASQUE идёт через сайдкар Xray, а на aura-engine — нативно.
            Protocol::Masque => {
                if aura_native {
                    if !self.path.is_empty() {
                        o.insert("path".into(), json!(self.path));
                    }
                    if !self.host.is_empty() {
                        o.insert("host".into(), json!(self.host));
                    }
                    if !self.username().is_empty() {
                        o.insert("username".into(), json!(self.username()));
                    }
                    if !self.password.is_empty() {
                        o.insert("password".into(), json!(self.password));
                    }
                }
            }
            // aura-engine's own type; only that core is ever given it.
            Protocol::Veil => {
                o.insert("password".into(), json!(self.password));
                o.insert("path".into(), json!(self.path));
            }
        }

        if let Some(tls) = self.tls_block() {
            o.insert("tls".into(), tls);
        }

        // QUIC/CONNECT-IP protocols carry their own framing and reject a transport block.
        if !matches!(self.protocol, Protocol::Hysteria2 | Protocol::Tuic | Protocol::Masque) {
            if let Some(t) = self.transport_block_for(aura_native) {
                o.insert("transport".into(), t);
            }
        }

        // XTLS Vision multiplexes inside the TLS stream already; stacking smux on
        // top of it breaks the flow, so the two are mutually exclusive.
        if self.mux && !self.flow.contains("vision") {
            o.insert(
                "multiplex".into(),
                json!({
                    "enabled": true,
                    "protocol": "smux",
                    "max_streams": 8,
                    "padding": true
                }),
            );
        }

        if !domain_resolver.is_empty() {
            o.insert("domain_resolver".into(), json!(domain_resolver));
        }

        Value::Object(o)
    }

    /// Render this node as a sing-box WireGuard endpoint.
    ///
    /// `detour` chains the endpoint on top of another outbound: this is what
    /// carries the WARP layer, where the tunnel's own UDP travels through the
    /// user's proxy instead of leaving the machine directly.
    pub fn to_endpoint(&self, tag: &str, domain_resolver: &str, detour: Option<&str>) -> Value {
        let mut e = Map::new();
        e.insert("type".into(), json!("wireguard"));
        e.insert("tag".into(), json!(tag));
        e.insert("mtu".into(), json!(self.mtu()));

        // A WireGuard client owns exactly the addresses it was handed, so each
        // one is a host route rather than a subnet.
        let mut addresses: Vec<String> = Vec::new();
        if !self.local_v4().is_empty() {
            addresses.push(with_prefix(self.local_v4(), 32));
        }
        if !self.local_v6().is_empty() {
            addresses.push(with_prefix(self.local_v6(), 128));
        }
        e.insert("address".into(), json!(addresses));
        e.insert("private_key".into(), json!(self.private_key()));

        let mut peer = Map::new();
        peer.insert("address".into(), json!(self.address));
        peer.insert("port".into(), json!(self.port));
        peer.insert("public_key".into(), json!(self.peer_public_key()));
        // Everything goes through the tunnel: this endpoint is either the exit
        // itself or the layer wrapped around one.
        peer.insert("allowed_ips".into(), json!(["0.0.0.0/0", "::/0"]));
        if !self.pre_shared_key().is_empty() {
            peer.insert("pre_shared_key".into(), json!(self.pre_shared_key()));
        }
        if !self.reserved().is_empty() {
            peer.insert("reserved".into(), json!(self.reserved()));
        }
        let awg = self.needs_awg_core();
        if awg && !self.awg().keepalive_range.is_empty() {
            peer.insert(
                "persistent_keepalive_interval".into(),
                awg_value(&self.awg().keepalive_range),
            );
        } else if self.keepalive() > 0 {
            peer.insert("persistent_keepalive_interval".into(), json!(self.keepalive()));
        }
        e.insert("peers".into(), json!([Value::Object(peer)]));

        if awg {
            self.insert_awg_fields(&mut e);
        }

        if let Some(tag) = detour {
            e.insert("detour".into(), json!(tag));
        }
        if !domain_resolver.is_empty() {
            e.insert("domain_resolver".into(), json!(domain_resolver));
        }

        Value::Object(e)
    }

    /// The AmneziaWG fields, on the endpoint root where sing-box-lx reads them
    /// (none of them belongs to a peer). Unset values are left out rather than
    /// written as zeros: absent is what the core takes for "WireGuard's own".
    fn insert_awg_fields(&self, e: &mut Map<String, Value>) {
        let a = self.awg();
        for (key, value) in [
            ("jc", a.jc),
            ("jmin", a.jmin),
            ("jmax", a.jmax),
            ("s1", a.s1),
            ("s2", a.s2),
            ("s3", a.s3),
            ("s4", a.s4),
        ] {
            if value > 0 {
                e.insert(key.into(), json!(value));
            }
        }
        // Numbers or `low-high` ranges: a range has to stay a string, a single
        // value goes back to being a number, as the core marshals it itself.
        for (key, value) in [
            ("h1", &a.h1),
            ("h2", &a.h2),
            ("h3", &a.h3),
            ("h4", &a.h4),
            ("content_padding_addition", &a.content_padding_addition),
            ("rekey_after_time", &a.rekey_after_time),
            ("rekey_timeout", &a.rekey_timeout),
            ("reject_after_time", &a.reject_after_time),
            ("keepalive_timeout", &a.keepalive_timeout),
            ("max_handshake_attempts", &a.max_handshake_attempts),
        ] {
            if !value.trim().is_empty() {
                e.insert(key.into(), awg_value(value));
            }
        }
        // Tag strings and the key are case-sensitive and go through untouched.
        for (key, value) in [
            ("i1", &a.i1),
            ("i2", &a.i2),
            ("i3", &a.i3),
            ("i4", &a.i4),
            ("i5", &a.i5),
            ("header_protection_key", &a.header_protection_key),
        ] {
            if !value.is_empty() {
                e.insert(key.into(), json!(value));
            }
        }
        if a.random_trailers {
            e.insert("random_trailers".into(), json!(true));
        }
        if a.disable_cookies {
            e.insert("disable_cookies".into(), json!(true));
        }
    }
}

/// `"25"` → `25`, `"15-25"` → `"15-25"`: the shape sing-box-lx expects for a
/// value that may be either a number or a range.
fn awg_value(raw: &str) -> Value {
    let raw = raw.trim();
    match raw.parse::<u64>() {
        Ok(number) => json!(number),
        Err(_) => json!(raw),
    }
}

/// `172.16.0.2` → `172.16.0.2/32`, leaving an address that already carries a
/// prefix alone.
fn with_prefix(address: &str, bits: u8) -> String {
    if address.contains('/') {
        address.to_string()
    } else {
        format!("{address}/{bits}")
    }
}

/// Методы Shadowsocks, которые принимает sing-box. Незнакомый метод у одного
/// узла валит весь документ, поэтому ссылку с другим отбрасывает уже разбор.
const SS_METHODS: [&str; 18] = [
    "none",
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "rc4-md5",
    "chacha20-ietf",
    "xchacha20",
];

/// Шифрования VMess, которые принимает sing-box.
const VMESS_SECURITIES: [&str; 6] = [
    "auto",
    "none",
    "zero",
    "aes-128-gcm",
    "chacha20-poly1305",
    "aes-128-cfb",
];

/// Метод Shadowsocks именем sing-box. Xray и панели на нём пишут
/// `chacha20-poly1305`, `xchacha20-poly1305` и `plain` — sing-box этих слов не
/// знает. `None` — метода нет ни под каким именем.
pub fn ss_method(raw: &str) -> Option<&'static str> {
    let lower = raw.trim().to_ascii_lowercase();
    let name = match lower.as_str() {
        "chacha20-poly1305" => "chacha20-ietf-poly1305",
        "xchacha20-poly1305" => "xchacha20-ietf-poly1305",
        "plain" => "none",
        other => other,
    };
    SS_METHODS.iter().copied().find(|&m| m == name)
}

/// Путь транспорта для sing-box: пустой — `/`, а `%` без двух шестнадцатеричных
/// цифр следом — `%25`. sing-box разбирает путь как URL, и одинокий `%` (из
/// ссылки с `path=%25`) для него ошибка, роняющая весь документ.
fn core_path(path: &str) -> String {
    if path.is_empty() {
        return "/".into();
    }
    let bytes = path.as_bytes();
    let mut out = String::with_capacity(path.len());
    for (i, ch) in path.char_indices() {
        let escape = ch == '%'
            && !(bytes.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                && bytes.get(i + 2).is_some_and(u8::is_ascii_hexdigit));
        if escape {
            out.push_str("%25");
        } else {
            out.push(ch);
        }
    }
    out
}

/// `"/path?ed=2048"` → `("/path", Some(2048))`.
fn split_early_data(path: &str) -> (String, Option<u32>) {
    let Some((base, query)) = path.split_once('?') else {
        return (path.to_string(), None);
    };
    for pair in query.split('&') {
        if let Some(value) = pair.strip_prefix("ed=") {
            if let Ok(bytes) = value.parse::<u32>() {
                return (base.to_string(), Some(bytes));
            }
        }
    }
    (path.to_string(), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn early_data_is_lifted_out_of_the_path() {
        assert_eq!(split_early_data("/ray?ed=2048"), ("/ray".into(), Some(2048)));
        assert_eq!(split_early_data("/ray"), ("/ray".into(), None));
        // A query string without `ed` must survive untouched.
        assert_eq!(split_early_data("/ray?x=1"), ("/ray?x=1".into(), None));
    }

    #[test]
    fn a_stray_percent_in_the_path_is_escaped_for_the_core() {
        assert_eq!(core_path(""), "/");
        assert_eq!(core_path("%"), "%25");
        assert_eq!(core_path("/a%zz/%4"), "/a%25zz/%254");
        // Правильные экранирования и юникод остаются как есть.
        assert_eq!(core_path("/a%2Fb/путь"), "/a%2Fb/путь");
    }

    #[test]
    fn shadowsocks_methods_are_named_the_way_sing_box_expects() {
        assert_eq!(ss_method("AES-256-GCM"), Some("aes-256-gcm"));
        assert_eq!(
            ss_method("chacha20-poly1305"),
            Some("chacha20-ietf-poly1305")
        );
        assert_eq!(ss_method("plain"), Some("none"));
        assert_eq!(ss_method("salsa20"), None);
        assert_eq!(ss_method("\u{fffd}N\u{fffd}"), None);
    }

    #[test]
    fn an_unknown_vmess_security_becomes_auto() {
        let node = |scy: &str| {
            let mut n = ServerNode {
                protocol: Protocol::Vmess,
                address: "1.2.3.4".into(),
                port: 443,
                uuid: "u".into(),
                ..Default::default()
            };
            n.set_vmess_security(scy);
            n
        };
        let sec = |scy: &str| node(scy).to_outbound("t", "dns")["security"].clone();
        assert_eq!(sec("null"), "auto");
        assert_eq!(sec(""), "auto");
        assert_eq!(sec("AES-128-GCM"), "aes-128-gcm");
        assert_eq!(sec("zero"), "zero");
    }

    #[test]
    fn reality_outbound_always_carries_utls() {
        let node = ServerNode {
            protocol: Protocol::Vless,
            security: Security::Reality,
            public_key: "pbk".into(),
            short_id: "sid".into(),
            address: "example.com".into(),
            ..Default::default()
        };
        let out = node.to_outbound("t", "dns-direct");
        let tls = &out["tls"];
        assert_eq!(tls["reality"]["enabled"], json!(true));
        assert_eq!(tls["utls"]["fingerprint"], json!("chrome"));
    }

    #[test]
    fn an_unknown_fingerprint_is_dropped_rather_than_sinking_the_config() {
        // Public lists carry `fp=unsafe`; passed through, sing-box would refuse
        // the whole document and nothing would connect.
        let node = ServerNode {
            protocol: Protocol::Vless,
            security: Security::Tls,
            address: "example.com".into(),
            fingerprint: "unsafe".into(),
            ..Default::default()
        };
        let out = node.to_outbound("t", "dns-direct");
        assert_eq!(out["tls"]["enabled"], json!(true));
        assert!(out["tls"].get("utls").is_none());
    }

    #[test]
    fn vision_flow_suppresses_multiplex() {
        let node = ServerNode {
            security: Security::Reality,
            public_key: "pbk".into(),
            flow: "xtls-rprx-vision".into(),
            mux: true,
            ..Default::default()
        };
        assert!(node.to_outbound("t", "").get("multiplex").is_none());
    }

    #[test]
    fn only_the_encryption_layer_is_negotiable() {
        // Encryption can be dropped: the server still speaks classic VLESS.
        let mut encrypted = ServerNode {
            protocol: Protocol::Vless,
            ..Default::default()
        };
        encrypted.set_encryption("mlkem768x25519plus.native.0rtt.KEY");
        assert!(encrypted.can_fall_back_to_singbox());

        // XHTTP is the transport itself; there is nothing to fall back to.
        let xhttp = ServerNode {
            protocol: Protocol::Vless,
            network: Network::Xhttp,
            ..Default::default()
        };
        assert!(!xhttp.can_fall_back_to_singbox());

        // A plain node never needed Xray in the first place.
        assert!(!ServerNode::default().can_fall_back_to_singbox());
    }

    #[test]
    fn hysteria2_outbound_carries_obfs_and_hop_ports() {
        let mut node = ServerNode {
            protocol: Protocol::Hysteria2,
            address: "1.2.3.4".into(),
            port: 443,
            password: "p".into(),
            ..Default::default()
        };
        node.set_obfs("salamander");
        node.set_obfs_password("rain");
        node.set_hop_ports(vec!["20000:50000".into()]);
        let out = node.to_outbound("t", "dns-direct");
        assert_eq!(out["obfs"]["type"], json!("salamander"));
        assert_eq!(out["obfs"]["password"], json!("rain"));
        assert_eq!(out["server_ports"], json!(["20000:50000"]));
        // Основной порт не теряется — по нему идёт первое подключение.
        assert_eq!(out["server_port"], json!(443));
        // QUIC сам себе рамка: TLS обязателен, transport-блока нет.
        assert_eq!(out["tls"]["enabled"], json!(true));
        assert!(out.get("transport").is_none());
    }

    #[test]
    fn hysteria2_without_extras_stays_minimal() {
        let node = ServerNode {
            protocol: Protocol::Hysteria2,
            address: "1.2.3.4".into(),
            port: 443,
            password: "p".into(),
            ..Default::default()
        };
        let out = node.to_outbound("t", "");
        assert!(out.get("obfs").is_none());
        assert!(out.get("server_ports").is_none());
    }

    #[test]
    fn only_flows_the_core_knows_reach_it() {
        let with = |flow: &str| ServerNode {
            protocol: Protocol::Vless,
            security: Security::Tls,
            flow: intern_flow(flow),
            ..Default::default()
        };
        let out = |flow: &str| with(flow).to_outbound("t", "").get("flow").cloned();
        assert_eq!(out("xtls-rprx-vision"), Some(json!("xtls-rprx-vision")));
        // Так их раздают узлы из бесплатного пула: sing-box отверг бы весь конфиг.
        assert_eq!(out("xtls-rprx-vision-udp443"), Some(json!("xtls-rprx-vision")));
        assert_eq!(out("xtls-rprx-direct"), None);
        assert_eq!(out(""), None);
    }

    #[test]
    fn plain_vless_drops_flow() {
        let node = ServerNode {
            security: Security::None,
            flow: "xtls-rprx-vision".into(),
            ..Default::default()
        };
        assert!(node.to_outbound("t", "").get("flow").is_none());
    }

    #[test]
    fn a_wireguard_endpoint_carries_host_routes_and_the_warp_tag() {
        let mut node = ServerNode {
            protocol: Protocol::Wireguard,
            address: "162.159.192.1".into(),
            port: 2408,
            ..Default::default()
        };
        node.set_private_key("priv");
        node.set_peer_public_key("peer");
        node.set_local_v4("172.16.0.2");
        node.set_local_v6("2606:4700:110::2");
        node.set_reserved(vec![189, 239, 196]);
        let out = node.to_endpoint("warp", "dns-direct", None);

        assert_eq!(out["type"], json!("wireguard"));
        // Клиент владеет ровно выданными адресами — это /32 и /128, не подсети.
        assert_eq!(out["address"], json!(["172.16.0.2/32", "2606:4700:110::2/128"]));
        let peer = &out["peers"][0];
        assert_eq!(peer["address"], json!("162.159.192.1"));
        assert_eq!(peer["port"], json!(2408));
        assert_eq!(peer["allowed_ips"], json!(["0.0.0.0/0", "::/0"]));
        assert_eq!(peer["reserved"], json!([189, 239, 196]));
        assert_eq!(out["domain_resolver"], json!("dns-direct"));
        assert!(out.get("detour").is_none());
    }

    #[test]
    fn a_detour_turns_the_endpoint_into_a_layer() {
        let mut node = ServerNode {
            protocol: Protocol::Wireguard,
            ..Default::default()
        };
        node.set_local_v4("172.16.0.2");
        let out = node.to_endpoint("warp-layer", "", Some("proxy"));
        assert_eq!(out["detour"], json!("proxy"));
        // Пустой resolver не выдумывает ключ: у sing-box отсутствие поля само
        // означает «как обычно».
        assert!(out.get("domain_resolver").is_none());
    }

    #[test]
    fn a_plain_wireguard_peer_carries_no_reserved_bytes() {
        // Пустой `reserved` пропускается: WARP-метка есть не у всякого пира, а
        // массив неверной длины ядро отвергает вместе со всем документом.
        let mut node = ServerNode {
            protocol: Protocol::Wireguard,
            ..Default::default()
        };
        node.set_local_v4("10.0.0.2");
        node.set_keepalive(0);
        let out = node.to_endpoint("wg", "", None);
        assert!(out["peers"][0].get("reserved").is_none());
        assert!(out["peers"][0].get("persistent_keepalive_interval").is_none());
    }

    #[test]
    fn an_address_that_already_has_a_prefix_is_left_alone() {
        assert_eq!(with_prefix("172.16.0.2", 32), "172.16.0.2/32");
        assert_eq!(with_prefix("172.16.0.2/30", 32), "172.16.0.2/30");
    }

    fn awg_node() -> ServerNode {
        let mut node = ServerNode {
            protocol: Protocol::Amneziawg,
            address: "203.0.113.9".into(),
            port: 51820,
            ..Default::default()
        };
        node.set_private_key("priv");
        node.set_peer_public_key("peer");
        node.set_pre_shared_key("psk");
        node.set_local_v4("10.8.1.2");
        node.set_mtu(1376);
        node.set_keepalive(25);
        node.set_awg(
            AwgParams {
                jc: 4,
                jmin: 65,
                jmax: 220,
                s1: 87,
                s2: 44,
                s3: 21,
                s4: 12,
                h1: "463065432".into(),
                h2: "912345678".into(),
                h3: "1345678901-1345679901".into(),
                h4: "1987654321".into(),
                i1: "<r 148>".into(),
                header_protection_key: "8Iu83eHDA3fMKKSGaEsVW9Ycd2lYYzc0MYlk1jJTvE4=".into(),
                content_padding_addition: "17-49".into(),
                rekey_after_time: "111-139".into(),
                max_handshake_attempts: "19-36".into(),
                random_trailers: true,
                disable_cookies: true,
                ..Default::default()
            }
            .into(),
        );
        node
    }

    #[test]
    fn an_amneziawg_endpoint_carries_its_obfuscation_on_the_root() {
        let out = awg_node().to_endpoint("awg", "dns-direct", None);

        // Тот же endpoint WireGuard: sing-box-lx читает поля AWG поверх него.
        assert_eq!(out["type"], json!("wireguard"));
        assert_eq!(out["mtu"], json!(1376));
        assert_eq!(out["jc"], json!(4));
        assert_eq!(out["s4"], json!(12));
        // Одиночное значение — число, диапазон — строка, как их пишет само ядро.
        assert_eq!(out["h1"], json!(463065432));
        assert_eq!(out["h3"], json!("1345678901-1345679901"));
        assert_eq!(out["i1"], json!("<r 148>"));
        assert_eq!(out["header_protection_key"], json!("8Iu83eHDA3fMKKSGaEsVW9Ycd2lYYzc0MYlk1jJTvE4="));
        assert_eq!(out["content_padding_addition"], json!("17-49"));
        assert_eq!(out["random_trailers"], json!(true));
        assert_eq!(out["disable_cookies"], json!(true));
        // Незаданное не пишется нулём: отсутствие и значит «как у WireGuard».
        assert!(out.get("i2").is_none());
        assert!(out.get("rekey_timeout").is_none());

        let peer = &out["peers"][0];
        assert_eq!(peer["pre_shared_key"], json!("psk"));
        assert_eq!(peer["persistent_keepalive_interval"], json!(25));
        // Ни одного поля AWG на пире — все они живут в корне.
        assert!(peer.get("jc").is_none());
    }

    #[test]
    fn an_amneziawg_keepalive_range_reaches_the_peer_as_a_range() {
        let mut node = awg_node();
        node.awg_mut().keepalive_range = "15-25".into();
        let out = node.to_endpoint("awg", "", None);
        assert_eq!(out["peers"][0]["persistent_keepalive_interval"], json!("15-25"));
    }

    #[test]
    fn a_plain_wireguard_endpoint_never_grows_amneziawg_fields() {
        // Апстримный sing-box отвергает незнакомое поле вместе со всем
        // документом, так что у обычного WireGuard их не бывает ни при каких
        // данных в файле.
        let mut node = awg_node();
        node.protocol = Protocol::Wireguard;
        let out = node.to_endpoint("wg", "", None);
        for key in ["jc", "h1", "i1", "header_protection_key", "random_trailers"] {
            assert!(out.get(key).is_none(), "{key}");
        }
        assert!(!node.needs_awg_core());
    }

    #[test]
    fn masque_always_goes_to_xray_and_has_nothing_to_fall_back_to() {
        let mut node = ServerNode {
            protocol: Protocol::Masque,
            password: "pw".into(),
            ..Default::default()
        };
        node.set_username("ivy@example.test");
        assert!(node.needs_xray());
        assert!(!node.can_fall_back_to_singbox());
        assert!(!node.is_endpoint());
    }

    #[test]
    fn clients_of_one_server_keep_distinct_identities() {
        // Адрес и порт у всех клиентов сервера общие: без ключа или
        // пользователя в отпечатке второй клиент считался бы дубликатом.
        let a = awg_node();
        let mut b = awg_node();
        b.set_private_key("other");
        assert_ne!(a.fingerprint_key(), b.fingerprint_key());

        let mut ivy = ServerNode {
            protocol: Protocol::Masque,
            address: "h".into(),
            password: "same".into(),
            ..Default::default()
        };
        ivy.set_username("ivy");
        let mut joe = ivy.clone();
        joe.set_username("joe");
        assert_ne!(ivy.fingerprint_key(), joe.fingerprint_key());
    }

    #[test]
    fn amneziawg_params_stay_out_of_other_nodes_on_disk() {
        let plain = serde_json::to_value(ServerNode::default()).unwrap();
        assert!(plain.get("awg").is_none());
        let awg = serde_json::to_value(awg_node()).unwrap();
        assert_eq!(awg["awg"]["h3"], json!("1345678901-1345679901"));
        // И обратно: узел переживает сохранение целиком.
        let back: ServerNode = serde_json::from_value(awg).unwrap();
        assert_eq!(back.awg(), awg_node().awg());
    }

    #[test]
    fn an_endpoint_never_goes_to_the_second_engine() {
        // У endpoint нет ни транспорта, ни TLS-слоя, так что ни одна причина
        // уйти в Xray к нему не относится — что бы ни лежало в файле.
        let mut node = ServerNode {
            protocol: Protocol::Wireguard,
            network: Network::Xhttp,
            ..Default::default()
        };
        node.set_encryption("mlkem768x25519plus.native.0rtt.KEY");
        assert!(node.is_endpoint());
        assert!(!node.needs_xray());
    }

    #[test]
    fn compact_server_node_size_and_json_compat() {
        assert!(
            std::mem::size_of::<ServerNode>() <= 336,
            "ServerNode grew to {} bytes",
            std::mem::size_of::<ServerNode>()
        );
        // Legacy flat JSON with empty fields and rawLink deserializes cleanly
        // without allocating `extra` and interns subscription_id + fingerprint.
        let legacy = json!({
            "id": "n1",
            "name": "Frankfurt",
            "protocol": "vless",
            "address": "1.2.3.4",
            "port": 443,
            "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
            "network": "tcp",
            "host": "www.microsoft.com",
            "security": "reality",
            "sni": "www.microsoft.com",
            "fingerprint": "chrome",
            "publicKey": "PUBKEY",
            "shortId": "ab12",
            "flow": "xtls-rprx-vision",
            "spiderX": "/",
            "mtu": 1280,
            "keepalive": 30,
            "subscriptionId": "free",
            "rawLink": "vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.4:443?security=reality#Frankfurt"
        });
        let a: ServerNode = serde_json::from_value(legacy.clone()).unwrap();
        let b: ServerNode = serde_json::from_value(legacy).unwrap();
        assert!(a.extra.is_none(), "standard VLESS Reality with spx=/ should not allocate extra");
        assert_eq!(a.spider_x(), "/");
        assert!(a.host.is_empty(), "TCP node drops redundant sni copy in host");
        assert!(a.raw_link().is_empty(), "standard VLESS drops stored raw_link");
        assert!(matches!(a.fingerprint, Cow::Borrowed("chrome")));
        assert!(matches!(a.flow, Cow::Borrowed("xtls-rprx-vision")));
        assert!(Arc::ptr_eq(
            a.subscription_id.as_ref().unwrap(),
            b.subscription_id.as_ref().unwrap()
        ));
        let compact = serde_json::to_value(&a).unwrap();
        assert!(compact.get("rawLink").is_none());
        assert!(compact.get("mtu").is_none());
        assert!(compact.get("keepalive").is_none());
        assert_eq!(compact["spiderX"], json!("/"));
        assert!(a.share_link().starts_with("vless://"));
    }
}
