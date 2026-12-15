//! Turns the user-facing model (servers + settings + split rules) into a
//! sing-box configuration document.
//!
//! Rule ordering is the whole game here: sing-box takes the first match, so the
//! sequence below encodes the product's precedence promise, from most specific
//! to least:
//!
//! ```text
//! sniff → Xray bypass → DNS hijack → Clash mode override → blocklist
//!   → private IPs → user "always direct" → user "always proxy" → geo bypass
//!   → per-application rules → final
//! ```

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;

use serde_json::{json, Map, Value};

use crate::error::{AppError, Result};
use crate::core::rules::{RU_DIRECT_SUFFIXES, RU_PACKAGES};
use crate::model::ServerNode;
use crate::settings::{Settings, SplitConfig, SplitMode, TunnelMode};

pub const TAG_PROXY: &str = "proxy";
pub const TAG_AUTO: &str = "auto";
pub const TAG_DIRECT: &str = "direct";
/// The WARP layer: a WireGuard endpoint whose own traffic is detoured through
/// [`TAG_PROXY`], so everything routed at it comes out of Cloudflare having
/// crossed the user's server first.
pub const TAG_WARP: &str = "warp-layer";
pub const TAG_DNS_REMOTE: &str = "dns-remote";
pub const TAG_DNS_DIRECT: &str = "dns-direct";
pub const TAG_DNS_FAKE: &str = "dns-fake";
pub const TAG_DNS_BOOTSTRAP: &str = "dns-bootstrap";

pub struct BuildInput<'a> {
    pub nodes: &'a [ServerNode],
    pub active_id: &'a str,
    pub settings: &'a Settings,
    pub split: &'a SplitConfig,
    pub clash_secret: &'a str,
    pub cache_path: &'a Path,
    /// node id → loopback SOCKS port served by the Xray engine. Those nodes
    /// become plain `socks` outbounds here, which keeps the selector, urltest
    /// and latency probes working exactly as for native ones.
    pub xray_ports: &'a HashMap<String, u16>,
    /// Path of the Xray binary we spawn, so its own dials can be routed around
    /// the tunnel. Without it those nodes connect and then carry nothing.
    pub xray_exe: Option<&'a Path>,
    /// Geo rule-sets already cached on disk. A set that is missing is omitted
    /// along with its rules — referencing it would make the core refuse to
    /// start, taking the whole tunnel down over an optional filter.
    pub rule_sets: &'a HashSet<String>,
    pub rule_set_dir: &'a Path,
    /// The node describing the WARP layer, when the user has it switched on and
    /// an account has been registered. It is not part of `nodes`: it never
    /// appears in the selector, it wraps it.
    pub warp_chain: Option<&'a ServerNode>,
    /// In-process libbox has no stdout the app could capture, so the config
    /// points its log output at a file the Rust side tails.
    #[cfg(target_os = "android")]
    pub log_file: &'a Path,
}

#[derive(Debug)]
pub struct BuiltConfig {
    pub json: Value,
    /// `(node id, sing-box outbound tag)` so the UI can drive the Clash API,
    /// which addresses proxies by tag rather than by our internal id.
    pub tags: Vec<(String, String)>,
    /// Теги узлов, которые можно мерить через ядро и между которыми вправе
    /// переключаться балансировщик: состав auto-группы, в порядке списка.
    pub candidates: Vec<String>,
}

/// Outbound tags end up in logs and in the Clash API URL path, so keep them
/// readable but free of characters that would need escaping.
fn sanitize_tag(name: &str, index: usize) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | ' ') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let cleaned = cleaned.trim().trim_matches('-').trim();
    let short: String = cleaned.chars().take(40).collect();
    if short.is_empty() {
        format!("node-{index}")
    } else {
        format!("{index}-{short}")
    }
}

/// Уникальный тег для узла, добавляемого в уже работающий `aura-engine` на лету.
pub fn dynamic_tag(node: &ServerNode) -> String {
    let prefix: String = node
        .id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect();
    let base = sanitize_tag(&node.name, 0);
    let suffix = base.strip_prefix("0-").unwrap_or(&base);
    if prefix.is_empty() {
        format!("dyn-{suffix}")
    } else {
        format!("dyn-{prefix}-{suffix}")
    }
}

/// Expand a DNS address into sing-box's typed server object.
///
/// Accepts a bare IP (`1.1.1.1`), an explicit scheme (`tls://`, `https://`,
/// `quic://`, `h3://`, `udp://`) or the literal `local` for the OS resolver.
fn dns_server(tag: &str, address: &str, detour: Option<&str>) -> (Value, bool) {
    let raw = address.trim();
    let mut server = Map::new();
    server.insert("tag".into(), json!(tag));

    let (scheme, rest) = match raw.split_once("://") {
        Some((s, r)) => (s.to_lowercase(), r.to_string()),
        None => (String::new(), raw.to_string()),
    };

    if raw.eq_ignore_ascii_case("local") || scheme == "local" {
        server.insert("type".into(), json!("local"));
        return (Value::Object(server), false);
    }

    // For DoH/DoH3 the remainder is `host[:port]/path`.
    let (hostport, path) = match rest.split_once('/') {
        Some((h, p)) => (h.to_string(), format!("/{p}")),
        None => (rest.clone(), String::new()),
    };

    let (host, port) = match hostport.rsplit_once(':') {
        // Guard against bare IPv6 literals being split on their own colons.
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !h.contains(':') => {
            (h.to_string(), p.parse::<u16>().ok())
        }
        _ => (hostport.clone(), None),
    };

    let kind = match scheme.as_str() {
        "tls" => "tls",
        "https" => "https",
        "quic" => "quic",
        "h3" => "h3",
        _ => "udp",
    };
    server.insert("type".into(), json!(kind));
    server.insert("server".into(), json!(host));
    if let Some(p) = port {
        server.insert("server_port".into(), json!(p));
    }
    if matches!(kind, "https" | "h3") && !path.is_empty() {
        server.insert("path".into(), json!(path));
    }
    if let Some(d) = detour {
        server.insert("detour".into(), json!(d));
    }

    // A hostname-based resolver has to be bootstrapped by something else.
    let needs_bootstrap = host.parse::<IpAddr>().is_err();
    (Value::Object(server), needs_bootstrap)
}

/// Emit one rule per matcher kind: within a single sing-box rule the fields are
/// ANDed, so name-matches and path-matches must live in separate rules to be ORed.
#[cfg(not(target_os = "android"))]
fn app_rules(split: &SplitConfig, extra: &[(&str, Value)]) -> Vec<Value> {
    let mut out = Vec::new();
    let names = split.active_names();
    let paths = split.active_paths();

    for (field, values) in [("process_name", names), ("process_path", paths)] {
        if values.is_empty() {
            continue;
        }
        let mut rule = Map::new();
        rule.insert(field.into(), json!(values));
        for (k, v) in extra {
            rule.insert((*k).into(), v.clone());
        }
        out.push(Value::Object(rule));
    }
    out
}

/// Keep the second engine's own connections out of the tunnel.
///
/// `auto_detect_interface` is what stops sing-box from dialling through its own
/// TUN, but it only covers sing-box: Xray is a separate process, and its packets
/// are captured like any other application's. They then fall through to
/// `final: proxy`, reach the selector, and arrive back at the very loopback SOCKS
/// listener they came from — Xray dialling itself, forever.
///
/// The failure is silent by construction: connecting to a local listener always
/// succeeds, so the core reports a healthy tunnel and the interface says
/// «Подключено» while not a byte reaches the server.
///
/// Two rules rather than one: fields inside a sing-box rule are ANDed, so the
/// path match and the name match have to be separate to be ORed.
fn engine_bypass_rules(exe: &Path, extra: &[(&str, Value)]) -> Vec<Value> {
    let path = exe.to_string_lossy().to_string();
    let name = exe
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();

    [("process_path", path), ("process_name", name)]
        .into_iter()
        .filter(|(_, value)| !value.is_empty())
        .map(|(field, value)| {
            let mut rule = Map::new();
            rule.insert(field.into(), json!([value]));
            for (k, v) in extra {
                rule.insert((*k).into(), v.clone());
            }
            Value::Object(rule)
        })
        .collect()
}

/// Is the node's address the server itself, or a decoy in front of it?
///
/// CDN nodes — most of the free pool — put a popular site or a shared
/// Cloudflare IP in the address (`chatgpt.com`, `gcore.com`, `104.16.x.x`) and
/// name their real server in SNI/Host. Xray's connection then carries that
/// other name, so a "node address goes direct" rule never catches it — it only
/// catches the user's own visits to chatgpt.com, which reach the site with the
/// user's real IP. REALITY is the opposite case: the SNI is borrowed and the
/// address is the server.
fn address_is_the_server(node: &ServerNode) -> bool {
    if node.security == crate::model::Security::Reality {
        return true;
    }
    [&node.sni, &node.host]
        .into_iter()
        .filter(|name| !name.is_empty())
        .all(|name| name.eq_ignore_ascii_case(&node.address))
}

/// Local, never remote: the file is already on disk by the time we get here.
/// Какие пакеты Android отдать VpnService: `include_package` или
/// `exclude_package`, вместе их VpnService.Builder не принимает. Российские
/// приложения добавляются к исключениям; в режиме «только выбранные» их и так
/// нет в туннеле, если пользователь не выбрал их сам.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn tun_packages(split: &SplitConfig) -> Option<(&'static str, Vec<String>)> {
    let chosen = if split.has_active_apps() { split.active_paths() } else { Vec::new() };
    match split.mode {
        SplitMode::Include if !chosen.is_empty() => Some(("include_package", chosen)),
        mode => {
            let mut excluded = if mode == SplitMode::Exclude { chosen } else { Vec::new() };
            if split.ru_apps_direct {
                for package in RU_PACKAGES {
                    if !excluded.iter().any(|p| p == package) {
                        excluded.push(package.to_string());
                    }
                }
            }
            (!excluded.is_empty()).then_some(("exclude_package", excluded))
        }
    }
}

fn rule_set(tag: &str, dir: &Path) -> Value {
    json!({
        "type": "local",
        "tag": tag,
        "format": "binary",
        "path": crate::core::ruleset::path_for(dir, tag).to_string_lossy()
    })
}

/// Частные и локальные подсети, исключаемые из маршрутов TUN:
/// шлюз роутера, LAN, DHCP/mDNS остаются напрямую на Wi-Fi/Ethernet.
/// 172.19.0.0/16 намеренно не исключена — там живёт сам TUN (`172.19.0.1/30` и DNS `172.19.0.2`).
const LAN_EXCLUDE_V4: [&str; 10] = [
    "10.0.0.0/8",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "172.16.0.0/15",
    "172.18.0.0/16",
    "172.20.0.0/14",
    "172.24.0.0/13",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
];

const LAN_EXCLUDE_V6: [&str; 2] = ["fe80::/10", "ff00::/8"];

pub fn build(input: &BuildInput) -> Result<BuiltConfig> {
    build_for(input, false)
}

struct Layout<'a> {
    built: BuiltConfig,
    nodes: Vec<&'a ServerNode>,
    groups: Vec<Value>,
}

impl Layout<'_> {
    fn servers<'a>(&'a self, input: &'a BuildInput, aura_native: bool) -> impl Iterator<Item = Value> + 'a {
        self.nodes.iter().zip(&self.built.tags).filter_map(move |(node, (_, tag))| {
            if node.is_endpoint() {
                return None;
            }
            Some(match input.xray_ports.get(&node.id) {
                Some(port) if !aura_native => json!({
                    "type": "socks",
                    "tag": tag,
                    "server": "127.0.0.1",
                    "server_port": port,
                    "version": "5"
                }),
                _ => node.to_outbound_for(tag, TAG_DNS_DIRECT, aura_native),
            })
        })
    }
}

pub fn build_for(input: &BuildInput, aura_native: bool) -> Result<BuiltConfig> {
    let layout = layout(input, aura_native)?;
    let mut outbounds = Vec::with_capacity(layout.nodes.len() + layout.groups.len());
    outbounds.extend(layout.servers(input, aura_native));
    outbounds.extend(layout.groups);
    let mut built = layout.built;
    built.json["outbounds"] = Value::Array(outbounds);
    Ok(built)
}

/// Встроенному ядру не нужно редактировать документ после сборки. Пишем
/// сервер за сервером: у большой подписки деревья JSON дороже самих узлов.
pub fn write_aura(input: &BuildInput, path: &Path) -> Result<(Vec<(String, String)>, Vec<String>)> {
    use serde::ser::SerializeSeq;
    use serde::{Serialize, Serializer};
    use std::io::{BufWriter, Write};

    #[derive(Serialize)]
    struct Document<'a> {
        #[serde(flatten)]
        base: &'a Value,
        outbounds: Outbounds<'a>,
    }
    struct Outbounds<'a>(&'a Layout<'a>, &'a BuildInput<'a>);
    impl Serialize for Outbounds<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut seq = serializer.serialize_seq(None)?;
            for server in self.0.servers(self.1, true) {
                seq.serialize_element(&server)?;
            }
            for group in &self.0.groups {
                seq.serialize_element(group)?;
            }
            seq.end()
        }
    }

    let layout = layout(input, true)?;
    let doc = Document { base: &layout.built.json, outbounds: Outbounds(&layout, input) };
    let mut writer = BufWriter::new(std::fs::File::create(path)?);
    serde_json::to_writer(&mut writer, &doc)?;
    writer.flush()?;
    Ok((layout.built.tags, layout.built.candidates))
}

/// Общая часть документа и список узлов в порядке их тегов. Сами исходящие
/// добавляются при записи на диск либо при сборке полного JSON для просмотра.
fn layout<'a>(input: &BuildInput<'a>, aura_native: bool) -> Result<Layout<'a>> {
    let BuildInput {
        nodes,
        active_id,
        settings,
        split,
        clash_secret,
        cache_path,
        xray_ports,
        xray_exe,
        rule_sets,
        rule_set_dir,
        warp_chain,
        #[cfg(target_os = "android")]
        log_file,
    } = input;

    // Android has exactly one tunnel: the VpnService TUN device. The persisted
    // preference may still say "system proxy" if the store travelled over from
    // a desktop install.
    #[cfg(target_os = "android")]
    let tunnel_mode = TunnelMode::Tun;
    #[cfg(not(target_os = "android"))]
    let tunnel_mode = settings.tunnel_mode;

    // Only worth emitting when the second engine is actually dialling something.
    let xray_bypass = match (aura_native || xray_ports.is_empty(), *xray_exe) {
        (false, Some(exe)) => Some(exe),
        _ => None,
    };

    // The addresses the second engine dials, excluded by destination as well.
    // Process attribution alone is not enough: it races an engine switchover
    // (the old core keeps routing while the new one comes up), and the lookup
    // for a node's hostname is made by the system resolver, not by Xray, so no
    // process rule can ever claim it.
    //
    // The resolver gets every hostname. The route only gets addresses that are
    // the server itself: a CDN node's address is a decoy (see
    // `address_is_the_server`), and steering it direct would carry the user's
    // own visits to that site or shared IP around the tunnel.
    let mut xray_server_ips: Vec<String> = Vec::new();
    let mut xray_server_domains: Vec<String> = Vec::new();
    let mut xray_route_domains: Vec<String> = Vec::new();
    let push = |list: &mut Vec<String>, value: String| {
        if !list.contains(&value) {
            list.push(value);
        }
    };
    for node in nodes.iter().filter(|n| xray_ports.contains_key(&n.id)) {
        let own = address_is_the_server(node);
        match node.address.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) if own => push(&mut xray_server_ips, format!("{ip}/32")),
            Ok(IpAddr::V6(ip)) if own => push(&mut xray_server_ips, format!("{ip}/128")),
            Ok(_) => {}
            Err(_) => {
                push(&mut xray_server_domains, node.address.clone());
                if own {
                    push(&mut xray_route_domains, node.address.clone());
                }
            }
        }
    }

    // A toggle whose data never arrived must not be silently half-applied.
    let has_set = |tag: &str| rule_sets.contains(tag);
    let block_ads = split.block_ads && has_set("geosite-ads");
    let bypass_ru = split.bypass_ru && has_set("geosite-ru") && has_set("geoip-ru");
    let bypass_cn = split.bypass_cn && has_set("geosite-cn") && has_set("geoip-cn");

    if nodes.is_empty() {
        return Err(AppError::msg("не добавлено ни одного сервера"));
    }

    // MASQUE has no sing-box form at all: without the Xray engine (Android has
    // none) the node is left out, not rendered into a type the core would
    // refuse along with the whole document. В aura-engine MASQUE встроен нативно.
    let runnable: Vec<&ServerNode> = nodes
        .iter()
        .filter(|n| {
            n.protocol != crate::model::Protocol::Masque
                || aura_native
                || xray_ports.contains_key(&n.id)
        })
        .collect();
    if runnable.is_empty() {
        return Err(AppError::msg(
            "ни один из серверов не может работать здесь: MASQUE требует движка Xray",
        ));
    }

    // ---------------------------------------------------------------- outbounds
    // The layer wraps whatever the selector points at, so a WARP node left
    // *inside* the selector would open a second live session of the same
    // Cloudflare account — and Cloudflare keeps exactly one per key, the two
    // knocking each other out. With the layer on, such nodes step aside. If
    // nothing else is left there is nothing to wrap: the layer stands down and
    // the nodes stay, which beats a tunnel with no servers in it. AmneziaWG is
    // an endpoint too, but its own server's, not Cloudflare's: it stays.
    let selectable: Vec<&ServerNode> = runnable
        .iter()
        .copied()
        .filter(|n| n.protocol != crate::model::Protocol::Wireguard)
        .collect();
    let warp_chain = warp_chain.filter(|_| !selectable.is_empty());
    let nodes: Vec<&ServerNode> = match warp_chain {
        Some(_) => selectable,
        None => runnable,
    };

    let mut outbounds: Vec<Value> = Vec::new();
    let mut endpoints: Vec<Value> = Vec::new();
    let mut tags = Vec::with_capacity(nodes.len());

    for (index, node) in nodes.iter().enumerate() {
        let tag = sanitize_tag(&node.name, index);
        // WireGuard is an endpoint rather than an outbound since sing-box 1.13,
        // but it is addressed by tag exactly the same everywhere else — the
        // selector, the Clash API and the latency probes cannot tell.
        if node.is_endpoint() {
            endpoints.push(node.to_endpoint(&tag, TAG_DNS_DIRECT, None));
        }
        tags.push((node.id.clone(), tag));
    }

    let node_tags: Vec<String> = tags.iter().map(|(_, t)| t.clone()).collect();

    // vmess+ws в авто-группу не включаются: в sing-box (вплоть до 1.14-rc)
    // неудачный дозвон до такого узла роняет весь процесс — паника typed-nil
    // в v2raywebsocket.Close (transport/v2raywebsocket/conn.go:49, приходит
    // из protocol/vmess/outbound.go:173). urltest — это принудительные
    // дозвоны до всех узлов на старте и каждые три минуты, включая мёртвые
    // из публичных подписок: с ними ядро жило секунды. Вручную такой узел
    // выбрать по-прежнему можно — разовый сбой ловит автоперезапуск, — а
    // узел, унесённый в Xray, безопасен и остаётся в группе: sing-box дозванивается
    // лишь до его loopback-порта.
    let auto_members: Vec<String> = nodes
        .iter()
        .zip(&node_tags)
        .filter(|(node, _)| {
            let ws_vmess = node.protocol == crate::model::Protocol::Vmess
                && node.network == crate::model::Network::Ws;
            // Узлы WARP держатся вне группы по своей причине: urltest — это
            // дозвоны до всех её участников каждые три минуты, а Cloudflare на
            // один ключ держит одну живую сессию, и такие дозвоны выбивают
            // рабочий туннель. AmneziaWG — свой сервер, а не Cloudflare: его мерить можно.
            let warp = node.protocol == crate::model::Protocol::Wireguard;
            (!ws_vmess || xray_ports.contains_key(&node.id)) && !warp
        })
        .map(|(_, tag)| tag.clone())
        .collect();
    // Список из одних vmess+ws оставляем как есть: пустую группу sing-box
    // отвергает, а без авто-группы не собирается селектор.
    let auto_members = if auto_members.is_empty() { node_tags.clone() } else { auto_members };

    // Группа остаётся ради панелей Clash и стартового обхода, но трафик через
    // неё не водят: узел выбирает балансировщик приложения (core/balancer.rs),
    // а селектор всегда указывает на конкретный узел.
    outbounds.push(json!({
        "type": "urltest",
        "tag": TAG_AUTO,
        "outbounds": auto_members,
        "url": settings.latency_url,
        "interval": "3m",
        "tolerance": 50,
        "idle_timeout": "30m"
    }));

    let active_tag = tags
        .iter()
        .find(|(id, _)| id == active_id)
        .map(|(_, t)| t.clone())
        .unwrap_or_else(|| node_tags[0].clone());

    let mut selector_members = vec![TAG_AUTO.to_string()];
    selector_members.extend(node_tags);

    outbounds.push(json!({
        "type": "selector",
        "tag": TAG_PROXY,
        "outbounds": selector_members,
        "default": active_tag,
        // Переключение селектора живых соединений не рвёт — так балансировщик
        // меняет узел незаметно. Ручная смена сервера закрывает соединения
        // через прокси сама, точечно (ClashApi::close_via): иначе они доживали
        // бы на прежнем узле.
        "interrupt_exist_connections": false
    }));
    outbounds.push(json!({ "type": "direct", "tag": TAG_DIRECT }));

    // The one place the layer is wired in. Everything downstream — routing
    // rules, the final outbound, the remote resolver — is pointed at
    // `proxy_tag` instead of the selector, so switching the layer on moves the
    // whole table one hop outward and leaves the selector itself untouched.
    // That is what keeps the balancer working: it goes on picking servers
    // inside the selector, and the layer stays wrapped around whatever it picks.
    let proxy_tag = match warp_chain {
        Some(node) => {
            endpoints.push(node.to_endpoint(TAG_WARP, TAG_DNS_DIRECT, Some(TAG_PROXY)));
            TAG_WARP
        }
        None => TAG_PROXY,
    };

    // --------------------------------------------------------------------- dns
    let mut dns_servers: Vec<Value> = Vec::new();

    // No `detour` on the direct resolver: in sing-box an absent detour already
    // means "dial directly", and naming the plain `direct` outbound explicitly
    // is rejected at start-up with "detour to an empty direct outbound makes no
    // sense". `sing-box check` does not catch it — only running the core does.
    let (direct_server, direct_needs_bootstrap) =
        dns_server(TAG_DNS_DIRECT, &settings.dns_direct, None);
    let (remote_server, _) = dns_server(TAG_DNS_REMOTE, &settings.dns_remote, Some(proxy_tag));

    if direct_needs_bootstrap {
        dns_servers.push(json!({ "type": "local", "tag": TAG_DNS_BOOTSTRAP }));
    }

    let mut direct_server = direct_server;
    if direct_needs_bootstrap {
        direct_server["domain_resolver"] = json!(TAG_DNS_BOOTSTRAP);
    }
    dns_servers.push(direct_server);

    // The remote resolver lives behind the proxy, so its own hostname (if any)
    // must be resolved by the direct one first.
    let mut remote_server = remote_server;
    remote_server["domain_resolver"] = json!(TAG_DNS_DIRECT);
    dns_servers.push(remote_server);

    if settings.fake_ip {
        dns_servers.push(json!({
            "type": "fakeip",
            "tag": TAG_DNS_FAKE,
            "inet4_range": "198.18.0.0/15",
            "inet6_range": "fc00::/18"
        }));
    }

    let mut dns_rules: Vec<Value> = Vec::new();

    // First, and ahead of the blocklists: the hand-off leaks through DNS exactly
    // as it does through routing. A hijacked lookup for the node's own hostname
    // would be sent to the remote resolver, which sits behind the proxy — behind
    // Xray itself — and the name would never resolve.
    if let Some(exe) = xray_bypass {
        dns_rules.extend(engine_bypass_rules(exe, &[("server", json!(TAG_DNS_DIRECT))]));
    }
    // The hostname of an Xray-backed node is resolved by svchost on the
    // engine's behalf; sending that lookup to the proxied resolver would ask
    // the node to bootstrap through itself.
    if !xray_server_domains.is_empty() {
        dns_rules.push(json!({
            "domain": xray_server_domains,
            "server": TAG_DNS_DIRECT
        }));
    }

    if !split.block_domains.is_empty() {
        dns_rules.push(json!({
            "domain_suffix": split.block_domains,
            "action": "reject"
        }));
    }
    if block_ads {
        dns_rules.push(json!({ "rule_set": ["geosite-ads"], "action": "reject" }));
    }
    if !split.direct_domains.is_empty() {
        dns_rules.push(json!({
            "domain_suffix": split.direct_domains,
            "server": TAG_DNS_DIRECT
        }));
    }
    if !split.proxy_domains.is_empty() {
        dns_rules.push(json!({
            "domain_suffix": split.proxy_domains,
            "server": TAG_DNS_REMOTE
        }));
    }

    // Встроенный список работает и без скачанных наборов: см. RU_DIRECT_SUFFIXES.
    if split.bypass_ru {
        dns_rules.push(json!({
            "domain_suffix": RU_DIRECT_SUFFIXES,
            "server": TAG_DNS_DIRECT
        }));
    }
    let mut geo_direct_sites: Vec<&str> = Vec::new();
    if bypass_ru {
        geo_direct_sites.push("geosite-ru");
    }
    if bypass_cn {
        geo_direct_sites.push("geosite-cn");
    }
    if !geo_direct_sites.is_empty() {
        dns_rules.push(json!({
            "rule_set": geo_direct_sites,
            "server": TAG_DNS_DIRECT
        }));
    }

    // Per-application DNS steering. Skipping this is exactly how split tunnelling
    // leaks: the traffic would take the right path but the lookup would not.
    let fake_ip_usable = settings.fake_ip;
    // On Android the TUN device itself keeps excluded apps out, DNS included —
    // whatever still reaches us follows the default path.
    #[cfg(target_os = "android")]
    let dns_final = {
        if fake_ip_usable {
            dns_rules.push(json!({
                "query_type": ["A", "AAAA"],
                "server": TAG_DNS_FAKE
            }));
        }
        TAG_DNS_REMOTE
    };
    #[cfg(not(target_os = "android"))]
    let dns_final = match split.mode {
        SplitMode::Include if split.has_active_apps() => {
            if fake_ip_usable {
                dns_rules.extend(app_rules(
                    split,
                    &[
                        ("query_type", json!(["A", "AAAA"])),
                        ("server", json!(TAG_DNS_FAKE)),
                    ],
                ));
            }
            dns_rules.extend(app_rules(split, &[("server", json!(TAG_DNS_REMOTE))]));
            TAG_DNS_DIRECT
        }
        SplitMode::Exclude if split.has_active_apps() => {
            dns_rules.extend(app_rules(split, &[("server", json!(TAG_DNS_DIRECT))]));
            if fake_ip_usable {
                dns_rules.push(json!({
                    "query_type": ["A", "AAAA"],
                    "server": TAG_DNS_FAKE
                }));
            }
            TAG_DNS_REMOTE
        }
        _ => {
            if fake_ip_usable {
                dns_rules.push(json!({
                    "query_type": ["A", "AAAA"],
                    "server": TAG_DNS_FAKE
                }));
            }
            TAG_DNS_REMOTE
        }
    };

    let strategy = if settings.ipv6 {
        settings.dns_strategy.clone()
    } else {
        // Handing out AAAA records the tunnel will not carry produces long
        // connection stalls while clients wait for IPv6 to time out.
        "ipv4_only".to_string()
    };

    let mut dns = Map::new();
    dns.insert("servers".into(), Value::Array(dns_servers));
    if !dns_rules.is_empty() {
        dns.insert("rules".into(), Value::Array(dns_rules));
    }
    dns.insert("final".into(), json!(dns_final));
    dns.insert("strategy".into(), json!(strategy));
    dns.insert("independent_cache".into(), json!(true));

    // ---------------------------------------------------------------- inbounds
    let mut inbounds: Vec<Value> = Vec::new();

    if tunnel_mode == TunnelMode::Tun {
        let mut address = vec!["172.19.0.1/30".to_string()];
        if settings.ipv6 {
            address.push("fdfe:dcba:9876::1/126".to_string());
        }
        #[allow(unused_mut)]
        let mut tun = json!({
            "type": "tun",
            "tag": "tun-in",
            "address": address,
            "mtu": settings.tun_mtu,
            "auto_route": true,
            "strict_route": settings.strict_route,
            "stack": settings.tun_stack.as_str()
        });
        if split.bypass_private {
            let mut exclude: Vec<&str> = LAN_EXCLUDE_V4.to_vec();
            if settings.ipv6 {
                exclude.extend_from_slice(&LAN_EXCLUDE_V6);
            }
            tun["route_exclude_address"] = json!(exclude);
        }
        // Per-app split tunnelling happens at the TUN device itself: libbox
        // passes these lists to VpnService.Builder, so excluded apps never
        // enter the tunnel at all. `AppRule.path` carries the package name.
        #[cfg(target_os = "android")]
        {
            if let Some((key, packages)) = tun_packages(split) {
                tun[key] = json!(packages);
            }
        }
        inbounds.push(tun);
    }

    inbounds.push(json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": if settings.allow_lan { "0.0.0.0" } else { "127.0.0.1" },
        "listen_port": settings.mixed_port
    }));

    // ------------------------------------------------------------------- route
    let mut rules: Vec<Value> = Vec::new();
    let mut used_rule_sets: Vec<Value> = Vec::new();

    // Sniffing recovers the hostname from the packet stream; without it, domain
    // rules can never match traffic arriving through TUN.
    rules.push(json!({ "action": "sniff" }));

    // Before the DNS hijack, and before the Clash mode override could force
    // everything through the proxy: nothing the second engine sends may be
    // allowed to re-enter the tunnel.
    if let Some(exe) = xray_bypass {
        rules.extend(engine_bypass_rules(exe, &[("outbound", json!(TAG_DIRECT))]));
    }
    // Belt to the process rules' braces: even when attribution fails, a
    // connection towards an Xray node's own server must never re-enter the
    // tunnel. Matching plain IPs needs no resolve step — the engine dials
    // literal addresses.
    if !xray_server_ips.is_empty() {
        rules.push(json!({ "ip_cidr": xray_server_ips, "outbound": TAG_DIRECT }));
    }
    if !xray_route_domains.is_empty() {
        rules.push(json!({ "domain": xray_route_domains, "outbound": TAG_DIRECT }));
    }

    if tunnel_mode == TunnelMode::Tun {
        rules.push(json!({ "protocol": "dns", "action": "hijack-dns" }));
    }

    // Blocking is not a routing choice: it holds in Global mode too, which
    // otherwise sends everything below it straight to the proxy. After the
    // hijack, though — a lookup for a blocked name must get a DNS answer
    // (the reject rule in the DNS section), not a silently dropped packet.
    if !split.block_domains.is_empty() {
        rules.push(json!({ "domain_suffix": split.block_domains, "action": "reject" }));
    }
    if block_ads {
        rules.push(json!({ "rule_set": ["geosite-ads"], "action": "reject" }));
        used_rule_sets.push(rule_set("geosite-ads", rule_set_dir));
    }

    // The Clash-API mode switch, applied without restarting the core. The app's
    // own switch only offers Global (Direct is what disconnecting already does),
    // but the mode belongs to the API, and a Clash dashboard pointed at it can
    // still ask for either.
    rules.push(json!({ "clash_mode": "Direct", "outbound": TAG_DIRECT }));
    rules.push(json!({ "clash_mode": "Global", "outbound": proxy_tag }));

    if split.bypass_private {
        rules.push(json!({ "ip_is_private": true, "outbound": TAG_DIRECT }));
    }

    if !split.direct_domains.is_empty() {
        rules.push(json!({ "domain_suffix": split.direct_domains, "outbound": TAG_DIRECT }));
    }
    if !split.proxy_domains.is_empty() {
        rules.push(json!({ "domain_suffix": split.proxy_domains, "outbound": proxy_tag }));
    }

    if split.bypass_ru {
        rules.push(json!({ "domain_suffix": RU_DIRECT_SUFFIXES, "outbound": TAG_DIRECT }));
    }
    if bypass_ru {
        rules.push(json!({ "rule_set": ["geosite-ru"], "outbound": TAG_DIRECT }));
        used_rule_sets.push(rule_set("geosite-ru", rule_set_dir));
    }
    if bypass_cn {
        rules.push(json!({ "rule_set": ["geosite-cn"], "outbound": TAG_DIRECT }));
        used_rule_sets.push(rule_set("geosite-cn", rule_set_dir));
    }

    // Everything below matches on IP, which only exists once the destination has
    // been resolved. Insert the resolve step lazily so domain-routed traffic can
    // still reach the proxy as a hostname.
    let ip_rules_present =
        !split.direct_ips.is_empty() || !split.proxy_ips.is_empty() || bypass_ru || bypass_cn;
    if ip_rules_present {
        rules.push(json!({ "action": "resolve", "strategy": strategy }));
    }

    if !split.direct_ips.is_empty() {
        rules.push(json!({ "ip_cidr": split.direct_ips, "outbound": TAG_DIRECT }));
    }
    if !split.proxy_ips.is_empty() {
        rules.push(json!({ "ip_cidr": split.proxy_ips, "outbound": proxy_tag }));
    }
    if bypass_ru {
        rules.push(json!({ "rule_set": ["geoip-ru"], "outbound": TAG_DIRECT }));
        used_rule_sets.push(rule_set("geoip-ru", rule_set_dir));
    }
    if bypass_cn {
        rules.push(json!({ "rule_set": ["geoip-cn"], "outbound": TAG_DIRECT }));
        used_rule_sets.push(rule_set("geoip-cn", rule_set_dir));
    }

    // On Android app selection is enforced by the TUN device itself (see the
    // include/exclude packages above): whatever still enters the tunnel goes
    // to the proxy, so process-attribution rules are neither possible nor needed.
    #[cfg(target_os = "android")]
    let route_final = proxy_tag;
    #[cfg(not(target_os = "android"))]
    let route_final = match split.mode {
        SplitMode::Include if split.has_active_apps() => {
            rules.extend(app_rules(split, &[("outbound", json!(proxy_tag))]));
            TAG_DIRECT
        }
        SplitMode::Exclude if split.has_active_apps() => {
            rules.extend(app_rules(split, &[("outbound", json!(TAG_DIRECT))]));
            proxy_tag
        }
        _ => proxy_tag,
    };

    let mut route = Map::new();
    route.insert("rules".into(), Value::Array(rules));
    if !used_rule_sets.is_empty() {
        route.insert("rule_set".into(), Value::Array(used_rule_sets));
    }
    route.insert("final".into(), json!(route_final));
    route.insert("auto_detect_interface".into(), json!(true));
    #[cfg(not(target_os = "android"))]
    route.insert("find_process".into(), json!(true));
    route.insert("default_domain_resolver".into(), json!(TAG_DNS_DIRECT));

    // ------------------------------------------------------------------ assemble
    // Desktop: no `output` key on purpose — logs stay on stdout so the
    // supervisor can stream them into the UI live. Android: libbox runs
    // in-process, so the file named here is the only place lines can go.
    #[cfg(not(target_os = "android"))]
    let log_section = json!({ "level": settings.log_level, "timestamp": true });
    #[cfg(target_os = "android")]
    let log_section = json!({
        "level": settings.log_level,
        "timestamp": true,
        "output": log_file.to_string_lossy()
    });

    let mut config = json!({
        "log": log_section,
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{}", settings.clash_port),
                "secret": clash_secret,
                "default_mode": "Rule"
            },
            "cache_file": {
                "enabled": true,
                "path": cache_path.to_string_lossy(),
                "store_fakeip": settings.fake_ip
            }
        }
    });
    // json! сериализует выражения повторно. Деревья уже готовы, переносим их
    // целиком, чтобы на старте не удваивать конфиг из тысяч исходящих.
    config["dns"] = Value::Object(dns);
    config["inbounds"] = Value::Array(inbounds);
    config["route"] = Value::Object(route);

    // Omitted rather than left empty: an installation without WireGuard should
    // produce the document it produced before this key existed.
    if !endpoints.is_empty() {
        config["endpoints"] = Value::Array(endpoints);
    }

    Ok(Layout {
        built: BuiltConfig { json: config, tags, candidates: auto_members },
        nodes,
        groups: outbounds,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Protocol, Security};

    /// Откат с Aura на sing-box (api.rs) опирается на то, что проверка движка
    /// называет узлы, которые он не везёт. Обычный VLESS среди них быть не должен.
    #[test]
    fn aura_names_the_nodes_it_cannot_carry() {
        let tls = |name: &str, id: &str| ServerNode { security: Security::Tls, public_key: String::new(), ..node(name, id) };
        let plain = tls("Plain", "p");
        let mut grpc = ServerNode { network: crate::model::Network::Grpc, ..tls("Grpc", "g") };
        grpc.set_service_name("svc");
        let tuic = ServerNode { protocol: Protocol::Tuic, password: "pw".into(), ..tls("Tuic", "t") };
        let mut wg = ServerNode {
            protocol: Protocol::Wireguard,
            ..tls("Wg", "w")
        };
        wg.set_private_key("cGtleXBrZXlwa2V5cGtleXBrZXlwa2V5cGtleXBrZXk=");
        wg.set_peer_public_key("cGVlcnBlZXJwZWVycGVlcnBlZXJwZWVycGVlcnBlZXI=");
        wg.set_local_v4("172.16.0.2");
        let http = ServerNode { network: crate::model::Network::Http, path: "/test".into(), ..tls("Http", "h") };
        let cfg = build_for_nodes(vec![plain, grpc, tuic, wg, http], HashMap::new());
        let path = std::env::temp_dir().join(format!("aura-check-{}.json", std::process::id()));
        std::fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
        let skipped = aura_engine::check(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        let tags: Vec<&str> = skipped.iter().map(|(tag, _)| tag.as_str()).collect();
        for expected in ["3-Wg"] {
            assert!(tags.contains(&expected), "{expected}: {tags:?}");
        }
        for supported in ["0-Plain", "1-Grpc", "2-Tuic", "4-Http"] {
            assert!(cfg["outbounds"].as_array().unwrap().iter().any(|o| o["tag"] == supported));
            assert!(!tags.contains(&supported), "{tags:?}");
        }
    }

    #[test]
    fn russian_sites_go_direct_even_without_geo_sets() {
        // Наборы не скачаны (GitHub недоступен), а защита от утечки обязана работать.
        let split = SplitConfig { bypass_ru: true, ..SplitConfig::default() };
        let cfg = build_full(Settings::default(), split, HashMap::new(), HashSet::new());
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let builtin = rules
            .iter()
            .find(|r| r["domain_suffix"].as_array().is_some_and(|d| d.contains(&json!("ru"))))
            .expect("встроенное правило для РФ");
        assert_eq!(builtin["outbound"], json!(TAG_DIRECT));
        assert!(builtin["domain_suffix"].as_array().unwrap().contains(&json!("vk.com")));
        let dns = cfg["dns"]["rules"].as_array().unwrap();
        assert!(dns.iter().any(|r| r["domain_suffix"].as_array().is_some_and(|d| d.contains(&json!("yandex.net")))
            && r["server"] == json!(TAG_DNS_DIRECT)));

        let off = build_with(Settings::default(), SplitConfig { bypass_ru: false, ..SplitConfig::default() });
        let rules = off["route"]["rules"].as_array().unwrap();
        assert!(!rules.iter().any(|r| r["domain_suffix"].as_array().is_some_and(|d| d.contains(&json!("ru")))));
    }

    #[test]
    fn russian_apps_leave_the_tunnel_on_android() {
        let app = |path: &str| AppRule { id: path.into(), name: path.into(), path: path.into(), enabled: true };
        // Без выбора приложений — исключаются только российские.
        let (key, list) = tun_packages(&SplitConfig::default()).unwrap();
        assert_eq!(key, "exclude_package");
        assert!(list.contains(&"ru.ozon.app.android".to_string()));
        // Исключения пользователя сохраняются и не дублируются.
        let split = SplitConfig {
            mode: SplitMode::Exclude,
            apps: vec![app("org.telegram.messenger"), app("com.vkontakte.android")],
            ..SplitConfig::default()
        };
        let (key, list) = tun_packages(&split).unwrap();
        assert_eq!(key, "exclude_package");
        assert!(list.contains(&"org.telegram.messenger".to_string()));
        assert_eq!(list.iter().filter(|p| *p == "com.vkontakte.android").count(), 1);
        // «Только выбранные» не трогаем: там российских приложений нет без выбора.
        let split = SplitConfig { mode: SplitMode::Include, apps: vec![app("org.telegram.messenger")], ..SplitConfig::default() };
        assert_eq!(tun_packages(&split), Some(("include_package", vec!["org.telegram.messenger".to_string()])));
        // Защита выключена и приложений нет — списков нет вовсе.
        let split = SplitConfig { ru_apps_direct: false, ..SplitConfig::default() };
        assert_eq!(tun_packages(&split), None);
    }
    use crate::settings::AppRule;
    use std::path::PathBuf;

    fn node(name: &str, id: &str) -> ServerNode {
        ServerNode {
            id: id.into(),
            name: name.into(),
            protocol: Protocol::Vless,
            address: "example.com".into(),
            port: 443,
            uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
            security: Security::Reality,
            public_key: "pbk".into(),
            ..Default::default()
        }
    }

    /// Every geo set cached and usable — the ordinary case.
    fn all_sets() -> HashSet<String> {
        ["geosite-ads", "geosite-ru", "geosite-cn", "geoip-ru", "geoip-cn"]
            .into_iter()
            .map(String::from)
            .collect()
    }

    fn build_with(settings: Settings, split: SplitConfig) -> Value {
        build_full(settings, split, HashMap::new(), all_sets())
    }

    // A realistic absolute path for the host OS: `file_name()` only splits on
    // the platform's own separator, so a Windows path is one opaque component
    // on Unix and the derived `process_name` rule would never match.
    #[cfg(windows)]
    const XRAY_EXE: &str = r"C:\app\xray.exe";
    #[cfg(not(windows))]
    const XRAY_EXE: &str = "/app/xray.exe";

    fn build_with_xray(
        settings: Settings,
        split: SplitConfig,
        xray_ports: HashMap<String, u16>,
    ) -> Value {
        build_full(settings, split, xray_ports, all_sets())
    }

    fn build_full(
        settings: Settings,
        split: SplitConfig,
        xray_ports: HashMap<String, u16>,
        rule_sets: HashSet<String>,
    ) -> Value {
        let nodes = vec![node("Tokyo", "a"), node("Berlin", "b")];
        let cache = PathBuf::from("cache.db");
        let dir = PathBuf::from("rules");
        let xray_exe = PathBuf::from(XRAY_EXE);
        build(&BuildInput {
            nodes: &nodes,
            active_id: "b",
            settings: &settings,
            split: &split,
            clash_secret: "secret",
            cache_path: &cache,
            xray_ports: &xray_ports,
            xray_exe: Some(&xray_exe),
            rule_sets: &rule_sets,
            rule_set_dir: &dir,
            warp_chain: None,
        })
        .unwrap()
        .json
    }

    #[test]
    fn streamed_aura_document_matches_preview_including_groups_and_endpoints() {
        let nodes = vec![node("Первый", "a"), warp_node("WARP", "w"), node("Второй", "b")];
        let path = std::env::temp_dir().join(format!("aurora-stream-{}.json", uuid::Uuid::new_v4()));
        for chain in [None, Some(warp_node("Слой", "layer"))] {
            let input = BuildInput {
                nodes: &nodes,
                active_id: "b",
                settings: &Settings::default(),
                split: &SplitConfig::default(),
                clash_secret: "test",
                cache_path: Path::new("cache.db"),
                xray_ports: &HashMap::new(),
                xray_exe: None,
                rule_sets: &all_sets(),
                rule_set_dir: Path::new("rules"),
                warp_chain: chain.as_ref(),
            };
            let preview = build_for(&input, true).unwrap();
            let (tags, candidates) = write_aura(&input, &path).unwrap();
            let actual: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            assert_eq!(actual, preview.json);
            assert_eq!(tags, preview.tags);
            assert_eq!(candidates, preview.candidates);
            let prepared = aura_engine::prepare(&path).unwrap();
            let expected = if chain.is_some() { TAG_WARP } else { "1-WARP" };
            assert!(prepared.skipped().iter().any(|(tag, _)| tag == expected));
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_geo_set_that_could_not_be_cached_drops_its_rules_instead_of_the_tunnel() {
        // Referencing a missing set makes sing-box refuse to start, which would
        // trade the whole tunnel for an optional filter.
        let split = SplitConfig { bypass_ru: true, block_ads: true, ..Default::default() };
        let cfg = build_full(Settings::default(), split, HashMap::new(), HashSet::new());

        assert!(cfg["route"].get("rule_set").is_none());
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().all(|r| r.get("rule_set").is_none()));
        let dns = cfg["dns"]["rules"].as_array().map(|r| r.to_vec()).unwrap_or_default();
        assert!(dns.iter().all(|r| r.get("rule_set").is_none()));
    }

    #[test]
    fn a_partially_cached_geo_pair_is_not_half_applied() {
        // geosite present, geoip missing: applying only half would route by
        // domain but leak every direct-IP connection into the tunnel.
        let split = SplitConfig { bypass_ru: true, ..Default::default() };
        let only_site = HashSet::from(["geosite-ru".to_string()]);
        let cfg = build_full(Settings::default(), split, HashMap::new(), only_site);

        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().all(|r| r.get("rule_set").is_none()));
    }

    #[test]
    fn cached_sets_are_referenced_as_local_files() {
        let split = SplitConfig { block_ads: true, ..Default::default() };
        let cfg = build_with(Settings::default(), split);
        let set = &cfg["route"]["rule_set"].as_array().unwrap()[0];

        // `remote` would make the core fetch it at start-up and die if offline.
        assert_eq!(set["type"], json!("local"));
        assert!(set["path"].as_str().unwrap().ends_with("geosite-ads.srs"));
    }

    #[test]
    fn xray_backed_nodes_become_socks_outbounds_but_stay_in_the_selector() {
        let ports = HashMap::from([("a".to_string(), 24150u16)]);
        let cfg = build_with_xray(Settings::default(), SplitConfig::default(), ports);
        let outbounds = cfg["outbounds"].as_array().unwrap();

        let chained = outbounds.iter().find(|o| o["tag"] == json!("0-Tokyo")).unwrap();
        assert_eq!(chained["type"], json!("socks"));
        assert_eq!(chained["server"], json!("127.0.0.1"));
        assert_eq!(chained["server_port"], json!(24150));

        // The other node keeps its native outbound.
        let native = outbounds.iter().find(|o| o["tag"] == json!("1-Berlin")).unwrap();
        assert_eq!(native["type"], json!("vless"));

        // Both must still be selectable and measurable.
        let selector = outbounds.iter().find(|o| o["tag"] == json!(TAG_PROXY)).unwrap();
        let members = selector["outbounds"].as_array().unwrap();
        assert!(members.contains(&json!("0-Tokyo")));
        assert!(members.contains(&json!("1-Berlin")));
    }

    fn rule_index(rules: &[Value], predicate: impl Fn(&Value) -> bool) -> Option<usize> {
        rules.iter().position(predicate)
    }

    #[test]
    fn the_second_engine_dials_around_the_tunnel_it_feeds() {
        // Without this the node connects and carries nothing: Xray's packets to
        // the server are captured by the TUN and handed back to Xray.
        let ports = HashMap::from([("a".to_string(), 24150u16)]);
        let cfg = build_with_xray(Settings::default(), SplitConfig::default(), ports);
        let rules = cfg["route"]["rules"].as_array().unwrap();

        let by_path = rule_index(rules, |r| r["process_path"] == json!([XRAY_EXE])).unwrap();
        let by_name = rule_index(rules, |r| r["process_name"] == json!(["xray.exe"])).unwrap();
        assert_eq!(rules[by_path]["outbound"], json!(TAG_DIRECT));
        assert_eq!(rules[by_name]["outbound"], json!(TAG_DIRECT));

        // Both of these would feed the loop back if they matched first: the
        // hijack answers Xray's lookups from behind the proxy, and the Global
        // override forces every destination through it.
        let hijack = rule_index(rules, |r| r["action"] == json!("hijack-dns")).unwrap();
        let global = rule_index(rules, |r| r["clash_mode"] == json!("Global")).unwrap();
        assert!(by_path < hijack && by_name < hijack);
        assert!(by_path < global && by_name < global);

        // The lookup follows the traffic, as for any other per-application rule.
        let dns = cfg["dns"]["rules"].as_array().unwrap();
        let lookup = dns.iter().find(|r| r["process_path"] == json!([XRAY_EXE])).unwrap();
        assert_eq!(lookup["server"], json!(TAG_DNS_DIRECT));
    }

    #[test]
    fn xray_server_ips_bypass_the_tunnel_by_destination_too() {
        // Process attribution races an engine switchover; the destination
        // itself must be enough to keep the dial out of the tunnel.
        let mut nodes = vec![node("Tokyo", "a"), node("Berlin", "b")];
        nodes[0].address = "1.2.3.4".into();
        let ports = HashMap::from([("a".to_string(), 24150u16)]);
        let cfg = build_for_nodes(nodes, ports);

        let rules = cfg["route"]["rules"].as_array().unwrap();
        let ip = rule_index(rules, |r| r["ip_cidr"] == json!(["1.2.3.4/32"])).unwrap();
        assert_eq!(rules[ip]["outbound"], json!(TAG_DIRECT));

        // Ahead of the hijack and the Global override, like the process rules.
        let hijack = rule_index(rules, |r| r["action"] == json!("hijack-dns")).unwrap();
        let global = rule_index(rules, |r| r["clash_mode"] == json!("Global")).unwrap();
        assert!(ip < hijack && ip < global);

        // Berlin stays native, so its address must not leak into the bypass.
        assert!(rules.iter().all(|r| r["domain"] != json!(["example.com"])));
    }

    #[test]
    fn xray_server_domains_bypass_routing_and_dns() {
        // The hostname is resolved by svchost on Xray's behalf — a process
        // rule can never claim that lookup, so the domain itself must steer
        // both the route and the resolver around the tunnel.
        let nodes = vec![node("Tokyo", "a"), node("Berlin", "b")];
        let ports = HashMap::from([("a".to_string(), 24150u16)]);
        let cfg = build_for_nodes(nodes, ports);

        let rules = cfg["route"]["rules"].as_array().unwrap();
        let dom = rule_index(rules, |r| r["domain"] == json!(["example.com"])).unwrap();
        assert_eq!(rules[dom]["outbound"], json!(TAG_DIRECT));

        let dns = cfg["dns"]["rules"].as_array().unwrap();
        let lookup = dns.iter().find(|r| r["domain"] == json!(["example.com"])).unwrap();
        assert_eq!(lookup["server"], json!(TAG_DNS_DIRECT));
    }

    #[test]
    fn a_cdn_nodes_decoy_address_does_not_send_the_site_around_the_tunnel() {
        // Seen live: a free-pool VLESS+xhttp node with address chatgpt.com and
        // SNI on its own domain sent the user's chatgpt.com straight to the
        // site, which saw the real IP and refused. Same for a shared Cloudflare IP.
        let cdn = |id: &str, address: &str| ServerNode {
            address: address.into(),
            security: Security::Tls,
            sni: "tyytout-cloudflare.royal-me.site".into(),
            host: "out-cloudflare.royal-me.site".into(),
            network: crate::model::Network::Xhttp,
            ..node("Cdn", id)
        };
        let own_tls = ServerNode {
            address: "vpn.example.net".into(),
            security: Security::Tls,
            sni: "vpn.example.net".into(),
            ..node("Own", "o")
        };
        let nodes = vec![cdn("a", "chatgpt.com"), cdn("c", "104.16.7.70"), own_tls, node("Berlin", "b")];
        let ports: HashMap<String, u16> =
            [("a", 24150u16), ("c", 24151), ("o", 24152)].map(|(id, p)| (id.to_string(), p)).into();
        let cfg = build_for_nodes(nodes, ports);

        let rules = cfg["route"]["rules"].as_array().unwrap();
        let routed: Vec<&Value> = rules.iter().filter(|r| r["outbound"] == json!(TAG_DIRECT)).collect();
        let mentions = |needle: &str| routed.iter().any(|r| r.to_string().contains(needle));
        assert!(!mentions("chatgpt.com"), "{routed:?}");
        assert!(!mentions("104.16.7.70"), "{routed:?}");
        assert!(mentions("vpn.example.net"), "{routed:?}");

        // Xray still resolves the decoy name itself: the lookup must not ride
        // the proxy that Xray is about to become.
        let dns = cfg["dns"]["rules"].as_array().unwrap();
        let lookup = dns.iter().find(|r| r["domain"].to_string().contains("chatgpt.com")).unwrap();
        assert_eq!(lookup["server"], json!(TAG_DNS_DIRECT));
    }

    fn build_for_nodes(nodes: Vec<ServerNode>, xray_ports: HashMap<String, u16>) -> Value {
        let settings = Settings::default();
        let split = SplitConfig::default();
        let cache = PathBuf::from("cache.db");
        let dir = PathBuf::from("rules");
        let xray_exe = PathBuf::from(XRAY_EXE);
        let sets = all_sets();
        build(&BuildInput {
            nodes: &nodes,
            active_id: "a",
            settings: &settings,
            split: &split,
            clash_secret: "secret",
            cache_path: &cache,
            xray_ports: &xray_ports,
            xray_exe: Some(&xray_exe),
            rule_sets: &sets,
            rule_set_dir: &dir,
            warp_chain: None,
        })
        .unwrap()
        .json
    }

    #[test]
    fn no_bypass_when_the_second_engine_is_not_in_play() {
        let cfg = build_with(Settings::default(), SplitConfig::default());
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().all(|r| r.get("process_path").is_none()));

        let dns = cfg["dns"]["rules"].as_array().map(|r| r.to_vec()).unwrap_or_default();
        assert!(dns.iter().all(|r| r.get("process_path").is_none()));
    }

    #[test]
    fn vmess_ws_nodes_stay_out_of_the_urltest_group() {
        // Неудачный дозвон до vmess+ws роняет ядро паникой (typed-nil в
        // v2raywebsocket.Close), а urltest дозванивается до всех узлов на
        // старте и каждые три минуты — мёртвый узел из подписки убивал
        // туннель секундами после подключения.
        let mut nodes = vec![node("Tokyo", "a"), node("Junk", "b")];
        nodes[1].protocol = Protocol::Vmess;
        nodes[1].network = crate::model::Network::Ws;
        nodes[1].security = Security::None;
        nodes[1].public_key = String::new();
        let cfg = build_for_nodes(nodes, HashMap::new());

        let outbounds = cfg["outbounds"].as_array().unwrap();
        let auto = outbounds.iter().find(|o| o["tag"] == json!(TAG_AUTO)).unwrap();
        let members = auto["outbounds"].as_array().unwrap();
        assert!(members.contains(&json!("0-Tokyo")));
        assert!(!members.contains(&json!("1-Junk")), "{members:?}");

        // Из селектора узел не пропадает — вручную его выбрать можно.
        let selector = outbounds.iter().find(|o| o["tag"] == json!(TAG_PROXY)).unwrap();
        assert!(selector["outbounds"].as_array().unwrap().contains(&json!("1-Junk")));
    }

    #[test]
    fn all_vmess_ws_keeps_the_urltest_group_populated() {
        // Пустую группу ядро отвергает целиком — при списке из одних vmess+ws
        // фильтр отступает: лучше живой конфиг с риском, чем никакого.
        let mut nodes = vec![node("Only", "a")];
        nodes[0].protocol = Protocol::Vmess;
        nodes[0].network = crate::model::Network::Ws;
        nodes[0].security = Security::None;
        nodes[0].public_key = String::new();
        let cfg = build_for_nodes(nodes, HashMap::new());

        let outbounds = cfg["outbounds"].as_array().unwrap();
        let auto = outbounds.iter().find(|o| o["tag"] == json!(TAG_AUTO)).unwrap();
        assert_eq!(auto["outbounds"], json!(["0-Only"]));
    }

    #[test]
    fn xray_backed_vmess_ws_is_probed_normally() {
        // Узел, унесённый в Xray, для sing-box — loopback SOCKS: паника
        // недостижима, и мерить его авто-группой безопасно.
        let mut nodes = vec![node("Tokyo", "a"), node("WsNode", "b")];
        nodes[1].protocol = Protocol::Vmess;
        nodes[1].network = crate::model::Network::Ws;
        nodes[1].security = Security::None;
        nodes[1].public_key = String::new();
        let ports = HashMap::from([("b".to_string(), 24150u16)]);
        let cfg = build_for_nodes(nodes, ports);

        let outbounds = cfg["outbounds"].as_array().unwrap();
        let auto = outbounds.iter().find(|o| o["tag"] == json!(TAG_AUTO)).unwrap();
        assert!(auto["outbounds"].as_array().unwrap().contains(&json!("1-WsNode")));
    }

    #[test]
    fn selector_defaults_to_the_active_node() {
        let cfg = build_with(Settings::default(), SplitConfig::default());
        let selector = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == json!(TAG_PROXY))
            .unwrap();
        assert_eq!(selector["default"], json!("1-Berlin"));
    }

    #[test]
    fn the_selector_never_cuts_connections_on_its_own() {
        // Автоматический переход балансировщика должен быть незаметным; рвать
        // соединения — дело ручной смены сервера, и она делает это сама.
        let cfg = build_with(Settings::default(), SplitConfig::default());
        let selector = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == json!(TAG_PROXY))
            .unwrap();
        assert_eq!(selector["interrupt_exist_connections"], json!(false));
    }

    #[test]
    fn probe_safe_nodes_are_reported_as_balancer_candidates() {
        // Балансировщик меряет и выбирает ровно то, что дозванивается без
        // риска уронить ядро, — состав auto-группы, в порядке списка.
        let mut nodes = vec![node("Tokyo", "a"), node("Junk", "b"), node("Berlin", "c")];
        nodes[1].protocol = Protocol::Vmess;
        nodes[1].network = crate::model::Network::Ws;
        nodes[1].security = Security::None;
        nodes[1].public_key = String::new();
        let settings = Settings::default();
        let split = SplitConfig::default();
        let built = build(&BuildInput {
            nodes: &nodes,
            active_id: "b",
            settings: &settings,
            split: &split,
            clash_secret: "secret",
            cache_path: &PathBuf::from("cache.db"),
            xray_ports: &HashMap::new(),
            xray_exe: None,
            rule_sets: &all_sets(),
            rule_set_dir: &PathBuf::from("rules"),
            warp_chain: None,
        })
        .unwrap();
        assert_eq!(built.candidates, vec!["0-Tokyo".to_string(), "2-Berlin".to_string()]);
        // Выбранный вручную узел селектор берёт по умолчанию, даже хрупкий.
        let selector = built.json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == json!(TAG_PROXY))
            .unwrap();
        assert_eq!(selector["default"], json!("1-Junk"));
    }

    #[test]
    fn include_mode_tunnels_only_listed_apps() {
        let split = SplitConfig {
            mode: SplitMode::Include,
            apps: vec![AppRule { name: "chrome.exe".into(), ..Default::default() }],
            ..Default::default()
        };
        let cfg = build_with(Settings::default(), split);
        assert_eq!(cfg["route"]["final"], json!(TAG_DIRECT));

        let rules = cfg["route"]["rules"].as_array().unwrap();
        let app = rules.iter().find(|r| r["process_name"].is_array()).unwrap();
        assert_eq!(app["outbound"], json!(TAG_PROXY));

        // The lookup must follow the traffic, otherwise DNS leaks around the split.
        let dns = cfg["dns"]["rules"].as_array().unwrap();
        let dns_app = dns.iter().find(|r| r["process_name"].is_array()).unwrap();
        assert_eq!(dns_app["server"], json!(TAG_DNS_REMOTE));
        assert_eq!(cfg["dns"]["final"], json!(TAG_DNS_DIRECT));
    }

    #[test]
    fn exclude_mode_inverts_both_routing_and_dns() {
        let split = SplitConfig {
            mode: SplitMode::Exclude,
            apps: vec![AppRule { name: "steam.exe".into(), ..Default::default() }],
            ..Default::default()
        };
        let cfg = build_with(Settings::default(), split);
        assert_eq!(cfg["route"]["final"], json!(TAG_PROXY));

        let rules = cfg["route"]["rules"].as_array().unwrap();
        let app = rules.iter().find(|r| r["process_name"].is_array()).unwrap();
        assert_eq!(app["outbound"], json!(TAG_DIRECT));

        let dns = cfg["dns"]["rules"].as_array().unwrap();
        let dns_app = dns.iter().find(|r| r["process_name"].is_array()).unwrap();
        assert_eq!(dns_app["server"], json!(TAG_DNS_DIRECT));
        assert_eq!(cfg["dns"]["final"], json!(TAG_DNS_REMOTE));
    }

    #[test]
    fn name_and_path_rules_are_emitted_separately_so_they_or_together() {
        let split = SplitConfig {
            mode: SplitMode::Exclude,
            apps: vec![
                AppRule { name: "steam.exe".into(), ..Default::default() },
                AppRule { name: "game.exe".into(), path: r"C:\games\game.exe".into(), ..Default::default() },
            ],
            ..Default::default()
        };
        let cfg = build_with(Settings::default(), split);
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["process_name"].is_array()));
        assert!(rules.iter().any(|r| r["process_path"].is_array()));
    }

    #[test]
    fn split_mode_without_any_app_falls_back_to_full_tunnel() {
        let split = SplitConfig { mode: SplitMode::Include, ..Default::default() };
        let cfg = build_with(Settings::default(), split);
        // An empty Include list must not silently strand every application direct.
        assert_eq!(cfg["route"]["final"], json!(TAG_PROXY));
    }

    #[test]
    fn resolve_precedes_every_ip_based_rule() {
        let split = SplitConfig { bypass_ru: true, ..Default::default() };
        let cfg = build_with(Settings::default(), split);
        let rules = cfg["route"]["rules"].as_array().unwrap();

        let resolve = rule_index(rules, |r| r["action"] == json!("resolve")).unwrap();
        let geoip = rule_index(rules, |r| r["rule_set"] == json!(["geoip-ru"])).unwrap();
        assert!(resolve < geoip, "resolve must run before geoip matching");

        // Domain rules stay above resolve so hostnames survive to the proxy.
        let geosite = rule_index(rules, |r| r["rule_set"] == json!(["geosite-ru"])).unwrap();
        assert!(geosite < resolve);
    }

    #[test]
    fn user_proxy_rules_outrank_geo_bypass() {
        let split = SplitConfig {
            bypass_ru: true,
            proxy_domains: vec!["blocked.ru".into()],
            ..Default::default()
        };
        let cfg = build_with(Settings::default(), split);
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let explicit = rule_index(rules, |r| r["domain_suffix"] == json!(["blocked.ru"])).unwrap();
        let geo = rule_index(rules, |r| r["rule_set"] == json!(["geosite-ru"])).unwrap();
        assert!(explicit < geo);
    }

    #[test]
    fn system_proxy_mode_drops_the_tun_inbound_and_dns_hijack() {
        let settings = Settings { tunnel_mode: TunnelMode::SystemProxy, ..Default::default() };
        let cfg = build_with(settings, SplitConfig::default());
        let inbounds = cfg["inbounds"].as_array().unwrap();
        assert!(inbounds.iter().all(|i| i["type"] != json!("tun")));
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().all(|r| r["action"] != json!("hijack-dns")));
    }

    #[test]
    fn ipv6_off_forces_an_ipv4_only_strategy() {
        let cfg = build_with(Settings::default(), SplitConfig::default());
        assert_eq!(cfg["dns"]["strategy"], json!("ipv4_only"));
        let tun = cfg["inbounds"].as_array().unwrap()[0].clone();
        assert_eq!(tun["address"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn only_referenced_rule_sets_are_downloaded() {
        // «Россия напрямую» включена по умолчанию и тянет свои наборы.
        let none = SplitConfig { bypass_ru: false, ..Default::default() };
        let cfg = build_with(Settings::default(), none.clone());
        assert!(cfg["route"].get("rule_set").is_none());

        let split = SplitConfig { block_ads: true, ..none };
        let cfg = build_with(Settings::default(), split);
        let sets = cfg["route"]["rule_set"].as_array().unwrap();
        assert_eq!(sets.len(), 1);
        assert_eq!(sets[0]["tag"], json!("geosite-ads"));
    }

    #[test]
    fn doh_resolver_gets_a_bootstrap_server() {
        let settings = Settings {
            dns_direct: "https://dns.google/dns-query".into(),
            ..Default::default()
        };
        let cfg = build_with(settings, SplitConfig::default());
        let servers = cfg["dns"]["servers"].as_array().unwrap();
        assert!(servers.iter().any(|s| s["tag"] == json!(TAG_DNS_BOOTSTRAP)));
        let direct = servers.iter().find(|s| s["tag"] == json!(TAG_DNS_DIRECT)).unwrap();
        assert_eq!(direct["type"], json!("https"));
        assert_eq!(direct["path"], json!("/dns-query"));
        assert_eq!(direct["domain_resolver"], json!(TAG_DNS_BOOTSTRAP));
    }

    #[test]
    fn direct_resolver_carries_no_detour() {
        // Regression: naming `direct` here is a fatal start-up error in sing-box,
        // and it slips past `sing-box check` — the core only rejects it on run.
        let cfg = build_with(Settings::default(), SplitConfig::default());
        let servers = cfg["dns"]["servers"].as_array().unwrap();
        let direct = servers.iter().find(|s| s["tag"] == json!(TAG_DNS_DIRECT)).unwrap();
        assert!(direct.get("detour").is_none(), "{direct}");

        // The proxied resolver, by contrast, genuinely needs its detour.
        let remote = servers.iter().find(|s| s["tag"] == json!(TAG_DNS_REMOTE)).unwrap();
        assert_eq!(remote["detour"], json!(TAG_PROXY));
    }

    #[test]
    fn plain_ip_resolver_needs_no_bootstrap() {
        let cfg = build_with(Settings::default(), SplitConfig::default());
        let servers = cfg["dns"]["servers"].as_array().unwrap();
        assert!(servers.iter().all(|s| s["tag"] != json!(TAG_DNS_BOOTSTRAP)));
    }

    #[test]
    fn building_without_servers_is_an_error_not_an_empty_tunnel() {
        let cache = PathBuf::from("c.db");
        let settings = Settings::default();
        let split = SplitConfig::default();
        let ports = HashMap::new();
        let sets = HashSet::new();
        let dir = PathBuf::from("rules");
        let err = build(&BuildInput {
            nodes: &[],
            active_id: "",
            settings: &settings,
            split: &split,
            clash_secret: "s",
            cache_path: &cache,
            xray_ports: &ports,
            xray_exe: None,
            rule_sets: &sets,
            rule_set_dir: &dir,
            warp_chain: None,
        })
        .unwrap_err();
        assert!(err.to_string().contains("сервер"));
    }

    // ------------------------------------------------------------------ warp

    fn warp_node(name: &str, id: &str) -> ServerNode {
        let mut node = ServerNode {
            id: id.into(),
            name: name.into(),
            protocol: Protocol::Wireguard,
            address: "162.159.192.1".into(),
            port: 2408,
            ..Default::default()
        };
        node.set_private_key("priv");
        node.set_peer_public_key("peer");
        node.set_local_v4("172.16.0.2");
        node.set_local_v6("2606:4700:110::2");
        node.set_reserved(vec![1, 2, 3]);
        node
    }

    fn build_with_warp(nodes: Vec<ServerNode>, chain: Option<ServerNode>) -> Value {
        let settings = Settings::default();
        // One rule of each shape the layer has to take over.
        let split = SplitConfig {
            proxy_domains: vec!["example.org".into()],
            proxy_ips: vec!["203.0.113.0/24".into()],
            ..Default::default()
        };
        let cache = PathBuf::from("cache.db");
        let dir = PathBuf::from("rules");
        let sets = all_sets();
        build(&BuildInput {
            nodes: &nodes,
            active_id: "a",
            settings: &settings,
            split: &split,
            clash_secret: "secret",
            cache_path: &cache,
            xray_ports: &HashMap::new(),
            xray_exe: None,
            rule_sets: &sets,
            rule_set_dir: &dir,
            warp_chain: chain.as_ref(),
        })
        .unwrap()
        .json
    }

    fn tagged<'a>(cfg: &'a Value, key: &str, tag: &str) -> Option<&'a Value> {
        cfg[key].as_array()?.iter().find(|o| o["tag"] == json!(tag))
    }

    #[test]
    fn a_wireguard_node_is_an_endpoint_but_still_a_member_of_the_selector() {
        // sing-box dropped the wireguard outbound in 1.13; the tag works the
        // same everywhere else, which is what keeps the selector, the Clash API
        // and the latency probes from having to know the difference.
        let cfg = build_with_warp(vec![warp_node("WARP", "a"), node("Berlin", "b")], None);

        let endpoint = tagged(&cfg, "endpoints", "0-WARP").expect("узел WARP — endpoint");
        assert_eq!(endpoint["type"], json!("wireguard"));
        assert_eq!(endpoint["address"], json!(["172.16.0.2/32", "2606:4700:110::2/128"]));
        assert_eq!(endpoint["peers"][0]["reserved"], json!([1, 2, 3]));
        // Никакого detour: самостоятельный узел выходит сам, а не поверх прокси.
        assert!(endpoint.get("detour").is_none());

        assert!(tagged(&cfg, "outbounds", "0-WARP").is_none());
        let selector = tagged(&cfg, "outbounds", TAG_PROXY).unwrap();
        assert!(selector["outbounds"].as_array().unwrap().contains(&json!("0-WARP")));
    }

    #[test]
    fn wireguard_nodes_stay_out_of_the_urltest_group() {
        // urltest дозванивается до всех участников каждые три минуты, а
        // Cloudflare держит на ключ одну живую сессию: такие дозвоны выбили бы
        // рабочий туннель.
        let cfg = build_with_warp(vec![node("Berlin", "a"), warp_node("WARP", "b")], None);
        let auto = tagged(&cfg, "outbounds", TAG_AUTO).unwrap();
        assert_eq!(auto["outbounds"], json!(["0-Berlin"]));
    }

    #[test]
    fn a_document_without_wireguard_carries_no_endpoints_key() {
        let cfg = build_with_warp(vec![node("Berlin", "a")], None);
        assert!(cfg.get("endpoints").is_none());
    }

    #[test]
    fn the_warp_layer_wraps_the_selector_and_takes_the_routing_with_it() {
        let cfg = build_with_warp(vec![node("Berlin", "a")], Some(warp_node("WARP", "w")));

        // Слой — endpoint поверх селектора, а не участник выбора.
        let layer = tagged(&cfg, "endpoints", TAG_WARP).expect("слой собран");
        assert_eq!(layer["detour"], json!(TAG_PROXY));
        let selector = tagged(&cfg, "outbounds", TAG_PROXY).unwrap();
        assert!(!selector["outbounds"].as_array().unwrap().contains(&json!(TAG_WARP)));

        // И весь стол переехал на одну ступень наружу: правило, оставшееся
        // смотреть на селектор, ходило бы мимо слоя.
        assert_eq!(cfg["route"]["final"], json!(TAG_WARP));
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().all(|r| r["outbound"] != json!(TAG_PROXY)));
        assert!(rules.iter().any(|r| r["clash_mode"] == json!("Global")
            && r["outbound"] == json!(TAG_WARP)));
        assert!(rules
            .iter()
            .any(|r| r["domain_suffix"] == json!(["example.org"]) && r["outbound"] == json!(TAG_WARP)));
        assert!(rules
            .iter()
            .any(|r| r["ip_cidr"] == json!(["203.0.113.0/24"]) && r["outbound"] == json!(TAG_WARP)));

        // Удалённый резолвер тоже: иначе запросы шли бы мимо слоя, и адрес
        // выхода расходился бы с адресом, откуда спрашивали имя.
        let remote = cfg["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == json!(TAG_DNS_REMOTE))
            .unwrap();
        assert_eq!(remote["detour"], json!(TAG_WARP));
    }

    #[test]
    fn the_warp_layer_pushes_wireguard_nodes_out_of_the_selector() {
        // Узел WARP внутри селектора — вторая живая сессия того же аккаунта, а
        // Cloudflare держит одну: две выбивают друг друга.
        let nodes = vec![node("Berlin", "a"), warp_node("WARP", "b")];
        let cfg = build_with_warp(nodes, Some(warp_node("layer", "w")));

        let selector = tagged(&cfg, "outbounds", TAG_PROXY).unwrap();
        assert_eq!(selector["outbounds"], json!([TAG_AUTO, "0-Berlin"]));
        // Единственный endpoint в документе — сам слой.
        let endpoints = cfg["endpoints"].as_array().unwrap();
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0]["tag"], json!(TAG_WARP));
    }

    // ------------------------------------------------------------ amneziawg / masque

    fn awg_node(name: &str, id: &str) -> ServerNode {
        let mut node = warp_node(name, id);
        node.protocol = Protocol::Amneziawg;
        node.set_awg(
            crate::model::AwgParams {
                jc: 4,
                jmin: 40,
                jmax: 70,
                h3: "100-200".into(),
                ..Default::default()
            }
            .into(),
        );
        node
    }

    fn masque_node(name: &str, id: &str) -> ServerNode {
        let mut node = ServerNode {
            id: id.into(),
            name: name.into(),
            protocol: Protocol::Masque,
            address: "203.0.113.9".into(),
            port: 8443,
            security: Security::Tls,
            password: "pw".into(),
            ..Default::default()
        };
        node.set_username("ivy@example.test");
        node
    }

    #[test]
    fn an_amneziawg_node_is_an_endpoint_that_the_balancer_may_probe() {
        let cfg = build_with_warp(vec![awg_node("AWG", "a"), node("Berlin", "b")], None);

        let endpoint = tagged(&cfg, "endpoints", "0-AWG").expect("AWG — endpoint");
        assert_eq!(endpoint["type"], json!("wireguard"));
        assert_eq!(endpoint["jc"], json!(4));
        assert_eq!(endpoint["h3"], json!("100-200"));

        // Не WARP: одна живая сессия на ключ — это про Cloudflare, а свой
        // сервер AmneziaWG мерить можно, как любой другой.
        let auto = tagged(&cfg, "outbounds", TAG_AUTO).unwrap();
        assert_eq!(auto["outbounds"], json!(["0-AWG", "1-Berlin"]));
    }

    #[test]
    fn the_warp_layer_leaves_amneziawg_nodes_in_the_selector() {
        let nodes = vec![node("Berlin", "a"), awg_node("AWG", "b"), warp_node("WARP", "c")];
        let cfg = build_with_warp(nodes, Some(warp_node("layer", "w")));
        let selector = tagged(&cfg, "outbounds", TAG_PROXY).unwrap();
        assert_eq!(selector["outbounds"], json!([TAG_AUTO, "0-Berlin", "1-AWG"]));
        assert!(tagged(&cfg, "endpoints", "1-AWG").is_some());
    }

    #[test]
    fn masque_rides_the_xray_hand_off() {
        let nodes = vec![masque_node("MASQUE", "m"), node("Berlin", "b")];
        let ports = HashMap::from([("m".to_string(), 24150u16)]);
        let cfg = build_for_nodes(nodes, ports);

        let out = tagged(&cfg, "outbounds", "0-MASQUE").unwrap();
        assert_eq!(out["type"], json!("socks"));
        assert_eq!(out["server_port"], json!(24150));
        // Его сервер дозванивается Xray: адрес обходит туннель, как у прочих.
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["ip_cidr"] == json!(["203.0.113.9/32"])));
    }

    #[test]
    fn masque_without_the_xray_engine_is_left_out_not_mangled() {
        // Android: второго движка нет. Тип `masque` sing-box не знает и
        // отверг бы с ним весь документ — узел просто пропускается.
        let nodes = vec![masque_node("MASQUE", "m"), node("Berlin", "b")];
        let cfg = build_for_nodes(nodes, HashMap::new());
        let outbounds = cfg["outbounds"].as_array().unwrap();
        assert!(outbounds.iter().all(|o| o["type"] != json!("masque")));
        assert!(tagged(&cfg, "outbounds", "0-MASQUE").is_none());
        let selector = tagged(&cfg, "outbounds", TAG_PROXY).unwrap();
        assert_eq!(selector["outbounds"], json!([TAG_AUTO, "0-Berlin"]));
    }

    #[test]
    fn a_list_of_only_masque_without_xray_is_an_error_not_an_empty_tunnel() {
        let nodes = vec![masque_node("MASQUE", "m")];
        let settings = Settings::default();
        let split = SplitConfig::default();
        let err = build(&BuildInput {
            nodes: &nodes,
            active_id: "m",
            settings: &settings,
            split: &split,
            clash_secret: "s",
            cache_path: &PathBuf::from("c.db"),
            xray_ports: &HashMap::new(),
            xray_exe: None,
            rule_sets: &HashSet::new(),
            rule_set_dir: &PathBuf::from("rules"),
            warp_chain: None,
        })
        .unwrap_err();
        assert!(err.to_string().contains("Xray"), "{err}");
    }

    #[test]
    fn the_warp_layer_stands_down_when_there_is_nothing_left_to_wrap() {
        // Кроме WARP узлов нет: выкинуть их ради слоя значило бы собрать
        // туннель без серверов вовсе.
        let cfg = build_with_warp(vec![warp_node("WARP", "a")], Some(warp_node("layer", "w")));

        assert!(tagged(&cfg, "endpoints", TAG_WARP).is_none());
        assert_eq!(cfg["route"]["final"], json!(TAG_PROXY));
        let selector = tagged(&cfg, "outbounds", TAG_PROXY).unwrap();
        assert!(selector["outbounds"].as_array().unwrap().contains(&json!("0-WARP")));
    }

    #[test]
    fn aura_native_renders_xhttp_vless_encryption_and_masque_without_xray() {
        let k32 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let mut vless_enc = ServerNode {
            id: "ve".into(),
            name: "VLESS-Enc".into(),
            protocol: Protocol::Vless,
            address: "198.51.100.1".into(),
            port: 443,
            uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
            security: Security::Reality,
            sni: "www.icloud.com".into(),
            public_key: k32.into(),
            short_id: "79a1".into(),
            flow: "xtls-rprx-vision".into(),
            ..Default::default()
        };
        vless_enc.set_encryption(format!("mlkem768x25519plus.native.0rtt.{k32}"));
        let xhttp = ServerNode {
            id: "xh".into(),
            name: "XHTTP".into(),
            protocol: Protocol::Vless,
            address: "198.51.100.2".into(),
            port: 443,
            uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
            network: crate::model::Network::Xhttp,
            path: "/split".into(),
            host: "cdn.example.test".into(),
            security: Security::Tls,
            sni: "cdn.example.test".into(),
            ..Default::default()
        };
        let mut masque = ServerNode {
            id: "mq".into(),
            name: "MASQUE".into(),
            protocol: Protocol::Masque,
            address: "203.0.113.9".into(),
            port: 8443,
            security: Security::Tls,
            sni: "masque.example.test".into(),
            path: "/.well-known/masque/ip/*/*/".into(),
            password: "secret".into(),
            ..Default::default()
        };
        masque.set_alpn(vec!["h3".into()]);
        masque.set_username("ivy");
        let nodes = vec![vless_enc, xhttp, masque];
        let settings = Settings::default();
        let split = SplitConfig::default();
        let built = build_for(
            &BuildInput {
                nodes: &nodes,
                active_id: "ve",
                settings: &settings,
                split: &split,
                clash_secret: "s",
                cache_path: &PathBuf::from("c.db"),
                xray_ports: &HashMap::new(),
                xray_exe: Some(&PathBuf::from("C:\\app\\xray.exe")),
                rule_sets: &HashSet::new(),
                rule_set_dir: &PathBuf::from("rules"),
                warp_chain: None,
            },
            true,
        )
        .unwrap();

        let ve = tagged(&built.json, "outbounds", "0-VLESS-Enc").unwrap();
        assert_eq!(ve["type"], json!("vless"));
        assert_eq!(ve["encryption"], json!(format!("mlkem768x25519plus.native.0rtt.{k32}")));
        assert_eq!(ve["flow"], json!("xtls-rprx-vision"));

        let xh = tagged(&built.json, "outbounds", "1-XHTTP").unwrap();
        assert_eq!(xh["transport"]["type"], json!("xhttp"));
        assert_eq!(xh["transport"]["path"], json!("/split"));
        assert_eq!(xh["transport"]["host"], json!("cdn.example.test"));

        let mq = tagged(&built.json, "outbounds", "2-MASQUE").unwrap();
        assert_eq!(mq["type"], json!("masque"));
        assert_eq!(mq["username"], json!("ivy"));
        assert_eq!(mq["password"], json!("secret"));
        assert_eq!(mq["path"], json!("/.well-known/masque/ip/*/*/"));

        // Ни одного правила обхода xray.exe в конфиге Aura!
        let rules = built.json["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().all(|r| r.get("process_name").is_none()));

        // Сам aura-engine должен принять все три узла без единой заглушки!
        let tmp = std::env::temp_dir().join("aurora-aura-native-check.json");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&built.json).unwrap()).unwrap();
        let skipped = aura_engine::check(&tmp).unwrap();
        let _ = std::fs::remove_file(&tmp);
        assert!(skipped.is_empty(), "ожидались все узлы нативно, но пропущены: {skipped:?}");
    }
}
