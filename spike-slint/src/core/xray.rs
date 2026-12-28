//! Xray-core as a secondary engine.
//!
//! sing-box keeps everything it is good at — TUN, routing, per-application split
//! tunnelling, DNS, the control API. Nodes it cannot speak (VLESS Encryption,
//! XHTTP) are dialled by Xray instead and handed back over a loopback SOCKS hop,
//! one listener per node. To sing-box each of them is an ordinary `socks`
//! outbound, so the selector, urltest and latency probes keep working.

use std::collections::HashMap;

use serde_json::{json, Map, Value};

use crate::error::{AppError, Result};
use crate::model::{Network, Protocol, Security, ServerNode};

/// First loopback port of the per-node SOCKS listeners.
pub const DEFAULT_BASE_PORT: u16 = 24_150;

pub struct BuiltXray {
    pub json: Value,
    /// node id → the loopback SOCKS port that reaches it.
    pub ports: HashMap<String, u16>,
    /// Node ids in outbound order: `out-3` is `outbound_ids[3]`.
    outbound_ids: Vec<String>,
}

impl BuiltXray {
    /// The node whose outbound Xray refused, read off its error message.
    ///
    /// One bad node makes Xray refuse the whole document, and public lists bring
    /// in whatever their authors publish, so the caller leaves this node out and
    /// tries again. `None` means the complaint is not about any single node.
    pub fn rejected_node(&self, error: &str) -> Option<&str> {
        let rest = error.split("outbound config with tag out-").nth(1)?;
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        let index: usize = digits.parse().ok()?;
        self.outbound_ids.get(index).map(String::as_str)
    }
}

fn stream_settings(node: &ServerNode) -> Value {
    let mut stream = Map::new();
    stream.insert("network".into(), json!(node.network.as_xray()));

    let security = match node.security {
        Security::None => "none",
        Security::Tls => "tls",
        Security::Reality => "reality",
    };
    stream.insert("security".into(), json!(security));

    // TLS validates against explicit SNI → transport Host → connect address,
    // matching how Xray itself resolves it.
    let sni = if !node.sni.is_empty() {
        node.sni.clone()
    } else if !node.host.is_empty() {
        node.host.split(',').next().unwrap_or("").trim().to_string()
    } else {
        node.address.clone()
    };

    match node.security {
        Security::Tls => {
            let mut tls = Map::new();
            tls.insert("serverName".into(), json!(sni));
            if !node.fingerprint.is_empty() {
                tls.insert("fingerprint".into(), json!(node.fingerprint.as_ref()));
            }
            // `allow_insecure` stays sing-box's: Xray 26.10 removed the option
            // with no way to skip the check, and refuses the whole document —
            // every other server included — over a node that still asks for it.
            if !node.alpn().is_empty() {
                tls.insert("alpn".into(), json!(node.alpn()));
            }
            stream.insert("tlsSettings".into(), Value::Object(tls));
        }
        Security::Reality => {
            let mut reality = Map::new();
            reality.insert("serverName".into(), json!(sni));
            reality.insert(
                "fingerprint".into(),
                json!(if node.fingerprint.is_empty() {
                    "chrome"
                } else {
                    node.fingerprint.as_ref()
                }),
            );
            reality.insert("publicKey".into(), json!(node.public_key));
            reality.insert("shortId".into(), json!(node.short_id));
            reality.insert("spiderX".into(), json!(node.spider_x()));
            stream.insert("realitySettings".into(), Value::Object(reality));
        }
        Security::None => {}
    }

    let path = if node.path.is_empty() { "/" } else { &node.path };
    match node.network {
        Network::Tcp => {}
        Network::Ws => {
            let mut ws = Map::new();
            ws.insert("path".into(), json!(path));
            if !node.host.is_empty() {
                ws.insert("host".into(), json!(node.host));
            }
            stream.insert("wsSettings".into(), Value::Object(ws));
        }
        Network::Grpc => {
            let name = if node.service_name().is_empty() {
                node.path.trim_start_matches('/').to_string()
            } else {
                node.service_name().to_string()
            };
            stream.insert("grpcSettings".into(), json!({ "serviceName": name }));
        }
        Network::Http => {
            let hosts: Vec<String> = node
                .host
                .split(',')
                .map(|h| h.trim().to_string())
                .filter(|h| !h.is_empty())
                .collect();
            stream.insert(
                "httpSettings".into(),
                json!({ "path": path, "host": hosts }),
            );
        }
        Network::Httpupgrade => {
            stream.insert(
                "httpupgradeSettings".into(),
                json!({ "path": path, "host": node.host }),
            );
        }
        Network::Xhttp => {
            let mut xhttp = Map::new();
            xhttp.insert("path".into(), json!(path));
            if !node.host.is_empty() {
                xhttp.insert("host".into(), json!(node.host));
            }
            stream.insert("xhttpSettings".into(), Value::Object(xhttp));
        }
    }

    Value::Object(stream)
}

/// MASQUE has a transport of its own and always runs over TLS — REALITY is
/// not supported by the protocol — so it bypasses [`stream_settings`].
///
/// The HTTP version is not a field: Xray takes HTTP/2 only when `alpn` names
/// `h2` and not `h3`, and HTTP/3 otherwise, so the node's `alpn` goes through
/// as the link gave it.
fn masque_outbound(node: &ServerNode, tag: &str) -> Value {
    let mut tls = Map::new();
    let sni = if !node.sni.is_empty() {
        node.sni.clone()
    } else if !node.host.is_empty() {
        node.host.clone()
    } else {
        node.address.clone()
    };
    tls.insert("serverName".into(), json!(sni));
    if !node.alpn().is_empty() {
        tls.insert("alpn".into(), json!(node.alpn()));
    }
    if !node.fingerprint.is_empty() {
        tls.insert("fingerprint".into(), json!(node.fingerprint.as_ref()));
    }
    // No `allowInsecure`: Xray 26.10 removed it and refuses the whole document
    // over it — MASQUE exists only in those versions, so it is never valid here.

    // Empty values are left to Xray's defaults: the RFC 9484 path, and the
    // TLS name as the request's authority.
    let mut masque = Map::new();
    for (key, value) in [
        ("path", node.path.as_str()),
        ("host", node.host.as_str()),
        ("user", node.username()),
        ("pass", node.password.as_str()),
    ] {
        if !value.is_empty() {
            masque.insert(key.into(), json!(value));
        }
    }

    json!({
        "tag": tag,
        "protocol": "masque",
        "settings": { "address": node.address, "port": node.port },
        "streamSettings": {
            "network": "masque",
            "security": "tls",
            "tlsSettings": Value::Object(tls),
            "masqueSettings": Value::Object(masque)
        }
    })
}

fn outbound(node: &ServerNode, tag: &str) -> Result<Value> {
    let mut settings = Map::new();

    match node.protocol {
        Protocol::Masque => return Ok(masque_outbound(node, tag)),
        Protocol::Vless => {
            // Xray 26.12.22+ убрал `settings.vnext` и принимает плоский `settings`.
            settings.insert("address".into(), json!(node.address));
            settings.insert("port".into(), json!(node.port));
            settings.insert("id".into(), json!(node.uuid));
            // Xray insists on the field being present; `none` is the classic value.
            settings.insert(
                "encryption".into(),
                json!(if node.encryption().is_empty() {
                    "none"
                } else {
                    node.encryption()
                }),
            );
            if !node.flow.is_empty() && node.security != Security::None {
                settings.insert("flow".into(), json!(node.flow.as_ref()));
            }
        }
        Protocol::Vmess => {
            settings.insert("address".into(), json!(node.address));
            settings.insert("port".into(), json!(node.port));
            settings.insert("id".into(), json!(node.uuid));
            settings.insert("alterId".into(), json!(node.alter_id()));
            settings.insert(
                "security".into(),
                json!(if node.vmess_security().is_empty() {
                    "auto"
                } else {
                    node.vmess_security()
                }),
            );
        }
        Protocol::Trojan => {
            settings.insert("address".into(), json!(node.address));
            settings.insert("port".into(), json!(node.port));
            settings.insert("password".into(), json!(node.password));
        }
        other => {
            return Err(AppError::msg(format!(
                "протокол «{}» не поддерживается движком Xray",
                other.as_singbox()
            )))
        }
    }

    Ok(json!({
        "tag": tag,
        "protocol": node.protocol.as_singbox(),
        "settings": Value::Object(settings),
        "streamSettings": stream_settings(node)
    }))
}

/// Build the Xray document for the nodes that need it.
///
/// Returns `None` when no node does, so the second process is never started
/// for a configuration that does not need it.
pub fn build(nodes: &[ServerNode], base_port: u16, log_level: &str) -> Result<Option<BuiltXray>> {
    let needing: Vec<&ServerNode> = nodes.iter().filter(|n| n.needs_xray()).collect();
    if needing.is_empty() {
        return Ok(None);
    }

    let mut inbounds = Vec::new();
    let mut outbounds = Vec::new();
    let mut rules = Vec::new();
    let mut ports = HashMap::new();
    let mut outbound_ids = Vec::new();

    for (index, node) in needing.iter().enumerate() {
        let port = base_port
            .checked_add(u16::try_from(index).unwrap_or(u16::MAX))
            .ok_or_else(|| AppError::msg("слишком много узлов для движка Xray"))?;
        let in_tag = format!("in-{index}");
        let out_tag = format!("out-{index}");

        inbounds.push(json!({
            "tag": in_tag,
            "protocol": "socks",
            "listen": "127.0.0.1",
            "port": port,
            "settings": { "auth": "noauth", "udp": true }
        }));
        outbounds.push(outbound(node, &out_tag)?);
        // Pin each listener to its own node: without this rule Xray would send
        // everything to the first outbound and every server would behave alike.
        rules.push(json!({
            "type": "field",
            "inboundTag": [in_tag],
            "outboundTag": out_tag
        }));

        ports.insert(node.id.clone(), port);
        outbound_ids.push(node.id.clone());
    }

    let json = json!({
        "log": { "loglevel": log_level },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": { "rules": rules }
    });

    Ok(Some(BuiltXray { json, ports, outbound_ids }))
}

/// Xray's log levels differ from sing-box's; map ours onto the nearest.
pub fn log_level(level: &str) -> &'static str {
    match level {
        "trace" | "debug" => "debug",
        "info" => "info",
        "error" => "error",
        _ => "warning",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encrypted_node(id: &str) -> ServerNode {
        let mut node = ServerNode {
            id: id.into(),
            name: format!("node {id}"),
            protocol: Protocol::Vless,
            address: "1.2.3.4".into(),
            port: 47182,
            uuid: "9deed72d-8f4a-42f8-8c22-ee0d5f6ed6c2".into(),
            security: Security::Reality,
            public_key: "PBK".into(),
            short_id: "79a1".into(),
            fingerprint: "chrome".into(),
            sni: "www.icloud.com".into(),
            flow: "xtls-rprx-vision".into(),
            ..Default::default()
        };
        node.set_spider_x("/spider");
        node.set_encryption("mlkem768x25519plus.native.0rtt.KEY");
        node
    }

    #[test]
    fn plain_nodes_do_not_start_the_second_engine() {
        let mut plain = ServerNode {
            protocol: Protocol::Vless,
            ..Default::default()
        };
        plain.set_encryption("none");
        assert!(!plain.needs_xray());
        assert!(build(&[plain], 24150, "warning").unwrap().is_none());
    }

    #[test]
    fn vless_encryption_and_xhttp_both_route_through_xray() {
        assert!(encrypted_node("a").needs_xray());

        let xhttp = ServerNode {
            protocol: Protocol::Vless,
            network: Network::Xhttp,
            ..Default::default()
        };
        assert!(xhttp.needs_xray());
    }

    #[test]
    fn each_node_gets_its_own_listener_and_routing_rule() {
        let nodes = vec![encrypted_node("a"), encrypted_node("b")];
        let built = build(&nodes, 24150, "warning").unwrap().unwrap();

        assert_eq!(built.ports["a"], 24150);
        assert_eq!(built.ports["b"], 24151);

        let rules = built.json["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 2);
        // A shared outbound would make every server behave like the first.
        assert_eq!(rules[0]["inboundTag"], json!(["in-0"]));
        assert_eq!(rules[0]["outboundTag"], json!("out-0"));
        assert_eq!(rules[1]["outboundTag"], json!("out-1"));
    }

    #[test]
    fn reality_and_encryption_reach_the_outbound_verbatim() {
        let built = build(&[encrypted_node("a")], 24150, "warning").unwrap().unwrap();
        let out = &built.json["outbounds"][0];
        let settings = &out["settings"];

        assert!(settings.get("vnext").is_none());
        assert_eq!(settings["address"], json!("1.2.3.4"));
        assert_eq!(settings["port"], json!(47182));
        assert_eq!(settings["id"], json!("9deed72d-8f4a-42f8-8c22-ee0d5f6ed6c2"));
        assert_eq!(settings["encryption"], json!("mlkem768x25519plus.native.0rtt.KEY"));
        assert_eq!(settings["flow"], json!("xtls-rprx-vision"));

        let reality = &out["streamSettings"]["realitySettings"];
        assert_eq!(reality["publicKey"], json!("PBK"));
        assert_eq!(reality["shortId"], json!("79a1"));
        assert_eq!(reality["spiderX"], json!("/spider"));
        assert_eq!(reality["serverName"], json!("www.icloud.com"));
    }

    #[test]
    fn tls_never_asks_xray_to_skip_verification() {
        // Такой узел пришёл из публичного списка и лишил подключения все серверы:
        // Xray 26.10 отвергает allowInsecure вместе со всем документом.
        let node = ServerNode {
            protocol: Protocol::Trojan,
            network: Network::Xhttp,
            security: Security::Tls,
            sni: "www.example.test".into(),
            allow_insecure: true,
            ..Default::default()
        };
        let built = build(&[node], 24150, "warning").unwrap().unwrap();
        let tls = &built.json["outbounds"][0]["streamSettings"]["tlsSettings"];
        assert_eq!(tls["serverName"], json!("www.example.test"));
        assert!(tls.get("allowInsecure").is_none());
    }

    #[test]
    fn a_rejection_is_traced_back_to_its_node() {
        let nodes = vec![encrypted_node("a"), encrypted_node("b")];
        let built = build(&nodes, 24150, "warning").unwrap().unwrap();

        let about = |tag: &str| {
            format!(
                "Failed to start: main: failed to load config files: [xray.json] > infra/conf: \
                 failed to build outbound config with tag {tag} > infra/conf: failed to build \
                 stream settings for outbound detour"
            )
        };
        assert_eq!(built.rejected_node(&about("out-1")), Some("b"));
        assert_eq!(built.rejected_node(&about("out-7")), None);
        assert_eq!(built.rejected_node("failed to listen on 127.0.0.1:24150"), None);
    }

    fn masque_node(id: &str) -> ServerNode {
        let mut node = ServerNode {
            id: id.into(),
            name: "nl-masque".into(),
            protocol: Protocol::Masque,
            address: "203.0.113.9".into(),
            port: 8443,
            security: Security::Tls,
            sni: "masque.example.test".into(),
            path: "/.well-known/masque/ip/*/*/".into(),
            password: "pw-ivy".into(),
            ..Default::default()
        };
        node.set_alpn(vec!["h3".into()]);
        node.set_username("ivy@example.test");
        node
    }

    #[test]
    fn masque_gets_its_own_transport_and_basic_credentials() {
        let built = build(&[masque_node("m")], 24150, "warning").unwrap().unwrap();
        assert_eq!(built.ports["m"], 24150);
        let out = &built.json["outbounds"][0];

        assert_eq!(out["protocol"], json!("masque"));
        assert_eq!(out["settings"], json!({ "address": "203.0.113.9", "port": 8443 }));
        let stream = &out["streamSettings"];
        assert_eq!(stream["network"], json!("masque"));
        assert_eq!(stream["security"], json!("tls"));
        assert_eq!(stream["tlsSettings"]["serverName"], json!("masque.example.test"));
        assert_eq!(stream["tlsSettings"]["alpn"], json!(["h3"]));
        assert_eq!(
            stream["masqueSettings"],
            json!({
                "path": "/.well-known/masque/ip/*/*/",
                "user": "ivy@example.test",
                "pass": "pw-ivy"
            })
        );
    }

    #[test]
    fn masque_leaves_unset_values_to_xray() {
        // Пустой путь — значит путь RFC 9484 по умолчанию, пустой host —
        // значит имя TLS; явная пустая строка сломала бы оба.
        let mut node = ServerNode {
            sni: String::new(),
            path: String::new(),
            allow_insecure: true,
            ..masque_node("m")
        };
        node.set_alpn(Vec::new());
        let built = build(&[node], 24150, "warning").unwrap().unwrap();
        let stream = &built.json["outbounds"][0]["streamSettings"];
        assert_eq!(stream["tlsSettings"]["serverName"], json!("203.0.113.9"));
        assert!(stream["tlsSettings"].get("alpn").is_none());
        // Xray 26.10 убрал allowInsecure и отвергает с ним весь документ.
        assert!(stream["tlsSettings"].get("allowInsecure").is_none());
        assert!(stream["masqueSettings"].get("path").is_none());
        assert!(stream["masqueSettings"].get("host").is_none());
    }

    #[test]
    fn hysteria2_is_rejected_rather_than_mangled() {
        // Only sing-box speaks it; silently emitting a broken Xray outbound
        // would be worse than refusing.
        let node = ServerNode {
            protocol: Protocol::Hysteria2,
            network: Network::Xhttp,
            ..Default::default()
        };
        assert!(build(&[node], 24150, "warning").is_err());
    }
}
