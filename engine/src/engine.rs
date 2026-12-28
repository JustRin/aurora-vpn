//! Сборка всего вместе и путь соединения: правила → исходящий → перекачка.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::RwLock;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use crate::common::{BoxStream, PacketConn, Target};
use crate::config::Config;
use crate::dns::Dns;
use crate::outbound::Outbounds;
use crate::router::{load_rule_sets, Action, Decision, DnsRules, Meta, Router};
use crate::sniff;
use crate::tracker::{ConnGuard, Counted, Tracker};

/// Хватает на постквантовый ClientHello Chrome (ML-KEM ~1.5–2 КБ) и заголовок HTTP.
/// Клиент, молчащий дольше, — протокол, где первым говорит сервер: ждать его дальше
/// значит заставлять ждать пользователя.
const SNIFF_BYTES: usize = 4096;
const SNIFF_TIMEOUT: Duration = Duration::from_millis(100);
const DNS_SNIFF_TIMEOUT: Duration = Duration::from_millis(500);
const DNS_TCP_IDLE: Duration = Duration::from_secs(30);
/// Одна полная запись TLS на направление. Оба буфера живут до закрытия TCP,
/// в том числе у сотен простаивающих соединений браузера.
const RELAY_BUF: usize = 16 * 1024;
const FIRST_DATA_BYTES: usize = 4096;
const FIRST_DATA_WAIT: Duration = Duration::from_millis(20);

pub struct Context {
    pub outbounds: Outbounds,
    pub router: Router,
    pub dns: Arc<Dns>,
    pub tracker: Arc<Tracker>,
    pub mode: Arc<RwLock<String>>,
}

/// Текущий контекст: движок перезапускается в одном процессе, поэтому не OnceLock.
static GLOBAL: RwLock<Option<Arc<Context>>> = parking_lot::const_rwlock(None);

pub fn try_global() -> Option<Arc<Context>> {
    GLOBAL.read().clone()
}

/// Добавить к проверенным исходящим DNS и правила маршрутизации.
pub fn build(cfg: &Config, outbounds: Outbounds) -> Result<Arc<Context>, String> {
    let default_mode = &cfg.experimental.clash_api.default_mode;
    let mode = Arc::new(RwLock::new(if default_mode.is_empty() { "Rule".to_string() } else { default_mode.clone() }));

    let sets: HashMap<_, _> = load_rule_sets(&cfg.route);
    let router = Router::new(&cfg.route, &sets, mode.clone());
    let dns_rules = DnsRules::new(&cfg.dns.rules, &sets, mode.clone());

    // У sing-box это либо тег, либо объект с полем `server`.
    let resolver = match &cfg.route.default_domain_resolver {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Object(o) => o.get("server").and_then(|v| v.as_str()).unwrap_or_default().to_string(),
        _ => String::new(),
    };
    let dns = Arc::new(Dns::new(&cfg.dns, &resolver, dns_rules)?);

    Ok(Arc::new(Context { outbounds, router, dns, tracker: Arc::new(Tracker::default()), mode }))
}

pub fn install(ctx: Arc<Context>) {
    crate::dns::set_global(Some(ctx.dns.clone()));
    *GLOBAL.write() = Some(ctx);
}

pub fn clear() {
    crate::dns::set_global(None);
    *GLOBAL.write() = None;
}

/// Сбросить пулы, DNS-кэш и полуоткрытые соединения после смены физической сети
/// (Wi-Fi ↔ мобильная, новый роутер, смена DHCP IP): старые сокеты на мёртвом
/// интерфейсе иначе висят минутами до TCP keepalive.
pub fn on_network_change() {
    crate::common::bump_network_generation();
    if let Some(ctx) = try_global() {
        ctx.dns.reset_pools();
        ctx.tracker.close_all();
    }
}

/// Подсмотреть начало потока. Прочитанное остаётся в `prefix` и уйдёт на сервер.
pub async fn sniff_stream<R: AsyncRead + Unpin>(stream: &mut R, meta: &mut Meta, prefix: &mut Vec<u8>) {
    let mut buf = vec![0u8; SNIFF_BYTES];
    let is_dns_port = meta.destination.as_ref().is_some_and(|d| d.port == 53);
    let deadline = tokio::time::Instant::now() + if is_dns_port { DNS_SNIFF_TIMEOUT } else { SNIFF_TIMEOUT };
    let Ok(Ok(mut filled)) = tokio::time::timeout_at(deadline, stream.read(&mut buf)).await else {
        return;
    };
    if filled == 0 {
        return;
    }
    if is_dns_port {
        // TCP/53 (RFC 1035 §4.2.2) может прийти двумя сегментами: сначала длина, потом запрос.
        while filled < 2 {
            match tokio::time::timeout_at(deadline, stream.read(&mut buf[filled..])).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => filled += n,
            }
        }
        if filled >= 2 {
            let msg_len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
            if msg_len >= 12 {
                let want = (2 + msg_len).min(SNIFF_BYTES);
                while filled < want {
                    match tokio::time::timeout_at(deadline, stream.read(&mut buf[filled..want])).await {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                        Ok(Ok(n)) => filled += n,
                    }
                }
            }
        }
    } else if filled >= 5 && buf[0] == 22 && buf[1] == 3 {
        // Постквантовый ClientHello часто приходит двумя TCP-сегментами: если видна
        // запись TLS Handshake, дочитываем её до конца в пределах того же дедлайна.
        let want = (5 + (usize::from(buf[3]) << 8 | usize::from(buf[4]))).min(SNIFF_BYTES);
        while filled < want {
            match tokio::time::timeout_at(deadline, stream.read(&mut buf[filled..want])).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => filled += n,
            }
        }
    }
    buf.truncate(filled);
    let found = if is_dns_port { sniff::dns_tcp(&buf) } else { None }
        .or_else(|| sniff::tls(&buf))
        .or_else(|| sniff::http(&buf));
    if let Some(found) = found {
        meta.protocol = Some(found.protocol);
        if meta.domain.is_none() {
            meta.domain = found.domain;
        }
    }
    *prefix = buf;
}

pub fn sniff_packet(data: &[u8], meta: &mut Meta) {
    let port = meta.destination.as_ref().map_or(0, |d| d.port);
    let found = if port == 53 {
        sniff::dns(data)
    } else {
        sniff::quic(data).or_else(|| sniff::dns(data).filter(|_| port == 5353))
    };
    if let Some(found) = found {
        meta.protocol = Some(found.protocol);
        if meta.domain.is_none() {
            meta.domain = found.domain;
        }
    }
}

impl Context {
    /// `resolve`: подставить адрес для IP-правил, сам адрес назначения не трогая —
    /// имя должно дойти до прокси именем.
    async fn resolve_step(&self, meta: &mut Meta) {
        let Some(domain) = meta.destination.as_ref().and_then(Target::domain).map(str::to_string) else {
            return;
        };
        if let Ok(addrs) = crate::dns::resolve_direct(&domain, 0).await {
            if let Some(addr) = addrs.first() {
                meta.resolved_ip = Some(addr.ip());
            }
        }
    }

    /// TCP целиком: правила, дозвон, перекачка. `prefix` — уже прочитанное.
    pub async fn handle_tcp(self: Arc<Self>, mut client: BoxStream, mut meta: Meta, need_sniff: bool) {
        let mut prefix = Vec::new();
        let mut from = 0;
        let mut sniffed = false;

        let (tag, rule) = loop {
            match self.router.next(&mut meta, from).await {
                Decision::Final(tag) => break (tag, "final".to_string()),
                Decision::Step(action, next) => {
                    from = next;
                    match action {
                        Action::Sniff => {
                            if need_sniff && !sniffed {
                                sniffed = true;
                                sniff_stream(&mut client, &mut meta, &mut prefix).await;
                            }
                        }
                        Action::Resolve => self.resolve_step(&mut meta).await,
                        Action::Route(tag) => break (tag.as_str(), format!("rule#{next}")),
                        Action::Reject => {
                            crate::debug!("router", "{}: отклонено правилом", show(&meta));
                            return;
                        }
                        Action::HijackDns => {
                            self.dns_over_tcp(client, meta, prefix).await;
                            return;
                        }
                    }
                }
            }
        };

        let Some((leaf, chains)) = self.outbounds.leaf(tag) else {
            crate::warn!("router", "исходящего {tag} нет в конфиге");
            return;
        };
        let target = self.dial_target(&meta);
        let Some(target) = target else {
            crate::debug!("router", "нет адреса назначения");
            return;
        };

        crate::debug!("router", "tcp {target} → {tag}");
        // Определяем процесс параллельно с дозвоном — 0 мс задержки на трассе, но
        // каждое соединение в статистике знает своё приложение даже без раздельного туннеля.
        let (dial_res, proc_found) = if meta.process.is_none() {
            if let Some(src) = meta.source {
                tokio::join!(leaf.dial(&target), crate::procinfo::lookup(meta.network, src))
            } else {
                (leaf.dial(&target).await, None)
            }
        } else {
            (leaf.dial(&target).await, None)
        };
        if let Some(p) = proc_found {
            meta.process = Some(Some(p));
        }
        match dial_res {
            Ok(remote) => {
                self.tracker.metrics.dial_ok.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let guard = self.tracker.open(&meta, chains, rule);
                relay(client, remote, prefix, guard, self.tracker.clone()).await;
            }
            Err(e) => {
                let proc_path = meta
                    .process
                    .as_ref()
                    .and_then(Option::as_ref)
                    .map(|p| p.path.as_str())
                    .unwrap_or_default();
                self.tracker.record_dial_fail(proc_path);
                crate::debug!("outbound", "{target} через {tag}: {e}");
            }
        }
    }

    /// Куда дозваниваться: fakeip разворачивается в имя, обычный IP остаётся IP.
    pub fn dial_target(&self, meta: &Meta) -> Option<Target> {
        let dest = meta.destination.as_ref()?;
        if let Some(ip) = dest.ip() {
            if let Some(name) = self.dns.fake_lookup(ip) {
                return Some(Target::new(&name, dest.port));
            }
        }
        Some(dest.clone())
    }

    async fn dns_over_tcp(&self, mut client: BoxStream, mut meta: Meta, prefix: Vec<u8>) {
        let mut pending = prefix;
        let mut chunk = [0u8; 2048];
        loop {
            while pending.len() < 2 {
                match tokio::time::timeout(DNS_TCP_IDLE, client.read(&mut chunk)).await {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
                    Ok(Ok(n)) => pending.extend_from_slice(&chunk[..n]),
                }
            }
            let len = usize::from(u16::from_be_bytes([pending[0], pending[1]]));
            if len == 0 {
                return;
            }
            while pending.len() < 2 + len {
                match tokio::time::timeout(DNS_TCP_IDLE, client.read(&mut chunk)).await {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
                    Ok(Ok(n)) => pending.extend_from_slice(&chunk[..n]),
                }
            }
            let reply = self.dns.handle_query(&pending[2..2 + len], &mut meta).await;
            pending.drain(..2 + len);
            if reply.len() > usize::from(u16::MAX) {
                return;
            }
            let mut frame = Vec::with_capacity(reply.len() + 2);
            frame.extend_from_slice(&(reply.len() as u16).to_be_bytes());
            frame.extend_from_slice(&reply);
            if client.write_all(&frame).await.is_err() || client.flush().await.is_err() {
                return;
            }
        }
    }
}

pub fn show(meta: &Meta) -> String {
    meta.destination.as_ref().map(ToString::to_string).unwrap_or_default()
}

pub async fn relay(mut client: BoxStream, remote: BoxStream, mut prefix: Vec<u8>, guard: ConnGuard, tracker: Arc<Tracker>) {
    // Заголовок протокола должен уйти одним куском с первыми данными: короткий пакет
    // с одним заголовком легко распознать по длине. Обычно данные уже лежат в сокете —
    // пока шёл дозвон, клиент успел их отправить. Ждём только тех, кто молчит: это
    // протоколы, где первым говорит сервер.
    if prefix.is_empty() {
        let mut first = vec![0u8; FIRST_DATA_BYTES];
        match tokio::time::timeout(FIRST_DATA_WAIT, client.read(&mut first)).await {
            Ok(Ok(0)) | Ok(Err(_)) => return,
            Ok(Ok(n)) => {
                first.truncate(n);
                prefix = first;
            }
            Err(_) => {}
        }
    }
    let mut remote = Counted { inner: remote, tracker: tracker.clone(), info: guard.info.clone() };
    if !prefix.is_empty() {
        // Без flush сброс произошёл бы только после следующих данных клиента.
        if remote.write_all(&prefix).await.is_err() || remote.flush().await.is_err() {
            return;
        }
    }
    // Иначе эти килобайты пролежат мёртвым грузом всю жизнь соединения.
    drop(prefix);
    let copy = tokio::io::copy_bidirectional_with_sizes(&mut client, &mut remote, RELAY_BUF, RELAY_BUF);
    tokio::select! {
        result = copy => {
            if let Err(e) = result {
                if !is_churn(&e) {
                    tracker.record_relay_error(&guard.info.process);
                    crate::debug!("relay", "{e}");
                }
            }
        }
        _ = guard.info.cancel.notified() => {}
    }
}

/// Обычное завершение: вкладку закрыли, сервер оборвал простаивающее соединение.
fn is_churn(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted | io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof
    )
}

pub struct UdpRoute {
    pub conn: Arc<dyn PacketConn>,
    pub guard: ConnGuard,
}

impl Context {
    /// Открыть UDP-сессию по первому пакету.
    pub async fn open_udp(&self, first: &[u8], meta: &mut Meta) -> UdpOpen {
        sniff_packet(first, meta);
        let mut from = 0;
        let (tag, rule) = loop {
            match self.router.next(meta, from).await {
                Decision::Final(tag) => break (tag, "final".to_string()),
                Decision::Step(action, next) => {
                    from = next;
                    match action {
                        Action::Sniff => {} // уже подсмотрели
                        Action::Resolve => self.resolve_step(meta).await,
                        Action::Route(tag) => break (tag.as_str(), format!("rule#{next}")),
                        Action::Reject => return UdpOpen::Reject,
                        Action::HijackDns => return UdpOpen::Dns,
                    }
                }
            }
        };
        let Some((leaf, chains)) = self.outbounds.leaf(tag) else {
            return UdpOpen::Reject;
        };
        let Some(target) = self.dial_target(meta) else {
            return UdpOpen::Reject;
        };
        let (dial_res, proc_found) = if meta.process.is_none() {
            if let Some(src) = meta.source {
                tokio::join!(leaf.dial_udp(&target), crate::procinfo::lookup(meta.network, src))
            } else {
                (leaf.dial_udp(&target).await, None)
            }
        } else {
            (leaf.dial_udp(&target).await, None)
        };
        if let Some(p) = proc_found {
            meta.process = Some(Some(p));
        }
        match dial_res {
            Ok(conn) => {
                self.tracker.metrics.dial_ok.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let guard = self.tracker.open(meta, chains, rule);
                UdpOpen::Session(UdpRoute { conn: Arc::from(conn), guard })
            }
            Err(e) => {
                let proc_path = meta
                    .process
                    .as_ref()
                    .and_then(Option::as_ref)
                    .map(|p| p.path.as_str())
                    .unwrap_or_default();
                self.tracker.record_dial_fail(proc_path);
                crate::debug!("outbound", "udp {target} через {tag}: {e}");
                UdpOpen::Reject
            }
        }
    }
}

pub enum UdpOpen {
    Session(UdpRoute),
    Dns,
    Reject,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, SocketAddr};

    use crate::config::Config;
    use crate::outbound::Outbounds;

    fn dns_query_packet(name: &str, qtype: u16, id: u16) -> Vec<u8> {
        let mut out = Vec::with_capacity(name.len() + 18);
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&[0, 1]);
        out
    }

    async fn mock_dns_server(ip: [u8; 4]) -> SocketAddr {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                if n < 12 {
                    continue;
                }
                let mut reply = buf[..n].to_vec();
                reply[2] = 0x81;
                reply[3] = 0x80;
                reply[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
                reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                reply.extend_from_slice(&ip);
                let _ = sock.send_to(&reply, from).await;
            }
        });
        addr
    }

    fn answer_ip(reply: &[u8]) -> Option<IpAddr> {
        let (ips, _) = crate::dns::parse_answers(reply)?;
        ips.into_iter().next()
    }

    #[tokio::test]
    async fn tcp_53_is_hijacked_across_multiple_queries_and_split_frames() {
        let direct_dns = mock_dns_server([10, 0, 0, 1]).await;
        let remote_dns = mock_dns_server([20, 0, 0, 2]).await;

        let cfg: Config = serde_json::from_value(serde_json::json!({
            "dns": {
                "servers": [
                    { "type": "udp", "tag": "dns-direct", "server": direct_dns.ip().to_string(), "server_port": direct_dns.port() },
                    { "type": "udp", "tag": "dns-remote", "server": remote_dns.ip().to_string(), "server_port": remote_dns.port() }
                ],
                "rules": [
                    { "domain_suffix": ["ru"], "server": "dns-direct" }
                ],
                "final": "dns-remote",
                "strategy": "ipv4_only"
            },
            "outbounds": [{ "type": "direct", "tag": "direct" }],
            "route": {
                "rules": [
                    { "action": "sniff" },
                    { "protocol": "dns", "action": "hijack-dns" },
                    { "ip_is_private": true, "outbound": "direct" }
                ],
                "final": "direct"
            }
        }))
        .unwrap();

        let (outbounds, _) = Outbounds::build(&cfg.outbounds, &cfg.endpoints);
        let ctx = build(&cfg, outbounds).unwrap();

        for dst in ["172.19.0.2:53", "77.88.8.8:53", "1.1.1.1:53"] {
            let (mut client, server) = tokio::io::duplex(4096);
            let dst_addr: SocketAddr = dst.parse().unwrap();
            let meta = Meta {
                network: "tcp",
                destination: Some(Target::from_addr(dst_addr)),
                ..Default::default()
            };
            let task = tokio::spawn(ctx.clone().handle_tcp(Box::new(server), meta, true));

            // 1-й запрос: зарубежный домен, специально разбит на длину и тело.
            let q1 = dns_query_packet("instagram.com", 1, 0x1111);
            client.write_all(&(q1.len() as u16).to_be_bytes()).await.unwrap();
            client.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            client.write_all(&q1).await.unwrap();
            client.flush().await.unwrap();

            let r1_len = client.read_u16().await.unwrap() as usize;
            let mut r1 = vec![0u8; r1_len];
            client.read_exact(&mut r1).await.unwrap();
            assert_eq!(&r1[..2], &[0x11, 0x11]);
            assert_eq!(answer_ip(&r1), Some("20.0.0.2".parse().unwrap()), "{dst}: должен идти в dns-remote");

            // 2-й запрос в том же TCP-соединении: .ru-домен должен уйти в dns-direct.
            let q2 = dns_query_packet("yandex.ru", 1, 0x2222);
            let mut f2 = Vec::with_capacity(q2.len() + 2);
            f2.extend_from_slice(&(q2.len() as u16).to_be_bytes());
            f2.extend_from_slice(&q2);
            client.write_all(&f2).await.unwrap();
            client.flush().await.unwrap();

            let r2_len = client.read_u16().await.unwrap() as usize;
            let mut r2 = vec![0u8; r2_len];
            client.read_exact(&mut r2).await.unwrap();
            assert_eq!(&r2[..2], &[0x22, 0x22]);
            assert_eq!(answer_ip(&r2), Some("10.0.0.1".parse().unwrap()), "{dst}: должен идти в dns-direct");

            drop(client);
            tokio::time::timeout(Duration::from_secs(2), task).await.unwrap().unwrap();
        }

        assert_eq!(ctx.tracker.metrics.dial_fail.load(std::sync::atomic::Ordering::Relaxed), 0);
    }
}
