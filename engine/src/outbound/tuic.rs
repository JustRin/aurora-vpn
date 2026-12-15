//! TUIC v5: QUIC, аутентификация через TLS-экспортёр ключей, потоки на TCP,
//! датаграммы (`native`) и однонаправленные потоки (`quic`) на UDP.
//!
//! Одно QUIC-соединение на узел с закрытием по простою (как у Hysteria2), чтобы
//! сотни замеренных узлов не держали фоновый keep-alive.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use super::Outbound;
use crate::common::{other, parse_uuid, udp_std_socket, BoxStream, Host, PacketConn, Target};
use crate::config::OutboundOpts;
use crate::tls::rustls_config;

const VER: u8 = 0x05;
const CMD_AUTHENTICATE: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const CMD_PACKET: u8 = 0x02;
const CMD_DISSOCIATE: u8 = 0x03;
const CMD_HEARTBEAT: u8 = 0x04;

const ADDR_NONE: u8 = 0xff;
const ADDR_DOMAIN: u8 = 0x00;
const ADDR_IPV4: u8 = 0x01;
const ADDR_IPV6: u8 = 0x02;

const IDLE_CLOSE: Duration = Duration::from_secs(60);
const UDP_BUFFER: usize = 16 * 1024 * 1024;
const FRAG_TTL: Duration = Duration::from_secs(5);
const MAX_PENDING_FRAGS: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
enum UdpRelayMode {
    Native,
    Quic,
}

#[derive(Clone, Copy)]
enum Congestion {
    Cubic,
    Bbr,
    NewReno,
}

fn write_addr(target: &Target, out: &mut Vec<u8>) {
    match &target.host {
        Host::Domain(d) => {
            let bytes = d.as_bytes();
            let len = bytes.len().min(255);
            out.push(ADDR_DOMAIN);
            out.push(len as u8);
            out.extend_from_slice(&bytes[..len]);
        }
        Host::Ip(IpAddr::V4(ip)) => {
            out.push(ADDR_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            out.push(ADDR_IPV6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
}

/// Разбор адреса TUIC v5: `ADDR_NONE` → `Ok(None)`, иначе `Ok(Some(target))`.
fn read_addr(data: &[u8]) -> Option<(Option<Target>, usize)> {
    let atyp = *data.first()?;
    match atyp {
        ADDR_NONE => Some((None, 1)),
        ADDR_DOMAIN => {
            let len = *data.get(1)? as usize;
            let name = std::str::from_utf8(data.get(2..2 + len)?).ok()?;
            let port = u16::from_be_bytes(data.get(2 + len..4 + len)?.try_into().ok()?);
            Some((Some(Target { host: Host::Domain(name.to_ascii_lowercase()), port }), 4 + len))
        }
        ADDR_IPV4 => {
            let o: [u8; 4] = data.get(1..5)?.try_into().ok()?;
            let port = u16::from_be_bytes(data.get(5..7)?.try_into().ok()?);
            Some((Some(Target { host: Host::Ip(IpAddr::from(o)), port }), 7))
        }
        ADDR_IPV6 => {
            let o: [u8; 16] = data.get(1..17)?.try_into().ok()?;
            let port = u16::from_be_bytes(data.get(17..19)?.try_into().ok()?);
            Some((Some(Target { host: Host::Ip(IpAddr::from(o)), port }), 19))
        }
        _ => None,
    }
}

async fn read_addr_async<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<Target>> {
    let mut atyp = [0u8; 1];
    r.read_exact(&mut atyp).await?;
    match atyp[0] {
        ADDR_NONE => Ok(None),
        ADDR_DOMAIN => {
            let mut len = [0u8; 1];
            r.read_exact(&mut len).await?;
            let mut buf = vec![0u8; len[0] as usize + 2];
            r.read_exact(&mut buf).await?;
            let name = std::str::from_utf8(&buf[..len[0] as usize])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "tuic: неверный домен"))?;
            let port = u16::from_be_bytes([buf[len[0] as usize], buf[len[0] as usize + 1]]);
            Ok(Some(Target { host: Host::Domain(name.to_ascii_lowercase()), port }))
        }
        ADDR_IPV4 => {
            let mut buf = [0u8; 6];
            r.read_exact(&mut buf).await?;
            let ip = IpAddr::from([buf[0], buf[1], buf[2], buf[3]]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok(Some(Target { host: Host::Ip(ip), port }))
        }
        ADDR_IPV6 => {
            let mut buf = [0u8; 18];
            r.read_exact(&mut buf).await?;
            let o: [u8; 16] = buf[..16].try_into().unwrap();
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok(Some(Target { host: Host::Ip(IpAddr::from(o)), port }))
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, "tuic: неизвестный тип адреса")),
    }
}

struct UdpFragment {
    pkt_id: u16,
    frag_total: u8,
    frag_id: u8,
    addr: Option<Target>,
    payload: Bytes,
}

fn encode_packet(
    assoc_id: u16,
    pkt_id: u16,
    frag_total: u8,
    frag_id: u8,
    addr_bytes: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + addr_bytes.len() + payload.len());
    out.push(VER);
    out.push(CMD_PACKET);
    out.extend_from_slice(&assoc_id.to_be_bytes());
    out.extend_from_slice(&pkt_id.to_be_bytes());
    out.push(frag_total);
    out.push(frag_id);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(addr_bytes);
    out.extend_from_slice(payload);
    out
}

fn parse_packet(data: Bytes) -> Option<(u16, UdpFragment)> {
    if data.len() < 11 || data[0] != VER || data[1] != CMD_PACKET {
        return None;
    }
    let assoc_id = u16::from_be_bytes([data[2], data[3]]);
    let pkt_id = u16::from_be_bytes([data[4], data[5]]);
    let frag_total = data[6];
    let frag_id = data[7];
    if frag_total == 0 || frag_id >= frag_total {
        return None;
    }
    let size = u16::from_be_bytes([data[8], data[9]]) as usize;
    let (addr, used) = read_addr(&data[10..])?;
    let start = 10 + used;
    let end = start.checked_add(size)?;
    if data.len() < end {
        return None;
    }
    Some((
        assoc_id,
        UdpFragment { pkt_id, frag_total, frag_id, addr, payload: data.slice(start..end) },
    ))
}

type Sessions = Arc<Mutex<HashMap<u16, mpsc::Sender<UdpFragment>>>>;

struct Live {
    conn: quinn::Connection,
    active: Arc<AtomicUsize>,
    sessions: Sessions,
    gen: u64,
    _endpoint: quinn::Endpoint,
}

pub struct Tuic {
    tag: String,
    server: String,
    port: u16,
    uuid: [u8; 16],
    password: String,
    sni: String,
    insecure: bool,
    alpn: Vec<String>,
    congestion: Congestion,
    udp_relay_mode: UdpRelayMode,
    heartbeat: Duration,
    live: tokio::sync::Mutex<Option<Arc<Live>>>,
}

static NEXT_ASSOC: AtomicU16 = AtomicU16::new(1);

impl Tuic {
    pub fn new(o: &OutboundOpts) -> Result<Self, String> {
        let uuid = parse_uuid(&o.uuid).ok_or_else(|| "tuic: неверный uuid".to_string())?;
        let congestion = match o.congestion_control.trim().to_ascii_lowercase().as_str() {
            "" | "cubic" => Congestion::Cubic,
            "bbr" => Congestion::Bbr,
            "new_reno" => Congestion::NewReno,
            other => return Err(format!("tuic: алгоритм управления перегрузкой {other} не поддержан")),
        };
        let udp_relay_mode = match o.udp_relay_mode.trim().to_ascii_lowercase().as_str() {
            "" | "native" => UdpRelayMode::Native,
            "quic" => UdpRelayMode::Quic,
            other => return Err(format!("tuic: режим udp_relay_mode {other} не поддержан")),
        };
        let tls = o.tls.clone().unwrap_or_default();
        let sni = if tls.server_name.is_empty() { o.server.clone() } else { tls.server_name.clone() };
        let alpn = if tls.alpn.is_empty() { vec!["h3".to_string()] } else { tls.alpn.clone() };
        let heartbeat = Duration::from_secs(crate::config::seconds(&o.heartbeat, 10).max(1));
        Ok(Self {
            tag: o.tag.clone(),
            server: o.server.clone(),
            port: o.server_port,
            uuid,
            password: o.password.clone(),
            sni,
            insecure: tls.insecure,
            alpn,
            congestion,
            udp_relay_mode,
            heartbeat,
            live: tokio::sync::Mutex::new(None),
        })
    }

    async fn connect(&self) -> io::Result<Arc<Live>> {
        let gen = crate::common::network_generation();
        let addrs = crate::dns::resolve_server(&self.server, self.port).await?;
        if addrs.is_empty() {
            return Err(other("tuic: нет адреса"));
        }

        let mut tls = rustls_config(self.insecure, &self.alpn).map_err(io::Error::other)?;
        tls.enable_early_data = false;
        let crypto = Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(io::Error::other)?);

        let sni = self.sni.clone();
        let congestion = self.congestion;
        let heartbeat = self.heartbeat;
        let (endpoint, conn) = crate::common::race(addrs, move |addr: SocketAddr| {
            let crypto = crypto.clone();
            let sni = sni.clone();
            async move {
                let socket = udp_std_socket(addr.is_ipv6())?;
                let tuning = socket2::SockRef::from(&socket);
                let _ = tuning.set_recv_buffer_size(UDP_BUFFER);
                let _ = tuning.set_send_buffer_size(UDP_BUFFER);

                let mut client = quinn::ClientConfig::new(crypto);
                let mut transport = quinn::TransportConfig::default();
                transport
                    .max_idle_timeout(Some(Duration::from_secs(30).try_into().map_err(io::Error::other)?))
                    .keep_alive_interval(Some(heartbeat))
                    .stream_receive_window(quinn::VarInt::from_u32(8 * 1024 * 1024))
                    .receive_window(quinn::VarInt::from_u32(20 * 1024 * 1024))
                    .send_window(16 * 1024 * 1024)
                    .max_concurrent_bidi_streams(quinn::VarInt::from_u32(1024))
                    .max_concurrent_uni_streams(quinn::VarInt::from_u32(1024))
                    .initial_rtt(Duration::from_millis(100))
                    .datagram_receive_buffer_size(Some(2 * 1024 * 1024))
                    .datagram_send_buffer_size(2 * 1024 * 1024);
                match congestion {
                    Congestion::Cubic => {
                        transport.congestion_controller_factory(Arc::new(quinn::congestion::CubicConfig::default()));
                    }
                    Congestion::Bbr => {
                        transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
                    }
                    Congestion::NewReno => {
                        transport.congestion_controller_factory(Arc::new(quinn::congestion::NewRenoConfig::default()));
                    }
                }
                client.transport_config(Arc::new(transport));

                let mut ep_cfg = quinn::EndpointConfig::default();
                let _ = ep_cfg.max_udp_payload_size(1472);
                let runtime = quinn::default_runtime().ok_or_else(|| other("tuic: нет рантайма"))?;
                let endpoint = quinn::Endpoint::new(ep_cfg, None, socket, runtime)?;
                let conn = tokio::time::timeout(
                    crate::common::DIAL_TIMEOUT,
                    endpoint.connect_with(client, addr, &sni).map_err(io::Error::other)?,
                )
                .await
                .map_err(|_| other("tuic: таймаут рукопожатия QUIC"))?
                .map_err(io::Error::other)?;
                Ok((endpoint, conn))
            }
        })
        .await?;

        self.authenticate(&conn).await?;

        let sessions: Sessions = Default::default();
        let active = Arc::new(AtomicUsize::new(0));
        spawn_datagram_pump(conn.clone(), sessions.clone());
        spawn_uni_pump(conn.clone(), sessions.clone());
        spawn_idle_reaper(conn.clone(), active.clone(), self.heartbeat);
        Ok(Arc::new(Live { conn, active, sessions, gen, _endpoint: endpoint }))
    }

    async fn authenticate(&self, conn: &quinn::Connection) -> io::Result<()> {
        let mut token = [0u8; 32];
        conn.export_keying_material(&mut token, &self.uuid, self.password.as_bytes())
            .map_err(|_| other("tuic: не удалось экспортировать ключ TLS"))?;
        let mut frame = [0u8; 50];
        frame[0] = VER;
        frame[1] = CMD_AUTHENTICATE;
        frame[2..18].copy_from_slice(&self.uuid);
        frame[18..50].copy_from_slice(&token);

        let mut send = conn.open_uni().await.map_err(io::Error::other)?;
        send.write_all(&frame).await.map_err(io::Error::other)?;
        send.finish().map_err(io::Error::other)?;
        Ok(())
    }

    async fn live(&self) -> io::Result<Arc<Live>> {
        let mut slot = self.live.lock().await;
        let gen = crate::common::network_generation();
        if let Some(live) = &*slot {
            if live.conn.close_reason().is_none() && live.gen == gen {
                return Ok(live.clone());
            }
            live.conn.close(0u32.into(), b"");
        }
        let live = self.connect().await?;
        *slot = Some(live.clone());
        Ok(live)
    }
}

fn spawn_idle_reaper(conn: quinn::Connection, active: Arc<AtomicUsize>, heartbeat: Duration) {
    let metrics = crate::engine::try_global().map(|ctx| ctx.tracker.metrics.clone());
    tokio::spawn(async move {
        let mut idle = Duration::ZERO;
        let mut since_hb = Duration::ZERO;
        let mut prev_sent = 0u64;
        let mut prev_lost = 0u64;
        const STEP: Duration = Duration::from_secs(2);
        let mut flush_stats = |conn: &quinn::Connection| {
            let Some(m) = &metrics else { return };
            let path = conn.stats().path;
            let ds = path.sent_packets.saturating_sub(prev_sent);
            let dl = path.lost_packets.saturating_sub(prev_lost);
            prev_sent = path.sent_packets;
            prev_lost = path.lost_packets;
            if ds > 0 {
                m.quic_packets_sent.fetch_add(ds, Ordering::Relaxed);
            }
            if dl > 0 {
                m.quic_packets_lost.fetch_add(dl, Ordering::Relaxed);
            }
        };
        loop {
            tokio::select! {
                _ = conn.closed() => {
                    flush_stats(&conn);
                    return;
                }
                _ = tokio::time::sleep(STEP) => {}
            }
            flush_stats(&conn);
            if active.load(Ordering::Relaxed) > 0 {
                idle = Duration::ZERO;
                since_hb += STEP;
                if since_hb >= heartbeat {
                    since_hb = Duration::ZERO;
                    if conn.max_datagram_size().is_some() {
                        let _ = conn.send_datagram(Bytes::from_static(&[VER, CMD_HEARTBEAT]));
                    }
                }
                continue;
            }
            idle += STEP;
            if idle >= IDLE_CLOSE {
                conn.close(0u32.into(), b"");
                flush_stats(&conn);
                return;
            }
        }
    });
}

fn spawn_datagram_pump(conn: quinn::Connection, sessions: Sessions) {
    tokio::spawn(async move {
        while let Ok(data) = conn.read_datagram().await {
            let Some((assoc_id, frag)) = parse_packet(data) else {
                continue;
            };
            let tx = sessions.lock().get(&assoc_id).cloned();
            if let Some(tx) = tx {
                let _ = tx.try_send(frag);
            }
        }
    });
}

fn spawn_uni_pump(conn: quinn::Connection, sessions: Sessions) {
    tokio::spawn(async move {
        while let Ok(mut recv) = conn.accept_uni().await {
            let sessions = sessions.clone();
            tokio::spawn(async move {
                let read = async {
                    let mut head = [0u8; 10];
                    recv.read_exact(&mut head).await.map_err(io::Error::other)?;
                    if head[0] != VER || head[1] != CMD_PACKET {
                        return Ok(());
                    }
                    let assoc_id = u16::from_be_bytes([head[2], head[3]]);
                    let pkt_id = u16::from_be_bytes([head[4], head[5]]);
                    let frag_total = head[6];
                    let frag_id = head[7];
                    if frag_total == 0 || frag_id >= frag_total {
                        return Ok(());
                    }
                    let size = u16::from_be_bytes([head[8], head[9]]) as usize;
                    let addr = read_addr_async(&mut recv).await?;
                    let mut payload = vec![0u8; size];
                    recv.read_exact(&mut payload).await.map_err(io::Error::other)?;
                    let tx = sessions.lock().get(&assoc_id).cloned();
                    if let Some(tx) = tx {
                        let _ = tx.try_send(UdpFragment {
                            pkt_id,
                            frag_total,
                            frag_id,
                            addr,
                            payload: Bytes::from(payload),
                        });
                    }
                    io::Result::Ok(())
                };
                let _ = tokio::time::timeout(Duration::from_secs(5), read).await;
            });
        }
    });
}

struct ActiveGuard(Arc<AtomicUsize>);

impl ActiveGuard {
    fn new(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter.clone())
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct TuicStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    _guard: ActiveGuard,
}

impl AsyncRead for TuicStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for TuicStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send).poll_write(cx, data).map_err(io::Error::from)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

#[async_trait]
impl Outbound for Tuic {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &'static str {
        "tuic"
    }

    async fn dial(&self, target: &Target) -> io::Result<BoxStream> {
        let live = self.live().await?;
        let guard = ActiveGuard::new(&live.active);
        let (mut send, recv) = live.conn.open_bi().await.map_err(io::Error::other)?;
        let mut req = Vec::with_capacity(64);
        req.push(VER);
        req.push(CMD_CONNECT);
        write_addr(target, &mut req);
        send.write_all(&req).await.map_err(io::Error::other)?;
        Ok(Box::new(TuicStream { send, recv, _guard: guard }))
    }

    async fn dial_udp(&self, _: &Target) -> io::Result<Box<dyn PacketConn>> {
        let live = self.live().await?;
        let (tx, rx) = mpsc::channel(256);
        let assoc_id = {
            let mut sessions = live.sessions.lock();
            let mut chosen = None;
            for _ in 0..64 {
                let candidate = NEXT_ASSOC.fetch_add(1, Ordering::Relaxed);
                if let std::collections::hash_map::Entry::Vacant(slot) = sessions.entry(candidate) {
                    slot.insert(tx);
                    chosen = Some(candidate);
                    break;
                }
            }
            chosen.ok_or_else(|| other("tuic: не удалось выделить assoc_id"))?
        };
        let guard = ActiveGuard::new(&live.active);
        Ok(Box::new(TuicPacket {
            live,
            assoc_id,
            mode: self.udp_relay_mode,
            rx: tokio::sync::Mutex::new(TuicRx { rx, assembling: HashMap::new() }),
            pkt_id: AtomicU16::new(0),
            _guard: guard,
        }))
    }
}

struct Assembly {
    target: Option<Target>,
    parts: Vec<Option<Bytes>>,
    started: Instant,
}

struct TuicRx {
    rx: mpsc::Receiver<UdpFragment>,
    assembling: HashMap<u16, Assembly>,
}

struct TuicPacket {
    live: Arc<Live>,
    assoc_id: u16,
    mode: UdpRelayMode,
    rx: tokio::sync::Mutex<TuicRx>,
    pkt_id: AtomicU16,
    _guard: ActiveGuard,
}

impl Drop for TuicPacket {
    fn drop(&mut self) {
        self.live.sessions.lock().remove(&self.assoc_id);
        if self.live.conn.close_reason().is_none() {
            let conn = self.live.conn.clone();
            let id = self.assoc_id;
            tokio::spawn(async move {
                if let Ok(mut send) = conn.open_uni().await {
                    let frame = [VER, CMD_DISSOCIATE, (id >> 8) as u8, id as u8];
                    let _ = send.write_all(&frame).await;
                    let _ = send.finish();
                }
            });
        }
    }
}

#[async_trait]
impl PacketConn for TuicPacket {
    async fn send(&self, data: &[u8], to: &Target) -> io::Result<()> {
        if data.len() > u16::MAX as usize {
            return Err(other("tuic: UDP-пакет слишком велик"));
        }
        let pkt_id = self.pkt_id.fetch_add(1, Ordering::Relaxed);
        let mut addr_bytes = Vec::with_capacity(32);
        write_addr(to, &mut addr_bytes);

        let max_dgram = match self.mode {
            UdpRelayMode::Native => self.live.conn.max_datagram_size(),
            UdpRelayMode::Quic => None,
        };
        let Some(max) = max_dgram else {
            let frame = encode_packet(self.assoc_id, pkt_id, 1, 0, &addr_bytes, data);
            let mut send = self.live.conn.open_uni().await.map_err(io::Error::other)?;
            send.write_all(&frame).await.map_err(io::Error::other)?;
            send.finish().map_err(io::Error::other)?;
            return Ok(());
        };

        if 10 + addr_bytes.len() + data.len() <= max {
            let frame = encode_packet(self.assoc_id, pkt_id, 1, 0, &addr_bytes, data);
            return self.live.conn.send_datagram(frame.into()).map_err(io::Error::other);
        }

        let first_cap = max.saturating_sub(10 + addr_bytes.len());
        let rest_cap = max.saturating_sub(11);
        if first_cap == 0 || rest_cap == 0 {
            return Err(other("tuic: адрес не помещается в датаграмму"));
        }
        let rest_len = data.len() - first_cap;
        let frag_total = 1 + rest_len.div_ceil(rest_cap);
        if frag_total > 255 {
            return Err(other("tuic: UDP-пакет слишком велик"));
        }
        let total = frag_total as u8;

        let first = encode_packet(self.assoc_id, pkt_id, total, 0, &addr_bytes, &data[..first_cap]);
        self.live.conn.send_datagram(first.into()).map_err(io::Error::other)?;
        for (i, chunk) in data[first_cap..].chunks(rest_cap).enumerate() {
            let part = encode_packet(self.assoc_id, pkt_id, total, (i + 1) as u8, &[ADDR_NONE], chunk);
            self.live.conn.send_datagram(part.into()).map_err(io::Error::other)?;
        }
        Ok(())
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, Target)> {
        let mut guard = self.rx.lock().await;
        loop {
            let frag = guard.rx.recv().await.ok_or(io::ErrorKind::UnexpectedEof)?;
            if frag.frag_total == 1 {
                let Some(from) = frag.addr else { continue };
                let n = frag.payload.len().min(buf.len());
                buf[..n].copy_from_slice(&frag.payload[..n]);
                return Ok((n, from));
            }
            let now = Instant::now();
            guard.assembling.retain(|_, a| now.duration_since(a.started) < FRAG_TTL);
            if !guard.assembling.contains_key(&frag.pkt_id) && guard.assembling.len() >= MAX_PENDING_FRAGS {
                if let Some(&oldest) = guard.assembling.iter().min_by_key(|(_, a)| a.started).map(|(k, _)| k) {
                    guard.assembling.remove(&oldest);
                }
            }
            let entry = guard.assembling.entry(frag.pkt_id).or_insert_with(|| Assembly {
                target: None,
                parts: vec![None; frag.frag_total as usize],
                started: now,
            });
            if entry.parts.len() != frag.frag_total as usize {
                *entry = Assembly { target: None, parts: vec![None; frag.frag_total as usize], started: now };
            }
            if frag.frag_id == 0 && frag.addr.is_some() {
                entry.target = frag.addr;
            }
            if let Some(slot) = entry.parts.get_mut(frag.frag_id as usize) {
                *slot = Some(frag.payload);
            }
            if entry.target.is_some() && entry.parts.iter().all(Option::is_some) {
                let done = guard.assembling.remove(&frag.pkt_id).unwrap();
                let target = done.target.unwrap();
                let mut n = 0;
                for part in done.parts.into_iter().flatten() {
                    let take = part.len().min(buf.len() - n);
                    buf[n..n + take].copy_from_slice(&part[..take]);
                    n += take;
                }
                return Ok((n, target));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_roundtrip_and_none() {
        for t in [Target::new("example.com", 443), Target::new("1.2.3.4", 53), Target::new("2001:db8::1", 8443)] {
            let mut out = Vec::new();
            write_addr(&t, &mut out);
            let (back, used) = read_addr(&out).unwrap();
            assert_eq!(back, Some(t));
            assert_eq!(used, out.len());
        }
        assert_eq!(read_addr(&[ADDR_NONE]), Some((None, 1)));
        assert!(read_addr(&[]).is_none());
        assert!(read_addr(&[ADDR_DOMAIN, 10, b'a']).is_none());
        assert!(read_addr(&[0x42, 1, 2, 3]).is_none());
    }

    #[test]
    fn packet_encode_and_parse_roundtrip() {
        let target = Target::new("127.0.0.1", 5353);
        let mut addr = Vec::new();
        write_addr(&target, &mut addr);
        let frame = encode_packet(42, 7, 2, 0, &addr, b"hello");
        let (assoc, frag) = parse_packet(Bytes::from(frame)).unwrap();
        assert_eq!((assoc, frag.pkt_id, frag.frag_total, frag.frag_id), (42, 7, 2, 0));
        assert_eq!(frag.addr, Some(target));
        assert_eq!(&frag.payload[..], b"hello");

        let cont = encode_packet(42, 7, 2, 1, &[ADDR_NONE], b"world");
        let (assoc, frag) = parse_packet(Bytes::from(cont)).unwrap();
        assert_eq!((assoc, frag.pkt_id, frag.frag_total, frag.frag_id), (42, 7, 2, 1));
        assert_eq!(frag.addr, None);
        assert_eq!(&frag.payload[..], b"world");

        // Битые заголовки (frag_id >= frag_total, обрезанный payload) не паникуют.
        assert!(parse_packet(Bytes::from(vec![VER, CMD_PACKET, 0, 1, 0, 1, 1, 1, 0, 0, ADDR_NONE])).is_none());
        assert!(parse_packet(Bytes::from(vec![VER, CMD_PACKET, 0, 1, 0, 1, 1, 0, 0, 99, ADDR_NONE])).is_none());
    }

    #[test]
    fn config_validation() {
        let base = OutboundOpts {
            kind: "tuic".into(),
            tag: "t".into(),
            server: "example.com".into(),
            server_port: 443,
            uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
            password: "pw".into(),
            congestion_control: "bbr".into(),
            udp_relay_mode: "quic".into(),
            ..Default::default()
        };
        assert!(Tuic::new(&base).is_ok());

        let bad_uuid = OutboundOpts { uuid: String::new(), ..base.clone() };
        assert!(Tuic::new(&bad_uuid).is_err());

        let bad_cc = OutboundOpts { congestion_control: "unknown".into(), ..base.clone() };
        assert!(Tuic::new(&bad_cc).is_err());

        let bad_udp = OutboundOpts { udp_relay_mode: "bogus".into(), ..base };
        assert!(Tuic::new(&bad_udp).is_err());
    }
}
