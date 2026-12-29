//! Стек TCP в пространстве пользователя поверх `smoltcp` (для Android `VpnService`).
//!
//! На Windows/Linux/macOS TCP разворачивается в локальный слушатель через ядро ОС,
//! но на Android `netd` изолирует таблицу маршрутов VPN по UID, и исключение
//! собственного пакета (`addDisallowedApplication`) или режим `include_package`
//! ломали бы ответы слушателя. `smoltcp` полностью разрывает эту зависимость:
//! пакеты читаются из TUN-дескриптора и пишутся обратно напрямую, без единого
//! локального сокета.

#![cfg_attr(not(target_os = "android"), allow(dead_code))]

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::{Duration, Instant as StdInstant};

use fnv::FnvHashMap;
use parking_lot::Mutex;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device as SmolDevice, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::packet::{self, Parsed, TCP_ACK, TCP_SYN};
use super::Device;
use crate::common::{BoxStream, Target};
use crate::router::Meta;

const SOCKET_BUF: usize = 64 * 1024;
const STREAM_CAP: usize = 256 * 1024;
const MAX_CONNS: usize = 2048;
/// Срок жизни сокета после `drop` потока без ответа второй стороны.
const DROPPED_LINGER: Duration = Duration::from_secs(5);

type FlowKey = (IpAddr, u16, IpAddr, u16);

fn to_smol_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    }
}

struct VirtualDev {
    mtu: usize,
    rx: VecDeque<Vec<u8>>,
    out: Arc<dyn Device>,
}

struct VirtualRx(Vec<u8>);

impl RxToken for VirtualRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VirtualTx {
    out: Arc<dyn Device>,
}

impl TxToken for VirtualTx {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        if let Ok(len16) = u16::try_from(buf.len()) {
            self.out.send(len16, &mut |dst| {
                dst.copy_from_slice(&buf);
                true
            });
        }
        result
    }
}

impl SmolDevice for VirtualDev {
    type RxToken<'a> = VirtualRx where Self: 'a;
    type TxToken<'a> = VirtualTx where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((VirtualRx(packet), VirtualTx { out: self.out.clone() }))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VirtualTx { out: self.out.clone() })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}

struct StreamState {
    rx: VecDeque<u8>,
    tx: VecDeque<u8>,
    rx_eof: bool,
    tx_shutdown: bool,
    tx_closed_err: bool,
    dropped: bool,
    dropped_at: Option<StdInstant>,
    rx_waker: Option<Waker>,
    tx_waker: Option<Waker>,
}

impl StreamState {
    fn new() -> Self {
        Self {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            rx_eof: false,
            tx_shutdown: false,
            tx_closed_err: false,
            dropped: false,
            dropped_at: None,
            rx_waker: None,
            tx_waker: None,
        }
    }
}

pub struct SmolTcpStream {
    state: Arc<Mutex<StreamState>>,
    notify: Arc<dyn Fn() + Send + Sync>,
}

impl Drop for SmolTcpStream {
    fn drop(&mut self) {
        {
            let mut s = self.state.lock();
            s.dropped = true;
            s.dropped_at.get_or_insert_with(StdInstant::now);
        }
        (self.notify)();
    }
}

impl AsyncRead for SmolTcpStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let (copied, woke_stack) = {
            let mut s = self.state.lock();
            if !s.rx.is_empty() {
                let was_full = s.rx.len() >= STREAM_CAP;
                let want = buf.remaining().min(s.rx.len());
                let (a, b) = s.rx.as_slices();
                let n1 = want.min(a.len());
                buf.put_slice(&a[..n1]);
                let n2 = want - n1;
                if n2 > 0 {
                    buf.put_slice(&b[..n2]);
                }
                s.rx.drain(..want);
                let woke = was_full && s.rx.len() < STREAM_CAP;
                (want, woke)
            } else if s.rx_eof {
                return Poll::Ready(Ok(()));
            } else {
                s.rx_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
        };
        if woke_stack {
            (self.notify)();
        }
        let _ = copied;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for SmolTcpStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut TaskContext<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let written = {
            let mut s = self.state.lock();
            if s.tx_closed_err {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "tcp поток закрыт")));
            }
            if s.tx_shutdown {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "запись после shutdown")));
            }
            let space = STREAM_CAP.saturating_sub(s.tx.len());
            if space == 0 {
                s.tx_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let take = data.len().min(space);
            s.tx.extend(&data[..take]);
            take
        };
        (self.notify)();
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        (self.notify)();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        {
            let mut s = self.state.lock();
            s.tx_shutdown = true;
        }
        (self.notify)();
        Poll::Ready(Ok(()))
    }
}

struct ConnEntry {
    key: FlowKey,
    state: Arc<Mutex<StreamState>>,
    closed_sent: bool,
}

pub struct SmolStack {
    started: StdInstant,
    dev: VirtualDev,
    iface: Interface,
    sockets: SocketSet<'static>,
    flows: FnvHashMap<FlowKey, SocketHandle>,
    entries: FnvHashMap<SocketHandle, ConnEntry>,
    notify: Arc<dyn Fn() + Send + Sync>,
    on_accept: Box<dyn Fn(BoxStream, Meta) + Send>,
}

impl SmolStack {
    pub fn new(
        mtu: usize,
        v4: Option<(Ipv4Addr, u8)>,
        v6: Option<(Ipv6Addr, u8)>,
        device: Arc<dyn Device>,
        notify: Arc<dyn Fn() + Send + Sync>,
        on_accept: impl Fn(BoxStream, Meta) + Send + 'static,
    ) -> Self {
        let started = StdInstant::now();
        let mut dev = VirtualDev { mtu: mtu.clamp(1280, 65_535), rx: VecDeque::new(), out: device };
        let cfg = Config::new(HardwareAddress::Ip);
        let mut iface = Interface::new(cfg, &mut dev, SmolInstant::from_millis(0));
        iface.set_any_ip(true);
        // Важно: адрес устройства на телефоне — `tun` (172.19.0.1), поэтому входящие
        // пакеты приложений всегда несут `src = 172.19.0.1`. Интерфейсу `smoltcp`
        // ставим адрес шлюза `tun + 1` (172.19.0.2) и указываем его же маршрутом по
        // умолчанию — именно по `has_ip_addr(router)` `smoltcp` принимает пакеты `any_ip`.
        let peer_v4 = v4.map(|(ip, bits)| (Ipv4Addr::from(u32::from(ip).wrapping_add(1)), bits));
        let peer_v6 = v6.map(|(ip, bits)| (Ipv6Addr::from(u128::from(ip).wrapping_add(1)), bits));
        iface.update_ip_addrs(|addrs| {
            if let Some((peer, bits)) = peer_v4 {
                let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(peer), bits));
            }
            if let Some((peer, bits)) = peer_v6 {
                let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(peer), bits));
            }
        });
        if let Some((peer, _)) = peer_v4 {
            let _ = iface.routes_mut().add_default_ipv4_route(peer);
        }
        if let Some((peer, _)) = peer_v6 {
            let _ = iface.routes_mut().add_default_ipv6_route(peer);
        }

        Self {
            started,
            dev,
            iface,
            sockets: SocketSet::new(vec![]),
            flows: FnvHashMap::default(),
            entries: FnvHashMap::default(),
            notify,
            on_accept: Box::new(on_accept),
        }
    }

    fn now(&self) -> SmolInstant {
        SmolInstant::from_micros(self.started.elapsed().as_micros().min(i64::MAX as u128) as i64)
    }

    /// Принять один TCP-пакет из TUN. Для нового SYN поднимается сокет в `smoltcp`,
    /// немедленно переводится в `SynReceived` и передаётся в `on_accept`.
    pub fn ingest_tcp(&mut self, bytes: &[u8], parsed: &Parsed) {
        let key: FlowKey = (parsed.src, parsed.sport, parsed.dst, parsed.dport);
        let flags = packet::tcp_flags(bytes, parsed);
        let is_syn = flags & TCP_SYN != 0 && flags & TCP_ACK == 0;

        if is_syn && !self.flows.contains_key(&key) {
            if self.entries.len() >= MAX_CONNS {
                return;
            }
            let rx_buf = tcp::SocketBuffer::new(vec![0u8; SOCKET_BUF]);
            let tx_buf = tcp::SocketBuffer::new(vec![0u8; SOCKET_BUF]);
            let mut socket = tcp::Socket::new(rx_buf, tx_buf);
            socket.set_nagle_enabled(false);
            socket.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
            socket.set_timeout(Some(smoltcp::time::Duration::from_secs(120)));
            let local_ep = (to_smol_ip(parsed.dst), parsed.dport);
            if socket.listen(local_ep).is_err() {
                return;
            }
            let handle = self.sockets.add(socket);
            let state = Arc::new(Mutex::new(StreamState::new()));
            self.flows.insert(key, handle);
            self.entries.insert(handle, ConnEntry { key, state: state.clone(), closed_sent: false });

            // Сначала скармливаем SYN прямо этому сокету, чтобы он немедленно
            // привязался к 4-кортежу до прихода следующего SYN на тот же адрес.
            self.dev.rx.push_back(bytes.to_vec());
            let now = self.now();
            self.iface.poll(now, &mut self.dev, &mut self.sockets);

            let stream: BoxStream = Box::new(SmolTcpStream { state, notify: self.notify.clone() });
            let meta = Meta {
                network: "tcp",
                source: Some(SocketAddr::new(parsed.src, parsed.sport)),
                destination: Some(Target::from_addr(SocketAddr::new(parsed.dst, parsed.dport))),
                ..Default::default()
            };
            (self.on_accept)(stream, meta);
            return;
        }

        self.dev.rx.push_back(bytes.to_vec());
    }

    /// Прогнать `smoltcp`: перекачать буферы всех сокетов и убрать закрытые.
    pub fn poll(&mut self) {
        let now = self.now();
        self.iface.poll(now, &mut self.dev, &mut self.sockets);

        let mut need_second_poll = false;
        let mut to_remove = Vec::new();
        let mut tmp = [0u8; 16 * 1024];

        for (&handle, entry) in &mut self.entries {
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);
            let mut s = entry.state.lock();

            // 1. Входящие данные из smoltcp → буфер AsyncRead.
            let mut rx_added = false;
            while socket.can_recv() && s.rx.len() < STREAM_CAP {
                let cap = (STREAM_CAP - s.rx.len()).min(tmp.len());
                match socket.recv_slice(&mut tmp[..cap]) {
                    Ok(0) => break,
                    Ok(n) => {
                        s.rx.extend(&tmp[..n]);
                        rx_added = true;
                        need_second_poll = true;
                    }
                    Err(_) => break,
                }
            }
            if rx_added {
                if let Some(w) = s.rx_waker.take() {
                    w.wake();
                }
            }

            // 2. Исходящие данные из AsyncWrite → smoltcp.
            let mut tx_drained = false;
            while socket.can_send() && !s.tx.is_empty() {
                let (a, _) = s.tx.as_slices();
                if a.is_empty() {
                    s.tx.make_contiguous();
                    continue;
                }
                match socket.send_slice(a) {
                    Ok(0) => break,
                    Ok(n) => {
                        s.tx.drain(..n);
                        tx_drained = true;
                        need_second_poll = true;
                    }
                    Err(_) => break,
                }
            }
            if tx_drained {
                if let Some(w) = s.tx_waker.take() {
                    w.wake();
                }
            }

            // 3. Полузакрытие со стороны приложения / удалённого сервера.
            // В `SynReceived`/`SynSent` закрывать сокет нельзя: `smoltcp::close()`
            // сразу уводит его в `FinWait1` и теряет учёт `sent_syn`. Ждём `Established`.
            let state = socket.state();
            if (s.tx_shutdown || s.dropped) && s.tx.is_empty() && !entry.closed_sent {
                if socket.may_send() {
                    socket.close();
                    need_second_poll = true;
                    entry.closed_sent = true;
                } else if !matches!(state, TcpState::SynSent | TcpState::SynReceived) {
                    entry.closed_sent = true;
                }
            }

            // 4. Вторая сторона закрыла передачу или соединение оборвалось.
            // Во время рукопожатия (`SynSent`/`SynReceived`) `smoltcp::may_recv()` возвращает
            // `false` до прихода клиентского `ACK`; без этой проверки `s.rx_eof` залипал в `true`
            // на всех новых соединениях, и `copy_bidirectional` слал `FIN` на сервер сразу после
            // `ClientHello`, обрывая TLS 1.2/1.3 (ошибка `curl: (56)` даже на `direct`).
            let state = socket.state();
            let handshake = matches!(state, TcpState::SynSent | TcpState::SynReceived);
            // `RST` в `SynReceived` возвращает сокет `smoltcp` обратно в `Listen` вместо `Closed`.
            let reset_to_listen = state == TcpState::Listen;
            if (reset_to_listen || (!handshake && !socket.may_recv())) && !s.rx_eof {
                s.rx_eof = true;
                if let Some(w) = s.rx_waker.take() {
                    w.wake();
                }
            }
            if reset_to_listen
                || matches!(state, TcpState::Closed | TcpState::Closing | TcpState::LastAck | TcpState::TimeWait)
            {
                if !s.tx_closed_err {
                    s.tx_closed_err = true;
                    if let Some(w) = s.tx_waker.take() {
                        w.wake();
                    }
                }
            }

            // 5. Уборка завершённых или брошенных сокетов.
            let stale_drop = s.dropped
                && s.dropped_at.is_some_and(|at| at.elapsed() > DROPPED_LINGER);
            if reset_to_listen
                || state == TcpState::Closed
                || (s.dropped && state == TcpState::TimeWait)
                || stale_drop
            {
                if state != TcpState::Closed && !reset_to_listen {
                    socket.abort();
                    need_second_poll = true;
                }
                if !s.rx_eof {
                    s.rx_eof = true;
                    if let Some(w) = s.rx_waker.take() {
                        w.wake();
                    }
                }
                if !s.tx_closed_err {
                    s.tx_closed_err = true;
                    if let Some(w) = s.tx_waker.take() {
                        w.wake();
                    }
                }
                to_remove.push((handle, entry.key));
            }
        }

        if need_second_poll {
            let now = self.now();
            self.iface.poll(now, &mut self.dev, &mut self.sockets);
        }

        for (handle, key) in to_remove {
            self.entries.remove(&handle);
            if self.flows.get(&key) == Some(&handle) {
                self.flows.remove(&key);
            }
            self.sockets.remove(handle);
        }
    }

    /// Через сколько миллисекунд нужно снова вызвать `poll()`. `None` — сокетов нет,
    /// поток может спать в `poll(-1)` с нулевым расходом батареи.
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    pub fn next_timeout_ms(&mut self) -> Option<i32> {
        if self.entries.is_empty() {
            return None;
        }
        let now = self.now();
        let delay = self.iface.poll_delay(now, &self.sockets);
        let ms = match delay {
            Some(d) => d.total_millis().clamp(1, 250) as i32,
            None => 250,
        };
        Some(ms)
    }

    #[cfg(test)]
    pub fn active_count(&self) -> usize {
        self.entries.len()
    }
}

/// Запрещаем утечку `Ordering` warning при тестах.
#[allow(dead_code)]
fn _keep_ordering() -> Ordering {
    Ordering::Relaxed
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Default)]
    struct CaptureDev {
        tx: Mutex<Vec<Vec<u8>>>,
    }

    impl Device for CaptureDev {
        fn recv(&self, _: &mut dyn FnMut(&[u8])) -> io::Result<bool> {
            Ok(false)
        }
        fn send(&self, len: u16, fill: &mut dyn FnMut(&mut [u8]) -> bool) {
            let mut buf = vec![0u8; usize::from(len)];
            if fill(&mut buf) {
                self.tx.lock().push(buf);
            }
        }
        fn shutdown(&self) {}
    }

    fn sum_words(data: &[u8], mut acc: u32) -> u32 {
        let mut chunks = data.chunks_exact(2);
        for pair in &mut chunks {
            acc += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
        }
        if let [last] = chunks.remainder() {
            acc += u32::from(*last) << 8;
        }
        acc
    }

    fn fold(mut acc: u32) -> u16 {
        while acc >> 16 != 0 {
            acc = (acc & 0xffff) + (acc >> 16);
        }
        acc as u16
    }

    fn build_tcp_v4(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let total = 40 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[6] = 0x40;
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        let ip_chk = !fold(sum_words(&p[..20], 0));
        p[10..12].copy_from_slice(&ip_chk.to_be_bytes());

        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&ack.to_be_bytes());
        p[32] = 0x50;
        p[33] = flags;
        p[34..36].copy_from_slice(&65535u16.to_be_bytes());
        p[40..].copy_from_slice(payload);

        let mut acc = 6u32 + (20 + payload.len()) as u32;
        acc = sum_words(&p[12..20], acc);
        acc = sum_words(&p[20..], acc);
        let tcp_chk = !fold(acc);
        p[36..38].copy_from_slice(&tcp_chk.to_be_bytes());
        p
    }

    #[tokio::test]
    async fn tcp_handshake_echo_and_clean_close() {
        let cap = Arc::new(CaptureDev::default());
        let rt = tokio::runtime::Handle::current();
        let mut stack = SmolStack::new(
            1500,
            Some((Ipv4Addr::new(172, 19, 0, 1), 30)),
            None,
            cap.clone(),
            Arc::new(|| {}),
            move |mut stream, meta| {
                assert_eq!(meta.network, "tcp");
                rt.spawn(async move {
                    let mut buf = [0u8; 64];
                    let n = stream.read(&mut buf).await.unwrap();
                    assert_eq!(&buf[..n], b"ping");
                    stream.write_all(b"pong").await.unwrap();
                    stream.shutdown().await.unwrap();
                });
            },
        );

        let cli = Ipv4Addr::new(172, 19, 0, 1);
        let srv = Ipv4Addr::new(93, 184, 216, 34);

        // 1. Клиент шлёт SYN.
        let syn = build_tcp_v4(cli, 50001, srv, 443, 1000, 0, TCP_SYN, b"");
        let parsed = packet::parse(&syn).unwrap();
        stack.ingest_tcp(&syn, &parsed);
        stack.poll();
        assert_eq!(stack.active_count(), 1);

        // Должен прийти SYN-ACK от srv:443 → cli:50001.
        let syn_ack = cap.tx.lock().pop().expect("SYN-ACK");
        let sa_parsed = packet::parse(&syn_ack).unwrap();
        assert_eq!((sa_parsed.src, sa_parsed.sport, sa_parsed.dst, sa_parsed.dport), (IpAddr::V4(srv), 443, IpAddr::V4(cli), 50001));
        assert_eq!(packet::tcp_flags(&syn_ack, &sa_parsed) & (TCP_SYN | TCP_ACK), TCP_SYN | TCP_ACK);
        let srv_seq = u32::from_be_bytes(syn_ack[24..28].try_into().unwrap());

        // 2. Клиент завершает рукопожатие и шлёт "ping".
        let psh_ack = build_tcp_v4(cli, 50001, srv, 443, 1001, srv_seq.wrapping_add(1), TCP_ACK | 0x08, b"ping");
        let p = packet::parse(&psh_ack).unwrap();
        stack.ingest_tcp(&psh_ack, &p);

        // Ждём, пока асинхронный эхо-обработчик прочитает "ping" и напишет "pong".
        let mut got_pong = false;
        for _ in 0..50 {
            stack.poll();
            tokio::task::yield_now().await;
            for pkt in cap.tx.lock().drain(..) {
                if let Some(pp) = packet::parse(&pkt) {
                    let data_off = pp.l4 + usize::from(pkt[pp.l4 + 12] >> 4) * 4;
                    if data_off <= pp.total && &pkt[data_off..pp.total] == b"pong" {
                        got_pong = true;
                    }
                }
            }
            if got_pong {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(got_pong, "стек должен вернуть ответ приложения по TCP");
    }

    fn build_tcp_v6(src: Ipv6Addr, sport: u16, dst: Ipv6Addr, dport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let tcp_len = 20 + payload.len();
        let total = 40 + tcp_len;
        let mut p = vec![0u8; total];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
        p[6] = 6;
        p[7] = 64;
        p[8..24].copy_from_slice(&src.octets());
        p[24..40].copy_from_slice(&dst.octets());

        p[40..42].copy_from_slice(&sport.to_be_bytes());
        p[42..44].copy_from_slice(&dport.to_be_bytes());
        p[44..48].copy_from_slice(&seq.to_be_bytes());
        p[48..52].copy_from_slice(&ack.to_be_bytes());
        p[52] = 0x50;
        p[53] = flags;
        p[54..56].copy_from_slice(&65535u16.to_be_bytes());
        p[60..].copy_from_slice(payload);

        let mut acc = 6u32 + tcp_len as u32;
        acc = sum_words(&p[8..40], acc);
        acc = sum_words(&p[40..], acc);
        let tcp_chk = !fold(acc);
        p[56..58].copy_from_slice(&tcp_chk.to_be_bytes());
        p
    }

    #[tokio::test]
    async fn tcp_v6_handshake_and_echo() {
        let cap = Arc::new(CaptureDev::default());
        let rt = tokio::runtime::Handle::current();
        let cli: Ipv6Addr = "fdfe:dcba:9876::1".parse().unwrap();
        let srv: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let mut stack = SmolStack::new(
            1500,
            None,
            Some((cli, 126)),
            cap.clone(),
            Arc::new(|| {}),
            move |mut stream, _| {
                rt.spawn(async move {
                    let mut buf = [0u8; 64];
                    let n = stream.read(&mut buf).await.unwrap();
                    assert_eq!(&buf[..n], b"v6-hi");
                    stream.write_all(b"v6-ok").await.unwrap();
                    stream.shutdown().await.unwrap();
                });
            },
        );

        let syn = build_tcp_v6(cli, 51000, srv, 443, 2000, 0, TCP_SYN, b"");
        let parsed = packet::parse(&syn).unwrap();
        stack.ingest_tcp(&syn, &parsed);
        stack.poll();

        let syn_ack = cap.tx.lock().pop().expect("IPv6 SYN-ACK");
        let sa = packet::parse(&syn_ack).unwrap();
        assert_eq!((sa.src, sa.sport, sa.dst, sa.dport), (IpAddr::V6(srv), 443, IpAddr::V6(cli), 51000));
        let srv_seq = u32::from_be_bytes(syn_ack[44..48].try_into().unwrap());

        let psh = build_tcp_v6(cli, 51000, srv, 443, 2001, srv_seq.wrapping_add(1), TCP_ACK | 0x08, b"v6-hi");
        let p = packet::parse(&psh).unwrap();
        stack.ingest_tcp(&psh, &p);

        let mut got = false;
        for _ in 0..50 {
            stack.poll();
            tokio::task::yield_now().await;
            for pkt in cap.tx.lock().drain(..) {
                if let Some(pp) = packet::parse(&pkt) {
                    let data_off = pp.l4 + usize::from(pkt[pp.l4 + 12] >> 4) * 4;
                    if data_off <= pp.total && &pkt[data_off..pp.total] == b"v6-ok" {
                        got = true;
                    }
                }
            }
            if got {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(got, "стек должен вернуть ответ по IPv6 TCP");
    }

    /// Регрессия для P0 на Android: `poll()` сразу после `SYN` (пока сокет в `SynReceived`)
    /// не должен выставлять `rx_eof = true`, иначе `copy_bidirectional` закрывает upstream
    /// после `ClientHello` и рвёт TLS 1.2/1.3.
    #[tokio::test]
    async fn syn_received_poll_does_not_cause_premature_eof_during_tls() {
        let cap = Arc::new(CaptureDev::default());
        let accepted = Arc::new(Mutex::new(None::<BoxStream>));
        let slot = accepted.clone();
        let mut stack = SmolStack::new(
            1300,
            Some((Ipv4Addr::new(172, 19, 0, 1), 30)),
            None,
            cap.clone(),
            Arc::new(|| {}),
            move |stream, _| {
                *slot.lock() = Some(stream);
            },
        );

        let cli = Ipv4Addr::new(172, 19, 0, 1);
        let srv = Ipv4Addr::new(142, 251, 157, 120);

        // 1. Клиент шлёт SYN; сразу вызывается poll(), как в `smol_loop` на Android.
        let syn = build_tcp_v4(cli, 52000, srv, 443, 1000, 0, TCP_SYN, b"");
        let parsed = packet::parse(&syn).unwrap();
        stack.ingest_tcp(&syn, &parsed);
        stack.poll();
        stack.poll();

        let syn_ack = cap.tx.lock().pop().expect("SYN-ACK");
        let srv_seq = u32::from_be_bytes(syn_ack[24..28].try_into().unwrap());
        let mut stream = accepted.lock().take().expect("stream");

        // 2. До прихода ACK/данных чтение должно ждать (Pending), а не возвращать EOF (Ok(0)).
        let mut buf = [0u8; 64];
        assert!(
            tokio::time::timeout(Duration::from_millis(20), stream.read(&mut buf)).await.is_err(),
            "SynReceived не должен давать EOF"
        );

        // 3. Клиент завершает рукопожатие и шлёт первый TLS-флайт (ClientHello).
        let hello = b"client-hello-flight";
        let ack_hello = build_tcp_v4(cli, 52000, srv, 443, 1001, srv_seq.wrapping_add(1), TCP_ACK | 0x08, hello);
        let p = packet::parse(&ack_hello).unwrap();
        stack.ingest_tcp(&ack_hello, &p);
        stack.poll();

        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], hello);

        // 4. Повторное чтение сразу после ClientHello (как делает copy_bidirectional) должно ждать!
        assert!(
            tokio::time::timeout(Duration::from_millis(20), stream.read(&mut buf)).await.is_err(),
            "Established после ClientHello не должен давать EOF"
        );

        // 5. Сервер отдаёт крупный TLS-ответ (5 КБ > MTU 1300).
        let cert_flight = vec![0xab; 5000];
        stream.write_all(&cert_flight).await.unwrap();
        for _ in 0..10 {
            stack.poll();
            tokio::task::yield_now().await;
        }
        let sent_bytes: usize = cap
            .tx
            .lock()
            .drain(..)
            .filter_map(|pkt| {
                let pp = packet::parse(&pkt)?;
                let off = pp.l4 + usize::from(pkt[pp.l4 + 12] >> 4) * 4;
                (off <= pp.total).then_some(pp.total - off)
            })
            .sum();
        assert!(sent_bytes >= 1200, "ожидалась отправка сегментов сертификата, получено {sent_bytes} Б");

        // 6. Клиент шлёт второй флайт (Finished + GET) — поток всё ещё жив.
        let cli_seq = 1001 + hello.len() as u32;
        let get = b"finished+GET";
        let pkt_get = build_tcp_v4(cli, 52000, srv, 443, cli_seq, srv_seq.wrapping_add(1), TCP_ACK | 0x08, get);
        let p = packet::parse(&pkt_get).unwrap();
        stack.ingest_tcp(&pkt_get, &p);
        stack.poll();
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], get);

        // 7. Настоящий FIN от клиента должен наконец дать EOF (Ok(0)).
        let fin = build_tcp_v4(cli, 52000, srv, 443, cli_seq + get.len() as u32, srv_seq.wrapping_add(1), TCP_ACK | 0x01, b"");
        let p = packet::parse(&fin).unwrap();
        stack.ingest_tcp(&fin, &p);
        stack.poll();
        assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn shutdown_in_syn_received_waits_for_established_before_sending_fin() {
        let cap = Arc::new(CaptureDev::default());
        let accepted = Arc::new(Mutex::new(None::<BoxStream>));
        let slot = accepted.clone();
        let mut stack = SmolStack::new(
            1300,
            Some((Ipv4Addr::new(172, 19, 0, 1), 30)),
            None,
            cap.clone(),
            Arc::new(|| {}),
            move |stream, _| {
                *slot.lock() = Some(stream);
            },
        );

        let cli = Ipv4Addr::new(172, 19, 0, 1);
        let srv = Ipv4Addr::new(93, 184, 216, 34);
        let syn = build_tcp_v4(cli, 52001, srv, 443, 3000, 0, TCP_SYN, b"");
        let parsed = packet::parse(&syn).unwrap();
        stack.ingest_tcp(&syn, &parsed);
        let syn_ack = cap.tx.lock().pop().expect("SYN-ACK");
        let srv_seq = u32::from_be_bytes(syn_ack[24..28].try_into().unwrap());
        let mut stream = accepted.lock().take().expect("stream");

        // Upstream закрылся ещё до ACK клиента — FIN должен уйти после Established, а не потеряться.
        stream.shutdown().await.unwrap();
        stack.poll();
        assert!(cap.tx.lock().is_empty(), "в SynReceived FIN слать рано");

        let ack = build_tcp_v4(cli, 52001, srv, 443, 3001, srv_seq.wrapping_add(1), TCP_ACK, b"");
        let p = packet::parse(&ack).unwrap();
        stack.ingest_tcp(&ack, &p);
        stack.poll();

        let got_fin = cap.tx.lock().drain(..).any(|pkt| {
            packet::parse(&pkt).is_some_and(|pp| packet::tcp_flags(&pkt, &pp) & 0x01 != 0)
        });
        assert!(got_fin, "после Established должен уйти FIN");
    }

    #[tokio::test]
    async fn rst_in_syn_received_cleans_up_socket_and_wakes_reader() {
        let cap = Arc::new(CaptureDev::default());
        let accepted = Arc::new(Mutex::new(None::<BoxStream>));
        let slot = accepted.clone();
        let mut stack = SmolStack::new(
            1300,
            Some((Ipv4Addr::new(172, 19, 0, 1), 30)),
            None,
            cap.clone(),
            Arc::new(|| {}),
            move |stream, _| {
                *slot.lock() = Some(stream);
            },
        );

        let cli = Ipv4Addr::new(172, 19, 0, 1);
        let srv = Ipv4Addr::new(93, 184, 216, 34);
        let syn = build_tcp_v4(cli, 52002, srv, 443, 4000, 0, TCP_SYN, b"");
        let parsed = packet::parse(&syn).unwrap();
        stack.ingest_tcp(&syn, &parsed);
        let mut stream = accepted.lock().take().expect("stream");
        assert_eq!(stack.active_count(), 1);

        let rst = build_tcp_v4(cli, 52002, srv, 443, 4001, 0, 0x04, b"");
        let p = packet::parse(&rst).unwrap();
        stack.ingest_tcp(&rst, &p);
        stack.poll();

        assert_eq!(stack.active_count(), 0);
        let mut buf = [0u8; 16];
        assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
    }
}
