//! TUN на Android: файловый дескриптор из `VpnService.Builder.establish()`,
//! TCP через `smoltcp` (userspace), UDP через общий `udp_dispatch`.

use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use tokio::sync::mpsc;

use super::packet::{self, PROTO_TCP, PROTO_UDP};
use super::smol::SmolStack;
use super::unix_fd::set_cloexec_nonblock;
use super::{parse_addresses, udp_dispatch, Device, Endpoints, Shared, TunHandle, UdpMsg, UDP_QUEUE};
use crate::config::InboundOpts;
use crate::engine::Context;
use crate::metrics::NetMetrics;

const BUF_SIZE: usize = 65_536;

/// Канал пробуждения: отделяет обычные события записи от остановки туннеля.
struct EventPipe {
    read_fd: RawFd,
    write_fd: RawFd,
    stopped: AtomicBool,
}

impl EventPipe {
    fn new() -> io::Result<Self> {
        let mut fds = [-1 as RawFd; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        for &fd in &fds {
            set_cloexec_nonblock(fd);
        }
        Ok(Self { read_fd: fds[0], write_fd: fds[1], stopped: AtomicBool::new(false) })
    }

    fn notify(&self) {
        let b = 1u8;
        unsafe {
            let _ = libc::write(self.write_fd, &b as *const u8 as *const libc::c_void, 1);
        }
    }

    fn drain(&self) {
        let mut buf = [0u8; 64];
        loop {
            let n = unsafe { libc::read(self.read_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n <= 0 {
                break;
            }
        }
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.notify();
    }

    fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }
}

impl Drop for EventPipe {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.read_fd);
            libc::close(self.write_fd);
        }
    }
}

struct AndroidTun {
    fd: RawFd,
    pipe: Arc<EventPipe>,
    metrics: Arc<NetMetrics>,
}

impl Drop for AndroidTun {
    fn drop(&mut self) {
        self.pipe.stop();
        unsafe {
            libc::close(self.fd);
        }
    }
}

impl Device for AndroidTun {
    fn recv(&self, _handle: &mut dyn FnMut(&[u8])) -> io::Result<bool> {
        // На Android чтение ведёт единый цикл `smol_loop` ниже.
        Ok(false)
    }

    fn send(&self, len: u16, fill: &mut dyn FnMut(&mut [u8]) -> bool) {
        let size = usize::from(len);
        let mut stack = [0u8; 16_384];
        let mut heap = Vec::new();
        let slice: &mut [u8] = if size <= stack.len() {
            &mut stack[..size]
        } else {
            heap.resize(size, 0);
            &mut heap
        };
        if !fill(slice) {
            return;
        }
        let n = unsafe { libc::write(self.fd, slice.as_ptr() as *const libc::c_void, slice.len()) };
        if n > 0 {
            self.metrics.tun_tx_packets.fetch_add(1, Ordering::Relaxed);
        } else {
            self.metrics.tun_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn shutdown(&self) {
        self.pipe.stop();
    }
}

pub async fn start(opts: &InboundOpts, ctx: Arc<Context>, tun_fd: Option<i32>) -> Result<TunHandle, String> {
    let raw_fd = tun_fd.filter(|&fd| fd >= 0).ok_or("Android TUN: не передан файловый дескриптор VpnService")?;
    let (v4, v6) = parse_addresses(&opts.address);
    if v4.is_none() && v6.is_none() {
        return Err("у tun-входа нет адреса".to_string());
    }

    // Делаем собственную копию дескриптора, чтобы не конфликтовать с жизненным
    // циклом ParcelFileDescriptor в Kotlin.
    let fd = unsafe { libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if fd < 0 {
        return Err(format!("dup tun fd: {}", io::Error::last_os_error()));
    }
    set_cloexec_nonblock(fd);

    let pipe = Arc::new(EventPipe::new().map_err(|e| {
        unsafe { libc::close(fd) };
        format!("event pipe: {e}")
    })?);
    let device = Arc::new(AndroidTun { fd, pipe: pipe.clone(), metrics: ctx.tracker.metrics.clone() });
    let dev_dyn: Arc<dyn Device> = device.clone();

    let mtu = if opts.mtu == 0 { 1400 } else { opts.mtu as usize };
    let (udp_tx, udp_rx) = mpsc::channel(UDP_QUEUE);
    let shared = Shared {
        device: dev_dyn.clone(),
        nat: Arc::new(super::nat::Nat::default()),
        v4: v4.as_ref().map(|p| Endpoints { tun: p.tun.into(), server: p.server.into() }),
        v6: v6.as_ref().map(|p| Endpoints { tun: p.tun.into(), server: p.server.into() }),
        listen_v4: 0,
        listen_v6: 0,
        tun_mtu: mtu,
        clock: Arc::new(AtomicU64::new(0)),
        udp: udp_tx.clone(),
        metrics: ctx.tracker.metrics.clone(),
    };
    tokio::spawn(udp_dispatch(udp_rx, shared, ctx.clone()));

    let v4_pair = v4.as_ref().map(|p| (p.tun, p.bits));
    let v6_pair = v6.as_ref().map(|p| (p.tun, p.bits));
    let rt = tokio::runtime::Handle::current();
    let notify_pipe = pipe.clone();
    let notify: Arc<dyn Fn() + Send + Sync> = Arc::new(move || notify_pipe.notify());
    let ctx_accept = ctx.clone();

    let reader: JoinHandle<()> = std::thread::Builder::new()
        .name("aura-tun-android".to_string())
        .spawn(move || {
            let mut stack = SmolStack::new(mtu, v4_pair, v6_pair, dev_dyn, notify, move |stream, meta| {
                let ctx = ctx_accept.clone();
                rt.spawn(async move {
                    ctx.handle_tcp(stream, meta, true).await;
                });
            });
            smol_loop(fd, &pipe, &mut stack, &udp_tx, &ctx.tracker.metrics);
        })
        .map_err(|e| e.to_string())?;

    crate::info!("tun", "Android TUN (smoltcp) поднят, mtu={mtu}");
    Ok(TunHandle::from_parts(device, reader, Box::new(())))
}

fn smol_loop(
    fd: RawFd,
    pipe: &EventPipe,
    stack: &mut SmolStack,
    udp_tx: &mpsc::Sender<UdpMsg>,
    metrics: &NetMetrics,
) {
    let mut buf = [0u8; BUF_SIZE];
    loop {
        if pipe.is_stopped() {
            return;
        }
        let timeout_ms = stack.next_timeout_ms().unwrap_or(-1);
        let mut pfds = [
            libc::pollfd { fd, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: pipe.read_fd, events: libc::POLLIN, revents: 0 },
        ];
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            crate::error!("tun", "poll: {err}");
            return;
        }
        if pfds[1].revents != 0 {
            pipe.drain();
            if pipe.is_stopped() {
                return;
            }
        }
        if pfds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return;
        }
        if pfds[0].revents & libc::POLLIN != 0 {
            let mut rx_count = 0u64;
            for _ in 0..64 {
                let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                if n > 0 {
                    rx_count += 1;
                    let raw = &buf[..n as usize];
                    if let Some(parsed) = packet::parse(raw) {
                        if parsed.proto == PROTO_TCP {
                            stack.ingest_tcp(raw, &parsed);
                        } else if parsed.proto == PROTO_UDP {
                            forward_udp(raw, &parsed, udp_tx, metrics);
                        }
                    }
                    continue;
                }
                if n == 0 {
                    if rx_count > 0 {
                        metrics.tun_rx_packets.fetch_add(rx_count, Ordering::Relaxed);
                    }
                    return;
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::Interrupted {
                    break;
                }
                if pipe.is_stopped() {
                    return;
                }
                crate::error!("tun", "read: {err}");
                return;
            }
            if rx_count > 0 {
                metrics.tun_rx_packets.fetch_add(rx_count, Ordering::Relaxed);
            }
        }
        stack.poll();
    }
}

fn forward_udp(bytes: &[u8], parsed: &packet::Parsed, udp_tx: &mpsc::Sender<UdpMsg>, metrics: &NetMetrics) {
    let local_only = match parsed.dst {
        std::net::IpAddr::V4(ip) => ip.is_multicast() || ip.is_broadcast(),
        std::net::IpAddr::V6(ip) => ip.is_multicast(),
    };
    if local_only {
        return;
    }
    let Some(data) = bytes.get(parsed.l4 + 8..parsed.total) else { return };
    let msg = UdpMsg {
        src: std::net::SocketAddr::new(parsed.src, parsed.sport),
        dst: std::net::SocketAddr::new(parsed.dst, parsed.dport),
        data: data.to_vec(),
    };
    if udp_tx.try_send(msg).is_err() {
        metrics.udp_dropped.fetch_add(1, Ordering::Relaxed);
    }
}
