//! TUN на Linux: `/dev/net/tun` (`IFF_TUN | IFF_NO_PI`), маршруты, DNS и смена интерфейса.

mod route;

use std::ffi::CStr;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::RawFd;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use super::unix_fd::{set_cloexec_nonblock, wait_readable, WakePipe};
use super::{parse_addresses, Device, TunHandle};
use crate::common::{set_bypass_active, set_bypass_device};
use crate::config::InboundOpts;
use crate::engine::Context;
use crate::metrics::NetMetrics;

const TUNSETIFF: u32 = 0x4004_54ca;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const BUF_SIZE: usize = 65_536;

#[repr(C)]
struct IfReq {
    ifr_name: [u8; libc::IFNAMSIZ],
    ifr_flags: libc::c_short,
    _pad: [u8; 22],
}

struct LinuxTun {
    fd: RawFd,
    wake: WakePipe,
    metrics: Arc<NetMetrics>,
}

impl Drop for LinuxTun {
    fn drop(&mut self) {
        self.wake.wake();
        unsafe {
            libc::close(self.fd);
        }
    }
}

impl Device for LinuxTun {
    fn recv(&self, handle: &mut dyn FnMut(&[u8])) -> io::Result<bool> {
        if !wait_readable(self.fd, &self.wake)? {
            return Ok(false);
        }
        let mut buf = [0u8; BUF_SIZE];
        let mut count = 0u64;
        for _ in 0..64 {
            let n = unsafe { libc::read(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n > 0 {
                count += 1;
                handle(&buf[..n as usize]);
                continue;
            }
            if n == 0 {
                if count > 0 {
                    self.metrics.tun_rx_packets.fetch_add(count, Ordering::Relaxed);
                }
                return Ok(false);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::Interrupted {
                break;
            }
            if self.wake.is_woken() {
                return Ok(false);
            }
            return Err(err);
        }
        if count > 0 {
            self.metrics.tun_rx_packets.fetch_add(count, Ordering::Relaxed);
        }
        Ok(true)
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
        self.wake.wake();
    }
}

fn open_tun() -> Result<(RawFd, String), String> {
    let path = b"/dev/net/tun\0";
    let fd = unsafe { libc::open(path.as_ptr() as *const libc::c_char, libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(format!(
            "не удалось открыть /dev/net/tun (нужны права root или CAP_NET_ADMIN): {}",
            io::Error::last_os_error()
        ));
    }
    let mut req = IfReq { ifr_name: [0; libc::IFNAMSIZ], ifr_flags: IFF_TUN | IFF_NO_PI, _pad: [0; 22] };
    let template = b"aura%d";
    req.ifr_name[..template.len()].copy_from_slice(template);
    if unsafe { libc::ioctl(fd, TUNSETIFF as _, &mut req as *mut IfReq) } < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!("TUNSETIFF (нужны права root или CAP_NET_ADMIN): {err}"));
    }
    set_cloexec_nonblock(fd);
    let name = unsafe { CStr::from_ptr(req.ifr_name.as_ptr() as *const libc::c_char) }
        .to_string_lossy()
        .into_owned();
    Ok((fd, name))
}

pub async fn start(opts: &InboundOpts, ctx: Arc<Context>, auto_detect: bool) -> Result<TunHandle, String> {
    let (v4, v6) = parse_addresses(&opts.address);
    if v4.is_none() && v6.is_none() {
        return Err("у tun-входа нет адреса".to_string());
    }

    let (fd, iface) = open_tun()?;
    let wake = WakePipe::new().map_err(|e| {
        unsafe { libc::close(fd) };
        format!("wake pipe: {e}")
    })?;
    let device = Arc::new(LinuxTun { fd, wake, metrics: ctx.tracker.metrics.clone() });

    let phys_v4 = route::default_v4(&iface);
    let phys_v6 = route::default_v6(&iface);
    if auto_detect {
        if phys_v4.is_none() && v4.is_some() {
            return Err("не найден интерфейс с выходом в сеть".to_string());
        }
        set_bypass_device(phys_v4.as_ref().map(|(n, _)| n.as_str()), phys_v6.as_ref().map(|(n, _)| n.as_str()));
        set_bypass_active(true);
    }

    let mtu = if opts.mtu == 0 { 9000 } else { opts.mtu };
    let addressing = route::Addressing {
        v4: v4.as_ref().map(|p| (p.tun, p.bits)),
        v6: v6.as_ref().map(|p| (p.tun, p.bits)),
        dns_v4: v4.as_ref().map(|p| p.server).unwrap_or(Ipv4Addr::UNSPECIFIED),
        dns_v6: v6.as_ref().map(|p| p.server),
        mtu,
        auto_route: opts.auto_route,
        strict_route: opts.strict_route,
        exclude: opts.route_exclude_address.clone(),
    };
    let iface_cfg = iface.clone();
    let p4_cfg = phys_v4.clone();
    let p6_cfg = phys_v6.clone();
    let cleanup = tokio::task::spawn_blocking(move || route::configure(&iface_cfg, &addressing, p4_cfg.as_ref(), p6_cfg.as_ref()))
        .await
        .map_err(|e| e.to_string())??;

    if auto_detect {
        tokio::spawn(watch_interface(iface, phys_v4, phys_v6));
    }

    let dev: Arc<dyn Device> = device;
    super::run(dev, v4.as_ref(), v6.as_ref(), mtu as usize, ctx, Box::new(cleanup)).await
}

async fn watch_interface(
    tun_iface: String,
    mut current_v4: Option<(String, u32)>,
    mut current_v6: Option<(String, String)>,
) {
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let name = tun_iface.clone();
        let (v4, v6) = tokio::task::spawn_blocking(move || (route::default_v4(&name), route::default_v6(&name)))
            .await
            .unwrap_or((None, None));
        if v4 != current_v4 || v6 != current_v6 {
            let n4 = v4.as_ref().map(|(n, _)| n.as_str());
            let n6 = v6.as_ref().map(|(n, _)| n.as_str());
            crate::info!("tun", "сетевой интерфейс сменился: {}/{}", n4.unwrap_or("-"), n6.unwrap_or("-"));
            set_bypass_device(n4, n6);
            crate::engine::on_network_change();
            current_v4 = v4;
            current_v6 = v6;
        }
    }
}
