//! TUN на macOS: системный `utun` (`PF_SYSTEM` / `SYSPROTO_CONTROL`), маршруты, DNS и смена интерфейса.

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
use crate::common::{set_bypass_active, set_bypass_interface};
use crate::config::InboundOpts;
use crate::engine::Context;
use crate::metrics::NetMetrics;

const AF_SYS_CONTROL: u16 = 2;
const SYSPROTO_CONTROL: libc::c_int = 2;
const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;
const UTUN_OPT_IFNAME: libc::c_int = 2;
const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";
const BUF_SIZE: usize = 65_540;

#[repr(C)]
struct CtlInfo {
    ctl_id: u32,
    ctl_name: [u8; 96],
}

#[repr(C)]
struct SockAddrCtl {
    sc_len: u8,
    sc_family: u8,
    ss_sysaddr: u16,
    sc_id: u32,
    sc_unit: u32,
    sc_reserved: [u32; 5],
}

struct MacUtun {
    fd: RawFd,
    wake: WakePipe,
    metrics: Arc<NetMetrics>,
}

impl Drop for MacUtun {
    fn drop(&mut self) {
        self.wake.wake();
        unsafe {
            libc::close(self.fd);
        }
    }
}

impl Device for MacUtun {
    fn recv(&self, handle: &mut dyn FnMut(&[u8])) -> io::Result<bool> {
        if !wait_readable(self.fd, &self.wake)? {
            return Ok(false);
        }
        let mut buf = [0u8; BUF_SIZE];
        let mut count = 0u64;
        for _ in 0..64 {
            let n = unsafe { libc::read(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n > 4 {
                count += 1;
                // Первые 4 байта на utun — семейство протокола (AF_INET / AF_INET6).
                handle(&buf[4..n as usize]);
                continue;
            }
            if n >= 0 {
                if count > 0 {
                    self.metrics.tun_rx_packets.fetch_add(count, Ordering::Relaxed);
                }
                return Ok(n > 0);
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
        let total = 4 + size;
        let mut stack = [0u8; 16_388];
        let mut heap = Vec::new();
        let slice: &mut [u8] = if total <= stack.len() {
            &mut stack[..total]
        } else {
            heap.resize(total, 0);
            &mut heap
        };
        if !fill(&mut slice[4..]) || size == 0 {
            return;
        }
        let af: u32 = if slice[4] >> 4 == 6 { libc::AF_INET6 as u32 } else { libc::AF_INET as u32 };
        slice[..4].copy_from_slice(&af.to_be_bytes());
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

fn open_utun() -> Result<(RawFd, String), String> {
    let fd = unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
    if fd < 0 {
        return Err(format!("utun socket (нужны права root): {}", io::Error::last_os_error()));
    }
    let mut info = CtlInfo { ctl_id: 0, ctl_name: [0; 96] };
    info.ctl_name[..UTUN_CONTROL_NAME.len()].copy_from_slice(UTUN_CONTROL_NAME);
    if unsafe { libc::ioctl(fd, CTLIOCGINFO, &mut info as *mut CtlInfo) } < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!("utun CTLIOCGINFO: {err}"));
    }
    let sa = SockAddrCtl {
        sc_len: core::mem::size_of::<SockAddrCtl>() as u8,
        sc_family: libc::AF_SYSTEM as u8,
        ss_sysaddr: AF_SYS_CONTROL,
        sc_id: info.ctl_id,
        sc_unit: 0, // ядро само выберет свободный utunN
        sc_reserved: [0; 5],
    };
    if unsafe {
        libc::connect(
            fd,
            &sa as *const SockAddrCtl as *const libc::sockaddr,
            core::mem::size_of::<SockAddrCtl>() as libc::socklen_t,
        )
    } < 0
    {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!("utun connect (нужны права root): {err}"));
    }
    let mut name_buf = [0u8; 64];
    let mut name_len = name_buf.len() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd,
            SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            name_buf.as_mut_ptr() as *mut libc::c_void,
            &mut name_len,
        )
    } < 0
    {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!("utun UTUN_OPT_IFNAME: {err}"));
    }
    set_cloexec_nonblock(fd);
    let name = unsafe { CStr::from_ptr(name_buf.as_ptr() as *const libc::c_char) }
        .to_string_lossy()
        .into_owned();
    Ok((fd, name))
}

pub async fn start(opts: &InboundOpts, ctx: Arc<Context>, auto_detect: bool) -> Result<TunHandle, String> {
    let (v4, v6) = parse_addresses(&opts.address);
    if v4.is_none() && v6.is_none() {
        return Err("у tun-входа нет адреса".to_string());
    }

    let (fd, iface) = open_utun()?;
    let wake = WakePipe::new().map_err(|e| {
        unsafe { libc::close(fd) };
        format!("wake pipe: {e}")
    })?;
    let device = Arc::new(MacUtun { fd, wake, metrics: ctx.tracker.metrics.clone() });

    let phys_v4 = route::default_if(false, &iface);
    let phys_v6 = route::default_if(true, &iface);
    if auto_detect {
        if phys_v4.is_none() && v4.is_some() {
            return Err("не найден интерфейс с выходом в сеть".to_string());
        }
        set_bypass_interface(phys_v4.as_ref().map_or(0, |(i, _, _)| *i), phys_v6.as_ref().map_or(0, |(i, _, _)| *i));
        set_bypass_active(true);
    }

    let mtu = if opts.mtu == 0 { 9000 } else { opts.mtu };
    let addressing = route::Addressing {
        v4: v4.as_ref().map(|p| (p.tun, p.server, p.bits)),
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
    mut current_v4: Option<(u32, String, String)>,
    mut current_v6: Option<(u32, String, String)>,
) {
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let name = tun_iface.clone();
        let (v4, v6) = tokio::task::spawn_blocking(move || (route::default_if(false, &name), route::default_if(true, &name)))
            .await
            .unwrap_or((None, None));
        if v4 != current_v4 || v6 != current_v6 {
            let (i4, i6) = (v4.as_ref().map_or(0, |(i, _, _)| *i), v6.as_ref().map_or(0, |(i, _, _)| *i));
            crate::info!("tun", "сетевой интерфейс сменился: {i4}/{i6}");
            set_bypass_interface(i4, i6);
            crate::engine::on_network_change();
            current_v4 = v4;
            current_v6 = v6;
        }
    }
}
