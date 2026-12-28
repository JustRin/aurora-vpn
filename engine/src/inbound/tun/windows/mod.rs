//! TUN на Windows: адаптер Wintun, маршруты, фильтры DNS, смена сетевого интерфейса.

mod route;
mod wfp;

use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio::sync::Notify;
use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MibAddInstance, MibDeleteInstance, NotifyRouteChange2, NotifyUnicastIpAddressChange,
    MIB_IPFORWARD_ROW2, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

use super::{parse_addresses, Device, TunHandle};
use crate::common::{set_bypass_active, set_bypass_interface};
use crate::config::InboundOpts;
use crate::engine::{on_network_change, Context};
use crate::metrics::NetMetrics;

/// 8 МиБ на кольцо, как у sing-box/WireGuard: в схеме loopback-NAT через кольца
/// Wintun идут оба направления (сегменты и ACK), и на 2 МиБ всплески скачивания
/// переполняли TX-кольцо, вызывая потери локальных пакетов и 300–1000 мс RTO.
const RING_CAPACITY: u32 = 0x80_0000;
const ADAPTER_NAME: &str = "Aurora";

struct Wintun {
    session: Arc<wintun::Session>,
    metrics: Arc<NetMetrics>,
}

impl Device for Wintun {
    fn recv(&self, handle: &mut dyn FnMut(&[u8])) -> io::Result<bool> {
        match self.session.receive_blocking() {
            Ok(packet) => {
                self.metrics.tun_rx_packets.fetch_add(1, Ordering::Relaxed);
                handle(packet.bytes());
                drop(packet);
                // Сразу выбираем пачку уже лежащих в кольце пакетов без лишних кругов.
                let mut extra = 0u64;
                for _ in 0..64 {
                    match self.session.try_receive() {
                        Ok(Some(p)) => {
                            extra += 1;
                            handle(p.bytes());
                        }
                        Ok(None) => break,
                        Err(wintun::Error::ShuttingDown) => {
                            if extra > 0 {
                                self.metrics.tun_rx_packets.fetch_add(extra, Ordering::Relaxed);
                            }
                            return Ok(false);
                        }
                        Err(e) => return Err(io::Error::other(e.to_string())),
                    }
                }
                if extra > 0 {
                    self.metrics.tun_rx_packets.fetch_add(extra, Ordering::Relaxed);
                }
                Ok(true)
            }
            Err(wintun::Error::ShuttingDown) => Ok(false),
            Err(e) => Err(io::Error::other(e.to_string())),
        }
    }

    fn send(&self, len: u16, fill: &mut dyn FnMut(&mut [u8]) -> bool) {
        // Если TX-кольцо на мгновение забито (NDIS ещё забирает), коротко уступаем
        // вместо мгновенной потери локального TCP-сегмента и 300 мс RTO-паузы.
        let mut packet = match self.session.allocate_send_packet(len) {
            Ok(p) => p,
            Err(_) => {
                let mut got = None;
                for attempt in 0..8 {
                    if attempt < 4 {
                        std::thread::yield_now();
                    } else {
                        std::thread::sleep(Duration::from_micros(250));
                    }
                    if let Ok(p) = self.session.allocate_send_packet(len) {
                        got = Some(p);
                        break;
                    }
                }
                let Some(p) = got else {
                    self.metrics.tun_dropped.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                p
            }
        };
        if fill(packet.bytes_mut()) {
            self.metrics.tun_tx_packets.fetch_add(1, Ordering::Relaxed);
            self.session.send_packet(packet);
        } else {
            // Выделенный у Wintun пакет обязан уйти в send_packet, иначе кольцо
            // отправки заблокируется навсегда (Wintun ждёт пакеты в порядке выдачи).
            packet.bytes_mut().fill(0);
            self.session.send_packet(packet);
        }
    }

    fn shutdown(&self) {
        let _ = self.session.shutdown();
    }
}

fn default_dll_path() -> Option<PathBuf> {
    std::env::current_exe().ok()?.parent().map(|dir| dir.join("wintun.dll"))
}

pub async fn start(
    opts: &InboundOpts,
    ctx: Arc<Context>,
    auto_detect: bool,
    wintun_dll: Option<&Path>,
    exempt: &[String],
) -> Result<TunHandle, String> {
    let (v4, v6) = parse_addresses(&opts.address);
    if v4.is_none() && v6.is_none() {
        return Err("у tun-входа нет адреса".to_string());
    }

    let dll = wintun_dll.map(Path::to_path_buf).or_else(default_dll_path).ok_or("не удалось найти каталог программы")?;
    let library = unsafe { wintun::load_from_path(&dll) }.map_err(|e| format!("wintun.dll ({}): {e}", dll.display()))?;

    // Адаптер мог остаться после аварийного завершения.
    let adapter = match wintun::Adapter::open(&library, ADAPTER_NAME) {
        Ok(existing) => existing,
        Err(_) => wintun::Adapter::create(&library, ADAPTER_NAME, "Aurora VPN", None)
            .map_err(|e| format!("создание адаптера (нужны права администратора): {e}"))?,
    };
    let index = adapter.get_adapter_index().map_err(|e| format!("индекс адаптера: {e}"))?;

    // Ищем физический интерфейс, сразу исключая наш адаптер (на случай повторного открытия).
    let phys_v4 = route::default_v4(index);
    let phys_v6 = route::default_v6(index);
    if auto_detect {
        if phys_v4.is_none() && v4.is_some() {
            return Err("не найден интерфейс с выходом в сеть".to_string());
        }
        set_bypass_interface(phys_v4.as_ref().map_or(0, |r| r.index), phys_v6.as_ref().map_or(0, |r| r.index));
        set_bypass_active(true);
    }

    let session = Arc::new(adapter.start_session(RING_CAPACITY).map_err(|e| format!("сессия Wintun: {e}"))?);

    let mtu = if opts.mtu == 0 { 9000 } else { opts.mtu };
    let addressing = route::Addressing {
        v4: v4.as_ref().map(|p| (p.tun, p.bits)),
        v6: v6.as_ref().map(|p| (p.tun, p.bits)),
        dns_v4: v4.as_ref().map(|p| p.server).unwrap_or(Ipv4Addr::UNSPECIFIED),
        dns_v6: v6.as_ref().map(|p| p.server),
        mtu,
        auto_route: opts.auto_route,
        exclude: opts.route_exclude_address.clone(),
    };
    tokio::task::spawn_blocking(move || {
        route::allow_listener()?;
        route::configure(index, &addressing)
    })
    .await
    .map_err(|e| e.to_string())??;

    // Регистрируем уведомления Windows ПОСЛЕ настройки маршрутов нашего адаптера,
    // чтобы не ловить собственные стартовые изменения.
    let net_watcher = if auto_detect {
        let signal = Arc::new(NetSignal::new(
            index,
            phys_v4.as_ref().map_or(0, |r| r.index),
            phys_v6.as_ref().map_or(0, |r| r.index),
        ));
        let guard = NetWatcher::register(signal.clone());
        tokio::spawn(watch_interface(index, phys_v4, phys_v6, signal));
        guard
    } else {
        None
    };

    // Туннель без IPv6 при строгом режиме закрывает публичный IPv6 вовсе — как
    // sing-box («block ipv6» в sing-tun). Иначе IPv6 идёт мимо туннеля: DNS отдаёт
    // только A, но браузер с DoH, кэш или явный адрес достают AAAA, и Google видит
    // настоящий адрес абонента — у российских провайдеров IPv6 есть почти везде.
    let filters = if opts.strict_route {
        let block_v6 = v6.is_none();
        wfp::Filters::strict(index, block_v6, exempt)
            .map_err(|e| crate::warn!("tun", "strict_route: {e}; DNS и IPv6 могут идти мимо туннеля"))
            .ok()
    } else {
        None
    };

    let device: Arc<dyn Device> = Arc::new(Wintun { session, metrics: ctx.tracker.metrics.clone() });
    // Адаптер держит и библиотеку, и WFP, и подписки IP Helper: всё живёт, пока жив туннель.
    let platform = Box::new((adapter, filters, net_watcher));
    super::run(device, v4.as_ref(), v6.as_ref(), mtu as usize, ctx, platform).await
}

/// Сигнал от OS-колбэков IP Helper (`NotifyRouteChange2`, `NotifyUnicastIpAddressChange`):
/// ловит кратковременные обрывы Wi-Fi (< 2 с) и смену DHCP-адреса мгновенно,
/// отсекая фоновый шум (обновления времени жизни RA, Docker/WSL-интерфейсы).
struct NetSignal {
    tun_index: u32,
    active_v4: AtomicU32,
    active_v6: AtomicU32,
    /// Был реальный Add/Delete маршрута по умолчанию или IP на активном физическом адаптере.
    active_bounce: AtomicBool,
    notify: Notify,
}

impl NetSignal {
    fn new(tun_index: u32, v4: u32, v6: u32) -> Self {
        Self {
            tun_index,
            active_v4: AtomicU32::new(v4),
            active_v6: AtomicU32::new(v6),
            active_bounce: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    fn set_active(&self, v4: u32, v6: u32) {
        self.active_v4.store(v4, Ordering::Relaxed);
        self.active_v6.store(v6, Ordering::Relaxed);
    }

    fn is_active_if(&self, if_index: u32) -> bool {
        let v4 = self.active_v4.load(Ordering::Relaxed);
        let v6 = self.active_v6.load(Ordering::Relaxed);
        if_index == v4 || if_index == v6 || (v4 == 0 && v6 == 0)
    }

    fn trigger(&self, bounce: bool) {
        if bounce {
            self.active_bounce.store(true, Ordering::Release);
        }
        self.notify.notify_one();
    }
}

unsafe extern "system" fn on_route_change(
    ctx: *const core::ffi::c_void,
    row: *const MIB_IPFORWARD_ROW2,
    kind: MIB_NOTIFICATION_TYPE,
) {
    if ctx.is_null() || row.is_null() {
        return;
    }
    if kind != MibAddInstance && kind != MibDeleteInstance {
        return;
    }
    let row = &*row;
    if row.DestinationPrefix.PrefixLength != 0 {
        return;
    }
    let sig = &*(ctx as *const NetSignal);
    if row.InterfaceIndex == sig.tun_index {
        return;
    }
    sig.trigger(sig.is_active_if(row.InterfaceIndex));
}

unsafe extern "system" fn on_addr_change(
    ctx: *const core::ffi::c_void,
    row: *const MIB_UNICASTIPADDRESS_ROW,
    kind: MIB_NOTIFICATION_TYPE,
) {
    if ctx.is_null() || row.is_null() {
        return;
    }
    if kind != MibAddInstance && kind != MibDeleteInstance {
        return;
    }
    let row = &*row;
    let sig = &*(ctx as *const NetSignal);
    if row.InterfaceIndex == sig.tun_index || !sig.is_active_if(row.InterfaceIndex) {
        return;
    }
    sig.trigger(true);
}

struct NetWatcher {
    route_handle: HANDLE,
    addr_handle: HANDLE,
    /// Сырой указатель на `Arc<NetSignal>`, освобождается в `Drop` строго ПОСЛЕ
    /// `CancelMibChangeNotify2` (которая гарантированно дожидается всех колбэков).
    raw_ctx: *const NetSignal,
}

unsafe impl Send for NetWatcher {}
unsafe impl Sync for NetWatcher {}

impl NetWatcher {
    fn register(signal: Arc<NetSignal>) -> Option<Self> {
        let raw_ctx = Arc::into_raw(signal);
        let mut route_handle: HANDLE = std::ptr::null_mut();
        let mut addr_handle: HANDLE = std::ptr::null_mut();
        unsafe {
            let r1 = NotifyRouteChange2(
                AF_UNSPEC,
                Some(on_route_change),
                raw_ctx as *const core::ffi::c_void,
                false,
                &mut route_handle,
            );
            if r1 != NO_ERROR {
                route_handle = std::ptr::null_mut();
            }
            let r2 = NotifyUnicastIpAddressChange(
                AF_UNSPEC,
                Some(on_addr_change),
                raw_ctx as *const core::ffi::c_void,
                false,
                &mut addr_handle,
            );
            if r2 != NO_ERROR {
                addr_handle = std::ptr::null_mut();
            }
            if route_handle.is_null() && addr_handle.is_null() {
                drop(Arc::from_raw(raw_ctx));
                return None;
            }
        }
        Some(Self { route_handle, addr_handle, raw_ctx })
    }
}

impl Drop for NetWatcher {
    fn drop(&mut self) {
        unsafe {
            if !self.route_handle.is_null() {
                CancelMibChangeNotify2(self.route_handle);
            }
            if !self.addr_handle.is_null() {
                CancelMibChangeNotify2(self.addr_handle);
            }
            drop(Arc::from_raw(self.raw_ctx));
        }
    }
}

/// Ноутбук сменил Wi-Fi, переподключился к роутеру, сменил DHCP IP или вышел из сна:
/// новые дозвоны уходят через актуальный интерфейс, а старые пулы и зависшие
/// полуоткрытые соединения мгновенно сбрасываются.
async fn watch_interface(
    tun_index: u32,
    mut current_v4: Option<route::PhysicalRoute>,
    mut current_v6: Option<route::PhysicalRoute>,
    signal: Arc<NetSignal>,
) {
    let mut last_wall = SystemTime::now();
    loop {
        let active_bounce = tokio::select! {
            _ = signal.notify.notified() => {
                // Схлопываем пачку событий Windows при переподключении Wi-Fi в одно.
                tokio::time::sleep(Duration::from_millis(250)).await;
                signal.active_bounce.swap(false, Ordering::AcqRel)
            }
            _ = tokio::time::sleep(Duration::from_secs(2)) => {
                signal.active_bounce.swap(false, Ordering::AcqRel)
            }
        };

        let now_wall = SystemTime::now();
        // Резкий скачок системного времени — ноутбук вышел из сна / Modern Standby (S0ix):
        // даже если Wi-Fi вернулся с тем же шлюзом и IP, старые TCP/UDP-сокеты мертвы.
        let woke_from_sleep = now_wall
            .duration_since(last_wall)
            .is_ok_and(|d| d > Duration::from_secs(10));
        last_wall = now_wall;

        let (v4, v6) = tokio::task::spawn_blocking(move || (route::default_v4(tun_index), route::default_v6(tun_index)))
            .await
            .unwrap_or((None, None));
        let route_changed = v4 != current_v4 || v6 != current_v6;
        if route_changed || active_bounce || woke_from_sleep {
            let (i4, i6) = (v4.as_ref().map_or(0, |r| r.index), v6.as_ref().map_or(0, |r| r.index));
            if woke_from_sleep {
                crate::info!("tun", "выход из сна: обновляю сеть ({i4}/{i6})");
            } else if route_changed {
                crate::info!("tun", "сетевой интерфейс сменился: {i4}/{i6}");
            } else {
                crate::info!("tun", "переподключение Wi-Fi/DHCP: сбрасываю старые соединения ({i4}/{i6})");
            }
            set_bypass_interface(i4, i6);
            signal.set_active(i4, i6);
            on_network_change();
            current_v4 = v4;
            current_v6 = v6;
        }
    }
}
