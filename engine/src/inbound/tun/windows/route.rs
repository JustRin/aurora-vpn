//! Настройка адаптера и поиск физического интерфейса на Windows.
//!
//! Маршруты ставятся напрямую через IP Helper API (`CreateIpForwardEntry2`) с учётом
//! `route_exclude_address`: частные сети, шлюз роутера, DHCP/broadcast и multicast
//! остаются на Wi-Fi/Ethernet и не попадают в TUN.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::process::CommandExt;
use std::process::Command;

use windows_sys::Win32::Foundation::{ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceIndexToLuid, CreateIpForwardEntry2, FreeMibTable, GetIfEntry2, GetIpForwardTable2,
    GetIpInterfaceEntry, GetUnicastIpAddressTable, InitializeIpForwardEntry, InitializeIpInterfaceEntry, SetIpInterfaceEntry,
    IF_TYPE_PROP_VIRTUAL, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
    MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, MediaConnectStateConnected, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Подсети, которые на Windows никогда не должны уходить в TUN (DHCP-источник,
/// loopback, multicast mDNS/SSDP/IGMP и ограниченный широковещательный DHCP).
const ALWAYS_EXCLUDE_V4: [(u32, u8); 4] = [
    (0x0000_0000, 8),  // 0.0.0.0/8
    (0x7f00_0000, 8),  // 127.0.0.0/8
    (0xe000_0000, 4),  // 224.0.0.0/4
    (0xffff_ffff, 32), // 255.255.255.255/32
];

fn run(program: &str, args: &[String]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if out.status.success() {
        return Ok(stdout);
    }
    Err(format!("{program} {}: {stdout}", args.join(" ")))
}

fn netsh(line: String) -> Result<String, String> {
    let args: Vec<String> = line.split_whitespace().map(str::to_string).collect();
    run("netsh", &args)
}

pub struct Addressing {
    pub v4: Option<(Ipv4Addr, u8)>,
    pub v6: Option<(Ipv6Addr, u8)>,
    pub dns_v4: Ipv4Addr,
    pub dns_v6: Option<Ipv6Addr>,
    pub mtu: u32,
    pub auto_route: bool,
    pub exclude: Vec<String>,
}

fn v4_mask(bits: u8) -> Ipv4Addr {
    Ipv4Addr::from(if bits == 0 { 0 } else { u32::MAX << (32 - u32::from(bits)) })
}

fn parse_v4_cidr(raw: &str) -> Option<(u32, u8)> {
    let (ip, prefix) = raw.trim().split_once('/')?;
    let ip: Ipv4Addr = ip.parse().ok()?;
    let prefix: u8 = prefix.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    Some((u32::from(ip), prefix))
}

fn has_v6_exclude(exclude: &[String]) -> bool {
    exclude.iter().any(|item| {
        item.trim()
            .split_once('/')
            .and_then(|(ip, _)| ip.parse::<IpAddr>().ok())
            .is_some_and(|ip| ip.is_ipv6())
    })
}

/// Вычесть исключённые префиксы из `0.0.0.0/0` и вернуть минимальный набор CIDR,
/// покрывающий всё остальное пространство IPv4.
pub fn subtract_ipv4_cidrs(excludes: &[(u32, u8)]) -> Vec<(Ipv4Addr, u8)> {
    let mut intervals: Vec<(u64, u64)> = Vec::with_capacity(excludes.len());
    for &(ip, prefix) in excludes {
        if prefix == 0 {
            return Vec::new();
        }
        let mask = !0u32 << (32 - u32::from(prefix));
        let start = u64::from(ip & mask);
        let size = 1u64 << (32 - u32::from(prefix));
        intervals.push((start, start + size - 1));
    }
    intervals.sort_unstable_by_key(|&(s, _)| s);

    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(intervals.len());
    for (s, e) in intervals {
        if let Some(last) = merged.last_mut() {
            if s <= last.1.saturating_add(1) {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }

    let mut allowed: Vec<(u64, u64)> = Vec::new();
    let mut cursor: u64 = 0;
    let max_ip: u64 = u64::from(u32::MAX);
    for (s, e) in merged {
        if cursor < s {
            allowed.push((cursor, s - 1));
        }
        if e >= max_ip {
            cursor = max_ip + 1;
            break;
        }
        cursor = e + 1;
    }
    if cursor <= max_ip {
        allowed.push((cursor, max_ip));
    }

    let mut out = Vec::new();
    for (mut cur, end) in allowed {
        while cur <= end {
            let max_align = if cur == 0 { 32 } else { cur.trailing_zeros().min(32) };
            let remaining = end - cur + 1;
            let max_rem = 63 - remaining.leading_zeros();
            let shift = max_align.min(max_rem);
            let prefix = (32 - shift) as u8;
            out.push((Ipv4Addr::from(cur as u32), prefix));
            cur += 1u64 << shift;
        }
    }
    out
}

fn add_v4_route(luid: NET_LUID_LH, ip: Ipv4Addr, prefix: u8) -> Result<(), String> {
    unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        InitializeIpForwardEntry(&mut row);
        row.InterfaceLuid = luid;
        row.DestinationPrefix.Prefix.si_family = AF_INET;
        row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
        row.DestinationPrefix.PrefixLength = prefix;
        row.NextHop.si_family = AF_INET;
        row.Metric = 0;
        let rc = CreateIpForwardEntry2(&row);
        if rc == NO_ERROR || rc == ERROR_OBJECT_ALREADY_EXISTS {
            Ok(())
        } else {
            Err(format!("CreateIpForwardEntry2 ({ip}/{prefix}): {rc}"))
        }
    }
}

fn add_v6_route(luid: NET_LUID_LH, ip: Ipv6Addr, prefix: u8) -> Result<(), String> {
    unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        InitializeIpForwardEntry(&mut row);
        row.InterfaceLuid = luid;
        row.DestinationPrefix.Prefix.si_family = AF_INET6;
        row.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte = ip.octets();
        row.DestinationPrefix.PrefixLength = prefix;
        row.NextHop.si_family = AF_INET6;
        row.Metric = 0;
        let rc = CreateIpForwardEntry2(&row);
        if rc == NO_ERROR || rc == ERROR_OBJECT_ALREADY_EXISTS {
            Ok(())
        } else {
            Err(format!("CreateIpForwardEntry2 ({ip}/{prefix}): {rc}"))
        }
    }
}

fn apply_link_settings(row: &mut MIB_IPINTERFACE_ROW, mtu: u32) {
    row.NlMtu = mtu;
    // Метрика ниже физической: Windows сортирует системный DNS по метрике интерфейса.
    row.UseAutomaticMetric = false;
    row.Metric = 1;
    // Требование SetIpInterfaceEntry даже для строки, прочитанной через Get.
    if row.Family == AF_INET {
        row.SitePrefixLength = 0;
    }
}

/// Одна запись через IP Helper вместо двух запусков netsh на семейство.
/// Сохраняем остальные параметры именно этого адаптера, включая флаги IPv6.
fn configure_link(index: u32, family: u16, mtu: u32) -> Result<(), String> {
    unsafe {
        let mut row: MIB_IPINTERFACE_ROW = std::mem::zeroed();
        InitializeIpInterfaceEntry(&mut row);
        row.Family = family;
        row.InterfaceIndex = index;
        if GetIpInterfaceEntry(&mut row) == NO_ERROR {
            apply_link_settings(&mut row, mtu);
            if SetIpInterfaceEntry(&mut row) == NO_ERROR {
                return Ok(());
            }
        }
    }
    let proto = if family == AF_INET { "ipv4" } else { "ipv6" };
    netsh(format!("interface {proto} set subinterface {index} mtu={mtu} store=active"))?;
    netsh(format!("interface {proto} set interface {index} metric=1"))?;
    Ok(())
}

pub fn configure(index: u32, a: &Addressing) -> Result<(), String> {
    let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
    let rc = unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) };
    if rc != NO_ERROR {
        return Err(format!("ConvertInterfaceIndexToLuid ({index}): {rc}"));
    }

    if let Some((ip, bits)) = a.v4 {
        netsh(format!("interface ipv4 set address name={index} static {ip} {}", v4_mask(bits)))?;
        configure_link(index, AF_INET, a.mtu)?;
        netsh(format!("interface ipv4 set dnsservers {index} static {} register=none validate=no", a.dns_v4))?;
        if a.auto_route {
            let mut excludes: Vec<(u32, u8)> = ALWAYS_EXCLUDE_V4.to_vec();
            for item in &a.exclude {
                if let Some(cidr) = parse_v4_cidr(item) {
                    excludes.push(cidr);
                }
            }
            for (net, prefix) in subtract_ipv4_cidrs(&excludes) {
                add_v4_route(luid, net, prefix)?;
            }
        }
    }
    if let Some((ip, bits)) = a.v6 {
        netsh(format!("interface ipv6 add address {index} {ip}/{bits} store=active"))?;
        configure_link(index, AF_INET6, a.mtu)?;
        if let Some(dns) = a.dns_v6 {
            netsh(format!("interface ipv6 set dnsservers {index} static {dns} register=none validate=no"))?;
        }
        if a.auto_route {
            if has_v6_exclude(&a.exclude) {
                // Публичный IPv6 + fake-ip; fe80::/10 (NDP/SLAAC Wi-Fi) и ff00::/8
                // (multicast/RA) остаются напрямую на Wi-Fi/Ethernet.
                add_v6_route(luid, "2000::".parse().unwrap(), 3)?;
                add_v6_route(luid, "fc00::".parse().unwrap(), 18)?;
            } else {
                add_v6_route(luid, Ipv6Addr::UNSPECIFIED, 1)?;
                add_v6_route(luid, "8000::".parse().unwrap(), 1)?;
            }
        }
    }
    // Старые ответы системного кэша могли прийти не тем резолвером.
    let _ = run("ipconfig", &["/flushdns".to_string()]);
    Ok(())
}

/// Разрешить входящие к слушателю. Без этого Брандмауэр Windows молча отбрасывает
/// SYN с адреса туннеля, и «интернет пропадает» при живом ядре.
pub fn allow_listener() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let path = exe.to_string_lossy().to_string();
    let name = "name=Aurora Engine".to_string();
    // Правило одно на установку: удалить старое и поставить заново проще, чем сравнивать.
    let _ = run(
        "netsh",
        &["advfirewall".into(), "firewall".into(), "delete".into(), "rule".into(), name.clone()],
    );
    run(
        "netsh",
        &[
            "advfirewall".into(),
            "firewall".into(),
            "add".into(),
            "rule".into(),
            name,
            "dir=in".into(),
            "action=allow".into(),
            "protocol=TCP".into(),
            format!("program={path}"),
            "enable=yes".into(),
            "profile=any".into(),
        ],
    )
    .map(|_| ())
}

/// Снимок активного физического маршрута: индекс адаптера, шлюз и локальный IP.
/// Сравнение всех трёх полей ловит не только смену адаптера (Wi-Fi ↔ Ethernet), но
/// и переподключение к другому роутеру или смену DHCP-адреса на том же Wi-Fi.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalRoute {
    pub index: u32,
    pub gateway: [u8; 16],
    pub local_ip: [u8; 16],
}

fn first_unicast_ip(family: u16, if_index: u32) -> [u8; 16] {
    unsafe {
        let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
        if GetUnicastIpAddressTable(family, &mut table) != NO_ERROR || table.is_null() {
            return [0; 16];
        }
        let count = (*table).NumEntries as usize;
        let rows = std::ptr::addr_of!((*table).Table) as *const MIB_UNICASTIPADDRESS_ROW;
        let mut fallback = [0u8; 16];
        let mut chosen = None;
        for i in 0..count {
            let row = &*rows.add(i);
            if row.InterfaceIndex != if_index {
                continue;
            }
            let mut addr = [0u8; 16];
            if family == AF_INET {
                let octets = row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes();
                addr[..4].copy_from_slice(&octets);
                // Предпочитаем реальный адрес, а не APIPA 169.254.x.x.
                if octets[0] == 169 && octets[1] == 254 {
                    fallback = addr;
                    continue;
                }
            } else {
                let bytes = row.Address.Ipv6.sin6_addr.u.Byte;
                addr.copy_from_slice(&bytes);
                // Предпочитаем глобальный/ULA IPv6, а не link-local fe80::.
                if bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80 {
                    fallback = addr;
                    continue;
                }
            }
            chosen = Some(addr);
            break;
        }
        FreeMibTable(table as *const _);
        chosen.unwrap_or(fallback)
    }
}

/// Лучший физический маршрут по умолчанию, не считая нашего адаптера.
/// Проверяет реальное состояние адаптера (`IfOperStatusUp` + `MediaConnectStateConnected`),
/// отбрасывает loopback и ставит реальные адаптеры с шлюзом выше виртуальных/туннельных.
pub fn default_interface_gw(family: u16, exclude: u32) -> Option<PhysicalRoute> {
    unsafe {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        if GetIpForwardTable2(family, &mut table) != NO_ERROR || table.is_null() {
            return None;
        }
        let count = (*table).NumEntries as usize;
        let rows = std::ptr::addr_of!((*table).Table) as *const MIB_IPFORWARD_ROW2;
        // (tier, metric, index, gw): tier 0 — физический адаптер со шлюзом, tier 1 — виртуальный/on-link.
        let mut best: Option<(u8, u32, u32, [u8; 16])> = None;
        for i in 0..count {
            let row = &*rows.add(i);
            if row.DestinationPrefix.PrefixLength != 0 || row.InterfaceIndex == exclude {
                continue;
            }
            let mut ip_row: MIB_IPINTERFACE_ROW = std::mem::zeroed();
            InitializeIpInterfaceEntry(&mut ip_row);
            ip_row.Family = family;
            ip_row.InterfaceIndex = row.InterfaceIndex;
            if GetIpInterfaceEntry(&mut ip_row) != NO_ERROR || !ip_row.Connected {
                continue;
            }

            let mut if_row: MIB_IF_ROW2 = std::mem::zeroed();
            if_row.InterfaceIndex = row.InterfaceIndex;
            if GetIfEntry2(&mut if_row) != NO_ERROR {
                continue;
            }
            if if_row.Type == IF_TYPE_SOFTWARE_LOOPBACK
                || if_row.OperStatus != IfOperStatusUp
                || if_row.MediaConnectState != MediaConnectStateConnected
            {
                continue;
            }

            let mut gw = [0u8; 16];
            if family == AF_INET {
                gw[..4].copy_from_slice(&row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
            } else {
                gw.copy_from_slice(&row.NextHop.Ipv6.sin6_addr.u.Byte);
            }
            let is_virtual = matches!(if_row.Type, IF_TYPE_TUNNEL | IF_TYPE_PROP_VIRTUAL) || gw == [0u8; 16];
            let tier: u8 = if is_virtual { 1 } else { 0 };
            let metric = row.Metric.saturating_add(ip_row.Metric);

            if best.is_none_or(|(bt, bm, _, _)| (tier, metric) < (bt, bm)) {
                best = Some((tier, metric, row.InterfaceIndex, gw));
            }
        }
        FreeMibTable(table as *const _);
        best.map(|(_, _, index, gateway)| PhysicalRoute {
            index,
            gateway,
            local_ip: first_unicast_ip(family, index),
        })
    }
}

pub fn default_v4(exclude: u32) -> Option<PhysicalRoute> {
    default_interface_gw(AF_INET, exclude)
}

pub fn default_v6(exclude: u32) -> Option<PhysicalRoute> {
    default_interface_gw(AF_INET6, exclude)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_settings_preserve_unrelated_interface_fields() {
        for family in [AF_INET, AF_INET6] {
            let mut row = MIB_IPINTERFACE_ROW::default();
            row.Family = family;
            row.InterfaceIndex = 42;
            row.UseAutomaticMetric = true;
            row.SitePrefixLength = 64;
            row.DisableDefaultRoutes = true;
            apply_link_settings(&mut row, 1450);
            assert_eq!(row.InterfaceIndex, 42);
            assert_eq!(row.NlMtu, 1450);
            assert_eq!(row.Metric, 1);
            assert!(!row.UseAutomaticMetric);
            assert!(row.DisableDefaultRoutes);
            assert_eq!(row.SitePrefixLength, if family == AF_INET { 0 } else { 64 });
        }
    }

    #[test]
    fn masks() {
        assert_eq!(v4_mask(30), Ipv4Addr::new(255, 255, 255, 252));
        assert_eq!(v4_mask(0), Ipv4Addr::new(0, 0, 0, 0));
    }

    #[test]
    fn route_table_is_readable_without_elevation() {
        // На машине без сети это None, но вызов не должен падать.
        let _ = default_v4(0);
        let _ = default_v6(0);
    }

    #[test]
    fn subtract_excludes_lan_broadcast_multicast_and_keeps_tun_and_public() {
        let mut excludes: Vec<(u32, u8)> = ALWAYS_EXCLUDE_V4.to_vec();
        for raw in [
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
        ] {
            excludes.push(parse_v4_cidr(raw).unwrap());
        }
        let routes = subtract_ipv4_cidrs(&excludes);
        let contains = |ip_str: &str| {
            let ip = u32::from(ip_str.parse::<Ipv4Addr>().unwrap());
            routes.iter().any(|&(net, prefix)| {
                let mask = if prefix == 0 { 0 } else { !0u32 << (32 - u32::from(prefix)) };
                (ip & mask) == (u32::from(net) & mask)
            })
        };
        // Публичный интернет, наш TUN/DNS и FakeIP должны остаться в туннеле.
        for ip in ["1.1.1.1", "8.8.8.8", "77.88.8.8", "172.19.0.1", "172.19.0.2", "198.18.0.5"] {
            assert!(contains(ip), "{ip} должен быть в TUN");
        }
        // LAN, роутер, CGNAT, loopback, multicast и DHCP broadcast — мимо TUN.
        for ip in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "172.20.0.1",
            "192.168.1.1",
            "224.0.0.251",
            "239.255.255.250",
            "255.255.255.255",
        ] {
            assert!(!contains(ip), "{ip} не должен попадать в TUN");
        }
    }
}
