//! Какому процессу принадлежит соединение.
//!
//! sing-box запрашивает таблицу TCP/UDP на каждое соединение, и в режиме
//! раздельного туннеля это именно то место, где он тратит процессор: чем больше у
//! системы соединений, тем дороже каждая новая вкладка. Здесь снимок разбирается в
//! хэш по локальному порту и живёт `SNAPSHOT_MS`: пачка одновременных соединений
//! обходится одним снятием, а UDP и TCP снимаются порознь — только то, что спросили.

use std::net::SocketAddr;

#[derive(Debug, Clone)]
pub struct Process {
    pub name_lower: String,
    pub path_lower: String,
    pub path: String,
}

#[cfg(windows)]
mod imp {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    use fnv::FnvHashMap;
    use parking_lot::Mutex;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDPROW_OWNER_PID,
        MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    use super::Process;

    const SNAPSHOT_MS: u64 = 250;
    const PROCESS_TTL: Duration = Duration::from_secs(60);

    #[derive(Default)]
    struct Table {
        by_addr: FnvHashMap<(IpAddr, u16), u32>,
        /// Время начала последнего снятия таблицы: всё, что открылось раньше, в ней уже есть.
        taken: Option<Instant>,
    }

    struct Tables {
        tcp4: Table,
        tcp6: Table,
        udp4: Table,
        udp6: Table,
        /// Буфер живёт между снимками: таблица у всех большая и размер стабилен.
        buffer: Vec<u8>,
    }

    fn tables() -> &'static Mutex<Tables> {
        static T: OnceLock<Mutex<Tables>> = OnceLock::new();
        T.get_or_init(|| {
            Mutex::new(Tables {
                tcp4: Table::default(),
                tcp6: Table::default(),
                udp4: Table::default(),
                udp6: Table::default(),
                buffer: Vec::new(),
            })
        })
    }

    fn processes() -> &'static Mutex<FnvHashMap<u32, (Option<Process>, Instant)>> {
        static P: OnceLock<Mutex<FnvHashMap<u32, (Option<Process>, Instant)>>> = OnceLock::new();
        P.get_or_init(Default::default)
    }

    /// Порт в таблицах лежит в младших 16 битах DWORD в сетевом порядке.
    fn port_of(raw: u32) -> u16 {
        u16::from_be(raw as u16)
    }

    const INITIAL_TABLE: usize = 16 * 1024;
    // Даже для IPv6 это почти 300 тысяч записей. Таблица общая и остаётся
    // в памяти между подключениями, поэтому не доверяем произвольному размеру.
    const MAX_TABLE: usize = 16 * 1024 * 1024;

    fn query<F>(buffer: &mut Vec<u8>, mut call: F) -> Option<&[u8]>
    where
        F: FnMut(*mut core::ffi::c_void, &mut u32) -> u32,
    {
        let mut needed = buffer.len().max(INITIAL_TABLE);
        for _ in 0..3 {
            if needed > buffer.len() {
                buffer.try_reserve_exact(needed - buffer.len()).ok()?;
                buffer.resize(needed, 0);
            }
            let mut size = buffer.len() as u32;
            let rc = call(buffer.as_mut_ptr().cast(), &mut size);
            if rc == NO_ERROR {
                return buffer.get(..size as usize);
            }
            // Например, при отказе в доступе размер остаётся прежним. Запас
            // при каждой такой ошибке удваивал буфер снова и снова.
            let required = size as usize;
            if rc != ERROR_INSUFFICIENT_BUFFER || required <= buffer.len() || required > MAX_TABLE {
                return None;
            }
            needed = (required + 4096).min(MAX_TABLE);
        }
        None
    }

    fn refresh_one(table: &mut Table, buffer: &mut Vec<u8>, udp: bool, v6: bool) {
        let started = Instant::now();
        table.by_addr.clear();
        let family = if v6 { AF_INET6 } else { AF_INET };
        if !udp {
            let result = query(buffer, |p, s| unsafe {
                GetExtendedTcpTable(p, s, 0, u32::from(family), TCP_TABLE_OWNER_PID_CONNECTIONS, 0)
            });
            if let Some(buffer) = result.filter(|b| b.len() >= 4) {
                let count = u32::from_ne_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]) as usize;
                if !v6 {
                    let raw = buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
                    let rows = unsafe { core::ptr::addr_of!((*raw).table) as *const MIB_TCPROW_OWNER_PID };
                    let limit = (buffer.len().saturating_sub(4)) / core::mem::size_of::<MIB_TCPROW_OWNER_PID>();
                    for i in 0..count.min(limit) {
                        let row = unsafe { rows.add(i).read_unaligned() };
                        if row.dwOwningPid != 0 {
                            let ip = IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()));
                            table.by_addr.insert((ip, port_of(row.dwLocalPort)), row.dwOwningPid);
                        }
                    }
                } else {
                    // MIB_TCP6ROW_OWNER_PID: адрес 16, scope 4, порт 4, удалённые 24, state 4, pid 4.
                    const ROW: usize = 56;
                    let limit = (buffer.len().saturating_sub(4)) / ROW;
                    for i in 0..count.min(limit) {
                        let at = 4 + i * ROW;
                        let pid = u32::from_ne_bytes(buffer[at + 52..at + 56].try_into().unwrap());
                        if pid != 0 {
                            let octets: [u8; 16] = buffer[at..at + 16].try_into().unwrap();
                            let port = u32::from_ne_bytes(buffer[at + 20..at + 24].try_into().unwrap());
                            table.by_addr.insert((IpAddr::V6(Ipv6Addr::from(octets)), port_of(port)), pid);
                        }
                    }
                }
            }
        } else {
            let result = query(buffer, |p, s| unsafe {
                GetExtendedUdpTable(p, s, 0, u32::from(family), UDP_TABLE_OWNER_PID, 0)
            });
            if let Some(buffer) = result.filter(|b| b.len() >= 4) {
                let count = u32::from_ne_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]) as usize;
                if !v6 {
                    let raw = buffer.as_ptr() as *const MIB_UDPTABLE_OWNER_PID;
                    let rows = unsafe { core::ptr::addr_of!((*raw).table) as *const MIB_UDPROW_OWNER_PID };
                    let limit = (buffer.len().saturating_sub(4)) / core::mem::size_of::<MIB_UDPROW_OWNER_PID>();
                    for i in 0..count.min(limit) {
                        let row = unsafe { rows.add(i).read_unaligned() };
                        if row.dwOwningPid != 0 {
                            let ip = IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()));
                            table.by_addr.insert((ip, port_of(row.dwLocalPort)), row.dwOwningPid);
                        }
                    }
                } else {
                    // MIB_UDP6ROW_OWNER_PID: адрес 16, scope 4, порт 4, pid 4.
                    const ROW: usize = 28;
                    let limit = (buffer.len().saturating_sub(4)) / ROW;
                    for i in 0..count.min(limit) {
                        let at = 4 + i * ROW;
                        let pid = u32::from_ne_bytes(buffer[at + 24..at + 28].try_into().unwrap());
                        if pid != 0 {
                            let octets: [u8; 16] = buffer[at..at + 16].try_into().unwrap();
                            let port = u32::from_ne_bytes(buffer[at + 20..at + 24].try_into().unwrap());
                            table.by_addr.insert((IpAddr::V6(Ipv6Addr::from(octets)), port_of(port)), pid);
                        }
                    }
                }
            }
        }
        table.taken = Some(started);
    }

    #[test]
    fn table_errors_do_not_grow_the_shared_buffer() {
        use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
        let mut buf = Vec::new();
        let mut calls = 0;
        for _ in 0..100 {
            assert!(query(&mut buf, |_, _| { calls += 1; ERROR_ACCESS_DENIED }).is_none());
            assert!(query(&mut buf, |_, _| ERROR_INSUFFICIENT_BUFFER).is_none());
            assert!(query(&mut buf, |_, size| { *size = u32::MAX; ERROR_INSUFFICIENT_BUFFER }).is_none());
            assert!(query(&mut buf, |_, size| { *size += 1; NO_ERROR }).is_none());
        }
        assert_eq!(calls, 100);
        assert_eq!(buf.capacity(), INITIAL_TABLE);
    }

    #[test]
    fn growing_table_retries_then_reuses_storage_and_limits_the_result() {
        let mut buf = Vec::new();
        let mut calls = 0;
        let result = query(&mut buf, |_, size| {
            calls += 1;
            if *size < 24_000 {
                *size = 24_000;
                ERROR_INSUFFICIENT_BUFFER
            } else {
                *size = 24_000;
                NO_ERROR
            }
        });
        assert_eq!(result.unwrap().len(), 24_000);
        assert_eq!(calls, 2);
        let cap = buf.capacity();
        assert_eq!(query(&mut buf, |_, size| { *size = 4; NO_ERROR }).unwrap().len(), 4);
        assert_eq!(buf.capacity(), cap);
    }

    fn find_in(table: &Table, ip: IpAddr, port: u16, udp: bool) -> Option<u32> {
        if let Some(&pid) = table.by_addr.get(&(ip, port)) {
            return Some(pid);
        }
        if udp {
            let any = match ip {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            };
            if ip != any {
                if let Some(&pid) = table.by_addr.get(&(any, port)) {
                    return Some(pid);
                }
            }
        }
        None
    }

    fn lookup_table(
        table: &mut Table,
        buffer: &mut Vec<u8>,
        udp: bool,
        v6: bool,
        ip: IpAddr,
        port: u16,
        requested_at: Instant,
    ) -> Option<u32> {
        let fresh = table.taken.is_some_and(|at| at.elapsed() < Duration::from_millis(SNAPSHOT_MS));
        if fresh {
            if let Some(pid) = find_in(table, ip, port, udp) {
                return Some(pid);
            }
            // Снимок уже снят после того, как этот запрос попал в очередь: пачка
            // одновременных промахов обходится одним вызовом WinAPI.
            if table.taken.is_some_and(|at| at >= requested_at) {
                return None;
            }
        }
        refresh_one(table, buffer, udp, v6);
        find_in(table, ip, port, udp)
    }

    fn pid_for(network: &str, source: SocketAddr, requested_at: Instant) -> Option<u32> {
        let mut guard = tables().lock();
        let t = &mut *guard;
        let udp = network == "udp";
        let port = source.port();
        match source.ip() {
            IpAddr::V4(v4) => {
                let table = if udp { &mut t.udp4 } else { &mut t.tcp4 };
                if let Some(pid) = lookup_table(table, &mut t.buffer, udp, false, IpAddr::V4(v4), port, requested_at) {
                    return Some(pid);
                }
                // Dual-stack IPv6-сокет (IPV6_V6ONLY=0) при отправке IPv4 виден только в таблице AF_INET6.
                let table6 = if udp { &mut t.udp6 } else { &mut t.tcp6 };
                lookup_table(table6, &mut t.buffer, udp, true, IpAddr::V6(v4.to_ipv6_mapped()), port, requested_at)
            }
            IpAddr::V6(v6) => {
                let table = if udp { &mut t.udp6 } else { &mut t.tcp6 };
                lookup_table(table, &mut t.buffer, udp, true, IpAddr::V6(v6), port, requested_at)
            }
        }
    }

    fn image_path(pid: u32) -> Option<String> {
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return None;
            }
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len);
            CloseHandle(handle);
            (ok != 0).then(|| String::from_utf16_lossy(&buf[..len as usize]))
        }
    }

    pub fn find(network: &str, source: SocketAddr, requested_at: Instant) -> Option<Process> {
        let pid = pid_for(network, source, requested_at)?;
        if pid == 0 {
            return None;
        }
        if let Some((process, at)) = processes().lock().get(&pid) {
            if at.elapsed() < PROCESS_TTL {
                return process.clone();
            }
        }
        let process = image_path(pid).map(|path| {
            let name = path.rsplit(['\\', '/']).next().unwrap_or(&path).to_string();
            Process { name_lower: name.to_lowercase(), path_lower: path.to_lowercase(), path }
        });
        let mut cache = processes().lock();
        if cache.len() > 2048 {
            cache.clear();
        }
        cache.insert(pid, (process.clone(), Instant::now()));
        process
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    use fnv::FnvHashMap;
    use parking_lot::Mutex;

    use super::Process;

    const SNAPSHOT_MS: u64 = 250;
    const PROCESS_TTL: Duration = Duration::from_secs(60);

    #[derive(Default)]
    struct Table {
        by_addr: FnvHashMap<(IpAddr, u16), u64>,
        taken: Option<Instant>,
    }

    #[derive(Default)]
    struct Tables {
        tcp4: Table,
        tcp6: Table,
        udp4: Table,
        udp6: Table,
        inodes: FnvHashMap<u64, u32>,
        inodes_taken: Option<Instant>,
    }

    fn tables() -> &'static Mutex<Tables> {
        static T: OnceLock<Mutex<Tables>> = OnceLock::new();
        T.get_or_init(Default::default)
    }

    fn processes() -> &'static Mutex<FnvHashMap<u32, (Option<Process>, Instant)>> {
        static P: OnceLock<Mutex<FnvHashMap<u32, (Option<Process>, Instant)>>> = OnceLock::new();
        P.get_or_init(Default::default)
    }

    fn parse_proc_net(path: &str, v6: bool, table: &mut Table) {
        let started = Instant::now();
        table.by_addr.clear();
        if let Ok(text) = fs::read_to_string(path) {
            for line in text.lines().skip(1) {
                let mut cols = line.split_whitespace();
                let _sl = cols.next();
                let Some(local) = cols.next() else { continue };
                let Some((ip_hex, port_hex)) = local.split_once(':') else { continue };
                let Ok(port) = u16::from_str_radix(port_hex, 16) else { continue };
                let ip = if !v6 {
                    let Ok(raw) = u32::from_str_radix(ip_hex, 16) else { continue };
                    IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes()))
                } else {
                    if ip_hex.len() != 32 {
                        continue;
                    }
                    let mut bytes = [0u8; 16];
                    let mut ok = true;
                    for w in 0..4 {
                        match u32::from_str_radix(&ip_hex[w * 8..w * 8 + 8], 16) {
                            Ok(val) => bytes[w * 4..w * 4 + 4].copy_from_slice(&val.to_ne_bytes()),
                            Err(_) => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    if !ok {
                        continue;
                    }
                    IpAddr::V6(Ipv6Addr::from(bytes))
                };
                // 10-я колонка (индекс 9, после 2 уже прочитанных — 7-я по счёту).
                let Some(inode_s) = cols.nth(7) else { continue };
                let Ok(inode) = inode_s.parse::<u64>() else { continue };
                if inode != 0 {
                    table.by_addr.insert((ip, port), inode);
                }
            }
        }
        table.taken = Some(started);
    }

    fn refresh_inodes(inodes: &mut FnvHashMap<u64, u32>) {
        inodes.clear();
        let Ok(entries) = fs::read_dir("/proc") else { return };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
            let Ok(fds) = fs::read_dir(entry.path().join("fd")) else { continue };
            for fd in fds.flatten() {
                let Ok(link) = fs::read_link(fd.path()) else { continue };
                let Some(target) = link.to_str() else { continue };
                if let Some(rest) = target.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')) {
                    if let Ok(inode) = rest.parse::<u64>() {
                        inodes.insert(inode, pid);
                    }
                }
            }
        }
    }

    fn find_inode(table: &Table, ip: IpAddr, port: u16, udp: bool) -> Option<u64> {
        if let Some(&inode) = table.by_addr.get(&(ip, port)) {
            return Some(inode);
        }
        if udp {
            let any = match ip {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            };
            if ip != any {
                if let Some(&inode) = table.by_addr.get(&(any, port)) {
                    return Some(inode);
                }
            }
        }
        None
    }

    fn lookup_table(
        table: &mut Table,
        path: &str,
        udp: bool,
        v6: bool,
        ip: IpAddr,
        port: u16,
        requested_at: Instant,
    ) -> Option<u64> {
        let fresh = table.taken.is_some_and(|at| at.elapsed() < Duration::from_millis(SNAPSHOT_MS));
        if fresh {
            if let Some(inode) = find_inode(table, ip, port, udp) {
                return Some(inode);
            }
            if table.taken.is_some_and(|at| at >= requested_at) {
                return None;
            }
        }
        parse_proc_net(path, v6, table);
        find_inode(table, ip, port, udp)
    }

    fn pid_for(network: &str, source: SocketAddr, requested_at: Instant) -> Option<u32> {
        let mut guard = tables().lock();
        let t = &mut *guard;
        let udp = network == "udp";
        let port = source.port();
        let inode = match source.ip() {
            IpAddr::V4(v4) => {
                let (tbl, path) = if udp {
                    (&mut t.udp4, "/proc/net/udp")
                } else {
                    (&mut t.tcp4, "/proc/net/tcp")
                };
                lookup_table(tbl, path, udp, false, IpAddr::V4(v4), port, requested_at).or_else(|| {
                    let (tbl6, path6) = if udp {
                        (&mut t.udp6, "/proc/net/udp6")
                    } else {
                        (&mut t.tcp6, "/proc/net/tcp6")
                    };
                    lookup_table(tbl6, path6, udp, true, IpAddr::V6(v4.to_ipv6_mapped()), port, requested_at)
                })
            }
            IpAddr::V6(v6) => {
                let (tbl6, path6) = if udp {
                    (&mut t.udp6, "/proc/net/udp6")
                } else {
                    (&mut t.tcp6, "/proc/net/tcp6")
                };
                lookup_table(tbl6, path6, udp, true, IpAddr::V6(v6), port, requested_at)
            }
        }?;

        let fresh = t.inodes_taken.is_some_and(|at| at.elapsed() < Duration::from_millis(SNAPSHOT_MS));
        if fresh {
            if let Some(&pid) = t.inodes.get(&inode) {
                return Some(pid);
            }
            if t.inodes_taken.is_some_and(|at| at >= requested_at) {
                return None;
            }
        }
        let started = Instant::now();
        refresh_inodes(&mut t.inodes);
        t.inodes_taken = Some(started);
        t.inodes.get(&inode).copied()
    }

    pub fn find(network: &str, source: SocketAddr, requested_at: Instant) -> Option<Process> {
        let pid = pid_for(network, source, requested_at)?;
        if pid == 0 {
            return None;
        }
        if let Some((process, at)) = processes().lock().get(&pid) {
            if at.elapsed() < PROCESS_TTL {
                return process.clone();
            }
        }
        let process = fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| {
            let path = p.to_string_lossy().into_owned();
            let name = path.rsplit('/').next().unwrap_or(&path).to_string();
            Process { name_lower: name.to_lowercase(), path_lower: path.to_lowercase(), path }
        });
        let mut cache = processes().lock();
        if cache.len() > 2048 {
            cache.clear();
        }
        cache.insert(pid, (process.clone(), Instant::now()));
        process
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::CStr;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::process::Command;
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    use fnv::FnvHashMap;
    use parking_lot::Mutex;

    use super::{parse_lsof, Process};

    const SNAPSHOT_MS: u64 = 250;
    const PROCESS_TTL: Duration = Duration::from_secs(60);

    #[derive(Default)]
    struct Snapshot {
        tcp: FnvHashMap<(IpAddr, u16), u32>,
        udp: FnvHashMap<(IpAddr, u16), u32>,
        taken: Option<Instant>,
    }

    fn snapshot() -> &'static Mutex<Snapshot> {
        static S: OnceLock<Mutex<Snapshot>> = OnceLock::new();
        S.get_or_init(Default::default)
    }

    fn processes() -> &'static Mutex<FnvHashMap<u32, (Option<Process>, Instant)>> {
        static P: OnceLock<Mutex<FnvHashMap<u32, (Option<Process>, Instant)>>> = OnceLock::new();
        P.get_or_init(Default::default)
    }

    fn refresh(snap: &mut Snapshot) {
        let started = Instant::now();
        snap.tcp.clear();
        snap.udp.clear();
        if let Ok(out) = Command::new("lsof").args(["-n", "-P", "-F", "pPn", "-i"]).output() {
            if let Ok(text) = std::str::from_utf8(&out.stdout) {
                parse_lsof(text, &mut snap.tcp, &mut snap.udp);
            }
        }
        snap.taken = Some(started);
    }

    fn find_in(map: &FnvHashMap<(IpAddr, u16), u32>, ip: IpAddr, port: u16, udp: bool) -> Option<u32> {
        if let Some(&pid) = map.get(&(ip, port)) {
            return Some(pid);
        }
        if udp {
            let any = match ip {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            };
            if ip != any {
                if let Some(&pid) = map.get(&(any, port)) {
                    return Some(pid);
                }
            }
        }
        None
    }

    fn pid_for(network: &str, source: SocketAddr, requested_at: Instant) -> Option<u32> {
        let mut snap = snapshot().lock();
        let udp = network == "udp";
        let fresh = snap.taken.is_some_and(|at| at.elapsed() < Duration::from_millis(SNAPSHOT_MS));
        if fresh {
            let map = if udp { &snap.udp } else { &snap.tcp };
            if let Some(pid) = find_in(map, source.ip(), source.port(), udp) {
                return Some(pid);
            }
            if snap.taken.is_some_and(|at| at >= requested_at) {
                return None;
            }
        }
        refresh(&mut snap);
        let map = if udp { &snap.udp } else { &snap.tcp };
        find_in(map, source.ip(), source.port(), udp)
    }

    fn image_path(pid: u32) -> Option<String> {
        let mut buf = [0u8; 4096];
        let rc = unsafe { libc::proc_pidpath(pid as libc::c_int, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32) };
        if rc <= 0 {
            return None;
        }
        let slice = &buf[..rc as usize];
        CStr::from_bytes_until_nul(slice)
            .ok()
            .map(|c| c.to_string_lossy().into_owned())
            .or_else(|| Some(String::from_utf8_lossy(slice).into_owned()))
    }

    pub fn find(network: &str, source: SocketAddr, requested_at: Instant) -> Option<Process> {
        let pid = pid_for(network, source, requested_at)?;
        if pid == 0 {
            return None;
        }
        if let Some((process, at)) = processes().lock().get(&pid) {
            if at.elapsed() < PROCESS_TTL {
                return process.clone();
            }
        }
        let process = image_path(pid).map(|path| {
            let name = path.rsplit('/').next().unwrap_or(&path).to_string();
            Process { name_lower: name.to_lowercase(), path_lower: path.to_lowercase(), path }
        });
        let mut cache = processes().lock();
        if cache.len() > 2048 {
            cache.clear();
        }
        cache.insert(pid, (process.clone(), Instant::now()));
        process
    }
}

/// Разбор вывода `lsof -n -P -F pPn -i` (macOS).
#[cfg(any(target_os = "macos", test))]
fn parse_lsof(
    text: &str,
    tcp: &mut fnv::FnvHashMap<(std::net::IpAddr, u16), u32>,
    udp: &mut fnv::FnvHashMap<(std::net::IpAddr, u16), u32>,
) {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let mut pid = 0u32;
    let mut is_tcp: Option<bool> = None;
    for line in text.lines() {
        let Some((tag, val)) = line.split_at_checked(1) else { continue };
        match tag {
            "p" => {
                pid = val.parse().unwrap_or(0);
                is_tcp = None;
            }
            "f" => {
                is_tcp = None;
            }
            "P" => {
                is_tcp = match val {
                    "TCP" => Some(true),
                    "UDP" => Some(false),
                    _ => None,
                };
            }
            "n" if pid != 0 => {
                let Some(tcp_flag) = is_tcp else { continue };
                let local = val.split("->").next().unwrap_or(val);
                let map = if tcp_flag { &mut *tcp } else { &mut *udp };
                if let Some(port_s) = local.strip_prefix("*:") {
                    if let Ok(port) = port_s.parse::<u16>() {
                        map.insert((IpAddr::V4(Ipv4Addr::UNSPECIFIED), port), pid);
                        map.insert((IpAddr::V6(Ipv6Addr::UNSPECIFIED), port), pid);
                    }
                } else if let Ok(sa) = local.parse::<SocketAddr>() {
                    map.insert((sa.ip(), sa.port()), pid);
                }
            }
            _ => {}
        }
    }
}

/// Системные вызовы блокируют поток: не на рабочих потоках рантайма.
pub async fn lookup(network: &'static str, source: SocketAddr) -> Option<Process> {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        let requested_at = std::time::Instant::now();
        tokio::task::spawn_blocking(move || imp::find(network, source, requested_at))
            .await
            .ok()
            .flatten()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (network, source);
        None
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::parse_lsof;

    #[test]
    fn parses_macos_lsof_fields() {
        let sample = "\
p421
f12
PTCP
n172.19.0.1:51234->93.184.216.34:443
f13
PUDP
n*:5353
p900
f7
PTCP
n[fdfe:dcba:9876::1]:60000->[2606:4700::1]:443
";
        let mut tcp = fnv::FnvHashMap::default();
        let mut udp = fnv::FnvHashMap::default();
        parse_lsof(sample, &mut tcp, &mut udp);
        assert_eq!(tcp.get(&(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 51234)), Some(&421));
        assert_eq!(udp.get(&(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 5353)), Some(&421));
        assert_eq!(udp.get(&(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 5353)), Some(&421));
        let v6: Ipv6Addr = "fdfe:dcba:9876::1".parse().unwrap();
        assert_eq!(tcp.get(&(IpAddr::V6(v6), 60000)), Some(&900));
    }
}
