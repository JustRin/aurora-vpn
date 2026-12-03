//! Настройка маршрутов, DNS и отслеживание физического интерфейса на Linux.
//!
//! Маршруты `0.0.0.0/1` и `128.0.0.0/1` привязаны к нашему устройству `aura*`:
//! если процесс упадёт даже по `SIGKILL`, ядро само снесёт интерфейс вместе со
//! всеми его маршрутами и не сломает пользователю сеть.

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::Command;

fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if out.status.success() {
        return Ok(stdout);
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let msg = if stderr.is_empty() { stdout } else { stderr };
    Err(format!("{program} {}: {msg}", args.join(" ")))
}

pub struct Addressing {
    pub v4: Option<(Ipv4Addr, u8)>,
    pub v6: Option<(Ipv6Addr, u8)>,
    pub dns_v4: Ipv4Addr,
    pub dns_v6: Option<Ipv6Addr>,
    pub mtu: u32,
    pub auto_route: bool,
    pub strict_route: bool,
    pub exclude: Vec<String>,
}

/// Уборка при остановке движка: возвращаем DNS и убираем временный blackhole IPv6.
pub struct Cleanup {
    iface: String,
    used_resolvectl: bool,
    saved_resolv_conf: Option<Vec<u8>>,
    blocked_v6: bool,
    exclude_v4: Vec<String>,
    exclude_v6: Vec<String>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if self.used_resolvectl {
            let _ = run("resolvectl", &["revert", &self.iface]);
        } else if let Some(ref original) = self.saved_resolv_conf {
            let _ = fs::write("/etc/resolv.conf", original);
        }
        if self.blocked_v6 {
            let _ = run("ip", &["-6", "route", "del", "blackhole", "2000::/3"]);
        }
        for cidr in &self.exclude_v4 {
            let _ = run("ip", &["route", "del", cidr]);
        }
        for cidr in &self.exclude_v6 {
            let _ = run("ip", &["-6", "route", "del", cidr]);
        }
    }
}

pub fn configure(
    iface: &str,
    a: &Addressing,
    phys_v4: Option<&(String, u32)>,
    phys_v6: Option<&(String, String)>,
) -> Result<Cleanup, String> {
    let mut cleanup = Cleanup {
        iface: iface.to_string(),
        used_resolvectl: false,
        saved_resolv_conf: None,
        blocked_v6: false,
        exclude_v4: Vec::new(),
        exclude_v6: Vec::new(),
    };

    if let Some((ip, bits)) = a.v4 {
        let addr = format!("{ip}/{bits}");
        run("ip", &["addr", "replace", &addr, "dev", iface])?;
    }
    if let Some((ip, bits)) = a.v6 {
        let addr = format!("{ip}/{bits}");
        run("ip", &["-6", "addr", "replace", &addr, "dev", iface])?;
    }
    let mtu = a.mtu.to_string();
    run("ip", &["link", "set", "dev", iface, "mtu", &mtu, "up"])?;

    // На самом TUN отключаем rp_filter: ответы локального слушателя приходят
    // обратно через тот же интерфейс.
    let _ = fs::write(format!("/proc/sys/net/ipv4/conf/{iface}/rp_filter"), "0\n");

    if a.auto_route {
        if a.v4.is_some() {
            for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
                run("ip", &["route", "replace", prefix, "dev", iface])?;
            }
        }
        if a.v6.is_some() {
            for prefix in ["::/1", "8000::/1"] {
                run("ip", &["-6", "route", "replace", prefix, "dev", iface])?;
            }
        } else if a.strict_route {
            // Без IPv6 в туннеле закрываем публичный IPv6, как на Windows/sing-box.
            if run("ip", &["-6", "route", "replace", "blackhole", "2000::/3"]).is_ok() {
                cleanup.blocked_v6 = true;
            }
        }

        // Явные исключения маршрутов (например, LAN-подсети):
        // локальные connected-подсети и так специфичнее /1, а link-local/multicast
        // через шлюз не направляем.
        for cidr in &a.exclude {
            if is_link_only_cidr(cidr) {
                continue;
            }
            if cidr.contains(':') {
                if let Some((dev, gw)) = phys_v6 {
                    let ok = if !gw.is_empty() && gw != "::" {
                        run("ip", &["-6", "route", "add", cidr, "via", gw, "dev", dev]).is_ok()
                    } else {
                        run("ip", &["-6", "route", "add", cidr, "dev", dev]).is_ok()
                    };
                    if ok {
                        cleanup.exclude_v6.push(cidr.clone());
                    }
                }
            } else if let Some((dev, gw_raw)) = phys_v4 {
                let gw = Ipv4Addr::from(gw_raw.to_ne_bytes());
                let ok = if !gw.is_unspecified() {
                    let gw_s = gw.to_string();
                    run("ip", &["route", "add", cidr, "via", &gw_s, "dev", dev]).is_ok()
                } else {
                    run("ip", &["route", "add", cidr, "dev", dev]).is_ok()
                };
                if ok {
                    cleanup.exclude_v4.push(cidr.clone());
                }
            }
        }

        // DNS: сначала systemd-resolved (`resolvectl`), иначе резервная копия `/etc/resolv.conf`.
        let dns_v4 = a.dns_v4.to_string();
        let mut dns_args: Vec<&str> = vec!["dns", iface, &dns_v4];
        let dns_v6_s = a.dns_v6.map(|ip| ip.to_string());
        if let Some(ref v6) = dns_v6_s {
            dns_args.push(v6);
        }
        if run("resolvectl", &dns_args).is_ok()
            && run("resolvectl", &["domain", iface, "~."]).is_ok()
            && run("resolvectl", &["default-route", iface, "yes"]).is_ok()
        {
            cleanup.used_resolvectl = true;
        } else if let Ok(orig) = fs::read("/etc/resolv.conf") {
            let mut content = format!("# Aurora VPN\nnameserver {dns_v4}\n");
            if let Some(ref v6) = dns_v6_s {
                content.push_str(&format!("nameserver {v6}\n"));
            }
            if fs::write("/etc/resolv.conf", content).is_ok() {
                cleanup.saved_resolv_conf = Some(orig);
            }
        }
    }

    Ok(cleanup)
}

/// Лучший физический маршрут IPv4 по умолчанию из `/proc/net/route`:
/// `(имя интерфейса, raw u32 шлюза)`. Без запуска внешних процессов.
pub fn default_v4(exclude: &str) -> Option<(String, u32)> {
    let text = fs::read_to_string("/proc/net/route").ok()?;
    let mut best: Option<(String, u32, u32)> = None;
    for line in text.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let iface = cols.next()?;
        let dest = cols.next()?;
        let gw = cols.next()?;
        let flags = u32::from_str_radix(cols.next()?, 16).ok()?;
        let _refcnt = cols.next()?;
        let _use = cols.next()?;
        let metric = cols.next()?.parse::<u32>().ok()?;
        let mask = cols.next()?;
        if iface == exclude || iface == "lo" || dest != "00000000" || mask != "00000000" || (flags & 0x1) == 0 {
            continue;
        }
        let gw_raw = u32::from_str_radix(gw, 16).unwrap_or(0);
        if best.as_ref().is_none_or(|(_, _, m)| metric < *m) {
            best = Some((iface.to_string(), gw_raw, metric));
        }
    }
    best.map(|(iface, gw, _)| (iface, gw))
}

/// Лучший физический маршрут IPv6 по умолчанию из `/proc/net/ipv6_route`.
pub fn default_v6(exclude: &str) -> Option<(String, String)> {
    let text = fs::read_to_string("/proc/net/ipv6_route").ok()?;
    let mut best: Option<(String, String, u32)> = None;
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let (dest, prefix, next_hop, metric_hex, flags_hex, iface) =
            (cols[0], cols[1], cols[4], cols[5], cols[8], cols[9]);
        if iface == exclude || iface == "lo" || dest != "00000000000000000000000000000000" || prefix != "00" {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(flags_hex, 16) else { continue };
        if (flags & 0x1) == 0 {
            continue;
        }
        let metric = u32::from_str_radix(metric_hex, 16).unwrap_or(u32::MAX);
        if best.as_ref().is_none_or(|(_, _, m)| metric < *m) {
            let gw = parse_hex_v6(next_hop).map(|ip| ip.to_string()).unwrap_or_default();
            best = Some((iface.to_string(), gw, metric));
        }
    }
    best.map(|(iface, gw, _)| (iface, gw))
}

fn parse_hex_v6(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for i in 0..16 {
        bytes[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(Ipv6Addr::from(bytes))
}

fn is_link_only_cidr(cidr: &str) -> bool {
    let base = cidr.split('/').next().unwrap_or(cidr);
    if let Ok(v4) = base.parse::<Ipv4Addr>() {
        return v4.is_link_local() || v4.is_multicast() || v4.is_broadcast();
    }
    if let Ok(v6) = base.parse::<Ipv6Addr>() {
        return v6.is_multicast() || (v6.segments()[0] & 0xffc0) == 0xfe80;
    }
    false
}
