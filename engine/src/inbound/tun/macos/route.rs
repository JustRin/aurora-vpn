//! Настройка маршрутов, DNS и отслеживание физического интерфейса на macOS.

use std::ffi::CString;
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::{Command, Stdio};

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

fn scutil_script(script: &str) -> Result<(), String> {
    let mut child = Command::new("scutil")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("scutil: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes()).map_err(|e| format!("scutil stdin: {e}"))?;
    }
    let out = child.wait_with_output().map_err(|e| format!("scutil wait: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("scutil: {}", String::from_utf8_lossy(&out.stderr).trim()))
    }
}

pub struct Addressing {
    pub v4: Option<(Ipv4Addr, Ipv4Addr, u8)>,
    pub v6: Option<(Ipv6Addr, u8)>,
    pub dns_v4: Ipv4Addr,
    pub dns_v6: Option<Ipv6Addr>,
    pub mtu: u32,
    pub auto_route: bool,
    pub strict_route: bool,
    pub exclude: Vec<String>,
}

const SCUTIL_DNS_KEY: &str = "State:/Network/Service/AuroraVPN/DNS";

// Маршрут с нулевым адресом назначения на utun ломает поиск физического
// маршрута у сокетов с IP_BOUND_IF / IPV6_BOUND_IF. Пропускаем нулевые /8.
const AUTO_ROUTES_V4: &[&str] = &[
    "1.0.0.0/8",
    "2.0.0.0/7",
    "4.0.0.0/6",
    "8.0.0.0/5",
    "16.0.0.0/4",
    "32.0.0.0/3",
    "64.0.0.0/2",
    "128.0.0.0/1",
];
const AUTO_ROUTES_V6: &[&str] = &[
    "100::/8", "200::/7", "400::/6", "800::/5", "1000::/4", "2000::/3", "4000::/2", "8000::/1",
];

pub struct Cleanup {
    iface: String,
    tun_routes: Vec<(&'static str, &'static str)>,
    blocked_v6: bool,
    dns_set: bool,
    exclude_v4: Vec<String>,
    exclude_v6: Vec<String>,
}

impl Cleanup {
    fn add_tun_routes(&mut self, family: &'static str, prefixes: &[&'static str]) -> Result<(), String> {
        for &prefix in prefixes {
            run("route", &["-n", "add", family, prefix, "-interface", &self.iface])?;
            self.tun_routes.push((family, prefix));
        }
        Ok(())
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if self.dns_set {
            let _ = scutil_script(&format!("remove {SCUTIL_DNS_KEY}\nquit\n"));
        }
        for &(family, prefix) in self.tun_routes.iter().rev() {
            let _ = run("route", &["-n", "delete", family, prefix, "-interface", &self.iface]);
        }
        if self.blocked_v6 {
            let _ = run("route", &["-n", "delete", "-inet6", "2000::/3", "::1"]);
        }
        for cidr in &self.exclude_v4 {
            let _ = run("route", &["-n", "delete", "-net", cidr]);
        }
        for cidr in &self.exclude_v6 {
            let _ = run("route", &["-n", "delete", "-inet6", cidr]);
        }
    }
}

pub fn configure(
    iface: &str,
    a: &Addressing,
    phys_v4: Option<&(u32, String, String)>,
    phys_v6: Option<&(u32, String, String)>,
) -> Result<Cleanup, String> {
    let mut cleanup = Cleanup {
        iface: iface.to_string(),
        tun_routes: Vec::new(),
        blocked_v6: false,
        dns_set: false,
        exclude_v4: Vec::new(),
        exclude_v6: Vec::new(),
    };

    let mtu = a.mtu.to_string();
    if let Some((tun, peer, bits)) = a.v4 {
        let tun_s = tun.to_string();
        let peer_s = peer.to_string();
        let mask = Ipv4Addr::from(if bits == 0 { 0 } else { !0u32 << (32 - bits.min(32)) }).to_string();
        run("ifconfig", &[iface, "inet", &tun_s, &peer_s, "netmask", &mask, "mtu", &mtu, "up"])?;
    }
    if let Some((tun, bits)) = a.v6 {
        let tun_s = tun.to_string();
        let bits_s = bits.to_string();
        run("ifconfig", &[iface, "inet6", &tun_s, "prefixlen", &bits_s, "mtu", &mtu, "up"])?;
    }

    if a.auto_route {
        if a.v4.is_some() {
            cleanup.add_tun_routes("-net", AUTO_ROUTES_V4)?;
        }
        if a.v6.is_some() {
            cleanup.add_tun_routes("-inet6", AUTO_ROUTES_V6)?;
        } else if a.strict_route {
            let _ = run("route", &["-n", "delete", "-inet6", "2000::/3"]);
            if run("route", &["-n", "add", "-inet6", "2000::/3", "::1", "-reject"]).is_ok() {
                cleanup.blocked_v6 = true;
            }
        }

        for cidr in &a.exclude {
            if is_link_only_cidr(cidr) {
                continue;
            }
            if cidr.contains(':') {
                if let Some((_, dev, gw)) = phys_v6 {
                    let ok = if !gw.is_empty() {
                        run("route", &["-n", "add", "-inet6", cidr, gw]).is_ok()
                    } else {
                        run("route", &["-n", "add", "-inet6", cidr, "-interface", dev]).is_ok()
                    };
                    if ok {
                        cleanup.exclude_v6.push(cidr.clone());
                    }
                }
            } else if let Some((_, dev, gw)) = phys_v4 {
                let ok = if !gw.is_empty() {
                    run("route", &["-n", "add", "-net", cidr, gw]).is_ok()
                } else {
                    run("route", &["-n", "add", "-net", cidr, "-interface", dev]).is_ok()
                };
                if ok {
                    cleanup.exclude_v4.push(cidr.clone());
                }
            }
        }

        // Dynamic Store DNS: не портит системные настройки Wi-Fi при аварийном выходе
        // и перекрывает системный резолвер через `SupplementalMatchDomains: ""`.
        let mut servers = vec![a.dns_v4.to_string()];
        if let Some(v6) = a.dns_v6 {
            servers.push(v6.to_string());
        }
        let script = format!(
            "d.init\n\
             d.add ServerAddresses * {}\n\
             d.add SupplementalMatchDomains * \"\"\n\
             d.add SupplementalMatchOrders # 1\n\
             set {SCUTIL_DNS_KEY}\n\
             quit\n",
            servers.join(" ")
        );
        if scutil_script(&script).is_ok() {
            cleanup.dns_set = true;
        }
    }

    Ok(cleanup)
}

/// `(if_index, iface_name, gateway)` физического маршрута по умолчанию.
pub fn default_if(v6: bool, exclude: &str) -> Option<(u32, String, String)> {
    let args: &[&str] = if v6 { &["-n", "get", "-inet6", "default"] } else { &["-n", "get", "default"] };
    let text = run("route", args).ok()?;
    let mut iface = String::new();
    let mut gw = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("interface:") {
            iface = v.trim().to_string();
        } else if let Some(v) = trimmed.strip_prefix("gateway:") {
            gw = v.trim().to_string();
        }
    }
    if iface.is_empty() || iface == exclude || iface.starts_with("lo") {
        return None;
    }
    let c_name = CString::new(iface.as_str()).ok()?;
    let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if index == 0 {
        return None;
    }
    Some((index, iface, gw))
}

/// Link-local, multicast и broadcast не должны маршрутизироваться через шлюз:
/// ядро само держит их на локальном линке.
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn auto_routes_cover_the_address_space_after_the_reserved_zero_block() {
        fn assert_coverage(routes: &[&str], max: u128) {
            let mut next = Some((max >> 8) + 1);
            for cidr in routes {
                let (address, prefix_len) = cidr.split_once('/').unwrap();
                let first = match address.parse::<IpAddr>().unwrap() {
                    IpAddr::V4(ip) => u128::from(u32::from(ip)),
                    IpAddr::V6(ip) => u128::from(ip),
                };
                assert_eq!(Some(first), next, "{cidr}");
                let host_mask = max >> prefix_len.parse::<u32>().unwrap();
                assert_eq!(first & host_mask, 0, "{cidr}");
                next = (first | host_mask).checked_add(1).filter(|end| *end <= max);
            }
            assert_eq!(next, None);
        }

        assert_coverage(AUTO_ROUTES_V4, u128::from(u32::MAX));
        assert_coverage(AUTO_ROUTES_V6, u128::MAX);
    }
}
