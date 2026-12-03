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

pub struct Cleanup {
    iface: String,
    routed_v4: bool,
    routed_v6: bool,
    blocked_v6: bool,
    dns_set: bool,
    exclude_v4: Vec<String>,
    exclude_v6: Vec<String>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if self.dns_set {
            let _ = scutil_script(&format!("remove {SCUTIL_DNS_KEY}\nquit\n"));
        }
        if self.routed_v4 {
            let _ = run("route", &["-n", "delete", "-net", "0.0.0.0/1", "-interface", &self.iface]);
            let _ = run("route", &["-n", "delete", "-net", "128.0.0.0/1", "-interface", &self.iface]);
        }
        if self.routed_v6 {
            let _ = run("route", &["-n", "delete", "-inet6", "::/1", "-interface", &self.iface]);
            let _ = run("route", &["-n", "delete", "-inet6", "8000::/1", "-interface", &self.iface]);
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
        routed_v4: false,
        routed_v6: false,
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
            let _ = run("route", &["-n", "delete", "-net", "0.0.0.0/1"]);
            let _ = run("route", &["-n", "delete", "-net", "128.0.0.0/1"]);
            run("route", &["-n", "add", "-net", "0.0.0.0/1", "-interface", iface])?;
            run("route", &["-n", "add", "-net", "128.0.0.0/1", "-interface", iface])?;
            cleanup.routed_v4 = true;
        }
        if a.v6.is_some() {
            let _ = run("route", &["-n", "delete", "-inet6", "::/1"]);
            let _ = run("route", &["-n", "delete", "-inet6", "8000::/1"]);
            run("route", &["-n", "add", "-inet6", "::/1", "-interface", iface])?;
            run("route", &["-n", "add", "-inet6", "8000::/1", "-interface", iface])?;
            cleanup.routed_v6 = true;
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
