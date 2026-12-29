use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::process::Command;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::Semaphore;

use crate::fanvil::{
    AuthKind, Credentials, DeviceStatus, FirmwareGen, PhoneDevice, build_http_client,
    phone_base_url,
};
use crate::vendors::{PhoneVendor, probe_device};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VendorFilter {
    AllVoip,
    FanvilOnly,
    AllHttp,
}

impl VendorFilter {
    pub fn matches(self, vendor: PhoneVendor) -> bool {
        match self {
            Self::AllVoip => vendor != PhoneVendor::Unknown,
            Self::FanvilOnly => vendor == PhoneVendor::Fanvil,
            Self::AllHttp => true,
        }
    }
}

    // Check Fanvil OUI via unified PhoneVendor table
const MAX_SCAN_HOSTS: usize = 4096;

#[derive(Debug, Clone)]
pub enum ScanEvent {
    Progress { done: usize, total: usize },
    Found(PhoneDevice),
    Finished { scanned: usize, found: usize },
}

pub fn normalize_mac(mac: &str) -> Option<String> {
    let cleaned = mac.trim().replace('-', ":").to_ascii_uppercase();
    let parts: Vec<&str> = cleaned.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    if parts
        .iter()
        .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        Some(parts.join(":"))
    } else {
        None
    }
}

    // OUI lookup lives in PhoneVendor::from_mac

pub fn parse_target_ips(input: &str) -> Result<Vec<Ipv4Addr>, String> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err("Enter an IP, range (e.g. 192.168.1.1-254), or CIDR (e.g. 192.168.1.0/24)".to_string());
    }

    if let Some((ip_str, prefix_str)) = raw.split_once('/') {
        let ip: Ipv4Addr = ip_str
            .trim()
            .parse()
            .map_err(|_| format!("Invalid IPv4 address: {ip_str}"))?;
        let prefix: u32 = prefix_str
            .trim()
            .parse()
            .map_err(|_| format!("Invalid CIDR prefix: {prefix_str}"))?;
        if prefix > 32 {
            return Err("CIDR prefix must be 0..=32".to_string());
        }
        let mask: u32 = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        let ip_u32 = u32::from(ip);
        let net = ip_u32 & mask;
        let bcast = net | !mask;
        let (start, end) = if prefix <= 30 {
            (net + 1, bcast - 1)
        } else {
            (net, bcast)
        };
        let count = (end as u64).saturating_sub(start as u64) + 1;
        if count as usize > MAX_SCAN_HOSTS {
            return Err(format!(
                "Range too large ({count} hosts). Max allowed is {MAX_SCAN_HOSTS} (/20)."
            ));
        }
        return Ok((start..=end).map(Ipv4Addr::from).collect());
    }

    if let Some((start_str, end_str)) = raw.split_once('-') {
        let start_ip: Ipv4Addr = start_str
            .trim()
            .parse()
            .map_err(|_| format!("Invalid start IP: {start_str}"))?;
        let end_trimmed = end_str.trim();
        let end_ip: Ipv4Addr = if let Ok(full) = end_trimmed.parse::<Ipv4Addr>() {
            full
        } else if let Ok(last_octet) = end_trimmed.parse::<u8>() {
            let o = start_ip.octets();
            Ipv4Addr::new(o[0], o[1], o[2], last_octet)
        } else {
            return Err(format!("Invalid range end: {end_str}"));
        };
        let start = u32::from(start_ip);
        let end = u32::from(end_ip);
        if end < start {
            return Err("Range end IP must be >= start IP".to_string());
        }
        let count = (end as u64) - (start as u64) + 1;
        if count as usize > MAX_SCAN_HOSTS {
            return Err(format!(
                "Range too large ({count} hosts). Max allowed is {MAX_SCAN_HOSTS}."
            ));
        }
        return Ok((start..=end).map(Ipv4Addr::from).collect());
    }

    let ip: Ipv4Addr = raw
        .parse()
        .map_err(|_| format!("Invalid IP/CIDR/range: {raw}"))?;
    Ok(vec![ip])
}

fn ip_and_mask_to_cidr(ip: Ipv4Addr, mask: Ipv4Addr) -> String {
    let m = u32::from(mask);
    let prefix = m.count_ones();
    let net = Ipv4Addr::from(u32::from(ip) & m);
    format!("{net}/{prefix}")
}

fn is_usable_lan_ip(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_loopback() || (o[0] == 169 && o[1] == 254) || o[0] == 0)
}

fn adapter_priority(name: &str) -> u8 {
    let low = name.to_ascii_lowercase();
    if low.contains("hyper-v")
        || low.contains("wsl")
        || low.contains("vethernet")
        || low.contains("virtual")
        || low.contains("vmware")
        || low.contains("vbox")
        || low.contains("docker")
    {
        2
    } else if low.contains("wi-fi") || low.contains("wifi") || low.contains("ethernet") || low.contains("lan") {
        0
    } else {
        1
    }
}

pub fn parse_windows_ipconfig(output: &str) -> Vec<String> {
    let mut entries: Vec<(u8, String)> = Vec::new();
    let mut current_adapter = String::new();
    let mut pending_ip: Option<Ipv4Addr> = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if !line.starts_with(' ') && !line.starts_with('\t') && trimmed.ends_with(':') {
            current_adapter = trimmed.trim_end_matches(':').to_string();
            pending_ip = None;
            continue;
        }
        let low = trimmed.to_ascii_lowercase();
        if low.starts_with("ipv4 address") || low.starts_with("ip address") {
            if let Some((_, val)) = trimmed.split_once(':') {
                let clean = val.split('(').next().unwrap_or("").trim();
                pending_ip = clean.parse::<Ipv4Addr>().ok();
            }
        } else if low.starts_with("subnet mask") {
            if let (Some(ip), Some((_, val))) = (pending_ip.take(), trimmed.split_once(':')) {
                if let Ok(mask) = val.trim().parse::<Ipv4Addr>()
                    && is_usable_lan_ip(ip)
                {
                    let cidr = ip_and_mask_to_cidr(ip, mask);
                    entries.push((adapter_priority(&current_adapter), cidr));
                }
            }
        }
    }

    entries.sort_by_key(|(p, _)| *p);
    let mut out = Vec::new();
    for (_, cidr) in entries {
        if !out.contains(&cidr) {
            out.push(cidr);
        }
    }
    out
}

pub fn parse_unix_ip_addr(output: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if let Some(pos) = parts.iter().position(|&p| p == "inet")
            && let Some(cidr_str) = parts.get(pos + 1)
            && let Some((ip_s, pref_s)) = cidr_str.split_once('/')
            && let (Ok(ip), Ok(prefix)) = (ip_s.parse::<Ipv4Addr>(), pref_s.parse::<u32>())
            && is_usable_lan_ip(ip)
            && prefix <= 32
        {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            let net = Ipv4Addr::from(u32::from(ip) & mask);
            let cidr = format!("{net}/{prefix}");
            if !out.contains(&cidr) {
                out.push(cidr);
            }
        }
    }
    out
}

pub fn detect_local_subnets() -> Vec<String> {
    let detected = if cfg!(windows) {
        let mut cmd = Command::new("ipconfig");
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd.output()
            .ok()
            .map(|o| parse_windows_ipconfig(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default()
    } else {
        Command::new("ip")
            .args(["-o", "-4", "addr"])
            .output()
            .ok()
            .map(|o| parse_unix_ip_addr(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default()
    };

    if detected.is_empty() {
        vec!["192.168.1.0/24".to_string()]
    } else {
        detected
    }
}

pub fn parse_arp_output(output: &str) -> HashMap<Ipv4Addr, String> {
    let mut map = HashMap::new();
    for line in output.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }
        // Windows format: 192.168.1.50   0c-38-3e-11-22-33   dynamic
        if let Ok(ip) = tokens[0].parse::<Ipv4Addr>()
            && let Some(mac_tok) = tokens.get(1)
            && let Some(mac) = normalize_mac(mac_tok)
        {
            map.insert(ip, mac);
            continue;
        }
        // Unix format: ? (192.168.1.50) at 0c:38:3e:11:22:33 [ether] on eth0
        if let Some(open) = line.find('(')
            && let Some(close) = line[open + 1..].find(')')
            && let Ok(ip) = line[open + 1..open + 1 + close].parse::<Ipv4Addr>()
        {
            for tok in &tokens {
                if let Some(mac) = normalize_mac(tok) {
                    map.insert(ip, mac);
                    break;
                }
            }
        }
    }
    map
}

pub fn read_arp_table() -> HashMap<Ipv4Addr, String> {
    let mut cmd = Command::new("arp");
    cmd.arg("-a");
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.output()
        .ok()
        .map(|o| parse_arp_output(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default()
}

pub fn is_fanvil_http_fingerprint(server_hdr: &str, www_auth: &str, body: &str) -> bool {
    let combined = format!(
        "{}\n{}\n{}",
        server_hdr.to_ascii_lowercase(),
        www_auth.to_ascii_lowercase(),
        body.to_ascii_lowercase()
    );
    const MARKERS: &[&str] = &[
        "fanvil",
        "currentstat.htm",
        "cgi-bin/webconfig",
        "configmanapp",
        "xmlservice",
        "ftp_autoserver_r",
        "fanvilconfiguration",
    ];
    MARKERS.iter().any(|m| combined.contains(m))
}

async fn check_tcp(ip: Ipv4Addr, port: u16, timeout_ms: u64) -> bool {
    let addr = SocketAddrV4::new(ip, port);
    matches!(
        tokio::time::timeout(Duration::from_millis(timeout_ms), TcpStream::connect(addr)).await,
        Ok(Ok(_))
    )
}

pub async fn scan_network<F>(
    ips: Vec<Ipv4Addr>,
    filter: VendorFilter,
    auto_probe_creds: Option<Credentials>,
    cancel: Arc<AtomicBool>,
    on_event: F,
) where
    F: Fn(ScanEvent) + Send + Sync + 'static,
{
    let total = ips.len();
    let done = Arc::new(AtomicUsize::new(0));
    let sem = Arc::new(Semaphore::new(64));
    let on_event = Arc::new(on_event);

    let mut handles = Vec::with_capacity(total);
    let hits = Arc::new(tokio::sync::Mutex::new(Vec::<(Ipv4Addr, u16, bool)>::new()));

    for ip in ips {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let sem = sem.clone();
        let cancel = cancel.clone();
        let done = done.clone();
        let on_event = on_event.clone();
        let hits = hits.clone();
        handles.push(tokio::spawn(async move {
            let Ok(_permit) = sem.acquire().await else {
                return;
            };
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            if check_tcp(ip, 80, 600).await {
                hits.lock().await.push((ip, 80, false));
            } else if check_tcp(ip, 443, 600).await {
                hits.lock().await.push((ip, 443, true));
            }
            let cur = done.fetch_add(1, Ordering::Relaxed) + 1;
            on_event(ScanEvent::Progress { done: cur, total });
        }));
    }

    for h in handles {
        let _ = h.await;
    }

    let arp = read_arp_table();
    let open_hosts = hits.lock().await.clone();
    let client = build_http_client(3).ok();
    let mut found_count = 0usize;

    for (ip, port, https) in open_hosts {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let mac = arp.get(&ip).cloned();
        let mac_vendor = mac.as_deref().and_then(PhoneVendor::from_mac);

        let mut http_vendor = PhoneVendor::Unknown;
        let mut model = None;
        let mut auth_kind = AuthKind::Unknown;

        if let Some(ref c) = client {
            let url = format!("{}/", phone_base_url(&ip.to_string(), port, https));
            if let Ok(resp) = c.get(&url).send().await {
                let status = resp.status();
                let server = resp
                    .headers()
                    .get("server")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let www = resp
                    .headers()
                    .get(reqwest::header::WWW_AUTHENTICATE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let body = resp.text().await.unwrap_or_default();
                let (fv, m) = PhoneVendor::from_http_fingerprint(&server, &www, &body);
                http_vendor = fv;
                model = m;
                auth_kind = if status == reqwest::StatusCode::UNAUTHORIZED {
                    let low = www.to_ascii_lowercase();
                    if low.starts_with("digest") {
                        AuthKind::Digest
                    } else if low.starts_with("basic") {
                        AuthKind::Basic
                    } else {
                        AuthKind::Unknown
                    }
                } else if crate::fanvil::extract_legacy_nonce(&body).is_some() {
                    AuthKind::LegacyNonceForm
                } else {
                    AuthKind::None
                };
            }
        }

        let vendor_kind = mac_vendor
            .filter(|v| *v != PhoneVendor::Unknown)
            .unwrap_or(http_vendor);

        if !filter.matches(vendor_kind) {
            continue;
        }

        let is_fanvil = vendor_kind == PhoneVendor::Fanvil;
        let is_voip = vendor_kind != PhoneVendor::Unknown;

        let mut dev = PhoneDevice {
            ip: ip.to_string(),
            port,
            https,
            mac,
            vendor_kind,
            is_fanvil,
            vendor: vendor_kind.short_tag().to_string(),
            model,
            firmware: None,
            auth_kind,
            firmware_gen: FirmwareGen::Unknown,
            login_ok: None,
            current_provision_url: None,
            selected: is_voip,
            status: DeviceStatus::Discovered,
            last_message: if is_voip {
                format!("{} device detected", vendor_kind.label())
            } else {
                "HTTP host".to_string()
            },
        };

        if let Some(ref creds) = auto_probe_creds
            && is_voip
        {
            if let Ok(pr) = probe_device(vendor_kind, &dev.ip, dev.port, dev.https, creds).await {
                dev.vendor_kind = if pr.vendor_kind != PhoneVendor::Unknown {
                    pr.vendor_kind
                } else {
                    dev.vendor_kind
                };
                dev.vendor = dev.vendor_kind.short_tag().to_string();
                dev.is_fanvil = dev.vendor_kind == PhoneVendor::Fanvil;
                dev.auth_kind = pr.auth_kind;
                dev.firmware_gen = pr.firmware_gen;
                dev.login_ok = Some(pr.login_ok);
                dev.model = dev.model.or(pr.model);
                dev.firmware = dev.firmware.or(pr.firmware);
                dev.mac = dev.mac.or(pr.mac);
                dev.current_provision_url = pr.current_provision_url;
                dev.status = if pr.login_ok {
                    DeviceStatus::Ready
                } else {
                    DeviceStatus::AuthFailed
                };
                dev.last_message = pr.message;
            }
        }

        found_count += 1;
        on_event(ScanEvent::Found(dev));
    }

    on_event(ScanEvent::Finished {
        scanned: done.load(Ordering::Relaxed),
        found: found_count,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_target_ips_variants() {
        let single = parse_target_ips("192.168.1.42").unwrap();
        assert_eq!(single, vec![Ipv4Addr::new(192, 168, 1, 42)]);

        let cidr = parse_target_ips("192.168.1.0/30").unwrap();
        assert_eq!(
            cidr,
            vec![
                Ipv4Addr::new(192, 168, 1, 1),
                Ipv4Addr::new(192, 168, 1, 2)
            ]
        );

        let short_range = parse_target_ips("192.168.1.10-12").unwrap();
        assert_eq!(short_range.len(), 3);

        let full_range = parse_target_ips("10.0.0.1-10.0.0.3").unwrap();
        assert_eq!(full_range.len(), 3);

        assert!(parse_target_ips("10.0.0.0/8").is_err());
        assert!(parse_target_ips("not-an-ip").is_err());
    }

    #[test]
    fn test_arp_parsing_and_fanvil_oui() {
        let win_arp = "\
Interface: 192.168.1.10 --- 0x4
  Internet Address      Physical Address      Type
  192.168.1.101         0c-38-3e-4a-12-01     dynamic
  192.168.1.102         00-a8-59-aa-bb-cc     dynamic
  192.168.1.103         aa-bb-cc-dd-ee-ff     dynamic
";
        let m1 = parse_arp_output(win_arp);
        assert_eq!(
            m1.get(&Ipv4Addr::new(192, 168, 1, 101)).map(String::as_str),
            Some("0C:38:3E:4A:12:01")
        );
        assert_eq!(
            PhoneVendor::from_mac("0c-38-3e-4a-12-01"),
            Some(PhoneVendor::Fanvil)
        );
        assert_eq!(
            PhoneVendor::from_mac("00:A8:59:aa:bb:cc"),
            Some(PhoneVendor::Fanvil)
        );
        assert_eq!(PhoneVendor::from_mac("AA:BB:CC:DD:EE:FF"), None);

        let unix_arp = "? (192.168.1.105) at 0c:38:3e:11:22:33 [ether] on eth0\n";
        let m2 = parse_arp_output(unix_arp);
        assert_eq!(
            m2.get(&Ipv4Addr::new(192, 168, 1, 105)).map(String::as_str),
            Some("0C:38:3E:11:22:33")
        );
    }

    #[test]
    fn test_parse_windows_ipconfig_priority() {
        let sample = "\
Ethernet adapter vEthernet (WSL):
   IPv4 Address. . . . . . . . . . . : 172.31.224.1
   Subnet Mask . . . . . . . . . . . : 255.255.240.0

Wireless LAN adapter Wi-Fi:
   IPv4 Address. . . . . . . . . . . : 192.168.2.141
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
";
        let cidrs = parse_windows_ipconfig(sample);
        assert_eq!(cidrs[0], "192.168.2.0/24");
        assert_eq!(cidrs[1], "172.31.224.0/20");
    }
}
