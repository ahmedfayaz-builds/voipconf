use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use crate::fanvil::{Credentials, ProvisionConfig, ProvisionProtocol, ProvisionStrategy};
use crate::network::{
    ScanEvent, VendorFilter, detect_local_subnets, parse_target_ips, scan_network,
};
use crate::vendors::{
    PhoneVendor, apply_device_provision, generate_vendor_cli_commands, probe_device,
};

pub fn run(args: &[String]) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("help");
    let rest = if args.is_empty() { &[] } else { &args[1..] };

    match sub {
        "help" | "-h" | "--help" => {
            print_help();
            0
        }
        "scan" => cmd_scan(rest),
        "probe" => cmd_probe(rest),
        "provision" => cmd_provision(rest),
        "curl" => cmd_curl(rest),
        _ => {
            eprintln!("Unknown command: {sub}");
            print_help();
            1
        }
    }
}

fn print_help() {
    println!(
        "\
voipconf — Multi-Vendor VoIP LAN Scanner & 3CX Auto-Provisioner

USAGE:
  voipconf                     Launch native Rune GUI
  voipconf scan [OPTIONS]      Scan LAN for VoIP phones (Fanvil, Grandstream, Snom, Poly, Yealink)
  voipconf probe <IP> [OPTS]   Test login and fingerprint a phone
  voipconf provision <TARGET> --server <3CX_IP_OR_URL> [OPTS]
                               Set auto-provisioning server on IP or CIDR
  voipconf curl <IP> --server <3CX_IP_OR_URL> [OPTS]
                               Print equivalent CLI / curl commands (or Yealink .cfg)

COMMON OPTIONS:
  --cidr <CIDR|RANGE|IP>       Target subnet (default: auto-detected LAN)
  --vendor <auto|fanvil|grandstream|snom|poly|yealink>
                               Vendor driver (default: auto / fanvil)
  --user <USERNAME>            Phone web login (default: admin; Polycom for Poly)
  --pass <PASSWORD>            Phone web password (default: admin; 456 for Poly)
  --port <PORT>                HTTP/HTTPS port (default: 80, or 443 with --https)
  --https                      Connect to phone over HTTPS
  --server <IP|URL>            3CX PBX IP or full provisioning URL
  --proto <http|https|tftp|ftp> Provisioning protocol (default: http)
  --file <NAME>                Optional config filename (e.g. $mac.cfg)
  --strategy <auto|webconfig|xml|legacy>
                               Fanvil provisioning strategy
  --pnp                        Enable SIP PnP (224.0.1.75:5060)
  --reboot                     Reboot phone after applying
  --no-probe                   Skip login probe during scan
  --fanvil-only                Scan only Fanvil phones
  --all                        Include non-VoIP HTTP hosts during scan
  --json                       Output JSON"
    );
}

fn flag_val(args: &[String], name: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            return args.get(i + 1).cloned();
        }
        i += 1;
    }
    None
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn parse_vendor(args: &[String]) -> Result<PhoneVendor, String> {
    match flag_val(args, "--vendor") {
        None => Ok(PhoneVendor::Fanvil),
        Some(v) if v.eq_ignore_ascii_case("auto") => Ok(PhoneVendor::Unknown),
        Some(v) => PhoneVendor::from_str_loose(&v)
            .ok_or_else(|| format!("Invalid --vendor: {v} (expected fanvil|grandstream|snom|poly|yealink|auto)")),
    }
}

fn parse_creds(args: &[String], vendor: PhoneVendor) -> Credentials {
    let (du, dp) = vendor.default_credentials();
    Credentials {
        username: flag_val(args, "--user").unwrap_or_else(|| du.to_string()),
        password: flag_val(args, "--pass").unwrap_or_else(|| dp.to_string()),
    }
}

fn parse_prov_cfg(args: &[String]) -> Result<ProvisionConfig, String> {
    let server_input = flag_val(args, "--server")
        .ok_or_else(|| "--server <3CX_IP_OR_URL> is required".to_string())?;
    let protocol = match flag_val(args, "--proto") {
        Some(p) => ProvisionProtocol::from_str_loose(&p)
            .ok_or_else(|| format!("Invalid --proto: {p}"))?,
        None => ProvisionProtocol::Http,
    };
    let strategy = match flag_val(args, "--strategy") {
        Some(s) => ProvisionStrategy::from_str_loose(&s)
            .ok_or_else(|| format!("Invalid --strategy: {s}"))?,
        None => ProvisionStrategy::Auto,
    };
    Ok(ProvisionConfig {
        server_input,
        protocol,
        config_file: flag_val(args, "--file").unwrap_or_default(),
        enable_pnp: has_flag(args, "--pnp"),
        reboot_after: has_flag(args, "--reboot"),
        strategy,
        ..Default::default()
    })
}

fn build_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
}

fn cmd_scan(args: &[String]) -> i32 {
    let cidr = flag_val(args, "--cidr").unwrap_or_else(|| detect_local_subnets()[0].clone());
    let ips = match parse_target_ips(&cidr) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Error: {e}");
            return 1;
        }
    };
    let json = has_flag(args, "--json");
    let filter = if has_flag(args, "--all") {
        VendorFilter::AllHttp
    } else if has_flag(args, "--fanvil-only") {
        VendorFilter::FanvilOnly
    } else {
        VendorFilter::AllVoip
    };
    let creds = if has_flag(args, "--no-probe") {
        None
    } else {
        Some(parse_creds(args, PhoneVendor::Fanvil))
    };

    if !json {
        println!("Scanning {cidr} ({} hosts)...", ips.len());
    }

    let found = Arc::new(std::sync::Mutex::new(Vec::new()));
    let found_cb = found.clone();
    let cancel = Arc::new(AtomicBool::new(false));
    let rt = build_rt();

    rt.block_on(scan_network(ips, filter, creds, cancel, move |ev| {
        if let ScanEvent::Found(dev) = ev {
            found_cb.lock().unwrap().push(dev);
        }
    }));

    let list = found.lock().unwrap();
    if json {
        println!("{}", serde_json::to_string_pretty(&*list).unwrap_or_default());
    } else if list.is_empty() {
        println!("No matching devices found.");
    } else {
        println!(
            "{:<12} {:<16} {:<18} {:<12} {:<12} {:<12} {}",
            "VENDOR", "IP", "MAC", "MODEL", "AUTH", "STATUS", "MESSAGE"
        );
        for d in list.iter() {
            println!(
                "{:<12} {:<16} {:<18} {:<12} {:<12} {:<12} {}",
                d.vendor_kind.short_tag(),
                d.ip,
                d.mac.as_deref().unwrap_or("-"),
                d.model.as_deref().unwrap_or("-"),
                d.auth_kind.label(),
                d.status.label(),
                d.last_message
            );
        }
    }
    0
}

fn cmd_probe(args: &[String]) -> i32 {
    let Some(ip) = args.first().filter(|a| !a.starts_with('-')) else {
        eprintln!("Usage: voipconf probe <IP> [--vendor fanvil|grandstream|snom|poly|yealink] [--port <PORT>] [--https] [--user u] [--pass p] [--json]");
        return 1;
    };
    let vendor = match parse_vendor(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Error: {e}");
            return 1;
        }
    };
    let https = has_flag(args, "--https");
    let port: u16 = flag_val(args, "--port")
        .and_then(|s| s.parse().ok())
        .unwrap_or(if https { 443 } else { 80 });
    let creds = parse_creds(args, vendor);
    let json = has_flag(args, "--json");

    let rt = build_rt();
    match rt.block_on(probe_device(vendor, ip, port, https, &creds)) {
        Ok(res) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            } else {
                println!("Target:   {}:{port} ({})", res.ip, if https { "HTTPS" } else { "HTTP" });
                println!("Vendor:   {}", res.vendor_kind.label());
                println!("Auth:     {} (login_ok={})", res.auth_kind.label(), res.login_ok);
                println!("Driver:   {}", res.firmware_gen.label());
                println!("Model:    {}", res.model.as_deref().unwrap_or("-"));
                println!("Firmware: {}", res.firmware.as_deref().unwrap_or("-"));
                println!("MAC:      {}", res.mac.as_deref().unwrap_or("-"));
                println!("Prov URL: {}", res.current_provision_url.as_deref().unwrap_or("-"));
                println!("Detail:   {}", res.message);
            }
            if res.login_ok { 0 } else { 2 }
        }
        Err(e) => {
            eprintln!("Probe error: {e}");
            1
        }
    }
}

fn cmd_provision(args: &[String]) -> i32 {
    let Some(target) = args.first().filter(|a| !a.starts_with('-')) else {
        eprintln!("Usage: voipconf provision <IP_OR_CIDR> --server <3CX_IP_OR_URL> [--vendor ...] [OPTIONS]");
        return 1;
    };
    let vendor = match parse_vendor(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Error: {e}");
            return 1;
        }
    };
    let cfg = match parse_prov_cfg(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: {e}");
            return 1;
        }
    };
    let ips = match parse_target_ips(target) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Error: {e}");
            return 1;
        }
    };
    let https = has_flag(args, "--https");
    let port: u16 = flag_val(args, "--port")
        .and_then(|s| s.parse().ok())
        .unwrap_or(if https { 443 } else { 80 });
    let creds = parse_creds(args, vendor);
    let json = has_flag(args, "--json");

    let rt = build_rt();
    let mut results = Vec::new();
    let mut any_fail = false;

    for ip in ips {
        let ip_s = ip.to_string();
        match rt.block_on(apply_device_provision(vendor, &ip_s, port, https, &creds, &cfg)) {
            Ok(out) => {
                if !out.ok {
                    any_fail = true;
                }
                if !json {
                    println!(
                        "{ip_s}: [{}] {} - {}",
                        if out.ok { "OK" } else { "FAIL" },
                        out.strategy_used,
                        out.message
                    );
                }
                results.push(serde_json::json!({
                    "ip": ip_s,
                    "vendor": vendor.short_tag(),
                    "ok": out.ok,
                    "strategy": out.strategy_used,
                    "http_status": out.http_status,
                    "message": out.message
                }));
            }
            Err(e) => {
                any_fail = true;
                if !json {
                    println!("{ip_s}: [ERROR] {e}");
                }
                results.push(serde_json::json!({
                    "ip": ip_s,
                    "vendor": vendor.short_tag(),
                    "ok": false,
                    "message": e
                }));
            }
        }
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&results).unwrap_or_default());
    }
    if any_fail { 2 } else { 0 }
}

fn cmd_curl(args: &[String]) -> i32 {
    let Some(ip) = args.first().filter(|a| !a.starts_with('-')) else {
        eprintln!("Usage: voipconf curl <IP> --server <3CX_IP_OR_URL> [--vendor fanvil|grandstream|snom|poly|yealink] [OPTIONS]");
        return 1;
    };
    let vendor = match parse_vendor(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Error: {e}");
            return 1;
        }
    };
    let cfg = match parse_prov_cfg(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: {e}");
            return 1;
        }
    };
    let creds = parse_creds(args, vendor);
    println!("{}", generate_vendor_cli_commands(vendor, ip, &creds, &cfg));
    0
}
