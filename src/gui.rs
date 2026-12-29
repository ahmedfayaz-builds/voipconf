use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};

use rune::tok::type_;
use rune::{
    AppSpec, Color, Cursor, Cx, El, ScrollSpec, TextEdit, Tx, Waker, col, el, icon, oklch, row,
    text,
};
use rune_kit::{
    Button, ButtonVariant, Checkbox, ControlSize, Kit, Progress, ScrollBar, TextInput,
};

use crate::fanvil::{
    AuthKind, Credentials, DeviceStatus, FirmwareGen, PhoneDevice, ProbeResult, ProvisionConfig,
    ProvisionOutcome, ProvisionProtocol, ProvisionStrategy,
};
use crate::icons;
use crate::network::{
    ScanEvent, VendorFilter, detect_local_subnets, parse_target_ips, scan_network,
};
use crate::vendors::{
    PhoneVendor, apply_device_provision, generate_vendor_cli_commands, probe_device,
};

static TOKIO_RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

fn rt() -> &'static tokio::runtime::Runtime {
    TOKIO_RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Failed to start Tokio runtime")
    })
}

enum BgEvent {
    ScanProgress { done: usize, total: usize },
    PhoneFound(PhoneDevice),
    ScanFinished { scanned: usize, found: usize },
    ProbeDone { ip: String, res: Result<ProbeResult, String> },
    ProvisionDone { ip: String, res: Result<ProvisionOutcome, String> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BottomTab {
    Log,
    Cli,
}

struct AppState {
    dark: bool,
    cidr_edit: TextEdit,
    user_edit: TextEdit,
    pass_edit: TextEdit,
    server_edit: TextEdit,
    file_edit: TextEdit,

    vendor_filter: VendorFilter,
    probe_during_scan: bool,
    enable_pnp: bool,
    reboot_after: bool,
    protocol: ProvisionProtocol,
    strategy: ProvisionStrategy,

    scanning: bool,
    scan_done: usize,
    scan_total: usize,
    scan_cancel: Option<Arc<AtomicBool>>,

    devices: Vec<PhoneDevice>,
    active_ip: Option<String>,
    bottom_tab: BottomTab,
    logs: Vec<String>,
    local_subnets: Vec<String>,

    tx_bg: mpsc::Sender<BgEvent>,
    rx_bg: mpsc::Receiver<BgEvent>,
    waker: Arc<Mutex<Option<Waker>>>,
}

impl AppState {
    fn new() -> Self {
        let subnets = detect_local_subnets();
        let default_cidr = subnets
            .first()
            .cloned()
            .unwrap_or_else(|| "192.168.1.0/24".to_string());
        let (tx_bg, rx_bg) = mpsc::channel();
        let mut s = Self {
            dark: true,
            cidr_edit: TextEdit::new(&default_cidr),
            user_edit: TextEdit::new("admin"),
            pass_edit: TextEdit::new("admin"),
            server_edit: TextEdit::new(""),
            file_edit: TextEdit::new(""),
            vendor_filter: VendorFilter::AllVoip,
            probe_during_scan: true,
            enable_pnp: true,
            reboot_after: false,
            protocol: ProvisionProtocol::Http,
            strategy: ProvisionStrategy::Auto,
            scanning: false,
            scan_done: 0,
            scan_total: 0,
            scan_cancel: None,
            devices: Vec::new(),
            active_ip: None,
            bottom_tab: BottomTab::Log,
            logs: Vec::new(),
            local_subnets: subnets,
            tx_bg,
            rx_bg,
            waker: Arc::new(Mutex::new(None)),
        };
        s.log(format!(
            "Ready on {} (defaults: admin/admin, Polycom/456)",
            default_cidr
        ));
        s
    }

    fn seed_demo(&mut self) {
        self.cidr_edit.text = "192.168.1.0/24".to_string();
        self.server_edit.text = "192.168.1.50".to_string();
        self.devices = vec![
            PhoneDevice {
                ip: "192.168.1.101".to_string(),
                port: 80,
                https: false,
                mac: Some("0C:38:3E:4A:12:01".to_string()),
                vendor_kind: PhoneVendor::Fanvil,
                is_fanvil: true,
                vendor: "Fanvil".to_string(),
                model: Some("X4U".to_string()),
                firmware: Some("2.4.12".to_string()),
                auth_kind: AuthKind::Digest,
                firmware_gen: FirmwareGen::ModernWebConfig,
                login_ok: Some(true),
                current_provision_url: Some("http://192.168.1.50".to_string()),
                selected: true,
                status: DeviceStatus::Provisioned,
                last_message: "POST /cgi-bin/webconfig OK -> http://192.168.1.50".to_string(),
            },
            PhoneDevice {
                ip: "192.168.1.102".to_string(),
                port: 80,
                https: false,
                mac: Some("C0:74:AD:88:14:22".to_string()),
                vendor_kind: PhoneVendor::Grandstream,
                is_fanvil: false,
                vendor: "Grandstream".to_string(),
                model: Some("GRP2614".to_string()),
                firmware: Some("1.0.9.30".to_string()),
                auth_kind: AuthKind::CookieSession,
                firmware_gen: FirmwareGen::GrandstreamCgi,
                login_ok: Some(true),
                current_provision_url: None,
                selected: true,
                status: DeviceStatus::Ready,
                last_message: "Authenticated via /cgi-bin/dologin".to_string(),
            },
            PhoneDevice {
                ip: "192.168.1.103".to_string(),
                port: 80,
                https: false,
                mac: Some("00:04:13:72:51:09".to_string()),
                vendor_kind: PhoneVendor::Snom,
                is_fanvil: false,
                vendor: "Snom".to_string(),
                model: Some("D735".to_string()),
                firmware: Some("10.1.84".to_string()),
                auth_kind: AuthKind::Digest,
                firmware_gen: FirmwareGen::SnomDummyHtm,
                login_ok: Some(true),
                current_provision_url: None,
                selected: true,
                status: DeviceStatus::Ready,
                last_message: "Authenticated via Digest (Snom HTTP)".to_string(),
            },
            PhoneDevice {
                ip: "192.168.1.104".to_string(),
                port: 443,
                https: true,
                mac: Some("64:16:7F:23:09:44".to_string()),
                vendor_kind: PhoneVendor::Poly,
                is_fanvil: false,
                vendor: "Poly".to_string(),
                model: Some("VVX 350".to_string()),
                firmware: Some("6.4.6".to_string()),
                auth_kind: AuthKind::Basic,
                firmware_gen: FirmwareGen::PolyRestApi,
                login_ok: None,
                current_provision_url: None,
                selected: false,
                status: DeviceStatus::Discovered,
                last_message: "Poly REST API detected".to_string(),
            },
            PhoneDevice {
                ip: "192.168.1.105".to_string(),
                port: 80,
                https: false,
                mac: Some("80:5E:C0:19:40:AB".to_string()),
                vendor_kind: PhoneVendor::Yealink,
                is_fanvil: false,
                vendor: "Yealink".to_string(),
                model: Some("T46U".to_string()),
                firmware: Some("108.86.0.70".to_string()),
                auth_kind: AuthKind::CookieSession,
                firmware_gen: FirmwareGen::YealinkCfgOnly,
                login_ok: None,
                current_provision_url: None,
                selected: false,
                status: DeviceStatus::Discovered,
                last_message: "Yealink detected (use .cfg snippet)".to_string(),
            },
        ];
        self.active_ip = Some("192.168.1.102".to_string());
        self.scan_done = 254;
        self.scan_total = 254;
        self.logs = vec![
            "12:01:02  Scanning 192.168.1.0/24 (254 hosts)".to_string(),
            "12:01:04  Found 192.168.1.101  Fanvil X4U  0C:38:3E:4A:12:01  Digest".to_string(),
            "12:01:05  Found 192.168.1.102  Grandstream GRP2614  C0:74:AD:88:14:22  Session".to_string(),
            "12:01:05  Found 192.168.1.103  Snom D735  00:04:13:72:51:09  Digest".to_string(),
            "12:01:06  Found 192.168.1.104  Poly VVX 350  64:16:7F:23:09:44  Basic".to_string(),
            "12:01:06  Found 192.168.1.105  Yealink T46U  80:5E:C0:19:40:AB  Session".to_string(),
            "12:01:12  Provisioned 192.168.1.101 -> http://192.168.1.50 (WebConfigCgi)".to_string(),
        ];
    }

    fn log(&mut self, msg: impl Into<String>) {
        self.logs.push(msg.into());
        if self.logs.len() > 200 {
            let drop = self.logs.len() - 200;
            self.logs.drain(0..drop);
        }
    }

    fn creds(&self) -> Credentials {
        Credentials {
            username: self.user_edit.text.trim().to_string(),
            password: self.pass_edit.text.clone(),
        }
    }

    fn prov_cfg(&self) -> ProvisionConfig {
        ProvisionConfig {
            server_input: self.server_edit.text.trim().to_string(),
            protocol: self.protocol,
            config_file: self.file_edit.text.trim().to_string(),
            enable_pnp: self.enable_pnp,
            reboot_after: self.reboot_after,
            strategy: self.strategy,
            ..Default::default()
        }
    }

    fn active_device(&self) -> Option<&PhoneDevice> {
        self.active_ip
            .as_deref()
            .and_then(|ip| self.devices.iter().find(|d| d.ip == ip))
            .or_else(|| self.devices.first())
    }

    fn set_preset_creds(&mut self, user: &str, pass: &str) {
        self.user_edit.text = user.to_string();
        self.pass_edit.text = pass.to_string();
        self.log(format!("Credentials preset set to {user}"));
    }

    fn start_scan(&mut self) {
        if self.scanning {
            if let Some(c) = &self.scan_cancel {
                c.store(true, Ordering::Relaxed);
            }
            self.log("Cancelling scan");
            return;
        }
        let target = self.cidr_edit.text.trim().to_string();
        let ips = match parse_target_ips(&target) {
            Ok(v) => v,
            Err(e) => {
                self.log(format!("Scan error: {e}"));
                return;
            }
        };

        self.devices.clear();
        self.active_ip = None;
        self.scanning = true;
        self.scan_done = 0;
        self.scan_total = ips.len();
        let cancel = Arc::new(AtomicBool::new(false));
        self.scan_cancel = Some(cancel.clone());
        let filter = self.vendor_filter;
        let auto_probe = if self.probe_during_scan {
            Some(self.creds())
        } else {
            None
        };
        let tx = self.tx_bg.clone();
        let waker = self.waker.clone();

        self.log(format!("Scanning {target} ({} hosts)", ips.len()));
        rt().spawn(async move {
            scan_network(ips, filter, auto_probe, cancel, move |ev| {
                let bg = match ev {
                    ScanEvent::Progress { done, total } => BgEvent::ScanProgress { done, total },
                    ScanEvent::Found(d) => BgEvent::PhoneFound(d),
                    ScanEvent::Finished { scanned, found } => {
                        BgEvent::ScanFinished { scanned, found }
                    }
                };
                let _ = tx.send(bg);
                if let Ok(g) = waker.lock()
                    && let Some(ref w) = *g
                {
                    w();
                }
            })
            .await;
        });
    }

    fn probe_one(&mut self, ip: String) {
        let Some(dev) = self.devices.iter_mut().find(|d| d.ip == ip) else {
            return;
        };
        dev.status = DeviceStatus::Probing;
        let vendor = dev.vendor_kind;
        let port = dev.port;
        let https = dev.https;
        let creds = self.creds();
        let tx = self.tx_bg.clone();
        let waker = self.waker.clone();
        self.log(format!("Probing {ip} ({})", vendor.label()));

        rt().spawn(async move {
            let res = probe_device(vendor, &ip, port, https, &creds).await;
            let _ = tx.send(BgEvent::ProbeDone { ip, res });
            if let Ok(g) = waker.lock()
                && let Some(ref w) = *g
            {
                w();
            }
        });
    }

    fn probe_selected(&mut self) {
        let ips: Vec<String> = self
            .devices
            .iter()
            .filter(|d| d.selected)
            .map(|d| d.ip.clone())
            .collect();
        if ips.is_empty() {
            self.log("No phones selected to probe");
            return;
        }
        for ip in ips {
            self.probe_one(ip);
        }
    }

    fn apply_one(&mut self, ip: String) {
        let cfg = self.prov_cfg();
        if cfg.server_input.is_empty() {
            self.log("Enter 3CX PBX IP or provisioning URL first");
            return;
        }
        let Some(dev) = self.devices.iter_mut().find(|d| d.ip == ip) else {
            return;
        };
        let vendor = dev.vendor_kind;
        if vendor == PhoneVendor::Yealink && !cfg.reboot_after {
            self.active_ip = Some(ip.clone());
            self.bottom_tab = BottomTab::Cli;
            dev.last_message = "Use .cfg snippet in CLI / curl drawer".to_string();
            self.log(format!(
                "Yealink {ip}: opened .cfg snippet in CLI / curl tab (v84+ blocks stateless writes)"
            ));
            return;
        }
        dev.status = DeviceStatus::Provisioning;
        let port = dev.port;
        let https = dev.https;
        let creds = self.creds();
        let tx = self.tx_bg.clone();
        let waker = self.waker.clone();
        self.log(format!(
            "Applying {} provisioning to {ip} ({}) -> {}",
            cfg.protocol.label(),
            vendor.label(),
            cfg.server_input
        ));

        rt().spawn(async move {
            let res = apply_device_provision(vendor, &ip, port, https, &creds, &cfg).await;
            let _ = tx.send(BgEvent::ProvisionDone { ip, res });
            if let Ok(g) = waker.lock()
                && let Some(ref w) = *g
            {
                w();
            }
        });
    }

    fn apply_selected(&mut self) {
        let ips: Vec<String> = self
            .devices
            .iter()
            .filter(|d| d.selected)
            .map(|d| d.ip.clone())
            .collect();
        if ips.is_empty() {
            self.log("No phones selected");
            return;
        }
        for ip in ips {
            self.apply_one(ip);
        }
    }

    fn apply_all_voip(&mut self) {
        let ips: Vec<String> = self
            .devices
            .iter()
            .filter(|d| d.is_voip() && d.vendor_kind.supports_http_provision())
            .map(|d| d.ip.clone())
            .collect();
        if ips.is_empty() {
            self.log("No HTTP-provisionable VoIP phones discovered yet");
            return;
        }
        for ip in ips {
            self.apply_one(ip);
        }
    }

    fn drain_bg(&mut self) -> bool {
        let mut changed = false;
        while let Ok(ev) = self.rx_bg.try_recv() {
            changed = true;
            match ev {
                BgEvent::ScanProgress { done, total } => {
                    self.scan_done = done;
                    self.scan_total = total;
                }
                BgEvent::PhoneFound(dev) => {
                    if self.active_ip.is_none() {
                        self.active_ip = Some(dev.ip.clone());
                    }
                    self.log(format!(
                        "Found {}  {} {}  {}  {}",
                        dev.ip,
                        dev.vendor_kind.short_tag(),
                        dev.model.as_deref().unwrap_or(""),
                        dev.mac.as_deref().unwrap_or("—"),
                        dev.auth_kind.label()
                    ));
                    if let Some(existing) = self.devices.iter_mut().find(|d| d.ip == dev.ip) {
                        *existing = dev;
                    } else {
                        self.devices.push(dev);
                    }
                }
                BgEvent::ScanFinished { scanned, found } => {
                    self.scanning = false;
                    self.scan_cancel = None;
                    self.log(format!(
                        "Scan complete: {scanned} hosts checked, {found} found"
                    ));
                }
                BgEvent::ProbeDone { ip, res } => {
                    if let Some(dev) = self.devices.iter_mut().find(|d| d.ip == ip) {
                        match res {
                            Ok(pr) => {
                                if pr.vendor_kind != PhoneVendor::Unknown {
                                    dev.vendor_kind = pr.vendor_kind;
                                    dev.vendor = pr.vendor_kind.short_tag().to_string();
                                    dev.is_fanvil = pr.vendor_kind == PhoneVendor::Fanvil;
                                }
                                dev.auth_kind = pr.auth_kind;
                                dev.firmware_gen = pr.firmware_gen;
                                dev.login_ok = Some(pr.login_ok);
                                dev.model = dev.model.take().or(pr.model);
                                dev.firmware = dev.firmware.take().or(pr.firmware);
                                dev.mac = dev.mac.take().or(pr.mac);
                                dev.current_provision_url =
                                    pr.current_provision_url.or(dev.current_provision_url.take());
                                dev.status = if pr.login_ok {
                                    DeviceStatus::Ready
                                } else {
                                    DeviceStatus::AuthFailed
                                };
                                dev.last_message = pr.message.clone();
                                self.log(format!("Probe {ip}: {}", pr.message));
                            }
                            Err(e) => {
                                dev.status = DeviceStatus::Error;
                                dev.last_message = e.clone();
                                self.log(format!("Probe {ip} failed: {e}"));
                            }
                        }
                    }
                }
                BgEvent::ProvisionDone { ip, res } => {
                    if let Some(dev) = self.devices.iter_mut().find(|d| d.ip == ip) {
                        match res {
                            Ok(out) => {
                                dev.status = if out.ok {
                                    DeviceStatus::Provisioned
                                } else if out.http_status == Some(401) {
                                    DeviceStatus::AuthFailed
                                } else {
                                    DeviceStatus::Error
                                };
                                dev.last_message = out.message.clone();
                                if out.ok {
                                    dev.current_provision_url =
                                        Some(self.server_edit.text.trim().to_string());
                                }
                                self.log(format!(
                                    "Provision {ip} ({}): {}",
                                    out.strategy_used, out.message
                                ));
                            }
                            Err(e) => {
                                dev.status = DeviceStatus::Error;
                                dev.last_message = e.clone();
                                self.log(format!("Provision {ip} error: {e}"));
                            }
                        }
                    }
                }
            }
        }
        changed
    }
}

fn setup(s: &mut AppState, waker: Waker) {
    if let Ok(mut slot) = s.waker.lock() {
        *slot = Some(waker);
    }
}

fn poll(s: &mut AppState, _now: f64, _tx: &mut Tx) -> bool {
    s.drain_bg()
}

fn signal_accent(dark: bool) -> Color {
    if dark {
        oklch(0.66, 0.12, 196.0)
    } else {
        oklch(0.46, 0.12, 200.0)
    }
}

fn led_color(status: DeviceStatus, dark: bool) -> Color {
    match status {
        DeviceStatus::Provisioned => {
            if dark {
                oklch(0.68, 0.15, 152.0)
            } else {
                oklch(0.48, 0.15, 152.0)
            }
        }
        DeviceStatus::Ready => signal_accent(dark),
        DeviceStatus::Probing | DeviceStatus::Provisioning => {
            if dark {
                oklch(0.75, 0.14, 75.0)
            } else {
                oklch(0.55, 0.14, 70.0)
            }
        }
        DeviceStatus::AuthFailed | DeviceStatus::Error => {
            if dark {
                oklch(0.64, 0.18, 25.0)
            } else {
                oklch(0.50, 0.19, 25.0)
            }
        }
        DeviceStatus::Discovered => {
            if dark {
                oklch(0.55, 0.01, 255.0)
            } else {
                oklch(0.60, 0.01, 255.0)
            }
        }
    }
}

fn dot(size: f32, color: Color) -> El {
    el().size(size, size).radius(size / 2.0).fill(color)
}

fn hairline_h(k: &Kit) -> El {
    el().w_full().h(1.0).fill(k.c.border_muted)
}

fn hairline_v(k: &Kit) -> El {
    el().w(1.0).h_full().fill(k.c.border_muted)
}

fn section_heading(ic: &'static rune::Icon, label: &str, k: &Kit) -> El {
    row()
        .w_full()
        .items_center()
        .gap(8.0)
        .child(icon(ic, 14.0).color(k.c.icon_muted))
        .child(text(label).font(k.ty.ui_medium).color(k.c.text_base))
}

fn field_label(label: &str, k: &Kit) -> El {
    text(label).font(k.ty.small).color(k.c.text_muted)
}

/// Recessed segmented control track: quiet raised neutral active segment (no loud accent pills).
fn seg_track(k: &Kit) -> El {
    row()
        .w_full()
        .padding(4.0)
        .gap(4.0)
        .radius(8.0)
        .fill(k.c.page)
        .border(1.0, k.c.border_muted)
}

fn seg_item(
    key: &str,
    label: &str,
    active: bool,
    k: &Kit,
    on_click: impl Fn(&mut AppState) + 'static,
) -> El {
    let fill = if active {
        k.c.layer_03
    } else {
        Color::TRANSPARENT
    };
    let border = if active {
        k.c.border_base
    } else {
        Color::TRANSPARENT
    };
    let fg = if active {
        k.c.text_base
    } else {
        k.c.text_muted
    };
    el().key(key)
        .role("button")
        .label(label)
        .focusable(true)
        .cursor(Cursor::Pointer)
        .grow(1.0)
        .shrink()
        .center()
        .h(24.0)
        .px(8.0)
        .radius(4.0)
        .fill(fill)
        .border(1.0, border)
        .on_press(on_click)
        .child(
            text(label)
                .font(if active { k.ty.small_medium } else { k.ty.small })
                .color(fg)
                .truncate(),
        )
}

fn tab_item(
    key: &str,
    ic: &'static rune::Icon,
    label: &str,
    active: bool,
    k: &Kit,
    on_click: impl Fn(&mut AppState) + 'static,
) -> El {
    let fill = if active {
        k.c.layer_03
    } else {
        Color::TRANSPARENT
    };
    let border = if active {
        k.c.border_base
    } else {
        Color::TRANSPARENT
    };
    let fg = if active {
        k.c.text_base
    } else {
        k.c.text_muted
    };
    el().key(key)
        .role("tab")
        .label(label)
        .focusable(true)
        .cursor(Cursor::Pointer)
        .h(24.0)
        .px(12.0)
        .radius(4.0)
        .fill(fill)
        .border(1.0, border)
        .on_press(on_click)
        .child(
            row()
                .items_center()
                .gap(8.0)
                .child(icon(ic, 14.0).color(fg))
                .child(
                    text(label)
                        .font(if active { k.ty.small_medium } else { k.ty.small })
                        .color(fg),
                ),
        )
}

fn preset_chip(
    key: &str,
    label: &str,
    k: &Kit,
    on_click: impl Fn(&mut AppState) + 'static,
) -> El {
    el().key(key)
        .role("button")
        .label(label)
        .focusable(true)
        .cursor(Cursor::Pointer)
        .px(8.0)
        .h(24.0)
        .center()
        .radius(4.0)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_muted)
        .on_press(on_click)
        .child(text(label).font(k.ty.mono).color(k.c.text_muted))
}

fn header_bar(s: &AppState, k: &Kit) -> El {
    let accent = signal_accent(s.dark);
    let theme_icon = if s.dark { &icons::SUN } else { &icons::MOON };
    let theme_label = if s.dark { "Light" } else { "Dark" };

    row()
        .w_full()
        .h(52.0)
        .px(16.0)
        .items_center()
        .justify_between()
        .fill(k.c.bg_deep)
        .child(
            row()
                .items_center()
                .gap(12.0)
                .child(
                    el().size(32.0, 32.0)
                        .radius(8.0)
                        .center()
                        .fill(k.c.layer_02)
                        .border(1.0, k.c.border_muted)
                        .child(icon(&icons::BRAND_MARK, 18.0).color(accent)),
                )
                .child(
                    row()
                        .items_baseline()
                        .gap(12.0)
                        .child(text("VoIPconf").font(type_::TITLE).color(k.c.text_base))
                        .child(
                            text("3CX LAN phone provisioner")
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                        ),
                ),
        )
        .child(
            el().key("theme-toggle")
                .role("button")
                .label(theme_label)
                .focusable(true)
                .cursor(Cursor::Pointer)
                .h(32.0)
                .px(12.0)
                .radius(8.0)
                .fill(k.c.layer_01)
                .border(1.0, k.c.border_muted)
                .on_press(|s: &mut AppState| s.dark = !s.dark)
                .child(
                    row()
                        .items_center()
                        .gap(8.0)
                        .child(icon(theme_icon, 14.0).color(k.c.text_muted))
                        .child(text(theme_label).font(k.ty.small_medium).color(k.c.text_base)),
                ),
        )
}

fn sidebar(s: &AppState, k: &Kit) -> El {
    let accent = signal_accent(s.dark);
    let frac = if s.scan_total > 0 {
        (s.scan_done as f32 / s.scan_total as f32).clamp(0.0, 1.0)
    } else {
        0.0
    };

    let scan_section = col()
        .w_full()
        .px(16.0)
        .py(12.0)
        .gap(8.0)
        .child(section_heading(&icons::RADAR, "Network discovery", k))
        .child(
            col()
                .w_full()
                .gap(4.0)
                .child(field_label("Subnet, range, or IP", k))
                .child(
                    TextInput::new(&s.cidr_edit)
                        .placeholder("192.168.1.0/24")
                        .label("Subnet CIDR or IP range")
                        .width(None)
                        .on_edit(|s: &mut AppState| &mut s.cidr_edit)
                        .build(k),
                ),
        )
        .child(
            col()
                .w_full()
                .gap(4.0)
                .child(field_label("Scope", k))
                .child(
                    seg_track(k)
                        .child(seg_item(
                            "filter-voip",
                            "All VoIP",
                            s.vendor_filter == VendorFilter::AllVoip,
                            k,
                            |s| s.vendor_filter = VendorFilter::AllVoip,
                        ))
                        .child(seg_item(
                            "filter-fanvil",
                            "Fanvil",
                            s.vendor_filter == VendorFilter::FanvilOnly,
                            k,
                            |s| s.vendor_filter = VendorFilter::FanvilOnly,
                        ))
                        .child(seg_item(
                            "filter-all",
                            "All HTTP",
                            s.vendor_filter == VendorFilter::AllHttp,
                            k,
                            |s| s.vendor_filter = VendorFilter::AllHttp,
                        )),
                ),
        )
        .child(
            Button::new(if s.scanning {
                "Cancel scan"
            } else {
                "Scan network"
            })
            .variant(if s.scanning {
                ButtonVariant::Danger
            } else {
                ButtonVariant::Contrast
            })
            .control_size(ControlSize::Regular)
            .on_press(|s: &mut AppState| s.start_scan())
            .build(k),
        )
        .child(
            col()
                .w_full()
                .gap(4.0)
                .child(Progress::new(Some(frac)).height(4.0).color(accent).build(k))
                .child(
                    text(if s.scan_total > 0 {
                        format!("{} / {} hosts scanned", s.scan_done, s.scan_total)
                    } else {
                        "Idle".to_string()
                    })
                    .font(k.ty.small)
                    .color(k.c.text_faint),
                ),
        );

    let creds_section = col()
        .w_full()
        .px(16.0)
        .py(12.0)
        .gap(8.0)
        .child(section_heading(&icons::KEY, "Credentials", k))
        .child(
            row()
                .w_full()
                .gap(8.0)
                .child(
                    col()
                        .grow(1.0)
                        .shrink()
                        .gap(4.0)
                        .child(field_label("Username", k))
                        .child(
                            TextInput::new(&s.user_edit)
                                .placeholder("admin")
                                .label("Phone username")
                                .width(None)
                                .on_edit(|s: &mut AppState| &mut s.user_edit)
                                .build(k),
                        ),
                )
                .child(
                    col()
                        .grow(1.0)
                        .shrink()
                        .gap(4.0)
                        .child(field_label("Password", k))
                        .child(
                            TextInput::new(&s.pass_edit)
                                .placeholder("admin")
                                .label("Phone password")
                                .secure()
                                .width(None)
                                .on_edit(|s: &mut AppState| &mut s.pass_edit)
                                .build(k),
                        ),
                ),
        )
        .child(
            row()
                .w_full()
                .items_center()
                .gap(8.0)
                .child(text("Presets").font(k.ty.small).color(k.c.text_faint))
                .child(preset_chip("preset-admin", "admin/admin", k, |s| {
                    s.set_preset_creds("admin", "admin")
                }))
                .child(preset_chip("preset-poly", "Polycom/456", k, |s| {
                    s.set_preset_creds("Polycom", "456")
                })),
        )
        .child(
            Checkbox::new(s.probe_during_scan)
                .label("Probe login during scan")
                .on_toggle(|s: &mut AppState| s.probe_during_scan = !s.probe_during_scan)
                .build(k),
        );

    let prov_section = col()
        .w_full()
        .px(16.0)
        .py(12.0)
        .gap(8.0)
        .child(section_heading(&icons::SERVER, "3CX provisioning", k))
        .child(
            col()
                .w_full()
                .gap(4.0)
                .child(field_label("3CX PBX IP or URL", k))
                .child(
                    TextInput::new(&s.server_edit)
                        .placeholder("192.168.1.50")
                        .label("3CX PBX IP or URL")
                        .width(None)
                        .on_edit(|s: &mut AppState| &mut s.server_edit)
                        .build(k),
                ),
        )
        .child(
            col()
                .w_full()
                .gap(4.0)
                .child(field_label("Config file (optional)", k))
                .child(
                    TextInput::new(&s.file_edit)
                        .placeholder("Blank for 3CX token URL")
                        .label("Config filename")
                        .width(None)
                        .on_edit(|s: &mut AppState| &mut s.file_edit)
                        .build(k),
                ),
        )
        .child(
            col()
                .w_full()
                .gap(4.0)
                .child(field_label("Protocol", k))
                .child(
                    seg_track(k)
                        .child(seg_item(
                            "proto-http",
                            "HTTP",
                            s.protocol == ProvisionProtocol::Http,
                            k,
                            |s| s.protocol = ProvisionProtocol::Http,
                        ))
                        .child(seg_item(
                            "proto-https",
                            "HTTPS",
                            s.protocol == ProvisionProtocol::Https,
                            k,
                            |s| s.protocol = ProvisionProtocol::Https,
                        ))
                        .child(seg_item(
                            "proto-tftp",
                            "TFTP",
                            s.protocol == ProvisionProtocol::Tftp,
                            k,
                            |s| s.protocol = ProvisionProtocol::Tftp,
                        ))
                        .child(seg_item(
                            "proto-ftp",
                            "FTP",
                            s.protocol == ProvisionProtocol::Ftp,
                            k,
                            |s| s.protocol = ProvisionProtocol::Ftp,
                        )),
                ),
        )
        .child(
            col()
                .w_full()
                .gap(4.0)
                .child(field_label("Fanvil mode", k))
                .child(
                    seg_track(k)
                        .child(seg_item(
                            "strat-auto",
                            "Auto",
                            s.strategy == ProvisionStrategy::Auto,
                            k,
                            |s| s.strategy = ProvisionStrategy::Auto,
                        ))
                        .child(seg_item(
                            "strat-web",
                            "CGI",
                            s.strategy == ProvisionStrategy::WebConfigCgi,
                            k,
                            |s| s.strategy = ProvisionStrategy::WebConfigCgi,
                        ))
                        .child(seg_item(
                            "strat-xml",
                            "XML",
                            s.strategy == ProvisionStrategy::PushXml,
                            k,
                            |s| s.strategy = ProvisionStrategy::PushXml,
                        ))
                        .child(seg_item(
                            "strat-leg",
                            "Legacy",
                            s.strategy == ProvisionStrategy::LegacyForm,
                            k,
                            |s| s.strategy = ProvisionStrategy::LegacyForm,
                        )),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(12.0)
                .child(
                    Checkbox::new(s.enable_pnp)
                        .label("SIP PnP")
                        .on_toggle(|s: &mut AppState| s.enable_pnp = !s.enable_pnp)
                        .build(k),
                )
                .child(
                    Checkbox::new(s.reboot_after)
                        .label("Reboot after apply")
                        .on_toggle(|s: &mut AppState| s.reboot_after = !s.reboot_after)
                        .build(k),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .child(
                    Button::new("Apply selected")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Regular)
                        .on_press(|s: &mut AppState| s.apply_selected())
                        .build(k),
                )
                .child(
                    Button::new("Apply all")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Regular)
                        .on_press(|s: &mut AppState| s.apply_all_voip())
                        .build(k),
                ),
        );

    col()
        .w(300.0)
        .h_full()
        .fill(k.c.bg_deep)
        .child(
            col()
                .key("sidebar-scroll")
                .w_full()
                .h_full()
                .child(scan_section)
                .child(hairline_h(k))
                .child(creds_section)
                .child(hairline_h(k))
                .child(prov_section)
                .scroll(ScrollSpec { stick_bottom: false })
                .scroll_bar(k),
        )
}

fn phone_row(dev: &PhoneDevice, is_active: bool, dark: bool, k: &Kit) -> El {
    let ip_sel = dev.ip.clone();
    let ip_focus = dev.ip.clone();
    let ip_probe = dev.ip.clone();
    let ip_apply = dev.ip.clone();
    let accent = signal_accent(dark);
    let led = led_color(dev.status, dark);
    let row_fill = if is_active {
        k.c.layer_02
    } else {
        Color::TRANSPARENT
    };
    let model_text = match (&dev.model, &dev.firmware) {
        (Some(m), Some(fw)) => format!("{m}  {fw}"),
        (Some(m), None) => m.clone(),
        _ => "—".to_string(),
    };
    let apply_label = if dev.vendor_kind == PhoneVendor::Yealink {
        "Config"
    } else {
        "Apply"
    };

    col()
        .key(format!("phone-{}", dev.ip))
        .w_full()
        .child(
            row()
                .w_full()
                .h(44.0)
                .pr(20.0)
                .items_center()
                .fill(row_fill)
                .on_press(move |s: &mut AppState| s.active_ip = Some(ip_focus.clone()))
                // Signature detail: 2pt vertical signal-teal rail on active row
                .child(el().w(2.0).h_full().fill(if is_active {
                    accent
                } else {
                    Color::TRANSPARENT
                }))
                .child(
                    row()
                        .grow(1.0)
                        .shrink()
                        .pl(18.0)
                        .gap(12.0)
                        .items_center()
                        .child(
                            el().w(24.0).child(
                                Checkbox::new(dev.selected)
                                    .label(format!("Select {}", dev.ip))
                                    .hide_label()
                                    .on_toggle(move |s: &mut AppState| {
                                        if let Some(d) =
                                            s.devices.iter_mut().find(|x| x.ip == ip_sel)
                                        {
                                            d.selected = !d.selected;
                                        }
                                    })
                                    .build(k),
                            ),
                        )
                        .child(
                            el().w(96.0).child(
                                el().px(8.0)
                                    .h(20.0)
                                    .center()
                                    .radius(4.0)
                                    .fill(k.c.layer_01)
                                    .border(1.0, k.c.border_muted)
                                    .child(
                                        text(dev.vendor_kind.short_tag())
                                            .font(k.ty.small_medium)
                                            .color(k.c.text_base)
                                            .truncate(),
                                    ),
                            ),
                        )
                        .child(
                            text(&dev.ip)
                                .font(k.ty.mono)
                                .color(k.c.text_base)
                                .w(116.0)
                                .truncate(),
                        )
                        .child(
                            text(dev.mac.as_deref().unwrap_or("—"))
                                .font(k.ty.mono)
                                .color(k.c.text_muted)
                                .w(140.0)
                                .truncate(),
                        )
                        .child(
                            text(model_text)
                                .font(k.ty.small)
                                .color(k.c.text_muted)
                                .grow(1.0)
                                .shrink()
                                .truncate(),
                        )
                        .child(
                            text(dev.auth_kind.label())
                                .font(k.ty.small)
                                .color(k.c.text_faint)
                                .w(76.0)
                                .truncate(),
                        )
                        .child(
                            row()
                                .w(104.0)
                                .items_center()
                                .gap(8.0)
                                .child(dot(6.0, led))
                                .child(
                                    text(dev.status.label())
                                        .font(k.ty.small)
                                        .color(k.c.text_base)
                                        .truncate(),
                                ),
                        )
                        .child(
                            row()
                                .w(112.0)
                                .gap(8.0)
                                .justify_end()
                                .child(
                                    Button::new("Probe")
                                        .variant(ButtonVariant::Ghost)
                                        .control_size(ControlSize::Small)
                                        .on_press(move |s: &mut AppState| {
                                            s.probe_one(ip_probe.clone())
                                        })
                                        .build(k),
                                )
                                .child(
                                    Button::new(apply_label)
                                        .variant(ButtonVariant::Outline)
                                        .control_size(ControlSize::Small)
                                        .on_press(move |s: &mut AppState| {
                                            s.apply_one(ip_apply.clone())
                                        })
                                        .build(k),
                                ),
                        ),
                ),
        )
        .child(hairline_h(k))
}

fn phones_panel(s: &AppState, k: &Kit) -> El {
    let total = s.devices.len();
    let ready = s
        .devices
        .iter()
        .filter(|d| d.status == DeviceStatus::Ready)
        .count();
    let provisioned = s
        .devices
        .iter()
        .filter(|d| d.status == DeviceStatus::Provisioned)
        .count();

    let toolbar = row()
        .w_full()
        .h(48.0)
        .px(20.0)
        .items_center()
        .justify_between()
        .child(
            row()
                .items_center()
                .gap(16.0)
                .child(
                    row()
                        .items_center()
                        .gap(8.0)
                        .child(icon(&icons::PHONE, 14.0).color(k.c.icon_muted))
                        .child(
                            text("Discovered phones")
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base),
                        ),
                )
                .child(
                    row()
                        .items_center()
                        .gap(12.0)
                        .child(
                            text(format!("{total} total"))
                                .font(k.ty.mono)
                                .color(k.c.text_faint),
                        )
                        .child(
                            row()
                                .items_center()
                                .gap(6.0)
                                .child(dot(6.0, signal_accent(s.dark)))
                                .child(
                                    text(format!("{ready} ready"))
                                        .font(k.ty.mono)
                                        .color(k.c.text_muted),
                                ),
                        )
                        .child(
                            row()
                                .items_center()
                                .gap(6.0)
                                .child(dot(6.0, led_color(DeviceStatus::Provisioned, s.dark)))
                                .child(
                                    text(format!("{provisioned} provisioned"))
                                        .font(k.ty.mono)
                                        .color(k.c.text_muted),
                                ),
                        ),
                ),
        )
        .child(
            row()
                .gap(8.0)
                .child(
                    Button::new("Select all")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut AppState| {
                            for d in &mut s.devices {
                                d.selected = true;
                            }
                        })
                        .build(k),
                )
                .child(
                    Button::new("Clear")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut AppState| {
                            for d in &mut s.devices {
                                d.selected = false;
                            }
                        })
                        .build(k),
                )
                .child(
                    Button::new("Probe selected")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut AppState| s.probe_selected())
                        .build(k),
                ),
        );

    let table_hdr = row()
        .w_full()
        .h(32.0)
        .pl(20.0)
        .pr(20.0)
        .gap(12.0)
        .items_center()
        .fill(k.c.layer_01)
        .child(el().w(24.0))
        .child(
            text("Vendor")
                .font(k.ty.small_medium)
                .color(k.c.text_faint)
                .w(96.0),
        )
        .child(
            text("IP address")
                .font(k.ty.small_medium)
                .color(k.c.text_faint)
                .w(116.0),
        )
        .child(
            text("MAC address")
                .font(k.ty.small_medium)
                .color(k.c.text_faint)
                .w(140.0),
        )
        .child(
            text("Model")
                .font(k.ty.small_medium)
                .color(k.c.text_faint)
                .grow(1.0)
                .shrink(),
        )
        .child(
            text("Auth")
                .font(k.ty.small_medium)
                .color(k.c.text_faint)
                .w(76.0),
        )
        .child(
            text("Status")
                .font(k.ty.small_medium)
                .color(k.c.text_faint)
                .w(104.0),
        )
        .child(
            row()
                .w(112.0)
                .justify_end()
                .child(
                    text("Actions")
                        .font(k.ty.small_medium)
                        .color(k.c.text_faint),
                ),
        );

    let list_body: El = if s.devices.is_empty() {
        let hint = format!(
            "Detected subnet: {}  —  click Scan network to find Fanvil, Grandstream, Snom, Poly, and Yealink phones",
            s.local_subnets.join(", ")
        );
        col()
            .w_full()
            .grow(1.0)
            .center()
            .gap(8.0)
            .padding(24.0)
            .child(icon(&icons::RADAR, 24.0).color(k.c.text_faint))
            .child(
                text("No phones discovered")
                    .font(k.ty.body_medium)
                    .color(k.c.text_muted),
            )
            .child(text(hint).font(k.ty.small).color(k.c.text_faint))
    } else {
        let mut sc = col().key("phones-scroll").w_full().grow(1.0).min_h(0.0);
        for dev in &s.devices {
            let is_active = s.active_device().is_some_and(|a| a.ip == dev.ip);
            sc = sc.child(phone_row(dev, is_active, s.dark, k));
        }
        sc.scroll(ScrollSpec { stick_bottom: false }).scroll_bar(k)
    };

    col()
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .fill(k.c.bg_base)
        .child(toolbar)
        .child(hairline_h(k))
        .child(table_hdr)
        .child(hairline_h(k))
        .child(list_body)
}

fn bottom_drawer(s: &AppState, k: &Kit) -> El {
    let active_desc = s
        .active_device()
        .map(|d| format!("{} · {}", d.ip, d.vendor_kind.short_tag()))
        .unwrap_or_else(|| "No device selected".to_string());

    let tabs = row()
        .w_full()
        .h(40.0)
        .px(20.0)
        .items_center()
        .justify_between()
        .child(
            row()
                .items_center()
                .gap(12.0)
                .child(
                    row()
                        .padding(4.0)
                        .gap(4.0)
                        .radius(8.0)
                        .fill(k.c.bg_deep)
                        .border(1.0, k.c.border_muted)
                        .child(tab_item(
                            "tab-log",
                            &icons::LIST,
                            "Activity log",
                            s.bottom_tab == BottomTab::Log,
                            k,
                            |s| s.bottom_tab = BottomTab::Log,
                        ))
                        .child(tab_item(
                            "tab-cli",
                            &icons::TERMINAL,
                            "CLI / curl",
                            s.bottom_tab == BottomTab::Cli,
                            k,
                            |s| s.bottom_tab = BottomTab::Cli,
                        )),
                )
                .child(text(active_desc).font(k.ty.mono).color(k.c.text_faint)),
        )
        .child(if s.bottom_tab == BottomTab::Log {
            Button::new("Clear")
                .variant(ButtonVariant::GhostMuted)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut AppState| s.logs.clear())
                .build(k)
        } else {
            el()
        });

    let body = match s.bottom_tab {
        BottomTab::Log => {
            let mut log_col = col()
                .key("log-scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .gap(4.0);
            for line in &s.logs {
                log_col = log_col.child(
                    text(line)
                        .font(k.ty.mono)
                        .color(k.c.text_muted)
                        .selectable(true),
                );
            }
            el().w_full()
                .grow(1.0)
                .min_h(0.0)
                .padding(12.0)
                .radius(8.0)
                .fill(k.c.bg_deep)
                .border(1.0, k.c.border_muted)
                .child(log_col.scroll(ScrollSpec { stick_bottom: true }).scroll_bar(k))
        }
        BottomTab::Cli => {
            let (sample_ip, vendor) = s
                .active_device()
                .map(|d| (d.ip.as_str(), d.vendor_kind))
                .unwrap_or(("<PHONE_IP>", PhoneVendor::Fanvil));
            let cmds = generate_vendor_cli_commands(vendor, sample_ip, &s.creds(), &s.prov_cfg());
            let cli_col = col()
                .key("cli-scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .child(
                    text(cmds)
                        .font(k.ty.mono)
                        .color(k.c.text_base)
                        .selectable(true),
                );
            el().w_full()
                .grow(1.0)
                .min_h(0.0)
                .padding(12.0)
                .radius(8.0)
                .fill(k.c.bg_deep)
                .border(1.0, k.c.border_muted)
                .child(cli_col.scroll(ScrollSpec { stick_bottom: false }).scroll_bar(k))
        }
    };

    col()
        .w_full()
        .h(224.0)
        .fill(k.c.bg_base)
        .child(tabs)
        .child(
            col()
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .px(20.0)
                .pb(12.0)
                .child(body),
        )
}

fn footer_bar(s: &AppState, k: &Kit) -> El {
    let accent = signal_accent(s.dark);
    let status_dot = if s.scanning {
        accent
    } else {
        led_color(DeviceStatus::Provisioned, s.dark)
    };
    let status_text = if s.scanning {
        format!("Scanning {} / {} hosts", s.scan_done, s.scan_total)
    } else {
        format!("Idle — {}", s.cidr_edit.text.trim())
    };

    row()
        .w_full()
        .h(32.0)
        .px(16.0)
        .items_center()
        .justify_between()
        .fill(k.c.bg_deep)
        .child(
            row()
                .items_center()
                .gap(8.0)
                .child(dot(6.0, status_dot))
                .child(text(status_text).font(k.ty.small).color(k.c.text_faint)),
        )
        .child(
            row()
                .items_center()
                .gap(4.0)
                .child(text("Built by").font(k.ty.small).color(k.c.text_faint))
                .child(
                    el().key("footer-link")
                        .href("https://ahmedfayaz.com")
                        .focusable(true)
                        .cursor(Cursor::Pointer)
                        .px(4.0)
                        .h(20.0)
                        .center()
                        .radius(4.0)
                        .child(
                            row()
                                .items_center()
                                .gap(4.0)
                                .child(
                                    text("ahmedfayaz.com")
                                        .font(k.ty.small_medium)
                                        .color(accent),
                                )
                                .child(icon(&icons::EXTERNAL_LINK, 12.0).color(accent)),
                        ),
                ),
        )
}

fn view(s: &AppState, _cx: &mut Cx<AppState>) -> El {
    let bg = if s.dark {
        oklch(0.16, 0.006, 255.0)
    } else {
        oklch(0.975, 0.003, 250.0)
    };
    let fg = if s.dark {
        oklch(0.94, 0.004, 250.0)
    } else {
        oklch(0.16, 0.008, 255.0)
    };
    let accent = signal_accent(s.dark);
    let k = Kit::from_palette(rune_kit::PaletteSeed { bg, fg, accent });

    let workspace = col()
        .grow(1.0)
        .shrink()
        .min_w(0.0)
        .h_full()
        .child(phones_panel(s, &k))
        .child(hairline_h(&k))
        .child(bottom_drawer(s, &k));

    col()
        .w_full()
        .h_full()
        .fill(k.c.bg_base)
        .child(header_bar(s, &k))
        .child(hairline_h(&k))
        .child(
            row()
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .child(sidebar(s, &k))
                .child(hairline_v(&k))
                .child(workspace),
        )
        .child(hairline_h(&k))
        .child(footer_bar(s, &k))
}

pub fn run() {
    let _ = rune::set_app_icon(include_bytes!("../assets/icon.png"));
    let mut spec = AppSpec::new(
        "VoIPconf — Multi-Vendor 3CX Auto-Provisioner",
        (1200.0, 800.0),
        AppState::new,
        view,
    );
    spec.min_size = Some((940.0, 620.0));
    spec.setup = Some(setup);
    spec.poll = Some(poll);
    spec.scenes = &[
        ("demo", |s| s.seed_demo()),
        ("demo_light", |s| {
            s.seed_demo();
            s.dark = false;
        }),
        ("demo_cli", |s| {
            s.seed_demo();
            s.bottom_tab = BottomTab::Cli;
        }),
    ];
    rune::run(spec);
}

#[cfg(test)]
mod tests {
    use super::*;
    use rune::{Env, Runtime};

    #[test]
    fn headless_gui_controls_and_footer_link() {
        let env = Env {
            system_dark: true,
            scale: 1.0,
        };
        let mut rt = Runtime::new(AppState::new(), view, (1200.0, 760.0), env);
        rt.state.seed_demo();
        rt.frame(0.0);

        // Footer link exists and exposes link role + ahmedfayaz.com href
        assert!(rt.find("footer-link").is_some(), "footer-link must exist");
        let a11y = rt.accessibility_json().to_string();
        assert!(
            a11y.contains("ahmedfayaz.com"),
            "accessibility tree must contain ahmedfayaz.com link"
        );

        // Protocol segmented toggle
        let (px, py) = rt.find("proto-https").expect("proto-https exists");
        rt.pointer_down(px, py);
        rt.pointer_up(px, py);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.protocol, ProvisionProtocol::Https);

        // Vendor filter toggle
        let (fx, fy) = rt.find("filter-fanvil").expect("filter-fanvil exists");
        rt.pointer_down(fx, fy);
        rt.pointer_up(fx, fy);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.vendor_filter, VendorFilter::FanvilOnly);

        // Credential preset
        let (cx, cy) = rt.find("preset-poly").expect("preset-poly exists");
        rt.pointer_down(cx, cy);
        rt.pointer_up(cx, cy);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.user_edit.text, "Polycom");
        assert_eq!(rt.state.pass_edit.text, "456");

        // CLI tab toggle
        let (tx, ty) = rt.find("tab-cli").expect("tab-cli exists");
        rt.pointer_down(tx, ty);
        rt.pointer_up(tx, ty);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.bottom_tab, BottomTab::Cli);

        // Theme toggle
        let (lx, ly) = rt.find("theme-toggle").expect("theme-toggle exists");
        rt.pointer_down(lx, ly);
        rt.pointer_up(lx, ly);
        rt.frame(1.0 / 60.0);
        assert!(!rt.state.dark);
    }
}
