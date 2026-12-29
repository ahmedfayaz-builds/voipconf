use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};

use rune::{
    AppSpec, Color, Cursor, Cx, El, ScrollSpec, TextEdit, TextStyle, Tx, Waker, col, el, icon,
    oklch, row, text,
};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, Kit, ScrollBar, TextInput};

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

static APP_FONTS: &[&[u8]] = &[
    include_bytes!("../assets/fonts/IBMPlexSans-Regular.ttf"),
    include_bytes!("../assets/fonts/IBMPlexSans-Medium.ttf"),
    include_bytes!("../assets/fonts/IBMPlexSans-SemiBold.ttf"),
    include_bytes!("../assets/fonts/JetBrainsMono-Regular.ttf"),
    include_bytes!("../assets/fonts/JetBrainsMono-Medium.ttf"),
];

enum BgEvent {
    ScanProgress { done: usize, total: usize },
    PhoneFound(PhoneDevice),
    ScanFinished { scanned: usize, found: usize },
    ProbeDone { ip: String, res: Result<ProbeResult, String> },
    ProvisionDone { ip: String, res: Result<ProvisionOutcome, String> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MainView {
    Phones,
    ActivityLog,
    CliPreview,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavFilter {
    AllVoip,
    Vendor(PhoneVendor),
    AllHttp,
}

impl NavFilter {
    fn scan_filter(self) -> VendorFilter {
        match self {
            Self::Vendor(PhoneVendor::Fanvil) => VendorFilter::FanvilOnly,
            Self::AllHttp => VendorFilter::AllHttp,
            _ => VendorFilter::AllVoip,
        }
    }

    fn matches(self, d: &PhoneDevice) -> bool {
        match self {
            Self::AllVoip => d.is_voip(),
            Self::Vendor(v) => d.vendor_kind == v,
            Self::AllHttp => true,
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::AllVoip => "Phones",
            Self::Vendor(v) => v.label(),
            Self::AllHttp => "All HTTP hosts",
        }
    }
}

struct AppState {
    dark: bool,
    cidr_edit: TextEdit,
    user_edit: TextEdit,
    pass_edit: TextEdit,
    server_edit: TextEdit,
    file_edit: TextEdit,

    main_view: MainView,
    nav_filter: NavFilter,
    show_options: bool,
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
            main_view: MainView::Phones,
            nav_filter: NavFilter::AllVoip,
            show_options: false,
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
            "12:01:05  Found 192.168.1.102  Grandstream GRP2614  C0:74:AD:88:14:22  Session"
                .to_string(),
            "12:01:05  Found 192.168.1.103  Snom D735  00:04:13:72:51:09  Digest".to_string(),
            "12:01:06  Found 192.168.1.104  Poly VVX 350  64:16:7F:23:09:44  Basic".to_string(),
            "12:01:06  Found 192.168.1.105  Yealink T46U  80:5E:C0:19:40:AB  Session".to_string(),
            "12:01:12  Provisioned 192.168.1.101 -> http://192.168.1.50 (WebConfigCgi)"
                .to_string(),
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

    fn filtered_devices(&self) -> Vec<&PhoneDevice> {
        self.devices
            .iter()
            .filter(|d| self.nav_filter.matches(d))
            .collect()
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
                self.main_view = MainView::ActivityLog;
                return;
            }
        };

        self.devices.clear();
        self.active_ip = None;
        self.scanning = true;
        self.scan_done = 0;
        self.scan_total = ips.len();
        self.main_view = MainView::Phones;
        let cancel = Arc::new(AtomicBool::new(false));
        self.scan_cancel = Some(cancel.clone());
        let filter = self.nav_filter.scan_filter();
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
            .filter(|d| d.selected && self.nav_filter.matches(d))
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
            self.show_options = false;
            return;
        }
        let Some(dev) = self.devices.iter_mut().find(|d| d.ip == ip) else {
            return;
        };
        let vendor = dev.vendor_kind;
        if vendor == PhoneVendor::Yealink && !cfg.reboot_after {
            self.active_ip = Some(ip.clone());
            self.main_view = MainView::CliPreview;
            dev.last_message = "Use .cfg snippet in CLI / curl view".to_string();
            self.log(format!(
                "Yealink {ip}: opened .cfg snippet in CLI / curl view (v84+ blocks stateless writes)"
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

    fn apply_primary(&mut self) {
        let selected_ips: Vec<String> = self
            .devices
            .iter()
            .filter(|d| d.selected && self.nav_filter.matches(d))
            .map(|d| d.ip.clone())
            .collect();
        if !selected_ips.is_empty() {
            for ip in selected_ips {
                self.apply_one(ip);
            }
            return;
        }
        let all_ips: Vec<String> = self
            .devices
            .iter()
            .filter(|d| {
                self.nav_filter.matches(d)
                    && d.is_voip()
                    && d.vendor_kind.supports_http_provision()
            })
            .map(|d| d.ip.clone())
            .collect();
        if all_ips.is_empty() {
            self.log("No HTTP-provisionable VoIP phones discovered yet");
            return;
        }
        for ip in all_ips {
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

fn seg_track(k: &Kit) -> El {
    row()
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
    el().key(key)
        .role("button")
        .label(label)
        .focusable(true)
        .cursor(Cursor::Pointer)
        .grow(1.0)
        .shrink()
        .center()
        .h(24.0)
        .px(6.0)
        .radius(4.0)
        .fill(if active {
            k.c.layer_03
        } else {
            Color::TRANSPARENT
        })
        .border(
            1.0,
            if active {
                k.c.border_base
            } else {
                Color::TRANSPARENT
            },
        )
        .on_press(on_click)
        .child(
            text(label)
                .font(if active {
                    k.ty.small_medium
                } else {
                    k.ty.small
                })
                .color(if active { k.c.text_base } else { k.c.text_muted })
                .truncate(),
        )
}

fn nav_row(
    key: &str,
    ic: Option<&'static rune::Icon>,
    label: &str,
    count: Option<usize>,
    active: bool,
    k: &Kit,
    on_click: impl Fn(&mut AppState) + 'static,
) -> El {
    let fg = if active { k.c.text_base } else { k.c.text_muted };
    let icon_fg = if active { k.c.text_base } else { k.c.icon_muted };

    let mut left = row().items_center().gap(8.0).grow(1.0).shrink().min_w(0.0);
    if let Some(i) = ic {
        left = left.child(el().w(16.0).center().child(icon(i, 15.0).color(icon_fg)));
    }
    left = left.child(
        text(label)
            .font(if active {
                k.ty.ui_medium
            } else {
                k.ty.ui
            })
            .color(fg)
            .truncate(),
    );

    let mut r = el()
        .key(key)
        .role("button")
        .label(label)
        .focusable(true)
        .cursor(Cursor::Pointer)
        .w_full()
        .h(36.0)
        .px(10.0)
        .radius(8.0)
        .fill(if active {
            k.c.layer_02
        } else {
            Color::TRANSPARENT
        })
        .border(
            1.0,
            if active {
                k.c.border_muted
            } else {
                Color::TRANSPARENT
            },
        )
        .on_press(on_click);

    let mut inner = row().w_full().h_full().items_center().justify_between().gap(8.0).child(left);
    if let Some(c) = count {
        inner = inner.child(
            text(format!("{c}"))
                .font(k.ty.mono)
                .color(if c > 0 { k.c.text_muted } else { k.c.text_faint }),
        );
    }
    r = r.child(inner);
    r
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
        .h(28.0)
        .center()
        .radius(6.0)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_muted)
        .on_press(on_click)
        .child(text(label).font(k.ty.mono).color(k.c.text_muted))
}

fn top_command_bar(s: &AppState, k: &Kit) -> El {
    let accent = signal_accent(s.dark);
    let theme_icon = if s.dark { &icons::SUN } else { &icons::MOON };
    let theme_label = if s.dark { "Light" } else { "Dark" };
    let user_label = if s.user_edit.text.trim().is_empty() {
        "Login".to_string()
    } else {
        format!("Login: {}", s.user_edit.text.trim())
    };
    let scan_meta = if s.scanning || s.scan_total > 0 {
        format!("{} / {}", s.scan_done, s.scan_total)
    } else {
        String::new()
    };

    let brand_zone = row()
        .w(208.0)
        .h_full()
        .px(16.0)
        .items_center()
        .gap(10.0)
        .child(
            el().size(32.0, 32.0)
                .radius(8.0)
                .center()
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(icon(&icons::BRAND_MARK, 18.0).color(accent)),
        )
        .child(
            text("VoIPconf")
                .font(TextStyle::new(16.0, 600.0).lh(20.0))
                .color(k.c.text_base),
        );

    let center_bar = row()
        .grow(1.0)
        .shrink()
        .h_full()
        .px(20.0)
        .items_center()
        .justify_between()
        .gap(12.0)
        .child(
            row()
                .items_center()
                .gap(8.0)
                .child(
                    el().w(212.0).child(
                        TextInput::new(&s.cidr_edit)
                            .placeholder("192.168.1.0/24")
                            .label("Subnet CIDR or IP range")
                            .width(None)
                            .on_edit(|s: &mut AppState| &mut s.cidr_edit)
                            .build(k),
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
                .child(if !scan_meta.is_empty() {
                    text(scan_meta).font(k.ty.mono).color(k.c.text_faint)
                } else {
                    el()
                }),
        )
        .child(
            row()
                .items_center()
                .gap(8.0)
                .child(
                    el().key("creds-toggle")
                        .role("button")
                        .label("Credentials")
                        .focusable(true)
                        .cursor(Cursor::Pointer)
                        .h(32.0)
                        .px(12.0)
                        .radius(8.0)
                        .fill(if s.show_options {
                            k.c.layer_02
                        } else {
                            k.c.layer_01
                        })
                        .border(
                            1.0,
                            if s.show_options {
                                k.c.border_base
                            } else {
                                k.c.border_muted
                            },
                        )
                        .on_press(|s: &mut AppState| {
                            s.main_view = MainView::Phones;
                            s.show_options = !s.show_options;
                        })
                        .child(
                            row()
                                .items_center()
                                .gap(8.0)
                                .child(icon(&icons::KEY, 14.0).color(k.c.icon_muted))
                                .child(text(user_label).font(k.ty.small_medium).color(k.c.text_base)),
                        ),
                )
                .child(
                    el().key("theme-toggle")
                        .role("button")
                        .label(theme_label)
                        .focusable(true)
                        .cursor(Cursor::Pointer)
                        .size(32.0, 32.0)
                        .center()
                        .radius(8.0)
                        .fill(k.c.layer_01)
                        .border(1.0, k.c.border_muted)
                        .on_press(|s: &mut AppState| s.dark = !s.dark)
                        .child(icon(theme_icon, 15.0).color(k.c.text_muted)),
                ),
        );

    let progress_thread = if s.scanning && s.scan_total > 0 {
        let pct = (s.scan_done as f32 / s.scan_total as f32).clamp(0.02, 1.0);
        row()
            .w_full()
            .h(2.0)
            .fill(k.c.border_muted)
            .child(el().h(2.0).grow(pct).fill(accent))
            .child(el().h(2.0).grow(1.0 - pct).fill(Color::TRANSPARENT))
    } else {
        hairline_h(k)
    };

    col()
        .w_full()
        .fill(k.c.bg_deep)
        .child(
            row()
                .w_full()
                .h(56.0)
                .items_center()
                .child(brand_zone)
                .child(hairline_v(k))
                .child(center_bar),
        )
        .child(progress_thread)
}

fn nav_rail(s: &AppState, k: &Kit) -> El {
    let count_of = |f: NavFilter| s.devices.iter().filter(|d| f.matches(d)).count();

    let views_group = col()
        .w_full()
        .gap(4.0)
        .child(
            el().px(10.0)
                .pb(4.0)
                .child(text("Workspace").font(k.ty.small_medium).color(k.c.text_faint)),
        )
        .child(nav_row(
            "nav-phones",
            Some(&icons::PHONE),
            "Phones",
            Some(s.devices.len()),
            s.main_view == MainView::Phones,
            k,
            |s| s.main_view = MainView::Phones,
        ))
        .child(nav_row(
            "nav-log",
            Some(&icons::LIST),
            "Activity log",
            Some(s.logs.len()),
            s.main_view == MainView::ActivityLog,
            k,
            |s| s.main_view = MainView::ActivityLog,
        ))
        .child(nav_row(
            "nav-cli",
            Some(&icons::TERMINAL),
            "CLI / curl",
            None,
            s.main_view == MainView::CliPreview,
            k,
            |s| s.main_view = MainView::CliPreview,
        ));

    let vendors_group = col()
        .w_full()
        .gap(4.0)
        .child(
            el().px(10.0)
                .pb(4.0)
                .child(text("Vendors").font(k.ty.small_medium).color(k.c.text_faint)),
        )
        .child(nav_row(
            "filter-voip",
            None,
            "All VoIP",
            Some(count_of(NavFilter::AllVoip)),
            s.nav_filter == NavFilter::AllVoip,
            k,
            |s| {
                s.nav_filter = NavFilter::AllVoip;
                s.main_view = MainView::Phones;
            },
        ))
        .child(nav_row(
            "filter-fanvil",
            None,
            "Fanvil",
            Some(count_of(NavFilter::Vendor(PhoneVendor::Fanvil))),
            s.nav_filter == NavFilter::Vendor(PhoneVendor::Fanvil),
            k,
            |s| {
                s.nav_filter = NavFilter::Vendor(PhoneVendor::Fanvil);
                s.main_view = MainView::Phones;
            },
        ))
        .child(nav_row(
            "filter-grandstream",
            None,
            "Grandstream",
            Some(count_of(NavFilter::Vendor(PhoneVendor::Grandstream))),
            s.nav_filter == NavFilter::Vendor(PhoneVendor::Grandstream),
            k,
            |s| {
                s.nav_filter = NavFilter::Vendor(PhoneVendor::Grandstream);
                s.main_view = MainView::Phones;
            },
        ))
        .child(nav_row(
            "filter-snom",
            None,
            "Snom",
            Some(count_of(NavFilter::Vendor(PhoneVendor::Snom))),
            s.nav_filter == NavFilter::Vendor(PhoneVendor::Snom),
            k,
            |s| {
                s.nav_filter = NavFilter::Vendor(PhoneVendor::Snom);
                s.main_view = MainView::Phones;
            },
        ))
        .child(nav_row(
            "filter-poly",
            None,
            "Poly",
            Some(count_of(NavFilter::Vendor(PhoneVendor::Poly))),
            s.nav_filter == NavFilter::Vendor(PhoneVendor::Poly),
            k,
            |s| {
                s.nav_filter = NavFilter::Vendor(PhoneVendor::Poly);
                s.main_view = MainView::Phones;
            },
        ))
        .child(nav_row(
            "filter-yealink",
            None,
            "Yealink",
            Some(count_of(NavFilter::Vendor(PhoneVendor::Yealink))),
            s.nav_filter == NavFilter::Vendor(PhoneVendor::Yealink),
            k,
            |s| {
                s.nav_filter = NavFilter::Vendor(PhoneVendor::Yealink);
                s.main_view = MainView::Phones;
            },
        ))
        .child(nav_row(
            "filter-all",
            None,
            "All HTTP",
            Some(count_of(NavFilter::AllHttp)),
            s.nav_filter == NavFilter::AllHttp,
            k,
            |s| {
                s.nav_filter = NavFilter::AllHttp;
                s.main_view = MainView::Phones;
            },
        ));

    col()
        .w(208.0)
        .h_full()
        .padding(12.0)
        .gap(20.0)
        .fill(k.c.bg_deep)
        .child(views_group)
        .child(hairline_h(k))
        .child(vendors_group)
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
                .h(48.0)
                .pr(20.0)
                .items_center()
                .fill(row_fill)
                .on_press(move |s: &mut AppState| s.active_ip = Some(ip_focus.clone()))
                // Signature: 2pt vertical signal-teal rail on active row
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
                            el().w(104.0).child(
                                el().px(8.0)
                                    .h(24.0)
                                    .center()
                                    .radius(6.0)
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
                                .w(124.0)
                                .truncate(),
                        )
                        .child(
                            text(dev.mac.as_deref().unwrap_or("—"))
                                .font(k.ty.mono)
                                .color(k.c.text_muted)
                                .w(148.0)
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
                                .w(80.0)
                                .truncate(),
                        )
                        .child(
                            row()
                                .w(112.0)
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
                                .w(116.0)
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

fn options_tray(s: &AppState, k: &Kit) -> El {
    let row1 = row()
        .w_full()
        .items_end()
        .gap(12.0)
        .child(
            col()
                .w(140.0)
                .gap(4.0)
                .child(text("Username").font(k.ty.small).color(k.c.text_muted))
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
                .w(140.0)
                .gap(4.0)
                .child(text("Password").font(k.ty.small).color(k.c.text_muted))
                .child(
                    TextInput::new(&s.pass_edit)
                        .placeholder("admin")
                        .label("Phone password")
                        .secure()
                        .width(None)
                        .on_edit(|s: &mut AppState| &mut s.pass_edit)
                        .build(k),
                ),
        )
        .child(
            col()
                .gap(4.0)
                .child(text("Presets").font(k.ty.small).color(k.c.text_muted))
                .child(
                    row()
                        .gap(8.0)
                        .child(preset_chip("preset-admin", "admin/admin", k, |s| {
                            s.set_preset_creds("admin", "admin")
                        }))
                        .child(preset_chip("preset-poly", "Polycom/456", k, |s| {
                            s.set_preset_creds("Polycom", "456")
                        })),
                ),
        )
        .child(
            col()
                .grow(1.0)
                .shrink()
                .gap(4.0)
                .child(
                    text("Config file (optional)")
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                )
                .child(
                    TextInput::new(&s.file_edit)
                        .placeholder("Blank for 3CX token URL")
                        .label("Config filename")
                        .width(None)
                        .on_edit(|s: &mut AppState| &mut s.file_edit)
                        .build(k),
                ),
        );

    let row2 = row()
        .w_full()
        .items_center()
        .justify_between()
        .gap(16.0)
        .child(
            row()
                .items_center()
                .gap(12.0)
                .child(text("Fanvil mode").font(k.ty.small).color(k.c.text_muted))
                .child(
                    seg_track(k)
                        .w(248.0)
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
                .items_center()
                .gap(16.0)
                .child(
                    Checkbox::new(s.enable_pnp)
                        .label("SIP PnP (224.0.1.75)")
                        .on_toggle(|s: &mut AppState| s.enable_pnp = !s.enable_pnp)
                        .build(k),
                )
                .child(
                    Checkbox::new(s.reboot_after)
                        .label("Reboot after apply")
                        .on_toggle(|s: &mut AppState| s.reboot_after = !s.reboot_after)
                        .build(k),
                )
                .child(
                    Checkbox::new(s.probe_during_scan)
                        .label("Probe login on scan")
                        .on_toggle(|s: &mut AppState| s.probe_during_scan = !s.probe_during_scan)
                        .build(k),
                ),
        );

    col()
        .w_full()
        .fill(k.c.bg_deep)
        .child(hairline_h(k))
        .child(
            col()
                .w_full()
                .px(20.0)
                .py(12.0)
                .gap(12.0)
                .child(row1)
                .child(row2),
        )
}

fn provisioning_dock(s: &AppState, k: &Kit) -> El {
    let selected_count = s
        .devices
        .iter()
        .filter(|d| d.selected && s.nav_filter.matches(d))
        .count();
    let cta_label = if selected_count > 0 {
        format!("Provision selected ({selected_count})")
    } else {
        "Provision all".to_string()
    };
    let chevron = if s.show_options {
        &icons::CHEVRON_DOWN
    } else {
        &icons::CHEVRON_UP
    };

    col()
        .w_full()
        .fill(k.c.bg_deep)
        .child(hairline_h(k))
        .child(
            row()
                .w_full()
                .h(60.0)
                .px(20.0)
                .items_center()
                .gap(12.0)
                .child(
                    row()
                        .items_center()
                        .gap(8.0)
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                        .child(
                            text("3CX server")
                                .font(k.ty.small_medium)
                                .color(k.c.text_muted),
                        )
                        .child(
                            el().grow(1.0).shrink().min_w(160.0).child(
                                TextInput::new(&s.server_edit)
                                    .placeholder("192.168.1.50 or https://pbx/provisioning/...")
                                    .label("3CX PBX IP or URL")
                                    .width(None)
                                    .on_edit(|s: &mut AppState| &mut s.server_edit)
                                    .build(k),
                            ),
                        ),
                )
                .child(
                    seg_track(k)
                        .w(248.0)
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
                )
                .child(
                    el().key("options-toggle")
                        .role("button")
                        .label("Options")
                        .focusable(true)
                        .cursor(Cursor::Pointer)
                        .h(32.0)
                        .px(12.0)
                        .radius(8.0)
                        .fill(if s.show_options {
                            k.c.layer_02
                        } else {
                            k.c.layer_01
                        })
                        .border(
                            1.0,
                            if s.show_options {
                                k.c.border_base
                            } else {
                                k.c.border_muted
                            },
                        )
                        .on_press(|s: &mut AppState| s.show_options = !s.show_options)
                        .child(
                            row()
                                .items_center()
                                .gap(6.0)
                                .child(icon(&icons::SLIDERS, 14.0).color(k.c.icon_muted))
                                .child(
                                    text("Options")
                                        .font(k.ty.small_medium)
                                        .color(k.c.text_base),
                                )
                                .child(icon(chevron, 14.0).color(k.c.icon_muted)),
                        ),
                )
                .child(
                    Button::new(cta_label)
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Regular)
                        .on_press(|s: &mut AppState| s.apply_primary())
                        .build(k),
                ),
        )
}

fn phones_view(s: &AppState, k: &Kit) -> El {
    let visible = s.filtered_devices();
    let total = visible.len();
    let ready = visible
        .iter()
        .filter(|d| d.status == DeviceStatus::Ready)
        .count();
    let provisioned = visible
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
                    text(s.nav_filter.title())
                        .font(TextStyle::new(15.0, 500.0).lh(20.0))
                        .color(k.c.text_base),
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
                            let f = s.nav_filter;
                            for d in &mut s.devices {
                                if f.matches(d) {
                                    d.selected = true;
                                }
                            }
                        })
                        .build(k),
                )
                .child(
                    Button::new("Clear")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut AppState| {
                            let f = s.nav_filter;
                            for d in &mut s.devices {
                                if f.matches(d) {
                                    d.selected = false;
                                }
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
                .w(104.0),
        )
        .child(
            text("IP address")
                .font(k.ty.small_medium)
                .color(k.c.text_faint)
                .w(124.0),
        )
        .child(
            text("MAC address")
                .font(k.ty.small_medium)
                .color(k.c.text_faint)
                .w(148.0),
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
                .w(80.0),
        )
        .child(
            text("Status")
                .font(k.ty.small_medium)
                .color(k.c.text_faint)
                .w(112.0),
        )
        .child(
            row()
                .w(116.0)
                .justify_end()
                .child(
                    text("Actions")
                        .font(k.ty.small_medium)
                        .color(k.c.text_faint),
                ),
        );

    let list_body: El = if visible.is_empty() {
        let hint = format!(
            "Detected subnets: {}",
            s.local_subnets.join(", ")
        );
        col()
            .w_full()
            .grow(1.0)
            .center()
            .gap(10.0)
            .padding(24.0)
            .child(
                el().size(44.0, 44.0)
                    .radius(12.0)
                    .center()
                    .fill(k.c.layer_01)
                    .border(1.0, k.c.border_muted)
                    .child(icon(&icons::RADAR, 20.0).color(k.c.text_muted)),
            )
            .child(
                text(if s.devices.is_empty() {
                    "No phones discovered yet"
                } else {
                    "No phones match this vendor filter"
                })
                .font(TextStyle::new(15.0, 500.0).lh(20.0))
                .color(k.c.text_base),
            )
            .child(
                text(if s.devices.is_empty() {
                    "Click Scan network above to find Fanvil, Grandstream, Snom, Poly, and Yealink phones"
                } else {
                    "Switch to All VoIP in the sidebar to see every discovered phone"
                })
                .font(k.ty.small)
                .color(k.c.text_muted),
            )
            .child(text(hint).font(k.ty.mono).color(k.c.text_faint))
    } else {
        let mut sc = col().key("phones-scroll").w_full().grow(1.0).min_h(0.0);
        for dev in visible {
            let is_active = s.active_device().is_some_and(|a| a.ip == dev.ip);
            sc = sc.child(phone_row(dev, is_active, s.dark, k));
        }
        sc.scroll(ScrollSpec { stick_bottom: false }).scroll_bar(k)
    };

    let mut page = col()
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .fill(k.c.bg_base)
        .child(toolbar)
        .child(hairline_h(k))
        .child(table_hdr)
        .child(hairline_h(k))
        .child(list_body)
        .child(if s.show_options {
            options_tray(s, k).key("options-tray")
        } else {
            el().key("options-tray-empty")
        });
    page = page.child(provisioning_dock(s, k).key("prov-dock"));
    page
}

fn activity_log_view(s: &AppState, k: &Kit) -> El {
    let header = row()
        .w_full()
        .h(48.0)
        .px(20.0)
        .items_center()
        .justify_between()
        .child(
            row()
                .items_center()
                .gap(12.0)
                .child(
                    text("Activity log")
                        .font(TextStyle::new(15.0, 500.0).lh(20.0))
                        .color(k.c.text_base),
                )
                .child(
                    text(format!("{} entries", s.logs.len()))
                        .font(k.ty.mono)
                        .color(k.c.text_faint),
                ),
        )
        .child(
            Button::new("Clear log")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut AppState| s.logs.clear())
                .build(k),
        );

    let mut log_col = col()
        .key("full-log-scroll")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .gap(6.0);
    for line in &s.logs {
        log_col = log_col.child(
            text(line)
                .font(k.ty.mono)
                .color(k.c.text_muted)
                .selectable(true),
        );
    }

    col()
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .fill(k.c.bg_base)
        .child(header)
        .child(hairline_h(k))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .px(20.0)
                .py(16.0)
                .child(
                    el().w_full()
                        .grow(1.0)
                        .min_h(0.0)
                        .padding(16.0)
                        .radius(8.0)
                        .fill(k.c.bg_deep)
                        .border(1.0, k.c.border_muted)
                        .child(log_col.scroll(ScrollSpec { stick_bottom: true }).scroll_bar(k)),
                ),
        )
}

fn cli_preview_view(s: &AppState, k: &Kit) -> El {
    let active_ip = s.active_device().map(|d| d.ip.as_str()).unwrap_or("");
    let header = row()
        .w_full()
        .h(48.0)
        .px(20.0)
        .items_center()
        .justify_between()
        .child(
            text("CLI / curl")
                .font(TextStyle::new(15.0, 500.0).lh(20.0))
                .color(k.c.text_base),
        )
        .child(
            text(
                s.active_device()
                    .map(|d| format!("Target: {} ({})", d.ip, d.vendor_kind.short_tag()))
                    .unwrap_or_else(|| "Target: <PHONE_IP>".to_string()),
            )
            .font(k.ty.mono)
            .color(k.c.text_faint),
        );

    let mut device_chips = row().w_full().gap(8.0);
    for d in &s.devices {
        let is_active = d.ip == active_ip;
        let ip_click = d.ip.clone();
        let chip_label = format!("{} · {}", d.vendor_kind.short_tag(), d.ip);
        device_chips = device_chips.child(
            el().key(format!("cli-chip-{}", d.ip))
                .role("button")
                .label(chip_label.clone())
                .focusable(true)
                .cursor(Cursor::Pointer)
                .h(28.0)
                .px(12.0)
                .center()
                .radius(6.0)
                .fill(if is_active { k.c.layer_03 } else { k.c.layer_01 })
                .border(
                    1.0,
                    if is_active {
                        k.c.border_base
                    } else {
                        k.c.border_muted
                    },
                )
                .on_press(move |s: &mut AppState| s.active_ip = Some(ip_click.clone()))
                .child(
                    text(chip_label)
                        .font(k.ty.small_medium)
                        .color(if is_active { k.c.text_base } else { k.c.text_muted }),
                ),
        );
    }

    let (sample_ip, vendor) = s
        .active_device()
        .map(|d| (d.ip.as_str(), d.vendor_kind))
        .unwrap_or(("<PHONE_IP>", PhoneVendor::Fanvil));
    let cmds = generate_vendor_cli_commands(vendor, sample_ip, &s.creds(), &s.prov_cfg());

    let cli_col = col()
        .key("full-cli-scroll")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .child(
            text(cmds)
                .font(TextStyle::new(13.0, 400.0).mono().lh(20.0))
                .color(k.c.text_base)
                .selectable(true),
        );

    let mut content = col()
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .px(20.0)
        .py(16.0)
        .gap(12.0);
    if !s.devices.is_empty() {
        content = content.child(device_chips);
    }
    content = content.child(
        el().w_full()
            .grow(1.0)
            .min_h(0.0)
            .padding(16.0)
            .radius(8.0)
            .fill(k.c.bg_deep)
            .border(1.0, k.c.border_muted)
            .child(cli_col.scroll(ScrollSpec { stick_bottom: false }).scroll_bar(k)),
    );

    col()
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .fill(k.c.bg_base)
        .child(header)
        .child(hairline_h(k))
        .child(content)
}

fn footer_bar(s: &AppState, k: &Kit) -> El {
    let accent = signal_accent(s.dark);
    let status_dot = if s.scanning {
        accent
    } else {
        led_color(DeviceStatus::Provisioned, s.dark)
    };
    let selected_n = s.devices.iter().filter(|d| d.selected).count();
    let status_text = if s.scanning {
        format!("Scanning {} / {} hosts", s.scan_done, s.scan_total)
    } else {
        format!(
            "Idle — {}  ·  {selected_n} selected",
            s.cidr_edit.text.trim()
        )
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
    let mut k = Kit::from_palette(rune_kit::PaletteSeed { bg, fg, accent });

    // Upgrade typography scale for IBM Plex Sans + JetBrains Mono (no cramped 11pt labels)
    k.ty.small = TextStyle::new(12.0, 400.0).lh(16.0);
    k.ty.small_medium = TextStyle::new(12.0, 500.0).lh(16.0);
    k.ty.ui = TextStyle::new(13.5, 400.0).lh(20.0);
    k.ty.ui_medium = TextStyle::new(13.5, 500.0).lh(20.0);
    k.ty.body = TextStyle::new(14.0, 400.0).lh(21.0);
    k.ty.body_medium = TextStyle::new(14.0, 500.0).lh(21.0);
    k.ty.mono = TextStyle::new(12.5, 400.0).mono().lh(18.0);

    let main_pane = match s.main_view {
        MainView::Phones => phones_view(s, &k).key("main-phones"),
        MainView::ActivityLog => activity_log_view(s, &k).key("main-log"),
        MainView::CliPreview => cli_preview_view(s, &k).key("main-cli"),
    };

    let workspace = col()
        .grow(1.0)
        .shrink()
        .min_w(0.0)
        .h_full()
        .child(main_pane);

    col()
        .w_full()
        .h_full()
        .fill(k.c.bg_base)
        .child(top_command_bar(s, &k))
        .child(
            row()
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .child(nav_rail(s, &k))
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
        (1200.0, 760.0),
        AppState::new,
        view,
    );
    spec.min_size = Some((920.0, 600.0));
    spec.fonts = APP_FONTS;
    spec.families = ("IBM Plex Sans", "JetBrains Mono");
    spec.setup = Some(setup);
    spec.poll = Some(poll);
    spec.scenes = &[
        ("demo", |s| s.seed_demo()),
        ("demo_options", |s| {
            s.seed_demo();
            s.show_options = true;
        }),
        ("demo_light", |s| {
            s.seed_demo();
            s.dark = false;
        }),
        ("demo_cli", |s| {
            s.seed_demo();
            s.main_view = MainView::CliPreview;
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

        // Footer link exists and exposes ahmedfayaz.com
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

        // Options tray toggle + Polycom/456 preset
        let (ox, oy) = rt.find("options-toggle").expect("options-toggle exists");
        rt.pointer_down(ox, oy);
        rt.pointer_up(ox, oy);
        rt.frame(1.0 / 60.0);
        assert!(rt.state.show_options);

        let (cx, cy) = rt.find("preset-poly").expect("preset-poly exists");
        rt.pointer_down(cx, cy);
        rt.pointer_up(cx, cy);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.user_edit.text, "Polycom");
        assert_eq!(rt.state.pass_edit.text, "456");

        // Vendor filter row
        let (fx, fy) = rt.find("filter-fanvil").expect("filter-fanvil exists");
        rt.pointer_down(fx, fy);
        rt.pointer_up(fx, fy);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.nav_filter, NavFilter::Vendor(PhoneVendor::Fanvil));

        // Main view navigation: CLI -> Log -> Phones
        let (tx, ty) = rt.find("nav-cli").expect("nav-cli exists");
        rt.pointer_down(tx, ty);
        rt.pointer_up(tx, ty);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.main_view, MainView::CliPreview);

        let (lx, ly) = rt.find("nav-log").expect("nav-log exists");
        rt.pointer_down(lx, ly);
        rt.pointer_up(lx, ly);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.main_view, MainView::ActivityLog);

        let (nx, ny) = rt.find("nav-phones").expect("nav-phones exists");
        rt.pointer_down(nx, ny);
        rt.pointer_up(nx, ny);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.main_view, MainView::Phones);

        // Theme toggle
        let (thx, thy) = rt.find("theme-toggle").expect("theme-toggle exists");
        rt.pointer_down(thx, thy);
        rt.pointer_up(thx, thy);
        rt.frame(1.0 / 60.0);
        assert!(!rt.state.dark);
    }
}
