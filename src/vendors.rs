use reqwest::Method;
use reqwest::header::CONTENT_TYPE;
use serde::{Deserialize, Serialize};

use crate::fanvil::{
    AuthKind, Credentials, FirmwareGen, ProbeResult, ProvisionConfig, ProvisionProtocol,
    ProvisionOutcome, build_http_client, encode_component, extract_html_metadata,
    generate_cli_commands as fanvil_cli_commands, normalize_3cx_target, phone_base_url,
    probe_phone as fanvil_probe, apply_provision as fanvil_apply, send_authed, url_encode_form,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PhoneVendor {
    Fanvil,
    Grandstream,
    Snom,
    Poly,
    Yealink,
    Unknown,
}

impl PhoneVendor {
    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fanvil" => Some(Self::Fanvil),
            "grandstream" | "gs" => Some(Self::Grandstream),
            "snom" => Some(Self::Snom),
            "poly" | "polycom" => Some(Self::Poly),
            "yealink" | "yl" => Some(Self::Yealink),
            "unknown" | "other" => Some(Self::Unknown),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Fanvil => "Fanvil",
            Self::Grandstream => "Grandstream",
            Self::Snom => "Snom",
            Self::Poly => "Poly",
            Self::Yealink => "Yealink",
            Self::Unknown => "Unknown",
        }
    }

    pub fn short_tag(self) -> &'static str {
        match self {
            Self::Fanvil => "Fanvil",
            Self::Grandstream => "Grandstream",
            Self::Snom => "Snom",
            Self::Poly => "Poly",
            Self::Yealink => "Yealink",
            Self::Unknown => "HTTP",
        }
    }

    pub fn default_credentials(self) -> (&'static str, &'static str) {
        match self {
            Self::Poly => ("Polycom", "456"),
            _ => ("admin", "admin"),
        }
    }

    pub fn supports_http_provision(self) -> bool {
        !matches!(self, Self::Yealink | Self::Unknown)
    }

    pub fn oui_prefixes(self) -> &'static [&'static str] {
        match self {
            Self::Fanvil => &["0C:38:3E", "00:A8:59"],
            Self::Grandstream => &["00:0B:82", "C0:74:AD", "EC:74:D7"],
            Self::Snom => &["00:04:13"],
            Self::Poly => &["00:04:F2", "64:16:7F", "48:25:67"],
            Self::Yealink => &["00:15:65", "80:5E:C0", "80:5E:0C", "24:9A:D8", "C4:FC:22"],
            Self::Unknown => &[],
        }
    }

    pub fn from_mac(mac: &str) -> Option<Self> {
        let norm = crate::network::normalize_mac(mac)?;
        for v in [
            Self::Fanvil,
            Self::Grandstream,
            Self::Snom,
            Self::Poly,
            Self::Yealink,
        ] {
            if v.oui_prefixes().iter().any(|oui| norm.starts_with(oui)) {
                return Some(v);
            }
        }
        None
    }

    pub fn from_http_fingerprint(
        server_hdr: &str,
        www_auth: &str,
        body: &str,
    ) -> (Self, Option<String>) {
        let combined = format!(
            "{}\n{}\n{}",
            server_hdr.to_ascii_lowercase(),
            www_auth.to_ascii_lowercase(),
            body.to_ascii_lowercase()
        );

        let (meta_model, _, _, _) = extract_html_metadata(body);

        if [
            "fanvil",
            "currentstat.htm",
            "cgi-bin/webconfig",
            "configmanapp",
            "xmlservice",
            "ftp_autoserver_r",
            "fanvilconfiguration",
        ]
        .iter()
        .any(|m| combined.contains(m))
        {
            return (Self::Fanvil, meta_model);
        }

        if [
            "grandstream",
            "cgi-bin/dologin",
            "api.values.get",
            "grp26",
            "gxp16",
            "gxp17",
            "gxp21",
            "wp810",
            "wp820",
        ]
        .iter()
        .any(|m| combined.contains(m))
        {
            let m = meta_model.or_else(|| {
                find_model_token(
                    body,
                    &[
                        "GRP2636", "GRP2634", "GRP2624", "GRP2616", "GRP2615", "GRP2614",
                        "GRP2613", "GRP2612", "GRP2604", "GRP2603", "GRP2602", "GRP2601",
                        "GXP2170", "GXP2160", "GXP2140", "GXP2135", "GXP2130", "GXP1782",
                        "GXP1780", "GXP1760", "GXP1630", "GXP1628", "GXP1625", "GXP1620",
                        "GXP1615", "GXP1610", "WP820", "WP810",
                    ],
                )
            });
            return (Self::Grandstream, m);
        }

        if ["snom", "dummy.htm", "advanced_update.htm", "snomd"]
            .iter()
            .any(|m| combined.contains(m))
        {
            let m = meta_model.or_else(|| {
                find_model_token(
                    body,
                    &[
                        "D865", "D862", "D815", "D812", "D785", "D765", "D735", "D717", "D715",
                        "D713", "D712", "D385", "D375", "D345", "D315", "D120",
                    ],
                )
            });
            return (Self::Snom, m);
        }

        if [
            "polycom",
            "poly ",
            "poly-",
            "vvx ",
            "vvx150",
            "vvx250",
            "vvx350",
            "vvx450",
            "ccx ",
            "edge e",
            "api/v1/mgmt",
        ]
        .iter()
        .any(|m| combined.contains(m))
        {
            let m = meta_model.or_else(|| {
                find_model_token(
                    body,
                    &[
                        "VVX 601", "VVX 501", "VVX 450", "VVX 411", "VVX 401", "VVX 350",
                        "VVX 311", "VVX 301", "VVX 250", "VVX 150", "VVX450", "VVX350",
                        "VVX250", "VVX150", "CCX 600", "CCX 500", "CCX 400", "CCX 350",
                        "Edge E550", "Edge E450", "Edge E350", "Edge E220", "Edge E100",
                    ],
                )
            });
            return (Self::Poly, m);
        }

        if ["yealink", "sip-t", "y0000000", "yealink.com"]
            .iter()
            .any(|m| combined.contains(m))
        {
            let m = meta_model.or_else(|| {
                find_model_token(
                    body,
                    &[
                        "SIP-T58W", "SIP-T57W", "SIP-T54W", "SIP-T53W", "SIP-T48U", "SIP-T46U",
                        "SIP-T43U", "SIP-T42U", "SIP-T48S", "SIP-T46S", "SIP-T42S", "SIP-T41S",
                        "SIP-T33G", "SIP-T31G", "SIP-T31P", "SIP-T30P", "T58W", "T57W", "T54W",
                        "T53W", "T48U", "T46U", "T43U", "T42U", "T48S", "T46S", "T42S", "T41S",
                        "T33G", "T31G", "T31P", "T30P", "T29G", "T27G", "T23G", "T21P",
                    ],
                )
            });
            return (Self::Yealink, m);
        }

        (Self::Unknown, meta_model)
    }
}

fn find_model_token(text: &str, models: &[&str]) -> Option<String> {
    let upper = text.to_ascii_uppercase();
    for m in models {
        let mu = m.to_ascii_uppercase();
        if let Some(pos) = upper.find(&mu) {
            let before_ok = pos == 0 || !upper.as_bytes()[pos - 1].is_ascii_alphanumeric();
            let after_idx = pos + mu.len();
            let after_ok = after_idx >= upper.len()
                || !upper.as_bytes()[after_idx].is_ascii_alphanumeric();
            if before_ok && after_ok {
                return Some((*m).to_string());
            }
        }
    }
    None
}

pub async fn probe_device(
    vendor: PhoneVendor,
    ip: &str,
    port: u16,
    https: bool,
    creds: &Credentials,
) -> Result<ProbeResult, String> {
    match vendor {
        PhoneVendor::Fanvil => fanvil_probe(ip, port, https, creds).await,
        PhoneVendor::Grandstream => probe_grandstream(ip, port, https, creds).await,
        PhoneVendor::Snom => probe_snom(ip, port, https, creds).await,
        PhoneVendor::Poly => probe_poly(ip, port, https, creds).await,
        PhoneVendor::Yealink => probe_yealink(ip, port, https, creds).await,
        PhoneVendor::Unknown => {
            let pr = fanvil_probe(ip, port, https, creds).await?;
            Ok(pr)
        }
    }
}

pub async fn apply_device_provision(
    vendor: PhoneVendor,
    ip: &str,
    port: u16,
    https: bool,
    creds: &Credentials,
    cfg: &ProvisionConfig,
) -> Result<ProvisionOutcome, String> {
    match vendor {
        PhoneVendor::Fanvil | PhoneVendor::Unknown => {
            fanvil_apply(ip, port, https, creds, cfg).await
        }
        PhoneVendor::Grandstream => apply_grandstream(ip, port, https, creds, cfg).await,
        PhoneVendor::Snom => apply_snom(ip, port, https, creds, cfg).await,
        PhoneVendor::Poly => apply_poly(ip, port, https, creds, cfg).await,
        PhoneVendor::Yealink => apply_yealink(ip, port, https, creds, cfg).await,
    }
}

// ---------------------------------------------------------------------------
// Grandstream (GRP / GXP / WP series)
// ---------------------------------------------------------------------------

fn grandstream_proto_code(p: ProvisionProtocol) -> &'static str {
    match p {
        ProvisionProtocol::Tftp => "0",
        ProvisionProtocol::Http => "1",
        ProvisionProtocol::Https => "2",
        ProvisionProtocol::Ftp => "3",
    }
}

async fn gs_login(client: &reqwest::Client, base: &str, creds: &Credentials) -> Result<Option<String>, String> {
    let body = url_encode_form(&[
        ("username".to_string(), creds.username.clone()),
        ("password".to_string(), creds.password.clone()),
    ]);
    let resp = client
        .post(format!("{base}/cgi-bin/dologin"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .map_err(|e| format!("Grandstream dologin failed: {e}"))?;

    if !resp.status().is_success() {
        return Ok(None);
    }

    let text = resp.text().await.unwrap_or_default();
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) {
        let ok = json
            .get("response")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("success"));
        if ok {
            let sid = json
                .get("body")
                .and_then(|b| b.get("sid"))
                .and_then(|s| s.as_str())
                .or_else(|| json.get("sid").and_then(|s| s.as_str()))
                .unwrap_or("")
                .to_string();
            return Ok(Some(sid));
        }
        return Ok(None);
    }

    let low = text.to_ascii_lowercase();
    if low.contains("success") || low.contains("sid") {
        Ok(Some(String::new()))
    } else {
        Ok(None)
    }
}

async fn probe_grandstream(
    ip: &str,
    port: u16,
    https: bool,
    creds: &Credentials,
) -> Result<ProbeResult, String> {
    let client = build_http_client(5)?;
    let base = phone_base_url(ip, port, https);
    let login = gs_login(&client, &base, creds).await?;

    let mut model = None;
    let mut firmware = None;
    let mut current_prov = None;

    let login_ok = login.is_some();
    if let Some(sid) = &login {
        let mut q = "request=P237:phone_model:firmware_version".to_string();
        if !sid.is_empty() {
            q.push_str(&format!("&sid={sid}"));
        }
        if let Ok(resp) = client
            .get(format!("{base}/cgi-bin/api-values.get?{q}"))
            .send()
            .await
            && resp.status().is_success()
            && let Ok(text) = resp.text().await
            && let Ok(json) = serde_json::from_str::<serde_json::Value>(&text)
        {
            let body = json.get("body").unwrap_or(&json);
            current_prov = body
                .get("P237")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            model = body
                .get("phone_model")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            firmware = body
                .get("firmware_version")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string);
        }
    }

    Ok(ProbeResult {
        ip: ip.to_string(),
        port,
        https,
        vendor_kind: PhoneVendor::Grandstream,
        is_fanvil: false,
        auth_kind: AuthKind::CookieSession,
        firmware_gen: FirmwareGen::GrandstreamCgi,
        login_ok,
        model,
        firmware,
        mac: None,
        current_provision_url: current_prov,
        message: if login_ok {
            "Authenticated via Grandstream /cgi-bin/dologin".to_string()
        } else {
            "Grandstream login rejected (check unit password)".to_string()
        },
    })
}

async fn apply_grandstream(
    ip: &str,
    port: u16,
    https: bool,
    creds: &Credentials,
    cfg: &ProvisionConfig,
) -> Result<ProvisionOutcome, String> {
    let target = normalize_3cx_target(cfg)?;
    let client = build_http_client(8)?;
    let base = phone_base_url(ip, port, https);

    let Some(sid) = gs_login(&client, &base, creds).await? else {
        return Ok(ProvisionOutcome {
            ok: false,
            strategy_used: "GrandstreamCgi".to_string(),
            http_status: Some(401),
            message: "Grandstream /cgi-bin/dologin rejected credentials".to_string(),
        });
    };

    let mut pairs = vec![
        ("P237".to_string(), target.full_url.clone()),
        (
            "P212".to_string(),
            grandstream_proto_code(target.protocol).to_string(),
        ),
        ("P194".to_string(), "1".to_string()),
    ];
    if !sid.is_empty() {
        pairs.push(("sid".to_string(), sid.clone()));
    }

    let post_resp = client
        .post(format!("{base}/cgi-bin/api.values.post"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(url_encode_form(&pairs))
        .send()
        .await
        .map_err(|e| format!("Grandstream api.values.post failed: {e}"))?;

    let mut status = post_resp.status();
    let mut ok = status.is_success();
    let mut used = "GrandstreamApiPost";

    if !ok {
        let mut encoded = String::new();
        encode_component(&target.full_url, &mut encoded);
        let fallback_url = format!(
            "{base}/cgi-bin/api-setting?action=setCfg&P237={encoded}&P212={}&P194=1",
            grandstream_proto_code(target.protocol)
        );
        if let Ok(fb) = client.get(&fallback_url).send().await {
            status = fb.status();
            ok = status.is_success();
            used = "GrandstreamApiSetting";
        }
    }

    let mut message = if ok {
        format!("Set P237 = {}", target.full_url)
    } else {
        format!("Grandstream provision failed (HTTP {status})")
    };

    if ok && cfg.reboot_after {
        let mut r_url = format!("{base}/cgi-bin/api-sys_operation?request=REBOOT");
        if !sid.is_empty() {
            r_url.push_str(&format!("&sid={sid}"));
        }
        match client.get(&r_url).send().await {
            Ok(r) if r.status().is_success() => message.push_str(" | Reboot sent"),
            _ => message.push_str(" | Reboot rejected"),
        }
    }

    Ok(ProvisionOutcome {
        ok,
        strategy_used: used.to_string(),
        http_status: Some(status.as_u16()),
        message,
    })
}

// ---------------------------------------------------------------------------
// Snom (D120 / D3xx / D7xx / D8xx)
// ---------------------------------------------------------------------------

async fn probe_snom(
    ip: &str,
    port: u16,
    https: bool,
    creds: &Credentials,
) -> Result<ProbeResult, String> {
    let client = build_http_client(5)?;
    let base = phone_base_url(ip, port, https);
    let (resp, auth_kind) = send_authed(
        &client,
        Method::GET,
        &format!("{base}/info.htm"),
        creds,
        None,
        None,
        None,
    )
    .await?;
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    let (mut model, firmware, mac, prov) = extract_html_metadata(&body);
    if model.is_none() {
        model = PhoneVendor::from_http_fingerprint("", "", &body).1;
    }

    let login_ok = status.is_success();
    Ok(ProbeResult {
        ip: ip.to_string(),
        port,
        https,
        vendor_kind: PhoneVendor::Snom,
        is_fanvil: false,
        auth_kind,
        firmware_gen: FirmwareGen::SnomDummyHtm,
        login_ok,
        model,
        firmware,
        mac,
        current_provision_url: prov,
        message: if login_ok {
            format!("Authenticated via {} (Snom HTTP)", auth_kind.label())
        } else {
            format!("Snom /info.htm returned HTTP {status}")
        },
    })
}

async fn apply_snom(
    ip: &str,
    port: u16,
    https: bool,
    creds: &Credentials,
    cfg: &ProvisionConfig,
) -> Result<ProvisionOutcome, String> {
    let target = normalize_3cx_target(cfg)?;
    let client = build_http_client(8)?;
    let base = phone_base_url(ip, port, https);

    let mut encoded = String::new();
    encode_component(&target.full_url, &mut encoded);
    let url = format!("{base}/dummy.htm?settings=save&setting_server={encoded}");

    let (resp, _) = send_authed(&client, Method::GET, &url, creds, None, None, None).await?;
    let status = resp.status();
    let ok = status.is_success();
    let mut message = if ok {
        format!("Saved setting_server = {}", target.full_url)
    } else {
        format!("Snom dummy.htm returned HTTP {status}")
    };

    if ok && cfg.reboot_after {
        match send_authed(
            &client,
            Method::POST,
            &format!("{base}/advanced_update.htm"),
            creds,
            Some("application/x-www-form-urlencoded"),
            Some("reboot=Reboot".to_string()),
            None,
        )
        .await
        {
            Ok((r, _)) if r.status().is_success() => message.push_str(" | Reboot sent"),
            _ => message.push_str(" | Reboot rejected"),
        }
    }

    Ok(ProvisionOutcome {
        ok,
        strategy_used: "SnomDummyHtm".to_string(),
        http_status: Some(status.as_u16()),
        message,
    })
}

// ---------------------------------------------------------------------------
// Poly / Polycom (VVX / CCX / Edge E)
// ---------------------------------------------------------------------------

async fn probe_poly(
    ip: &str,
    port: u16,
    https: bool,
    creds: &Credentials,
) -> Result<ProbeResult, String> {
    let client = build_http_client(5)?;
    let base = phone_base_url(ip, port, https);
    let (resp, auth_kind) = send_authed(
        &client,
        Method::GET,
        &format!("{base}/api/v1/mgmt/device/info"),
        creds,
        None,
        None,
        None,
    )
    .await?;

    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    let mut model = None;
    let mut firmware = None;
    let mut mac = None;

    if status.is_success()
        && let Ok(json) = serde_json::from_str::<serde_json::Value>(&body)
    {
        let data = json.get("data").unwrap_or(&json);
        model = data
            .get("ModelNumber")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        firmware = data
            .get("FirmwareRelease")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        mac = data
            .get("MACAddress")
            .and_then(|v| v.as_str())
            .and_then(crate::network::normalize_mac);
    }

    let login_ok = status.is_success();
    Ok(ProbeResult {
        ip: ip.to_string(),
        port,
        https,
        vendor_kind: PhoneVendor::Poly,
        is_fanvil: false,
        auth_kind,
        firmware_gen: FirmwareGen::PolyRestApi,
        login_ok,
        model,
        firmware,
        mac,
        current_provision_url: None,
        message: if login_ok {
            "Authenticated via Poly REST API (default Polycom/456)".to_string()
        } else {
            format!("Poly REST API returned HTTP {status} (check REST API enabled / creds)")
        },
    })
}

async fn apply_poly(
    ip: &str,
    port: u16,
    https: bool,
    creds: &Credentials,
    cfg: &ProvisionConfig,
) -> Result<ProvisionOutcome, String> {
    let target = normalize_3cx_target(cfg)?;
    let client = build_http_client(8)?;
    let base = phone_base_url(ip, port, https);
    let server_type = target.protocol.label();

    let payload = serde_json::json!({
        "data": {
            "device.set": "1",
            "device.prov.serverName.set": "1",
            "device.prov.serverName": target.full_url,
            "device.prov.serverType.set": "1",
            "device.prov.serverType": server_type
        }
    })
    .to_string();

    let (resp, _) = send_authed(
        &client,
        Method::POST,
        &format!("{base}/api/v1/mgmt/config/set"),
        creds,
        Some("application/json"),
        Some(payload),
        None,
    )
    .await?;

    let status = resp.status();
    let ok = status.is_success();
    let mut message = if ok {
        format!("Poly REST config/set -> {} ({server_type})", target.full_url)
    } else {
        format!("Poly REST config/set returned HTTP {status}")
    };

    if ok && cfg.reboot_after {
        match send_authed(
            &client,
            Method::POST,
            &format!("{base}/api/v1/mgmt/safeReboot"),
            creds,
            Some("application/json"),
            None,
            None,
        )
        .await
        {
            Ok((r, _)) if r.status().is_success() => message.push_str(" | Reboot sent"),
            _ => message.push_str(" | Reboot rejected"),
        }
    }

    Ok(ProvisionOutcome {
        ok,
        strategy_used: "PolyRestApi".to_string(),
        http_status: Some(status.as_u16()),
        message,
    })
}

// ---------------------------------------------------------------------------
// Yealink (T2x / T3x / T4x / T5x — discovery, login probe, reboot & .cfg)
// ---------------------------------------------------------------------------

async fn probe_yealink(
    ip: &str,
    port: u16,
    https: bool,
    creds: &Credentials,
) -> Result<ProbeResult, String> {
    let client = build_http_client(5)?;
    let base = phone_base_url(ip, port, https);
    let (resp, auth_kind) =
        send_authed(&client, Method::GET, &format!("{base}/"), creds, None, None, None).await?;
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    let (_, model) = PhoneVendor::from_http_fingerprint("", "", &body);
    let (_, firmware, mac, _) = extract_html_metadata(&body);

    Ok(ProbeResult {
        ip: ip.to_string(),
        port,
        https,
        vendor_kind: PhoneVendor::Yealink,
        is_fanvil: false,
        auth_kind,
        firmware_gen: FirmwareGen::YealinkCfgOnly,
        login_ok: status.is_success(),
        model,
        firmware,
        mac,
        current_provision_url: None,
        message: if status.is_success() {
            "Yealink detected (v84+ uses .cfg / DHCP 66 / Web UI; Action URI reboot supported)"
                .to_string()
        } else {
            format!("Yealink HTTP {status} (v84+ uses session login; use .cfg / Web UI)")
        },
    })
}

async fn apply_yealink(
    ip: &str,
    port: u16,
    https: bool,
    creds: &Credentials,
    cfg: &ProvisionConfig,
) -> Result<ProvisionOutcome, String> {
    let target = normalize_3cx_target(cfg)?;
    let client = build_http_client(6)?;
    let base = phone_base_url(ip, port, https);

    let mut msg = format!(
        "Yealink v84+ blocks stateless HTTP config writes. Copy the .cfg block in CLI / curl tab (static.auto_provision.server.url = {})",
        target.full_url
    );
    let mut http_status = None;

    if cfg.reboot_after {
        match send_authed(
            &client,
            Method::GET,
            &format!("{base}/servlet?key=Reboot"),
            creds,
            None,
            None,
            None,
        )
        .await
        {
            Ok((r, _)) => {
                http_status = Some(r.status().as_u16());
                if r.status().is_success() {
                    msg.push_str(" | Reboot Action URI sent");
                } else {
                    msg.push_str(&format!(" | Reboot URI HTTP {}", r.status()));
                }
            }
            Err(e) => msg.push_str(&format!(" | Reboot error: {e}")),
        }
    }

    Ok(ProvisionOutcome {
        ok: false,
        strategy_used: "YealinkManualCfg".to_string(),
        http_status,
        message: msg,
    })
}

// ---------------------------------------------------------------------------
// Vendor-specific CLI / curl generator
// ---------------------------------------------------------------------------

pub fn generate_vendor_cli_commands(
    vendor: PhoneVendor,
    ip: &str,
    creds: &Credentials,
    cfg: &ProvisionConfig,
) -> String {
    let target = normalize_3cx_target(cfg).unwrap_or_else(|_| crate::fanvil::NormalizedTarget {
        full_url: format!("{}://<3CX_PBX_IP>", cfg.protocol.scheme()),
        host_and_path: "<3CX_PBX_IP>".to_string(),
        protocol: cfg.protocol,
    });
    let server = if cfg.server_input.trim().is_empty() {
        "<3CX_PBX_IP>"
    } else {
        cfg.server_input.trim()
    };

    match vendor {
        PhoneVendor::Fanvil | PhoneVendor::Unknown => fanvil_cli_commands(ip, creds, cfg),
        PhoneVendor::Grandstream => {
            let p212 = grandstream_proto_code(target.protocol);
            format!(
                "# 1) VoIPconf CLI (Grandstream)\nvoipconf provision {ip} --vendor grandstream \\\n  --server \"{server}\" --proto {} --user \"{}\" --pass \"{}\"\n\n# 2) curl dologin + api.values.post (P237)\ncurl -sS -c /tmp/gs.ck -X POST \"http://{ip}/cgi-bin/dologin\" \\\n  -d \"username={}&password={}\"\ncurl -sS -b /tmp/gs.ck -X POST \"http://{ip}/cgi-bin/api.values.post\" \\\n  -d \"P237={}&P212={p212}&P194=1\"",
                target.protocol.scheme(),
                creds.username,
                creds.password,
                creds.username,
                creds.password,
                target.full_url,
            )
        }
        PhoneVendor::Snom => {
            let mut enc = String::new();
            encode_component(&target.full_url, &mut enc);
            format!(
                "# 1) VoIPconf CLI (Snom)\nvoipconf provision {ip} --vendor snom --server \"{server}\" --proto {} --user \"{}\" --pass \"{}\"\n\n# 2) curl dummy.htm (save setting_server)\ncurl -sS --anyauth -u \"{}:{}\" \\\n  \"http://{ip}/dummy.htm?settings=save&setting_server={enc}\"\n\n# 3) curl reboot (optional)\ncurl -sS --anyauth -u \"{}:{}\" -X POST -d \"reboot=Reboot\" \"http://{ip}/advanced_update.htm\"",
                target.protocol.scheme(),
                creds.username,
                creds.password,
                creds.username,
                creds.password,
                creds.username,
                creds.password,
            )
        }
        PhoneVendor::Poly => {
            let ptype = target.protocol.label();
            format!(
                "# 1) VoIPconf CLI (Poly / Polycom — default Polycom/456)\nvoipconf provision {ip} --vendor poly --server \"{server}\" --proto {} --user \"{}\" --pass \"{}\"\n\n# 2) curl REST API config/set\ncurl -sk -X POST \"https://{ip}/api/v1/mgmt/config/set\" \\\n  -u \"{}:{}\" -H \"Content-Type: application/json\" \\\n  -d '{{\"data\":{{\"device.set\":\"1\",\"device.prov.serverName.set\":\"1\",\"device.prov.serverName\":\"{}\",\"device.prov.serverType.set\":\"1\",\"device.prov.serverType\":\"{ptype}\"}}}}'\n\n# 3) curl safeReboot (optional)\ncurl -sk -X POST \"https://{ip}/api/v1/mgmt/safeReboot\" -u \"{}:{}\"",
                target.protocol.scheme(),
                creds.username,
                creds.password,
                creds.username,
                creds.password,
                target.full_url,
                creds.username,
                creds.password,
            )
        }
        PhoneVendor::Yealink => {
            format!(
                "# Yealink v84+ blocks stateless HTTP config writes.\n# Host this in <MAC>.cfg on your HTTP/TFTP server or paste in Web UI (Settings -> Auto Provision):\n#!version:1.0.0.1\nstatic.auto_provision.server.url = {}\nstatic.auto_provision.server.type = {}\n\n# Action URI Reboot (if Action URI enabled):\ncurl -sk --anyauth -u \"{}:{}\" \"http://{ip}/servlet?key=Reboot\"",
                target.full_url,
                if target.protocol == ProvisionProtocol::Https { "2" } else { "1" },
                creds.username,
                creds.password,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_http(
        handler: impl Fn(String) -> String + Send + Sync + 'static,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handler = std::sync::Arc::new(handler);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let h = handler.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let resp = h(req);
                    let _ = socket.write_all(resp.as_bytes()).await;
                });
            }
        });
        (port, handle)
    }

    #[test]
    fn test_multi_vendor_oui_and_http_fingerprint() {
        assert_eq!(PhoneVendor::from_mac("0C:38:3E:11:22:33"), Some(PhoneVendor::Fanvil));
        assert_eq!(PhoneVendor::from_mac("C0-74-AD-11-22-33"), Some(PhoneVendor::Grandstream));
        assert_eq!(PhoneVendor::from_mac("00:04:13:aa:bb:cc"), Some(PhoneVendor::Snom));
        assert_eq!(PhoneVendor::from_mac("64:16:7F:01:02:03"), Some(PhoneVendor::Poly));
        assert_eq!(PhoneVendor::from_mac("80:5E:C0:01:02:03"), Some(PhoneVendor::Yealink));
        assert_eq!(PhoneVendor::from_mac("AA:BB:CC:DD:EE:FF"), None);

        let (v, m) = PhoneVendor::from_http_fingerprint("", "", "<title>Grandstream GRP2614</title>");
        assert_eq!(v, PhoneVendor::Grandstream);
        assert_eq!(m.as_deref(), Some("GRP2614"));

        let (v2, m2) = PhoneVendor::from_http_fingerprint("snom", "", "Snom D735 VoIP");
        assert_eq!(v2, PhoneVendor::Snom);
        assert_eq!(m2.as_deref(), Some("D735"));

        let (v3, m3) = PhoneVendor::from_http_fingerprint("", "", "Polycom VVX 350");
        assert_eq!(v3, PhoneVendor::Poly);
        assert_eq!(m3.as_deref(), Some("VVX 350"));

        let (v4, m4) = PhoneVendor::from_http_fingerprint("", "", "Yealink SIP-T46U");
        assert_eq!(v4, PhoneVendor::Yealink);
        assert_eq!(m4.as_deref(), Some("SIP-T46U"));
    }

    #[tokio::test]
    async fn test_mock_grandstream_dologin_and_p237() {
        let (port, handle) = spawn_mock_http(|req| {
            let first = req.lines().next().unwrap_or("");
            if first.starts_with("POST /cgi-bin/dologin") && req.contains("password=admin") {
                let body = r#"{"response":"success","body":{"sid":"gs123"}}"#;
                return format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            }
            if first.starts_with("GET /cgi-bin/api-values.get") {
                let body = r#"{"response":"success","body":{"P237":"http://old","phone_model":"GRP2614","firmware_version":"1.0.9.30"}}"#;
                return format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            }
            if first.starts_with("POST /cgi-bin/api.values.post") && req.contains("P237=http%3A%2F%2F192.168.1.50") {
                let body = r#"{"response":"success"}"#;
                return format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            }
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string()
        }).await;

        let creds = Credentials::default();
        let pr = probe_device(PhoneVendor::Grandstream, "127.0.0.1", port, false, &creds).await.unwrap();
        assert!(pr.login_ok);
        assert_eq!(pr.model.as_deref(), Some("GRP2614"));

        let cfg = ProvisionConfig { server_input: "192.168.1.50".to_string(), ..Default::default() };
        let out = apply_device_provision(PhoneVendor::Grandstream, "127.0.0.1", port, false, &creds, &cfg).await.unwrap();
        assert!(out.ok);
        assert!(out.message.contains("P237"));
        handle.abort();
    }

    #[tokio::test]
    async fn test_mock_snom_dummy_htm() {
        let (port, handle) = spawn_mock_http(|req| {
            let first = req.lines().next().unwrap_or("");
            if first.starts_with("GET /info.htm") {
                let body = "<html>Snom D735 Firmware 10.1.84</html>";
                return format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            }
            if first.starts_with("GET /dummy.htm?settings=save&setting_server=http%3A%2F%2F192.168.1.50") {
                return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".to_string();
            }
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string()
        }).await;

        let creds = Credentials::default();
        let pr = probe_device(PhoneVendor::Snom, "127.0.0.1", port, false, &creds).await.unwrap();
        assert!(pr.login_ok);
        assert_eq!(pr.model.as_deref(), Some("D735"));

        let cfg = ProvisionConfig { server_input: "192.168.1.50".to_string(), ..Default::default() };
        let out = apply_device_provision(PhoneVendor::Snom, "127.0.0.1", port, false, &creds, &cfg).await.unwrap();
        assert!(out.ok);
        assert_eq!(out.strategy_used, "SnomDummyHtm");
        handle.abort();
    }

    #[tokio::test]
    async fn test_mock_poly_rest_api() {
        let (port, handle) = spawn_mock_http(|req| {
            let first = req.lines().next().unwrap_or("");
            if first.starts_with("GET /api/v1/mgmt/device/info") {
                let body = r#"{"data":{"ModelNumber":"VVX 350","FirmwareRelease":"6.4.6","MACAddress":"64:16:7F:01:02:03"}}"#;
                return format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            }
            if first.starts_with("POST /api/v1/mgmt/config/set") && req.contains("device.prov.serverName") && req.contains("192.168.1.50") {
                let body = r#"{"Status":"2000"}"#;
                return format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            }
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string()
        }).await;

        let creds = Credentials { username: "Polycom".to_string(), password: "456".to_string() };
        let pr = probe_device(PhoneVendor::Poly, "127.0.0.1", port, false, &creds).await.unwrap();
        assert!(pr.login_ok);
        assert_eq!(pr.model.as_deref(), Some("VVX 350"));

        let cfg = ProvisionConfig { server_input: "192.168.1.50".to_string(), ..Default::default() };
        let out = apply_device_provision(PhoneVendor::Poly, "127.0.0.1", port, false, &creds, &cfg).await.unwrap();
        assert!(out.ok);
        assert_eq!(out.strategy_used, "PolyRestApi");
        handle.abort();
    }

    #[test]
    fn test_yealink_cli_cfg_snippet() {
        let cfg = ProvisionConfig { server_input: "192.168.1.50".to_string(), ..Default::default() };
        let out = generate_vendor_cli_commands(PhoneVendor::Yealink, "192.168.1.105", &Credentials::default(), &cfg);
        assert!(out.contains("static.auto_provision.server.url = http://192.168.1.50"));
        assert!(out.contains("servlet?key=Reboot"));
    }
}
