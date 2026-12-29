use std::collections::HashMap;
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, REFERER, WWW_AUTHENTICATE};
use reqwest::{Client, Method, Response, StatusCode};
use serde::{Deserialize, Serialize};

use crate::vendors::PhoneVendor;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

impl Default for Credentials {
    fn default() -> Self {
        Self {
            username: "admin".to_string(),
            password: "admin".to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProvisionProtocol {
    Http,
    Https,
    Tftp,
    Ftp,
}

impl ProvisionProtocol {
    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "http" => Some(Self::Http),
            "https" => Some(Self::Https),
            "tftp" => Some(Self::Tftp),
            "ftp" => Some(Self::Ftp),
            _ => None,
        }
    }

    pub fn scheme(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Tftp => "tftp",
            Self::Ftp => "ftp",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Http => "HTTP",
            Self::Https => "HTTPS",
            Self::Tftp => "TFTP",
            Self::Ftp => "FTP",
        }
    }

    /// Fanvil legacy web form `FTP_ProtocolType` numeric value.
    pub fn legacy_code(self) -> &'static str {
        match self {
            Self::Ftp => "2",
            Self::Tftp => "1",
            Self::Http => "4",
            Self::Https => "5",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpdateMode {
    UpdateAfterReboot,
    PowerOn,
    Periodic,
}

impl UpdateMode {
    pub fn legacy_code(self) -> &'static str {
        match self {
            Self::UpdateAfterReboot => "1",
            Self::PowerOn => "2",
            Self::Periodic => "3",
        }
    }

    pub fn xml_code(self) -> &'static str {
        match self {
            Self::UpdateAfterReboot => "1",
            Self::PowerOn => "2",
            Self::Periodic => "3",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProvisionStrategy {
    Auto,
    WebConfigCgi,
    PushXml,
    LegacyForm,
}

impl ProvisionStrategy {
    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "webconfig" | "webconfigcgi" | "cgi" => Some(Self::WebConfigCgi),
            "xml" | "pushxml" | "xmlservice" => Some(Self::PushXml),
            "legacy" | "legacyform" | "form" => Some(Self::LegacyForm),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthKind {
    None,
    Digest,
    Basic,
    LegacyNonceForm,
    CookieSession,
    Unknown,
}

impl AuthKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Digest => "Digest",
            Self::Basic => "Basic",
            Self::LegacyNonceForm => "Nonce form",
            Self::CookieSession => "Session",
            Self::Unknown => "Unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FirmwareGen {
    ModernWebConfig,
    LegacyForm,
    PushXmlOnly,
    GrandstreamCgi,
    SnomDummyHtm,
    PolyRestApi,
    YealinkCfgOnly,
    Unknown,
}

impl FirmwareGen {
    pub fn label(self) -> &'static str {
        match self {
            Self::ModernWebConfig => "Fanvil CGI",
            Self::LegacyForm => "Fanvil legacy",
            Self::PushXmlOnly => "Push XML",
            Self::GrandstreamCgi => "Grandstream CGI",
            Self::SnomDummyHtm => "Snom HTTP",
            Self::PolyRestApi => "Poly REST",
            Self::YealinkCfgOnly => "Yealink .cfg",
            Self::Unknown => "Unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceStatus {
    Discovered,
    Probing,
    Ready,
    Provisioning,
    Provisioned,
    AuthFailed,
    Error,
}

impl DeviceStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Discovered => "Discovered",
            Self::Probing => "Probing...",
            Self::Ready => "Ready",
            Self::Provisioning => "Applying...",
            Self::Provisioned => "Provisioned",
            Self::AuthFailed => "Auth Failed",
            Self::Error => "Error",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvisionConfig {
    pub server_input: String,
    pub protocol: ProvisionProtocol,
    pub config_file: String,
    pub update_mode: UpdateMode,
    pub enable_pnp: bool,
    pub reboot_after: bool,
    pub strategy: ProvisionStrategy,
}

impl Default for ProvisionConfig {
    fn default() -> Self {
        Self {
            server_input: String::new(),
            protocol: ProvisionProtocol::Http,
            config_file: String::new(),
            update_mode: UpdateMode::UpdateAfterReboot,
            enable_pnp: true,
            reboot_after: false,
            strategy: ProvisionStrategy::Auto,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedTarget {
    pub full_url: String,
    pub host_and_path: String,
    pub protocol: ProvisionProtocol,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhoneDevice {
    pub ip: String,
    pub port: u16,
    pub https: bool,
    pub mac: Option<String>,
    pub vendor_kind: PhoneVendor,
    pub is_fanvil: bool,
    pub vendor: String,
    pub model: Option<String>,
    pub firmware: Option<String>,
    pub auth_kind: AuthKind,
    pub firmware_gen: FirmwareGen,
    pub login_ok: Option<bool>,
    pub current_provision_url: Option<String>,
    pub selected: bool,
    pub status: DeviceStatus,
    pub last_message: String,
}

impl PhoneDevice {
    pub fn is_voip(&self) -> bool {
        self.vendor_kind != PhoneVendor::Unknown
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub ip: String,
    pub port: u16,
    pub https: bool,
    pub vendor_kind: PhoneVendor,
    pub is_fanvil: bool,
    pub auth_kind: AuthKind,
    pub firmware_gen: FirmwareGen,
    pub login_ok: bool,
    pub model: Option<String>,
    pub firmware: Option<String>,
    pub mac: Option<String>,
    pub current_provision_url: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvisionOutcome {
    pub ok: bool,
    pub strategy_used: String,
    pub http_status: Option<u16>,
    pub message: String,
}

pub fn phone_base_url(ip: &str, port: u16, https: bool) -> String {
    let scheme = if https { "https" } else { "http" };
    let default_port = if https { 443 } else { 80 };
    if port == default_port {
        format!("{scheme}://{ip}")
    } else {
        format!("{scheme}://{ip}:{port}")
    }
}

pub fn normalize_3cx_target(cfg: &ProvisionConfig) -> Result<NormalizedTarget, String> {
    let raw = cfg.server_input.trim();
    if raw.is_empty() {
        return Err("3CX PBX IP or URL is required".to_string());
    }

    if let Some((scheme_str, rest)) = raw.split_once("://") {
        let protocol = ProvisionProtocol::from_str_loose(scheme_str)
            .ok_or_else(|| format!("Unsupported protocol scheme: {scheme_str}"))?;
        let host_and_path = rest.trim().trim_start_matches('/').to_string();
        if host_and_path.is_empty() {
            return Err("Server host/IP missing in URL".to_string());
        }
        let full_url = format!("{}://{}", protocol.scheme(), host_and_path);
        Ok(NormalizedTarget {
            full_url,
            host_and_path,
            protocol,
        })
    } else {
        let host_and_path = raw.trim_start_matches('/').to_string();
        let full_url = format!("{}://{}", cfg.protocol.scheme(), host_and_path);
        Ok(NormalizedTarget {
            full_url,
            host_and_path,
            protocol: cfg.protocol,
        })
    }
}

pub fn build_http_client(timeout_secs: u64) -> Result<Client, String> {
    Client::builder()
        .danger_accept_invalid_certs(true)
        .cookie_store(true)
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {e}"))
}

fn parse_digest_params(challenge: &str) -> HashMap<String, String> {
    let trimmed = challenge.trim();
    let rest = if let Some(stripped) = trimmed
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("digest "))
    {
        &trimmed[stripped.len()..]
    } else {
        trimmed
    };

    let mut params = HashMap::new();
    let bytes = rest.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t' || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        let key = rest[key_start..i].trim().to_ascii_lowercase();
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        let val = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut out = String::new();
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                }
                out.push(bytes[i] as char);
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            out
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            rest[val_start..i].trim().to_string()
        };
        if !key.is_empty() {
            params.insert(key, val);
        }
    }

    params
}

fn md5_hex(input: &str) -> String {
    format!("{:x}", md5::compute(input.as_bytes()))
}

pub fn build_digest_header(
    challenge: &str,
    method: &str,
    uri: &str,
    user: &str,
    pass: &str,
    nc: &str,
    cnonce: &str,
) -> Option<String> {
    if !challenge
        .trim_start()
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("digest"))
    {
        return None;
    }

    let params = parse_digest_params(challenge);
    let realm = params.get("realm")?;
    let nonce = params.get("nonce")?;
    let algorithm = params
        .get("algorithm")
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_else(|| "MD5".to_string());

    let mut ha1 = md5_hex(&format!("{user}:{realm}:{pass}"));
    if algorithm == "MD5-SESS" {
        ha1 = md5_hex(&format!("{ha1}:{nonce}:{cnonce}"));
    }

    let ha2 = md5_hex(&format!("{method}:{uri}"));

    let qop_raw = params.get("qop").map(|s| s.as_str()).unwrap_or("");
    let use_qop_auth = qop_raw
        .split(',')
        .any(|q| q.trim().eq_ignore_ascii_case("auth"));

    let response = if use_qop_auth {
        md5_hex(&format!("{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}"))
    } else {
        md5_hex(&format!("{ha1}:{nonce}:{ha2}"))
    };

    let mut parts = vec![
        format!("username=\"{user}\""),
        format!("realm=\"{realm}\""),
        format!("nonce=\"{nonce}\""),
        format!("uri=\"{uri}\""),
        format!("algorithm={algorithm}"),
        format!("response=\"{response}\""),
    ];
    if let Some(opaque) = params.get("opaque") {
        parts.push(format!("opaque=\"{opaque}\""));
    }
    if use_qop_auth {
        parts.push("qop=auth".to_string());
        parts.push(format!("nc={nc}"));
        parts.push(format!("cnonce=\"{cnonce}\""));
    }

    Some(format!("Digest {}", parts.join(", ")))
}

fn uri_path_and_query(url: &str) -> String {
    if let Some((_, rest)) = url.split_once("://") {
        if let Some(idx) = rest.find('/') {
            return rest[idx..].to_string();
        }
    }
    "/".to_string()
}

pub async fn send_authed(
    client: &Client,
    method: Method,
    url: &str,
    creds: &Credentials,
    content_type: Option<&str>,
    body: Option<String>,
    referer: Option<&str>,
) -> Result<(Response, AuthKind), String> {
    let build_req = || {
        let mut req = client.request(method.clone(), url);
        if let Some(ct) = content_type {
            req = req.header(CONTENT_TYPE, ct);
        }
        if let Some(rf) = referer {
            req = req.header(REFERER, rf);
        }
        if let Some(ref b) = body {
            req = req.body(b.clone());
        }
        req
    };

    let resp = build_req()
        .send()
        .await
        .map_err(|e| format!("Request to {url} failed: {e}"))?;

    if resp.status() != StatusCode::UNAUTHORIZED {
        return Ok((resp, AuthKind::None));
    }

    let challenges: Vec<String> = resp
        .headers()
        .get_all(WWW_AUTHENTICATE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(|s| s.to_string()))
        .collect();

    if let Some(digest_ch) = challenges
        .iter()
        .find(|c| c.trim_start().to_ascii_lowercase().starts_with("digest "))
    {
        let uri = uri_path_and_query(url);
        let cnonce = md5_hex(&format!("{url}:{}:{}", creds.username, "fanvconf"));
        let cnonce_short = &cnonce[..16];
        if let Some(auth_val) = build_digest_header(
            digest_ch,
            method.as_str(),
            &uri,
            &creds.username,
            &creds.password,
            "00000001",
            cnonce_short,
        ) {
            let retry = build_req()
                .header(AUTHORIZATION, auth_val)
                .send()
                .await
                .map_err(|e| format!("Digest retry to {url} failed: {e}"))?;
            return Ok((retry, AuthKind::Digest));
        }
    }

    if challenges
        .iter()
        .any(|c| c.trim_start().to_ascii_lowercase().starts_with("basic"))
    {
        let retry = build_req()
            .basic_auth(&creds.username, Some(&creds.password))
            .send()
            .await
            .map_err(|e| format!("Basic auth retry to {url} failed: {e}"))?;
        return Ok((retry, AuthKind::Basic));
    }

    // Fallback: try Basic auth even if header was missing or non-standard.
    let retry = build_req()
        .basic_auth(&creds.username, Some(&creds.password))
        .send()
        .await
        .map_err(|e| format!("Auth retry to {url} failed: {e}"))?;
    Ok((retry, AuthKind::Unknown))
}

fn extract_attr_value(tag: &str, attr_name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let needle = format!("{attr_name}=");
    let mut start = 0;
    while let Some(pos) = lower[start..].find(&needle) {
        let abs = start + pos;
        let preceded_ok = abs == 0
            || matches!(
                lower.as_bytes()[abs - 1],
                b' ' | b'\t' | b'\r' | b'\n' | b'<'
            );
        if preceded_ok {
            let val_start = abs + needle.len();
            let bytes = tag.as_bytes();
            if val_start >= bytes.len() {
                return None;
            }
            if bytes[val_start] == b'"' || bytes[val_start] == b'\'' {
                let quote = bytes[val_start];
                let rest = &tag[val_start + 1..];
                if let Some(end) = rest.find(quote as char) {
                    return Some(rest[..end].to_string());
                }
                return Some(rest.to_string());
            } else {
                let rest = &tag[val_start..];
                let end = rest
                    .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
                    .unwrap_or(rest.len());
                return Some(rest[..end].to_string());
            }
        }
        start = abs + needle.len();
    }
    None
}

pub fn extract_legacy_nonce(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let mut idx = 0;
    while let Some(pos) = lower[idx..].find("<input") {
        let start = idx + pos;
        let end = lower[start..]
            .find('>')
            .map(|e| start + e + 1)
            .unwrap_or(html.len());
        let tag = &html[start..end];
        if extract_attr_value(tag, "name")
            .is_some_and(|n| n.eq_ignore_ascii_case("nonce"))
        {
            if let Some(val) = extract_attr_value(tag, "value")
                && !val.is_empty()
            {
                return Some(val);
            }
        }
        idx = end;
    }
    None
}

pub fn extract_html_metadata(html: &str) -> (Option<String>, Option<String>, Option<String>, Option<String>) {
    let model = extract_label_value(html, &["model", "product", "hardware version"])
        .or_else(|| detect_model_token(html));
    let firmware = extract_label_value(html, &["software version", "firmware version", "sw version", "firmware"]);
    let mac = extract_mac_from_text(html);
    let prov_url = extract_provision_url_from_html(html);
    (model, firmware, mac, prov_url)
}

fn detect_model_token(text: &str) -> Option<String> {
    const MODELS: &[&str] = &[
        "X210i", "X210", "X7A", "X7C", "X7", "X6U", "X6", "X5U", "X5S", "X5G", "X4U", "X4S",
        "X4G", "X4", "X3U", "X3S", "X3G", "X3", "X1S", "X1P", "X1", "V67", "V65", "V64", "V63",
        "V62", "V61", "V50", "H5W", "H5", "H3W", "H3", "C62", "C66", "C600", "W611W", "W610W",
        "i10", "i12", "i16", "i18", "i20", "i23", "i30", "i31", "i32", "i33", "i60", "i61",
        "i62", "i63", "i64",
    ];
    let upper = text.to_ascii_uppercase();
    for m in MODELS {
        let mu = m.to_ascii_uppercase();
        let mut search = 0;
        while let Some(pos) = upper[search..].find(&mu) {
            let abs = search + pos;
            let before_ok = abs == 0 || !upper.as_bytes()[abs - 1].is_ascii_alphanumeric();
            let after_idx = abs + mu.len();
            let after_ok = after_idx >= upper.len()
                || !upper.as_bytes()[after_idx].is_ascii_alphanumeric();
            if before_ok && after_ok {
                return Some((*m).to_string());
            }
            search = abs + mu.len();
        }
    }
    None
}

fn extract_label_value(html: &str, labels: &[&str]) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    for label in labels {
        if let Some(pos) = lower.find(label) {
            let snippet = &html[pos..html.len().min(pos + 220)];
            // Strip tags naively and grab first non-empty segment after ':' or next cell
            if let Some(colon) = snippet.find(':') {
                let after = strip_tags(&snippet[colon + 1..]);
                let val = after.trim().lines().next().unwrap_or("").trim();
                if !val.is_empty() && val.len() <= 64 {
                    return Some(val.to_string());
                }
            }
            let cells: Vec<String> = snippet
                .split("</td>")
                .map(|s| strip_tags(s).trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if cells.len() >= 2 && cells[1].len() <= 64 {
                return Some(cells[1].clone());
            }
        }
    }
    None
}

fn strip_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for ch in s.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn extract_mac_from_text(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    if bytes.len() < 17 {
        return None;
    }
    for i in 0..=bytes.len() - 17 {
        let sep = bytes[i + 2];
        if sep != b':' && sep != b'-' {
            continue;
        }
        let mut ok = true;
        for g in 0..6 {
            let base = i + g * 3;
            if !bytes[base].is_ascii_hexdigit() || !bytes[base + 1].is_ascii_hexdigit() {
                ok = false;
                break;
            }
            if g < 5 && bytes[base + 2] != sep {
                ok = false;
                break;
            }
        }
        if ok {
            let candidate = s[i..i + 17].replace('-', ":").to_ascii_uppercase();
            return Some(candidate);
        }
    }
    None
}

fn extract_provision_url_from_html(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let mut idx = 0;
    while let Some(pos) = lower[idx..].find("<input") {
        let start = idx + pos;
        let end = lower[start..]
            .find('>')
            .map(|e| start + e + 1)
            .unwrap_or(html.len());
        let tag = &html[start..end];
        let name = extract_attr_value(tag, "name")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if name.contains("autoserver")
            || name.contains("serveraddr")
            || name.contains("server_addr")
            || name.contains("provserver")
            || name.contains("provision") && name.contains("server")
        {
            if let Some(val) = extract_attr_value(tag, "value") {
                let v = val.trim().to_string();
                if !v.is_empty() {
                    return Some(v);
                }
            }
        }
        idx = end;
    }
    None
}

pub fn url_encode_form(pairs: &[(String, String)]) -> String {
    let mut out = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        encode_component(k, &mut out);
        out.push('=');
        encode_component(v, &mut out);
    }
    out
}

pub fn encode_component(input: &str, out: &mut String) {
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
}

pub fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn build_push_xml_payload(target: &NormalizedTarget, cfg: &ProvisionConfig) -> String {
    let mut items = vec![
        format!(
            "    <Item>auto_provision.url = {}</Item>",
            xml_escape(&target.full_url)
        ),
        format!(
            "    <Item>auto_provision.mode = {}</Item>",
            cfg.update_mode.xml_code()
        ),
    ];
    let file = cfg.config_file.trim();
    if !file.is_empty() {
        items.push(format!(
            "    <Item>auto_provision.filename = {}</Item>",
            xml_escape(file)
        ));
    }
    if cfg.enable_pnp {
        items.push("    <Item>auto_provision.pnp.enable = 1</Item>".to_string());
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<FanvilConfiguration Beep=\"no\" cmd=\"set\">\n{}\n</FanvilConfiguration>",
        items.join("\n")
    )
}

async fn legacy_nonce_login(
    client: &Client,
    base: &str,
    nonce: &str,
    creds: &Credentials,
) -> Result<bool, String> {
    let hash = md5_hex(&format!("{}:{}:{nonce}", creds.username, creds.password));
    let encoded = format!("{}:{hash}", creds.username);
    let pairs = vec![
        ("nonce".to_string(), nonce.to_string()),
        ("encoded".to_string(), encoded),
        ("URL".to_string(), "/".to_string()),
        ("LOG_Language".to_string(), "0".to_string()),
    ];
    let body = url_encode_form(&pairs);
    let resp = client
        .post(format!("{base}/"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .map_err(|e| format!("Legacy nonce login failed: {e}"))?;
    let text = resp.text().await.unwrap_or_default();
    let lower = text.to_ascii_lowercase();
    Ok(lower.contains("currentstat.htm")
        || lower.contains("showframe")
        || (!lower.contains("name=\"nonce\"") && !lower.contains("incorrect")))
}

pub async fn probe_phone(
    ip: &str,
    port: u16,
    https: bool,
    creds: &Credentials,
) -> Result<ProbeResult, String> {
    let client = build_http_client(5)?;
    let base = phone_base_url(ip, port, https);

    let root_resp = client
        .get(format!("{base}/"))
        .send()
        .await
        .map_err(|e| format!("Failed to reach {base}: {e}"))?;

    let status = root_resp.status();
    let server_hdr = root_resp
        .headers()
        .get("server")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let www_auth = root_resp
        .headers()
        .get(WWW_AUTHENTICATE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let root_body = root_resp.text().await.unwrap_or_default();

    let mut is_fanvil = crate::network::is_fanvil_http_fingerprint(&server_hdr, &www_auth, &root_body);
    let (mut model, mut firmware, mut mac, mut current_prov) = extract_html_metadata(&root_body);

    let mut auth_kind = if status == StatusCode::UNAUTHORIZED {
        let low = www_auth.to_ascii_lowercase();
        if low.starts_with("digest") {
            AuthKind::Digest
        } else if low.starts_with("basic") {
            AuthKind::Basic
        } else {
            AuthKind::Unknown
        }
    } else if extract_legacy_nonce(&root_body).is_some() {
        AuthKind::LegacyNonceForm
    } else {
        AuthKind::None
    };

    let mut firmware_gen = FirmwareGen::Unknown;
    let mut login_ok = false;
    let message;

    if auth_kind == AuthKind::LegacyNonceForm {
        is_fanvil = true;
        firmware_gen = FirmwareGen::LegacyForm;
        let nonce = extract_legacy_nonce(&root_body).unwrap_or_default();
        login_ok = legacy_nonce_login(&client, &base, &nonce, creds).await?;
        message = if login_ok {
            "Legacy MD5-nonce login OK".to_string()
        } else {
            "Legacy MD5-nonce login rejected".to_string()
        };
    } else {
        let status_url = format!("{base}/cgi-bin/webconfig?page=status");
        match send_authed(&client, Method::GET, &status_url, creds, None, None, None).await {
            Ok((resp, used_auth)) => {
                if used_auth != AuthKind::None {
                    auth_kind = used_auth;
                }
                let code = resp.status();
                let body = resp.text().await.unwrap_or_default();
                if code.is_success() {
                    is_fanvil = is_fanvil
                        || crate::network::is_fanvil_http_fingerprint(&server_hdr, &www_auth, &body)
                        || body.to_ascii_lowercase().contains("sip");
                    firmware_gen = FirmwareGen::ModernWebConfig;
                    login_ok = true;
                    let (m, fw, mc, pv) = extract_html_metadata(&body);
                    model = model.or(m);
                    firmware = firmware.or(fw);
                    mac = mac.or(mc);
                    current_prov = current_prov.or(pv);
                    message = format!("Authenticated via {} (WebConfig CGI)", auth_kind.label());

                    let ap_url = format!("{base}/cgi-bin/webconfig?page=autoprovision");
                    if let Ok((ap_resp, _)) =
                        send_authed(&client, Method::GET, &ap_url, creds, None, None, None).await
                        && ap_resp.status().is_success()
                    {
                        let ap_body = ap_resp.text().await.unwrap_or_default();
                        let (_, _, _, pv2) = extract_html_metadata(&ap_body);
                        current_prov = current_prov.or(pv2);
                    }
                } else if code == StatusCode::UNAUTHORIZED {
                    login_ok = false;
                    message = format!("HTTP 401 unauthorized ({})", auth_kind.label());
                } else {
                    // Try authenticated GET / to validate creds on PushXML-only or non-webconfig devices
                    let (r2, used2) = send_authed(
                        &client,
                        Method::GET,
                        &format!("{base}/"),
                        creds,
                        None,
                        None,
                        None,
                    )
                    .await?;
                    if used2 != AuthKind::None {
                        auth_kind = used2;
                    }
                    let c2 = r2.status();
                    let b2 = r2.text().await.unwrap_or_default();
                    let (m, fw, mc, pv) = extract_html_metadata(&b2);
                    model = model.or(m);
                    firmware = firmware.or(fw);
                    mac = mac.or(mc);
                    current_prov = current_prov.or(pv);
                    is_fanvil = is_fanvil
                        || crate::network::is_fanvil_http_fingerprint(&server_hdr, &www_auth, &b2);

                    if c2.is_success() {
                        login_ok = true;
                        firmware_gen = FirmwareGen::PushXmlOnly;
                        message = format!(
                            "HTTP OK ({}), /cgi-bin/webconfig returned {code}",
                            auth_kind.label()
                        );
                    } else if c2 == StatusCode::UNAUTHORIZED {
                        login_ok = false;
                        message = format!("HTTP 401 unauthorized ({})", auth_kind.label());
                    } else {
                        login_ok = false;
                        message = format!("HTTP {c2} on /");
                    }
                }
            }
            Err(e) => {
                message = e;
            }
        }
    }

    Ok(ProbeResult {
        ip: ip.to_string(),
        port,
        https,
        vendor_kind: if is_fanvil {
            PhoneVendor::Fanvil
        } else {
            PhoneVendor::Unknown
        },
        is_fanvil,
        auth_kind,
        firmware_gen,
        login_ok,
        model,
        firmware,
        mac,
        current_provision_url: current_prov,
        message,
    })
}

fn parse_form_action_and_fields(html: &str) -> (Option<String>, Vec<(String, String)>) {
    let lower = html.to_ascii_lowercase();
    let mut action = None;
    if let Some(fp) = lower.find("<form") {
        let fend = lower[fp..].find('>').map(|e| fp + e + 1).unwrap_or(html.len());
        action = extract_attr_value(&html[fp..fend], "action");
    }

    let mut fields = Vec::new();
    let mut idx = 0;
    while let Some(pos) = lower[idx..].find("<input") {
        let start = idx + pos;
        let end = lower[start..]
            .find('>')
            .map(|e| start + e + 1)
            .unwrap_or(html.len());
        let tag = &html[start..end];
        let input_type = extract_attr_value(tag, "type")
            .unwrap_or_else(|| "text".to_string())
            .to_ascii_lowercase();
        if let Some(name) = extract_attr_value(tag, "name") {
            let val = extract_attr_value(tag, "value").unwrap_or_default();
            if matches!(input_type.as_str(), "checkbox" | "radio") {
                if tag.to_ascii_lowercase().contains("checked") {
                    fields.push((name, if val.is_empty() { "1".to_string() } else { val }));
                } else {
                    fields.push((name, String::new()));
                }
            } else if !matches!(input_type.as_str(), "submit" | "button" | "reset") {
                fields.push((name, val));
            }
        }
        idx = end;
    }

    (action, fields)
}

fn patch_provision_form_fields(
    fields: &mut Vec<(String, String)>,
    target: &NormalizedTarget,
    cfg: &ProvisionConfig,
) -> usize {
    let mut matched = 0;
    let mut set_if_found = |pred: &dyn Fn(&str) -> bool, val: &str| {
        for (k, v) in fields.iter_mut() {
            if pred(&k.to_ascii_lowercase()) {
                *v = val.to_string();
                matched += 1;
            }
        }
    };

    set_if_found(
        &|n| {
            n.contains("autoserver")
                || n.contains("serveraddr")
                || n.contains("server_addr")
                || n.contains("provserver")
                || n.contains("prov_server")
                || n.contains("downloadserver")
                || (n.contains("provision") && (n.contains("url") || n.contains("server")))
        },
        &target.full_url,
    );

    set_if_found(
        &|n| n.contains("protocol") || n.contains("proto"),
        target.protocol.legacy_code(),
    );

    if !cfg.config_file.trim().is_empty() {
        set_if_found(
            &|n| n.contains("filename") || n.contains("cfgfile") || n.contains("config_file"),
            cfg.config_file.trim(),
        );
    }

    set_if_found(
        &|n| n.contains("downloadmode") || n.contains("updatemode") || n.contains("update_mode"),
        cfg.update_mode.legacy_code(),
    );

    set_if_found(
        &|n| n.contains("enablepnp") || n.contains("pnp_enable") || n.contains("pnpenable"),
        if cfg.enable_pnp { "ON" } else { "OFF" },
    );

    if matched == 0 {
        fields.push(("FTP_AutoServer_R".to_string(), target.full_url.clone()));
        fields.push((
            "FTP_ProtocolType".to_string(),
            target.protocol.legacy_code().to_string(),
        ));
        fields.push((
            "FTP_AutoFileName_R".to_string(),
            cfg.config_file.trim().to_string(),
        ));
        fields.push((
            "FTP_AutoDownloadMode".to_string(),
            cfg.update_mode.legacy_code().to_string(),
        ));
        fields.push((
            "SYS_EnablePnP_RW".to_string(),
            if cfg.enable_pnp {
                "ON".to_string()
            } else {
                "OFF".to_string()
            },
        ));
        fields.push(("SYS_PnPServer_R".to_string(), "224.0.1.75".to_string()));
        fields.push(("SYS_PnPPort_R".to_string(), "5060".to_string()));
    }

    matched
}

async fn apply_legacy_form(
    client: &Client,
    base: &str,
    creds: &Credentials,
    target: &NormalizedTarget,
    cfg: &ProvisionConfig,
) -> Result<ProvisionOutcome, String> {
    let root = client
        .get(format!("{base}/"))
        .send()
        .await
        .map_err(|e| format!("Legacy GET / failed: {e}"))?;
    let body = root.text().await.unwrap_or_default();
    let nonce = extract_legacy_nonce(&body)
        .ok_or_else(|| "No legacy MD5 nonce found on login page".to_string())?;
    if !legacy_nonce_login(client, base, &nonce, creds).await? {
        return Ok(ProvisionOutcome {
            ok: false,
            strategy_used: "LegacyForm".to_string(),
            http_status: Some(401),
            message: "Legacy MD5-nonce login failed".to_string(),
        });
    }

    let pairs = vec![
        ("FTP_AutoServer_R".to_string(), target.full_url.clone()),
        (
            "FTP_ProtocolType".to_string(),
            target.protocol.legacy_code().to_string(),
        ),
        (
            "FTP_AutoFileName_R".to_string(),
            cfg.config_file.trim().to_string(),
        ),
        (
            "FTP_AutoDownloadMode".to_string(),
            cfg.update_mode.legacy_code().to_string(),
        ),
        ("FTP_AutoUpdateInterval".to_string(), "1".to_string()),
        ("SYS_OptionCustom_R".to_string(), "66".to_string()),
        (
            "SYS_EnablePnP_RW".to_string(),
            if cfg.enable_pnp {
                "ON".to_string()
            } else {
                "OFF".to_string()
            },
        ),
        ("SYS_PnPServer_R".to_string(), "224.0.1.75".to_string()),
        ("SYS_PnPPort_R".to_string(), "5060".to_string()),
        ("SYS_PnPTransport_R".to_string(), "0".to_string()),
        ("SYS_PnPInterval_R".to_string(), "1".to_string()),
        ("CheckBoxManager".to_string(), "SYS_EnablePnP_RW".to_string()),
        ("DefaultSubmit".to_string(), "Apply".to_string()),
    ];

    let resp = client
        .post(format!("{base}/"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(REFERER, format!("{base}/"))
        .body(url_encode_form(&pairs))
        .send()
        .await
        .map_err(|e| format!("Legacy POST failed: {e}"))?;
    let status = resp.status();
    let resp_text = resp.text().await.unwrap_or_default();
    let ok = status.is_success()
        && (resp_text.contains("ShowFrame")
            || resp_text.to_ascii_lowercase().contains("autoserver")
            || !resp_text.to_ascii_lowercase().contains("name=\"nonce\""));
    Ok(ProvisionOutcome {
        ok,
        strategy_used: "LegacyForm".to_string(),
        http_status: Some(status.as_u16()),
        message: if ok {
            format!("Set FTP_AutoServer_R = {}", target.full_url)
        } else {
            format!("Legacy form POST returned HTTP {status}")
        },
    })
}

async fn apply_webconfig_cgi(
    client: &Client,
    base: &str,
    creds: &Credentials,
    target: &NormalizedTarget,
    cfg: &ProvisionConfig,
) -> Result<ProvisionOutcome, String> {
    let candidates = [
        format!("{base}/cgi-bin/webconfig?page=autoprovision"),
        format!("{base}/cgi-bin/webconfig?page=auto_provision"),
    ];

    let mut page_url = None;
    let mut page_html = String::new();
    let mut last_status = None;

    for url in &candidates {
        let (resp, _) = send_authed(client, Method::GET, url, creds, None, None, None).await?;
        let code = resp.status();
        last_status = Some(code.as_u16());
        if code == StatusCode::UNAUTHORIZED {
            return Ok(ProvisionOutcome {
                ok: false,
                strategy_used: "WebConfigCgi".to_string(),
                http_status: Some(401),
                message: "Unauthorized on /cgi-bin/webconfig".to_string(),
            });
        }
        if code.is_success() {
            page_url = Some(url.clone());
            page_html = resp.text().await.unwrap_or_default();
            break;
        }
    }

    let Some(get_url) = page_url else {
        return Ok(ProvisionOutcome {
            ok: false,
            strategy_used: "WebConfigCgi".to_string(),
            http_status: last_status,
            message: format!(
                "/cgi-bin/webconfig autoprovision page unavailable (HTTP {:?})",
                last_status
            ),
        });
    };

    let (action_opt, mut fields) = parse_form_action_and_fields(&page_html);
    let post_url = match action_opt {
        Some(a) if a.starts_with("http://") || a.starts_with("https://") => a,
        Some(a) if a.starts_with('/') => format!("{base}{a}"),
        Some(a) if !a.is_empty() => format!("{base}/cgi-bin/{a}"),
        _ => get_url.clone(),
    };

    let matched = patch_provision_form_fields(&mut fields, target, cfg);
    let form_body = url_encode_form(&fields);

    let (resp, _) = send_authed(
        client,
        Method::POST,
        &post_url,
        creds,
        Some("application/x-www-form-urlencoded"),
        Some(form_body),
        Some(&get_url),
    )
    .await?;

    let code = resp.status();
    let ok = code.is_success();
    Ok(ProvisionOutcome {
        ok,
        strategy_used: "WebConfigCgi".to_string(),
        http_status: Some(code.as_u16()),
        message: if ok {
            format!(
                "POST {post_url} OK (matched {matched} fields) -> {}",
                target.full_url
            )
        } else {
            format!("POST {post_url} failed with HTTP {code}")
        },
    })
}

async fn apply_push_xml(
    client: &Client,
    base: &str,
    creds: &Credentials,
    target: &NormalizedTarget,
    cfg: &ProvisionConfig,
) -> Result<ProvisionOutcome, String> {
    let url = format!("{base}/xmlService");
    let xml = build_push_xml_payload(target, cfg);
    let (resp, _) = send_authed(
        client,
        Method::POST,
        &url,
        creds,
        Some("text/xml"),
        Some(xml),
        None,
    )
    .await?;
    let code = resp.status();
    let body = resp.text().await.unwrap_or_default();
    let low = body.to_ascii_lowercase();
    let ok = code.is_success() && !low.contains("<error");
    Ok(ProvisionOutcome {
        ok,
        strategy_used: "PushXml".to_string(),
        http_status: Some(code.as_u16()),
        message: if ok {
            format!("Push XML /xmlService OK -> {}", target.full_url)
        } else {
            format!("Push XML /xmlService returned HTTP {code}")
        },
    })
}

async fn reboot_phone(client: &Client, base: &str, creds: &Credentials) -> Result<bool, String> {
    let action_url = format!("{base}/cgi-bin/ConfigManApp.com?key=REBOOT");
    if let Ok((resp, _)) = send_authed(client, Method::GET, &action_url, creds, None, None, None).await
        && resp.status().is_success()
    {
        return Ok(true);
    }

    let xml_url = format!("{base}/xmlService");
    let reboot_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<FanvilConfiguration Beep=\"no\" cmd=\"reboot\"/>";
    let (resp, _) = send_authed(
        client,
        Method::POST,
        &xml_url,
        creds,
        Some("text/xml"),
        Some(reboot_xml.to_string()),
        None,
    )
    .await?;
    Ok(resp.status().is_success())
}

pub async fn apply_provision(
    ip: &str,
    port: u16,
    https: bool,
    creds: &Credentials,
    cfg: &ProvisionConfig,
) -> Result<ProvisionOutcome, String> {
    let target = normalize_3cx_target(cfg)?;
    let client = build_http_client(8)?;
    let base = phone_base_url(ip, port, https);

    let mut outcome = match cfg.strategy {
        ProvisionStrategy::WebConfigCgi => {
            apply_webconfig_cgi(&client, &base, creds, &target, cfg).await?
        }
        ProvisionStrategy::PushXml => apply_push_xml(&client, &base, creds, &target, cfg).await?,
        ProvisionStrategy::LegacyForm => {
            apply_legacy_form(&client, &base, creds, &target, cfg).await?
        }
        ProvisionStrategy::Auto => {
            let probe = probe_phone(ip, port, https, creds).await.ok();
            let is_legacy = probe
                .as_ref()
                .is_some_and(|p| p.auth_kind == AuthKind::LegacyNonceForm);

            if is_legacy {
                apply_legacy_form(&client, &base, creds, &target, cfg).await?
            } else {
                let web_res = apply_webconfig_cgi(&client, &base, creds, &target, cfg).await;
                match web_res {
                    Ok(o) if o.ok || o.http_status == Some(401) => o,
                    _ => apply_push_xml(&client, &base, creds, &target, cfg).await?,
                }
            }
        }
    };

    if outcome.ok && cfg.reboot_after {
        match reboot_phone(&client, &base, creds).await {
            Ok(true) => outcome.message.push_str(" | Reboot sent"),
            Ok(false) => outcome.message.push_str(" | Reboot rejected"),
            Err(e) => outcome.message.push_str(&format!(" | Reboot error: {e}")),
        }
    }

    Ok(outcome)
}

pub fn generate_cli_commands(ip: &str, creds: &Credentials, cfg: &ProvisionConfig) -> String {
    let target = normalize_3cx_target(cfg).unwrap_or_else(|_| NormalizedTarget {
        full_url: format!("{}://<3CX_PBX_IP>", cfg.protocol.scheme()),
        host_and_path: "<3CX_PBX_IP>".to_string(),
        protocol: cfg.protocol,
    });
    let file_flag = if cfg.config_file.trim().is_empty() {
        String::new()
    } else {
        format!(" --file \"{}\"", cfg.config_file.trim())
    };
    let pnp_flag = if cfg.enable_pnp { " --pnp" } else { "" };
    let reboot_flag = if cfg.reboot_after { " --reboot" } else { "" };
    let xml = build_push_xml_payload(&target, cfg);
    let xml_oneline = xml.replace('\n', "");

    format!(
        "# 1) VoIPconf CLI (Fanvil)\nvoipconf provision {ip} --vendor fanvil --server \"{}\" --proto {}{}{} --user \"{}\" --pass \"{}\"{}\n\n# 2) curl Push XML (/xmlService, HTTP Digest/Basic)\ncurl -sS -X POST \"http://{ip}/xmlService\" \\\n  --anyauth -u \"{}:{}\" \\\n  -H \"Content-Type: text/xml\" \\\n  -d '{xml_oneline}'\n\n# 3) curl Action URI Reboot (/cgi-bin/ConfigManApp.com)\ncurl -sS --anyauth -u \"{}:{}\" \"http://{ip}/cgi-bin/ConfigManApp.com?key=REBOOT\"",
        cfg.server_input.trim().if_empty("<3CX_PBX_IP>"),
        target.protocol.scheme(),
        file_flag,
        pnp_flag,
        creds.username,
        creds.password,
        reboot_flag,
        creds.username,
        creds.password,
        creds.username,
        creds.password,
    )
}

trait StrExt {
    fn if_empty<'a>(&'a self, fallback: &'a str) -> &'a str;
}

impl StrExt for str {
    fn if_empty<'a>(&'a self, fallback: &'a str) -> &'a str {
        if self.is_empty() { fallback } else { self }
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
    fn test_normalize_3cx_target_plain_and_url() {
        let cfg = ProvisionConfig {
            server_input: "192.168.1.50".to_string(),
            protocol: ProvisionProtocol::Http,
            ..Default::default()
        };
        let norm = normalize_3cx_target(&cfg).unwrap();
        assert_eq!(norm.full_url, "http://192.168.1.50");
        assert_eq!(norm.protocol, ProvisionProtocol::Http);

        let cfg2 = ProvisionConfig {
            server_input: "https://pbx.example.com:5001/provisioning/abc123/".to_string(),
            protocol: ProvisionProtocol::Http,
            ..Default::default()
        };
        let norm2 = normalize_3cx_target(&cfg2).unwrap();
        assert_eq!(
            norm2.full_url,
            "https://pbx.example.com:5001/provisioning/abc123/"
        );
        assert_eq!(norm2.protocol, ProvisionProtocol::Https);
    }

    #[test]
    fn test_digest_header_rfc2617() {
        let challenge = r#"Digest realm="Fanvil", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", qop="auth", opaque="5ccc069c403ebaf9f0171e9517f40e41""#;
        let hdr = build_digest_header(
            challenge,
            "GET",
            "/cgi-bin/webconfig?page=status",
            "admin",
            "admin",
            "00000001",
            "0a4f113b",
        )
        .unwrap();
        assert!(hdr.starts_with("Digest "));
        assert!(hdr.contains("username=\"admin\""));
        assert!(hdr.contains("realm=\"Fanvil\""));
        assert!(hdr.contains("qop=auth"));
        assert!(hdr.contains("opaque=\"5ccc069c403ebaf9f0171e9517f40e41\""));
        let ha1 = md5_hex("admin:Fanvil:admin");
        let ha2 = md5_hex("GET:/cgi-bin/webconfig?page=status");
        let expected = md5_hex(&format!(
            "{ha1}:dcd98b7102dd2f0e8b11d0f600bfb0c093:00000001:0a4f113b:auth:{ha2}"
        ));
        assert!(hdr.contains(&format!("response=\"{expected}\"")));
    }

    #[tokio::test]
    async fn test_mock_digest_probe_and_webconfig_provision() {
        let (port, handle) = spawn_mock_http(|req| {
            let first = req.lines().next().unwrap_or("");
            if first.starts_with("GET / ") {
                return "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"Fanvil\", nonce=\"abc123\", qop=\"auth\"\r\nServer: Fanvil\r\nContent-Length: 0\r\n\r\n".to_string();
            }
            let has_auth = req.to_ascii_lowercase().contains("authorization: digest ");
            if !has_auth {
                return "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"Fanvil\", nonce=\"abc123\", qop=\"auth\"\r\nContent-Length: 0\r\n\r\n".to_string();
            }
            if first.starts_with("GET /cgi-bin/webconfig?page=status") {
                let body = "<html><body>Fanvil X5U Software Version: 2.4.12 MAC: 0C:38:3E:11:22:33</body></html>";
                return format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            }
            if first.starts_with("GET /cgi-bin/webconfig?page=autoprovision") {
                let body = r#"<html><form action="/cgi-bin/webconfig?page=autoprovision&action=save" method="post"><input name="auto_server_addr" value="http://old.pbx"/><input name="protocol" value="4"/></form></html>"#;
                return format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            }
            if first.starts_with("POST /cgi-bin/webconfig?page=autoprovision&action=save")
                && req.contains("192.168.1.50")
            {
                let body = "<html>OK</html>";
                return format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            }
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string()
        })
        .await;

        let creds = Credentials::default();
        let probe = probe_phone("127.0.0.1", port, false, &creds).await.unwrap();
        assert!(probe.is_fanvil);
        assert!(probe.login_ok);
        assert_eq!(probe.auth_kind, AuthKind::Digest);
        assert_eq!(probe.model.as_deref(), Some("X5U"));
        assert_eq!(probe.mac.as_deref(), Some("0C:38:3E:11:22:33"));
        assert_eq!(
            probe.current_provision_url.as_deref(),
            Some("http://old.pbx")
        );

        let cfg = ProvisionConfig {
            server_input: "192.168.1.50".to_string(),
            strategy: ProvisionStrategy::Auto,
            ..Default::default()
        };
        let out = apply_provision("127.0.0.1", port, false, &creds, &cfg)
            .await
            .unwrap();
        assert!(out.ok);
        assert_eq!(out.strategy_used, "WebConfigCgi");

        handle.abort();
    }

    #[tokio::test]
    async fn test_mock_push_xml_provision() {
        let (port, handle) = spawn_mock_http(|req| {
            if req.starts_with("POST /xmlService")
                && req.contains("<FanvilConfiguration")
                && req.contains("auto_provision.url = http://192.168.1.50")
            {
                let body = "<FanvilConfiguration><Result>OK</Result></FanvilConfiguration>";
                return format!("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            }
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string()
        })
        .await;

        let cfg = ProvisionConfig {
            server_input: "192.168.1.50".to_string(),
            strategy: ProvisionStrategy::PushXml,
            ..Default::default()
        };
        let out = apply_provision("127.0.0.1", port, false, &Credentials::default(), &cfg)
            .await
            .unwrap();
        assert!(out.ok);
        assert_eq!(out.strategy_used, "PushXml");

        handle.abort();
    }

    #[tokio::test]
    async fn test_mock_legacy_nonce_login_and_provision() {
        let (port, handle) = spawn_mock_http(|req| {
            let expected_hash = md5_hex("admin:admin:0123456789abcdef");
            let expected_encoded = format!("admin%3A{expected_hash}");
            if req.starts_with("GET / ") {
                let body = r#"<html><form><input type="hidden" name="nonce" value="0123456789abcdef"/></form></html>"#;
                return format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            }
            if req.starts_with("POST / ") && req.contains(&expected_encoded) {
                let body = "<html><script>location='currentstat.htm'</script></html>";
                return format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            }
            if req.starts_with("POST / ") && req.contains("FTP_AutoServer_R=http%3A%2F%2F192.168.1.50")
            {
                let body = "<html>ShowFrame OK</html>";
                return format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            }
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n".to_string()
        })
        .await;

        let creds = Credentials::default();
        let probe = probe_phone("127.0.0.1", port, false, &creds).await.unwrap();
        assert_eq!(probe.auth_kind, AuthKind::LegacyNonceForm);
        assert!(probe.login_ok);

        let cfg = ProvisionConfig {
            server_input: "192.168.1.50".to_string(),
            strategy: ProvisionStrategy::LegacyForm,
            ..Default::default()
        };
        let out = apply_provision("127.0.0.1", port, false, &creds, &cfg)
            .await
            .unwrap();
        assert!(out.ok);
        assert_eq!(out.strategy_used, "LegacyForm");

        handle.abort();
    }
}
