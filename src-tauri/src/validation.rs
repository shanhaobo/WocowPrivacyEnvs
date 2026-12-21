use crate::geo_data::{geo_id_for_country, iana_to_windows};
use crate::models::{
    AppSettings, AuditLogEntry, CustomPresetInput, FirewallAllowlist, FirewallPsState,
    FirewallRulesPatch, FirewallShieldConfig, HostSnapshot, ModuleConfig, OperationResult,
    ProxyCheckOptions, RegionPreset, RegistrySnapshot, RunningProcessInfo, ScannedExecutableRaw,
    SettingsPatch,
};
use chrono::DateTime;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;
use url::Url;

pub const SERVICE_NAMES: &[&str] = &[
    "lfsvc",
    "SensrSvc",
    "SensorService",
    "MapsBroker",
    "bthserv",
    "DiagTrack",
    "dmwappushservice",
    "tzautoupdate",
    "W32Time",
];

pub const FIX_ACTIONS: &[&str] = &[
    "location", "wifiData", "wifi", "bluetooth", "timezone", "geo", "culture", "ntp", "languages",
    "codePage", "dns", "ipv6", "llmnr", "netbios", "mdns", "telemetry", "tracking", "firewall",
];

pub const REGISTRY_JSON_BYTES: &str = include_str!("../../scripts/ps/registry.json");

pub fn managed_registry() -> &'static HashMap<String, (String, String)> {
    static MAP: OnceLock<HashMap<String, (String, String)>> = OnceLock::new();
    MAP.get_or_init(|| {
        let raw: HashMap<String, [String; 2]> =
            serde_json::from_str(REGISTRY_JSON_BYTES).expect("invalid scripts/ps/registry.json");
        raw.into_iter()
            .map(|(k, [p, n])| (k, (p, n)))
            .collect()
    })
}

fn err(field: &str) -> String {
    format!("无效数据 {field}")
}

pub fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

pub fn validate_text(s: &str, max_len: usize, allow_empty: bool, field: &str) -> Result<(), String> {
    if !allow_empty && s.is_empty() {
        return Err(err(field));
    }
    if s.chars().count() > max_len || has_control_chars(s) {
        return Err(err(field));
    }
    Ok(())
}

pub fn validate_iso_date(s: &str, field: &str) -> Result<(), String> {
    DateTime::parse_from_rfc3339(s)
        .map(|_| ())
        .map_err(|_| err(field))
}

pub fn validate_uuid(s: &str, field: &str) -> Result<(), String> {
    uuid::Uuid::parse_str(s)
        .map(|_| ())
        .map_err(|_| err(field))
}

pub fn validate_guid(s: &str, field: &str) -> Result<(), String> {
    let trimmed = s.strip_prefix('{').and_then(|x| x.strip_suffix('}')).unwrap_or(s);
    uuid::Uuid::parse_str(trimmed)
        .map(|_| ())
        .map_err(|_| err(field))
}

pub fn validate_preset_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 64 {
        return Err(err("id"));
    }
    let bytes = id.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(err("id"));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return Err(err("id"));
    }
    Ok(())
}

pub fn validate_language_tag(tag: &str, field: &str) -> Result<(), String> {
    validate_text(tag, 85, false, field)?;
    let parts: Vec<&str> = tag.split('-').collect();
    if parts.is_empty() {
        return Err(err(field));
    }
    let first = parts[0];
    if !(2..=8).contains(&first.len()) || !first.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(err(field));
    }
    for sub in &parts[1..] {
        if !(1..=8).contains(&sub.len()) || !sub.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(err(field));
        }
    }
    Ok(())
}

pub fn validate_languages(langs: &[String], field: &str) -> Result<(), String> {
    if langs.is_empty() || langs.len() > 128 {
        return Err(err(field));
    }
    let mut seen = HashSet::new();
    for l in langs {
        validate_language_tag(l, field)?;
        if !seen.insert(l.to_ascii_lowercase()) {
            return Err(err(field));
        }
    }
    Ok(())
}

pub fn validate_ipv4(s: &str, field: &str) -> Result<(), String> {
    s.parse::<Ipv4Addr>().map(|_| ()).map_err(|_| err(field))
}

pub fn validate_ipv6(s: &str, field: &str) -> Result<(), String> {
    s.parse::<Ipv6Addr>().map(|_| ()).map_err(|_| err(field))
}

pub fn validate_hostname(s: &str, field: &str) -> Result<(), String> {
    validate_text(s, 253, false, field)?;
    for label in s.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(err(field));
        }
        let b = label.as_bytes();
        if !b[0].is_ascii_alphanumeric() || !b[b.len() - 1].is_ascii_alphanumeric() {
            return Err(err(field));
        }
        if !b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-') {
            return Err(err(field));
        }
    }
    Ok(())
}

pub fn validate_iana_timezone(s: &str, field: &str) -> Result<(), String> {
    validate_text(s, 100, false, field)?;
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'.' | b'/' | b'-'))
    {
        return Err(err(field));
    }
    Ok(())
}

pub fn validate_alias(s: &str, field: &str) -> Result<String, String> {
    let trimmed = s.trim();
    validate_text(trimmed, 256, false, field)?;
    if trimmed
        .chars()
        .any(|c| matches!(c, '*' | '?' | '"' | '[' | ']'))
    {
        return Err(err(field));
    }
    Ok(trimmed.to_string())
}

/// Strictly validates a normalized Windows executable path (`C:\...\foo.exe`).
/// Matches `validation.ts`:
/// `/^[a-z]:\\[^<>:"|?*%\x00-\x1f/]+\.exe$/i` + `win32.normalize(v) === v && !/[. ]\\/.test(v)`
pub fn validate_executable(s: &str, field: &str) -> Result<(), String> {
    if s.is_empty() || s.chars().count() > 1024 {
        return Err(err(field));
    }
    let bytes = s.as_bytes();
    if bytes.len() < 8 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\'
    {
        return Err(err(field));
    }
    if !s.to_ascii_lowercase().ends_with(".exe") {
        return Err(err(field));
    }
    let rest = &s[3..];
    if rest.chars().any(|c| {
        matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '%' | '/')
            || (c as u32) < 0x20
            || (c as u32) == 0x7f
    }) {
        return Err(err(field));
    }
    // Reject `\\`, `.`, `..`, trailing `.` or ` ` before `\`.
    if rest.contains("\\\\") || rest.contains(".\\") || rest.contains(" \\") {
        return Err(err(field));
    }
    for seg in rest.split('\\') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(err(field));
        }
    }
    Ok(())
}

pub fn validate_unique_executables(list: &[String], field: &str) -> Result<(), String> {
    if list.len() > 64 {
        return Err(err(field));
    }
    let mut seen = HashSet::new();
    for item in list {
        validate_executable(item, field)?;
        if !seen.insert(item.to_ascii_lowercase()) {
            return Err(err(field));
        }
    }
    Ok(())
}

pub fn validate_unique_aliases(list: &[String], field: &str) -> Result<Vec<String>, String> {
    if list.len() > 64 {
        return Err(err(field));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        let trimmed = validate_alias(item, field)?;
        if !seen.insert(trimmed.to_ascii_lowercase()) {
            return Err(err(field));
        }
        out.push(trimmed);
    }
    Ok(out)
}

pub fn parse_proxy_url(value: &str) -> Result<Url, String> {
    if value.is_empty() || value.len() > 2048 {
        return Err("代理地址无效".to_string());
    }
    let lower = value.to_ascii_lowercase();
    let valid_scheme = lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("socks://")
        || lower.starts_with("socks5://")
        || lower.starts_with("socks5h://");
    if !valid_scheme {
        return Err("代理地址无效".to_string());
    }
    let after_scheme = value.split_once("://").map(|(_, r)| r).unwrap_or("");
    if after_scheme.is_empty()
        || after_scheme.chars().any(|c| {
            c == '\\' || c.is_whitespace() || matches!(c, '"' | '?' | '#') || (c as u32) < 0x20 || (c as u32) == 0x7f
        })
    {
        return Err("代理地址无效".to_string());
    }
    let parsed = Url::parse(value).map_err(|_| "代理地址无效".to_string())?;
    if parsed.host_str().map(|h| h.is_empty()).unwrap_or(true) {
        return Err("代理地址无效".to_string());
    }
    if !parsed.path().is_empty() && parsed.path() != "/" {
        return Err("代理地址无效".to_string());
    }
    if parsed.port() == Some(0) {
        return Err("代理地址无效".to_string());
    }
    // Check decoded username + password for control chars
    let creds = format!(
        "{}{}",
        percent_decode_lossy(parsed.username()),
        percent_decode_lossy(parsed.password().unwrap_or(""))
    );
    if has_control_chars(&creds) {
        return Err("代理地址无效".to_string());
    }
    Ok(parsed)
}

fn percent_decode_lossy(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn validate_proxy_options(opts: &ProxyCheckOptions) -> Result<(), String> {
    if !matches!(opts.proxy_check_mode.as_str(), "direct" | "system" | "custom") {
        return Err(err("proxyCheckMode"));
    }
    if opts.custom_proxy_url.len() > 2048 {
        return Err(err("customProxyUrl"));
    }
    if !opts.custom_proxy_url.is_empty() {
        parse_proxy_url(&opts.custom_proxy_url)?;
    }
    if opts.proxy_check_mode == "custom" && opts.custom_proxy_url.is_empty() {
        return Err(err("customProxyUrl"));
    }
    Ok(())
}

fn validate_preset_fields(
    name: &str,
    region_code: &str,
    timezone_id: &str,
    iana_timezone: &str,
    geo_id: i64,
    locale: &str,
    preferred_languages: &[String],
    ntp_server: &str,
    dns_servers: &[String; 2],
    default_latitude: f64,
    default_longitude: f64,
) -> Result<String, String> {
    let trimmed_name = name.trim();
    validate_text(trimmed_name, 80, false, "name")?;
    if region_code.len() != 2 || !region_code.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(err("regionCode"));
    }
    validate_text(timezone_id, 256, false, "timezoneId")?;
    validate_iana_timezone(iana_timezone, "ianaTimezone")?;
    if geo_id <= 0 {
        return Err(err("geoId"));
    }
    validate_language_tag(locale, "locale")?;
    validate_languages(preferred_languages, "preferredLanguages")?;
    validate_hostname(ntp_server, "ntpServer")?;
    validate_ipv4(&dns_servers[0], "dnsServers.0")?;
    validate_ipv4(&dns_servers[1], "dnsServers.1")?;
    if dns_servers[0] == dns_servers[1] {
        return Err(err("dnsServers"));
    }
    if !default_latitude.is_finite() || !(-90.0..=90.0).contains(&default_latitude) {
        return Err(err("defaultLatitude"));
    }
    if !default_longitude.is_finite() || !(-180.0..=180.0).contains(&default_longitude) {
        return Err(err("defaultLongitude"));
    }
    if geo_id_for_country(region_code) != Some(geo_id)
        || iana_to_windows(iana_timezone) != Some(timezone_id)
    {
        return Err(err("region"));
    }
    Ok(trimmed_name.to_string())
}

pub fn validate_custom_preset(mut input: CustomPresetInput) -> Result<CustomPresetInput, String> {
    input.name = validate_preset_fields(
        &input.name,
        &input.region_code,
        &input.timezone_id,
        &input.iana_timezone,
        input.geo_id,
        &input.locale,
        &input.preferred_languages,
        &input.ntp_server,
        &input.dns_servers,
        input.default_latitude,
        input.default_longitude,
    )?;
    Ok(input)
}

pub fn validate_preset(mut p: RegionPreset) -> Result<RegionPreset, String> {
    validate_preset_id(&p.id)?;
    p.name = validate_preset_fields(
        &p.name,
        &p.region_code,
        &p.timezone_id,
        &p.iana_timezone,
        p.geo_id,
        &p.locale,
        &p.preferred_languages,
        &p.ntp_server,
        &p.dns_servers,
        p.default_latitude,
        p.default_longitude,
    )?;
    Ok(p)
}

pub fn validate_preset_list(items: Vec<RegionPreset>) -> Result<Vec<RegionPreset>, String> {
    if items.len() > 500 {
        return Err(err("presets"));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let valid = validate_preset(item)?;
        if !seen.insert(valid.id.clone()) {
            return Err(err("presets.id"));
        }
        out.push(valid);
    }
    Ok(out)
}

pub fn validate_import_presets(raw: Value) -> Result<Vec<CustomPresetInput>, String> {
    let arr = raw.as_array().ok_or_else(|| err("import"))?;
    if arr.is_empty() || arr.len() > 500 {
        return Err(err("import"));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if let Ok(preset) = serde_json::from_value::<RegionPreset>(item.clone()) {
            let valid = validate_preset(preset)?;
            out.push(valid.into());
        } else if let Ok(custom) = serde_json::from_value::<CustomPresetInput>(item.clone()) {
            out.push(validate_custom_preset(custom)?);
        } else {
            return Err(err("import"));
        }
    }
    Ok(out)
}

pub fn validate_module_config(mut cfg: ModuleConfig) -> Result<ModuleConfig, String> {
    if let Some(ref name) = cfg.mac_adapter_name {
        cfg.mac_adapter_name = Some(validate_alias(name, "moduleConfig.macAdapterName")?);
    }
    if cfg.mac_randomization && cfg.mac_adapter_name.is_none() {
        return Err(err("moduleConfig.macAdapterName"));
    }
    Ok(cfg)
}

pub fn validate_firewall_allowlist(mut allow: FirewallAllowlist) -> Result<FirewallAllowlist, String> {
    allow.allowed_adapters = validate_unique_aliases(&allow.allowed_adapters, "allowedAdapters")?;
    validate_unique_executables(&allow.allowed_executables, "allowedExecutables")?;
    Ok(allow)
}

pub fn validate_firewall_config(mut fw: FirewallShieldConfig) -> Result<FirewallShieldConfig, String> {
    fw.allowed_adapters = validate_unique_aliases(&fw.allowed_adapters, "firewallConfig.allowedAdapters")?;
    validate_unique_executables(&fw.allowed_executables, "firewallConfig.allowedExecutables")?;
    validate_unique_executables(&fw.blocked_executables, "firewallConfig.blockedExecutables")?;
    if fw.countdown_seconds > 15 {
        return Err(err("firewallConfig.countdownSeconds"));
    }
    Ok(fw)
}

pub fn validate_firewall_patch(mut patch: FirewallRulesPatch) -> Result<FirewallRulesPatch, String> {
    if patch.allow_lan.is_none()
        && patch.allowed_adapters.is_none()
        && patch.allowed_executables.is_none()
        && patch.blocked_executables.is_none()
    {
        return Err(err("firewallConfig"));
    }
    if let Some(ref adapters) = patch.allowed_adapters {
        patch.allowed_adapters = Some(validate_unique_aliases(adapters, "firewallConfig.allowedAdapters")?);
    }
    if let Some(ref exes) = patch.allowed_executables {
        validate_unique_executables(exes, "firewallConfig.allowedExecutables")?;
    }
    if let Some(ref exes) = patch.blocked_executables {
        validate_unique_executables(exes, "firewallConfig.blockedExecutables")?;
    }
    Ok(patch)
}

pub fn validate_settings_patch(mut patch: SettingsPatch) -> Result<SettingsPatch, String> {
    if let Some(ref theme) = patch.theme {
        if !matches!(theme.as_str(), "light" | "dark") {
            return Err(err("theme"));
        }
    }
    if let Some(ref wm) = patch.wireless_mode {
        if !matches!(wm.as_str(), "compatible" | "strict") {
            return Err(err("wirelessMode"));
        }
    }
    if let Some(mc) = patch.module_config.take() {
        patch.module_config = Some(validate_module_config(mc)?);
    }
    if let Some(ref mode) = patch.proxy_check_mode {
        if !matches!(mode.as_str(), "direct" | "system" | "custom") {
            return Err(err("proxyCheckMode"));
        }
    }
    if let Some(ref url_str) = patch.custom_proxy_url {
        if url_str.len() > 2048 {
            return Err(err("customProxyUrl"));
        }
        if !url_str.is_empty() {
            parse_proxy_url(url_str)?;
        }
    }
    if let Some(fw) = patch.firewall_config.take() {
        patch.firewall_config = Some(validate_firewall_patch(fw)?);
    }
    Ok(patch)
}

pub fn validate_settings(mut s: AppSettings) -> Result<AppSettings, String> {
    if !matches!(s.theme.as_str(), "light" | "dark") {
        return Err(err("theme"));
    }
    if !matches!(s.wireless_mode.as_str(), "compatible" | "strict") {
        return Err(err("wirelessMode"));
    }
    s.module_config = validate_module_config(s.module_config)?;
    s.firewall_config = validate_firewall_config(s.firewall_config)?;
    validate_proxy_options(&ProxyCheckOptions {
        proxy_check_mode: s.proxy_check_mode.clone(),
        custom_proxy_url: s.custom_proxy_url.clone(),
    })?;
    if let Some(ref id) = s.active_preset_id {
        validate_preset_id(id)?;
    }
    Ok(s)
}

pub fn validate_force_proxy_list(list: &[String]) -> Result<(), String> {
    if list.is_empty() {
        return Err(err("executables"));
    }
    validate_unique_executables(list, "executables")
}

pub fn validate_scan_purpose(purpose: &str) -> Result<(), String> {
    if matches!(purpose, "proxyCore" | "forceProxy") {
        Ok(())
    } else {
        Err(err("purpose"))
    }
}

pub fn validate_scan_names(names: &[String]) -> Result<(), String> {
    if names.len() > 32 {
        return Err(err("names"));
    }
    for n in names {
        if n.is_empty()
            || n.len() > 64
            || !n
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(err("names"));
        }
    }
    Ok(())
}

pub fn validate_scanned_raw(items: Vec<ScannedExecutableRaw>) -> Result<Vec<ScannedExecutableRaw>, String> {
    for item in &items {
        validate_text(&item.query, 256, false, "query")?;
        validate_text(&item.name, 256, false, "name")?;
        validate_executable(&item.path, "path")?;
        if !matches!(item.source.as_str(), "process" | "path" | "registry" | "common") {
            return Err(err("source"));
        }
    }
    Ok(items)
}

pub fn validate_outbound_action(a: &str, field: &str) -> Result<(), String> {
    if matches!(a, "Block" | "Allow" | "NotConfigured") {
        Ok(())
    } else {
        Err(err(field))
    }
}

pub fn validate_firewall_ps_state(state: FirewallPsState) -> Result<FirewallPsState, String> {
    validate_outbound_action(&state.firewall_outbound.domain, "firewallOutbound.Domain")?;
    validate_outbound_action(&state.firewall_outbound.private, "firewallOutbound.Private")?;
    validate_outbound_action(&state.firewall_outbound.public, "firewallOutbound.Public")?;
    Ok(state)
}

pub fn validate_operation_result(res: OperationResult) -> Result<OperationResult, String> {
    validate_text(&res.message, 256, false, "message")?;
    Ok(res)
}

pub fn validate_processes(items: Vec<RunningProcessInfo>) -> Result<Vec<RunningProcessInfo>, String> {
    for p in &items {
        if p.pid == 0 {
            return Err(err("pid"));
        }
        validate_text(&p.name, 256, false, "name")?;
        if p.path.chars().count() > 32768 {
            return Err(err("path"));
        }
    }
    Ok(items)
}

pub fn validate_audit_logs(logs: Vec<AuditLogEntry>) -> Result<Vec<AuditLogEntry>, String> {
    for row in &logs {
        validate_iso_date(&row.timestamp, "timestamp")?;
        validate_uuid(&row.id, "id")?;
        validate_text(&row.action, 256, false, "action")?;
        validate_text(&row.summary, 256, false, "summary")?;
        if !matches!(row.status.as_str(), "success" | "error" | "warning") {
            return Err(err("status"));
        }
    }
    Ok(logs)
}

fn validate_registry_snapshot(item: &RegistrySnapshot) -> Result<(), String> {
    validate_text(&item.name, 256, false, "registryValues.name")?;
    if item.path.chars().count() > 512 {
        return Err(err("registryValues.path"));
    }
    if !item.exists {
        if item.value_type.is_some() || item.value.is_some() {
            return Err(err("registryValues"));
        }
        return Ok(());
    }
    if item.key_existed.is_some() {
        return Err(err("registryValues.keyExisted"));
    }
    let kind = item.value_type.as_deref().ok_or_else(|| err("registryValues.type"))?;
    let val = item.value.as_ref().ok_or_else(|| err("registryValues.value"))?;
    match kind {
        "String" | "ExpandString" => {
            if !val.is_string() {
                return Err(err("registryValues.value"));
            }
        }
        "DWord" => {
            let n = val.as_i64().ok_or_else(|| err("registryValues.value"))?;
            if !(i32::MIN as i64..=i32::MAX as i64).contains(&n) {
                return Err(err("registryValues.value"));
            }
        }
        "QWord" => {
            let s = val.as_str().ok_or_else(|| err("registryValues.value"))?;
            if s.is_empty() || s.len() > 20 {
                return Err(err("registryValues.value"));
            }
            let digits = s.strip_prefix('-').unwrap_or(s);
            if digits.is_empty() || digits.len() > 19 || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(err("registryValues.value"));
            }
            s.parse::<i64>().map_err(|_| err("registryValues.value"))?;
        }
        "Binary" | "None" => {
            let arr = val.as_array().ok_or_else(|| err("registryValues.value"))?;
            for elem in arr {
                let n = elem.as_i64().ok_or_else(|| err("registryValues.value"))?;
                if !(0..=255).contains(&n) {
                    return Err(err("registryValues.value"));
                }
            }
        }
        "MultiString" => {
            let arr = val.as_array().ok_or_else(|| err("registryValues.value"))?;
            for elem in arr {
                if !elem.is_string() {
                    return Err(err("registryValues.value"));
                }
            }
        }
        _ => return Err(err("registryValues.type")),
    }
    Ok(())
}

fn replace_sid_placeholder(path: &str) -> String {
    if let Some(pos) = path.rfind("\\S-1-") {
        let suffix = &path[pos + 5..];
        if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
            return format!("{}\\{{SID}}", &path[..pos]);
        }
    }
    path.to_string()
}

pub fn validate_snapshot(s: HostSnapshot) -> Result<HostSnapshot, String> {
    validate_iso_date(&s.captured_at, "capturedAt")?;
    if let Some(Some(ref loc)) = s.default_location {
        if !loc.latitude.is_finite()
            || !(-90.0..=90.0).contains(&loc.latitude)
            || !loc.longitude.is_finite()
            || !(-180.0..=180.0).contains(&loc.longitude)
            || !loc.altitude.is_finite()
        {
            return Err(err("defaultLocation"));
        }
    }
    validate_text(&s.timezone_id, 256, false, "timezoneId")?;
    if s.geo_id <= 0 {
        return Err(err("geoId"));
    }
    validate_language_tag(&s.locale, "locale")?;
    validate_languages(&s.preferred_languages, "preferredLanguages")?;
    for (lang, methods) in &s.input_methods {
        validate_language_tag(lang, "inputMethods")?;
        for m in methods {
            validate_text(m, 256, false, "inputMethods")?;
        }
    }
    for tag in &s.preferred_languages {
        if !s.input_methods.contains_key(tag) {
            return Err("快照输入法列表不完整".to_string());
        }
    }
    validate_language_tag(&s.system_locale, "systemLocale")?;
    if s.code_page <= 0 {
        return Err(err("codePage"));
    }
    if s.ntp_server.chars().count() > 4096 {
        return Err(err("ntpServer"));
    }
    if s.services.is_empty() {
        return Err(err("services"));
    }
    for (name, svc) in &s.services {
        if !SERVICE_NAMES.contains(&name.as_str()) {
            return Err(err("services"));
        }
        if !matches!(
            svc.start_type.as_str(),
            "Automatic" | "Manual" | "Disabled" | "Boot" | "System"
        ) {
            return Err(err("services.startType"));
        }
    }
    let managed = managed_registry();
    if s.registry_values.len() != managed.len() {
        return Err(err("registryValues"));
    }
    for rv in &s.registry_values {
        validate_registry_snapshot(rv)?;
    }
    for (expected_path, expected_name) in managed.values() {
        if !s
            .registry_values
            .iter()
            .any(|v| v.name == *expected_name && replace_sid_placeholder(&v.path) == *expected_path)
        {
            return Err("快照注册表项目不完整".to_string());
        }
    }
    let mut seen_guids = HashSet::new();
    for a in &s.adapters {
        validate_text(&a.name, 256, false, "adapters.name")?;
        validate_text(&a.interface_description, 256, true, "adapters.interfaceDescription")?;
        validate_text(&a.status, 256, true, "adapters.status")?;
        validate_text(&a.mac_address, 256, true, "adapters.macAddress")?;
        validate_text(&a.virtual_reason, 256, true, "adapters.virtualReason")?;
        for ip in &a.ipv6_global_addresses {
            validate_ipv6(ip, "adapters.ipv6GlobalAddresses")?;
        }
        for ip in &a.dns_servers {
            validate_ipv4(ip, "adapters.dnsServers")?;
        }
        validate_guid(&a.interface_guid, "adapters.interfaceGuid")?;
        if !seen_guids.insert(a.interface_guid.clone()) {
            return Err(err("adapters.interfaceGuid"));
        }
        if !matches!(a.dns_source.as_str(), "automatic" | "static") {
            return Err(err("adapters.dnsSource"));
        }
        if let Some(nb) = a.netbios_options {
            if !matches!(nb, 0 | 1 | 2) {
                return Err(err("adapters.netbiosOptions"));
            }
        }
        if let Some(Some(ref mac)) = a.mac_override {
            validate_text(mac, 256, true, "adapters.macOverride")?;
        }
        if !a.is_virtual && a.enabled && a.dns_source == "static" && a.dns_servers.is_empty() {
            return Err(err("adapters.dnsServers"));
        }
    }
    for bt in &s.bluetooth_devices {
        validate_text(&bt.instance_id, 256, false, "bluetoothDevices.instanceId")?;
        let upper = bt.instance_id.to_ascii_uppercase();
        let valid_prefix = upper.starts_with("USB\\")
            || upper.starts_with("PCI\\")
            || upper.starts_with("ACPI\\")
            || upper.starts_with("UART\\");
        if !valid_prefix
            || bt
                .instance_id
                .chars()
                .any(|c| matches!(c, '*' | '?' | '[' | ']'))
        {
            return Err(err("bluetoothDevices.instanceId"));
        }
    }
    validate_outbound_action(&s.firewall_outbound.domain, "firewallOutbound.Domain")?;
    validate_outbound_action(&s.firewall_outbound.private, "firewallOutbound.Private")?;
    validate_outbound_action(&s.firewall_outbound.public, "firewallOutbound.Public")?;
    Ok(s)
}
