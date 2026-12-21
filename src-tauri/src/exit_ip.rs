use crate::geo_data::{
    country_for_geo_id, default_locale_for_country, geo_id_for_country, iana_to_windows,
    is_domestic_dns, is_local_dns,
};
use crate::models::{ExitIpCheckResult, OfflineAuditReport, ProxyCheckOptions, RegionPreset};
use crate::presets::match_preset_by_geo;
use crate::ps_runner::BoxFuture;
use crate::validation::{parse_proxy_url, validate_preset, validate_proxy_options};
use chrono::Utc;
use serde_json::Value;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use url::Url;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const ENDPOINTS: &[&str] = &[
    "https://ipwho.is/",
    "https://ipapi.co/json/",
    "http://ip-api.com/json/?fields=status,country,countryCode,city,timezone,isp,as,query",
];

#[derive(Debug, Clone)]
pub struct ExitCheck {
    pub result: ExitIpCheckResult,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
}

pub trait HttpFetcher: Send + Sync {
    fn fetch_json<'a>(
        &'a self,
        endpoint: &'a str,
        proxy: Option<Url>,
    ) -> BoxFuture<'a, Result<Value, String>>;
}

pub struct CurlHttpFetcher;

/// Formats curl `--config -` stdin payload, ensuring SOCKS resolves DNS remotely (`socks5h:`).
pub fn build_curl_config(proxy: Option<&Url>) -> String {
    let proxy_arg = match proxy {
        Some(u) => {
            let s = u.as_str();
            if let Some(rest) = s
                .strip_prefix("socks5:")
                .or_else(|| s.strip_prefix("socks:"))
                .or_else(|| s.strip_prefix("SOCKS5:"))
                .or_else(|| s.strip_prefix("SOCKS:"))
            {
                format!("socks5h:{rest}")
            } else {
                s.to_string()
            }
        }
        None => String::new(),
    };
    let quoted_proxy = serde_json::to_string(&proxy_arg).unwrap_or_else(|_| "\"\"".to_string());
    let noproxy = if proxy.is_some() { "\"\"" } else { "\"*\"" };
    format!("proxy = {quoted_proxy}\nnoproxy = {noproxy}\n")
}

impl HttpFetcher for CurlHttpFetcher {
    fn fetch_json<'a>(
        &'a self,
        endpoint: &'a str,
        proxy: Option<Url>,
    ) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move {
            let system_root =
                std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
            let curl_exe = PathBuf::from(system_root).join("System32").join("curl.exe");
            let config = build_curl_config(proxy.as_ref());

            let mut cmd = Command::new(&curl_exe);
            cmd.args([
                "-q",
                "--silent",
                "--fail",
                "--connect-timeout",
                "4",
                "--max-time",
                "8",
                "--max-filesize",
                "65536",
                "--config",
                "-",
                "--url",
                endpoint,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
            #[cfg(windows)]
            cmd.creation_flags(CREATE_NO_WINDOW);

            let mut child = cmd.spawn().map_err(|_| "请求失败".to_string())?;
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(config.as_bytes()).await;
                let _ = stdin.shutdown().await;
            }

            let out = tokio::time::timeout(Duration::from_millis(9500), child.wait_with_output())
                .await
                .map_err(|_| "请求失败".to_string())?
                .map_err(|_| "请求失败".to_string())?;

            if !out.status.success() || out.stdout.len() > 65536 {
                return Err("请求失败".to_string());
            }
            serde_json::from_slice(&out.stdout).map_err(|_| "响应格式错误".to_string())
        })
    }
}

/// Parses a Windows WinHTTP / IE proxy entry (e.g. `"127.0.0.1:10808"`,
/// `"http=127.0.0.1:7890;https=127.0.0.1:7890"`, `"socks=127.0.0.1:1080"`) into a validated `Url`.
pub fn parse_windows_proxy_string(raw: &str, endpoint: &str) -> Result<Url, String> {
    let want_https = endpoint.to_ascii_lowercase().starts_with("https://");
    let parts: Vec<&str> = raw
        .split([';', ' '])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return Err("无法识别系统代理".to_string());
    }

    let mut http_entry: Option<&str> = None;
    let mut https_entry: Option<&str> = None;
    let mut socks_entry: Option<&str> = None;
    let mut plain_entry: Option<&str> = None;

    for part in parts {
        if let Some((k, v)) = part.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "https" => https_entry = Some(val),
                "http" => http_entry = Some(val),
                "socks" | "socks5" => socks_entry = Some(val),
                _ => {}
            }
        } else if plain_entry.is_none() {
            plain_entry = Some(part);
        }
    }

    let candidate = if want_https {
        https_entry
            .map(|v| ("http", v))
            .or_else(|| http_entry.map(|v| ("http", v)))
            .or_else(|| socks_entry.map(|v| ("socks5h", v)))
            .or_else(|| plain_entry.map(|v| ("http", v)))
    } else {
        http_entry
            .map(|v| ("http", v))
            .or_else(|| socks_entry.map(|v| ("socks5h", v)))
            .or_else(|| plain_entry.map(|v| ("http", v)))
    };

    let Some((default_scheme, addr)) = candidate else {
        return Err("无法识别系统代理".to_string());
    };

    let url_str = if addr.contains("://") {
        addr.to_string()
    } else {
        format!("{default_scheme}://{addr}")
    };
    parse_proxy_url(&url_str)
}

#[cfg(windows)]
fn resolve_system_proxy_winhttp(endpoint: &str) -> Result<Option<Url>, String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::ptr;

    #[repr(C)]
    struct WinHttpCurrentUserIeProxyConfig {
        f_auto_detect: i32,
        lpsz_auto_config_url: *mut u16,
        lpsz_proxy: *mut u16,
        lpsz_proxy_bypass: *mut u16,
    }

    #[repr(C)]
    struct WinHttpAutoProxyOptions {
        dw_flags: u32,
        dw_auto_detect_flags: u32,
        lpsz_auto_config_url: *const u16,
        lpv_reserved: *mut std::ffi::c_void,
        dw_reserved: u32,
        f_auto_logon_if_challenged: i32,
    }

    #[repr(C)]
    struct WinHttpProxyInfo {
        dw_access_type: u32,
        lpsz_proxy: *mut u16,
        lpsz_proxy_bypass: *mut u16,
    }

    #[link(name = "winhttp")]
    extern "system" {
        fn WinHttpGetIEProxyConfigForCurrentUser(
            p_proxy_config: *mut WinHttpCurrentUserIeProxyConfig,
        ) -> i32;
        fn WinHttpOpen(
            psz_agent_w: *const u16,
            dw_access_type: u32,
            psz_proxy_w: *const u16,
            psz_proxy_bypass_w: *const u16,
            dw_flags: u32,
        ) -> *mut std::ffi::c_void;
        fn WinHttpGetProxyForUrl(
            h_session: *mut std::ffi::c_void,
            lpcwsz_url: *const u16,
            p_auto_proxy_options: *const WinHttpAutoProxyOptions,
            p_proxy_info: *mut WinHttpProxyInfo,
        ) -> i32;
        fn WinHttpCloseHandle(h_internet: *mut std::ffi::c_void) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalFree(hmem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
    }

    unsafe fn wide_to_string(ptr: *mut u16) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        Some(OsString::from_wide(slice).to_string_lossy().into_owned())
    }

    fn to_wide(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    const WINHTTP_ACCESS_TYPE_NO_PROXY: u32 = 1;
    const WINHTTP_ACCESS_TYPE_NAMED_PROXY: u32 = 3;
    const WINHTTP_AUTOPROXY_AUTO_DETECT: u32 = 0x0000_0001;
    const WINHTTP_AUTOPROXY_CONFIG_URL: u32 = 0x0000_0002;
    const WINHTTP_AUTO_DETECT_TYPE_DHCP: u32 = 0x0000_0001;
    const WINHTTP_AUTO_DETECT_TYPE_DNS_A: u32 = 0x0000_0002;

    let mut ie_cfg = WinHttpCurrentUserIeProxyConfig {
        f_auto_detect: 0,
        lpsz_auto_config_url: ptr::null_mut(),
        lpsz_proxy: ptr::null_mut(),
        lpsz_proxy_bypass: ptr::null_mut(),
    };

    let ok = unsafe { WinHttpGetIEProxyConfigForCurrentUser(&mut ie_cfg) };
    if ok == 0 {
        return Ok(None);
    }

    let auto_url = unsafe { wide_to_string(ie_cfg.lpsz_auto_config_url) };
    let manual_proxy = unsafe { wide_to_string(ie_cfg.lpsz_proxy) };
    let _manual_bypass = unsafe { wide_to_string(ie_cfg.lpsz_proxy_bypass) };

    unsafe {
        if !ie_cfg.lpsz_auto_config_url.is_null() {
            GlobalFree(ie_cfg.lpsz_auto_config_url as *mut _);
        }
        if !ie_cfg.lpsz_proxy.is_null() {
            GlobalFree(ie_cfg.lpsz_proxy as *mut _);
        }
        if !ie_cfg.lpsz_proxy_bypass.is_null() {
            GlobalFree(ie_cfg.lpsz_proxy_bypass as *mut _);
        }
    }

    // 1. PAC URL or WPAD auto-detect
    let has_pac = auto_url.as_ref().map(|s| !s.is_empty()).unwrap_or(false);
    if has_pac || (ie_cfg.f_auto_detect != 0 && manual_proxy.is_none()) {
        let agent = to_wide("WocowPrivacyEnvs/2.0");
        let session = unsafe {
            WinHttpOpen(
                agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_NO_PROXY,
                ptr::null(),
                ptr::null(),
                0,
            )
        };
        if !session.is_null() {
            let pac_wide = auto_url.as_deref().map(to_wide);
            let mut flags = 0u32;
            let mut detect_flags = 0u32;
            if ie_cfg.f_auto_detect != 0 {
                flags |= WINHTTP_AUTOPROXY_AUTO_DETECT;
                detect_flags = WINHTTP_AUTO_DETECT_TYPE_DHCP | WINHTTP_AUTO_DETECT_TYPE_DNS_A;
            }
            if pac_wide.is_some() {
                flags |= WINHTTP_AUTOPROXY_CONFIG_URL;
            }
            let auto_opts = WinHttpAutoProxyOptions {
                dw_flags: flags,
                dw_auto_detect_flags: detect_flags,
                lpsz_auto_config_url: pac_wide
                    .as_ref()
                    .map(|v| v.as_ptr())
                    .unwrap_or(ptr::null()),
                lpv_reserved: ptr::null_mut(),
                dw_reserved: 0,
                f_auto_logon_if_challenged: 1,
            };
            let url_wide = to_wide(endpoint);
            let mut info = WinHttpProxyInfo {
                dw_access_type: 0,
                lpsz_proxy: ptr::null_mut(),
                lpsz_proxy_bypass: ptr::null_mut(),
            };
            let resolved = unsafe {
                WinHttpGetProxyForUrl(session, url_wide.as_ptr(), &auto_opts, &mut info)
            };
            unsafe {
                WinHttpCloseHandle(session);
            }
            if resolved != 0 {
                let pac_proxy = unsafe { wide_to_string(info.lpsz_proxy) };
                unsafe {
                    if !info.lpsz_proxy.is_null() {
                        GlobalFree(info.lpsz_proxy as *mut _);
                    }
                    if !info.lpsz_proxy_bypass.is_null() {
                        GlobalFree(info.lpsz_proxy_bypass as *mut _);
                    }
                }
                if info.dw_access_type == WINHTTP_ACCESS_TYPE_NAMED_PROXY {
                    if let Some(p) = pac_proxy.filter(|s| !s.is_empty()) {
                        return Ok(Some(parse_windows_proxy_string(&p, endpoint)?));
                    }
                }
                return Ok(None);
            } else if has_pac {
                // Explicit PAC was configured and failed; do not silently fall back to DIRECT.
                return Err("系统代理解析失败".to_string());
            }
        }
    }

    // 2. Manual Windows system proxy
    if let Some(p) = manual_proxy.filter(|s| !s.trim().is_empty()) {
        return Ok(Some(parse_windows_proxy_string(&p, endpoint)?));
    }

    Ok(None)
}

#[cfg(not(windows))]
fn resolve_system_proxy_winhttp(_endpoint: &str) -> Result<Option<Url>, String> {
    Ok(None)
}

async fn resolve_route(
    endpoint: &str,
    options: &ProxyCheckOptions,
) -> Result<Option<Url>, String> {
    match options.proxy_check_mode.as_str() {
        "direct" => Ok(None),
        "custom" => Ok(Some(parse_proxy_url(&options.custom_proxy_url)?)),
        "system" => {
            let ep = endpoint.to_string();
            let res = tokio::time::timeout(
                Duration::from_secs(4),
                tokio::task::spawn_blocking(move || resolve_system_proxy_winhttp(&ep)),
            )
            .await
            .map_err(|_| "系统代理解析超时".to_string())?
            .map_err(|_| "系统代理解析失败".to_string())?;
            res
        }
        _ => Err("代理模式无效".to_string()),
    }
}

fn clean_str(val: Option<&Value>) -> String {
    let Some(s) = val.and_then(|v| v.as_str()) else {
        return String::new();
    };
    s.chars()
        .filter(|&c| (c as u32) >= 0x20 && (c as u32) != 0x7f)
        .collect::<String>()
        .trim()
        .chars()
        .take(150)
        .collect()
}

pub async fn check_exit_ip(
    fetcher: &dyn HttpFetcher,
    options: &ProxyCheckOptions,
    host: &OfflineAuditReport,
    presets: &[RegionPreset],
) -> Result<ExitCheck, String> {
    validate_proxy_options(options)?;

    for &endpoint in ENDPOINTS {
        let proxy = match resolve_route(endpoint, options).await {
            Ok(p) => p,
            Err(_) => continue,
        };
        let raw = match fetcher.fetch_json(endpoint, proxy.clone()).await {
            Ok(v) => v,
            Err(_) => continue,
        };
        let Some(obj) = raw.as_object() else {
            continue;
        };
        if obj.get("success") == Some(&Value::Bool(false))
            || obj.get("error").map(|v| v.is_truthy_err()).unwrap_or(false)
            || obj.get("status").and_then(|v| v.as_str()) == Some("fail")
        {
            continue;
        }
        let ip = clean_str(obj.get("ip").or_else(|| obj.get("query")));
        let country_code =
            clean_str(obj.get("country_code").or_else(|| obj.get("countryCode")))
                .to_ascii_uppercase();
        let zone = clean_str(
            obj.get("timezone")
                .and_then(|tz| tz.as_object().and_then(|m| m.get("id")).or(Some(tz))),
        );
        if ip.parse::<IpAddr>().is_err()
            || country_code.len() != 2
            || !country_code.bytes().all(|b| b.is_ascii_uppercase())
            || zone.is_empty()
            || !zone
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'.' | b'/' | b'-'))
        {
            continue;
        }

        let conn = obj.get("connection").and_then(|v| v.as_object());
        let asn_val = conn
            .and_then(|c| c.get("asn"))
            .or_else(|| obj.get("asn"))
            .or_else(|| obj.get("as"));
        let asn = match asn_val {
            Some(Value::Number(n)) => Some(format!("AS{n}")),
            other => {
                let s = clean_str(other);
                if s.is_empty() { None } else { Some(s) }
            }
        };

        // Redacted proxy description: protocol + host[:port], never credentials!
        let proxy_desc = match &proxy {
            Some(u) => {
                let host_port = match u.port() {
                    Some(p) => format!("{}:{p}", u.host_str().unwrap_or("")),
                    None => u.host_str().unwrap_or("").to_string(),
                };
                format!("{}://{host_port}", u.scheme())
            }
            None => "DIRECT".to_string(),
        };

        let dns_leak_warning = country_code != "CN"
            && host.adapters.iter().any(|a| {
                !a.is_virtual
                    && a.status == "Up"
                    && a.dns_servers
                        .iter()
                        .any(|d| is_domestic_dns(d) || is_local_dns(d))
            });

        let result = ExitIpCheckResult {
            timestamp: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            ip,
            country_code: country_code.clone(),
            country: clean_str(obj.get("country_name").or_else(|| obj.get("country"))),
            city: clean_str(obj.get("city")),
            iana_timezone: zone.clone(),
            isp: clean_str(
                conn.and_then(|c| c.get("isp"))
                    .or_else(|| obj.get("org"))
                    .or_else(|| obj.get("isp")),
            ),
            asn,
            proxy_used: format!("{} / {}", options.proxy_check_mode, proxy_desc),
            timezone_mismatch: iana_to_windows(&zone) != Some(host.current_timezone.as_str()),
            country_mismatch: country_for_geo_id(host.current_geo_id)
                != Some(country_code.as_str()),
            dns_leak_warning,
            matched_preset_id: match_preset_by_geo(&country_code, &zone, presets)
                .map(|p| p.id.clone()),
            error: None,
        };

        let lat = obj.get("latitude").and_then(|v| v.as_f64());
        let lon = obj.get("longitude").and_then(|v| v.as_f64());
        let (latitude, longitude) = match (lat, lon) {
            (Some(la), Some(lo)) if la.abs() <= 90.0 && lo.abs() <= 180.0 => (Some(la), Some(lo)),
            _ => (None, None),
        };

        return Ok(ExitCheck {
            result,
            latitude,
            longitude,
        });
    }

    Err("出口 IP 查询失败，请检查网络和代理设置".to_string())
}

trait TruthyErr {
    fn is_truthy_err(&self) -> bool;
}
impl TruthyErr for Value {
    fn is_truthy_err(&self) -> bool {
        match self {
            Value::Null | Value::Bool(false) => false,
            Value::String(s) => !s.is_empty(),
            _ => true,
        }
    }
}

pub fn build_alignment_preset(
    check: &ExitCheck,
    presets: &[RegionPreset],
) -> Result<(RegionPreset, bool), String> {
    let cc = &check.result.country_code;
    let zone = &check.result.iana_timezone;
    if let Some(matched) = match_preset_by_geo(cc, zone, presets) {
        return Ok((matched.clone(), false));
    }
    let geo_id = geo_id_for_country(cc).ok_or_else(|| "没有可用的 Windows 地区或时区映射".to_string())?;
    let timezone_id = iana_to_windows(zone)
        .ok_or_else(|| "没有可用的 Windows 地区或时区映射".to_string())?
        .to_string();
    let locale = default_locale_for_country(cc);
    let preset = validate_preset(RegionPreset {
        id: format!("exit-{cc}"),
        name: format!("{cc} {zone}"),
        built_in: false,
        region_code: cc.clone(),
        timezone_id,
        iana_timezone: zone.clone(),
        geo_id,
        locale: locale.clone(),
        preferred_languages: vec![locale],
        dns_servers: ["1.1.1.1".to_string(), "8.8.8.8".to_string()],
        ntp_server: "time.windows.com".to_string(),
        default_latitude: check.latitude.unwrap_or(0.0),
        default_longitude: check.longitude.unwrap_or(0.0),
    })?;
    Ok((preset, true))
}
