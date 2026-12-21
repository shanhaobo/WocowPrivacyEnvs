use crate::geo_data::{is_domestic_dns, is_local_dns};
use crate::models::{
    AppSettings, NetworkAdapterInfo, OfflineAuditItem, OfflineAuditReport, RegionPreset,
    ServiceSnapshot,
};
use crate::ps_runner::PsExecutor;
use crate::validation::{
    managed_registry, validate_ipv4, validate_ipv6, validate_language_tag, validate_text,
    SERVICE_NAMES,
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawAuditAdapter {
    name: String,
    interface_description: String,
    status: String,
    mac_address: String,
    is_virtual: bool,
    virtual_reason: String,
    ipv6_enabled: bool,
    ipv6_global_addresses: Vec<String>,
    dns_servers: Vec<String>,
    is_wifi: bool,
    is_bluetooth: bool,
    #[serde(default)]
    #[allow(dead_code)]
    interface_guid: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    enabled: Option<bool>,
    #[serde(default)]
    #[allow(dead_code)]
    dns_source: Option<String>,
    netbios_options: Option<i64>,
    #[serde(default)]
    wifi_auto_config: Option<bool>,
    #[serde(default)]
    #[allow(dead_code)]
    mac_override: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawAudit {
    is_admin: bool,
    wifi_bssid_count: i64,
    current_geo_id: i64,
    code_page: i64,
    current_timezone: String,
    current_locale: String,
    current_languages: Vec<String>,
    auto_timezone: bool,
    system_locale: String,
    ntp_server: String,
    firewall_shield_active: bool,
    services: BTreeMap<String, ServiceSnapshot>,
    registry: BTreeMap<String, Value>,
    adapters: Vec<RawAuditAdapter>,
    #[allow(dead_code)]
    wifi_auto_config: BTreeMap<String, Option<bool>>,
    unavailable: Vec<String>,
}

fn validate_raw_audit(raw: RawAudit) -> Result<RawAudit, String> {
    if raw.wifi_bssid_count < -1 {
        return Err("无效数据 wifiBssidCount".to_string());
    }
    validate_text(&raw.current_timezone, 256, false, "currentTimezone")?;
    validate_text(&raw.current_locale, 256, true, "currentLocale")?;
    for lang in &raw.current_languages {
        validate_language_tag(lang, "currentLanguages")?;
    }
    validate_text(&raw.system_locale, 256, true, "systemLocale")?;
    if raw.services.is_empty() {
        return Err("无效数据 services".to_string());
    }
    for (name, svc) in &raw.services {
        if !SERVICE_NAMES.contains(&name.as_str()) {
            return Err("无效数据 services".to_string());
        }
        if !matches!(
            svc.start_type.as_str(),
            "Automatic" | "Manual" | "Disabled" | "Boot" | "System"
        ) {
            return Err("无效数据 services.startType".to_string());
        }
    }
    let managed = managed_registry();
    for k in raw.registry.keys() {
        if !managed.contains_key(k) {
            return Err("无效数据 registry".to_string());
        }
    }
    for a in &raw.adapters {
        validate_text(&a.name, 256, false, "adapters.name")?;
        for ip in &a.ipv6_global_addresses {
            validate_ipv6(ip, "adapters.ipv6GlobalAddresses")?;
        }
        for ip in &a.dns_servers {
            validate_ipv4(ip, "adapters.dnsServers")?;
        }
        if let Some(nb) = a.netbios_options {
            if !matches!(nb, 0 | 1 | 2) {
                return Err("无效数据 adapters.netbiosOptions".to_string());
            }
        }
    }
    for u in &raw.unavailable {
        validate_text(u, 256, false, "unavailable")?;
    }
    Ok(raw)
}

fn reg_str<'a>(reg: &'a BTreeMap<String, Value>, key: &str) -> Option<&'a str> {
    reg.get(key).and_then(|v| v.as_str())
}

fn reg_i64(reg: &BTreeMap<String, Value>, key: &str) -> Option<i64> {
    reg.get(key).and_then(|v| v.as_i64())
}

fn reg_display(reg: &BTreeMap<String, Value>, key: &str) -> String {
    match reg.get(key) {
        None | Some(Value::Null) => "未配置".to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(v) => v.to_string(),
    }
}

pub async fn run_offline_audit(
    ps: &dyn PsExecutor,
    target: &RegionPreset,
    settings: &AppSettings,
) -> Result<OfflineAuditReport, String> {
    let raw_val = ps.run_ps("audit", "", serde_json::json!({})).await?;
    let raw: RawAudit = serde_json::from_value(raw_val).map_err(|e| format!("无效数据 {e}"))?;
    let raw = validate_raw_audit(raw)?;

    let wifi_bssid_count = if raw.wifi_bssid_count < 0 {
        None
    } else {
        Some(raw.wifi_bssid_count)
    };

    let mut items = Vec::new();
    let mut penalty: f64 = 0.0;
    let mut total_weight: f64 = 0.0;

    let mut finding = |category: &str,
                       id: &str,
                       title: &str,
                       current_value: String,
                       risk: bool,
                       severity: &str,
                       detail: String,
                       can_fix: bool| {
        let weight = match severity {
            "high" => 11.0,
            "medium" => 6.0,
            "low" => 3.0,
            _ => 0.0,
        };
        total_weight += weight;
        if risk {
            penalty += weight;
        }
        items.push(OfflineAuditItem {
            id: id.to_string(),
            category: category.to_string(),
            title: title.to_string(),
            severity: if risk { severity } else { "pass" }.to_string(),
            current_value: if current_value.is_empty() {
                "未知".to_string()
            } else {
                current_value
            },
            detail,
            fix_action_id: if risk && can_fix && id != "probe" {
                Some(id.to_string())
            } else {
                None
            },
            requires_admin: true,
            requires_reboot: Some(id == "codePage" && risk),
        });
    };

    let reg = &raw.registry;
    let adapters = &raw.adapters;
    let physical: Vec<&RawAuditAdapter> = adapters
        .iter()
        .filter(|a| !a.is_virtual && !a.is_bluetooth && a.status == "Up")
        .collect();
    let wireless: Vec<&RawAuditAdapter> = adapters
        .iter()
        .filter(|a| a.is_wifi && !a.is_virtual && a.status != "Disabled")
        .collect();

    let enabled_services = |names: &[&str]| -> Vec<String> {
        names
            .iter()
            .filter_map(|&name| {
                let svc = raw.services.get(name)?;
                if svc.running || svc.start_type != "Disabled" {
                    Some(name.to_string())
                } else {
                    None
                }
            })
            .collect()
    };

    if !raw.unavailable.is_empty() {
        finding(
            "networkAntiLeak",
            "probe",
            "部分检测受限",
            raw.unavailable.join("、"),
            true,
            "low",
            "部分系统接口不可用。网卡信息可能来自只读备用接口，请以管理员身份复查。".to_string(),
            false,
        );
    }

    let location_svcs = enabled_services(&["lfsvc", "SensrSvc", "SensorService", "MapsBroker"]);
    let policies_ok = ["DisableLocation", "DisableSensors", "DisableWindowsLocationProvider"]
        .iter()
        .all(|k| reg_i64(reg, k) == Some(1));
    finding(
        "locationWireless",
        "location",
        "定位和传感器",
        if location_svcs.is_empty() {
            "服务已停用或未安装".to_string()
        } else {
            location_svcs.join("、")
        },
        !location_svcs.is_empty()
            || !policies_ok
            || reg_str(reg, "location") != Some("Deny")
            || reg_str(reg, "machineLocation") != Some("Deny"),
        "high",
        format!(
            "关闭定位服务、传感器及定位授权。当前用户授权 {}",
            reg_display(reg, "location")
        ),
        true,
    );

    finding(
        "locationWireless",
        "wifiData",
        "Wi-Fi 数据授权",
        format!(
            "{} / {}",
            reg_display(reg, "wifiData"),
            reg_display(reg, "machineWifi")
        ),
        reg_str(reg, "wifiData") != Some("Deny") || reg_str(reg, "machineWifi") != Some("Deny"),
        "high",
        "拒绝用户和设备级 wifiData 访问，限制应用读取附近无线网络。".to_string(),
        true,
    );

    let visible = wifi_bssid_count.map(|c| c > 0).unwrap_or(false);
    let scanning = wireless.iter().any(|a| a.wifi_auto_config != Some(false));
    let strict = settings.wireless_mode == "strict";
    finding(
        "locationWireless",
        "wifi",
        "附近可见 BSSID",
        match wifi_bssid_count {
            None => "无法访问 WLAN API".to_string(),
            Some(c) => c.to_string(),
        },
        visible || scanning || wifi_bssid_count.is_none() || (strict && !wireless.is_empty()),
        if visible { "high" } else { "low" },
        if strict {
            "极严模式将禁用物理无线网卡，当前无线连接会断开。".to_string()
        } else {
            "关闭无线自动配置。已有扫描缓存可能暂时可见，自动重连可能受影响。".to_string()
        },
        !wireless.is_empty(),
    );

    let bt_enabled = !enabled_services(&["bthserv"]).is_empty();
    let bt_hw_active = adapters
        .iter()
        .any(|a| !a.is_virtual && a.is_bluetooth && a.status != "Disabled");
    finding(
        "locationWireless",
        "bluetooth",
        "蓝牙发现",
        if bt_enabled {
            "服务可用".to_string()
        } else {
            "服务已停用或未安装".to_string()
        },
        bt_enabled || (strict && bt_hw_active),
        "medium",
        if strict {
            "极严模式会禁用蓝牙设备，可能影响键鼠。".to_string()
        } else {
            "停用蓝牙支持服务以降低附近设备探测风险。".to_string()
        },
        true,
    );

    finding(
        "timeRegion",
        "timezone",
        "时区和自动时区",
        format!(
            "{}{}",
            raw.current_timezone,
            if raw.auto_timezone {
                " · 自动"
            } else {
                " · 手动"
            }
        ),
        raw.auto_timezone || raw.current_timezone != target.timezone_id,
        "high",
        format!("关闭自动时区并设置为 {}", target.timezone_id),
        true,
    );

    finding(
        "timeRegion",
        "geo",
        "主位置 GeoID",
        raw.current_geo_id.to_string(),
        raw.current_geo_id != target.geo_id,
        "high",
        format!("目标地区为 {} ({})", target.name, target.geo_id),
        true,
    );

    finding(
        "timeRegion",
        "culture",
        "区域格式",
        raw.current_locale.clone(),
        raw.current_locale != target.locale,
        "medium",
        format!("目标区域格式为 {}", target.locale),
        true,
    );

    let ntp_primary = raw.ntp_server.split(',').next().unwrap_or("");
    finding(
        "timeRegion",
        "ntp",
        "时间服务器",
        raw.ntp_server.clone(),
        ntp_primary != target.ntp_server,
        "low",
        format!("目标时间服务器为 {}", target.ntp_server),
        true,
    );

    let langs_match = target
        .preferred_languages
        .iter()
        .enumerate()
        .all(|(i, l)| raw.current_languages.get(i).map(|s| s.as_str()) == Some(l.as_str()));
    finding(
        "languageCodePage",
        "languages",
        "首选应用语言",
        raw.current_languages.join("、"),
        !langs_match,
        "medium",
        format!("目标首选语言为 {}", target.preferred_languages.join("、")),
        true,
    );

    let cp_risk = if settings.module_config.system_code_page_utf8 {
        raw.code_page != 65001
    } else {
        matches!(raw.code_page, 936 | 950)
    };
    finding(
        "languageCodePage",
        "codePage",
        "系统代码页",
        format!("{} · {}", raw.code_page, raw.system_locale),
        cp_risk,
        "medium",
        "非 Unicode 应用可读取系统代码页。需明确开启 UTF-8 选项，重启后生效。".to_string(),
        settings.module_config.system_code_page_utf8,
    );

    let dns_suspicious: Vec<String> = physical
        .iter()
        .flat_map(|a| a.dns_servers.iter())
        .filter(|d| is_domestic_dns(d) || is_local_dns(d))
        .cloned()
        .collect();
    let ipv6_global: Vec<String> = physical
        .iter()
        .flat_map(|a| a.ipv6_global_addresses.iter())
        .cloned()
        .collect();
    let netbios_names: Vec<String> = physical
        .iter()
        .filter(|a| a.netbios_options != Some(2))
        .map(|a| a.name.clone())
        .collect();

    finding(
        "networkAntiLeak",
        "dns",
        "物理网卡 DNS",
        if dns_suspicious.is_empty() {
            "未发现可疑地址".to_string()
        } else {
            dns_suspicious.join("、")
        },
        !dns_suspicious.is_empty(),
        "high",
        format!(
            "国内解析器或局域网转发可能暴露网络来源。目标 DNS 为 {}",
            target.dns_servers.join("、")
        ),
        true,
    );

    let any_ipv6_enabled = physical.iter().any(|a| a.ipv6_enabled);
    finding(
        "networkAntiLeak",
        "ipv6",
        "物理网卡公网 IPv6",
        if ipv6_global.is_empty() {
            "无公网地址".to_string()
        } else {
            ipv6_global.join("、")
        },
        !ipv6_global.is_empty() || any_ipv6_enabled,
        if !ipv6_global.is_empty() { "high" } else { "low" },
        "仅关闭物理网卡的 IPv6 绑定，保留隧道接口。".to_string(),
        true,
    );

    finding(
        "networkAntiLeak",
        "netbios",
        "NetBIOS",
        if netbios_names.is_empty() {
            "未发现启用的接口".to_string()
        } else {
            netbios_names.join("、")
        },
        !netbios_names.is_empty(),
        "medium",
        "关闭物理网卡的 NetBIOS over TCP/IP。".to_string(),
        true,
    );

    for (id, key, name) in [
        ("llmnr", "EnableMulticast", "LLMNR"),
        ("mdns", "EnableMDNS", "mDNS"),
    ] {
        finding(
            "networkAntiLeak",
            id,
            name,
            reg_display(reg, key),
            reg_i64(reg, key) != Some(0),
            "medium",
            "禁用本地多播名称解析，可能影响局域网发现。".to_string(),
            true,
        );
    }

    let telemetry_svcs = enabled_services(&["DiagTrack", "dmwappushservice"]);
    finding(
        "telemetryPrivacy",
        "telemetry",
        "诊断遥测服务",
        if telemetry_svcs.is_empty() {
            "已停用或未安装".to_string()
        } else {
            telemetry_svcs.join("、")
        },
        !telemetry_svcs.is_empty(),
        "medium",
        "停用诊断跟踪和推送服务。".to_string(),
        true,
    );

    let tracking_keys: Vec<&str> = [
        "advertising",
        "EnableActivityFeed",
        "PublishUserActivities",
        "UploadUserActivities",
        "AllowClipboardHistory",
        "AllowCrossDeviceClipboard",
        "CloudClipboardAutomaticUpload",
        "EnableClipboardHistory",
        "HasAccepted",
    ]
    .into_iter()
    .filter(|k| reg_i64(reg, k) != Some(0))
    .collect();
    finding(
        "telemetryPrivacy",
        "tracking",
        "广告、活动历史和云同步",
        if tracking_keys.is_empty() {
            "已限制".to_string()
        } else {
            tracking_keys.join("、")
        },
        !tracking_keys.is_empty() || reg_i64(reg, "DisableLocation") != Some(1),
        "low",
        "限制广告 ID、位置历史、活动源、剪贴板同步和在线语音。".to_string(),
        true,
    );

    let fw_unavailable = raw.unavailable.iter().any(|u| u == "firewall");
    finding(
        "firewallShield",
        "firewall",
        "防火墙出站护盾",
        if fw_unavailable {
            "无法验证".to_string()
        } else if raw.firewall_shield_active {
            "已启用".to_string()
        } else {
            "未启用".to_string()
        },
        !raw.firewall_shield_active,
        "high",
        "默认阻止出站，已有显式放行规则仍然生效。开启后需在 15 秒内确认。".to_string(),
        true,
    );

    let score = if total_weight > 0.0 {
        (100.0 * (1.0 - penalty / total_weight)).round() as i64
    } else {
        100
    };

    Ok(OfflineAuditReport {
        timestamp: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        score,
        is_admin: raw.is_admin,
        wifi_bssid_count,
        code_page: raw.code_page,
        current_timezone: raw.current_timezone,
        current_geo_id: raw.current_geo_id,
        current_locale: raw.current_locale,
        current_languages: raw.current_languages,
        firewall_shield_active: raw.firewall_shield_active,
        items,
        adapters: raw
            .adapters
            .into_iter()
            .map(|a| NetworkAdapterInfo {
                name: a.name,
                interface_description: a.interface_description,
                status: a.status,
                mac_address: a.mac_address,
                is_virtual: a.is_virtual,
                virtual_reason: a.virtual_reason,
                ipv6_enabled: a.ipv6_enabled,
                ipv6_global_addresses: a.ipv6_global_addresses,
                dns_servers: a.dns_servers,
                is_wifi: a.is_wifi,
                is_bluetooth: a.is_bluetooth,
            })
            .collect(),
    })
}
