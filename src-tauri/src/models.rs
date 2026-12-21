use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const FIREWALL_CONFIRMATION_SECONDS: u32 = 15;

pub const DEFAULT_PROXY_CORE_SCAN: &[&str] = &[
    "xray", "sing-box", "mihomo", "v2ray", "clash", "hysteria", "wireguard", "v2rayN",
];

pub const DEFAULT_FORCE_PROXY_SCAN: &[&str] = &["chrome", "agy", "codex", "claude"];

/// Helper for fields where JSON absent (`None`) is distinct from JSON `null` (`Some(None)`).
fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegionPreset {
    pub id: String,
    pub name: String,
    pub region_code: String,
    pub built_in: bool,
    pub timezone_id: String,
    pub iana_timezone: String,
    pub geo_id: i64,
    pub locale: String,
    pub preferred_languages: Vec<String>,
    pub ntp_server: String,
    pub dns_servers: [String; 2],
    pub default_latitude: f64,
    pub default_longitude: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CustomPresetInput {
    pub name: String,
    pub region_code: String,
    pub timezone_id: String,
    pub iana_timezone: String,
    pub geo_id: i64,
    pub locale: String,
    pub preferred_languages: Vec<String>,
    pub ntp_server: String,
    pub dns_servers: [String; 2],
    pub default_latitude: f64,
    pub default_longitude: f64,
}

impl From<RegionPreset> for CustomPresetInput {
    fn from(p: RegionPreset) -> Self {
        Self {
            name: p.name,
            region_code: p.region_code,
            timezone_id: p.timezone_id,
            iana_timezone: p.iana_timezone,
            geo_id: p.geo_id,
            locale: p.locale,
            preferred_languages: p.preferred_languages,
            ntp_server: p.ntp_server,
            dns_servers: p.dns_servers,
            default_latitude: p.default_latitude,
            default_longitude: p.default_longitude,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ModuleConfig {
    pub location_wireless: bool,
    pub time_region: bool,
    pub language_code_page: bool,
    pub network_anti_leak: bool,
    pub telemetry_privacy: bool,
    pub hide_chinese_ime: bool,
    pub system_code_page_utf8: bool,
    pub mac_randomization: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_adapter_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FirewallShieldConfig {
    pub enabled: bool,
    pub allow_lan: bool,
    pub allowed_adapters: Vec<String>,
    pub allowed_executables: Vec<String>,
    #[serde(default)]
    pub force_proxy_enabled: bool,
    #[serde(default)]
    pub blocked_executables: Vec<String>,
    pub pending_confirmation: bool,
    pub countdown_seconds: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FirewallAllowlist {
    pub allow_lan: bool,
    pub allowed_adapters: Vec<String>,
    pub allowed_executables: Vec<String>,
}

impl FirewallShieldConfig {
    pub fn allowlist(&self) -> FirewallAllowlist {
        FirewallAllowlist {
            allow_lan: self.allow_lan,
            allowed_adapters: self.allowed_adapters.clone(),
            allowed_executables: self.allowed_executables.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FirewallRulesPatch {
    pub allow_lan: Option<bool>,
    pub allowed_adapters: Option<Vec<String>>,
    pub allowed_executables: Option<Vec<String>>,
    pub blocked_executables: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SettingsPatch {
    pub theme: Option<String>,
    pub wireless_mode: Option<String>,
    pub module_config: Option<ModuleConfig>,
    pub proxy_check_mode: Option<String>,
    pub custom_proxy_url: Option<String>,
    pub firewall_config: Option<FirewallRulesPatch>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProxyCheckOptions {
    pub proxy_check_mode: String,
    pub custom_proxy_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppSettings {
    pub theme: String,
    pub wireless_mode: String,
    pub module_config: ModuleConfig,
    pub firewall_config: FirewallShieldConfig,
    pub proxy_check_mode: String,
    pub custom_proxy_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_preset_id: Option<String>,
}

pub fn create_default_settings() -> AppSettings {
    AppSettings {
        theme: "dark".to_string(),
        wireless_mode: "compatible".to_string(),
        module_config: ModuleConfig {
            location_wireless: true,
            time_region: true,
            language_code_page: true,
            network_anti_leak: true,
            telemetry_privacy: true,
            hide_chinese_ime: false,
            system_code_page_utf8: false,
            mac_randomization: false,
            mac_adapter_name: None,
        },
        firewall_config: FirewallShieldConfig {
            enabled: false,
            allow_lan: false,
            allowed_adapters: Vec::new(),
            allowed_executables: Vec::new(),
            force_proxy_enabled: false,
            blocked_executables: Vec::new(),
            pending_confirmation: false,
            countdown_seconds: 0,
        },
        proxy_check_mode: "system".to_string(),
        custom_proxy_url: String::new(),
        active_preset_id: None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ScannedExecutableRaw {
    pub query: String,
    pub name: String,
    pub path: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ScannedExecutableInfo {
    pub query: String,
    pub name: String,
    pub path: String,
    pub source: String,
    pub category: String,
    pub recommended: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkAdapterInfo {
    pub name: String,
    pub interface_description: String,
    pub status: String,
    pub mac_address: String,
    pub is_virtual: bool,
    pub virtual_reason: String,
    pub ipv6_enabled: bool,
    pub ipv6_global_addresses: Vec<String>,
    pub dns_servers: Vec<String>,
    pub is_wifi: bool,
    pub is_bluetooth: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RunningProcessInfo {
    pub pid: u64,
    pub name: String,
    pub path: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceSnapshot {
    pub start_type: String,
    pub delayed_auto_start: bool,
    pub running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegistrySnapshot {
    pub path: String,
    pub name: String,
    pub exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_existed: Option<bool>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub value_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdapterSnapshot {
    pub name: String,
    pub interface_description: String,
    pub status: String,
    pub mac_address: String,
    pub is_virtual: bool,
    pub virtual_reason: String,
    pub ipv6_enabled: bool,
    pub ipv6_global_addresses: Vec<String>,
    pub dns_servers: Vec<String>,
    pub is_wifi: bool,
    pub is_bluetooth: bool,
    pub interface_guid: String,
    pub enabled: bool,
    pub dns_source: String,
    pub netbios_options: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi_auto_config: Option<bool>,
    #[serde(
        default,
        deserialize_with = "deserialize_double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub mac_override: Option<Option<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BluetoothDeviceSnapshot {
    pub instance_id: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DefaultLocation {
    pub latitude: f64,
    pub longitude: f64,
    pub altitude: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FirewallOutbound {
    #[serde(rename = "Domain")]
    pub domain: String,
    #[serde(rename = "Private")]
    pub private: String,
    #[serde(rename = "Public")]
    pub public: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostSnapshot {
    pub captured_at: String,
    #[serde(
        default,
        deserialize_with = "deserialize_double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub default_location: Option<Option<DefaultLocation>>,
    pub timezone_id: String,
    pub auto_timezone: bool,
    pub geo_id: i64,
    pub locale: String,
    pub preferred_languages: Vec<String>,
    pub input_methods: BTreeMap<String, Vec<String>>,
    pub system_locale: String,
    pub code_page: i64,
    pub ntp_server: String,
    pub services: BTreeMap<String, ServiceSnapshot>,
    pub registry_values: Vec<RegistrySnapshot>,
    pub adapters: Vec<AdapterSnapshot>,
    pub bluetooth_devices: Vec<BluetoothDeviceSnapshot>,
    pub firewall_outbound: FirewallOutbound,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct OfflineAuditItem {
    pub id: String,
    pub category: String,
    pub title: String,
    pub severity: String,
    pub current_value: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix_action_id: Option<String>,
    pub requires_admin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requires_reboot: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct OfflineAuditReport {
    pub timestamp: String,
    pub score: i64,
    pub is_admin: bool,
    pub wifi_bssid_count: Option<i64>,
    pub code_page: i64,
    pub current_timezone: String,
    pub current_geo_id: i64,
    pub current_locale: String,
    pub current_languages: Vec<String>,
    pub firewall_shield_active: bool,
    pub items: Vec<OfflineAuditItem>,
    pub adapters: Vec<NetworkAdapterInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ExitIpCheckResult {
    pub timestamp: String,
    pub ip: String,
    pub country_code: String,
    pub country: String,
    pub city: String,
    pub iana_timezone: String,
    pub isp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<String>,
    pub dns_leak_warning: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_preset_id: Option<String>,
    pub timezone_mismatch: bool,
    pub country_mismatch: bool,
    pub proxy_used: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditLogEntry {
    pub id: String,
    pub timestamp: String,
    pub action: String,
    pub summary: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperationResult {
    pub success: bool,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requires_reboot: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryScripts {
    pub bat_path: String,
    pub ps1_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FirewallPsState {
    pub enabled: bool,
    pub firewall_outbound: FirewallOutbound,
    pub rule_count: u64,
    #[serde(default)]
    pub force_proxy_enabled: Option<bool>,
    #[serde(default)]
    pub force_proxy_rule_count: Option<u64>,
}

#[derive(Debug, Clone)]
pub enum WocowEvent {
    SettingsChanged(AppSettings),
    FirewallChanged(FirewallShieldConfig),
    AuditLogAdded(AuditLogEntry),
    SnapshotChanged(HostSnapshot),
}
