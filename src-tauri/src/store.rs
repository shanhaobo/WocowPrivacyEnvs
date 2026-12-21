use crate::models::{
    create_default_settings, AppSettings, AuditLogEntry, CustomPresetInput, HostSnapshot,
    RegionPreset, SettingsPatch, WocowEvent,
};
use crate::paths::{atomic_write, decrypt_dpapi, encrypt_dpapi};
use crate::presets::built_in_presets;
use crate::validation::{
    parse_proxy_url, validate_audit_logs, validate_custom_preset, validate_import_presets,
    validate_preset_id, validate_preset_list, validate_settings, validate_settings_patch,
    validate_snapshot, validate_text,
};
use chrono::Utc;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub type EventCallback = Arc<dyn Fn(WocowEvent) + Send + Sync>;

const MAX_JSON_SIZE: u64 = 8_388_608;
const MAX_IMPORT_SIZE: u64 = 2_097_152;

fn read_json_value(path: &Path, limit: u64) -> Result<Option<Value>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let meta = fs::metadata(path).map_err(|_| "无法读取 JSON 文件".to_string())?;
    if meta.len() > limit {
        return Err("JSON 文件过大".to_string());
    }
    let text = fs::read_to_string(path).map_err(|_| "无法解析 JSON 文件".to_string())?;
    let clean = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let parsed: Value = serde_json::from_str(clean).map_err(|_| "无法解析 JSON 文件".to_string())?;
    Ok(Some(parsed))
}

fn read_json<T: DeserializeOwned>(path: &Path, fallback: T, limit: u64) -> Result<T, String> {
    let Some(val) = read_json_value(path, limit)? else {
        return Ok(fallback);
    };
    serde_json::from_value(val).map_err(|e| format!("无效数据 {e}"))
}

fn write_json<T: Serialize>(path: &Path, data: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(data).map_err(|e| format!("序列化失败: {e}"))?;
    atomic_write(path, text.as_bytes())
}

pub struct Store {
    pub directory: PathBuf,
    settings_file: PathBuf,
    presets_file: PathBuf,
    snapshot_file: PathBuf,
    log_file: PathBuf,
    notify: EventCallback,
    io_lock: Mutex<()>,
}

impl Store {
    pub fn new(directory: PathBuf, notify: EventCallback) -> Self {
        let _ = fs::create_dir_all(&directory);
        let settings_file = directory.join("settings.json");
        let presets_file = directory.join("presets.json");
        let snapshot_file = directory.join("snapshot.json");
        let log_file = directory.join("audit-log.json");

        if !settings_file.exists() {
            let _ = write_json(&settings_file, &create_default_settings());
        }
        if !presets_file.exists() {
            let _ = write_json(&presets_file, &built_in_presets());
        }
        if !log_file.exists() {
            let empty: Vec<AuditLogEntry> = Vec::new();
            let _ = write_json(&log_file, &empty);
        }

        Self {
            directory,
            settings_file,
            presets_file,
            snapshot_file,
            log_file,
            notify,
            io_lock: Mutex::new(()),
        }
    }

    pub fn settings(&self) -> Result<AppSettings, String> {
        let _guard = self.io_lock.lock().unwrap();
        self.settings_unlocked()
    }

    fn settings_unlocked(&self) -> Result<AppSettings, String> {
        let mut data: AppSettings = read_json(
            &self.settings_file,
            create_default_settings(),
            MAX_JSON_SIZE,
        )?;
        if data.custom_proxy_url.starts_with("dpapi:") {
            data.custom_proxy_url = decrypt_dpapi(&data.custom_proxy_url)?;
        }
        validate_settings(data)
    }

    pub fn persist(&self, data: AppSettings) -> Result<AppSettings, String> {
        let valid = validate_settings(data)?;
        let mut saved = valid.clone();
        if !saved.custom_proxy_url.is_empty() {
            let parsed = parse_proxy_url(&saved.custom_proxy_url)?;
            if !parsed.username().is_empty() || parsed.password().is_some() {
                saved.custom_proxy_url = encrypt_dpapi(&saved.custom_proxy_url)?;
            }
        }
        {
            let _guard = self.io_lock.lock().unwrap();
            write_json(&self.settings_file, &saved)?;
        }
        (self.notify)(WocowEvent::SettingsChanged(valid.clone()));
        Ok(valid)
    }

    pub fn patch(&self, input: SettingsPatch) -> Result<AppSettings, String> {
        let patch = validate_settings_patch(input)?;
        let current = self.settings()?;

        let mut next_fw = current.firewall_config.clone();
        if let Some(fw) = patch.firewall_config {
            let touches_shield = fw.allow_lan.is_some()
                || fw.allowed_adapters.is_some()
                || fw.allowed_executables.is_some();
            if touches_shield
                && (current.firewall_config.enabled || current.firewall_config.pending_confirmation)
            {
                return Err("请先关闭出站护盾再修改代理白名单".to_string());
            }
            if fw.blocked_executables.is_some() && current.firewall_config.force_proxy_enabled {
                return Err("请先关闭强制禁直连再修改应用名单".to_string());
            }
            if let Some(v) = fw.allow_lan {
                next_fw.allow_lan = v;
            }
            if let Some(v) = fw.allowed_adapters {
                next_fw.allowed_adapters = v;
            }
            if let Some(v) = fw.allowed_executables {
                next_fw.allowed_executables = v;
            }
            if let Some(v) = fw.blocked_executables {
                next_fw.blocked_executables = v;
            }
            let allowed_set: HashSet<String> = next_fw
                .allowed_executables
                .iter()
                .map(|p| p.to_ascii_lowercase())
                .collect();
            if next_fw
                .blocked_executables
                .iter()
                .any(|p| allowed_set.contains(&p.to_ascii_lowercase()))
            {
                return Err("同一程序不能同时存在于代理放行白名单与强制禁直连名单中".to_string());
            }
        }

        let next = AppSettings {
            theme: patch.theme.unwrap_or(current.theme),
            wireless_mode: patch.wireless_mode.unwrap_or(current.wireless_mode),
            module_config: patch.module_config.unwrap_or(current.module_config),
            firewall_config: next_fw,
            proxy_check_mode: patch.proxy_check_mode.unwrap_or(current.proxy_check_mode),
            custom_proxy_url: patch.custom_proxy_url.unwrap_or(current.custom_proxy_url),
            active_preset_id: current.active_preset_id,
        };
        self.persist(next)
    }

    pub fn presets(&self) -> Result<Vec<RegionPreset>, String> {
        let _guard = self.io_lock.lock().unwrap();
        self.presets_unlocked()
    }

    fn presets_unlocked(&self) -> Result<Vec<RegionPreset>, String> {
        let builtins = built_in_presets();
        let stored: Vec<RegionPreset> = validate_preset_list(read_json(
            &self.presets_file,
            builtins.clone(),
            MAX_JSON_SIZE,
        )?)?;
        let builtin_ids: HashSet<String> = builtins.iter().map(|b| b.id.clone()).collect();
        let mut combined = builtins;
        for p in stored {
            if !p.built_in && !builtin_ids.contains(&p.id) {
                combined.push(p);
            }
        }
        Ok(combined)
    }

    pub fn preset(&self, id: &str, editable: bool) -> Result<RegionPreset, String> {
        validate_preset_id(id)?;
        let list = self.presets()?;
        let found = list
            .into_iter()
            .find(|p| p.id == id)
            .ok_or_else(|| "预设不存在或为只读".to_string())?;
        if editable && found.built_in {
            return Err("预设不存在或为只读".to_string());
        }
        Ok(found)
    }

    fn save_presets(&self, items: Vec<RegionPreset>) -> Result<(), String> {
        let valid = validate_preset_list(items)?;
        let _guard = self.io_lock.lock().unwrap();
        write_json(&self.presets_file, &valid)
    }

    pub fn create(&self, input: CustomPresetInput) -> Result<RegionPreset, String> {
        let valid = validate_custom_preset(input)?;
        let preset = RegionPreset {
            id: uuid::Uuid::new_v4().to_string(),
            built_in: false,
            name: valid.name,
            region_code: valid.region_code,
            timezone_id: valid.timezone_id,
            iana_timezone: valid.iana_timezone,
            geo_id: valid.geo_id,
            locale: valid.locale,
            preferred_languages: valid.preferred_languages,
            ntp_server: valid.ntp_server,
            dns_servers: valid.dns_servers,
            default_latitude: valid.default_latitude,
            default_longitude: valid.default_longitude,
        };
        let mut all = self.presets()?;
        all.push(preset.clone());
        self.save_presets(all)?;
        Ok(preset)
    }

    pub fn update(&self, id: &str, input: CustomPresetInput) -> Result<RegionPreset, String> {
        self.preset(id, true)?;
        let valid = validate_custom_preset(input)?;
        let updated = RegionPreset {
            id: id.to_string(),
            built_in: false,
            name: valid.name,
            region_code: valid.region_code,
            timezone_id: valid.timezone_id,
            iana_timezone: valid.iana_timezone,
            geo_id: valid.geo_id,
            locale: valid.locale,
            preferred_languages: valid.preferred_languages,
            ntp_server: valid.ntp_server,
            dns_servers: valid.dns_servers,
            default_latitude: valid.default_latitude,
            default_longitude: valid.default_longitude,
        };
        let all: Vec<RegionPreset> = self
            .presets()?
            .into_iter()
            .map(|p| if p.id == id { updated.clone() } else { p })
            .collect();
        self.save_presets(all)?;
        Ok(updated)
    }

    pub fn duplicate(&self, id: &str) -> Result<RegionPreset, String> {
        let orig = self.preset(id, false)?;
        let truncated: String = orig.name.chars().take(76).collect();
        let mut input: CustomPresetInput = orig.into();
        input.name = format!("{truncated} 副本");
        self.create(input)
    }

    pub fn delete(&self, id: &str) -> Result<(), String> {
        self.preset(id, true)?;
        let remaining: Vec<RegionPreset> = self
            .presets()?
            .into_iter()
            .filter(|p| p.id != id)
            .collect();
        self.save_presets(remaining)?;
        let mut s = self.settings()?;
        if s.active_preset_id.as_deref() == Some(id) {
            s.active_preset_id = None;
            self.persist(s)?;
        }
        Ok(())
    }

    pub fn import_from_path(&self, file_path: &Path) -> Result<Vec<RegionPreset>, String> {
        let raw = read_json_value(file_path, MAX_IMPORT_SIZE)?
            .ok_or_else(|| "无法读取 JSON 文件".to_string())?;
        let items = validate_import_presets(raw)?;
        let created: Vec<RegionPreset> = items
            .into_iter()
            .map(|item| RegionPreset {
                id: uuid::Uuid::new_v4().to_string(),
                built_in: false,
                name: item.name,
                region_code: item.region_code,
                timezone_id: item.timezone_id,
                iana_timezone: item.iana_timezone,
                geo_id: item.geo_id,
                locale: item.locale,
                preferred_languages: item.preferred_languages,
                ntp_server: item.ntp_server,
                dns_servers: item.dns_servers,
                default_latitude: item.default_latitude,
                default_longitude: item.default_longitude,
            })
            .collect();
        let mut all = self.presets()?;
        all.extend(created.clone());
        self.save_presets(all)?;
        Ok(created)
    }

    pub fn export_to_path(&self, ids: Option<Vec<String>>, target: &Path) -> Result<String, String> {
        let presets = match ids {
            None => self.presets()?,
            Some(list) => {
                if list.is_empty() || list.len() > 500 {
                    return Err("无效数据 ids".to_string());
                }
                let mut seen = HashSet::new();
                let mut selected = Vec::with_capacity(list.len());
                for id in list {
                    validate_preset_id(&id)?;
                    if !seen.insert(id.clone()) {
                        return Err("无效数据 ids".to_string());
                    }
                    selected.push(self.preset(&id, false)?);
                }
                selected
            }
        };

        let path_str = target.to_string_lossy().to_string();
        if !path_str.to_ascii_lowercase().ends_with(".json") {
            return Err("请选择其他 JSON 文件".to_string());
        }
        let protected = [
            &self.settings_file,
            &self.log_file,
            &self.snapshot_file,
            &self.presets_file,
        ];
        if protected
            .iter()
            .any(|f| f.to_string_lossy().eq_ignore_ascii_case(&path_str))
        {
            return Err("请选择其他 JSON 文件".to_string());
        }

        write_json(target, &presets)?;
        Ok(path_str)
    }

    pub fn snapshot(&self) -> Result<Option<HostSnapshot>, String> {
        let _guard = self.io_lock.lock().unwrap();
        if !self.snapshot_file.exists() {
            return Ok(None);
        }
        let raw = read_json_value(&self.snapshot_file, MAX_JSON_SIZE)?
            .ok_or_else(|| "无法解析 JSON 文件".to_string())?;
        let parsed: HostSnapshot =
            serde_json::from_value(raw).map_err(|e| format!("无效数据 {e}"))?;
        Ok(Some(validate_snapshot(parsed)?))
    }

    pub fn save_snapshot(&self, value: Value, overwrite: bool) -> Result<HostSnapshot, String> {
        if !overwrite && self.snapshot_file.exists() {
            return Err("已存在原始快照".to_string());
        }
        let parsed: HostSnapshot =
            serde_json::from_value(value).map_err(|e| format!("无效数据 {e}"))?;
        let snapshot = validate_snapshot(parsed)?;
        {
            let _guard = self.io_lock.lock().unwrap();
            write_json(&self.snapshot_file, &snapshot)?;
        }
        (self.notify)(WocowEvent::SnapshotChanged(snapshot.clone()));
        Ok(snapshot)
    }

    pub fn logs(&self, query: Option<&str>) -> Result<Vec<AuditLogEntry>, String> {
        let q = query.unwrap_or("");
        validate_text(q, 256, true, "query")?;
        let _guard = self.io_lock.lock().unwrap();
        let logs: Vec<AuditLogEntry> =
            validate_audit_logs(read_json(&self.log_file, Vec::new(), MAX_JSON_SIZE)?)?;
        if q.is_empty() {
            return Ok(logs);
        }
        let q_lower = q.to_lowercase();
        Ok(logs
            .into_iter()
            .filter(|row| {
                serde_json::to_string(row)
                    .map(|s| s.to_lowercase().contains(&q_lower))
                    .unwrap_or(false)
            })
            .collect())
    }

    pub fn log(
        &self,
        action: &str,
        summary: &str,
        status: &str,
        details: Option<&str>,
    ) -> Result<(), String> {
        let details_trimmed = details.and_then(|d| {
            let s: String = d.chars().take(2000).collect();
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        });
        let row = AuditLogEntry {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            action: action.to_string(),
            summary: summary.to_string(),
            status: status.to_string(),
            details: details_trimmed,
        };
        {
            let _guard = self.io_lock.lock().unwrap();
            let mut next: Vec<AuditLogEntry> =
                validate_audit_logs(read_json(&self.log_file, Vec::new(), MAX_JSON_SIZE)?)?;
            next.insert(0, row.clone());
            next.truncate(500);
            validate_audit_logs(next.clone())?;
            write_json(&self.log_file, &next)?;
        }
        (self.notify)(WocowEvent::AuditLogAdded(row));
        Ok(())
    }
}
