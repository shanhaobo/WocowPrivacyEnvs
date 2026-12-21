use crate::audit::run_offline_audit;
use crate::exit_ip::{build_alignment_preset, check_exit_ip, CurlHttpFetcher, ExitCheck, HttpFetcher};
use crate::models::{
    AppSettings, AuditLogEntry, CustomPresetInput, ExitIpCheckResult, FirewallAllowlist,
    FirewallPsState, FirewallShieldConfig, HostSnapshot, NetworkAdapterInfo, OfflineAuditReport,
    OperationResult, ProxyCheckOptions, RecoveryScripts, RegionPreset, RunningProcessInfo,
    ScannedExecutableInfo, ScannedExecutableRaw, SettingsPatch, WocowEvent,
    DEFAULT_FORCE_PROXY_SCAN, DEFAULT_PROXY_CORE_SCAN, FIREWALL_CONFIRMATION_SECONDS,
};
use crate::paths::{copy_recovery_scripts, get_desktop_dir};
use crate::ps_runner::PsExecutor;
use crate::store::{EventCallback, Store};
use crate::validation::{
    validate_executable, validate_firewall_allowlist, validate_firewall_ps_state,
    validate_force_proxy_list, validate_iso_date, validate_operation_result, validate_preset,
    validate_processes, validate_proxy_options, validate_scan_names, validate_scan_purpose,
    validate_scanned_raw, FIX_ACTIONS,
};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use tokio::task::AbortHandle;

const PROXY_CORE_STEMS: &[&str] = &[
    "xray", "sing-box", "mihomo", "v2ray", "clash", "clash-meta", "clash-verge", "hysteria",
    "hysteria2", "tuic", "naive", "wireguard", "openvpn", "tailscaled", "ss-local", "trojan",
];

const PROXY_UI_STEMS: &[&str] = &[
    "v2rayn",
    "clash-verge-rev",
    "clashn",
    "clash for windows",
    "nekoray",
    "nekobox",
    "flclash",
];

fn classify_scanned(raw: ScannedExecutableRaw, purpose: &str) -> ScannedExecutableInfo {
    let lower_name = raw.name.to_ascii_lowercase();
    let stem = lower_name.strip_suffix(".exe").unwrap_or(&lower_name);
    let category = if PROXY_CORE_STEMS.contains(&stem) {
        "proxyCore"
    } else if PROXY_UI_STEMS.contains(&stem) {
        "proxyUi"
    } else {
        "app"
    };
    let (recommended, note) = if purpose == "proxyCore" {
        match category {
            "proxyCore" => (true, "代理内核（推荐放行，实际负责出站转发）"),
            "proxyUi" => (
                false,
                "代理客户端 UI（默认无需放行，仅直连拉订阅/测速时按需勾选）",
            ),
            _ => (
                false,
                "普通应用（警告：加入放行白名单会允许它绕过代理直连外网）",
            ),
        }
    } else {
        match category {
            "app" => (
                true,
                "普通应用（推荐锁死直连：显式阻止物理网卡直连，不影响 127.0.0.1 本地代理）",
            ),
            "proxyUi" => (
                false,
                "代理客户端 UI（锁死直连后仅能通过本地代理更新订阅）",
            ),
            _ => (
                false,
                "代理内核（警告：禁止代理内核出站会导致无法联网，切勿勾选）",
            ),
        }
    };
    ScannedExecutableInfo {
        query: raw.query,
        name: raw.name,
        path: raw.path,
        source: raw.source,
        category: category.to_string(),
        recommended,
        note: note.to_string(),
    }
}

struct EngineRuntime {
    last_exit: Option<ExitCheck>,
    dynamic_target: Option<RegionPreset>,
    mutation_active: bool,
    closing: bool,
    rollback_active: bool,
    pending: Option<FirewallShieldConfig>,
    deadline: Option<Instant>,
    timer_abort: Option<AbortHandle>,
    recovery_needs_admin: bool,
}

pub struct PrivacyEngine {
    pub store: Store,
    ps: Arc<dyn PsExecutor>,
    fetcher: Arc<dyn HttpFetcher>,
    notify: EventCallback,
    rt: Mutex<EngineRuntime>,
    mutation_done: Notify,
    rollback_done: Notify,
    countdown_tick_ms: u64,
}

impl PrivacyEngine {
    pub fn new(
        data_dir: std::path::PathBuf,
        ps: Arc<dyn PsExecutor>,
        notify: EventCallback,
    ) -> Arc<Self> {
        Self::with_fetcher(data_dir, ps, Arc::new(CurlHttpFetcher), notify, 1000)
    }

    pub fn with_fetcher(
        data_dir: std::path::PathBuf,
        ps: Arc<dyn PsExecutor>,
        fetcher: Arc<dyn HttpFetcher>,
        notify: EventCallback,
        countdown_tick_ms: u64,
    ) -> Arc<Self> {
        let store = Store::new(data_dir, notify.clone());
        Arc::new(Self {
            store,
            ps,
            fetcher,
            notify,
            rt: Mutex::new(EngineRuntime {
                last_exit: None,
                dynamic_target: None,
                mutation_active: false,
                closing: false,
                rollback_active: false,
                pending: None,
                deadline: None,
                timer_abort: None,
                recovery_needs_admin: false,
            }),
            mutation_done: Notify::new(),
            rollback_done: Notify::new(),
            countdown_tick_ms,
        })
    }

    pub async fn init(self: &Arc<Self>) -> Result<(), String> {
        let _ = copy_recovery_scripts(&self.store.directory);
        let config = self.store.settings()?.firewall_config;
        if config.pending_confirmation {
            let is_admin = self.ps.check_is_admin().await.unwrap_or(false);
            {
                let mut rt = self.rt.lock().unwrap();
                rt.pending = Some(config);
                rt.recovery_needs_admin = !is_admin;
            }
            if !is_admin {
                self.log(
                    "firewall",
                    "上次护盾未确认，请以管理员身份恢复网络",
                    "warning",
                    None,
                );
            } else {
                let _ = self.revert(Some("检测到未确认的护盾，已自动回滚")).await;
            }
        }
        Ok(())
    }

    pub async fn shutdown(self: &Arc<Self>) {
        loop {
            let notified = self.mutation_done.notified();
            {
                let mut rt = self.rt.lock().unwrap();
                rt.closing = true;
                if !rt.mutation_active {
                    break;
                }
            }
            notified.await;
        }

        let (should_revert, wait_rollback) = {
            let rt = self.rt.lock().unwrap();
            (
                rt.pending.is_some() && !rt.recovery_needs_admin,
                rt.rollback_active,
            )
        };

        if should_revert {
            let _ = self.revert(Some("退出时已自动回滚未确认的护盾")).await;
        } else if wait_rollback {
            loop {
                let notified = self.rollback_done.notified();
                if !self.rt.lock().unwrap().rollback_active {
                    break;
                }
                notified.await;
            }
        }
    }

    fn log(&self, action: &str, summary: &str, status: &str, details: Option<&str>) {
        if let Err(e) = self.store.log(action, summary, status, details) {
            eprintln!("写入操作日志失败: {e}");
        }
    }

    fn ensure_idle(&self) -> Result<(), String> {
        let rt = self.rt.lock().unwrap();
        if rt.closing || rt.mutation_active || rt.rollback_active {
            return Err("正在执行系统操作，请稍后重试".to_string());
        }
        Ok(())
    }

    async fn exclusive<F, Fut, T>(self: &Arc<Self>, action: &str, work: F) -> Result<T, String>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<T, String>>,
    {
        {
            let mut rt = self.rt.lock().unwrap();
            if rt.closing || rt.mutation_active || rt.rollback_active {
                return Err("正在执行系统操作，请稍后重试".to_string());
            }
            if rt.pending.is_some() {
                return Err("请先确认或关闭防火墙护盾".to_string());
            }
            rt.mutation_active = true;
        }

        struct MutationGuard<'a>(&'a PrivacyEngine);
        impl Drop for MutationGuard<'_> {
            fn drop(&mut self) {
                self.0.rt.lock().unwrap().mutation_active = false;
                self.0.mutation_done.notify_waiters();
            }
        }
        let _guard = MutationGuard(self);

        let res = async {
            if !self.ps.check_is_admin().await? {
                return Err("此操作需要管理员权限".to_string());
            }
            if self.rt.lock().unwrap().closing {
                return Err("应用正在退出".to_string());
            }
            work().await
        }
        .await;

        if let Err(ref e) = res {
            self.log(action, "操作失败", "error", Some(e));
        }
        res
    }

    pub async fn is_admin(&self) -> Result<bool, String> {
        self.ps.check_is_admin().await
    }

    pub async fn restart_as_admin(&self) -> Result<(), String> {
        self.ensure_idle()?;
        if self.ps.check_is_admin().await? {
            return Ok(());
        }
        {
            let mut rt = self.rt.lock().unwrap();
            if rt.closing || rt.mutation_active || rt.rollback_active {
                return Err("正在执行系统操作，请稍后重试".to_string());
            }
            rt.closing = true;
        }
        if let Err(e) = self.ps.elevate_self().await {
            self.rt.lock().unwrap().closing = false;
            return Err(e);
        }
        Ok(())
    }

    pub fn get_settings(&self) -> Result<AppSettings, String> {
        let mut settings = self.store.settings()?;
        if let Some(ref pending) = self.rt.lock().unwrap().pending {
            settings.firewall_config = pending.clone();
        }
        Ok(settings)
    }

    pub fn save_settings(&self, patch: SettingsPatch) -> Result<AppSettings, String> {
        self.ensure_idle()?;
        self.store.patch(patch)
    }

    pub fn get_presets(&self) -> Result<Vec<RegionPreset>, String> {
        self.store.presets()
    }

    pub fn create_preset(&self, input: CustomPresetInput) -> Result<RegionPreset, String> {
        self.store.create(input)
    }

    pub fn update_preset(
        &self,
        id: &str,
        input: CustomPresetInput,
    ) -> Result<RegionPreset, String> {
        self.ensure_idle()?;
        self.store.update(id, input)
    }

    pub fn duplicate_preset(&self, id: &str) -> Result<RegionPreset, String> {
        self.store.duplicate(id)
    }

    pub fn delete_preset(&self, id: &str) -> Result<(), String> {
        self.ensure_idle()?;
        self.store.delete(id)
    }

    pub fn import_presets_from_path(&self, path: &Path) -> Result<Vec<RegionPreset>, String> {
        self.store.import_from_path(path)
    }

    pub fn export_presets_to_path(
        &self,
        ids: Option<Vec<String>>,
        path: &Path,
    ) -> Result<String, String> {
        self.store.export_to_path(ids, path)
    }

    pub fn get_audit_log(&self, query: Option<&str>) -> Result<Vec<AuditLogEntry>, String> {
        self.store.logs(query)
    }

    pub fn get_snapshot(&self) -> Result<Option<HostSnapshot>, String> {
        self.store.snapshot()
    }

    async fn baseline(&self, overwrite: bool) -> Result<HostSnapshot, String> {
        if !overwrite {
            if let Some(existing) = self.store.snapshot()? {
                return Ok(existing);
            }
        }
        let raw = self.ps.run_ps("snapshot", "capture", json!({})).await?;
        let snapshot = self.store.save_snapshot(raw, overwrite)?;
        self.log("captureSnapshot", "原始系统快照已保存", "success", None);
        Ok(snapshot)
    }

    pub async fn capture_snapshot(self: &Arc<Self>, overwrite: bool) -> Result<HostSnapshot, String> {
        self.exclusive("captureSnapshot", || self.baseline(overwrite))
            .await
    }

    pub async fn restore_snapshot(self: &Arc<Self>) -> Result<OperationResult, String> {
        self.exclusive("restoreSnapshot", || async {
            let saved = self
                .store
                .snapshot()?
                .ok_or_else(|| "找不到原始系统快照".to_string())?;
            let payload =
                serde_json::to_value(&saved).map_err(|e| format!("序列化快照失败: {e}"))?;
            let raw = self.ps.run_ps("snapshot", "restore", payload).await?;
            let result: OperationResult =
                validate_operation_result(serde_json::from_value(raw).map_err(|e| format!("无效数据 {e}"))?)?;
            let details_joined = result.details.as_ref().map(|d| d.join("\n"));
            self.log(
                "restoreSnapshot",
                &result.message,
                if result.success { "success" } else { "error" },
                details_joined.as_deref(),
            );
            if result.success {
                self.rt.lock().unwrap().dynamic_target = None;
                let mut settings = self.store.settings()?;
                settings.active_preset_id = None;
                let mut fw = settings.firewall_config.clone();
                fw.enabled = false;
                fw.force_proxy_enabled = false;
                fw.pending_confirmation = false;
                fw.countdown_seconds = 0;
                self.persist_firewall(fw, Some(settings))?;
            } else {
                let _ = self.get_firewall_status().await;
            }
            Ok(result)
        })
        .await
    }

    fn target(&self) -> Result<RegionPreset, String> {
        let settings = self.store.settings()?;
        if let Some(ref id) = settings.active_preset_id {
            return self.store.preset(id, false);
        }
        if let Some(ref dyn_t) = self.rt.lock().unwrap().dynamic_target {
            return Ok(dyn_t.clone());
        }
        self.store
            .presets()?
            .into_iter()
            .next()
            .ok_or_else(|| "缺少内置预设".to_string())
    }

    pub async fn run_offline_audit(&self) -> Result<OfflineAuditReport, String> {
        let target = self.target()?;
        let settings = self.store.settings()?;
        run_offline_audit(self.ps.as_ref(), &target, &settings).await
    }

    pub async fn get_network_adapters(&self) -> Result<Vec<NetworkAdapterInfo>, String> {
        Ok(self.run_offline_audit().await?.adapters)
    }

    async fn apply(
        &self,
        preset: RegionPreset,
        fix_action_id: Option<&str>,
        dynamic: bool,
        skip_coordinates: bool,
    ) -> Result<OperationResult, String> {
        let preset = validate_preset(preset)?;
        let settings = self.store.settings()?;
        let wireless_mode = settings.wireless_mode.clone();
        let module_config = settings.module_config.clone();

        if fix_action_id == Some("codePage") && !module_config.system_code_page_utf8 {
            return Err("请先明确启用 UTF-8 选项".to_string());
        }
        if fix_action_id.is_none()
            && module_config.network_anti_leak
            && module_config.mac_randomization
        {
            let adapters = self.get_network_adapters().await?;
            let selected = module_config.mac_adapter_name.as_deref().and_then(|name| {
                adapters
                    .iter()
                    .find(|a| a.name == name)
            });
            match selected {
                Some(a) if !a.is_virtual && !a.is_bluetooth && a.status != "Disabled" => {}
                _ => return Err("请选择物理网卡".to_string()),
            }
        }

        let original = self.baseline(false).await?;
        let action = if fix_action_id.is_some() {
            "fixItem"
        } else {
            "applyPreset"
        };
        let phys_adapters: Vec<_> = original
            .adapters
            .iter()
            .filter(|a| !a.is_virtual && a.enabled)
            .collect();
        let service_keys: Vec<&String> = original.services.keys().collect();
        let radios: Vec<&String> = original
            .bluetooth_devices
            .iter()
            .filter(|d| d.enabled)
            .map(|d| &d.instance_id)
            .collect();

        let payload = json!({
            "preset": preset,
            "fixActionId": fix_action_id,
            "wirelessMode": wireless_mode,
            "moduleConfig": module_config,
            "skipCoordinates": skip_coordinates,
            "adapters": phys_adapters,
            "services": service_keys,
            "radios": radios,
        });
        let raw = self.ps.run_ps("privacy", action, payload).await?;
        let result: OperationResult = validate_operation_result(
            serde_json::from_value(raw).map_err(|e| format!("无效数据 {e}"))?,
        )?;
        let details_joined = result.details.as_ref().map(|d| d.join("\n"));
        self.log(
            action,
            &format!(
                "{} · {}",
                fix_action_id.unwrap_or(&preset.name),
                result.message
            ),
            if result.success { "success" } else { "error" },
            details_joined.as_deref(),
        );
        if fix_action_id.is_none() && result.success {
            self.rt.lock().unwrap().dynamic_target = if dynamic { Some(preset.clone()) } else { None };
            let mut next = self.store.settings()?;
            next.active_preset_id = if dynamic { None } else { Some(preset.id) };
            self.store.persist(next)?;
        }
        Ok(result)
    }

    pub async fn apply_preset(self: &Arc<Self>, id: &str) -> Result<OperationResult, String> {
        let preset = self.store.preset(id, false)?;
        self.exclusive("applyPreset", || self.apply(preset, None, false, false))
            .await
    }

    pub async fn fix_audit_item(
        self: &Arc<Self>,
        fix_action_id: &str,
    ) -> Result<OperationResult, String> {
        if !FIX_ACTIONS.contains(&fix_action_id) {
            return Err("无效数据 fixActionId".to_string());
        }
        if fix_action_id == "firewall" {
            let allow = self.store.settings()?.firewall_config.allowlist();
            self.enable_firewall_shield(allow).await?;
            return Ok(OperationResult {
                success: true,
                message: "请在 15 秒内确认网络正常".to_string(),
                details: None,
                requires_reboot: None,
            });
        }
        let target = self.target()?;
        let fix = fix_action_id.to_string();
        self.exclusive("fixAuditItem", || async move {
            self.apply(target, Some(&fix), false, false).await
        })
        .await
    }

    pub async fn check_exit_ip(
        &self,
        options: Option<ProxyCheckOptions>,
    ) -> Result<ExitIpCheckResult, String> {
        let settings = self.store.settings()?;
        let selected = options.unwrap_or(ProxyCheckOptions {
            proxy_check_mode: settings.proxy_check_mode,
            custom_proxy_url: settings.custom_proxy_url,
        });
        validate_proxy_options(&selected)?;
        self.rt.lock().unwrap().last_exit = None;
        let host = self.run_offline_audit().await?;
        let presets = self.store.presets()?;
        let checked = check_exit_ip(self.fetcher.as_ref(), &selected, &host, &presets).await?;
        let res = checked.result.clone();
        self.rt.lock().unwrap().last_exit = Some(checked);
        Ok(res)
    }

    pub async fn align_to_exit_ip(
        self: &Arc<Self>,
        check_timestamp: &str,
    ) -> Result<OperationResult, String> {
        validate_iso_date(check_timestamp, "checkTimestamp")?;
        let checked = self.rt.lock().unwrap().last_exit.clone();
        let Some(checked) = checked.filter(|c| c.result.timestamp == check_timestamp) else {
            return Err("请先手动检查当前出口 IP".to_string());
        };
        let presets = self.store.presets()?;
        let (preset, dynamic) = build_alignment_preset(&checked, &presets)?;
        let skip_coords = dynamic && checked.latitude.is_none();
        self.exclusive("alignToExitIp", || {
            self.apply(preset, None, dynamic, skip_coords)
        })
        .await
    }

    pub async fn get_running_processes(&self) -> Result<Vec<RunningProcessInfo>, String> {
        let raw = self.ps.run_ps("firewall", "listProcesses", json!({})).await?;
        let list: Vec<RunningProcessInfo> =
            serde_json::from_value(raw).map_err(|e| format!("无效数据 {e}"))?;
        validate_processes(list)
    }

    pub fn validate_picked_executable(path: &str) -> Result<String, String> {
        validate_executable(path, "executable")?;
        Ok(path.to_string())
    }

    pub async fn scan_preset_executables(
        &self,
        purpose: &str,
        names: Option<Vec<String>>,
    ) -> Result<Vec<ScannedExecutableInfo>, String> {
        validate_scan_purpose(purpose)?;
        let targets: Vec<String> = match names {
            Some(list) => {
                validate_scan_names(&list)?;
                list
            }
            None => {
                if purpose == "proxyCore" {
                    DEFAULT_PROXY_CORE_SCAN.iter().map(|s| (*s).to_string()).collect()
                } else {
                    DEFAULT_FORCE_PROXY_SCAN.iter().map(|s| (*s).to_string()).collect()
                }
            }
        };
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        let raw_val = self
            .ps
            .run_ps("firewall", "scanExecutables", json!({ "names": targets }))
            .await?;
        let raw_list: Vec<ScannedExecutableRaw> =
            serde_json::from_value(raw_val).map_err(|e| format!("无效数据 {e}"))?;
        let valid = validate_scanned_raw(raw_list)?;
        let mut classified: Vec<ScannedExecutableInfo> = valid
            .into_iter()
            .map(|item| classify_scanned(item, purpose))
            .collect();
        classified.sort_by(|a, b| {
            let rank = |cat: &str| {
                if purpose == "proxyCore" {
                    match cat {
                        "proxyCore" => 0,
                        "proxyUi" => 1,
                        _ => 2,
                    }
                } else {
                    match cat {
                        "app" => 0,
                        "proxyUi" => 1,
                        _ => 2,
                    }
                }
            };
            rank(&a.category)
                .cmp(&rank(&b.category))
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(classified)
    }

    fn persist_firewall(
        &self,
        config: FirewallShieldConfig,
        settings: Option<AppSettings>,
    ) -> Result<FirewallShieldConfig, String> {
        let mut s = match settings {
            Some(s) => s,
            None => self.store.settings()?,
        };
        s.firewall_config = config.clone();
        self.store.persist(s)?;
        (self.notify)(WocowEvent::FirewallChanged(config.clone()));
        Ok(config)
    }

    pub async fn get_firewall_status(&self) -> Result<FirewallShieldConfig, String> {
        if let Some(ref pending) = self.rt.lock().unwrap().pending {
            return Ok(pending.clone());
        }
        let raw = self.ps.run_ps("firewall", "status", json!({})).await?;
        let state: FirewallPsState = validate_firewall_ps_state(
            serde_json::from_value(raw).map_err(|e| format!("无效数据 {e}"))?,
        )?;
        let current = self.store.settings()?.firewall_config;
        let next_force = state.force_proxy_enabled.unwrap_or(current.force_proxy_enabled);
        {
            let rt = self.rt.lock().unwrap();
            if let Some(ref pending) = rt.pending {
                return Ok(pending.clone());
            }
            if rt.mutation_active
                || rt.rollback_active
                || (current.enabled == state.enabled && current.force_proxy_enabled == next_force)
            {
                return Ok(current);
            }
        }
        let mut updated = current;
        updated.enabled = state.enabled;
        updated.force_proxy_enabled = next_force;
        self.persist_firewall(updated, None)
    }

    pub async fn enable_firewall_shield(
        self: &Arc<Self>,
        input: FirewallAllowlist,
    ) -> Result<FirewallShieldConfig, String> {
        let allow = validate_firewall_allowlist(input)?;
        self.exclusive("enableFirewallShield", || async {
            let blocked_set: HashSet<String> = self
                .store
                .settings()?
                .firewall_config
                .blocked_executables
                .iter()
                .map(|p| p.to_ascii_lowercase())
                .collect();
            if allow
                .allowed_executables
                .iter()
                .any(|p| blocked_set.contains(&p.to_ascii_lowercase()))
            {
                return Err(
                    "同一程序不能同时存在于代理放行白名单与强制禁直连名单中".to_string(),
                );
            }
            for file in &allow.allowed_executables {
                let is_file = std::fs::metadata(file).map(|m| m.is_file()).unwrap_or(false);
                if !is_file {
                    return Err("无效的程序路径".to_string());
                }
            }
            if !allow.allowed_adapters.is_empty() {
                let adapters = self.get_network_adapters().await?;
                for name in &allow.allowed_adapters {
                    if !adapters.iter().any(|a| a.name == *name && a.is_virtual) {
                        return Err("仅允许选择虚拟网卡".to_string());
                    }
                }
            }
            self.baseline(false).await?;
            if self.rt.lock().unwrap().closing {
                return Err("应用正在退出".to_string());
            }
            let seconds = FIREWALL_CONFIRMATION_SECONDS;
            let previous = self.store.settings()?;
            let config = FirewallShieldConfig {
                allow_lan: allow.allow_lan,
                allowed_adapters: allow.allowed_adapters.clone(),
                allowed_executables: allow.allowed_executables.clone(),
                force_proxy_enabled: previous.firewall_config.force_proxy_enabled,
                blocked_executables: previous.firewall_config.blocked_executables.clone(),
                enabled: true,
                pending_confirmation: true,
                countdown_seconds: seconds,
            };
            // Persist pendingConfirmation before Windows firewall change so a crash is recoverable.
            let mut pre_settings = previous.clone();
            pre_settings.firewall_config = FirewallShieldConfig {
                enabled: false,
                ..config.clone()
            };
            self.store.persist(pre_settings)?;

            let mut reverted = false;
            let payload =
                serde_json::to_value(&allow).map_err(|e| format!("序列化参数失败: {e}"))?;
            let outcome: Result<FirewallShieldConfig, String> = async {
                let response = self.ps.run_ps("firewall", "enable", payload).await?;
                if response.get("reverted") == Some(&Value::Bool(true)) {
                    let msg = response
                        .get("message")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| "无效数据 message".to_string())?
                        .to_string();
                    reverted = true;
                    self.persist_firewall(previous.firewall_config.clone(), Some(previous.clone()))?;
                    return Err(msg);
                }
                let state: FirewallPsState = validate_firewall_ps_state(
                    serde_json::from_value(response).map_err(|e| format!("无效数据 {e}"))?,
                )?;
                if !state.enabled {
                    return Err("防火墙策略未生效".to_string());
                }

                let tick_ms = self.countdown_tick_ms;
                let deadline = Instant::now() + Duration::from_millis(tick_ms * seconds as u64);
                let engine_weak = Arc::downgrade(self);
                let handle = tokio::spawn(async move {
                    let mut interval = tokio::time::interval_at(
                        tokio::time::Instant::now() + Duration::from_millis(tick_ms),
                        Duration::from_millis(tick_ms),
                    );
                    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    loop {
                        interval.tick().await;
                        let Some(eng) = engine_weak.upgrade() else {
                            break;
                        };
                        let next_event = {
                            let mut rt = eng.rt.lock().unwrap();
                            if rt.pending.is_none() || rt.rollback_active {
                                break;
                            }
                            let Some(dl) = rt.deadline else {
                                break;
                            };
                            let now = Instant::now();
                            if now >= dl {
                                None
                            } else {
                                let rem_ms = dl.saturating_duration_since(now).as_millis() as u64;
                                let secs = ((rem_ms + tick_ms - 1) / tick_ms) as u32;
                                if let Some(ref mut p) = rt.pending {
                                    p.countdown_seconds = secs.min(FIREWALL_CONFIRMATION_SECONDS);
                                    Some(p.clone())
                                } else {
                                    break;
                                }
                            }
                        };
                        match next_event {
                            Some(updated) => {
                                (eng.notify)(WocowEvent::FirewallChanged(updated));
                            }
                            None => {
                                let _ = eng
                                    .revert(Some("15 秒内未确认，已自动关闭护盾"))
                                    .await;
                                break;
                            }
                        }
                    }
                });

                {
                    let mut rt = self.rt.lock().unwrap();
                    if let Some(old) = rt.timer_abort.take() {
                        old.abort();
                    }
                    rt.pending = Some(config.clone());
                    rt.deadline = Some(deadline);
                    rt.timer_abort = Some(handle.abort_handle());
                }

                self.persist_firewall(config.clone(), None)?;
                self.log("enableFirewallShield", "护盾已开启，等待确认", "warning", None);
                Ok(config.clone())
            }
            .await;

            match outcome {
                Ok(cfg) => Ok(cfg),
                Err(e) => {
                    if !reverted {
                        self.rt.lock().unwrap().pending = Some(config);
                        let _ = self.revert(Some("护盾启用失败，已回滚")).await;
                    }
                    Err(e)
                }
            }
        })
        .await
    }

    pub fn confirm_firewall_shield(&self) -> Result<FirewallShieldConfig, String> {
        self.ensure_idle()?;
        let pending = {
            let mut rt = self.rt.lock().unwrap();
            let Some(p) = rt.pending.clone() else {
                return Err("护盾确认已过期".to_string());
            };
            if rt.deadline.map(|dl| Instant::now() >= dl).unwrap_or(true) {
                return Err("护盾确认已过期".to_string());
            }
            if let Some(abort) = rt.timer_abort.take() {
                abort.abort();
            }
            rt.pending = None;
            rt.deadline = None;
            p
        };
        let confirmed = self.persist_firewall(
            FirewallShieldConfig {
                pending_confirmation: false,
                countdown_seconds: 0,
                ..pending
            },
            None,
        )?;
        self.log("confirmFirewallShield", "已确认网络正常", "success", None);
        Ok(confirmed)
    }

    async fn revert(self: &Arc<Self>, reason: Option<&str>) -> Result<FirewallShieldConfig, String> {
        let already_rolling_back = {
            let mut rt = self.rt.lock().unwrap();
            if rt.rollback_active {
                true
            } else {
                rt.rollback_active = true;
                if let Some(abort) = rt.timer_abort.take() {
                    abort.abort();
                }
                false
            }
        };
        if already_rolling_back {
            loop {
                let notified = self.rollback_done.notified();
                if !self.rt.lock().unwrap().rollback_active {
                    break;
                }
                notified.await;
            }
            return Ok(self.get_settings()?.firewall_config);
        }

        struct RollbackGuard<'a>(&'a PrivacyEngine);
        impl Drop for RollbackGuard<'_> {
            fn drop(&mut self) {
                self.0.rt.lock().unwrap().rollback_active = false;
                self.0.rollback_done.notify_waiters();
            }
        }
        let _guard = RollbackGuard(self);

        let res: Result<FirewallShieldConfig, String> = async {
            let raw = self.ps.run_ps("firewall", "disable", json!({})).await?;
            let state: FirewallPsState = validate_firewall_ps_state(
                serde_json::from_value(raw).map_err(|e| format!("无效数据 {e}"))?,
            )?;
            if state.enabled {
                return Err("护盾仍处于活动状态".to_string());
            }
            {
                let mut rt = self.rt.lock().unwrap();
                if let Some(abort) = rt.timer_abort.take() {
                    abort.abort();
                }
                rt.pending = None;
                rt.deadline = None;
                rt.recovery_needs_admin = false;
            }
            let current = self.store.settings()?.firewall_config;
            let result = self.persist_firewall(
                FirewallShieldConfig {
                    enabled: false,
                    pending_confirmation: false,
                    countdown_seconds: 0,
                    ..current
                },
                None,
            )?;
            self.log(
                "disableFirewallShield",
                reason.unwrap_or("护盾已关闭"),
                if reason.is_some() { "warning" } else { "success" },
                None,
            );
            Ok(result)
        }
        .await;

        if res.is_err() {
            self.log(
                "disableFirewallShield",
                "自动回滚失败，请使用紧急恢复脚本",
                "error",
                None,
            );
        }
        res
    }

    pub async fn disable_firewall_shield(self: &Arc<Self>) -> Result<FirewallShieldConfig, String> {
        let in_rollback = self.rt.lock().unwrap().rollback_active;
        if in_rollback {
            return self.revert(None).await;
        }
        self.ensure_idle()?;
        let (recovery_needs_admin, has_pending) = {
            let rt = self.rt.lock().unwrap();
            (rt.recovery_needs_admin, rt.pending.is_some())
        };
        if recovery_needs_admin || (!has_pending && !self.ps.check_is_admin().await?) {
            return Err("此操作需要管理员权限".to_string());
        }
        self.ensure_idle()?;
        self.revert(None).await
    }

    pub async fn enable_force_proxy(
        self: &Arc<Self>,
        executables: Vec<String>,
    ) -> Result<FirewallShieldConfig, String> {
        validate_force_proxy_list(&executables)?;
        self.exclusive("enableForceProxy", || async {
            let current = self.store.settings()?;
            let allowed_set: HashSet<String> = current
                .firewall_config
                .allowed_executables
                .iter()
                .map(|p| p.to_ascii_lowercase())
                .collect();
            if executables
                .iter()
                .any(|p| allowed_set.contains(&p.to_ascii_lowercase()))
            {
                return Err(
                    "同一程序不能同时存在于代理放行白名单与强制禁直连名单中".to_string(),
                );
            }
            for file in &executables {
                let is_file = std::fs::metadata(file).map(|m| m.is_file()).unwrap_or(false);
                if !is_file {
                    return Err("无效的程序路径".to_string());
                }
            }
            self.baseline(false).await?;
            if self.rt.lock().unwrap().closing {
                return Err("应用正在退出".to_string());
            }
            let raw = self
                .ps
                .run_ps(
                    "firewall",
                    "enableForceProxy",
                    json!({ "executables": executables }),
                )
                .await?;
            let state: FirewallPsState = validate_firewall_ps_state(
                serde_json::from_value(raw).map_err(|e| format!("无效数据 {e}"))?,
            )?;
            if state.force_proxy_enabled != Some(true) {
                return Err("强制禁直连规则未生效".to_string());
            }
            let count = executables.len();
            let mut fw = self.store.settings()?.firewall_config;
            fw.force_proxy_enabled = true;
            fw.blocked_executables = executables;
            let updated = self.persist_firewall(fw, None)?;
            self.log(
                "enableForceProxy",
                &format!("已禁止 {count} 个应用直连外网（仅允许走本地代理）"),
                "success",
                None,
            );
            Ok(updated)
        })
        .await
    }

    pub async fn disable_force_proxy(self: &Arc<Self>) -> Result<FirewallShieldConfig, String> {
        self.exclusive("disableForceProxy", || async {
            let raw = self
                .ps
                .run_ps("firewall", "disableForceProxy", json!({}))
                .await?;
            let state: FirewallPsState = validate_firewall_ps_state(
                serde_json::from_value(raw).map_err(|e| format!("无效数据 {e}"))?,
            )?;
            if state.force_proxy_enabled == Some(true) {
                return Err("强制禁直连规则仍处于活动状态".to_string());
            }
            let mut fw = self.store.settings()?.firewall_config;
            fw.force_proxy_enabled = false;
            let updated = self.persist_firewall(fw, None)?;
            self.log("disableForceProxy", "已关闭强制禁直连名单", "success", None);
            Ok(updated)
        })
        .await
    }

    pub fn export_recovery_to_dir(&self, dir: &Path) -> Result<RecoveryScripts, String> {
        copy_recovery_scripts(dir)
    }

    pub fn export_recovery_to_desktop(&self) -> Result<RecoveryScripts, String> {
        copy_recovery_scripts(&get_desktop_dir())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exit_ip::build_curl_config;
    use crate::models::{FirewallRulesPatch, ModuleConfig};
    use crate::presets::built_in_presets;
    use crate::ps_runner::{parse_ps_output, BoxFuture, WindowsPsExecutor};
    use crate::validation::{managed_registry, parse_proxy_url, validate_snapshot};
    use std::sync::atomic::{AtomicBool, Ordering};
    use url::Url;

    type PsHandler =
        dyn Fn(&str, &str, Value) -> Result<Value, String> + Send + Sync;

    struct MockPs {
        is_admin: AtomicBool,
        calls: Mutex<Vec<(String, String, Value)>>,
        handler: Mutex<Box<PsHandler>>,
    }

    impl MockPs {
        fn new(snapshot: Value, raw_audit: Value) -> Arc<Self> {
            let snap_clone = snapshot.clone();
            let raw_clone = raw_audit.clone();
            Arc::new(Self {
                is_admin: AtomicBool::new(true),
                calls: Mutex::new(Vec::new()),
                handler: Mutex::new(Box::new(move |script, action, payload| {
                    default_ps_handler(script, action, payload, &snap_clone, &raw_clone)
                })),
            })
        }

        fn set_handler<F>(&self, f: F)
        where
            F: Fn(&str, &str, Value) -> Result<Value, String> + Send + Sync + 'static,
        {
            *self.handler.lock().unwrap() = Box::new(f);
        }

        fn calls(&self) -> Vec<(String, String, Value)> {
            self.calls.lock().unwrap().clone()
        }
    }

    fn default_ps_handler(
        script: &str,
        action: &str,
        payload: Value,
        snapshot: &Value,
        raw_audit: &Value,
    ) -> Result<Value, String> {
        if script == "snapshot" && action == "capture" {
            return Ok(snapshot.clone());
        }
        if script == "audit" {
            return Ok(raw_audit.clone());
        }
        if script == "firewall" {
            let fw_out = snapshot.get("firewallOutbound").cloned().unwrap();
            if action == "scanExecutables" {
                return Ok(json!([
                    { "query": "xray", "name": "xray.exe", "path": "C:\\Tools\\xray.exe", "source": "process" },
                    { "query": "v2rayN", "name": "v2rayN.exe", "path": "C:\\Tools\\v2rayN.exe", "source": "process" },
                    { "query": "chrome", "name": "chrome.exe", "path": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "source": "registry" }
                ]));
            }
            if action == "enableForceProxy" {
                let len = payload
                    .get("executables")
                    .and_then(|v| v.as_array())
                    .map(|a| a.len())
                    .unwrap_or(0);
                return Ok(json!({
                    "enabled": false,
                    "forceProxyEnabled": true,
                    "ruleCount": 0,
                    "forceProxyRuleCount": len,
                    "firewallOutbound": fw_out
                }));
            }
            if action == "disableForceProxy" {
                return Ok(json!({
                    "enabled": false,
                    "forceProxyEnabled": false,
                    "ruleCount": 0,
                    "forceProxyRuleCount": 0,
                    "firewallOutbound": fw_out
                }));
            }
            return Ok(json!({
                "enabled": action == "enable",
                "forceProxyEnabled": false,
                "ruleCount": 1,
                "forceProxyRuleCount": 0,
                "firewallOutbound": fw_out
            }));
        }
        if script == "privacy" || action == "restore" {
            return Ok(json!({
                "success": true,
                "message": "ok",
                "details": [],
                "requiresReboot": false
            }));
        }
        Err("unexpected script".to_string())
    }

    impl PsExecutor for MockPs {
        fn run_ps<'a>(
            &'a self,
            script: &'a str,
            action: &'a str,
            payload: Value,
        ) -> BoxFuture<'a, Result<Value, String>> {
            let script = script.to_string();
            let action = action.to_string();
            Box::pin(async move {
                self.calls
                    .lock()
                    .unwrap()
                    .push((script.clone(), action.clone(), payload.clone()));
                let handler = self.handler.lock().unwrap();
                (handler)(&script, &action, payload)
            })
        }

        fn check_is_admin<'a>(&'a self) -> BoxFuture<'a, Result<bool, String>> {
            Box::pin(async move { Ok(self.is_admin.load(Ordering::SeqCst)) })
        }

        fn elevate_self<'a>(&'a self) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async move { Ok(()) })
        }
    }

    struct MockFetcher {
        captured_proxy: Mutex<Option<Url>>,
        response: Value,
    }

    impl HttpFetcher for MockFetcher {
        fn fetch_json<'a>(
            &'a self,
            _endpoint: &'a str,
            proxy: Option<Url>,
        ) -> BoxFuture<'a, Result<Value, String>> {
            Box::pin(async move {
                *self.captured_proxy.lock().unwrap() = proxy;
                Ok(self.response.clone())
            })
        }
    }

    fn temp_dir(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("wocow-test-{label}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_snapshot() -> Value {
        let reg_vals: Vec<Value> = managed_registry()
            .values()
            .map(|(p, name)| {
                json!({
                    "path": p.replace("{SID}", "S-1-5-21-123"),
                    "name": name,
                    "exists": false
                })
            })
            .collect();
        json!({
            "capturedAt": "2026-01-01T01:01:01.0000000Z",
            "timezoneId": "China Standard Time",
            "autoTimezone": false,
            "geoId": 45,
            "locale": "zh-CN",
            "preferredLanguages": ["zh-Hans-CN"],
            "inputMethods": { "zh-Hans-CN": ["0804:123"] },
            "systemLocale": "zh-CN",
            "codePage": 936,
            "ntpServer": "time.windows.com,0x9",
            "services": { "lfsvc": { "startType": "Manual", "delayedAutoStart": false, "running": false } },
            "registryValues": reg_vals,
            "adapters": [{
                "name": "Ethernet",
                "interfaceDescription": "LAN",
                "status": "Up",
                "macAddress": "",
                "isVirtual": false,
                "virtualReason": "",
                "ipv6Enabled": true,
                "ipv6GlobalAddresses": [],
                "dnsServers": ["1.1.1.1"],
                "isWifi": false,
                "isBluetooth": false,
                "interfaceGuid": "{78B39324-B153-41F0-A57F-07EC39D14711}",
                "enabled": true,
                "dnsSource": "automatic",
                "netbiosOptions": 0,
                "macOverride": null
            }],
            "bluetoothDevices": [],
            "firewallOutbound": { "Domain": "NotConfigured", "Private": "Allow", "Public": "Block" }
        })
    }

    fn sample_raw_audit(snapshot: &Value) -> Value {
        json!({
            "isAdmin": true,
            "currentTimezone": "China Standard Time",
            "currentLocale": "zh-CN",
            "currentGeoId": 45,
            "currentLanguages": ["zh-Hans-CN"],
            "systemLocale": "zh-CN",
            "autoTimezone": false,
            "ntpServer": "",
            "wifiBssidCount": -1,
            "services": snapshot.get("services").unwrap(),
            "codePage": 936,
            "adapters": snapshot.get("adapters").unwrap(),
            "firewallShieldActive": false,
            "registry": {},
            "wifiAutoConfig": {},
            "unavailable": []
        })
    }

    fn sample_allow() -> FirewallAllowlist {
        FirewallAllowlist {
            allow_lan: false,
            allowed_adapters: Vec::new(),
            allowed_executables: Vec::new(),
        }
    }

    #[tokio::test]
    async fn strict_validation_preset_crud_import_export_and_protected_ids() {
        let dir = temp_dir("crud");
        let snap = sample_snapshot();
        let ps = MockPs::new(snap.clone(), sample_raw_audit(&snap));
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev_clone = events.clone();
        let engine = PrivacyEngine::new(
            dir.clone(),
            ps.clone(),
            Arc::new(move |e| ev_clone.lock().unwrap().push(e)),
        );
        engine.init().await.unwrap();
        assert!(dir.join("emergency-recover.bat").exists());
        assert_eq!(engine.get_presets().unwrap().len(), 9);
        assert!(engine.delete_preset("sg").is_err());

        // Reject unknown fields like activePresetId or enabled in SettingsPatch
        assert!(serde_json::from_value::<SettingsPatch>(json!({ "activePresetId": "sg" })).is_err());
        assert!(serde_json::from_value::<SettingsPatch>(
            json!({ "firewallConfig": { "allowLan": false, "enabled": true } })
        )
        .is_err());
        assert!(serde_json::from_value::<SettingsPatch>(
            json!({ "theme": "light", "moduleConfig": { "locationWireless": true } })
        )
        .is_err());

        engine
            .save_settings(SettingsPatch {
                theme: Some("light".to_string()),
                ..Default::default()
            })
            .unwrap();

        let base: CustomPresetInput = built_in_presets()[0].clone().into();
        let mut bad_ntp = base.clone();
        bad_ntp.ntp_server = "x;calc".to_string();
        assert!(engine.create_preset(bad_ntp).is_err());

        let mut bad_geo = base.clone();
        bad_geo.geo_id = 45;
        assert!(engine.create_preset(bad_geo).is_err());

        let mut bad_lat = base.clone();
        bad_lat.default_latitude = 95.0;
        assert!(engine.create_preset(bad_lat).is_err());

        let mut bad_dns = base.clone();
        bad_dns.dns_servers = ["127.0.0.1".to_string(), "bad".to_string()];
        assert!(engine.create_preset(bad_dns).is_err());

        let mut bad_loc = base.clone();
        bad_loc.locale = "invalid locale".to_string();
        assert!(engine.create_preset(bad_loc).is_err());

        let created = engine.create_preset(base.clone()).unwrap();
        let mut updated_in = base.clone();
        updated_in.name = "changed".to_string();
        engine.update_preset(&created.id, updated_in).unwrap();
        let copy = engine.duplicate_preset(&created.id).unwrap();
        assert!(copy.name.contains("changed"));

        let export_path = dir.join("export.json");
        engine
            .export_presets_to_path(Some(vec!["sg".to_string(), copy.id.clone()]), &export_path)
            .unwrap();
        let imports = engine.import_presets_from_path(&export_path).unwrap();
        assert_eq!(imports.len(), 2);
        assert!(imports.iter().all(|i| !i.built_in && i.id != "sg"));

        engine.delete_preset(&created.id).unwrap();
        assert_eq!(ps.calls().len(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn first_mutation_captures_durable_snapshot_and_subsequent_fixes_preserve_it() {
        let dir = temp_dir("snapshot");
        let snap = sample_snapshot();
        let ps = MockPs::new(snap.clone(), sample_raw_audit(&snap));
        let engine = PrivacyEngine::new(dir.clone(), ps.clone(), Arc::new(|_| {}));

        engine.apply_preset("sg").await.unwrap();
        engine.fix_audit_item("llmnr").await.unwrap();

        let actions: Vec<String> = ps.calls().into_iter().map(|c| c.1).collect();
        assert_eq!(actions, vec!["capture", "applyPreset", "fixItem"]);
        assert_eq!(ps.calls()[2].2["fixActionId"], "llmnr");
        assert!(engine.get_snapshot().unwrap().is_some());

        assert!(engine.fix_audit_item("bad;action").await.is_err());
        assert!(engine.fix_audit_item("codePage").await.is_err());
        assert!(engine
            .align_to_exit_ip("2026-01-01T01:01:01.0000000Z")
            .await
            .is_err());

        engine.restore_snapshot().await.unwrap();
        assert_eq!(ps.calls().last().unwrap().1, "restore");

        std::fs::write(dir.join("snapshot.json"), "null").unwrap();
        assert!(engine.apply_preset("sg").await.is_err());
        assert_eq!(ps.calls().len(), 4);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn untrusted_registry_paths_bad_allowlists_and_non_admin_fail_closed() {
        let dir = temp_dir("failclosed");
        let snap = sample_snapshot();
        let mut bad_snap: HostSnapshot = serde_json::from_value(snap.clone()).unwrap();
        bad_snap.registry_values[0].path = "HKLM:\\malicious".to_string();
        assert!(validate_snapshot(bad_snap).is_err());

        let ps = MockPs::new(snap.clone(), sample_raw_audit(&snap));
        let engine = PrivacyEngine::new(dir.clone(), ps.clone(), Arc::new(|_| {}));

        assert!(engine
            .enable_firewall_shield(FirewallAllowlist {
                allow_lan: false,
                allowed_adapters: vec!["*".to_string()],
                allowed_executables: Vec::new(),
            })
            .await
            .is_err());
        assert!(engine
            .enable_firewall_shield(FirewallAllowlist {
                allow_lan: false,
                allowed_adapters: Vec::new(),
                allowed_executables: vec!["C:\\..\\evil.exe".to_string()],
            })
            .await
            .is_err());
        assert_eq!(ps.calls().len(), 0);

        // Non-virtual adapter rejected
        assert!(engine
            .enable_firewall_shield(FirewallAllowlist {
                allow_lan: false,
                allowed_adapters: vec!["Ethernet".to_string()],
                allowed_executables: Vec::new(),
            })
            .await
            .is_err());

        ps.is_admin.store(false, Ordering::SeqCst);
        assert!(engine.apply_preset("sg").await.is_err());
        let scripts: Vec<String> = ps.calls().into_iter().map(|c| c.0).collect();
        assert_eq!(scripts, vec!["audit"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn main_countdown_emits_and_times_out_without_renderer_interaction() {
        let dir = temp_dir("countdown");
        let snap = sample_snapshot();
        let ps = MockPs::new(snap.clone(), sample_raw_audit(&snap));
        let fw_countdowns = Arc::new(Mutex::new(Vec::new()));
        let fw_clone = fw_countdowns.clone();
        // Use fast 15ms tick in test so 15 ticks finish in ~250ms while testing real tokio timer
        let engine = PrivacyEngine::with_fetcher(
            dir.clone(),
            ps.clone(),
            Arc::new(CurlHttpFetcher),
            Arc::new(move |ev| {
                if let WocowEvent::FirewallChanged(cfg) = ev {
                    fw_clone.lock().unwrap().push(cfg.countdown_seconds);
                }
            }),
            15,
        );

        engine.enable_firewall_shield(sample_allow()).await.unwrap();
        assert!(engine.apply_preset("sg").await.is_err());

        // Wait for countdown to expire and auto-revert
        tokio::time::sleep(Duration::from_millis(450)).await;
        engine.shutdown().await;

        let actions: Vec<String> = ps.calls().into_iter().map(|c| c.1).collect();
        assert_eq!(actions, vec!["capture", "enable", "disable"]);
        let seq = fw_countdowns.lock().unwrap().clone();
        assert_eq!(seq.first(), Some(&15));
        assert_eq!(seq.last(), Some(&0));
        assert_eq!(engine.get_audit_log(None).unwrap()[0].status, "warning");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn verified_ps_rollback_preserves_policy_and_unknown_outcomes_trigger_recovery() {
        let dir = temp_dir("rollback");
        let snap = sample_snapshot();
        let raw = sample_raw_audit(&snap);
        let ps = MockPs::new(snap.clone(), raw.clone());
        let snap1 = snap.clone();
        let raw1 = raw.clone();
        ps.set_handler(move |script, action, payload| {
            if action == "enable" {
                return Ok(json!({ "reverted": true, "message": "Policy unavailable" }));
            }
            default_ps_handler(script, action, payload, &snap1, &raw1)
        });
        let engine = PrivacyEngine::new(dir.clone(), ps.clone(), Arc::new(|_| {}));

        let err = engine.enable_firewall_shield(sample_allow()).await.unwrap_err();
        assert!(err.contains("Policy unavailable"));
        assert!(!engine.get_settings().unwrap().firewall_config.pending_confirmation);
        assert_eq!(ps.calls().iter().filter(|c| c.1 == "disable").count(), 0);

        let snap2 = snap.clone();
        let raw2 = raw.clone();
        ps.set_handler(move |script, action, payload| {
            if action == "enable" {
                return Err("timeout".to_string());
            }
            default_ps_handler(script, action, payload, &snap2, &raw2)
        });
        let err = engine.enable_firewall_shield(sample_allow()).await.unwrap_err();
        assert!(err.contains("timeout"));
        assert_eq!(ps.calls().last().unwrap().1, "disable");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn binary_multistring_missing_zero_and_qword_survive_validation() {
        let mut saved: HostSnapshot = serde_json::from_value(sample_snapshot()).unwrap();
        let samples: [(&str, Value); 7] = [
            ("String", json!("")),
            ("ExpandString", json!("%USERPROFILE%")),
            ("DWord", json!(0)),
            ("QWord", json!("9223372036854775807")),
            ("Binary", json!([0, 255])),
            ("None", json!([])),
            ("MultiString", json!([])),
        ];
        for (i, (kind, val)) in samples.into_iter().enumerate() {
            saved.registry_values[i].exists = true;
            saved.registry_values[i].value_type = Some(kind.to_string());
            saved.registry_values[i].value = Some(val);
        }
        saved.registry_values[7].key_existed = Some(false);
        assert_eq!(validate_snapshot(saved.clone()).unwrap(), saved);

        saved.registry_values[3].value = Some(json!(9007199254740992i64));
        assert!(validate_snapshot(saved).is_err());
    }

    #[tokio::test]
    async fn targeted_fixes_and_mac_adapter_validation() {
        let dir = temp_dir("fixes");
        let snap = sample_snapshot();
        let ps = MockPs::new(snap.clone(), sample_raw_audit(&snap));
        let engine = PrivacyEngine::new(dir.clone(), ps.clone(), Arc::new(|_| {}));

        let mc = engine.get_settings().unwrap().module_config;
        assert!(engine
            .save_settings(SettingsPatch {
                module_config: Some(ModuleConfig {
                    mac_randomization: true,
                    ..mc.clone()
                }),
                ..Default::default()
            })
            .is_err());

        engine
            .save_settings(SettingsPatch {
                module_config: Some(ModuleConfig {
                    system_code_page_utf8: true,
                    mac_randomization: true,
                    mac_adapter_name: Some("VPN".to_string()),
                    ..mc
                }),
                ..Default::default()
            })
            .unwrap();
        assert!(engine.apply_preset("sg").await.is_err());

        let report = engine.run_offline_audit().await.unwrap();
        assert_eq!(report.wifi_bssid_count, None);
        assert!(report
            .items
            .iter()
            .any(|i| i.fix_action_id.as_deref() == Some("codePage")));

        let script = include_str!("../../scripts/ps/apply-privacy.ps1");
        for item in &report.items {
            let Some(ref fix) = item.fix_action_id else {
                continue;
            };
            if fix == "firewall" {
                continue;
            }
            engine.fix_audit_item(fix).await.unwrap();
            assert!(script.contains(&format!("'{fix}' -in $tasks")));
            assert_eq!(ps.calls().last().unwrap().2["fixActionId"], *fix);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn confirmation_survives_quit_and_pending_quit_or_restart_rolls_back() {
        let dir = temp_dir("confirm-quit");
        let snap = sample_snapshot();
        let ps = MockPs::new(snap.clone(), sample_raw_audit(&snap));

        let engine = PrivacyEngine::new(dir.clone(), ps.clone(), Arc::new(|_| {}));
        engine.enable_firewall_shield(sample_allow()).await.unwrap();
        engine.confirm_firewall_shield().unwrap();
        engine.shutdown().await;
        assert_eq!(ps.calls().last().unwrap().1, "enable");

        let engine = PrivacyEngine::new(dir.clone(), ps.clone(), Arc::new(|_| {}));
        engine.disable_firewall_shield().await.unwrap();
        engine.enable_firewall_shield(sample_allow()).await.unwrap();
        engine.shutdown().await;
        assert_eq!(ps.calls().last().unwrap().1, "disable");

        let mut settings = engine.get_settings().unwrap();
        settings.firewall_config.pending_confirmation = true;
        std::fs::write(
            dir.join("settings.json"),
            serde_json::to_string(&settings).unwrap(),
        )
        .unwrap();
        let engine2 = PrivacyEngine::new(dir.clone(), ps.clone(), Arc::new(|_| {}));
        engine2.init().await.unwrap();
        assert_eq!(ps.calls().iter().filter(|c| c.1 == "disable").count(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn non_admin_restart_leaves_pending_recovery_to_elevated_instance() {
        let dir = temp_dir("nonadmin-rec");
        let snap = sample_snapshot();
        let ps = MockPs::new(snap.clone(), sample_raw_audit(&snap));

        let engine = PrivacyEngine::new(dir.clone(), ps.clone(), Arc::new(|_| {}));
        engine.init().await.unwrap();
        let mut settings = engine.get_settings().unwrap();
        settings.firewall_config.pending_confirmation = true;
        std::fs::write(
            dir.join("settings.json"),
            serde_json::to_string(&settings).unwrap(),
        )
        .unwrap();

        ps.is_admin.store(false, Ordering::SeqCst);
        let limited = PrivacyEngine::new(dir.clone(), ps.clone(), Arc::new(|_| {}));
        limited.init().await.unwrap();
        let err = limited.disable_firewall_shield().await.unwrap_err();
        assert!(err.contains("管理员权限"));
        limited.shutdown().await;
        assert_eq!(ps.calls().len(), 0);
        assert!(limited.get_firewall_status().await.unwrap().pending_confirmation);

        ps.is_admin.store(true, Ordering::SeqCst);
        let elevated = PrivacyEngine::new(dir.clone(), ps.clone(), Arc::new(|_| {}));
        elevated.init().await.unwrap();
        let actions: Vec<String> = ps.calls().into_iter().map(|c| c.1).collect();
        assert_eq!(actions, vec!["disable"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn manual_exit_check_socks5h_redaction_and_dynamic_alignment() {
        let dir = temp_dir("exit-ip");
        let snap = sample_snapshot();
        let ps = MockPs::new(snap.clone(), sample_raw_audit(&snap));
        let fetcher = Arc::new(MockFetcher {
            captured_proxy: Mutex::new(None),
            response: json!({
                "ip": "192.0.2.1",
                "country_code": "AU",
                "country": "Australia",
                "timezone": { "id": "Australia/Sydney" },
                "latitude": -33.8,
                "longitude": 151.2
            }),
        });
        let engine = PrivacyEngine::with_fetcher(
            dir.clone(),
            ps.clone(),
            fetcher.clone(),
            Arc::new(|_| {}),
            1000,
        );

        let check = engine
            .check_exit_ip(Some(ProxyCheckOptions {
                proxy_check_mode: "custom".to_string(),
                custom_proxy_url: "socks5://user:secret@localhost:1080".to_string(),
            }))
            .await
            .unwrap();
        let captured = fetcher.captured_proxy.lock().unwrap().clone().unwrap();
        let curl_cfg = build_curl_config(Some(&captured));
        assert!(curl_cfg.contains("socks5h:"));
        assert!(!check.proxy_used.contains("secret"));
        assert!(check.timezone_mismatch && check.country_mismatch);

        engine.align_to_exit_ip(&check.timestamp).await.unwrap();
        let calls = ps.calls();
        assert_eq!(calls.last().unwrap().2["preset"]["geoId"], 12);
        assert_eq!(calls[calls.len() - 2].1, "capture");

        for bad in [
            "file:///tmp",
            "http://a\nproxy=evil",
            "http://a/path",
            "socks://a:99999",
        ] {
            assert!(parse_proxy_url(bad).is_err());
        }
        assert_eq!(
            parse_ps_output("warning\nWOCOW_JSON: {\"ok\":true}\nwarning").unwrap(),
            json!({ "ok": true })
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn preset_scanner_force_proxy_mutual_exclusion_and_legacy_settings_upgrade() {
        let dir = temp_dir("force-proxy");
        let exe_path = dir.join("chrome.exe");
        let xray_path = dir.join("xray.exe");
        std::fs::write(&exe_path, "stub").unwrap();
        std::fs::write(&xray_path, "stub").unwrap();
        let exe_str = exe_path.to_string_lossy().to_string();
        let xray_str = xray_path.to_string_lossy().to_string();

        let legacy = json!({
            "theme": "dark",
            "wirelessMode": "compatible",
            "moduleConfig": {
                "locationWireless": true, "timeRegion": true, "languageCodePage": true,
                "networkAntiLeak": true, "telemetryPrivacy": true,
                "hideChineseIme": false, "systemCodePageUtf8": false, "macRandomization": false
            },
            "firewallConfig": {
                "enabled": false, "allowLan": false, "allowedAdapters": [], "allowedExecutables": [xray_str],
                "pendingConfirmation": false, "countdownSeconds": 0
            },
            "proxyCheckMode": "system",
            "customProxyUrl": ""
        });
        std::fs::write(dir.join("settings.json"), legacy.to_string()).unwrap();

        let snap = sample_snapshot();
        let ps = MockPs::new(snap.clone(), sample_raw_audit(&snap));
        let engine = PrivacyEngine::new(dir.clone(), ps.clone(), Arc::new(|_| {}));

        let loaded = engine.get_settings().unwrap();
        assert!(!loaded.firewall_config.force_proxy_enabled);
        assert!(loaded.firewall_config.blocked_executables.is_empty());

        let proxy_scan = engine.scan_preset_executables("proxyCore", None).await.unwrap();
        assert_eq!(proxy_scan[0].name, "xray.exe");
        assert!(proxy_scan[0].recommended);
        assert!(!proxy_scan.iter().find(|i| i.name == "v2rayN.exe").unwrap().recommended);
        assert!(!proxy_scan.iter().find(|i| i.name == "chrome.exe").unwrap().recommended);

        let app_scan = engine.scan_preset_executables("forceProxy", None).await.unwrap();
        assert_eq!(app_scan[0].name, "chrome.exe");
        assert!(app_scan[0].recommended);
        assert!(!app_scan.iter().find(|i| i.name == "xray.exe").unwrap().recommended);

        // Mutual exclusion
        let err = engine
            .save_settings(SettingsPatch {
                firewall_config: Some(FirewallRulesPatch {
                    blocked_executables: Some(vec![xray_str.clone()]),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .unwrap_err();
        assert!(err.contains("不能同时存在"));
        let err2 = engine.enable_force_proxy(vec![xray_str]).await.unwrap_err();
        assert!(err2.contains("不能同时存在"));

        // Independent force-proxy toggle
        let enabled = engine.enable_force_proxy(vec![exe_str.clone()]).await.unwrap();
        assert!(enabled.force_proxy_enabled);
        assert!(!enabled.enabled);
        assert_eq!(enabled.blocked_executables, vec![exe_str]);

        let err3 = engine
            .save_settings(SettingsPatch {
                firewall_config: Some(FirewallRulesPatch {
                    blocked_executables: Some(Vec::new()),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .unwrap_err();
        assert!(err3.contains("请先关闭强制禁直连"));

        // Global allowlist can still be modified while only force-proxy is active
        engine
            .save_settings(SettingsPatch {
                firewall_config: Some(FirewallRulesPatch {
                    allow_lan: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .unwrap();
        assert!(engine.get_settings().unwrap().firewall_config.allow_lan);

        let disabled = engine.disable_force_proxy().await.unwrap();
        assert!(!disabled.force_proxy_enabled);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn real_windows_offline_audit_when_opted_in() {
        if std::env::var("WOCOW_TEST_AUDIT").as_deref() != Ok("1") {
            return;
        }
        let dir = temp_dir("real-audit");
        let ps = Arc::new(WindowsPsExecutor::new(dir.clone()));
        let engine = PrivacyEngine::new(dir.clone(), ps, Arc::new(|_| {}));
        let report = engine.run_offline_audit().await.unwrap();
        assert!(!report.current_languages.is_empty());
        assert!(report.items.len() >= 15);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
