use crate::models::{
    AppSettings, AuditLogEntry, CustomPresetInput, ExitIpCheckResult, FirewallAllowlist,
    FirewallShieldConfig, HostSnapshot, NetworkAdapterInfo, OfflineAuditReport, OperationResult,
    ProxyCheckOptions, RecoveryScripts, RegionPreset, RunningProcessInfo, ScannedExecutableInfo,
    SettingsPatch,
};
use crate::privacy_engine::PrivacyEngine;
use crate::tray::{show_main_window, update_tray, TrayActionMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::{AppHandle, Manager, State, Theme};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub struct AppState {
    pub engine: Arc<PrivacyEngine>,
    pub tray_actions: Arc<TrayActionMap>,
    pub is_admin_cached: AtomicBool,
    pub tray_busy: AtomicBool,
    pub is_quitting: AtomicBool,
}

impl AppState {
    pub fn refresh_tray(&self, app: &AppHandle) {
        let settings = self.engine.get_settings().ok();
        let presets = self.engine.get_presets().unwrap_or_default();
        let has_snapshot = self.engine.get_snapshot().ok().flatten().is_some();
        let is_admin = self.is_admin_cached.load(Ordering::SeqCst);
        let busy = self.tray_busy.load(Ordering::SeqCst);
        update_tray(
            app,
            settings.as_ref(),
            &presets,
            has_snapshot,
            is_admin,
            busy,
            &self.tray_actions,
        );
    }

    pub async fn quit_app(&self, app: &AppHandle) {
        if self.is_quitting.swap(true, Ordering::SeqCst) {
            return;
        }
        self.engine.shutdown().await;
        app.exit(0);
    }
}

pub fn apply_window_theme(app: &AppHandle, theme: &str) {
    if let Some(win) = app.get_webview_window("main") {
        let t = match theme {
            "light" => Some(Theme::Light),
            _ => Some(Theme::Dark),
        };
        let _ = win.set_theme(t);
    }
}

#[tauri::command]
pub fn cmd_show_ready(app: AppHandle) {
    show_main_window(&app);
}

#[tauri::command]
pub async fn cmd_is_admin(state: State<'_, Arc<AppState>>, app: AppHandle) -> Result<bool, String> {
    let admin = state.engine.is_admin().await?;
    let prev = state.is_admin_cached.swap(admin, Ordering::SeqCst);
    if prev != admin {
        state.refresh_tray(&app);
    }
    Ok(admin)
}

#[tauri::command]
pub async fn cmd_restart_as_admin(
    state: State<'_, Arc<AppState>>,
    app: AppHandle,
) -> Result<(), String> {
    state.engine.restart_as_admin().await?;
    state.is_quitting.store(true, Ordering::SeqCst);
    app.exit(0);
    Ok(())
}

#[tauri::command]
pub fn cmd_get_settings(state: State<'_, Arc<AppState>>) -> Result<AppSettings, String> {
    state.engine.get_settings()
}

#[tauri::command]
pub fn cmd_save_settings(
    state: State<'_, Arc<AppState>>,
    patch: SettingsPatch,
) -> Result<AppSettings, String> {
    state.engine.save_settings(patch)
}

#[tauri::command]
pub fn cmd_get_presets(state: State<'_, Arc<AppState>>) -> Result<Vec<RegionPreset>, String> {
    state.engine.get_presets()
}

#[tauri::command]
pub fn cmd_create_preset(
    state: State<'_, Arc<AppState>>,
    app: AppHandle,
    input: CustomPresetInput,
) -> Result<RegionPreset, String> {
    let res = state.engine.create_preset(input)?;
    state.refresh_tray(&app);
    Ok(res)
}

#[tauri::command]
pub fn cmd_update_preset(
    state: State<'_, Arc<AppState>>,
    app: AppHandle,
    id: String,
    input: CustomPresetInput,
) -> Result<RegionPreset, String> {
    let res = state.engine.update_preset(&id, input)?;
    state.refresh_tray(&app);
    Ok(res)
}

#[tauri::command]
pub fn cmd_duplicate_preset(
    state: State<'_, Arc<AppState>>,
    app: AppHandle,
    id: String,
) -> Result<RegionPreset, String> {
    let res = state.engine.duplicate_preset(&id)?;
    state.refresh_tray(&app);
    Ok(res)
}

#[tauri::command]
pub fn cmd_delete_preset(
    state: State<'_, Arc<AppState>>,
    app: AppHandle,
    id: String,
) -> Result<(), String> {
    state.engine.delete_preset(&id)?;
    state.refresh_tray(&app);
    Ok(())
}

#[tauri::command]
pub async fn cmd_import_presets(
    state: State<'_, Arc<AppState>>,
    app: AppHandle,
) -> Result<Option<Vec<RegionPreset>>, String> {
    let picked = tokio::task::spawn_blocking(|| {
        rfd::FileDialog::new()
            .add_filter("JSON", &["json"])
            .pick_file()
    })
    .await
    .map_err(|e| format!("无法打开文件对话框: {e}"))?;
    let Some(path) = picked else {
        return Ok(None);
    };
    let items = state.engine.import_presets_from_path(&path)?;
    state.refresh_tray(&app);
    Ok(Some(items))
}

#[tauri::command]
pub async fn cmd_export_presets(
    state: State<'_, Arc<AppState>>,
    ids: Option<Vec<String>>,
) -> Result<Option<String>, String> {
    // Pre-validate ids before opening save dialog
    if let Some(ref list) = ids {
        if list.is_empty() || list.len() > 500 {
            return Err("无效数据 ids".to_string());
        }
    }
    let picked = tokio::task::spawn_blocking(|| {
        rfd::FileDialog::new()
            .set_file_name("wocow-presets.json")
            .add_filter("JSON", &["json"])
            .save_file()
    })
    .await
    .map_err(|e| format!("无法打开保存对话框: {e}"))?;
    let Some(path) = picked else {
        return Ok(None);
    };
    let saved = state.engine.export_presets_to_path(ids, &path)?;
    Ok(Some(saved))
}

#[tauri::command]
pub async fn cmd_apply_preset(
    state: State<'_, Arc<AppState>>,
    id: String,
) -> Result<OperationResult, String> {
    state.engine.apply_preset(&id).await
}

#[tauri::command]
pub async fn cmd_get_network_adapters(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<NetworkAdapterInfo>, String> {
    state.engine.get_network_adapters().await
}

#[tauri::command]
pub async fn cmd_run_offline_audit(
    state: State<'_, Arc<AppState>>,
    app: AppHandle,
) -> Result<OfflineAuditReport, String> {
    let report = state.engine.run_offline_audit().await?;
    let prev = state.is_admin_cached.swap(report.is_admin, Ordering::SeqCst);
    if prev != report.is_admin {
        state.refresh_tray(&app);
    }
    Ok(report)
}

#[tauri::command]
pub async fn cmd_fix_audit_item(
    state: State<'_, Arc<AppState>>,
    fix_action_id: String,
) -> Result<OperationResult, String> {
    state.engine.fix_audit_item(&fix_action_id).await
}

#[tauri::command]
pub async fn cmd_check_exit_ip(
    state: State<'_, Arc<AppState>>,
    options: Option<ProxyCheckOptions>,
) -> Result<ExitIpCheckResult, String> {
    state.engine.check_exit_ip(options).await
}

#[tauri::command]
pub async fn cmd_align_to_exit_ip(
    state: State<'_, Arc<AppState>>,
    check_timestamp: String,
) -> Result<OperationResult, String> {
    state.engine.align_to_exit_ip(&check_timestamp).await
}

#[tauri::command]
pub async fn cmd_get_running_processes(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<RunningProcessInfo>, String> {
    state.engine.get_running_processes().await
}

#[tauri::command]
pub async fn cmd_pick_executable() -> Result<Option<String>, String> {
    let picked = tokio::task::spawn_blocking(|| {
        rfd::FileDialog::new()
            .add_filter("应用程序", &["exe"])
            .pick_file()
    })
    .await
    .map_err(|e| format!("无法打开文件对话框: {e}"))?;
    match picked {
        None => Ok(None),
        Some(path) => Ok(Some(PrivacyEngine::validate_picked_executable(
            &path.to_string_lossy(),
        )?)),
    }
}

#[tauri::command]
pub async fn cmd_scan_preset_executables(
    state: State<'_, Arc<AppState>>,
    purpose: String,
    names: Option<Vec<String>>,
) -> Result<Vec<ScannedExecutableInfo>, String> {
    state.engine.scan_preset_executables(&purpose, names).await
}

#[tauri::command]
pub async fn cmd_get_firewall_status(
    state: State<'_, Arc<AppState>>,
) -> Result<FirewallShieldConfig, String> {
    state.engine.get_firewall_status().await
}

#[tauri::command]
pub async fn cmd_enable_firewall_shield(
    state: State<'_, Arc<AppState>>,
    allowlist: FirewallAllowlist,
) -> Result<FirewallShieldConfig, String> {
    state.engine.enable_firewall_shield(allowlist).await
}

#[tauri::command]
pub fn cmd_confirm_firewall_shield(
    state: State<'_, Arc<AppState>>,
) -> Result<FirewallShieldConfig, String> {
    state.engine.confirm_firewall_shield()
}

#[tauri::command]
pub async fn cmd_disable_firewall_shield(
    state: State<'_, Arc<AppState>>,
) -> Result<FirewallShieldConfig, String> {
    state.engine.disable_firewall_shield().await
}

#[tauri::command]
pub async fn cmd_enable_force_proxy(
    state: State<'_, Arc<AppState>>,
    executables: Vec<String>,
) -> Result<FirewallShieldConfig, String> {
    state.engine.enable_force_proxy(executables).await
}

#[tauri::command]
pub async fn cmd_disable_force_proxy(
    state: State<'_, Arc<AppState>>,
) -> Result<FirewallShieldConfig, String> {
    state.engine.disable_force_proxy().await
}

#[tauri::command]
pub async fn cmd_export_recovery_scripts(
    state: State<'_, Arc<AppState>>,
    destination: String,
) -> Result<Option<RecoveryScripts>, String> {
    match destination.as_str() {
        "desktop" => Ok(Some(state.engine.export_recovery_to_desktop()?)),
        "dialog" => {
            let picked = tokio::task::spawn_blocking(|| rfd::FileDialog::new().pick_folder())
                .await
                .map_err(|e| format!("无法打开文件夹对话框: {e}"))?;
            match picked {
                None => Ok(None),
                Some(dir) => Ok(Some(state.engine.export_recovery_to_dir(&dir)?)),
            }
        }
        _ => Err("无效数据 destination".to_string()),
    }
}

#[tauri::command]
pub fn cmd_open_recovery_folder(state: State<'_, Arc<AppState>>) -> Result<(), String> {
    let dir = &state.engine.store.directory;
    let mut cmd = std::process::Command::new("explorer.exe");
    cmd.arg(dir);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("无法打开目录: {e}"))
}

#[tauri::command]
pub fn cmd_get_snapshot(state: State<'_, Arc<AppState>>) -> Result<Option<HostSnapshot>, String> {
    state.engine.get_snapshot()
}

#[tauri::command]
pub async fn cmd_capture_snapshot(
    state: State<'_, Arc<AppState>>,
    overwrite: Option<bool>,
) -> Result<HostSnapshot, String> {
    state
        .engine
        .capture_snapshot(overwrite.unwrap_or(false))
        .await
}

#[tauri::command]
pub async fn cmd_restore_snapshot(
    state: State<'_, Arc<AppState>>,
) -> Result<OperationResult, String> {
    state.engine.restore_snapshot().await
}

#[tauri::command]
pub fn cmd_get_audit_log(
    state: State<'_, Arc<AppState>>,
    query: Option<String>,
) -> Result<Vec<AuditLogEntry>, String> {
    state.engine.get_audit_log(query.as_deref())
}
