pub mod audit;
pub mod commands;
pub mod exit_ip;
pub mod geo_data;
pub mod models;
pub mod paths;
pub mod presets;
pub mod privacy_engine;
pub mod ps_runner;
pub mod store;
pub mod tray;
pub mod validation;

use crate::commands::{
    apply_window_theme, cmd_align_to_exit_ip, cmd_apply_preset, cmd_capture_snapshot,
    cmd_check_exit_ip, cmd_confirm_firewall_shield, cmd_create_preset, cmd_delete_preset,
    cmd_disable_firewall_shield, cmd_disable_force_proxy, cmd_duplicate_preset,
    cmd_enable_firewall_shield, cmd_enable_force_proxy, cmd_export_presets,
    cmd_export_recovery_scripts, cmd_fix_audit_item, cmd_get_audit_log, cmd_get_firewall_status,
    cmd_get_network_adapters, cmd_get_presets, cmd_get_running_processes, cmd_get_settings,
    cmd_get_snapshot, cmd_import_presets, cmd_is_admin, cmd_open_recovery_folder,
    cmd_pick_executable, cmd_restart_as_admin, cmd_restore_snapshot, cmd_run_offline_audit,
    cmd_save_settings, cmd_scan_preset_executables, cmd_show_ready, cmd_update_preset, AppState,
};
use crate::models::{
    OperationResult, SettingsPatch, WocowEvent, FIREWALL_CONFIRMATION_SECONDS,
};
use crate::paths::get_user_data_dir;
use crate::privacy_engine::PrivacyEngine;
use crate::ps_runner::WindowsPsExecutor;
use crate::tray::{init_tray, show_main_window, TrayAction, TrayActionMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::{Emitter, Manager, WindowEvent};

fn show_tray_notice(title: String, message: String, is_error: bool) {
    tokio::task::spawn_blocking(move || {
        let level = if is_error {
            rfd::MessageLevel::Error
        } else {
            rfd::MessageLevel::Warning
        };
        let _ = rfd::MessageDialog::new()
            .set_level(level)
            .set_title(&title)
            .set_description(&message)
            .show();
    });
}

fn handle_tray_result(res: Result<OperationResult, String>) {
    match res {
        Ok(op) if !op.success || op.requires_reboot == Some(true) => {
            let detail = if op.requires_reboot == Some(true) {
                "需重启 Windows 生效"
            } else {
                "请查看操作审计日志"
            };
            show_tray_notice(
                "WocowPrivacyEnvs".to_string(),
                format!("{}\n\n{detail}", op.message),
                false,
            );
        }
        Err(err) => {
            show_tray_notice("WocowPrivacyEnvs".to_string(), err, true);
        }
        _ => {}
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main_window(app);
        }))
        .setup(|app| {
            let app_handle = app.handle().clone();
            let data_dir = get_user_data_dir();
            let ps = Arc::new(WindowsPsExecutor::new(data_dir.clone()));

            let app_for_ev = app_handle.clone();
            let engine = PrivacyEngine::new(
                data_dir,
                ps,
                Arc::new(move |event| match event {
                    WocowEvent::SettingsChanged(settings) => {
                        apply_window_theme(&app_for_ev, &settings.theme);
                        let _ = app_for_ev.emit("wocow:settingsChanged", &settings);
                        if let Some(st) = app_for_ev.try_state::<Arc<AppState>>() {
                            st.refresh_tray(&app_for_ev);
                        }
                    }
                    WocowEvent::FirewallChanged(cfg) => {
                        if cfg.pending_confirmation
                            && cfg.enabled
                            && cfg.countdown_seconds == FIREWALL_CONFIRMATION_SECONDS
                        {
                            show_main_window(&app_for_ev);
                        }
                        let _ = app_for_ev.emit("wocow:firewallChanged", &cfg);
                        if let Some(st) = app_for_ev.try_state::<Arc<AppState>>() {
                            st.refresh_tray(&app_for_ev);
                        }
                    }
                    WocowEvent::AuditLogAdded(entry) => {
                        let _ = app_for_ev.emit("wocow:auditLogAdded", &entry);
                    }
                    WocowEvent::SnapshotChanged(snap) => {
                        let _ = app_for_ev.emit("wocow:snapshotChanged", &snap);
                        if let Some(st) = app_for_ev.try_state::<Arc<AppState>>() {
                            st.refresh_tray(&app_for_ev);
                        }
                    }
                }),
            );

            if let Ok(initial_settings) = engine.get_settings() {
                apply_window_theme(&app_handle, &initial_settings.theme);
            }

            let tray_actions = Arc::new(TrayActionMap::new());
            let state = Arc::new(AppState {
                engine: engine.clone(),
                tray_actions: tray_actions.clone(),
                is_admin_cached: AtomicBool::new(false),
                tray_busy: AtomicBool::new(false),
                is_quitting: AtomicBool::new(false),
            });

            app.manage(state.clone());

            let state_for_tray = state.clone();
            init_tray(&app_handle, &tray_actions, move |app_h, menu_id| {
                let app_h = app_h.clone();
                let st = state_for_tray.clone();
                match menu_id {
                    "tray:show" => show_main_window(&app_h),
                    "tray:quit" => {
                        tauri::async_runtime::spawn(async move {
                            st.quit_app(&app_h).await;
                        });
                    }
                    other => {
                        let Some(action) = st.tray_actions.get(other) else {
                            return;
                        };
                        if st.tray_busy.swap(true, Ordering::SeqCst) {
                            return;
                        }
                        st.refresh_tray(&app_h);
                        tauri::async_runtime::spawn(async move {
                            match action {
                                TrayAction::ApplyPreset(id) => {
                                    handle_tray_result(st.engine.apply_preset(&id).await);
                                }
                                TrayAction::SetWirelessMode(mode) => {
                                    if let Err(err) = st.engine.save_settings(SettingsPatch {
                                        wireless_mode: Some(mode),
                                        ..Default::default()
                                    }) {
                                        show_tray_notice("WocowPrivacyEnvs".to_string(), err, true);
                                    }
                                }
                                TrayAction::RestoreSnapshot => {
                                    handle_tray_result(st.engine.restore_snapshot().await);
                                }
                            }
                            st.tray_busy.store(false, Ordering::SeqCst);
                            st.refresh_tray(&app_h);
                        });
                    }
                }
            })?;

            // Hide to tray on window close unless quitting
            if let Some(win) = app.get_webview_window("main") {
                let win_clone = win.clone();
                let state_for_close = state.clone();
                win.on_window_event(move |event| {
                    if let WindowEvent::CloseRequested { api, .. } = event {
                        if state_for_close.is_quitting.load(Ordering::SeqCst) {
                            return;
                        }
                        api.prevent_close();
                        let _ = win_clone.hide();
                    }
                });
            }

            // Initialize engine (copy recovery scripts, recover unconfirmed shield) & probe admin status
            let app_for_boot = app_handle.clone();
            let state_for_boot = state.clone();
            tauri::async_runtime::spawn(async move {
                let _ = state_for_boot.engine.init().await;
                if let Ok(admin) = state_for_boot.engine.is_admin().await {
                    state_for_boot.is_admin_cached.store(admin, Ordering::SeqCst);
                }
                state_for_boot.refresh_tray(&app_for_boot);
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            cmd_show_ready,
            cmd_is_admin,
            cmd_restart_as_admin,
            cmd_get_settings,
            cmd_save_settings,
            cmd_get_presets,
            cmd_create_preset,
            cmd_update_preset,
            cmd_duplicate_preset,
            cmd_delete_preset,
            cmd_import_presets,
            cmd_export_presets,
            cmd_apply_preset,
            cmd_get_network_adapters,
            cmd_run_offline_audit,
            cmd_fix_audit_item,
            cmd_check_exit_ip,
            cmd_align_to_exit_ip,
            cmd_get_running_processes,
            cmd_pick_executable,
            cmd_scan_preset_executables,
            cmd_get_firewall_status,
            cmd_enable_firewall_shield,
            cmd_confirm_firewall_shield,
            cmd_disable_firewall_shield,
            cmd_enable_force_proxy,
            cmd_disable_force_proxy,
            cmd_export_recovery_scripts,
            cmd_open_recovery_folder,
            cmd_get_snapshot,
            cmd_capture_snapshot,
            cmd_restore_snapshot,
            cmd_get_audit_log,
        ])
        .run(tauri::generate_context!())
        .expect("error while running WocowPrivacyEnvs");
}
