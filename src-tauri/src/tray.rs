use crate::models::{AppSettings, RegionPreset};
use std::collections::HashMap;
use std::sync::RwLock;
use tauri::image::Image;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager};

pub const TRAY_ID: &str = "wocow-privacy-tray";

/// Embedded PNG icon for the system tray.
const TRAY_ICON_PNG: &[u8] = include_bytes!("../../resources/icon.png");

#[derive(Clone)]
pub enum TrayAction {
    ApplyPreset(String),
    SetWirelessMode(String),
    RestoreSnapshot,
}

pub struct TrayActionMap {
    actions: RwLock<HashMap<String, TrayAction>>,
}

impl TrayActionMap {
    pub fn new() -> Self {
        Self {
            actions: RwLock::new(HashMap::new()),
        }
    }

    pub fn set(&self, map: HashMap<String, TrayAction>) {
        *self.actions.write().unwrap() = map;
    }

    pub fn get(&self, id: &str) -> Option<TrayAction> {
        self.actions.read().unwrap().get(id).cloned()
    }
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

fn escape_mnemonic(label: &str) -> String {
    label.replace('&', "&&")
}

pub fn build_tray_menu(
    app: &AppHandle,
    settings: Option<&AppSettings>,
    presets: &[RegionPreset],
    has_snapshot: bool,
    is_admin: bool,
    busy: bool,
    action_map: &TrayActionMap,
) -> Result<Menu<tauri::Wry>, tauri::Error> {
    let mut actions = HashMap::new();
    let menu = Menu::new(app)?;

    if let Some(settings) = settings {
        let active = settings
            .active_preset_id
            .as_deref()
            .and_then(|id| presets.iter().find(|p| p.id == id));
        let status_label = match active {
            Some(p) => format!("当前预设: {}", escape_mnemonic(&p.name)),
            None => "当前状态: 原始环境".to_string(),
        };
        let available = !busy && !settings.firewall_config.pending_confirmation;

        menu.append(&MenuItem::with_id(
            app,
            "tray:status",
            &status_label,
            false,
            None::<&str>,
        )?)?;
        menu.append(&PredefinedMenuItem::separator(app)?)?;

        let region_sub = Submenu::new(app, "快速切换地区", available && is_admin)?;
        for (idx, preset) in presets.iter().enumerate() {
            let id = format!("tray:preset:{idx}");
            let checked = active.map(|a| a.id == preset.id).unwrap_or(false);
            region_sub.append(&CheckMenuItem::with_id(
                app,
                &id,
                &escape_mnemonic(&preset.name),
                available && is_admin,
                checked,
                None::<&str>,
            )?)?;
            actions.insert(id, TrayAction::ApplyPreset(preset.id.clone()));
        }
        menu.append(&region_sub)?;

        let mode_sub = Submenu::new(app, "无线防护模式", available)?;
        for (mode_val, label) in [("compatible", "兼容安全档"), ("strict", "极严隔离档")] {
            let id = format!("tray:mode:{mode_val}");
            mode_sub.append(&CheckMenuItem::with_id(
                app,
                &id,
                label,
                available,
                settings.wireless_mode == mode_val,
                None::<&str>,
            )?)?;
            actions.insert(id, TrayAction::SetWirelessMode(mode_val.to_string()));
        }
        menu.append(&mode_sub)?;

        menu.append(&PredefinedMenuItem::separator(app)?)?;
        menu.append(&MenuItem::with_id(
            app,
            "tray:restore",
            "一键还原原始快照",
            available && is_admin && has_snapshot,
            None::<&str>,
        )?)?;
        actions.insert("tray:restore".to_string(), TrayAction::RestoreSnapshot);
    }

    menu.append(&MenuItem::with_id(
        app,
        "tray:show",
        "打开控制台",
        true,
        None::<&str>,
    )?)?;
    menu.append(&MenuItem::with_id(
        app,
        "tray:quit",
        "退出 WocowPrivacyEnvs",
        true,
        None::<&str>,
    )?)?;

    action_map.set(actions);
    Ok(menu)
}

pub fn init_tray<F>(
    app: &AppHandle,
    action_map: &TrayActionMap,
    on_menu_event: F,
) -> Result<(), tauri::Error>
where
    F: Fn(&AppHandle, &str) + Send + Sync + 'static,
{
    let icon = Image::from_bytes(TRAY_ICON_PNG)?;
    let menu = build_tray_menu(app, None, &[], false, false, false, action_map)?;

    TrayIconBuilder::with_id(TRAY_ID)
        .icon(icon)
        .tooltip("WocowPrivacyEnvs")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            }
            | TrayIconEvent::DoubleClick {
                button: MouseButton::Left,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        })
        .on_menu_event(move |app_handle, event| {
            on_menu_event(app_handle, event.id.as_ref());
        })
        .build(app)?;

    Ok(())
}

pub fn update_tray(
    app: &AppHandle,
    settings: Option<&AppSettings>,
    presets: &[RegionPreset],
    has_snapshot: bool,
    is_admin: bool,
    busy: bool,
    action_map: &TrayActionMap,
) {
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };
    if let Ok(menu) = build_tray_menu(app, settings, presets, has_snapshot, is_admin, busy, action_map) {
        let _ = tray.set_menu(Some(menu));
    }
}
