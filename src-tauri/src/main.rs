#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::HashMap;
use std::sync::Arc;
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Emitter, Manager, State,
};
use tp_core::{
    DashboardSnapshot, Direction, LiveTelemetry, RuleAction, TrafficPoliceEngine, UpdateCheckResult,
};

struct AppState {
    engine: Arc<TrafficPoliceEngine>,
}

#[tauri::command]
fn get_snapshot(state: State<'_, AppState>) -> Result<DashboardSnapshot, String> {
    state.engine.get_snapshot().map_err(|e| e.to_string())
}

#[tauri::command]
fn get_live_telemetry(state: State<'_, AppState>) -> Result<LiveTelemetry, String> {
    state.engine.get_live_telemetry().map_err(|e| e.to_string())
}

#[tauri::command]
fn set_group_rule(
    state: State<'_, AppState>,
    group_id: String,
    direction: Direction,
    action: RuleAction,
) -> Result<DashboardSnapshot, String> {
    state
        .engine
        .set_group_rule(&group_id, direction, action)
        .map_err(|e| e.to_string())?;
    state.engine.get_snapshot().map_err(|e| e.to_string())
}

#[tauri::command]
fn set_exe_rule(
    state: State<'_, AppState>,
    exe_path: String,
    direction: Direction,
    action: Option<RuleAction>,
) -> Result<DashboardSnapshot, String> {
    state
        .engine
        .set_exe_rule(&exe_path, direction, action)
        .map_err(|e| e.to_string())?;
    state.engine.get_snapshot().map_err(|e| e.to_string())
}

#[tauri::command]
fn resolve_ask(
    state: State<'_, AppState>,
    prompt_id: String,
    action: RuleAction,
) -> Result<DashboardSnapshot, String> {
    state
        .engine
        .resolve_ask(&prompt_id, action)
        .map_err(|e| e.to_string())?;
    state.engine.get_snapshot().map_err(|e| e.to_string())
}

#[tauri::command]
fn set_master_lockdown(
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<DashboardSnapshot, String> {
    state
        .engine
        .set_master_lockdown(enabled)
        .map_err(|e| e.to_string())?;
    state.engine.get_snapshot().map_err(|e| e.to_string())
}

#[tauri::command]
fn get_app_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[tauri::command]
fn set_update_source(state: State<'_, AppState>, source: Option<String>) -> Result<(), String> {
    state
        .engine
        .set_update_source(source)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn check_for_update(
    state: State<'_, AppState>,
    source: Option<String>,
) -> Result<UpdateCheckResult, String> {
    state
        .engine
        .check_for_update(source)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn apply_self_update(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    source: Option<String>,
) -> Result<String, String> {
    let msg = state
        .engine
        .apply_self_update(source)
        .map_err(|e| e.to_string())?;
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(200));
        app.exit(0);
    });
    Ok(msg)
}

#[tauri::command]
fn set_autostart(state: State<'_, AppState>, enabled: bool) -> Result<bool, String> {
    state
        .engine
        .set_autostart(enabled)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn check_and_stage_update(state: State<'_, AppState>) -> Result<UpdateCheckResult, String> {
    state
        .engine
        .check_and_stage_update()
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn restart_with_staged_update(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let msg = state
        .engine
        .restart_with_staged_update()
        .map_err(|e| e.to_string())?;
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(200));
        app.exit(0);
    });
    Ok(msg)
}

#[tauri::command]
fn get_exe_icons(state: State<'_, AppState>, paths: Vec<String>) -> HashMap<String, String> {
    state.engine.get_exe_icons(paths)
}

#[tauri::command]
fn window_minimize(window: tauri::WebviewWindow) -> Result<(), String> {
    window.minimize().map_err(|e| e.to_string())
}

#[tauri::command]
fn window_toggle_maximize(window: tauri::WebviewWindow) -> Result<(), String> {
    if window.is_maximized().map_err(|e| e.to_string())? {
        window.unmaximize().map_err(|e| e.to_string())
    } else {
        window.maximize().map_err(|e| e.to_string())
    }
}

#[tauri::command]
fn window_hide_to_tray(window: tauri::WebviewWindow) -> Result<(), String> {
    window.hide().map_err(|e| e.to_string())
}

#[tauri::command]
fn relaunch_as_admin(app: tauri::AppHandle) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let verb: Vec<u16> = "runas\0".encode_utf16().collect();
        let file: Vec<u16> = exe
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let res = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(verb.as_ptr()),
                PCWSTR(file.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };

        if (res.0 as isize) <= 32 {
            return Err("Elevation was cancelled or failed.".to_string());
        }
        app.exit(0);
    }

    #[cfg(target_os = "macos")]
    {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let exe_s = exe.to_string_lossy().replace('"', "\\\"");
        let osa = format!(
            "do shell script \"\\\"{exe_s}\\\" >/dev/null 2>&1 &\" with administrator privileges"
        );
        let out = std::process::Command::new("osascript")
            .args(["-e", &osa])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err("Administrator authorization was cancelled or failed.".to_string());
        }
        app.exit(0);
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    let _ = app;

    Ok(())
}

fn setup_tray(app: &tauri::App, app_icon: Option<tauri::image::Image<'static>>) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, "show", "Show TrafficPolice", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", "Quit TrafficPolice", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show_item, &quit_item])?;

    let mut builder = TrayIconBuilder::new()
        .menu(&menu)
        .tooltip("TrafficPolice — Windows Firewall")
        .on_menu_event(|app, event| match event.id.as_ref() {
            "show" => {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.show();
                    let _ = window.set_focus();
                }
            }
            "quit" => {
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let app = tray.app_handle();
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.show();
                    let _ = window.set_focus();
                }
            }
        });

    if let Some(icon) = app_icon.or_else(|| app.default_window_icon().cloned()) {
        builder = builder.icon(icon);
    }

    builder.build(app)?;
    Ok(())
}

fn main() {
    #[cfg(windows)]
    unsafe {
        use windows::core::PCWSTR;
        use windows::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID;
        let app_id: Vec<u16> = "Sarthak.TrafficPolice.App\0".encode_utf16().collect();
        let _ = SetCurrentProcessExplicitAppUserModelID(PCWSTR(app_id.as_ptr()));
    }
    let start_minimized = std::env::args().any(|a| a == "--minimized");
    let engine = Arc::new(TrafficPoliceEngine::new().expect("Failed to initialize TrafficPoliceEngine"));

    let engine_setup = engine.clone();
    tauri::Builder::default()
        .manage(AppState { engine })
        .setup(move |app| {
            #[cfg(windows)]
            unsafe {
                use windows::Win32::UI::Shell::{SHChangeNotify, SHCNE_ASSOCCHANGED, SHCNF_IDLIST};
                SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None);
            }
            let app_icon = tauri::image::Image::from_bytes(include_bytes!("../icons/icon.png")).ok();
            setup_tray(app, app_icon.clone())?;
            if let Some(window) = app.get_webview_window("main") {
                if let Some(icon) = app_icon {
                    let _ = window.set_icon(icon);
                }
                #[cfg(windows)]
                if let Ok(hwnd) = window.hwnd() {
                    unsafe {
                        use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
                        use windows::Win32::UI::WindowsAndMessaging::{
                            CreateIconFromResourceEx, SendMessageW, ICON_BIG, ICON_SMALL,
                            LR_DEFAULTCOLOR, WM_SETICON,
                        };
                        let raw_hwnd = HWND(hwnd.0);
                        let png_bytes = include_bytes!("../icons/icon.png");
                        if let Ok(hicon) = CreateIconFromResourceEx(
                            png_bytes,
                            true,
                            0x00030000,
                            256,
                            256,
                            LR_DEFAULTCOLOR,
                        ) {
                            SendMessageW(
                                raw_hwnd,
                                WM_SETICON,
                                WPARAM(ICON_BIG as usize),
                                LPARAM(hicon.0 as isize),
                            );
                            SendMessageW(
                                raw_hwnd,
                                WM_SETICON,
                                WPARAM(ICON_SMALL as usize),
                                LPARAM(hicon.0 as isize),
                            );
                        }
                    }
                }
                if !start_minimized {
                    let _ = window.show();
                    let _ = window.set_focus();
                }
            }
            let app_handle = app.handle().clone();
            let engine_upd = engine_setup.clone();
            std::thread::spawn(move || {
                if let Ok(res) = engine_upd.check_and_stage_update() {
                    if res.staged {
                        if !start_minimized {
                            let ver = res.remote_version.clone().unwrap_or_default();
                            let _ = app_handle.emit("auto-updating", ver);
                            std::thread::sleep(std::time::Duration::from_millis(800));
                        }
                        if engine_upd.restart_with_staged_update_mode(start_minimized).is_ok() {
                            std::thread::sleep(std::time::Duration::from_millis(200));
                            app_handle.exit(0);
                        }
                    }
                }
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_snapshot,
            get_live_telemetry,
            set_group_rule,
            set_exe_rule,
            resolve_ask,
            set_master_lockdown,
            set_autostart,
            relaunch_as_admin,
            get_app_version,
            set_update_source,
            check_for_update,
            apply_self_update,
            check_and_stage_update,
            restart_with_staged_update,
            get_exe_icons,
            window_minimize,
            window_toggle_maximize,
            window_hide_to_tray
        ])
        .build(tauri::generate_context!())
        .expect("error while building TrafficPolice")
        .run(|_app_handle, event| {
            if let tauri::RunEvent::ExitRequested { api, code, .. } = event {
                if code.is_none() {
                    api.prevent_exit();
                }
            }
        });
}
