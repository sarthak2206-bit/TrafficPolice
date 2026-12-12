use std::os::windows::process::CommandExt;
use std::process::Command;

use windows::core::PCWSTR;
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_OPTION_NON_VOLATILE,
    REG_SZ,
};

use crate::firewall::is_elevated;

const TASK_NAME: &str = "TrafficPolice";
const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn has_scheduled_task() -> bool {
    Command::new("schtasks")
        .args(["/Query", "/TN", TASK_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn has_run_registry_entry() -> bool {
    let wsub = to_wide(RUN_SUBKEY);
    let mut hkey = HKEY::default();
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(wsub.as_ptr()), 0, KEY_READ, &mut hkey) }
        .is_err()
    {
        return false;
    }
    let wname = to_wide(TASK_NAME);
    let exists = unsafe {
        RegQueryValueExW(hkey, PCWSTR(wname.as_ptr()), None, None, None, None)
    }
    .is_ok();
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    exists
}

fn set_run_registry_entry(cmd_line: &str) -> Result<(), String> {
    let wsub = to_wide(RUN_SUBKEY);
    let mut hkey = HKEY::default();
    unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(wsub.as_ptr()),
            0,
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            None,
        )
    }
    .ok()
    .map_err(|e| format!("Failed opening Run registry key: {e}"))?;

    let wname = to_wide(TASK_NAME);
    let wval = to_wide(cmd_line);
    let bytes = unsafe {
        std::slice::from_raw_parts(wval.as_ptr() as *const u8, wval.len() * 2)
    };
    let res = unsafe { RegSetValueExW(hkey, PCWSTR(wname.as_ptr()), 0, REG_SZ, Some(bytes)) }
        .ok()
        .map_err(|e| format!("Failed writing Run registry value: {e}"));
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    res
}

fn delete_run_registry_entry() {
    let wsub = to_wide(RUN_SUBKEY);
    let mut hkey = HKEY::default();
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(wsub.as_ptr()), 0, KEY_WRITE, &mut hkey) }
        .is_ok()
    {
        let wname = to_wide(TASK_NAME);
        let _ = unsafe { RegDeleteValueW(hkey, PCWSTR(wname.as_ptr())) };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
    }
}

fn delete_scheduled_task() {
    let _ = Command::new("schtasks")
        .args(["/Delete", "/TN", TASK_NAME, "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

/// Checks whether Windows boot auto-start is enabled via Scheduled Task or HKCU Run key.
pub fn is_autostart_enabled() -> bool {
    has_scheduled_task() || has_run_registry_entry()
}

/// Enables or disables Windows boot auto-start (`"<exe>" --minimized`).
pub fn set_autostart(enabled: bool) -> Result<(), String> {
    if !enabled {
        delete_scheduled_task();
        delete_run_registry_entry();
        return Ok(());
    }

    let exe = std::env::current_exe()
        .map_err(|e| format!("Cannot determine current_exe: {e}"))?;
    let cmd_line = format!("\"{}\" --minimized", exe.display());

    if is_elevated() {
        let out = Command::new("schtasks")
            .args([
                "/Create",
                "/TN",
                TASK_NAME,
                "/TR",
                &cmd_line,
                "/SC",
                "ONLOGON",
                "/RL",
                "HIGHEST",
                "/F",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Failed running schtasks: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("schtasks /Create failed: {err}"));
        }
        delete_run_registry_entry();
        Ok(())
    } else {
        set_run_registry_entry(&cmd_line)
    }
}
