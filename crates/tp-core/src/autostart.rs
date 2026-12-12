#[cfg(windows)]
mod platform {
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
        let wname = to_wide(TASK_NAME);
        let mut hkey = HKEY::default();
        let open = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(wsub.as_ptr()),
                0,
                KEY_READ,
                &mut hkey,
            )
        };
        if open.is_err() {
            return false;
        }
        let mut len: u32 = 0;
        let q = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(wname.as_ptr()),
                None,
                None,
                None,
                Some(&mut len),
            )
        };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        q.is_ok() && len > 0
    }

    fn set_run_registry_entry(cmd_line: &str) -> Result<(), String> {
        let wsub = to_wide(RUN_SUBKEY);
        let wname = to_wide(TASK_NAME);
        let wval = to_wide(cmd_line);
        let mut hkey = HKEY::default();
        let status = unsafe {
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
        };
        if status.is_err() {
            return Err(format!("RegCreateKeyExW failed: {:?}", status));
        }
        let bytes = unsafe {
            std::slice::from_raw_parts(wval.as_ptr() as *const u8, wval.len() * 2)
        };
        let set_res = unsafe {
            RegSetValueExW(
                hkey,
                PCWSTR(wname.as_ptr()),
                0,
                REG_SZ,
                Some(bytes),
            )
        };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        if set_res.is_err() {
            return Err(format!("RegSetValueExW failed: {:?}", set_res));
        }
        Ok(())
    }

    fn delete_run_registry_entry() {
        let wsub = to_wide(RUN_SUBKEY);
        let wname = to_wide(TASK_NAME);
        let mut hkey = HKEY::default();
        let open = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(wsub.as_ptr()),
                0,
                KEY_WRITE,
                &mut hkey,
            )
        };
        if open.is_ok() {
            unsafe {
                let _ = RegDeleteValueW(hkey, PCWSTR(wname.as_ptr()));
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

    pub fn is_autostart_enabled() -> bool {
        has_scheduled_task() || has_run_registry_entry()
    }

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
}

#[cfg(not(windows))]
mod platform {
    use std::fs;
    use std::path::PathBuf;

    fn plist_path() -> PathBuf {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        home.join("Library")
            .join("LaunchAgents")
            .join("com.trafficpolice.app.plist")
    }

    pub fn is_autostart_enabled() -> bool {
        plist_path().is_file()
    }

    pub fn set_autostart(enabled: bool) -> Result<(), String> {
        let path = plist_path();
        if !enabled {
            if path.exists() {
                fs::remove_file(&path).map_err(|e| format!("Failed removing LaunchAgent: {e}"))?;
            }
            return Ok(());
        }

        let exe = std::env::current_exe()
            .map_err(|e| format!("Cannot determine current_exe: {e}"))?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("Failed creating LaunchAgents dir: {e}"))?;
        }
        let exe_str = exe.to_string_lossy();
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.trafficpolice.app</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe_str}</string>
    <string>--minimized</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
</dict>
</plist>
"#
        );
        fs::write(&path, plist).map_err(|e| format!("Failed writing LaunchAgent: {e}"))?;
        Ok(())
    }
}

/// Checks whether OS boot auto-start is enabled.
pub fn is_autostart_enabled() -> bool {
    platform::is_autostart_enabled()
}

/// Enables or disables OS boot auto-start (`"<exe>" --minimized`).
pub fn set_autostart(enabled: bool) -> Result<(), String> {
    platform::set_autostart(enabled)
}
