use std::fs;
use std::mem::size_of;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use windows::core::{Interface, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, RPC_E_CHANGED_MODE};
use windows::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, IPersistFile, CLSCTX_ALL,
    COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_DWORD,
    REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::{
    FileOpenDialog, IFileOpenDialog, IShellItem, IShellLinkW, ShellExecuteW, ShellLink,
    FOS_FORCEFILESYSTEM, FOS_PATHMUSTEXIST, FOS_PICKFOLDERS, SIGDN_FILESYSPATH,
};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

pub const PAYLOAD_EXE: &[u8] = include_bytes!("../../../target/release/TrafficPolice.exe");

const UNINSTALL_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\TrafficPolice";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const DETACHED_PROCESS: u32 = 0x0000_0008;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallOptions {
    pub install_dir: String,
    pub create_desktop_shortcut: bool,
    pub create_start_menu_shortcut: bool,
    pub launch_after_install: bool,
}

struct ComGuard {
    should_uninit: bool,
}

impl ComGuard {
    fn init() -> Result<Self, String> {
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        if hr == RPC_E_CHANGED_MODE {
            Ok(Self {
                should_uninit: false,
            })
        } else {
            hr.ok().map_err(|e| format!("COM init failed: {e}"))?;
            Ok(Self {
                should_uninit: true,
            })
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            unsafe { CoUninitialize() };
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn is_elevated() -> bool {
    let mut token = HANDLE::default();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok.is_err() || token.is_invalid() {
        return false;
    }
    let mut elevation = TOKEN_ELEVATION::default();
    let mut ret_len = 0u32;
    let res = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut TOKEN_ELEVATION as *mut _),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    unsafe {
        let _ = CloseHandle(token);
    }
    res.is_ok() && elevation.TokenIsElevated != 0
}

pub fn default_install_dir() -> String {
    if is_elevated() {
        r"C:\Program Files\TrafficPolice".to_string()
    } else if let Ok(local) = std::env::var("LOCALAPPDATA") {
        PathBuf::from(local)
            .join("Programs")
            .join("TrafficPolice")
            .to_string_lossy()
            .to_string()
    } else {
        r"C:\TrafficPolice".to_string()
    }
}

pub fn pick_install_folder() -> Option<String> {
    let _guard = ComGuard::init().ok()?;
    let dialog: IFileOpenDialog =
        unsafe { CoCreateInstance(&FileOpenDialog, None, CLSCTX_ALL) }.ok()?;
    unsafe {
        let opts = dialog.GetOptions().ok()?;
        dialog
            .SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST)
            .ok()?;
        let title = to_wide("Choose TrafficPolice Install Folder");
        let _ = dialog.SetTitle(PCWSTR(title.as_ptr()));
        if dialog.Show(None).is_err() {
            return None;
        }
        let item: IShellItem = dialog.GetResult().ok()?;
        let pwstr: PWSTR = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
        let mut len = 0usize;
        while *pwstr.0.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(pwstr.0, len);
        let path = String::from_utf16_lossy(slice);
        CoTaskMemFree(Some(pwstr.0 as *const _));
        let p = PathBuf::from(&path);
        // Append TrafficPolice if user picked a generic parent like C:\ or Program Files
        let final_path = if p
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("TrafficPolice"))
        {
            p
        } else {
            p.join("TrafficPolice")
        };
        Some(final_path.to_string_lossy().to_string())
    }
}

fn create_shortcut(lnk_path: &Path, target_exe: &Path, work_dir: &Path) -> Result<(), String> {
    if let Some(parent) = lnk_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed creating shortcut dir: {e}"))?;
    }
    let _guard = ComGuard::init()?;
    let link: IShellLinkW = unsafe { CoCreateInstance(&ShellLink, None, CLSCTX_ALL) }
        .map_err(|e| format!("IShellLinkW create failed: {e}"))?;

    let w_target = to_wide(&target_exe.to_string_lossy());
    let w_dir = to_wide(&work_dir.to_string_lossy());
    let w_desc = to_wide("TrafficPolice Desktop Firewall");
    let w_lnk = to_wide(&lnk_path.to_string_lossy());

    unsafe {
        link.SetPath(PCWSTR(w_target.as_ptr()))
            .map_err(|e| format!("SetPath failed: {e}"))?;
        link.SetWorkingDirectory(PCWSTR(w_dir.as_ptr()))
            .map_err(|e| format!("SetWorkingDirectory failed: {e}"))?;
        link.SetDescription(PCWSTR(w_desc.as_ptr()))
            .map_err(|e| format!("SetDescription failed: {e}"))?;
        let _ = link.SetIconLocation(PCWSTR(w_target.as_ptr()), 0);

        let persist: IPersistFile = link
            .cast()
            .map_err(|e| format!("IPersistFile cast failed: {e}"))?;
        persist
            .Save(PCWSTR(w_lnk.as_ptr()), true)
            .map_err(|e| format!("Shortcut Save failed: {e}"))?;
    }
    Ok(())
}

fn desktop_shortcut_path() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .map(|p| p.join("Desktop").join("TrafficPolice.lnk"))
}

fn start_menu_dir_path() -> Option<PathBuf> {
    std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .map(|p| p.join("Microsoft").join("Windows").join("Start Menu").join("Programs").join("TrafficPolice"))
}

fn reg_set_sz(hkey: HKEY, name: &str, value: &str) -> Result<(), String> {
    let wname = to_wide(name);
    let wval = to_wide(value);
    let bytes = unsafe {
        std::slice::from_raw_parts(wval.as_ptr() as *const u8, wval.len() * 2)
    };
    unsafe {
        RegSetValueExW(hkey, PCWSTR(wname.as_ptr()), 0, REG_SZ, Some(bytes))
    }
    .ok()
    .map_err(|e| format!("RegSetValueExW({name}) failed: {e}"))
}

fn reg_set_dword(hkey: HKEY, name: &str, value: u32) -> Result<(), String> {
    let wname = to_wide(name);
    let bytes = value.to_ne_bytes();
    unsafe {
        RegSetValueExW(hkey, PCWSTR(wname.as_ptr()), 0, REG_DWORD, Some(&bytes))
    }
    .ok()
    .map_err(|e| format!("RegSetValueExW({name}) failed: {e}"))
}

fn write_uninstall_registry(install_dir: &Path, estimated_kb: u32) -> Result<(), String> {
    let root = if is_elevated() {
        HKEY_LOCAL_MACHINE
    } else {
        HKEY_CURRENT_USER
    };
    let wsub = to_wide(UNINSTALL_SUBKEY);
    let mut hkey = HKEY::default();
    unsafe {
        RegCreateKeyExW(
            root,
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
    .map_err(|e| format!("Failed to create Uninstall registry key: {e}"))?;

    let exe_path = install_dir.join("TrafficPolice.exe");
    let uninst_path = install_dir.join("Uninstall.exe");
    let uninst_cmd = format!("\"{}\" --uninstall", uninst_path.display());

    let res = (|| {
        reg_set_sz(hkey, "DisplayName", "TrafficPolice")?;
        reg_set_sz(hkey, "DisplayVersion", env!("CARGO_PKG_VERSION"))?;
        reg_set_sz(hkey, "Publisher", "Sarthak")?;
        reg_set_sz(hkey, "InstallLocation", &install_dir.to_string_lossy())?;
        reg_set_sz(hkey, "DisplayIcon", &exe_path.to_string_lossy())?;
        reg_set_sz(hkey, "UninstallString", &uninst_cmd)?;
        reg_set_dword(hkey, "NoModify", 1)?;
        reg_set_dword(hkey, "NoRepair", 1)?;
        reg_set_dword(hkey, "EstimatedSize", estimated_kb)?;
        Ok(())
    })();

    unsafe {
        let _ = RegCloseKey(hkey);
    }
    res
}

fn read_uninstall_location(root: HKEY) -> Option<PathBuf> {
    let wsub = to_wide(UNINSTALL_SUBKEY);
    let mut hkey = HKEY::default();
    if unsafe { RegOpenKeyExW(root, PCWSTR(wsub.as_ptr()), 0, KEY_READ, &mut hkey) }.is_err() {
        return None;
    }
    let wname = to_wide("InstallLocation");
    let mut val_type = REG_VALUE_TYPE(0);
    let mut byte_len = 0u32;
    let res = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wname.as_ptr()),
            None,
            Some(&mut val_type),
            None,
            Some(&mut byte_len),
        )
    };
    let mut out = None;
    if res.is_ok() && byte_len > 0 && val_type == REG_SZ {
        let mut buf = vec![0u16; (byte_len as usize / 2) + 1];
        let mut actual = (buf.len() * 2) as u32;
        if unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(wname.as_ptr()),
                None,
                Some(&mut val_type),
                Some(buf.as_mut_ptr() as *mut u8),
                Some(&mut actual),
            )
        }
        .is_ok()
        {
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            let s = String::from_utf16_lossy(&buf[..end]).trim().to_string();
            if !s.is_empty() {
                out = Some(PathBuf::from(s));
            }
        }
    }
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    out
}

pub fn run_install(opts: &InstallOptions) -> Result<String, String> {
    let dir_trimmed = opts.install_dir.trim();
    if dir_trimmed.is_empty() {
        return Err("Install folder cannot be empty.".into());
    }
    let install_dir = PathBuf::from(dir_trimmed);
    fs::create_dir_all(&install_dir)
        .map_err(|e| format!("Cannot create install folder {}: {e}", install_dir.display()))?;

    let target_exe = install_dir.join("TrafficPolice.exe");
    fs::write(&target_exe, PAYLOAD_EXE)
        .map_err(|e| format!("Failed writing TrafficPolice.exe: {e}"))?;

    let target_uninst = install_dir.join("Uninstall.exe");
    if let Ok(cur_exe) = std::env::current_exe() {
        if cur_exe != target_uninst {
            fs::copy(&cur_exe, &target_uninst)
                .map_err(|e| format!("Failed copying Uninstall.exe: {e}"))?;
        }
    }

    let uninst_size = fs::metadata(&target_uninst).map(|m| m.len()).unwrap_or(0);
    let est_kb = ((PAYLOAD_EXE.len() as u64 + uninst_size) / 1024) as u32;

    if opts.create_desktop_shortcut {
        if let Some(desk) = desktop_shortcut_path() {
            create_shortcut(&desk, &target_exe, &install_dir)?;
        }
    }

    if opts.create_start_menu_shortcut {
        if let Some(sm_dir) = start_menu_dir_path() {
            create_shortcut(&sm_dir.join("TrafficPolice.lnk"), &target_exe, &install_dir)?;
        }
    }

    write_uninstall_registry(&install_dir, est_kb)?;

    if opts.launch_after_install {
        let w_exe = to_wide(&target_exe.to_string_lossy());
        let w_dir = to_wide(&install_dir.to_string_lossy());
        unsafe {
            ShellExecuteW(
                None,
                None,
                PCWSTR(w_exe.as_ptr()),
                None,
                PCWSTR(w_dir.as_ptr()),
                SW_SHOWNORMAL,
            );
        }
    }

    Ok(format!(
        "TrafficPolice installed successfully to {}",
        install_dir.display()
    ))
}

pub fn run_uninstall() -> Result<String, String> {
    let install_dir = read_uninstall_location(HKEY_CURRENT_USER)
        .or_else(|| read_uninstall_location(HKEY_LOCAL_MACHINE))
        .or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        })
        .ok_or_else(|| "Could not determine TrafficPolice install location.".to_string())?;

    if let Some(desk) = desktop_shortcut_path() {
        let _ = fs::remove_file(desk);
    }
    if let Some(sm_dir) = start_menu_dir_path() {
        let _ = fs::remove_dir_all(sm_dir);
    }

    let wsub = to_wide(UNINSTALL_SUBKEY);
    unsafe {
        let _ = RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(wsub.as_ptr()));
        if is_elevated() {
            let _ = RegDeleteTreeW(HKEY_LOCAL_MACHINE, PCWSTR(wsub.as_ptr()));
        }
    }

    let app_exe = install_dir.join("TrafficPolice.exe");
    let _ = fs::remove_file(&app_exe);

    // Schedule removal of the install folder (including Uninstall.exe) after this process exits.
    let dir_str = install_dir.to_string_lossy().to_string();
    let script = format!("ping 127.0.0.1 -n 2 > nul & rmdir /s /q \"{dir_str}\"");
    let _ = Command::new("cmd.exe")
        .args(["/C", &script])
        .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
        .spawn();

    Ok(format!(
        "TrafficPolice uninstalled from {}",
        install_dir.display()
    ))
}
