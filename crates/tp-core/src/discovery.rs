use std::collections::{BTreeMap, HashMap};
#[cfg(windows)]
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(windows)]
use std::mem::size_of;
#[cfg(windows)]
use windows::core::{PCWSTR, PWSTR};
#[cfg(windows)]
use windows::Win32::Foundation::{CloseHandle, ERROR_NO_MORE_ITEMS, HANDLE};
#[cfg(windows)]
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
#[cfg(windows)]
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_EXPAND_SZ, REG_SZ,
    REG_VALUE_TYPE,
};
#[cfg(windows)]
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledApp {
    pub name: String,
    pub publisher: Option<String>,
    pub install_location: Option<String>,
    pub exes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningProcess {
    pub pid: u32,
    pub parent_pid: u32,
    pub exe_path: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredExe {
    pub id: String,
    pub name: String,
    pub exe_path: String,
    pub pids: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredGroup {
    pub id: String,
    pub name: String,
    pub publisher: Option<String>,
    pub install_location: Option<String>,
    pub category: String,
    pub executables: Vec<DiscoveredExe>,
}

#[cfg(windows)]
struct OwnedHandle(HANDLE);

#[cfg(windows)]
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
struct OwnedHKey(HKEY);

#[cfg(windows)]
impl Drop for OwnedHKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

/// Computes a deterministic 64-bit FNV-1a hex ID with a given prefix.
pub fn stable_id(prefix: &str, key: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in key.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{prefix}_{hash:016x}")
}

/// Normalizes a Windows path for case-insensitive matching.
pub fn normalize_path(path: &str) -> String {
    path.trim()
        .trim_matches('"')
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase()
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn reg_query_string(hkey: HKEY, value_name: &str) -> Option<String> {
    let wname = to_wide(value_name);
    let mut val_type = REG_VALUE_TYPE(0);
    let mut byte_len: u32 = 0;

    let status = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wname.as_ptr()),
            None,
            Some(&mut val_type),
            None,
            Some(&mut byte_len),
        )
    };
    if status.is_err() || byte_len == 0 {
        return None;
    }
    if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
        return None;
    }

    let mut buf = vec![0u16; (byte_len as usize / 2) + 1];
    let mut actual_len = (buf.len() * 2) as u32;
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wname.as_ptr()),
            None,
            Some(&mut val_type),
            Some(buf.as_mut_ptr() as *mut u8),
            Some(&mut actual_len),
        )
    };
    if status.is_err() {
        return None;
    }

    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let s = String::from_utf16_lossy(&buf[..end]).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn is_safe_install_dir(path: &Path) -> bool {
    let norm = normalize_path(&path.to_string_lossy());
    if norm.is_empty() || !path.is_dir() {
        return false;
    }
    // Never scan drive roots or top-level OS/Program Files directories.
    let blocked = [
        "c:",
        "c:\\windows",
        "c:\\windows\\system32",
        "c:\\windows\\syswow64",
        "c:\\program files",
        "c:\\program files (x86)",
        "c:\\programdata",
        "c:\\users",
    ];
    if blocked.contains(&norm.as_str()) {
        return false;
    }
    path.components().count() >= 3
}

/// Scans `dir` up to `max_depth` levels deep (1-2 levels) for `.exe` files.
pub fn scan_dir_for_exes(dir: &Path, max_depth: usize, max_files: usize) -> Vec<String> {
    let mut results = Vec::new();
    if !is_safe_install_dir(dir) {
        return results;
    }

    let mut stack: Vec<(PathBuf, usize)> = vec![(dir.to_path_buf(), 0)];
    while let Some((current, depth)) = stack.pop() {
        if results.len() >= max_files {
            break;
        }
        let Ok(entries) = fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            if results.len() >= max_files {
                break;
            }
            let path = entry.path();
            if path.is_file() {
                if path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
                {
                    results.push(path.to_string_lossy().to_string());
                }
            } else if path.is_dir() && depth < max_depth {
                stack.push((path, depth + 1));
            }
        }
    }
    results
}

#[cfg(windows)]
fn infer_install_location(
    install_loc: Option<String>,
    display_icon: Option<String>,
) -> Option<String> {
    if let Some(loc) = install_loc {
        let cleaned = loc.trim().trim_matches('"').to_string();
        if !cleaned.is_empty() && is_safe_install_dir(Path::new(&cleaned)) {
            return Some(cleaned);
        }
    }
    if let Some(icon) = display_icon {
        let without_index = icon.split(',').next().unwrap_or("").trim().trim_matches('"');
        let p = Path::new(without_index);
        if p.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        {
            if let Some(parent) = p.parent() {
                if is_safe_install_dir(parent) {
                    return Some(parent.to_string_lossy().to_string());
                }
            }
        }
    }
    None
}

#[cfg(windows)]
fn read_uninstall_key(root: HKEY, subkey: &str, extra_flags: u32) -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    let wsub = to_wide(subkey);
    let mut root_handle = HKEY::default();
    let access = KEY_READ.0 | extra_flags;

    let res = unsafe {
        RegOpenKeyExW(
            root,
            PCWSTR(wsub.as_ptr()),
            0,
            windows::Win32::System::Registry::REG_SAM_FLAGS(access),
            &mut root_handle,
        )
    };
    if res.is_err() {
        return apps;
    }
    let _owned_root = OwnedHKey(root_handle);

    let mut index = 0u32;
    let mut name_buf = [0u16; 256];
    loop {
        let mut name_len = name_buf.len() as u32;
        let enum_res = unsafe {
            RegEnumKeyExW(
                root_handle,
                index,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                PWSTR::null(),
                None,
                None,
            )
        };
        if enum_res == ERROR_NO_MORE_ITEMS || enum_res.is_err() {
            break;
        }
        index += 1;

        let mut app_key = HKEY::default();
        let open_res = unsafe {
            RegOpenKeyExW(
                root_handle,
                PCWSTR(name_buf.as_ptr()),
                0,
                windows::Win32::System::Registry::REG_SAM_FLAGS(access),
                &mut app_key,
            )
        };
        if open_res.is_err() {
            continue;
        }
        let _owned_app = OwnedHKey(app_key);

        let Some(display_name) = reg_query_string(app_key, "DisplayName") else {
            continue;
        };
        let publisher = reg_query_string(app_key, "Publisher");
        let install_loc = reg_query_string(app_key, "InstallLocation");
        let display_icon = reg_query_string(app_key, "DisplayIcon");
        let resolved_loc = infer_install_location(install_loc, display_icon.clone());

        let mut exes = if let Some(ref dir) = resolved_loc {
            scan_dir_for_exes(Path::new(dir), 2, 64)
        } else {
            Vec::new()
        };

        if exes.is_empty() {
            if let Some(icon) = display_icon {
                let exe_part = icon.split(',').next().unwrap_or("").trim().trim_matches('"');
                if exe_part.to_ascii_lowercase().ends_with(".exe") && Path::new(exe_part).is_file() {
                    exes.push(exe_part.to_string());
                }
            }
        }

        if exes.is_empty() && resolved_loc.is_none() {
            continue;
        }

        apps.push(InstalledApp {
            name: display_name,
            publisher,
            install_location: resolved_loc,
            exes,
        });
    }

    apps
}

/// Discovers installed Windows applications from HKLM, WOW6432Node, and HKCU Uninstall keys.
#[cfg(windows)]
pub fn discover_installed_apps() -> Vec<InstalledApp> {
    let mut raw = Vec::new();
    let uninstall_path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    let wow_path = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";

    raw.extend(read_uninstall_key(
        HKEY_LOCAL_MACHINE,
        uninstall_path,
        KEY_WOW64_64KEY.0,
    ));
    raw.extend(read_uninstall_key(
        HKEY_LOCAL_MACHINE,
        uninstall_path,
        KEY_WOW64_32KEY.0,
    ));
    raw.extend(read_uninstall_key(HKEY_LOCAL_MACHINE, wow_path, 0));
    raw.extend(read_uninstall_key(HKEY_CURRENT_USER, uninstall_path, 0));

    // Deduplicate by normalized (name, install_location)
    let mut seen = HashSet::new();
    let mut deduped = Vec::new();
    for app in raw {
        let key = (
            app.name.to_lowercase(),
            app.install_location
                .as_deref()
                .map(normalize_path)
                .unwrap_or_default(),
        );
        if seen.insert(key) {
            deduped.push(app);
        }
    }
    deduped
}

#[cfg(windows)]
fn query_process_image_path(pid: u32) -> Option<String> {
    if pid <= 4 {
        return None;
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let _owned = OwnedHandle(handle);

    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
    };
    if ok.is_err() || len == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

/// Enumerates currently running processes and their executable paths.
#[cfg(windows)]
pub fn enumerate_running_processes() -> Vec<RunningProcess> {
    let mut procs = Vec::new();
    let Ok(snapshot) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return procs;
    };
    let _owned = OwnedHandle(snapshot);

    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    if unsafe { Process32FirstW(snapshot, &mut entry) }.is_err() {
        return procs;
    }

    loop {
        let pid = entry.th32ProcessID;
        let parent_pid = entry.th32ParentProcessID;
        let name_end = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..name_end]);

        if let Some(exe_path) = query_process_image_path(pid) {
            procs.push(RunningProcess {
                pid,
                parent_pid,
                exe_path,
                name,
            });
        }

        if unsafe { Process32NextW(snapshot, &mut entry) }.is_err() {
            break;
        }
    }

    procs
}

/// Discovers installed `.app` bundles on macOS (`/Applications` and `~/Applications`).
#[cfg(not(windows))]
pub fn discover_installed_apps() -> Vec<InstalledApp> {
    let mut roots = vec![PathBuf::from("/Applications")];
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        roots.push(home.join("Applications"));
    }
    let mut apps = Vec::new();
    for root in roots {
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "app") && path.is_dir() {
                let name = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("App")
                    .to_string();
                let macos_dir = path.join("Contents").join("MacOS");
                let mut exes = Vec::new();
                if let Ok(bins) = fs::read_dir(&macos_dir) {
                    for bin in bins.flatten() {
                        let bp = bin.path();
                        if bp.is_file() {
                            exes.push(bp.to_string_lossy().to_string());
                        }
                    }
                }
                if !exes.is_empty() {
                    apps.push(InstalledApp {
                        name,
                        publisher: None,
                        install_location: Some(path.to_string_lossy().to_string()),
                        exes,
                    });
                }
            }
        }
    }
    apps
}

/// Enumerates currently running processes on macOS via `ps -axo pid=,ppid=,comm=`.
#[cfg(not(windows))]
pub fn enumerate_running_processes() -> Vec<RunningProcess> {
    let mut procs = Vec::new();
    let Ok(out) = std::process::Command::new("ps")
        .args(["-axo", "pid=,ppid=,comm="])
        .output()
    else {
        return procs;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(pid_s) = parts.next() else { continue };
        let rest1 = parts.next().unwrap_or("").trim_start();
        let mut parts2 = rest1.splitn(2, char::is_whitespace);
        let Some(ppid_s) = parts2.next() else { continue };
        let comm = parts2.next().unwrap_or("").trim();
        let Ok(pid) = pid_s.trim().parse::<u32>() else { continue };
        let parent_pid = ppid_s.trim().parse::<u32>().unwrap_or(0);
        if comm.is_empty() || !comm.starts_with('/') {
            continue;
        }
        let name = Path::new(comm)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(comm)
            .to_string();
        procs.push(RunningProcess {
            pid,
            parent_pid,
            exe_path: comm.to_string(),
            name,
        });
    }
    procs
}

fn exe_display_name(exe_path: &str) -> String {
    exe_path
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(exe_path)
        .to_string()
}

fn is_generic_folder_name(folder: &str) -> bool {
    let low = folder.to_lowercase();
    matches!(
        low.as_str(),
        "system32"
            | "syswow64"
            | "windows"
            | "bin"
            | "win64"
            | "win32"
            | "x64"
            | "x86"
            | "program files"
            | "program files (x86)"
            | "downloads"
            | "temp"
            | "desktop"
    )
}

/// Dynamically infers a human-friendly category from path, publisher, and process metadata.
pub fn infer_category(
    name: &str,
    publisher: Option<&str>,
    install_location: Option<&str>,
    exe_paths: &[&str],
    is_installed: bool,
) -> String {
    let name_low = name.to_lowercase();
    let pub_low = publisher.unwrap_or("").to_lowercase();
    let loc_low = install_location.unwrap_or("").to_lowercase();
    let paths_low: Vec<String> = exe_paths.iter().map(|p| normalize_path(p)).collect();

    let is_windows_path = |p: &str| {
        p.contains("\\windows\\system32")
            || p.contains("\\windows\\syswow64")
            || p.starts_with("c:\\windows\\")
            || p.contains("\\windowsapps\\")
    };

    if paths_low.iter().any(|p| is_windows_path(p))
        || is_windows_path(&loc_low)
        || name_low == "svchost"
        || name_low == "svchost.exe"
        || name_low == "system"
        || (pub_low.contains("microsoft") && name_low.contains("service"))
    {
        return "System & Services".to_string();
    }

    let comms_keywords = [
        "chrome",
        "firefox",
        "msedge",
        "edge",
        "brave",
        "opera",
        "vivaldi",
        "discord",
        "slack",
        "teams",
        "zoom",
        "telegram",
        "whatsapp",
        "signal",
        "thunderbird",
        "outlook",
    ];
    if comms_keywords.iter().any(|kw| {
        name_low.contains(kw) || paths_low.iter().any(|p| p.contains(kw))
    }) {
        return "Browsers & Comms".to_string();
    }

    let dev_keywords = [
        "vscode",
        "visual studio",
        "code.exe",
        "rust",
        "cargo",
        "rustc",
        "node",
        "python",
        "git",
        "docker",
        "jetbrains",
        "pycharm",
        "clion",
        "intellij",
        "postgres",
        "mysql",
        "postman",
        "insomnia",
        "powershell",
        "pwsh",
        "windowsterminal",
        "wsl",
    ];
    if dev_keywords.iter().any(|kw| {
        name_low.contains(kw)
            || pub_low.contains(kw)
            || paths_low.iter().any(|p| p.contains(kw))
    }) {
        return "Developer Tools".to_string();
    }

    if is_installed || install_location.is_some() {
        return "Installed Apps".to_string();
    }

    "Portable / Other".to_string()
}

/// Groups installed applications and running processes into `DiscoveredGroup`s.
pub fn group_apps_and_processes(
    installed: &[InstalledApp],
    running: &[RunningProcess],
) -> Vec<DiscoveredGroup> {
    struct MutableGroup {
        id: String,
        name: String,
        publisher: Option<String>,
        install_location: Option<String>,
        norm_location: Option<String>,
        is_installed: bool,
        exes: BTreeMap<String, DiscoveredExe>, // key = normalized exe_path
    }

    let mut groups: Vec<MutableGroup> = Vec::new();
    let mut loc_to_group: HashMap<String, usize> = HashMap::new();

    // 1. Seed groups from installed apps.
    for app in installed {
        let norm_loc = app.install_location.as_deref().map(normalize_path);
        let group_idx = if let Some(ref loc) = norm_loc {
            if let Some(&existing) = loc_to_group.get(loc) {
                existing
            } else {
                let idx = groups.len();
                let id_key = format!("loc:{loc}");
                groups.push(MutableGroup {
                    id: stable_id("grp", &id_key),
                    name: app.name.clone(),
                    publisher: app.publisher.clone(),
                    install_location: app.install_location.clone(),
                    norm_location: Some(loc.clone()),
                    is_installed: true,
                    exes: BTreeMap::new(),
                });
                loc_to_group.insert(loc.clone(), idx);
                idx
            }
        } else {
            let idx = groups.len();
            let id_key = format!("app:{}", app.name.to_lowercase());
            groups.push(MutableGroup {
                id: stable_id("grp", &id_key),
                name: app.name.clone(),
                publisher: app.publisher.clone(),
                install_location: None,
                norm_location: None,
                is_installed: true,
                exes: BTreeMap::new(),
            });
            idx
        };

        for exe_path in &app.exes {
            let norm_exe = normalize_path(exe_path);
            groups[group_idx]
                .exes
                .entry(norm_exe.clone())
                .or_insert_with(|| DiscoveredExe {
                    id: stable_id("exe", &norm_exe),
                    name: exe_display_name(exe_path),
                    exe_path: exe_path.clone(),
                    pids: Vec::new(),
                });
        }
    }

    // Helper: find best matching installed group by longest install_location prefix.
    let find_group_by_path = |norm_exe: &str, groups: &[MutableGroup]| -> Option<usize> {
        let mut best: Option<(usize, usize)> = None;
        for (idx, g) in groups.iter().enumerate() {
            if let Some(ref loc) = g.norm_location {
                if norm_exe.starts_with(loc)
                    && (norm_exe.len() == loc.len()
                        || norm_exe.as_bytes().get(loc.len()) == Some(&b'\\'))
                {
                    let len = loc.len();
                    if best.is_none_or(|(_, best_len)| len > best_len) {
                        best = Some((idx, len));
                    }
                }
            }
        }
        best.map(|(idx, _)| idx)
    };

    // Map PID -> group index for parent-process fallback grouping.
    let mut pid_to_group: HashMap<u32, usize> = HashMap::new();
    let mut unmatched_running: Vec<&RunningProcess> = Vec::new();

    for proc in running {
        let norm_exe = normalize_path(&proc.exe_path);
        // Check exact exe match first.
        let mut matched_idx = groups.iter().position(|g| g.exes.contains_key(&norm_exe));
        if matched_idx.is_none() {
            matched_idx = find_group_by_path(&norm_exe, &groups);
        }

        if let Some(idx) = matched_idx {
            let entry = groups[idx]
                .exes
                .entry(norm_exe.clone())
                .or_insert_with(|| DiscoveredExe {
                    id: stable_id("exe", &norm_exe),
                    name: exe_display_name(&proc.exe_path),
                    exe_path: proc.exe_path.clone(),
                    pids: Vec::new(),
                });
            if !entry.pids.contains(&proc.pid) {
                entry.pids.push(proc.pid);
            }
            pid_to_group.insert(proc.pid, idx);
        } else {
            unmatched_running.push(proc);
        }
    }

    // 2. Group remaining running processes by parent process or parent folder.
    let mut folder_groups: HashMap<String, usize> = HashMap::new();
    for proc in unmatched_running {
        let norm_exe = normalize_path(&proc.exe_path);
        let group_idx = if let Some(&parent_grp) = pid_to_group.get(&proc.parent_pid) {
            parent_grp
        } else {
            let parent_dir = Path::new(&proc.exe_path)
                .parent()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            let norm_parent = normalize_path(&parent_dir);
            let folder_name = Path::new(&parent_dir)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();

            let (group_key, group_name, install_loc) =
                if !norm_parent.is_empty() && !is_generic_folder_name(&folder_name) {
                    (
                        format!("dir:{norm_parent}"),
                        folder_name,
                        Some(parent_dir),
                    )
                } else {
                    let stem = Path::new(&proc.exe_path)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or(&proc.name)
                        .to_string();
                    (format!("exe:{norm_exe}"), stem, None)
                };

            if let Some(&idx) = folder_groups.get(&group_key) {
                idx
            } else {
                let idx = groups.len();
                groups.push(MutableGroup {
                    id: stable_id("grp", &group_key),
                    name: group_name,
                    publisher: None,
                    install_location: install_loc,
                    norm_location: None,
                    is_installed: false,
                    exes: BTreeMap::new(),
                });
                folder_groups.insert(group_key, idx);
                idx
            }
        };

        let entry = groups[group_idx]
            .exes
            .entry(norm_exe.clone())
            .or_insert_with(|| DiscoveredExe {
                id: stable_id("exe", &norm_exe),
                name: exe_display_name(&proc.exe_path),
                exe_path: proc.exe_path.clone(),
                pids: Vec::new(),
            });
        if !entry.pids.contains(&proc.pid) {
            entry.pids.push(proc.pid);
        }
        pid_to_group.insert(proc.pid, group_idx);
    }

    groups
        .into_iter()
        .filter(|g| !g.exes.is_empty())
        .map(|g| {
            let executables: Vec<DiscoveredExe> = g.exes.into_values().collect();
            let exe_refs: Vec<&str> = executables.iter().map(|e| e.exe_path.as_str()).collect();
            let category = infer_category(
                &g.name,
                g.publisher.as_deref(),
                g.install_location.as_deref(),
                &exe_refs,
                g.is_installed,
            );
            DiscoveredGroup {
                id: g.id,
                name: g.name,
                publisher: g.publisher,
                install_location: g.install_location,
                category,
                executables,
            }
        })
        .collect()
}

/// Runs full discovery (installed apps + running processes) and returns grouped software.
pub fn discover_software_groups() -> Vec<DiscoveredGroup> {
    let installed = discover_installed_apps();
    let running = enumerate_running_processes();
    group_apps_and_processes(&installed, &running)
}
