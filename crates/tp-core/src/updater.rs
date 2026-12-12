use std::fs::{self, File};
use std::io::Read;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::models::UpdateCheckResult;

pub const DEFAULT_UPDATE_URL: &str =
    "https://github.com/sarthak2206-bit/TrafficPolice/releases/latest/download/version.json";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(windows)]
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

#[cfg(windows)]
fn encode_ps_base64(script: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for u in script.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[derive(Debug, thiserror::Error)]
pub enum UpdaterError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Update error: {0}")]
    Message(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub version: String,
    pub url: String,
    #[serde(default)]
    pub mac_url: Option<String>,
}

pub fn parse_manifest(raw: &str) -> Result<UpdateManifest, UpdaterError> {
    Ok(serde_json::from_str(raw.trim())?)
}

fn parse_semver_tuple(v: &str) -> Option<(u64, u64, u64)> {
    let cleaned = v.trim().trim_start_matches(['v', 'V']);
    let core = cleaned.split('-').next().unwrap_or(cleaned);
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

pub fn is_newer_version(remote: &str, current: &str) -> bool {
    match (parse_semver_tuple(remote), parse_semver_tuple(current)) {
        (Some(r), Some(c)) => r > c,
        _ => remote.trim() != current.trim(),
    }
}

pub fn verify_pe_binary(path: &Path) -> Result<(), UpdaterError> {
    let meta = fs::metadata(path)?;
    if meta.len() < 64 {
        return Err(UpdaterError::Message(
            "Downloaded binary is too small to be a valid executable.".into(),
        ));
    }
    let mut file = File::open(path)?;
    #[cfg(windows)]
    {
        let mut magic = [0u8; 2];
        file.read_exact(&mut magic)?;
        if &magic != b"MZ" {
            return Err(UpdaterError::Message(
                "Downloaded file is not a valid Windows PE executable (missing MZ header).".into(),
            ));
        }
    }
    #[cfg(not(windows))]
    {
        let mut magic = [0u8; 4];
        file.read_exact(&mut magic)?;
        let valid_macho = matches!(
            magic,
            [0xCF, 0xFA, 0xED, 0xFE] | [0xFE, 0xED, 0xFA, 0xCF] | [0xCA, 0xFE, 0xBA, 0xBE]
        );
        if !valid_macho && &magic[..2] != b"MZ" {
            return Err(UpdaterError::Message(
                "Downloaded file is not a valid macOS Mach-O executable.".into(),
            ));
        }
    }
    Ok(())
}

/// Deletes any leftover `<exe_name>.old` next to `dir`.
pub fn cleanup_old_binary_in(dir: &Path, exe_name: &str) -> bool {
    let old_path = dir.join(format!("{exe_name}.old"));
    if old_path.exists() {
        fs::remove_file(&old_path).is_ok()
    } else {
        false
    }
}

/// Deletes any leftover `TrafficPolice.exe.old` (or `<current_exe>.old`) next to `current_exe()`.
pub fn cleanup_old_binary() {
    if let Ok(exe) = std::env::current_exe() {
        if let (Some(dir), Some(name)) = (exe.parent(), exe.file_name().and_then(|n| n.to_str())) {
            cleanup_old_binary_in(dir, name);
        }
    }
}

fn is_http_url(s: &str) -> bool {
    let low = s.trim().to_ascii_lowercase();
    low.starts_with("http://") || low.starts_with("https://")
}

fn curl_command() -> Command {
    #[cfg(windows)]
    {
        let mut c = Command::new("curl.exe");
        c.creation_flags(CREATE_NO_WINDOW);
        c
    }
    #[cfg(not(windows))]
    {
        Command::new("curl")
    }
}

fn fetch_url_text(url: &str) -> Result<String, UpdaterError> {
    let out = curl_command()
        .args(["-fsSL", "--max-time", "15", url])
        .output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(UpdaterError::Message(format!(
            "Failed to fetch {url}: {err}"
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn download_url_file(url: &str, dest: &Path) -> Result<(), UpdaterError> {
    let dest_str = dest.to_string_lossy().to_string();
    let out = curl_command()
        .args(["-fsSL", "--max-time", "60", "-o", &dest_str, url])
        .output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(UpdaterError::Message(format!(
            "Failed to download {url}: {err}"
        )));
    }
    Ok(())
}

fn head_url_ok(url: &str) -> Result<(), UpdaterError> {
    let out = curl_command()
        .args(["-fsSIL", "--max-time", "15", url])
        .output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(UpdaterError::Message(format!(
            "Remote binary unreachable at {url}: {err}"
        )));
    }
    Ok(())
}

fn resolve_manifest_target(manifest_source: &str, target_url: &str) -> String {
    if is_http_url(target_url) || Path::new(target_url).is_absolute() {
        return target_url.to_string();
    }
    if is_http_url(manifest_source) {
        if let Some((base, _)) = manifest_source.rsplit_once('/') {
            return format!("{base}/{target_url}");
        }
    } else if let Some(parent) = Path::new(manifest_source).parent() {
        return parent.join(target_url).to_string_lossy().to_string();
    }
    target_url.to_string()
}

/// Checks an HTTP/HTTPS URL or local/UNC path (either a `.json` manifest or `.exe` binary) for an update.
pub fn check_for_update(source: &str, current_version: &str) -> Result<UpdateCheckResult, UpdaterError> {
    let trimmed = source.trim();
    if trimmed.is_empty() {
        return Ok(UpdateCheckResult {
            current_version: current_version.to_string(),
            available: false,
            staged: false,
            remote_version: None,
            source: String::new(),
            message: "No update source configured.".to_string(),
        });
    }

    let is_json = trimmed.to_ascii_lowercase().ends_with(".json");

    if is_http_url(trimmed) {
        if is_json {
            let body = fetch_url_text(trimmed)?;
            let manifest = parse_manifest(&body)?;
            let available = is_newer_version(&manifest.version, current_version);
            let msg = if available {
                format!("Update v{} is available.", manifest.version)
            } else {
                format!("Up to date (v{current_version}).")
            };
            return Ok(UpdateCheckResult {
                current_version: current_version.to_string(),
                available,
                staged: false,
                remote_version: Some(manifest.version),
                source: trimmed.to_string(),
                message: msg,
            });
        } else {
            head_url_ok(trimmed)?;
            return Ok(UpdateCheckResult {
                current_version: current_version.to_string(),
                available: true,
                staged: false,
                remote_version: None,
                source: trimmed.to_string(),
                message: "Remote executable is reachable and ready to apply.".to_string(),
            });
        }
    }

    let path = Path::new(trimmed);
    if !path.is_file() {
        return Err(UpdaterError::Message(format!(
            "Update source not found: {trimmed}"
        )));
    }

    if is_json {
        let body = fs::read_to_string(path)?;
        let manifest = parse_manifest(&body)?;
        let available = is_newer_version(&manifest.version, current_version);
        let msg = if available {
            format!("Update v{} is available.", manifest.version)
        } else {
            format!("Up to date (v{current_version}).")
        };
        Ok(UpdateCheckResult {
            current_version: current_version.to_string(),
            available,
            staged: false,
            remote_version: Some(manifest.version),
            source: trimmed.to_string(),
            message: msg,
        })
    } else {
        verify_pe_binary(path)?;
        Ok(UpdateCheckResult {
            current_version: current_version.to_string(),
            available: true,
            staged: false,
            remote_version: None,
            source: trimmed.to_string(),
            message: "Local/UNC update binary verified and ready.".to_string(),
        })
    }
}

fn current_exe_paths() -> Result<(PathBuf, PathBuf, PathBuf), UpdaterError> {
    let current_exe = std::env::current_exe()?;
    let exe_dir = current_exe
        .parent()
        .ok_or_else(|| UpdaterError::Message("Cannot determine executable directory.".into()))?;
    let exe_name = current_exe
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| UpdaterError::Message("Cannot determine executable filename.".into()))?;
    let new_path = exe_dir.join(format!("{exe_name}.new"));
    let old_path = exe_dir.join(format!("{exe_name}.old"));
    Ok((current_exe, new_path, old_path))
}

/// Downloads/copies the update binary to `<exe>.new` and verifies its PE `MZ` header.
pub fn stage_update_binary(source: &str) -> Result<PathBuf, UpdaterError> {
    let trimmed = source.trim();
    if trimmed.is_empty() {
        return Err(UpdaterError::Message("No update source configured.".into()));
    }

    let binary_source = if trimmed.to_ascii_lowercase().ends_with(".json") {
        let raw = if is_http_url(trimmed) {
            fetch_url_text(trimmed)?
        } else {
            fs::read_to_string(trimmed)?
        };
        let manifest = parse_manifest(&raw)?;
        #[cfg(target_os = "macos")]
        let chosen_url = manifest.mac_url.as_deref().unwrap_or(&manifest.url);
        #[cfg(not(target_os = "macos"))]
        let chosen_url = &manifest.url;
        resolve_manifest_target(trimmed, chosen_url)
    } else {
        trimmed.to_string()
    };

    let (_current_exe, new_path, _old_path) = current_exe_paths()?;

    if is_http_url(&binary_source) {
        download_url_file(&binary_source, &new_path)?;
    } else {
        let src_path = Path::new(&binary_source);
        if !src_path.is_file() {
            return Err(UpdaterError::Message(format!(
                "Update binary not found: {binary_source}"
            )));
        }
        fs::copy(src_path, &new_path)?;
    }

    if let Err(e) = verify_pe_binary(&new_path) {
        let _ = fs::remove_file(&new_path);
        return Err(e);
    }

    Ok(new_path)
}

/// Checks for an update and, if a newer version is available, downloads and stages `TrafficPolice.exe.new`.
pub fn check_and_stage_update(
    source: &str,
    current_version: &str,
) -> Result<UpdateCheckResult, UpdaterError> {
    let mut res = check_for_update(source, current_version)?;
    if !res.available {
        return Ok(res);
    }
    stage_update_binary(source)?;
    res.staged = true;
    res.message = "Your app has been updated".to_string();
    Ok(res)
}

/// Spawns a detached helper to swap `TrafficPolice.exe` -> `.old`, `.new` -> `.exe`, and relaunch.
pub fn restart_with_staged_update() -> Result<String, UpdaterError> {
    restart_with_staged_update_with_args(false)
}

/// Spawns a detached helper to swap `TrafficPolice.exe` -> `.old`, `.new` -> `.exe`, and relaunch,
/// optionally passing `--minimized` when started from Windows boot tray mode.
#[cfg(windows)]
pub fn restart_with_staged_update_with_args(start_minimized: bool) -> Result<String, UpdaterError> {
    let (current_exe, new_path, old_path) = current_exe_paths()?;
    if !new_path.is_file() {
        return Err(UpdaterError::Message(
            "No staged update binary found.".into(),
        ));
    }
    verify_pe_binary(&new_path)?;

    let cur_s = current_exe.to_string_lossy().replace('\'', "''");
    let new_s = new_path.to_string_lossy().replace('\'', "''");
    let old_s = old_path.to_string_lossy().replace('\'', "''");
    let dir_s = current_exe
        .parent()
        .map(|p| p.to_string_lossy().replace('\'', "''"))
        .unwrap_or_default();
    let pid = std::process::id();
    let launch_cmd = if start_minimized {
        "Start-Process -FilePath $cur -ArgumentList '--minimized' -WorkingDirectory $dir"
    } else {
        "Start-Process -FilePath $cur -WorkingDirectory $dir"
    };

    let ps_script = format!(
        r#"$log = Join-Path $env:TEMP 'TrafficPolice-updater.log'
function Log($m) {{ Add-Content -Path $log -Value ("$(Get-Date -Format o) " + $m) -ErrorAction SilentlyContinue }}
$cur = '{cur_s}'
$new = '{new_s}'
$old = '{old_s}'
$dir = '{dir_s}'
$waitPid = {pid}
Log "Updater started: pid=$waitPid cur=$cur new=$new minimized={start_minimized}"
for ($i = 0; $i -lt 100; $i++) {{
    if (-not (Get-Process -Id $waitPid -ErrorAction SilentlyContinue)) {{ break }}
    Start-Sleep -Milliseconds 150
}}
$swapped = $false
for ($r = 0; $r -lt 15; $r++) {{
    try {{
        if (Test-Path -LiteralPath $old) {{ Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue }}
        if (Test-Path -LiteralPath $cur) {{ Move-Item -LiteralPath $cur -Destination $old -Force -ErrorAction Stop }}
        Move-Item -LiteralPath $new -Destination $cur -Force -ErrorAction Stop
        $swapped = $true
        Log "Swap succeeded on attempt $($r + 1)"
        break
    }} catch {{
        Log "Swap attempt $($r + 1) failed: $($_.Exception.Message)"
        Start-Sleep -Milliseconds 200
    }}
}}
if ($swapped) {{
    try {{
        {launch_cmd}
        Log "Relaunched $cur"
    }} catch {{
        Log "Relaunch failed: $($_.Exception.Message)"
    }}
}} else {{
    Log "Swap aborted after 15 attempts"
}}"#
    );

    let encoded = encode_ps_base64(&ps_script);
    Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            &encoded,
        ])
        .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
        .spawn()?;

    Ok(format!("Update staged at {}; restarting...", new_path.display()))
}

#[cfg(not(windows))]
pub fn restart_with_staged_update_with_args(start_minimized: bool) -> Result<String, UpdaterError> {
    let (current_exe, new_path, old_path) = current_exe_paths()?;
    if !new_path.is_file() {
        return Err(UpdaterError::Message("No staged update binary found.".into()));
    }
    let min_arg = if start_minimized { " --minimized" } else { "" };
    let script = format!(
        "sleep 1; chmod +x '{new}'; mv -f '{cur}' '{old}' 2>/dev/null || true; mv -f '{new}' '{cur}' && nohup '{cur}'{min} >/dev/null 2>&1 &",
        new = new_path.display(),
        cur = current_exe.display(),
        old = old_path.display(),
        min = min_arg,
    );
    Command::new("sh").args(["-c", &script]).spawn()?;
    Ok(format!("Update staged at {}; restarting...", new_path.display()))
}

/// Downloads/copies the update binary to `<exe>.new`, verifies its PE `MZ` header,
/// and spawns a detached helper to swap `TrafficPolice.exe` -> `.old`, `.new` -> `.exe`, and relaunch.
pub fn apply_self_update(source: &str) -> Result<String, UpdaterError> {
    stage_update_binary(source)?;
    restart_with_staged_update()
}
