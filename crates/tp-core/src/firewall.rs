#[cfg(windows)]
mod platform {
    use std::fs;
    use std::mem::size_of;
    use std::path::{Path, PathBuf};

    use serde::{Deserialize, Serialize};
    use windows::core::{BSTR, HRESULT};
    use windows::Win32::Foundation::{CloseHandle, HANDLE, RPC_E_CHANGED_MODE, VARIANT_TRUE};
    use windows::Win32::NetworkManagement::WindowsFirewall::{
        INetFwPolicy2, INetFwRule, NetFwPolicy2, NetFwRule, NET_FW_ACTION, NET_FW_ACTION_ALLOW,
        NET_FW_ACTION_BLOCK, NET_FW_IP_PROTOCOL_ANY, NET_FW_PROFILE2_ALL,
        NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC,
        NET_FW_PROFILE_TYPE2, NET_FW_RULE_DIR_IN, NET_FW_RULE_DIR_OUT,
    };
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use crate::discovery::{normalize_path, stable_id};
    use crate::models::{Direction, RuleAction};

    const RULE_PREFIX: &str = "TrafficPolice_";
    const LOCKDOWN_IN_RULE: &str = "TrafficPolice_MasterLockdown_In";
    const LOCKDOWN_OUT_RULE: &str = "TrafficPolice_MasterLockdown_Out";

    #[derive(Debug, thiserror::Error)]
    pub enum FirewallError {
        #[error("Windows COM/Firewall error: {0}")]
        Com(#[from] windows::core::Error),
        #[error("I/O error: {0}")]
        Io(#[from] std::io::Error),
        #[error("Serialization error: {0}")]
        Json(#[from] serde_json::Error),
    }

struct ComGuard {
    should_uninit: bool,
}

impl ComGuard {
    fn init() -> Result<Self, FirewallError> {
        let hr: HRESULT = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        if hr == RPC_E_CHANGED_MODE {
            Ok(Self {
                should_uninit: false,
            })
        } else {
            hr.ok()?;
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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProfileActionBackup {
    profile: i32,
    inbound_action: i32,
    outbound_action: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PolicyBackup {
    profiles: Vec<ProfileActionBackup>,
}

/// Checks if the current process is running with elevated Administrator privileges.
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

fn rule_name_for_exe(exe_path: &str, direction: Direction) -> String {
    let norm = normalize_path(exe_path);
    let hash = stable_id("", &norm);
    let dir_tag = match direction {
        Direction::Inbound => "In",
        Direction::Outbound => "Out",
    };
    format!("{RULE_PREFIX}{dir_tag}{hash}")
}

fn open_policy() -> Result<(ComGuard, INetFwPolicy2), FirewallError> {
    let guard = ComGuard::init()?;
    let policy: INetFwPolicy2 = unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_ALL)? };
    Ok((guard, policy))
}

fn remove_rule_by_name(policy: &INetFwPolicy2, name: &str) -> Result<(), FirewallError> {
    let rules = unsafe { policy.Rules()? };
    let bname = BSTR::from(name);
    // Ignore error if rule does not exist.
    let _ = unsafe { rules.Remove(&bname) };
    Ok(())
}

fn upsert_rule(
    policy: &INetFwPolicy2,
    name: &str,
    exe_path: Option<&str>,
    direction: Direction,
    action: NET_FW_ACTION,
) -> Result<(), FirewallError> {
    remove_rule_by_name(policy, name)?;

    let rules = unsafe { policy.Rules()? };
    let rule: INetFwRule = unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_ALL)? };

    unsafe {
        rule.SetName(&BSTR::from(name))?;
        rule.SetDescription(&BSTR::from("Managed by TrafficPolice"))?;
        rule.SetGrouping(&BSTR::from("TrafficPolice"))?;
        if let Some(app) = exe_path {
            rule.SetApplicationName(&BSTR::from(app))?;
        }
        rule.SetDirection(match direction {
            Direction::Inbound => NET_FW_RULE_DIR_IN,
            Direction::Outbound => NET_FW_RULE_DIR_OUT,
        })?;
        rule.SetAction(action)?;
        rule.SetProtocol(NET_FW_IP_PROTOCOL_ANY.0)?;
        rule.SetProfiles(NET_FW_PROFILE2_ALL.0)?;
        rule.SetEnabled(VARIANT_TRUE)?;
        rules.Add(&rule)?;
    }

    Ok(())
}

/// Applies (or removes) a Windows Firewall rule for a specific executable and direction.
/// `Ask` defaults to blocking in Windows Firewall until the user explicitly approves `Allow`.
pub fn apply_exe_rule(
    exe_path: &str,
    direction: Direction,
    action: RuleAction,
) -> Result<(), FirewallError> {
    let (_guard, policy) = open_policy()?;
    let name = rule_name_for_exe(exe_path, direction);
    let fw_action = match action {
        RuleAction::Allow => NET_FW_ACTION_ALLOW,
        RuleAction::Block | RuleAction::Ask => NET_FW_ACTION_BLOCK,
    };
    upsert_rule(&policy, &name, Some(exe_path), direction, fw_action)
}

/// Removes any TrafficPolice Windows Firewall rule for the given executable and direction.
pub fn remove_exe_rule(exe_path: &str, direction: Direction) -> Result<(), FirewallError> {
    let (_guard, policy) = open_policy()?;
    let name = rule_name_for_exe(exe_path, direction);
    remove_rule_by_name(&policy, &name)
}

fn backup_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join("backup_policy.json")
}

/// Enables or disables Master Lockdown, blocking all incoming and outgoing traffic
/// and saving/restoring prior Windows Firewall profile defaults via `backup_policy.json`.
pub fn set_master_lockdown(enabled: bool, data_dir: &Path) -> Result<(), FirewallError> {
    let (_guard, policy) = open_policy()?;
    let profiles = [
        NET_FW_PROFILE2_DOMAIN,
        NET_FW_PROFILE2_PRIVATE,
        NET_FW_PROFILE2_PUBLIC,
    ];
    let backup_path = backup_file_path(data_dir);

    if enabled {
        // Save prior defaults only if a backup doesn't already exist.
        if !backup_path.exists() {
            let mut saved = Vec::with_capacity(profiles.len());
            for prof in profiles {
                let in_act = unsafe { policy.get_DefaultInboundAction(prof)? };
                let out_act = unsafe { policy.get_DefaultOutboundAction(prof)? };
                saved.push(ProfileActionBackup {
                    profile: prof.0,
                    inbound_action: in_act.0,
                    outbound_action: out_act.0,
                });
            }
            fs::create_dir_all(data_dir)?;
            let json = serde_json::to_string_pretty(&PolicyBackup { profiles: saved })?;
            fs::write(&backup_path, json)?;
        }

        for prof in profiles {
            unsafe {
                policy.put_DefaultInboundAction(prof, NET_FW_ACTION_BLOCK)?;
                policy.put_DefaultOutboundAction(prof, NET_FW_ACTION_BLOCK)?;
            }
        }
        upsert_rule(
            &policy,
            LOCKDOWN_IN_RULE,
            None,
            Direction::Inbound,
            NET_FW_ACTION_BLOCK,
        )?;
        upsert_rule(
            &policy,
            LOCKDOWN_OUT_RULE,
            None,
            Direction::Outbound,
            NET_FW_ACTION_BLOCK,
        )?;
    } else {
        remove_rule_by_name(&policy, LOCKDOWN_IN_RULE)?;
        remove_rule_by_name(&policy, LOCKDOWN_OUT_RULE)?;

        if backup_path.exists() {
            let content = fs::read_to_string(&backup_path)?;
            let backup: PolicyBackup = serde_json::from_str(&content)?;
            for item in backup.profiles {
                let prof = NET_FW_PROFILE_TYPE2(item.profile);
                unsafe {
                    policy.put_DefaultInboundAction(prof, NET_FW_ACTION(item.inbound_action))?;
                    policy.put_DefaultOutboundAction(prof, NET_FW_ACTION(item.outbound_action))?;
                }
            }
            let _ = fs::remove_file(&backup_path);
        }
    }

    Ok(())
}
}

#[cfg(not(windows))]
mod platform {
    use std::io::Write;
    use std::path::Path;
    use std::process::{Command, Stdio};

    use crate::models::{Direction, RuleAction};

    #[derive(Debug, thiserror::Error)]
    pub enum FirewallError {
        #[error("macOS firewall error: {0}")]
        Message(String),
        #[error("I/O error: {0}")]
        Io(#[from] std::io::Error),
    }

    pub fn is_elevated() -> bool {
        Command::new("id")
            .arg("-u")
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
    }

    pub fn apply_exe_rule(
        exe_path: &str,
        _direction: Direction,
        action: RuleAction,
    ) -> Result<(), FirewallError> {
        if exe_path.is_empty() || exe_path.starts_with("system://") {
            return Ok(());
        }
        let flag = match action {
            RuleAction::Allow => "--unblockapp",
            RuleAction::Block | RuleAction::Ask => "--blockapp",
        };
        let out = Command::new("/usr/libexec/ApplicationFirewall/socketfilterfw")
            .args([flag, exe_path])
            .output()?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(FirewallError::Message(format!("socketfilterfw failed: {err}")));
        }
        Ok(())
    }

    pub fn remove_exe_rule(exe_path: &str, _direction: Direction) -> Result<(), FirewallError> {
        apply_exe_rule(exe_path, Direction::Inbound, RuleAction::Allow)
    }

    pub fn set_master_lockdown(enabled: bool, _data_dir: &Path) -> Result<(), FirewallError> {
        if enabled {
            let _ = Command::new("pfctl").arg("-e").output();
            let mut child = Command::new("pfctl")
                .args(["-a", "com.trafficpolice", "-f", "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(b"block drop quick all\n");
            }
            let out = child.wait_with_output()?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(FirewallError::Message(format!("pfctl lockdown failed: {err}")));
            }
        } else {
            let _ = Command::new("pfctl")
                .args(["-a", "com.trafficpolice", "-F", "all"])
                .output();
        }
        Ok(())
    }
}

pub use platform::{
    apply_exe_rule, is_elevated, remove_exe_rule, set_master_lockdown, FirewallError,
};
