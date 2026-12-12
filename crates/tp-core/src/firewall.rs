#[cfg(windows)]
mod platform {
    use std::fs;
    use std::mem::size_of;
    use std::path::{Path, PathBuf};

    use serde::{Deserialize, Serialize};
    use windows::core::{BSTR, GUID, HRESULT, PCWSTR};
    use windows::Win32::Foundation::{CloseHandle, HANDLE, RPC_E_CHANGED_MODE, VARIANT_TRUE};
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteByKey0,
        FwpmFreeMemory0, FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0,
        FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_DIRECTION, FWPM_CONDITION_IP_LOCAL_PORT,
        FWPM_CONDITION_IP_PROTOCOL, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
        FWPM_FILTER_FLAG_PERSISTENT, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_LAYER_DATAGRAM_DATA_V4,
        FWPM_LAYER_DATAGRAM_DATA_V6, FWPM_SUBLAYER0, FWPM_SUBLAYER_FLAG_PERSISTENT,
        FWP_ACTION_BLOCK, FWP_BYTE_BLOB, FWP_CONDITION_VALUE0, FWP_DIRECTION_INBOUND,
        FWP_DIRECTION_OUTBOUND, FWP_EMPTY, FWP_MATCH_EQUAL, FWP_UINT16, FWP_UINT32, FWP_UINT8,
        FWP_VALUE0,
    };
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

/// Applies (or removes) a Windows Firewall + WFP filter for a specific executable and direction.
/// `Ask` defaults to blocking until the user explicitly approves `Allow`.
pub fn apply_exe_rule(
    exe_path: &str,
    direction: Direction,
    action: RuleAction,
) -> Result<(), FirewallError> {
    apply_exe_rule_with_ports(exe_path, direction, action, &[])
}

/// Applies (or removes) Windows Firewall + WFP ALE + WFP UDP-port Datagram filters.
pub fn apply_exe_rule_with_ports(
    exe_path: &str,
    direction: Direction,
    action: RuleAction,
    udp_ports: &[u16],
) -> Result<(), FirewallError> {
    let (_guard, policy) = open_policy()?;
    let name = rule_name_for_exe(exe_path, direction);
    let fw_action = match action {
        RuleAction::Allow => NET_FW_ACTION_ALLOW,
        RuleAction::Block | RuleAction::Ask => NET_FW_ACTION_BLOCK,
    };
    upsert_rule(&policy, &name, Some(exe_path), direction, fw_action)?;

    match action {
        RuleAction::Block | RuleAction::Ask => wfp_sync_exe_block(exe_path, direction, true, udp_ports),
        RuleAction::Allow => wfp_sync_exe_block(exe_path, direction, false, &[]),
    }
    Ok(())
}

/// Removes any TrafficPolice Windows Firewall + WFP rule for the given executable and direction.
pub fn remove_exe_rule(exe_path: &str, direction: Direction) -> Result<(), FirewallError> {
    let (_guard, policy) = open_policy()?;
    let name = rule_name_for_exe(exe_path, direction);
    remove_rule_by_name(&policy, &name)?;
    wfp_sync_exe_block(exe_path, direction, false, &[]);
    Ok(())
}

const TP_SUBLAYER_GUID: GUID = GUID::from_u128(0x7a9c4b10_52f3_4e81_9c2a_8f1d4e6b2001);

fn wfp_filter_guid(exe_path: &str, direction: Direction, slot: u8) -> GUID {
    let norm = normalize_path(exe_path);
    let dir_tag = match direction {
        Direction::Inbound => "in",
        Direction::Outbound => "out",
    };
    let mut h1: u64 = 0xcbf29ce484222325;
    let mut h2: u64 = 0x100000001b3;
    for b in format!("{norm}|{dir_tag}|{slot}").as_bytes() {
        h1 ^= *b as u64;
        h1 = h1.wrapping_mul(0x100000001b3);
        h2 = h2.wrapping_add(*b as u64).wrapping_mul(0x9e3779b97f4a7c15);
    }
    GUID::from_u128(((h1 as u128) << 64) | (h2 as u128))
}

fn wfp_sync_exe_block(exe_path: &str, direction: Direction, block: bool, udp_ports: &[u16]) {
    if exe_path.is_empty() || exe_path.starts_with("system://") {
        return;
    }
    unsafe {
        let mut engine = HANDLE::default();
        if FwpmEngineOpen0(None, u32::MAX, None, None, &mut engine) != 0 || engine.is_invalid() {
            return;
        }

        // Delete any prior ALE + UDP port filters for this (exe, direction) first.
        for slot in 0u8..36 {
            let key = wfp_filter_guid(exe_path, direction, slot);
            let _ = FwpmFilterDeleteByKey0(engine, &key);
        }

        if block {
            let mut sublayer_name: Vec<u16> = "TrafficPolice Sublayer\0".encode_utf16().collect();
            let mut sublayer = FWPM_SUBLAYER0::default();
            sublayer.subLayerKey = TP_SUBLAYER_GUID;
            sublayer.displayData.name = windows::core::PWSTR(sublayer_name.as_mut_ptr());
            sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
            sublayer.weight = 0xFFFF;
            let _ = FwpmSubLayerAdd0(engine, &sublayer, None);

            let wpath: Vec<u16> = exe_path.encode_utf16().chain(std::iter::once(0)).collect();
            let mut app_id: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
            if FwpmGetAppIdFromFileName0(PCWSTR(wpath.as_ptr()), &mut app_id) == 0
                && !app_id.is_null()
            {
                let mut filter_name: Vec<u16> = "TrafficPolice Block\0".encode_utf16().collect();
                let layers_ale = match direction {
                    Direction::Outbound => [
                        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    ],
                    Direction::Inbound => [
                        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                    ],
                };
                for (idx, layer_key) in layers_ale.into_iter().enumerate() {
                    let mut cond = FWPM_FILTER_CONDITION0::default();
                    cond.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                    cond.matchType = FWP_MATCH_EQUAL;
                    cond.conditionValue = FWP_CONDITION_VALUE0 {
                        r#type: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_BYTE_BLOB_TYPE,
                        Anonymous: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                            byteBlob: app_id,
                        },
                    };
                    let mut filter = FWPM_FILTER0::default();
                    filter.filterKey = wfp_filter_guid(exe_path, direction, idx as u8);
                    filter.displayData.name = windows::core::PWSTR(filter_name.as_mut_ptr());
                    filter.layerKey = layer_key;
                    filter.subLayerKey = TP_SUBLAYER_GUID;
                    filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
                    filter.weight = FWP_VALUE0 {
                        r#type: FWP_EMPTY,
                        ..Default::default()
                    };
                    filter.numFilterConditions = 1;
                    filter.filterCondition = &mut cond;
                    filter.action.r#type = FWP_ACTION_BLOCK;
                    let _ = FwpmFilterAdd0(engine, &filter, None, None);
                }

                FwpmFreeMemory0(&mut (app_id as *mut std::ffi::c_void));
            }

            // Drop packets on already-open UDP sockets (e.g. BitTorrent uTP) at Datagram layer
            // using IP_PROTOCOL == 17 (UDP) + IP_LOCAL_PORT + DIRECTION.
            let dir_val = match direction {
                Direction::Outbound => FWP_DIRECTION_OUTBOUND.0 as u32,
                Direction::Inbound => FWP_DIRECTION_INBOUND.0 as u32,
            };
            let mut filter_name: Vec<u16> = "TrafficPolice UDP Drop\0".encode_utf16().collect();
            let mut slot = 4u8;
            for &port in udp_ports.iter().take(16) {
                for layer_key in [FWPM_LAYER_DATAGRAM_DATA_V4, FWPM_LAYER_DATAGRAM_DATA_V6] {
                    if slot >= 36 {
                        break;
                    }
                    let mut conds = [
                        FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_UINT8,
                                Anonymous: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                                    uint8: 17, // IPPROTO_UDP
                                },
                            },
                        },
                        FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_IP_LOCAL_PORT,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_UINT16,
                                Anonymous: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                                    uint16: port,
                                },
                            },
                        },
                        FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_DIRECTION,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_UINT32,
                                Anonymous: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                                    uint32: dir_val,
                                },
                            },
                        },
                    ];
                    let mut filter = FWPM_FILTER0::default();
                    filter.filterKey = wfp_filter_guid(exe_path, direction, slot);
                    filter.displayData.name = windows::core::PWSTR(filter_name.as_mut_ptr());
                    filter.layerKey = layer_key;
                    filter.subLayerKey = TP_SUBLAYER_GUID;
                    filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
                    filter.weight = FWP_VALUE0 {
                        r#type: FWP_EMPTY,
                        ..Default::default()
                    };
                    filter.numFilterConditions = conds.len() as u32;
                    filter.filterCondition = conds.as_mut_ptr();
                    filter.action.r#type = FWP_ACTION_BLOCK;
                    let _ = FwpmFilterAdd0(engine, &filter, None, None);
                    slot += 1;
                }
            }
        }

        let _ = FwpmEngineClose0(engine);
    }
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

    pub fn apply_exe_rule_with_ports(
        exe_path: &str,
        direction: Direction,
        action: RuleAction,
        _udp_ports: &[u16],
    ) -> Result<(), FirewallError> {
        apply_exe_rule(exe_path, direction, action)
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
    apply_exe_rule, apply_exe_rule_with_ports, is_elevated, remove_exe_rule, set_master_lockdown,
    FirewallError,
};
