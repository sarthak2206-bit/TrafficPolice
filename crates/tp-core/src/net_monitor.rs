use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD,
    REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
};

use crate::discovery::{normalize_path, stable_id};
use crate::models::{AskPrompt, ConnectionInfo, Direction, ProxyInfo, RuleAction};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

fn net_port_to_host(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

fn read_tcp_v4(pid_to_exe: &HashMap<u32, String>, out: &mut Vec<ConnectionInfo>) {
    let mut size: u32 = 0;
    let first = unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if first != ERROR_INSUFFICIENT_BUFFER.0 || size == 0 {
        return;
    }

    let mut buf = vec![0u8; size as usize];
    let res = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if res != NO_ERROR.0 {
        return;
    }

    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
    let rows = unsafe {
        std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize)
    };
    for row in rows {
        let local_addr = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string();
        let remote_addr = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()).to_string();
        let exe_path = pid_to_exe
            .get(&row.dwOwningPid)
            .cloned()
            .unwrap_or_default();
        out.push(ConnectionInfo {
            protocol: "TCP".to_string(),
            local_addr,
            local_port: net_port_to_host(row.dwLocalPort),
            remote_addr,
            remote_port: net_port_to_host(row.dwRemotePort),
            state: tcp_state_name(row.dwState).to_string(),
            pid: row.dwOwningPid,
            exe_path,
        });
    }
    let _ = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
}

fn read_tcp_v6(pid_to_exe: &HashMap<u32, String>, out: &mut Vec<ConnectionInfo>) {
    let mut size: u32 = 0;
    let first = unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET6.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if first != ERROR_INSUFFICIENT_BUFFER.0 || size == 0 {
        return;
    }

    let mut buf = vec![0u8; size as usize];
    let res = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut size,
            false,
            AF_INET6.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if res != NO_ERROR.0 {
        return;
    }

    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID) };
    let rows = unsafe {
        std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize)
    };
    for row in rows {
        let local_addr = Ipv6Addr::from(row.ucLocalAddr).to_string();
        let remote_addr = Ipv6Addr::from(row.ucRemoteAddr).to_string();
        let exe_path = pid_to_exe
            .get(&row.dwOwningPid)
            .cloned()
            .unwrap_or_default();
        out.push(ConnectionInfo {
            protocol: "TCPv6".to_string(),
            local_addr,
            local_port: net_port_to_host(row.dwLocalPort),
            remote_addr,
            remote_port: net_port_to_host(row.dwRemotePort),
            state: tcp_state_name(row.dwState).to_string(),
            pid: row.dwOwningPid,
            exe_path,
        });
    }
    let _ = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
}

fn read_udp_v4(pid_to_exe: &HashMap<u32, String>, out: &mut Vec<ConnectionInfo>) {
    let mut size: u32 = 0;
    let first = unsafe {
        GetExtendedUdpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if first != ERROR_INSUFFICIENT_BUFFER.0 || size == 0 {
        return;
    }

    let mut buf = vec![0u8; size as usize];
    let res = unsafe {
        GetExtendedUdpTable(
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut size,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if res != NO_ERROR.0 {
        return;
    }

    let table = unsafe { &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID) };
    let rows = unsafe {
        std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize)
    };
    for row in rows {
        let local_addr = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string();
        let exe_path = pid_to_exe
            .get(&row.dwOwningPid)
            .cloned()
            .unwrap_or_default();
        out.push(ConnectionInfo {
            protocol: "UDP".to_string(),
            local_addr,
            local_port: net_port_to_host(row.dwLocalPort),
            remote_addr: "*".to_string(),
            remote_port: 0,
            state: "BOUND".to_string(),
            pid: row.dwOwningPid,
            exe_path,
        });
    }
    let _ = std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
}

fn read_udp_v6(pid_to_exe: &HashMap<u32, String>, out: &mut Vec<ConnectionInfo>) {
    let mut size: u32 = 0;
    let first = unsafe {
        GetExtendedUdpTable(
            None,
            &mut size,
            false,
            AF_INET6.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if first != ERROR_INSUFFICIENT_BUFFER.0 || size == 0 {
        return;
    }

    let mut buf = vec![0u8; size as usize];
    let res = unsafe {
        GetExtendedUdpTable(
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut size,
            false,
            AF_INET6.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if res != NO_ERROR.0 {
        return;
    }

    let table = unsafe { &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID) };
    let rows = unsafe {
        std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize)
    };
    for row in rows {
        let local_addr = Ipv6Addr::from(row.ucLocalAddr).to_string();
        let exe_path = pid_to_exe
            .get(&row.dwOwningPid)
            .cloned()
            .unwrap_or_default();
        out.push(ConnectionInfo {
            protocol: "UDPv6".to_string(),
            local_addr,
            local_port: net_port_to_host(row.dwLocalPort),
            remote_addr: "*".to_string(),
            remote_port: 0,
            state: "BOUND".to_string(),
            pid: row.dwOwningPid,
            exe_path,
        });
    }
    let _ = std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
}

/// Reads all active IPv4/IPv6 TCP and UDP connections mapped to PIDs and executable paths.
pub fn get_active_connections(pid_to_exe: &HashMap<u32, String>) -> Vec<ConnectionInfo> {
    let mut conns = Vec::new();
    read_tcp_v4(pid_to_exe, &mut conns);
    read_tcp_v6(pid_to_exe, &mut conns);
    read_udp_v4(pid_to_exe, &mut conns);
    read_udp_v6(pid_to_exe, &mut conns);
    conns
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn query_reg_dword(hkey: HKEY, name: &str) -> Option<u32> {
    let wname = to_wide(name);
    let mut val_type = REG_VALUE_TYPE(0);
    let mut val: u32 = 0;
    let mut len: u32 = std::mem::size_of::<u32>() as u32;
    let res = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wname.as_ptr()),
            None,
            Some(&mut val_type),
            Some(&mut val as *mut u32 as *mut u8),
            Some(&mut len),
        )
    };
    if res.is_ok() && val_type == REG_DWORD {
        Some(val)
    } else {
        None
    }
}

fn query_reg_string(hkey: HKEY, name: &str) -> Option<String> {
    let wname = to_wide(name);
    let mut val_type = REG_VALUE_TYPE(0);
    let mut byte_len: u32 = 0;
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
    if res.is_err() || byte_len == 0 || (val_type != REG_SZ && val_type != REG_EXPAND_SZ) {
        return None;
    }
    let mut buf = vec![0u16; (byte_len as usize / 2) + 1];
    let mut actual = (buf.len() * 2) as u32;
    let res = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wname.as_ptr()),
            None,
            Some(&mut val_type),
            Some(buf.as_mut_ptr() as *mut u8),
            Some(&mut actual),
        )
    };
    if res.is_err() {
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

/// Detects Windows system proxy, environment proxy variables, and WinHTTP proxy settings.
pub fn detect_proxies() -> ProxyInfo {
    let mut info = ProxyInfo::default();

    let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let mut hkey = HKEY::default();
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(subkey.as_ptr()), 0, KEY_READ, &mut hkey) }
        .is_ok()
    {
        info.system_proxy_enabled = query_reg_dword(hkey, "ProxyEnable").unwrap_or(0) != 0;
        info.system_proxy_server = query_reg_string(hkey, "ProxyServer");
        info.proxy_bypass = query_reg_string(hkey, "ProxyOverride");
        unsafe {
            let _ = RegCloseKey(hkey);
        }
    }

    for var in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    ] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                info.env_proxies.push(format!("{var}={trimmed}"));
            }
        }
    }

    if let Ok(out) = Command::new("netsh")
        .args(["winhttp", "show", "proxy"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        if out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                let trimmed = line.trim();
                if let Some((_, rhs)) = trimmed.split_once("Proxy Server(s)") {
                    let val = rhs.trim_start_matches(':').trim();
                    if !val.is_empty() && !val.eq_ignore_ascii_case("none") {
                        info.winhttp_proxy = Some(val.to_string());
                    }
                }
            }
        }
    }

    info
}

/// Tracks seen connections for executables in `Ask` mode and emits `AskPrompt`s for new attempts.
#[derive(Debug, Default)]
pub struct AskTracker {
    seen_keys: HashSet<String>,
}

impl AskTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluates active connections against effective rules and returns newly observed `AskPrompt`s.
    pub fn collect_new_prompts<'a, F>(
        &mut self,
        connections: &[ConnectionInfo],
        lookup_exe: F,
    ) -> Vec<AskPrompt>
    where
        F: Fn(&str) -> Option<(String, String, RuleAction, RuleAction)>, // returns (exe_name, group_name, eff_in, eff_out)
    {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let mut prompts = Vec::new();
        for conn in connections {
            if conn.exe_path.is_empty() {
                continue;
            }
            let Some((exe_name, group_name, eff_in, eff_out)) = lookup_exe(&conn.exe_path) else {
                continue;
            };

            let is_listening = conn.state == "LISTEN" || conn.state == "BOUND";
            let (direction, eff_rule) = if is_listening {
                (Direction::Inbound, eff_in)
            } else {
                (Direction::Outbound, eff_out)
            };

            if eff_rule != RuleAction::Ask {
                continue;
            }

            // Skip loopback-only traffic to avoid noisy prompts for local IPC.
            if conn.remote_addr == "127.0.0.1" || conn.remote_addr == "::1" {
                continue;
            }

            let norm_exe = normalize_path(&conn.exe_path);
            let dir_str = match direction {
                Direction::Inbound => "in",
                Direction::Outbound => "out",
            };
            let dedup_key = format!(
                "{norm_exe}|{dir_str}|{}|{}:{}",
                conn.protocol, conn.remote_addr, conn.remote_port
            );

            if self.seen_keys.insert(dedup_key.clone()) {
                prompts.push(AskPrompt {
                    id: stable_id("ask", &dedup_key),
                    exe_path: conn.exe_path.clone(),
                    exe_name,
                    group_name,
                    direction,
                    remote_addr: conn.remote_addr.clone(),
                    remote_port: conn.remote_port,
                    protocol: conn.protocol.clone(),
                    timestamp: now,
                });
            }
        }
        prompts
    }

    pub fn clear_for_exe(&mut self, exe_path: &str) {
        let prefix = format!("{}|", normalize_path(exe_path));
        self.seen_keys.retain(|k| !k.starts_with(&prefix));
    }
}
