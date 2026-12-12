use std::collections::{HashMap, HashSet};
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use windows::core::PCWSTR;
#[cfg(windows)]
use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
#[cfg(windows)]
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetExtendedTcpTable, GetExtendedUdpTable, GetIfTable2, SetTcpEntry,
    MIB_IF_TABLE2, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_LH,
    MIB_TCPROW_LH_0, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_DELETE_TCB,
    MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
#[cfg(windows)]
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
#[cfg(windows)]
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
#[cfg(windows)]
use windows::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD,
    REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
};
#[cfg(windows)]
use windows::Win32::System::Threading::{
    GetProcessIoCounters, OpenProcess, IO_COUNTERS, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::discovery::{normalize_path, stable_id};
use crate::models::{AskPrompt, ConnectionInfo, Direction, ProxyInfo, RuleAction};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(windows)]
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

#[cfg(windows)]
fn net_port_to_host(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

#[cfg(windows)]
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

#[cfg(windows)]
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

#[cfg(windows)]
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

#[cfg(windows)]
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
#[cfg(windows)]
pub fn get_active_connections(pid_to_exe: &HashMap<u32, String>) -> Vec<ConnectionInfo> {
    let mut conns = Vec::new();
    read_tcp_v4(pid_to_exe, &mut conns);
    read_tcp_v6(pid_to_exe, &mut conns);
    read_udp_v4(pid_to_exe, &mut conns);
    read_udp_v6(pid_to_exe, &mut conns);
    conns
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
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

#[cfg(windows)]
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
#[cfg(windows)]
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

#[cfg(not(windows))]
fn split_host_port(endpoint: &str) -> (String, u16) {
    let trimmed = endpoint.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, port_s)) = rest.split_once("]:") {
            return (host.to_string(), port_s.parse::<u16>().unwrap_or(0));
        }
    }
    if let Some((host, port_s)) = trimmed.rsplit_once(':') {
        return (host.to_string(), port_s.parse::<u16>().unwrap_or(0));
    }
    (trimmed.to_string(), 0)
}

/// Reads active TCP/UDP sockets on macOS via `lsof -i -n -P -F pPnT`.
#[cfg(not(windows))]
pub fn get_active_connections(pid_to_exe: &HashMap<u32, String>) -> Vec<ConnectionInfo> {
    let mut out = Vec::new();
    let Ok(res) = Command::new("lsof").args(["-i", "-n", "-P", "-F", "pPnT"]).output() else {
        return out;
    };
    let text = String::from_utf8_lossy(&res.stdout);
    let mut cur_pid: u32 = 0;
    let mut cur_proto = String::from("TCP");
    let mut cur_name = String::new();
    let mut cur_state = String::from("ACTIVE");

    for line in text.lines() {
        let Some(tag) = line.chars().next() else { continue };
        let val = &line[tag.len_utf8()..];
        match tag {
            'p' => {
                cur_pid = val.trim().parse::<u32>().unwrap_or(0);
            }
            'P' => {
                cur_proto = val.trim().to_uppercase();
            }
            'n' => {
                cur_name = val.trim().to_string();
            }
            'T' => {
                if let Some(st) = val.strip_prefix("ST=") {
                    cur_state = st.trim().to_string();
                }
                if cur_pid > 0 && !cur_name.is_empty() {
                    let (local_s, remote_s) = cur_name
                        .split_once("->")
                        .unwrap_or((&cur_name, "*:0"));
                    let (local_addr, local_port) = split_host_port(local_s);
                    let (remote_addr, remote_port) = split_host_port(remote_s);
                    out.push(ConnectionInfo {
                        protocol: cur_proto.clone(),
                        local_addr,
                        local_port,
                        remote_addr,
                        remote_port,
                        state: cur_state.clone(),
                        pid: cur_pid,
                        exe_path: pid_to_exe.get(&cur_pid).cloned().unwrap_or_default(),
                    });
                    cur_name.clear();
                    cur_state = String::from("ACTIVE");
                }
            }
            _ => {}
        }
    }
    out
}

/// Detects macOS system proxy via `scutil --proxy` and environment variables.
#[cfg(not(windows))]
pub fn detect_proxies() -> ProxyInfo {
    let mut info = ProxyInfo::default();
    if let Ok(out) = Command::new("scutil").arg("--proxy").output() {
        let text = String::from_utf8_lossy(&out.stdout);
        let mut host = None;
        let mut port = None;
        for line in text.lines() {
            let t = line.trim();
            if t.starts_with("HTTPEnable : 1")
                || t.starts_with("HTTPSEnable : 1")
                || t.starts_with("SOCKSEnable : 1")
            {
                info.system_proxy_enabled = true;
            } else if let Some(v) = t.strip_prefix("HTTPProxy :") {
                host = Some(v.trim().to_string());
            } else if let Some(v) = t.strip_prefix("HTTPPort :") {
                port = Some(v.trim().to_string());
            }
        }
        if let (Some(h), Some(p)) = (host, port) {
            info.system_proxy_server = Some(format!("{h}:{p}"));
        }
    }
    for var in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                info.env_proxies.push(format!("{var}={trimmed}"));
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

/// Reads total (rx_octets, tx_octets) across active non-loopback interfaces via `GetIfTable2` (Win10/11).
#[cfg(windows)]
pub fn read_system_if_octets() -> Option<(u64, u64)> {
    let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    if unsafe { GetIfTable2(&mut table) }.is_err() || table.is_null() {
        return None;
    }

    let mut total_in = 0u64;
    let mut total_out = 0u64;
    unsafe {
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        for row in rows {
            // Skip software loopback (Type 24) and down interfaces.
            if row.Type == 24 || row.OperStatus != IfOperStatusUp {
                continue;
            }
            // Count physical/wireless interfaces (Ethernet=6, IEEE80211=71, or has MAC address) to avoid NDIS filter double-counting.
            if row.PhysicalAddressLength > 0 || row.Type == 6 || row.Type == 71 {
                total_in = total_in.saturating_add(row.InOctets);
                total_out = total_out.saturating_add(row.OutOctets);
            }
        }
        FreeMibTable(table as *const c_void);
    }

    Some((total_in, total_out))
}

/// Reads cumulative I/O transfer bytes for a process via `GetProcessIoCounters` (Win10/11, no elevation needed).
#[cfg(windows)]
pub fn read_process_io_bytes(pid: u32) -> Option<u64> {
    if pid <= 4 {
        return None;
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let mut counters = IO_COUNTERS::default();
    let ok = unsafe { GetProcessIoCounters(handle, &mut counters) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    if ok.is_err() {
        return None;
    }
    Some(
        counters
            .ReadTransferCount
            .saturating_add(counters.WriteTransferCount)
            .saturating_add(counters.OtherTransferCount),
    )
}

#[cfg(not(windows))]
pub fn read_system_if_octets() -> Option<(u64, u64)> {
    let out = Command::new("netstat").args(["-ib"]).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut total_in = 0u64;
    let mut total_out = 0u64;
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 10 && cols[0].starts_with("en") && cols[2].starts_with("<Link#") {
            let ibytes = cols[6].parse::<u64>().unwrap_or(0);
            let obytes = cols[9].parse::<u64>().unwrap_or(0);
            total_in = total_in.saturating_add(ibytes);
            total_out = total_out.saturating_add(obytes);
        }
    }
    Some((total_in, total_out))
}

#[cfg(not(windows))]
pub fn read_process_io_bytes(_pid: u32) -> Option<u64> {
    None
}

/// Immediately severs active external IPv4 TCP connections for the given PIDs (requires elevation).
/// Skips loopback (`127.0.0.1`) and `LISTEN` sockets so local IPC is unaffected.
#[cfg(windows)]
pub fn terminate_connections_for_pids(pids: &[u32]) -> usize {
    if pids.is_empty() {
        return 0;
    }
    let pid_set: HashSet<u32> = pids.iter().copied().collect();
    terminate_tcp_v4_where(|row| pid_set.contains(&row.dwOwningPid))
}

/// Returns unique non-system bound UDP local ports owned by the given PIDs (Win10/11).
#[cfg(windows)]
pub fn get_udp_local_ports_for_pids(pids: &[u32]) -> Vec<u16> {
    if pids.is_empty() {
        return Vec::new();
    }
    let pid_set: HashSet<u32> = pids.iter().copied().collect();
    let mut pid_to_exe = HashMap::new();
    for &p in pids {
        pid_to_exe.insert(p, String::new());
    }
    let mut conns = Vec::new();
    read_udp_v4(&pid_to_exe, &mut conns);
    read_udp_v6(&pid_to_exe, &mut conns);

    let mut ports = HashSet::new();
    for c in conns {
        if pid_set.contains(&c.pid) && c.local_port > 0 {
            // Skip well-known shared system/discovery ports.
            if !matches!(c.local_port, 53 | 67 | 68 | 123 | 137 | 138 | 1900 | 5353 | 5355) {
                ports.insert(c.local_port);
            }
        }
    }
    let mut out: Vec<u16> = ports.into_iter().collect();
    out.sort_unstable();
    out
}

#[cfg(not(windows))]
pub fn get_udp_local_ports_for_pids(_pids: &[u32]) -> Vec<u16> {
    Vec::new()
}

/// Immediately severs all active external IPv4 TCP connections system-wide (for Master Lockdown).
#[cfg(windows)]
pub fn terminate_all_external_connections() -> usize {
    let self_pid = std::process::id();
    terminate_tcp_v4_where(|row| row.dwOwningPid != self_pid)
}

#[cfg(windows)]
fn terminate_tcp_v4_where<F>(predicate: F) -> usize
where
    F: Fn(&MIB_TCPROW_OWNER_PID) -> bool,
{
    let mut size: u32 = 0;
    let _ = unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if size == 0 {
        return 0;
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
        return 0;
    }

    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
    let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize) };
    let mut killed = 0usize;
    for row in rows {
        // Skip LISTEN (2) and pure loopback / unspecified remote addresses.
        if row.dwState == 2 {
            continue;
        }
        let remote_ip = Ipv4Addr::from(u32::from_be(row.dwRemoteAddr));
        if remote_ip.is_loopback() || remote_ip.is_unspecified() {
            continue;
        }
        if !predicate(row) {
            continue;
        }
        let kill_row = MIB_TCPROW_LH {
            Anonymous: MIB_TCPROW_LH_0 {
                dwState: MIB_TCP_STATE_DELETE_TCB.0 as u32,
            },
            dwLocalAddr: row.dwLocalAddr,
            dwLocalPort: row.dwLocalPort,
            dwRemoteAddr: row.dwRemoteAddr,
            dwRemotePort: row.dwRemotePort,
        };
        if unsafe { SetTcpEntry(&kill_row) } == NO_ERROR.0 {
            killed += 1;
        }
    }
    killed
}

#[cfg(not(windows))]
pub fn terminate_connections_for_pids(_pids: &[u32]) -> usize {
    let _ = Command::new("pfctl")
        .args(["-a", "com.trafficpolice", "-F", "states"])
        .output();
    0
}

#[cfg(not(windows))]
pub fn terminate_all_external_connections() -> usize {
    let _ = Command::new("pfctl").args(["-k", "0.0.0.0/0"]).output();
    0
}

/// Tracks system-wide and per-group network throughput (KB/s) and recent history.
#[derive(Debug, Default)]
pub struct BandwidthTracker {
    last_sample_time: Option<Instant>,
    last_sys_octets: Option<(u64, u64)>,
    last_sys_delta_bytes: u64,
    total_history_kbps: Vec<f64>,
    last_group_raw_io: HashMap<String, u64>,
    group_net_bytes: HashMap<String, u64>,
    group_history_kbps: HashMap<String, Vec<f64>>,
}

impl BandwidthTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Samples system-wide RX/TX KB/s and returns `(rx_kbps, tx_kbps, total_history_kbps, elapsed_secs)`.
    pub fn sample_system(&mut self) -> (f64, f64, Vec<f64>, f64) {
        let now = Instant::now();
        let elapsed = self
            .last_sample_time
            .map(|prev| now.duration_since(prev).as_secs_f64())
            .unwrap_or(0.0);
        self.last_sample_time = Some(now);

        let (mut rx_kbps, mut tx_kbps) = (0.0, 0.0);
        self.last_sys_delta_bytes = 0;
        if let Some((cur_in, cur_out)) = read_system_if_octets() {
            if let Some((prev_in, prev_out)) = self.last_sys_octets {
                if elapsed > 0.02 {
                    let d_in = cur_in.saturating_sub(prev_in);
                    let d_out = cur_out.saturating_sub(prev_out);
                    self.last_sys_delta_bytes = d_in.saturating_add(d_out);
                    rx_kbps = (d_in as f64 / elapsed / 1024.0).clamp(0.0, 10_000_000.0);
                    tx_kbps = (d_out as f64 / elapsed / 1024.0).clamp(0.0, 10_000_000.0);
                }
            }
            self.last_sys_octets = Some((cur_in, cur_out));
        }

        let total = (rx_kbps + tx_kbps).clamp(0.0, 10_000_000.0);
        self.total_history_kbps.push((total * 10.0).round() / 10.0);
        if self.total_history_kbps.len() > 16 {
            let excess = self.total_history_kbps.len() - 16;
            self.total_history_kbps.drain(0..excess);
        }

        (
            (rx_kbps * 10.0).round() / 10.0,
            (tx_kbps * 10.0).round() / 10.0,
            self.total_history_kbps.clone(),
            elapsed,
        )
    }

    /// Samples strictly network-attributed throughput for a group, ignoring local disk I/O
    /// when no network connections exist and clamping deltas to physical NIC throughput.
    pub fn sample_group(
        &mut self,
        group_id: &str,
        raw_io_bytes: u64,
        active_conns: usize,
        elapsed_secs: f64,
    ) -> (u64, Vec<f64>) {
        let mut net_delta: u64 = 0;
        if active_conns > 0 {
            if let Some(&prev_raw) = self.last_group_raw_io.get(group_id) {
                if elapsed_secs > 0.02 && raw_io_bytes >= prev_raw {
                    net_delta = (raw_io_bytes - prev_raw).min(self.last_sys_delta_bytes);
                }
            }
        }
        self.last_group_raw_io
            .insert(group_id.to_string(), raw_io_bytes);

        let total_net = self
            .group_net_bytes
            .entry(group_id.to_string())
            .or_insert(0);
        *total_net = total_net.saturating_add(net_delta);
        let cumulative_net = *total_net;

        let kbps = if elapsed_secs > 0.02 && net_delta > 0 {
            (net_delta as f64 / elapsed_secs / 1024.0).clamp(0.0, 10_000_000.0)
        } else {
            0.0
        };

        let hist = self
            .group_history_kbps
            .entry(group_id.to_string())
            .or_default();
        hist.push((kbps * 10.0).round() / 10.0);
        if hist.len() > 12 {
            let excess = hist.len() - 12;
            hist.drain(0..excess);
        }
        (cumulative_net, hist.clone())
    }
}
