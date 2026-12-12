use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// Action applied to network traffic for a software group or child executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum RuleAction {
    Allow,
    Block,
    #[default]
    Ask,
}

/// Traffic direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Direction {
    Inbound,
    Outbound,
}

/// Active TCP or UDP socket/connection mapped to a process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
    pub pid: u32,
    pub exe_path: String,
}

/// Detected Windows proxy configuration across WinINet, environment variables, and WinHTTP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProxyInfo {
    pub system_proxy_enabled: bool,
    pub system_proxy_server: Option<String>,
    pub proxy_bypass: Option<String>,
    pub env_proxies: Vec<String>,
    pub winhttp_proxy: Option<String>,
}

/// Individual executable belonging to a software group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChildExecutable {
    pub id: String,
    pub name: String,
    pub exe_path: String,
    pub pids: Vec<u32>,
    pub inbound_rule: Option<RuleAction>,
    pub outbound_rule: Option<RuleAction>,
    pub effective_inbound: RuleAction,
    pub effective_outbound: RuleAction,
    pub connections: Vec<ConnectionInfo>,
    pub is_running: bool,
}

/// Logical software group (e.g. an installed suite or standalone app) containing one or more executables.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SoftwareGroup {
    pub id: String,
    pub name: String,
    pub publisher: Option<String>,
    pub install_location: Option<String>,
    #[serde(default)]
    pub category: String,
    pub collective_inbound: RuleAction,
    pub collective_outbound: RuleAction,
    pub children: Vec<ChildExecutable>,
    pub active_connections_count: usize,
    #[serde(default)]
    pub bytes_total: u64,
    #[serde(default)]
    pub traffic_history_kbps: Vec<f64>,
}

/// Pending user decision prompt when an executable in `Ask` mode attempts a connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskPrompt {
    pub id: String,
    pub exe_path: String,
    pub exe_name: String,
    pub group_name: String,
    pub direction: Direction,
    pub remote_addr: String,
    pub remote_port: u16,
    pub protocol: String,
    pub timestamp: u64,
}

/// Full state snapshot consumed by the Tauri frontend.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DashboardSnapshot {
    pub is_elevated: bool,
    pub master_lockdown: bool,
    #[serde(default)]
    pub autostart_enabled: bool,
    #[serde(default)]
    pub update_source: Option<String>,
    pub proxies: ProxyInfo,
    pub groups: Vec<SoftwareGroup>,
    pub pending_asks: Vec<AskPrompt>,
    pub total_active_connections: usize,
    #[serde(default)]
    pub total_rx_kbps: f64,
    #[serde(default)]
    pub total_tx_kbps: f64,
    #[serde(default)]
    pub total_history_kbps: Vec<f64>,
}

/// Result of checking for a portable self-update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub available: bool,
    #[serde(default)]
    pub staged: bool,
    pub remote_version: Option<String>,
    pub source: String,
    pub message: String,
}

/// Lightweight per-group telemetry snapshot for 100ms live UI patching.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroupTelemetry {
    pub active_connections_count: usize,
    pub running_count: usize,
    pub bytes_total: u64,
    pub current_kbps: f64,
    pub traffic_history_kbps: Vec<f64>,
}

/// Lightweight system + per-group telemetry snapshot for 100ms (10 Hz) polling.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveTelemetry {
    pub total_active_connections: usize,
    pub total_rx_kbps: f64,
    pub total_tx_kbps: f64,
    pub total_history_kbps: Vec<f64>,
    pub groups: HashMap<String, GroupTelemetry>,
}
