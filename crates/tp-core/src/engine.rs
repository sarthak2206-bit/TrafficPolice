use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::autostart;
use crate::discovery::{
    discover_installed_apps, enumerate_running_processes, group_apps_and_processes,
    infer_category, normalize_path, stable_id, DiscoveredGroup, InstalledApp,
};
use crate::firewall::{self, FirewallError};
use crate::icons::IconCache;
use crate::models::{
    AskPrompt, ChildExecutable, ConnectionInfo, DashboardSnapshot, Direction, GroupTelemetry,
    LiveTelemetry, RuleAction, SoftwareGroup, UpdateCheckResult,
};
use crate::net_monitor::{
    detect_proxies, get_active_connections, get_udp_local_ports_for_pids, read_process_io_bytes,
    terminate_all_external_connections, terminate_connections_for_pids, AskTracker,
    BandwidthTracker,
};
use crate::updater::{self, UpdaterError};

#[derive(Debug, thiserror::Error)]
pub enum TpError {
    #[error("Firewall error: {0}")]
    Firewall(#[from] FirewallError),
    #[error("Updater error: {0}")]
    Updater(#[from] UpdaterError),
    #[error("Auto-start error: {0}")]
    Autostart(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Item not found: {0}")]
    NotFound(String),
    #[error("Internal engine lock poisoned")]
    LockPoisoned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulePair {
    pub inbound: RuleAction,
    pub outbound: RuleAction,
}

impl Default for RulePair {
    fn default() -> Self {
        Self {
            inbound: RuleAction::Allow,
            outbound: RuleAction::Allow,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ExeOverridePair {
    pub inbound: Option<RuleAction>,
    pub outbound: Option<RuleAction>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistedRules {
    pub master_lockdown: bool,
    #[serde(default)]
    pub autostart_preference: Option<bool>,
    #[serde(default)]
    pub update_source: Option<String>,
    #[serde(default)]
    pub applied_policy_migrations: Vec<String>,
    pub group_rules: HashMap<String, RulePair>,
    pub exe_rules: HashMap<String, ExeOverridePair>,
}

const POLICY_BLOCK_RHINO_V109: &str = "policy_block_rhino_v1_0_9";

/// Returns true if a discovered software group belongs to any version of Rhino (McNeel).
pub fn is_rhino_group(grp: &DiscoveredGroup) -> bool {
    let contains_rhino = |s: &str| s.to_lowercase().contains("rhino");
    let contains_mcneel = |s: &str| s.to_lowercase().contains("mcneel");

    if contains_rhino(&grp.name) {
        return true;
    }
    if grp.publisher.as_deref().is_some_and(|p| contains_rhino(p) || contains_mcneel(p)) {
        return true;
    }
    if grp.install_location.as_deref().is_some_and(contains_rhino) {
        return true;
    }
    grp.executables
        .iter()
        .any(|e| contains_rhino(&e.name) || contains_rhino(&e.exe_path))
}

/// Applies one-time versioned policy migrations to discovered groups and returns any
/// executable paths that were newly auto-blocked.
pub fn apply_policy_migrations_to_groups(
    rules: &mut PersistedRules,
    groups: &[DiscoveredGroup],
) -> Vec<String> {
    if rules
        .applied_policy_migrations
        .iter()
        .any(|m| m == POLICY_BLOCK_RHINO_V109)
    {
        return Vec::new();
    }

    let mut blocked_exes = Vec::new();
    for grp in groups {
        if is_rhino_group(grp) {
            rules.group_rules.insert(
                grp.id.clone(),
                RulePair {
                    inbound: RuleAction::Block,
                    outbound: RuleAction::Block,
                },
            );
            for exe in &grp.executables {
                let norm = normalize_path(&exe.exe_path);
                rules.exe_rules.remove(&norm);
                blocked_exes.push(exe.exe_path.clone());
            }
        }
    }
    rules
        .applied_policy_migrations
        .push(POLICY_BLOCK_RHINO_V109.to_string());
    blocked_exes
}

struct EngineState {
    data_dir: PathBuf,
    rules: PersistedRules,
    cached_installed: Vec<InstalledApp>,
    last_installed_scan: Option<Instant>,
    last_groups: Vec<DiscoveredGroup>,
    pending_asks: Vec<AskPrompt>,
    ask_tracker: AskTracker,
    bandwidth_tracker: BandwidthTracker,
}

/// Resolves the portable-first data directory:
/// 1. Directory containing the current executable, if writable.
/// 2. Fallback to `%LOCALAPPDATA%\TrafficPolice`.
pub fn resolve_data_dir() -> PathBuf {
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(parent) = exe_path.parent() {
            if is_dir_writable(parent) {
                return parent.to_path_buf();
            }
        }
    }

    let local_app_data = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let fallback = local_app_data.join("TrafficPolice");
    let _ = fs::create_dir_all(&fallback);
    fallback
}

fn is_dir_writable(dir: &Path) -> bool {
    let probe = dir.join(".tp_write_probe");
    match OpenOptions::new().write(true).create(true).truncate(true).open(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Pure helper resolving effective (inbound, outbound) rules for a child executable.
pub fn resolve_effective_rules(
    group_rule: RulePair,
    exe_override: Option<ExeOverridePair>,
) -> (RuleAction, RuleAction) {
    let ov = exe_override.unwrap_or_default();
    (
        ov.inbound.unwrap_or(group_rule.inbound),
        ov.outbound.unwrap_or(group_rule.outbound),
    )
}

/// Thread-safe core engine for TrafficPolice.
pub struct TrafficPoliceEngine {
    state: Mutex<EngineState>,
    icon_cache: Mutex<IconCache>,
}

impl TrafficPoliceEngine {
    /// Creates a new engine using the portable-first data directory, cleans up `.old`,
    /// and ensures Windows boot auto-start is enabled when preferred (default: true).
    pub fn new() -> Result<Self, TpError> {
        updater::cleanup_old_binary();
        let engine = Self::with_data_dir(resolve_data_dir())?;
        let should_autostart = {
            let state = engine.state.lock().map_err(|_| TpError::LockPoisoned)?;
            state.rules.autostart_preference.unwrap_or(true)
        };
        if should_autostart && !autostart::is_autostart_enabled() {
            let _ = autostart::set_autostart(true);
        }
        Ok(engine)
    }

    /// Creates a new engine storing `rules.json` and `backup_policy.json` in `data_dir`.
    pub fn with_data_dir(data_dir: PathBuf) -> Result<Self, TpError> {
        fs::create_dir_all(&data_dir)?;
        let rules_path = data_dir.join("rules.json");
        let rules = if rules_path.exists() {
            let raw = fs::read_to_string(&rules_path)?;
            serde_json::from_str(&raw).unwrap_or_default()
        } else {
            PersistedRules::default()
        };

        Ok(Self {
            state: Mutex::new(EngineState {
                data_dir,
                rules,
                cached_installed: Vec::new(),
                last_installed_scan: None,
                last_groups: Vec::new(),
                pending_asks: Vec::new(),
                ask_tracker: AskTracker::new(),
                bandwidth_tracker: BandwidthTracker::new(),
            }),
            icon_cache: Mutex::new(IconCache::default()),
        })
    }

    fn save_rules(state: &EngineState) -> Result<(), TpError> {
        fs::create_dir_all(&state.data_dir)?;
        let path = state.data_dir.join("rules.json");
        let json = serde_json::to_string_pretty(&state.rules)?;
        fs::write(path, json)?;
        Ok(())
    }

    fn discover_groups_cached(state: &mut EngineState) -> Vec<DiscoveredGroup> {
        const REGISTRY_CACHE_TTL: Duration = Duration::from_secs(15);
        let needs_scan = state
            .last_installed_scan
            .is_none_or(|t| t.elapsed() >= REGISTRY_CACHE_TTL);
        if needs_scan {
            state.cached_installed = discover_installed_apps();
            state.last_installed_scan = Some(Instant::now());
        }
        let running = enumerate_running_processes();
        group_apps_and_processes(&state.cached_installed, &running)
    }

    /// Generates a fresh snapshot of installed/running software, active connections, proxies, and pending asks.
    pub fn get_snapshot(&self) -> Result<DashboardSnapshot, TpError> {
        let discovered = {
            let mut state = self.state.lock().map_err(|_| TpError::LockPoisoned)?;
            Self::discover_groups_cached(&mut state)
        };
        let mut pid_to_exe = HashMap::new();
        for grp in &discovered {
            for exe in &grp.executables {
                for &pid in &exe.pids {
                    pid_to_exe.insert(pid, exe.exe_path.clone());
                }
            }
        }

        let connections = get_active_connections(&pid_to_exe);
        let proxies = detect_proxies();
        let elevated = firewall::is_elevated();

        let mut conns_by_exe: HashMap<String, Vec<ConnectionInfo>> = HashMap::new();
        let mut unmapped_by_pid: HashMap<u32, Vec<ConnectionInfo>> = HashMap::new();
        for conn in &connections {
            if !conn.exe_path.is_empty() {
                conns_by_exe
                    .entry(normalize_path(&conn.exe_path))
                    .or_default()
                    .push(conn.clone());
            } else {
                unmapped_by_pid
                    .entry(conn.pid)
                    .or_default()
                    .push(conn.clone());
            }
        }

        let mut state = self.state.lock().map_err(|_| TpError::LockPoisoned)?;
        state.last_groups = discovered.clone();

        if !state
            .rules
            .applied_policy_migrations
            .iter()
            .any(|m| m == POLICY_BLOCK_RHINO_V109)
        {
            let newly_blocked = apply_policy_migrations_to_groups(&mut state.rules, &discovered);
            let _ = Self::save_rules(&state);
            for exe_path in newly_blocked {
                let _ = firewall::apply_exe_rule(&exe_path, Direction::Inbound, RuleAction::Block);
                let _ = firewall::apply_exe_rule(&exe_path, Direction::Outbound, RuleAction::Block);
            }
        }

        let (total_rx_kbps, total_tx_kbps, total_history_kbps, elapsed_secs) =
            state.bandwidth_tracker.sample_system();

        // Read per-PID I/O bytes once for all running PIDs in this snapshot.
        let mut pid_bytes: HashMap<u32, u64> = HashMap::new();
        for grp in &discovered {
            for exe in &grp.executables {
                for &pid in &exe.pids {
                    pid_bytes.entry(pid).or_insert_with(|| read_process_io_bytes(pid).unwrap_or(0));
                }
            }
        }

        // Build lookup map for AskTracker: norm_exe -> (exe_name, group_name, eff_in, eff_out)
        let mut exe_lookup: HashMap<String, (String, String, RuleAction, RuleAction)> =
            HashMap::new();

        let mut groups: Vec<SoftwareGroup> = discovered
            .into_iter()
            .map(|grp| {
                let grp_rule = state
                    .rules
                    .group_rules
                    .get(&grp.id)
                    .copied()
                    .unwrap_or_default();

                let mut active_connections_count = 0usize;
                let mut children: Vec<ChildExecutable> = grp
                    .executables
                    .into_iter()
                    .map(|exe| {
                        let norm_exe = normalize_path(&exe.exe_path);
                        let ov = state.rules.exe_rules.get(&norm_exe).copied();
                        let (eff_in, eff_out) = resolve_effective_rules(grp_rule, ov);

                        exe_lookup.insert(
                            norm_exe.clone(),
                            (exe.name.clone(), grp.name.clone(), eff_in, eff_out),
                        );

                        let exe_conns = conns_by_exe.remove(&norm_exe).unwrap_or_default();
                        active_connections_count += exe_conns.len();
                        let is_running = !exe.pids.is_empty();

                        ChildExecutable {
                            id: exe.id,
                            name: exe.name,
                            exe_path: exe.exe_path,
                            pids: exe.pids,
                            inbound_rule: ov.and_then(|o| o.inbound),
                            outbound_rule: ov.and_then(|o| o.outbound),
                            effective_inbound: eff_in,
                            effective_outbound: eff_out,
                            connections: exe_conns,
                            is_running,
                        }
                    })
                    .collect();

                children.sort_by(|a, b| {
                    b.connections
                        .len()
                        .cmp(&a.connections.len())
                        .then_with(|| b.is_running.cmp(&a.is_running))
                        .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                });

                let mut grp_bytes_total = 0u64;
                for child in &children {
                    for &pid in &child.pids {
                        grp_bytes_total = grp_bytes_total
                            .saturating_add(pid_bytes.get(&pid).copied().unwrap_or(0));
                    }
                }
                let (bytes_total, traffic_history_kbps) = state
                    .bandwidth_tracker
                    .sample_group(&grp.id, grp_bytes_total, active_connections_count, elapsed_secs);

                SoftwareGroup {
                    id: grp.id,
                    name: grp.name,
                    publisher: grp.publisher,
                    install_location: grp.install_location,
                    category: grp.category,
                    collective_inbound: grp_rule.inbound,
                    collective_outbound: grp_rule.outbound,
                    children,
                    active_connections_count,
                    bytes_total,
                    traffic_history_kbps,
                }
            })
            .collect();

        // Ensure any remaining unmapped sockets (e.g. System PID 4 or protected services) also appear.
        for (pid, pid_conns) in unmapped_by_pid {
            let (grp_name, exe_name, pseudo_path) = if pid == 4 || pid == 0 {
                (
                    "Windows Kernel & System".to_string(),
                    "System".to_string(),
                    format!("system://pid/{pid}"),
                )
            } else {
                (
                    format!("System Process (PID {pid})"),
                    format!("pid-{pid}.exe"),
                    format!("system://pid/{pid}"),
                )
            };
            let grp_id = stable_id("grp", &pseudo_path);
            let grp_rule = state.rules.group_rules.get(&grp_id).copied().unwrap_or_default();
            let count = pid_conns.len();
            let category = infer_category(&grp_name, Some("Microsoft Corporation"), None, &[], false);

            groups.push(SoftwareGroup {
                id: grp_id,
                name: grp_name,
                publisher: Some("Microsoft Corporation".to_string()),
                install_location: None,
                category,
                collective_inbound: grp_rule.inbound,
                collective_outbound: grp_rule.outbound,
                children: vec![ChildExecutable {
                    id: stable_id("exe", &pseudo_path),
                    name: exe_name,
                    exe_path: pseudo_path,
                    pids: vec![pid],
                    inbound_rule: None,
                    outbound_rule: None,
                    effective_inbound: grp_rule.inbound,
                    effective_outbound: grp_rule.outbound,
                    connections: pid_conns,
                    is_running: true,
                }],
                active_connections_count: count,
                bytes_total: 0,
                traffic_history_kbps: vec![0.0],
            });
        }

        groups.sort_by(|a, b| {
            b.active_connections_count
                .cmp(&a.active_connections_count)
                .then_with(|| {
                    let a_run = a.children.iter().any(|c| c.is_running);
                    let b_run = b.children.iter().any(|c| c.is_running);
                    b_run.cmp(&a_run)
                })
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });

        let new_prompts = state.ask_tracker.collect_new_prompts(&connections, |path| {
            exe_lookup.get(&normalize_path(path)).cloned()
        });
        for prompt in new_prompts {
            if !state.pending_asks.iter().any(|p| p.id == prompt.id) {
                state.pending_asks.push(prompt);
            }
        }

        Ok(DashboardSnapshot {
            is_elevated: elevated,
            master_lockdown: state.rules.master_lockdown,
            autostart_enabled: autostart::is_autostart_enabled(),
            update_source: state.rules.update_source.clone(),
            proxies,
            groups,
            pending_asks: state.pending_asks.clone(),
            total_active_connections: connections.len(),
            total_rx_kbps,
            total_tx_kbps,
            total_history_kbps,
        })
    }

    /// Lightweight 100ms (10 Hz) telemetry endpoint using cached Registry discovery.
    pub fn get_live_telemetry(&self) -> Result<LiveTelemetry, TpError> {
        let discovered = {
            let mut state = self.state.lock().map_err(|_| TpError::LockPoisoned)?;
            Self::discover_groups_cached(&mut state)
        };

        let mut pid_to_exe = HashMap::new();
        for grp in &discovered {
            for exe in &grp.executables {
                for &pid in &exe.pids {
                    pid_to_exe.insert(pid, exe.exe_path.clone());
                }
            }
        }

        let connections = get_active_connections(&pid_to_exe);
        let mut conns_by_exe: HashMap<String, usize> = HashMap::new();
        let mut unmapped_by_pid: HashMap<u32, usize> = HashMap::new();
        for conn in &connections {
            if !conn.exe_path.is_empty() {
                *conns_by_exe.entry(normalize_path(&conn.exe_path)).or_insert(0) += 1;
            } else {
                *unmapped_by_pid.entry(conn.pid).or_insert(0) += 1;
            }
        }

        let mut state = self.state.lock().map_err(|_| TpError::LockPoisoned)?;
        let (total_rx_kbps, total_tx_kbps, total_history_kbps, elapsed_secs) =
            state.bandwidth_tracker.sample_system();

        let mut pid_bytes: HashMap<u32, u64> = HashMap::new();
        for grp in &discovered {
            for exe in &grp.executables {
                for &pid in &exe.pids {
                    pid_bytes
                        .entry(pid)
                        .or_insert_with(|| read_process_io_bytes(pid).unwrap_or(0));
                }
            }
        }

        let mut groups = HashMap::with_capacity(discovered.len() + unmapped_by_pid.len());
        for grp in &discovered {
            let mut active_connections_count = 0usize;
            let mut running_count = 0usize;
            let mut bytes_total = 0u64;

            for exe in &grp.executables {
                let norm = normalize_path(&exe.exe_path);
                active_connections_count += conns_by_exe.get(&norm).copied().unwrap_or(0);
                if !exe.pids.is_empty() {
                    running_count += 1;
                    for &pid in &exe.pids {
                        bytes_total =
                            bytes_total.saturating_add(pid_bytes.get(&pid).copied().unwrap_or(0));
                    }
                }
            }

            let (net_bytes_total, traffic_history_kbps) = state
                .bandwidth_tracker
                .sample_group(&grp.id, bytes_total, active_connections_count, elapsed_secs);
            let current_kbps = traffic_history_kbps.last().copied().unwrap_or(0.0);

            groups.insert(
                grp.id.clone(),
                GroupTelemetry {
                    active_connections_count,
                    running_count,
                    bytes_total: net_bytes_total,
                    current_kbps,
                    traffic_history_kbps,
                },
            );
        }

        for (pid, count) in unmapped_by_pid {
            let pseudo_path = format!("system://pid/{pid}");
            let grp_id = stable_id("grp", &pseudo_path);
            groups.insert(
                grp_id,
                GroupTelemetry {
                    active_connections_count: count,
                    running_count: 1,
                    bytes_total: 0,
                    current_kbps: 0.0,
                    traffic_history_kbps: vec![0.0],
                },
            );
        }

        Ok(LiveTelemetry {
            total_active_connections: connections.len(),
            total_rx_kbps,
            total_tx_kbps,
            total_history_kbps,
            groups,
        })
    }

    /// Sets the collective rule for a `SoftwareGroup` and enforces Windows Firewall rules
    /// for all non-overridden child executables when elevated.
    pub fn set_group_rule(
        &self,
        group_id: &str,
        direction: Direction,
        action: RuleAction,
    ) -> Result<(), TpError> {
        let mut state = self.state.lock().map_err(|_| TpError::LockPoisoned)?;
        let entry = state.rules.group_rules.entry(group_id.to_string()).or_default();
        match direction {
            Direction::Inbound => entry.inbound = action,
            Direction::Outbound => entry.outbound = action,
        }
        Self::save_rules(&state)?;

        let elevated = firewall::is_elevated();
        if elevated {
            if let Some(grp) = state.last_groups.iter().find(|g| g.id == group_id) {
                let grp_rule = state.rules.group_rules.get(group_id).copied().unwrap_or_default();
                let mut pids_to_sever = Vec::new();
                for exe in &grp.executables {
                    let norm = normalize_path(&exe.exe_path);
                    let ov = state.rules.exe_rules.get(&norm).copied();
                    let (eff_in, eff_out) = resolve_effective_rules(grp_rule, ov);
                    let eff = match direction {
                        Direction::Inbound => eff_in,
                        Direction::Outbound => eff_out,
                    };
                    if eff == RuleAction::Block {
                        let udp_ports = get_udp_local_ports_for_pids(&exe.pids);
                        firewall::apply_exe_rule_with_ports(&exe.exe_path, direction, eff, &udp_ports)?;
                        pids_to_sever.extend_from_slice(&exe.pids);
                    } else {
                        firewall::apply_exe_rule(&exe.exe_path, direction, eff)?;
                    }
                }
                if !pids_to_sever.is_empty() {
                    let _ = terminate_connections_for_pids(&pids_to_sever);
                }
            }
        }

        Ok(())
    }

    /// Sets or clears (`None` = inherit from parent group) an executable-level rule override.
    pub fn set_exe_rule(
        &self,
        exe_path: &str,
        direction: Direction,
        action: Option<RuleAction>,
    ) -> Result<(), TpError> {
        let mut state = self.state.lock().map_err(|_| TpError::LockPoisoned)?;
        let norm = normalize_path(exe_path);
        let entry = state.rules.exe_rules.entry(norm.clone()).or_default();
        match direction {
            Direction::Inbound => entry.inbound = action,
            Direction::Outbound => entry.outbound = action,
        }
        if entry.inbound.is_none() && entry.outbound.is_none() {
            state.rules.exe_rules.remove(&norm);
        }

        if action != Some(RuleAction::Ask) {
            state
                .pending_asks
                .retain(|p| !(normalize_path(&p.exe_path) == norm && p.direction == direction));
        }

        Self::save_rules(&state)?;

        if firewall::is_elevated() {
            // Find parent group's rule if inheriting.
            let parent_rule = state
                .last_groups
                .iter()
                .find(|g| g.executables.iter().any(|e| normalize_path(&e.exe_path) == norm))
                .and_then(|g| state.rules.group_rules.get(&g.id).copied())
                .unwrap_or_default();
            let ov = state.rules.exe_rules.get(&norm).copied();
            let (eff_in, eff_out) = resolve_effective_rules(parent_rule, ov);
            let eff = match direction {
                Direction::Inbound => eff_in,
                Direction::Outbound => eff_out,
            };
            if eff == RuleAction::Block {
                let mut pids_to_sever = Vec::new();
                for grp in &state.last_groups {
                    for exe in &grp.executables {
                        if normalize_path(&exe.exe_path) == norm {
                            pids_to_sever.extend_from_slice(&exe.pids);
                        }
                    }
                }
                let udp_ports = get_udp_local_ports_for_pids(&pids_to_sever);
                firewall::apply_exe_rule_with_ports(exe_path, direction, eff, &udp_ports)?;
                if !pids_to_sever.is_empty() {
                    let _ = terminate_connections_for_pids(&pids_to_sever);
                }
            } else {
                firewall::apply_exe_rule(exe_path, direction, eff)?;
            }
        }

        Ok(())
    }

    /// Resolves a pending `AskPrompt` by applying `action` (`Allow` or `Block`) to the executable.
    pub fn resolve_ask(&self, prompt_id: &str, action: RuleAction) -> Result<(), TpError> {
        let prompt = {
            let mut state = self.state.lock().map_err(|_| TpError::LockPoisoned)?;
            let pos = state
                .pending_asks
                .iter()
                .position(|p| p.id == prompt_id)
                .ok_or_else(|| TpError::NotFound(prompt_id.to_string()))?;
            let p = state.pending_asks.remove(pos);
            state.ask_tracker.clear_for_exe(&p.exe_path);
            p
        };

        self.set_exe_rule(&prompt.exe_path, prompt.direction, Some(action))
    }

    /// Enables or disables Master Lockdown (blocks all incoming and outgoing traffic).
    pub fn set_master_lockdown(&self, enabled: bool) -> Result<(), TpError> {
        let mut state = self.state.lock().map_err(|_| TpError::LockPoisoned)?;
        firewall::set_master_lockdown(enabled, &state.data_dir)?;
        if enabled {
            let _ = terminate_all_external_connections();
        }
        state.rules.master_lockdown = enabled;
        Self::save_rules(&state)?;
        Ok(())
    }

    /// Enables or disables Windows boot auto-start (`--minimized`) and persists the preference.
    pub fn set_autostart(&self, enabled: bool) -> Result<bool, TpError> {
        autostart::set_autostart(enabled).map_err(TpError::Autostart)?;
        let mut state = self.state.lock().map_err(|_| TpError::LockPoisoned)?;
        state.rules.autostart_preference = Some(enabled);
        Self::save_rules(&state)?;
        Ok(autostart::is_autostart_enabled())
    }

    /// Extracts and caches real Windows `.exe` icons as `data:image/bmp;base64,...` URLs.
    pub fn get_exe_icons(&self, paths: Vec<String>) -> HashMap<String, String> {
        let mut out = HashMap::new();
        let Ok(mut cache) = self.icon_cache.lock() else {
            return out;
        };
        for p in paths {
            let norm = normalize_path(&p);
            if let Some(url) = cache.get_or_extract(&norm, &p) {
                out.insert(p, url);
            }
        }
        out
    }

    /// Saves or clears the configured portable self-update source (local/UNC path or HTTP/HTTPS URL).
    pub fn set_update_source(&self, source: Option<String>) -> Result<(), TpError> {
        let mut state = self.state.lock().map_err(|_| TpError::LockPoisoned)?;
        state.rules.update_source = source
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self::save_rules(&state)?;
        Ok(())
    }

    fn resolve_update_source(&self, source_override: Option<String>) -> Result<String, TpError> {
        if let Some(ov) = source_override {
            let trimmed = ov.trim().to_string();
            if !trimmed.is_empty() {
                return Ok(trimmed);
            }
        }
        let state = self.state.lock().map_err(|_| TpError::LockPoisoned)?;
        Ok(state
            .rules
            .update_source
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| updater::DEFAULT_UPDATE_URL.to_string()))
    }

    /// Checks for a portable self-update from `source_override` or the configured/default update URL.
    pub fn check_for_update(
        &self,
        source_override: Option<String>,
    ) -> Result<UpdateCheckResult, TpError> {
        let src = self.resolve_update_source(source_override)?;
        Ok(updater::check_for_update(&src, env!("CARGO_PKG_VERSION"))?)
    }

    /// Checks `DEFAULT_UPDATE_URL` (or persisted `update_source`) and, if a newer version exists,
    /// downloads and stages `TrafficPolice.exe.new` (with PE `MZ` verification).
    pub fn check_and_stage_update(&self) -> Result<UpdateCheckResult, TpError> {
        let src = self.resolve_update_source(None)?;
        Ok(updater::check_and_stage_update(&src, env!("CARGO_PKG_VERSION"))?)
    }

    /// Spawns the detached swapper to replace `TrafficPolice.exe` with the staged `.new` binary and relaunch.
    pub fn restart_with_staged_update(&self) -> Result<String, TpError> {
        self.restart_with_staged_update_mode(false)
    }

    pub fn restart_with_staged_update_mode(&self, start_minimized: bool) -> Result<String, TpError> {
        Ok(updater::restart_with_staged_update_with_args(start_minimized)?)
    }

    /// Stages the update binary and spawns the detached swapper to replace and relaunch `TrafficPolice.exe`.
    pub fn apply_self_update(&self, source_override: Option<String>) -> Result<String, TpError> {
        let src = self.resolve_update_source(source_override)?;
        Ok(updater::apply_self_update(&src)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{group_apps_and_processes, InstalledApp, RunningProcess};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_test_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("tp_core_test_{name}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_grouping_multiple_fronts_under_one_software_group() {
        let installed = vec![InstalledApp {
            name: "Rhino 8".to_string(),
            publisher: Some("Robert McNeel & Associates".to_string()),
            install_location: Some(r"C:\Program Files\Rhino 8".to_string()),
            exes: vec![
                r"C:\Program Files\Rhino 8\System\Rhino.exe".to_string(),
                r"C:\Program Files\Rhino 8\System\RhinoScript.exe".to_string(),
            ],
        }];

        let running = vec![
            RunningProcess {
                pid: 1001,
                parent_pid: 500,
                exe_path: r"C:\Program Files\Rhino 8\System\Rhino.exe".to_string(),
                name: "Rhino.exe".to_string(),
            },
            RunningProcess {
                pid: 1002,
                parent_pid: 1001,
                exe_path: r"C:\Program Files\Rhino 8\Plug-ins\GrasshopperWorker.exe".to_string(),
                name: "GrasshopperWorker.exe".to_string(),
            },
        ];

        let groups = group_apps_and_processes(&installed, &running);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].name, "Rhino 8");
        assert_eq!(groups[0].executables.len(), 3);

        let rhino = groups[0]
            .executables
            .iter()
            .find(|e| e.name == "Rhino.exe")
            .unwrap();
        assert_eq!(rhino.pids, vec![1001]);

        let worker = groups[0]
            .executables
            .iter()
            .find(|e| e.name == "GrasshopperWorker.exe")
            .unwrap();
        assert_eq!(worker.pids, vec![1002]);
    }

    #[test]
    fn test_rule_inheritance_and_override_resolution() {
        let group_rule = RulePair {
            inbound: RuleAction::Block,
            outbound: RuleAction::Ask,
        };

        // Inherit both
        assert_eq!(
            resolve_effective_rules(group_rule, None),
            (RuleAction::Block, RuleAction::Ask)
        );

        // Override outbound only, inherit inbound
        let ov = Some(ExeOverridePair {
            inbound: None,
            outbound: Some(RuleAction::Allow),
        });
        assert_eq!(
            resolve_effective_rules(group_rule, ov),
            (RuleAction::Block, RuleAction::Allow)
        );
    }

    #[test]
    fn test_persistence_roundtrip() {
        let dir = temp_test_dir("persistence");
        {
            let engine = TrafficPoliceEngine::with_data_dir(dir.clone()).unwrap();
            engine
                .set_group_rule("grp_test_1", Direction::Outbound, RuleAction::Block)
                .unwrap();
            engine
                .set_exe_rule(
                    r"C:\Program Files\Rhino 8\System\Rhino.exe",
                    Direction::Inbound,
                    Some(RuleAction::Ask),
                )
                .unwrap();
        }

        // Reload from disk and verify rules persisted
        let reloaded = TrafficPoliceEngine::with_data_dir(dir.clone()).unwrap();
        let state = reloaded.state.lock().unwrap();
        let grp = state.rules.group_rules.get("grp_test_1").unwrap();
        assert_eq!(grp.outbound, RuleAction::Block);
        assert_eq!(grp.inbound, RuleAction::Allow);

        let exe = state
            .rules
            .exe_rules
            .get(&normalize_path(r"C:\Program Files\Rhino 8\System\Rhino.exe"))
            .unwrap();
        assert_eq!(exe.inbound, Some(RuleAction::Ask));
        assert_eq!(exe.outbound, None);

        drop(state);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_category_inference() {
        assert_eq!(
            infer_category(
                "svchost.exe",
                Some("Microsoft Corporation"),
                None,
                &[r"C:\Windows\System32\svchost.exe"],
                false
            ),
            "System & Services"
        );
        assert_eq!(
            infer_category(
                "Google Chrome",
                Some("Google LLC"),
                Some(r"C:\Program Files\Google\Chrome\Application"),
                &[r"C:\Program Files\Google\Chrome\Application\chrome.exe"],
                true
            ),
            "Browsers & Comms"
        );
        assert_eq!(
            infer_category(
                "Visual Studio Code",
                Some("Microsoft Corporation"),
                Some(r"C:\Users\dev\AppData\Local\Programs\Microsoft VS Code"),
                &[r"C:\Users\dev\AppData\Local\Programs\Microsoft VS Code\Code.exe"],
                true
            ),
            "Developer Tools"
        );
        assert_eq!(
            infer_category(
                "Rhino 8",
                Some("Robert McNeel & Associates"),
                Some(r"C:\Program Files\Rhino 8"),
                &[r"C:\Program Files\Rhino 8\System\Rhino.exe"],
                true
            ),
            "Installed Apps"
        );
        assert_eq!(
            infer_category(
                "MyPortableTool",
                None,
                None,
                &[r"D:\Tools\MyPortableTool.exe"],
                false
            ),
            "Portable / Other"
        );
    }

    #[test]
    fn test_updater_manifest_and_cleanup() {
        let dir = temp_test_dir("updater");
        let old_file = dir.join("TrafficPolice.exe.old");
        fs::write(&old_file, b"old-binary").unwrap();
        assert!(old_file.exists());
        assert!(updater::cleanup_old_binary_in(&dir, "TrafficPolice.exe"));
        assert!(!old_file.exists());

        let manifest = updater::parse_manifest(
            r#"{"version":"1.2.0","url":"https://example.com/TrafficPolice.exe"}"#,
        )
        .unwrap();
        assert_eq!(manifest.version, "1.2.0");
        assert!(updater::is_newer_version("1.2.0", "0.1.0"));
        assert!(!updater::is_newer_version("0.1.0", "0.1.0"));

        let fake_pe = dir.join("TrafficPolice.exe");
        let mut pe_bytes = vec![0u8; 128];
        pe_bytes[0] = b'M';
        pe_bytes[1] = b'Z';
        fs::write(&fake_pe, &pe_bytes).unwrap();
        assert!(updater::verify_pe_binary(&fake_pe).is_ok());

        let check = updater::check_for_update(&fake_pe.to_string_lossy(), "0.1.0").unwrap();
        assert!(check.available);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_autostart_preference_persistence() {
        let dir = temp_test_dir("autostart_pref");
        {
            let engine = TrafficPoliceEngine::with_data_dir(dir.clone()).unwrap();
            {
                let mut state = engine.state.lock().unwrap();
                assert_eq!(state.rules.autostart_preference, None);
                state.rules.autostart_preference = Some(false);
                TrafficPoliceEngine::save_rules(&state).unwrap();
            }
        }

        let reloaded = TrafficPoliceEngine::with_data_dir(dir.clone()).unwrap();
        let state = reloaded.state.lock().unwrap();
        assert_eq!(state.rules.autostart_preference, Some(false));

        drop(state);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_rhino_policy_migration_blocks_once() {
        let mut rules = PersistedRules::default();
        let groups = vec![
            DiscoveredGroup {
                id: "grp_rhino8".to_string(),
                name: "Rhino 8".to_string(),
                publisher: Some("Robert McNeel & Associates".to_string()),
                install_location: Some(r"C:\Program Files\Rhino 8".to_string()),
                category: "Installed Apps".to_string(),
                executables: vec![crate::discovery::DiscoveredExe {
                    id: "exe_r8".to_string(),
                    name: "Rhino.exe".to_string(),
                    exe_path: r"C:\Program Files\Rhino 8\System\Rhino.exe".to_string(),
                    pids: vec![],
                }],
            },
            DiscoveredGroup {
                id: "grp_brave".to_string(),
                name: "Brave".to_string(),
                publisher: Some("Brave Software".to_string()),
                install_location: None,
                category: "Browsers & Comms".to_string(),
                executables: vec![],
            },
        ];

        let blocked = apply_policy_migrations_to_groups(&mut rules, &groups);
        assert_eq!(blocked.len(), 1);
        assert_eq!(
            rules.group_rules.get("grp_rhino8").copied(),
            Some(RulePair {
                inbound: RuleAction::Block,
                outbound: RuleAction::Block,
            })
        );
        assert!(!rules.group_rules.contains_key("grp_brave"));

        // Second run is a no-op if the user later unblocks Rhino manually.
        rules.group_rules.insert(
            "grp_rhino8".to_string(),
            RulePair {
                inbound: RuleAction::Allow,
                outbound: RuleAction::Allow,
            },
        );
        let blocked_again = apply_policy_migrations_to_groups(&mut rules, &groups);
        assert!(blocked_again.is_empty());
        assert_eq!(
            rules.group_rules.get("grp_rhino8").copied(),
            Some(RulePair {
                inbound: RuleAction::Allow,
                outbound: RuleAction::Allow,
            })
        );
    }
}
