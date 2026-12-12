// TrafficPolice v1.0 — Mica Clarity Frontend (Vanilla JS + Tauri v2 IPC)

const state = {
  snapshot: null,
  appVersion: '1.0.1',
  activeTab: 'apps',
  filter: 'all',
  expandedGroups: new Set(),
  pollTimer: null,
  isPolling: false,
  mutationEpoch: 0,
  pendingKeys: new Set(),
};

const isTauri = () => Boolean(window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke);

async function tauriInvoke(cmd, args = {}) {
  if (isTauri()) {
    return await window.__TAURI__.core.invoke(cmd, args);
  }
  return mockInvoke(cmd, args);
}

// ---------- Theme ----------
function initTheme() {
  const saved = localStorage.getItem('tp_theme');
  if (saved === 'dark') {
    document.body.classList.add('dark');
  }
  updateThemeButton();
}

function toggleTheme() {
  document.body.classList.toggle('dark');
  const isDark = document.body.classList.contains('dark');
  localStorage.setItem('tp_theme', isDark ? 'dark' : 'light');
  updateThemeButton();
}

function updateThemeButton() {
  const isDark = document.body.classList.contains('dark');
  const icon = document.getElementById('themeIcon');
  const label = document.getElementById('themeLabel');
  if (icon) icon.textContent = isDark ? '☀️' : '🌙';
  if (label) label.textContent = isDark ? 'Light' : 'Dark';
}

// ---------- Tabs & Filters ----------
function switchTab(tab) {
  state.activeTab = tab;
  document.querySelectorAll('.nav-tab').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === tab);
  });
  document.getElementById('viewApps').classList.toggle('hidden', tab !== 'apps');
  document.getElementById('viewNetwork').classList.toggle('hidden', tab !== 'network');
  if (tab === 'network') {
    renderNetwork();
  }
}

function setFilter(filter) {
  state.filter = filter;
  document.querySelectorAll('.filter-pill').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.filter === filter);
  });
  renderApps();
}

function toggleGroupExpand(groupId) {
  if (state.expandedGroups.has(groupId)) {
    state.expandedGroups.delete(groupId);
  } else {
    state.expandedGroups.add(groupId);
  }
  renderApps();
}

// ---------- Toast ----------
let toastTimer = null;
function showToast(msg) {
  const el = document.getElementById('toast');
  if (!el) return;
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 2600);
}

// ---------- Actions ----------
async function refreshSnapshot(manual = false) {
  if (state.isPolling) return;
  if (!manual && state.pendingKeys.size > 0) return;
  state.isPolling = true;
  const startEpoch = state.mutationEpoch;
  try {
    const snap = await tauriInvoke('get_snapshot');
    if (state.mutationEpoch === startEpoch && state.pendingKeys.size === 0) {
      state.snapshot = snap;
      renderAll();
    }
    if (manual) showToast('Refreshed');
  } catch (err) {
    console.error('Failed to fetch snapshot:', err);
    if (!state.snapshot) {
      const list = document.getElementById('appList');
      if (list) list.innerHTML = `<div class="empty-state">Error loading snapshot: ${esc(String(err))}</div>`;
    }
    if (manual) showToast(`Refresh failed: ${err}`);
  } finally {
    state.isPolling = false;
  }
}

async function toggleAutostart() {
  const current = Boolean(state.snapshot && state.snapshot.autostart_enabled);
  await setAutostart(!current);
}

async function setAutostart(enabled) {
  const key = 'autostart';
  if (state.pendingKeys.has(key) || !state.snapshot) return;

  const prevSnapshot = structuredClone(state.snapshot);
  state.pendingKeys.add(key);
  const myEpoch = ++state.mutationEpoch;

  // Optimistic update
  state.snapshot.autostart_enabled = enabled;
  renderAll();

  try {
    const actual = await tauriInvoke('set_autostart', { enabled });
    if (state.mutationEpoch === myEpoch) {
      state.snapshot.autostart_enabled = Boolean(actual);
      renderAll();
    }
    showToast(actual ? 'Start with Windows enabled' : 'Start with Windows disabled');
  } catch (err) {
    if (state.mutationEpoch === myEpoch) {
      state.snapshot = prevSnapshot;
      renderAll();
    } else {
      refreshSnapshot(true);
    }
    showToast(`Failed to update auto-start: ${err}`);
  } finally {
    state.pendingKeys.delete(key);
    renderAll();
  }
}

async function toggleMasterLockdown() {
  const current = Boolean(state.snapshot && state.snapshot.master_lockdown);
  await setMasterLockdown(!current);
}

async function setMasterLockdown(enabled) {
  const key = 'lockdown';
  if (state.pendingKeys.has(key) || !state.snapshot) return;

  const prevSnapshot = structuredClone(state.snapshot);
  state.pendingKeys.add(key);
  const myEpoch = ++state.mutationEpoch;

  // Optimistic update
  state.snapshot.master_lockdown = enabled;
  renderAll();

  try {
    const snap = await tauriInvoke('set_master_lockdown', { enabled });
    if (state.mutationEpoch === myEpoch) {
      state.snapshot = snap;
      renderAll();
    }
    showToast(enabled ? 'Master Lockdown enabled' : 'Master Lockdown disabled');
  } catch (err) {
    if (state.mutationEpoch === myEpoch) {
      state.snapshot = prevSnapshot;
      renderAll();
    } else {
      refreshSnapshot(true);
    }
    showToast(`Failed to update lockdown: ${err}`);
  } finally {
    state.pendingKeys.delete(key);
    renderAll();
  }
}

async function relaunchAsAdmin() {
  try {
    await tauriInvoke('relaunch_as_admin');
  } catch (err) {
    showToast(`Elevation failed: ${err}`);
  }
}

async function setGroupRule(groupId, direction, action) {
  const key = `group:${groupId}:${direction}`;
  if (state.pendingKeys.has(key) || !state.snapshot) return;

  const prevSnapshot = structuredClone(state.snapshot);
  state.pendingKeys.add(key);
  const myEpoch = ++state.mutationEpoch;

  // Optimistic update
  const g = (state.snapshot.groups || []).find((x) => x.id === groupId);
  if (g) {
    if (direction === 'Inbound') {
      g.collective_inbound = action;
      for (const c of g.children || []) {
        if (c.inbound_rule === null || c.inbound_rule === undefined) {
          c.effective_inbound = action;
        }
      }
    } else {
      g.collective_outbound = action;
      for (const c of g.children || []) {
        if (c.outbound_rule === null || c.outbound_rule === undefined) {
          c.effective_outbound = action;
        }
      }
    }
  }
  renderAll();

  try {
    const snap = await tauriInvoke('set_group_rule', {
      groupId,
      direction,
      action,
    });
    if (state.mutationEpoch === myEpoch) {
      state.snapshot = snap;
      renderAll();
    }
  } catch (err) {
    if (state.mutationEpoch === myEpoch) {
      state.snapshot = prevSnapshot;
      renderAll();
    } else {
      refreshSnapshot(true);
    }
    showToast(`Rule update failed: ${err}`);
  } finally {
    state.pendingKeys.delete(key);
    renderAll();
  }
}

async function setExeRule(exePath, direction, actionOrNull) {
  const key = `exe:${exePath}:${direction}`;
  if (state.pendingKeys.has(key) || !state.snapshot) return;

  const prevSnapshot = structuredClone(state.snapshot);
  state.pendingKeys.add(key);
  const myEpoch = ++state.mutationEpoch;

  // Optimistic update
  for (const g of state.snapshot.groups || []) {
    const c = (g.children || []).find((x) => x.exe_path === exePath);
    if (c) {
      if (direction === 'Inbound') {
        c.inbound_rule = actionOrNull;
        c.effective_inbound = actionOrNull || g.collective_inbound;
      } else {
        c.outbound_rule = actionOrNull;
        c.effective_outbound = actionOrNull || g.collective_outbound;
      }
      break;
    }
  }
  renderAll();

  try {
    const snap = await tauriInvoke('set_exe_rule', {
      exePath,
      direction,
      action: actionOrNull,
    });
    if (state.mutationEpoch === myEpoch) {
      state.snapshot = snap;
      renderAll();
    }
  } catch (err) {
    if (state.mutationEpoch === myEpoch) {
      state.snapshot = prevSnapshot;
      renderAll();
    } else {
      refreshSnapshot(true);
    }
    showToast(`Executable rule update failed: ${err}`);
  } finally {
    state.pendingKeys.delete(key);
    renderAll();
  }
}

async function resolveAsk(promptId, action) {
  const key = `ask:${promptId}`;
  if (state.pendingKeys.has(key) || !state.snapshot) return;

  const prevSnapshot = structuredClone(state.snapshot);
  state.pendingKeys.add(key);
  const myEpoch = ++state.mutationEpoch;

  // Optimistic update
  const ask = (state.snapshot.pending_asks || []).find((a) => a.id === promptId);
  state.snapshot.pending_asks = (state.snapshot.pending_asks || []).filter((a) => a.id !== promptId);
  if (ask) {
    for (const g of state.snapshot.groups || []) {
      const c = (g.children || []).find((x) => x.exe_path === ask.exe_path);
      if (c) {
        if (ask.direction === 'Inbound') {
          c.inbound_rule = action;
          c.effective_inbound = action;
        } else {
          c.outbound_rule = action;
          c.effective_outbound = action;
        }
        break;
      }
    }
  }
  renderAll();

  try {
    const snap = await tauriInvoke('resolve_ask', {
      promptId,
      action,
    });
    if (state.mutationEpoch === myEpoch) {
      state.snapshot = snap;
      renderAll();
    }
    showToast(action === 'Allow' ? 'Connection allowed' : 'Connection blocked');
  } catch (err) {
    if (state.mutationEpoch === myEpoch) {
      state.snapshot = prevSnapshot;
      renderAll();
    } else {
      refreshSnapshot(true);
    }
    showToast(`Failed to resolve request: ${err}`);
  } finally {
    state.pendingKeys.delete(key);
    renderAll();
  }
}

// ---------- Rendering ----------
function renderAll() {
  const snap = state.snapshot;
  if (!snap) return;

  // Elevation Banner
  const elevBanner = document.getElementById('elevationBanner');
  elevBanner.classList.toggle('hidden', Boolean(snap.is_elevated));

  // Start with Windows
  const autostartOn = Boolean(snap.autostart_enabled);
  const autoPill = document.getElementById('autostartPill');
  const autoSw = document.getElementById('autostartSwitch');
  if (autoPill && autoSw) {
    autoPill.classList.toggle('is-pending', state.pendingKeys.has('autostart'));
    autoSw.classList.toggle('on-accent', autostartOn);
    autoSw.setAttribute('aria-checked', String(autostartOn));
  }

  // Master Lockdown
  const locked = Boolean(snap.master_lockdown);
  document.getElementById('lockdownBanner').classList.toggle('hidden', !locked);
  const pill = document.getElementById('lockdownPill');
  pill.classList.toggle('active', locked);
  pill.classList.toggle('is-pending', state.pendingKeys.has('lockdown'));
  const sw = document.getElementById('masterLockdownSwitch');
  sw.classList.toggle('on-red', locked);
  sw.setAttribute('aria-checked', String(locked));
  document.getElementById('lockdownStateText').textContent = locked ? 'ACTIVE' : 'Off';

  // Connection badge
  document.getElementById('connBadge').textContent = String(snap.total_active_connections || 0);

  // Ask Queue
  renderAskQueue(snap.pending_asks || []);

  // Right Shield Panel
  renderShieldPanel(snap);

  // Category filter options
  updateCategoryOptions(snap.groups || []);

  // Active View
  if (state.activeTab === 'apps') {
    renderApps();
  } else {
    renderNetwork();
  }
}

function updateCategoryOptions(groups) {
  const select = document.getElementById('categoryFilter');
  if (!select) return;
  const current = select.value || 'all';
  const cats = Array.from(new Set(groups.map((g) => g.category).filter(Boolean))).sort();
  select.innerHTML =
    '<option value="all">All Categories</option>' +
    cats.map((c) => `<option value="${escAttr(c)}">${esc(c)}</option>`).join('');
  if (current === 'all' || cats.includes(current)) {
    select.value = current;
  }
}

function renderAskQueue(asks) {
  const section = document.getElementById('askQueueSection');
  const container = document.getElementById('askCards');
  document.getElementById('askCount').textContent = String(asks.length);

  if (!asks.length) {
    section.classList.add('hidden');
    container.innerHTML = '';
    return;
  }

  section.classList.remove('hidden');
  container.innerHTML = asks
    .map((ask) => {
      const dirLabel = ask.direction === 'Inbound' ? 'Incoming' : 'Outgoing';
      const remote = ask.remote_addr
        ? `${esc(ask.remote_addr)}:${esc(ask.remote_port)}`
        : `Port ${esc(ask.remote_port)}`;
      return `
        <div class="ask-card">
          <div class="ask-card-main">
            <div class="ask-card-title">
              ${esc(ask.exe_name)}
              <span class="meta-badge">${esc(ask.group_name)}</span>
              <span class="proto-pill">${esc(ask.protocol)}</span>
            </div>
            <div class="ask-card-meta">
              ${dirLabel} connection to <span class="mono">${remote}</span> • ${esc(formatTimestamp(ask.timestamp))}
            </div>
          </div>
          <div class="ask-card-actions">
            <button class="btn-allow" onclick="resolveAsk('${escAttr(ask.id)}', 'Allow')">Allow</button>
            <button class="btn-block" onclick="resolveAsk('${escAttr(ask.id)}', 'Block')">Don't Allow</button>
          </div>
        </div>
      `;
    })
    .join('');
}

function renderShieldPanel(snap) {
  const locked = Boolean(snap.master_lockdown);
  const hero = document.getElementById('statusHero');
  hero.classList.toggle('locked', locked);
  document.getElementById('heroBadge').textContent = locked
    ? 'LOCKDOWN ACTIVE'
    : snap.is_elevated
      ? 'SHIELD ACTIVE'
      : 'STANDARD MODE';
  document.getElementById('heroTitle').textContent = locked
    ? 'All Traffic Blocked'
    : 'TrafficPolice Guard';
  document.getElementById('heroSub').textContent = locked
    ? 'Master Lockdown is blocking every incoming and outgoing packet.'
    : snap.is_elevated
      ? 'Windows Firewall rules are actively enforced per application.'
      : 'Monitoring active sockets. Relaunch as Admin to enforce rules.';

  const groups = snap.groups || [];
  let runningCount = 0;
  for (const g of groups) {
    if ((g.children || []).some((c) => c.is_running)) runningCount++;
  }

  document.getElementById('statGroups').textContent = String(groups.length);
  document.getElementById('statRunning').textContent = String(runningCount);
  document.getElementById('statConns').textContent = String(snap.total_active_connections || 0);
  document.getElementById('statAsks').textContent = String((snap.pending_asks || []).length);

  // Mini proxy status
  const proxies = snap.proxies || {};
  const badge = document.getElementById('miniProxyBadge');
  const detail = document.getElementById('miniProxyDetail');
  if (proxies.system_proxy_enabled) {
    badge.textContent = 'Proxy On';
    badge.className = 'status-pill on';
    detail.textContent = proxies.system_proxy_server || 'System proxy configured';
  } else if (proxies.winhttp_proxy || (proxies.env_proxies && proxies.env_proxies.length)) {
    badge.textContent = 'Detected';
    badge.className = 'status-pill on';
    detail.textContent = proxies.winhttp_proxy || proxies.env_proxies[0];
  } else {
    badge.textContent = 'Direct';
    badge.className = 'status-pill off';
    detail.textContent = 'No system or WinHTTP proxy active';
  }
}

function renderApps() {
  const snap = state.snapshot;
  const list = document.getElementById('appList');
  if (!snap) return;

  const query = (document.getElementById('searchBox').value || '').trim().toLowerCase();
  const catFilter = (document.getElementById('categoryFilter') && document.getElementById('categoryFilter').value) || 'all';
  const groups = (snap.groups || []).filter((g) => {
    const children = g.children || [];
    const anyRunning = children.some((c) => c.is_running);

    if (catFilter !== 'all' && g.category !== catFilter) return false;
    if (state.filter === 'running' && !anyRunning) return false;
    if (
      state.filter === 'ask' &&
      g.collective_inbound !== 'Ask' &&
      g.collective_outbound !== 'Ask' &&
      !children.some((c) => c.effective_inbound === 'Ask' || c.effective_outbound === 'Ask')
    ) {
      return false;
    }
    if (
      state.filter === 'blocked' &&
      g.collective_inbound !== 'Block' &&
      g.collective_outbound !== 'Block' &&
      !children.some((c) => c.effective_inbound === 'Block' || c.effective_outbound === 'Block')
    ) {
      return false;
    }

    if (!query) return true;
    if ((g.name || '').toLowerCase().includes(query)) return true;
    if ((g.category || '').toLowerCase().includes(query)) return true;
    if ((g.publisher || '').toLowerCase().includes(query)) return true;
    return children.some(
      (c) =>
        (c.name || '').toLowerCase().includes(query) ||
        (c.exe_path || '').toLowerCase().includes(query)
    );
  });

  if (!groups.length) {
    list.innerHTML = '<div class="empty-state">No matching software groups found.</div>';
    return;
  }

  list.innerHTML = groups.map((g) => renderGroupCard(g)).join('');
}

function renderGroupCard(g) {
  const children = g.children || [];
  const isExpanded = state.expandedGroups.has(g.id);
  const runningChildren = children.filter((c) => c.is_running).length;
  const initials = getInitials(g.name);
  const subText = g.publisher || g.install_location || `${children.length} executable(s)`;

  return `
    <div class="group-card">
      <div class="group-header">
        <div class="group-left" onclick="toggleGroupExpand('${escAttr(g.id)}')">
          <button
            class="chevron-btn ${isExpanded ? 'expanded' : ''}"
            type="button"
            aria-label="Toggle executables"
          >
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
              <polyline points="9 18 15 12 9 6"></polyline>
            </svg>
          </button>
          <div class="app-icon">${esc(initials)}</div>
          <div class="group-info">
            <div class="group-title-row">
              <span class="group-title">${esc(g.name)}</span>
              ${g.category ? `<span class="meta-badge category">${esc(g.category)}</span>` : ''}
              <span class="meta-badge">${children.length} .exe</span>
              ${runningChildren > 0 ? `<span class="meta-badge running">Running (${runningChildren})</span>` : ''}
              ${g.active_connections_count > 0 ? `<span class="meta-badge">${g.active_connections_count} conn</span>` : ''}
            </div>
            <div class="group-sub" title="${escAttr(g.install_location || subText)}">${esc(subText)}</div>
          </div>
        </div>

        <div class="controls-group">
          ${renderGroupSegControl(g.id, 'Inbound', 'Incoming', g.collective_inbound)}
          ${renderGroupSegControl(g.id, 'Outbound', 'Outgoing', g.collective_outbound)}
        </div>
      </div>

      ${isExpanded ? `<div class="children-list">${children.map((c) => renderChildRow(c)).join('')}</div>` : ''}
    </div>
  `;
}

function renderGroupSegControl(groupId, direction, label, activeAction) {
  const actions = ['Allow', 'Block', 'Ask'];
  const isPending = state.pendingKeys.has(`group:${groupId}:${direction}`);
  return `
    <div class="dir-control ${isPending ? 'is-pending' : ''}">
      <span class="dir-label">${label}</span>
      <div class="seg-switch">
        ${actions
          .map((act) => {
            const cls = activeAction === act ? `active-${act.toLowerCase()}` : '';
            return `<button class="seg-btn ${cls}" onclick="setGroupRule('${escAttr(groupId)}', '${direction}', '${act}')">${act}</button>`;
          })
          .join('')}
      </div>
    </div>
  `;
}

function renderChildRow(c) {
  const pids = (c.pids || []).join(', ');
  const connCount = (c.connections || []).length;
  return `
    <div class="child-row">
      <div class="child-left">
        <div class="child-name-row">
          <span class="child-name">${esc(c.name)}</span>
          ${
            c.is_running
              ? `<span class="meta-badge running">PID ${esc(pids || '?')}</span>`
              : `<span class="meta-badge">Idle</span>`
          }
          ${connCount > 0 ? `<span class="meta-badge">${connCount} conn</span>` : ''}
        </div>
        <div class="child-path" title="${escAttr(c.exe_path)}">${esc(c.exe_path)}</div>
      </div>

      <div class="controls-group">
        ${renderChildSegControl(c.exe_path, 'Inbound', 'Incoming', c.inbound_rule, c.effective_inbound)}
        ${renderChildSegControl(c.exe_path, 'Outbound', 'Outgoing', c.outbound_rule, c.effective_outbound)}
      </div>
    </div>
  `;
}

function renderChildSegControl(exePath, direction, label, explicitRule, effectiveRule) {
  const actions = ['Allow', 'Block', 'Ask'];
  const isInherit = explicitRule === null || explicitRule === undefined;
  const isPending = state.pendingKeys.has(`exe:${exePath}:${direction}`);
  return `
    <div class="dir-control ${isPending ? 'is-pending' : ''}">
      <span class="dir-label">${label} (${esc(effectiveRule)})</span>
      <div class="seg-switch">
        ${actions
          .map((act) => {
            const cls = !isInherit && explicitRule === act ? `active-${act.toLowerCase()}` : '';
            return `<button class="seg-btn ${cls}" onclick="setExeRule('${escAttr(exePath)}', '${direction}', '${act}')">${act}</button>`;
          })
          .join('')}
        <button
          class="seg-btn ${isInherit ? 'active-inherit' : ''}"
          title="Inherit collective rule from parent software group"
          onclick="setExeRule('${escAttr(exePath)}', '${direction}', null)"
        >Inherit</button>
      </div>
    </div>
  `;
}

function renderNetwork() {
  const snap = state.snapshot;
  if (!snap) return;

  // Proxies
  const p = snap.proxies || {};
  document.getElementById('proxySystemStatus').textContent = p.system_proxy_enabled
    ? 'Enabled'
    : 'Disabled (Direct)';
  document.getElementById('proxySystemServer').textContent = p.system_proxy_server
    ? `Server: ${p.system_proxy_server}`
    : 'Server: —';
  document.getElementById('proxySystemBypass').textContent = p.proxy_bypass
    ? `Bypass: ${p.proxy_bypass}`
    : '';

  document.getElementById('proxyWinHttp').textContent = p.winhttp_proxy || 'Direct access (no proxy)';

  const envProxies = p.env_proxies || [];
  document.getElementById('proxyEnvCount').textContent = envProxies.length
    ? `${envProxies.length} variable(s)`
    : 'None detected';
  document.getElementById('proxyEnvList').textContent = envProxies.length
    ? envProxies.join(' | ')
    : 'HTTP_PROXY / HTTPS_PROXY / ALL_PROXY';

  // Connections Table
  const query = (document.getElementById('netSearchBox').value || '').trim().toLowerCase();
  const rows = [];
  for (const g of snap.groups || []) {
    for (const c of g.children || []) {
      for (const conn of c.connections || []) {
        rows.push({
          groupName: g.name,
          exeName: c.name,
          conn,
        });
      }
    }
  }

  const filtered = rows.filter((r) => {
    if (!query) return true;
    const c = r.conn;
    return (
      r.groupName.toLowerCase().includes(query) ||
      r.exeName.toLowerCase().includes(query) ||
      (c.protocol || '').toLowerCase().includes(query) ||
      (c.remote_addr || '').toLowerCase().includes(query) ||
      String(c.remote_port || '').includes(query) ||
      (c.local_addr || '').toLowerCase().includes(query) ||
      String(c.local_port || '').includes(query) ||
      (c.state || '').toLowerCase().includes(query)
    );
  });

  const tbody = document.getElementById('netTableBody');
  if (!filtered.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="empty-cell">No matching active connections.</td></tr>';
    return;
  }

  tbody.innerHTML = filtered
    .slice(0, 300)
    .map(({ groupName, exeName, conn }) => {
      const localEp = `${conn.local_addr || '*'}:${conn.local_port || 0}`;
      const remoteEp = conn.remote_addr
        ? `${conn.remote_addr}:${conn.remote_port}`
        : `:${conn.remote_port || '*'}`;
      return `
        <tr>
          <td>
            <strong>${esc(groupName)}</strong>
            <div class="mono" style="color:var(--text-muted)">${esc(exeName)}</div>
          </td>
          <td class="mono">${esc(conn.pid)}</td>
          <td><span class="proto-pill">${esc(conn.protocol)}</span></td>
          <td class="mono">${esc(localEp)}</td>
          <td class="mono">${esc(remoteEp)}</td>
          <td>${esc(conn.state || '—')}</td>
        </tr>
      `;
    })
    .join('');
}

// ---------- Helpers ----------
function formatTimestamp(ts) {
  if (typeof ts === 'number' && ts > 0) {
    return new Date(ts * 1000).toLocaleTimeString();
  }
  return ts ? String(ts) : 'Just now';
}

function getInitials(name) {
  const parts = String(name || 'TP').trim().split(/\s+/);
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
  return String(name || 'TP').slice(0, 2).toUpperCase();
}

function esc(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escAttr(val) {
  return String(val ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/'/g, "\\'")
    .replace(/"/g, '&quot;');
}

// ---------- Browser Preview Mock Fallback ----------
const mockState = {
  is_elevated: false,
  master_lockdown: false,
  proxies: {
    system_proxy_enabled: false,
    system_proxy_server: null,
    proxy_bypass: null,
    env_proxies: [],
    winhttp_proxy: null,
  },
  pending_asks: [
    {
      id: 'ask-1',
      exe_path: 'C:\\Program Files\\Rhino 8\\System\\Rhino.exe',
      exe_name: 'Rhino.exe',
      group_name: 'Rhino 8',
      direction: 'Outbound',
      remote_addr: '52.21.14.88',
      remote_port: 443,
      protocol: 'TCP',
      timestamp: 'Just now',
    },
  ],
  groups: [
    {
      id: 'rhino-8',
      name: 'Rhino 8',
      publisher: 'Robert McNeel & Associates',
      install_location: 'C:\\Program Files\\Rhino 8',
      collective_inbound: 'Block',
      collective_outbound: 'Ask',
      active_connections_count: 2,
      children: [
        {
          id: 'rhino-exe',
          name: 'Rhino.exe',
          exe_path: 'C:\\Program Files\\Rhino 8\\System\\Rhino.exe',
          pids: [14220],
          inbound_rule: null,
          outbound_rule: null,
          effective_inbound: 'Block',
          effective_outbound: 'Ask',
          is_running: true,
          connections: [
            {
              protocol: 'TCP',
              local_addr: '192.168.1.42',
              local_port: 54120,
              remote_addr: '52.21.14.88',
              remote_port: 443,
              state: 'SYN_SENT',
              pid: 14220,
              exe_path: 'C:\\Program Files\\Rhino 8\\System\\Rhino.exe',
            },
          ],
        },
        {
          id: 'rhino-updater',
          name: 'McNeelUpdate.exe',
          exe_path: 'C:\\Program Files\\Rhino 8\\System\\McNeelUpdate.exe',
          pids: [],
          inbound_rule: 'Block',
          outbound_rule: 'Block',
          effective_inbound: 'Block',
          effective_outbound: 'Block',
          is_running: false,
          connections: [],
        },
      ],
    },
  ],
  total_active_connections: 1,
};

function mockInvoke(cmd, args) {
  if (cmd === 'get_snapshot') return structuredClone(mockState);
  if (cmd === 'set_master_lockdown') {
    mockState.master_lockdown = Boolean(args.enabled);
    return structuredClone(mockState);
  }
  if (cmd === 'set_group_rule') {
    const g = mockState.groups.find((x) => x.id === args.groupId);
    if (g) {
      if (args.direction === 'Inbound') g.collective_inbound = args.action;
      else g.collective_outbound = args.action;
      for (const c of g.children) {
        c.effective_inbound = c.inbound_rule || g.collective_inbound;
        c.effective_outbound = c.outbound_rule || g.collective_outbound;
      }
    }
    return structuredClone(mockState);
  }
  if (cmd === 'set_exe_rule') {
    for (const g of mockState.groups) {
      const c = g.children.find((x) => x.exe_path === args.exePath);
      if (c) {
        if (args.direction === 'Inbound') c.inbound_rule = args.action;
        else c.outbound_rule = args.action;
        c.effective_inbound = c.inbound_rule || g.collective_inbound;
        c.effective_outbound = c.outbound_rule || g.collective_outbound;
      }
    }
    return structuredClone(mockState);
  }
  if (cmd === 'resolve_ask') {
    mockState.pending_asks = mockState.pending_asks.filter((a) => a.id !== args.promptId);
    return structuredClone(mockState);
  }
  if (cmd === 'relaunch_as_admin') {
    showToast('Relaunch as Admin is only available in the desktop app.');
    return null;
  }
  if (cmd === 'get_app_version') return '1.0.1';
  if (cmd === 'set_autostart') {
    mockState.autostart_enabled = Boolean(args.enabled);
    return mockState.autostart_enabled;
  }
  if (cmd === 'check_and_stage_update') {
    return {
      current_version: '1.0.1',
      available: false,
      remote_version: null,
      source: '',
      message: "You're up to date (v1.0.1)",
    };
  }
  if (cmd === 'restart_with_staged_update') {
    return 'Restart is only available in the desktop app.';
  }
  return null;
}

// ---------- Self-Updater ----------
async function loadAppVersion() {
  try {
    const ver = await tauriInvoke('get_app_version');
    if (ver) {
      state.appVersion = ver;
      const pill = document.getElementById('versionPill');
      const modalVer = document.getElementById('modalCurrentVersion');
      if (pill) pill.textContent = `v${ver}`;
      if (modalVer) modalVer.textContent = `v${ver}`;
    }
  } catch (err) {
    console.warn('Could not load app version:', err);
  }
}

function openUpdateModal() {
  const modal = document.getElementById('updateModal');
  document.getElementById('applyUpdateBtn').classList.add('hidden');
  modal.classList.remove('hidden');
  runCheckAndStageUpdate();
}

function closeUpdateModal() {
  document.getElementById('updateModal').classList.add('hidden');
}

async function runCheckAndStageUpdate() {
  const titleEl = document.getElementById('updateStatusTitle');
  const msgEl = document.getElementById('updateStatusMsg');
  const applyBtn = document.getElementById('applyUpdateBtn');
  const checkBtn = document.getElementById('checkUpdateNowBtn');

  checkBtn.disabled = true;
  applyBtn.classList.add('hidden');
  titleEl.textContent = 'Checking for updates...';
  msgEl.textContent = 'Please wait while TrafficPolice checks for a newer release.';

  try {
    const res = await tauriInvoke('check_and_stage_update');
    if (res.available) {
      const verLabel = res.remote_version ? ` (v${res.remote_version})` : '';
      titleEl.textContent = `Your app has been updated${verLabel}`;
      msgEl.textContent = res.message || 'The new version has been downloaded and is ready.';
      applyBtn.classList.remove('hidden');
    } else {
      titleEl.textContent = `You're up to date (v${res.current_version || state.appVersion})`;
      msgEl.textContent = res.message || 'No newer version is available.';
    }
  } catch (err) {
    titleEl.textContent = 'Update Check Failed';
    msgEl.textContent = String(err);
  } finally {
    checkBtn.disabled = false;
  }
}

async function runRestartWithStagedUpdate() {
  const titleEl = document.getElementById('updateStatusTitle');
  const msgEl = document.getElementById('updateStatusMsg');
  const applyBtn = document.getElementById('applyUpdateBtn');

  applyBtn.disabled = true;
  titleEl.textContent = 'Restarting TrafficPolice...';
  msgEl.textContent = 'Applying update and relaunching...';

  try {
    await tauriInvoke('restart_with_staged_update');
  } catch (err) {
    applyBtn.disabled = false;
    titleEl.textContent = 'Restart Failed';
    msgEl.textContent = String(err);
  }
}

// ---------- Boot ----------
window.addEventListener('DOMContentLoaded', () => {
  initTheme();
  loadAppVersion();
  refreshSnapshot(false);
  state.pollTimer = setInterval(() => refreshSnapshot(false), 2000);
});
