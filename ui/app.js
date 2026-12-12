// TrafficPolice v1.0.2 — Obsidian Dot-Matrix + Mica Clarity Frontend

var state = {
  snapshot: null,
  appVersion: '1.1.11',
  activeTab: 'firewall',
  filter: 'all',
  sortKey: 'traffic',
  sortDir: 'desc',
  openMenuContext: null,
  expandedGroups: new Set(),
  pollTimer: null,
  telemetryTimer: null,
  isPolling: false,
  telemetryInFlight: false,
  mutationEpoch: 0,
  pendingKeys: new Set(),
  connHistory: [],
  iconCache: new Map(),
  iconPending: new Set(),
};

async function windowMinimize() {
  try { await tauriInvoke('window_minimize'); } catch (_) {}
}

async function windowToggleMaximize() {
  try { await tauriInvoke('window_toggle_maximize'); } catch (_) {}
}

async function windowHideToTray() {
  try { await tauriInvoke('window_hide_to_tray'); } catch (_) {}
}

const isTauri = () => Boolean(window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke);

async function tauriInvoke(cmd, args = {}) {
  if (isTauri()) {
    return await window.__TAURI__.core.invoke(cmd, args);
  }
  return mockInvoke(cmd, args);
}

// ---------- Interactive Dot-Matrix Background ----------
function initDotMatrix() {
  const canvas = document.getElementById('dotCanvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  let width = 0;
  let height = 0;
  let dpr = 1;
  const spacing = 18;
  const radius = 145;
  const mouse = { x: -9999, y: -9999, active: false };

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  window.addEventListener('resize', resize);
  window.addEventListener('mousemove', (e) => {
    mouse.x = e.clientX;
    mouse.y = e.clientY;
    mouse.active = true;
  });
  window.addEventListener('mouseleave', () => {
    mouse.active = false;
  });

  resize();

  function draw() {
    ctx.clearRect(0, 0, width, height);
    const isDark = document.body.classList.contains('dark');

    // Subtle red radial ambient glow under cursor
    if (mouse.active) {
      const grad = ctx.createRadialGradient(mouse.x, mouse.y, 0, mouse.x, mouse.y, radius);
      grad.addColorStop(0, isDark ? 'rgba(239, 68, 68, 0.16)' : 'rgba(239, 68, 68, 0.10)');
      grad.addColorStop(0.55, isDark ? 'rgba(239, 68, 68, 0.05)' : 'rgba(239, 68, 68, 0.03)');
      grad.addColorStop(1, 'rgba(239, 68, 68, 0)');
      ctx.fillStyle = grad;
      ctx.fillRect(mouse.x - radius, mouse.y - radius, radius * 2, radius * 2);
    }

    const baseAlpha = isDark ? 0.22 : 0.16;
    for (let y = spacing / 2; y < height; y += spacing) {
      for (let x = spacing / 2; x < width; x += spacing) {
        let dotR = 1.15;
        let r = 16;
        let g = 185;
        let b = 129;
        let a = baseAlpha;

        if (mouse.active) {
          const dx = x - mouse.x;
          const dy = y - mouse.y;
          const dist = Math.hypot(dx, dy);
          if (dist < radius) {
            const t = 1 - dist / radius;
            const ease = t * t;
            // Blend emerald (#10b981 -> 16,185,129) to red (#ef4444 -> 239,68,68)
            r = Math.round(16 + (239 - 16) * ease);
            g = Math.round(185 + (68 - 185) * ease);
            b = Math.round(129 + (68 - 129) * ease);
            a = baseAlpha + ease * (isDark ? 0.72 : 0.62);
            dotR = 1.15 + ease * 1.45;
          }
        }

        ctx.fillStyle = `rgba(${r}, ${g}, ${b}, ${a.toFixed(3)})`;
        ctx.beginPath();
        ctx.arc(x, y, dotR, 0, Math.PI * 2);
        ctx.fill();
      }
    }

    requestAnimationFrame(draw);
  }

  requestAnimationFrame(draw);
}

// ---------- Theme (Dark by default) ----------
function initTheme() {
  const saved = localStorage.getItem('tp_theme');
  if (saved === 'light') {
    document.body.classList.remove('dark');
  } else {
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
  if (icon) icon.textContent = isDark ? '🌙' : '☀️';
  if (label) label.textContent = isDark ? 'Dark' : 'Light';
}

// ---------- Navigation & Filters ----------
const TAB_META = {
  firewall: {
    title: 'Apps & Firewall',
    sub: 'Control per-app Windows Firewall rules, live bandwidth, and network permissions.',
  },
  network: {
    title: 'Proxies & Networks',
    sub: 'Inspect Windows proxies and live TCP/UDP sockets per application.',
  },
  settings: {
    title: 'Settings',
    sub: 'Configure boot auto-start, appearance, and updates.',
  },
  about: {
    title: 'About TrafficPolice',
    sub: 'Portable Windows 11 firewall and network monitor.',
  },
};

function switchTab(tab) {
  state.activeTab = tab;
  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === tab);
  });

  const meta = TAB_META[tab] || TAB_META.firewall;
  document.getElementById('pageTitle').textContent = meta.title;
  document.getElementById('pageSubtitle').textContent = meta.sub;

  const isAppsView = tab === 'firewall';
  document.getElementById('viewApps').classList.toggle('hidden', !isAppsView);
  document.getElementById('viewNetwork').classList.toggle('hidden', tab !== 'network');
  document.getElementById('viewSettings').classList.toggle('hidden', tab !== 'settings');
  document.getElementById('viewAbout').classList.toggle('hidden', tab !== 'about');

  if (tab === 'network') renderNetwork();
  if (isAppsView) renderApps();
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

// ---------- Actions (Optimistic UI + Poll/Click Protection) ----------
async function refreshSnapshot(manual = false) {
  if (state.isPolling) return;
  if (!manual && state.pendingKeys.size > 0) return;
  state.isPolling = true;
  const startEpoch = state.mutationEpoch;
  try {
    const snap = await tauriInvoke('get_snapshot');
    if (state.mutationEpoch === startEpoch && state.pendingKeys.size === 0) {
      state.snapshot = snap;
      const totalConns = snap.total_active_connections || 0;
      state.connHistory.push(totalConns);
      if (state.connHistory.length > 12) state.connHistory.shift();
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

  // Elevation Banner & Firewall Pill
  document.getElementById('elevationBanner').classList.toggle('hidden', Boolean(snap.is_elevated));
  const locked = Boolean(snap.master_lockdown);

  const fwPill = document.getElementById('firewallStatusPill');
  const fwText = document.getElementById('firewallStatusText');
  if (locked) {
    fwPill.className = 'fw-status-pill locked';
    fwText.textContent = 'Lockdown: Active';
  } else if (snap.is_elevated) {
    fwPill.className = 'fw-status-pill';
    fwText.textContent = 'Firewall: Active';
  } else {
    fwPill.className = 'fw-status-pill warn';
    fwText.textContent = 'Firewall: Read-Only';
  }

  // Start with Windows (Settings)
  const autostartOn = Boolean(snap.autostart_enabled);
  const autoSw = document.getElementById('autostartSwitch');
  if (autoSw) {
    autoSw.classList.toggle('is-pending', state.pendingKeys.has('autostart'));
    autoSw.classList.toggle('on-accent', autostartOn);
    autoSw.setAttribute('aria-checked', String(autostartOn));
  }

  // Master Lockdown
  document.getElementById('lockdownBanner').classList.toggle('hidden', !locked);
  const pill = document.getElementById('lockdownPill');
  pill.classList.toggle('active', locked);
  pill.classList.toggle('is-pending', state.pendingKeys.has('lockdown'));
  const sw = document.getElementById('masterLockdownSwitch');
  sw.classList.toggle('on-red', locked);
  sw.setAttribute('aria-checked', String(locked));
  document.getElementById('lockdownStateText').textContent = locked ? 'ACTIVE' : 'OFF';

  // Connection badge & KPIs
  document.getElementById('connBadge').textContent = String(snap.total_active_connections || 0);
  renderKpis(snap);

  // Ask Queue
  renderAskQueue(snap.pending_asks || []);

  // Category filter options
  updateCategoryOptions(snap.groups || []);

  // Active View
  if (state.activeTab === 'firewall') {
    renderApps();
  } else if (state.activeTab === 'network') {
    renderNetwork();
  }
}

function renderKpis(snap) {
  const groups = snap.groups || [];
  let runningCount = 0;
  for (const g of groups) {
    if ((g.children || []).some((c) => c.is_running)) runningCount++;
  }

  document.getElementById('statGroups').textContent = String(groups.length);
  document.getElementById('statRunning').textContent = String(runningCount);
  document.getElementById('statConns').textContent = String(snap.total_active_connections || 0);
  document.getElementById('statAsks').textContent = String((snap.pending_asks || []).length);

  const rx = Number(snap.total_rx_kbps || 0);
  const tx = Number(snap.total_tx_kbps || 0);
  const tpEl = document.getElementById('statThroughput');
  if (tpEl) {
    tpEl.textContent = `↓ ${formatRate(rx)} • ↑ ${formatRate(tx)}`;
  }

  const history = (snap.total_history_kbps && snap.total_history_kbps.length >= 2)
    ? snap.total_history_kbps
    : state.connHistory;
  const svg = document.getElementById('totalSparkline');
  if (svg && history.length >= 2) {
    const pts = buildSparklinePoints(history, 88, 26);
    svg.innerHTML = `<polyline fill="none" stroke="#3b82f6" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" points="${pts}"></polyline>`;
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
          <div>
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

function renderApps() {
  const snap = state.snapshot;
  const list = document.getElementById('appList');
  if (!snap || !list) return;

  const query = (document.getElementById('searchBox').value || '').trim().toLowerCase();
  const catFilter = (document.getElementById('categoryFilter') && document.getElementById('categoryFilter').value) || 'all';

  let groups = (snap.groups || []).filter((g) => {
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

  groups = sortGroups(groups);

  if (!groups.length) {
    list.innerHTML = '<div class="empty-state">No matching software groups found.</div>';
    return;
  }

  list.innerHTML = groups.map((g) => renderGroupRow(g)).join('');
  ensureIconsForGroups(groups);
}

function setSort(key) {
  if (state.sortKey === key) {
    state.sortDir = state.sortDir === 'asc' ? 'desc' : 'asc';
  } else {
    state.sortKey = key;
    state.sortDir = key === 'app' ? 'asc' : 'desc';
  }
  updateSortHeaders();
  renderApps();
}

function updateSortHeaders() {
  const keys = ['app', 'incoming', 'outgoing', 'traffic'];
  for (const k of keys) {
    const btn = document.querySelector(`.sort-header[data-sort="${k}"]`);
    const ind = document.getElementById(`sortInd-${k}`);
    if (btn) btn.classList.toggle('is-sorted', state.sortKey === k);
    if (ind) ind.textContent = state.sortKey === k ? (state.sortDir === 'asc' ? '▲' : '▼') : '';
  }
}

function ruleRank(action) {
  if (action === 'Block') return 0;
  if (action === 'Ask') return 1;
  return 2;
}

function groupCurrentKbps(g) {
  const hist = g.traffic_history_kbps || [];
  return hist.length ? Number(hist[hist.length - 1] || 0) : 0;
}

function sortGroups(groups) {
  const dir = state.sortDir === 'asc' ? 1 : -1;
  return [...groups].sort((a, b) => {
    let cmp = 0;
    if (state.sortKey === 'app') {
      cmp = (a.name || '').localeCompare(b.name || '', undefined, { sensitivity: 'base' });
    } else if (state.sortKey === 'incoming') {
      cmp = ruleRank(a.collective_inbound) - ruleRank(b.collective_inbound);
    } else if (state.sortKey === 'outgoing') {
      cmp = ruleRank(a.collective_outbound) - ruleRank(b.collective_outbound);
    } else {
      const ka = groupCurrentKbps(a);
      const kb = groupCurrentKbps(b);
      if (ka !== kb) cmp = ka - kb;
      else if ((a.active_connections_count || 0) !== (b.active_connections_count || 0)) {
        cmp = (a.active_connections_count || 0) - (b.active_connections_count || 0);
      } else {
        cmp = Number(a.bytes_total || 0) - Number(b.bytes_total || 0);
      }
    }
    if (cmp !== 0) return cmp * dir;
    return (a.name || '').localeCompare(b.name || '', undefined, { sensitivity: 'base' });
  });
}

async function ensureIconsForGroups(groups) {
  if (!isTauri()) return;
  const toFetch = [];
  for (const g of groups) {
    const children = g.children || [];
    const primary = children.find((c) => c.is_running) || children[0];
    if (primary && primary.exe_path && !state.iconCache.has(primary.exe_path) && !state.iconPending.has(primary.exe_path)) {
      toFetch.push(primary.exe_path);
    }
    if (state.expandedGroups.has(g.id)) {
      for (const c of children) {
        if (c.exe_path && !state.iconCache.has(c.exe_path) && !state.iconPending.has(c.exe_path)) {
          toFetch.push(c.exe_path);
        }
      }
    }
    if (toFetch.length >= 40) break;
  }

  const unique = Array.from(new Set(toFetch));
  if (!unique.length) return;
  unique.forEach((p) => state.iconPending.add(p));

  try {
    const map = await tauriInvoke('get_exe_icons', { paths: unique });
    let updated = false;
    for (const p of unique) {
      const dataUrl = (map && map[p]) || null;
      if (dataUrl) updated = true;
      state.iconCache.set(p, dataUrl);
      state.iconPending.delete(p);
    }
    if (updated && state.activeTab === 'firewall') {
      renderApps();
    }
  } catch (err) {
    unique.forEach((p) => state.iconPending.delete(p));
  }
}

function getGroupIconHtml(g) {
  const children = g.children || [];
  const primary = children.find((c) => c.is_running) || children[0];
  if (primary && primary.exe_path) {
    const src = state.iconCache.get(primary.exe_path);
    if (src) {
      return `<div class="app-icon"><img class="app-icon-img" src="${src}" alt="" /></div>`;
    }
  }
  return `<div class="app-icon">${esc(getInitials(g.name))}</div>`;
}

function formatRate(kbps) {
  const n = Number(kbps || 0);
  if (n >= 1024) return `${(n / 1024).toFixed(1)} MB/s`;
  if (n >= 1) return `${n.toFixed(1)} KB/s`;
  if (n > 0.05) return `${n.toFixed(1)} KB/s`;
  return '0 KB/s';
}

function formatBytes(bytes) {
  const b = Number(bytes || 0);
  if (b >= 1073741824) return `${(b / 1073741824).toFixed(2)} GB`;
  if (b >= 1048576) return `${(b / 1048576).toFixed(1)} MB`;
  if (b >= 1024) return `${(b / 1024).toFixed(0)} KB`;
  return `${b} B`;
}

function renderGroupRow(g) {
  const children = g.children || [];
  const isExpanded = state.expandedGroups.has(g.id);
  const runningChildren = children.filter((c) => c.is_running).length;
  const subParts = [];
  if (g.active_connections_count > 0) subParts.push(`${g.active_connections_count} conn`);
  if (g.bytes_total > 0) subParts.push(formatBytes(g.bytes_total));
  if (g.publisher) subParts.push(g.publisher);
  else if (g.install_location) subParts.push(g.install_location);
  else subParts.push(`${children.length} executable(s)`);

  const hist = g.traffic_history_kbps || [];
  const latestKbps = hist.length ? hist[hist.length - 1] : 0;
  const sparkPts = hist.length >= 2
    ? buildSparklinePoints(hist, 56, 18)
    : rowSparklinePoints(g.active_connections_count || 0);
  const hasTraffic = latestKbps > 0.05 || (g.active_connections_count || 0) > 0;

  return `
    <div class="group-block" data-group-id="${escAttr(g.id)}">
      <div class="group-row">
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
          ${getGroupIconHtml(g)}
          <div class="group-info">
            <div class="group-title-row">
              <span class="group-title">${esc(g.name)}</span>
              ${g.category ? `<span class="meta-badge category">${esc(g.category)}</span>` : ''}
              <span class="meta-badge">${children.length}.exe</span>
              <span class="meta-badge running tp-group-running ${runningChildren > 0 ? '' : 'hidden'}">Running (${runningChildren})</span>
            </div>
            <div class="group-sub" title="${escAttr(g.install_location || '')}">${esc(subParts.join(' • '))}</div>
          </div>
        </div>

        <div class="dir-cell">
          ${renderGroupSelect(g.id, 'Inbound', g.collective_inbound)}
        </div>

        <div class="dir-cell">
          ${renderGroupSelect(g.id, 'Outbound', g.collective_outbound)}
        </div>

        <div class="conn-cell">
          <div class="conn-stack">
            <span><span class="conn-num tp-group-conns">${g.active_connections_count || 0}</span> <span class="conn-unit">conn</span></span>
            <span class="conn-rate tp-group-rate">${latestKbps > 0.05 ? formatRate(latestKbps) : (g.bytes_total > 0 ? formatBytes(g.bytes_total) : '0 KB/s')}</span>
          </div>
          <svg class="row-sparkline tp-group-sparkline" viewBox="0 0 56 18" preserveAspectRatio="none">
            <polyline fill="none" stroke="${hasTraffic ? '#3b82f6' : '#475569'}" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" points="${sparkPts}"></polyline>
          </svg>
        </div>
      </div>

      ${isExpanded ? `<div class="children-list">${children.map((c) => renderChildRow(c)).join('')}</div>` : ''}
    </div>
  `;
}

function renderGroupSelect(groupId, direction, activeAction) {
  const isPending = state.pendingKeys.has(`group:${groupId}:${direction}`);
  const cls = `rule-${String(activeAction || 'Ask').toLowerCase()}`;
  return `
    <button
      type="button"
      class="rule-pill-btn ${cls} ${isPending ? 'is-pending' : ''}"
      aria-label="${direction} rule"
      onclick="openRuleMenu(event, 'group', '${escAttr(groupId)}', '${direction}', '${escAttr(activeAction)}', '${escAttr(activeAction)}')"
    >
      <span class="rule-pill-main"><span class="rule-dot"></span><span>${esc(activeAction)}</span></span>
      <svg class="rule-chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"></polyline></svg>
    </button>
  `;
}

function renderChildRow(c) {
  const pids = (c.pids || []).join(', ');
  const connCount = (c.connections || []).length;
  const iconSrc = c.exe_path ? state.iconCache.get(c.exe_path) : null;
  const iconHtml = iconSrc
    ? `<img class="child-icon-img" src="${iconSrc}" alt="" />`
    : `<div class="exe-badge">EXE</div>`;
  return `
    <div class="child-row">
      <div class="child-left">
        ${iconHtml}
        <div class="child-meta">
          <div class="child-name-row">
            <span class="child-name">${esc(c.name)}</span>
            ${
              c.is_running
                ? `<span class="meta-badge running">PID ${esc(pids || '?')}</span>`
                : `<span class="meta-badge">Idle</span>`
            }
          </div>
          <div class="child-path" title="${escAttr(c.exe_path)}">${esc(c.exe_path)}</div>
        </div>
      </div>

      <div class="dir-cell">
        ${renderChildSelect(c.exe_path, 'Inbound', c.inbound_rule, c.effective_inbound)}
      </div>

      <div class="dir-cell">
        ${renderChildSelect(c.exe_path, 'Outbound', c.outbound_rule, c.effective_outbound)}
      </div>

      <div class="conn-cell">
        <span><span class="conn-num">${connCount}</span> <span class="conn-unit">conn</span></span>
      </div>
    </div>
  `;
}

function renderChildSelect(exePath, direction, explicitRule, effectiveRule) {
  const isInherit = explicitRule === null || explicitRule === undefined;
  const isPending = state.pendingKeys.has(`exe:${exePath}:${direction}`);
  const currentVal = isInherit ? 'Inherit' : explicitRule;
  const label = isInherit ? `Inherit (${effectiveRule})` : explicitRule;
  const cls = isInherit
    ? `rule-inherit rule-${String(effectiveRule || 'Ask').toLowerCase()}`
    : `rule-${String(explicitRule).toLowerCase()}`;

  return `
    <button
      type="button"
      class="rule-pill-btn ${cls} ${isPending ? 'is-pending' : ''}"
      aria-label="${direction} executable rule"
      onclick="openRuleMenu(event, 'exe', '${escAttr(exePath)}', '${direction}', '${escAttr(currentVal)}', '${escAttr(effectiveRule)}')"
    >
      <span class="rule-pill-main"><span class="rule-dot"></span><span>${esc(label)}</span></span>
      <svg class="rule-chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"></polyline></svg>
    </button>
  `;
}

function openRuleMenu(event, kind, targetId, direction, currentVal, effectiveVal) {
  event.stopPropagation();
  const menu = document.getElementById('ruleDropdownMenu');
  if (!menu) return;

  if (
    !menu.classList.contains('hidden') &&
    state.openMenuContext &&
    state.openMenuContext.kind === kind &&
    state.openMenuContext.targetId === targetId &&
    state.openMenuContext.direction === direction
  ) {
    closeRuleMenu();
    return;
  }

  state.openMenuContext = { kind, targetId, direction };
  const options =
    kind === 'exe'
      ? [
          { val: 'Inherit', label: `Inherit (${effectiveVal})`, cls: 'opt-inherit' },
          { val: 'Allow', label: 'Allow', cls: 'opt-allow' },
          { val: 'Ask', label: 'Ask', cls: 'opt-ask' },
          { val: 'Block', label: 'Block', cls: 'opt-block' },
        ]
      : [
          { val: 'Allow', label: 'Allow', cls: 'opt-allow' },
          { val: 'Ask', label: 'Ask', cls: 'opt-ask' },
          { val: 'Block', label: 'Block', cls: 'opt-block' },
        ];

  menu.innerHTML = options
    .map(
      (opt) => `
        <button
          type="button"
          class="rule-menu-item ${opt.cls} ${currentVal === opt.val ? 'is-active' : ''}"
          onclick="selectRuleMenuOption('${escAttr(opt.val)}')"
        >
          <span class="rule-menu-item-left"><span class="rule-dot"></span><span>${esc(opt.label)}</span></span>
          <span class="rule-menu-check">${currentVal === opt.val ? '✓' : ''}</span>
        </button>
      `
    )
    .join('');

  menu.classList.remove('hidden');
  const rect = event.currentTarget.getBoundingClientRect();
  const menuRect = menu.getBoundingClientRect();
  const top = rect.bottom + 6 + menuRect.height > window.innerHeight ? Math.max(8, rect.top - menuRect.height - 6) : rect.bottom + 6;
  const left = Math.min(window.innerWidth - menuRect.width - 10, Math.max(8, rect.left + rect.width / 2 - menuRect.width / 2));
  menu.style.top = `${top}px`;
  menu.style.left = `${left}px`;
}

function closeRuleMenu() {
  const menu = document.getElementById('ruleDropdownMenu');
  if (menu) menu.classList.add('hidden');
  state.openMenuContext = null;
}

function selectRuleMenuOption(val) {
  const ctx = state.openMenuContext;
  closeRuleMenu();
  if (!ctx) return;
  if (ctx.kind === 'group') {
    setGroupRule(ctx.targetId, ctx.direction, val);
  } else {
    setExeRule(ctx.targetId, ctx.direction, val === 'Inherit' ? null : val);
  }
}

document.addEventListener('click', (e) => {
  const menu = document.getElementById('ruleDropdownMenu');
  if (menu && !menu.classList.contains('hidden') && !menu.contains(e.target) && !e.target.closest('.rule-pill-btn')) {
    closeRuleMenu();
  }
});

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') closeRuleMenu();
});

function renderNetwork() {
  const snap = state.snapshot;
  if (!snap) return;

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
function buildSparklinePoints(values, w, h) {
  const max = Math.max(...values, 1);
  const min = Math.min(...values, 0);
  const span = Math.max(max - min, 1);
  return values
    .map((v, i) => {
      const x = ((i / Math.max(values.length - 1, 1)) * w).toFixed(1);
      const y = (h - 3 - ((v - min) / span) * (h - 6)).toFixed(1);
      return `${x},${y}`;
    })
    .join(' ');
}

function rowSparklinePoints(conns) {
  if (conns <= 0) return '0,15 14,15 28,15 42,15 56,15';
  const base = [14, 11, 13, 8, 12, 6, 9];
  return base
    .map((y, i) => `${((i / 6) * 56).toFixed(1)},${Math.max(3, Math.min(16, y - (conns % 4))).toFixed(1)}`)
    .join(' ');
}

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

// ---------- Self-Updater ----------
async function loadAppVersion() {
  try {
    const ver = await tauriInvoke('get_app_version');
    if (ver) {
      state.appVersion = ver;
      ['versionPill', 'modalCurrentVersion', 'settingsVersion', 'aboutVersion'].forEach((id) => {
        const el = document.getElementById(id);
        if (el) el.textContent = `v${ver}`;
      });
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

// ---------- Browser Preview Mock Fallback ----------
const mockState = {
  is_elevated: true,
  master_lockdown: false,
  autostart_enabled: true,
  proxies: {
    system_proxy_enabled: false,
    system_proxy_server: null,
    proxy_bypass: null,
    env_proxies: [],
    winhttp_proxy: null,
  },
  pending_asks: [],
  groups: [
    {
      id: 'smart-connect',
      name: 'Smart Connect',
      category: 'Installed Apps',
      publisher: '(C) Motorola',
      install_location: 'C:\\Program Files\\Motorola\\Smart Connect',
      collective_inbound: 'Allow',
      collective_outbound: 'Allow',
      active_connections_count: 86,
      children: [
        {
          id: 'sc-exe',
          name: 'SmartConnect.exe',
          exe_path: 'C:\\Program Files\\Motorola\\Smart Connect\\SmartConnect.exe',
          pids: [14220],
          inbound_rule: 'Allow',
          outbound_rule: 'Allow',
          effective_inbound: 'Allow',
          effective_outbound: 'Allow',
          is_running: true,
          connections: new Array(52).fill({
            protocol: 'TCP',
            local_addr: '192.168.1.42',
            local_port: 54120,
            remote_addr: '52.21.14.88',
            remote_port: 443,
            state: 'ESTABLISHED',
            pid: 14220,
          }),
        },
        {
          id: 'sc-service',
          name: 'sc_service.exe',
          exe_path: 'C:\\Program Files\\Motorola\\Smart Connect\\sc_service.exe',
          pids: [15890],
          inbound_rule: 'Ask',
          outbound_rule: 'Block',
          effective_inbound: 'Ask',
          effective_outbound: 'Block',
          is_running: true,
          connections: new Array(34).fill({
            protocol: 'TCP',
            local_addr: '192.168.1.42',
            local_port: 54121,
            remote_addr: '52.21.14.88',
            remote_port: 443,
            state: 'ESTABLISHED',
            pid: 15890,
          }),
        },
      ],
    },
  ],
  total_active_connections: 86,
};

function mockInvoke(cmd, args) {
  if (cmd === 'get_snapshot') return structuredClone(mockState);
  if (cmd === 'set_master_lockdown') {
    mockState.master_lockdown = Boolean(args.enabled);
    return structuredClone(mockState);
  }
  if (cmd === 'set_autostart') {
    mockState.autostart_enabled = Boolean(args.enabled);
    return mockState.autostart_enabled;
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
  if (cmd === 'get_app_version') return '1.0.4';
  if (cmd === 'get_live_telemetry') {
    return {
      total_active_connections: mockState.total_active_connections,
      total_rx_kbps: 12.4,
      total_tx_kbps: 3.1,
      total_history_kbps: [4, 7, 12, 9, 15, 11, 14, 15.5],
      groups: {},
    };
  }
  if (cmd === 'check_and_stage_update') {
    return {
      current_version: '1.0.4',
      available: false,
      remote_version: null,
      source: '',
      message: "You're up to date (v1.0.4)",
    };
  }
  if (cmd === 'restart_with_staged_update') {
    return 'Restart is only available in the desktop app.';
  }
  return null;
}

// ---------- 100ms Real-Time Telemetry Patching ----------
async function pollLiveTelemetry() {
  if (state.telemetryInFlight || !state.snapshot) return;
  state.telemetryInFlight = true;
  try {
    const t = await tauriInvoke('get_live_telemetry');
    if (!t) return;

    const connsEl = document.getElementById('statConns');
    if (connsEl) connsEl.textContent = String(t.total_active_connections || 0);
    const badgeEl = document.getElementById('connBadge');
    if (badgeEl) badgeEl.textContent = String(t.total_active_connections || 0);

    const tpEl = document.getElementById('statThroughput');
    if (tpEl) {
      tpEl.textContent = `↓ ${formatRate(t.total_rx_kbps)} • ↑ ${formatRate(t.total_tx_kbps)}`;
    }

    const totalSvg = document.getElementById('totalSparkline');
    if (totalSvg && t.total_history_kbps && t.total_history_kbps.length >= 2) {
      const pts = buildSparklinePoints(t.total_history_kbps, 88, 26);
      const poly = totalSvg.querySelector('polyline');
      if (poly) poly.setAttribute('points', pts);
    }

    if (state.activeTab === 'firewall' && t.groups) {
      document.querySelectorAll('.group-block[data-group-id]').forEach((block) => {
        const gid = block.getAttribute('data-group-id');
        const gt = t.groups[gid];
        if (!gt) return;

        const runEl = block.querySelector('.tp-group-running');
        if (runEl) {
          if (gt.running_count > 0) {
            runEl.textContent = `Running (${gt.running_count})`;
            runEl.classList.remove('hidden');
          } else {
            runEl.classList.add('hidden');
          }
        }

        const cEl = block.querySelector('.tp-group-conns');
        if (cEl) cEl.textContent = String(gt.active_connections_count || 0);

        const rEl = block.querySelector('.tp-group-rate');
        if (rEl) {
          rEl.textContent = gt.current_kbps > 0.05
            ? formatRate(gt.current_kbps)
            : (gt.bytes_total > 0 ? formatBytes(gt.bytes_total) : '0 KB/s');
        }

        const svgEl = block.querySelector('.tp-group-sparkline polyline');
        if (svgEl && gt.traffic_history_kbps && gt.traffic_history_kbps.length >= 2) {
          svgEl.setAttribute('points', buildSparklinePoints(gt.traffic_history_kbps, 56, 18));
          const active = gt.current_kbps > 0.05 || (gt.active_connections_count || 0) > 0;
          svgEl.setAttribute('stroke', active ? '#3b82f6' : '#475569');
        }
      });
    }
  } catch (_) {
    // Ignore transient telemetry errors
  } finally {
    state.telemetryInFlight = false;
  }
}

// ---------- Boot ----------
function bootTrafficPolice() {
  if (state._booted) return;
  state._booted = true;
  initTheme();
  initDotMatrix();
  loadAppVersion();
  if (window.__TAURI__ && window.__TAURI__.event && window.__TAURI__.event.listen) {
    window.__TAURI__.event.listen('auto-updating', (ev) => {
      const ver = ev && ev.payload ? `v${ev.payload}` : 'latest version';
      showToast(`Auto-updating to ${ver} and restarting...`);
    });
  }
  refreshSnapshot(false);
  state.pollTimer = setInterval(() => refreshSnapshot(false), 5000);
  state.telemetryTimer = setInterval(() => pollLiveTelemetry(), 100);
}

window.addEventListener('DOMContentLoaded', bootTrafficPolice);
