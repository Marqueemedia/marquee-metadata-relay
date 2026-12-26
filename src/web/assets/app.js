'use strict';

const SVG_NS = 'http://www.w3.org/2000/svg';
const TOKEN_STORAGE_KEY = 'marquee_metrics_token';
const THEME_STORAGE_KEY = 'color-scheme';
const MAX_SAMPLES = 60;
const STATUS_KEYS = ['2xx', '304', '400', '401', '403', '404', '405', '429', '502', '503', '504', '5xx'];
const OAUTH_STATUS_KEYS = ['2xx', '400', '401', '403', '404', '429', '502', '503', '5xx'];
const OAUTH_PROVIDERS_META = [
  { key: 'trakt', name: 'Trakt', flow: 'PKCE S256 callback + poll (legacy device code w/ secret)' },
  { key: 'tmdb', name: 'TMDB v4', flow: 'Stateless request token + /oauth/tmdb/done poll' },
  { key: 'simkl', name: 'Simkl', flow: 'Stateless native PIN start + poll' },
  { key: 'anilist', name: 'AniList', flow: 'Short-TTL callback + one-time constant-time poll' },
  { key: 'mal', name: 'MyAnimeList', flow: 'PKCE plain callback + one-time poll + refresh' },
  { key: 'mdblist', name: 'MDBList', flow: 'Public Device Code flow + token refresh' },
];

const state = {
  pollTimer: null,
  pollMs: 5000,
  inFlight: false,
  needsAuth: false,
  prevSnap: null,
  prevTs: 0,
  lastRoot: null,
  lastHealth: null,
  history: [],
  routeRows: new Map(),
  collator: new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' }),
  lastQuickText: '',
  lastProbeText: '',
};

const el = (id) => document.getElementById(id);

function node(tag, className, text) {
  const e = document.createElement(tag);
  if (className) e.className = className;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}

function svgNode(tag, attrs = {}) {
  const e = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    e.setAttribute(k, String(v));
  }
  return e;
}

function announce(msg, urgent = false) {
  const target = urgent ? el('sr-alert') : el('sr-status');
  if (!target) return;
  target.textContent = '';
  requestAnimationFrame(() => {
    target.textContent = msg;
  });
}

function getToken() {
  try {
    return sessionStorage.getItem(TOKEN_STORAGE_KEY) || '';
  } catch {
    return '';
  }
}

function setToken(tok) {
  try {
    if (tok) sessionStorage.setItem(TOKEN_STORAGE_KEY, tok);
    else sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  } catch {
    // Ignore storage quota / privacy mode errors.
  }
}

function authHeaders(extra = {}) {
  const h = { ...extra };
  const tok = getToken();
  if (tok) h.Authorization = `Bearer ${tok}`;
  return h;
}

// Formatting helpers
function fmtInt(n) {
  const v = Number(n) || 0;
  return Math.round(v).toLocaleString();
}

function fmtPct(ratio) {
  const v = Number(ratio);
  if (!Number.isFinite(v)) return '0.0%';
  return `${(v * 100).toFixed(1)}%`;
}

function fmtBytes(bytes) {
  const v = Number(bytes) || 0;
  if (v < 1024) return `${Math.round(v)} B`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KiB`;
  if (v < 1024 * 1024 * 1024) return `${(v / (1024 * 1024)).toFixed(1)} MiB`;
  return `${(v / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

function fmtDuration(secs) {
  const s = Math.max(0, Math.floor(Number(secs) || 0));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${s % 60}s`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ${m % 60}m`;
  const d = Math.floor(h / 24);
  return `${d}d ${h % 24}h`;
}

function fmtRelativeTs(unixSecs) {
  const ts = Number(unixSecs) || 0;
  if (ts <= 0) return 'Never';
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - ts);
  if (diff < 60) return `${diff}s ago`;
  return `${fmtDuration(diff)} ago`;
}

function fmtRate(rate) {
  const r = Number(rate) || 0;
  if (r >= 100) return `${r.toFixed(0)}/s`;
  if (r >= 10) return `${r.toFixed(1)}/s`;
  return `${r.toFixed(2)}/s`;
}

function meterClass(ratio) {
  if (ratio >= 0.9) return 'meter-danger';
  if (ratio >= 0.7) return 'meter-warn';
  return 'meter-ok';
}

function setConnState(stateKey, text) {
  const badge = el('conn-badge');
  if (badge) badge.dataset.state = stateKey;
  const label = el('conn-text');
  if (label) label.textContent = text;
}

function updateAuthButton() {
  const btn = el('auth-btn');
  const signOut = el('auth-signout-btn');
  const hasToken = Boolean(getToken());
  if (btn) btn.textContent = hasToken ? 'Token ✓' : 'Token';
  if (signOut) signOut.hidden = !hasToken;
}

// ---------------------------------------------------------------------------
// Theme toggle (2-state comfort override synced with localStorage & <meta>)
// ---------------------------------------------------------------------------
function initThemeToggle() {
  const meta = document.querySelector('meta[name="color-scheme"]');
  const btn = el('theme-toggle-btn');
  const mq = window.matchMedia('(prefers-color-scheme: dark)');

  const systemScheme = () => (mq.matches ? 'dark' : 'light');
  const currentScheme = () => {
    const c = meta?.content;
    if (c === 'light' || c === 'dark') return c;
    return systemScheme();
  };

  if (btn && meta) {
    btn.addEventListener('click', () => {
      const target = currentScheme() === 'dark' ? 'light' : 'dark';
      const sys = systemScheme();
      try {
        if (target === sys) {
          localStorage.removeItem(THEME_STORAGE_KEY);
          meta.content = 'light dark';
        } else {
          localStorage.setItem(THEME_STORAGE_KEY, target);
          meta.content = target;
        }
      } catch {
        meta.content = target === sys ? 'light dark' : target;
      }
      announce(`Theme switched to ${target}`);
    });
  }

  window.addEventListener('storage', (e) => {
    if (e.key === THEME_STORAGE_KEY && meta) {
      meta.content = e.newValue === 'light' || e.newValue === 'dark' ? e.newValue : 'light dark';
    }
  });
}

// ---------------------------------------------------------------------------
// Tabs (click + arrow/Home/End + find-in-page beforematch)
// ---------------------------------------------------------------------------
function initTabs() {
  const tablist = document.querySelector('[role="tablist"]');
  if (!tablist) return;
  const tabs = [...tablist.querySelectorAll('[role="tab"]')];
  const panels = tabs.map((t) => document.querySelector(`[role="tabpanel"][aria-labelledby="${t.id}"]`));

  function selectTab(target, focusTab = false) {
    for (let i = 0; i < tabs.length; i += 1) {
      const isActive = tabs[i] === target;
      tabs[i].setAttribute('aria-selected', String(isActive));
      tabs[i].toggleAttribute('focusgroupstart', isActive);
      tabs[i].tabIndex = isActive ? 0 : -1;
      const panel = panels[i];
      if (panel) {
        if (isActive) {
          panel.removeAttribute('hidden');
          panel.tabIndex = 0;
        } else {
          panel.setAttribute('hidden', 'until-found');
          panel.removeAttribute('tabindex');
        }
      }
    }
    target.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    if (focusTab) target.focus();
  }

  for (let i = 0; i < tabs.length; i += 1) {
    const tab = tabs[i];
    tab.addEventListener('click', () => selectTab(tab, false));
    tab.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowRight') {
        e.preventDefault();
        selectTab(tabs[(i + 1) % tabs.length], true);
      } else if (e.key === 'ArrowLeft') {
        e.preventDefault();
        selectTab(tabs[(i - 1 + tabs.length) % tabs.length], true);
      } else if (e.key === 'Home') {
        e.preventDefault();
        selectTab(tabs[0], true);
      } else if (e.key === 'End') {
        e.preventDefault();
        selectTab(tabs[tabs.length - 1], true);
      }
    });
    const panel = panels[i];
    if (panel) {
      panel.addEventListener('beforematch', () => selectTab(tab, false));
    }
  }
}

// ---------------------------------------------------------------------------
// Native Auth Modal (<dialog closedby="any"> + Safari fallback)
// ---------------------------------------------------------------------------
function initAuthDialog() {
  const dialog = el('auth-dialog');
  const form = el('auth-form');
  const input = el('metrics-token-input');
  const errEl = el('auth-error');
  const cancelBtn = el('auth-cancel-btn');
  const signOutBtn = el('auth-signout-btn');
  const openBtn = el('auth-btn');
  const bannerBtn = el('auth-banner-btn');
  const submitBtn = el('auth-submit-btn');

  if (!dialog || !form || !input) return;

  // Fallback light-dismiss for browsers without closedBy support (e.g. Safari)
  if (!('closedBy' in HTMLDialogElement.prototype)) {
    const outside = (e) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    let pressedOutside = false;
    dialog.addEventListener('pointerdown', (e) => {
      pressedOutside = outside(e);
    });
    dialog.addEventListener('pointerup', (e) => {
      if (pressedOutside && outside(e)) dialog.close();
    });
  }

  dialog.addEventListener('close', () => {
    dialog.returnValue = '';
    if (errEl) {
      errEl.hidden = true;
      errEl.textContent = '';
    }
    input.value = '';
  });

  const openModal = () => {
    updateAuthButton();
    if (errEl) {
      errEl.hidden = true;
      errEl.textContent = '';
    }
    if (!dialog.open) dialog.showModal();
    input.focus();
  };

  if (openBtn) openBtn.addEventListener('click', openModal);
  if (bannerBtn) bannerBtn.addEventListener('click', openModal);
  if (cancelBtn) cancelBtn.addEventListener('click', () => dialog.close());

  if (signOutBtn) {
    signOutBtn.addEventListener('click', () => {
      setToken('');
      updateAuthButton();
      dialog.close();
      announce('Saved metrics token cleared.');
      pollOnce();
    });
  }

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const candidate = input.value.trim();
    if (!candidate) return;
    if (submitBtn) submitBtn.disabled = true;
    if (errEl) errEl.hidden = true;
    try {
      const resp = await fetch('/metrics', {
        headers: {
          Accept: 'application/json',
          Authorization: `Bearer ${candidate}`,
        },
        cache: 'no-store',
      });
      if (resp.status === 401) {
        if (errEl) {
          errEl.textContent = 'Invalid METRICS_TOKEN (HTTP 401). Please try again.';
          errEl.hidden = false;
        }
        return;
      }
      if (!resp.ok) {
        if (errEl) {
          errEl.textContent = `Relay returned HTTP ${resp.status}.`;
          errEl.hidden = false;
        }
        return;
      }
      setToken(candidate);
      state.needsAuth = false;
      updateAuthButton();
      const snap = await resp.json();
      dialog.close();
      announce('Authenticated with metrics token.');
      applyMetrics(snap);
      setConnState('live', 'Live');
      el('auth-banner').hidden = true;
      el('error-banner').hidden = true;
      schedulePolling();
    } catch {
      if (errEl) {
        errEl.textContent = 'Network error while verifying token.';
        errEl.hidden = false;
      }
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });
}

// ---------------------------------------------------------------------------
// Sortable & Filterable Per-Route Table
// ---------------------------------------------------------------------------
function initRoutesTable() {
  const table = el('routes-table');
  const tbody = el('routes-tbody');
  const filterInput = el('route-filter');
  if (!table || !tbody) return;

  function sortBy(button, forcedDirection) {
    const th = button.closest('th');
    if (!th) return;
    const direction =
      forcedDirection ||
      (th.getAttribute('aria-sort') === 'ascending' ? 'descending' : 'ascending');

    for (const header of table.tHead.rows[0].cells) {
      header.removeAttribute('aria-sort');
    }
    th.setAttribute('aria-sort', direction);

    const index = th.cellIndex;
    const type = th.dataset.type || 'text';
    const factor = direction === 'ascending' ? 1 : -1;
    const rows = [...tbody.rows];
    rows.sort((a, b) => {
      const av = a.cells[index]?.dataset.value ?? a.cells[index]?.textContent.trim() ?? '';
      const bv = b.cells[index]?.dataset.value ?? b.cells[index]?.textContent.trim() ?? '';
      if (type === 'number') {
        return factor * ((Number(av) || 0) - (Number(bv) || 0));
      }
      return factor * state.collator.compare(av, bv);
    });

    for (const row of rows) {
      if (typeof tbody.moveBefore === 'function') {
        tbody.moveBefore(row, null);
      } else {
        tbody.appendChild(row);
      }
    }

    if (!forcedDirection) {
      announce(`Sorted by ${button.textContent.trim()}, ${direction}, ${rows.length} rows`);
    }
  }

  table.addEventListener('command', (event) => {
    if (event.command === '--sort' && event.source) sortBy(event.source);
  });

  if (!('commandForElement' in HTMLButtonElement.prototype)) {
    for (const button of table.tHead.querySelectorAll('button[command="--sort"]')) {
      button.addEventListener('click', () => sortBy(button));
    }
  }

  if (filterInput) {
    filterInput.addEventListener('input', applyRouteFilter);
  }

  table._applyCurrentSort = () => {
    const activeTh = table.tHead.querySelector('th[aria-sort]');
    const btn = activeTh?.querySelector('button');
    if (activeTh && btn) sortBy(btn, activeTh.getAttribute('aria-sort'));
  };
}

function applyRouteFilter() {
  const filter = (el('route-filter')?.value || '').trim().toLowerCase();
  const tbody = el('routes-tbody');
  if (!tbody) return;
  for (const row of tbody.rows) {
    const text = (row.dataset.search || '').toLowerCase();
    row.hidden = Boolean(filter) && !text.includes(filter);
  }
}

function updateRoutesTable(routes) {
  const tbody = el('routes-tbody');
  const table = el('routes-table');
  if (!tbody || !Array.isArray(routes)) return;

  const seen = new Set();
  for (const r of routes) {
    const key = `${r.provider}:${r.route}`;
    seen.add(key);
    let tr = state.routeRows.get(key);
    if (!tr) {
      tr = document.createElement('tr');
      const th = document.createElement('th');
      th.scope = 'row';
      tr.append(th);
      for (let i = 0; i < 6; i += 1) {
        const td = document.createElement('td');
        if (i >= 1) td.className = 'num tabular';
        tr.append(td);
      }
      state.routeRows.set(key, tr);
      tbody.append(tr);
    }
    tr.dataset.search = `${r.provider} ${r.route}`;
    const c = tr.cells;
    c[0].dataset.value = r.provider;
    c[0].textContent = r.provider.toUpperCase();
    c[1].dataset.value = r.route;
    c[1].textContent = r.route;
    c[2].dataset.value = String(r.total);
    c[2].textContent = fmtInt(r.total);
    c[3].dataset.value = String(r.hits);
    c[3].textContent = fmtInt(r.hits);
    c[4].dataset.value = String(r.stale);
    c[4].textContent = fmtInt(r.stale);
    c[5].dataset.value = String(r.misses);
    c[5].textContent = fmtInt(r.misses);
    c[6].dataset.value = String(r.hit_ratio);
    c[6].textContent = r.total > 0 ? fmtPct(r.hit_ratio) : '—';
  }

  for (const [k, row] of state.routeRows.entries()) {
    if (!seen.has(k)) {
      row.remove();
      state.routeRows.delete(k);
    }
  }

  if (table && typeof table._applyCurrentSort === 'function') {
    table._applyCurrentSort();
  }
  applyRouteFilter();
}

// ---------------------------------------------------------------------------
// DOM Builders for Cards, Meters & SVG Charts (safe DOM APIs only)
// ---------------------------------------------------------------------------
function makePill(text, variant = 'muted') {
  return node('span', `pill pill-${variant}`, text);
}

function makeStatCell(label, value) {
  const cell = node('div', 'stat-cell');
  cell.append(
    node('div', 'stat-cell-label', label),
    node('div', 'stat-cell-val tabular', value),
  );
  return cell;
}

function makeMeter(labelText, rightText, value, max, idSuffix) {
  const wrap = node('div', 'meter-item');
  const row = node('div', 'meter-label-row');
  const lbl = node('label', '', labelText);
  const pid = `meter-${idSuffix}`;
  lbl.setAttribute('for', pid);
  row.append(lbl, node('span', 'muted tabular', rightText));

  const prog = document.createElement('progress');
  prog.id = pid;
  const safeMax = max > 0 ? max : 1;
  const safeVal = Math.min(Math.max(0, value), safeMax);
  prog.max = safeMax;
  prog.value = max > 0 ? safeVal : 0;
  prog.className = max > 0 ? meterClass(safeVal / safeMax) : 'meter-ok';

  wrap.append(row, prog);
  return wrap;
}

function makeBarList(countsObj, keys, colorFn) {
  const list = node('div', 'bar-list');
  let maxVal = 0;
  for (const k of keys) {
    const v = Number(countsObj[k]) || 0;
    if (v > maxVal) maxVal = v;
  }
  for (const k of keys) {
    const v = Number(countsObj[k]) || 0;
    const row = node('div', 'bar-row');
    row.append(node('span', 'bar-code', k));
    const track = node('div', 'bar-track');
    const fill = node('div', `bar-fill ${colorFn(k)}`);
    fill.style.inlineSize = maxVal > 0 && v > 0 ? `${Math.max(2, (v / maxVal) * 100)}%` : '0%';
    track.append(fill);
    row.append(track, node('span', 'bar-count tabular', fmtInt(v)));
    list.append(row);
  }
  return list;
}

function renderTimeSeriesChart(svgId, seriesList, options = {}) {
  const svg = el(svgId);
  if (!svg) return;
  const W = 420;
  const H = 150;
  const padL = 42;
  const padR = 10;
  const padT = 10;
  const padB = 22;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  let maxY = options.fixedMax ?? 0;
  if (!options.fixedMax) {
    for (const s of seriesList) {
      for (const v of s.values) {
        if (v > maxY) maxY = v;
      }
    }
    if (maxY <= 0) maxY = 1;
    else maxY *= 1.15;
  }

  const children = [];

  // Grid lines & Y-axis ticks
  const steps = 3;
  for (let i = 0; i <= steps; i += 1) {
    const frac = i / steps;
    const y = padT + plotH - frac * plotH;
    children.push(
      svgNode('line', {
        x1: padL,
        y1: y.toFixed(1),
        x2: W - padR,
        y2: y.toFixed(1),
        stroke: 'currentColor',
        'stroke-opacity': i === 0 ? '0.28' : '0.12',
        'stroke-dasharray': i === 0 ? '' : '3 3',
      }),
    );
    const val = frac * maxY;
    const lblText = options.formatY ? options.formatY(val) : val.toFixed(val < 10 ? 1 : 0);
    const txt = svgNode('text', {
      x: padL - 6,
      y: (y + 3).toFixed(1),
      'text-anchor': 'end',
      fill: 'currentColor',
      'fill-opacity': '0.65',
      'font-size': '10',
      'font-family': 'var(--font-mono)',
    });
    txt.textContent = lblText;
    children.push(txt);
  }

  // Lines & areas
  for (const s of seriesList) {
    const vals = s.values;
    if (vals.length === 0) continue;
    const pts = vals.map((v, idx) => {
      const x =
        vals.length === 1
          ? padL + plotW
          : padL + (idx / Math.max(1, vals.length - 1)) * plotW;
      const y = padT + plotH - (Math.min(v, maxY) / maxY) * plotH;
      return [x, y];
    });
    const lineD = pts.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
    if (s.fill && pts.length > 1) {
      const firstX = pts[0][0].toFixed(1);
      const lastX = pts[pts.length - 1][0].toFixed(1);
      const baseY = (padT + plotH).toFixed(1);
      children.push(
        svgNode('path', {
          d: `${lineD} L${lastX},${baseY} L${firstX},${baseY} Z`,
          fill: s.color,
          'fill-opacity': '0.14',
        }),
      );
    }
    if (pts.length === 1) {
      children.push(
        svgNode('circle', {
          cx: pts[0][0].toFixed(1),
          cy: pts[0][1].toFixed(1),
          r: '3.5',
          fill: s.color,
        }),
      );
    } else {
      children.push(
        svgNode('path', {
          d: lineD,
          fill: 'none',
          stroke: s.color,
          'stroke-width': '2',
          'stroke-linejoin': 'round',
          'stroke-linecap': 'round',
        }),
      );
    }
  }

  // X-axis hint labels
  const startLabel = svgNode('text', {
    x: padL,
    y: H - 5,
    fill: 'currentColor',
    'fill-opacity': '0.55',
    'font-size': '9.5',
  });
  startLabel.textContent = options.xStartLabel || 'older';
  const endLabel = svgNode('text', {
    x: W - padR,
    y: H - 5,
    'text-anchor': 'end',
    fill: 'currentColor',
    'fill-opacity': '0.55',
    'font-size': '9.5',
  });
  endLabel.textContent = 'now';
  children.push(startLabel, endLabel);

  svg.replaceChildren(...children);
}

// ---------------------------------------------------------------------------
// Metrics Rendering
// ---------------------------------------------------------------------------
function pushSample(snap) {
  const nowMs = Date.now();
  let rps = 0;
  let upstreamRps = 0;
  let egressKbps = 0;
  let upstreamKbps = 0;

  if (state.prevSnap) {
    const restarted =
      snap.uptime_secs < state.prevSnap.uptime_secs ||
      snap.requests_total < state.prevSnap.requests_total;
    if (restarted) {
      state.history = [];
    } else {
      const dt = Math.max(0.25, (nowMs - state.prevTs) / 1000);
      rps = (snap.requests_total - state.prevSnap.requests_total) / dt;
      upstreamRps = Math.max(0, snap.upstream_requests - state.prevSnap.upstream_requests) / dt;
      egressKbps =
        Math.max(0, snap.response_bytes_total - state.prevSnap.response_bytes_total) / dt / 1024;
      upstreamKbps =
        Math.max(0, snap.upstream_bytes_total - state.prevSnap.upstream_bytes_total) / dt / 1024;
    }
  }

  state.prevSnap = snap;
  state.prevTs = nowMs;

  state.history.push({
    rps,
    upstreamRps,
    hitRatioPct: (Number(snap.hit_ratio) || 0) * 100,
    egressKbps,
    upstreamKbps,
    rssMib: (Number(snap.process_rss_bytes) || 0) / (1024 * 1024),
  });
  if (state.history.length > MAX_SAMPLES) state.history.shift();
  return state.history[state.history.length - 1];
}

function renderProviderCard(containerId, title, enabled, p, opts) {
  const card = el(containerId);
  if (!card) return;

  const head = node('div', 'card-header-row');
  head.append(node('h2', 'card-title', title));
  const badges = node('div', 'badge-row');
  badges.append(
    enabled ? makePill('Enabled', 'ok') : makePill('Disabled', 'muted'),
    opts.circuitOpen ? makePill('TRIPPED', 'danger') : makePill('HEALTHY', 'ok'),
    opts.cooldownActive ? makePill('Cooldown ACTIVE', 'warn') : makePill('Cooldown INACTIVE', 'muted'),
  );
  head.append(badges);

  const meters = node('div', 'meter-stack');
  if (opts.quotaLimit > 0) {
    const pct = opts.quotaUsed / opts.quotaLimit;
    meters.append(
      makeMeter(
        'Daily Upstream Quota (UTC)',
        `${fmtInt(opts.quotaUsed)} / ${fmtInt(opts.quotaLimit)} (${fmtPct(pct)})`,
        opts.quotaUsed,
        opts.quotaLimit,
        `${opts.key}-quota`,
      ),
    );
  } else {
    const row = node('div', 'meter-label-row');
    row.append(
      node('span', '', 'Daily Upstream Quota (UTC)'),
      node('span', 'muted tabular', `${fmtInt(opts.quotaUsed)} used · Unlimited`),
    );
    meters.append(row);
  }

  meters.append(
    makeMeter(
      `Upstream In-Flight (limit ${fmtInt(opts.rpsLimit)} RPS)`,
      `${fmtInt(opts.inflight)} / ${fmtInt(opts.inflightLimit)}`,
      opts.inflight,
      opts.inflightLimit,
      `${opts.key}-inflight`,
    ),
  );

  const latGrid = node('div', 'stat-grid');
  latGrid.append(
    makeStatCell('Upstream Avg', `${p.upstream_latency_avg_ms.toFixed(1)} ms`),
    makeStatCell('Upstream p50', `${fmtInt(p.upstream_latency_p50_ms)} ms`),
    makeStatCell('Upstream p95', `${fmtInt(p.upstream_latency_p95_ms)} ms`),
    makeStatCell('Hit p50', `${fmtInt(p.http_duration_ms?.hit?.p50_ms)} ms`),
    makeStatCell('Stale p50', `${fmtInt(p.http_duration_ms?.stale?.p50_ms)} ms`),
    makeStatCell('Miss p95', `${fmtInt(p.http_duration_ms?.miss?.p95_ms)} ms`),
  );

  const errGrid = node('div', 'stat-grid');
  errGrid.append(
    makeStatCell('Upstream 404', fmtInt(p.upstream_404)),
    makeStatCell('Upstream 429', fmtInt(p.upstream_429)),
    makeStatCell('Total Errors', fmtInt(p.upstream_errors)),
  );
  const kinds = p.upstream_error_kinds || {};
  for (const [k, v] of Object.entries(kinds)) {
    errGrid.append(makeStatCell(k, fmtInt(v)));
  }

  const swrGrid = node('div', 'stat-grid');
  const swr = p.swr_refresh_counts || {};
  for (const [k, v] of Object.entries(swr)) {
    swrGrid.append(makeStatCell(`SWR ${k}`, fmtInt(v)));
  }

  card.replaceChildren(
    head,
    meters,
    node('h3', 'sub-heading', 'Latency (Upstream & Inbound)'),
    latGrid,
    node('h3', 'sub-heading', 'Upstream Events & Error Taxonomy'),
    errGrid,
    node('h3', 'sub-heading', 'Background SWR Refreshes'),
    swrGrid,
  );
}

function applyMetrics(snap) {
  const latest = pushSample(snap);

  if (state.lastRoot?.version) {
    el('app-version').textContent = `v${state.lastRoot.version}`;
  }
  el('app-uptime').textContent = `Up ${fmtDuration(snap.uptime_secs)}`;

  // Overview KPIs
  el('kpi-hit-ratio').textContent = fmtPct(snap.hit_ratio);
  el('kpi-hit-sub').textContent =
    `L1 ${fmtInt(snap.hits_l1)} · L2 ${fmtInt(snap.hits_l2)} · Stale ${fmtInt(snap.hits_stale)}`;

  el('kpi-total-rps').textContent = fmtRate(latest.rps);
  el('kpi-total-sub').textContent = `${fmtInt(snap.requests_total)} lifetime requests`;

  el('kpi-upstream-rps').textContent = fmtRate(latest.upstreamRps);
  el('kpi-upstream-sub').textContent =
    `${fmtInt(snap.upstream_requests)} fetched · ${fmtInt(snap.singleflight_coalesced)} coalesced`;

  const reqDenom = snap.requests_total > 0 ? snap.requests_total : 1;
  el('kpi-304-pct').textContent = snap.requests_total > 0 ? fmtPct(snap.not_modified_304 / reqDenom) : '0.0%';
  el('kpi-304-sub').textContent = `${fmtInt(snap.not_modified_304)} conditional revalidations`;

  const tmdbHitP50 = snap.providers?.tmdb?.http_duration_ms?.hit?.p50_ms ?? 0;
  const tmdbMissP95 = snap.providers?.tmdb?.http_duration_ms?.miss?.p95_ms ?? 0;
  const tmdbUpAvg = snap.providers?.tmdb?.upstream_latency_avg_ms ?? 0;
  el('kpi-latency-hit').textContent = `${fmtInt(tmdbHitP50)} ms`;
  el('kpi-latency-sub').textContent =
    `TMDB miss p95 ${fmtInt(tmdbMissP95)} ms · up avg ${tmdbUpAvg.toFixed(0)} ms`;

  el('kpi-rss').textContent = fmtBytes(snap.process_rss_bytes);
  el('kpi-fds').textContent = `${fmtInt(snap.process_open_fds)} open file descriptors`;

  // Time-series SVG charts
  const spanLabel = `${state.history.length} samples`;
  renderTimeSeriesChart(
    'chart-rps',
    [
      { values: state.history.map((s) => s.rps), color: 'var(--brand)', fill: true },
      { values: state.history.map((s) => s.upstreamRps), color: 'var(--accent)', fill: false },
    ],
    { xStartLabel: spanLabel },
  );
  el('chart-rps-caption').textContent =
    `Inbound ${fmtRate(latest.rps)} · Upstream ${fmtRate(latest.upstreamRps)} (${spanLabel})`;

  renderTimeSeriesChart(
    'chart-hit-ratio',
    [{ values: state.history.map((s) => s.hitRatioPct), color: 'var(--ok)', fill: true }],
    { fixedMax: 100, formatY: (v) => `${Math.round(v)}%`, xStartLabel: spanLabel },
  );
  el('chart-hit-ratio-caption').textContent = `Current ${fmtPct(snap.hit_ratio)} (${spanLabel})`;

  renderTimeSeriesChart(
    'chart-bandwidth',
    [
      { values: state.history.map((s) => s.egressKbps), color: 'var(--brand)', fill: true },
      { values: state.history.map((s) => s.upstreamKbps), color: 'var(--warn)', fill: false },
    ],
    { xStartLabel: spanLabel },
  );
  el('chart-bandwidth-caption').textContent =
    `Egress ${latest.egressKbps.toFixed(1)} KB/s · Upstream ${latest.upstreamKbps.toFixed(1)} KB/s`;

  renderTimeSeriesChart(
    'chart-rss',
    [{ values: state.history.map((s) => s.rssMib), color: 'var(--info)', fill: true }],
    { formatY: (v) => `${v.toFixed(0)}`, xStartLabel: spanLabel },
  );
  el('chart-rss-caption').textContent = `Current RSS ${fmtBytes(snap.process_rss_bytes)}`;

  // Overview Glance cards
  const gp = el('glance-providers');
  if (gp) {
    const tmdbRow = node('div', 'glance-row');
    tmdbRow.append(node('span', 'glance-name', 'TMDB v3'));
    const tBadges = node('div', 'badge-row');
    tBadges.append(
      snap.tmdb_enabled ? makePill('Enabled', 'ok') : makePill('Disabled', 'muted'),
      snap.tmdb_circuit_open ? makePill('TRIPPED', 'danger') : makePill('HEALTHY', 'ok'),
      makePill(
        snap.tmdb_daily_quota_limit > 0
          ? `${fmtInt(snap.tmdb_daily_quota_used)}/${fmtInt(snap.tmdb_daily_quota_limit)}`
          : `${fmtInt(snap.tmdb_daily_quota_used)} used`,
        'muted',
      ),
    );
    tmdbRow.append(tBadges);

    const tvdbRow = node('div', 'glance-row');
    tvdbRow.append(node('span', 'glance-name', 'TheTVDB v4'));
    const vBadges = node('div', 'badge-row');
    vBadges.append(
      snap.tvdb_enabled ? makePill('Enabled', 'ok') : makePill('Disabled', 'muted'),
      snap.tvdb_circuit_open ? makePill('TRIPPED', 'danger') : makePill('HEALTHY', 'ok'),
      makePill(
        snap.tvdb_daily_quota_limit > 0
          ? `${fmtInt(snap.tvdb_daily_quota_used)}/${fmtInt(snap.tvdb_daily_quota_limit)}`
          : `${fmtInt(snap.tvdb_daily_quota_used)} used`,
        'muted',
      ),
    );
    tvdbRow.append(vBadges);
    gp.replaceChildren(tmdbRow, tvdbRow);
  }

  const gc = el('glance-cache');
  if (gc) {
    gc.replaceChildren(
      makeMeter(
        'L1 RAM Cache',
        `${fmtBytes(snap.l1_bytes)} / ${fmtBytes(snap.l1_capacity_bytes)} (${fmtInt(snap.l1_entries)} keys)`,
        snap.l1_bytes,
        snap.l1_capacity_bytes,
        'glance-l1',
      ),
      makeMeter(
        'L2 SQLite Cache',
        `${fmtBytes(snap.l2_bytes)} / ${fmtBytes(snap.l2_capacity_bytes)} (${fmtInt(snap.l2_entries)} keys)`,
        snap.l2_bytes,
        snap.l2_capacity_bytes,
        'glance-l2',
      ),
    );
  }

  // Providers & Quotas panel
  renderProviderCard('provider-card-tmdb', 'TMDB v3', snap.tmdb_enabled, snap.providers.tmdb, {
    key: 'tmdb',
    circuitOpen: snap.tmdb_circuit_open,
    cooldownActive: snap.tmdb_cooldown_active,
    quotaUsed: snap.tmdb_daily_quota_used,
    quotaLimit: snap.tmdb_daily_quota_limit,
    inflight: snap.tmdb_inflight,
    inflightLimit: snap.tmdb_inflight_limit,
    rpsLimit: snap.tmdb_rps_limit,
  });
  renderProviderCard('provider-card-tvdb', 'TheTVDB v4', snap.tvdb_enabled, snap.providers.tvdb, {
    key: 'tvdb',
    circuitOpen: snap.tvdb_circuit_open,
    cooldownActive: snap.tvdb_cooldown_active,
    quotaUsed: snap.tvdb_daily_quota_used,
    quotaLimit: snap.tvdb_daily_quota_limit,
    inflight: snap.tvdb_inflight,
    inflightLimit: snap.tvdb_inflight_limit,
    rpsLimit: snap.tvdb_rps_limit,
  });

  const rc = el('runtime-concurrency-card');
  if (rc) {
    const meters = node('div', 'meter-stack');
    meters.append(
      makeMeter(
        'SWR Background Refreshes',
        `${fmtInt(snap.swr_active)} / ${fmtInt(snap.swr_inflight_limit)}`,
        snap.swr_active,
        snap.swr_inflight_limit,
        'swr-active',
      ),
    );
    const grid = node('div', 'stat-grid');
    grid.append(
      makeStatCell('HTTP Concurrency Cap', fmtInt(snap.http_inflight_limit)),
      makeStatCell('Singleflight Active', fmtInt(snap.singleflight_entries)),
      makeStatCell('Stale-If-Error Hits', fmtInt(snap.hits_stale_if_error)),
    );
    rc.replaceChildren(node('h2', 'card-title', 'Runtime Concurrency'), meters, grid);
  }

  const ta = el('tvdb-auth-card');
  if (ta) {
    const grid = node('div', 'stat-grid');
    grid.append(
      makeStatCell(
        'JWT Expires In',
        snap.tvdb_jwt_expires_in_secs > 0 ? fmtDuration(snap.tvdb_jwt_expires_in_secs) : '—',
      ),
      makeStatCell('Total Logins', fmtInt(snap.tvdb_logins_total)),
      makeStatCell('Login Errors', fmtInt(snap.tvdb_login_errors)),
      makeStatCell('401 Refreshes', fmtInt(snap.tvdb_401_refreshes)),
    );
    ta.replaceChildren(node('h2', 'card-title', 'TVDB JWT Authentication'), grid);
  }

  const inv = el('invalidators-card');
  if (inv) {
    const grid = node('div', 'stat-grid');
    grid.append(
      makeStatCell('TMDB Runs OK / Err', `${fmtInt(snap.providers.tmdb.invalidator_runs_ok)} / ${fmtInt(snap.providers.tmdb.invalidator_runs_error)}`),
      makeStatCell('TMDB Invalidated', fmtInt(snap.tmdb_changes_invalidated)),
      makeStatCell('TMDB Last Success', fmtRelativeTs(snap.providers.tmdb.invalidator_last_success_ts)),
      makeStatCell('TVDB Runs OK / Err', `${fmtInt(snap.providers.tvdb.invalidator_runs_ok)} / ${fmtInt(snap.providers.tvdb.invalidator_runs_error)}`),
      makeStatCell('TVDB Invalidated', fmtInt(snap.tvdb_updates_invalidated)),
      makeStatCell('TVDB Last Success', fmtRelativeTs(snap.providers.tvdb.invalidator_last_success_ts)),
    );
    inv.replaceChildren(node('h2', 'card-title', 'Background Invalidators'), grid);
  }

  // Cache & Traffic panel
  const l1Card = el('cache-l1-card');
  if (l1Card) {
    const gzipCount = snap.providers.tmdb.response_encoding_gzip + snap.providers.tvdb.response_encoding_gzip;
    const plainCount = snap.providers.tmdb.response_encoding_plain + snap.providers.tvdb.response_encoding_plain;
    const nmCount = snap.providers.tmdb.response_encoding_not_modified + snap.providers.tvdb.response_encoding_not_modified;
    const grid = node('div', 'stat-grid');
    grid.append(
      makeStatCell('Entries', fmtInt(snap.l1_entries)),
      makeStatCell('Used Bytes', fmtBytes(snap.l1_bytes)),
      makeStatCell('Capacity', fmtBytes(snap.l1_capacity_bytes)),
      makeStatCell('7d Promotions', fmtInt(snap.immutable_7d_promotions)),
      makeStatCell('Coalesced', fmtInt(snap.singleflight_coalesced)),
      makeStatCell('Gzip / Plain / 304', `${fmtInt(gzipCount)} / ${fmtInt(plainCount)} / ${fmtInt(nmCount)}`),
    );
    l1Card.replaceChildren(
      node('h2', 'card-title', 'L1 In-Memory Cache (moka)'),
      makeMeter(
        'Memory Utilization',
        `${fmtBytes(snap.l1_bytes)} / ${fmtBytes(snap.l1_capacity_bytes)}`,
        snap.l1_bytes,
        snap.l1_capacity_bytes,
        'detail-l1',
      ),
      grid,
    );
  }

  const l2Card = el('cache-l2-card');
  if (l2Card) {
    const grid = node('div', 'stat-grid');
    grid.append(
      makeStatCell('Entries', fmtInt(snap.l2_entries)),
      makeStatCell('Freelist', fmtBytes(snap.l2_freelist_bytes)),
      makeStatCell('Evicted (Exp / LRU)', `${fmtInt(snap.l2_evicted_expired)} / ${fmtInt(snap.l2_evicted_lru)}`),
      makeStatCell('Prune (OK / Err)', `${fmtInt(snap.l2_prune_ok)} / ${fmtInt(snap.l2_prune_errors)}`),
      makeStatCell('Last Prune', fmtRelativeTs(snap.l2_last_prune_ts)),
      makeStatCell('I/O Err (R/W/T)', `${fmtInt(snap.l2_read_errors)} / ${fmtInt(snap.l2_write_errors)} / ${fmtInt(snap.l2_touch_flush_errors)}`),
      makeStatCell('Pending Touches', fmtInt(snap.pending_touches)),
      makeStatCell('Touches Flushed', fmtInt(snap.l2_touches_flushed)),
    );
    l2Card.replaceChildren(
      node('h2', 'card-title', 'L2 Persistent Cache (SQLite WAL)'),
      makeMeter(
        'Storage Utilization',
        `${fmtBytes(snap.l2_bytes)} / ${fmtBytes(snap.l2_capacity_bytes)}`,
        snap.l2_bytes,
        snap.l2_capacity_bytes,
        'detail-l2',
      ),
      grid,
    );
  }

  const httpCard = el('http-status-card');
  if (httpCard) {
    const combined = {};
    for (const k of STATUS_KEYS) {
      combined[k] =
        (snap.providers.tmdb.http_status_counts?.[k] || 0) +
        (snap.providers.tvdb.http_status_counts?.[k] || 0);
    }
    const colorFn = (k) => {
      if (k === '2xx' || k === '304') return 'bar-fill-ok';
      if (k.startsWith('4')) return 'bar-fill-warn';
      return 'bar-fill-danger';
    };
    httpCard.replaceChildren(
      node('h2', 'card-title', 'HTTP Status Distribution (TMDB + TVDB)'),
      makeBarList(combined, STATUS_KEYS, colorFn),
    );
  }

  const abuseCard = el('abuse-defenses-card');
  if (abuseCard) {
    const grid = node('div', 'stat-grid');
    grid.append(
      makeStatCell('429 Hit Limit', fmtInt(snap.rate_limited_hit)),
      makeStatCell('429 Miss Limit', fmtInt(snap.rate_limited_miss)),
      makeStatCell('429 Search Limit', fmtInt(snap.rate_limited_search)),
      makeStatCell('403 Hotlink / UA', fmtInt(snap.rejected_forbidden)),
      makeStatCell('401 Unauthorized', fmtInt(snap.rejected_unauthorized)),
      makeStatCell('400 Bad Request', fmtInt(snap.rejected_bad_request)),
      makeStatCell('404 Disallowed', fmtInt(snap.rejected_not_found)),
      makeStatCell('503 Overloaded', fmtInt(snap.shed_overloaded)),
      makeStatCell('503 Circuit Open', fmtInt(snap.circuit_open_rejections)),
      makeStatCell('503 Quota Shed', fmtInt(snap.quota_exceeded_rejections)),
      makeStatCell('IP Hit Buckets', fmtInt(snap.ip_hit_buckets)),
      makeStatCell('IP Miss / Search', `${fmtInt(snap.ip_miss_buckets)} / ${fmtInt(snap.ip_search_buckets)}`),
    );
    abuseCard.replaceChildren(node('h2', 'card-title', 'Rate Limits, Abuse Defenses & Shedding'), grid);
  }

  updateRoutesTable(snap.route_breakdown || []);

  // OAuth Broker panel
  const oauthGrid = el('oauth-providers-grid');
  if (oauthGrid) {
    const statusMap = state.lastRoot?.oauth_providers || {};
    const cards = OAUTH_PROVIDERS_META.map((p) => {
      const configured = Boolean(statusMap[p.key]);
      const card = node('div', 'oauth-card');
      const head = node('div', 'oauth-card-head');
      head.append(
        node('span', 'oauth-name', p.name),
        configured ? makePill('Configured', 'ok') : makePill('Not Configured', 'muted'),
      );
      card.append(head, node('div', 'oauth-flow', p.flow));
      return card;
    });
    oauthGrid.replaceChildren(...cards);
  }

  const orCard = el('oauth-runtime-card');
  if (orCard) {
    const o = snap.oauth || {};
    const started = Number(o.sessions_started_total) || 0;
    const authd = Number(o.sessions_authorized_total) || 0;
    const meters = node('div', 'meter-stack');
    meters.append(
      makeMeter(
        'Active In-Memory Sessions',
        `${fmtInt(snap.oauth_active_sessions)} / 10,000`,
        snap.oauth_active_sessions,
        10000,
        'oauth-sessions',
      ),
      makeMeter(
        'In-Flight Upstream Calls',
        `${fmtInt(snap.oauth_inflight)} / ${fmtInt(snap.oauth_inflight_limit)}`,
        snap.oauth_inflight,
        snap.oauth_inflight_limit || 32,
        'oauth-inflight',
      ),
    );
    const grid = node('div', 'stat-grid');
    grid.append(
      makeStatCell('Total Requests', fmtInt(o.requests_total)),
      makeStatCell('Sessions Started', fmtInt(started)),
      makeStatCell('Authorized', fmtInt(authd)),
      makeStatCell('Completion Rate', started > 0 ? fmtPct(authd / started) : '—'),
      makeStatCell('Rate Limited (429)', fmtInt(o.rate_limited_total)),
      makeStatCell('Upstream Errors', fmtInt(o.upstream_errors_total)),
    );
    orCard.replaceChildren(node('h2', 'card-title', 'OAuth Runtime & Sessions'), meters, grid);
  }

  const osCard = el('oauth-status-card');
  if (osCard) {
    const counts = snap.oauth?.http_status_counts || {};
    const colorFn = (k) => {
      if (k === '2xx') return 'bar-fill-ok';
      if (k.startsWith('4')) return 'bar-fill-warn';
      return 'bar-fill-danger';
    };
    osCard.replaceChildren(
      node('h2', 'card-title', 'OAuth HTTP Status Distribution'),
      makeBarList(counts, OAUTH_STATUS_KEYS, colorFn),
    );
  }
}

// ---------------------------------------------------------------------------
// Polling Loop
// ---------------------------------------------------------------------------
async function pollOnce() {
  if (state.inFlight) return;
  state.inFlight = true;
  try {
    const [rootRes, healthRes, metricsRes] = await Promise.allSettled([
      fetch('/?format=json', { headers: { Accept: 'application/json' }, cache: 'no-store' }),
      fetch('/healthz', { headers: { Accept: 'application/json' }, cache: 'no-store' }),
      fetch('/metrics', { headers: authHeaders({ Accept: 'application/json' }), cache: 'no-store' }),
    ]);

    if (rootRes.status === 'fulfilled' && rootRes.value.ok) {
      state.lastRoot = await rootRes.value.json();
    }
    if (healthRes.status === 'fulfilled') {
      state.lastHealth = await healthRes.value.json().catch(() => null);
    }

    if (metricsRes.status === 'rejected') {
      setConnState('error', 'Disconnected');
      el('error-banner-text').textContent = 'Network error reaching /metrics.';
      el('error-banner').hidden = false;
      return;
    }

    const mResp = metricsRes.value;
    if (mResp.status === 401) {
      state.needsAuth = true;
      setConnState('auth', 'Auth Required');
      el('auth-banner').hidden = false;
      el('error-banner').hidden = true;
      stopPolling();
      const dialog = el('auth-dialog');
      if (dialog && !dialog.open) dialog.showModal();
      return;
    }
    if (!mResp.ok) {
      setConnState('error', `HTTP ${mResp.status}`);
      el('error-banner-text').textContent = `/metrics returned HTTP ${mResp.status}.`;
      el('error-banner').hidden = false;
      return;
    }

    state.needsAuth = false;
    el('auth-banner').hidden = true;
    el('error-banner').hidden = true;
    const snap = await mResp.json();
    applyMetrics(snap);
    setConnState(state.pollMs === 0 ? 'paused' : 'live', state.pollMs === 0 ? 'Paused' : 'Live');
  } finally {
    state.inFlight = false;
  }
}

function stopPolling() {
  if (state.pollTimer !== null) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

function schedulePolling() {
  stopPolling();
  if (state.pollMs > 0 && !state.needsAuth) {
    state.pollTimer = setInterval(pollOnce, state.pollMs);
  }
}

function initControls() {
  const select = el('poll-interval');
  if (select) {
    select.addEventListener('change', () => {
      state.pollMs = Number(select.value) || 0;
      if (state.pollMs === 0) {
        stopPolling();
        if (!state.needsAuth) setConnState('paused', 'Paused');
      } else {
        pollOnce();
        schedulePolling();
      }
    });
  }
  const refreshBtn = el('refresh-now-btn');
  if (refreshBtn) refreshBtn.addEventListener('click', pollOnce);
  const retryBtn = el('error-retry-btn');
  if (retryBtn) retryBtn.addEventListener('click', pollOnce);
}

// ---------------------------------------------------------------------------
// Endpoint Inspector (Quick Checks + Allowlist & Cache Probe)
// ---------------------------------------------------------------------------
async function copyText(text, label) {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    announce(`${label} copied to clipboard.`);
  } catch {
    announce(`Unable to copy ${label}.`, true);
  }
}

function initInspector() {
  const quickMeta = el('quick-check-meta');
  const quickWrap = el('quick-check-wrap');
  const quickTitle = el('quick-check-title');
  const quickOut = el('quick-check-output');

  for (const btn of document.querySelectorAll('.quick-check-btn')) {
    btn.addEventListener('click', async () => {
      const url = btn.dataset.url;
      const needsAuth = btn.dataset.auth === 'true';
      const t0 = performance.now();
      try {
        const resp = await fetch(url, {
          headers: needsAuth ? authHeaders() : {},
          cache: 'no-store',
        });
        const elapsed = (performance.now() - t0).toFixed(1);
        const text = await resp.text();
        let display = text;
        const ct = resp.headers.get('content-type') || '';
        if (ct.includes('json')) {
          try {
            display = JSON.stringify(JSON.parse(text), null, 2);
          } catch {
            // Keep raw text.
          }
        }
        state.lastQuickText = display;
        const cacheHdr = resp.headers.get('x-marquee-cache') || '—';
        quickMeta.replaceChildren(
          makePill(`HTTP ${resp.status}`, resp.ok ? 'ok' : resp.status === 401 ? 'warn' : 'danger'),
          node('span', 'tabular', `${elapsed} ms`),
          node('span', '', `Content-Type: ${ct || '—'}`),
          node('span', '', `X-Marquee-Cache: ${cacheHdr}`),
        );
        quickMeta.hidden = false;
        quickTitle.textContent = `GET ${url}`;
        quickOut.textContent = display;
        quickWrap.hidden = false;
      } catch {
        quickMeta.replaceChildren(makePill('Network Error', 'danger'));
        quickMeta.hidden = false;
        quickWrap.hidden = true;
      }
    });
  }

  const copyQuick = el('copy-quick-btn');
  if (copyQuick) copyQuick.addEventListener('click', () => copyText(state.lastQuickText, 'Response'));

  const probeInput = el('probe-path');
  for (const chip of document.querySelectorAll('[data-probe-path]')) {
    chip.addEventListener('click', () => {
      if (probeInput) {
        probeInput.value = chip.dataset.probePath || '';
        probeInput.focus();
      }
    });
  }

  const probeForm = el('probe-form');
  const probeLive = el('probe-live');
  const probeSubmit = el('probe-submit-btn');
  const probeResult = el('probe-result');
  const probeVerdict = el('probe-verdict');
  const probeElapsed = el('probe-elapsed');
  const probeDl = el('probe-dl');
  const probeCodeWrap = el('probe-code-wrap');
  const probeOutput = el('probe-output');
  const copyProbe = el('copy-probe-btn');

  if (copyProbe) copyProbe.addEventListener('click', () => copyText(state.lastProbeText, 'Probe output'));

  if (probeForm && probeInput) {
    probeForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const target = probeInput.value.trim();
      if (!target) return;
      if (probeSubmit) probeSubmit.disabled = true;
      const params = new URLSearchParams({ path: target });
      if (probeLive?.checked) params.set('live', 'true');
      const t0 = performance.now();
      try {
        const resp = await fetch(`/dashboard/api/probe?${params.toString()}`, {
          headers: authHeaders({ Accept: 'application/json' }),
          cache: 'no-store',
        });
        const clientMs = (performance.now() - t0).toFixed(1);
        if (resp.status === 401) {
          probeResult.hidden = true;
          const dialog = el('auth-dialog');
          if (dialog && !dialog.open) dialog.showModal();
          announce('Metrics token required to run probe.', true);
          return;
        }
        const data = await resp.json().catch(() => ({ allowed: false, error: `HTTP ${resp.status}` }));
        probeResult.hidden = false;
        probeElapsed.textContent =
          data.elapsed_ms !== undefined ? `${data.elapsed_ms} ms server (${clientMs} ms total)` : `${clientMs} ms`;

        if (data.allowed) {
          probeVerdict.className = 'pill pill-ok';
          probeVerdict.textContent = 'ALLOWED';
        } else {
          probeVerdict.className = 'pill pill-danger';
          probeVerdict.textContent = `REJECTED (HTTP ${data.status_code || resp.status})`;
        }

        const pairs = [
          ['Provider', data.provider || '—'],
          ['Route Family', data.route_family || '—'],
          ['Canonical Cache Key', data.cache_key || '—'],
          ['Upstream Target', data.upstream_target || '—'],
          ['Cache Policy', data.policy || '—'],
          ['Cache State', data.cache_state || '—'],
          ['Remaining Fresh TTL', data.remaining_fresh_secs !== undefined ? fmtDuration(data.remaining_fresh_secs) : '—'],
          ['HTTP Status', data.upstream_status ?? data.status_code ?? '—'],
          ['ETag', data.etag || '—'],
          ['Compressed Size', data.gzip_bytes !== undefined ? fmtBytes(data.gzip_bytes) : '—'],
        ];
        if (data.error) pairs.unshift(['Reason', data.error]);

        const dlNodes = [];
        for (const [dt, dd] of pairs) {
          dlNodes.push(node('dt', '', dt), node('dd', '', String(dd)));
        }
        probeDl.replaceChildren(...dlNodes);

        if (data.preview) {
          let formatted = data.preview;
          try {
            formatted = JSON.stringify(JSON.parse(data.preview), null, 2);
          } catch {
            // Keep raw truncated preview string.
          }
          if (data.preview_truncated) {
            formatted += '\n… (preview truncated at 32 KiB)';
          }
          state.lastProbeText = formatted;
          probeOutput.textContent = formatted;
          probeCodeWrap.hidden = false;
        } else {
          state.lastProbeText = '';
          probeOutput.textContent = '';
          probeCodeWrap.hidden = true;
        }
      } catch {
        probeResult.hidden = false;
        probeVerdict.className = 'pill pill-danger';
        probeVerdict.textContent = 'NETWORK ERROR';
        probeDl.replaceChildren();
        probeCodeWrap.hidden = true;
      } finally {
        if (probeSubmit) probeSubmit.disabled = false;
      }
    });
  }
}

document.addEventListener('DOMContentLoaded', () => {
  updateAuthButton();
  initThemeToggle();
  initTabs();
  initAuthDialog();
  initRoutesTable();
  initControls();
  initInspector();
  pollOnce();
  schedulePolling();
});
