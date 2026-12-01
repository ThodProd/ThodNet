'use strict';

/* ThodNet — окно монитора соединений. */

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const CAT = {
  safe: { title: 'обычный', css: '--safe' },
  cdn: { title: 'CDN', css: '--cdn' },
  tracking: { title: 'трекер', css: '--warn' },
  critical: { title: 'внимание', css: '--crit' },
  lan: { title: 'локальный', css: '--lan' },
  blocked: { title: 'заблокирован', css: '--crit' },
};

const STORE_THEME = 'thodnet.theme';

const S = {
  snap: null,
  view: 'graph',
  selected: null,
  paused: false,
  search: '',
  procFilter: '',
  legendFilter: '',
  light: localStorage.getItem(STORE_THEME) === 'light',
  selfPos: null,
  selfApprox: false,
  mapMoved: false,
  selfOverride: null,
  setupDismissed: false,
  lastPackets: 0,
  lastPacketsAt: 0,
  lastBytes: 0,
  rate: 0,
  colors: {},
  appsOpen: new Set(),
  timeline: [],
  firewall: [],
};

const graph = {
  cam: { x: 0, y: 0, zoom: 1 },
  angles: new Map(),
  hits: [],
};

const mapCam = { x: 0, y: 0, zoom: 1 };
let mapHits = [];
let worldPath = null;

/* ---------- форматирование ---------- */

function fmtBytes(v) {
  v = Number(v) || 0;
  if (v < 1024) return v + ' Б';
  const units = ['КБ', 'МБ', 'ГБ', 'ТБ'];
  let i = -1;
  do { v /= 1024; i++; } while (v >= 1024 && i < units.length - 1);
  return (v >= 100 ? v.toFixed(0) : v.toFixed(1)).replace('.', ',') + ' ' + units[i];
}

function fmtNum(v) {
  return new Intl.NumberFormat('ru-RU').format(Number(v) || 0);
}

function fmtTime(ts) {
  if (!ts) return '—';
  const d = new Date(ts * 1000);
  return d.toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function fmtClock(ts) {
  if (!ts) return '—';
  const d = new Date(ts * 1000);
  return d.toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' });
}

function fmtDur(sec) {
  sec = Math.max(0, Math.round(Number(sec) || 0));
  if (sec < 60) return sec + ' с';
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  if (m < 60) return s ? `${m} мин ${s} с` : `${m} мин`;
  const h = Math.floor(m / 60);
  const mm = m % 60;
  return mm ? `${h} ч ${mm} мин` : `${h} ч`;
}

function esc(v) {
  return String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function isPrivate(ip) {
  return /^10\./.test(ip) || /^192\.168\./.test(ip) || /^127\./.test(ip) ||
    /^169\.254\./.test(ip) || /^172\.(1[6-9]|2\d|3[01])\./.test(ip);
}

function nameOf(n) {
  if (!n) return '';
  if (n.sni) return n.sni;
  if (isPrivate(n.ip)) return 'локальная сеть';
  return n.ip;
}

function shortName(n) {
  const s = nameOf(n);
  return s.length > 24 ? s.slice(0, 22) + '…' : s;
}

function catOf(n) {
  if (n.blocked) return 'blocked';
  if (n.alerted) return 'critical';
  if (isPrivate(n.ip)) return 'lan';
  return CAT[n.category] ? n.category : 'safe';
}

function fmtAgo(ts) {
  if (!ts) return '—';
  const d = Math.max(0, Date.now() / 1000 - ts);
  if (d < 5) return 'сейчас';
  if (d < 60) return Math.round(d) + ' с назад';
  if (d < 3600) return Math.round(d / 60) + ' мин назад';
  return fmtClock(ts);
}

function catTitle(n) {
  return CAT[catOf(n)].title;
}

function readColors() {
  const cs = getComputedStyle(document.documentElement);
  const get = name => cs.getPropertyValue(name).trim();
  S.colors = {
    bg: get('--bg'),
    panel: get('--panel'),
    surface: get('--surface'),
    surface2: get('--surface-2'),
    text: get('--text'),
    muted: get('--muted'),
    line: get('--line'),
    accent: get('--accent'),
    safe: get('--safe'),
    warn: get('--warn'),
    crit: get('--crit'),
    cdn: get('--cdn'),
    lan: get('--lan'),
  };
}

function colorOf(n) {
  const key = catOf(n);
  return S.colors[key] || S.colors.muted;
}

function applyTheme() {
  document.documentElement.setAttribute('data-theme', S.light ? 'light' : 'dark');
  readColors();
  const chk = $('#chkLight');
  if (chk) chk.checked = S.light;
}

/* ---------- сеть ---------- */

async function post(url) {
  try {
    const r = await fetch(url, { method: 'POST', cache: 'no-store' });
    return await r.json();
  } catch (e) {
    console.warn('POST', url, e);
    return null;
  }
}

async function poll() {
  if (S.paused) return;
  try {
    const r = await fetch('/api/state', { cache: 'no-store' });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const snap = await r.json();
    const prev = S.snap;
    S.snap = snap;
    if (prev && prev.totals && snap.totals) {
      const db = Math.max(0, snap.totals.bytes - prev.totals.bytes);
      S.timeline.push({ t: Date.now(), b: db });
      if (S.timeline.length > 90) S.timeline.shift();
    }
    if (prev && snap.totals) {
      const dt = performance.now() - S.lastPacketsAt;
      if (dt > 400) {
        const dp = snap.totals.packets - S.lastPackets;
        S.rate = dp > 0 && dt > 0 ? dp / (dt / 1000) : 0;
        S.lastPackets = snap.totals.packets;
        S.lastPacketsAt = performance.now();
      }
    } else if (snap.totals) {
      S.lastPackets = snap.totals.packets;
      S.lastPacketsAt = performance.now();
    }
    if (snap.selfgeo) {
      S.selfPos = [snap.selfgeo[1], snap.selfgeo[0]]; // [lon, lat]
      S.selfApprox = false;
    }
    renderChrome();
    renderPanels();
    maybeAutoSetup();
  } catch (e) {
    const pill = $('#capturePill');
    if (pill) pill.className = 'status is-err';
    const txt = $('#captureText');
    if (txt) txt.textContent = 'Нет связи с ядром';
  }
}

/* ---------- верхняя панель ---------- */

function renderChrome() {
  const snap = S.snap;
  if (!snap) return;
  const cap = snap.capture || {};
  const pill = $('#capturePill');
  const txt = $('#captureText');
  if (pill && txt) {
    if (S.paused) {
      pill.className = 'status is-off';
      txt.textContent = 'Пауза';
    } else if (cap.running) {
      pill.className = 'status';
      txt.textContent = 'Захват идёт';
    } else {
      pill.className = 'status is-err';
      txt.textContent = cap.error ? 'Захват не идёт' : 'Захват остановлен';
    }
    pill.title = cap.iface ? 'Интерфейс: ' + cap.iface : (cap.error || '');
  }

  const btn = $('#btnPause');
  if (btn) {
    btn.textContent = S.paused ? 'Продолжить' : 'Пауза';
    btn.classList.toggle('primary', S.paused);
    btn.classList.toggle('ghost', !S.paused);
  }

  const host = $('#hostName');
  if (host) host.textContent = snap.host_name || '—';
  const hip = $('#hostIp');
  if (hip) {
    hip.textContent = [snap.host_ip, cap.iface ? cap.iface.split('·').slice(1).join('·').trim() : '']
      .filter(Boolean).join(' · ') || 'адрес не определён';
  }

  const procs = aggregateProcs();
  $('#statNodes').textContent = fmtNum(snap.totals ? snap.totals.nodes : 0);
  $('#statFlows').textContent = fmtNum(procs.size);
  $('#statTraffic').textContent = fmtBytes(snap.totals ? snap.totals.bytes : 0);
  $('#hudRate').textContent = fmtNum(Math.round(S.rate)) + ' пак/с';
  $('#hudZoom').textContent = Math.round((S.view === 'graph' ? graph.cam.zoom : mapCam.zoom) * 100) + '%';

  const nodes = snap.nodes || [];
  const trackers = nodes.filter(n => catOf(n) === 'tracking').length;
  const crit = nodes.filter(n => catOf(n) === 'critical').length;
  const blocked = (snap.blocked || []).length;
  const score = Math.max(0, Math.min(100, 100 - trackers * 6 - crit * 15 + Math.min(blocked * 3, 15)));
  const ring = $('#scoreRing');
  if (ring) {
    ring.style.setProperty('--score', String(score));
    $('#scoreVal').textContent = String(score);
    const label = score >= 75 ? 'Хорошо' : score >= 45 ? 'Средне' : 'Плохо';
    $('#scoreLabel').textContent = label;
    $('#scoreHint').textContent = nodes.length
      ? `${nodes.length} ${plural(nodes.length, 'узел', 'узла', 'узлов')}, требуют внимания: ${trackers + crit}`
      : 'ожидание соединений';
    $('#scoreTrackers').textContent = String(trackers);
    $('#scoreCrit').textContent = String(crit);
    $('#scoreBlocked').textContent = String(blocked);
  }
  const bcount = $('#blockedCount');
  if (bcount) bcount.textContent = String(blocked);

  const empty = $('#stageEmpty');
  if (empty) {
    empty.hidden = nodes.length > 0 || S.view === 'apps';
    if (!cap.npcap) {
      $('#emptyHint').innerHTML = 'Npcap не установлен. Откройте настройки и установите драйвер.';
    } else if (cap.error) {
      $('#emptyHint').textContent = cap.error;
    } else {
      $('#emptyHint').textContent = 'Захват запущен, ожидание трафика.';
    }
  }

  const badge = $('#mapBadge');
  if (badge) {
    const geo = nodes.filter(n => n.lat || n.lon).length;
    const noGeo = nodes.length - geo;
    badge.hidden = S.view !== 'map';
    if (!badge.hidden) {
      badge.innerHTML = `<span class="ok">${geo} на карте</span>` +
        (noGeo ? ` · <span class="warn">${noGeo} без геоданных</span>` : '');
    }
  }

  const stage = $('#stage');
  stage.classList.toggle('is-map', S.view === 'map');
  stage.classList.toggle('is-apps', S.view === 'apps');
  const cv = $('#canvas');
  if (cv) cv.hidden = S.view === 'apps';
  const apps = $('#appsView');
  if (apps) apps.hidden = S.view !== 'apps';
  const legend = $('#legend');
  if (legend) legend.hidden = S.view !== 'graph';
  const hud = $('.hud');
  if (hud) hud.hidden = S.view === 'apps';
  const hint = $('#detailsHint');
  if (hint) hint.textContent = S.view === 'apps' ? 'список приложений' : S.view === 'map' ? 'карта' : 'граф';
}

function plural(n, one, few, many) {
  const a = Math.abs(n) % 100;
  const b = a % 10;
  if (a > 10 && a < 20) return many;
  if (b > 1 && b < 5) return few;
  if (b === 1) return one;
  return many;
}

/* ---------- процессы ---------- */

function aggregateProcs() {
  const map = new Map();
  for (const n of (S.snap?.nodes || [])) {
    for (const [name, st] of Object.entries(n.processes || {})) {
      const key = name === 'unknown' ? 'Система' : name;
      const cur = map.get(key) || { bytes: 0, pid: st.pid || 0, nodes: [], packets: 0 };
      cur.bytes += Number(st.bytes) || 0;
      cur.nodes.push(n);
      cur.packets += Number(n.packets) || 0;
      if (!cur.pid && st.pid) cur.pid = st.pid;
      map.set(key, cur);
    }
  }
  return map;
}

function matches(n) {
  if (S.procFilter && !(n.processes && n.processes[S.procFilter])) return false;
  if (S.legendFilter && catOf(n) !== S.legendFilter) return false;
  if (S.search) {
    const q = S.search.toLowerCase();
    const hay = [nameOf(n), n.ip, n.org, n.city, n.country, n.sni].join(' ').toLowerCase();
    if (!hay.includes(q)) return false;
  }
  return true;
}

function renderPanels() {
  if (!S.snap) return;
  renderMinis();
  renderApps();
  renderTimeline();
  renderAlerts();
  renderDetails();
  const overlay = $('#blockedOverlay');
  if (overlay && !overlay.hidden) renderBlockedModal();
}

/* ---------- вспомогательные списки ---------- */

function renderMinis() {
  const nodes = (S.snap?.nodes || []).slice();
  const byBytes = (a, b) => (b.out_bytes + b.in_bytes) - (a.out_bytes + a.in_bytes);
  const lan = nodes.filter(n => isPrivate(n.ip)).sort(byBytes).slice(0, 6);
  const ext = nodes.filter(n => !isPrivate(n.ip)).sort(byBytes).slice(0, 6);
  const recent = nodes.slice().sort((a, b) => b.last_seen - a.last_seen).slice(0, 6);

  $('#lanCount').textContent = String(nodes.filter(n => isPrivate(n.ip)).length);
  $('#extCount').textContent = String(nodes.filter(n => !isPrivate(n.ip)).length);

  fillMini($('#lanList'), lan, n => nameOf(n), n => `${n.ip} · ${fmtBytes(n.out_bytes + n.in_bytes)}`);
  fillMini($('#extList'), ext, n => nameOf(n), n => `${n.city || n.country || n.org || '—'} · ${fmtBytes(n.out_bytes + n.in_bytes)}`);
  fillMini($('#recentList'), recent, n => shortName(n), n => `${n.ip} · ${fmtAgo(n.last_seen)}`);
}

function fillMini(ul, list, nameFn, metaFn) {
  if (!ul) return;
  const sig = list.map(n => n.ip + ':' + (n.out_bytes + n.in_bytes) + ':' + n.last_seen + ':' + (n.blocked ? 1 : 0)).join('|');
  if (ul.dataset.sig === sig) return;
  ul.dataset.sig = sig;
  if (!list.length) {
    ul.innerHTML = '<li class="mini-empty">нет данных</li>';
    return;
  }
  ul.innerHTML = list.map(n => `
    <li data-ip="${esc(n.ip)}" class="${n.blocked ? 'is-blocked' : ''}" title="${esc(nameOf(n))} · ${esc(n.ip)}">
      <span class="mi-name ell">${esc(nameFn(n))}</span>
      <span class="mi-meta ell">${esc(metaFn(n))}</span>
    </li>`).join('');
}

/* ---------- приложения ---------- */

function renderApps() {
  const ul = $('#appsList');
  if (!ul) return;
  const procs = aggregateProcs();
  const rows = Array.from(procs.entries()).sort((a, b) => b[1].bytes - a[1].bytes).slice(0, 60);
  const empty = $('#appsEmpty');
  if (empty) empty.hidden = rows.length > 0;
  const sig = rows.map(([n, v]) => n + ':' + v.bytes + ':' + v.packets + ':' + v.nodes.length + ':' + v.nodes.map(x => x.blocked ? 1 : 0).join('') + ':' + (S.appsOpen.has(n) ? 1 : 0)).join('|');
  if (ul.dataset.sig === sig) return;
  ul.dataset.sig = sig;
  const max = rows.length ? Math.max(rows[0][1].bytes, 1) : 1;
  ul.innerHTML = rows.map(([name, v]) => {
    const open = S.appsOpen.has(name);
    const letter = (name.replace(/\.(exe|dll)$/i, '')[0] || '?').toUpperCase();
    const nodes = v.nodes.slice().sort((a, b) => (b.out_bytes + b.in_bytes) - (a.out_bytes + a.in_bytes));
    const blockedN = nodes.filter(n => n.blocked).length;
    return `<li class="app ${open ? 'is-open' : ''}">
      <button class="app-row" data-toggle="${esc(name)}" aria-expanded="${open ? 'true' : 'false'}">
        <span class="app-ico">${esc(letter)}</span>
        <span class="app-name"><span class="ell">${esc(name)}</span>${blockedN ? `<small>${blockedN} заблокировано</small>` : ''}</span>
        <span class="num">${v.nodes.length}</span>
        <span class="num">${fmtNum(v.packets)}</span>
        <span class="num">${fmtBytes(v.bytes)}</span>
        <span class="app-bar"><i style="width:${Math.max(2, Math.round(v.bytes / max * 100))}%"></i></span>
      </button>
      <div class="app-sub" ${open ? '' : 'hidden'}>
        <div class="sub-cap"><span>Адреса и сервисы</span><span>${nodes.length}</span></div>
        <ul class="iplist">
          ${nodes.map(n => `<li class="iprow ${n.blocked ? 'is-blocked' : ''}">
            <button class="iplink" data-ip="${esc(n.ip)}">
              <span class="ip">${esc(n.ip)}${n.port ? ':' + n.port : ''}</span>
              <span class="sni ell">${esc(n.sni || (isPrivate(n.ip) ? 'локальная сеть' : (n.org || n.country || '—')))}</span>
              <span class="num">${fmtNum(n.packets)}</span>
              <span class="num">${fmtBytes(n.out_bytes + n.in_bytes)}</span>
            </button>
            <button class="act ${n.blocked ? 'on' : ''}" data-block="${esc(n.ip)}" title="${n.blocked ? 'Разблокировать' : 'Заблокировать'}">${n.blocked ? '✓' : '⊘'}</button>
          </li>`).join('')}
        </ul>
      </div>
    </li>`;
  }).join('');
}

/* ---------- события и таймлайн ---------- */

function renderAlerts() {
  const ul = $('#alertList');
  if (!ul) return;
  const list = (S.snap?.alerts || []).slice(0, 60);
  $('#alertCount').textContent = String(list.length);
  const sig = list.map(a => a.id).join(',');
  if (ul.dataset.sig === sig) return;
  ul.dataset.sig = sig;
  ul.innerHTML = list.map(a => {
    const sev = ['critical', 'warning', 'info'].includes(a.severity) ? a.severity : 'info';
    return `<li data-ip="${esc(a.ip)}" title="${esc(a.message)}">
      <span class="sev ${sev}"></span>
      <span class="time">${fmtTime(a.ts)}</span>
      <span class="msg">${esc(a.message)}</span>
    </li>`;
  }).join('');
}

function renderTimeline() {
  const box = $('#tlBars');
  if (!box) return;
  const tl = S.timeline;
  const sig = tl.length + ':' + (tl.length ? tl[tl.length - 1].b : 0);
  if (box.dataset.sig === sig) return;
  box.dataset.sig = sig;
  const max = Math.max(1, ...tl.map(p => p.b));
  $('#tlPeak').textContent = tl.length ? `пик ${fmtBytes(max)}/с` : '—';
  if (!tl.length) {
    box.innerHTML = '<span class="tl-empty">ожидание трафика</span>';
    return;
  }
  box.innerHTML = tl.map(p => `<i style="height:${Math.max(3, Math.round(p.b / max * 100))}%" title="${fmtBytes(p.b)} в секунду"></i>`).join('');
}

/* ---------- карточка узла ---------- */

function relatedNodes(node) {
  const all = S.snap?.nodes || [];
  const out = [];
  for (const n of all) {
    if (n.ip === node.ip) continue;
    const sameSni = node.sni && n.sni && n.sni === node.sni;
    const sameProc = Object.keys(n.processes || {}).some(p => node.processes && node.processes[p]);
    if (sameSni || sameProc) out.push(n);
  }
  return out.sort((a, b) => (b.out_bytes + b.in_bytes) - (a.out_bytes + a.in_bytes)).slice(0, 8);
}

function renderDetails() {
  const box = $('#details');
  const empty = $('#detailsEmpty');
  if (!box || !empty) return;
  const node = S.selected && (S.snap?.nodes || []).find(n => n.ip === S.selected);
  if (!node) {
    box.hidden = true;
    empty.hidden = false;
    return;
  }
  box.hidden = false;
  empty.hidden = true;
  const procs = Object.entries(node.processes || {}).sort((a, b) => b[1].bytes - a[1].bytes);
  const badgeClass = catOf(node);
  const city = [node.city, node.country].filter(Boolean).join(', ') || '—';
  const rel = relatedNodes(node);
  box.innerHTML = `
    <div class="node-card ${node.blocked ? 'is-blocked' : ''}">
      <div class="details-top">
        <span class="badge ${esc(badgeClass)}">${esc(catTitle(node))}</span>
        <div class="row-gap">
          <button class="btn ghost small" id="detailsFirewall">Брандмауэр</button>
          <button class="btn small ${node.blocked ? '' : 'danger'}" id="detailsBlock">${node.blocked ? 'Разблокировать' : 'Заблокировать'}</button>
          <button class="btn icon small" id="detailsClose" aria-label="Закрыть">✕</button>
        </div>
      </div>
      <h1>${esc(nameOf(node))}</h1>
      <div class="muted ell">${esc(node.ip)}${node.port ? ' · ' + node.port : ''}${node.proto ? ' · ' + esc(node.proto) : ''}</div>
      <div class="bytes-row">
        <div><b>${fmtBytes(node.out_bytes)}</b><span>отправлено</span></div>
        <div><b>${fmtBytes(node.in_bytes)}</b><span>получено</span></div>
      </div>
      <dl class="dl">
        <dt>Страна</dt><dd>${esc(node.country || '—')}</dd>
        <dt>Город</dt><dd>${esc(city)}</dd>
        <dt>Категория</dt><dd>${esc(catTitle(node))}</dd>
        <dt>Организация</dt><dd>${esc(node.org || '—')}</dd>
        <dt>Пакеты</dt><dd>${fmtNum(node.packets)}</dd>
        <dt>Впервые</dt><dd>${fmtClock(node.first_seen)}</dd>
        <dt>Активность</dt><dd>${fmtClock(node.last_seen)}</dd>
      </dl>
      <div class="sec-title"><span>Процессы</span><span class="muted">${procs.length}</span></div>
      <ul class="plist">
        ${procs.length ? procs.map(([name, st]) => `
          <li><span class="ell">${esc(name)}</span><span>${fmtBytes(st.bytes)}</span></li>
        `).join('') : '<li class="muted">процесс не определён</li>'}
      </ul>
      ${rel.length ? `
        <div class="sec-title"><span>Иные IP-адреса</span><span class="muted">${rel.length}</span></div>
        <ul class="iplist">
          ${rel.map(n => `<li class="iprow ${n.blocked ? 'is-blocked' : ''}">
            <button class="iplink" data-ip="${esc(n.ip)}">
              <span class="ip">${esc(n.ip)}</span>
              <span class="sni ell">${esc(n.sni || n.org || n.country || '—')}</span>
              <span class="num">${fmtBytes(n.out_bytes + n.in_bytes)}</span>
            </button>
            <button class="act ${n.blocked ? 'on' : ''}" data-block="${esc(n.ip)}" title="${n.blocked ? 'Разблокировать' : 'Заблокировать'}">${n.blocked ? '✓' : '⊘'}</button>
          </li>`).join('')}
        </ul>` : ''}
    </div>`;
}

function selectNode(node) {
  S.selected = node.ip;
  renderDetails();
}

function currentSelected() {
  return S.selected ? (S.snap?.nodes || []).find(n => n.ip === S.selected) : null;
}

/* ---------- действия ---------- */

let toastTimer = null;

function toast(message) {
  const el = $('#toast');
  if (!el) return;
  el.textContent = message;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, 4200);
}

async function toggleBlock(ip, on) {
  const r = await fetch(`/api/block?ip=${encodeURIComponent(ip)}&on=${on ? 1 : 0}`, { method: 'POST' })
    .then(x => x.json()).catch(() => null);
  if (r && r.ok) {
    toast(on ? 'Адрес заблокирован: ' + ip : 'Адрес разблокирован: ' + ip);
  } else {
    toast('Не удалось изменить блокировку');
  }
  poll();
}

async function firewallRule(ip, on) {
  toast('Подтвердите запрос прав администратора');
  await fetch(`/api/firewall?ip=${encodeURIComponent(ip)}&on=${on ? 1 : 0}`, { method: 'POST' }).catch(() => null);
  poll();
}

async function exportReport() {
  const r = await fetch('/api/export', { method: 'POST' }).then(x => x.json()).catch(() => null);
  if (r && r.ok) toast('Отчёт сохранён: ' + r.path);
  else toast('Не удалось сохранить отчёт');
}

function openBlockedModal() {
  const overlay = $('#blockedOverlay');
  if (!overlay) return;
  overlay.hidden = false;
  renderBlockedModal();
}

function renderBlockedModal() {
  const ul = $('#blockedList');
  if (!ul) return;
  const list = S.snap?.blocked || [];
  ul.innerHTML = list.length
    ? list.map(ip => `<li>
        <span class="ell">${esc(ip)}</span>
        <button class="act" data-block="${esc(ip)}" title="Разблокировать">✓</button>
      </li>`).join('')
    : '<li class="mini-empty">Список пуст</li>';
  const foot = $('#blockedFoot');
  if (foot) foot.textContent = `Адресов: ${list.length}`;
}


/* ---------- модальное окно установки ---------- */

function setupState() {
  const snap = S.snap;
  if (!snap) return;
  const cap = snap.capture || {};
  const npcap = $('#npcapState');
  const btnNpcap = $('#btnNpcap');
  if (npcap) npcap.textContent = cap.npcap ? 'установлен' : 'не найден';
  if (btnNpcap) {
    btnNpcap.disabled = !!cap.npcap;
    btnNpcap.textContent = cap.npcap ? 'Готово' : 'Установить';
    btnNpcap.classList.toggle('primary', !cap.npcap);
  }
  const geo = $('#geoState');
  const btnGeo = $('#btnGeo');
  if (geo) geo.textContent = snap.geo_ready ? 'установлена' : 'не установлена';
  if (btnGeo) {
    btnGeo.disabled = !!snap.geo_ready;
    btnGeo.textContent = snap.geo_ready ? 'Готово' : 'Установить';
  }
  const busy = snap.setup_busy || '';
  const prog = $('#setupProgress');
  const bar = $('#setupBar');
  const meta = $('#setupMeta');
  const p = snap.setup_progress;
  if (prog && bar) {
    const on = !!p || (busy && busy !== 'error' && busy !== 'installer');
    prog.hidden = !on;
    if (meta) meta.hidden = !p;
    if (p) {
      const pct = p.total ? Math.min(100, Math.round(p.done * 100 / p.total)) : 0;
      bar.style.width = (p.total ? Math.max(2, pct) : 100) + '%';
      const pctEl = $('#setupPercent');
      const detEl = $('#setupDetail');
      if (pctEl) pctEl.textContent = p.total ? pct + '%' : fmtBytes(p.done);
      if (detEl) {
        const parts = [];
        parts.push(p.total ? `${fmtBytes(p.done)} из ${fmtBytes(p.total)}` : `получено ${fmtBytes(p.done)}`);
        parts.push(p.speed ? `${fmtBytes(p.speed)}/с` : 'подключение…');
        if (p.eta) parts.push(`осталось ${fmtDur(p.eta)}`);
        detEl.textContent = parts.join(' · ');
      }
    } else if (on) {
      const m = busy.match(/(\d+)%/);
      bar.style.width = m ? m[1] + '%' : '35%';
    }
    const logEl = $('#setupLog');
    if (on && logEl && !logEl.hidden) {
      logEl.textContent = (snap.setup_log || []).join('\n') + '\n' + busy;
      logEl.scrollTop = logEl.scrollHeight;
    }
  }
  const log = $('#setupLog');
  if (log && !log.hidden) {
    const text = (snap.setup_log || []).join('\n');
    if (log.textContent !== text) {
      log.textContent = text;
      log.scrollTop = log.scrollHeight;
    }
  }
}

function openSetup(force) {
  const overlay = $('#setupOverlay');
  if (!overlay) return;
  overlay.hidden = false;
  setupState();
  if (force) S.setupDismissed = false;
}

function maybeAutoSetup() {
  const snap = S.snap;
  if (!snap || S.setupDismissed) return;
  const need = !snap.capture?.npcap || !snap.geo_ready;
  if (need && $('#setupOverlay').hidden) openSetup();
}

/* ---------- граф ---------- */

function ensureAngles(nodes) {
  const used = [];
  for (const n of nodes) {
    if (graph.angles.has(n.ip)) used.push(graph.angles.get(n.ip));
  }
  for (const n of nodes) {
    if (graph.angles.has(n.ip)) continue;
    let best = 0;
    let bestGap = -1;
    if (used.length === 0) {
      best = -Math.PI / 2;
    } else {
      const sorted = [...used].sort((a, b) => a - b);
      for (let i = 0; i < sorted.length; i++) {
        const a = sorted[i];
        const b = i + 1 < sorted.length ? sorted[i + 1] : sorted[0] + Math.PI * 2;
        const gap = b - a;
        if (gap > bestGap) { bestGap = gap; best = a + gap / 2; }
      }
    }
    graph.angles.set(n.ip, best);
    used.push(best);
  }
}

function graphLayout(w, h) {
  const nodes = (S.snap?.nodes || []).slice();
  ensureAngles(nodes);
  const minDim = Math.min(w, h);
  const n = Math.max(nodes.length, 1);
  const spacing = 112;
  let ring = Math.max(minDim * 0.3, (n * spacing) / (Math.PI * 2));
  ring = Math.min(ring, Math.max(minDim * 0.62, 240));
  return { nodes, ring, cx: 0, cy: -10 };
}

function nodePos(n, layout, t) {
  const a = graph.angles.get(n.ip) ?? 0;
  const drift = Math.sin(t * 0.5 + a * 1.7) * 2.5;
  return {
    x: layout.cx + Math.cos(a) * (layout.ring + drift),
    y: layout.cy + Math.sin(a) * (layout.ring + drift),
    a,
  };
}

function screenOf(cam, w, h, x, y) {
  return {
    x: w / 2 + cam.x + x * cam.zoom,
    y: h / 2 + cam.y + y * cam.zoom,
  };
}

function drawGraph(ctx, w, h, t) {
  const snap = S.snap;
  const layout = graphLayout(w, h);
  const cam = graph.cam;
  graph.hits = [];
  if (!snap) return;

  // ориентиры
  ctx.save();
  ctx.strokeStyle = S.colors.line;
  ctx.globalAlpha = 0.55;
  ctx.lineWidth = 1;
  ctx.setLineDash([3, 7]);
  const c = screenOf(cam, w, h, layout.cx, layout.cy);
  ctx.beginPath();
  ctx.arc(c.x, c.y, layout.ring * cam.zoom, 0, Math.PI * 2);
  ctx.stroke();
  ctx.restore();

  const local = {
    ip: snap.host_ip || 'local',
    sni: snap.host_name || 'этот компьютер',
    name: snap.host_name,
    category: 'lan',
  };
  const localPos = screenOf(cam, w, h, layout.cx, layout.cy);

  // рёбра
  const items = layout.nodes.map(n => ({ n, p: nodePos(n, layout, t) }));
  for (const { n, p } of items) {
    const a = screenOf(cam, w, h, p.x, p.y);
    const dim = !matches(n);
    ctx.save();
    ctx.globalAlpha = dim ? 0.06 : 0.42;
    const color = colorOf(n);
    const width = Math.min(1 + Math.log1p((n.out_bytes + n.in_bytes) / 16384), 5.5);
    const grad = ctx.createLinearGradient(localPos.x, localPos.y, a.x, a.y);
    grad.addColorStop(0, S.colors.accent);
    grad.addColorStop(1, color);
    ctx.strokeStyle = grad;
    ctx.lineWidth = Math.max(0.8, width * Math.min(cam.zoom, 1.6));
    ctx.beginPath();
    ctx.moveTo(localPos.x, localPos.y);
    const mx = (localPos.x + a.x) / 2;
    const my = (localPos.y + a.y) / 2;
    const dx = a.x - localPos.x;
    const dy = a.y - localPos.y;
    const bend = 0.08;
    ctx.quadraticCurveTo(mx - dy * bend, my + dx * bend, a.x, a.y);
    ctx.stroke();

    // стрелка у узла
    const ang = Math.atan2(a.y - localPos.y, a.x - localPos.x);
    const r = 13 * cam.zoom;
    const ax = a.x - Math.cos(ang) * (r + 3);
    const ay = a.y - Math.sin(ang) * (r + 3);
    ctx.globalAlpha = dim ? 0.08 : 0.6;
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.moveTo(ax + Math.cos(ang) * 5, ay + Math.sin(ang) * 5);
    ctx.lineTo(ax + Math.cos(ang + 2.5) * 5, ay + Math.sin(ang + 2.5) * 5);
    ctx.lineTo(ax + Math.cos(ang - 2.5) * 5, ay + Math.sin(ang - 2.5) * 5);
    ctx.closePath();
    ctx.fill();
    ctx.restore();
  }

  // узлы
  for (const { n, p } of items) {
    const a = screenOf(cam, w, h, p.x, p.y);
    const dim = !matches(n);
    const alert = !!n.alerted;
    const color = colorOf(n);
    const r = 13 * cam.zoom * Math.min(1.25, 1 + Math.log1p((n.out_bytes + n.in_bytes) / 4_000_000) * 0.12);
    ctx.save();
    ctx.globalAlpha = dim ? 0.12 : 1;

    if (alert) {
      const pulse = 1 + Math.sin(t * 3 + p.a) * 0.12;
      ctx.beginPath();
      ctx.arc(a.x, a.y, r + 8 * cam.zoom * pulse, 0, Math.PI * 2);
      ctx.strokeStyle = S.colors.crit;
      ctx.globalAlpha = dim ? 0.1 : 0.35;
      ctx.lineWidth = 2;
      ctx.stroke();
      ctx.globalAlpha = dim ? 0.12 : 1;
    }

    ctx.beginPath();
    ctx.arc(a.x, a.y, r + 5 * cam.zoom, 0, Math.PI * 2);
    ctx.fillStyle = color;
    ctx.globalAlpha = dim ? 0.05 : 0.14;
    ctx.fill();

    ctx.globalAlpha = dim ? 0.12 : 1;
    ctx.beginPath();
    ctx.arc(a.x, a.y, r, 0, Math.PI * 2);
    ctx.fillStyle = color;
    ctx.fill();
    ctx.lineWidth = 1.6;
    ctx.strokeStyle = S.colors.bg;
    ctx.stroke();

    drawGlobe(ctx, a.x, a.y, r * 0.72, S.colors.bg);

    if (alert) {
      ctx.beginPath();
      ctx.arc(a.x + r * 0.75, a.y - r * 0.75, 5.5, 0, Math.PI * 2);
      ctx.fillStyle = S.colors.crit;
      ctx.fill();
      ctx.fillStyle = '#fff';
      ctx.font = 'bold 9px Inter, Segoe UI, sans-serif';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText('!', a.x + r * 0.75, a.y - r * 0.75 + 0.5);
    }
    ctx.restore();

    graph.hits.push({ n, x: a.x, y: a.y, r: Math.max(r + 6, 14) });
  }

  // центр
  ctx.save();
  ctx.beginPath();
  ctx.arc(localPos.x, localPos.y, 26 * cam.zoom, 0, Math.PI * 2);
  ctx.fillStyle = S.colors.accent;
  ctx.globalAlpha = 0.16;
  ctx.fill();
  ctx.globalAlpha = 1;
  ctx.beginPath();
  ctx.arc(localPos.x, localPos.y, 20 * cam.zoom, 0, Math.PI * 2);
  ctx.fillStyle = S.colors.accent;
  ctx.fill();
  drawMonitor(ctx, localPos.x, localPos.y, 11 * cam.zoom, S.colors.bg);
  ctx.restore();
  graph.hits.push({ local: true, x: localPos.x, y: localPos.y, r: 26 * cam.zoom });

  // подписи с проверкой пересечений
  const labels = [];
  labels.push({ x: localPos.x, y: localPos.y + 30 * cam.zoom + 10, text: snap.host_name || 'этот компьютер', bold: true, color: S.colors.text, size: 12 });
  for (const { n, p } of items) {
    if (!matches(n)) continue;
    if (cam.zoom < 0.62) continue;
    const a = screenOf(cam, w, h, p.x, p.y);
    labels.push({
      x: a.x,
      y: a.y + 13 * cam.zoom + 10,
      text: shortName(n),
      color: catOf(n) === 'lan' ? S.colors.text : S.colors.muted,
      size: 11,
      bold: false,
      priority: (n.out_bytes + n.in_bytes),
    });
  }
  labels.sort((x, y) => (Number(!!y.bold) - Number(!!x.bold)) || ((y.priority || 0) - (x.priority || 0)));
  drawLabels(ctx, labels);
}

function drawLabels(ctx, labels) {
  const placed = [];
  ctx.save();
  ctx.textAlign = 'center';
  ctx.textBaseline = 'top';
  for (const l of labels) {
    ctx.font = `${l.bold ? '600 ' : ''}${l.size}px Inter, "Segoe UI Variable Text", "Segoe UI", sans-serif`;
    const w = ctx.measureText(l.text).width;
    const box = { x: l.x - w / 2 - 3, y: l.y - 2, w: w + 6, h: l.size + 5 };
    if (placed.some(b => box.x < b.x + b.w && box.x + box.w > b.x && box.y < b.y + b.h && box.y + box.h > b.y)) continue;
    placed.push(box);
    ctx.fillStyle = l.color;
    ctx.fillText(l.text, l.x, l.y);
  }
  ctx.restore();
}

function drawGlobe(ctx, x, y, r, color) {
  ctx.save();
  ctx.strokeStyle = color;
  ctx.lineWidth = Math.max(1, r * 0.16);
  ctx.beginPath();
  ctx.arc(x, y, r, 0, Math.PI * 2);
  ctx.stroke();
  ctx.beginPath();
  ctx.ellipse(x, y, r * 0.45, r, 0, 0, Math.PI * 2);
  ctx.stroke();
  ctx.beginPath();
  ctx.moveTo(x - r, y);
  ctx.lineTo(x + r, y);
  ctx.stroke();
  ctx.restore();
}

function drawMonitor(ctx, x, y, r, color) {
  ctx.save();
  ctx.strokeStyle = color;
  ctx.lineWidth = Math.max(1.2, r * 0.16);
  ctx.beginPath();
  ctx.roundRect(x - r, y - r * 0.72, r * 2, r * 1.3, r * 0.16);
  ctx.stroke();
  ctx.beginPath();
  ctx.moveTo(x, y + r * 0.58);
  ctx.lineTo(x, y + r * 0.95);
  ctx.moveTo(x - r * 0.5, y + r * 0.95);
  ctx.lineTo(x + r * 0.5, y + r * 0.95);
  ctx.stroke();
  ctx.restore();
}

/* ---------- карта ---------- */

function neRaw(lon, lat) {
  const l = lon * Math.PI / 180;
  const p = lat * Math.PI / 180;
  const p2 = p * p;
  const p4 = p2 * p2;
  const x = l * (0.8707 - 0.131979 * p2 + p4 * (-0.013791 + p4 * (0.003971 * p2 - 0.001529 * p4)));
  const y = p * (1.007226 + p2 * (0.015085 + p4 * (-0.044475 + 0.028874 * p2 - 0.005916 * p4)));
  return [x, y];
}

function tzGuess() {
  const anchors = {
    'Europe/Moscow': [37.6, 55.8], 'Europe/Kaliningrad': [20.5, 54.7],
    'Europe/London': [-0.1, 51.5], 'Europe/Paris': [2.35, 48.85],
    'Europe/Berlin': [13.4, 52.5], 'Europe/Madrid': [-3.7, 40.4],
    'Asia/Almaty': [76.9, 43.2], 'Asia/Tbilisi': [44.8, 41.7],
    'Asia/Yerevan': [44.5, 40.2], 'Asia/Baku': [49.9, 40.4],
    'Asia/Tashkent': [69.2, 41.3], 'Asia/Tokyo': [139.7, 35.7],
    'Asia/Shanghai': [121.5, 31.2], 'Asia/Dubai': [55.3, 25.2],
    'America/New_York': [-74, 40.7], 'America/Los_Angeles': [-118.2, 34],
  };
  try {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
    if (anchors[tz]) return anchors[tz];
    if (tz.startsWith('Europe/')) return [10, 50];
    if (tz.startsWith('Asia/')) return [90, 45];
    if (tz.startsWith('America/')) return [-95, 40];
  } catch { /* без Intl */ }
  return [37.6, 55.8];
}

function buildWorld() {
  if (!worldPath) return false;
  return true;
}

async function loadWorld() {
  try {
    const r = await fetch('/world.json', { cache: 'force-cache' });
    const data = await r.json();
    const p = new Path2D();
    for (const ring of data.rings || []) {
      for (let i = 0; i < ring.length; i++) {
        const [lon, lat] = ring[i];
        const [x, y] = neRaw(lon, lat);
        if (i === 0) p.moveTo(x, -y);
        else p.lineTo(x, -y);
      }
      p.closePath();
    }
    worldPath = p;
  } catch (e) {
    console.warn('world', e);
    worldPath = new Path2D();
  }
}

function mapSelf() {
  if (S.selfOverride) return { pos: S.selfOverride, approx: false, custom: true };
  if (S.selfPos) return { pos: S.selfPos, approx: S.selfApprox, custom: false };
  return { pos: tzGuess(), approx: true, custom: false };
}

function mapBase(w, h) {
  const base = Math.min(w / 6.3, h / 2.95);
  return { base, cx: w / 2, cy: h / 2 };
}

function project(lon, lat, geo, cam, w, h) {
  const [x, y] = neRaw(lon, lat);
  const s = geo.base * cam.zoom;
  return { x: geo.cx + cam.x + x * s, y: geo.cy + cam.y - y * s };
}

function drawMap(ctx, w, h, t) {
  if (!buildWorld()) return;
  const snap = S.snap;
  const cam = mapCam;
  const geo = mapBase(w, h);
  const s = geo.base * cam.zoom;
  mapHits = [];

  // океан
  ctx.save();
  ctx.fillStyle = S.colors.bg;
  ctx.fillRect(0, 0, w, h);

  // сетка
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.translate(geo.cx + cam.x, geo.cy + cam.y);
  ctx.scale(s, s);
  ctx.strokeStyle = S.colors.surface2;
  ctx.lineWidth = 0.7 / s;
  ctx.beginPath();
  for (let lon = -180; lon <= 180; lon += 30) {
    for (let lat = -80; lat <= 80; lat += 4) {
      const [x, y] = neRaw(lon, lat);
      if (lat === -80) ctx.moveTo(x, -y); else ctx.lineTo(x, -y);
    }
  }
  for (let lat = -60; lat <= 60; lat += 30) {
    for (let lon = -180; lon <= 180; lon += 4) {
      const [x, y] = neRaw(lon, lat);
      if (lon === -180) ctx.moveTo(x, -y); else ctx.lineTo(x, -y);
    }
  }
  ctx.stroke();

  // страны
  ctx.fillStyle = S.colors.surface;
  ctx.strokeStyle = S.colors.line;
  ctx.lineWidth = 0.8 / s;
  ctx.fill(worldPath);
  ctx.stroke(worldPath);
  ctx.restore();

  // позиция пользователя
  const self = mapSelf();
  const up = project(self.pos[0], self.pos[1], geo, cam, w, h);

  if (snap) {
    const nodes = snap.nodes || [];
    const geoNodes = nodes.filter(n => (n.lat || n.lon) && !isPrivate(n.ip));
    for (const n of geoNodes) {
      const p = project(n.lon, n.lat, geo, cam, w, h);
      if (p.x < -80 || p.x > w + 80 || p.y < -80 || p.y > h + 80) continue;
      const dim = !matches(n);
      const color = colorOf(n);
      const bytes = (n.out_bytes || 0) + (n.in_bytes || 0);
      ctx.save();
      ctx.globalAlpha = dim ? 0.06 : 1;

      ctx.beginPath();
      ctx.moveTo(up.x, up.y);
      const mx = (up.x + p.x) / 2;
      const my = (up.y + p.y) / 2;
      const dx = p.x - up.x;
      const dy = p.y - up.y;
      ctx.quadraticCurveTo(mx - dy * 0.16, my + dx * 0.16, p.x, p.y);
      ctx.strokeStyle = color;
      ctx.globalAlpha = dim ? 0.05 : 0.45;
      const lw = Math.min(0.8 + Math.log1p(bytes / 512), 3.2);
      ctx.lineWidth = lw;
      ctx.setLineDash([7, 9]);
      ctx.lineDashOffset = -((t * 26) % 16);
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.globalAlpha = dim ? 0.06 : 1;

      const r = Math.min(3 + Math.log1p((n.packets || 0) * 0.4), 8);
      ctx.beginPath();
      ctx.arc(p.x, p.y, r + 4 + Math.sin(t * 2 + r) * 2, 0, Math.PI * 2);
      ctx.strokeStyle = color;
      ctx.globalAlpha = dim ? 0.05 : 0.3;
      ctx.lineWidth = 1.4;
      ctx.stroke();
      ctx.globalAlpha = dim ? 0.08 : 1;
      ctx.beginPath();
      ctx.arc(p.x, p.y, r, 0, Math.PI * 2);
      ctx.fillStyle = color;
      ctx.fill();
      ctx.lineWidth = 1.4;
      ctx.strokeStyle = S.colors.bg;
      ctx.stroke();
      ctx.restore();
      mapHits.push({ n, x: p.x, y: p.y, r: Math.max(r + 6, 12) });
    }

    // подписи
    const labelled = geoNodes.slice().sort((a, b) => (b.out_bytes + b.in_bytes) - (a.out_bytes + a.in_bytes)).slice(0, 14);
    const labels = [];
    for (const n of labelled) {
      if (n.packets < 3) continue;
      const p = project(n.lon, n.lat, geo, cam, w, h);
      if (p.x < 0 || p.x > w || p.y < 0 || p.y > h) continue;
      const name = n.sni || n.city || n.ip;
      labels.push({
        x: p.x,
        y: p.y + 12,
        text: name.length > 18 ? name.slice(0, 16) + '…' : name,
        color: S.colors.muted,
        size: 10,
        priority: n.out_bytes + n.in_bytes,
      });
    }
    drawLabels(ctx, labels);
  }

  // пульс пользователя
  ctx.save();
  for (let i = 0; i < 2; i++) {
    const base = 10 + i * 8;
    const grow = ((t * 30 + i * 20) % 60) / 60;
    ctx.beginPath();
    ctx.arc(up.x, up.y, base + grow * 26, 0, Math.PI * 2);
    ctx.strokeStyle = '#3b82f6';
    ctx.globalAlpha = 0.35 * (1 - grow);
    ctx.lineWidth = 1.4;
    ctx.stroke();
  }
  ctx.globalAlpha = 1;
  ctx.beginPath();
  ctx.arc(up.x, up.y, 6.5, 0, Math.PI * 2);
  ctx.fillStyle = '#3b82f6';
  ctx.fill();
  ctx.lineWidth = 1.5;
  ctx.strokeStyle = '#bfdbfe';
  ctx.stroke();
  ctx.fillStyle = '#93c5fd';
  ctx.font = '600 11px Inter, "Segoe UI", sans-serif';
  ctx.textAlign = 'left';
  ctx.textBaseline = 'middle';
  ctx.fillText(self.custom ? 'Вы' : (self.approx ? 'Вы (примерно)' : 'Вы'), up.x + 11, up.y);
  ctx.restore();
}

/* ---------- холст ---------- */

const canvas = $('#canvas');
const ctx = canvas.getContext('2d');
let dpr = 1;
let viewW = 0;
let viewH = 0;

function resize() {
  const rect = canvas.parentElement.getBoundingClientRect();
  dpr = Math.min(window.devicePixelRatio || 1, 2.5);
  viewW = Math.max(200, Math.floor(rect.width));
  viewH = Math.max(200, Math.floor(rect.height));
  canvas.width = Math.floor(viewW * dpr);
  canvas.height = Math.floor(viewH * dpr);
  canvas.style.width = viewW + 'px';
  canvas.style.height = viewH + 'px';
}

function frame(now) {
  requestAnimationFrame(frame);
  if (document.hidden) return;
  if (S.view === 'apps') return;
  if (!viewW) resize();
  const t = now / 1000;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, viewW, viewH);
  if (S.view === 'graph') drawGraph(ctx, viewW, viewH, t);
  else drawMap(ctx, viewW, viewH, t);
}

/* ---------- жесты ---------- */

function setupStage() {
  const stage = $('#stage');
  let drag = null;
  const camOf = () => (S.view === 'graph' ? graph.cam : mapCam);

  stage.addEventListener('mousedown', e => {
    if (e.button !== 0 || S.view === 'apps') return;
    drag = { x: e.clientX, y: e.clientY, ox: camOf().x, oy: camOf().y, moved: false };
  });

  window.addEventListener('mousemove', e => {
    if (S.view === 'apps') {
      stage.style.cursor = 'default';
      return;
    }
    if (drag) {
      const dx = e.clientX - drag.x;
      const dy = e.clientY - drag.y;
      if (Math.abs(dx) + Math.abs(dy) > 4) drag.moved = true;
      if (drag.moved) {
        const cam = camOf();
        cam.x = drag.ox + dx;
        cam.y = drag.oy + dy;
        S.mapMoved = true;
        stage.style.cursor = 'grabbing';
      }
      return;
    }
    if (!S.snap) return;
    const rect = stage.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;
    const hits = S.view === 'graph' ? graph.hits : mapHits;
    const hit = hits.find(h => !h.local && Math.hypot(mx - h.x, my - h.y) <= h.r);
    stage.style.cursor = hit ? 'pointer' : 'default';
    hover(hit ? hit.n : null, e.clientX, e.clientY);
  });

  window.addEventListener('mouseup', e => {
    if (S.view === 'apps') { drag = null; return; }
    if (!drag) return;
    const wasDrag = drag.moved;
    drag = null;
    stage.style.cursor = 'default';
    if (wasDrag) return;
    const rect = stage.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;
    const hits = S.view === 'graph' ? graph.hits : mapHits;
    const hit = hits.find(h => !h.local && Math.hypot(mx - h.x, my - h.y) <= h.r);
    if (hit) selectNode(hit.n);
    else if (my > 0 && my < rect.height) { S.selected = null; renderDetails(); }
  });

  stage.addEventListener('wheel', e => {
    if (!S.snap || S.view === 'apps') return;
    e.preventDefault();
    const cam = camOf();
    const rect = stage.getBoundingClientRect();
    const mx = e.clientX - rect.left - rect.width / 2;
    const my = e.clientY - rect.top - rect.height / 2;
    const before = cam.zoom;
    const factor = Math.exp(-e.deltaY * 0.0014);
    const min = S.view === 'graph' ? 0.4 : 0.6;
    const max = S.view === 'graph' ? 3.2 : 12;
    cam.zoom = Math.max(min, Math.min(max, cam.zoom * factor));
    const k = cam.zoom / before;
    cam.x = mx - (mx - cam.x) * k;
    cam.y = my - (my - cam.y) * k;
    S.mapMoved = true;
    renderChrome();
  }, { passive: false });

  stage.addEventListener('dblclick', () => {
    if (S.view === 'graph') graph.cam = { x: 0, y: 0, zoom: 1 };
    else mapCam = { x: 0, y: 0, zoom: 1 };
    renderChrome();
  });

  stage.addEventListener('mouseleave', () => hover(null));
}

let tooltipEl = null;

function hover(node, cx, cy) {
  if (!tooltipEl) {
    tooltipEl = document.createElement('div');
    tooltipEl.className = 'tip';
    tooltipEl.hidden = true;
    document.body.appendChild(tooltipEl);
  }
  if (!node) {
    tooltipEl.hidden = true;
    return;
  }
  const city = [node.city, node.country].filter(Boolean).join(', ');
  tooltipEl.innerHTML = `
    <div class="tip-name">${esc(nameOf(node))}</div>
    ${city ? `<div class="tip-sub">${esc(city)}</div>` : ''}
    ${node.org ? `<div class="tip-sub">${esc(node.org)}</div>` : ''}
    <div class="tip-row">
      <span style="color:${colorOf(node)}">${esc(catTitle(node))}</span>
      <span>${fmtNum(node.packets)} пак · ${fmtBytes((node.out_bytes || 0) + (node.in_bytes || 0))}</span>
    </div>`;
  tooltipEl.hidden = false;
  const pad = 14;
  const rect = tooltipEl.getBoundingClientRect();
  let left = cx + pad;
  let top = cy - 10;
  if (left + rect.width > window.innerWidth - 8) left = cx - rect.width - pad;
  if (top + rect.height > window.innerHeight - 8) top = window.innerHeight - rect.height - 8;
  tooltipEl.style.left = left + 'px';
  tooltipEl.style.top = top + 'px';
}

/* ---------- интерфейс ---------- */

function setupUi() {
  applyTheme();

  $$('.tab').forEach(tab => {
    tab.addEventListener('click', () => {
      S.view = tab.getAttribute('data-view');
      $$('.tab').forEach(t => {
        const on = t === tab;
        t.classList.toggle('is-on', on);
        t.setAttribute('aria-selected', on ? 'true' : 'false');
      });
      resize();
      renderChrome();
      renderPanels();
    });
  });

  $('#btnPause').addEventListener('click', async () => {
    S.paused = !S.paused;
    renderChrome();
    if (!S.paused) poll();
  });

  const gear = $('#btnGear');
  const menu = $('#gearMenu');
  gear.addEventListener('click', e => {
    e.stopPropagation();
    const open = menu.hidden;
    menu.hidden = !open;
    gear.setAttribute('aria-expanded', open ? 'true' : 'false');
  });
  document.addEventListener('click', e => {
    if (!menu.hidden && !menu.contains(e.target) && e.target !== gear) {
      menu.hidden = true;
      gear.setAttribute('aria-expanded', 'false');
    }
  });

  $('#chkLight').addEventListener('change', e => {
    S.light = e.target.checked;
    localStorage.setItem(STORE_THEME, S.light ? 'light' : 'dark');
    applyTheme();
    ulReset();
  });

  $('#chkSelfGeo').addEventListener('change', async e => {
    if (e.target.checked) {
      S.selfPos = null;
      await post('/api/selfgeo/on');
    } else {
      await post('/api/selfgeo/off');
      S.selfPos = null;
      S.selfApprox = false;
    }
    poll();
  });

  $('#menuSetup').addEventListener('click', () => {
    menu.hidden = true;
    gear.setAttribute('aria-expanded', 'false');
    openSetup(true);
  });

  $('#menuData').addEventListener('click', () => {
    menu.hidden = true;
    gear.setAttribute('aria-expanded', 'false');
    post('/api/open-data');
  });

  $('#menuExport').addEventListener('click', () => {
    menu.hidden = true;
    gear.setAttribute('aria-expanded', 'false');
    exportReport();
  });

  $('#menuBlocked').addEventListener('click', () => {
    menu.hidden = true;
    gear.setAttribute('aria-expanded', 'false');
    openBlockedModal();
  });

  $('#btnExport').addEventListener('click', exportReport);
  $('#btnBlocked').addEventListener('click', openBlockedModal);

  $('#blockedClose').addEventListener('click', () => { $('#blockedOverlay').hidden = true; });
  $('#blockedOverlay').addEventListener('click', e => {
    if (e.target === $('#blockedOverlay')) $('#blockedOverlay').hidden = true;
  });

  document.addEventListener('click', e => {
    const blockBtn = e.target.closest('[data-block]');
    if (blockBtn) {
      e.preventDefault();
      e.stopPropagation();
      const ip = blockBtn.getAttribute('data-block');
      const node = (S.snap?.nodes || []).find(n => n.ip === ip);
      toggleBlock(ip, !(node && node.blocked));
      return;
    }
    const fireBtn = e.target.closest('#detailsFirewall');
    if (fireBtn) {
      const node = currentSelected();
      if (node) firewallRule(node.ip, !node.blocked);
      return;
    }
    const blockToggle = e.target.closest('#detailsBlock');
    if (blockToggle) {
      const node = currentSelected();
      if (node) toggleBlock(node.ip, !node.blocked);
      return;
    }
    const closeBtn = e.target.closest('#detailsClose');
    if (closeBtn) {
      S.selected = null;
      renderDetails();
      return;
    }
    const toggle = e.target.closest('[data-toggle]');
    if (toggle) {
      const name = toggle.getAttribute('data-toggle');
      if (S.appsOpen.has(name)) S.appsOpen.delete(name);
      else S.appsOpen.add(name);
      const ul = $('#appsList');
      if (ul) ul.dataset.sig = '';
      renderApps();
      return;
    }
    const link = e.target.closest('[data-ip]');
    if (link) {
      const ip = link.getAttribute('data-ip');
      const node = (S.snap?.nodes || []).find(n => n.ip === ip);
      if (node) selectNode(node);
    }
  });

  $('#setupClose').addEventListener('click', () => {
    $('#setupOverlay').hidden = true;
    S.setupDismissed = true;
  });

  $('#setupOverlay').addEventListener('click', e => {
    if (e.target === $('#setupOverlay')) {
      $('#setupOverlay').hidden = true;
      S.setupDismissed = true;
    }
  });

  $('#btnNpcap').addEventListener('click', async () => {
    await post('/api/setup/npcap');
    poll();
  });

  $('#btnGeo').addEventListener('click', async () => {
    await post('/api/setup/geo');
    poll();
  });

  $('#btnCheck').addEventListener('click', async () => {
    await post('/api/capture/restart');
    poll();
  });

  $('#btnOpenLog').addEventListener('click', () => {
    const log = $('#setupLog');
    log.hidden = !log.hidden;
    if (!log.hidden) setupState();
  });

  const search = $('#search');
  search.addEventListener('input', e => {
    S.search = e.target.value.trim();
  });

  $$('#legend .lg').forEach(el => {
    el.addEventListener('click', () => {
      const key = el.getAttribute('data-cat');
      S.legendFilter = S.legendFilter === key ? '' : key;
      $$('#legend .lg').forEach(x => x.classList.toggle('is-on', x.getAttribute('data-cat') === S.legendFilter));
    });
  });

  window.addEventListener('resize', resize);
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') {
      $('#setupOverlay').hidden = true;
      $('#blockedOverlay').hidden = true;
      if (S.selected) { S.selected = null; renderDetails(); }
    }
  });
}

function ulReset() {
  const apps = $('#appsList');
  if (apps) apps.dataset.sig = '';
  $('#alertList').dataset.sig = '';
  ['#lanList', '#extList', '#recentList'].forEach(sel => {
    const el = $(sel);
    if (el) el.dataset.sig = '';
  });
  renderPanels();
}

function boot() {
  setupUi();
  setupStage();
  resize();
  loadWorld();
  poll();
  setInterval(poll, 1000);
  requestAnimationFrame(frame);
}

boot();
