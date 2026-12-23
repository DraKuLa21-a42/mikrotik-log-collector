'use strict';

/* Усі дані з логів потрапляють у DOM лише через textContent / append(рядок),
   ніколи через innerHTML: імена користувачів і повідомлення контролює відправник. */

const $ = (sel, root = document) => root.querySelector(sel);

function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat()) {
    if (kid != null && kid !== false) el.append(kid.nodeType ? kid : String(kid));
  }
  return el;
}

const SVG_NS = 'http://www.w3.org/2000/svg';
function svg(tag, attrs = {}) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  return el;
}

/* ---------- довідники ---------- */
const CATS = ['firewall', 'auth', 'dhcp', 'wifi', 'vpn', 'system'];
const CAT_LABELS = { firewall: 'Firewall', auth: 'Входи', dhcp: 'DHCP', wifi: 'Wi‑Fi', vpn: 'VPN', system: 'Система' };
const EVENT_LABELS = {
  firewall: 'Firewall', login_failure: 'Невдалий вхід', login_success: 'Вхід', logout: 'Вихід',
  dhcp_assigned: 'DHCP видано', dhcp_deassigned: 'DHCP звільнено', dhcp_offer: 'DHCP пропозиція',
  wifi_connected: 'Wi‑Fi підключився', wifi_disconnected: 'Wi‑Fi відключився',
  vpn_login: 'VPN вхід', vpn_logout: 'VPN вихід', vpn_other: 'VPN', other: 'Інше',
};
const LEVEL_LABELS = { critical: 'critical', error: 'error', warning: 'warning', info: 'info', debug: 'debug' };
const RANGES = { '15m': 900, '1h': 3600, '24h': 86400, '7d': 604800, '30d': 2592000, all: 0 };
const PAGE = 100;
const MAX_ROWS = 1000;
const URL_KEYS = ['q', 'range', 'device', 'category', 'event', 'level', 'ip', 'user', 'mac', 'since', 'until', 'nohide'];

const state = {
  q: '', range: '24h', device: '', category: '', event: '', level: '',
  ip: '', user: '', mac: '', since: null, until: null, live: false, nohide: false,
};
let hideRules = [];
let rows = [];
let hasMore = false;
let maxId = 0;
let baseParams = {};
let loadSeq = 0;
let liveTimer = null;
let metaLoadedAt = 0;
let lastPulseAt = 0;
const expanded = new Set();

/* ---------- час ---------- */
const pad = (n) => String(n).padStart(2, '0');
const ymd = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
const hms = (ts) => { const d = new Date(ts * 1000); return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`; };
const hm = (ts) => { const d = new Date(ts * 1000); return `${pad(d.getHours())}:${pad(d.getMinutes())}`; };
const fullDate = (ts) => `${ymd(new Date(ts * 1000))} ${hms(ts)}`;
const dayTitle = (ts) => new Date(ts * 1000).toLocaleDateString('uk-UA', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' });
const shortDT = (ts) => `${ymd(new Date(ts * 1000))} ${hm(ts)}`;

/* ---------- API ---------- */
async function api(path, params = {}, init = {}) {
  const url = new URL(path, location.href);
  for (const [k, v] of Object.entries(params)) {
    if (v !== '' && v != null) url.searchParams.set(k, v);
  }
  let res;
  try {
    res = await fetch(url, { credentials: 'same-origin', ...init });
  } catch (e) {
    throw new Error('Немає звʼязку із сервером');
  }
  if (res.status === 401) { showLogin(); throw new Error('unauthorized'); }
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(typeof body.detail === 'string' ? body.detail : (Array.isArray(body.detail) ? 'Некоректні дані' : res.statusText));
  }
  return res.json();
}

/* ---------- стан <-> URL ---------- */
function readUrl() {
  const p = new URLSearchParams(location.search);
  for (const k of URL_KEYS) if (p.has(k)) state[k] = p.get(k);
  state.since = p.has('since') ? Number(p.get('since')) || null : null;
  state.until = p.has('until') ? Number(p.get('until')) || null : null;
  state.nohide = p.get('nohide') === '1';
  if (!(state.range in RANGES) && state.range !== 'custom') state.range = '24h';
  if (state.range === 'custom' && !state.since) state.range = '24h';
}

function writeUrl() {
  const p = new URLSearchParams();
  for (const k of URL_KEYS) {
    const v = state[k];
    if (k === 'nohide') { if (v) p.set('nohide', '1'); continue; }
    if (v === '' || v == null) continue;
    if (k === 'range' && v === '24h') continue;
    if ((k === 'since' || k === 'until') && state.range !== 'custom') continue;
    p.set(k, v);
  }
  history.replaceState(null, '', p.toString() ? `?${p}` : location.pathname);
}

function queryParams() {
  const custom = state.range === 'custom';
  const secs = RANGES[state.range];
  return {
    text: state.q.trim(), device: state.device, category: state.category,
    event: state.event, level: state.level, ip: state.ip, user: state.user, mac: state.mac,
    since: custom ? state.since : (secs ? Math.floor(Date.now() / 1000) - secs : ''),
    until: custom ? state.until : '',
    nohide: state.nohide ? 1 : '',
  };
}

/* ---------- вхід / вихід ---------- */
function showLogin(message) {
  stopLive();
  $('#app').hidden = true;
  $('#login').hidden = false;
  const err = $('#login-error');
  err.hidden = !message;
  err.textContent = message || '';
  $('#login-user').focus();
}

async function doLogin(ev) {
  ev.preventDefault();
  const body = JSON.stringify({ username: $('#login-user').value, password: $('#login-pass').value });
  let res;
  try {
    res = await fetch('api/login', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body });
  } catch (e) {
    return showLogin('Немає звʼязку із сервером');
  }
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    return showLogin(typeof data.detail === 'string' ? data.detail : 'Не вдалося увійти');
  }
  $('#login-pass').value = '';
  const data = await res.json();
  startApp(data.user);
}

async function doLogout() {
  await fetch('api/logout', { method: 'POST', credentials: 'same-origin' }).catch(() => { });
  rows = [];
  showLogin();
}

/* ---------- фільтри ---------- */
function fillSelect(sel, placeholder, values, current, labelFn = (v) => v) {
  const list = values.includes(current) || !current ? values : [current, ...values];
  sel.replaceChildren(h('option', { value: '' }, placeholder),
    ...list.map((v) => h('option', { value: v }, labelFn(v))));
  sel.value = current || '';
}

let metaPromise = null;

function loadMeta() {
  if (metaPromise) return metaPromise;
  metaPromise = (async () => {
    try {
      const m = await api('api/meta');
      metaLoadedAt = Date.now();
      fillSelect($('#f-device'), 'Усі пристрої', m.devices, state.device);
      fillSelect($('#f-category'), 'Усі категорії', m.categories, state.category, (v) => CAT_LABELS[v] || v);
      fillSelect($('#f-event'), 'Усі події', m.events, state.event, (v) => EVENT_LABELS[v] || v);
      fillSelect($('#f-level'), 'Усі рівні', m.levels, state.level, (v) => LEVEL_LABELS[v] || v);
    } catch (e) { /* список фільтрів не критичний */ }
  })().finally(() => { metaPromise = null; });
  return metaPromise;
}

function renderControls() {
  for (const b of document.querySelectorAll('#ranges button')) {
    b.setAttribute('aria-pressed', String(b.dataset.range === state.range));
  }
  $('#q').value = state.q;
  for (const key of ['device', 'category', 'event', 'level']) $(`#f-${key}`).value = state[key];

  const chips = [];
  if (state.range === 'custom') {
    const label = state.until ? `${shortDT(state.since)} – ${shortDT(state.until)}` : `від ${shortDT(state.since)}`;
    chips.push(chip('Період', label, () => { state.range = '24h'; state.since = state.until = null; reload(); }));
  }
  for (const [key, title] of [['ip', 'IP'], ['user', 'Користувач'], ['mac', 'MAC']]) {
    if (state[key]) chips.push(chip(title, state[key], () => { state[key] = ''; reload(); }));
  }
  $('#chips').replaceChildren(...chips);

  const noLive = state.range === 'custom' && state.until;
  $('#live').disabled = Boolean(noLive);
  $('#live').checked = state.live && !noLive;
}

function chip(title, value, onRemove) {
  return h('span', { class: 'chip' }, title + ': ', h('b', {}, value),
    h('button', { type: 'button', 'aria-label': `Прибрати фільтр: ${title}`, onclick: onRemove }, '×'));
}

function setFilter(kind, value) {
  state[kind] = value;
  reload();
}

/* ---------- завантаження ---------- */
function setNote(text, retry) {
  $('#results').replaceChildren(h('div', { class: 'note' }, text,
    retry ? h('button', { class: 'ghost', type: 'button', onclick: reload }, 'Спробувати ще раз') : null));
  $('#more').hidden = true;
}

async function reload() {
  const seq = ++loadSeq;
  writeUrl();
  renderControls();
  if (!rows.length) setNote('Завантаження…');
  if (Date.now() - metaLoadedAt > 60000) loadMeta();
  baseParams = queryParams();
  // Графік рахується довше за список, тож запити йдуть паралельно, а список
  // показується одразу, не чекаючи на графік.
  const pulseReq = api('api/pulse', baseParams);
  pulseReq.catch(() => { });
  $('#pulse-total').textContent = 'Рахую події…';
  try {
    const logs = await api('api/logs', { ...baseParams, limit: PAGE });
    if (seq !== loadSeq) return;
    rows = logs.rows;
    hasMore = logs.has_more;
    maxId = rows.reduce((m, r) => Math.max(m, r.id), 0);
    renderRows();
  } catch (e) {
    if (seq !== loadSeq || e.message === 'unauthorized') return;
    rows = [];
    setNote(`Не вдалося завантажити події: ${e.message}.`, true);
  }
  try {
    const pulse = await pulseReq;
    if (seq !== loadSeq) return;
    renderPulse(pulse);
    lastPulseAt = Date.now();
  } catch (e) {
    if (seq !== loadSeq || e.message === 'unauthorized') return;
    $('#pulse-total').textContent = 'Не вдалося побудувати графік';
  }
}

async function loadMore() {
  const seq = loadSeq;
  $('#more').disabled = true;
  try {
    const logs = await api('api/logs', { ...baseParams, limit: PAGE, offset: rows.length });
    if (seq !== loadSeq) return;
    rows.push(...logs.rows);
    hasMore = logs.has_more;
    renderRows();
  } catch (e) {
    if (e.message !== 'unauthorized') setNote(`Не вдалося завантажити події: ${e.message}.`, true);
  } finally {
    $('#more').disabled = false;
  }
}

/* ---------- наживо ---------- */
function stopLive() { clearInterval(liveTimer); liveTimer = null; }

function startLive() {
  stopLive();
  liveTimer = setInterval(pollLive, 3000);
}

async function pollLive() {
  if (document.hidden || !state.live || (state.range === 'custom' && state.until)) return;
  const seq = loadSeq;
  try {
    const res = await api('api/logs', { ...baseParams, after_id: maxId, limit: 200 });
    if (seq !== loadSeq || !res.rows.length) return;
    rows = [...res.rows, ...rows];
    if (rows.length > MAX_ROWS) { rows.length = MAX_ROWS; hasMore = true; }
    maxId = rows.reduce((m, r) => Math.max(m, r.id), maxId);
    renderRows();
    if (Date.now() - lastPulseAt > 15000) {
      renderPulse(await api('api/pulse', queryParams()));
      lastPulseAt = Date.now();
    }
  } catch (e) { /* наступна спроба через 3 с */ }
}

/* ---------- рендер списку ---------- */
function val(kind, v, text) {
  if (v == null || v === '') return null;
  return h('button', {
    class: 'val', type: 'button', title: 'Показати лише це',
    onclick: (e) => { e.stopPropagation(); setFilter(kind, String(v)); },
  }, text ?? String(v));
}
const faint = (t) => (t ? h('span', { class: 'faint' }, t) : null);
const tag = (t) => (t ? h('span', { class: 'tag' }, t) : null);

function endpoint(ip, port) {
  if (!ip) return null;
  return h('span', { class: 'ep' }, val('ip', ip), port != null ? faint(`:${port}`) : null);
}

function summary(r) {
  const x = r.extra && typeof r.extra === 'object' ? r.extra : {};
  switch (r.event) {
    case 'firewall':
      return [endpoint(r.src_ip, r.src_port), faint('→'), endpoint(r.dst_ip, r.dst_port), tag(r.proto),
      (r.in_iface || r.out_iface) ? faint(`${r.in_iface || '?'} → ${r.out_iface || '?'}`) : null,
      tag(x.prefix), faint(x.chain)];
    case 'login_failure': case 'login_success': case 'logout':
      return [val('user', r.username), faint('з'), val('ip', r.src_ip), faint(x.service ? `через ${x.service}` : '')];
    case 'dhcp_assigned': case 'dhcp_deassigned': case 'dhcp_offer':
      return [val('ip', r.dst_ip), faint(r.event === 'dhcp_deassigned' ? 'від' : 'для'), val('mac', r.mac), faint(x.server)];
    case 'wifi_connected': case 'wifi_disconnected':
      return [val('mac', r.mac), faint(r.in_iface ? `на ${r.in_iface}` : ''),
      x.signal != null ? tag(`${x.signal} дБм`) : null,
      r.event === 'wifi_disconnected' ? faint(x.detail) : null];
    case 'vpn_login': case 'vpn_logout':
      return [val('user', r.username), r.dst_ip ? faint('отримав') : null, val('ip', r.dst_ip),
      r.src_ip ? faint('з') : null, val('ip', r.src_ip)];
    default:
      return [h('span', {}, r.message)];
  }
}

function detailEl(r) {
  const x = r.extra && typeof r.extra === 'object' ? r.extra : {};
  const fields = [
    ['Час', fullDate(r.ts)], ['Пристрій', r.device], ['Надіслано з', r.source_ip],
    ['Теми RouterOS', r.topics], ['Рівень', r.level],
    ['Від (IP)', val('ip', r.src_ip)], ['Порт відправника', r.src_port],
    ['До (IP)', val('ip', r.dst_ip)], ['Порт призначення', r.dst_port],
    ['Протокол', r.proto], ['Вхідний інтерфейс', r.in_iface], ['Вихідний інтерфейс', r.out_iface],
    ['MAC', val('mac', r.mac)], ['Користувач', val('user', r.username)],
    ...Object.entries(x).map(([k, v]) => [k, typeof v === 'object' ? JSON.stringify(v) : v]),
  ].filter(([, v]) => v != null && v !== '');

  const pre = h('pre', { class: 'raw' }, r.raw || r.message);
  const copyBtn = h('button', { class: 'ghost', type: 'button', onclick: () => copyText(r.raw || r.message, copyBtn) }, 'Копіювати рядок');
  const hideBtn = h('button', { class: 'ghost', type: 'button', onclick: () => openHide({ kind: 'glob', pattern: suggestGlob(r.message) }) }, 'Приховати подібні…');
  return h('div', { class: 'detail' },
    h('dl', { class: 'fields' }, fields.map(([k, v]) => h('div', {}, h('dt', {}, k), h('dd', {}, v)))),
    pre, h('div', { class: 'detail-actions' }, copyBtn, hideBtn));
}

async function copyText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
  } catch (e) {
    const ta = h('textarea', {}, text);
    document.body.append(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
  }
  btn.textContent = 'Скопійовано';
  setTimeout(() => { btn.textContent = 'Копіювати рядок'; }, 1500);
}

function rowEl(r) {
  const open = expanded.has(r.id);
  const cat = CATS.includes(r.category) ? r.category : 'system';
  const toggle = () => toggleRow(r.id);
  const line = h('div', { class: 'line', onclick: (e) => { if (!e.target.closest('.val')) toggle(); } },
    h('button', { class: 'twisty', type: 'button', 'aria-expanded': String(open), 'aria-label': 'Показати деталі', onclick: (e) => { e.stopPropagation(); toggle(); } }, h('span', {}, '›')),
    h('time', { class: 't', datetime: new Date(r.ts * 1000).toISOString() }, hms(r.ts)),
    h('span', { class: 'dev', title: r.device }, r.device),
    h('span', { class: 'ev' }, h('i', { class: `dot c-${cat}` }), EVENT_LABELS[r.event] || r.event || 'Інше'),
    h('div', { class: 'sum' }, summary(r)));
  const art = h('article', { class: `row cat-${cat}${r.event === 'login_failure' ? ' bad' : ''}`, id: `r${r.id}` }, line);
  if (open) art.append(detailEl(r));
  return art;
}

function toggleRow(id) {
  if (expanded.has(id)) expanded.delete(id); else expanded.add(id);
  const r = rows.find((x) => x.id === id);
  const old = document.getElementById(`r${id}`);
  if (r && old) old.replaceWith(rowEl(r));
}

function renderRows() {
  const box = $('#results');
  if (!rows.length) {
    setNote('Подій за цими фільтрами немає. Змініть період або приберіть фільтри.');
    return;
  }
  const frag = document.createDocumentFragment();
  let lastDay = '';
  for (const r of rows) {
    const day = ymd(new Date(r.ts * 1000));
    if (day !== lastDay) {
      frag.append(h('h2', { class: 'day' }, dayTitle(r.ts)));
      lastDay = day;
    }
    frag.append(rowEl(r));
  }
  box.replaceChildren(frag);
  $('#more').hidden = !hasMore;
}

/* ---------- пульс подій ---------- */
function renderPulse(p) {
  const W = 600, H = 72, n = p.count, bw = W / n;
  const buckets = Array.from({ length: n }, () => ({}));
  let total = 0;
  const present = new Set();
  for (const d of p.data) {
    if (d.b < 0 || d.b >= n) continue;
    const c = CATS.includes(d.category) ? d.category : 'system';
    buckets[d.b][c] = (buckets[d.b][c] || 0) + d.n;
    total += d.n;
    present.add(c);
  }
  const sums = buckets.map((b) => Object.values(b).reduce((a, c) => a + c, 0));
  const max = Math.max(1, ...sums);

  const root = svg('svg', { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', role: 'img', 'aria-label': 'Кількість подій у часі за категоріями' });
  buckets.forEach((b, i) => {
    let y = H;
    for (const c of CATS) {
      if (!b[c]) continue;
      const hgt = Math.max(1.5, (b[c] / max) * (H - 2));
      y -= hgt;
      root.append(svg('rect', { x: i * bw + 0.5, y, width: Math.max(bw - 1, 0.5), height: hgt, class: `c-${c}` }));
    }
    const t0 = p.start + i * p.step;
    const hit = svg('rect', { x: i * bw, y: 0, width: bw, height: H, class: 'hit' });
    const title = svg('title');
    title.textContent = `${shortDT(t0)}: ${sums[i]}`;
    hit.append(title);
    hit.addEventListener('click', () => {
      state.range = 'custom';
      state.since = t0;
      state.until = t0 + p.step - 1;
      state.live = false;
      reload();
    });
    root.append(hit);
  });
  $('#pulse').replaceChildren(root);
  $('#pulse-total').textContent = `Подій у періоді: ${total.toLocaleString('uk-UA')}`;
  $('#legend').replaceChildren(...CATS.filter((c) => present.has(c)).map((c) =>
    h('li', {}, h('i', { class: `dot c-${c}` }), CAT_LABELS[c])));
  $('#axis-start').textContent = shortDT(p.start);
  $('#axis-end').textContent = shortDT(p.end);
  renderHiddenNote(p.hidden || 0);
}

/* ---------- приховування повідомлень ---------- */
const KIND_LABELS = { contains: 'Містить', glob: 'Маска', regex: 'Regex' };
const KIND_HELP = {
  contains: 'Приховує повідомлення, що містять цей текст (без урахування регістру).',
  glob: 'Маска на все повідомлення: * — будь-які символи, ? — один символ. Наприклад: *address-list*',
  regex: 'Регулярний вираз (Python, пошук у будь-якому місці). Наприклад: address-list=(blocklist|bogons)',
};
const jsonInit = (method, obj) => ({ method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(obj) });

/* Пропонує маску з повідомлення: IP, MAC і числа замінює на *. */
function suggestGlob(msg) {
  let s = String(msg).replace(/[\[*?]/g, (c) => `[${c}]`);
  s = s.replace(/\b\d{1,3}(?:\.\d{1,3}){3}(?:[:/]\d+)?\b/g, '*')
    .replace(/\b[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\b/g, '*')
    .replace(/\b\d+\b/g, '*');
  return `*${s}*`.replace(/\*{2,}/g, '*');
}

async function loadHide() {
  try {
    hideRules = (await api('api/hide')).rules;
  } catch (e) { hideRules = []; }
  renderHideButton();
}

function renderHideButton() {
  const n = hideRules.filter((r) => r.enabled).length;
  $('#hide-open').textContent = n ? `Приховування (${n})` : 'Приховування';
}

function renderHiddenNote(hidden) {
  const note = $('#hidden-note');
  note.replaceChildren();
  if (!hideRules.some((r) => r.enabled)) return;
  const toggle = (value, label) => h('button', { class: 'linklike', type: 'button', onclick: () => { state.nohide = value; reload(); } }, label);
  if (state.nohide) note.append('Приховування вимкнено ', toggle(false, 'Увімкнути'));
  else note.append(`Приховано: ${hidden.toLocaleString('uk-UA')} `, toggle(true, 'Показати все'));
}

function renderHideList() {
  const list = $('#hide-list');
  if (!hideRules.length) {
    list.replaceChildren(h('li', { class: 'hide-empty' }, 'Правил ще немає.'));
    return;
  }
  list.replaceChildren(...hideRules.map((r) => h('li', { class: 'hide-item' },
    h('label', { class: 'hide-toggle' },
      h('input', { type: 'checkbox', checked: r.enabled, onchange: (e) => changeRule(r.id, { enabled: e.target.checked }) }),
      h('span', { class: 'hide-title' }, r.name || KIND_LABELS[r.kind])),
    h('span', { class: 'tag' }, KIND_LABELS[r.kind]),
    h('code', { class: 'hide-pat' }, r.pattern),
    h('button', { class: 'ghost', type: 'button', onclick: () => removeRule(r.id) }, 'Видалити'))));
}

function showHideError(msg) {
  const el = $('#hide-error');
  el.hidden = !msg;
  el.textContent = msg || '';
}

function updateHideHelp() {
  $('#hide-help').textContent = KIND_HELP[$('#hide-kind').value];
  $('#hide-pattern').placeholder = { contains: 'address-list', glob: '*address-list*', regex: 'address-list=(blocklist|bogons)' }[$('#hide-kind').value];
}

function openHide(prefill) {
  const dlg = $('#hide-dialog');
  $('#hide-kind').value = prefill?.kind || 'contains';
  $('#hide-pattern').value = prefill?.pattern || '';
  $('#hide-name').value = '';
  $('#hide-preview').replaceChildren();
  showHideError('');
  updateHideHelp();
  renderHideList();
  if (dlg.showModal) { if (!dlg.open) dlg.showModal(); } else dlg.setAttribute('open', '');
  $('#hide-pattern').focus();
}

function closeHide() {
  const dlg = $('#hide-dialog');
  if (dlg.close) dlg.close(); else dlg.removeAttribute('open');
}

async function addHideRule(ev) {
  ev.preventDefault();
  showHideError('');
  try {
    await api('api/hide', {}, jsonInit('POST', {
      name: $('#hide-name').value, kind: $('#hide-kind').value, pattern: $('#hide-pattern').value,
    }));
    $('#hide-pattern').value = '';
    $('#hide-name').value = '';
    $('#hide-preview').replaceChildren();
    state.nohide = false;
    await loadHide();
    renderHideList();
    reload();
  } catch (e) {
    if (e.message !== 'unauthorized') showHideError(e.message);
  }
}

async function changeRule(id, patch) {
  try {
    await api(`api/hide/${id}`, {}, jsonInit('PATCH', patch));
    await loadHide();
    renderHideList();
    reload();
  } catch (e) {
    if (e.message !== 'unauthorized') showHideError(e.message);
  }
}

async function removeRule(id) {
  try {
    await api(`api/hide/${id}`, {}, { method: 'DELETE' });
    await loadHide();
    renderHideList();
    reload();
  } catch (e) {
    if (e.message !== 'unauthorized') showHideError(e.message);
  }
}

async function previewHide() {
  const pattern = $('#hide-pattern').value;
  const box = $('#hide-preview');
  showHideError('');
  if (!pattern) { box.replaceChildren(); return; }
  box.textContent = 'Перевіряю…';
  try {
    const r = await api('api/hide/preview', { ...queryParams(), kind: $('#hide-kind').value, pattern });
    box.replaceChildren(
      h('p', {}, `Збігів у поточній вибірці: ${r.count.toLocaleString('uk-UA')}`),
      r.samples.length ? h('ul', { class: 'samples' }, r.samples.map((m) => h('li', {}, m))) : null);
  } catch (e) {
    box.replaceChildren();
    if (e.message !== 'unauthorized') showHideError(e.message);
  }
}

/* ---------- запуск ---------- */
function startApp(user) {
  $('#login').hidden = true;
  $('#app').hidden = false;
  $('#whoami').textContent = user;
  loadMeta();
  loadHide();
  reload();
  if (state.live) startLive();
}

function init() {
  readUrl();
  $('#login-form').addEventListener('submit', doLogin);
  $('#logout').addEventListener('click', doLogout);
  $('#more').addEventListener('click', loadMore);

  let timer;
  $('#q').addEventListener('input', (e) => {
    clearTimeout(timer);
    timer = setTimeout(() => { state.q = e.target.value; reload(); }, 300);
  });
  for (const b of document.querySelectorAll('#ranges button')) {
    b.addEventListener('click', () => { state.range = b.dataset.range; state.since = state.until = null; reload(); });
  }
  for (const key of ['device', 'category', 'event', 'level']) {
    $(`#f-${key}`).addEventListener('change', (e) => { state[key] = e.target.value; reload(); });
  }
  $('#live').addEventListener('change', (e) => {
    state.live = e.target.checked;
    if (state.live) { startLive(); reload(); } else stopLive();
  });

  $('#hide-open').addEventListener('click', () => openHide());
  $('#hide-close').addEventListener('click', closeHide);
  $('#hide-form').addEventListener('submit', addHideRule);
  $('#hide-test').addEventListener('click', previewHide);
  $('#hide-kind').addEventListener('change', updateHideHelp);

  api('api/me').then((me) => startApp(me.user)).catch((e) => {
    if (e.message !== 'unauthorized') showLogin(e.message);
  });
}

init();