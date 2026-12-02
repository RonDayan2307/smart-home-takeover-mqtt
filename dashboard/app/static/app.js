import {
  DEVICES,
  LOG_FILTER,
  LOG_PREFIX,
  ago,
  clock,
  commandTopics,
  deviceReadTopics,
  isSubscriptionLog,
  logLevel,
  parseInfo,
  parseLogPayload,
  summarize,
} from './logic.js';
import { deviceIcon } from './icons.js';

const $ = (id) => document.getElementById(id);
const clamp = (n, lo, hi) => Math.max(lo, Math.min(hi, n));
const MAX_DEVICE_LOG = 200;
const MAX_LOG_LINES = 1000;

/* ---------------------------------------------------------------- state */

const state = {
  user: null,
  roles: [],
  can: { read: {}, write: {} }, // topic -> boolean, from POST /api/permissions/check
  logAccess: false, // did the stream accept the broker-log filter?
  devices: {}, // id -> { info, raw: {topic: {payload, ts}}, log: [], lastSeen, alertAt }
  positions: {}, // id -> {x, y}
  stream: null,
  streamRetry: null,
  logLines: [], // { ts, level, topic, text }
  logPaused: false,
  modal: null, // { id, tab }
};

function resetDevices() {
  for (const d of DEVICES) {
    state.devices[d.id] = { info: null, raw: {}, log: [], lastSeen: null, alertAt: null };
    state.positions[d.id] = { x: d.x, y: d.y };
  }
}
resetDevices();

/* ---------------------------------------------------------------- helpers */

/**
 * Tiny DOM builder. Everything goes in through textContent / setAttribute, never innerHTML,
 * because device payloads and log lines are untrusted.
 */
function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) continue;
    if (key === 'class') el.className = value;
    else if (key === 'text') el.textContent = value;
    else if (key.startsWith('on')) el.addEventListener(key.slice(2), value);
    else if (value === true) el.setAttribute(key, '');
    else el.setAttribute(key, value);
  }
  for (const child of children.flat()) {
    if (child !== undefined && child !== null && child !== false) el.append(child);
  }
  return el;
}

function toast(message, kind = '') {
  const el = h('div', { class: `toast ${kind}`, text: message });
  $('toasts').append(el);
  setTimeout(() => el.remove(), 4500);
}

function detailText(body, fallback) {
  const detail = body && body.detail;
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail)) return detail.map((d) => d.msg || String(d)).join('; ');
  return fallback;
}

async function api(path, { method = 'GET', body } = {}) {
  const res = await fetch(path, {
    method,
    credentials: 'same-origin',
    headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 204) return null;
  let data = null;
  try {
    data = await res.json();
  } catch {
    /* not JSON */
  }
  if (!res.ok) {
    const err = new Error(detailText(data, res.statusText));
    err.status = res.status;
    throw err;
  }
  return data;
}

function showBanner(message) {
  const el = $('banner');
  el.textContent = message;
  el.classList.toggle('hidden', !message);
}

function setStream(kind, text) {
  const pill = $('streamPill');
  pill.className = `pill ${kind}`;
  pill.replaceChildren(h('span', { class: `dot ${kind === 'ok' ? '' : kind || 'off'}` }), text);
}

/* ---------------------------------------------------------------- login / logout */

function showLogin(message = '') {
  stopStream();
  closeModal();
  state.user = null;
  $('app').classList.add('hidden');
  $('login').classList.remove('hidden');
  const err = $('loginerr');
  err.textContent = message;
  err.classList.toggle('hidden', !message);
  $('p').value = '';
  $('u').focus();
}

async function onLogin(event) {
  event.preventDefault();
  const button = $('loginBtn');
  button.disabled = true;
  try {
    const me = await api('/api/auth/login', {
      method: 'POST',
      body: { username: $('u').value.trim(), password: $('p').value },
    });
    $('p').value = '';
    await enterApp(me.username);
  } catch (e) {
    const message =
      e.status === 401 ? 'Invalid username or password' : e.status === 503 ? `Broker unavailable: ${e.message}` : e.message;
    showLogin(message);
  } finally {
    button.disabled = false;
  }
}

async function onLogout() {
  try {
    await api('/api/auth/logout', { method: 'POST' });
  } catch {
    /* even if this fails, leave the UI */
  }
  showLogin();
}

/* ---------------------------------------------------------------- entering the app */

async function enterApp(username) {
  resetDevices();
  state.user = username;
  state.can = { read: {}, write: {} };
  state.roles = [];
  state.logAccess = false;
  state.logLines = [];
  $('blog').replaceChildren();

  $('login').classList.add('hidden');
  $('app').classList.remove('hidden');
  $('whoName').textContent = username;
  loadLayout();
  showBanner('');

  let permissionsOk = true;
  try {
    await loadPermissions();
  } catch (e) {
    if (e.status === 401) {
      showLogin('Session ended — please log in again.');
      return;
    }
    permissionsOk = false;
    showBanner(`Permission lookup failed: ${e.message}. Controls and live data are unavailable.`);
  }

  renderRoles();
  renderCanvas();
  updateAclSummary();
  showTab('lab');
  if (permissionsOk) startStream();
  else setStream('bad', 'no live data');
}

async function loadPermissions() {
  const perms = await api('/api/permissions');
  state.roles = perms.roles;
  const checks = [];
  for (const d of DEVICES) {
    for (const topic of deviceReadTopics(d)) checks.push({ access: 'read', topic });
    for (const topic of commandTopics(d)) checks.push({ access: 'write', topic });
  }
  const results = await api('/api/permissions/check', { method: 'POST', body: { checks } });
  for (const r of results) state.can[r.access][r.topic] = r.allowed;
}

function renderRoles() {
  $('whoRole').textContent = state.roles.length ? state.roles.join(', ') : '(no role)';
}

function updateAclSummary() {
  const visible = DEVICES.filter((d) => state.can.read[d.info]).length;
  const commands = new Set(
    DEVICES.flatMap((d) => commandTopics(d)).filter((t) => state.can.write[t]),
  ).size;
  $('aclSummary').textContent = `${visible}/${DEVICES.length} devices visible · ${commands} command topics`;
}

/* ---------------------------------------------------------------- tabs */

function showTab(name) {
  if (name === 'broker' && !state.logAccess) name = 'lab';
  for (const tab of document.querySelectorAll('.tab')) tab.classList.toggle('on', tab.id === `tab-${name}`);
  for (const b of document.querySelectorAll('nav button')) b.classList.toggle('on', b.dataset.tab === name);
  if (name === 'lab') drawLinks();
}

function updateTabs() {
  $('brokerTabBtn').classList.toggle('hidden', !state.logAccess);
  if (!state.logAccess && $('tab-broker').classList.contains('on')) showTab('lab');
}

/* ---------------------------------------------------------------- live stream */

function stopStream() {
  if (state.stream) state.stream.close();
  state.stream = null;
  clearTimeout(state.streamRetry);
  state.streamRetry = null;
}

function startStream() {
  stopStream();
  const params = new URLSearchParams();
  for (const d of DEVICES) {
    for (const topic of deviceReadTopics(d)) if (state.can.read[topic]) params.append('topic', topic);
  }
  // Ask for the broker log too; the server only subscribes if this user is allowed to read it.
  params.append('topic', LOG_FILTER);

  // One stream per page: browsers allow only ~6 HTTP/1.1 connections per site.
  const es = new EventSource(`/api/stream?${params}`);
  state.stream = es;
  setStream('warn', 'connecting…');

  es.addEventListener('open', () => setStream('ok', 'live'));

  es.addEventListener('hello', (e) => {
    const { subscribed } = JSON.parse(e.data);
    state.logAccess = subscribed.includes(LOG_FILTER);
    updateTabs();
    $('logNote').textContent = state.logAccess
      ? 'Live feed of $SYS/broker/log/#. Only events seen while this page is open are shown; the broker keeps no history.'
      : '';
    if (subscribed.length === 0) {
      es.close();
      setStream('', 'nothing to show');
    }
  });

  es.addEventListener('message', (e) => onStreamMessage(JSON.parse(e.data)));

  // Two different things arrive as an 'error' event: our own `event: error` from the server
  // (it has data), and a connection-level failure from the browser (it does not).
  es.addEventListener('error', (e) => {
    if (e.data) {
      setStream('warn', JSON.parse(e.data).detail);
      return; // the server ends the stream after this; EventSource reconnects by itself
    }
    if (es.readyState === EventSource.CLOSED) onStreamClosed();
    else setStream('warn', 'reconnecting…');
  });
}

async function onStreamClosed() {
  // The browser gave up (e.g. a 401 after logout/expiry). Find out why.
  try {
    await api('/api/auth/me');
  } catch (e) {
    if (e.status === 401) {
      showLogin('Session ended — please log in again.');
      return;
    }
  }
  setStream('warn', 'stream closed; retrying…');
  state.streamRetry = setTimeout(() => state.user && startStream(), 3000);
}

function onStreamMessage(m) {
  const ts = m.ts * 1000;
  const text = m.encoding === 'utf-8' ? m.payload : '(binary payload)';

  if (m.topic.startsWith(LOG_PREFIX)) {
    addLogLine(m.topic, text, ts);
    return;
  }
  const device = DEVICES.find((d) => d.info === m.topic || d.alert === m.topic);
  if (!device) return;

  const st = state.devices[device.id];
  st.raw[m.topic] = { payload: text, ts };
  st.log.push({ ts, topic: m.topic, text });
  if (st.log.length > MAX_DEVICE_LOG) st.log.shift();
  st.lastSeen = ts;
  const info = parseInfo(text);
  if (info) st.info = info;
  if (m.topic === device.alert) {
    st.alertAt = ts;
    toast(`${device.name}: alert`, 'bad');
  }
  renderBody(device);
  if (state.modal && state.modal.id === device.id) refreshModal(device);
}

/* ---------------------------------------------------------------- commands */

async function publish(topic, payload, qos = 1) {
  try {
    await api('/api/publish', { method: 'POST', body: { topic, payload, qos } });
    toast(`Sent ${payload} → ${topic}`);
    return true;
  } catch (e) {
    if (e.status === 401) showLogin('Session ended — please log in again.');
    else toast(e.message, 'bad');
    return false;
  }
}

/* ---------------------------------------------------------------- lab canvas */

function renderCanvas() {
  const canvas = $('canvas');
  for (const w of canvas.querySelectorAll('.widget')) w.remove();
  for (const device of DEVICES) {
    canvas.append(buildWidget(device));
    renderBody(device);
  }
  drawLinks();
}

function buildWidget(device) {
  const pos = state.positions[device.id];
  const header = h(
    'div',
    { class: 'hd' },
    h('span', { text: device.name }),
    h(
      'span',
      { class: 'hd-r' },
      h('span', { class: 'pill', id: `wp-${device.id}` }),
      h('button', { class: 'icon-btn', type: 'button', title: 'Details', text: '⤢', onclick: () => openDevice(device.id) }),
    ),
  );
  header.addEventListener('mousedown', (e) => startDrag(e, device.id));
  const widget = h('div', { class: 'widget', id: `w-${device.id}` }, header, h('div', { class: 'bd', id: `wb-${device.id}` }));
  widget.style.left = `${pos.x}px`;
  widget.style.top = `${pos.y}px`;
  return widget;
}

function kv(label, value, extra = {}) {
  return h('div', { class: 'kv' }, h('span', { text: label }), h('b', { text: value, ...extra }));
}

function renderBody(device) {
  const body = $(`wb-${device.id}`);
  const pill = $(`wp-${device.id}`);
  if (!body) return;
  body.replaceChildren();

  if (!state.can.read[device.info]) {
    pill.className = 'pill';
    pill.textContent = 'locked';
    body.append(
      h('div', { class: 'denied' }, '🚫 No access', h('br'), 'needs ', h('span', { class: 'chip', text: device.info })),
    );
    return;
  }

  const st = state.devices[device.id];
  const seen = st.lastSeen !== null;
  pill.className = `pill ${seen ? 'ok' : ''}`;
  pill.textContent = seen ? 'live' : 'no data yet';

  const summary = summarize(device, st.info);
  const icon = h('div');
  icon.innerHTML = deviceIcon(device.id, summary.flags); // constant markup built from booleans
  body.append(icon);
  for (const [label, value] of summary.fields) body.append(kv(label, value));
  body.append(kv('Last event', summary.event));
  if (seen) body.append(kv('Last seen', ago(st.lastSeen), { class: 'ago', 'data-ts': String(st.lastSeen) }));
  if (st.alertAt) body.append(kv('Last alert', clock(st.alertAt), { class: 'bad-text' }));

  if (!device.commands.some((c) => state.can.write[c.topic])) {
    body.append(h('div', { class: 'ro', text: '👁 read-only' }));
  }
  body.append(
    h(
      'div',
      { class: 'acts' },
      device.commands.map((c) => {
        const allowed = state.can.write[c.topic] === true;
        return h('button', {
          class: 'btn',
          type: 'button',
          text: c.label,
          disabled: !allowed,
          title: allowed ? `${c.payload} → ${c.topic}` : `Missing publish ACL on ${c.topic}`,
          onclick: () => publish(c.topic, c.payload),
        });
      }),
    ),
  );
}

function drawLinks() {
  const links = $('links');
  const canvas = $('canvas');
  const broker = $('brokerNode').getBoundingClientRect();
  const box = canvas.getBoundingClientRect();
  if (!box.width) return;
  const bx = broker.left - box.left + broker.width / 2;
  const by = broker.top - box.top + broker.height;
  links.replaceChildren();
  for (const d of DEVICES) {
    const p = state.positions[d.id];
    const x = p.x + 115;
    const y = p.y;
    const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    path.setAttribute('d', `M${bx} ${by} C ${bx} ${by + 80}, ${x} ${y - 80}, ${x} ${y}`);
    path.setAttribute('stroke', '#2f81f7');
    path.setAttribute('stroke-opacity', '.5');
    path.setAttribute('stroke-width', '1.5');
    path.setAttribute('stroke-dasharray', '5 4');
    path.setAttribute('fill', 'none');
    links.append(path);
  }
}

function startDrag(e, id) {
  if (e.target.closest('button')) return;
  const widget = $(`w-${id}`);
  const canvas = $('canvas');
  const sx = e.clientX;
  const sy = e.clientY;
  const ox = state.positions[id].x;
  const oy = state.positions[id].y;
  const move = (ev) => {
    const p = state.positions[id];
    p.x = clamp(ox + ev.clientX - sx, 0, canvas.clientWidth - 230);
    p.y = clamp(oy + ev.clientY - sy, 60, canvas.clientHeight - 60);
    widget.style.left = `${p.x}px`;
    widget.style.top = `${p.y}px`;
    drawLinks();
  };
  const up = () => {
    removeEventListener('mousemove', move);
    removeEventListener('mouseup', up);
    saveLayout();
  };
  addEventListener('mousemove', move);
  addEventListener('mouseup', up);
  e.preventDefault();
}

const layoutKey = () => `layout:${state.user}`;

function saveLayout() {
  try {
    localStorage.setItem(layoutKey(), JSON.stringify(state.positions));
  } catch {
    /* storage unavailable: layout just won't persist */
  }
}

function loadLayout() {
  try {
    const saved = JSON.parse(localStorage.getItem(layoutKey()) || 'null');
    if (!saved) return;
    for (const d of DEVICES) {
      const p = saved[d.id];
      if (p && Number.isFinite(p.x) && Number.isFinite(p.y)) state.positions[d.id] = { x: p.x, y: p.y };
    }
  } catch {
    /* ignore a corrupt saved layout */
  }
}

function resetLayout() {
  for (const d of DEVICES) state.positions[d.id] = { x: d.x, y: d.y };
  saveLayout();
  renderCanvas();
}

/* ---------------------------------------------------------------- device modal */

function openDevice(id) {
  const device = DEVICES.find((d) => d.id === id);
  if (!state.can.read[device.info]) {
    toast(`No subscribe access to ${device.info}`, 'bad');
    return;
  }
  state.modal = { id, tab: 'log' };
  renderModal(device);
  $('modal').classList.remove('hidden');
}

function closeModal() {
  state.modal = null;
  $('modal').classList.add('hidden');
}

function renderModal(device) {
  const st = state.devices[device.id];
  const tabs = [
    ['log', 'Event log'],
    ['topics', 'Topics & ACL'],
    ['raw', 'Raw payloads'],
  ];
  const tabBar = h(
    'div',
    { class: 'tabs2' },
    tabs.map(([key, label]) =>
      h('button', {
        type: 'button',
        class: key === state.modal.tab ? 'on' : '',
        text: label,
        onclick: () => {
          state.modal.tab = key;
          renderModal(device);
        },
      }),
    ),
  );

  $('dlg').replaceChildren(
    h(
      'div',
      { class: 'top' },
      h('h2', { text: device.name }),
      h('span', { class: 'pill', id: 'm-pill', text: st.lastSeen ? `seen ${ago(st.lastSeen)}` : 'no data yet' }),
      h('button', { class: 'btn', type: 'button', text: '✕', onclick: closeModal }),
    ),
    h('div', { class: 'body' }, h('div', { id: 'm-left' }), h('div', {}, tabBar, h('div', { id: 'm-panel' }))),
  );
  fillLeft(device);
  const panel = $('m-panel');
  if (state.modal.tab === 'log') panel.append(h('div', { class: 'log short', id: 'm-log' }));
  else if (state.modal.tab === 'topics') panel.append(topicsTable(device));
  else panel.append(rawPanel(device));
  refreshModal(device);
}

function fillLeft(device) {
  const st = state.devices[device.id];
  const summary = summarize(device, st.info);
  const icon = h('div');
  icon.innerHTML = deviceIcon(device.id, summary.flags);
  $('m-left').replaceChildren(
    icon,
    h('div', { class: 'sp' }),
    ...summary.fields.map(([label, value]) => kv(label, value)),
    kv('Last event', summary.event),
    h(
      'div',
      { class: 'acts' },
      device.commands.map((c) =>
        h('button', {
          class: 'btn',
          type: 'button',
          text: c.label,
          disabled: !state.can.write[c.topic],
          title: state.can.write[c.topic] ? `${c.payload} → ${c.topic}` : `Missing publish ACL on ${c.topic}`,
          onclick: () => publish(c.topic, c.payload),
        }),
      ),
    ),
  );
}

/** Update the live parts of an open modal without rebuilding it (the publish form keeps its input). */
function refreshModal(device) {
  if (!state.modal || state.modal.id !== device.id) return;
  const st = state.devices[device.id];
  $('m-pill').textContent = st.lastSeen ? `seen ${ago(st.lastSeen)}` : 'no data yet';
  fillLeft(device);
  if (state.modal.tab === 'log') {
    const box = $('m-log');
    const atBottom = box.scrollTop + box.clientHeight >= box.scrollHeight - 8;
    box.replaceChildren(
      ...(st.log.length
        ? st.log.map((e) => h('div', {}, h('span', { class: 't', text: clock(e.ts) }), ' ', `${e.topic.replace('smarthome/', '')}  ${e.text}`))
        : [h('div', { class: 't', text: 'No events received yet.' })]),
    );
    if (atBottom) box.scrollTop = box.scrollHeight;
  } else if (state.modal.tab === 'raw') {
    $('m-rawpre').textContent = rawText(device);
  }
}

function topicsTable(device) {
  const rows = [
    ...deviceReadTopics(device).map((t) => ({ topic: t, dir: '← read', acl: 'subscribe + publishClientReceive', ok: state.can.read[t] })),
    ...commandTopics(device).map((t) => ({ topic: t, dir: '→ write', acl: 'publishClientSend', ok: state.can.write[t] })),
  ];
  return h(
    'div',
    {},
    h('p', { class: 'note' }, 'What ', h('b', { text: state.user }), " may do with this device's topics (from the broker's role ACLs):"),
    h(
      'table',
      {},
      h('thead', {}, h('tr', {}, ['Topic', 'Direction', 'ACL type', 'Result'].map((t) => h('th', { text: t })))),
      h(
        'tbody',
        {},
        rows.map((r) =>
          h(
            'tr',
            {},
            h('td', {}, h('span', { class: `chip ${r.ok ? '' : 'deny'}`, text: r.topic })),
            h('td', { text: r.dir }),
            h('td', { text: r.acl }),
            h('td', {}, h('span', { class: `pill ${r.ok ? 'ok' : 'bad'}`, text: r.ok ? 'allowed' : 'denied' })),
          ),
        ),
      ),
    ),
  );
}

function rawText(device) {
  const st = state.devices[device.id];
  const parts = deviceReadTopics(device).map((topic) => {
    const raw = st.raw[topic];
    if (!raw) return `${topic}\n  (nothing received yet)`;
    const info = parseInfo(raw.payload);
    return `${topic}  [${clock(raw.ts)}]\n${info ? JSON.stringify(info, null, 2) : raw.payload}`;
  });
  return parts.join('\n\n');
}

function rawPanel(device) {
  const writable = commandTopics(device).filter((t) => state.can.write[t]);
  const parts = [h('pre', { id: 'm-rawpre', text: rawText(device) }), h('h4', { text: 'Publish custom payload' })];
  if (!writable.length) {
    parts.push(h('div', { class: 'ro', text: "👁 No publish access to any of this device's command topics." }));
    return h('div', {}, parts);
  }
  const payload = h('input', { type: 'text', placeholder: 'payload, e.g. LOCK', 'aria-label': 'Payload' });
  const qos = h('select', { 'aria-label': 'QoS' }, h('option', { value: '0', text: 'QoS 0' }), h('option', { value: '1', text: 'QoS 1', selected: true }));
  const boxes = writable.map((t, i) => h('input', { type: 'checkbox', value: t, checked: i === 0 }));
  parts.push(
    h('p', { class: 'note' }, 'Pick one or more topics (only those you have publish access to):'),
    h('div', { class: 'pubtopics' }, boxes.map((b) => h('label', {}, b, h('span', { class: 'chip', text: b.value })))),
    h(
      'div',
      { class: 'pubrow' },
      payload,
      qos,
      h('button', {
        class: 'btn pri',
        type: 'button',
        text: 'Publish',
        onclick: async () => {
          const topics = boxes.filter((b) => b.checked).map((b) => b.value);
          if (!topics.length) {
            toast('Select at least one topic', 'warn');
            return;
          }
          for (const topic of topics) await publish(topic, payload.value, Number(qos.value));
        },
      }),
    ),
  );
  return h('div', {}, parts);
}

/* ---------------------------------------------------------------- broker log tab */

const LEVEL_CLASS = { E: 'e', W: 'w', N: 'n', M: 'm' };

function passesLogFilters(line) {
  const level = $('logLevel').value;
  if (level === 'error' && line.level !== 'E') return false;
  if (level === 'warn' && line.level !== 'E' && line.level !== 'W') return false;
  if (line.sub && !$('logSubs').checked) return false;
  const q = $('logFilter').value.trim().toLowerCase();
  return !q || line.text.toLowerCase().includes(q);
}

function logRow(line) {
  return h(
    'div',
    {},
    h('span', { class: 't', text: clock(line.ts) }),
    ' ',
    h('span', { class: LEVEL_CLASS[line.level] || '', text: `${line.level} ${line.text}` }),
  );
}

function addLogLine(topic, payload, receivedMs) {
  const { ts, text } = parseLogPayload(payload, receivedMs);
  const line = { ts, level: logLevel(topic), text, sub: isSubscriptionLog(topic) };
  state.logLines.push(line);
  if (state.logLines.length > MAX_LOG_LINES) state.logLines.shift();
  if (state.logPaused || !passesLogFilters(line)) return;
  const box = $('blog');
  const atBottom = box.scrollTop + box.clientHeight >= box.scrollHeight - 8;
  box.append(logRow(line));
  while (box.childElementCount > MAX_LOG_LINES) box.firstElementChild.remove();
  if (atBottom) box.scrollTop = box.scrollHeight;
}

function renderLog() {
  const box = $('blog');
  box.replaceChildren(...state.logLines.filter(passesLogFilters).map(logRow));
  box.scrollTop = box.scrollHeight;
}

function exportLog() {
  const text = state.logLines
    .filter(passesLogFilters)
    .map((l) => `${new Date(l.ts).toISOString()} ${l.level} ${l.text}`)
    .join('\n');
  const url = URL.createObjectURL(new Blob([text + '\n'], { type: 'text/plain' }));
  const a = h('a', { href: url, download: `broker-log-${Date.now()}.txt` });
  document.body.append(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

/* ---------------------------------------------------------------- wiring */

$('loginForm').addEventListener('submit', onLogin);
$('logoutBtn').addEventListener('click', onLogout);
$('resetLayout').addEventListener('click', resetLayout);
for (const b of document.querySelectorAll('nav button')) b.addEventListener('click', () => showTab(b.dataset.tab));
$('modal').addEventListener('click', (e) => e.target === $('modal') && closeModal());
addEventListener('keydown', (e) => e.key === 'Escape' && closeModal());
addEventListener('resize', drawLinks);

$('logFilter').addEventListener('input', renderLog);
$('logLevel').addEventListener('change', renderLog);
$('logSubs').addEventListener('change', renderLog);
$('logClear').addEventListener('click', () => {
  state.logLines = [];
  renderLog();
});
$('logExport').addEventListener('click', exportLog);
$('logPause').addEventListener('click', () => {
  state.logPaused = !state.logPaused;
  $('logPause').textContent = state.logPaused ? '▶ Resume' : '⏸ Pause';
  $('logPill').textContent = state.logPaused ? 'paused' : 'streaming';
  $('logPill').className = `pill ${state.logPaused ? 'warn' : 'ok'}`;
  if (!state.logPaused) renderLog();
});

// Keep the "x s ago" labels fresh.
setInterval(() => {
  for (const el of document.querySelectorAll('[data-ts]')) el.textContent = ago(Number(el.dataset.ts));
  if (state.modal) {
    const device = DEVICES.find((d) => d.id === state.modal.id);
    const st = state.devices[device.id];
    const pill = $('m-pill');
    if (pill) pill.textContent = st.lastSeen ? `seen ${ago(st.lastSeen)}` : 'no data yet';
  }
}, 1000);

// Restore an existing session on page load, otherwise show the login form.
(async () => {
  try {
    const me = await api('/api/auth/me');
    await enterApp(me.username);
  } catch {
    showLogin();
  }
})();