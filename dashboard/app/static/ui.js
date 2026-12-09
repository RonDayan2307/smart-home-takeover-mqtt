// Small DOM and HTTP helpers shared by the UI modules.

export const $ = (id) => document.getElementById(id);

/**
 * Tiny DOM builder. Everything goes in through textContent / setAttribute, never innerHTML,
 * because device payloads, log lines and names that come from the broker are untrusted.
 */
export function h(tag, props = {}, ...children) {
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

export function toast(message, kind = '') {
  const el = h('div', { class: `toast ${kind}`, text: message });
  $('toasts').append(el);
  setTimeout(() => el.remove(), 4500);
}

export function detailText(body, fallback) {
  const detail = body && body.detail;
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail)) return detail.map((d) => d.msg || String(d)).join('; ');
  return fallback;
}

/** fetch() wrapper: JSON in and out, throws an Error with `.status` and the server's message. */
export async function api(path, { method = 'GET', body } = {}) {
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