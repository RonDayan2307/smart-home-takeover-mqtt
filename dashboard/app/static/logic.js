// Pure helpers and device definitions. No DOM access, so it can be tested with plain Node.

// Topics, command payloads and info formats come from firmware/esp32-clients/src/devices/*.cpp.
// Devices publish JSON on their info topic only when something happens (not retained), so a
// widget has no state until the first event arrives.
export const DEVICES = [
  {
    id: 'door',
    name: 'Door',
    info: 'smarthome/door/info',
    alert: 'smarthome/door/alert',
    commands: [
      { label: 'Open', topic: 'smarthome/door/position', payload: 'OPEN' },
      { label: 'Close', topic: 'smarthome/door/position', payload: 'CLOSED' },
      { label: 'Lock', topic: 'smarthome/door/lock', payload: 'LOCK' },
      { label: 'Unlock', topic: 'smarthome/door/lock', payload: 'UNLOCK' },
    ],
    x: 70,
    y: 150,
  },
  {
    id: 'alarm',
    name: 'Alarm',
    info: 'smarthome/alarm/info',
    commands: [
      { label: 'Arm', topic: 'smarthome/alarm/actions', payload: 'ARM' },
      { label: 'Disarm', topic: 'smarthome/alarm/actions', payload: 'DISARM' },
    ],
    x: 380,
    y: 290,
  },
  {
    id: 'led',
    name: 'LED',
    info: 'smarthome/led/info',
    commands: [
      { label: 'On', topic: 'smarthome/led/actions', payload: 'ON' },
      { label: 'Off', topic: 'smarthome/led/actions', payload: 'OFF' },
      { label: 'Get info', topic: 'smarthome/led/actions', payload: 'GET_INFO' },
    ],
    x: 700,
    y: 150,
  },
  {
    id: 'buzzer',
    name: 'Buzzer',
    info: 'smarthome/buzzer/info',
    commands: [
      { label: 'On', topic: 'smarthome/buzzer/actions', payload: 'ON' },
      { label: 'Beep', topic: 'smarthome/buzzer/actions', payload: 'BEEP' },
      { label: 'Off', topic: 'smarthome/buzzer/actions', payload: 'OFF' },
    ],
    x: 700,
    y: 400,
  },
];

// The broker's live log (needs `log_dest topic` and the dashboard-log-reader role).
export const LOG_FILTER = '$SYS/broker/log/#';
export const LOG_PREFIX = '$SYS/broker/log/';

/** Topics a device publishes that the dashboard can read. */
export function deviceReadTopics(device) {
  return device.alert ? [device.info, device.alert] : [device.info];
}

/** Unique topics the dashboard publishes commands to for a device. */
export function commandTopics(device) {
  return [...new Set(device.commands.map((c) => c.topic))];
}

/** Parse a device info payload; returns a plain object or null. */
export function parseInfo(text) {
  try {
    const value = JSON.parse(text);
    return value !== null && typeof value === 'object' && !Array.isArray(value) ? value : null;
  } catch {
    return null;
  }
}

/** What to show for a device given its latest info object (or null if none yet). */
export function summarize(device, info) {
  const i = info ?? {};
  const v = (x) => (x === undefined || x === null ? '—' : String(x));
  const event = v(i.event);
  switch (device.id) {
    case 'door':
      return {
        fields: [['Position', v(i.door)], ['Lock', v(i.lock)]],
        flags: { open: i.door === 'OPEN', locked: i.lock === 'LOCKED' },
        event,
      };
    case 'alarm':
      return {
        fields: [['State', v(i.state)]],
        flags: { armed: i.state === 'ARMED', triggered: i.state === 'TRIGGERED' },
        event,
      };
    default:
      return { fields: [['State', v(i.state)]], flags: { on: i.state === 'ON' }, event };
  }
}

/** Broker log payloads look like "1796236182: New connection from ..." (epoch seconds). */
export function parseLogPayload(payload, fallbackMs) {
  const m = /^(\d+):\s?([\s\S]*)$/.exec(payload);
  return m ? { ts: Number(m[1]) * 1000, text: m[2] } : { ts: fallbackMs, text: payload };
}

/** '$SYS/broker/log/N' -> 'N'; '$SYS/broker/log/M/subscribe' -> 'M'. */
export function logLevel(topic) {
  const part = topic.startsWith(LOG_PREFIX) ? topic.slice(LOG_PREFIX.length).split('/')[0] : '';
  return part || '?';
}

/** Is this a subscribe/unsubscribe line (the noisy 'M' severity)? */
export function isSubscriptionLog(topic) {
  return logLevel(topic) === 'M';
}

const pad = (n) => String(n).padStart(2, '0');

export function clock(ms) {
  const d = new Date(ms);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** '3 s ago', '2 min ago', ... */
export function ago(ms, now = Date.now()) {
  const s = Math.max(0, Math.round((now - ms) / 1000));
  if (s < 5) return 'just now';
  if (s < 60) return `${s} s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}