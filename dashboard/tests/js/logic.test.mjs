// Ad hoc checks for app/static/logic.js. Run with: node --test tests/js/logic.test.mjs
import assert from 'node:assert/strict';
import test from 'node:test';

import {
  DEVICES,
  ago,
  commandTopics,
  deviceReadTopics,
  isSubscriptionLog,
  logLevel,
  parseInfo,
  parseLogPayload,
  summarize,
} from '../../app/static/logic.js';

const door = DEVICES.find((d) => d.id === 'door');
const led = DEVICES.find((d) => d.id === 'led');
const alarm = DEVICES.find((d) => d.id === 'alarm');

test('device command payloads match the firmware (uppercase, exact)', () => {
  const payloads = (d) => d.commands.map((c) => `${c.topic}:${c.payload}`);
  assert.deepEqual(payloads(door), [
    'smarthome/door/position:OPEN',
    'smarthome/door/position:CLOSED',
    'smarthome/door/lock:LOCK',
    'smarthome/door/lock:UNLOCK',
  ]);
  assert.deepEqual(payloads(alarm), ['smarthome/alarm/actions:ARM', 'smarthome/alarm/actions:DISARM']);
  assert.deepEqual(payloads(led), [
    'smarthome/led/actions:ON',
    'smarthome/led/actions:OFF',
    'smarthome/led/actions:GET_INFO',
  ]);
});

test('read and command topics', () => {
  assert.deepEqual(deviceReadTopics(door), ['smarthome/door/info', 'smarthome/door/alert']);
  assert.deepEqual(deviceReadTopics(led), ['smarthome/led/info']);
  assert.deepEqual(commandTopics(door), ['smarthome/door/position', 'smarthome/door/lock']);
});

test('parseInfo accepts JSON objects only', () => {
  assert.deepEqual(parseInfo('{"event":"connected","state":"OFF"}'), { event: 'connected', state: 'OFF' });
  for (const bad of ['', 'nope', '[1]', '42', 'null', '"s"']) assert.equal(parseInfo(bad), null);
});

test('summarize: door', () => {
  const s = summarize(door, { event: 'state_commanded', door: 'OPEN', lock: 'UNLOCKED' });
  assert.deepEqual(s.fields, [['Position', 'OPEN'], ['Lock', 'UNLOCKED']]);
  assert.deepEqual(s.flags, { open: true, locked: false });
  assert.equal(s.event, 'state_commanded');
});

test('summarize: unknown state before any event', () => {
  const s = summarize(alarm, null);
  assert.deepEqual(s.fields, [['State', '—']]);
  assert.deepEqual(s.flags, { armed: false, triggered: false });
  assert.equal(s.event, '—');
});

test('summarize: alarm triggered and led on', () => {
  assert.equal(summarize(alarm, { state: 'TRIGGERED' }).flags.triggered, true);
  assert.equal(summarize(led, { state: 'ON' }).flags.on, true);
});

test('summarize never throws on odd values', () => {
  assert.doesNotThrow(() => summarize(door, { door: { a: 1 }, lock: [1], event: 5 }));
});

test('parseLogPayload', () => {
  assert.deepEqual(parseLogPayload('1796236182: New connection from 1.2.3.4', 9), {
    ts: 1796236182000,
    text: 'New connection from 1.2.3.4',
  });
  assert.deepEqual(parseLogPayload('no timestamp', 9), { ts: 9, text: 'no timestamp' });
  assert.equal(parseLogPayload('1796236182: line one\nline two', 0).text, 'line one\nline two');
});

test('logLevel / isSubscriptionLog', () => {
  assert.equal(logLevel('$SYS/broker/log/N'), 'N');
  assert.equal(logLevel('$SYS/broker/log/M/subscribe'), 'M');
  assert.equal(logLevel('smarthome/door/info'), '?');
  assert.equal(isSubscriptionLog('$SYS/broker/log/M/unsubscribe'), true);
  assert.equal(isSubscriptionLog('$SYS/broker/log/E'), false);
});

test('ago', () => {
  const now = 1_000_000;
  assert.equal(ago(now - 1000, now), 'just now');
  assert.equal(ago(now - 30_000, now), '30 s ago');
  assert.equal(ago(now - 120_000, now), '2 min ago');
  assert.equal(ago(now - 7_200_000, now), '2 h ago');
  assert.equal(ago(now + 5000, now), 'just now');
});