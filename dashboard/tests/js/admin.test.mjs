// Runs app/static/admin.js against a fake DOM and a mocked fetch.
// Run with: node --test tests/js/
import assert from 'node:assert/strict';
import test from 'node:test';

import { button, byTag, click, find, findAll, installFakeDom } from './fake-dom.mjs';

const dom = installFakeDom();
globalThis.confirm = () => true;

const { initAdmin, resetAdmin, showAdmin } = await import('../../app/static/admin.js');

const acl = (acltype, topic, priority = 10, allow = true) => ({ acltype, topic, priority, allow });

const OVERVIEW = {
  me: 'lab-admin',
  protected_clients: ['lab-admin'],
  protected_roles: ['dynsec-admin'],
  clients: [
    { username: 'guest', clientid: null, disabled: false, roles: [{ rolename: 'household-guest', priority: 1 }], groups: [] },
    { username: 'lab-admin', clientid: null, disabled: false, roles: [{ rolename: 'dynsec-admin', priority: 1 }], groups: [] },
  ],
  roles: [
    { rolename: 'dynsec-admin', acls: [acl('publishClientSend', '$CONTROL/dynamic-security/v1')], clients: ['lab-admin'] },
    { rolename: 'household-guest', acls: [acl('publishClientSend', 'smarthome/door/position')], clients: ['guest'] },
  ],
  default_acl: { publishClientSend: false, publishClientReceive: false, subscribe: false, unsubscribe: false },
};

let calls;
let sessionEnded;
let respond;

function setup(overrides = {}) {
  calls = [];
  sessionEnded = 0;
  respond = (path, method) => {
    if (method === 'GET' && path === '/api/admin/overview') return [200, overrides.overview ?? OVERVIEW];
    if (method === 'GET' && path === '/api/admin/audit') return [200, overrides.audit ?? []];
    return [204, null];
  };
  globalThis.fetch = async (path, opts = {}) => {
    const method = opts.method ?? 'GET';
    calls.push({ path, method, body: opts.body ? JSON.parse(opts.body) : undefined });
    const [status, data] = respond(path, method);
    return { status, ok: status < 400, statusText: 'x', json: async () => data };
  };
  resetAdmin();
  initAdmin({ onSessionEnded: () => sessionEnded++ });
}

const $ = (id) => dom.get(id) ?? document.getElementById(id);
const writes = () => calls.filter((c) => c.method !== 'GET');
const text = (id) => $(id).textContent;
const input = (root, pred) => find(root, (e) => e.tagName === 'INPUT' && pred(e));
const hasError = (root) => find(root, (e) => e.className.includes('ferr') && !e.classList.contains('hidden'));

test('renders clients, roles, default access and the audit list', async () => {
  setup({ audit: [{ ts: 1796236182, user: 'lab-admin', action: 'create client', target: 'lab-tech' }] });
  await showAdmin();
  assert.match(text('clientRows'), /guest/);
  assert.match(text('clientRows'), /lab-admin.*you/s);
  assert.match(text('roleRows'), /household-guest/);
  assert.match(text('roleDetail'), /Role: dynsec-admin/); // first role is selected by default
  assert.match(text('roleDetail'), /protected/);
  assert.match(text('defaultAcl'), /publishClientReceive/);
  assert.match(text('auditRows'), /create client/);
  assert.match(text('auditRows'), /lab-tech/);
});

test('shows a friendly row when there are no changes yet', async () => {
  setup();
  await showAdmin();
  assert.match(text('auditRows'), /No changes yet/);
});

test('selecting a role shows its ACLs', async () => {
  setup();
  await showAdmin();
  const link = button($('roleRows'), 'household-guest');
  click(link);
  assert.match(text('roleDetail'), /Role: household-guest/);
  assert.match(text('roleDetail'), /smarthome\/door\/position/);
});

test('broker-supplied names are rendered as text, never as markup', async () => {
  const evil = '<img src=x onerror=alert(1)>';
  setup({ overview: { ...OVERVIEW, clients: [{ username: evil, clientid: null, disabled: false, roles: [], groups: [] }] } });
  await showAdmin();
  assert.ok(text('clientRows').includes(evil));
  assert.equal(findAll($('clientRows'), (e) => e.tagName === 'IMG').length, 0);
});

test('editing a client sends only the roles/status/client id', async () => {
  setup();
  await showAdmin();
  const row = find($('clientRows'), (e) => e.tagName === 'TR' && e.textContent.startsWith('guest'));
  click(button(row, 'Edit'));
  assert.match(text('dlg2'), /Edit client guest/);
  const rolePriority = input($('dlg2'), (e) => e.attrs['aria-label'] === 'Priority for household-guest');
  rolePriority.value = '4';
  calls.length = 0;
  click(button($('dlg2'), 'Save changes'));
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(writes(), [
    {
      path: '/api/admin/clients/guest',
      method: 'PUT',
      body: { roles: [{ rolename: 'household-guest', priority: 4 }], disabled: false, clientid: '' },
    },
  ]);
  assert.ok($('modal2').classList.contains('hidden'), 'the form closes after a successful save');
  assert.ok(calls.some((c) => c.method === 'GET' && c.path === '/api/admin/overview'), 'tables are refreshed');
});

test('your own account: roles and status are locked, password can change', async () => {
  setup();
  await showAdmin();
  const row = find($('clientRows'), (e) => e.tagName === 'TR' && e.textContent.startsWith('lab-admin'));
  click(button(row, 'Edit'));
  const boxes = findAll($('dlg2'), (e) => e.tagName === 'INPUT' && e.attrs.type === 'checkbox');
  assert.ok(boxes.length >= 2 && boxes.every((b) => b.disabled), 'role and active checkboxes are disabled');
  assert.equal(button($('dlg2'), 'Delete client'), undefined);
  input($('dlg2'), (e) => e.attrs.type === 'password').value = 'a-very-long-password';
  calls.length = 0;
  click(button($('dlg2'), 'Save changes'));
  await new Promise((r) => setImmediate(r));
  const [put] = writes();
  assert.equal(put.path, '/api/admin/clients/lab-admin');
  assert.deepEqual(Object.keys(put.body).sort(), ['clientid', 'password']);
});

test('creating a client validates before sending anything', async () => {
  setup();
  await showAdmin();
  click($('newClient'));
  const dlg = $('dlg2');
  assert.match(dlg.textContent, /New client/);

  click(button(dlg, 'Create client'));
  assert.match(hasError(dlg).textContent, /Username/);

  input(dlg, (e) => e.attrs.placeholder === 'e.g. lab-tech-1').value = 'lab-tech';
  input(dlg, (e) => e.attrs.type === 'password').value = 'short';
  click(button(dlg, 'Create client'));
  assert.match(hasError(dlg).textContent, /Password/);
  assert.deepEqual(writes(), [], 'nothing is sent while the form is invalid');
});

test('creating a client posts the chosen roles and status', async () => {
  setup();
  await showAdmin();
  click($('newClient'));
  const dlg = $('dlg2');
  input(dlg, (e) => e.attrs.placeholder === 'e.g. lab-tech-1').value = 'lab-tech';
  input(dlg, (e) => e.attrs.type === 'password').value = 'a-long-enough-password';
  const guest = input(dlg, (e) => e.attrs.value === 'household-guest');
  guest.checked = true;
  input(dlg, (e) => e.attrs['aria-label'] === 'Priority for household-guest').value = '3';
  const active = findAll(dlg, (e) => e.tagName === 'INPUT' && e.attrs.type === 'checkbox').at(-1);
  active.checked = false;
  calls.length = 0;
  click(button(dlg, 'Create client'));
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(writes(), [
    {
      path: '/api/admin/clients',
      method: 'POST',
      body: {
        username: 'lab-tech',
        password: 'a-long-enough-password',
        clientid: null,
        roles: [{ rolename: 'household-guest', priority: 3 }],
        disabled: true,
      },
    },
  ]);
});

test('a server error is shown inside the form and the form stays open', async () => {
  setup();
  await showAdmin();
  click($('newClient'));
  const dlg = $('dlg2');
  input(dlg, (e) => e.attrs.placeholder === 'e.g. lab-tech-1').value = 'guest';
  input(dlg, (e) => e.attrs.type === 'password').value = 'a-long-enough-password';
  const base = respond;
  respond = (path, method) => (method === 'POST' ? [409, { detail: 'createClient: Client already exists' }] : base(path, method));
  click(button(dlg, 'Create client'));
  await new Promise((r) => setImmediate(r));
  assert.match(hasError(dlg).textContent, /already exists/);
  assert.ok(!$('modal2').classList.contains('hidden'));
});

test('role form: validates, then posts the ACLs', async () => {
  setup();
  await showAdmin();
  click($('newRole'));
  const dlg = $('dlg2');
  input(dlg, (e) => e.attrs.placeholder === 'e.g. lab-technician').value = 'lab-technician';
  click(button(dlg, '+ Add ACL'));
  click(button(dlg, 'Create role'));
  assert.match(hasError(dlg).textContent, /needs a topic/);

  const topic = input(dlg, (e) => e.attrs['aria-label'] === 'Topic');
  topic.listeners.input[0]({ target: { value: 'smarthome/door/info' } });
  click(button(dlg, '+ Add ACL'));
  const topics = findAll(dlg, (e) => e.tagName === 'INPUT' && e.attrs['aria-label'] === 'Topic');
  topics[1].listeners.input[0]({ target: { value: 'smarthome/door/info' } });
  click(button(dlg, 'Create role'));
  assert.match(hasError(dlg).textContent, /same type and topic/);
  assert.deepEqual(writes(), []);

  const selects = findAll(dlg, (e) => e.tagName === 'SELECT' && e.attrs['aria-label'] === 'ACL type');
  selects[1].listeners.change[0]({ target: { value: 'publishClientReceive' } });
  calls.length = 0;
  click(button(dlg, 'Create role'));
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(writes(), [
    {
      path: '/api/admin/roles',
      method: 'POST',
      body: {
        rolename: 'lab-technician',
        acls: [
          { acltype: 'subscribeLiteral', topic: 'smarthome/door/info', priority: 10, allow: true },
          { acltype: 'publishClientReceive', topic: 'smarthome/door/info', priority: 10, allow: true },
        ],
      },
    },
  ]);
});

test('deleting a role: protected roles are disabled, others ask first', async () => {
  setup();
  await showAdmin();
  assert.ok(button($('roleDetail'), 'Delete role').disabled, 'dynsec-admin role (held by you) is protected');
  click(button($('roleRows'), 'household-guest'));
  const del = button($('roleDetail'), 'Delete role');
  assert.ok(!del.disabled);
  calls.length = 0;
  click(del);
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(writes(), [{ path: '/api/admin/roles/household-guest', method: 'DELETE', body: undefined }]);
});

test('default access: saving asks before allowing something', async () => {
  setup();
  await showAdmin();
  let asked = '';
  globalThis.confirm = (m) => ((asked = m), false);
  const selects = byTag($('defaultAcl'), 'select');
  selects[0].children.find((o) => o.attrs.value === 'allow').selected = true;
  selects[0].children.find((o) => o.attrs.value === 'deny').selected = false;
  click(button($('defaultAcl'), 'Save default access'));
  await new Promise((r) => setImmediate(r));
  assert.match(asked, /publishClientSend/);
  assert.deepEqual(writes(), [], 'declined, so nothing is sent');

  globalThis.confirm = () => true;
  calls.length = 0;
  click(button($('defaultAcl'), 'Save default access'));
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(writes(), [
    {
      path: '/api/admin/default-acl',
      method: 'PUT',
      body: { acls: { publishClientSend: true, publishClientReceive: false, subscribe: false, unsubscribe: false } },
    },
  ]);
});

test('a 401 ends the session instead of showing an error', async () => {
  setup();
  respond = () => [401, { detail: 'Not authenticated' }];
  await showAdmin();
  assert.equal(sessionEnded, 1);
});

test('other errors are shown on the tab', async () => {
  setup();
  respond = () => [403, { detail: 'Administration needs Dynamic Security access on the broker' }];
  await showAdmin();
  assert.match(text('adminError'), /Dynamic Security access/);
  assert.ok(!$('adminError').classList.contains('hidden'));
});

test('resetAdmin clears the previous admin\'s data', async () => {
  setup();
  await showAdmin();
  resetAdmin();
  assert.equal(text('clientRows'), '');
  assert.equal(text('roleRows'), '');
});