// Admin tab: manage Dynamic Security clients, roles, ACLs and default access.
// Every change goes through /api/admin/*, which runs the dynsec commands over the logged-in
// admin's own broker connection, so the broker decides who may do what. Names, topics and
// messages from the server are untrusted and are only ever rendered as text.

import { clock } from './logic.js';
import { $, api, h, toast } from './ui.js';

const ACL_TYPES = [
  'publishClientSend',
  'publishClientReceive',
  'subscribeLiteral',
  'subscribePattern',
  'unsubscribeLiteral',
  'unsubscribePattern',
];
const DEFAULT_ACL_TYPES = ['publishClientSend', 'publishClientReceive', 'subscribe', 'unsubscribe'];
const NAME_PATTERN = /^[\w.-]{2,64}$/;

let ctx = { onSessionEnded: () => {} };
let data = null; // last /api/admin/overview
let selectedRole = null;

export function initAdmin(context) {
  ctx = context;
  $('newClient').addEventListener('click', () => clientForm(null));
  $('newRole').addEventListener('click', () => roleForm(null));
  $('modal2').addEventListener('click', (e) => e.target === $('modal2') && closeForm());
  addEventListener('keydown', (e) => e.key === 'Escape' && closeForm());
}

/** Forget everything (on logout), so one admin's data is never shown to the next login. */
export function resetAdmin() {
  data = null;
  selectedRole = null;
  closeForm();
  for (const id of ['clientRows', 'roleRows', 'roleDetail', 'defaultAcl', 'auditRows']) $(id).replaceChildren();
  setError('');
}

export async function showAdmin() {
  await refresh();
}

/* ---------------------------------------------------------------- loading */

function setError(message) {
  const el = $('adminError');
  el.textContent = message;
  el.classList.toggle('hidden', !message);
}

function fail(e) {
  if (e.status === 401) ctx.onSessionEnded();
  else setError(e.message);
}

async function refresh() {
  try {
    const [overview, audit] = await Promise.all([api('/api/admin/overview'), api('/api/admin/audit')]);
    data = overview;
    if (!selectedRole || !data.roles.some((r) => r.rolename === selectedRole)) {
      selectedRole = data.roles.length ? data.roles[0].rolename : null;
    }
    setError('');
    renderClients();
    renderRoles();
    renderRoleDetail();
    renderDefaultAcl();
    renderAudit(audit);
  } catch (e) {
    fail(e);
  }
}

/* ---------------------------------------------------------------- tables */

const dash = () => h('span', { class: 'muted', text: '—' });
const isProtectedClient = (name) => data.protected_clients.includes(name);
const isProtectedRole = (name) => data.protected_roles.includes(name);

function renderClients() {
  $('clientRows').replaceChildren(
    ...data.clients.map((c) =>
      h(
        'tr',
        {},
        h(
          'td',
          {},
          c.username,
          c.username === data.me ? h('span', { class: 'pill ok tagged', text: 'you' }) : null,
        ),
        h(
          'td',
          {},
          c.roles.length
            ? c.roles.map((r) => h('span', { class: 'chip', title: `priority ${r.priority}`, text: r.rolename }))
            : dash(),
        ),
        h('td', {}, h('span', { class: `pill ${c.disabled ? '' : 'ok'}`, text: c.disabled ? 'disabled' : 'active' })),
        h('td', {}, h('button', { class: 'btn', type: 'button', text: 'Edit', onclick: () => clientForm(c.username) })),
      ),
    ),
  );
}

function renderRoles() {
  $('roleRows').replaceChildren(
    ...data.roles.map((r) =>
      h(
        'tr',
        { class: r.rolename === selectedRole ? 'sel' : '' },
        h(
          'td',
          {},
          h('button', {
            class: 'linkbtn',
            type: 'button',
            text: r.rolename,
            onclick: () => {
              selectedRole = r.rolename;
              renderRoles();
              renderRoleDetail();
            },
          }),
        ),
        h('td', { text: String(r.acls.length) }),
        h('td', { text: String(r.clients.length) }),
        h('td', {}, h('button', { class: 'btn', type: 'button', text: 'Edit', onclick: () => roleForm(r.rolename) })),
      ),
    ),
  );
}

function renderRoleDetail() {
  const box = $('roleDetail');
  const role = data.roles.find((r) => r.rolename === selectedRole);
  if (!role) {
    box.replaceChildren(h('p', { class: 'note', text: 'No roles yet.' }));
    return;
  }
  const locked = isProtectedRole(role.rolename);
  // replaceChildren() would turn a null into the text "null", so build the list without gaps.
  const parts = [
    h(
      'h3',
      {},
      `Role: ${role.rolename}`,
      locked ? h('span', { class: 'pill warn tagged', text: 'protected' }) : null,
      h('span', { class: 'grow' }),
      h('button', { class: 'btn', type: 'button', text: 'Edit role', onclick: () => roleForm(role.rolename) }),
      h('button', {
        class: 'btn bad',
        type: 'button',
        text: 'Delete role',
        disabled: locked,
        title: locked ? 'Held by you' : '',
        onclick: () => deleteRole(role),
      }),
    ),
    locked
      ? h('p', { class: 'note', text: 'Held by you: ACLs can be added but not removed or changed.' })
      : null,
    h(
      'table',
      {},
      h('thead', {}, h('tr', {}, ['ACL type', 'Topic', 'Access', 'Priority'].map((t) => h('th', { text: t })))),
      h(
        'tbody',
        {},
        role.acls.length
          ? role.acls.map((a) =>
              h(
                'tr',
                {},
                h('td', {}, h('span', { class: 'chip', text: a.acltype })),
                h('td', {}, h('span', { class: 'chip', text: a.topic })),
                h('td', {}, h('span', { class: `pill ${a.allow ? 'ok' : 'bad'}`, text: a.allow ? 'allow' : 'deny' })),
                h('td', { text: String(a.priority) }),
              ),
            )
          : [h('tr', {}, h('td', { colspan: '4', class: 'muted', text: 'No ACLs: this role grants nothing.' }))],
      ),
    ),
  ];
  box.replaceChildren(...parts.filter(Boolean));
}

function renderDefaultAcl() {
  const selects = DEFAULT_ACL_TYPES.map((type) => {
    const select = h(
      'select',
      { 'aria-label': type },
      h('option', { value: 'deny', text: 'deny', selected: !data.default_acl[type] }),
      h('option', { value: 'allow', text: 'allow', selected: !!data.default_acl[type] }),
    );
    return { type, select };
  });
  $('defaultAcl').replaceChildren(
    h(
      'table',
      {},
      h(
        'tbody',
        {},
        selects.map(({ type, select }) =>
          h('tr', {}, h('td', {}, h('span', { class: 'chip', text: type })), h('td', { class: 'right' }, select)),
        ),
      ),
    ),
    h('div', { class: 'frow' }, h('span', { class: 'grow' }), h('button', {
      class: 'btn pri',
      type: 'button',
      text: 'Save default access',
      onclick: async () => {
        const acls = Object.fromEntries(selects.map(({ type, select }) => [type, select.value === 'allow']));
        const opening = Object.entries(acls).filter(([type, allow]) => allow && !data.default_acl[type]);
        if (opening.length && !confirm(`Allow by default: ${opening.map(([t]) => t).join(', ')}?\nAny client could then do this without a role ACL.`)) return;
        await mutate('PUT', '/api/admin/default-acl', { acls }, 'Default access saved');
      },
    })),
  );
}

function renderAudit(entries) {
  $('auditRows').replaceChildren(
    ...(entries.length
      ? entries.map((e) =>
          h(
            'tr',
            {},
            h('td', { text: clock(e.ts * 1000) }),
            h('td', { text: e.user }),
            h('td', { text: e.action }),
            h('td', {}, h('span', { class: 'chip', text: e.target })),
          ),
        )
      : [h('tr', {}, h('td', { colspan: '4', class: 'muted', text: 'No changes yet.' }))]),
  );
}

/* ---------------------------------------------------------------- mutations */

/** Send one change; on success refresh the tables. Returns true on success. */
async function mutate(method, path, body, message, errorBox = null) {
  try {
    await api(path, { method, body });
    toast(message);
    await refresh();
    return true;
  } catch (e) {
    if (e.status === 401) ctx.onSessionEnded();
    else if (errorBox) showFormError(errorBox, e.message);
    else toast(e.message, 'bad');
    return false;
  }
}

async function deleteRole(role) {
  const used = role.clients.length;
  const text = used
    ? `Delete role ${role.rolename}? It will be removed from ${used} client${used === 1 ? '' : 's'}: ${role.clients.join(', ')}.`
    : `Delete role ${role.rolename}?`;
  if (confirm(text)) await mutate('DELETE', `/api/admin/roles/${encodeURIComponent(role.rolename)}`, undefined, `Deleted role ${role.rolename}`);
}

/* ---------------------------------------------------------------- forms */

function closeForm() {
  $('modal2').classList.add('hidden');
  $('dlg2').replaceChildren();
}

function openForm(...parts) {
  $('dlg2').replaceChildren(...parts);
  $('modal2').classList.remove('hidden');
}

function formError() {
  return h('div', { class: 'ferr hidden', role: 'alert' });
}

function showFormError(box, message) {
  box.textContent = message;
  box.classList.remove('hidden');
}

function field(label, control, hint) {
  return h('div', { class: 'field' }, h('label', {}, label, hint ? h('span', { class: 'muted', text: ` ${hint}` }) : null), control);
}

function formTop(title) {
  return h('div', { class: 'top' }, h('h2', { text: title }), h('button', { class: 'btn', type: 'button', text: '✕', onclick: closeForm }));
}

/* ---- clients ---- */

function clientForm(name) {
  const existing = name ? data.clients.find((c) => c.username === name) : null;
  const isSelf = name === data.me;
  const locked = isSelf; // roles and status cannot be changed

  const err = formError();
  const user = h('input', { type: 'text', value: name || '', disabled: !!name, placeholder: 'e.g. lab-tech-1', autocomplete: 'off', spellcheck: 'false' });
  const password = h('input', { type: 'password', autocomplete: 'new-password', placeholder: name ? 'leave blank to keep the current one' : '12 to 128 characters' });
  const clientid = h('input', { type: 'text', value: (existing && existing.clientid) || '', autocomplete: 'off', spellcheck: 'false', placeholder: 'optional; blank allows any client id' });
  const active = h('input', { type: 'checkbox', checked: !existing || !existing.disabled, disabled: locked });

  const roleRows = data.roles.map((role) => {
    const current = existing && existing.roles.find((r) => r.rolename === role.rolename);
    const box = h('input', { type: 'checkbox', checked: !!current, disabled: locked, value: role.rolename });
    const priority = h('input', { type: 'number', value: String(current ? current.priority : 1), min: '-1000', max: '1000', disabled: locked, title: 'priority (higher wins)', 'aria-label': `Priority for ${role.rolename}` });
    return { role, box, priority };
  });

  const save = async () => {
    const username = user.value.trim();
    if (!existing && !NAME_PATTERN.test(username)) return showFormError(err, 'Username: 2 to 64 letters, digits, . _ -');
    if ((!existing || password.value) && (password.value.length < 12 || password.value.length > 128)) {
      return showFormError(err, 'Password must be 12 to 128 characters');
    }
    const roles = roleRows
      .filter((r) => r.box.checked)
      .map((r) => ({ rolename: r.role.rolename, priority: Number.parseInt(r.priority.value, 10) }));
    if (roles.some((r) => !Number.isInteger(r.priority) || r.priority < -1000 || r.priority > 1000)) {
      return showFormError(err, 'Priorities must be whole numbers between -1000 and 1000');
    }
    let ok;
    if (!existing) {
      ok = await mutate(
        'POST',
        '/api/admin/clients',
        { username, password: password.value, clientid: clientid.value.trim() || null, roles, disabled: !active.checked },
        `Created client ${username}`,
        err,
      );
    } else {
      const body = {};
      if (!locked) {
        body.roles = roles;
        body.disabled = !active.checked;
      }
      body.clientid = clientid.value.trim();
      if (password.value) body.password = password.value;
      ok = await mutate('PUT', `/api/admin/clients/${encodeURIComponent(name)}`, body, `Updated client ${name}`, err);
    }
    if (ok) closeForm();
  };

  const remove = async () => {
    if (!confirm(`Delete client ${name}? It will no longer be able to connect.`)) return;
    if (await mutate('DELETE', `/api/admin/clients/${encodeURIComponent(name)}`, undefined, `Deleted client ${name}`, err)) closeForm();
  };

  openForm(
    formTop(name ? `Edit client ${name}` : 'New client'),
    h(
      'div',
      { class: 'form' },
      err,
      isSelf ?h('p', { class: 'note', text: 'This is you: you can change your password and client id, but not your roles or status.' }) : null,
      field('Username', user),
      field('Password', password, name ? '(leave blank to keep)' : ''),
      field('Client ID', clientid),
      field(
        'Roles',
        h(
          'div',
          { class: 'checks' },
          roleRows.length
            ? roleRows.map(({ role, box, priority }) =>
                h('label', { class: 'checkrow' }, box, h('span', { class: 'chip', text: role.rolename }), h('span', { class: 'muted grow', text: `${role.acls.length} ACLs` }), priority),
              )
            : h('span', { class: 'muted', text: 'No roles exist yet.' }),
        ),
        '(a higher priority number wins)',
      ),
      h('label', { class: 'checkrow' }, active, 'Active ', h('span', { class: 'muted', text: '(disabled clients cannot connect)' })),
      h(
        'div',
        { class: 'frow' },
        existing && !locked ? h('button', { class: 'btn bad', type: 'button', text: 'Delete client', onclick: remove }) : null,
        h('span', { class: 'grow' }),
        h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: closeForm }),
        h('button', { class: 'btn pri', type: 'button', text: name ? 'Save changes' : 'Create client', onclick: save }),
      ),
    ),
  );
}

/* ---- roles ---- */

function roleForm(name) {
  const existing = name ? data.roles.find((r) => r.rolename === name) : null;
  const locked = !!name && isProtectedRole(name);
  const acls = existing ? existing.acls.map((a) => ({ ...a })) : [];

  const err = formError();
  const rolename = h('input', { type: 'text', value: name || '', disabled: !!name, placeholder: 'e.g. lab-technician', autocomplete: 'off', spellcheck: 'false' });
  const rows = h('div', { class: 'aclrows' });

  const draw = () => {
    rows.replaceChildren(
      ...(acls.length
        ? acls.map((acl, i) =>
            h(
              'div',
              { class: 'aclrow' },
              h('select', { 'aria-label': 'ACL type', onchange: (e) => (acl.acltype = e.target.value) }, ACL_TYPES.map((t) => h('option', { value: t, text: t, selected: t === acl.acltype }))),
              h('input', { type: 'text', value: acl.topic, placeholder: 'smarthome/door/info  (+ and # allowed)', 'aria-label': 'Topic', spellcheck: 'false', oninput: (e) => (acl.topic = e.target.value) }),
              h('select', { 'aria-label': 'Allow or deny', onchange: (e) => (acl.allow = e.target.value === 'allow') }, h('option', { value: 'allow', text: 'allow', selected: acl.allow }), h('option', { value: 'deny', text: 'deny', selected: !acl.allow })),
              h('input', { type: 'number', value: String(acl.priority), min: '-1000', max: '1000', title: 'priority', 'aria-label': 'Priority', oninput: (e) => (acl.priority = Number.parseInt(e.target.value, 10)) }),
              h('button', { class: 'btn bad', type: 'button', text: '✕', title: 'Remove this ACL', onclick: () => { acls.splice(i, 1); draw(); } }),
            ),
          )
        : [h('div', { class: 'muted', text: 'No ACLs yet.' })]),
    );
  };

  const save = async () => {
    const role = (name || rolename.value).trim();
    if (!name && !NAME_PATTERN.test(role)) return showFormError(err, 'Role name: 2 to 64 letters, digits, . _ -');
    if (acls.some((a) => !a.topic.trim())) return showFormError(err, 'Every ACL needs a topic');
    if (acls.some((a) => !Number.isInteger(a.priority) || a.priority < -1000 || a.priority > 1000)) {
      return showFormError(err, 'Priorities must be whole numbers between -1000 and 1000');
    }
    const clean = acls.map((a) => ({ acltype: a.acltype, topic: a.topic.trim(), priority: a.priority, allow: a.allow }));
    if (new Set(clean.map((a) => `${a.acltype}\u0000${a.topic}`)).size !== clean.length) {
      return showFormError(err, 'Two ACLs have the same type and topic');
    }
    const ok = name
      ? await mutate('PUT', `/api/admin/roles/${encodeURIComponent(name)}`, { acls: clean }, `Updated role ${name}`, err)
      : await mutate('POST', '/api/admin/roles', { rolename: role, acls: clean }, `Created role ${role}`, err);
    if (ok) {
      selectedRole = role;
      closeForm();
      renderRoles();
      renderRoleDetail();
    }
  };

  draw();
  openForm(
    formTop(name ? `Edit role ${name}` : 'New role'),
    h(
      'div',
      { class: 'form' },
      err,
      locked ? h('p', { class: 'note', text: 'Held by you: you can add ACLs but removing or changing existing ones is refused.' }) : null,
      field('Role name', rolename),
      field('ACLs', rows),
      h('button', { class: 'btn', type: 'button', text: '+ Add ACL', onclick: () => { acls.push({ acltype: 'subscribeLiteral', topic: '', priority: 10, allow: true }); draw(); } }),
      h('p', { class: 'note top-gap', text: 'Default access is deny. To let a client receive messages from a topic, add both subscribeLiteral and publishClientReceive for it.' }),
      h(
        'div',
        { class: 'frow' },
        h('span', { class: 'grow' }),
        h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: closeForm }),
        h('button', { class: 'btn pri', type: 'button', text: name ? 'Save changes' : 'Create role', onclick: save }),
      ),
    ),
  );
}