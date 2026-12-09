// A tiny DOM, just enough to run the UI modules under plain Node without a browser.

class FakeText {
  constructor(text) {
    this.nodeType = 3;
    this.textContent = String(text);
    this.children = [];
  }
}

export class FakeElement {
  constructor(tag) {
    this.nodeType = 1;
    this.tagName = tag.toUpperCase();
    this.children = [];
    this.attrs = {};
    this.listeners = {};
    this.className = '';
    this._text = '';
    this._value = undefined;
    this.checked = false;
    this.disabled = false;
    this.selected = false;
    this.parent = null;
  }

  get textContent() {
    return this._text + this.children.map((c) => c.textContent).join('');
  }

  set textContent(value) {
    this.children = [];
    this._text = String(value);
  }

  get value() {
    if (this._value !== undefined) return this._value;
    if (this.tagName === 'SELECT') {
      const options = this.children.filter((c) => c.tagName === 'OPTION');
      const chosen = options.find((o) => o.selected) ?? options[0];
      return chosen ? chosen.attrs.value : '';
    }
    return '';
  }

  set value(v) {
    this._value = String(v);
  }

  setAttribute(name, value) {
    this.attrs[name] = String(value);
    if (name === 'value') this._value = String(value);
    if (name === 'checked') this.checked = true;
    if (name === 'disabled') this.disabled = true;
    if (name === 'selected') this.selected = true;
  }

  getAttribute(name) {
    return this.attrs[name] ?? null;
  }

  append(...nodes) {
    for (const node of nodes) {
      const child = typeof node === 'string' ? new FakeText(node) : node;
      if (child.parent !== undefined) child.parent = this;
      this.children.push(child);
    }
  }

  replaceChildren(...nodes) {
    this.children = [];
    this._text = '';
    this.append(...nodes);
  }

  remove() {
    if (this.parent) this.parent.children = this.parent.children.filter((c) => c !== this);
  }

  addEventListener(type, fn) {
    (this.listeners[type] ??= []).push(fn);
  }

  focus() {}

  get classList() {
    const get = () => new Set(this.className.split(/\s+/).filter(Boolean));
    const set = (s) => (this.className = [...s].join(' '));
    return {
      add: (c) => set(get().add(c)),
      remove: (c) => {
        const s = get();
        s.delete(c);
        set(s);
      },
      contains: (c) => get().has(c),
      toggle: (c, force) => {
        const s = get();
        const on = force === undefined ? !s.has(c) : force;
        on ? s.add(c) : s.delete(c);
        set(s);
        return on;
      },
    };
  }
}

export function installFakeDom() {
  const byId = new Map();
  globalThis.document = {
    createElement: (tag) => new FakeElement(tag),
    getElementById: (id) => {
      if (!byId.has(id)) {
        const el = new FakeElement('div');
        el.attrs.id = id;
        byId.set(id, el);
      }
      return byId.get(id);
    },
  };
  globalThis.addEventListener = () => {};
  globalThis.setTimeout = () => 0; // toasts auto-remove after a delay; irrelevant here
  return byId;
}

/** Depth-first list of all elements under `root` that satisfy `test`. */
export function findAll(root, test) {
  const out = [];
  const walk = (node) => {
    if (node.nodeType === 1 && test(node)) out.push(node);
    for (const child of node.children) walk(child);
  };
  walk(root);
  return out;
}

export const find = (root, test) => findAll(root, test)[0];
export const byTag = (root, tag) => findAll(root, (e) => e.tagName === tag.toUpperCase());
export const button = (root, label) => find(root, (e) => e.tagName === 'BUTTON' && e.textContent === label);

export function click(el) {
  for (const fn of el.listeners.click ?? []) fn({ target: el });
}