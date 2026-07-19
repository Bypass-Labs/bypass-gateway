import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { build } from 'esbuild';

const result = await build({
  entryPoints: [fileURLToPath(new URL('../src/content/interceptor.ts', import.meta.url))],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  write: false,
});
const interceptor = await import(
  `data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString('base64')}`
);

class FakeDocument {
  constructor() {
    this.listeners = new Map();
    this.documentElement = new FakeNode('HTML', null, this);
    this.body = new FakeNode('BODY', null, this);
    this.documentElement.append(this.body);
  }

  addEventListener(type, listener) {
    const listeners = this.listeners.get(type) || [];
    listeners.push(listener);
    this.listeners.set(type, listeners);
  }

  fire(type, event) {
    for (const listener of this.listeners.get(type) || []) {
      listener(event);
      if (event.propagationStopped) return;
    }
    if (event.target instanceof FakeNode) event.target.fire(type, event);
  }

  createElement() {
    const banner = { style: { display: 'none' } };
    const title = { textContent: '' };
    const body = { textContent: '' };
    const refWrap = { style: { display: 'none' } };
    const refId = { textContent: '' };
    const dismiss = { addEventListener() {} };
    return {
      id: '',
      attachShadow() {
        return {
          innerHTML: '',
          querySelector(selector) {
            if (selector === '.wcf-banner') return banner;
            if (selector === '.wcf-title') return title;
            if (selector === '.wcf-banner p') return body;
            if (selector === '.wcf-ref') return refWrap;
            if (selector === '.wcf-ref-id') return refId;
            if (selector === '.dismiss') return dismiss;
            return null;
          },
        };
      },
    };
  }
}

class FakeNode {
  constructor(tagName = 'DIV', buttonType = null, ownerDocument = null, attributes = {}) {
    this.tagName = tagName;
    this.listeners = new Map();
    this.innerText = '';
    this.textContent = '';
    this.form = null;
    this.buttonType = buttonType;
    this.ownerDocument = ownerDocument;
    this.parentElement = null;
    this.children = [];
    this.attributes = { ...attributes };
    this.id = attributes.id || '';
    this.requestSubmitCalls = 0;
    this.clickCalls = 0;
  }

  addEventListener(type, listener) {
    const listeners = this.listeners.get(type) || [];
    listeners.push(listener);
    this.listeners.set(type, listeners);
  }

  closest(selector) {
    if (selector === 'form') return this.form;
    if (selector.includes('button') && (this.tagName === 'BUTTON' ||
        this.tagName === 'INPUT' || this.attributes.role === 'button')) return this;
    return null;
  }

  getAttribute(name) {
    if (name === 'type') return this.buttonType;
    return this.attributes[name] ?? null;
  }

  append(child) {
    child.parentElement = this;
    child.ownerDocument = this.ownerDocument;
    this.children.push(child);
  }


  appendChild(child) {
    this.append(child);
    return child;
  }

  contains(candidate) {
    return candidate === this || this.children.some(child => child.contains(candidate));
  }

  fire(type, event) {
    for (const listener of this.listeners.get(type) || []) {
      listener(event);
      if (event.propagationStopped) return;
    }
  }

  dispatchEvent(event) {
    if (!event.target) event.target = this;
    this.fire(event.type, event);
    return !event.defaultPrevented;
  }

  click() {
    this.clickCalls++;
    const event = submissionEvent(this, { type: 'click' });
    this.ownerDocument.fire('click', event);
    if (!event.defaultPrevented && this.form &&
        (this.buttonType === null || this.buttonType === '' || this.buttonType === 'submit')) {
      this.form.requestSubmit(this);
    }
  }

  requestSubmit(submitter = null) {
    this.requestSubmitCalls++;
    const event = submissionEvent(this, { type: 'submit', submitter });
    this.fire('submit', event);
    return event;
  }
}

function submissionEvent(target, properties = {}) {
  return {
    target,
    type: properties.type || '',
    submitter: properties.submitter || null,
    defaultPrevented: false,
    propagationStopped: false,
    preventDefault() { this.defaultPrevented = true; },
    stopImmediatePropagation() { this.propagationStopped = true; },
  };
}

class FakeKeyboardEvent {
  constructor(type, init = {}) {
    Object.assign(this, init);
    this.type = type;
    this.target = null;
    this.defaultPrevented = false;
    this.propagationStopped = false;
  }

  preventDefault() { this.defaultPrevented = true; }
  stopImmediatePropagation() { this.propagationStopped = true; }
}

globalThis.KeyboardEvent = FakeKeyboardEvent;

function installHTTPOnlyCrypto(t) {
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
  Object.defineProperty(globalThis, 'crypto', {
    configurable: true,
    value: {
      getRandomValues(bytes) {
        for (let index = 0; index < bytes.length; index++) bytes[index] = index;
        return bytes;
      },
    },
  });
  t.after(() => {
    if (descriptor) Object.defineProperty(globalThis, 'crypto', descriptor);
    else delete globalThis.crypto;
  });
}

test('retries one allowed form submission without requiring a second user attempt', async () => {
  const document = new FakeDocument();
  const form = new FakeNode('FORM', null, document);
  form.closest = selector => selector === 'form' ? form : null;
  document.body.append(form);
  const input = new FakeNode('DIV', null, document);
  input.form = form;
  input.innerText = 'safe prompt';
  const button = new FakeNode('BUTTON', 'submit', document);
  button.form = form;
  form.append(input);
  form.append(button);

  globalThis.window = { location: { hostname: 'chatgpt.com' } };
  const messages = [];
  globalThis.chrome = {
    runtime: {
      async sendMessage(message) {
        messages.push(message);
        if (message.type === 'CHECK_VERDICT') {
          return { verdict: { action: 'allow', matched_rules: ['R-EN-PI-099'], redactions: [] } };
        }
        return { ok: true };
      },
    },
  };

  interceptor.interceptElement(input);
  let deliveredSubmits = 0;
  form.addEventListener('submit', () => { deliveredSubmits++; });

  const staleSubmit = submissionEvent(form);
  form.fire('submit', staleSubmit);
  assert.equal(staleSubmit.defaultPrevented, true);
  assert.equal(staleSubmit.propagationStopped, true);

  const staleClick = submissionEvent(button);
  document.fire('click', staleClick);
  assert.equal(staleClick.defaultPrevented, true);
  assert.equal(staleClick.propagationStopped, true);

  await new Promise(resolve => setTimeout(resolve, 0));
  assert.equal(deliveredSubmits, 1);
  assert.equal(form.requestSubmitCalls, 1);
  assert.equal(messages.filter(message => message.type === 'CHECK_VERDICT').length, 1);
  assert.equal(messages.filter(message => message.type === 'REPORT_FLAG').length, 1);
});

test('ignores reset and plain form buttons', () => {
  const document = new FakeDocument();
  const form = new FakeNode('FORM', null, document);
  form.closest = selector => selector === 'form' ? form : null;
  document.body.append(form);
  const input = new FakeNode('DIV', null, document);
  input.form = form;
  input.innerText = 'prompt text';
  form.append(input);
  const messages = [];
  globalThis.window = { location: { hostname: 'chatgpt.com' } };
  globalThis.chrome = { runtime: { async sendMessage(message) { messages.push(message); } } };
  interceptor.interceptElement(input);

  for (const buttonType of ['reset', 'button']) {
    const button = new FakeNode('BUTTON', buttonType, document);
    button.form = form;
    form.append(button);
    const click = submissionEvent(button);
    document.fire('click', click);
    assert.equal(click.defaultPrevented, false, `${buttonType} click should not be intercepted`);
  }
  assert.deepEqual(messages, []);
});

test('reports and keeps blocked a detached send on its first attempt', async (t) => {
  installHTTPOnlyCrypto(t);
  const document = new FakeDocument();
  globalThis.document = document;
  const composer = new FakeNode('DIV', null, document);
  const input = new FakeNode('DIV', null, document, { id: 'prompt' });
  const button = new FakeNode('BUTTON', 'button', document, { 'aria-label': 'Send message' });
  input.innerText = 'company secret';
  composer.append(input);
  composer.append(button);
  document.body.append(composer);

  globalThis.window = { location: { hostname: 'chatgpt.com' } };
  const messages = [];
  globalThis.chrome = { runtime: {
    async sendMessage(message) {
      messages.push(message);
      if (message.type === 'CHECK_VERDICT') {
        return { verdict: { action: 'block', matched_rules: ['R-EN-PII-001'], redactions: [] } };
      }
      return { ok: true };
    },
  } };

  interceptor.interceptElement(input);
  let deliveredClicks = 0;
  button.addEventListener('click', () => { deliveredClicks++; });

  const click = submissionEvent(button);
  document.fire('click', click);
  assert.equal(click.defaultPrevented, true);
  assert.equal(click.propagationStopped, true);
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.equal(deliveredClicks, 0);
  const report = messages.find(message => message.type === 'REPORT_BLOCK');
  assert.ok(report);
  assert.equal(report.reference_id, '00010203-0405-4607-8809-0a0b0c0d0e0f');

  const unrelated = new FakeNode('BUTTON', 'button', document, { 'aria-label': 'Send feedback' });
  document.body.append(unrelated);
  const unrelatedClick = submissionEvent(unrelated);
  document.fire('click', unrelatedClick);
  assert.equal(unrelatedClick.defaultPrevented, false);
});

test('retries one allowed detached send click without duplicate delivery', async () => {
  const document = new FakeDocument();
  const composer = new FakeNode('DIV', null, document);
  const input = new FakeNode('DIV', null, document, { id: 'prompt' });
  const button = new FakeNode('BUTTON', 'button', document, { 'aria-label': 'Send message' });
  input.innerText = 'safe prompt';
  composer.append(input);
  composer.append(button);
  document.body.append(composer);

  globalThis.window = { location: { hostname: 'chatgpt.com' } };
  const messages = [];
  globalThis.chrome = { runtime: {
    async sendMessage(message) {
      messages.push(message);
      if (message.type === 'CHECK_VERDICT') {
        return { verdict: { action: 'allow', matched_rules: [], redactions: [] } };
      }
      return { ok: true };
    },
  } };

  interceptor.interceptElement(input);
  let deliveredClicks = 0;
  button.addEventListener('click', () => { deliveredClicks++; });

  const click = submissionEvent(button);
  document.fire('click', click);
  assert.equal(click.defaultPrevented, true);
  assert.equal(deliveredClicks, 0);

  await new Promise(resolve => setTimeout(resolve, 0));
  assert.equal(deliveredClicks, 1);
  assert.equal(button.clickCalls, 1);
  assert.equal(messages.filter(message => message.type === 'CHECK_VERDICT').length, 1);
});

test('does not classify unrelated detached composer controls as send actions', () => {
  const document = new FakeDocument();
  const composer = new FakeNode('DIV', null, document);
  const input = new FakeNode('DIV', null, document, { id: 'prompt' });
  input.innerText = 'company secret';
  composer.append(input);
  document.body.append(composer);

  const controls = [
    new FakeNode('BUTTON', null, document),
    new FakeNode('BUTTON', 'button', document, { 'aria-label': 'Attach files' }),
    new FakeNode('BUTTON', 'button', document, { 'aria-label': 'Voice mode' }),
    new FakeNode('DIV', null, document, { role: 'button', title: 'Open tools' }),
  ];
  controls.forEach(control => composer.append(control));

  globalThis.window = { location: { hostname: 'chatgpt.com' } };
  const messages = [];
  globalThis.chrome = { runtime: { async sendMessage(message) { messages.push(message); } } };
  interceptor.interceptElement(input);

  for (const control of controls) {
    const click = submissionEvent(control);
    document.fire('click', click);
    assert.equal(click.defaultPrevented, false, `${control.getAttribute('aria-label') || control.tagName} should be ignored`);
  }
  assert.deepEqual(messages, []);
});

test('accepts aria-controls as an explicit detached control association', async () => {
  const document = new FakeDocument();
  globalThis.document = document;
  const input = new FakeNode('DIV', null, document, { id: 'prompt' });
  const button = new FakeNode('BUTTON', 'button', document, { 'aria-controls': 'prompt' });
  input.innerText = 'company secret';
  document.body.append(input);
  document.body.append(button);

  globalThis.window = { location: { hostname: 'chatgpt.com' } };
  const messages = [];
  globalThis.chrome = { runtime: {
    async sendMessage(message) {
      messages.push(message);
      if (message.type === 'CHECK_VERDICT') {
        return { verdict: { action: 'block', matched_rules: ['R-EN-PII-001'], redactions: [] } };
      }
      return { ok: true };
    },
  } };

  interceptor.interceptElement(input);
  const click = submissionEvent(button);
  document.fire('click', click);
  assert.equal(click.defaultPrevented, true);
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.equal(messages.some(message => message.type === 'REPORT_BLOCK'), true);
});

test('replays a detached Enter send once after an allow verdict', async () => {
  const document = new FakeDocument();
  const input = new FakeNode('DIV', null, document);
  input.innerText = 'safe prompt';
  document.body.append(input);

  globalThis.window = { location: { hostname: 'chatgpt.com' } };
  const messages = [];
  globalThis.chrome = { runtime: {
    async sendMessage(message) {
      messages.push(message);
      if (message.type === 'CHECK_VERDICT') {
        return { verdict: { action: 'allow', matched_rules: [], redactions: [] } };
      }
      return { ok: true };
    },
  } };

  interceptor.interceptElement(input);
  let deliveredKeydowns = 0;
  input.addEventListener('keydown', () => { deliveredKeydowns++; });
  const keydown = new FakeKeyboardEvent('keydown', { key: 'Enter', shiftKey: false });
  keydown.target = input;
  input.fire('keydown', keydown);
  assert.equal(keydown.defaultPrevented, true);
  assert.equal(deliveredKeydowns, 0);

  await new Promise(resolve => setTimeout(resolve, 0));
  assert.equal(deliveredKeydowns, 1);
  assert.equal(messages.filter(message => message.type === 'CHECK_VERDICT').length, 1);
});
