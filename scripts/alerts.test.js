const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const read = name => fs.readFileSync(path.join(__dirname, '..', name), 'utf8');

function harness() {
  const listeners = {}, attributes = new Map();
  const button = {
    disabled: false, marked: false,
    setAttribute() { this.marked = true; },
    removeAttribute() { this.marked = false; },
  };
  const form = {
    matches: () => true,
    getAttribute: key => attributes.get(key),
    setAttribute: (key, value) => attributes.set(key, value),
    removeAttribute: key => attributes.delete(key),
    querySelectorAll: selector => selector.includes(':not')
      ? (button.disabled ? [] : [button]) : (button.marked ? [button] : []),
  };
  const document = {
    addEventListener: (type, fn) => { listeners[type] = fn; },
    querySelectorAll: () => attributes.has('aria-busy') ? [form] : [],
  };
  vm.runInNewContext(read('static/js/alerts.js'), {
    document, window: { addEventListener: (type, fn) => { listeners[type] = fn; } },
  });
  let prevented = 0;
  return { form, button, listeners, attributes,
    submit: () => listeners.submit({ target: form, preventDefault: () => { prevented++; } }),
    prevented: () => prevented };
}

test('mutations submit once, prevent duplicates and recover on back navigation', () => {
  const h = harness();
  h.submit();
  assert.equal(h.button.disabled, true);
  assert.equal(h.attributes.get('aria-busy'), 'true');
  assert.equal(h.prevented(), 0);
  h.submit();
  assert.equal(h.prevented(), 1);
  h.listeners.pageshow();
  assert.equal(h.button.disabled, false);
  assert.equal(h.button.marked, false);
  assert.equal(h.attributes.has('aria-busy'), false);
  h.submit();
  assert.equal(h.prevented(), 1);
});

test('delegated behavior accepts replaced forms and leaves unrelated forms alone', () => {
  const h = harness();
  h.form.matches = () => false;
  h.submit();
  assert.equal(h.button.disabled, false);
  h.form.matches = () => true;
  h.submit();
  assert.equal(h.button.disabled, true);
});

test('originally disabled controls stay disabled after page restoration', () => {
  const h = harness();
  h.button.disabled = true;
  h.submit();
  h.listeners.pageshow();
  assert.equal(h.button.disabled, true);
});

test('responsive contracts use shared cards, small-screen stacking and bounded table scrolling', () => {
  const css = read('static/css/alerts.css');
  assert.match(css, /max-width: 40rem/);
  assert.match(css, /max-width: 64rem/);
  assert.match(css, /grid-template-columns: 1fr/);
  const rules = read('templates/alerts/alert_rules_list.html');
  assert.match(rules, /class="siem-table-scroll" tabindex="0" role="region"/);
  assert.equal((rules.match(/scope="col"/g) || []).length, 5);
  assert.match(read('templates/alerts/base.html'), /css\/siem-ui\.css/);
  assert.match(read('templates/alerts/alert_history.html'), /alert-record--urgent/);
});

test('new pages use native confirmation, safe JSON text, local flags and no inline execution', () => {
  for (const name of ['alert_history', 'alert_rules_list']) {
    const source = read('templates/alerts/' + name + '.html');
    assert.match(source, /<details class="alert-confirm">/);
    assert.match(source, /method="post"/);
    assert.match(source, /csrf_token/);
    assert.doesNotMatch(source, /on(?:click|submit)=|\|safe|https?:\/\/|<script\b/);
  }
  const history = read('templates/alerts/alert_history.html');
  assert.match(history, /flag-slot/);
  assert.match(history, /alert\.snapshot\.json/);
  assert.doesNotMatch(history, /alert\.details|notifications_sent/);
  assert.doesNotMatch(read('static/js/alerts.js'), /fetch\(|XMLHttpRequest|innerHTML|eval\(/);
});
