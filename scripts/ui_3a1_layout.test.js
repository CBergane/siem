'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const read = name => fs.readFileSync(path.join(__dirname, '..', name), 'utf8');

test('dashboard and API Keys opt into the same shell and UI tokens without changing global Tailwind', () => {
  const shared = read('static/css/siem-ui.css');
  for (const name of ['templates/dashboard/overview.html', 'templates/organizations/org_keys.html']) {
    const page = read(name);
    assert.match(page, /frc-siem/); assert.match(page, /siem-ui\.css/);
  }
  assert.match(shared, /max-width:\s*120rem/);
  assert.match(shared, /--siem-/);
  assert.match(shared, /focus-visible/);
  assert.doesNotMatch(shared, /@import|https?:\/\//);
});

test('dashboard columns flow independently with bounded plots and responsive KPI tracks', () => {
  const css = read('static/css/dashboard.css'), page = read('templates/dashboard/overview.html');
  assert.match(page, /class="dashboard-main-column"/);
  assert.match(page, /class="dashboard-sidebar"/);
  assert.match(css, /dashboard-columns/);
  assert.match(css, /align-items:\s*start/);
  assert.match(css, /repeat\(4,\s*minmax\(0,\s*1fr\)\)/);
  assert.match(css, /repeat\(2,\s*minmax\(0,\s*1fr\)\)/);
  assert.match(css, /max-width:\s*75rem|max-width:\s*74\.99rem/);
  assert.match(css, /max-width:\s*48rem/);
  assert.doesNotMatch(css, /dashboard-attention\s*\{[^}]*height:/);
  assert.match(page, /id="source-plot"[^>]*hidden/);
  assert.match(page, /id="action-plot"[^>]*hidden/);
});

test('API Keys uses a full-width native table and intrinsic scroll sizing rather than the missing min-w utility', () => {
  const page = read('templates/organizations/org_keys.html'), css = read('static/css/siem-ui.css');
  assert.match(page, /<table[^>]*class="[^"]*siem-table/);
  assert.match(page, /<caption/);
  assert.equal((page.match(/<th\b/g) || []).length, 7);
  assert.equal((page.match(/scope="col"/g) || []).length, 7);
  assert.match(css, /\.frc-siem\s+\.siem-table\s*\{[^}]*width:\s*100%/);
  assert.match(css, /overflow-x:\s*auto/);
  assert.doesNotMatch(css, /\.siem-table\s*\{[^}]*\b(?:min-width|width):\s*\d+(?:px|rem)/);
  assert.doesNotMatch(page, /<(?:tr|td)[^>]*class="[^"]*\bflex\b/);
  assert.doesNotMatch(page, /\{\{\s*key\.(?:key_hash|is_active)\s*\}\}/);
});
