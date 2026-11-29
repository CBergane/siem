const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const read = name => fs.readFileSync(path.join(__dirname, '..', name), 'utf8');

test('collapsed alerts group title and statuses separately from consistent metadata and controls', () => {
  const page = read('templates/alerts/alert_history.html');
  const header = page.split('<div class="alert-row">')[1].split('<details class="alert-investigation">')[0];
  const identity = header.split('class="alert-identity"')[1].split('class="alert-metrics"')[0];
  for (const field of ['alert.alert_rule.name', 'alert.severity', 'Acknowledged', 'Unacknowledged']) {
    assert.ok(identity.includes(field), field);
  }
  assert.match(header, /class="alert-title-line"/);
  assert.match(header, /class="alert-metrics"[\s\S]*alert\.event_count[\s\S]*<time/);
  assert.match(header, /acknowledge_alert[\s\S]*csrf_token[\s\S]*Confirm acknowledgment/);
});

test('native disclosures, safe details, flags and IP links remain available without new script', () => {
  const page = read('templates/alerts/alert_history.html');
  for (const value of ['<details class="alert-investigation">', '<summary>', '{{ item.url }}',
    'flag-slot', 'alert.snapshot.succeeded', 'alert.snapshot.failed', 'alert.snapshot.unrecorded',
    '{{ alert.snapshot.json }}', 'alert.acknowledged_by.username', 'alert.acknowledged_at']) {
    assert.ok(page.includes(value), value);
  }
  assert.doesNotMatch(page, /\|safe|on(?:click|submit)=|https?:\/\/|<script\b/);
});

test('dashboard alert card uses distinct history counts, bounded rows and matching authorized links', () => {
  const panel = read('templates/dashboard/partials/alerts_summary.html');
  assert.match(panel, /Active alerts/);
  assert.match(panel, /Last 24 hours · UTC · at page load/);
  assert.match(panel, /alert_summary\.unacknowledged/);
  assert.match(panel, /alert_summary\.high_critical/);
  assert.match(panel, /recent_unacknowledged_alerts/);
  assert.match(panel, /Server filter does not apply to alerts/);
  assert.match(panel, /hours=24&amp;acknowledged=no/);
  assert.match(panel, /org=\{\{ alert\.organization_id/);
  assert.match(panel, /rule=\{\{ alert\.alert_rule_id/);
  assert.match(panel, /localtime off/);
  assert.doesNotMatch(panel, /server=|event_count|total_logs|severity_stats|method="post"|hx-|<script\b/);
});

test('density contracts retain wrapping, touch controls, content-sized details and sidebar flow', () => {
  const css = read('static/css/alerts.css');
  assert.match(css, /\.alert-title-line\s*\{[^}]*flex-wrap:\s*wrap/);
  assert.match(css, /\.alert-row\s*\{[^}]*minmax\(0,\s*1fr\)/);
  assert.match(css, /\.alert-record\s*\{[^}]*padding:\s*\.875rem/);
  assert.match(css, /\.alert-details-grid\s*\{[^}]*align-items:\s*start/);
  assert.match(css, /summary\s*\{[^}]*min-height:\s*2\.75rem/);
  assert.doesNotMatch(css, /\.alert-(?:record|details-grid)\s*\{[^}]*\bheight:/);
  const dashboard = read('static/css/dashboard.css');
  assert.match(dashboard, /\.dashboard-alert-stats\s*\{[^}]*minmax\(0,\s*1fr\)/);
  assert.match(dashboard, /\.dashboard-alert-row\s*\{[^}]*overflow-wrap:\s*anywhere/);
  assert.match(dashboard, /\.dashboard-sidebar\s*>\s*\[aria-labelledby="isp-heading"\]/);
  assert.match(read('templates/dashboard/overview.html'), /include "dashboard\/partials\/alerts_summary\.html"/);
});
