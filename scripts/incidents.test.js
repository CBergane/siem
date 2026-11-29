'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '..');
const read = name => fs.readFileSync(path.join(root,name),'utf8');

test('incident pages use local shared assets and native forms without executable template input', () => {
  const base=read('templates/incidents/base.html');
  assert.match(base,/css\/siem-ui\.css/);
  assert.match(base,/css\/incidents\.css/);
  for (const file of ['base','list','detail','message','create_from_alert']) {
    const html=read(`templates/incidents/${file}.html`);
    assert.doesNotMatch(html,/<script|\|safe\b|on(?:click|error|load)\s*=|https?:\/\//i);
  }
  const create=read('templates/incidents/create_from_alert.html');
  assert.match(create,/<form method="post"/);
  assert.match(create,/{% csrf_token %}/);
  for (const name of ['title','description','severity']) assert.match(create,new RegExp(`form\.${name}\.id_for_label`));
  assert.doesNotMatch(create,/assignee_member|target_status|comment_body/);
});

test('responsive layout contracts cover the four review viewports without forcing card heights', () => {
  const css=read('static/css/incidents.css');
  const queries=[...css.matchAll(/@media \(min-width: ([\d.]+)rem\) \{ ([^\n]+) \}/g)];
  const applies=width=>queries.filter(m=>Number(m[1])*16<=width).map(m=>m[2]).join('\n');
  assert.doesNotMatch(applies(390),/grid-template-columns/);
  assert.match(applies(768),/incident-filters.*repeat\(2,minmax\(0,1fr\)\)/);
  for(const width of [1440,1920]) {
    assert.match(applies(width),/incident-filters.*repeat\(4,minmax\(0,1fr\)\)/);
    assert.match(applies(width),/incident-detail-grid.*minmax\(0,2fr\) minmax\(14rem,1fr\)/);
  }
  assert.match(css,/overflow-wrap: anywhere/);
  assert.match(css,/white-space: pre-wrap/);
  assert.doesNotMatch(css,/(?:^|[;{])\s*(?:height|width|position)\s*:\s*(?:\d+px|fixed|absolute)/);
  assert.match(read('static/css/siem-ui.css'),/:focus-visible/);
});

test('filters, accessible investigation disclosures, flags and scoped navigation remain available', () => {
  const list=read('templates/incidents/list.html');
  assert.match(list,/<form method="get"/);
  for(const field of ['org','view','status','severity','assignee']) assert.match(list,new RegExp(`name="${field}"`));
  assert.match(list,/aria-label="Incident pagination"/);
  const detail=read('templates/incidents/detail.html');
  assert.match(detail,/<details><summary>/);
  assert.match(detail,/data-cc="{{ item.code }}"/);
  assert.match(detail,/role="region"/);
  assert.match(detail,/link.snapshot.json/);
  assert.doesNotMatch(detail,/alert.details|notifications_sent/);
  assert.match(detail,/<form method="post"/);
  assert.match(detail,/{% csrf_token %}/);
  assert.match(detail,/name="expected_version"/);
  assert.match(detail,/name="assignee_member_id"/);
  assert.doesNotMatch(detail,/target_status|comment_body|name="note"/);
  for(const file of ['templates/base.html','templates/partials/mobile_navigation.html']) assert.match(read(file),/incidents:list/);
});

test('investigation notes are append-only, escaped by Django, and use a scoped CSRF POST form', () => {
  const detail=read('templates/incidents/detail.html');
  assert.match(detail,/<section class="siem-card incident-notes" aria-labelledby="incident-notes-title">/);
  assert.match(detail,/note\.author_member\.user\.username\|default:'Member unavailable'/);
  assert.match(detail,/{{ note\.body }}/);
  assert.doesNotMatch(detail,/note\.body\|safe/);
  assert.match(detail,/method="post" action="{% url 'incidents:add_note' incident\.pk %}\?org={{ incident\.organization_id }}"/);
  assert.match(detail,/{% csrf_token %}{{ note_form\.expected_version }}/);
  assert.match(read('static/css/incidents.css'),/white-space: pre-wrap/);
  assert.match(read('static/css/incidents.css'),/overflow-wrap: anywhere/);
});

test('incident lifecycle actions are scoped POST forms with reasons and visible audit history', () => {
  const detail=read('templates/incidents/detail.html');
  assert.match(detail,/<section class="siem-card incident-lifecycle"/);
  assert.match(detail,/{% url 'incidents:lifecycle' incident\.pk %}\?org={{ incident\.organization_id }}/);
  assert.match(detail,/name="expected_version"/);
  assert.match(detail,/name="to_status"/);
  assert.match(detail,/name="explanation"[^>]*required/);
  assert.match(detail,/Lifecycle history/);
  assert.match(detail,/entry\.from_status\|capfirst }} → {{ entry\.to_status\|capfirst/);
  assert.match(detail,/entry\.note\.get_purpose_display/);
  assert.match(read('static/css/incidents.css'),/incident-lifecycle-form/);
});
