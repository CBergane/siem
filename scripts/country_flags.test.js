'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const repo = require('node:path').join(__dirname, '..');
const read = name => fs.readFileSync(`${repo}/${name}`, 'utf8');
const { dashboard, settle, content, country, geographic } = require(`${repo}/scripts/dashboard_test_helpers`);
const tile = code => `country-flag flag-row-${code[0]} flag-col-${code[1]}`;
const neutral = html => html.includes(tile('XX')) && html.includes('aria-label="Unknown country"');
function slot(code) {
  return { innerHTML: '', getAttribute(name) { return name === 'data-cc' ? code : null; } };
}
function setup(nodes = []) {
  const callbacks = {};
  const document = { nodes, querySelectorAll(selector) { assert.equal(selector, '.flag-slot'); return this.nodes; },
    addEventListener(name, callback) { callbacks[name] = callback; } };
  const context = { window: {}, document, lucide: { createIcons() {} }, console: { log() {} } };
  vm.createContext(context);
  vm.runInContext(read('static/js/flags.js'), context);
  return { context, callbacks, document };
}

test('all 249 locally recorded assigned ISO alpha-2 codes produce the corresponding local SVG tile offline', () => {
  const { context } = setup();
  const iso = JSON.parse(fs.readFileSync(`${__dirname}/fixtures/iso_3166_1_alpha2.json`, 'utf8'));
  assert.equal(iso.assigned_count, 249);
  for (const code of iso.assigned_codes) {
    const html = context.window.flagHtml(code);
    assert.ok(html.includes(tile(code)), code);
    assert.ok(html.includes(`aria-label="${code} flag"`), code);
    assert.doesNotMatch(html, /<img|https?:\/\/|onerror=/);
  }
});

test('case and whitespace normalization use canonical GB, and the existing XK geometry code is renderable', () => {
  const { context } = setup();
  for (const input of ['se', 'Se', ' SE ', '\tse\n']) assert.ok(context.window.flagHtml(input).includes(tile('SE')));
  assert.ok(context.window.flagHtml('gb').includes(tile('GB')));
  assert.ok(context.window.flagHtml('XK').includes(tile('XK')));
});

test('malformed, private-network, blank and hostile values select only the neutral tile', () => {
  const { context } = setup();
  for (const code of ['', null, undefined, 'LAN', 'SWE', '-99', 'CN-TW', '1A', 'éé', 'KR', 'ß', 'ıT', '../se', 'SE.svg', 'NO#SE', ['SE'], { toString: () => 'SE' }, '<img src=x onerror=alert(1)>']) {
    const html = context.window.flagHtml(code);
    assert.ok(neutral(html), String(code));
    assert.doesNotMatch(html, /<img|https?:\/\/|onerror=/);
  }
});

test('neutral flags describe unavailable country information accessibly', () => {
  assert.match(setup().context.window.flagHtml('XX'), /role="img"[^>]*aria-label="Unknown country"/);
});

test('renderFlags handles a replacement root that is itself a flag slot', () => {
  const { context } = setup();
  const root = slot('NO');
  root.matches = selector => selector === '.flag-slot';
  root.querySelectorAll = () => [];
  context.window.renderFlags(root);
  assert.ok(root.innerHTML.includes(tile('NO')));
});

test('the shared initialization and HTMX handler render fresh descendants after repeated swaps', () => {
  const { document, callbacks } = setup([slot('SE')]);
  assert.ok(document.nodes[0].innerHTML.includes(tile('SE')));
  for (const code of ['NO', 'XK', 'GB', ' se ', 'LAN']) {
    const nodes = [slot(code)];
    const target = { querySelectorAll(selector) { assert.equal(selector, '.flag-slot'); return nodes; } };
    callbacks['htmx:afterSwap']({ target });
    assert.ok(code === 'LAN' ? neutral(nodes[0].innerHTML) : nodes[0].innerHTML.includes(tile(code.trim().toUpperCase())));
  }
});

test('heatmap colors and exact country counts stay independent from flags', async () => {
  const view = dashboard({ '/map/': geographic([country('SE', 48), country('NO', 1000), country('FR', 0)]) });
  await settle();
  for (const [code, color] of [['SE', '#1DBEAA'], ['NO', '#E34A5B'], ['FR', '#334155']]) {
    assert.equal(view.layers.find(layer => layer.feature.properties.ISO_A2_EH === code).style.fillColor, color);
  }
  assert.match(content(view.elements.get('topCountries')), /Norway.*1000 events.*Sweden.*48 events/);
  assert.equal(view.groups.length, 1);
});

test('unassigned and unknown two-letter codes use the neutral fallback', () => {
  const { context } = setup();
  const missing = ['XX', 'ZZ', 'AA', 'UK'].filter(code => !neutral(context.window.flagHtml(code)));
  assert.deepEqual(missing, [], 'These are not assigned ISO country codes; GB is canonical for the United Kingdom.');
});

test('Top countries renders SVG flags beside names and counts', async () => {
  const view = dashboard({ '/map/': geographic([country('SE', 48, 'Sweden'), country('GB', 5, 'United Kingdom')]) });
  await settle();
  for (const [code, name, count] of [['SE', 'Sweden', 48], ['GB', 'United Kingdom', 5]]) {
    const row = view.elements.get('topCountries').children.find(item => content(item).includes(name));
    assert.ok(row); assert.match(content(row), new RegExp(`${count} events`));
    assert.ok(row.querySelectorAll('.flag-slot').some(slot => slot.innerHTML.includes(tile(code))), `Missing rendered flag for ${name}`);
  }
});

test('country list flags refresh with exact counts and no stale country', async () => {
  let request = 0;
  const view = dashboard({ '/map/': () => geographic(++request === 1 ? [country('SE', 48)] : [country('NO', 1000)]) });
  await settle();
  let slots = view.elements.get('topCountries').querySelectorAll('.flag-slot');
  assert.ok(slots.some(slot => slot.innerHTML.includes(tile('SE'))));
  const control = view.elements.get('map-range'); control.value = '168'; control.trigger('change'); await settle();
  slots = view.elements.get('topCountries').querySelectorAll('.flag-slot');
  assert.ok(slots.some(slot => slot.innerHTML.includes(tile('NO'))));
  assert.ok(slots.every(slot => !slot.innerHTML.includes(tile('SE'))));
  assert.match(content(view.elements.get('topCountries')), /Norway.*1000 events/);
});

test('valid countries absent from geometry retain flags while unknown codes stay neutral', async () => {
  const view = dashboard({ '/map/': geographic([country('SM', 4, 'San Marino'), country('ZZ', 3, 'Unknown')]) });
  await settle();
  const list = view.elements.get('topCountries');
  assert.ok(list.querySelectorAll('.flag-slot').some(slot => slot.innerHTML.includes(tile('SM'))));
  assert.ok(list.querySelectorAll('.flag-slot').some(slot => neutral(slot.innerHTML)));
  assert.match(content(list), /San Marino.*4 events/);
  assert.ok(view.layers.every(layer => layer.style.fillColor === '#334155'));
});

test('country tooltips contain flags, names, exact counts and the selected window', async () => {
  const view = dashboard({ '/map/': geographic([country('SE', 48, '<img src=x onerror=alert(1)>')]) });
  await settle();
  const layer = view.layers.find(layer => layer.feature.properties.ISO_A2_EH === 'SE');
  const info = layer.tooltip();
  assert.ok(info.querySelectorAll('.flag-slot').some(slot => slot.innerHTML.includes(tile('SE'))));
  assert.match(content(info), /Sweden.*SE.*48 events.*Last 24 hours/);
  assert.equal(layer.style.fillColor, '#1DBEAA');
});
