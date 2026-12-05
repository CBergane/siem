'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { createHash } = require('node:crypto');

const root = path.resolve(__dirname, '..');
const read = name => fs.readFileSync(path.join(root, name), 'utf8');

test('dashboard libraries resolve locally in their existing loading order', () => {
  const base = read('templates/base.html');
  const scripts = [...base.matchAll(/<script\b[^>]*src="([^"]+)"/g)].map(match => match[1]);
  assert.ok(scripts.every(src => src.startsWith("{% static '")), scripts.join('\n'));
  for (const src of scripts) {
    assert.ok(fs.existsSync(path.join(root, 'static', src.match(/static '([^']+)'/)[1])), src);
  }
  assert.ok(base.indexOf('chart.umd.js') < base.indexOf('lucide.min.js'));
  assert.match(base, /<script defer src="{% static 'vendor\/alpine-csp\/3\.15\.0\/cdn\.min\.js' %}"/);
  assert.match(base, /name="htmx-config" content='\{"allowEval":false\}'/);
});

test('vendored files match their recorded SHA-256 and versioned sources', () => {
  const manifest = JSON.parse(read('static/vendor/manifest.json'));
  const expected = [];
  for (const artifact of manifest.files) {
    assert.ok(artifact.path.startsWith('static/vendor/') && !artifact.path.includes('..'));
    const bytes = fs.readFileSync(path.join(root, artifact.path));
    assert.equal(bytes.length, artifact.size, artifact.path);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), artifact.sha256, artifact.path);
    if (artifact.generator) {
      assert.equal(artifact.source, 'https://github.com/lipis/flag-icons/tree/' +
        manifest.releases.find(release => release.repository === 'lipis/flag-icons').commit + '/flags/4x3');
      assert.ok(fs.statSync(path.join(root, artifact.generator)).isFile());
    } else assert.match(artifact.source, /^https:\/\/(registry\.npmjs\.org|raw\.githubusercontent\.com)\//);
    assert.ok(artifact.version && artifact.license);
    assert.ok(fs.lstatSync(path.join(root, artifact.path)).isFile(), artifact.path);
    expected.push(artifact.path.replace('static/vendor/', ''));
  }
  const actual = fs.readdirSync(path.join(root, 'static/vendor'), { recursive: true })
    .filter(name => fs.lstatSync(path.join(root, 'static/vendor', name)).isFile() && name !== 'manifest.json');
  assert.deepEqual(actual.sort(), expected.sort(), 'Every vendor file must have provenance');
});

test('Alpine uses the CSP interpreter and HTMX retains the configured evaluation guard', () => {
  const alpine = read('static/vendor/alpine-csp/3.15.0/cdn.min.js');
  assert.match(alpine, /version:"3\.15\.0"/);
  assert.match(alpine, /window\.Alpine=/);
  assert.doesNotMatch(alpine, /\beval\s*\(|\bnew\s+(?:Function|AsyncFunction)\b/);
  const htmx = read('static/vendor/htmx/1.9.10/htmx.min.js');
  assert.match(htmx, /version:"1\.9\.10"/);
  assert.match(htmx, /if\(Q\.config\.allowEval\)/);
});

test('UMD distributions declare the required globals and Lucide icon exports without execution', () => {
  const chart = read('static/vendor/chartjs/4.4.1/chart.umd.js');
  assert.match(chart, /Chart\.js v4\.4\.1/);
  assert.match(chart, /window\.Chart=/);
  const leaflet = read('static/vendor/leaflet/1.9.4/leaflet.js');
  assert.match(leaflet, /Leaflet 1\.9\.4/);
  assert.match(leaflet, /window\.L=/);
  const lucide = read('static/vendor/lucide/0.468.0/lucide.min.js');
  assert.match(lucide, /lucide v0\.468\.0/);
  assert.match(lucide, /\.lucide=\{\}/);
  assert.match(lucide, /\.createIcons=/);
  const exports = new Set([...lucide.matchAll(/\b\w+\.([A-Z][A-Za-z0-9]*)=/g)].map(match => match[1]));
  for (const entry of fs.readdirSync(path.join(root, 'templates'), { recursive: true })) {
    if (!entry.endsWith('.html')) continue;
    for (const [, name] of read('templates/' + entry).matchAll(/data-lucide="([a-z0-9-]+)"/g)) {
      const key = name.replace(/(^|-)([a-z0-9])/g, (_, dash, char) => char.toUpperCase());
      assert.ok(exports.has(key), name);
    }
  }
});

test('Leaflet CSS images and world geometry are available without online tiles', () => {
  const css = read('static/vendor/leaflet/1.9.4/leaflet.css');
  for (const [, resource] of css.matchAll(/url\(([^)]+)\)/g)) {
    const file = resource.replace(/["']/g, '');
    if (file.startsWith('#')) continue; // Leaflet's legacy VML behavior is a document fragment.
    assert.ok(fs.existsSync(path.join(root, 'static/vendor/leaflet/1.9.4', file)), resource);
  }
  for (const name of ['marker-icon.png', 'marker-icon-2x.png', 'marker-shadow.png']) {
    assert.ok(fs.existsSync(path.join(root, 'static/vendor/leaflet/1.9.4/images', name)));
  }
  const map = JSON.parse(read('static/vendor/natural-earth/5.1.2/ne_110m_admin_0_countries.geojson'));
  assert.equal(map.type, 'FeatureCollection');
  assert.ok(map.features.length > 150);
  assert.ok(map.features.every(feature => ['Polygon', 'MultiPolygon'].includes(feature.geometry.type)));
  const dashboard = read('templates/dashboard/overview.html') + read('static/js/dashboard.js');
  assert.match(dashboard, /L\.geoJSON\(/);
  assert.doesNotMatch(dashboard, /L\.tileLayer\(|https?:\/\//);
});

test('country flags and invalid country codes never load network images or inject HTML', () => {
  const context = { window: {}, document: { querySelectorAll: () => [], addEventListener() {} } };
  vm.runInNewContext(read('static/js/flags.js'), context);
  const html = context.window.flagHtml(' se ');
  assert.ok(html.includes('country-flag flag-row-S flag-col-E') && html.includes('SE flag'));
  for (const cc of ['se', 'DE', 'XX', '', '<img src=x onerror=alert(1)>']) {
    assert.doesNotMatch(context.window.flagHtml(cc), /<img|https?:\/\/|onerror=/);
  }
});
