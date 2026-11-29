'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { dashboard, settle, content, feature, country, geographic, read } = require('./dashboard_test_helpers');
const polygon = (view, code) => view.layers.find(layer => layer.feature.properties.ISO_A2_EH === code);

test('fixed event-volume thresholds include every boundary and a permanent six-band legend', async () => {
  for (const [count, color] of [[0, '#334155'], [1, '#3989EA'], [9, '#3989EA'], [10, '#1DBEAA'],
    [49, '#1DBEAA'], [50, '#E9C44C'], [199, '#E9C44C'], [200, '#F18B38'], [999, '#F18B38'], [1000, '#E34A5B'], [9000, '#E34A5B']]) {
    const view = dashboard({ '/map/': geographic(count ? [country('SE', count)] : []) });
    await settle();
    assert.equal(polygon(view, 'SE').style.fillColor, color, String(count));
    assert.equal(polygon(view, 'NO').style.fillColor, '#334155');
    assert.equal(view.elements.get('map-legend').children.length, 6);
    assert.equal(view.elements.get('map-legend').hidden, false);
    assert.match(content(view.elements.get('map-legend')), /0.*1–9.*10–49.*50–199.*200–999.*1,000\+/);
  }
});

test('country identifiers use enriched ISO fields for Norway France Taiwan and Kosovo', async () => {
  const view = dashboard({ '/map/': geographic([country('no', 10), country('FR', 50), country('TW', 200), country('XK', 1000)]) });
  await settle();
  for (const [code, color] of [['NO', '#1DBEAA'], ['FR', '#E9C44C'], ['TW', '#F18B38'], ['XK', '#E34A5B']]) {
    assert.equal(polygon(view, code).style.fillColor, color);
  }
  assert.equal(view.circles.length, 0);
});

test('duplicate API names for one code aggregate exactly once without extra geometry', async () => {
  const data = geographic([country('SE', 3, 'Sverige'), country(' se ', 4, '<img src=x>'), country('NO', 20, 'Norge')]);
  data.top_countries = [country('SE', 999, 'Incorrect capped ranking')];
  const view = dashboard({ '/map/': data });
  await settle();
  assert.equal(view.groups.length, 1);
  assert.equal(view.maps.length, 1);
  assert.match(content(view.elements.get('topCountries')), /Sweden.*7 events/);
  assert.match(content(view.elements.get('topCountries')), /Norway.*20 events/);
  assert.doesNotMatch(content(view.elements.get('topCountries')), /999|Incorrect capped/);
  const tooltip = polygon(view, 'SE').tooltip;
  assert.match(content(typeof tooltip === 'function' ? tooltip() : tooltip), /Sweden.*SE.*7 events.*Last 24 hours/);
});

test('invalid missing and unmappable codes retain exact text counts and never color an arbitrary country', async () => {
  const view = dashboard({ '/map/': geographic([country('ZZ', 48, '<img src=x>'), country('', 2, 'Unknown'), country('LAN', 3, 'Private')]) });
  await settle();
  assert.ok(view.layers.every(layer => layer.style.fillColor === '#334155'));
  assert.match(content(view.elements.get('map-summary')), /53 events/);
  assert.match(content(view.elements.get('map-summary')), /53.*unmapped|53.*without|53.*unavailable/i);
  assert.match(content(view.elements.get('topCountries')), /48 events/);
  assert.match(content(view.elements.get('map-empty')), /polygon|geometry|mapped/i);
  assert.doesNotMatch(read('static/js/dashboard.js'), /innerHTML|L\.tileLayer\(|https?:\/\//);
});

test('one persistent layer is recolored and old highlights disappear on timeframe changes', async () => {
  let count = 0;
  const view = dashboard({ '/map/': () => ++count === 1 ? geographic([country('SE', 8)]) : geographic([country('NO', 1000)]) });
  await settle();
  const control = view.elements.get('map-range'); control.value = '168'; control.trigger('change');
  await settle();
  assert.equal(view.maps.length, 1); assert.equal(view.groups.length, 1); assert.equal(view.groups[0].adds, 1);
  assert.equal(polygon(view, 'SE').style.fillColor, '#334155');
  assert.equal(polygon(view, 'NO').style.fillColor, '#E34A5B');
  assert.match(content(view.elements.get('map-legend-window')), /Last 7 days/);
  assert.match(content(view.elements.get('topCountries')), /1,?000 events/);
  assert.doesNotMatch(content(view.elements.get('topCountries')), /8 events/);
});

test('a late aborted geography response cannot overwrite the selected window', async () => {
  let finishOld, calls = 0;
  const view = dashboard({ '/map/': () => ++calls === 1 ? new Promise(resolve => { finishOld = resolve; }) : geographic([country('NO', 10)]) });
  await settle();
  const control = view.elements.get('map-range'); control.value = '72'; control.trigger('change');
  await settle(); finishOld(geographic([country('SE', 9000)])); await settle();
  assert.equal(polygon(view, 'NO').style.fillColor, '#1DBEAA');
  assert.equal(polygon(view, 'SE').style.fillColor, '#334155');
  assert.match(content(view.elements.get('map-legend-window')), /Last 3 days/);
  assert.doesNotMatch(content(view.elements.get('topCountries')), /9000/);
});

test('late geometry uses the latest authorized geographic response', async () => {
  let finishGeometry, calls = 0;
  const geometry = { type: 'FeatureCollection', features: [feature('SE'), feature('NO')] };
  const view = dashboard({ '/static/world.geojson': () => new Promise(resolve => { finishGeometry = resolve; }),
    '/map/': () => ++calls === 1 ? geographic([country('SE', 4)]) : geographic([country('NO', 50)]) });
  await settle();
  const control = view.elements.get('map-range'); control.value = '168'; control.trigger('change');
  await settle(); finishGeometry(geometry); await settle();
  assert.equal(polygon(view, 'NO').style.fillColor, '#E9C44C');
  assert.equal(polygon(view, 'SE').style.fillColor, '#334155');
  assert.equal(view.groups.length, 1);
});

test('API failure clears stale fills but retains basemap and legend without claiming zero events', async () => {
  let calls = 0;
  const view = dashboard({ '/map/': () => ++calls === 1 ? geographic([country('SE', 200)]) : 'error' });
  await settle();
  const control = view.elements.get('map-range'); control.value = '72'; control.trigger('change'); await settle();
  assert.equal(view.groups.length, 1);
  assert.equal(polygon(view, 'SE').style.fillColor, '#334155');
  assert.match(content(view.elements.get('map-empty')), /unavailable/i);
  assert.doesNotMatch(content(view.elements.get('map-empty')), /No geolocated|0 events/i);
  assert.match(content(view.elements.get('topCountries')), /unavailable/i);
  assert.equal(view.elements.get('map-legend').children.length, 6);
});

test('geometry failure keeps exact accessible counts and distinguishes the missing local asset', async () => {
  const view = dashboard({ '/static/world.geojson': 'error', '/map/': geographic([country('SE', 4, 'Sweden')]) });
  await settle();
  assert.match(content(view.elements.get('basemap-status')), /unavailable/i);
  assert.match(content(view.elements.get('topCountries')), /Sweden.*4 events/);
  assert.equal(view.elements.get('map-legend').children.length, 6);
});

test('malformed counts fail visibly rather than fabricating or rounding a country total', async () => {
  for (const count of [-1, 1.5, '4', null]) {
    const view = dashboard({ '/map/': { markers: [country('SE', count)], total_attacks: 4 } });
    await settle();
    assert.match(content(view.elements.get('map-status')), /Unable/);
    assert.equal(polygon(view, 'SE').style.fillColor, '#334155');
  }
});

test('highlighted polygons and country buttons expose name code count and window for keyboard and touch', async () => {
  const view = dashboard({ '/map/': geographic([country('SE', 48, 'Sweden')]) });
  await settle();
  const layer = polygon(view, 'SE'), path = layer.getElement();
  assert.equal(path.getAttribute('tabindex'), '0');
  assert.match(path.getAttribute('aria-label'), /Sweden.*SE.*48 events.*Last 24 hours/);
  path.focus(); assert.equal(layer.style.color, '#f1f5f9'); assert.equal(layer.tooltipOpen, true);
  path.trigger('blur');
  const button = view.elements.get('topCountries').children[0].children[0];
  assert.equal(button.type, 'button'); button.focus();
  assert.equal(layer.style.color, '#f1f5f9');
  button.trigger('click'); assert.equal(layer.popupOpen, true);
});

test('ordinary same-window refresh preserves focused country controls', async () => {
  const view = dashboard({ '/map/': geographic([country('SE', 4, 'Sweden')]) }); await settle();
  view.elements.get('topCountries').children[0].children[0].focus();
  const control = view.elements.get('map-range'); control.value = '24'; control.trigger('change'); await settle();
  assert.equal(view.document.activeElement.dataset.countryCode, 'SE');
  assert.ok(view.elements.get('topCountries').children.some(row => row.children.includes(view.document.activeElement)));
});

test('every authorized server context stays encoded when windows change and pending filters are unapplied', async () => {
  for (const server of ['tenant-a edge & api', 'tenant-b web']) {
    const view = dashboard({}, { server }); await settle();
    view.elements.get('dashboard-server').value = 'unapplied foreign host';
    const control = view.elements.get('map-range'); control.value = '72'; control.trigger('change'); await settle();
    for (const url of view.requests.filter(url => !url.includes('/static/'))) {
      const query = new URL(url).searchParams;
      assert.equal(query.get('server'), server); assert.equal(query.get('org'), 'authorized-synthetic-org');
    }
  }
});

test('complete country counts remain accessible beyond the ten-country ranking', async () => {
  const geometry = JSON.parse(read('static/vendor/natural-earth/5.1.2/ne_110m_admin_0_countries.geojson'));
  const codes = geometry.features.map(item => item.properties.ISO_A2_EH).filter(code => /^[A-Z]{2}$/.test(code));
  const view = dashboard({ '/static/world.geojson': geometry, '/map/': geographic(codes.map((code, index) => country(code, index + 1))) });
  await settle();
  assert.equal(view.groups.length, 1); assert.equal(view.layers.length, geometry.features.length);
  assert.equal(view.elements.get('topCountries').children.length, 10);
  assert.equal(view.elements.get('allCountryCounts').children.length, codes.length);
});

test('zero and one source/action categories stay compact while multiple categories retain exact interactive data', async () => {
  const zero = dashboard(); await settle();
  assert.equal(zero.elements.get('source-plot').hidden, true);
  assert.match(content(zero.elements.get('source-empty')), /No event sources/);
  const single = dashboard({}, { chartLibrary: false, sourceData: [{ source_type: 'auth', count: 8 }] }); await settle();
  assert.equal(single.charts.length, 0); assert.equal(single.elements.get('source-plot').hidden, true);
  assert.match(content(single.elements.get('source-single')), /auth.*8|8.*auth/);
  const multiple = dashboard({}, { sourceData: [{ source_type: 'auth', count: 8 }, { source_type: 'nginx', count: 2 }] }); await settle();
  assert.equal(multiple.charts[0].type, 'doughnut');
  assert.deepEqual(Array.from(multiple.charts[0].data.datasets[0].data), [8, 2]);
  assert.deepEqual(Array.from(multiple.charts[0].data.labels), ['auth', 'nginx']);
});

test('missing Chart.js preserves server-rendered source and action count alternatives', async () => {
  const view = dashboard({}, { chartLibrary: false,
    sourceData: [{ source_type: 'auth', count: 8 }, { source_type: 'nginx', count: 2 }],
    actionData: [{ action: 'login_success', count: 3 }, { action: 'deny', count: 2 }],
  });
  await settle();
  assert.match(content(view.elements.get('source-summary')), /auth.*8.*nginx.*2/);
  assert.match(content(view.elements.get('action-summary')), /Successful login.*3.*deny.*2/);
  for (const panel of ['source', 'action']) {
    assert.equal(view.elements.get(panel + '-plot').hidden, true);
    assert.match(content(view.elements.get(panel + '-empty')), /Chart unavailable/);
  }
});

test('keyboard focus changes polygon outlines without moving the focused SVG path', async () => {
  const view = dashboard({ '/map/': geographic([country('SE', 4)]) }); await settle();
  const layer = polygon(view, 'SE'), element = layer.getElement();
  element.focus();
  assert.equal(layer.frontMoves || 0, 0);
  assert.equal(view.document.activeElement, element);
  assert.equal(layer.style.color, '#f1f5f9');
});

test('refreshing an open country popup cannot override the user pan position', async () => {
  const view = dashboard({ '/map/': geographic([country('SE', 4)]) }); await settle();
  const layer = polygon(view, 'SE');
  layer.openPopup(); view.maps[0].panTo([40, 10]);
  const before = view.maps[0].automaticPans;
  const control = view.elements.get('map-range'); control.value = '24'; control.trigger('change'); await settle();
  assert.equal(view.maps[0].automaticPans, before);
  assert.equal(layer.popupOptions.autoPan, false);
});

test('non-atomic geographic totals keep exact country data and disclose the separate reported total', async () => {
  for (const [count, reported] of [[4, 7], [10, 3], [0, 5]]) {
    const data = { ...geographic(count ? [country('SE', count)] : []), total_attacks: reported };
    const original = JSON.stringify(data);
    const view = dashboard({ '/map/': data }); await settle();
    assert.doesNotMatch(content(view.elements.get('map-status')), /Unable/);
    assert.equal(polygon(view, 'SE').style.fillColor, count === 10 ? '#1DBEAA' : count ? '#3989EA' : '#334155');
    assert.match(content(view.elements.get('map-summary')), new RegExp(String(reported)));
    assert.match(content(view.elements.get('map-summary')), /differ|snapshot|reported/i);
    if (count) assert.match(content(view.elements.get('topCountries')), new RegExp(count + ' events'));
    else {
      assert.doesNotMatch(content(view.elements.get('map-empty')), /No geolocated|0 events/);
      assert.match(content(view.elements.get('map-empty')), /not yet|pending/i);
    }
    assert.equal(JSON.stringify(data), original);
  }
});
