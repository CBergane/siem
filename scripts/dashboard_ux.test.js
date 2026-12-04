'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { dashboard, settle, content, geographic, country, read } = require('./dashboard_test_helpers');

test('empty results collapse charts while keeping geographic context visible', async () => {
  const view = dashboard();
  await settle();
  assert.equal(view.charts.length, 0);
  assert.equal(view.elements.get('timeline-plot').hidden, true);
  assert.match(view.elements.get('timeline-empty').textContent, /No events/);
  assert.equal(view.elements.get('isp-plot').hidden, true);
  assert.match(view.elements.get('isp-empty').textContent, /No provider data/);
  assert.equal(view.elements.get('worldMap').hidden, false);
  assert.match(view.elements.get('map-empty').textContent, /No geolocated events/);
});

test('all dynamic requests carry the encoded validated server and explicit window', async () => {
  const view = dashboard();
  await settle();
  for (const url of view.requests.filter(url => !url.includes('/static/'))) {
    const parsed = new URL(url);
    assert.equal(parsed.origin, 'http://preview.invalid');
    assert.equal(parsed.searchParams.get('server'), 'synthetic edge & api');
    assert.equal(parsed.searchParams.get('hours'), '24');
    assert.equal(parsed.searchParams.get('org'), 'authorized-synthetic-org');
  }
  assert.equal(view.requests.length, 4);
});

test('timeline preserves counts and zeros but only draws points on nonzero buckets', async () => {
  const view = dashboard({ '/timeline/': {
    labels: ['12:00', '12:15', '12:30'], total: [0, 2, 0], by_severity: {
      critical: [0, 2, 0], high: [0, 0, 0], medium: [0, 0, 0], low: [0, 0, 0],
    },
  } });
  await settle();
  const chart = view.charts[0];
  assert.equal(chart.type, 'line');
  assert.deepEqual(Array.from(chart.data.datasets[0].data), [0, 2, 0]);
  assert.deepEqual([0, 2, 0].map(y => chart.options.elements.point.radius({ raw: y })), [0, 3, 0]);
  assert.equal(chart.options.elements.line.tension, 0);
  assert.equal(chart.options.animation, false);
  assert.equal(chart.options.scales.y.ticks.precision, 0);
  assert.match(view.elements.get('timeline-summary').textContent, /2/);
  assert.equal(view.elements.get('timeline-values').children.length, 1);
  assert.match(view.elements.get('timeline-values').children[0].textContent, /12:15: Critical 2/);
});

test('late responses from aborted refreshes cannot overwrite a newer window', async () => {
  let completeOld;
  let count = 0;
  const populated = { labels: ['12:00'], total: [2], by_severity: { high: [2] } };
  const view = dashboard({ '/timeline/': () => ++count === 1
    ? new Promise(resolve => { completeOld = resolve; }) : populated });
  await settle();
  // Run the actual registered range-change handler.
  const control = view.elements.get('timeline-range');
  control.value = '72';
  control.listeners.change();
  await settle();
  completeOld({ labels: ['old'], total: [99], by_severity: { critical: [99] } });
  await settle();
  assert.equal(view.charts.length, 1);
  assert.match(view.elements.get('timeline-status').textContent, /72h/);
  assert.match(view.elements.get('timeline-summary').textContent, /2 events/);
  assert.doesNotMatch(view.elements.get('timeline-summary').textContent, /99/);
});

test('nonempty data without Chart.js shows an unavailable state', async () => {
  const view = dashboard({ '/timeline/': { labels: ['12:00'], total: [1], by_severity: { low: [1] } } }, { chartLibrary: false });
  await settle();
  assert.match(view.elements.get('timeline-status').textContent, /Unable to load/);
  assert.equal(view.elements.get('timeline-plot').hidden, true);
});

test('a single successful-login category uses a compact exact-count summary', async () => {
  const view = dashboard({}, { actionData: [{ action: 'login_success', count: 3 }] });
  await settle();
  assert.equal(view.charts.length, 0);
  assert.equal(view.elements.get('action-plot').hidden, true);
  assert.match(content(view.elements.get('action-single')), /Successful login/);
  assert.match(content(view.elements.get('action-single')), /3/);
});

test('map uses country polygons and volume colors rather than legacy severity colors', async () => {
  const view = dashboard({ '/map/': geographic([country('SE', 4, '<img src=x>')]) });
  await settle();
  assert.equal(view.circles.length, 0);
  const polygon = view.layers.find(layer => layer.feature.properties.ISO_A2_EH === 'SE');
  assert.equal(polygon.style.fillColor, '#3989EA');
  assert.equal(view.elements.get('map-empty').hidden, true);
  assert.match(content(view.elements.get('map-summary')), /4 events/);
  assert.doesNotMatch(read('static/js/dashboard.js'), /innerHTML|marker\.color/);
});

test('request failure is distinct from a zero result', async () => {
  const view = dashboard({ '/timeline/': 'error', '/map/': 'error', '/isp/': 'error' });
  await settle();
  for (const panel of ['timeline', 'map', 'isp']) {
    assert.match(view.elements.get(panel + '-status').textContent, /Unable to load/);
    assert.match(view.elements.get(panel + '-empty').textContent, /unavailable/i);
  }
  assert.equal(view.charts.length, 0);
});

test('a failed refresh hides a previously populated chart and clears its counts', async () => {
  let requests = 0;
  const view = dashboard({ '/timeline/': () => ++requests === 1
    ? { labels: ['12:00'], total: [2], by_severity: { high: [2] } } : 'error' });
  await settle();
  assert.equal(view.elements.get('timeline-plot').hidden, false);
  const control = view.elements.get('timeline-range');
  control.value = '6';
  control.listeners.change();
  await settle();
  assert.equal(view.elements.get('timeline-plot').hidden, true);
  assert.equal(view.elements.get('timeline-summary').textContent, '');
  assert.deepEqual(view.elements.get('timeline-values').children, []);
  assert.match(view.elements.get('timeline-status').textContent, /Unable to load/);
});

test('dashboard styles are scoped, responsive and honor reduced motion', () => {
  const css = read('static/css/dashboard.css') + read('static/css/siem-ui.css');
  assert.match(css, /\.frc-dashboard/);
  assert.match(css, /prefers-reduced-motion/);
  assert.match(css, /focus-visible/);
  assert.match(css, /grid-template-columns/);
  assert.doesNotMatch(css, /@import|https?:\/\//);
  const template = read('templates/dashboard/overview.html');
  for (const id of ['timelineChart', 'sourceChart', 'actionChart', 'ispChartCanvas']) {
    assert.match(template, new RegExp(`id="${id}"[^>]*role="img"`));
  }
});


test('informational and unknown events have explicit series and complete totals', async () => {
  const view = dashboard({ '/timeline/': {
    labels: ['12:00'], total: [3], by_severity: { info: [1], other: [2] },
  } });
  await settle();
  const series = view.charts[0].data.datasets;
  assert.deepEqual(Array.from(series.find(row => row.label === 'Info').data), [1]);
  assert.deepEqual(Array.from(series.find(row => row.label === 'Other').data), [2]);
  assert.match(view.elements.get('timeline-summary').textContent, /3 events/);
  assert.match(view.elements.get('timeline-values').children[0].textContent, /Info 1.*Other 2/);
});


test('multiple recorded actions keep exact categories counts and neutral login styling', async () => {
  const view = dashboard({}, { actionData: [{ action: 'login_success', count: 3 }, { action: 'deny', count: 2 }] });
  await settle();
  assert.deepEqual(Array.from(view.charts[0].data.labels), ['Successful login', 'deny']);
  assert.deepEqual(Array.from(view.charts[0].data.datasets[0].data), [3, 2]);
  assert.equal(view.charts[0].data.datasets[0].backgroundColor, '#60a5fa');
});

// Read the flat declaration blocks used by these two components, not computed browser styles.
function cssRule(css, selector) {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const match = css.match(new RegExp(escaped + '(?=\\s*[,\\{])[^{}]*\\{([^{}]*)\\}'));
  assert.ok(match, 'Missing CSS rule: ' + selector);
  return Object.fromEntries(match[1].split(';').filter(value => value.trim()).map(value => {
    const colon = value.indexOf(':');
    return [value.slice(0, colon).trim(), value.slice(colon + 1).trim()];
  }));
}

test('KPI strip overrides shared card surfaces and retains a text-only elevated accent', () => {
  const css = read('static/css/dashboard.css');
  const metric = cssRule(css, '.frc-dashboard.frc-siem .dashboard-kpi');
  for (const [property, value] of Object.entries({ background: 'none', border: '0', 'border-radius': '0', 'box-shadow': 'none', 'min-width': '0' })) {
    assert.equal(metric[property], value, property);
  }
  assert.equal(cssRule(css, '.frc-dashboard .dashboard-kpis').gap, '0');
  const elevated = cssRule(css, '.frc-dashboard .dashboard-kpi[data-priority="elevated"] > strong');
  assert.equal(elevated.color, '#fcd34d');
  assert.doesNotMatch(css, /\[data-priority="elevated"\][^{]*\{[^}]*(?:background|border-color):/);
});

test('KPI dividers follow four desktop columns and two mobile/tablet columns without a narrow single-column override', () => {
  const css = read('static/css/dashboard.css');
  assert.equal(cssRule(css, '.frc-dashboard .dashboard-kpis')['grid-template-columns'], 'repeat(4, minmax(0, 1fr))');
  assert.equal(cssRule(css, '.frc-dashboard.frc-siem .dashboard-kpi + .dashboard-kpi')['border-inline-start'], '1px solid var(--siem-border)');
  const mobile = css.match(/@media \(max-width: 64rem\) \{([^]*?)\n\}/)?.[1];
  assert.ok(mobile);
  assert.equal(cssRule(mobile, '.frc-dashboard .dashboard-kpis')['grid-template-columns'], 'repeat(2, minmax(0, 1fr))');
  assert.equal(cssRule(mobile, '.frc-dashboard.frc-siem .dashboard-kpi:nth-child(odd)')['border-inline-start'], '0');
  assert.equal(cssRule(mobile, '.frc-dashboard.frc-siem .dashboard-kpi:nth-child(n+3)')['border-block-start'], '1px solid var(--siem-border)');
  assert.doesNotMatch(css, /\.dashboard-kpis\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*1fr\)/);
  assert.equal(cssRule(css, '.frc-dashboard.frc-siem .dashboard-kpi')['overflow-wrap'], 'anywhere');
});

test('review priorities are one-column rows with separators, 44px targets and text severity indicators', () => {
  const css = read('static/css/dashboard.css');
  const grid = cssRule(css, '.frc-dashboard .dashboard-priority-grid');
  assert.equal(grid['grid-template-columns'], 'minmax(0, 1fr)');
  assert.equal(grid.gap, '0');
  const row = cssRule(css, '.frc-dashboard .dashboard-priority');
  for (const [property, value] of Object.entries({ background: 'none', border: '0', 'border-radius': '0', 'box-shadow': 'none', 'min-height': '2.75rem', padding: '.625rem 0' })) {
    assert.equal(row[property], value, property);
  }
  assert.equal(cssRule(css, '.frc-dashboard .dashboard-priority + .dashboard-priority')['border-block-start'], '1px solid var(--siem-border)');
  assert.equal(cssRule(css, '.frc-dashboard .dashboard-priority strong').color, '#fde68a');
  assert.equal(cssRule(css, '.frc-dashboard .dashboard-priority[data-severity="critical"] strong').color, '#fecaca');
  assert.equal(row['overflow-wrap'], 'anywhere');
});

test('review rows retain visible hover, keyboard focus and the existing shared focus outline', () => {
  const feedback = cssRule(read('static/css/dashboard.css'), '.frc-dashboard .dashboard-priority:where(:hover, :focus-visible) > :last-child');
  assert.equal(feedback['text-decoration'], 'underline');
  const focus = cssRule(read('static/css/siem-ui.css'), '.frc-siem :where(a, button, input, select, summary, [tabindex]):focus-visible');
  assert.equal(focus.outline, '2px solid #93c5fd');
  assert.equal(focus['outline-offset'], '3px');
});

function contrast(first, second) {
  const luminance = hex => {
    const channels = hex.slice(1).match(/../g).map(value => parseInt(value, 16) / 255)
      .map(value => value <= .04045 ? value / 12.92 : ((value + .055) / 1.055) ** 2.4);
    return channels[0] * .2126 + channels[1] * .7152 + channels[2] * .0722;
  };
  const values = [luminance(first), luminance(second)].sort((a, b) => b - a);
  return (values[0] + .05) / (values[1] + .05);
}

test('open KPI and priority text keep 4.5:1 contrast and the focus outline keeps 3:1', () => {
  const css = read('static/css/dashboard.css'), shared = read('static/css/siem-ui.css');
  const shell = cssRule(shared, '.frc-siem');
  const text = [shell.color,
    cssRule(css, '.frc-dashboard .dashboard-kpi-label').color,
    cssRule(shared, '.frc-siem :is(.siem-caption, .dashboard-caption)').color,
    cssRule(css, '.frc-dashboard .dashboard-kpi[data-priority="elevated"] > strong').color,
    cssRule(css, '.frc-dashboard .dashboard-priority').color,
    cssRule(css, '.frc-dashboard .dashboard-priority strong').color,
    cssRule(css, '.frc-dashboard .dashboard-priority[data-severity="critical"] strong').color];
  for (const background of [shell.background, shell['--siem-surface']]) {
    for (const color of text) assert.ok(contrast(color, background) >= 4.5, color + ' on ' + background);
    assert.ok(contrast('#93c5fd', background) >= 3);
  }
});
