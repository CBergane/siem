'use strict';

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const root = path.resolve(__dirname, '..');
const read = name => fs.readFileSync(path.join(root, name), 'utf8');

const feature = (code, name = code, iso = code) => ({ type: 'Feature',
  properties: { ISO_A2: iso, ISO_A2_EH: code, NAME_EN: name, ADMIN: name },
  geometry: { type: 'Polygon', coordinates: [[[0, 0], [1, 0], [1, 1], [0, 0]]] },
});
const defaultGeometry = { type: 'FeatureCollection', features: [
  feature('SE', 'Sweden'), feature('NO', 'Norway', '-99'), feature('FR', 'France', '-99'),
  feature('TW', 'Taiwan', 'CN-TW'), feature('US', 'United States'), feature('DE', 'Germany'),
  feature('GB', 'United Kingdom'), feature('XK', 'Kosovo', '-99'),
] };

// Execute only authored code; browser, Chart.js and Leaflet are test doubles.
function dashboard(responses = {}, { chartLibrary = true, sourceData = [], actionData = [],
  server = 'synthetic edge & api', org = 'authorized-synthetic-org' } = {}) {
  const elements = new Map();
  let document;
  function element(id) {
    if (!elements.has(id)) elements.set(id, {
      id, hidden: false, _text: '', dataset: {}, children: [], style: {}, attributes: {}, listeners: {},
      get textContent() { return this._text; },
      set textContent(value) { this._text = String(value); this._html = ''; this.children = []; },
      get innerHTML() { return this._html || ''; },
      set innerHTML(value) { this._html = String(value); this._text = ''; this.children = []; },
      setAttribute(key, value) { this.attributes[key] = String(value); this[key] = String(value); },
      getAttribute(key) { return this.attributes[key]; },
      matches(selector) { return selector === '.flag-slot' && (this.className || '').split(/\s+/).includes('flag-slot'); },
      querySelectorAll(selector) {
        const found = [];
        for (const child of this.children) {
          if (child.matches(selector)) found.push(child);
          found.push(...child.querySelectorAll(selector));
        }
        return found;
      },
      append(...nodes) { nodes.forEach(node => { node.parentNode = this; }); this.children.push(...nodes); },
      replaceChildren(...nodes) { this._text = ''; this._html = ''; this.children = []; this.append(...nodes); },
      addEventListener(type, callback) { this.listeners[type] = callback; },
      trigger(type, extra = {}) { this.listeners[type]?.({ target: this, preventDefault() {}, ...extra }); },
      focus() { document.activeElement = this; this.trigger('focus'); },
      getContext() { return this; },
    });
    return elements.get(id);
  }
  element('dashboard').dataset = { org, server, mapUrl: '/map/', timelineUrl: '/timeline/',
    ispUrl: '/isp/', basemapUrl: '/static/world.geojson' };
  element('worldMap'); element('dashboard-server');
  element('source-data').textContent = JSON.stringify(sourceData);
  element('action-data').textContent = JSON.stringify(actionData);
  for (const id of ['source-plot', 'action-plot']) element(id).parentNode = element(id + '-parent');
  for (const [panel, data, field] of [['source', sourceData, 'source_type'], ['action', actionData, 'action']]) {
    for (const [index, item] of data.entries()) {
      const row = element('rendered-' + panel + '-' + index);
      const label = element(row.id + '-label'), count = element(row.id + '-count');
      label.textContent = item[field] === 'login_success' ? 'Successful login' : item[field];
      count.textContent = String(item.count);
      row.append(label, count); element(panel + '-summary').append(row);
    }
  }
  const requests = [], charts = [], circles = [], layers = [], groups = [], intervals = [], maps = [];
  const leafletMap = { automaticPans: 0, attributionControl: { addAttribution() {} }, invalidateSize() {},
    fitBounds() {}, panTo() {} };
  function pathLayer(item, style) {
    const svg = element('polygon-' + layers.length);
    const layer = { feature: item, style: { ...style }, events: {},
      on(type, callback) { if (typeof type === 'object') Object.assign(this.events, type); else this.events[type] = callback; return this; },
      trigger(type, extra = {}) { this.events[type]?.({ target: this, ...extra }); },
      setStyle(value) { Object.assign(this.style, value); return this; },
      getElement() { return svg; },
      getBounds() { return { getCenter() { return { lat: 0, lng: 0 }; } }; },
      bringToFront() { this.front = true; this.frontMoves = (this.frontMoves || 0) + 1; return this; },
      bindTooltip(value) { this.tooltip = value; return this; },
      bindPopup(value, options) { this.popup = value; this.popupOptions = { autoPan: true, ...options }; return this; },
      setTooltipContent(value) { this.tooltip = value; return this; },
      setPopupContent(value) { this.popup = value; if (this.popupOpen && this.popupOptions.autoPan) leafletMap.automaticPans++; return this; },
      openTooltip() { this.tooltipOpen = true; return this; }, closeTooltip() { this.tooltipOpen = false; return this; },
      openPopup() { this.popupOpen = true; if (this.popupOptions.autoPan) leafletMap.automaticPans++; return this; }, closePopup() { this.popupOpen = false; return this; },
    };
    layers.push(layer);
    return layer;
  }
  function group(members = []) {
    const result = { members, clears: 0, adds: 0,
      addTo() { this.adds++; members.forEach(layer => layer.trigger('add')); return this; },
      eachLayer(callback) { members.forEach(callback); return this; },
      getLayers() { return members; }, clearLayers() { this.clears++; return this; },
      setStyle(value) { members.forEach(layer => layer.setStyle(typeof value === 'function' ? value(layer.feature) : value)); return this; },
    };
    groups.push(result);
    return result;
  }
  function Chart(canvas, config) { charts.push(config); this.destroy = () => {}; }
  Chart.defaults = {};
  document = { activeElement: null, getElementById: element,
    createElement: () => element('node-' + elements.size),
    querySelectorAll: selector => selector === '[data-range-panel]' ? ['timeline', 'map', 'isp'].map(panel => {
      const control = element(panel + '-range'); control.dataset.rangePanel = panel; return control;
    }) : [], addEventListener() {},
  };
  const context = { document,
    window: { Chart: chartLibrary ? Chart : undefined, L: {
      map() { maps.push(leafletMap); return leafletMap; },
      geoJSON(data, options = {}) {
        return group(data.features.map(item => {
          const layer = pathLayer(item, typeof options.style === 'function' ? options.style(item) : options.style);
          options.onEachFeature?.(item, layer);
          return layer;
        }));
      },
      layerGroup: () => group(),
      circleMarker(coords, style) {
        circles.push({ coords, style });
        return { bindPopup() {}, bindTooltip() {}, addTo() {} };
      },
    }, location: { origin: 'http://preview.invalid' }, matchMedia: () => ({ matches: true }) },
    fetch: async url => {
      requests.push(String(url));
      const route = new URL(url, 'http://preview.invalid').pathname;
      let value = responses[route] ?? ({
        '/map/': { markers: [], top_countries: [], total_attacks: 0, total_countries: 0 },
        '/timeline/': { labels: ['12:00', '12:15'], total: [0, 0], by_severity: {} },
        '/isp/': { top_isps: [], total_with_isp: 0 }, '/static/world.geojson': defaultGeometry,
      })[route];
      if (typeof value === 'function') value = await value(url);
      return { ok: value !== 'error', json: async () => value };
    },
    URL, URLSearchParams, AbortController, Map, Set,
    console: { warn() {}, error() {} },
    setInterval(fn, ms) { intervals.push({ fn, ms }); }, setTimeout(fn) { fn(); },
  };
  vm.runInNewContext(read('static/js/flags.js'), context);
  vm.runInNewContext(read('static/js/dashboard.js'), context);
  return { elements, requests, charts, circles, layers, groups, maps, intervals, document };
}

const settle = () => new Promise(resolve => setImmediate(resolve));
const content = item => item ? [item.textContent, ...(item.children || []).map(content)].join(' ') : '';
const country = (code, count, name = code) => ({ country_code: code, country_name: name, count, lat: 0, lon: 0, color: '#ef4444' });
const geographic = markers => ({ markers, top_countries: markers.slice(0, 10),
  total_attacks: markers.reduce((sum, row) => sum + row.count, 0), total_countries: markers.length });
module.exports = { dashboard, settle, content, feature, country, geographic, read };
