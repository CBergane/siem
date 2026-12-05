/* UI-3A.1 presentation only: API event classifications and counts are unchanged. */
(() => {
    'use strict';
    const root = document.getElementById('dashboard');
    if (!root) return;
    const el = id => document.getElementById(id);
    const Chart = window.Chart;
    const L = window.L;
    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const hours = { timeline: 24, map: 24, isp: 24 };
    const controllers = {};
    const charts = {};
    let map;

    function node(tag, text, className) {
        const item = document.createElement(tag);
        item.textContent = text;
        if (className) item.className = className;
        return item;
    }

    function empty(panel, message) {
        if (charts[panel]) {
            charts[panel].destroy();
            charts[panel] = null;
        }
        if (el(panel + '-plot')) el(panel + '-plot').hidden = true;
        el(panel + '-empty').hidden = false;
        el(panel + '-empty').textContent = message;
        if (panel !== 'source' && panel !== 'action') el(panel + '-summary').textContent = '';
        if (panel === 'timeline') el('timeline-values').replaceChildren();
    }

    function plot(panel) {
        if (charts[panel]) charts[panel].destroy();
        el(panel + '-plot').hidden = false;
        el(panel + '-empty').hidden = true;
    }

    function options() {
        return {
            responsive: true, maintainAspectRatio: false,
            animation: reducedMotion ? false : { duration: 150 },
            plugins: { legend: { display: false } },
            scales: {
                x: { grid: { display: false }, ticks: { maxRotation: 0, autoSkip: true, maxTicksLimit: 8 } },
                y: { beginAtZero: true, ticks: { precision: 0 }, grid: { color: '#28364a' } },
            },
        };
    }

    function renderTimeline(data) {
        const total = data.total.reduce((sum, value) => sum + value, 0);
        if (!total) {
            empty('timeline', `No events in the last ${hours.timeline}h.`);
            return;
        }
        if (!Chart) throw new Error('Chart library unavailable');
        plot('timeline');
        const severities = [['critical', '#f87171'], ['high', '#fbbf24'], ['medium', '#fde68a'], ['low', '#60a5fa'], ['info', '#94a3b8'], ['other', '#cbd5e1']];
        const datasets = severities.map(([severity, color]) => ({
            label: severity[0].toUpperCase() + severity.slice(1),
            data: data.by_severity[severity] || [], borderColor: color,
            backgroundColor: color, borderWidth: 2, fill: false,
        }));
        const config = options();
        config.interaction = { mode: 'index', intersect: false };
        config.elements = {
            // Preserve zero buckets; remove only their visual markers.
            point: { radius: context => context.raw > 0 ? 3 : 0, hoverRadius: 4, hitRadius: 8 },
            line: { tension: 0 },
        };
        config.plugins.legend = { position: 'bottom', labels: { usePointStyle: true, padding: 16 } };
        config.plugins.tooltip = { filter: item => item.raw > 0 };
        charts.timeline = new Chart(el('timelineChart'), {
            type: 'line', data: { labels: data.labels, datasets }, options: config,
        });
        el('timeline-summary').textContent = `${total} events in the last ${hours.timeline}h. ` +
            datasets.map(series => `${series.label}: ${series.data.reduce((sum, value) => sum + value, 0)}`).join(' · ');
        el('timeline-values').replaceChildren();
        data.labels.forEach((label, index) => {
            if (data.total[index] > 0) el('timeline-values').append(node('li', `${label}: ` +
                datasets.map(series => `${series.label} ${series.data[index] || 0}`).join(' · ')));
        });
    }

    function renderISP(data) {
        if (!data.top_isps.length) {
            empty('isp', `No provider data for events in the last ${hours.isp}h. ISP metadata may be unavailable.`);
            return;
        }
        if (!Chart) throw new Error('Chart library unavailable');
        plot('isp');
        const labels = data.top_isps.map(item => item.asn ? `${item.isp} (${item.asn})` : item.isp);
        const config = options();
        config.indexAxis = 'y';
        config.scales.x = { beginAtZero: true, ticks: { precision: 0 }, grid: { color: '#28364a' } };
        config.scales.y = { grid: { display: false }, ticks: {
            autoSkip: false,
            callback(value) { const label = this.getLabelForValue(value); return label.length > 28 ? label.slice(0, 25) + '…' : label; },
        } };
        charts.isp = new Chart(el('ispChartCanvas'), {
            type: 'bar', data: { labels, datasets: [{ label: 'Events',
                data: data.top_isps.map(item => item.count), backgroundColor: '#a78bfa', borderRadius: 3 }] }, options: config,
        });
        el('isp-summary').textContent = `${data.total_with_isp} events with provider metadata. ` +
            labels.map((label, index) => `${label}: ${data.top_isps[index].count}`).join(' · ');
    }

    const volumeBands = [
        { min: 0, label: '0', color: '#334155' },
        { min: 1, label: '1–9', color: '#3989EA' },
        { min: 10, label: '10–49', color: '#1DBEAA' },
        { min: 50, label: '50–199', color: '#E9C44C' },
        { min: 200, label: '200–999', color: '#F18B38' },
        { min: 1000, label: '1,000+', color: '#E34A5B' },
    ];
    const countryLayers = new Map();
    const countryNames = new Map();
    let geometryLayer, geometryState = 'loading', activeCountry = null;
    let geography = { phase: 'loading', window: 24, data: null };

    function windowLabel(value) {
        return value === 72 ? 'Last 3 days' : value === 168 ? 'Last 7 days' : `Last ${value} hours`;
    }

    function countryCode(value) {
        const code = typeof value === 'string' ? value.trim() : '';
        return /^[A-Za-z]{2}$/.test(code) ? code.toUpperCase() : null;
    }

    function featureCode(feature) {
        return countryCode(feature.properties.ISO_A2_EH) || countryCode(feature.properties.ISO_A2);
    }

    function countryName(entry) {
        return countryNames.get(entry.code) || entry.name;
    }

    function countryFlag(code) {
        const flag = node('span', '', 'flag-slot');
        flag.setAttribute('data-cc', code || '');
        if (window.renderFlags) window.renderFlags(flag);
        return flag;
    }

    function volumeColor(count) {
        for (let index = volumeBands.length - 1; index >= 0; index--) {
            if (count >= volumeBands[index].min) return volumeBands[index].color;
        }
    }

    function polygonStyle(feature) {
        const code = featureCode(feature);
        const count = geography.data?.entries.get(code)?.count || 0;
        const highlighted = count > 0 && activeCountry === code;
        return { fillColor: volumeColor(count), fillOpacity: 1, opacity: 1,
            color: highlighted ? '#f1f5f9' : count ? '#0b1220' : '#94a3b8', weight: highlighted ? 2.5 : .8 };
    }

    function countryInfo(code) {
        const entry = geography.data?.entries.get(code);
        const info = node('div', '', 'dashboard-country-info');
        const heading = node('strong', '');
        heading.append(countryFlag(code), node('span', ` ${countryNames.get(code) || entry?.name || code} (${code})`));
        info.append(heading);
        info.append(node('span', geography.phase === 'ready' ? `${entry?.count || 0} events` :
            geography.phase === 'error' ? 'Geographic data unavailable' : 'Loading geographic data…'));
        info.append(node('span', windowLabel(geography.window)));
        return info;
    }

    function stylePolygons() {
        if (!geometryLayer) return;
        geometryLayer.eachLayer(layer => layer.setStyle(polygonStyle(layer.feature)));
    }

    function focusCountry(code, popup = false) {
        if (!geography.data?.entries.get(code)?.count || !countryLayers.has(code)) return;
        activeCountry = code;
        stylePolygons();
        for (const layer of countryLayers.get(code)) {
            if (popup) layer.openPopup(); else layer.openTooltip();
        }
    }

    function leaveCountry(code) {
        if (document.activeElement?.dataset.countryCode === code) return;
        activeCountry = null;
        stylePolygons();
        for (const layer of countryLayers.get(code) || []) layer.closeTooltip();
    }

    function updatePolygons() {
        stylePolygons();
        for (const [code, layers] of countryLayers) {
            const entry = geography.data?.entries.get(code);
            for (const layer of layers) {
                layer.setTooltipContent(() => countryInfo(code));
                layer.setPopupContent(() => countryInfo(code));
                const path = layer.getElement();
                if (!path) continue;
                path.setAttribute('tabindex', geography.phase === 'ready' && entry?.count ? '0' : '-1');
                path.setAttribute('role', 'button');
                path.setAttribute('aria-label', `${countryNames.get(code)} (${code}), ` +
                    (geography.phase === 'ready' ? `${entry?.count || 0} events. ` : 'Geographic data unavailable. ') +
                    windowLabel(geography.window));
            }
        }
    }

    function countryRow(entry, listId, buttons) {
        const row = node('li', '');
        const mapped = countryLayers.has(entry.code);
        const control = node(mapped ? 'button' : 'div', '', 'dashboard-country-row');
        const label = node('span', '');
        label.append(countryFlag(entry.code), node('span', ` ${countryName(entry)}${entry.code ? ` (${entry.code})` : ''}`));
        if (!mapped) label.append(node('span', 'Polygon unavailable', 'dashboard-caption'));
        control.append(label, node('span', `${entry.count} events`, 'dashboard-badge'));
        if (mapped) {
            control.type = 'button';
            control.dataset.countryCode = entry.code;
            control.dataset.countryList = listId;
            control.setAttribute('aria-label', `${countryName(entry)} (${entry.code}), ${entry.count} events. ${windowLabel(geography.window)}. Highlight country.`);
            control.addEventListener('mouseenter', () => focusCountry(entry.code));
            control.addEventListener('mouseleave', () => leaveCountry(entry.code));
            control.addEventListener('focus', () => focusCountry(entry.code));
            control.addEventListener('blur', () => leaveCountry(entry.code));
            control.addEventListener('click', () => focusCountry(entry.code, true));
            buttons.push(control);
        }
        row.append(control);
        return row;
    }

    function renderCountryLists() {
        const focusedCode = document.activeElement?.dataset.countryCode;
        const focusedList = document.activeElement?.dataset.countryList;
        const top = el('topCountries'), all = el('allCountryCounts'), buttons = [];
        top.replaceChildren(); all.replaceChildren();
        const entries = geography.data ? [...geography.data.entries.values()].sort((a, b) =>
            b.count - a.count || countryName(a).localeCompare(countryName(b))) : [];
        el('all-countries').hidden = entries.length <= 10;
        el('all-country-count').textContent = String(entries.length);
        if (!entries.length) {
            top.append(node('li', geography.phase === 'error' ? 'Country data unavailable.' :
                geography.phase === 'loading' ? 'Loading country data…' : geography.data?.reportedTotal ?
                    'Country details are not yet available. Refresh for updated counts.' : 'No country counts for this map window.', 'dashboard-empty'));
        }
        for (const entry of entries.slice(0, 10)) top.append(countryRow(entry, 'topCountries', buttons));
        if (entries.length > 10) {
            for (const entry of entries) all.append(countryRow(entry, 'allCountryCounts', buttons));
        }
        if (focusedCode && focusedList) {
            const replacement = buttons.find(button => button.dataset.countryCode === focusedCode && button.dataset.countryList === focusedList);
            if (replacement) replacement.focus({ preventScroll: true });
            else el('map-status').focus({ preventScroll: true });
        }
    }

    function presentGeography() {
        updatePolygons(); renderCountryLists();
        el('map-legend-window').textContent = windowLabel(geography.window);
        const data = geography.data;
        if (!data) {
            el('map-summary').textContent = '';
            el('map-empty').hidden = false;
            el('map-empty').textContent = geography.phase === 'error' ?
                'Geographic data unavailable. Reload or change the window to retry.' : 'Loading geography…';
            return;
        }
        const mapped = [...data.entries.values()].reduce((sum, entry) => sum + (countryLayers.has(entry.code) ? entry.count : 0), 0);
        const unmapped = data.total - mapped;
        el('map-summary').textContent = `${data.total} events with coordinates · ${windowLabel(geography.window)}.` +
            (data.reportedTotal !== data.total ? ` The separately reported total is ${data.reportedTotal}; country counts reflect a different snapshot. Refresh for updated totals.` : '') +
            (geometryState === 'ready' && unmapped ? ` ${unmapped} events are unmapped in the local geometry; exact counts remain in the list.` : '');
        el('map-empty').hidden = data.total > 0 && mapped > 0;
        el('map-empty').textContent = !data.total && data.reportedTotal ?
            `Country details are not yet available for the reported ${data.reportedTotal} events. Refresh for updated counts.` : !data.total ?
            `No geolocated events in the last ${geography.window}h. Metadata may be missing or IPs private; inspect the event list.` :
            geometryState === 'loading' ? 'Loading country geometry. Exact event counts are available in the country list.' :
            geometryState === 'error' ? 'Local country geometry unavailable. Exact event counts remain in the country list.' :
            'Events are counted, but no matching country polygon is available. See the country list.';
    }

    function renderMap(data) {
        if (!Array.isArray(data.markers) || !Number.isSafeInteger(data.total_attacks) || data.total_attacks < 0) throw new Error('Invalid geographic data');
        const entries = new Map();
        let total = 0;
        for (const marker of data.markers) {
            if (!Number.isSafeInteger(marker.count) || marker.count < 0) throw new Error('Invalid country count');
            total += marker.count;
            if (!Number.isSafeInteger(total)) throw new Error('Country count is too large');
            if (!marker.count) continue;
            const code = countryCode(marker.country_code);
            const key = code || 'unknown';
            if (!entries.has(key)) entries.set(key, { code, name: code ? (marker.country_name || code) : 'Unknown country', count: 0 });
            entries.get(key).count += marker.count;
        }
        // The endpoint reads grouped counts and the overall total separately during live ingestion.
        geography = { phase: 'ready', window: hours.map, data: { entries, total, reportedTotal: data.total_attacks } };
        if (!entries.get(activeCountry)?.count) activeCountry = null;
        presentGeography();
    }

    for (const band of volumeBands) {
        const item = node('li', '');
        const swatch = node('span', '', 'dashboard-map-swatch');
        swatch.style.backgroundColor = band.color;
        swatch.setAttribute('aria-hidden', 'true');
        item.append(swatch, node('span', band.label));
        el('map-legend').append(item);
    }

    if (L) {
        map = L.map('worldMap', { center: [20, 0], zoom: 1, minZoom: 1, maxZoom: 10, worldCopyJump: true, scrollWheelZoom: false });
        map.attributionControl.addAttribution('Natural Earth (public domain, 1:110m)');
        fetch(root.dataset.basemapUrl).then(response => {
            if (!response.ok) throw new Error('Basemap unavailable');
            return response.json();
        }).then(data => {
            geometryLayer = L.geoJSON(data, { style: polygonStyle, onEachFeature(feature, layer) {
                const code = featureCode(feature);
                if (!code) return;
                if (!countryLayers.has(code)) countryLayers.set(code, []);
                countryLayers.get(code).push(layer);
                if (!countryNames.has(code)) countryNames.set(code, feature.properties.NAME_EN || feature.properties.ADMIN || feature.properties.NAME || code);
                layer.bindTooltip(() => countryInfo(code));
                layer.bindPopup(() => countryInfo(code), { autoPan: false });
                layer.on({ mouseover: () => focusCountry(code), mouseout: () => leaveCountry(code), add: () => {
                    const path = layer.getElement();
                    if (!path) return;
                    path.dataset.countryCode = code;
                    path.addEventListener('focus', () => focusCountry(code));
                    path.addEventListener('blur', () => leaveCountry(code));
                    path.addEventListener('keydown', event => {
                        if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); focusCountry(code, true); }
                        if (event.key === 'Escape') { layer.closePopup(); layer.closeTooltip(); activeCountry = null; stylePolygons(); }
                    });
                } });
            } }).addTo(map);
            geometryState = 'ready';
            el('basemap-status').textContent = 'Local country basemap · geographic data refreshes every 30s';
            presentGeography();
        }).catch(() => {
            geometryState = 'error';
            el('basemap-status').textContent = 'Local basemap unavailable. Exact country counts remain available in the list.';
            presentGeography();
        });
        setTimeout(() => map.invalidateSize(), 150);
    } else {
        geometryState = 'error';
        el('basemap-status').textContent = 'Map library unavailable. Exact country counts remain available in the list.';
    }

    const render = { timeline: renderTimeline, isp: renderISP, map: renderMap };
    async function load(panel) {
        if (controllers[panel]) controllers[panel].abort();
        const controller = controllers[panel] = new AbortController();
        el(panel + '-status').textContent = `Loading last ${hours[panel]}h…`;
        try {
            if (panel === 'map') {
                el('map-legend-window').textContent = windowLabel(hours.map);
                if (geography.window !== hours.map) {
                    activeCountry = null;
                    geography = { phase: 'loading', window: hours.map, data: null };
                    presentGeography();
                }
            }
            const url = new URL(root.dataset[panel + 'Url'], window.location.origin);
            url.search = new URLSearchParams({ hours: hours[panel], server: root.dataset.server });
            if (root.dataset.org) url.searchParams.set('org', root.dataset.org);
            const response = await fetch(url, { signal: controller.signal });
            if (!response.ok) throw new Error('Request failed');
            const data = await response.json();
            if (controller.signal.aborted) return;
            render[panel](data);
            el(panel + '-status').textContent = `Last ${hours[panel]}h · updated ${new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`;
        } catch (error) {
            if (controller.signal.aborted) return;
            empty(panel, 'Data unavailable. Use the refresh control or reload the page to retry.');
            if (panel === 'map') {
                activeCountry = null;
                geography = { phase: 'error', window: hours.map, data: null };
                presentGeography();
            }
            el(panel + '-status').textContent = 'Unable to load data. Displayed results have been cleared.';
        }
    }

    if (Chart) {
        Chart.defaults.color = '#cbd5e1';
        Chart.defaults.borderColor = '#334155';
    }
    for (const control of document.querySelectorAll('[data-range-panel]')) {
        control.addEventListener('change', () => {
            hours[control.dataset.rangePanel] = Number(control.value);
            load(control.dataset.rangePanel);
        });
    }
    for (const button of document.querySelectorAll('[data-refresh-panel]')) {
        button.addEventListener('click', () => load(button.dataset.refreshPanel));
    }
    for (const panel of ['timeline', 'isp', 'map']) {
        load(panel);
        setInterval(() => load(panel), panel === 'timeline' ? 15000 : 30000);
    }

    for (const [panel, canvasId, dataId, field] of [
        ['source', 'sourceChart', 'source-data', 'source_type'], ['action', 'actionChart', 'action-data', 'action'],
    ]) {
        const data = JSON.parse(el(dataId).textContent);
        if (!data.length) {
            empty(panel, panel === 'source' ? 'No event sources in this 24h window.' : 'No recorded actions in this 24h window.');
            continue;
        }
        const labels = data.map(item => item[field] === 'login_success' ? 'Successful login' : item[field]);
        if (data.length === 1) {
            el(panel + '-plot').hidden = true;
            el(panel + '-empty').hidden = true;
            const summary = el(panel + '-single');
            summary.hidden = false;
            summary.replaceChildren(node('span', labels[0]), node('strong', String(data[0].count)), node('span', 'events'));
            continue;
        }
        if (!Chart) {
            empty(panel, 'Chart unavailable. Expand the counts for the data.');
            continue;
        }
        plot(panel);
        const config = options();
        if (panel === 'source') {
            delete config.scales;
            config.plugins.legend = { position: 'bottom', labels: { boxWidth: 12, padding: 12 } };
        } else {
            config.indexAxis = 'y';
            config.scales.x = { beginAtZero: true, ticks: { precision: 0 }, grid: { color: '#28364a' } };
            config.scales.y = { grid: { display: false } };
        }
        charts[panel] = new Chart(el(canvasId), {
            type: panel === 'source' ? 'doughnut' : 'bar',
            data: { labels, datasets: [{ label: 'Events', data: data.map(item => item.count),
                backgroundColor: panel === 'source' ? ['#60a5fa', '#a78bfa', '#94a3b8', '#38bdf8', '#c4b5fd'] : '#60a5fa',
                borderColor: '#111c2e', borderWidth: 2, borderRadius: panel === 'action' ? 3 : 0 }] }, options: config,
        });
    }

    document.addEventListener('htmx:afterRequest', event => {
        const id = event.detail.elt.id;
        const message = el(id === 'dashboard-stats' ? 'dashboard-stats-error' : id === 'dashboard-recent' ? 'dashboard-recent-error' : '');
        if (message) message.hidden = event.detail.successful;
    });
})();
