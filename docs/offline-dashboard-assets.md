# Offline dashboard assets

## Acquisition status

The vendor manifest records seven dependencies, including the flag sprite and its MIT license.
It lists sizes, sources and SHA-256 digests for the shipped files.

## Intended behavior

The shared layout and dashboard load their JavaScript and CSS from Django static
files. The preview's CSP and network isolation remain unchanged. Alpine uses its
CSP build; HTMX expression evaluation is disabled. Existing `Chart`, `L`, and
`lucide` globals and script order are preserved.
Vendored JavaScript is excluded from Tailwind's content scan so dependency text
does not generate unrelated CSS utilities.

| Dependency | Version | Distribution files |
| --- | --- | --- |
| Chart.js | 4.4.1 | `dist/chart.umd.js` |
| Leaflet | 1.9.4 | `dist/leaflet.js`, `dist/leaflet.css`, all five `dist/images/*.png` |
| Lucide | 0.468.0 | `dist/umd/lucide.min.js` |
| Alpine CSP | 3.15.0 | `dist/cdn.min.js` from `@alpinejs/csp` |
| HTMX | 1.9.10 | `dist/htmx.min.js` from `htmx.org` |
| flag-icons | 7.3.2 | 4:3 SVG country sprite and MIT license |
| Natural Earth | 5.1.2 | `geojson/ne_110m_admin_0_countries.geojson` |

Chart.js, Leaflet, and HTMX retain the previously specified versions. Lucide and
Alpine replace floating CDN versions with fixed distributions. Library files must
be copied unchanged from official npm tarballs after checking the registry's
SHA-512 integrity. Alpine's npm archive omits a license file, so its MIT license
comes from the official repository's 3.15.0 release. Natural Earth's 177-country
dataset uses its coarsest country resolution, 1:110m. The original file is retained
unchanged for provenance; no higher-resolution layers or tiles are included.
GitHub release tags are resolved to commits, and raw license/geometry files are
checked against their published Git blob hashes and sizes. Those source URLs pin
commit IDs rather than mutable branch names.
Licenses, source URLs, archive integrity, file sizes, and per-file SHA-256 are
recorded in `static/vendor/manifest.json` for acquired assets. No npm install or
third-party build scripts are needed.

The map uses a local country basemap with the existing attack markers, popups,
zoom controls, and geographic API. Its 1:110m boundaries provide a world overview;
they do not provide street-level detail. Country flags use a same-origin SVG sprite in a local stylesheet.
Authenticated pages preload the sprite. Initial rendering, pagination and HTMX swaps select
a CSS position using the validated country code. All 249 assigned codes and XK have tiles.
Other values use the upstream XX tile with the accessible label “Unknown country”.

The artwork and license come from [flag-icons v7.3.2](https://github.com/lipis/flag-icons/tree/fe15c16e7463d0c66d6c5730e9d0e832438d98e1).
To reproduce the sprite, run `python3 scripts/build_flag_sprite.py /path/to/flag-icons` with that
checkout. The builder checks the SHA-256 of the sorted source SVGs, lays them out by the two
code letters and removes inline editor styles. The original MIT notice ships beside the sprite.
Django rewrites the stylesheet’s relative image URL during collectstatic. The preload resolves
the same fingerprint through the static template tag.

The replaced external resources were jsDelivr (Chart.js and Alpine), unpkg
(Leaflet, Lucide, and HTMX), Carto tiles, and FlagCDN images. The old commented
Tailwind CDN tag is removed; compiled Tailwind CSS remains local. The Slack
documentation link and webhook input placeholder are ordinary navigation/form
content, not loaded dashboard resources.

## Verification

Verified in the existing standalone runtime: 42 frontend tests passed, 29 focused
Django tests passed, and the compatible suite passed 288 tests with its existing
330 PostgreSQL-specific skips. The previously failing local-resource test passes
unchanged after adding Alpine and HTMX. WhiteNoise returned exact matching bytes
for all 21 vendor files plus the four existing CSS/flags assets. Runtime,
namespace, filesystem, and egress gates passed. No browser execution occurred.

Run the asset checks without installing dependencies:

```sh
rtk node --test --test-isolation=none scripts/offline_assets.test.js
```

Run `apps.dashboard.test_offline_assets` with the existing standalone Django test
settings and disposable database. It checks rendered static URLs and organization
scoping for dashboard, map, ISP, timeline, and HTMX partial data. The existing
dashboard and server authorization suites must also pass.

For the private preview, copy the changed application assets into a new sealed
application snapshot, collect static files into that snapshot's disposable
`/work/staticfiles`, and verify responses through the existing wrapped WSGI
application. WhiteNoise serves the collected files with the existing middleware;
no new static endpoint or server configuration is required. Never modify a sealed
preview in place or loosen its gates to read the working repository.

After an independently approved preview start, reload the dashboard with browser
caching disabled. Check four Chart.js canvases, the country basemap and markers,
Lucide SVGs, Alpine menus, HTMX cards, map time ranges, and server filters. In
Network, verify all resource and API requests use the preview's origin. Check
Console for JavaScript errors and CSP violations. Repeat with both fictional
organizations and a readonly account.

Alpine's [official CSP build documentation](https://alpinejs.dev/advanced/csp)
describes its interpreter, which avoids dynamic code evaluation. The bundled
build has no `eval` or dynamic Function constructor. HTMX retains its existing
1.x behavior with expression evaluation disabled; current templates use ordinary
GET requests and unfiltered polling triggers. Runtime initialization, canvas
rendering, map interactions, SVG flags, and browser request monitoring
still require the post-review browser check.
