# UI-3A.2 authenticated mobile navigation review

The current desktop navigation used `hidden md:flex`, hiding all links below 768px without a mobile alternative. Its full set of links also does not fit tablet widths. This change adds an authenticated left drawer below **1280px**, including 390px and 768px, while preserving desktop destinations/dropdowns and presentation at 1440px and 1920px.

## Behavior and scope

The existing desktop menu remains in `base.html`; only hook IDs, a hidden mobile trigger and an included drawer are added. The desktop links/dropdowns are byte-identical after removing the added hook ID. New assets load only for authenticated users. Public navigation, existing Alpine dropdown behavior, compiled Tailwind and UI-3A.1 styles remain unchanged.

The drawer uses native `<dialog>.showModal()` for top-layer modality, background inertness and focus containment. Local deferred JavaScript supplies Escape/cancel, close button, backdrop activation, navigation selection, logout submission and desktop-resize closing. Closing synchronously restores body styles/scroll and focus to the menu button, or the first desktop link after a resize. Opening focuses the close button and fixes the body at its current scroll offset, including touch devices. Native buttons/anchors retain normal keyboard and touch activation; no menu-widget arrow-key convention is introduced.

The trigger has an accessible name, `aria-controls`, `aria-haspopup="dialog"` and synchronized `aria-expanded`. The modal has a labelled heading, close control, ordinary navigation links, readable group headings, visible focus indicators and minimum 44px touch targets. Long account emails wrap; the navigation region scrolls independently from the header/footer. There is no motion dependency or animation to disable.

The trigger stays HTML-hidden until the deferred controller initializes below the breakpoint; this also preserves the desktop header's existing `space-x` behavior. Stale queued close events cannot unlock a reopened drawer. The browser must support native HTML dialog. No polyfill, external resource, framework or dependency is added.

All existing destinations are included: Dashboard, Security Logs, Servers, Inventory, Agents, Install Agents, Alert Rules, Alert History, Integrations and Organization Settings. Join Requests, Tenants and Django Admin use the existing `user.is_superuser` visibility condition; staff alone does not add them. Ordinary owner/admin/analyst/readonly users retain the existing read navigation. Mutation permissions remain enforced by the destination views.

Logout remains the existing allauth POST route with a Django CSRF token. Drawer closing does not cancel the form submission or replace it with a GET link. The existing desktop logout form is unchanged.

## Selected organization links

One presentation-only template tag matches a **single explicitly requested** org UUID or slug against the authenticated user's active, non-deleted memberships. It uses UUID precedence for UUID/slug collisions and never picks an org implicitly, echoes unvalidated query values or treats superuser status as membership. Invalid, foreign, duplicate, inactive or deleted membership selections do not produce tenant-specific links.

The matched UUID is used for dashboard/logs/inventory/agent-install links; its slug is used for Organization Settings and Agents, whose existing resolver expects slugs. Context also follows Servers and Alerts links as navigation state. Their existing querysets and authorization rules are unchanged; the query parameter does not add org-specific filtering to those pages. Organization active/deletion policy remains unchanged.

The new Python template tag renders links only. It does **not** replace an authorization check, select a backend queryset or create an endpoint. Existing Backend-3A membership and UTC helpers remain byte-identical.

## Exact task files

```text
apps/core/templatetags/__init__.py
apps/core/templatetags/mobile_navigation.py
apps/core/test_mobile_navigation.py
docs/dashboard-ui-3a2-review.md
docs/superpowers/plans/2026-10-28-siem-ui3a2-navigation.md
scripts/mobile_navigation.test.js
static/css/mobile-navigation.css
static/js/mobile-navigation.js
templates/base.html
templates/partials/mobile_navigation.html
```

The patch is incremental from the task-start worktree, which already contains approved UI-3A.1/Backend-3A/flag changes. A normal diff against HEAD also includes that earlier work. The archive contains the exact manifest, final sources, task-start base template, patch, hashes, test logs and verification material.

## Test results

- **62 frontend tests passed**, no failures/skips: the ten new controller/responsive contracts plus all 52 existing UI-3A.1/flag/offline tests. Includes activation at 390/768px, desktop exclusion at 1440/1920px, focus/scroll restoration, Escape, backdrop versus interior clicks, link/logout closing without cancellation, resize, repeated activation and queued native close events.
- **156 focused Django tests passed**, no failures/skips: ten new navigation cases plus the existing 146 focused UI, organization, API Keys, server, admin and Backend-3A regressions. Real CSRF middleware rejects tokenless logout; valid POST terminates the session; GET does not log out.
- **Compatible full Django: 680 discovered, 350 passed, 330 existing PostgreSQL-only skips**, no failures/errors/expected failures. Those skips remain unverified: 278 PostgreSQL transactions, 33 transactions/clock and 19 constraints/concurrency. No skip or assertion was removed or weakened.
- Initial regression runs reproduced the missing drawer before runtime edits: nine frontend failures; the refined ten-case Django run had 13 assertion/subtest failures and no errors. The anonymous-page case already passed. All cases pass after implementation. One additional queued-close regression reproduced a delayed-cleanup race; synchronous cleanup and a stale-event guard fix it.
- Existing runtime/isolation gates passed in fresh synthetic Django snapshots. No preview database or credentials were used. The compatible harness retains its existing missing `/work/staticfiles/` warning; Django system checks report no issues.
- Both CSS and selector behavior were inspected with an already available local PostCSS parser. Computed source contracts at 390/768/1440/1920px match the intended displays. This is **not browser rendering**.

A focused read-only code reviewer reported no Critical, Important or Minor findings. That review did not run tests or a browser and does not replace the user's independent review gate.

Repeat commands:

```sh
rtk node --test scripts/mobile_navigation.test.js scripts/dashboard_ux.test.js scripts/dashboard_heatmap.test.js scripts/ui_3a1_layout.test.js scripts/offline_assets.test.js scripts/country_flags.test.js
rtk env -i PATH=/usr/bin:/bin LANG=C LC_ALL=C /usr/bin/python3 -I -S -B /tmp/siem-ui3a2-review-i9vzrpb6/run-tests.py focused
rtk env -i PATH=/usr/bin:/bin LANG=C LC_ALL=C /usr/bin/python3 -I -S -B /tmp/siem-ui3a2-review-i9vzrpb6/run-tests.py full
rtk git diff --check
```

The session runner reuses the verified offline runtime and creates disposable synthetic test databases. Outer sandbox permission is needed for Node subprocesses/Bubblewrap; inner isolation remains unchanged. Do not substitute ordinary repository database settings.

## Preservation and CSP

No endpoint, existing authorization function, authentication setting, CSRF middleware, CSP policy, model/schema, GeoIP, Celery, ingestion, heatmap, country-flag or event-classification implementation changes. Existing UI-3A.1 source files remain unchanged except the requested base-navigation integration. No vendor distribution or compiled/global stylesheet changes. The existing preview's 455 sealed file hashes are checked without modifying or starting it.

The new controller uses local `addEventListener` handlers and native DOM/dialog APIs, with no `eval`, `Function`, HTML injection, inline event attributes, Alpine expressions or external URLs. Its local script/style sources fit the unchanged offline CSP. Actual browser enforcement/console behavior remains a manual check; no browser CSP execution is claimed.

## Browser checklist after independent review

1. At 390px and 768px, confirm the menu button appears without header overflow, opens from the left, and shows every destination and account/logout control. Test long email text, portrait/landscape, drawer scrolling and visible focus.
2. Use keyboard Enter/Space, Tab/Shift+Tab, Escape, close button, backdrop and touch links. Confirm native focus containment/background inertness, return focus, background scroll lock and exact scroll restoration. Repeat rapid open/close and resize to desktop while open; the queued-close simulation covers rapid reopen, while actual browser lifecycle and history behavior still need verification.
3. At 1440px and 1920px, compare the existing desktop links, dropdowns, spacing, account controls and logout. The mobile button must stay hidden; resizing must clear modal/scroll-lock state.
4. Test all ordinary roles and authorized superuser links. Follow UUID/slug organization contexts through dashboard, Logs, Inventory, Agents, Settings, Servers and Alerts; verify forbidden selections still fail on the server. Multi-membership superusers still require explicit authorized context for security views.
5. Submit logout through the real form. Check local-only asset requests, no CSP/console errors, and continued dashboard/flag/heatmap/HTMX behavior.

No new preview, browser, server, dependency download, commit, push, merge, deployment or production access occurred. Native focus containment/inertness, iOS touch scrolling, actual layout and accessibility need the later browser pass. **Stop for independent review before preview preparation.**
