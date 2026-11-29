# Backend-3A: membership scope and exact counting rules

The user approved **membership scope in both dashboard and event list** on 2026-10-27. Implementation is ready for independent review after the checks recorded below. No commit, migration, preview update, push, merge or deployment is authorized or performed.

## Root causes

1. Dashboard `_get_user_org_ids()` explicitly returned every organization for `is_superuser=True`; `log_list()` always required memberships. A two-organization fixture reproduced dashboard **2** versus event-list **1** with one membership. Without memberships the old dashboard still exposed both organizations. The three-line dashboard bypass originated in `d2a11253`; no matching event-list policy existed.
2. Overview/stats/geography/provider queries applied only `timestamp >= now - hours`. Timeline also applied `timestamp <= now`. A future event therefore counted **1** in summaries and **0** in timeline. Different metadata coverage and all-time views are separate, intentional differences.
3. Timeline grouped by raw severity but summed only `low`, `medium`, `high`, `critical`. One stored `info` event counted **1** in summaries and **0** in timeline. The model advertises those four choices, but no database choice constraint prevents other stored values.
4. Timeline aggregation/walking used local time, which could merge separate UTC buckets during a daylight-saving clock fold. Aggregation and stepping now use UTC; labels retain the existing display timezone.

The original three proposals were reproduced as ordinary failures in an isolated copy before implementation. The repository now retains all their assertions as ordinary passing regressions; the `expectedFailure` decorators were removed rather than adding exceptions or weakening assertions.

## Shared tenant policy

Dashboard views (including inventory/install/partials/APIs) and the event list use `apps/organizations/scope.py::security_org_ids(request)`:

- Only the authenticated user's active, non-deleted memberships authorize security-data reads. Django superuser/staff flags confer no additional organization access.
- Optional `org=<organization UUID or slug>` selects exactly one authorized membership. Exact authorized UUIDs take precedence over slugs, preventing an authorized slug/UUID collision from selecting the wrong context. Foreign, revoked, inactive, deleted, empty, malformed or duplicate selections return **403**. Unknown organization-parameter names cannot expand the membership set.
- A superuser with multiple memberships must supply `org`; omitting it returns **403** rather than aggregating organizations implicitly. Open `/dashboard/?org=<authorized UUID or slug>` or `/logs/?org=<authorized UUID or slug>` to select the context. No new organization selector UI is added.
- A user with one membership can omit `org`. A user with no memberships receives no tenant data; the general install guide retains its membership-required 403. Ordinary users' existing aggregation across active memberships remains available when `org` is omitted, and they may explicitly narrow it.
- Dashboard navigation, inventory windows/server filters/history links, forms, Clear, HTMX partials, chart requests and event drill-through URLs carry the canonical authorized organization ID. Event-list forms, pagination and Clear preserve that context. Each request revalidates membership; cookies or stale session fields never authorize a context. Context is carried in URLs, avoiding an organization switch in one tab changing another tab's requests.
- Source/action/server filter choices use the same authorized scope as event rows. Existing server-filter fallback behavior is retained: dashboard rejects a foreign hostname as a filter and falls back to its authorized scope; the event list retains that hostname filter and returns no rows. Dashboard-generated links use the validated hostname.

No owner/admin/analyst/readonly read or write grants were changed. The approved server authorization implementation/tests and Django Admin functionality are unchanged. Organization settings and dedicated `/super/` administration retain their separate pre-existing policies; this change introduces no new global read or write capability.

## Exact time/counting contract

`apps/logs/windows.py::event_window()` captures **one aware UTC reference instant per request** and returns inclusive bounds:

`reference - timedelta(hours=hours) <= SecurityLog.timestamp <= reference`

Both boundaries are included. Future timestamps are excluded from rolling counts; stored event timestamps are never edited. Invalid, non-integer, nonpositive or excessive rolling durations return **400**. The accepted range is **1–720 integer hours**, bounding timeline work and using the existing inventory limit as the ceiling. No client-supplied reference timestamp or clock-adjustment mechanism is added.

| Component | Window and relevant counting rules |
| --- | --- |
| Overview totals, priority, source/action/severity distributions, top source IPs | Fixed 24h, inclusive shared UTC bounds, all stored severities and event types. |
| Stats partial | Same fixed 24h bounds. High+critical is exactly those two raw values; blocked is deny/ban/rate_limit; unique IPs is distinct source addresses. |
| Timeline | Selected integer hours; same bounds; all severities count. UTC bucket aggregation and stepping, local display labels retaining fractional-timezone minutes. Every bucket total equals the sum of its severity series. |
| Geography | Selected hours and same bounds; retains coordinate requirements and XX/LAN exclusions. A total can differ from timeline because enrichment coverage differs. |
| Providers | Selected hours and same bounds; retains nonempty provider and eligible country requirements. Coordinates remain optional. |
| Dashboard event-review links | Explicit `hours=24`, selected org and validated server, plus existing severity/action/IP filter. Event list applies the same bounds. IP search remains substring-based and retains its disclosure. |
| Recent events and its View all events link | Existing all-time contract, including future-dated records for inspection; newest 20 queried and eight rendered. No rolling count is claimed. |
| Event list without `hours` | Existing all-time contract, including future records; optional calendar-date filters retain their existing semantics. Its scope is always membership-validated. |
| Inventory | Existing separate creation-time freshness window and sanitized payload behavior, unchanged. |

Compare counts only when organization/server/duration and metadata eligibility match. Independent HTTP refreshes capture independent instants and may differ at a rolling boundary or during concurrent ingestion. This correction does not invent a shared browser snapshot across requests.

## Severity contract

The database model and raw values are unchanged. The API preserves the original four `by_severity` series and adds:

- `info`: the exact stored value `info`.
- `other`: every stored value outside `low`, `medium`, `high`, `critical`, `info`. This includes unknown strings, case variants such as `INFO`, an empty string and the literal `other`. It conveys no low/critical classification.

`total` includes **all** these events. Multiple unknown values in the same bucket are accumulated, not overwritten. Raw severity strings and all other event fields remain unchanged in storage. Both minute and hour branches are covered.

## Consumer changes and preserved UI design

The authored dashboard chart adds Info/Other series and accurate totals/empty-state wording. The overview removes obsolete omission/future-count warnings, carries `org`, and adds the 24h window to counted drill-through links. The shared navigation and inventory controls retain the selected organization through link-attribute changes only. The event list preserves the hidden org/window filters, shows an active rolling window in its existing count line, keeps org when clearing filters, and URL-encodes pagination values so server hostnames containing spaces or ampersands survive. Informational/unknown event severities are displayed as their escaped raw values (empty values as Unknown), never as Low.

No layout, CSS, vendor asset, dashboard KPI/recent-event partial, model, dependency, credential, authentication or CSRF change is included. Existing UI-3A browser verification applies to the previously sealed preview; this backend version has **not** been copied into or executed by that preview. Independent review must precede any preview update.

## How to test

Normal project runtime:

```sh
rtk python manage.py test apps.dashboard.test_backend_consistency apps.dashboard.test_overview_ux apps.dashboard.tests apps.logs.tests apps.organizations.tests apps.alerts.tests apps.core.test_admin --noinput
rtk node --test scripts/dashboard_ux.test.js scripts/offline_assets.test.js
rtk python manage.py test --noinput
rtk git diff --check
```

This session reuses the already verified offline runtime, standalone settings and namespace/filesystem/capability/egress gates. Each Django invocation copies the current source into a fresh sealed application snapshot and creates a new private test database. Normal production settings, integrations, application databases, preview credentials and preview databases are not imported or mounted. No dependency acquisition or infrastructure rebuild was needed.

Session evidence and task-only diff: `/tmp/siem-backend3a-fix-3klr2lnr`. Repetition commands:

```sh
rtk env -i PATH=/usr/bin:/bin LANG=C LC_ALL=C /usr/bin/python3 -I -S -B /tmp/siem-backend3a-fix-3klr2lnr/run-tests.py scope
rtk env -i PATH=/usr/bin:/bin LANG=C LC_ALL=C /usr/bin/python3 -I -S -B /tmp/siem-backend3a-fix-3klr2lnr/run-tests.py full
```

The outer Codex sandbox blocks Bubblewrap NETLINK setup and Node test subprocesses; their approved execution outside that outer boundary retains the existing inner isolation. PostgreSQL-specific skipped coverage is reported separately; this compatible suite is not PostgreSQL verification.

## Verification results

Final verification: **129 focused Django tests passed**; **653 compatible Django tests discovered: 323 passed and 330 existing PostgreSQL-only skips**, with zero failures, errors or expected failures. All **17 authored dashboard/offline JavaScript tests passed**. The three original expected failures are now ordinary passing regressions. No new skips were added.

Final logs: `/tmp/siem-backend3a-fix-3klr2lnr/scope-jclzocjp/test-test.1xjmkks0.log`, `/tmp/siem-backend3a-fix-3klr2lnr/full-_auwj408/test-test.11isjtd5.log`, and `/tmp/siem-backend3a-fix-3klr2lnr/frontend-final.log`. All namespace/runtime/filesystem/configuration/egress gates passed. Existing server-authorization and Django Admin tests passed. The final runtime source matches the sealed compatible-suite snapshot. `git diff --check` and patch application checks pass. The original UI-3A preview's 429 sealed-file checksums still pass; it was not updated or started.

PostgreSQL-specific coverage was **not executed**: 330 existing tests require PostgreSQL transactions/locking/constraints or related database-specific behavior. Their skips are unchanged from the compatible baseline; no claim of PostgreSQL validation is made. No models, schema, migrations, dependencies, credentials or raw event fields were changed. Other existing administrative surfaces retain their documented policies; this is the focused dashboard/event-list correction.

Final diff hashes and preserved-file checks are recorded in `verification.json`, `current-source-hashes.json` and `SHA256SUMS` in the session evidence directory. Regression coverage includes both independent organizations, all ordinary roles, superusers with zero/one/two memberships, unauthorized IDs/slugs/duplicate selections, revocation with another valid membership remaining, staff flags, anonymous access, exact time boundaries, future timestamps, supported/unknown severities, daylight-saving folds/gaps, metadata eligibility, context propagation and counted event-list drill-through. Existing approved server mutation and Django Admin suites are retained.

## Exact task changes

- `apps/dashboard/test_backend_consistency.py`
- `apps/dashboard/test_overview_ux.py`
- `apps/dashboard/views.py`
- `apps/logs/views.py`
- `apps/logs/windows.py`
- `apps/organizations/scope.py`
- `docs/TENANCY.md`
- `docs/backend-3a-investigation.md`
- `docs/superpowers/plans/2026-10-27-siem-backend-3a.md`
- `scripts/dashboard_ux.test.js`
- `static/js/dashboard.js`
- `templates/base.html`
- `templates/dashboard/inventory.html`
- `templates/dashboard/overview.html`
- `templates/logs/log_list.html`

The reviewable patch is `/tmp/siem-backend3a-fix-3klr2lnr/backend3a.diff`. It is incremental against the preserved working tree at the start of this implementation, including the prior investigation/tests and approved UI/server changes. `git apply --check` against that baseline passes. This avoids mixing unrelated dirty work into Backend-3A or omitting untracked helper/test files.

A fresh code review found four relevant issues: event-list unknown severities mislabeled as Low, unencoded pagination filters, fractional-timezone bucket labels, and ambiguous UUID/slug context selection. Each was reproduced with a failing test and fixed; details and scope rulings are in `/tmp/siem-backend3a-fix-3klr2lnr/review.md`. No finding was turned into a new expected failure or skip. The independent review requested by the user still precedes any browser-preview update.
