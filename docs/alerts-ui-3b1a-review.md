# UI-3B.1a independent review

This is an incremental change against the approved, dirty local UI-3B.1 worktree.
The existing sealed preview `/tmp/siem-ui3b1-preview-qe3hy79y` is unchanged.
No new preview, server, browser, commit, push, merge or deployment was prepared.
No dependency, model, schema, evaluator, Celery, GeoIP, membership or authentication
change is included. There is no new endpoint or JavaScript runtime behavior.

## Alert Center polish

Previously the collapsed header separated title, severity/event count and
acknowledgment across four columns, followed by a generously spaced disclosure.
Title, severity and acknowledgment now share one wrapping identity group.
Organization and existing acknowledgment actor/time remain visible underneath.
Every row places event count and trigger timestamp in the same metadata block,
with the original authorized confirmation form beside it.

Card padding is 14px instead of the shared 20px desktop default; gaps and detail
padding are smaller. Details align to their content instead of stretching, and
empty states use less padding. JSON remains safely escaped, with bounded scrolling
and an explicitly keyboard-focusable labelled region. At narrow widths identity
occupies a full row; metadata and controls share the next row with wrapping and
bounded confirmation width. Native disclosure/confirmation targets retain a 44px
minimum height. Severity colors, priority border, IP links, country flags,
notification outcomes, sanitized JSON, filters and acknowledgment behavior remain.

No shell, desktop navigation, mobile drawer or shared design primitives changed.

## Dashboard alert source and exact counting rules

The existing dashboard's SecurityLog KPIs, source/action/severity statistics,
timeline, geography, server validation and server filters are unchanged.
A separate Active alerts card is added at the top of its context sidebar.
The sidebar accessible label becomes Dashboard context because it now contains
two distinct sources. Existing ISP tablet spanning is preserved.

The card uses **AlertHistory**, never SecurityLog or summed `event_count`:

1. Reuse the dashboard's existing authorized organization IDs from the unchanged
   Backend-3A `security_org_ids` helper. No superuser bypass or new permission.
2. Reuse the **same single UTC reference** already captured by `event_window()`
   for the page. Include `triggered_at >= start` and `triggered_at <= end`, where
   start is end minus 24 hours. Future timestamps are excluded.
3. Require `acknowledged=False`. Unacknowledged count counts those AlertHistory
   rows; high/critical count further requires stored severity high or critical.
   Other recorded severities still contribute to the unacknowledged total.
4. Show at most five records from that exact scope/window/status, ordered by
   descending trigger time and descending primary key to break timestamp ties.
   Fetch rule and organization in the same query. No details/configuration or
   notification payload is added to the dashboard.
5. Apply **no server filter** to alerts: there is no exact stored server relation.
   The card explicitly says the server filter does not apply. It labels its source
   as alert records, distinct from event statistics. It adds two bounded queries:
   one aggregate and one related-object list, without per-row lookups.

The card is a page-load snapshot labelled Last 24 hours · UTC · at page load,
with exact UTC bounds displayed. Existing event HTMX polling remains unchanged;
the new card has no polling/API. Reload the dashboard after acknowledgment to see
the updated alert snapshot. Acknowledgment is not incident resolution.

Every row links to the existing Alert Center filtered to 24h, unacknowledged,
its rule and its authorized organization UUID. It links to matching rule alerts,
not an invented alert-detail endpoint. The aggregate link preserves the selected
organization context; normal multi-membership aggregation retains the established
authorized membership union. Neither link propagates a server filter. The existing
helper continues to require explicit authorized selection for multi-membership
superusers; revoked/inactive/deleted memberships do not grant access.

## Exact changed files

1. `apps/dashboard/views.py` — separate AlertHistory read/aggregate/list/context.
2. `templates/dashboard/overview.html` — include card; update sidebar ARIA label.
3. `templates/dashboard/partials/alerts_summary.html` — new read-only card.
4. `static/css/dashboard.css` — compact alert counts/list and preserved ISP span.
5. `templates/alerts/alert_history.html` — grouped header, compact detail copy,
   focusable JSON region; existing data bindings and mutation controls retained.
6. `static/css/alerts.css` — scoped density/wrapping/content alignment rules.
7. `apps/dashboard/test_alert_summary.py` — nine focused Django regressions.
8. `scripts/alerts_dashboard_polish.test.js` — four frontend contracts.
9. `docs/superpowers/plans/2026-10-29-siem-ui3b1a.md`.
10. `docs/alerts-ui-3b1a-review.md`.

The archive includes complete `ui3b1a.diff` relative to the dirty baseline,
before/after files, relevant unchanged scope/window/authorization code, manifests,
commands, raw test logs and preservation checks. No separate authorization patch
is needed: this change consumes the established read policy without altering it.

## Verification and evidence

- New tests first fail on the absent summary/grouping. After implementation,
  one assertion was corrected to count the dashboard window helper rather than
  all global clock reads (database session expiry also reads the clock).
- Focused Django suite: **186 passed**, including the first eight new cases and
  all established acknowledgment/filtering/authorization suites. The final
  compatible suite additionally includes the ninth new CSRF/acknowledgment case.
- Final compatible Django suite: **711 discovered; 381 passed; 330 existing
  PostgreSQL-only skips; zero failures**. New tests cover zero/one/many,
  unknown severity totals, five-row cap/stable ordering, both organizations with
  every role/capability flag, normal multi-membership union, superuser one/both/no
  membership, invalid/duplicate/inactive/deleted selections, UTC boundaries/future
  timestamps, accurate drill-through, escaping and absence of sensitive fields.
- Event-statistics tests compare existing context values and stats/timeline/
  geographic endpoint responses before and after adding alerts. Counts remain
  unchanged with a server filter; alert counts remain organization-wide.
- Valid-CSRF acknowledgment removes the record from the dashboard on reload;
  GET and tokenless POST are denied. Repeated acknowledgment preserves the first
  actor, timestamp and update time. Existing role-mutation regressions remain.
- Frontend suite: **71 passed**, no failures/skips, including existing UI-3A,
  heatmap, flag, offline resource, mobile drawer and UI-3B.1 contracts. No tests
  are removed, weakened or newly marked skipped.
- The existing local PostCSS parser verifies wrapping, touch-sized disclosure
  controls, detail alignment, responsive header tracks and preserved sidebar flow
  at **390, 768, 1440 and 1920px**. Existing dashboard markup is byte-identical
  after removing the new include and restoring the sidebar accessible label.
- CSP/configuration, base templates, all JavaScript and vendor assets remain
  unchanged. New markup uses existing local assets and escaped values, with no
  script, inline handler or external resource. Browser CSP console checks remain
  pending; no rendered/pixel-level correctness is claimed.
- A fresh read-only code review found no blockers in tenant/window/count/link,
  source separation, escaping, disclosure, responsive CSS or baseline boundaries.

The 330 skipped cases are itemized in `verification/postgresql-skipped.tsv`:
278 require PostgreSQL transactions, 33 transactions/clock behavior, and 19
constraints/concurrency. No new PostgreSQL execution is claimed. Test database
setup is confined to fresh disposable SQLite sandboxes using the existing offline
runtime; no existing database or application schema/migration file is modified.

## Browser checklist after review

- 390px and 768px: header/badge wrapping, long rule names, consistent count/time,
  confirmation width, native summary targets, JSON keyboard scrolling and no page
  overflow. Inspect both acknowledged and unacknowledged rows.
- 1440px and 1920px: compact collapsed rows, aligned metadata/actions, content-sized
  expanded IP/country/delivery sections and clear hierarchy. Check long lists,
  empty summaries and mixed notification outcomes. Preserve flags and safe JSON.
- Verify native disclosure keyboard/touch use, focus visibility, acknowledgment
  confirmation, success feedback, back navigation and duplicate submission. The
  original actor/time must survive; acknowledgment must not be called resolution.
- Dashboard: verify both alert counters against Alert Center's matching 24h/status
  filter; recent list is capped at five. Check zero/one/many, low/high/critical and
  unknown recorded severities, inclusive boundaries, future and acknowledged rows.
- Select different authorized servers: event figures change as before, while the
  alert card remains organization-wide. Alert links must carry window/status/org
  and row rule, with no server parameter. Reload after acknowledgment to update it.
- Test owner/admin/analyst/readonly and one/multiple/no-membership superusers across
  both organizations. Invalid or revoked organization selections must be denied.
- Recheck dashboard event KPIs, timeline, heatmap, source/action charts, recent
  events, filters, mobile drawer and POST logout. Confirm local resources only and
  no browser CSP errors or external requests.

Remaining limits: actual browser rendering, platform touch/focus behavior and
PostgreSQL-specific execution await review/authorization. The alert card is a
24-hour page-load snapshot, not a live incident queue. Existing evaluator and
incident-workflow limitations are unchanged. Stop for independent review before
preparing any new preview.
