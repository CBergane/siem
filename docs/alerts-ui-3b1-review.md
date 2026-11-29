# UI-3B.1 review handoff

This work is ready for independent code review, before any new preview is prepared.
The approved baseline is the local dirty worktree, not Git HEAD. No commit, push,
merge, deployment, browser/server start, dependency acquisition or sealed-preview
modification is part of this change. Tests use a fresh disposable synthetic SQLite
database in the existing offline sandbox. No model or migration file changed.

## Existing feature inventory

| Area | Local implementation and limits |
| --- | --- |
| Rules | AlertRule stores organization, enabled status, condition type, source/action/severity/country/IP filters, threshold, window, cooldown, channel references, creator, trigger counter and last-triggered timestamp. Create, toggle and soft-delete routes already exist. There is no edit-rule route. |
| Evaluation | Celery's existing `alerts.evaluate_alert_rules` task calls AlertChecker. It checks matching event count against `>= threshold`, respects cooldown and writes AlertHistory. All configured condition types currently use that count comparison; separate spike/pattern algorithms do not exist. The UI now states this limitation. No evaluator or schedule changed. |
| Triggered alerts | AlertHistory stores organization, rule, trigger timestamp, event count, recorded alert severity, details JSON and delivery-result JSON. Alert severity is producer-derived from the count/threshold ratio; it does not establish a confirmed incident. |
| Acknowledgment | Existing acknowledgment fields/action record a user and timestamp. This phase preserves the first successful acknowledgment using a conditional atomic UPDATE. It adds no resolution state. |
| Notifications | NotificationChannel supports email/Slack/Discord/webhook configuration. The active NotificationService implements email/Slack/Discord delivery; generic webhook delivery is not implemented. Existing add/test/toggle/delete flows remain. Success, failure and unrecorded outcomes are displayed separately, not all called “sent.” |
| Investigation | The active checker stores top-IP dictionaries, server labels, filters and a textual time window. The alternate AlertEvaluator stores top-IP/country pairs, source/action summaries sampled from up to 100 logs. Its notification path references a different notifier entrypoint. There is no new detail API and neither producer stores exact contributing log IDs. |
| Incident lifecycle | No assignment, comments, escalation, resolution or full incident backend is implemented. None is added or implied. |

## Authorization finding and correction

The local code already enforces roles on every reviewed mutation; the previously
suspected blanket readonly POST bypass is not present. Existing tests explicitly
define this policy, which is retained:

| Capability | Owner/admin/analyst | Readonly | Superuser |
| --- | --- | --- | --- |
| Read histories/rules/integrations | Active organization membership | Active organization membership | Same membership requirement |
| Create/toggle/delete rules | Also requires `can_create_alerts=True` | Denied even if the flag is stale/true | Same role and flag checks |
| Acknowledge; add/test/toggle/delete channels | Allowed regardless of create-alerts flag | Denied | Same role checks |

Confirmed context mismatch: Alerts collected all active memberships and ignored
the `org` query, including the explicit-selection requirement for multi-membership
superusers. New regressions first produced 43 failures. The focused authorization
patch applies the unchanged `security_org_ids` helper to all three read views and
all eight mutation lookups. It grants no new permissions or cross-tenant access.

An unauthorized, invalid, empty or repeated `org` selection returns 403. An
authorized selection limits both reads and mutations to that organization.
Superusers with multiple active memberships must explicitly select one; with no
memberships they receive no records. Ordinary multi-membership behavior without
selection remains the existing helper's authorized membership union. Inactive
and soft-deleted memberships grant no access. Organization active/deletion policy
is unchanged. Existing role-denial response codes remain: create/add redirect
with feedback; scoped object mutation denials return 404. CSRF and POST-only
object mutation requirements remain in place.

All selected-context redirects and links retain organization context. A review
found that desktop Alerts links and the dashboard Alert History link previously
dropped it; their hrefs now use the existing presentation-only organization tag.
Navigation design, visibility and all server-side checks remain unchanged.

## Before and after

History previously had three filters, sparse acknowledgment badges, no complete
result KPIs and pagination that could duplicate `page`. The new Alert Center uses
shared FRC cards, three full-result KPIs, labelled time windows, rule/severity/status
filters and stable 50-row pagination. Compact rows show organization, timestamp,
event count, severity and acknowledgment actor/time. Unacknowledged critical rows
have one restrained priority border. Native disclosures hold investigation and
confirmation content; the page works without the new JavaScript.

Rules previously labelled all rules “Active” and the latest ten history entries
“Alerts Today.” It now shows accurate total/enabled/disabled rule counts and a
shared, horizontally scrollable native table: rule, condition/window, activity,
status and actions. Thresholds correctly show `>=`, with stored trigger counters
and last-triggered times. Authorized create links identify the organization.
Delete confirmation describes the real soft-delete behavior: history is retained.
Existing create-form inputs, cooldowns, channel selections and evaluation semantics
are unchanged. Integration changes are limited to context retention, role-aware
controls and withholding raw exception text from test feedback.

## Exact counting and display rules

- KPIs count AlertHistory rows, not SecurityLog rows or summed event_count.
  Total, unacknowledged and high/critical all use the same organization, time,
  rule, severity and acknowledgment filters, before pagination.
- Default: last 24 hours; presets: 72 and 168 hours; all-time is explicit.
  The unchanged UTC helper captures one reference time. Rolling windows include
  both endpoints and exclude future `triggered_at`. All-time includes all stored
  timestamps and is labelled accordingly. Bounded custom windows 1–720 hours
  remain intelligible; malformed filters return 400.
- High/critical means the exact stored alert severity values. Other values retain
  neutral presentation and still count in totals. Rule counters are stored lifetime
  counters, not a recomputation for today. Event timestamps/counts remain untouched.
- Acknowledgment is POST/CSRF and tenant/role scoped. A conditional UPDATE changes
  only an unacknowledged record, retaining the first actor/time on repeated or
  competing submissions. Client busy-state handling prevents repeated submission
  and resets on browser back navigation; it does not replace server checks.
- Snapshot rendering accepts the two existing producer formats. IP addresses and
  nonnegative integer counts are validated. Countries use stored alpha-2 codes or
  decode the existing stored Unicode flag, never infer geography from a name.
  The unchanged local flags.js validates assigned codes and provides a neutral
  fallback. No flag images, remote maps, fonts or other resources are added.
- Display caps: 10 IP/country entries and 20 delivery entries. Delivery totals cover
  all recorded dictionary outcomes beyond that cap. Success requires actual `true`,
  failure actual `false`; missing outcomes are not invented. Configurations, raw
  errors, arbitrary JSON fields, webhook URLs and channel addresses/names are not
  rendered in the new Alert Center. Safe JSON contains only typed display fields.
- IP links use the existing authorized log text-search filter and the alert's
  organization. They explicitly say “Search logs for IP,” not “contributing logs.”
  Historical exact-window reconstruction and exact alert/log linkage are deferred.

## Exact changed files

1. `apps/alerts/views.py`
2. `apps/alerts/presentation.py`
3. `apps/alerts/test_ui3b_authorization.py`
4. `apps/alerts/test_ui3b_interface.py`
5. `templates/alerts/base.html`
6. `templates/alerts/alert_history.html`
7. `templates/alerts/alert_rules_list.html`
8. `templates/alerts/create_alert_rule.html`
9. `templates/alerts/add_channel.html`
10. `templates/alerts/integrations_list.html`
11. `templates/base.html` — Alerts href context only; existing navigation retained.
12. `templates/dashboard/overview.html` — existing Alerts link/context caption only.
13. `static/css/alerts.css`
14. `static/js/alerts.js`
15. `scripts/alerts.test.js`
16. `docs/superpowers/plans/2026-10-29-siem-ui3b1-alerts.md`
17. `docs/alerts-ui-3b1-review.md`

The archive includes authorization.diff (baseline → authorization stage), ui.diff
(authorization stage → final) and combined.diff (baseline → final). These patches
include new files and exclude all prior approved diffs. Apply them in that order
for a complete change; the authorization stage alone is not a UI release.

## Verification

The archive's verification report and raw logs record final execution results.
Focused Django: 178 passed. Compatible Django: 702 discovered, 372 passed and 330
existing PostgreSQL-only skips. Frontend: 67 passed, including five new Alerts
checks and all existing dashboard, heatmap, flag, offline-assets and mobile-nav
checks. No tests were removed, weakened or newly marked skipped. Gate checks,
Django system checks, local static resolution, CSS parsing and whitespace checks
pass. Tests cover both organizations, every mutation, all four roles with and
without superuser status, capability flags, one/both/no memberships, revoked and
deleted memberships, CSRF, unauthorized direct POSTs, context links, count/window
boundaries, malformed filters, pagination, idempotent acknowledgment, safe JSON,
malformed snapshots, delivery outcomes, deletion retention and local resources.

Existing offline runtime and verified assets are reused without dependency
changes. Baseline/source hashes and sealed-preview hashes are rechecked in the
handoff. Backend-3A helpers, models, services, CSP/authentication configuration,
GeoIP, ingestion, Celery and heatmap logic remain unchanged.

## Remaining gaps and separate backend work

- Browser layout, keyboard/touch behavior and console CSP validation still need
  actual rendering at the sizes below. Node DOM contracts are not visual proof.
- PostgreSQL transaction/concurrency, constraints and ingestion coverage remain
  unexecuted here; 330 existing skips are itemized separately in the archive.
- Active AlertChecker has no future-event upper bound in its SecurityLog query;
  the alternate evaluator has one. Alert Center filters triggered_at only and
  preserves existing stored event_count. Reconciling evaluators needs a separate
  backend change; no counting algorithm is silently changed here.
- Both evaluator notification lookups resolve configured channel IDs without an
  explicit organization predicate. Existing rule creation constrains channel
  selection to its organization, so this UI does not add a route to cross-tenant
  configuration. Hardening legacy/out-of-band configurations requires separate
  service review. No evaluator was changed under this UI authorization fix.
- Full incident workflow, exact contributing-log relationships, editing rules,
  distinct spike/pattern algorithms, generic webhook delivery and organization
  selection UI remain unavailable. The active checker does not store a country
  breakdown; this page displays that absence rather than recomputing geography.

## Browser verification checklist (after review, in a separately authorized preview)

- 390px: filters/KPIs/alert rows stack without page overflow; disclosures and
  buttons work by touch. Rules table scrolls inside its labelled region.
- 768px: two-column alert row flow remains readable; tablet drawer, confirmation
  content and table scrolling remain usable. 1440/1920px: shared content width,
  compact rows, aligned headers/actions and no excessive empty card areas.
- Check 1279/1280px navigation breakpoint, Escape/focus containment/scroll locking
  in the existing drawer, focus restoration and desktop navigation visibility.
- With owner/admin/analyst/readonly accounts in both organizations, verify action
  visibility matches direct POST restrictions. Test capable/incapable analysts.
  Test superuser with one/both/no active memberships, revoked membership, explicit
  UUID/slug context and forbidden organization selection. Follow desktop, mobile,
  dashboard, rule/create and integration links without losing authorized context.
- Filter each window, severity, status and rule; compare KPIs with all pages of
  results. Verify zero/one/many alerts, preserved filters, no repeated page params,
  inclusive UTC bounds and future/all-time labels.
- Open snapshot details using keyboard and touch. Check IP text-search wording,
  country names/flags/neutral fallback, exact stored counts, missing summaries,
  failed/unknown delivery outcomes and safely escaped JSON/labels.
- Cancel or confirm acknowledgment/deletion using native disclosure controls.
  Double-click acknowledgment, navigate back, and confirm the original actor/time
  persists. Confirm acknowledgment is never called resolution; rule deletion
  preserves history. CSRF-less POSTs must fail; GET must not mutate state.
- Check visible focus, labelled filters, status text independent of color, live
  busy-state reset on back navigation and existing login/POST logout behavior.
- Check local asset delivery and console CSP; no external requests are required.
  Recheck dashboard/heatmap/flags/API Keys, HTMX updates and mobile navigation.

Stop for independent review. No preview has been prepared or started for UI-3B.1.
