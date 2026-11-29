# UI-3B.2C — Incident creation, list and detail (plan Slice B)

Implements only the approved first usable slice. No incident models, migrations,
integrity guards, manifest, readiness policy, tenant resolver, event counting,
Celery/evaluator or existing alert acknowledgment semantics change. Assignment,
notes submission, more alert linking and lifecycle controls remain unavailable.

## Behavior and authorization

- `create_from_alert(*, actor_user_id, org_id, alert_id, title, description,
  severity)` returns `(incident, created)`. Actor comes from the session, never
  POST data. The explicit organization is checked against a fresh active,
  non-deleted membership and active User. Owner/admin/analyst may create; readonly
  cannot, even with every permission flag set. Existing flags retain their meaning.
  Staff/superuser status grants no incident access or mutation bypass.
- Inside one write transaction, readiness runs first and retains its schema locks.
  User then membership rows use self-only `NO KEY UPDATE`; the source AlertHistory
  row then uses self-only `FOR UPDATE`. Eligibility/source scope is freshly checked
  under those locks. The local wait timeout is three seconds. No related joins
  acquire hidden row locks.
- Creation writes New/unassigned Incident v1, Created activity seq1 and one source
  association. The activity uses the incident's UTC creation timestamp. Raw alert,
  acknowledgment and SecurityLog fields are untouched. A duplicate returns the
  existing scoped incident unchanged. A rare unique violation rolls back the whole
  attempt before one fresh authorized lookup; it never performs another insert.
  Lock/deadlock/serialization conflicts return a safe reload result, not raw SQL.
- Creation requires one organization context. Multi-membership superusers require
  explicit authorized `org` on every view; ordinary union reads retain the existing
  Backend-3A policy and are clearly labelled. Source-alert links always supply a
  canonical authorized organization. Inactive/deleted memberships do not help.
- GET/POST `/incidents/from-alert/<uuid>/`, GET `/incidents/`, GET
  `/incidents/<uuid>/` use existing login, CSRF and session behavior. Successful
  creation/duplicate submission uses PRG to detail. GET never creates data.
  Invalid input is 400; role/explicit-org denial 403; foreign object 404; conflict
  409; incident backend unavailable 503. Anonymous requests use the existing login
  redirect. Method/CSRF checks remain enforced by Django.

## Presentation and integration

The list is all-time, Open by default (New/Investigating), with All/status/severity/
assignee/Mine filters and stable `-updated_at,-id` ordering, 50 records per page.
Filters combine; choose All to include Resolved/Closed. Assignee choices describe
existing assignments only, including retained memberships; no assignment control
is added. Equivalent UUID spellings are canonicalized for query and display.
Counts are Incident/IncidentAlert rows, never alert event_count or SecurityLog KPIs.

Detail shows full incident ID, creation-only content/severity, status, UTC creation
time, initial Created audit and current assignee (initially Unassigned). Linked
source alerts and activity are independently paged at 50 rows. The existing typed
safe alert snapshot/Unicode flags are reused; raw configuration, delivery errors
and arbitrary additional JSON fields are withheld. Stored breakdowns may be
sampled/capped by that approved presenter. IP links are current authorized log
searches, not invented exact contributing-event associations. Source alert rule
history links include the organization, rule and all-time context.

Alert Center performs one scoped batch lookup for incident actions on its current
page. Writers see Create incident for unlinked alerts; all authorized readers can
follow View incident. If incident readiness fails (including SQLite or owner DB
credentials), old Alert Center functionality continues without incident controls.
Desktop/mobile menus gain one Incidents destination. Incident and error-page
contexts retain the validated organization on inherited navigation/recovery links.
The existing mobile drawer, POST logout and all original destinations remain.

The pages reuse FRC primitives and one local scoped stylesheet. Native forms and
disclosures work without new JavaScript. Text is autoescaped/plain, long content
wraps, controls have visible focus and source JSON/description regions can be
focused/scrolled. Creation fields are length/type/enum/NUL validated in both the
HTTP form and service boundary. Sensitive POST parameters and service/view locals
are redacted from Django error reporting; messages/logs do not echo DB internals.
No HTML/Markdown execution, external resources or new dependencies are introduced.

## Verification and review decisions

The archive includes initial failing service/route tests, passing real restricted
PostgreSQL-login tests, exact full-suite logs, responsive/static-delivery contracts,
authorization/full diffs and prior-source/preview preservation hashes. Real two-
connection tests cover distinct-actor duplicate creation, membership revocation
winning the lock race, a genuine unique-key collision and rollback on insert
failure. All approved Slice A integrity and final audit-correction regressions run.

A fresh read-only review identified missing desktop/recovery organization context
and a canonical UUID filter display discrepancy. Both were reproduced and fixed.
The UUID issue was treated as functional filter accuracy within scope, rather
than deferred as a cosmetic detail. The strict mobile menu regression was extended
with the new expected destination; its equality checks and old routes were retained.
An initial method test was corrected to supply CSRF for unsafe requests before
asserting 405; the missing-CSRF 403 regression remains. A fixture field was corrected
to the existing SecurityLog `src_ip` name. No approved test was weakened or removed.

## Remaining limits and browser checklist

No preview, browser, application server or existing database migration is started.
Responsive CSS contracts are checked at 390/768/1440/1920px; pixel-level rendering
and real keyboard/touch/CSP console behavior still require approved browser review.
SQLite and schema-owner application DB credentials intentionally return 503 for
incident pages. A future PostgreSQL preview needs the already required restricted
runtime login/grants and separate approval; this slice does not provision existing
environments. Other prior retention/redaction/owner-bypass limitations remain.

After independent review, check:

1. 390px: one-column list/form/detail, wrapping long titles/IDs/descriptions, no
   horizontal overflow, visible focus, readable source details and usable controls.
2. 768px: two-column filters and stacked detail; drawer scrolling, Escape/focus
   restoration, retained organization and CSRF-protected logout.
3. 1440px and 1920px: four-column filters, balanced detail summary/content, compact
   incident rows and unchanged desktop shell. Confirm explicit org survives links.
4. Owner/admin/analyst create from Alert Center; readonly can read but direct POST
   is forbidden. Test single/multi/no-membership superusers and revoked membership.
5. GET form leaves state unchanged; missing CSRF is 403; successful POST redirects.
   Double submit/different titles returns one unchanged v1 incident and one audit/link.
6. Filters, 50-row pagination, empty states and canonical organization/assignee URLs;
   distinct Open/All states and no unsupported mutation controls.
7. Safe escaped text, offline country flags, withheld raw errors/configuration,
   source alert/archive display and independently scoped log/rule-history links.
8. Dashboard log/Active-alert counts and alert acknowledgment remain independent;
   inspect local asset delivery, network/CSP console, unavailable-backend page and
   organization-preserving error recovery. No external font/CDN/map/flag requests.

STOP for independent review before any browser preview or next slice.
