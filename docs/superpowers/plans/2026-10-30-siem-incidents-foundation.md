# Incident Workflow Foundation Implementation Plan

> **Proposal only.** Stop for independent design/impact review before execution.
> For agentic workers after approval: execute task-by-task using the normal
> executing-plans workflow, with a review gate after each slice. No commits,
> migrations, database access changes, previews or deployment are authorized here.

**Goal:** introduce tenant-bound incident records and history without altering
alert acknowledgment, detection algorithms or original security evidence.

**Architecture:** one new Django app, four focused models, existing membership
scope and role conventions, and atomic revision-checked command services. Plain
server-rendered forms and the existing FRC styles; no permission package or new API.

**Tech stack:** existing Django 5.2.8, PostgreSQL 16, local HTMX/Alpine CSP and FRC
assets. PostgreSQL is required for acceptance of the new integrity/concurrency
guarantees; SQLite previews remain unchanged and incident writes fail closed.

**Spec:** [reviewable design](../specs/2026-10-30-siem-incidents-foundation-design.md).

## Global constraints and approvals

- [ ] Approve operational roles, analyst self-assignment restriction, manager-only
  closure/closed reopening, required transition notes and reopen graph.
- [ ] Approve one incident per alert, no unlink/move/delete and immutable notes.
- [ ] Approve protected-parent deletion/reparenting consequences and supporting
  indexes/constraints on OrganizationMember and AlertHistory.
- [ ] Approve PostgreSQL-only incident availability and a disposable PostgreSQL
  test arrangement; no existing preview may be migrated or repurposed automatically.
- [ ] Decide restricted runtime versus migration-role provisioning before release.
  Do not assume current compose credentials provide append-only tamper resistance.
- Preserve Backend-3A scope/window helpers, all existing permission-flag meanings,
  Django Admin authorization, Celery, GeoIP, ingestion and event counting.
- No source AlertHistory/SecurityLog writes from any incident command. No automatic
  acknowledgment, incident resolution, notifications or rule evaluation.
- New migration files only after schema review; no edits to old applied migrations.
- No new dependency, CDN, font, tile, attachment or rich-text renderer.
- Further commits/pushes/merges/deployments remain prohibited unless separately
  authorized. Test/setup commands below are future instructions, not executed work.

## Review focus

1. Membership/user revocation or assignee identity change between validation and
   commit: fresh locked validation, no inherited access through assignment (B/C).
2. Duplicate create/link/comment and stale status forms: no duplicate incidents,
   lost notes, silent overwrites or orphan records (B/C/D).
3. Trusted-admin hard delete/reparent and role/active changes: preserve history
   without blocking ordinary revocation; declare protected-delete consequences (A).
4. Secrets/XSS in titles, notes, alert summaries or database errors: autoescape,
   typed audit fields only, sensitive POST reporting and safe errors (B/C/E).
5. Unsupported/partially migrated database or owner-level runtime credentials:
   no weaker write fallback, no false SQLite/DBA audit claims (A/F).

## Planned file map (not files created in this phase)

| Future file | Responsibility |
| --- | --- |
| `apps/incidents/apps.py`, `models.py` | App registration and the four specified models |
| `apps/incidents/readiness.py` | Incident-only vendor/guard admission; safe 503 if unavailable |
| `apps/incidents/services.py` | Small explicit atomic commands; no generic state-machine engine |
| `apps/incidents/forms.py`, `views.py`, `urls.py` | Scoped validated input, read pages and POST-only handlers |
| `apps/incidents/tests/test_models.py`, `test_services.py`, `test_authorization.py`, `test_views.py`, `test_concurrency.py` | Portable contracts plus genuine PostgreSQL integrity/race coverage |
| `templates/incidents/list.html`, `detail.html`, `create_from_alert.html` | Native responsive list/detail/creation flow |
| `static/css/incidents.css`, `scripts/incidents.test.js` | Scoped density/accessibility contracts and local behavior tests |
| New migrations under `apps/organizations/`, `apps/alerts/`, `apps/incidents/` | Reviewed support keys, new tables, scope FKs and integrity guards |
| `config/settings.py`, `config/urls.py` | App/route registration after guard migration readiness is established |
| `templates/alerts/alert_history.html`, narrowly scoped `apps/alerts/views.py` additions | Create/read association links only; batch lookup, preserve old semantics |
| `templates/base.html`, `templates/partials/mobile_navigation.html` | One Incidents destination using existing authorized context, no shell redesign |

Do not register mutable incident/audit models in Django Admin. Extra exports,
search engines, background processing, assignment notifications, metadata editing,
manual incident creation without an alert and bulk linking are outside this plan.

## Slice A — reviewed persistence and database guards

**Deliverable:** four empty tables and tested integrity, without UI exposure.

**Interface:** Incident, IncidentAlert, IncidentNote and IncidentActivity exactly as
specified; `require_incident_backend(using='default')` either admits the supported,
guarded schema or raises a safe incident-unavailable result mapped to 503.

- [ ] Write failing model/migration tests: permitted field shapes, UUID IDs,
  current-cycle timestamp checks, positive versions/sequences, unique alert link,
  note uniqueness and protected FK behavior. Raw FK bypass must fail across two orgs.
- [ ] Add models and only the reviewed new migration chain: parent support keys,
  four tables, extra scope FKs, identity and immutable-table guards. Verify actual
  database constraints, not only Model.clean. Check migration state matches models.
- [ ] Exercise UPDATE/DELETE/bulk/raw SQL attempts on audit/note/link rows and
  runtime TRUNCATE/DDL denial under a restricted test role; actor/assignee identity
  reparent must fail. Role/active/deleted membership updates must still succeed.
- [ ] Test hard deletion of referenced member/user/org/alert and AlertRule cascade,
  while existing rule soft deletion and alert acknowledgment still work. Require
  explicit sign-off on the resulting ProtectedError behavior.
- [ ] Verify generic 503 for unsupported/missing guards; unrelated approved pages
  still work. Review SQL plans/index size, parent index construction/validation,
  lock timeouts and role grants against PostgreSQL 16.
- [ ] Test forward migration on a disposable copy with representative old rows:
  no old data changes. Empty rollback works; populated history rollback refuses
  destructive reversal. No schema operation against an existing sealed preview.

## Slice B — first usable implementation: create from alert, list and detail

**Deliverable:** a writer can create one New, unassigned incident from an authorized
alert, and all active member roles can read it and its initial activity/link.

**Command interface, inside `apps/incidents/services.py`:**
`create_from_alert(*, actor_user_id, org_id, alert_id, title, description, severity)`
returns the authorized Incident and whether it was created. Trusted actor is passed
from the session; organization/source IDs are still revalidated. Domain errors
distinguish permission, unavailable, invalid input and conflict without raw details.

**Future routes:** GET/POST `/incidents/from-alert/<alert_id>/`; GET
`/incidents/`; GET `/incidents/<incident_id>/`, all using validated `org` context.

- [ ] First write failing two-org HTTP/service tests for owner/admin/analyst and
  readonly, all flags true/false, inactive/deleted memberships, inactive User,
  staff-only and superuser with one/both/neither memberships. Invalid/duplicate/
  foreign org selections and direct POSTs must not create any state/activity.
- [ ] Implement existing scope resolution plus locked membership/role validation,
  then creation of Incident v1, one Created activity and one IncidentAlert.
  Return the existing scoped incident on duplicate source alert; do not reopen it.
- [ ] Test atomic rollback on activity/link failure and concurrent creation from
  the same alert using two PostgreSQL connections: exactly one incident/link/
  Created activity survives, including when titles differ. No orphan on conflict.
- [ ] Add forms with plain text bounds and explicit incident severity confirmation,
  GET creation form only, POST/CSRF mutation, PRG feedback and safe error reporting.
  Mark submitted free-text parameters sensitive; logs/audit must lack sentinels.
- [ ] Add scoped 50-row list with Open/All/status/severity/assignee/mine filters and
  stable updated-time/ID ordering; detail with source association and initial audit.
  Count incident/link rows accurately; do not copy alert event_count into totals.
- [ ] Prove source AlertHistory acknowledgment, details, severity, timestamps,
  notification results and SecurityLog rows are unchanged. Existing event and
  dashboard Active alerts counts remain unchanged after incident creation.
- [ ] Review this slice before assignment/status work. Do not expose unsupported
  controls or apply migrations to a browser preview as part of this implementation.

**First-slice acceptance:** zero/one/many and two-org reads; cross-org/create denial;
valid and missing CSRF; unsupported backend 503; precise initial model rows; clean
idempotent retry/race outcome; no evidence mutation; safe rendering; all prior
authorization/counting/frontend regressions pass. PostgreSQL constraints and races
must actually run, not be reported passed because SQLite skipped them.

## Slice C — additional alerts, assignment and notes

**Keyword-only commands:** `link_alert(*, actor_user_id, org_id, incident_id,
alert_id, expected_version)`; `assign_incident(*, actor_user_id, org_id, incident_id,
assignee_member_id, expected_version)` where assignee_member_id may be null;
`add_note(*, actor_user_id, org_id, incident_id, submission_uuid, body,
expected_version)`. Each returns the current Incident; add_note also returns the
accepted/existing IncidentNote. Add explicit POST routes under the detail.

- [ ] Pin manager-versus-analyst assignment cases from the design matrix, including
  readonly/foreign/inactive/deleted/disabled targets and revocation races. Stale
  permission flags and assignment must never grant access or mutation rights.
- [ ] Implement the documented lock order, NO KEY UPDATE user/member locks, self-only
  locking, three-second timeout and expected-version behavior.
  Same-link/same-assignee is a no-op; link to a different incident is 409. Link/
  assignment changes are forbidden after resolution until reopening.
- [ ] Test two simultaneous cases claiming one alert, conflicting assignments,
  duplicate/stale forms, member/User deactivation, and a manager reassigning away
  from an assignee whose simultaneous command waits on the incident. Verify FK
  KEY SHARE does not recreate the old-assignee deadlock. One
  authorized serialization wins; no lost updates or unlogged partial state.
- [ ] Add comment notes, version/activity append and exact scoped submission-UUID
  replay checks. Concurrent identical note submissions yield one note/activity;
  differing content/key collisions yield a safe conflict, not another user's note.
  Comment-only replay after closure returns the committed note without a write;
  revoked/readonly actors still fail authorization.
- [ ] Test HTML/script/URL/control-character input, limits and secret-like markers.
  Note bodies remain escaped, unchanged and out of Activity fields/application logs.
  No user-editable audit identity or arbitrary JSON payload is accepted.
- [ ] Add eligible-member selector, self-claim/unassign controls and former/ineligible
  assignee state. Build paged linked-alert investigation with safe snapshot reuse;
  no edit, unlink, implicit source-log relationship or assignment email side effect.

## Slice D — transactional state changes and reopening

**Command:** `transition_incident(*, actor_user_id, org_id, incident_id,
target_status, reason_body, expected_version)`; produces current state plus one
typed status activity and required immutable reason note, atomically.

- [ ] Table-drive every allowed edge and every other status pair against all roles
  in both orgs. Require resolution/closure/reopen notes exactly as specified.
- [ ] Implement explicit commands/confirmations, current-cycle timestamps and
  sequence/version checks; old cycle activity/notes remain intact after reopening.
- [ ] Test concurrent resolve/reopen/close, stale status pages, rollback when note
  or activity insertion fails, double POST and revoked actor. A conflict returns
  409 without overwriting the other action; no silent automatic retries. Lifecycle
  reason notes have server-generated IDs and no comment-submission UUID replay.
- [ ] Prove Closed read access persists, notes/links/assignment cannot change while
  closed, and no deletion or evidence/acknowledgment change accompanies lifecycle.

## Slice E — responsive UI integration

- [ ] Implement the approved list/detail wireframe with shared dark FRC primitives,
  semantic incident badges distinct from alert severity, UTC timestamps, labelled
  forms, native disclosures/confirmations and visible focus. Timeline ordering is
  Activity.sequence; use joined note text, never raw structured payload HTML.
- [ ] Add create/already-linked actions to Alert Center and one menu destination
  to existing desktop/mobile navigation. Preserve validated org context on every
  link/form, paginated filter and HTMX update. Avoid a per-alert incident lookup.
- [ ] Test zero/one/many, long title/note, missing/ineligible assignee, deleted source
  rule, sparse detail summaries, offline flags and safely escaped copied log text.
- [ ] Verify contracts and then actual rendering at 390/768/1440/1920px in a
  separately approved environment. Include focus/Escape/history/touch, no overflow,
  CSP console/network and all existing dashboard/mobile/Alert Center functionality.

## Slice F — final security and migration acceptance

- [ ] Run the new model/service/view/authorization suites against disposable PG16,
  plus TransactionTestCase multi-connection races and runtime-role DML/DDL checks.
  Tests must include missing/disabled guards and deployment-role ownership risks.
- [ ] Run applicable existing alerts/organizations/logs/dashboard/core regressions
  and frontend/offline suites. Report existing PostgreSQL skips separately from
  actually executed incident guarantees; do not remove/weaken tests to pass.
- [ ] Verify scoped query plans and bounded list/timeline reads; compare all old
  evidence and dashboard counters before/after each incident operation.
- [ ] Produce separate schema/guard, service/authorization and UI diffs for review,
  with rollback evidence, role matrix and test logs. No production migration or
  preview preparation before independent review and explicit approval.

Future verification entry points use the repository's established runner, e.g.
`rtk python manage.py test apps.incidents.tests --noinput` in the approved disposable
PostgreSQL setup and `rtk node --test scripts/incidents.test.js` locally. Do not run
these against the normal configured development/production database without
checking its isolation; no new environment or commands are executed in UI-3B.2A.
