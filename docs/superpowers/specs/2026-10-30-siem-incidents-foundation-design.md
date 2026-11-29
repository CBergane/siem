# UI-3B.2A — Incident workflow foundation: design and impact review

**Status:** proposal for independent review; no implementation or migrations authorized
by this document. Inspected the local dirty `refactor/siem-modernization` worktree,
including approved Backend-3A and UI-3B.1a changes. No GitHub-default assumptions.

Companion [implementation slices and acceptance tests](../plans/2026-10-30-siem-incidents-foundation.md).

## Recommendation and decisions requiring approval

Add a small `apps/incidents` domain using the existing Django membership, form,
transaction and offline UI conventions. Keep incident work separate from alert
acknowledgment, rule evaluation and SecurityLog evidence.

| Proposed decision | Recommendation / effect |
| --- | --- |
| Operational permissions | Owner/admin/analyst manage open incident work; readonly reads only. Do not overload `can_create_alerts` or add permission flags. Managers close and reopen closed incidents; analysts can reopen resolved incidents. |
| Assignment | Owner/admin assign or unassign any eligible same-org member. Analysts claim an unassigned incident, retain their own assignment or unassign themselves; no stealing/reassigning another member's work. Assignment never grants access. |
| Alert ownership | Many alerts per incident, but each AlertHistory record belongs to at most one incident. No unlink, reassignment, merge or deletion in the foundation. Corrections use a note; changing this rule needs review. |
| Audit versus notes | Four models: Incident, IncidentAlert, IncidentActivity and IncidentNote. Free text belongs in Note, not in the audit payload. |
| Retention | Preserve incidents/links/notes/activity; use protected relationships. Hard deletion and identity reparenting of referenced organizations, alerts or memberships will be blocked. This changes existing trusted-admin deletion/reparenting behavior and requires explicit approval. |
| Database guarantee | PostgreSQL 16, as declared in `podman-compose.yaml`, is the acceptance target for integrity/concurrency. Incident endpoints fail closed with 503 on unsupported SQLite, before querying incident tables. Existing SQLite preview functionality is unchanged. A later incident browser preview needs separately approved PostgreSQL isolation or reviewed SQLite parity. |

These are new workflow policy proposals, not claims about existing permissions.
Independent review must approve or amend them before schema/service work starts.
No platform-wide organization-active/deletion policy, Django Admin authorization
change, new global superuser read capability or parallel permission framework is
proposed. Protected-reference effects are called out separately above.

## Local inventory and reuse

| Current local source | Actual capability / reuse |
| --- | --- |
| `apps/alerts/models.py` | AlertRule holds detection settings/cooldown/counters; AlertHistory holds organization, rule, trigger time, severity, count, details, delivery results and acknowledgment actor/time. There is no incident, assignment, resolution or notes model. |
| `apps/alerts/views.py`, `urls.py` | Existing scoped reads, POST/CSRF acknowledgment, idempotent first actor/time, rule/channel mutations. Writer roles are owner/admin/analyst; only rule management additionally uses `can_create_alerts`. Preserve every existing behavior. |
| `apps/alerts/services/alert_checker.py`, `evaluator.py`, `tasks.py` | Producers create alerts and notification outcomes. They store summaries, not exact contributing SecurityLog IDs. No incident hooks, auto-resolution or evaluation/schedule changes. |
| `apps/alerts/presentation.py` | Typed safe alert snapshot, withheld configuration/errors, validated IPs/country display. Reuse for linked-alert investigation; never render arbitrary raw JSON as HTML. |
| `apps/organizations/scope.py` | `security_org_ids(request)` requires active, non-deleted memberships, validates explicit UUID/slug, forbids implicit multi-membership superuser aggregation. Ordinary membership-union reads remain. Reuse unchanged on every incident read and mutation. |
| `apps/organizations/models.py` | UUID Organization/OrganizationMember; owner/admin/analyst/readonly; persisted permission flags; role defaults applied only on creation. Assignment targets must be memberships, not a global User selector. |
| `apps/organizations/views.py` | Settings retain separately approved superuser bypasses. Do **not** reuse `_resolve_org`/`_can_manage` for incident data. |
| `apps/core/models.py` | UUID/timestamp mixins are reusable. BaseModel includes soft deletion; instance delete and queryset deletion differ. Do not inherit its deletion behavior for incident history. |
| `apps/logs/models.py` | Tenant-bound SecurityLog with raw evidence, timestamp and metadata. No trustworthy alert-to-specific-log relation. Leave records, ingestion and classification untouched. |
| `apps/ingest/models.py`, `test_receipt_service.py` | Existing explicit database constraints, transactional outcomes and PostgreSQL multi-connection race tests are useful patterns, not an incident audit store to reuse. |
| `templates/alerts/`, `static/css/siem-ui.css`, navigation/flags | Existing dark cards, tables, forms, badges, native disclosures, focus, POST logout and local assets. No new framework or CDN. |
| Existing authorization/consistency tests | Reuse two-org fixture patterns and regressions in alerts, organizations, dashboard and core. Current notifications/intelligence/dashboard model modules contain no alternative incident workflow. |

## Proposed models

```mermaid
erDiagram
    Incident ||--o{ IncidentAlert : contains
    AlertHistory ||--o| IncidentAlert : linked_once
    Incident ||--|{ IncidentActivity : versions
    IncidentActivity ||--o| IncidentAlert : records_link
    Incident ||--o{ IncidentNote : contains
    IncidentNote o|--o| IncidentActivity : referenced_by
```

Every relationship above is constrained to one organization. SecurityLog has no
new relationship: exact contributing logs are not stored by the alert producers.

All incident identifiers are UUIDv4 primary keys. URLs use the full UUID; UI may
display a shortened `INC-…` label with full-ID copy access. A shortened label is
not a unique key. No global sequential counter, MAX+1 allocation or tenant-volume
disclosure. All timestamps are server-generated, timezone-aware UTC; sequence,
not wall-clock ordering, orders the audit timeline.

### Incident — mutable current workflow state

Reuse UUIDModel and TimeStampedModel, **not** BaseModel/SoftDeleteModel.

| Field | Proposed definition |
| --- | --- |
| id | UUID PK, generated server-side, immutable |
| organization | Organization FK, non-null, PROTECT, immutable |
| title | CharField(255), trimmed, nonempty |
| description | TextField, blank allowed, plain text; 20,000-character bound |
| severity | Required enum low/medium/high/critical, analyst-selected incident priority |
| status | Enum new/investigating/resolved/closed; default new |
| created_by_member | OrganizationMember FK, non-null, PROTECT, immutable |
| assignee_member | Same-org OrganizationMember FK, nullable, PROTECT |
| version | PositiveBigInteger, starts at 1; increments once per state-changing command/activity |
| created_at / updated_at | Server UTC; update time explicitly advanced inside every command |
| resolved_at / closed_at | Nullable UTC, current resolution/closure cycle only |

No delete/archive API. Closed incidents remain readable/searchable. Foundation
title/description/severity are set at creation; editing them is deferred until
content-revision/audit policy is reviewed. Incident severity can be prefilled from
a supported alert severity, but must be confirmed; unknown alert severity requires
an explicit selection. Neither severity nor creating an incident confirms an attack.

### IncidentAlert — durable evidence association

UUID PK; organization FK PROTECT; incident FK PROTECT; alert FK to AlertHistory
PROTECT; activity OneToOne FK to the creation/link activity, PROTECT. All non-null.
Linked actor/time come from that immutable activity, avoiding duplicate mutable
attribution fields. UNIQUE(alert_id) enforces one incident per alert; multiple
IncidentAlert rows may reference one incident. No unlink/update/delete API.

Creating from an already-linked alert returns the existing authorized incident,
without acknowledgment, reopening or a second incident. Additional alerts can be
linked only while New/Investigating. A link to a different incident returns 409;
it never silently moves evidence, including when the old incident is closed.

### IncidentNote — immutable free text outside the audit ledger

UUID PK; organization FK; incident FK; author_member FK; purpose enum
comment/resolution/closure/reopen_reason; body plain text, 1–20,000 characters,
nonblank after whitespace validation, no NUL; preserve submitted whitespace;
created_at UTC. All FKs PROTECT and required. No edits/deletes in the
foundation; corrections are new notes. A server-rendered note UUID also serves
as its submission identity **for comment notes only**: retries must match incident,
actor, purpose and exact body. Same UUID with a different request returns a generic
409; never disclose a foreign note. Authorization is checked before replay.
Transition reason-note IDs are generated inside the command; lifecycle retries use
expected_version and return 409 if stale, with no second note/activity.

Resolution/closure/reopening reasons are notes, so activity can refer to them
without duplicating free text. Notes may contain sensitive analyst content even
when correctly escaped: show guidance to redact credentials, cap length, do not
log submitted text and do not claim automatic secret detection. Administrative
redaction/retention is a separate decision, not an unadvertised deletion route.

### IncidentActivity — append-only structured audit

UUID PK; organization FK; incident FK; actor_member FK; trusted
actor_user_id_snapshot (BigInteger, matching the local User PK type),
actor_role_snapshot (owner/admin/analyst enum captured from membership); sequence
PositiveBigInteger; created_at UTC; kind enum below. Optional typed fields:
alert FK, previous_assignee/new_assignee member FKs, from_status/to_status enums,
and note OneToOne FK. FKs PROTECT. No arbitrary JSON, titles, descriptions,
request bodies, credentials, URLs, IP/log payloads or free-text reasons.

| kind | Required payload / allowed optional fields |
| --- | --- |
| created | alert = initial source alert; to_status = new; remaining payload null |
| alert_linked | alert only |
| assignment_changed | previous/new member IDs, including null for unassignment; different values; at least one non-null |
| status_changed | from/to statuses; required note for resolving, closing or reopening; note null for New→Investigating; no alert/assignment payload |
| note_added | note only, purpose comment |

UNIQUE(incident, sequence); sequence equals the incident revision produced by that
command. Creation writes Incident v1, Created activity seq1 and the initial link
in one transaction. That single Created event audits the initial association.
Other state-changing commands append exactly one event and advance version once.
No-op assignment/link requests produce no event or revision. Display actor names
through authorized same-org references, with a former-member fallback; never
accept actor identity from a POST or snapshot names/emails into audit fields.

## State machine and authorization matrix

Allowed edges only:

`New → Investigating → Resolved → Closed`

`Resolved → Investigating` and `Closed → Investigating` are explicit reopen actions.
No New→Resolved/Closed, Investigating→Closed, reverse-to-New or silent reopen.

| Operation | Owner/admin | Analyst | Readonly |
| --- | --- | --- | --- |
| List/detail/notes/activity/linked-alert read | Yes | Yes | Yes |
| Create from authorized alert | Yes | Yes | No |
| Link another same-org alert, New/Investigating | Yes | Yes | No |
| Assignment, New/Investigating | Any eligible member/unassign | Claim unassigned/self; unassign self | No |
| New→Investigating | Yes | Yes | No |
| Investigating→Resolved, resolution note required | Yes | Yes | No |
| Resolved→Closed, closure note required | Yes | No | No |
| Resolved→Investigating, reopen reason required | Yes | Yes | No |
| Closed→Investigating, reopen reason required | Yes | No | No |
| Comment on New/Investigating/Resolved | Yes | Yes | No |
| Comment/link/reassign while Closed | Reopen first | No | No |
| Delete, unlink, edit history | No | No | No |

Every Yes requires the actor's active, non-deleted membership in the selected
organization and an active user. Superusers/staff get exactly their membership
role here, with no global Django permission bypass. Existing flags retain their
documented meanings: `can_create_alerts` controls rules, not incidents. Stale true
flags never empower readonly users; flags in another organization do not help.

Assignee eligibility: same organization, active/non-deleted membership, active
User and owner/admin/analyst role. Assigning readonly, foreign, inactive/deleted
or disabled users is forbidden, including by managers/superusers. Revocation or
demotion after assignment preserves the reference, displays “no longer eligible”
and grants no access; reassignment is an explicit audited command. Being assigned
is not required to resolve; the resolving actor is recorded independently.

All writes use the existing membership/role conventions in one small incident
service, not new flags, groups, policy packages or a generic permission engine.
Use security_org_ids first; target lookup is additionally scoped to its returned
IDs. Unauthorized explicit org selection is 403; a foreign object is 404; a valid
tenant object's role-denied mutation is 403; malformed input or an ineligible/foreign assignee 400 (generic field error, no target details); stale revision,
invalid transition or conflicting link 409. Anonymous HTML requests retain login
redirects. Creation requires one unambiguous authorized org context; ordinary
multi-org list reads retain the existing authorized union. A superuser with
multiple memberships must explicitly select an org on every read/write.

Resolved sets resolved_at and clears closed_at; Closed retains resolved_at and
sets closed_at. Reopening clears both current-cycle timestamps and changes status
to Investigating; previous cycle times/reasons remain in immutable activities and
notes. Resolve/close/reopen never acknowledge alerts or mutate evidence.

## Transactions, concurrency and audit guarantees

Every command runs in one transaction: fresh authorization/eligibility checks,
locked current state, revision check, domain rows/state update and activity append.
Failure of the audit insert or any constraint rolls back the entire command.
Capture one UTC time per command for state/note/activity timestamps. Views/forms
only call these commands; no ModelForm.save shortcut, signals as the
sole audit mechanism, automatic worker mutation or editable incident admin.

Require expected_version for existing incident writes. Under select_for_update,
compare with the locked Incident version; stale requests return 409 and require
refresh, never blind overwrite/retry. Set updated_at explicitly on queryset
updates. Repeated status requests with an old version are conflicts, not new
history. Note UUID retries are recognized after fresh scope/role authorization and before
revision rejection, comparing against the immutable stored note. Returning that
already-committed result is permitted even after closure; no note is changed.
Revoked/readonly actors cannot replay a mutation. New notes still require an
eligible current status. Same-link/same-assignee no-ops are checked after current
state/revision eligibility, without duplicate activity.

Lock order for all commands: User rows (actor/candidate, sorted PK), relevant
OrganizationMember rows (sorted UUID), existing Incident, then AlertHistory rows
(sorted UUID). User/member queries must use PostgreSQL FOR NO KEY UPDATE
(`select_for_update(no_key=True, of=("self",))`); Incident/alert queries use FOR
UPDATE on self only. Use separate base-table queries, not locking select_related
joins that could acquire stronger or nullable-side locks implicitly.

These user/member locks serialize eligibility/role/active changes while permitting
the FK KEY SHARE checks needed by concurrent audit inserts. In particular, a
manager reassigning away from Bob must not wait on Bob's membership merely because
Bob's command is waiting on the same incident. Ordinary FOR UPDATE member locks
would create that cycle through Activity.previous_assignee. The previous assignee
needs no separate eligibility lock when removing its reference; the weaker
user/member locks above are mandatory, not an optional optimization. See the
[Django 5.2 locking API](https://docs.djangoproject.com/en/5.2/ref/models/querysets/#select-for-update)
and [PostgreSQL 16 row-lock conflict rules](https://www.postgresql.org/docs/16/explicit-locking.html#LOCKING-ROWS).

Pre-read assignee user IDs only to select locks; recheck membership identity,
user activity, role, org and deletion under those locks. Reject an identity change
instead of taking out-of-order locks. Concurrent revocation either wins before
authorization or waits until the authorized command commits; a later revocation
never leaves access through assignment. Set a local three-second lock timeout.
Deadlock (40P01), serialization failure (40001) or lock timeout (55P03) rolls back
the whole command and returns a safe 409/reload outcome; never blindly retry a
lifecycle action or log raw database error details.

Create-from-alert has no existing incident lock: lock users/members, then source
alert; check its existing link; create the new incident/activity/link atomically.
If already linked, return the scoped incident without locking/mutating it after
the alert lock. This avoids a cycle with link-to-existing commands. Two concurrent
creations serialize on the alert and the unique alert link. An unexpected unique
violation rolls back the whole creation before a fresh scoped lookup; it must not
leave an orphan incident or catch IntegrityError inside a broken transaction.

Audit guarantee: every accepted service command is atomic with its activity;
database guards prevent rewriting existing activity/note/link rows. This is not
event sourcing, WORM storage or cryptographic non-repudiation. Arbitrary privileged
SQL outside approved services is not automatically audited. Restrict runtime DB
credentials and keep migration/owner credentials separate; a schema-owner/DBA can
disable guards. No hash chain or external audit infrastructure is added here.

## Constraints, indexes and deletion impact

- Incident CHECKs: allowed status/severity, version≥1, nonempty trimmed title,
  description length≤20,000, correct timestamp shape per status; closed_at≥resolved_at.
- Activity CHECKs: kind/field shape from the table, positive sequence, allowed
  transition pairs and required note presence. Service validates note purpose,
  author and semantic correspondence. Unique note reference prevents reusing one
  note for multiple activities.
- Tenant equality needs more than model clean or filtered forms. Proposed
  PostgreSQL composite FKs use (organization_id, id) support uniqueness on
  OrganizationMember, AlertHistory and Incident. Every member/alert/incident FK
  in new records must match the record's organization. Activity's note must also
  match incident, using (org, incident_id, note_id) against Note's support key.
- IncidentAlert additionally binds (org, incident_id, alert_id, activity_id) to
  Activity's matching unique support key. The activity actor/time is the link's
  actor/time, so attribution cannot drift between duplicated fields.
- New immutable-table triggers reject UPDATE/DELETE on Activity, Note and
  IncidentAlert, including queryset/bulk/raw paths; runtime role cannot TRUNCATE,
  alter or drop those tables. These protect existing rows, not arbitrary manual
  state writes outside the service guarantee described above.
- Incident identity (id/org/creator) cannot change. Referenced membership's
  organization/user identity cannot change; role, active and deleted status may.
  Composite FKs block tenant reparenting; a targeted membership identity guard
  also prevents historical actor/assignee attribution changing to a different user.
- PROTECT plus database foreign keys prevent parent hard deletion. Existing
  instance soft deletion remains possible; historical links still reference the
  retained row and UI labels it unavailable/archived as needed. User hard deletion
  can be blocked through its protected membership references. AlertRule hard
  deletion can be blocked through its cascade to a linked AlertHistory. Normal
  existing acknowledgment and rule soft-delete behavior remains unchanged.
- Existing trusted admin can still edit other alert fields; this design does not
  silently turn all historical evidence into a globally immutable vault. Incident
  code treats it as read-only and never infers exact logs from summary data.

Initial query indexes: Incident(org,status,-updated_at,-id),
Incident(org,assignee_member,status,-updated_at,-id), IncidentAlert(incident,id),
and unique Activity(incident,sequence) for paged timeline. Include the support
unique keys needed by composite FKs; avoid duplicating equivalent automatic FK
indexes. Add severity/search indexes only after actual query plans warrant them.
New Note/activity indexes operate on new tables; the additional AlertHistory
support index can be large and is a deployment cost requiring review.

## Migration and rollback proposal — no files created

After approval, migrations would: (1) add/validate supporting parent uniqueness,
(2) create the four empty incident tables with portable checks/indexes,
(3) add PostgreSQL scope FKs, identity/append-only guards and runtime grants.
Use reviewed database/state separation for supplemental SQL constraints; do not
modify old applied migrations or pretend Django model clean enforces DB tenants.
Declare PostgreSQL as the feature's required vendor, as existing ingest ledgers do.
An incident-specific readiness check must verify the supported vendor and required
guard migrations/constraints/triggers before admitting incident commands; absent
guards return a generic 503, never an unprotected fallback. It must not disable
existing non-incident pages. The local compose file supplies the same POSTGRES_USER
to database bootstrap and the app URL, so it does not demonstrate restricted
runtime/migration role separation. That operational approval is a release gate.

Production-sized parent indexes require concurrent construction in a separate
non-atomic migration, validation of index validity, then constraint attachment.
New-table DDL and guards can be transactional; fail closed if any step is absent.
Budget lock timeouts; inspect actual PG16 plans/constraints in disposable tests.
No data migration/backfill or auto-conversion of historical alerts is needed.
Existing organization/member/alert rows retain their values.

Before any use, rollback may drop the empty new tables/guards and unused support
constraints in dependency order. After records exist, normal rollback disables
incident entry points and leaves tables intact. Dropping populated history is
explicitly destructive: refuse automatic reversal, require an export/retention and
restore plan plus separate approval. No table-drop “rollback” or deletion of old
AlertHistory/SecurityLog evidence is an acceptable release shortcut.

## Views and focused UI wireframe

Server-rendered Django pages/forms, local styles and optional existing HTMX;
all mutations POST-only with CSRF, no new JSON APIs required initially.
Mark note/title/description/reason POST fields sensitive for error reporting.
Never log request bodies or raw database exception detail; return generic errors
with a request ID and log only safe error category/constraint name.

- **List:** header “Incidents”, authorized organization context, Open/All status,
  severity and assignee/mine filters; exact filtered result count and 50-row paging.
  Default Open = New/Investigating, all time, so old open incidents are not hidden
  by a 24h window. Rows: ID/title, incident severity, status, assignee (including
  ineligible marker), updated UTC and linked-alert count. Preserve all filter/org
  parameters. No server filter, alert/event KPI mixing or invented incident counts.
- **Create from alert:** existing Alert Center action for writer roles; existing
  association becomes a read link. Prefill title/description from safe labels and
  supported severity only; operator confirms. Source alert and organization are
  server-validated. Incident starts New, unassigned; alert acknowledgment unchanged.
- **Detail desktop:** header full/copyable ID, title, org, severity/status and
  updated UTC. Main column: description, linked alerts, note composer and ordered
  activity timeline. Rail: current assignee and permitted transition controls.
  Each significant transition uses a native confirmation/reason form. A stale
  version explains the conflict and offers reload instead of overwriting.
- **Detail mobile 390/768px:** one column with summary/actions first; disclosure
  sections for linked-alert investigation and technical metadata; native table
  scroll if necessary. 1440/1920px use existing max-width/sidebar patterns.
  Keep 44px controls, visible focus, labelled inputs and status text beyond color.
- **Timeline:** page by sequence, newest first; machine-generated activity text
  plus joined note body, autoescaped as plain text with preserved whitespace.
  No HTML/Markdown execution, attachments, raw config or webhook/error dumps.
  Reuse safe alert snapshot/Unicode flags for linked alerts; logs links remain
  explicitly labelled current authorized searches, not exact incident evidence.

Closing freezes workflow writes except the explicit permitted reopen action.
Original alert acknowledgment remains a separate Alert Center action. Resolving,
closing or reopening does not acknowledge alerts, rewrite their severity/details,
change SecurityLog counts or run notifications/evaluators.

## Delivery boundary and unresolved impact

The companion plan defines an initial create/list/detail slice, followed by
assignment/notes, then status lifecycle and responsive integration. Every slice
needs two-org role/direct-POST tests and genuine PostgreSQL integrity/race tests.
Existing SQLite skips are reported, never treated as proof of these guarantees.

Review must decide the proposed role/reopening/one-incident-per-alert rules,
protected-reference/identity consequences, immutable-note retention policy and
PostgreSQL-only write support. Runtime DB-role ownership is not verified by this
local design review; operational privilege separation must be checked before
claiming tamper-resistant production auditing. No implementation should start by
silently choosing weaker DB guards or changing old authorization/evidence semantics.
