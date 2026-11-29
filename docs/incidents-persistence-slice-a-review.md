# UI-3B.2B — Incident persistence and integrity review

Scope: **Slice A only** of the approved incident foundation design. No incident
views, routes, forms, admin registration, command services, notes submission,
assignment/lifecycle workflows, alert evaluation or UI changes are included.
Existing approved dirty work is retained; this is an incremental change against
that work, not against Git HEAD. No production or existing preview DB is migrated.

## What changed

Four PostgreSQL-only UUID models implement the approved fields:

- Incident: immutable organization/creator/ID, title/description, severity/status,
  optional membership assignment, positive revision and current-cycle timestamps.
- IncidentAlert: durable association, unique alert and activity; multiple alerts
  may belong to one incident. No association update/delete operation.
- IncidentActivity: typed actor-ID/role snapshot, sequence and structured payload;
  no free-text/JSON/credentials in the audit fields.
- IncidentNote: immutable plain text with a bounded body and explicit purpose.
  No real note-writing workflow is exposed. Redaction, retention, correction and
  privileged restoration policy remain separate future work.

New parent uniqueness on `(organization_id,id)` supports 13 composite foreign
keys. Those bind every membership/incident/alert reference to the row's tenant,
bind notes to the same incident, and bind each association to the exact alert,
incident and activity. These supplement ordinary Django FKs and `PROTECT` behavior.
No SecurityLog relationship or copied evidence is introduced.

Database checks cover enum/payload shape, nonblank/length bounds, UUIDv4 IDs,
finite timestamps, state timestamp shape, positive revisions and unique sequences.
`ALWAYS` triggers reject activity/note/link UPDATE and DELETE, including raw SQL.
Identity guards preserve incident attribution and referenced membership identities.
An eligibility helper locks the current User then membership with `NO KEY UPDATE`,
revalidates identity/activity/role and serializes first-reference/reparent races.
Revocation or role changes after a committed reference remain possible.

Deferred constraint triggers require a contiguous `1..version` activity ledger,
an initial Created record and association, attribution/purpose for every note,
and current status/assignee agreement with the last relevant activity. State,
note, activity and link changes therefore belong in one future service transaction.
Ordinary direct `Incident.objects.create()` without its activity/link cannot commit.
Concurrent conditional updates using the same expected revision admit one winner.
No business command or lifecycle authorization API is implemented here.

## Migration order and recovery

1. New alerts/organizations migrations build supporting indexes concurrently,
   then attach the unique constraints. No previously existing migration is edited.
   These two migrations are non-atomic; local lock timeout is three seconds.
2. `incidents.0001_initial` creates the four empty PostgreSQL tables and model checks.
3. `incidents.0002_integrity_guards` transactionally installs the composite FKs,
   finite/UUID checks, functions and `ALWAYS` triggers. It requires PostgreSQL 16
   and the reviewed `public` schema. There is no alert backfill or conversion.

Interrupted concurrent builds are recoverable: a matching valid unattached index
is reused; a matching invalid index is dropped concurrently and rebuilt. An
already attached matching valid constraint is accepted on retry. A different
definition fails for explicit operator review instead of deleting an unknown
object. Index creation still needs capacity and a production-sized lock/plan
review before any separately authorized rollout.

Empty reversal locks **all four history tables in a fixed order before checking
emptiness**, holding Access Exclusive locks through reverse DDL. Both reverse
steps refuse populated history. Three-second lock timeout fails rather than
waiting indefinitely. After use, disable incident entry points and retain the
tables; destructive reversal needs a separately reviewed retention/export/restore
decision. Migration-owner maintenance must quiesce writers; no live rollback is
authorized by this handoff.

## Protected-deletion impact

| Existing operation | Result after incident references exist |
| --- | --- |
| Hard delete referenced AlertHistory | Django ProtectedError; raw SQL FK rejection |
| Hard delete AlertRule whose history is linked | Cascade collection is blocked by protected AlertHistory references |
| Hard delete referenced membership | ProtectedError; raw SQL FK rejection |
| Hard delete User whose membership is referenced | Membership cascade is blocked; deactivate the user instead |
| Hard delete referenced organization | ProtectedError/FK rejection; historical rows remain |
| Reparent referenced membership to another user/org | Identity trigger/composite FK rejects it |
| Reparent a linked alert to another org | Composite FK rejects it |
| Existing instance soft deletion | Remains possible; retained reference is historical, not an access grant |
| User deactivation, member role change/inactivation/revocation | Remains possible; historical actor-role snapshots/assignment remain unchanged |
| Existing alert acknowledgment and rule soft deletion | Remain unchanged |
| Delete unreferenced existing objects | Existing behavior remains available |

Existing admin reparenting of a referenced membership now receives a database
integrity rejection. Friendly field-specific admin feedback is outside Slice A;
operators should revoke/deactivate the old membership and create a new one rather
than transferring historical identity. Standard protected-deletion collection is
retained. No new incident admin or authorization bypass is introduced.

Django's deletion collector does not honor `required_db_vendor`. A small lazy
PROTECT callback therefore skips a child table only when it cannot exist on that
backend or has not been migrated yet. Existing PostgreSQL child tables always
retain PROTECT behavior; database FKs remain authoritative. This prevents SQLite
and pre-migration admin/deletion paths querying nonexistent incident tables.
No incident tables or weaker incident implementation are created on SQLite.

Organization is_active/deletion policy is not reinterpreted. Tenant access remains
the existing membership/context policy; assignment never grants access. Future
services must still apply that helper, role matrix, CSRF and approved lock order.

## Readiness and database privileges

`require_incident_backend(using='default')` is an explicit, uncached future-call
gate. It raises a generic `IncidentBackendUnavailable` with `status_code=503`;
future views must map that result to 503. There are no incident endpoints now.
It has no startup hook or effect on non-incident requests.

Readiness rejects SQLite before a cursor/table query. PostgreSQL 16 readiness
checks actual column types/nullability, constraints, trigger definitions and
enablement, function-body hashes/configuration, indexes and migration records
against `guard_manifest.json`. It also checks underlying FK-trigger enablement.
Missing, replaced, disabled, unvalidated or partially migrated protection fails
closed. The manifest is a reviewed source contract, not a database-supplied flag.
Positive results are deliberately not cached across later schema changes.
Admission acquires schema locks in the same history-table order as reversal,
with a bounded lock wait. Future writes must call this gate **inside their outer
command transaction**: the locks then survive its nested savepoint until that
command commits, preventing concurrent migration DDL from removing the guards
between admission and the write. A standalone check cannot authorize a later,
separate transaction. The caller's previous lock-timeout setting is restored.

The runtime must connect as its **own non-owner login**, with current_user equal
to session_user. An owner login followed by SET ROLE is rejected. No superuser,
CREATEDB, CREATEROLE, replication/BYPASSRLS, ownership-role membership, schema CREATE,
trigger-creation, protected-table TRUNCATE, history UPDATE/DELETE, or ability to set
session_replication_role is acceptable. Guard functions run as the invoker with a
fixed search_path. The runtime must not own tables, guard functions or the DB.

Minimum relevant grants are SELECT on incident tables, User, Organization,
OrganizationMember, AlertHistory and django_migrations; INSERT on the four new
tables; UPDATE on Incident. User/member UPDATE privileges are needed for the
row locks and must fit the already existing application DB privilege model.
The existing application still needs its established grants on legacy tables.
Do not grant UPDATE/DELETE on notes, activities or associations, TRUNCATE on
protected relations, TRIGGER, schema CREATE, or membership in the owner role.
Provisioning/grants are operational tasks: these migrations do not invent a
runtime login, change existing credentials or grant privileges to PUBLIC.

The disposable tests use a separate runtime LOGIN for real connections, not only
SET ROLE under an owner session. They verify its positive readiness, denied DDL/
TRUNCATE/history mutation, and negative readiness for dangerous or missing grants.
Schema-owner DDL tests deliberately demonstrate guard removal/detection.

This is **not WORM storage or automatic audit of arbitrary privileged SQL**.
An owner/DBA can disable or remove guards and rewrite data; unrestricted direct
SQL outside future approved services is not a user-authorization interface.
Production privilege separation, role grants, executable privileged routines,
schema ownership and credential custody still need operational review. No
tamper-resistance claim is made for existing configured application credentials.

## Verification and review evidence

The private review archive contains the exact changed-file list, incremental
model/schema diff, relevant sources, red/green test logs, actual PostgreSQL catalog
evidence, isolated runner/relay sources and preservation/cleanup evidence.
The database is PostgreSQL 16.15 from cached image
`75f5a96988cdf694a215073c3e9c001b706b371e2f94df3967f2efdec2787f6b`.
Container `siem-ui3b2b-pg16-ptqjn2dx` uses `--pull=never`, network none,
no published ports/host mounts/old volumes, and tmpfs PGDATA. WSL requires
`--cgroups=disabled`; this limits resource controls but does not attach existing
infrastructure. Test DBs and runtime roles belong only to this disposable cluster.

The namespace-isolated existing Python runtime uses standalone settings, synthetic
keys, memory cache/email/Celery and no external integrations. A private Unix relay
connects only to container-local PostgreSQL; its corrected transport propagates
deliberate server disconnects. No dependencies are acquired. The temporary relay
binary uses the already installed compiler and is copied only to this container.

Test totals and exact log paths are in the archive's verification report. SQLite
skips are explicitly separate from actually executed PostgreSQL acceptance.
Final results: PostgreSQL compatible suite **749 passed, no skips**; focused
incident suite **38 passed, no skips** (37 database-backed tests and one mocked
unsupported-backend contract); SQLite **383 passed, 366 PostgreSQL-only skips**;
Node **92 passed, 15 existing parser/compiler-tooling skips**. No test failures
remain. The saved pre-task SQLite baseline also passed (330 PostgreSQL skips).
No browser rendering, production-scale index benchmark, live rollout, preview,
business-command authorization or future note redaction workflow is claimed.
