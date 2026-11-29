# UI-3B.2B — Final integrity corrections

Scope: two database audit-integrity corrections only. No models, tenant foreign
keys, role rules, readiness code, endpoints, UI or business commands change.

## Confirmed findings and corrections

1. `inc_incident_state` previously froze incident identity, but not title,
   description or severity. Raw SQL could change any of those fields, advance
   version and append a valid unrelated comment activity. Three PostgreSQL
   regressions demonstrated committed writes instead of the required rejection.
   The existing BEFORE UPDATE guard now rejects a distinct content tuple with
   constraint identifier `inc_incident_content`. Same-value assignments still
   permit legitimate activity/version updates. A rejection rolls back the entire
   transaction, including any already inserted note.
2. `inc_ledger_consistent` previously compared current status only with the latest
   status activity. Individually permitted edges could therefore claim a false
   `from_status`. Two PostgreSQL regressions demonstrated a missing initial edge
   and an interior discontinuity hidden by a matching final edge. The deferred
   guard now orders Created/status_changed records by their unique sequence and
   compares every transition's source with `lag(to_status)`, including Created/New
   as the anchor. It ignores comments, assignments and alert links when computing
   the preceding recorded status. Failure uses `inc_ledger_status_chain` and rolls
   back all affected state, activities and notes.

The existing payload CHECK remains the allowed-edge authority. A positive control
commits every approved edge, both reopening paths and an interleaved comment,
while checking content, revisions and current-cycle timestamps. Append-only,
identity, organization, sequence and privilege protections remain intact.

## Migration and readiness impact

Only the **undeployed** `incidents.0002_integrity_guards` migration is amended, as
requested. Earlier deployed migrations and the other reviewed Slice A migration
files remain byte-identical. The two corresponding function-body SHA256 values
are refreshed in `guard_manifest.json`; all other catalog requirements remain
unchanged. Readiness rejects an old guard definition against the updated manifest.
No existing database is upgraded, repaired or backfilled by this work.

## Verification

The small review archive contains the exact incremental patch against the reviewed
Slice A worktree, before/after sources, five negative red-to-green cases, a valid
chain control, full regression logs, live PostgreSQL function/hash evidence and
isolation/cleanup records. The cached PostgreSQL 16 image runs only in a fresh
network-disabled, port-free, volume-free container with tmpfs PGDATA and the reused
private test transport/runtime. No dependencies are acquired.

Current and historical data are synthetic. Existing databases, credentials and
sealed previews are untouched. Production privilege separation, owner/DBA bypass
limitations, note retention/redaction and other previously reported operational
requirements are unchanged. Stop for independent review; no next slice is enabled.

Results: **755 PostgreSQL tests passed without skips**; **44 focused incident tests
passed without skips** (43 database-backed, one mocked unsupported-backend test).
SQLite: 383 passed and 372 PostgreSQL-only skips. Frontend: 92 passed and 15 existing
CSS-tooling skips. The red run had exactly the five expected negative failures;
the positive control and all prior integrity tests passed. The task container,
private relay and socket were removed after SQL evidence capture.
