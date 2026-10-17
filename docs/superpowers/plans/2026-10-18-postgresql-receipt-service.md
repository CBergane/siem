# PostgreSQL receipt service implementation plan

**Goal:** implement Phase 1B.3e against the existing `IngestReceipt` schema,
following [the approved transaction design](../specs/2026-10-17-postgresql-replay-receipts-design.md#32-commit-receipt-and-outputs-together).

**Scope:** new `apps/ingest/receipt_service.py`, PostgreSQL
`TransactionTestCase` tests in `apps/ingest/test_receipt_service.py`, and this
implementation/results document. Execute inline in the requested clean
`refactor/siem-modernization` checkout at `cdd16fe`; leave everything uncommitted
for review. No existing callers, models, migrations, dependencies, endpoints,
authentication, nonce service, agents or deployment configuration change.

## Interface and transaction boundary

`deliver(*, organization_uuid, agent_uuid, delivery_uuid, method,
canonical_path, raw_body, prepare, using="default")` requires currently
authenticated and authorized registry UUIDs from its trusted future caller.
It never reads identities from payload data or performs authentication itself.
The caller must already have completed nonce admission and authorization.

`prepare()` returns a frozen `PreparedDelivery(http_status, response_body,
persist)` containing an in-memory terminal outcome. Preparation must be pure:
no writes, activity updates, external effects or publications. The service
validates the bounded strict UTF-8 JSON acknowledgment without changing its
bytes, rejecting `NaN`, `Infinity` and `-Infinity` even in nested fields.
Only the receipt insert winner calls `persist(using=...)`; it must perform
all output/discovery writes on that alias and return the accepted output count.
Both hooks are trusted application code, not a plugin or arbitrary-code sandbox.
Neither may alter transactions, use other connections, register commit hooks,
publish tasks or do network I/O. No production output adapter is added here.

Return a bounded `ReceiptResult` with `COMMITTED`, `REPLAY`, `CONFLICT`,
`REJECTED` or `UNAVAILABLE`; only committed/replayed results contain the exact
stored status/body. Invalid service arguments raise a fixed `ValueError`.
Candidate validation failures re-read a possibly newly committed receipt before
returning `REJECTED`. Unexpected hook/database failures roll back and return
`UNAVAILABLE`. Uncertainty never authorizes retrying output writes internally.

Use an idle autocommit PostgreSQL connection, checking both Django and native
driver state. Reject nesting/manual transactions without touching caller work.
Use outermost `atomic(durable=True)`, explicit `READ COMMITTED`, local
`synchronous_commit=on`, 2-second lock and 10-second statement budgets. Verify
writable-primary/durability settings. Read by all three identity columns,
compare method/path/SHA-256, insert the complete outcome with the named scope
conflict target before any outputs, then re-read on conflict in a new statement.
Never return successful results inside the atomic block. Reject silent rollback,
closed/aborted transactions, unexpected integrity errors and commit uncertainty.
No automatic receipt deletion.

## Tasks and checks

- [x] Write failing tests for first commit, exact-byte retry, changed payload,
  changed route, tenant/agent scopes and every allowed route/status.
- [x] Implement the minimal service and preparation/persistence boundary.
- [x] Exercise eight independent contenders, race rollback takeover, competing
  fingerprints, and preparation failure racing an existing committed result.
- [x] Exercise output rollback, failed receipt insertion before outputs,
  lost acknowledgment, uncertain commit with/without committed data, database
  outage, lock/statement timeouts and transaction misuse.
- [x] Assert committed state through new independent observer connections only;
  use an isolated output table created/dropped by the test class, no migrations
  or real ingestion outputs/signals.
- [x] Run targeted tests, full PostgreSQL Django suite, system checks,
  migration-drift and whitespace checks on disposable PostgreSQL 16.
- [x] Review the complete diff, document results/limitations and stop for review.

## Review focus

- A swallowed transaction error or `set_rollback(True)` must never yield success.
- A retry must bypass preparation and return original bytes despite parser changes.
- A conflict after a unique-index wait needs a new SELECT snapshot.
- A missing row after conflict is unavailable, never permission to write outputs.
- Trusted hooks must use the supplied alias and obey the no-side-effects contract;
  Python callbacks cannot be sandboxed by a database transaction.

## Verification record

What changed: added the standalone service and its isolated output fixtures.
There are no production persistence hooks or HTTP callers. `prepare` runs only
after a scoped miss and must return the already rendered 201/202 response;
ordinary database queries on the receipt connection are prohibited during
preparation. `persist(using=...)` runs only after the full receipt insert wins,
returns the accepted output count, and must include discovery writes in the
same transaction. A fully rejected batch may return zero outputs with its
complete terminal rejection list. Whole-request validation failures leave no
receipt. Original response whitespace, Unicode, ordering and trailing bytes
are preserved, including the 65,536-byte boundary.

The service checks Django and native transaction state before starting and
before leaving the transaction. A silent rollback, swallowed database error,
premature Django commit, commit-hook registration or output-count mismatch
returns unavailable and rolls back. Preparation/persistence diagnostics never
escape in results. Native connection inspection errors are bounded as well.
Receipt insertion uses the existing named scope constraint; unrelated integrity
errors never count as a duplicate. After a conflict the service uses a new
SELECT, and an unexpectedly missing winner fails closed.

Initial transaction-boundary review found no concrete implementation defect
under the trusted-hook contract.
Its two suggested fault cases were added: a missing receipt after a real scope
conflict, and a caught SQL error leaving PostgreSQL aborted while Django's
`needs_rollback` remains false. Removing the native transaction-state guard
**only in the disposable copy** made the latter test fail with a false committed
result. Restoring the source restores fail-closed behavior. The initial tests
also failed with the expected missing-service import before implementation.

Verification uses only newly created containers
`siem-phase1b3e-receipt-pg` and `siem-phase1b3e-receipt-app`, from cached images.
PostgreSQL reports **16.15**, primary mode, `fsync=on`, `full_page_writes=on`
and `synchronous_commit=on`. It has no network access or published ports; its
data directory is a 512 MiB tmpfs. Neither container mounts persistent volumes.
The application shares only this database's network namespace. Source transfer
uses a source-only archive with checksum/member checks and explicit new-file
copies; the disposable bootstrap disables `.env` loading, supplies public test
settings, uses a 3-second connect timeout and an in-memory Celery broker.
No production/customer infrastructure or other Podman project was modified.
Existing migrations run only when Django creates its disposable test database.

How to test while these containers remain available:

```bash
rtk podman exec siem-phase1b3e-receipt-app python /app/run_django.py test apps.ingest.test_receipt_service --noinput
rtk podman exec siem-phase1b3e-receipt-app python /app/run_django.py test --noinput
rtk podman exec siem-phase1b3e-receipt-app python /app/run_django.py check
rtk podman exec siem-phase1b3e-receipt-app python /app/run_django.py makemigrations --check --dry-run --noinput
rtk git diff --check
```

| Check | Final result |
| --- | --- |
| Receipt `TransactionTestCase` tests | 38 passed in 17.272s |
| Full PostgreSQL Django suite | 231 passed in 48.036s |
| Django system checks | No issues |
| Migration drift (`makemigrations --check --dry-run --noinput`) | No changes detected |
| Tracked-file `git diff --check` and explicit new-file whitespace checks | Clean |

The eight-way race verifies eight distinct PostgreSQL backend PIDs, one
committed writer, seven replay outcomes and one original response across all
contenders. Separate tests observe a real unique-index lock wait and successful
takeover after the first writer rolls back. Every committed-state assertion
uses a newly opened independent observer connection; caller-transaction tests
also inspect their own uncommitted work to ensure the service leaves it alone.
The full suite emits its existing simulated GeoIP publication failure
(`no celery`) and still passes. The disposable containers remain available for
review; the database has no receipt/output test state after database teardown.

## Limits and future integration

Hooks are reviewed application code, not an arbitrary-code sandbox. In
particular, direct driver transaction control, other aliases/connections,
signals with external effects and network calls cannot be made safe by this
interface. Before future HTTP integration, audit **every `persist()` callback**
and its callees for:

- All output/discovery writes using the supplied alias and the receipt's
  transaction.
- Nested savepoint rollbacks: a callback must not suppress a failure, roll back
  its outputs in a nested block, then return the expected count. A recovered
  savepoint leaves the outer transaction healthy, so the transaction-state
  checks cannot detect those missing outputs.
- Other database connections or aliases, which commit independently.
- Signals, broker publications, network calls and other external side effects.

`persist()` is trusted application code. A returned count alone is **not proof
that all outputs exist**. Each future adapter needs real output/signal
integration tests establishing its complete write set and rollback behavior.
No existing ingestion model or persistence path is wired in.

## Final acknowledgment-validation review

What changed: generic log acknowledgments now require `log_id` to be a string
before canonical UUID validation. Nulls, integers, floats, booleans, arrays and
objects therefore return `REJECTED`, alongside malformed/noncanonical UUID
strings. JSON decoding now raises `ValueError` for nonstandard `NaN`, `Infinity`
and `-Infinity` constants at any nesting depth. Ordinary quoted strings with
those names remain valid and retain their exact response bytes. UTF-8 decoding
remains strict. There is no new broad exception handler; database, transaction
and commit failures retain their existing `UNAVAILABLE` behavior.

Before the fix, the new PostgreSQL regressions reproduced nine non-string
`log_id` cases returning `UNAVAILABLE` and six nonstandard-constant cases
committing responses. With the fix, malformed acknowledgments must return
`REJECTED`, call persistence zero times and leave neither receipt nor output
visible through independent observer connections. These tests cover both
201 generic and 202 batch response validation. All 38 receipt tests and the full
231-test PostgreSQL Django suite passed after the fix, including the existing
database, timeout, uncertain-commit and transaction-misuse tests. System checks
reported no issues, migration-drift checks detected no changes, and tracked/new
file whitespace checks were clean. Independent read-only review found no issue
in the narrow validation changes or callback audit documentation. The commands
above reproduce these checks in the same isolated disposable containers.

The 2s/10s budgets bound SQL waits, not total Python execution, connection
establishment or COMMIT network acknowledgment. They need workload approval
before activation. Uncertain commit is injected immediately before or after a
real commit; no host/storage crash or real network partition is induced.
Production readiness, physical crash durability, failover/restore completeness,
recovery fencing and capacity are not established by disposable tests. The
nonce readiness provider remains unapproved; future activation still requires
current authorization, successful independent nonce admission and operational
readiness. Receipts have no automatic deletion or retention cleanup. HMAC v2
remains inactive. No commit, push, merge or deployment is performed.
