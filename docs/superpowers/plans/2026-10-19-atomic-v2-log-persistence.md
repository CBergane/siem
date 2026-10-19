# Phase 1B.3f.4c: atomic HMAC v2 log persistence

Baseline: `657798e` on `refactor/siem-modernization`.
The user authorized implementation and disposable PostgreSQL 16 verification
in this checkout, followed by a stop for independent review. No commits.
The existing [receipt contract](../specs/2026-10-18-hmac-v2-http-adapter-contract.md)
supplies the design; this adds no admission or HTTP behavior.

## Scope and implementation plan

Only three new files are needed: `apps/ingest/log_persistence.py`,
`apps/ingest/test_log_persistence.py`, and this record. Existing callers,
exports, fixtures, dependencies and configuration need no changes.

- [x] Write PostgreSQL `TransactionTestCase` regressions for all four pure
  preparers, using real receipts, logs and server aliases and independent
  physical observer connections. Observe the missing-adapter failure.
- [x] Implement `prepare_log_delivery(prepared: PreparedLogs) -> PreparedDelivery`.
  Binding preserves status/response bytes and performs no I/O. The callback
  parameterizes all concrete SecurityLog fields on `connections[using]`, using
  Django field database adapters without `pre_save`. Insert only accepted rows,
  run existing discovery with explicit `using`, and return the PostgreSQL
  inserted-row count only after discovery succeeds. Zero logs return zero
  without log SQL or discovery. Leave prepared instances untouched.
- [x] Verify successful/mixed/rejected batches, exact replay and conflicts,
  concurrent deliveries, insertion/discovery/commit failures, uncertain commit,
  pruning, tenant isolation, alias propagation, immutability, field preservation
  and absence of external effects. Run receipt and inventory regressions.
- [x] Run the full Django PostgreSQL suite, checks, migration drift, syntax and
  whitespace checks; document results and integration limits. Clean up only
  the new resources owned by this phase and stop for independent review.

## Persistence and side-effect audit

`SecurityLog` inherits UUID, timestamp and soft-delete fields from `BaseModel`.
UUID/default metadata/blank/null/GeoIP defaults are materialized when the pure
preparer constructs each model. `timestamp` is the event time; preparation also
explicitly assigns trusted `created_at`/`updated_at`. There is no save override,
multi-table inheritance or production delete receiver. The soft-delete manager
only filters reads; fresh accepted logs have `deleted_at=None`.

Ordinary `bulk_create` is **not appropriate** here: although it skips model save
signals, its SQL compiler still calls `DateTimeField.pre_save`, replacing both
prepared audit timestamps with worker time. Normal `save` also invokes the
`SecurityLog.post_save` GeoIP receiver, which can publish Celery work and fall
back to synchronous network enrichment. Neither path preserves this contract.
Use parameterized SQL with each field's `get_db_prep_save`, preserving UUIDs,
all timestamps, ownership, JSON, source/content fields and defaults without
changing models, globally disconnecting signals or mutating the prepared plan.

`ServerDiscoveryService.discover_or_update_server` uses alias-aware
`get_or_create` and `update_last_seen`. Its internal uniqueness-recovery
savepoint stays within the receipt's outer transaction; unrelated failures
propagate. Discovery retains exact hostname exclusions. An unsaved Organization
identity instance from the accepted log's authenticated FK avoids relation
queries and carries no new ownership authority. ServerAlias has ordinary
write-time audit fields and no production signal receivers. Its last_seen is
discovery time, not the event timestamp. Existing customizations stay intact.

The receipt service remains the only durable transaction owner. The callback
does not open transactions, commit, suppress failures, register hooks, publish,
enrich or update success bookkeeping. Its return count excludes discovery.
Receipt replay/conflicts skip binding/persistence and never recreate pruned logs.
Fresh preparation is required per delivery attempt; do not mutate a bound plan.

## Verification record

What changed (exactly three new files):

| File | Change |
| --- | --- |
| `apps/ingest/log_persistence.py` | One shared pure binding and signal-free, alias-explicit persistence callback for all four dedicated preparers |
| `apps/ingest/test_log_persistence.py` | 96 PostgreSQL regressions: 24 cases for each source |
| `docs/superpowers/plans/2026-10-19-atomic-v2-log-persistence.md` | Plan, model/side-effect audit, verification and integration risks |

The adapter executes one parameterized multi-row INSERT, with columns selected
from the actual concrete model fields and quoted by the supplied database
connection. Every value uses its Django field's database preparation. It never
calls model `save`, field `pre_save`, ORM bulk insertion or relation loading.
`cursor.rowcount` supplies the actual insert count; discovery must succeed before
that count is returned. Required defaults are already present in the prepared
models. Zero accepted logs cause neither log SQL nor discovery. There is no
transaction management or error recovery in the callback.

All four sources test batches of 1, 3 and 1,000 logs, mixed accepted/rejected
members and fully rejected nonempty batches. Independent physical PostgreSQL
connections, with distinct backend PIDs, compare every concrete stored log
field to the prepared model: UUID, ownership, all timestamps including audit
microseconds, JSON metadata, raw/source/content fields, nullable/blank defaults,
soft-deletion and unenriched GeoIP defaults. Pure binding retains the exact
response bytes object, status 202, and unchanged prepared model state/values.

For each source, four physical writer connections synchronize after preparation:
one commits and three replay, leaving exactly two logs and one server alias.
Byte/route conflicts never prepare or write again; all-rejected receipts also
replay unchanged. Replay after soft deletion or hard pruning recreates nothing.
Two organizations can use the same delivery ID, agent UUID and hostname while
payload identity fields remain ignored. A temporary nondefault alias overrides
hostile default-returning read/write routers; default SQL is prohibited during
insertion, discovery creation/update, commit rollback and replay.

Failure tests use actual SQL errors before log insertion, receipt constraint
failure, a test-only BEFORE INSERT trigger that verifies the first row exists
before failing on the second row, discovery SELECT/INSERT/UPDATE errors,
exceptions after discovery creation/update, deferred FK failure at real COMMIT,
and an injected pre-commit error. Receipts, logs and new discovery roll back;
existing alias customizations/timestamps remain exactly as before. The temporary
trigger/function are explicitly dropped. Callback failures propagate and a
reused bound plan raises normal UUID uniqueness failure instead of updating or
ignoring existing records.

After an actual successful PostgreSQL commit, closing the connection and raising
an acknowledgment error produces UNAVAILABLE with all writes visible; a fresh
attempt replays exact original bytes without duplicate outputs. Discarding a
confirmed acknowledgment behaves the same on retry. Tests enable GeoIP, observe
that log pre/post-save signals never fire, and trap socket/DNS calls, GeoIP,
Celery/broker publication and transaction hook registration. A normal model save
still reaches the connected v1 enrichment receiver with `allow_sync=True`.

The first new test run failed at the expected missing-adapter import. The first
implementation run exposed a test-observer error: its post-commit assertion
queried the writer connection before Django restored autocommit, opening a new
native transaction. Moving that assertion to the independent physical observer
fixed the harness; no production code adjustment was needed. All 96 then passed.
Installed Django source confirms SQLInsertCompiler calls field `pre_save` and
auto-managed DateTimeField values would be replaced by `timezone.now()`.

How to test with the recorded disposable source/bootstrap:

```bash
rtk podman exec siem-phase1b3f4c-logs-app python -B /tmp/run_django.py test apps.ingest.test_log_persistence --noinput
rtk podman exec siem-phase1b3f4c-logs-app python -B /tmp/run_django.py test apps.ingest.test_log_persistence apps.ingest.test_logs_v2 apps.ingest.test_security_logs_v2 apps.ingest.test_receipt_service apps.ingest.test_inventory_persistence apps.ingest.test_inventory_v2 apps.logs.test_server_discovery --noinput
rtk podman exec siem-phase1b3f4c-logs-app python -B /tmp/run_django.py test --noinput
rtk podman exec siem-phase1b3f4c-logs-app python -B /tmp/run_django.py check
rtk podman exec siem-phase1b3f4c-logs-app python -B /tmp/run_django.py makemigrations --check --dry-run --noinput
rtk git diff --check
```

| Check | Result |
| --- | --- |
| New PostgreSQL persistence tests | 96 passed in 14.180s |
| Combined log preparation, receipt, inventory persistence/preparation and discovery regressions | 271 passed in 40.919s |
| Full PostgreSQL Django suite | 464 passed in 71.264s |
| Django system checks | No issues |
| Migration drift | No changes detected |
| Python AST parsing | 141 files passed |
| Tracked and explicit new-file whitespace | Clean |
| Independent review | Pending; stop here for independent review |

The full suite emits the existing intentionally simulated GeoIP fallback warning
(`no celery`) and passes. SHA-256 matches between checkout and tested container:

```text
30b132e016e7266b1310646e1eff444eebb0be12d0e36cc9d23325e2136bef56  apps/ingest/log_persistence.py
0216f448fff3892db6c62d2c0cef98001edea64004ab2c343bd0a69438b9efc7  apps/ingest/test_log_persistence.py
```

No existing Python file, endpoint, URL, authentication/nonce/receipt API,
agent, model, migration, deployment setting or dependency changes. No HMAC v2
activation, success bookkeeping, production/Linode access, commit, push,
merge or deployment.

## Resource audit

Read-only inspection identified older phase-owned nonce, receipt and pure-log
test container pairs (`siem-phase1b3d-nonce-*-kz0bpa`,
`siem-phase1b3e-receipt-*`, `siem-phase1b3f4b2-security-*`). They use isolated
network namespaces with no persistent mounts or published ports. Leave them
untouched, including the prior phase's explicitly retained pure-log pair.
Unrelated and phase0 SIEM resources are outside this work.

This phase creates only `siem-phase1b3f4c-logs-pg` and
`siem-phase1b3f4c-logs-app`, labeled `siem.phase=1b3f4c`. The PostgreSQL container
uses `--network none`, ignored image volumes and a 512 MiB data tmpfs; the app
shares only its network namespace. No published ports or persistent mounts.
The source-only baseline archive and public test bootstrap are in
`/tmp/siem-phase1b3f4c-qyscy8ok`. The bootstrap disables .env loading and uses
only disposable credentials, a 3s connection timeout and an in-memory broker.
PostgreSQL reported **16.15**, writable primary mode and `fsync`,
`full_page_writes`, `synchronous_commit` all **on**. Only Django's disposable
test database received migrations; startup did not run application migrations.
After verifying labels, mounts, networking and the absence of Django's test
database, both new containers were removed. All previously existing containers
remain untouched. No volumes or networks were created or removed. The commands
above require recreating the disposable containers after cleanup. The complete
verified source copy is retained as `verified-source.tar` beside the public
bootstrap in `/tmp/siem-phase1b3f4c-qyscy8ok`.

Final workspace scope is exactly the three new files listed above, with nothing
staged and HEAD still `657798e` on the requested branch. Independent review is
pending; no commit, push, merge or deployment was performed.

## Remaining integration risks

Callers remain trusted application code: authenticate and authorize the registry,
complete nonce admission, prepare with the same authenticated organization used
for the receipt, supply the approved trusted UTC sample, use a fresh plan for
each delivery attempt and never mutate it after binding. Invoke persistence only
through `deliver`; direct callback use has no independent atomicity guarantee.

Future concrete model fields, custom field adapters, database defaults/triggers
or discovery signals require re-audit. The raw insert intentionally bypasses
save hooks and auto timestamps. Tests establish the present model's complete
write set; Python callbacks cannot sandbox arbitrary future side effects.
No conflict with the approved contract or actual model behavior remains: direct
field-adapted insertion preserves values that ordinary bulk_create overwrites.

Commit uncertainty is injected around real PostgreSQL commits, not physical
host/storage crashes or real network partitions. Readiness/failover fencing,
receipt retention/capacity, real-ingress preservation, HTTP orchestration,
post-commit enrichment and success bookkeeping remain separate phases. SQL
timeouts do not bound Python work or COMMIT acknowledgment. The 1,000-member
batch test validates correctness, not deployment throughput. HMAC v2 stays
inactive. Independent code review has not yet been performed.
