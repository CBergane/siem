# Inventory persistence adapters

**Goal:** Bind the existing pure inventory preparation to the unchanged receipt
service, for both inventory routes, without HTTP integration or v2 activation.
**Baseline:** `refactor/siem-modernization`, `f77dd3d`.
**Contract:** [HMAC v2 HTTP adapter contract](../specs/2026-10-18-hmac-v2-http-adapter-contract.md),
especially callback obligations and exact acknowledgments.

## Implementation plan

The user explicitly authorized implementation and verification in this workspace,
and prohibited commits, pushes, merges and deployment. Execute inline. The
existing contract supplies the design; no new architecture or API is required.

- [x] Add PostgreSQL `TransactionTestCase` regressions using the real
  `InventorySnapshot` and `ServiceSnapshot` tables; observe the missing adapter
  failure before implementation.
- [x] Add `apps/ingest/inventory_persistence.py` with
  `prepare_inventory_delivery(prepared: PreparedInventory) -> PreparedDelivery`.
  Binding is pure. Its callback calls `snapshot.save(force_insert=True,
  using=using)`, propagates failures and returns 1 only after success. Reuse the
  prepared status/bytes verbatim. Update only the stale module docstring in
  `inventory_v2.py`; leave preparation logic intact.
- [x] Test both routes for atomicity, exact replay, concurrent insertion,
  fingerprint conflict, receipt/snapshot failures, uncertain commit, lost
  acknowledgment, pruned output replay, tenant isolation, nondefault alias,
  real signals, absence of external effects, callback violations and UTC fields.
- [x] Run targeted and full PostgreSQL tests, Django checks, migration-drift
  checks and whitespace checks in newly disposable PostgreSQL 16 tooling.
- [x] Review the complete diff, record exact files/results/risks below, remove
  only this phase's disposable containers, and stop for review.

## Scope and review focus

Only the adapter, its tests, this document and the pure module's docstring change.
There are no endpoint, URL, authentication, nonce, receipt API, model, migration,
dependency or configuration changes. No log persistence, discovery, bookkeeping,
network calls, Celery publication or commit callbacks belong in the adapter.

The callback runs only under `deliver()` after trusted caller authentication and
nonce admission. All identity UUIDs and the preparation default time come from
that caller, never from payload identity fields or a worker clock. The receipt
service alone owns the durable transaction, insertion race and acknowledgment.
Signals and callback callees must preserve these obligations; Python callbacks
are trusted code, not a sandbox. Snapshot model audit timestamps retain their
existing write-time behavior; content timestamps remain explicitly trusted UTC.

## Verification record

What changed: one shared adapter binds either prepared snapshot type to
`PreparedDelivery`. It preserves the prepared status and exact response bytes,
uses a normal forced insert on the callback's supplied alias, propagates every
write failure, and returns the output count only after `save()` succeeds. It
neither opens nor commits a transaction. The unchanged receipt service inserts
the receipt first, invokes only the insert winner's callback, and returns success
only after confirmed commit. Forced insertion prevents a reused saved plan from
silently becoming an update.

Exact files changed:

| File | Change |
| --- | --- |
| `apps/ingest/inventory_persistence.py` | New pure binding and single-snapshot persistence callback |
| `apps/ingest/test_inventory_persistence.py` | 44 PostgreSQL regressions, 22 for each real snapshot model |
| `apps/ingest/inventory_v2.py` | One docstring line points to the separate binding; no logic changes |
| `docs/superpowers/plans/2026-10-18-inventory-persistence-adapters.md` | Plan, implementation details, verification and integration limits |

The tests exercise actual `InventorySnapshot` and `ServiceSnapshot` inserts;
there are no synthetic output tables. Newly opened independent observer
connections verify committed receipts and both snapshot tables, including
invisibility immediately before commit and visibility immediately after it.
Four independent backend PIDs race each route: one delivery commits, three
replay, and exactly one real snapshot remains. Body-byte changes and changing
between the two inventory routes conflict without preparing another output.

Fault cases cover an immediate snapshot SQL error, deferred snapshot FK failure,
post-save failure after insertion, and receipt constraint failure before any
snapshot insert. Both sides roll back together. Failures injected before a real
commit permit a later commit; acknowledgment loss after a real commit returns
`UNAVAILABLE` and subsequently replays the stored response. Discarding a confirmed
success and hard-deleting the output also replay without creating another output.
Tenant fixtures reuse delivery and agent UUIDs across two organizations while
ignoring spoofed payload identity. A temporary nondefault connection alias tests
real insertion, rollback and replay with default-connection SQL prohibited.

The snapshot/base-model audit found no overridden save path or snapshot-specific
production signal. Normal pre/post-save signals remain connected; the existing
GeoIP receiver is scoped to `SecurityLog`. Tests enable GeoIP and trap socket
connections, task/broker publication, enrichment and commit-hook registration.
There are no log/discovery rows. Additional injected signal violations test
silent rollback, commit hooks, premature Django commit and a swallowed SQL error
leaving PostgreSQL aborted: each fails closed and commits neither receipt nor
snapshot. Callback count tests verify failure propagation and one real inserted
row before returning 1. Pure preparation/binding performs no queries, saves or
worker-time sampling. Field tests persist full payload/service data, explicit
epoch-zero precedence, default host, and the supplied offset-aware trusted time
normalized to UTC, retaining microseconds independently of `TIME_ZONE`.

Verification used newly created `siem-phase1b3f3-inventory-pg` and
`siem-phase1b3f3-inventory-app` only, from cached `postgres:16-alpine` and SIEM app
images. PostgreSQL reported **16.15**, writable primary mode, `fsync=on`,
`full_page_writes=on`, and `synchronous_commit=on`. Its data directory was a
512 MiB tmpfs. The database used `--network none`; the app shared only that
network namespace. Both containers had no published ports or persistent mounts.
No production, Linode or other Podman project was accessed or modified.

A checked source-only archive was extracted into a fresh temporary directory;
explicit file copies supplied the adapter/tests after the initial failing run.
The temporary bootstrap disables `.env` loading, supplies only public fixture
credentials, sets a 3s database connection timeout and an in-memory Celery broker,
and changes into the copied source directory to prevent cached-image imports.
Existing migrations run only when Django creates its disposable test database.
The first valid test run failed with the expected missing-adapter import before
implementation; earlier bootstrap/import-path failures were corrected before
any verification result was accepted. Source hashes of all three changed Python
files were compared between workspace and container after verification.

How to test in an equivalent disposable environment (with the recorded bootstrap
and copied source):

```bash
rtk podman exec siem-phase1b3f3-inventory-app python3 -B /tmp/siem-phase1b3f3-run.py test apps.ingest.test_inventory_persistence --noinput
rtk podman exec siem-phase1b3f3-inventory-app python3 -B /tmp/siem-phase1b3f3-run.py test apps.ingest.test_inventory_persistence apps.ingest.test_inventory_v2 apps.ingest.test_receipt_service apps.ingest.tests.ServiceInventoryTests apps.ingest.tests.InventorySnapshotTests apps.ingest.tests.IngestionAuthorizationTests --noinput
rtk podman exec siem-phase1b3f3-inventory-app python3 -B /tmp/siem-phase1b3f3-run.py test --noinput
rtk podman exec siem-phase1b3f3-inventory-app python3 -B /tmp/siem-phase1b3f3-run.py check
rtk podman exec siem-phase1b3f3-inventory-app python3 -B /tmp/siem-phase1b3f3-run.py makemigrations --check --dry-run --noinput
rtk git diff --check
```

| Check | Verified result |
| --- | --- |
| New adapter regressions | 44 passed in 6.073s |
| Targeted adapter/preparation/receipt/v1 inventory and authorization tests | 130 passed in 25.133s |
| Full PostgreSQL Django suite | 298 passed in 53.946s |
| Django system checks | No issues |
| Migration drift | No changes detected |
| Tracked and explicit new-file whitespace checks; Python AST checks | Clean |
| Independent read-only code review | No critical, important or minor findings |

The full suite emits the existing simulated GeoIP publication failure (`no
celery`) and passes. The targeted run emitted a missing temporary staticfiles
directory warning; creating that empty directory in the disposable copy removed
the warning from the full run. These messages are unrelated to the adapters.

The final source archive (161 files, including both new Python files) and public
bootstrap remain under `/tmp/siem-phase1b3f3.O5MYAd` for inspection. Archive SHA-256:
`890aba2084668f2c576b104959fa585b82a6807697314352ab46fd4c76500ec6`.
The recorded commands require recreating the disposable containers after cleanup.
Both containers were removed after confirming Django had dropped its test
database. Final scope checks confirm exactly the four documented files changed,
no staged changes, and HEAD still at `f77dd3d`.

## Remaining integration risks

This is a trusted callback binding, not a new admission or HTTP coordinator.
Future callers must authenticate/authorize registry identity, complete nonce
admission, supply the same trusted organization to preparation and receipts,
and provide the approved trusted UTC sample. The callback must be invoked by
`deliver()`; calling `persist()` directly is outside its transaction contract.
Prepare a fresh candidate for each delivery attempt, since Django mutates model
state during save even when its surrounding transaction later rolls back.

Future model/save/signal changes require another side-effect and alias audit.
Python hooks cannot sandbox other connections, raw-driver transaction control,
external effects or suppressed output loss in recovered savepoints. This adapter
does none of those; tests establish its current complete write set. They do not
prove arbitrary callback safety.

Commit uncertainty is injected around real PostgreSQL commits, not physical
host/storage crashes or real network partitions. Readiness, recovery fencing,
receipt retention/capacity, primary failover/restore completeness and real-ingress
preservation still need separate approval and evidence before activation.
Existing receipt SQL timeouts do not bound Python work or COMMIT acknowledgment.
No end-to-end v2 HTTP integration, log persistence, publication or success
bookkeeping is implemented here. HMAC v2 remains rejected by existing endpoints.
No commit, push, merge or deployment is performed; stop for review.
