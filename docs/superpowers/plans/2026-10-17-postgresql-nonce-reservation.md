# PostgreSQL nonce reservation implementation plan

**Goal:** implement Phase 1B.3d as a standalone, default-closed service using
the existing `IngestNonce` table, following
[the replay design](../specs/2026-10-17-postgresql-replay-receipts-design.md#31-authenticate-and-commit-nonce-reservation-independently).

**Scope:** `apps/ingest/nonce_reservation.py`, its PostgreSQL transaction tests,
and this document. Existing callers, signing helpers, models, migrations,
views, URLs, credentials, agents and deployment configuration stay unchanged.
The user explicitly authorized implementation and verification in this branch;
execute inline and leave the diff uncommitted for review.

## Implementation

- [x] Write failing tests for durable first admission, replay, eight independent
  contenders, identity scope and cross-route/key reuse.
- [x] Implement `reserve_nonce(*, organization_uuid, agent_uuid, nonce,
  signed_timestamp, readiness=None, using="default")`. Inputs are authenticated
  registry UUIDs, decoded 32-byte nonce and validated positive int64 timestamp.
  Return one bounded result: reserved, replay, stale or unavailable.
- [x] Inject an explicit readiness interface providing acceptable primary UTC
  clock bounds. Missing evidence closes admission. Sample `clock_timestamp()`
  once in the conditional insert and require both trusted bounds and inclusive
  whole-second ±300 freshness. Insert using bound parameters and the existing
  scope constraint; retain for exactly 660 seconds from that sample.
- [x] Require autocommit with no existing atomic block; use an outermost
  `atomic(durable=True)` at `READ COMMITTED`, local synchronous commit and local
  lock/statement timeouts. Return success only after commit and a new trusted
  primary clock/freshness check. Never release a committed reservation.
- [x] Add fault/boundary tests: ±300/301 and int64 extremes, time changing during
  admission/commit waits, revoked/malformed readiness, unsupported backends,
  nested/manual transactions, lock/statement timeouts, connection loss,
  rollback before commit, uncertain commit in either database outcome and
  downstream rollback after commit. Observe committed state independently.
- [x] Run targeted tests, the full Django suite, system checks, migration drift
  checks and whitespace checks using only disposable PostgreSQL 16 containers.
  Review and report results; no commit, push, merge or deployment.

## Readiness contract and operational decision

The production evidence provider is **not approved and is not implemented**.
There is no environment flag, database flag, worker-wall-clock fallback or
automatic provider selection. `readiness=None` returns unavailable before
database access. Test providers are explicitly confined to the test module.

A future approved provider must validate the selected primary identity,
readiness/recovery fence, crash-safe durability and fresh synchronization
evidence. It must produce a narrow acceptable UTC interval for each database
sample, using trusted UTC advanced by monotonic elapsed time, and refuse stale
evidence (at most 10 seconds), clock steps, uncertain synchronization or offset
above 30 seconds. The 10-second warning, evidence delivery to every worker/job,
incident fencing and 660-second stable monotonic recovery wait need operational
approval. The SQL bounds check makes the actual admission sample part of this
decision; PostgreSQL time or a successful connection alone is not evidence.

The service also checks writable-primary and server durability settings;
those checks cannot establish external clock synchronization, storage safety,
restore completeness or lossless failover. Connection establishment requires a
bounded configured connect timeout. The proposed local 2-second lock and
10-second statement budgets still need workload approval before activation.
HTTP integration, receipts, pruning, registry authorization and HMAC v2
activation remain separate phases.

## Verification record

What changed: added `apps/ingest/nonce_reservation.py` and
`apps/ingest/test_nonce_reservation.py`. The service returns `ReservationResult`
values `RESERVED`, `REPLAY`, `STALE` or `UNAVAILABLE`; malformed UUID/nonce/int64
inputs raise a fixed `ValueError`. `NonceReadiness.clock_bounds(using=...)`
returns timezone-aware `ClockBounds(earliest, latest)` with width at most 60
seconds, or raises on uncertainty. No provider is selected implicitly.

Admission uses one materialized PostgreSQL clock sample, a conditional bound
insert targeting `ing_nonce_scope_uq`, a separate durable commit and a second
clock/readiness check. Rejected post-commit checks leave the nonce spent. The
connection guard checks both Django flags and native psycopg2 autocommit/idle
state: raw SQL `BEGIN` leaves Django's flags unchanged and otherwise allows a
durable block to commit its caller's transaction. Two observed failing
regressions now prove rejection without committing/rolling back caller data or
changing driver mode. A read-only security review found no remaining
substantive issue after this fix.

Final review hardening: native psycopg2 connection inspection happens outside
Django's database-error wrapper. The existing bounded error handler now also
catches `psycopg2.Error`, returning `UNAVAILABLE` without exposing diagnostics
or adding a catch-all around the service. One new regression exercises native
`InterfaceError` and `OperationalError` from both `autocommit` and `info`
inspection. All four subcases first reproduced escaped driver exceptions,
then passed after the fix. Each uses a real caller transaction and verifies
that its row stays visible only to that caller until the caller rolls back;
the failure handler neither commits nor rolls back caller work.

Verification used only disposable containers
`siem-phase1b3d-nonce-app-kz0bpa` and `siem-phase1b3d-nonce-pg-kz0bpa`.
PostgreSQL reports **16.15**, primary mode and `fsync`, `full_page_writes` and
`synchronous_commit` all `on`. PostgreSQL has no network access, its data is
temporary, and neither container mounts persistent volumes. The application
shares only that PostgreSQL network namespace. Django created and destroyed
`test_siem_phase1b3d`; existing migrations ran only during test-database setup.

The cached application image supplies existing pinned dependencies. A source
archive contains only tracked `apps/` and `config/` files, the two new Python
files and a disposable test bootstrap. `podman cp` copies that file into the
exact application container; its SHA-256 and member paths/types are checked
before extraction into `/app`. No Base64 argument/stdin transfer is used. The
obsolete stdin receiver was terminated using its exact code hash. The bootstrap
disables `.env` loading and supplies public disposable configuration, a
3-second connect timeout and an in-memory Celery broker.

| Check | Result |
| --- | --- |
| Initial nonce tests before implementation | Expected missing-module failure |
| Raw SQL/driver transaction regressions before guard fix | Both failed as expected |
| Native inspection regression before native-error fix | Four subcases raised escaped driver errors as expected |
| Native inspection regression after fix | All four subcases passed |
| `test apps.ingest --noinput` | 109 passed, including all 33 nonce tests |
| `test --noinput` | 193 passed in 30.029 seconds |
| `check` | No issues |
| `makemigrations --check --dry-run --noinput` | No changes detected |
| `git diff --check` and new-file whitespace checks | Clean |

The concurrency test verifies eight distinct PostgreSQL backend PIDs, exactly
one reserved result, seven replay results and one committed row. Additional
tests observe a real unique-index lock wait, roll back the first writer and
verify the waiting writer can commit. A post-wait freshness rejection still
leaves its committed nonce spent. Committed-state assertions use fresh observer
connections. Boundary/clock-step tests replace only SQL clock input inside the
test module; arbitration and commits remain real PostgreSQL operations.
Timeout, refused/terminated connection and uncertain-commit tests cover both
absent and committed nonce state. The full suite emits its existing simulated
GeoIP publication failure (`no celery`) and passes.

How to test while these disposable containers are available:

```bash
rtk podman exec siem-phase1b3d-nonce-app-kz0bpa python /app/run_django.py test apps.ingest --noinput
rtk podman exec siem-phase1b3d-nonce-app-kz0bpa python /app/run_django.py test --noinput
rtk podman exec siem-phase1b3d-nonce-app-kz0bpa python /app/run_django.py check
rtk podman exec siem-phase1b3d-nonce-app-kz0bpa python /app/run_django.py makemigrations --check --dry-run --noinput
```

The containers remain available for review. Tests do not approve or verify a
production time provider, physical-storage crash durability, failover/restore
completeness, production capacity or overall network/commit deadlines. Lost
commit acknowledgment is injected immediately after a real database commit;
no customer network or storage faults were induced. The production provider,
evidence transport, recovery fencing and timeout/load budgets still require
explicit operational approval before any future activation. No models,
migrations, existing endpoints, HMAC behavior, dependencies or deployment
configuration changed. No commit, push, merge or deployment was performed.
