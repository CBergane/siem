# Pure inventory v2 preparation implementation plan

> **For agentic workers:** Execute inline with superpowers:executing-plans and
> superpowers:test-driven-development. The user authorized implementation and
> explicitly prohibited commits and changes to existing runtime paths.

**Goal:** Prepare validated, unsaved inventory snapshots and exact 202 response
bytes without persistence or HTTP integration.

**Architecture:** Add `apps/ingest/inventory_v2.py` and its tests. Both entry
points share strict JSON/common-field validation and return `PreparedInventory`
with `snapshot`, `http_status` and `response_body`. This intentionally is not
`PreparedDelivery`: its mandatory persistence callback belongs to a later phase.

**Tech stack:** Existing Django models and the Python standard library only.

**Spec:** [HTTP adapter contract](../specs/2026-10-18-hmac-v2-http-adapter-contract.md).
**Baseline:** `1e4ad6f`; the approved contract is an existing untracked file and
must remain intact. Work in the requested branch/workspace; do not create a
worktree, commit, push, merge or deploy.

## Constraints and review focus

- Existing endpoints, authentication, models, settings, services and agents stay
  unchanged; the HTTP version guard continues rejecting v2.
- Inputs: raw bytes, authenticated organization UUID, delivery UUIDv4 and an
  explicitly supplied timezone-aware trusted `datetime`. Normalize times to UTC.
- Snapshot count is always one, including more than 1,000 internal service entries.
- JSON limits follow the standard decoder's recursion/integer limits; reject
  duplicate keys, non-finite numbers, invalid UTF-8/Unicode and decoded NUL.
  No new protocol depth/digit limit is invented.
- Explicit snapshot seconds are JSON integers excluding bool, from 0 through
  253402300799 inclusive. Presence, not truthiness, selects timestamp precedence.
- A missing trusted time, a malformed trusted context and bad delivery identity
  must not silently fall back to worker time.
- Never call model validation that queries foreign keys, save(), transactions,
  signals, network services or task publication. Model UUID allocation is the
  existing in-memory model-construction behavior permitted by the spec.

## Task 1: Pure preparation and regression tests

**Create:** `apps/ingest/inventory_v2.py`, `apps/ingest/test_inventory_v2.py`.

**Interfaces:**

`prepare_inventory_v2(*, raw_body: bytes, organization_uuid: UUID,
delivery_uuid: UUID, trusted_time: datetime) -> PreparedInventory`

`prepare_service_inventory_v2` takes the same arguments. `PreparedInventory`
holds the unsaved snapshot, `http_status=202`, and compact acknowledgment bytes.
`InventoryValidationError(ValueError)` carries bounded `code`/`http_status` for
400 `invalid_payload` and 413 `payload_too_large`; invalid trusted caller inputs
raise a fixed ordinary `ValueError` instead.

- [x] Write tests for both valid model types and exact acknowledgments; run and
  observe the missing implementation failure in disposable PostgreSQL tooling.
- [x] Add strict JSON, root/member/service/hostname, timestamp and size cases;
  include nesting/numeric boundaries and one-member semantics for large lists.
- [x] Implement the smallest shared validation/preparation helpers; keep all
  existing production files unchanged.
- [x] Prove purity with Django query prohibition, side-effect traps, unsaved
  model state, and receipt validation using a test-only callback.
- [x] Run targeted preparation tests and existing v1 inventory/authorization
  regressions; fix any defect before the full suite.

## Task 2: Isolated verification and review

- [x] Create new named, network-isolated PostgreSQL 16 and cached-image test
  containers with temporary data, no published ports or persistent mounts.
  Disable `.env` loading in a temporary bootstrap and use public test settings.
- [x] Run the complete PostgreSQL Django suite, `check`, and
  `makemigrations --check --dry-run --noinput` only in that environment.
- [x] Check tracked and new-file whitespace, review the whole diff and document
  commands/results, interface limitations and remaining work below.
- [x] Stop for review without committing or activating HTTP v2.

## Verification record

What changed: added the pure module and 23 `SimpleTestCase` tests. Existing
runtime paths, services, models and the approved contract remain unchanged.
No schema incompatibility was found. `PreparedInventory` deliberately has no
persistence callback; a later phase must bind it into `PreparedDelivery`.

The initial targeted run failed with the expected missing-module import. The
first implementation exposed one incorrect test assumption: on Python 3.12,
the C JSON decoder's nesting limit is not `sys.getrecursionlimit()`. A disposable
probe established that depth 1,100 is accepted and depth 10,000 rejected. The
regression now exercises the decoder's actual limit without adding a protocol
depth cap or changing global interpreter limits. Both decoding and encoding
accepted depth 2,000 in that runtime; no encoder incompatibility was reproduced.

Verification used only newly created `siem-phase1b3f2-inventory-pg` and
`siem-phase1b3f2-inventory-app`, with cached images and cgroups disabled for this
host. PostgreSQL **16.15** reported writable primary mode and `fsync`,
`full_page_writes`, `synchronous_commit` all on. Its data lived on a 512 MiB
tmpfs; there were no published ports or persistent mounts. The application
shared only this database's network namespace. A checked source-only archive
was extracted into a new `/tmp` source directory, avoiding stale image sources.
The temporary bootstrap disabled `.env` loading, used public test credentials,
a 3s connection timeout and an in-memory Celery broker. Existing migrations ran
only when Django created its disposable test databases.

Commands run with `rtk podman exec siem-phase1b3f2-inventory-app python3 -B
/tmp/siem-phase1b3f2-run.py` as the prefix:

| Arguments/check | Result |
| --- | --- |
| `test apps.ingest.test_inventory_v2 apps.ingest.tests.ServiceInventoryTests apps.ingest.tests.InventorySnapshotTests apps.ingest.tests.IngestionAuthorizationTests --noinput` | 48 passed in 1.303s, including all 23 new preparation tests |
| `test --noinput` | 254 passed in 50.233s |
| `check` | No issues |
| `makemigrations --check --dry-run --noinput` | No changes detected |
| Tracked-file `git diff --check`, explicit new-file whitespace and Python AST checks | Clean |
| Independent read-only source review | No concrete correctness, security or scoped test-gap findings |

The suite emitted the existing mocked GeoIP publication failure (`no celery`)
and a disposable-source staticfiles-directory warning; neither was a test
failure. Tests prohibit database queries and trap saves, transactions, commit
hooks, sockets, Celery publication and worker-clock use during preparation.
Response bytes pass the existing receipt validator with a **test-only** callback.
Both disposable containers were removed after verification. The public test
bootstrap/source archive remain under `/tmp/siem-phase1b3f2.twNetB` for inspection;
the recorded commands require recreating the disposable environment to rerun.

Remaining work: real persistence callbacks and their PostgreSQL atomicity tests,
HTTP coordination, success bookkeeping, independent clock/readiness/recovery
fencing and raw-ingress approval. No production behavior, durability, recovery
or ingress readiness is established here; HTTP v2 remains rejected.
