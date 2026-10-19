# Phase 1B.3f.4d.2 — Atomic generic HMAC v2 log persistence

Baseline: `22f7f7a`, branch `refactor/siem-modernization`.
Implementation and disposable PostgreSQL 16 verification are authorized in this
checkout. Stop uncommitted for independent review.

## Audit and implementation decisions

The [approved HTTP contract](../specs/2026-10-18-hmac-v2-http-adapter-contract.md)
requires one generic log, discovery, HTTP 201 and the exact finalized log UUID.
`PreparedGenericLog` actually has `log`, `response_body`, `server_name` and
`http_status=201`. `PreparedDelivery` has `http_status`, `response_body` and a
`persist(using=...)` callback. Neither interface needs modification.

The unchanged receipt validator selects 201 for `/api/v1/ingest/log/`, requires
accepted_count=1, no rejections and a canonical string UUID in log_id, then
compares the actual callback count with 1. It does not inspect inserted rows or
prove UUID/ownership equality; the trusted binding must preserve those values.

Reuse `prepare_log_delivery` unchanged by constructing a `PreparedLogs` containing
the same single model, original status and original bytes, with empty rejections
and the original hostname. No parser/batch processing runs in the binding.
This avoids copying or changing the tested parameterized insertion SQL.

The writer adapts every concrete SecurityLog field through the supplied alias,
preserving UUID, organization FK, event/audit timestamps, JSON metadata, source
fields and model defaults. Ordinary bulk_create would replace auto-managed audit
timestamps through pre_save; normal save would also trigger GeoIP/Celery.
The shared direct insert skips both without mutating model state. Discovery
uses the same alias and outer receipt transaction, with existing hostname
exclusions and customization-preserving last_seen updates. ServerAlias has no
production save receivers; SecurityLog's enrichment receiver remains connected
for existing v1 saves. No model, signal or discovery changes are needed.

The callback returns cursor.rowcount only after discovery succeeds. It has no
independent transaction, commit, exception suppression or commit hooks. Existing
receipt failure handling owns rollback and uncertain acknowledgments. Dedicated
log preparation/persistence and generic pure preparation remain unchanged.

Scope: add `apps/ingest/generic_persistence.py`,
`apps/ingest/test_generic_persistence.py`, and this record only. No existing
callers, exports, fixtures, dependencies, configuration or migrations change.

## Validation and future HTTP sequencing

Only a successful `prepare_generic_log_v2` result may be bound. Invalid messages
raise `LogValidationError(ValueError)` before a model/acknowledgment is returned;
there is no zero-output or indexed-rejection generic plan. Do not catch that
error and manufacture a success plan, or defer input validation into persist.

The requested validation boundary means validation must precede receipt/output
**insertion**. Full validation unconditionally before invoking `deliver()` would
conflict with the approved lookup-before-parsing replay rule: an existing receipt
must win even when a current parser would reject the message. The unchanged
service resolves this by running pure preparation inside its durable transaction
on a lookup miss, before receipt insertion, and rechecking a racing receipt on
ValueError. Invalid preparation yields REJECTED, with no receipt or outputs,
never a committed 201 or a committed unavailable receipt. This phase adds no
HTTP coordinator and does not alter that ordering.

Future HTTP orchestration must authenticate/authorize the registry, perform
strict read-only JSON/source authorization before nonce admission, and complete
nonce admission before delivery. Its prepare callback must retain the bounded
typed client error locally and re-raise it. Only a terminal REJECTED plus that
marker maps to whole-request 400 (413 for body size); internal ValueError/invalid
plans without the marker map to 503. REPLAY/CONFLICT take precedence, unexpected
errors remain unavailable, and an admitted nonce remains spent. The preliminary
JSON/source check alone does not validate the message. No current HTTP, nonce or
receipt API changes are authorized or needed; no contract/model conflict blocks
this persistence binding.

## Work and verification

- [x] Inspect the contract, actual interfaces, models/signals, discovery and real
  PostgreSQL receipt/inventory/dedicated persistence tests.
- [x] Write a real PostgreSQL regression first; observe the missing binding.
- [x] Add the minimal binding and complete the four-source regression matrix.
- [x] Run targeted and existing preparation/persistence tests, the full Django
  PostgreSQL suite, system checks, migration drift, syntax and whitespace checks.
- [x] Record exact results and infrastructure, remove only this phase's disposable
  resources, and stop for independent review without committing.

What changed: exactly these three new files; existing tracked files are unchanged.

| File | Change |
| --- | --- |
| `apps/ingest/generic_persistence.py` | 16-line binding reusing the unchanged dedicated writer |
| `apps/ingest/test_generic_persistence.py` | 22 PostgreSQL cases for each of four sources, 88 tests total |
| `docs/superpowers/plans/2026-10-19-atomic-generic-v2-log-persistence.md` | Audit, decisions, verification and integration limits |

The tests compare every concrete persisted field with the original plan and
assert the independently constructed exact 201 acknowledgment, UUID equality,
one receipt/log/discovery set visible only after commit, unchanged prepared
values and model state, actual callback count and propagation of insertion and
discovery errors. Four physical writers prepare different UUIDs and converge on
one winning UUID/response. Exact replay skips parsing and discovery even if a
new preparation has a different UUID/time or the current parser would reject.
Body and all six other route conflicts write nothing; soft/hard pruning never
recreates outputs. Authenticated organization identity wins over spoofed payload
identities, including on the same delivery/agent/hostname across organizations.

Real failure injection includes the receipt hash constraint, SQL division errors
at log insertion and discovery SELECT/INSERT/UPDATE, an AFTER INSERT trigger
that confirms the log and receipt exist before raising SQLSTATE 22012, and a
deferred log FK violation at real COMMIT (23503). Independent physical observer
connections have distinct backend PIDs and assert full rollback, including
existing discovery timestamp/customization preservation. Python injections cover
exceptions after discovery, before commit, and acknowledgment loss after a real
successful commit; the latter leaves a complete output set and retries replay it.
Every test-owned trigger/function is dropped explicitly.

The explicit alias test rejects all default writer SQL under hostile routers,
covering discovery creation/update, rollback, commits and replay. GeoIP-enabled
tests observe no log pre/post-save signals, network/DNS calls, Celery/Kombu
publication, enrichment or commit-hook registration, while ordinary v1 saves
still reach the connected receiver. Invalid JSON, shapes, source and messages
raise typed whole-request 400 errors before binding and produce REJECTED without
any INSERT. No HTTP handler or nonce sequencing is implemented by these tests.

## Disposable infrastructure and commands

Only `siem-phase1b3f4d2-generic-pg` and `siem-phase1b3f4d2-generic-app`, labeled
`siem.phase=1b3f4d2`, are created/inspected. Cached
`docker.io/library/postgres:16-alpine` and `localhost/siem_web:latest` require no
downloads. PostgreSQL reports 16.15, a writable primary, fsync=on,
full_page_writes=on, synchronous_commit=on. Its network mode is none, image
volumes are ignored, and data lives in a 512 MiB tmpfs. The runner shares only
that network namespace and overrides application startup with an idle shell.
Both have no persistent mounts or published ports. The host's existing cgroup
limitation is handled with --cgroups=disabled, with no host changes.

The source-only baseline archive and public bootstrap are in
`/tmp/siem-phase1b3f4d2-tests-oct19`. The bootstrap disables .env loading, changes
to `/tmp/siem-generic-persistence-src`, uses only public disposable credentials,
a 3s connection timeout, an in-memory broker and local-memory email. Only
Django's test database receives migrations; application startup runs none.

How to test after recreating the equivalent disposable environment:

```bash
rtk podman exec siem-phase1b3f4d2-generic-app python -B /tmp/run_django.py test apps.ingest.test_generic_persistence --noinput --verbosity 1
rtk podman exec siem-phase1b3f4d2-generic-app python -B /tmp/run_django.py test apps.ingest.test_generic_persistence apps.ingest.test_generic_v2 apps.ingest.test_logs_v2 apps.ingest.test_security_logs_v2 apps.ingest.test_log_persistence apps.ingest.test_receipt_service apps.ingest.test_inventory_persistence apps.ingest.test_inventory_v2 apps.logs.test_server_discovery --noinput --verbosity 1
rtk podman exec siem-phase1b3f4d2-generic-app python -B /tmp/run_django.py test --noinput --verbosity 1
rtk podman exec siem-phase1b3f4d2-generic-app python -B /tmp/run_django.py check
rtk podman exec siem-phase1b3f4d2-generic-app python -B /tmp/run_django.py makemigrations --check --dry-run --noinput
rtk git diff --check
```

## Verification results

| Check | Result |
| --- | --- |
| Initial targeted generic PostgreSQL matrix | 88 passed in 18.575s |
| Final generic matrix plus generic/dedicated preparation, dedicated persistence, receipt, inventory and discovery regressions | 385 passed in 64.982s |
| Complete final Django PostgreSQL suite | 578 passed in 101.999s |
| Django system checks | No issues |
| Migration drift | No changes detected |
| AST syntax | 145 Python files passed |
| Tracked diff and explicit new-file whitespace/newlines | Passed |
| Existing tracked file changes | None |
| Independent code review | Pending; work stops uncommitted |

The first red run showed the expected missing `generic_persistence` module.
After the first 88-test green run, the trigger regression was strengthened to
assert SQLSTATE 22012 explicitly and an unreachable test branch was removed.
The 385-test group and full suite both include those final tests. The full suite
emits the existing intentionally injected GeoIP `no celery` warning and passes.
No tests are skipped in the reported PostgreSQL runs.

Workspace and tested-container SHA-256 hashes match:

```text
3428020356f7e6f4c49ba14bb7a7c237c11352899ac189ee03bb4c505e9a3565  apps/ingest/generic_persistence.py
e2bec295ed1733bdb06ebe601218baf5a0d24453d0c5dfad69fa5cfd89893415  apps/ingest/test_generic_persistence.py
```

The retained `verified-source.tar` matches the tested final Python source.
Commands above require recreating disposable containers after cleanup.
The disposable test database was confirmed absent, container ownership/isolation
was rechecked, and both phase-owned containers were stopped and removed. No
networks, volumes or unrelated containers were created, inspected or changed.
The baseline archive, bootstrap and final source/audit archive remain in the
documented `/tmp` directory. HEAD remains `22f7f7a` on the requested branch,
with exactly three unstaged new files and no tracked changes.

## Remaining risks and review boundary

The binding accepts trusted application plans; it does not authenticate callers
or sandbox callbacks. Prepare with the same authenticated organization as the
receipt and the approved trusted time, use a fresh plan per attempt, never
mutate it after acknowledgment, and invoke persistence only through deliver().
Direct callback invocation provides no independent atomicity guarantee. Future
model fields, database triggers/defaults, field adapters or discovery receivers
need re-audit. Commit uncertainty is injected around real commits, rather than
physical storage crashes or real network partitions. SQL timeouts do not bound
Python execution or COMMIT acknowledgment; no throughput claim is made.

HTTP orchestration, ingress/readiness/recovery evidence, post-commit publication,
success bookkeeping and activation remain separate phases. HMAC v2 stays
inactive. No v1, HTTP views/URLs, auth, nonce, receipt API/rules, models,
migrations, dependencies or deployment configuration change. No production,
Linode, customer services or unrelated Podman resources are accessed. No commit,
push, merge or deploy; independent code review remains pending.
