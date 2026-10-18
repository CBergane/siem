# Phase 1B.3f.4b.1: pure Nginx and HAProxy v2 preparation

Baseline: `b3633f6` on `refactor/siem-modernization`.
The user authorized implementation of the existing
[adapter contract](../specs/2026-10-18-hmac-v2-http-adapter-contract.md),
verification, and a stop for review without commits or HTTP activation.

## Scope and interfaces

Add only `apps/ingest/logs_v2.py`, `apps/ingest/test_logs_v2.py` and this record.
No existing callers, fixtures, configuration, exports or dependencies change.
Both public functions, `prepare_nginx_v2` and `prepare_haproxy_v2`, take keyword
arguments `raw_body: bytes`, `organization_uuid: UUID`, `delivery_uuid: UUID`
(version 4), and `trusted_time: datetime` (aware, normalized to UTC).

`PreparedLogs` is a frozen result with tuples of unsaved logs and frozen indexed
rejections, shared `server_name`, HTTP status 202, and compact response bytes.
It has no persistence callback. UUIDs and creation/update timestamps are assigned
in memory; content timestamps never default for these two full log formats.

Reuse inventory's strict JSON decoder and its runtime nesting/integer limits,
translating its bounded client errors to `LogValidationError`. Preserve endpoint
field mappings in isolated text parsers, since the legacy parsers discard offsets
or fall back to worker time. Validate recognized timestamps, including HAProxy
fractions (1–6 digits, stored at second resolution), offsets and local DST folds
or gaps. Offset-free times use configured `TIME_ZONE`; trusted time supplies
model bookkeeping defaults only. Do not call model `full_clean`, which can query
foreign keys; validate mapped values directly against model lengths/choices and
PostgreSQL integer limits. All accepted outputs retain original input order.

## Execution

1. Write isolated tests first and observe missing implementation failure.
   Cover mappings, strict decoding, envelope/member limits, timestamp handling,
   rejection precedence, model boundaries, exact acknowledgments, ownership,
   unsaved defaults, and side-effect traps. Receipt compatibility uses test-only
   callbacks. Keep existing v1 regressions.
2. Implement the two entry points and their minimal shared preparation helpers.
   Structural failures are bounded 400/413 errors; member failures produce one
   stable code at the original index, including terminal all-rejected results.
3. Run targeted and full Django tests, checks, migration drift, syntax and
   whitespace checks using newly created disposable PostgreSQL 16 infrastructure.
   Disable checkout `.env` loading, use source-only copies and public test keys,
   no published ports, persistent mounts or external network. Remove only this
   phase's containers after checks. Record exact commands and outcomes here.
4. Independently review the complete change and stop for user code review.

## Review focus

- Invalid explicit timestamps outrank oversized fields and invalid values.
- Bad shared hosts reject the request; bad members retain their original index.
- Maximum-size acknowledgments fit 65,536 bytes without dropping rejections.
- No ORM validation queries, legacy parser clock fallback, production signal
  changes, writes, discovery or publication.
- Accepted log mappings match the existing dedicated routes, including metadata
  and their different raw-line whitespace behavior.

## Verification record

What changed: exactly these three new files:

- `apps/ingest/logs_v2.py`: two pure preparation entry points, isolated parsers,
  field/time validation, frozen results/rejections and deterministic 202 bytes.
- `apps/ingest/test_logs_v2.py`: 27 isolated `SimpleTestCase` regressions.
- `docs/superpowers/plans/2026-10-18-pure-nginx-haproxy-v2-preparation.md`:
  this implementation and verification record.

All existing tracked files remain unchanged. No model/contract incompatibility
was found. For these formats, an absent/invalid bracketed timestamp cannot use
the trusted default. An invalid `log` value is one rejected member under §3;
an invalid `logs` envelope is a structural error. This distinction follows the
approved dedicated-member contract, including for a one-member delivery.

The first isolated run failed with the expected missing `logs_v2` import before
implementation. The initial 25 preparation tests then passed. Independent
read-only review found two quadratic HAProxy regex overlaps: backend/server
tokens shared their slash delimiter, and separator whitespace overlapped the
request trailer. A new regression failed for both malformed inputs, taking
6.2075s and 4.4406s before the fix. The parser now captures the backend/server
token once, splits at the last slash to preserve its legacy mapping, and consumes
separator whitespace once. Post-fix probes of the same 32,811/65,608-character
members took 0.000492s/0.000345s. These are isolated diagnostic samples, not a
deployment performance guarantee. The regression allows a generous 2s per case.
The associated mapping regression preserves multiple-slash backend names and
rejects missing/empty backend or server tokens. No other concrete review findings
remained; the fix was verified by the regressions and full suite.

### Disposable environment

Only new containers `siem-phase1b3f4b1-logs-pg` and
`siem-phase1b3f4b1-logs-app` were used, from cached
`docker.io/library/postgres:16-alpine` and `localhost/siem_web:latest` images.
PostgreSQL reported **16.15**, primary mode, `fsync=on`, `full_page_writes=on`,
and `synchronous_commit=on`. Database data used a 512 MiB tmpfs. Both containers
used `--cgroups disabled`; the database used `--network none`, and the application
shared only that container's network namespace. Inspect confirmed no persistent
mounts or published ports. No existing containers, production or customer Linode
services were accessed.

`git archive HEAD apps config templates static manage.py requirements.txt`
provided the baseline source; only the two new Python files were copied over it.
Execution used a fresh `/tmp/siem-v2-logsrc` directory inside the application
container, avoiding image source. The temporary bootstrap
`/tmp/siem-phase1b3f4b1-run-django.py` was copied as `/tmp/run_django.py`; it
disables `.env` loading, changes to that fresh source directory, supplies public
test credentials and a local disposable database, sets a 3s connection timeout,
and uses in-memory Celery/email backends. No settings file was edited. Existing
migrations ran only as Django created its disposable test database.

### How to test and results

Recreate the isolated environment described above before rerunning these
commands. The test command prefix was:

```bash
rtk podman exec siem-phase1b3f4b1-logs-app python -B /tmp/run_django.py
```

| Arguments/check | Result |
| --- | --- |
| `test apps.ingest.test_logs_v2 --noinput` before implementation | Expected missing-module failure |
| Initial `test apps.ingest.test_logs_v2 --noinput` | 25 passed in 0.107s |
| Backtracking regression before fix | Both adversarial-input subtests failed as expected |
| Final `test apps.ingest.test_logs_v2 apps.ingest.tests --noinput` | 58 passed in 1.982s, including 27 new tests and existing v1 ingestion/version/authorization regressions |
| `test --noinput` | 337 passed in 60.728s |
| `check` | No issues |
| `makemigrations --check --dry-run --noinput` | No changes detected |
| AST syntax checks | All 132 repository Python files passed; both new files also passed on the container's Python 3.12 |
| Tracked-file and explicit new-file whitespace checks | Clean |
| SHA-256 comparison of both new Python files | Checkout and tested source matched exactly |

The existing GeoIP fallback test intentionally logs `no celery`; the full suite
passes. The longest possible acknowledgment (1,000 `invalid_timestamp` rejections)
measured **40,996 bytes**, with every original index retained. Mixed, accepted
and zero-output plans pass `receipt_service._validate_plan` using **test-only**
persistence stubs. Purity tests prohibit SQL on unapproved aliases and trap saves,
transactions, commit hooks, sockets, discovery, enrichment/task publication,
legacy parser execution and worker-clock access, with GeoIP enabled.

Both phase-owned containers were removed after verification. The source archive
and public bootstrap remain at `/tmp/siem-phase1b3f4b1-source.tar` and
`/tmp/siem-phase1b3f4b1-run-django.py` for inspection.

Remaining work: persistence callbacks must preserve prepared IDs/times and bind
the result to `PreparedDelivery` in Phase 1B.3f.4c. HTTP coordination, discovery
writes, enrichment, bookkeeping and HMAC v2 activation were deliberately omitted.
This phase proves pure preparation only. No commit, push, merge or deployment
was performed; the changes stop here for code review.
