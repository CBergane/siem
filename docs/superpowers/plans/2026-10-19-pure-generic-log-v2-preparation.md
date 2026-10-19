# Phase 1B.3f.4d.1 — Pure generic HMAC v2 log preparation

## Scope and files

The corrected request authorizes one pure preparation entry point for
`/api/v1/ingest/log/`, on `refactor/siem-modernization` at `cc5e570`.
The [HTTP contract](../specs/2026-10-18-hmac-v2-http-adapter-contract.md),
especially §§3–4, and unchanged `receipt_service._validate_plan` are authoritative.

Exactly three files are added:

| File | Change |
| --- | --- |
| `apps/ingest/generic_v2.py` | `prepare_generic_log_v2` and frozen `PreparedGenericLog` |
| `apps/ingest/test_generic_v2.py` | Single-message, acknowledgment, validation, ownership and purity regressions |
| `docs/superpowers/plans/2026-10-19-pure-generic-log-v2-preparation.md` | Contract audit, mapping decisions, verification and integration limits |

No existing runtime files change. No HTTP, persistence, authentication, nonce,
receipt-service, signal, model, migration, settings, deployment, enrichment or
bookkeeping changes; no v2 activation, commit, push, merge or deployment.

## Contract audit and preparation behavior

Input is raw `bytes`, an authenticated organization `UUID`, a delivery `UUIDv4`
and an explicit timezone-aware `datetime`. Invalid caller context raises the same
fixed ordinary `ValueError` as dedicated preparation, distinct from client errors.
Trusted time is normalized to UTC once; the worker clock is never sampled.

The JSON root must be an object with supported `source_type` and exactly one
`message`: Nginx common/combined text, HAProxy HTTP text, Fail2ban full/short text,
or a CrowdSec decision object containing `value` and `type`. Arrays, dedicated
`log`/`logs`/`decisions` envelopes, message arrays, string-encoded decisions and
CrowdSec envelopes inside `message` fail with whole-request 400. Unmapped JSON
fields remain ignored after strict decoding; they never override identity or
mapped output. No batch iteration, indexed rejection list or partial result is
implemented. The generic logical member count is always one.

`server_name` defaults to `unknown`; an explicit value must be a string of
1–255 characters and supplies `source_host` for every source, overriding neither
ownership nor source selection. Payload organization, agent, delivery and log IDs
are ignored. Only the caller's organization UUID supplies the unsaved foreign key;
no relation is fetched and no model/FK uniqueness validation queries are run.

The frozen result contains one unsaved `SecurityLog`, compact UTF-8 response bytes,
the common server name and HTTP status 201. Its model UUID is allocated before
rendering the exact ordered keys `delivery_id`, `result`, `accepted_count`,
`rejected`, `log_id`. Counts are always 1 and 0 rejections. The result contains
no persistence callback. Models remain mutable, as with existing dedicated plans;
future callers must not mutate a prepared log after its acknowledgment is built.
Fresh preparations may allocate different UUIDs; deterministic bytes are relative
to the finalized UUID. Only a future committed receipt selects the winning bytes.

## Field mappings and v1 differences

The new module reuses the existing pure `_parse_line`, `_parse_decision`,
`_parse_fail2ban`, `_timestamp` and `_field_error` helpers without changing them.
It does not invoke legacy parsers or wrap dedicated batch preparation.

| Source | Preserved mappings and defaults |
| --- | --- |
| Nginx | Source IP, method, path, integer status/bytes, user agent (`""` when absent or `-`), stripped raw text; metadata `remote_user` (`""` for `-`) and `request_full`. Referer has no model field and remains unmapped. |
| HAProxy | Source IP and port, method, path, integer status/bytes, original raw text including surrounding whitespace; metadata frontend, backend (split at the final `/`) and integer timings `tq`, `tw`, `tc`, `tr`, `tt`. |
| CrowdSec | Decision `value` supplies source IP; `ban` → ban, `captcha` → challenge, `throttle` → rate_limit, other nonempty strings → deny, case-insensitively. Scenario containing exploit/CVE → critical, attack/scan → high, otherwise medium. Reason is scenario, default `Unknown scenario`. Raw text is `json.dumps(decision)`. Metadata retains decision ID (any valid JSON, default null), duration (`""`), scope (`Ip`), scenario (`""`) and origin (`""`). |
| Fail2ban | Source IP; ban → ban/high, unban → allow/low, case-insensitively. Existing jail/reason mappings and stripped raw text are retained; metadata holds jail, original action spelling and nullable integer duration seconds. |

HTTP status mappings remain: >=500 → deny/high; 403 → deny/medium;
429 → rate_limit/medium; other >=400 → deny/low; otherwise allow/low.
Unmapped nullable network/HTTP/geolocation fields retain model nulls; blank text
retains empty strings; GeoIP is false and unset. Created/updated timestamps use
the normalized trusted time; deleted time remains null.

The v1 generic view drops HAProxy `src_port` and Nginx `user_agent` even though
its parsers provide them. Generic v2 retains both, matching established dedicated
v2 output and the contract's port/user-agent validation requirements. The v1 view
and parsers remain unchanged. Other deliberate v2 differences are strict JSON and
field validation, literal IPv6 support from the existing pure helpers, object-only
CrowdSec input, and timestamp rules below; no schema expansion is introduced.

## Validation and error order

Strict UTF-8 decoding rejects duplicate keys at any depth, decoded NUL, unpaired
surrogates, malformed JSON, nonfinite constants/floats and decoder nesting/numeric
limits, including in ignored fields. Raw bytes are not rewritten. The inclusive
request limit is 1,048,576 bytes; excess raises `LogValidationError` with
`payload_too_large`/413 before JSON decoding. Other invalid client payloads raise
only `invalid_payload`/400, without raw input or exception details.

Order is caller-context validation, request size/strict JSON, source, common host,
message shape, parsing, timestamp, mapped text lengths and remaining field values.
Generic failures all reject the whole request, so dedicated indexed rejection
codes are not exposed. Unexpected internal failures propagate; they must become
unavailable outcomes in future integration, not client/member rejections.

Explicit recognized timestamps must parse. Offsets are honored; offset-free times
use Django's `TIME_ZONE`; unrepresentable UTC conversions and ambiguous/nonexistent
local times fail. HAProxy and Fail2ban fractions are validated and stored at second
resolution; Nginx uses its existing recognized second-resolution format. Only
short Fail2ban and CrowdSec use trusted time (including its microseconds).
Arbitrary CrowdSec `timestamp`/`captured_at` properties remain unmapped, as in
dedicated v2; they cannot replace its trusted timestamp.

Model character limits are enforced without truncation: host 255, method 10,
path 2048, user agent 512, reason 255, plus existing mapped field limits/choices.
IPs must be literals without zone IDs. Ports are 0–65535; status values are
0–2^31−1, byte counts 0–2^63−1. Fail2ban durations are nullable or 0–2^63−1;
CrowdSec type must be nonempty and optional scenario/origin/duration/scope strings
cannot be null or other JSON types. HAProxy timings remain integer JSON metadata.
The acknowledgment limit is 65,536 bytes inclusive; overflow is an internal
`RuntimeError`, never truncation or a client validation error.

## Verification

The new test module first failed with the expected missing `generic_v2` module
before implementation. The completed implementation passed the following checks:

| Check | Result |
| --- | --- |
| Existing dedicated Nginx/HAProxy/CrowdSec/Fail2ban pure preparation baseline | 58 passed in 0.246s |
| Final generic preparation tests | 26 passed in 0.041s |
| Ingestion regression run (before adding the final acknowledgment-overflow test) | 393 passed in 58.812s |
| Complete final Django suite, including that additional test | 490 passed in 70.221s |
| Django `check` | No issues |
| `makemigrations --check --dry-run` | No changes detected |
| AST syntax check of all tracked Python files and both new Python files | 143 files passed |
| `git diff --check` and explicit whitespace/newline checks of all three new files | Passed |

The generic tests use `SimpleTestCase`, which prohibits database queries, plus
failure traps for saves, transactions, commit hooks, sockets, enrichment,
publication, discovery, worker-clock sampling and calls to legacy source parsers.
Receipt compatibility uses only `PreparedDelivery` with a test-only persistence
stub and the real unchanged `_validate_plan`; no new persistence is implemented.
The complete suite exercises real PostgreSQL receipt/nonce/persistence behavior,
inventory and existing v1 HTTP routes. The full run logs the existing intentionally
injected `Failed to queue GeoIP enrichment ...: no celery` diagnostic; it passes.

Only newly created `siem-phase1b3f4d1-generic-pg` and
`siem-phase1b3f4d1-generic-app`, labeled `siem.phase=1b3f4d1`, are used.
Cached `docker.io/library/postgres:16-alpine` and `localhost/siem_web:latest`
images require no downloads. PostgreSQL reports **16.15**, writable primary mode,
`fsync=on`, `full_page_writes=on`, `synchronous_commit=on`. PostgreSQL uses
`--network none`, ignored image volumes and a 512 MiB data tmpfs. The runner
shares only its network namespace, executes an explicit idle shell command
instead of the image's application startup, and has no host mounts or ports.
Both containers have empty persistent mount and port-binding lists. The host
lacks the expected `pids` cgroup controller; the initial empty failed container
was removed and recreated with `--cgroups=disabled`, with no host changes.

Source is copied from a source-only baseline archive excluding `.env`, then the
two new Python files are copied in. The public bootstrap disables `.env` loading,
uses disposable credentials, a 3s database connection timeout and an in-memory
broker, and creates an empty staticfiles directory only in the disposable copy.
Only Django test-database creation applies migrations; no application migrations
run at container startup. The final test database is confirmed absent. This phase's
two containers are removed after verification; no existing containers, networks
or volumes are inspected or changed. No production, Linode or customer access.

How to test in an equivalent recreated disposable environment:

```bash
rtk podman exec siem-phase1b3f4d1-generic-app python -B /tmp/run_django.py test apps.ingest.test_generic_v2 --noinput --verbosity 1
rtk podman exec siem-phase1b3f4d1-generic-app python -B /tmp/run_django.py test apps.ingest --noinput --verbosity 1
rtk podman exec siem-phase1b3f4d1-generic-app python -B /tmp/run_django.py test --noinput --verbosity 1
rtk podman exec siem-phase1b3f4d1-generic-app python -B /tmp/run_django.py check
rtk podman exec siem-phase1b3f4d1-generic-app python -B /tmp/run_django.py makemigrations --check --dry-run
rtk git diff --check
```

The public bootstrap and baseline/final source archives are retained at
`/tmp/siem-phase1b3f4d1-tests-oct19`; commands require recreating the disposable
containers after cleanup. Final scope is exactly the three new files listed
above, unstaged, with HEAD still `cc5e570` on the requested branch.

## Remaining integration risks

This phase proves in-memory preparation and compatibility with `_validate_plan`
using test-only persistence stubs. It does not implement or prove real generic
receipt/output atomicity, HTTP error translation, source authorization ordering,
replay/race behavior, signal-free persistence or post-commit publication. Future
integration must preserve caller ownership, the finalized log UUID and trusted
timestamps, and must never persist or create a receipt for a rejected payload.
The existing dedicated `prepare_log_delivery` expects `PreparedLogs`; this new
single-log result is intentionally not connected to that persistence adapter.
Ingress/readiness/recovery evidence and independent approval remain prerequisites
to any v2 activation. Work stops uncommitted for independent review.
