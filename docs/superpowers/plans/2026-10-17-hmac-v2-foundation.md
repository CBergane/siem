# Phase 1B.3a — HMAC v2 authentication foundation

Implement only the signing/verification foundation approved in the Phase 1B.3a
request, following [the approved design](2026-10-17-hmac-v2-replay-protection.md).
Work in the requested checkout/branch without commits or deployment changes.

## Scope and implementation sequence

1. Add fixture and adversarial tests in `apps/ingest/test_hmac_v2.py`; observe
   failure before implementing the helpers.
2. Add `apps/ingest/hmac_v2.py` with pure, standard-library `canonicalize_v2`,
   `sign_v2` and `verify_v2` functions. Accept exact method/path/body and an
   iterable of header pairs so duplicate authentication headers remain visible.
   Validate all documented signed-field grammars and exactly one API-key carrier.
   Verify a full 32-byte MAC in constant time and check the inclusive 300-second
   timestamp window using explicit caller-supplied Unix seconds.
3. Keep v2 disconnected from ingestion. Apply the explicitly approved HTTP
   version guard before API-key lookup on all seven routes. Preserve absent
   version and literal `1`; reject every other observable value, including
   comma-joined duplicates, without running either signature verifier.
4. Run targeted and full Django tests on disposable local PostgreSQL, Django
   system checks, migration drift checks and `git diff --check`. Use cached
   images and disposable test databases, without reading `.env` or changing
   existing containers, databases, installed agents or credentials.

## Interface and limits

`canonicalize_v2(*, method, path, headers, body)` returns the canonical bytes.
`sign_v2(*, secret, method, path, headers, body)` returns lowercase hex.
`verify_v2(*, secret, method, path, headers, body, now)` returns a boolean for
MAC/freshness verification. Malformed input raises a bounded `ValueError`
without echoing supplied values. Signing/canonicalization do not require a
signature header; verification does. Header names are case-insensitive, values
are exact. `now` must be an integer provided by the caller, not a captured
process-start clock. No helper reads or writes the database.

These helpers do not authorize tenants or admit a delivery. Concurrent
verification of identical valid inputs succeeds in every thread; nonce
consumption is deliberately absent. Future integration must enforce HTTPS,
original-target and duplicate-header validation before WSGI normalization,
content type/encoding and request limits, current key/agent/source permissions,
and atomic PostgreSQL nonce admission plus transactional receipts before any
v2 delivery can be enabled. No enablement setting is introduced here.

## Deferred work

Nonce persistence/cleanup, receipts/transactions, schema/migrations, durable
agent queues, transport/proxy configuration, fleet migration and protocol
activation require later explicitly authorized phases. No automatic downgrade.

## Verification

Verification used the cached `localhost/siem_web:latest` image, a dedicated
network-isolated PostgreSQL 16 container and Django's disposable
`test_siem_phase1b3aguard` database for the final guard verification.
No existing database or service was changed;
existing migrations were applied only by Django's test-database setup.
The temporary bootstrap supplies public disposable configuration and disables
`.env` loading. No production configuration or new dependency was needed.

| Check | Result |
| --- | --- |
| Before-guard baseline, `python manage.py test --noinput` | 136 passed |
| Guard regressions before production change | 189 expected failing subtests in three methods; no errors |
| `python manage.py test apps.ingest --noinput` | 56 passed, including 25 foundation tests and four new guard tests |
| `python manage.py test --noinput` | 140 passed |
| `python manage.py check` | No issues |
| `python manage.py makemigrations --check --dry-run --noinput` | No changes detected |
| `git diff --check` and whitespace checks for the new untracked files | Clean |
| Independent OpenSSL fixtures | Both the documented 377-byte fixture and empty-body/literal-secret fixture match |
| Read-only code review | Foundation coverage suggestion applied; final guard review reported no findings |

The full suite emits the existing simulated GeoIP publication failure
(`no celery`) and passes. Verification does not prove replay protection:
repeated/concurrent valid primitive verification is intentionally successful.

## Inactive-v2 HTTP version policy

The shared `api_key_required` decorator now checks `X-HMAC-Version` before
API-key lookup. Absent headers and the exact string `1` continue through the
existing v1 authentication and authorization path. Every other observable value
returns HTTP 400 with `{"error": "Unsupported HMAC version"}`. This includes
explicit `2` with a valid v1 or v2 MAC, unknown versions, empty values, whitespace,
controls, alternate numeric representations and comma-joined duplicates. There
is no v2-to-v1 fallback and no activation setting.

Regression tests exercise all seven routes with both supported forms and both
API-key carriers. Rejection tests assert zero database queries and unchanged
logs/snapshots, agent activity and API-key usage. Valid v2 signatures remain
rejected, and explicit v1 still enforces signature and ingestion permissions.
Actual duplicate ASGI header pairs (including differently cased names and equal
`1` values) and combined duplicate values are rejected.

Django ASGI and the configured Gunicorn WSGI adapter combine duplicate headers
with commas, which the exact-value guard rejects. See their
[ASGI request handling](https://github.com/django/django/blob/5.2.8/django/core/handlers/asgi.py)
and [WSGI header handling](https://github.com/benoitc/gunicorn/blob/21.2.0/gunicorn/http/wsgi.py).
An upstream proxy must preserve duplicates for rejection or reject them itself;
the application cannot detect a duplicate discarded before it receives the
request. No proxy/deployment configuration is changed in this phase.

Nonce persistence, receipts, agent changes and protocol activation remain
deferred. The v2 primitives are not connected to an ingestion path.
