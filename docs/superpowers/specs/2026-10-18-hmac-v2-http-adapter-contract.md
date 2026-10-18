# Phase 1B.3f.1 — HMAC v2 HTTP adapter contract

**Status:** Specification for review; no implementation or activation authorized.
**Baseline:** `refactor/siem-modernization`, `1e4ad6f`.

Specify one shared adapter for all seven routes, using the existing
[HMAC primitives](../../../apps/ingest/hmac_v2.py),
[nonce service](../../../apps/ingest/nonce_reservation.py), and
[receipt service](../../../apps/ingest/receipt_service.py). This contract refines
the [replay/receipt design](2026-10-17-postgresql-replay-receipts-design.md).
Its publication rule supersedes that design's §3.3 `on_commit` recommendation.
Documentation only: no runtime, model, migration, configuration, route, agent,
container or production changes; no Linode access, commit, push, merge or deploy.

## 1. Version routing and trusted ingress

- An absent version or exact `X-HMAC-Version: 1` follows the unchanged v1 path.
  Preserve its API-key carrier precedence, whitespace handling, body-only HMAC,
  timestamp checks, source permissions, parsers, responses and activity policy.
- Exact `2` selects only the v2 adapter. Unknown, empty, malformed or duplicate
  versions retain the existing 400 unsupported-version rejection. Never retry a
  failed v2 request through v1, infer its version from its body, or rewrite it.
- Until separately approved activation, even valid v2 requests retain the current
  400 `{"error":"Unsupported HMAC version"}` rejection before database access.
  Contract approval alone does not authorize replacing that guard.

For v2, the trusted ingress must establish all of the following **before** URL
normalization, redirects or Django header normalization:

| Input | Required contract |
| --- | --- |
| Transport/target | HTTPS at the approved public boundary; exact uppercase `POST`; original ASCII origin-form target equal to one path in §2. No query, including bare `?`, percent escapes, repeated slashes, dot segments, backslashes, fragments, alternative prefixes or redirects. |
| Raw evidence | Preserve the original public target, authentication field occurrences and their interpretation as server-owned request context. Authenticate any proxy-to-application metadata channel, strip client attempts to supply that metadata, and prevent bypass of the checking ingress. Missing or inconsistent evidence closes v2. |
| Headers | Case-insensitive names; reject duplicate authentication fields even when equal, underscore aliases, folded/comma-joined values, controls, NUL and observable value whitespace. Normal HTTP framing whitespace is handled by the agreed HTTP parser. Do not `.strip()` signed values in application code. |
| API-key carrier | Exactly one occurrence of either `X-API-Key` or `Authorization: Bearer <token>`, including rejection when the second carrier is empty. Match the existing v2 printable-ASCII `frc_` grammar and hash the complete token. |
| Entity | Exact `Content-Type: application/json`, without parameters; no `Content-Encoding`. Hash unchanged entity bytes after transfer framing removal. No decompression, JSON reserialization, Unicode normalization or newline changes. Enforce declared and actual size at most **1,048,576 bytes**; reject invalid/ambiguous framing. |

Authentication fields are `X-HMAC-Version`, `X-Agent-Id`, `X-Timestamp`, `X-Nonce`,
`X-Delivery-Id`, `X-Signature`, `X-API-Key` and `Authorization`. Retain the exact
grammars and canonical bytes in `hmac_v2.py`: version `2`, agent ID
`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, positive decimal timestamp without leading zeros
at most `2^63-1`, 64 lowercase nonce hex characters, canonical lowercase UUIDv4
delivery ID and 64 lowercase signature hex characters. Authentication values
are ASCII and at most 1,024 characters. No signing-format change is permitted.

Gunicorn `RAW_URI` cannot prove that a preceding proxy preserved the public
target. `request.path`, reconstructed URLs and normalized headers are insufficient.
ASGI `raw_path` plus an empty query string cannot prove absence of a bare `?`.
V2 permits no path rewrites; deployments needing them require a contract revision.

Ingress must not strip, replace or synthesize authentication fields. Missing v2
fields fail authentication. If only the version is stripped, the unchanged v1
branch cannot authenticate a genuine v2 MAC. The application cannot reconstruct
discarded evidence; real-ingress verification must establish preservation.

## 2. Ordered admission and transaction contract

All paths below have prefix `/api/v1/ingest/`:

| Path suffix | Source authorization | Winning output set | Success |
| --- | --- | --- | --- |
| `haproxy/` | Fixed `haproxy` | Accepted `SecurityLog` rows plus discovery | 202 |
| `nginx/` | Fixed `nginx` | Accepted `SecurityLog` rows plus discovery | 202 |
| `crowdsec/` | Fixed `crowdsec` | Accepted `SecurityLog` rows plus discovery | 202 |
| `fail2ban/` | Fixed `fail2ban` | Accepted `SecurityLog` rows plus discovery | 202 |
| `log/` | Body `source_type` | One `SecurityLog` plus discovery | 201 |
| `inventory/services/` | Inventory exemption | One `ServiceSnapshot` | 202 |
| `inventory/` | Inventory exemption | One `InventorySnapshot` | 202 |

Execute these steps in order; rejection stops the sequence:

1. **Check routing and transport.** Apply §1. Select the configured PostgreSQL
   primary alias. Require idle autocommit in both Django and the native driver;
   reject an enclosing atomic/manual transaction without changing its state.
   Mark each actual resolved view `non_atomic_requests` for that alias. Never
   force autocommit, commit, roll back or close a caller's transaction to proceed.
2. **Authenticate the registry.** Validate the full current API key, its active,
   non-deleted and unexpired state, active/non-deleted organization and
   `can_ingest`. Resolve the active/non-deleted agent within that organization.
   Registry objects supply all ownership/scope UUIDs; ignore payload identities.
3. **Verify HMAC and authorize the source.** Obtain a trusted preliminary primary
   UTC sample under the approved readiness contract, outside either durable
   transaction; supply its floored Unix seconds to unchanged `verify_v2`.
   Enforce inclusive ±300 seconds, without a worker-clock fallback.
   An empty `allowed_sources` is unrestricted; dedicated routes use their fixed
   source. Only generic `log/` performs strict read-only JSON decoding and
   object/nonempty-string `source_type` validation here, to check current source
   permission before receipt access. Parser availability remains preparation
   validation. Inventory continues to ignore the log-source list.
4. **Commit nonce admission.** Call `reserve_nonce` with authenticated UUIDs,
   the validated nonce decoded to 32 bytes, signed timestamp and explicit
   readiness. Only `RESERVED` after its acknowledged independent commit and
   final clock/freshness check permits step 5. Scope spans routes, API keys and
   secret rotations. Never delete or renew a reservation because later work
   fails. Other outcomes use §5 and prohibit receipt access and persistence.
5. **Resolve the delivery.** Call `deliver` on the same alias with authenticated
   UUIDs, header delivery UUID, exact method/path/body and pure `prepare`.
   Its second independent outermost durable transaction looks up the full
   `(organization_uuid, agent_uuid, delivery_uuid)` scope before parsing.
   Matching method/path/SHA-256 returns the original result; mismatch conflicts.
   Only a miss runs preparation, then inserts the complete receipt before
   outputs. Only the insert winner invokes persistence. Preserve the service's
   fresh SELECT after a racing conflict and recheck after preparation rejection.
6. **Complete after confirmed commit.** Use the returned stored status/body for
   `COMMITTED` or `REPLAY`. Execute §6 publication only for `COMMITTED`, and §7
   bookkeeping for both successful outcomes. These are outside both service
   transactions and cannot change the acknowledgment.

Retries need fresh authentication/nonce and the same delivery ID/method/path/body.
Different delivery IDs with identical content remain distinct deliveries.

### Callback obligations

`prepare()` returns `PreparedDelivery(http_status, response_body, persist)`.
Allocate unsaved instances/UUIDs and validate in memory: no queries (including
model/FK validation), lazy relation access, activity updates or I/O. Except for
generic source authorization, validation stays here so existing receipts take
precedence over current parsers.

`persist(using=...)` writes all accepted outputs and required discovery changes
on that exact alias and transaction, then returns the accepted **output** count.
Discovery rows are additional writes, outside that count. Discover only when
at least one log is accepted; retain existing hostname exclusions. Inventory
does not acquire discovery. Use normal insert errors, never `ignore_conflicts`.
Do not suppress errors, roll back accepted outputs in recovered savepoints,
return a stale count or use another connection. ORM internal blocks must preserve
the complete write set; a returned count alone cannot prove outputs exist.

Neither hook may control transactions, register `transaction.on_commit`, publish,
call a network service or invoke synchronous enrichment. Use signal-free v2 log
insertion, including a one-object bulk insert for generic logs; preserve v1's
existing signal behavior. Make discovery alias propagation explicit. Do not
invoke decorated legacy views as callbacks or globally disconnect signals.

The services retain `READ COMMITTED`, local synchronous commit and 2s lock/10s
statement budgets. Those budgets do not bound Python work, connection setup or
COMMIT acknowledgment; total deadlines require operational approval.

## 3. Payload validation and terminal rejection

Decode strict UTF-8 JSON: reject malformed/empty JSON, duplicate keys, non-finite
numbers, invalid Unicode and decoded NUL. Decoder limits, including excessive
nesting/numeric size, fail as invalid JSON. Keep signed/fingerprinted bytes intact.

### Accepted shapes

- **HAProxy/Nginx/Fail2ban:** an object containing exactly one of `log` or `logs`.
  `log` denotes one member; `logs` must be a list of 1–1,000 members. Reject both
  fields, missing fields, non-list `logs` and empty batches structurally. Each
  member must be a nonempty string; bad members follow the rejection rules below.
- **Dedicated CrowdSec:** accept an object with `decisions: [members...]`, a
  nonempty top-level decision array, or one decision object identified by at
  least one of `value`, `type`, `scenario`. An envelope must not also contain
  those standalone-decision fields. Its `decisions` must be a list of 1–1,000.
  Each decision must be an object; string-encoded decisions are rejected members.
  Top-level arrays use `server_name="unknown"`; objects may supply the common
  `server_name`. A decision requires a valid IP `value` and nonempty string
  `type`; supplied `scenario`, `origin`, `duration` and `scope` must be strings.
  Retain existing action/severity and metadata mappings, including unknown
  string decision types mapping to `deny`.
- **Generic log:** an object with supported `source_type` and one `message`.
  Supported sources are `haproxy`, `nginx`, `crowdsec`, `fail2ban`. The message
  is a nonempty string for text parsers, or one decision object for CrowdSec.
  No batch or CrowdSec envelope is accepted here. Any invalid message is a
  whole-request rejection, with no receipt.
- **Service inventory:** an object with a nonempty `services` list of objects.
  Each entry has nonempty string `name`; optional `state` is a string and
  optional `enabled` is a boolean. The complete snapshot is **one** logical
  member; invalid entries reject the entire snapshot. Service entries are not
  separately acknowledged batch members.
- **Inventory:** an object with a nonempty object `payload`; the complete
  snapshot is one logical member. Preserve arbitrary valid JSON payload data.

Keep existing output field mappings. Apply v2 validation/time handling in adapters
without changing shared v1 parsers; unknown fields never select authorization.

### Failure classification

| Failure | Classification and result |
| --- | --- |
| Bad JSON; wrong envelope/root; missing/both batch selectors; empty batch; unsupported generic source | Whole-request 400; no receipt or outputs. Generic JSON/source checks needed for authorization occur before nonce admission; other checks occur in `prepare`, after admission. |
| More than 1,000 log/decision members | Whole-request 413 in preparation; no new receipt/outputs. |
| Bad shared `server_name` | Whole-request 400. If present it must be a nonempty string of at most 255 characters; absence means `unknown`. |
| Invalid explicit snapshot time | Whole-request 400. `captured_at` on services; `timestamp`, otherwise `captured_at`, on inventory. The selected field must be a JSON integer, excluding bool, in `[0, 253402300799]`, interpreted as UTC Unix seconds. Explicit null, strings, floats and out-of-range values fail. If both inventory fields exist, `timestamp` wins. |
| Missing content time | Use the preliminary trusted UTC sample from §2 once for candidate defaults. Short Fail2ban and CrowdSec use this default; snapshot times default only when the selected field is absent. This is independent of the signed transmission timestamp. |
| Invalid explicit log timestamp | Dedicated `invalid_timestamp`; generic 400. Validate recognized formats instead of using legacy fallback. Honor offsets; otherwise use `TIME_ZONE`. Unrepresentable, ambiguous/nonexistent local times fail. Validate HAProxy fractions; retain second-resolution storage. |
| Oversized mapped text field | Per-member `field_too_long` in dedicated batches; generic 400. Enforce existing model character limits (host 255, method 10, path 2048, user agent 512, reason 255); do not truncate. Shared host errors follow the shared-field rule above. |
| Wrong member type, missing decision fields, unparseable log, invalid mapped values | Per-member rejection in dedicated batches; generic 400. Validate IP literals, mapped field types/choices and database integer ranges; ports must be 0–65535 and byte counts nonnegative. Snapshot validation failures are always whole-request 400. |
| Database/discovery failure or unexpected callback exception | `UNAVAILABLE`/503; roll back receipt/outputs. Never classify these as rejected members. |

Use one stable rejection code per original zero-based index, in ascending index
order. If multiple apply, precedence is `invalid_member`, `parse_error`,
`invalid_timestamp`, `field_too_long`, `invalid_field`. Wrong member shape or
missing required decision fields uses `invalid_member`; an unrecognized log
format uses `parse_error`. A recognized format with bad time uses
`invalid_timestamp`. Do not include raw input, error excerpts or exception text.

Dedicated mixed/all-rejected batches commit terminal 202 receipts atomically with
accepted outputs, including zero outputs. Structural failures create no receipt.
Every post-admission failure leaves the nonce spent. Before rejecting preparation,
`deliver` rechecks for a racing committed receipt, which takes precedence.

## 4. Exact acknowledgment contract

Use `Content-Type: application/json`, compact UTF-8 JSON, the key order below,
no extra keys/newline. Replay returns stored status/bytes without rebuilding them.

Generic success, HTTP **201** (IDs here are public examples):

```json
{"delivery_id":"123e4567-e89b-42d3-a456-426614174000","result":"accepted","accepted_count":1,"rejected":[],"log_id":"123e4567-e89b-42d3-a456-426614174001"}
```

Dedicated log success/partial/rejected or inventory success, HTTP **202**:

```json
{"delivery_id":"123e4567-e89b-42d3-a456-426614174000","result":"partial","accepted_count":1,"rejected":[{"index":1,"code":"parse_error"}]}
```

- `delivery_id` is the canonical header UUIDv4. Generic `log_id` is the UUID of
  the one planned and persisted log, allocated before rendering the response.
- For `N` logical members, `1 <= N <= 1000`, `0 <= accepted_count <= N`, and
  `accepted_count + len(rejected) == N`; booleans are not counts/indices.
  Rejected indices are unique and in `[0, N)`. Inventory has `N=1`, accepted
  count 1 and no rejections; its internal lists do not change that count.
- `result` is `accepted` when all members succeed, `partial` when both counts
  are nonzero, and `rejected` when accepted count is zero. Generic success
  always accepts one member; generic parse failure is 400 without a receipt.
- Maximum receipt body is **65,536 bytes**, inclusive. Fixed codes and compact
  rendering must fit all 1,000 rejections. Never truncate a rejection list.
  An oversized generated acknowledgment is an adapter defect: 503 before writes.
- A receipt remains authoritative after parser changes, renames, credential
  rotation or output pruning. Do not recreate removed outputs. Retain receipt
  identities and bytes for the enrollment's admissible lifetime; no receipt TTL.

## 5. V2 failure responses and retries

Future adapter failures use JSON `{"error":"<code>"}` without sensitive details.
The inactive/unsupported version guard retains its existing response from §1.

| Condition | Status / code |
| --- | --- |
| Invalid original target or malformed required v2 headers | 400 / `invalid_target` or `invalid_authentication` |
| Non-POST method | 405 / `method_not_allowed`, with `Allow: POST` |
| Unsupported content type/encoding | 415 / `unsupported_media_type` |
| Body or logical batch size exceeded | 413 / `payload_too_large` |
| Registry credentials invalid, or `verify_v2` false (MAC/freshness) | 401 / `authentication_failed` |
| Organization, agent or source permission denied | 403 / `forbidden` |
| Nonce `STALE` | 401 / `stale_timestamp` |
| Nonce `REPLAY` | 409 / `replay_detected`; never return a receipt |
| Receipt `CONFLICT` | 409 / `delivery_conflict` |
| Receipt `REJECTED` from payload validation | 400 / `invalid_payload` (size exception below) |
| Readiness/evidence absent or uncertain; either service `UNAVAILABLE`; unexpected adapter/plan failure | 503 / `ingest_unavailable` |

Preparation records a bounded typed client error locally; expose it only after
`deliver` returns `REJECTED`, distinguishing 413 from ordinary 400. Without that
client-error marker, `REJECTED` means an invalid internal plan: 503. Adapter input
`ValueError` is also 503. `REPLAY`/`CONFLICT` always take precedence.

After 503/lost response, back off and retry the same delivery with fresh
authentication. Uncertainty does not prove rollback: unknown nonce commit forbids
delivery; unknown receipt commit forbids success, publication and bookkeeping.
Corrected bodies need new delivery IDs. Never repackage already accepted members.

## 6. Enrichment publication

Only after `deliver()` returns **COMMITTED**, enqueue enrichment for that
request's newly accepted logs, when GeoIP is enabled. Use
`enqueue_geoip_enrichment(log, allow_sync=False)` outside both transactions.
No synchronous HTTP fallback, commit hooks, success publication from signals,
or publication on `REPLAY`, `CONFLICT`, `REJECTED` or `UNAVAILABLE` is allowed.
Catch bounded publication failures without altering stored status/body or
retrying output persistence. Fully rejected batches and snapshots publish none.

A crash after commit/before publication, uncertain commit, broker failure or task
loss can leave logs unenriched. Receipt replay must not republish. Database
deduplication does not guarantee durable or exactly-once external publication.

A separately approved recovery mechanism must scan committed eligible logs,
retry safely and fairly, avoid starvation by private/unenrichable IPs, and be
tested/scheduled before claiming eventual enrichment. Existing helper functions
are not proof of configured recovery. Recovery operates independently of receipt
replays. No scheduler change or outbox is introduced by this specification.

## 7. Success bookkeeping

`total_requests` counts successful authenticated HTTP requests. A terminal 202
counts even with zero accepted outputs; its body explicitly reports rejection.

| Durable HTTP outcome | API-key usage | Agent activity | Other ingestion effects |
| --- | --- | --- | --- |
| `COMMITTED`, one or more outputs | Increment once; advance `last_used_at` | Existing five-minute throttle | Only winning outputs/discovery; §6 publication |
| `COMMITTED`, fully rejected 202 | Same | Same | No logs, discovery or enrichment |
| Successful receipt `REPLAY`, including rejected 202 | Same, for this fresh-auth request | Same | No output, discovery or publication |
| Any 4xx/5xx, denied or uncertain transmission | No update | No update | Only an already committed nonce or uncertain receipt may remain |

After success, require idle autocommit again and use a separate short bookkeeping
transaction on the same alias; otherwise skip without touching caller work.
Sample UTC bookkeeping time once. Increment with database `F('total_requests') + 1`,
never read/increment/save. Advance `last_used_at` monotonically; conditionally
update `last_seen_at` only if null or more than five minutes old. Scope updates
to authenticated key/agent/organization and skip deleted/inactive rows. Counter
locks must remain outside receipt transactions.

On failure, roll back only bookkeeping, log a sanitized diagnostic and return
the original acknowledgment. No persistence retry or legacy decorator fallback.
Crashes may omit updates: these fields are best-effort telemetry, not billing
or a delivery ledger. No repair job is included.

## 8. Verification boundaries and required regressions

Use newly isolated PostgreSQL 16, `TransactionTestCase`, independent observers
and race barriers. Ordinary `TestCase`/SQLite cannot prove commit/race guarantees.
Keep existing ingestion, organization, log, dashboard and configuration suites;
synthetic receipt tests cannot validate real endpoint callbacks.

| Isolated Django/PostgreSQL checks | Required assertion |
| --- | --- |
| Seven real handlers and both versions | Missing/explicit `1` and both legacy key carriers retain behavior; inactive v2 remains rejected. Activated test seam never falls back after any v2 failure. Preserve inventory exemption and dedicated source selection. |
| Authorization with existing receipts | Revoked/deleted/expired keys, inactive/deleted organizations/agents, foreign agents, payload UUID spoofing and disallowed sources reveal no receipt and update no usage/activity. |
| Nonce and receipt order | Reused authentication fails before lookup. Fresh nonce resolves an existing receipt. Output/preparation/discovery failure cannot release a committed nonce. |
| Real persistence callbacks | Assert exact IDs, ownership, fields, counts and discovery writes through independent committed reads. Inject receipt, mid-output, discovery and commit failures; neither partial outputs nor receipts survive rollback. Audit aliases, signals and swallowed savepoint errors. |
| Concurrent requests | Same nonce has one admission; fresh nonces racing one delivery have one writer and byte-identical responses. Changed route/body/member order conflicts; rollback permits takeover. Different delivery IDs preserve legitimate repeated logs. |
| Validation and acknowledgment boundaries | Every §3 shape/error; mixed/all-rejected batches with original indices; UTC/offset/default/ambiguous timestamps; oversized fields; exact 1 MiB, 1,000-member and 64 KiB boundaries; stable generic log ID. |
| Recovery of an uncertain delivery | Inject failures around both real commits, drop acknowledgments, change parsers/defaults/credentials, and prune outputs. Fresh-auth retries settle the original receipt without reinsertion or publication. |
| Side effects and bookkeeping | Enable GeoIP; assert broker calls see independently committed rows and no active transaction. Replay/rollback publishes none. Broker/bookkeeping failure preserves response bytes; concurrent counters do not lose increments; test fully rejected batches and all failure outcomes. |
| Transaction ownership and readiness | Test resolved `non_atomic_requests` under `ATOMIC_REQUESTS`, explicit outer/manual/raw-driver transactions, unavailable/read-only database, missing/stale evidence, clock steps, ±300/301 boundaries and wait/commit freshness. Caller sentinel data remains under caller control. |
| Supplied raw metadata | Reject duplicates, both carriers, missing fields, rewritten/ambiguous targets and inconsistent evidence using fixtures. These establish application checks only. |

**Real proxy verification:** use an approved disposable stack matching the public
proxy chain/server. Send raw duplicate/case-variant/underscore/folded headers,
stripped/substituted auth fields, both carriers, escaped/dot/slash/query/absolute
targets, redirects, forged forwarded metadata and body/framing transformations.
Prove rejection before normalization, exact target/entity preservation, HTTPS
trust, protected metadata provenance and no backend bypass. Django client,
RequestFactory and ASGI fixtures cannot prove these properties. Production
access/change is not authorized.

## 9. Remaining operational approvals and staged checklist

Production v2 stays closed pending **independent approval and evidence** for
clock/readiness, recovery fencing and ingress. No environment flag or worker
clock may bypass these gates. Test providers remain confined to tests.

| Open operational decision | Required before production enablement |
| --- | --- |
| Clock/readiness provider | Approve evidence source, primary identity/durability checks, delivery to workers and preliminary time sampling. Evidence age at most 10s against monotonic time; reject clock steps/uncertainty and offsets above 30s; clock bounds width at most 60s. |
| Recovery fencing | Approve primary fencing, consistent ledger/output/registry backup recovery, permanent enrollment identity rules and incident reopening. Nonce-only loss requires 660s of stable monotonic cooldown; missing receipt history cannot be repaired by cooldown and keeps affected enrollments closed. |
| Ingress | Approve the checking boundary, protected metadata channel, network access restrictions and actual proxy/server evidence from §8. No v2 rewrites under this contract. |
| Workload/retention | Approve connection/request/commit deadlines and measured 2s/10s budgets, receipt lifetime capacity, safe nonce cleanup and monitoring. Never prune receipts or live nonces to regain admission. |
| Enrichment recovery | Approve whether eventual enrichment is required for rollout and provide a tested recovery schedule/eligibility policy before promising it. Publication failures alone cannot invalidate committed ingestion. |

Implementation is a future authorization; use small independent phases:

- [ ] Review and approve this contract; reconcile any requested changes here.
- [ ] Add pure preparation/validation tests and plans; keep production v2 closed.
- [ ] Add real inventory callbacks and PostgreSQL atomicity/replay tests.
- [ ] Make discovery alias-explicit; add dedicated log callbacks and rejection tests.
- [ ] Add generic signal-free persistence and post-`COMMITTED` publication tests.
- [ ] Add isolated success bookkeeping and concurrency/failure tests.
- [ ] Add the shared HTTP coordinator and all seven-route regressions using an
  explicit isolated test seam; retain the production rejection guard.
- [ ] Complete independent readiness, fencing, ingress and workload reviews.
- [ ] Seek separate activation/fleet approval. Agent queues, configuration,
  infrastructure, migrations and deployment remain outside this document.

**What changed:** one adapter contract specification; no runtime changes.
**How to review:** check its ordering and callback rules against the three linked
services, acknowledgment invariants against `receipt_service._validate_plan`,
and the regression matrix against every route. Verify document links and diff
scope. This documentation phase does not run application or infrastructure tests.
