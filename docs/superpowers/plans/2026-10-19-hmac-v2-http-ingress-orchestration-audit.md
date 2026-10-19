# HMAC v2 HTTP Ingress and Orchestration Audit and Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL for a separately authorized implementation: use superpowers:executing-plans to implement this plan task by task. The current phase authorizes documentation only. Stop for independent review; none of the unchecked tasks below is authorized for execution.

**Goal:** establish how the seven existing preparation/persistence paths can join the HTTP stack while preserving the approved v2 contract and existing v1 behavior.

**Architecture:** retain the two existing durable PostgreSQL services and their callbacks. A small shared HTTP coordinator should handle v2 ingress evidence, current registry authorization, preliminary primary time, nonce admission, delivery resolution and response mapping. It must bypass legacy authentication/activity decorators for v2 and remain inaccessible in production until separately approved activation.

**Tech stack:** Django 5.2.8, Gunicorn 21.2.0/WSGI, psycopg2 2.9.11, PostgreSQL 16, existing Celery publication helper; no new dependency proposed.

**Spec:** [approved HTTP adapter contract](../specs/2026-10-18-hmac-v2-http-adapter-contract.md), authoritative as instructed for this audit. Its historical “Specification for review” label does not grant implementation or activation permission. The older [replay/receipt design](../specs/2026-10-17-postgresql-replay-receipts-design.md) supplies retention and recovery context; the HTTP contract supersedes its `on_commit` publication recommendation.

**Audit baseline:** `CBergane/siem`, branch `refactor/siem-modernization`, HEAD `8aa49ccf1b0e28d538700f0110c5057d7edd80be` (`8aa49cc`), clean starting worktree, inspected 2026-10-19. Findings describe checked-in code and pinned upstream source, not a running deployment.

## Global constraints

- Documentation changes only in this phase. No runtime, model, migration, setting, deployment or agent changes; no commit, push, merge, deployment or activation.
- No production, Linode, customer, existing database or unrelated Podman container/volume access. Local `.env` contents were not inspected or loaded.
- Absent version or exact `1` uses unchanged v1; exact `2` never falls back to v1. Production v2 retains the existing unsupported-version rejection before database access on the existing POST routes.
- Exact uppercase `POST` and the seven literal public paths; no query, including bare `?`, rewrite, redirect or alternate spelling.
- Exact `Content-Type: application/json`, no parameters or `Content-Encoding`; unchanged entity bytes after transfer framing removal.
- Maximum body **1,048,576 bytes** inclusive; dedicated log batches **1–1,000** members; maximum receipt body **65,536 bytes** inclusive.
- Inclusive **±300** whole seconds from trusted primary UTC. Readiness evidence age **at most 10 seconds** against monotonic time, offset **at most 30 seconds**, bounds width **at most 60 seconds**; clock steps/uncertainty close admission.
- Nonce retention is exactly **660 seconds** from the admission SQL sample. Receipt identity/bytes have **no TTL** while the enrollment remains admissible.
- Preserve `READ COMMITTED`, outermost durable nonce and receipt transactions, local synchronous commit, **2s** lock and **10s** statement budgets. Neither callback controls transactions or publishes work.
- Generic success is **201**, exactly one output, no receipt on new invalid input. Dedicated mixed/all-rejected batches are terminal **202**, including zero outputs. Inventory success is **202**, one snapshot/member.
- Publish only after confirmed `COMMITTED`, using `enqueue_geoip_enrichment(log, allow_sync=False)` outside both durable transactions. No publication on receipt replay.

## Review focus

These gaps have component coverage but still need tests across the actual HTTP orchestration boundary:

1. Information lost before Django: equal duplicates, underscore aliases, bare `?`, method normalization and framing must not be accepted as canonical requests. Phases 1 and 5.
2. Existing receipts with revoked credentials or changed generic source permissions must remain undisclosed; failed v2 must never enter v1. Phases 2 and 3.
3. Invalid generic messages and racing committed receipts need different outcomes without spending a nonce twice or rebuilding an acknowledgment. Phase 3.
4. Real commit uncertainty must prohibit success, publication and bookkeeping, even if rows became durable. Phases 2–4.
5. Middleware and resolved decorators must not enclose either durable service in a transaction, redirect v2 or change stored response bytes. Phases 1, 3 and 5.

## 1. Audit conclusion and evidence boundaries

**The persistence architecture is reusable; production HTTP activation is blocked.** There is no unresolved generic validation/receipt ordering contradiction in the approved sequence: only the authorization subset is decoded before admission, and full message validation runs inside `deliver` after its receipt lookup. The existing services already implement the necessary arbitration and rollback behavior.

**A coordinator based only on `request.META`, `request.headers` and `request.path` cannot satisfy the ingress contract.** The stock configured stack loses evidence before the view. No checked-in public reverse-proxy configuration, protected raw-ingress context, production readiness provider or failover fencing evidence establishes the missing guarantees. They must not be inferred from loopback binding, valid MACs, a PostgreSQL connection or passing Django-client tests.

Evidence labels throughout:

- **REPOSITORY:** directly inspected source/configuration/test assertions at the baseline.
- **PINNED SOURCE:** inspected upstream implementation for the versions in `requirements.txt`; evidence about those implementations, not actual deployed binaries/configuration.
- **UNVERIFIED:** requires deployment-specific evidence, disposable real-ingress measurements or an independent operational decision. No production evidence was sought.
- **PROPOSED:** a future implementation choice, subject to review and later authorization. It does not amend the approved contract.

### Source map and current reusable components

| Inspected source | Existing responsibility and audit result |
| --- | --- |
| [views.py](../../../apps/ingest/views.py), [ingest URLs](../../../apps/ingest/urls.py), [root URLs](../../../config/urls.py) | Seven plain Django function views, not DRF handlers. Every view has `csrf_exempt`, POST method restriction, `api_key_required`, then `agent_signature_required`. All HTTP traffic still executes v1 or the inactive-version guard. No v2 coordinator exists. |
| [authentication.py](../../../apps/ingest/authentication.py) | Guard before registry access; legacy API-key carrier precedence/stripping, body-only HMAC, worker-time checks and success telemetry. These decorators cannot be reused as v2 authentication or callback wrappers. |
| [organization models](../../../apps/organizations/models.py), [base models](../../../apps/core/models.py), [organization views](../../../apps/organizations/views.py), [admin](../../../apps/organizations/admin.py) | UUID registry ownership, soft-delete managers, active/expiry/ingestion/source checks, encrypted credentials and scoped secret rotation. UI creation/toggle/rotation does not reparent an agent. UUID/ownership immutability is not enforced by the model itself. |
| [hmac_v2.py](../../../apps/ingest/hmac_v2.py) | Pure strict canonicalization/MAC/freshness primitives accepting an iterable of header pairs. No registry authorization, ingress attestation, nonce writes or version fallback. Reuse unchanged. |
| [nonce_reservation.py](../../../apps/ingest/nonce_reservation.py) | `reserve_nonce`, `NonceReadiness`, `ClockBounds`, `ReservationResult`. Primary SQL sample, independent durable admission, native/Django transaction guards and final post-commit freshness check. Default readiness is closed. |
| [receipt_service.py](../../../apps/ingest/receipt_service.py) | `deliver`, `PreparedDelivery`, `ReceiptResult`, `ReceiptOutcome`. Scoped lookup before preparation, fingerprint comparison, receipt insert arbitration, racing-rejection recheck and receipt/output atomicity. Reuse unchanged. |
| [inventory_v2.py](../../../apps/ingest/inventory_v2.py), [inventory_persistence.py](../../../apps/ingest/inventory_persistence.py) | Strict JSON helper; pure inventory/services preparation; one forced snapshot insert on the receipt alias. No discovery or current external snapshot signals. |
| [logs_v2.py](../../../apps/ingest/logs_v2.py), [log_persistence.py](../../../apps/ingest/log_persistence.py) | Four pure dedicated preparers, stable indexed rejection codes, final acknowledgment bytes; signal-free parameterized SQL bulk insertion preserving planned timestamps, then alias-explicit discovery. Empty accepted set returns zero without log/discovery writes. |
| [generic_v2.py](../../../apps/ingest/generic_v2.py), [generic_persistence.py](../../../apps/ingest/generic_persistence.py) | Pure single-message preparation, preallocated UUID and exact 201 bytes. Binding reuses the same log writer with one row, avoiding `create()`/save signals. |
| [discovery](../../../apps/logs/services/server_discovery.py), [server alias](../../../apps/logs/models_server_alias.py), [log models](../../../apps/logs/models.py) | Discovery create/update stays on the supplied alias and propagates errors. Excludes empty/false hostnames and exact `unknown`, `nginx`, `haproxy`, `crowdsec`, `fail2ban`. Snapshot writes do not discover servers. |
| [signals](../../../apps/logs/signals.py), [tasks](../../../apps/logs/tasks.py), [log AppConfig](../../../apps/logs/apps.py) | v1 generic `create()` triggers GeoIP publication with sync fallback. v1 dedicated views explicitly publish with sync fallback. Existing async-only helper is usable after v2 commit; recovery helpers exist, but their presence does not establish a scheduled recovery process. |
| [ledger models](../../../apps/ingest/models.py), [existing migration](../../../apps/ingest/migrations/0001_replay_receipt_schema.py) | Logged-ledger design, UUID value scope without cascading registry FKs, uniqueness/byte/time/path/status constraints; no output-model change required. No migrations were run. |
| [settings](../../../config/settings.py), [WSGI](../../../config/wsgi.py), [ASGI](../../../config/asgi.py), [Compose](../../../podman-compose.yaml), [Dockerfile](../../../Dockerfile), [dependencies](../../../requirements.txt) | WSGI/Gunicorn is the configured runtime; ordinary ASGI entry point also exists. One database alias, `default`; environment URL can select PostgreSQL, otherwise SQLite. No configured `ATOMIC_REQUESTS`, database router, v2 readiness provider or trusted ingress metadata provider. |
| [environment docs](../../ENV.md), [local development](../../LOCAL_DEVELOPMENT.md), [production setup guide](../../../PRODUCTION_SETUP.md) | Local nginx is disabled; the production guide concerns log forwarders, not an authoritative public reverse-proxy configuration. No checked-in Nginx `server`/`location`/`proxy_pass` deployment configuration was found in the inspected tracked configuration/docs. |

## 2. Complete seven-route HTTP contract matrix

Every row requires current API key/organization/agent authorization, verified v2 MAC and successful nonce admission **before any receipt lookup**, including retries. Dedicated route identity comes from routing, never a body `source_type`. Unknown payload identity fields cannot select organization, agent or delivery UUIDs.

All paths below are complete public targets, including the final slash. Every success uses `Content-Type: application/json` and the returned exact receipt bytes. All common errors in §6 apply to **each** row.

| Exact POST target / existing handler | Authorization source | Accepted body and logical members | Preparation → persistence binding | Winning outputs / status | New invalid input |
| --- | --- | --- | --- | --- | --- |
| `/api/v1/ingest/haproxy/` / `ingest_haproxy` | Fixed `haproxy` | Object, exactly one of `log` or `logs`; 1–1,000 text members | `prepare_haproxy_v2` → `prepare_log_delivery` | Accepted `SecurityLog` rows + required discovery; **202** accepted/partial/rejected | Structure/shared host/JSON: **400**, batch >1,000: **413**, no receipt. Bad individual members: indexed rejections in terminal **202**. |
| `/api/v1/ingest/nginx/` / `ingest_nginx` | Fixed `nginx` | Same envelope/member rules | `prepare_nginx_v2` → `prepare_log_delivery` | Same output/202 rules | Same whole-request/per-member distinction. |
| `/api/v1/ingest/crowdsec/` / `ingest_crowdsec` | Fixed `crowdsec` | Decision envelope, nonempty decision array, or standalone decision identified by `value`/`type`/`scenario`; 1–1,000 members; no mixed envelope/standalone fields | `prepare_crowdsec_v2` → `prepare_log_delivery` | Accepted decision `SecurityLog` rows + required discovery; **202** | Bad structure/JSON/shared host: **400**; >1,000 decisions: **413**. Invalid individual decisions, including strings/missing fields: terminal **202** rejections. Top-level arrays use host `unknown`. |
| `/api/v1/ingest/fail2ban/` / `ingest_fail2ban` | Fixed `fail2ban` | `log`/`logs` envelope; 1–1,000 text members | `prepare_fail2ban_v2` → `prepare_log_delivery` | Accepted `SecurityLog` rows + required discovery; **202** | Same whole-request/per-member distinction as HAProxy/Nginx. Short events use the one preliminary trusted time default. |
| `/api/v1/ingest/log/` / `ingest_generic` | Strictly decoded object `source_type`; current key source permission before nonce | Exactly one valid `message`; source `haproxy`, `nginx`, `crowdsec` or `fail2ban`; CrowdSec message is one decision object, not a batch/envelope | `prepare_generic_log_v2` → `prepare_generic_log_delivery` | **One** `SecurityLog` + required discovery; **201** with its preallocated `log_id` | JSON/root/missing or non-string/empty source: **400** before nonce; disallowed source: **403** before nonce. Unsupported-but-permitted source or invalid message/host/time/field: **400** during preparation, no new receipt. No partial/rejected 201. |
| `/api/v1/ingest/inventory/services/` / `ingest_service_inventory` | Inventory exemption from log-source list; still requires `can_ingest` | Object, nonempty `services` list of objects with nonempty string `name`; optional string `state`, boolean `enabled`; whole snapshot is N=1 | `prepare_service_inventory_v2` → `prepare_inventory_delivery` | One `ServiceSnapshot`, no discovery; **202**, accepted count 1 | Any invalid snapshot/entry/explicit time/shared host/JSON: **400**, no receipt. List entries are not separate members and do not impose the 1,000-log-member limit. |
| `/api/v1/ingest/inventory/` / `ingest_inventory` | Same inventory exemption | Object with nonempty object `payload`; preserve arbitrary valid JSON within it; whole snapshot is N=1 | `prepare_inventory_v2` → `prepare_inventory_delivery` | One `InventorySnapshot`, no discovery; **202**, accepted count 1 | Invalid snapshot/payload/explicit time/shared host/JSON: **400**, no receipt. Internal lists are not log batches. |

The 1 MiB body limit applies to all seven, including snapshots and generic input. It is an ingress check before admission. The 1,000-member limit applies to dedicated log/decision preparation after admission; do not turn service entries into receipt members.

### Shared payload and acknowledgment invariants

- `_load_json` rejects invalid UTF-8/JSON, duplicate keys at every depth, non-finite numbers, invalid Unicode, decoded NUL and decoder nesting/numeric failures, including in ignored fields. Use this strict decoder for generic source authorization; plain `json.loads` is insufficient. Do not serialize its result for signing or fingerprinting.
- Shared `server_name`, when present, is a nonempty string of at most 255 characters; absence is `unknown`. Wrong shared fields reject the whole request. Inventory time selects `timestamp` by **presence**, otherwise `captured_at`; services select `captured_at`. Explicit values must be JSON integers excluding bool, in `[0, 253402300799]`, UTC epoch seconds. Missing time alone uses the preliminary trusted sample.
- Dedicated rejection precedence is `invalid_member`, `parse_error`, `invalid_timestamp`, `field_too_long`, `invalid_field`, one code for each original zero-based index, in ascending order. Validate offsets/local DST ambiguity and gaps, field limits, IP literals, integer ranges, ports 0–65535 and nonnegative byte counts. Keep existing field mappings and v1 parsers untouched.
- Exact mapped character limits are host 255, method 10, path 2,048, user agent 512 and reason 255; reject rather than truncate. Existing integer storage bounds remain enforced (status 0–`2^31-1`, bytes 0–`2^63-1`, port 0–65,535). Recognized invalid log times reject instead of falling back; HAProxy fractions are validated while stored log times retain second resolution.
- A CrowdSec decision requires a valid IP `value` and nonempty string `type`; supplied `scenario`, `origin`, `duration` and `scope` must be strings. Preserve existing action/severity/metadata mappings, including unknown string decision types mapping to `deny`. Generic CrowdSec accepts one such object without a `decisions` envelope; dedicated malformed members remain indexed rejections. CrowdSec and short Fail2ban event defaults use the preliminary trusted UTC sample, independently of the signed transmission timestamp.
- Compact UTF-8 acknowledgment key order is `delivery_id`, `result`, `accepted_count`, `rejected`; generic adds `log_id` last. No newline/extra keys. `accepted_count + len(rejected) == N`; inventory N=1, generic N=1 accepted only. No bool counts/indices, duplicate indices or truncation.
- Replays use stored status/body without JSON rebuilding, new UUID allocation, parser calls, discovery refresh, output recreation or enrichment. Output pruning, rename, secret/API-key rotation and changed parser/default behavior do not invalidate receipts after current authorization succeeds.
- A candidate acknowledgment larger than 65,536 bytes is an internal defect: **503 before writes**, not client 413. The receipt service's structural plan validator is a backstop; it does not enforce every exact rendering rule, code vocabulary or ordering rule. Existing trusted preparers supply those guarantees; do not accept arbitrary client-supplied plans.

## 3. Raw HTTP ingress and normalization audit

### What can actually be observed

| Requirement | Evidence at the configured application boundary | Finding |
| --- | --- | --- |
| Original body bytes | Legacy HMAC and all pure preparers use `request.body`/explicit bytes. Django caches body bytes; JSON decoding is separate. | Entity bytes presented by the server can be hashed. This does **not** establish that a proxy did not decompress, truncate, transcode or reserialize the public entity. Preservation is **UNVERIFIED**. |
| Original request-target | Gunicorn exposes its received `RAW_URI`; routing uses normalized `PATH_INFO`/Django path. | Public target cannot be reconstructed. Bare `?`, escaped path, dot/slash forms, absolute-form targets and prefix rewriting need checking before normalization. No existing attestation channel proves the public target. |
| Exact original method | Request method exposed to Django is uppercased. | Comparing `request.method == "POST"` alone cannot attest the exact public method. The checking boundary must reject noncanonical methods before that loss. |
| Header name case | Both the primitive and Django permit case-insensitive names. | Case-insensitivity is correct; original spelling is unnecessary except to distinguish prohibited aliases/occurrences before normalization. |
| Duplicate authentication fields | Gunicorn WSGI and Django ASGI can comma-combine duplicate fields; current exact version guard rejects observable combined versions. | Equal duplicates also must be rejected. A discarded/selected upstream duplicate cannot be detected later. Never convert trusted header pairs to a dict before duplicate validation. |
| Underscore aliases | Django's environment/header mapping collapses hyphen/underscore distinctions. `hmac_v2._HEADER_NAME` permits underscore syntax but does not interpret an underscore alias as an authentication field. | Reject security-header aliases at raw ingress, including an alias alongside a proper field. The primitive is not that ingress check. |
| Original values/whitespace/folding | Legacy code strips values. Gunicorn's parser strips surrounding whitespace and handles continuation lines before WSGI. | Never reuse v1 stripping for v2. The approved parser must distinguish ordinary framing whitespace from observable value whitespace and reject folding/controls before information is lost. Pinned source is not a production proof. |
| Exactly one API-key carrier | Primitive rejects both carriers by **presence**, including an empty second carrier. | Correct only if ingress preserved occurrences and did not replace/drop carriers. No v1 precedence/fallback is permissible for v2. |
| Content-Type/Content-Encoding | Current decorators do not enforce these v2 requirements. Django parses content type parameters into a convenience property. | Check trusted exact field interpretation, not `request.content_type` alone. Require literal `application/json`, no parameters and absence of encoding, even `identity`. |
| Content-Length / Transfer-Encoding | v1 treats unparseable declared length as zero and checks the body after reading. No repository component validates the original framing. | Not sufficient for v2. Original duplicate/differing lengths, CL+TE, invalid TE/chunking/trailers and truncation must be resolved/rejected at the agreed parser boundary. Actual bytes remain capped. |
| HTTPS/proxy provenance | Compose binds host web to loopback and container Gunicorn to HTTP port 8000; no TLS terminator configuration is supplied. No explicit Django trusted SSL proxy setting appears. | Loopback is not authentication of metadata and does not establish public HTTPS or prevent container/local bypass. HTTPS and network restrictions are **UNVERIFIED**. |

Pinned implementation evidence: [Gunicorn 21.2.0 WSGI mapping](https://github.com/benoitc/gunicorn/blob/21.2.0/gunicorn/http/wsgi.py) supplies `RAW_URI`, decodes the WSGI path, maps header names and combines repeated ordinary headers. These properties describe the last server hop, not the public proxy chain.

[Gunicorn 21.2.0 request parsing](https://github.com/benoitc/gunicorn/blob/21.2.0/gunicorn/http/message.py) uppercases parsed methods, trims header values and processes continuations. Its body-reader selection rejects repeated Content-Length but selects chunking when recognized Transfer-Encoding is present, without itself proving the contract's rejection of CL+TE ambiguity. Therefore the pinned backend alone is not the required strict checking boundary; no live request-smuggling test was performed.

[Django 5.2.8 WSGIRequest](https://github.com/django/django/blob/5.2.8/django/core/handlers/wsgi.py) limits its input stream using Content-Length, treating missing/unparseable length as zero. **Inference:** directly forwarding a valid chunked request without supplying a correct entity length cannot be assumed to expose the complete entity through this WSGI request. A verified ingress could remove valid transfer framing and supply a correct backend length while preserving entity bytes and original framing evidence; it must reject ambiguity first. This is a future ingress decision, not permission to trust a synthesized length alone.

[Django 5.2.8 HttpRequest/HttpHeaders](https://github.com/django/django/blob/5.2.8/django/http/request.py) exposes cached body bytes separately from decoding, normalizes header names and permits underscore lookups. [Django 5.2.8 ASGIRequest](https://github.com/django/django/blob/5.2.8/django/core/handlers/asgi.py) retains a scope but builds normalized META and combined values. Moving to ASGI alone would not prove pre-proxy evidence or distinguish a bare `?` from its absence using only an empty query string and `raw_path`.

### Middleware and placement

**REPOSITORY:** `MIDDLEWARE` includes CORS, SecurityMiddleware, WhiteNoise, sessions, CommonMiddleware, CSRF, user authentication, messages, clickjacking, HTMX and allauth. There is no ingestion raw-evidence middleware. These plain views use their own key/agent authorization; DRF settings and logged-in user state do not supply ingest authorization. All seven views are CSRF exempt.

Checking in a view is too late for a redirect or URL/header normalization performed earlier. CommonMiddleware and any public HTTP-to-HTTPS/slash redirect behavior must be included in disposable-stack tests. No v2 request may be redirected into a permitted route. A raw checking boundary must run before those transformations; a later context validator can only consume authenticated evidence from that boundary.

[Django's pinned handler](https://github.com/django/django/blob/5.2.8/django/core/handlers/base.py) applies request-level atomic wrapping to the **resolved callback**. Marking a preparer, undecorated inner view or coordinator function alone is insufficient. Future integration must verify `non_atomic_requests(using=primary_alias)` on every actual resolved callback and preserve it through wrappers. Current settings do not enable request-level transactions; both services still reject unexpected outer/manual/native transactions.

### Blocker and alternatives; none implemented

1. **Preferred, subject to evidence:** use an approved checking component at the first public parser boundary that can observe the original target/method/security field occurrences and framing, reject invalid forms there, and transmit immutable server-owned evidence over an authenticated/protected backend channel. Strip client attempts to inject that metadata and prevent every path around the checker. Preserve authentication fields and entity bytes, and perform no public-path rewrite. A bare client `X-Original-URI`/`X-Forwarded-*` header is insufficient.
2. **Larger alternative:** change the gateway/application-server integration so a trusted pre-normalization hook produces the required context, with a verified full proxy chain or an approved direct TLS boundary. Merely changing Django middleware, reading Gunicorn `RAW_URI` or switching to ASGI is insufficient. This requires separate runtime/infrastructure approval and may require revisiting pinned server software.
3. **Contract revision:** if the deployment cannot provide this evidence or requires path rewriting, request an explicit independently reviewed contract revision explaining the lost security properties. Do not silently canonicalize a rewritten/escaped target or relax duplicate/framing rules.

Until one compliant alternative is approved and demonstrated, production v2 remains closed. A default-closed test coordinator can be built later against synthetic evidence; those tests cannot clear this blocker.

## 4. Authentication, authorization and spoofing boundaries

### Existing v1 behavior to freeze

`api_key_required` rejects any observable version other than exact `1`, with absence defaulting to `1`. On POST, this happens before database queries. For v1 it strips `X-API-Key`, preferring it when nonempty, otherwise accepts the legacy Bearer form, resolves by ten-character prefix and verifies the complete token using `APIKey.verify_key`. Default managers exclude deleted keys/agents; organization is explicitly checked for deletion/activity. It enforces key activity/expiry/`can_ingest` and attaches organization context.

`agent_signature_required` strips the agent/timestamp/signature values, resolves the agent in that organization, checks activity and worker-clock skew, decrypts the secret, then compares HMAC-SHA256 of **body only**. The timestamp, route, API key and agent label are not signed by v1; it has no nonce admission or durable delivery deduplication. That existing replay exposure remains outside this phase. Successful responses update agent activity with a five-minute throttle; the outer key decorator performs read/increment/save usage updates. These existing v1 semantics must remain unchanged, including response/error shapes and parser behavior.

### Required v2 flow

| Control | Smallest reuse / enforcement | Failure |
| --- | --- | --- |
| Version selection | Exact original field occurrence/value; absent/exact `1` delegates to the complete old stack. Exact `2` goes only to the v2 coordinator when authorized in isolated tests; production guard remains. Unknown/empty/malformed/duplicate version keeps the existing rejection. | Existing 400 unsupported-version response; no fallback. |
| Full API-key identity | Resolve on the selected primary alias with active/non-deleted key and its organization, then verify the **complete unchanged token**, not just the prefix. Reuse credential verification; do not change encryption semantics. | Invalid/revoked/deleted/expired key or unusable credential: 401 `authentication_failed`; database/unexpected internal failure: 503. |
| Organization/permission | Explicit active/non-deleted organization, key `can_ingest`; do not rely on a soft-delete manager filtering a joined organization. | 403 `forbidden`. |
| Agent enrollment | Current active/non-deleted `Agent` filtered by the exact signed wire label **and authenticated organization**. Decrypt its current nonempty secret. Carry `organization.pk` and `agent.pk`, not the wire label, into both services. | Missing/foreign/inactive/deleted agent: 403 `forbidden`; invalid secret credential: 401. |
| MAC and canonical target | Pass exact method, evidenced public path, preserved header pairs, raw body and floored trusted primary seconds to unchanged `verify_v2`. Signature grammar is full 64 lowercase hex; no algorithm selector or alternate digest/encoding. | Malformed required fields: 400 `invalid_authentication`; false MAC/freshness: 401 `authentication_failed`. |
| Dedicated source | Fixed source from the exact resolved route. Ignore any claimed body `source_type`. Empty `allowed_sources` remains unrestricted. | 403 before nonce or receipt. |
| Generic source | Strict read-only decode; object with a nonempty string `source_type`; apply current source permissions. Do not check parser availability or message validity here. | Invalid authorization subset: 400; denied source: 403. |
| Inventory | Require all registry/MAC controls and `can_ingest`, but ignore the log-source allowlist. | Same key/org/agent failures, no additional source restriction. |

All eight authentication header names must retain occurrences. Field values are ASCII, at most 1,024 characters, with exact primitive grammars: `2`; `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` agent label; positive decimal timestamp with no leading zero and at most `2^63-1`; 64 lowercase nonce hex; canonical lowercase UUIDv4 delivery; 64 lowercase signature hex. The API token is printable-ASCII `frc_` plus at least six printable characters under the existing primitive, and the canonical form hashes the complete token. Exactly one `X-API-Key` or exact `Authorization: Bearer <token>` carrier is permitted, by presence. No stripping, alternate authorization casing or base64 decoding of the secret.

The fixed domain-separated canonical form binds version, method, path, agent label, timestamp, nonce, delivery, full-token hash and exact-body hash. Do not add another algorithm/version interpretation or accept v1 signatures in v2. Removing only the version from a genuine v2 request does not produce a valid v1 body MAC. However, preserving v1 means an authorized legacy request is still allowed: there is no per-agent version-policy field, and this audit does not promise a v2-only enrollment policy or authorize v1 retirement.

**Remaining review points:** registry UUID/organization ownership is not model-immutable; operational mutation/recovery must preserve enrollment identities. UI rotation preserves the UUID and both ledger scopes; hard delete/recreate uses a new UUID. There is no Agent admin registration in the inspected admin file. Existing labels can have values outside the v2 wire grammar because the UI only checks nonemptiness; inventory the intended fleet later, without normalizing signed labels or changing v1 now. Authorization is checked for every transmission, including receipt replays, but this sequence does not serialize a later concurrent revocation with both commits; do not invent a long registry lock across the durable services.

The contract does not separately pin the clock/exact-equality policy for API-key expiry. v1 uses `expires_at < timezone.now()`. **PROPOSED for review:** retain that boundary using a primary-side comparison in the registry read on the same alias, then require trusted preliminary time/readiness before any admission. This adds no worker clock, connection or explicit durable transaction. If review instead requires expiry to use the preliminary trusted sample, reconcile that with the specified registry-before-sample ordering before implementation; do not silently move authentication after nonce admission.

## 5. Proposed orchestration and transaction ownership

The names below are proposed internal seams, not new public APIs. Prefer one new `apps/ingest/http_v2.py` module, a small version-dispatch wrapper around the seven existing decorated views and an explicit isolated-test dependency seam. Do not extract/refactor the v1 decorators, call legacy views as callbacks, alter URL names or add settings to enable v2.

### Ordered sequence

1. **Before normalization:** the independently approved ingress checks HTTPS, exact public method/target, all security occurrences/aliases/values, content headers, framing and declared/actual 1 MiB bounds. Supply authenticated server-owned evidence tied to this request. Missing/inconsistent evidence for a future selected v2 adapter is 503; do not infer it from normalized request fields. The still-inactive production branch retains its existing guard, not this future response.
2. **Select branch and transaction owner:** absence/exact `1` goes through the unchanged legacy stack. A test-selected exact `2` executes only the coordinator. Select one configured writable PostgreSQL primary alias (currently `default`), require idle Django/native autocommit before registry access, and never commit/roll back/close caller work or force autocommit. The resolved view must be exempt from `ATOMIC_REQUESTS` for that alias. Do not wrap the coordinator in `atomic`.
3. **Registry authorization:** validate the full key, current organization/`can_ingest` and agent scoped to that organization, using explicit `.using(using)` for reads. Resolve ownership UUIDs from these objects. No usage/activity/output/discovery writes.
4. **Preliminary time, MAC, source:** obtain one aware UTC sample from `clock_timestamp()` on that **same primary**, outside both durable transactions, under the same approved readiness/bounds and primary/durability checks. Use its floored Unix seconds in `verify_v2(now=...)`; retain its full UTC value for all candidate content defaults. Bounds are evidence, not a substitute time sample. Do not use worker time, `now()` frozen transaction time, the signed timestamp, receipt `recorded_at` or a provider midpoint as this sample. Then enforce the fixed source or generic authorization subset. No parser/message validation yet.
5. **Nonce service:** call `reserve_nonce(organization_uuid=org.pk, agent_uuid=agent.pk, nonce=bytes.fromhex(validated_nonce), signed_timestamp=validated_int, readiness=approved_provider, using=using)`. Only its `RESERVED` permits the next step. Preserve its initial trusted/fresh conditional INSERT, independent commit and final readiness/freshness check. The coordinator must not replace these with its preliminary sample, add an enclosing transaction or retry admission internally.
6. **Receipt service:** call `deliver(organization_uuid=org.pk, agent_uuid=agent.pk, delivery_uuid=validated_uuid, method="POST", canonical_path=evidenced_path, raw_body=raw_body, prepare=closure, using=using)`. It owns the second outermost durable transaction. Do not perform a separate receipt precheck, lock or output write in the coordinator.
7. **Pure closure on a miss:** call the route's existing `prepare_*_v2(raw_body=..., organization_uuid=org.pk, delivery_uuid=..., trusted_time=preliminary_utc)` and corresponding `prepare_*_delivery(prepared)`. Capture the successful prepared logs in request-local memory solely for possible post-commit publication. Catch only `InventoryValidationError`/`LogValidationError`, retain their bounded status/code locally and re-raise. No queries, lazy relations, model/FK validation, bookkeeping or I/O inside preparation. Never prebuild a candidate outside `deliver`, even for replay.
8. **Interpret result:** `COMMITTED`/`REPLAY` use `HttpResponse(result.response_body, status=result.http_status, content_type="application/json")`, preserving opaque bytes. For `REJECTED`, expose a captured typed client error only then; absence of that marker means internal plan rejection and 503. `REPLAY`/`CONFLICT` take precedence over a captured preparation error. Any unexpected exception or malformed service argument is 503, with a fixed response code and sanitized diagnostic.
9. **After confirmed commit only:** if `COMMITTED` and GeoIP is enabled, publish for that request's newly accepted logs with `allow_sync=False`, outside transactions. `REPLAY`, zero-output 202 and snapshots publish none. Publication failure cannot retry persistence, change status/body or trigger synchronous work.
10. **Success bookkeeping:** for confirmed successful `COMMITTED`/`REPLAY`, require idle autocommit again, then use a separate short transaction on the same alias. Sample UTC bookkeeping time once; this is telemetry, not a new admission clock or freshness recheck. Use `F('total_requests') + 1`, monotonic `last_used_at`, and conditional `last_seen_at` update only if null or more than five minutes old. Scope key/agent updates to authenticated IDs/organization and active/non-deleted rows, skip inactive/deleted organization rows, and keep counter locks outside receipt transactions. Failure rolls back only telemetry, logs a sanitized code and preserves acknowledgment bytes. Never fall back to legacy decorator bookkeeping.

The preliminary sample is an autocommit read, **not a third explicit admission transaction**. The only additional explicit transaction allowed by the contract is best-effort post-success bookkeeping. Both security services remain on the same primary alias/connection sequentially. Discovery/automatic model timestamps and bookkeeping can use their existing telemetry clocks; they never decide freshness, readiness, nonce expiration or payload content defaults.

### Existing nonce and receipt guarantees to preserve

`reserve_nonce` rejects non-PostgreSQL, missing readiness, atomic/manual/native transactions and malformed bounds. Its materialized SQL sample checks trusted bounds, `NOT pg_is_in_recovery()`, read/write mode, `fsync`, `full_page_writes`, synchronous commit and inclusive whole-second freshness. It targets only `ing_nonce_scope_uq`, retains an admitted row for 660 seconds and does not renew on conflict. After its commit, a new readiness/sample check can still return `STALE`/`UNAVAILABLE`; any committed nonce stays spent. An expired retained row still conflicts. API-key/route/secret changes do not change scope.

`deliver` requires idle autocommit/native state, primary/durability checks and its own durable `READ COMMITTED` transaction. It first SELECTs `(organization_uuid, agent_uuid, delivery_uuid)`; fingerprints are `(method, canonical_path, SHA-256(raw_body))`. On a miss it prepares in memory, validates the plan and inserts a complete immutable receipt before outputs. Only the insert winner calls `persist(using=using)`. A fresh SELECT after insert conflict sees the committed winner; rollback permits takeover. Invalid preparation gets another SELECT before `REJECTED`. Exceptions, count mismatches, failed transaction state and commit uncertainty yield `UNAVAILABLE`.

The receipt service guards preparation SQL on its connection and checks outer transaction/commit-hook state. It is not a sandbox across all connections or a proof of callback writes from a count alone. The actual callbacks and independent committed observers are therefore essential. Existing log callbacks issue one signal-free SQL insert, propagate discovery failures on the same alias and return actual rowcount; generic binds the same writer with one planned row. Snapshot callbacks use `save(force_insert=True, using=using)` and return one only after insertion. Preserve these tested paths.

### Generic validation / replay / conflict ordering

| State after current key/agent/MAC and generic source authorization | Required next action / result |
| --- | --- |
| Authentication nonce already used, even if receipt exists | Nonce `REPLAY` → **409 replay_detected**; no receipt access. Never turn nonce reuse into delivery replay. |
| Fresh admitted nonce, matching committed receipt | Return original **201** bytes and original `log_id`; do not parse the message or allocate another output. |
| Fresh admitted nonce, same scope/delivery but changed bytes/path | Receipt **409 delivery_conflict**, before message preparation. Changed whitespace/key order/member order changes the body hash. If current generic source permission already denies access, that earlier 403 takes precedence. |
| Fresh admitted nonce, no receipt, invalid message | Typed preparation rejection; fresh racing-receipt SELECT; if still absent, **400 invalid_payload**, no receipt/log/discovery. Nonce stays spent. |
| Invalid preparation but a receipt commits before that recheck | Return its exact matching replay or fingerprint conflict, overriding the captured validation marker. The recheck cannot promise to observe a commit that occurs after its SELECT. |
| Concurrent valid candidates, same delivery and fingerprint | Each may prepare after a miss; one receipt insert winner writes one log/discovery. All successful responses contain that winner's UUID and exact bytes. Losing candidates publish nothing. |
| Previously committed outputs pruned or parser now rejects same message | Current authorization still runs; matching receipt wins before full preparation, so return original acknowledgment and do not recreate outputs. |
| New invalid JSON/root/source shape | Reject during the contract's authorization decode, before nonce/receipt. This permitted replay precondition is distinct from parser/message validation. |

An unsupported **nonempty string** source is not a parser-availability test for early authorization. If current permissions allow it (including unrestricted keys), admit nonce and let preparation reject it with 400; if denied, return 403 before nonce. Do not call the complete generic preparer before receipt lookup as a shortcut to source authorization. Corrected messages use new delivery IDs; already accepted members are never repackaged.

**Ordering finding:** no workaround or service change is needed. The strict source decode is the contract's explicit exception to lookup-before-preparation. It must remain small and read-only. HTTP-level race tests are still missing even though the service-level rejection recheck and generic invalid-input behavior have dedicated tests.

### Dependency and trust-boundary diagram

```mermaid
flowchart TD
    client["Untrusted agent: exact target, headers, entity bytes"]
    subgraph boundary["Public transport / parsing trust boundary — UNVERIFIED"]
        ingress["Approved raw checker: HTTPS, occurrences, method/target, framing, size"]
        context["Protected server-owned context; no checker bypass"]
        ingress --> context
    end
    client --> ingress
    context --> dispatch["Django resolved version dispatcher"]
    dispatch -->|"absent / exact 1"| legacy["Unchanged v1 decorators and views"]
    dispatch -->|"2, inactive in production"| closed["Existing 400 guard; no DB"]
    dispatch -->|"2, isolated test seam only"| coordinator["Shared v2 coordinator; idle autocommit"]
    evidence["Approved clock / primary identity / recovery fencing evidence — UNVERIFIED"] --> sample
    evidence --> nonce
    subgraph primary["One PostgreSQL primary alias / security persistence boundary"]
        registry["Current key, organization, agent authorization reads"]
        sample["Preliminary trusted primary UTC read"]
        nonce["Transaction 1: reserve_nonce; commit + final trusted freshness"]
        receipt["Transaction 2: deliver; scoped lookup / fingerprint"]
        prepare["On miss: pure preparation + bound callback"]
        writes["Insert complete receipt; winner persists outputs + discovery; commit"]
        registry --> sample --> nonce --> receipt
        receipt -->|"miss"| prepare --> writes
    end
    coordinator --> registry
    receipt -->|"existing matching receipt"| response["Exact original status / bytes after acknowledged transaction"]
    writes -->|"COMMITTED"| response
    writes -->|"confirmed COMMITTED only"| publish["Async GeoIP enqueue outside transactions"]
    response --> telemetry["Best-effort success bookkeeping transaction; same alias"]
    response --> http["HTTP acknowledgment; telemetry/publication cannot alter it"]
```

Failure edges stop processing at their stage; the diagram's success edges do not bypass source authorization, nonce admission or commit confirmation. The generic source-only decode belongs between MAC verification and nonce admission. No legacy view is inside either v2 callback.

## 6. Error and response mapping

The table is the approved mapping for **each of the seven routes** when a future v2 adapter is selected. Responses are JSON `{"error":"<code>"}` with no input excerpts, credential values, digests or internal exception text. The inactive/unsupported-version guard keeps its existing response bytes/format; do not re-render that guard using v2 compact-error rules.

| Condition | HTTP / public code | Receipt/output effects / ordering |
| --- | --- | --- |
| Production v2 inactive; unknown/empty/malformed/duplicate version | **400**, existing `{"error": "Unsupported HMAC version"}` response | Current POST guard before DB. Existing non-POST legacy method-wrapper behavior must also be preserved while inactive. |
| Evidenced original target not one literal canonical path | **400 invalid_target** | Before registry/nonce/receipt. No redirect into a valid target. |
| Missing/malformed required v2 authentication fields, duplicate security occurrences, aliases, both carriers | **400 invalid_authentication** (version errors retain guard) | Before admission; raw evidence must have survived ingress. |
| Non-POST method on selected v2 handling | **405 method_not_allowed**, `Allow: POST` | No admission; distinguish original method from normalized method. |
| Wrong/missing exact content type, content parameters, any content encoding | **415 unsupported_media_type** | Before admission. |
| Declared/actual body >1 MiB | **413 payload_too_large** | Before admission. Exactly 1 MiB remains within the bound. |
| Dedicated log/decision batch >1,000 | **413 payload_too_large** only after `deliver` returns typed `REJECTED` | No new receipt/outputs; admitted nonce remains spent. Receipt replay/conflict wins first. |
| Invalid/revoked/deleted/expired key; invalid secret credential; false MAC or preliminary freshness | **401 authentication_failed** | No receipt or output access; no usage/activity. Registry database failure is 503, not 401. |
| Organization inactive/deleted, `can_ingest` denied, agent missing/foreign/inactive/deleted, current source denied | **403 forbidden** | Before nonce/receipt; no disclosure even for an existing delivery. |
| Generic JSON/root/source authorization subset invalid | **400 invalid_payload** | Before nonce/receipt, as explicitly allowed by the contract. |
| Nonce `STALE` | **401 stale_timestamp** | No receipt access; a reservation may already be committed and remains spent. |
| Nonce `REPLAY` | **409 replay_detected** | No receipt access, even if a matching receipt exists. |
| Nonce `UNAVAILABLE`, missing/stale/inconsistent readiness, SQL/native/connection/commit uncertainty | **503 ingest_unavailable** | Never call `deliver`; nonce may be spent. Do not retry/delete the reservation. |
| Receipt `REPLAY` | Stored **201 generic / 202 others**, exact original body | No preparation/output/discovery/publication; best-effort success telemetry for this fresh-auth request. |
| Receipt `CONFLICT` | **409 delivery_conflict** | No winning new outputs; nonce remains spent. Ignore any captured preparation marker. |
| Receipt typed payload `REJECTED` | **400 invalid_payload**, except the explicit batch-size 413 above | No new receipt/outputs. Generic invalid message and snapshot failures are whole-request errors. Nonce remains spent. |
| Dedicated mixed/all-rejected valid envelope | **202**, stored accepted/partial/rejected acknowledgment | Atomic terminal receipt + accepted outputs, possibly zero; not an HTTP validation error. |
| Receipt `REJECTED` without a typed client marker; adapter argument `ValueError`; oversized acknowledgment/invalid plan | **503 ingest_unavailable** | Internal defect, not a client 400. No new receipt/outputs from rejected preparation. |
| Receipt `UNAVAILABLE`; receipt/output/discovery error, aborted transaction, count mismatch, timeout, rollback | **503 ingest_unavailable** | Receipt and complete winning write set roll back on definite failure; committed nonce cannot roll back with them. |
| Uncertain receipt commit, including uncertainty while resolving replay | **503 ingest_unavailable** | No success/publication/telemetry. Receipt/outputs may have committed; settle using same delivery + fresh authentication. |
| Publication or bookkeeping fails after confirmed successful result | Original stored **201/202** and exact body | No persistence retry or downgrade; telemetry rolls back independently; enrichment may remain absent. |

Route-specific terminal outcomes, to make the cross-route mapping explicit:

| Route suffix | New whole-payload error | Member errors | Exact replay | Nonce stale / reused | Receipt conflict | PostgreSQL/rollback/uncertain commit |
| --- | --- | --- | --- | --- | --- | --- |
| `haproxy/` | 400, or 413 size | terminal 202 | stored 202 | 401 / 409 | 409 | 503 |
| `nginx/` | 400, or 413 size | terminal 202 | stored 202 | 401 / 409 | 409 | 503 |
| `crowdsec/` | 400, or 413 size | terminal 202 | stored 202 | 401 / 409 | 409 | 503 |
| `fail2ban/` | 400, or 413 size | terminal 202 | stored 202 | 401 / 409 | 409 | 503 |
| `log/` | 400, or 413 body size | whole-request 400; no receipt | stored 201 | 401 / 409 | 409 | 503 |
| `inventory/services/` | 400, or 413 body size | whole-request 400; no receipt | stored 202 | 401 / 409 | 409 | 503 |
| `inventory/` | 400, or 413 body size | whole-request 400; no receipt | stored 202 | 401 / 409 | 409 | 503 |

Every row additionally shares the version/target/authentication 400, credential/MAC 401, permission 403, method 405, media 415 and readiness/internal 503 outcomes from the first table. Fresh authentication is necessary even for successful receipt replay.

**Contract gaps requiring review, not invented codes:** §1 requires rejection of invalid/ambiguous framing and untrusted HTTPS/transport, but §5 does not separately prescribe every raw parser/transport failure's JSON code, nor how a parser that cannot form an HTTP request should respond. Specify that division of responsibility at the approved boundary. A malformed connection must never reach admission; do not claim it can always receive Django JSON. Similarly, mixed faults such as malformed version plus non-POST must not accidentally change inactive/v1 method precedence. Keep the contract's defined statuses; resolve unspecified combinations independently before a real ingress implementation.

After 503 or lost response, clients back off and retry the **same delivery/method/path/body with a fresh timestamp, random nonce and MAC**. Unknown commit never proves rollback. A corrected body needs a new delivery ID. No new retry endpoint, receipt-disclosure endpoint or automatic persistence retry is proposed.

## 7. Security risks, conflicts and explicit operational blockers

| ID / priority | Finding and consequence | Required disposition |
| --- | --- | --- |
| B1 — activation blocker | **REPOSITORY/PINNED SOURCE:** normalized HTTP state cannot prove public target/method/header occurrences/framing. Trusting it could authorize an ambiguous request or sign a transformed body/path. | **UNVERIFIED:** approve and prove a raw checking boundary, protected metadata provenance, public HTTPS, no rewrites, entity preservation and no bypass. Use §3 alternatives; no Django-only workaround. |
| B2 — activation blocker | **REPOSITORY:** no production `NonceReadiness` provider and no preliminary trusted-time provider. SQL writable/durability flags do not prove synchronized UTC, primary identity or recovery completeness. | **UNVERIFIED:** approve evidence issuer/delivery to every worker, bounded preliminary SQL sampling, evidence expiry/clock-step policy and monitoring. Same source/alias as nonce admission; no environment flag or worker-clock bypass. |
| B3 — implementation review gate | Approved raw framing/transport rejection has no fully specified edge error code; registry expiry clock/equality and mixed-fault/inactive method precedence need an explicit interpretation. | Independent review records these decisions before corresponding code/tests. Preserve prescribed behavior; revise the authoritative contract explicitly if a requirement changes. Generic lookup/validation ordering itself is resolved by §5. |
| B4 — activation blocker | Same ledger/output data can diverge under restore or lossy failover; split primaries can admit independently. Schema/service checks cannot establish infrastructure fencing. | **UNVERIFIED:** primary fencing, promotion gates, consistent registry/ledger/output recovery and permanent enrollment identity rules. Nonce-only history loss requires at least 660s of stable trusted UTC measured monotonically; reset on uncertainty. Missing receipt history cannot be repaired by cooldown; keep affected enrollments closed/retire them through an approved procedure. |
| B5 — activation blocker | Receipts have no TTL; nonce safety depends on retention and trusted cleanup. No nonce cleanup implementation/schedule was found. Storage exhaustion can cause 503; deleting history to recover space can cause duplicate ingestion. | **UNVERIFIED:** capacity/retention ownership, logged table/storage/WAL durability, backup/recovery guarantees and monitored safe nonce cleanup. Never remove live nonces or admissible receipts for capacity. No cleanup added here. |
| B6 — activation blocker | 1 MiB/1,000-member/64 KiB bounds do not bound CPU, socket reads, connection setup, Python preparation or COMMIT acknowledgment. A key `rate_limit` field is not an enforced limit in the inspected ingest path. | **UNVERIFIED:** request/connection/read/commit deadlines, compatible edge limits, concurrency/connection budgets, parser adversarial workload and 2s/10s budget measurements. Test chunking/length handling and worker resource headroom. |
| B7 — activation blocker | Existing real callbacks are tested, but no activated seven-route HTTP path currently coordinates nonce, receipt, errors, middleware and side effects. | Run the future PostgreSQL/HTTP regression phases below with independent observers. No claimed current HTTP v2 safety from synthetic receipt tests alone. |
| R1 — integration risk | Running the old decorators for v2 would strip credentials, use worker time, omit durable nonce checks and double/inaccurately update counters. Old generic code also exposes parser/exception details. | Version dispatch must route v2 around the complete legacy decorator/view stack. Keep legacy responses unchanged for v1; expose only bounded v2 errors. |
| R2 — integration risk | Broad `except ValueError: 400` would turn invalid internal plans or caller-context errors into client errors; eager generic validation would suppress authoritative replay. | Typed request-local validation marker; `deliver` result precedence; no eager message validation or service changes. |
| R3 — integration risk | `.create()` or legacy signals in v2 could publish before durable commit; replay publication could duplicate effects; current sync fallback can perform network work during HTTP. | Reuse signal-free callbacks, capture only fresh winning planned logs and enqueue only after `COMMITTED` with `allow_sync=False`. Test connected legacy signal remains active for v1. |
| R4 — rollout decision | Crash/broker/task loss or uncertain commit can leave logs unenriched. `periodic_enrich_check`/`batch_enrich_logs` exist, but checked-in Beat entries schedule alerts and inventory pruning, not those recovery helpers; DB-managed schedules were not inspected. | **UNVERIFIED:** decide whether eventual enrichment is a rollout requirement. If promised, separately approve/test/schedule fair recovery that cannot starve behind private/unenrichable IPs. Ingestion success remains authoritative without enrichment. |
| R5 — rollout/rollback blocker | A rollback that drops receipts, recreates enrollment identities or retries queued deliveries as v1 breaks deduplication. Legacy fleet compatibility remains required. | **UNVERIFIED:** reviewed fleet queue/credential compatibility, close-v2 rollback switch/procedure, retained ledgers/evidence and no automatic client/server downgrade. Rollback to the inactive guard must preserve durable history. Separate activation authorization remains mandatory. |

Production settings, actual server/proxy versions, host time service, fencing, storage durability, scheduled DB entries, limits, fleet identities/queues and recovery-point guarantees are all **UNVERIFIED**. A successful `pg_isready`, `/health/` or writable SQL session is not evidence for these controls: `/health/` only returns application liveness JSON, and Compose health checks do not attest the required security readiness.

## 8. Existing regression evidence and its limits

These are **inspected assertions**, not test results from this documentation phase. No Django/PostgreSQL/container tests were run, and historical plan pass counts are not carried forward as fresh evidence.

| Existing tests inspected | Coverage available for reuse | Still required across HTTP |
| --- | --- | --- |
| [tests.py](../../../apps/ingest/tests.py): `AgentSignatureTests`, inventories, `IngestionAuthorizationTests` | All seven legacy handlers, absent/exact `1`, both carriers, source selection/exemption, revoked/deleted/expired credentials, payload ownership spoofing, valid v2 still disabled with zero queries; supplied duplicate ASGI versions rejected | More legacy edge behavior freezing; isolated selected-v2 handlers; receipt nondisclosure after revocation; malformed/inconsistent raw evidence. |
| [test_hmac_v2.py](../../../apps/ingest/test_hmac_v2.py): `HMACV2Tests` | Canonical/OpenSSL fixtures, bound signed fields, exact bytes, ±300 boundaries, path/version/header grammars, duplicate pairs, both carriers, stateless concurrent verification | Proof that actual ingress supplied those inputs without loss; connection to current registry and nonce. |
| [test_nonce_reservation.py](../../../apps/ingest/test_nonce_reservation.py): `NonceReservationTests` | Real PostgreSQL `TransactionTestCase`, independent connections/observers, one winner, waits, stale after commit, clock evidence faults, manual/native transactions, unknown commit and downstream rollback retaining nonce | Actual HTTP ordering, preliminary approved sample and final admission sample interaction; no receipt lookup after failed admission. `IsolatedReadiness` is explicitly test-only, not production evidence. |
| [test_receipt_service.py](../../../apps/ingest/test_receipt_service.py): `ReceiptServiceTests` | One writer, exact replay/conflict, takeover after rollback, preparation-rejection recheck race, timeouts, before/after-real-commit failures, guards/counts/hooks and response-size boundaries | All real route callbacks together with fresh authentication, side effects and response mapping. Its synthetic output table is not proof of log/snapshot integration. |
| [test_inventory_persistence.py](../../../apps/ingest/test_inventory_persistence.py) | Inventory/services real inserts, same-alias rollback, exact replay, concurrency, uncertain commit, output pruning, no external effects | Registry/MAC/nonce/HTTP chain for both inventory routes. |
| [test_log_persistence.py](../../../apps/ingest/test_log_persistence.py) | Four real dedicated callback classes; mixed/all-rejected batches; actual mid-batch database failure and deferred FK commit failure; discovery rollback, explicit alias, exact field preservation, signals untouched | Status/error precedence and post-commit publication through real HTTP handlers. |
| [test_generic_persistence.py](../../../apps/ingest/test_generic_persistence.py) | Four generic source classes; one planned UUID, byte-identical 201 replay, independent four-writer race, invalid message without INSERT, real trigger/FK failure, uncertain commit, pruning, alias and signal isolation | Before-nonce source authorization vs after-lookup message validation, generic rejection-race response priority and fresh nonce on replay. |
| [inventory](../../../apps/ingest/test_inventory_v2.py), [web logs](../../../apps/ingest/test_logs_v2.py), [security logs](../../../apps/ingest/test_security_logs_v2.py), [generic](../../../apps/ingest/test_generic_v2.py) pure tests | No queries/external effects; strict JSON, all shapes, indices/error precedence, timezones/defaults, model field limits, body/member/ack limits, exact rendering | Reuse fixtures for HTTP boundary assertions; do not rewrite the parsers or duplicate all pure unit cases in new implementations. |
| [ledger schema](../../../apps/ingest/test_ledger_schema.py), [server discovery](../../../apps/logs/test_server_discovery.py) | PostgreSQL constraints/logged tables/uncascaded history, independent commit behavior, alias routing and discovery uniqueness/error propagation | Verify no HTTP/router/signal path escapes the selected alias or recovers a partial output set. |
| [organization tests](../../../apps/organizations/tests.py), [log tests](../../../apps/logs/tests.py), [dashboard tests](../../../apps/dashboard/tests.py), [config tests](../../../config/tests.py) | Existing authorization, inventory display, enrichment and configured schedule regressions to retain | Full-suite compatibility after later implementation. None establishes production readiness or a configured fair enrichment recovery job. |

SQLite success and ordinary Django `TestCase` transaction wrappers cannot demonstrate acknowledged durable commit/race guarantees; several existing suites explicitly skip those tests on non-PostgreSQL. A future green run must report the backend and skipped tests, using newly isolated PostgreSQL 16 and fresh disposable data.

## 9. Proposed small, independently testable implementation phases

Every phase is **future work requiring authorization after this independent review**. Work within the existing branch/scope unless instructed otherwise. Write focused failing assertions first, implement only their seam, run the listed checks and stop at the reviewable diff. No commits or activation are authorized by this plan. No model/migration changes are needed for orchestration.

### Phase 0 — Resolve boundary and contract interpretation gates

**Files:** this audit and the authoritative spec only if an explicit contract amendment is approved. A later operations record can be `docs/HMAC_V2_OPERATIONS.md`; do not create an enabling configuration.

**Produces:** independent decisions for B1–B3, provider/context responsibilities and the distinction between development/test coordination and production activation. The on-wire metadata encoding remains unselected until boundary approval; a type name is not an evidence protocol.

- [ ] Review this audit against the approved contract; record raw framing/transport error responsibility, registry expiry-clock policy and mixed-fault/inactive-method precedence.
- [ ] Choose a §3 ingress alternative and define exactly what context proves method, original target, field occurrences/interpretation, entity/framing, HTTPS and provenance. Document how forged metadata and backend bypass are rejected.
- [ ] Approve the preliminary trusted primary sampling interface using the same readiness provider and alias as nonce admission. Do not import a test readiness class into application code or create another clock source.
- [ ] Define acceptance fixtures for every decision. No PostgreSQL/runtime execution is necessary for this documentation gate; HTTP fixture review must include bare `?`, equal duplicates, underscore aliases, empty second carrier and CL+TE.

**Exit:** review decisions are concrete; unresolved operational evidence still keeps production v2 closed. If the boundary cannot satisfy the contract, stop the dependent phase and present the alternatives, not a relaxed implementation.

### Phase 1 — Pure v2 ingress validation and a default-closed dispatch seam

**Create:** `apps/ingest/http_v2.py`, `apps/ingest/test_http_v2.py`.
**Modify later:** decorator declarations in `apps/ingest/views.py`; extend `apps/ingest/tests.py` compatibility assertions. No URL path/name changes.

**Proposed interfaces:** `dispatch_hmac_version(legacy_view)` wraps the complete decorated legacy view; `handle_v2(request, *, ingress, readiness, using)` is reachable only through explicit test-injected dependencies until separately authorized activation. Production dependency resolution stays closed, without an environment switch. `ingress` denotes the approved server-owned evidence, not a dictionary rebuilt from META. Pin its concrete type/fields from Phase 0 before writing the tests.

- [ ] Add failing table-driven tests for all eight security field occurrences: missing/duplicate/equal/case-variant/underscore/folded/comma/control/NUL/whitespace/oversized/non-ASCII; both carriers including empty; all primitive exact grammars; malformed evidence is not an internal exception response.
- [ ] Add failing tests for exact original method/target, prefix/path/query/bare-query/percent/dot/slash/backslash/fragment/absolute-form variants, no redirects, exact content headers and inclusive 1 MiB bounds. Missing/inconsistent evidence yields 503 in the selected test path, without queries.
- [ ] Place dispatch so selected v2 can return the specified JSON 405 while inactive traffic still traverses the original method/guard behavior. Preserve `csrf_exempt`, wrapper metadata and `non_atomic_requests` on the resolved callbacks. Add no ingress transformations to satisfy fixtures.
- [ ] Freeze v1 carrier precedence (including both/empty), stripping, body-only MAC and timestamp behavior, activity policy and response bytes; absence/exact `1` still uses the old stack. Assert invalid versions/valid inactive v2 POST cause zero queries and no state changes on all seven routes.
- [ ] Run the pure ingress tests plus `apps.ingest.tests`/`test_hmac_v2` in the future isolated bootstrap. PostgreSQL regression: resolve all seven handlers with `ATOMIC_REQUESTS` enabled on the selected test alias and prove request execution is not wrapped; no ledger changes are expected in this phase.

**Exit:** a tested, closed dispatcher and pure checks; no production provider or active HTTP v2 path. Django-supplied raw fixtures only establish application validation, not ingress preservation.

### Phase 2 — Current registry authorization and trusted nonce admission

**Modify later:** `apps/ingest/http_v2.py`, `apps/ingest/test_http_v2.py`.
**Create:** `apps/ingest/test_http_v2_postgresql.py`.
**Reuse unchanged:** models, credential helpers, `verify_v2`, `reserve_nonce`, `ClockBounds`/`NonceReadiness` and nonce tests.

**Produces:** a private admission function returning authenticated registry objects/UUIDs, exact validated inputs and the one preliminary trusted UTC sample only after `RESERVED`; no receipt access. Its signature and return fields must be pinned in Phase 0/1 tests to avoid a second reconstructed request representation.

- [ ] Write HTTP/coordinator tests for revoked/deleted/expired keys, inactive/deleted organizations/agents, foreign agents, corrupt/empty agent credentials, `can_ingest` denial, payload UUID spoofing and both valid carriers. Assert no nonce/receipt/output/telemetry writes and bounded 400/401/403/503 mapping.
- [ ] Test fixed dedicated sources, unrestricted/explicit source lists, inventory exemption and generic strict decode/source-only validation. Prove invalid messages are not parsed here and unsupported nonempty permitted sources are deferred to preparation.
- [ ] Add the minimal explicit-alias registry reads, approved preliminary primary sample, unchanged MAC verification and one `reserve_nonce` call, without wrapping them in a durable transaction. Internal input `ValueError` maps to 503; no v1 fallback.
- [ ] Exercise inclusive ±300/301 with controlled primary SQL samples; readiness absent/stale/revoked, clock jumps, read-only/unavailable primary, final post-wait/post-commit freshness and native transaction state. Reuse existing nonce fault injection, not a worker clock fake that bypasses SQL admission.
- [ ] Use independent PostgreSQL observers/barriers: one admission for a reused nonce across routes, keys and rotated secrets; no receipt access after `STALE`/`REPLAY`/`UNAVAILABLE`; nonce survives a simulated downstream failure. Inject failure before real nonce commit and after an actual successful commit; both prohibit downstream work when outcome is uncertain.
- [ ] Run Phase 1 regressions, new admission tests and `apps.ingest.test_nonce_reservation` on isolated PostgreSQL 16. Caller sentinel rows must remain exclusively under caller transaction control for atomic/manual/raw-driver transactions.

**Exit:** tested standalone admission seam, still production-closed; no security service modifications or new transaction owner. Do not expose an incomplete public endpoint while later phases are absent.

### Phase 3 — Connect `deliver` to all seven real preparation/persistence pairs

**Modify later:** `apps/ingest/http_v2.py`, `apps/ingest/test_http_v2.py`, `apps/ingest/test_http_v2_postgresql.py`; finish seven view wrappers in `apps/ingest/views.py` if not already declared. Reuse the existing route preparations/bindings and both durable services unchanged.

**Consumes:** confirmed admission from Phase 2. **Produces:** exact `HttpResponse` from `ReceiptResult` or bounded error; the request-local typed client marker and newly prepared logs exist only within this request. There is no publication/bookkeeping yet, and production remains closed.

- [ ] Add seven-handler HTTP table tests using signed v2 requests, explicit trusted test context/provider and real callbacks. Assert exact status/content type/bytes, ownership/fields/counts/log UUIDs and discovery through independent committed reads. Compare canonical allowlist, route declarations and table mapping to prevent an eighth alias route.
- [ ] Implement the shared `deliver` call and lazy closure, the seven-entry preparation/binding selection and result mapping from §5–6. Do not pre-query receipts or pre-prepare payloads. Record only typed validation failures and expose them only after `REJECTED`.
- [ ] Test generic invalid single messages create no receipt; structural dedicated/snapshot failures create no receipt; valid mixed/all-rejected dedicated batches commit exact terminal 202. Distinguish client 413 from oversized generated acknowledgment/internal `ValueError`/invalid-plan 503. Cover all §3 shape/error classes using the existing fixture builders.
- [ ] Reuse pure boundary cases through HTTP: exact 1 MiB, 1,000 members, 64 KiB service acceptance, no rejection truncation, Unicode character limits, explicit/missing UTC time, offsets, DST gaps/folds and inventory time-field presence precedence. A generated response beyond 64 KiB must fail before writes.
- [ ] With existing receipts, deny revoked/deleted/expired credentials/source permission before lookup; same authentication nonce gives 409 without lookup; fresh authentication returns stored bytes despite parser/default changes and soft/hard output pruning. Dedicated body-source spoofing cannot change permission selection.
- [ ] Race fresh nonces on one delivery: exactly one full winning output set and byte-identical successful responses; changed body/path/order conflicts; a writer rollback allows takeover. Add real generic races where typed preparation rejection meets a committed matching receipt or conflict, proving marker precedence. Different delivery IDs with identical logs remain independent deliveries.
- [ ] Inject receipt insert, mid-log insert, snapshot insert, discovery select/create/update and real deferred-constraint/commit failures through HTTP. Definite rollback leaves no receipt/partial outputs/discovery; independently committed nonce remains. Unknown receipt commit gives 503/no success effects; fresh-auth retry settles the original receipt without reinsertion.
- [ ] Run `apps.ingest` plus `apps.logs.test_server_discovery` on isolated PostgreSQL 16, preserving all service/callback regression suites. Explicit test alias and hostile routers must not redirect registry/nonce/receipt/output/discovery work. Keep save signals connected and assert no v2 callback publication, network I/O or commit hooks.

**Exit:** complete test-selected seven-route orchestration with exact replay/error behavior. Production remains behind the original guard; all effects in the next phase remain necessary before activation review.

### Phase 4 — Post-commit publication and isolated success bookkeeping

**Modify later:** private helpers in `apps/ingest/http_v2.py`, tests in `apps/ingest/test_http_v2_postgresql.py`. Reuse `enqueue_geoip_enrichment` unchanged; no signal disconnection, outbox, scheduler change or new telemetry model.

**Proposed internal interface:** `_record_v2_success(*, api_key, agent, using)`; it is called only for successful durable `COMMITTED`/`REPLAY`. Publication consumes only logs captured from this request's winning preparation, and only after confirmed `COMMITTED`.

- [ ] Write failing GeoIP-enabled HTTP tests: broker publication observes independently committed logs and idle autocommit outside both security transactions; `allow_sync=False` is passed. Replay/conflict/rejection/unavailability/rollback/unknown commit publishes none. Snapshots and zero-output terminal batches publish none.
- [ ] Add the minimal post-`COMMITTED` enqueue loop; bounded publication failure preserves acknowledgment bytes, performs no sync fallback and never retries receipt/output persistence. Retain v1 signal/explicit publication tests unchanged.
- [ ] Write failing bookkeeping tests for committed/replayed generic, inventory and fully rejected 202; every 4xx/5xx and uncertain outcome leaves telemetry unchanged. Concurrent successful requests use atomic increments without lost counts; old/new/null last-use/last-seen values obey monotonic and five-minute rules.
- [ ] Implement a short separate alias-explicit bookkeeping transaction after rechecking idle Django/native autocommit; scoped conditional updates skip inactive/deleted/mismatched key/agent/organization rows. Sample bookkeeping UTC once; do not hold registry counter locks during receipt work or register hooks.
- [ ] Inject telemetry select/update/commit failure and active caller transaction: telemetry is skipped/rolled back without touching caller work, logs only sanitized diagnostics, and original success bytes remain unchanged. No legacy decorator fallback or repeat persistence.
- [ ] Run the new HTTP side-effect tests plus log/generic persistence, `apps.logs.tests` and existing ingest authorization regressions on isolated PostgreSQL 16. A recovery scheduler remains separately gated; do not claim eventual/exactly-once enrichment from these checks.

**Exit:** complete test-selected HTTP contract, including best-effort telemetry and publication limitations; still no production activation.

### Phase 5 — Disposable real-ingress proof and independent activation review

**Conditional future files:** `scripts/check_hmac_v2_ingress.py` for a standard-library raw HTTP/TLS probe, `scripts/test_hmac_v2_ingress.py` for its focused checks, and `docs/HMAC_V2_OPERATIONS.md` for approved evidence/results. `config/wsgi.py` or `config/asgi.py`, `config/settings.py`, `podman-compose.yaml`, `Dockerfile` or a new proxy configuration would require a separately scoped request after the ingress alternative is selected. No changes to these files are authorized now; no guessed production proxy filename is prescribed.

- [ ] Build a newly isolated disposable stack matching the approved public proxy/server chain, with no production secrets/data or unrelated mounts/containers/volumes. Pin actual versions/settings and context provenance. Do not reuse the normal development stack or contact production.
- [ ] Send raw duplicate/equal/case-variant/underscore/folded/control authentication headers, both carriers including empty, stripped/substituted fields and forged forwarded/context metadata. Prove rejection at the checking boundary and no direct backend route around it.
- [ ] Send escaped/dot/repeated-slash/backslash/query/bare-query/absolute targets, alternate prefixes, noncanonical method spellings and redirects. Check that signed entity bytes, target and field interpretation survive every accepted hop; never normalize a failing case into acceptance.
- [ ] Probe duplicate/equal/differing lengths, CL+TE, invalid/unsupported TE, malformed chunking/trailers, missing backend entity length, truncated bodies, encodings, content parameters and 1 MiB boundaries. Prove the approved edge-error policy and bounded resource use; no malformed request reaches nonce/receipt admission.
- [ ] Run all HTTP/PostgreSQL regressions through the real stack where applicable, including uncertain response/commit and fresh-auth retry. Measure connection/read/preparation/lock/statement/commit behavior against independently approved deadlines and workload limits. Verify replay bytes are unchanged by response middleware/proxy transformations.
- [ ] Record B1/B2/B4/B5/B6 evidence, retention/cleanup/capacity and fencing/recovery drills; leave actual production-specific assertions **UNVERIFIED** until supplied through authorized independent review. Decide enrichment recovery requirement explicitly.
- [ ] Run the full Django suite plus configuration/system checks in the disposable no-`.env` bootstrap; inspect skipped PostgreSQL tests and migration drift without creating migrations. Stop for independent security/architecture and operational review. Seek separate fleet/activation authorization; do not activate from test success.

**Exit:** evidence package and reviewed activation criteria, not an enabled deployment. A rollout/rollback plan must preserve ledger history, never downgrade a queued v2 delivery to v1 and keep the existing legacy fleet operational.

### Future verification commands and isolation requirements

Run only after a future phase authorizes runtime testing, in a new disposable PostgreSQL 16 environment with `.env` loading disabled **before** importing `config.settings`, public disposable credentials, explicit test database/primary alias, bounded connection setup and a test broker/mocked publication. `manage.py` directly in this checkout ordinarily reads `.env`; the following are commands **inside that isolated bootstrap**, not instructions to use the existing Compose web container:

```text
rtk python manage.py test apps.ingest.test_http_v2 --noinput
rtk python manage.py test apps.ingest.test_http_v2_postgresql --noinput
rtk python manage.py test apps.ingest apps.logs.test_server_discovery --noinput
rtk python manage.py test --noinput
rtk python manage.py check
rtk python manage.py makemigrations --check --dry-run --noinput
rtk git diff --check
```

Run the narrow phase suite first and expect its new assertion to fail before implementation, then pass after it. Run the complete required compatibility suites once the relevant changes pass; repeat only for further changes/failures. Schema setup belongs solely to Django's disposable test database; no application-startup migrations or existing database access. Tests using real commits/races must use `TransactionTestCase`, independent physical PostgreSQL observers and deterministic barriers. Synthetic context fixtures, mocked services and SQLite are not substitutes for the real callback/commit cases.

## 10. Exact likely file scope for future implementation

| File | Proposed modification / authorization boundary |
| --- | --- |
| `apps/ingest/http_v2.py` — new | Shared closed dispatcher/coordinator, strict context validation, explicit-alias registry/preliminary time orchestration, service result mapping, post-commit publication and private bookkeeping helper. Keep one implementation, no per-route coordinator framework. |
| `apps/ingest/views.py` | Seven small wrapper/decorator declarations; retain legacy bodies/decorators. Ensure the actual resolved wrapper carries the primary alias non-atomic marker. No renames or legacy response rewrites. |
| `apps/ingest/tests.py` | Extend v1/inactive guard compatibility checks; retain all existing tests. |
| `apps/ingest/test_http_v2.py` — new | Pure/supplied-context ingress, grammars, dispatch/default-closed behavior and bounded error mapping. |
| `apps/ingest/test_http_v2_postgresql.py` — new | Actual seven-route authentication/nonce/receipt/callback races, rollback/uncertainty, alias/transaction ownership and publication/telemetry. Reuse existing fixture builders and fault patterns. |
| `scripts/check_hmac_v2_ingress.py`, `scripts/test_hmac_v2_ingress.py` — conditional new | Disposable raw-ingress probes and their focused tests only after a checking boundary is selected and testing authorized. No production target or new dependency. |
| `docs/HMAC_V2_OPERATIONS.md` — conditional new | Approved provider/context/fencing/retention/limits/recovery/rollout evidence and explicit remaining unknowns. |
| `config/wsgi.py` **or** `config/asgi.py`; `config/settings.py`; `podman-compose.yaml`; `Dockerfile`; approved proxy configuration — conditional | Only if the separately approved ingress/provider design requires these changes. This audit does not select a server migration, middleware setting, deployment or activation flag. |

Expected **reuse without modification**: `apps/ingest/{authentication,hmac_v2,nonce_reservation,receipt_service,inventory_v2,inventory_persistence,logs_v2,log_persistence,generic_v2,generic_persistence,models}.py`, their existing tests except demonstrable new gaps, `apps/logs/{models,models_server_alias,signals,tasks}.py`, discovery, parsers and organization models/credential code. If a regression demonstrates a component defect, bring a separately scoped fix with tests for review; do not weaken the service to make HTTP integration pass. `apps/ingest/urls.py` and `config/urls.py` need verification but no planned path or handler-name changes. No migration, requirements/lockfile or agent-script changes are proposed.

## 11. Acceptance criteria before HMAC v2 activation

- [ ] Independent review accepts this audit and the B3 interpretations without an implicit contract change. Any required amendment is explicit in the authoritative contract.
- [ ] All seven exact routes pass the matrix, signed-field fixtures, source/exemption rules, exact 201/202 byte contracts and full legacy compatibility suite. Failed v2 never invokes v1.
- [ ] Approved raw-ingress checking occurs before normalization/redirects; real-stack evidence proves original target/method/field occurrences, framing interpretation and entity preservation, authenticated server-owned metadata, HTTPS and no backend bypass. Production-specific claims are no longer merely assumed.
- [ ] Approved primary-clock/readiness evidence reaches every worker, expires within 10 seconds against monotonic time, enforces 30-second offset/60-second bounds and closes on steps/uncertainty. Preliminary sample and both service checks use the selected primary; no worker-clock/test-provider fallback.
- [ ] Independent PostgreSQL observations prove nonce admission commits before receipt access, all failure/replay scopes, final freshness checks, one winner per nonce/delivery, rollback takeover and uncertainty recovery. Caller transactions remain untouched.
- [ ] Every real route callback writes receipt/outputs/discovery on the same alias and transaction, without signals/publication/hooks/other-connection writes. Generic invalid new payloads leave no receipt; committed replay bypasses parsers and never recreates pruned outputs.
- [ ] HTTP regression tests prove typed client/internal-error distinction, receipt-race precedence, response redaction and all body/member/field/time/ack boundaries. No raw payload excerpts or internal exceptions reach v2 clients.
- [ ] Only confirmed `COMMITTED` publishes async-only enrichment; confirmed `COMMITTED`/successful `REPLAY` alone trigger isolated scoped telemetry. Failures preserve exact acknowledgment bytes; concurrency does not lose increments. Enrichment recovery claims match separately approved tested scheduling/fairness evidence.
- [ ] Fencing, consistent backup/restore, permanent enrollment identities, nonce-loss cooldown and missing-receipt closure are approved and tested. Durable receipts retain identities/bytes for the full admissible enrollment lifetime; safe cleanup never sacrifices replay history for space.
- [ ] Measured workload/capacity, request/connection/commit deadlines, 2s/10s budgets and retention monitoring are approved. PostgreSQL/HTTP liveness alone is not the readiness gate.
- [ ] Rollout/rollback and actual legacy fleet/queue behavior are reviewed; closing v2 retains security ledgers and never automatically resends accepted or uncertain deliveries through v1. Activation has its own explicit authorization.

**Current disposition:** stop for independent review. No activation criterion requiring deployment evidence was cleared by this audit.

## 12. What changed and how to review

**What changed:** this single audit/implementation-plan document. Runtime code, endpoints, authentication/crypto, models, migrations, settings and deployments are untouched. No containers, databases, production systems or customer systems were accessed; no commit/push/merge/deployment occurred.

**How to review:** compare §2/§5/§6 against the approved contract, verify the inspected source/test references and exact callback signatures, assess B1–B7 and the explicitly unverified operational claims, then review the small future-phase boundaries. Documentation validation checks local link targets, seven-route/phase coverage, whitespace and the documentation-only Git diff. Application, PostgreSQL and real-proxy tests are deliberately deferred; no current passing-runtime claim is made.

**Documentation verification:** all 53 local Markdown link targets resolve; all seven literal primitive paths and seven preparers are represented; six future phases (0–5), fenced blocks, final newline and per-line whitespace checks pass. Git status contains only this new plan; tracked-file `git diff --check` reports no issues. No runtime verification or production evidence is claimed.
