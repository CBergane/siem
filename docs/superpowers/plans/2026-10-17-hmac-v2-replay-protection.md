# SIEM Phase 1B.3 — HMAC v2 and replay protection

**Status:** Architecture approved in principle; revised replay-storage, lifecycle and migration recommendations awaiting explicit approval. No implementation authorized by this document.
**Repository:** `CBergane/siem`, `refactor/siem-modernization`, baseline `c6e1a3f` (verified locally).
**Objective:** Authenticate each transmission once while allowing queued events to be retried safely after uncertain delivery. Only this document changes; no application, model, migration, dependency, agent, or deployment changes are made. No commits, pushes, merges, or deployment.

## 0. Baseline and inspected clients

`apps/ingest/authentication.py` requires both a valid organization API key and an active agent in that organization. It accepts `X-API-Key` or `Authorization: Bearer`, checks expiry, organization status and `can_ingest`, then verifies `HMAC-SHA256(agent_secret, raw_body)` with `compare_digest`. The timestamp has an independent ±300-second check. The default body limit is 1 MiB. There is no signed protocol version, nonce, replay store, or delivery identifier. A captured signature can therefore accompany a substituted timestamp or another route; a compatible body can be persisted repeatedly.

All seven routes in `apps/ingest/urls.py` use these decorators. Dedicated and generic log routes also enforce `allowed_sources`; inventory intentionally does not use the log-source restriction. Preserve these authorization policies, including soft-deleted identity rejection, in every future version.

| Inspected agent/client | Current authentication and delivery behavior |
| --- | --- |
| `scripts/agent/frc-agent-nginx-tail` | Body-only HMAC, API key, agent ID, timestamp; sends each line once. A failed send sleeps, then advances to the next line; no durable offset or spool. |
| `scripts/agent/frc-agent-fail2ban-tail` | Same signing and failure behavior, using a file or journald. No durable journal cursor. |
| `scripts/agent/frc-agent-inventory` | Body-only HMAC; one snapshot per invocation, no durable pending-delivery state. |
| `scripts/agent/frc-agent-services` | Body-only HMAC; one service snapshot per invocation. Accepts the older `AGENT_HMAC_SECRET` variable. |
| `scripts/install_agent.sh`, all agent systemd units | Installer provisions the two tailers and inventory collector; the service collector also has separate `frc-agent.service`/`.timer` units. Restarting a unit does not restore pending events. Environment file is provisioned as mode 0600. |
| `templates/organizations/org_install.html` | Embedded Python service agent and curl example both use body-only HMAC; neither has durable retry state. |
| `docs/AGENTS.md`, `templates/dashboard/agents_install.html` | Current HMAC instructions and installer flow also need migration updates. |
| `PRODUCTION_SETUP.md` | Older embedded Python Nginx/Fail2ban forwarders and curl example send only an API key. They already fail current agent authentication; do not restore API-key-only access. |
| `generate_demo_data.py`, `generate_public_ip_data.py`, `scripts/test_parsers.py` | API-key-only development clients, also incompatible with current authentication. Include them in future documentation/client cleanup, without adding an authentication bypass. |

`SecurityLog`, `ServiceSnapshot`, and `InventorySnapshot` have server-generated UUIDs, with no client uniqueness constraint. Ingestion writes synchronously and returns 201/202; dedicated log routes can return 202 with partial parse failures. There is no transaction combining a delivery receipt with these writes. GeoIP publication occurs in views and a save signal. Agent rotation replaces a single stored secret immediately (`apps/organizations/views.py`); encrypted credentials depend on Django `SECRET_KEY` (`apps/organizations/models.py`).

`podman-compose.yaml` already provides PostgreSQL 16. It shares Redis 7 with Celery, enables AOF, and sets `--maxmemory 512mb --maxmemory-policy allkeys-lru`; that Redis is unsuitable for security-critical nonce storage. `requirements.txt` already includes `redis==5.0.1`, but an installed client does not justify another service. The settings inspected do not enforce HTTPS. Repository inspection establishes neither deployed fleet/version inventory nor request rates. Those require operator evidence; missing evidence does not select legacy compatibility or establish an empty fleet.

## 1. Proposed protocol specification

### 1.1 Transport and field grammar

HMAC v2 is an authentication version, independent of the existing `/api/v1/ingest/` URL version. Keep those URLs. Require these headers on every v2 POST:

| Header | Exact value rules |
| --- | --- |
| `X-HMAC-Version` | Literal ASCII `2`. Missing version is rejected unless the explicit v1 policy in §3 applies. Unknown versions never fall back. |
| `X-Agent-Id` | ASCII `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, case-sensitive, exact registry value. Inventory incompatible existing IDs before migration; do not normalize or rename them silently. |
| `X-Timestamp` | Positive Unix UTC seconds, decimal `[1-9][0-9]{0,18}`, at most `2^63-1`. No sign, spaces, leading zeros, fractions, or scientific notation. |
| `X-Nonce` | Exactly 64 lowercase hexadecimal characters encoding 32 CSPRNG bytes. Generate a fresh value for every transmission, including retries. |
| `X-Delivery-Id` | Canonical lowercase UUIDv4 text, including hyphens and valid version/variant bits. Generated once when an immutable delivery is durably queued. |
| `X-Signature` | Exactly 64 lowercase hexadecimal characters, the complete HMAC-SHA256 result. No prefix or truncation. |
| API-key carrier | Exactly one of `X-API-Key: <key>` or `Authorization: Bearer <key>`. Reject requests containing both, even if equal. The token itself is nonempty printable ASCII with no whitespace and the existing `frc_` format. |

Header names are case-insensitive; field values above are not. Reject duplicate authentication headers, folded/comma-joined values, observable leading/trailing value whitespace, controls, and NUL. The trusted ingress must enforce duplicate rejection before WSGI/Django can merge headers. Do not apply application-level `.strip()` to signed values. Normal HTTP header framing whitespace is handled by the HTTP parser, not included in signatures.

Require `Content-Type: application/json` and UTF-8 JSON; initially accept no media-type parameters or `Content-Encoding`. This fixes interpretation without another signed field. Hash the exact entity bytes delivered as `request.body`, after HTTP transfer framing is removed: no JSON reserialization, decompression, Unicode normalization, whitespace changes, or newline insertion. Read and enforce the actual size as well as declared length.

Canonical path is the exact public ASCII path from this closed allowlist:

```text
/api/v1/ingest/haproxy/
/api/v1/ingest/nginx/
/api/v1/ingest/crowdsec/
/api/v1/ingest/fail2ban/
/api/v1/ingest/log/
/api/v1/ingest/inventory/services/
/api/v1/ingest/inventory/
```

Require exact uppercase `POST`, exact case and trailing slash, and no query component, including an empty `?`. Reject percent escapes, repeated slashes, dot segments, backslashes, alternative prefixes, and redirects. The ingress must inspect the original request target before normalization and preserve this path to Django; do not trust client-supplied forwarded/original-URL headers. A deployment using path rewrites must agree and test a new explicit mapping before enablement.

### 1.2 Canonical bytes and signature

Define `B = lowercase_hex(SHA256(raw_body))` and `A = lowercase_hex(SHA256(ASCII(full_API_key_token)))`. Both are computed locally; there are no client digest headers to trust. Construct exactly these ten lines in this order:

```text
SIEM-AGENT-HMAC
version:2
method:POST
path:<canonical_path>
agent:<X-Agent-Id>
timestamp:<X-Timestamp>
nonce:<X-Nonce>
delivery:<X-Delivery-Id>
api-key-sha256:<A>
body-sha256:<B>
```

Encode as UTF-8 without BOM (all permitted characters are ASCII), with one LF byte (`0x0a`) after **every** line, including the last. No CR, blank lines, spaces around colons, interpolation brackets, or terminating NUL. Fixed labels/order and restricted field grammars make delimiter injection and ambiguous concatenation invalid.

`signature = lowercase_hex(HMAC-SHA256(UTF8(agent_secret), canonical_bytes))`. Use the existing secret string exactly, without base64-decoding it or adding a newline. Compare the full decoded 32-byte MAC in constant time after syntax validation. This uses standard [HMAC construction](https://www.rfc-editor.org/rfc/rfc2104.html); the canonical format above is this proposal.

Binding `A` is recommended: current agent lookup binds the organization but permits any authorized key in that organization. Without `A`, a captured signed request could be substituted onto a more privileged same-organization API key. Bind the full token digest, not its short prefix; continue verifying the actual key and all current permissions. No Agent→APIKey schema relationship is necessary for this binding. Organization identity is derived from the verified key and matched to the agent, never accepted from the body. Use separate credentials per environment/deployment; shared credentials across deployments would require an additional signed audience and a revised specification.

**Reproducible signing vector (public test credentials only):** secret `test-only-agent-secret`, API key `frc_test_only_api_key`, raw body `{"log":"[sshd] Ban 10.0.0.1"}` with no final newline. Use `agent-1`, the Fail2ban path above, timestamp `1792238400`, nonce `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`, and delivery ID `123e4567-e89b-42d3-a456-426614174000`.

```text
A = 7827f612fd77aeaf27e84c4ce22a276db3dc72d5f22a6e7d4f4124b01de78917
B = 2901b07b3a1b35cdded132fccf6b3f72e12bfce39ae25b362d2f72589e9e08a9
canonical length = 377 bytes
signature = 96db01f08609689ef24abfcf83a8cf3508abd74f66125151554acd0e0ce285de
```

This is a signing fixture; freeze verification time to its timestamp. Its deterministic nonce must never be used by a real agent.

### 1.3 Verification order

1. Enforce transport, original target, method, header uniqueness, size and field grammar. Resolve the verified API key, active organization, and active/non-deleted agent in that organization.
2. Hash raw bytes, verify the v2 MAC, and apply existing source authorization (dedicated route source; body `source_type` on the generic route). No activity updates or ingestion side effects on rejection. Structural JSON errors remain errors, not successful delivery acknowledgments.
3. Atomically check replay-store readiness, timestamp freshness and nonce admission as specified below. Do this even for a delivery with an existing database receipt. Invalid MACs never consume replay-store space.
4. Resolve/persist the delivery transaction. Return a successful acknowledgment only after its transaction commits. Update usage/activity without letting a bookkeeping failure turn a committed delivery into a second insert on retry.

Changing timestamp, method, route, agent, nonce, delivery ID, API key, version, or any body byte invalidates the signature. Signed timestamps prevent refreshing a captured request indefinitely; signing alone does not prevent replay within the acceptance window.

## 2. Replay and idempotency architecture

### 2.1 Storage comparison and recommendation

Both options require PostgreSQL receipts and durable agent queues. Nonce admission is committed **before** the separate receipt transaction in either option: ingestion rollback must not make admitted authentication reusable.

| Concern | A — PostgreSQL durable nonce ledger + receipts | B — Dedicated Redis replay store + PostgreSQL receipts |
| --- | --- | --- |
| Correctness / replay resistance | Logged rows and a unique organization/agent/nonce constraint give single-winner admission across workers. Retain spent nonces independently of ingestion failure. | Atomic reservation can give the same admission behavior while state is intact. Eviction, restart/rollback and readiness must be handled explicitly. |
| Atomicity / transaction boundaries | Short nonce transaction commits first; a second transaction commits receipt and all ingestion records together. One database, deliberately two commits. | Redis admission precedes the PostgreSQL receipt transaction. There is no cross-store transaction; a failed ingest leaves a spent nonce. |
| Retry / uncertain commit | Any uncertain nonce commit fails closed. Fresh-auth retry resolves uncertain ingestion through the receipt. | Uncertain Redis result also fails closed; PostgreSQL receipts resolve ingestion. A Redis delivery lock/result cannot replace them. |
| Throughput | Adds one insert/unique-index lookup and durable commit per admitted attempt, plus cleanup/WAL. Shares I/O and connections with ingestion; benchmark contention. | Offloads nonce churn; latency depends on fsync policy and hardware. Does not remove PostgreSQL receipt/event cost. No measured win with durable `appendfsync always` is established here. |
| Resources | Short-lived ledger, unique/expiry indexes, WAL, disk and autovacuum; existing PostgreSQL service. Receipt growth is common to both. | Nonce RAM, AOF disk/buffers/rewrite headroom, another persistent service, plus the same PostgreSQL receipt growth. A separate logical Redis DB does not isolate eviction. |
| Crash recovery | Normal WAL recovery preserves committed nonces and receipts; no nonce cooldown for a restart without state loss. Backup rollback/loss needs the recovery policy in §2.4. | Needs restart/generation fencing and a cooldown after suspected nonce loss, even when receipts survive. Redis persistence does not remove database-restore requirements. |
| Operations | One durability/backup boundary; bounded expiry cleanup and capacity monitoring. No new replay service. | Additional ACLs, noeviction policy, persistence checks, atomic readiness/generation logic, fencing and recovery drills. Existing Celery `allkeys-lru` Redis cannot serve this role. |

**Recommendation: A, PostgreSQL-only replay protection.** It provides the required nonce and receipt guarantees under the durability, clock and recovery assumptions below with fewer operational parts. Redis remains available for Celery; it is not a replay dependency. The repository shows hourly inventory and per-line log tailers, not fleet size or measured throughput. Validate the expected fleet's sustained rate, retry bursts and database headroom before activation (§2.4); do not claim a benchmark result. Reconsider B only if those measurements show nonce admission is the limiting cost after ordinary database tuning.

### 2.2 Recommended PostgreSQL nonce admission

Propose a logged `IngestNonce` ledger containing immutable organization UUID, immutable Agent UUID, the 32-byte nonce, admission time and expiry time. Enforce `UNIQUE(organization_uuid, agent_uuid, nonce)` and an expiry index. No body, signature or credential belongs here. Scope spans every route, API key and secret rotation; independent agents may use the same nonce value. Do not use an unlogged table, process-local cache or check-then-insert.

After MAC and authorization checks, on the configured writable PostgreSQL primary:

1. In a short standalone transaction, check admission is enabled and trusted database time satisfies `abs(floor(epoch(clock_timestamp())) - signed_timestamp) <= 300`, then attempt the unique insert. Use integer/numeric comparison without converting arbitrary signed 64-bit input into a database timestamp. Timestamp validation and conditional insertion occur inside this transaction, not only in the web worker. PostgreSQL [`clock_timestamp()` reports actual time, unlike transaction-start `now()`](https://www.postgresql.org/docs/16/functions-datetime.html).
2. Use database uniqueness/`INSERT ... ON CONFLICT DO NOTHING`, not an application existence check. A conflict gives `409 replay_detected`, never an ingestion acknowledgment. PostgreSQL [unique checks wait for concurrent transactions to resolve](https://www.postgresql.org/docs/16/index-unique-checks.html). Bound lock/statement waits; recheck freshness after any wait before approving admission, so a delayed worker cannot admit an expired request.
3. Commit the nonce reservation durably before opening the receipt/event transaction. It must not be a savepoint inside that transaction or an outer request-wide `ATOMIC_REQUESTS` transaction. Only a definite successful reservation commit permits persistence. Connection failure, disk/WAL exhaustion, timeout or uncertain commit returns 503; a fresh nonce is required on retry.
4. Never remove or renew an admitted reservation because parsing/persistence failed. Crash after nonce commit but before ingestion leaves only a spent nonce; crash during ingestion rolls back receipt and outputs. In either case a freshly signed retry uses the same delivery ID. Existing-receipt responses also require fresh nonce admission.

Require logged tables, `fsync=on`, `synchronous_commit=on`, crash-safe storage and no replica reads for admission/receipts. PostgreSQL [durable commit settings determine whether acknowledged transactions can be lost on crash](https://www.postgresql.org/docs/16/runtime-config-wal.html). An ordinary server/worker restart reuses WAL-recovered state and does not clear the ledger. No automatic promotion of a potentially stale replica is approved; lossless failover would require durable synchronous replication and primary fencing. Neither option protects against arbitrary privileged database tampering or lost storage without the recovery controls below.

The timestamp window is inclusive. A request first accepted 300 seconds in the future can remain fresh for another 600 seconds. Retain its nonce for **at least 660 seconds from first admission**: the full interval plus a 60-second margin. Expiry is a deletion eligibility time, not permission to reuse an existing row. Duplicates never refresh it. Use the same primary clock for validation and cleanup; synchronize to trusted UTC, warn at 10 seconds of clock error and close admission above 30 seconds or on an uncertain/large clock step. Pause cleanup when clock trust is lost. Before reopening after a clock incident, restore trusted time and fence admission for 660 seconds of stable time; reset that wait if trust is lost again. A nonce is spent authentication, not a processing lock or a persistence acknowledgment.

### 2.3 Stable delivery identity and durable receipts — recommended

Separate the **nonce**, which identifies one transmission, from the **delivery ID**, which identifies immutable queued content. For a single-event delivery, this is its stable event ID. For a batch, each event's stable identity is `(delivery_id, original_zero_based_index)`; membership, order, route and body bytes never change on retry. Distinct occurrences with identical log text get distinct identities. Do not deduplicate by raw-body/content hash: identical legitimate log lines must survive.

Propose an `IngestReceipt` table in `apps/ingest`, alongside A's nonce ledger, without adding fields to existing event/snapshot models. It needs organization UUID, immutable Agent UUID, delivery UUID, method, canonical path, body SHA-256, committed time, and a bounded durable acknowledgment/status. Enforce database `UNIQUE(organization_uuid, agent_uuid, delivery_uuid)`. Method/path/body hash are compared for conflicts, not included in the uniqueness key. Do not scope receipts to an API key, timestamp, nonce or secret, so credential rotation can preserve deduplication. Preserve immutable identity values under the lifecycle policy in §2.4.

After fresh authentication and nonce admission, use a single PostgreSQL transaction:

1. Attempt to create the unique receipt inside the transaction before creating events. Concurrent conflicts wait for the winner's commit or rollback, using database uniqueness, not an application pre-check. With the ORM, isolate any expected uniqueness exception in a savepoint before querying again.
2. For a new receipt, parse and insert the accepted logs/snapshots and finalize its acknowledgment in that same transaction. Any database failure rolls back both receipt and records; an unfinished receipt is never committed. Keep server-discovery database writes within this boundary too.
3. If a committed receipt already exists and method/path/body hash agree, return its original durable result with no new records or ingestion side effects. If they differ, return `409 delivery_conflict`; never overwrite the previous delivery. A lock timeout or ambiguous commit result is retryable 503, not success or permanent rejection.
4. After commit, acknowledge. Publish GeoIP work through robust `transaction.on_commit` handling, including the generic-route save signal; duplicates must not publish again. [Django documents that callbacks run after commit and cannot roll the transaction back](https://docs.djangoproject.com/en/5.2/topics/db/transactions/). A crash after commit can still miss publication; retain existing periodic enrichment recovery. Guaranteed publication of future critical notifications would need a separately approved transactional outbox.

Extend v2 success responses with `delivery_id`, a terminal result, accepted count and rejected original event indices/reason codes. Preserve current 201/202 route status conventions, but define a v2 acknowledgment as a **committed database outcome**, not merely a queued task. Retain partial-parse semantics by storing the outcome and accepted records atomically. The agent removes accepted members only on a matching receipt acknowledgment and durably quarantines rejected members; a 202 with `logs_failed > 0` must not silently discard them. A mixed batch is never resent with a different membership under its old delivery ID. Explicitly corrected rejected records may form a new delivery; never repackage already accepted members. Structural 400/413 errors have no receipt and require quarantine/operator correction.

This gives at-least-once transmission with at-most-once database effects per retained delivery identity, not universal exactly-once processing. Nonces alone cannot resolve a lost acknowledgment. Per-event uniqueness/receipts could support rebatching, but require larger schema/protocol scope and remain outside this proposal.

### 2.4 Receipt and nonce lifecycle

**Retention:** Prune only nonce rows whose expiry has passed under trusted primary time, in bounded indexed batches with a proposed 60-second cleanup interval. Late cleanup consumes space and may reject nonce reuse longer; it does not admit replay. Never truncate the ledger to relieve pressure. Retain receipt identities, immutable method/path/body digest and the minimal terminal acknowledgment **indefinitely while that delivery namespace remains admissible**, including after log/snapshot retention and agent deactivation. Receipt-backed retries acknowledge the historical outcome; they do not recreate deliberately pruned output data. There is no automatic receipt TTL, age-based partition drop or deletion when an agent reports its queue empty.

V2's fresh authentication timestamp does not bound delivery age, and UUIDv4 has no authenticated creation time. Finite receipt deletion would therefore reopen duplicate ingestion. A future bounded policy must first enforce a non-renewable authenticated delivery expiry or permanently close the affected enrollment namespace; it needs separate protocol/lifecycle approval. Compact only data that preserves uniqueness, conflict verification and the terminal acknowledgment needed to settle retries. Accepted counts and bounded rejected original indices/reason codes suffice; raw rejected events remain agent-side.

**Identity and organization deletion:** Routine agent deactivation, hard deletion or secret/API-key rotation must not cascade-delete receipts or live nonces; retain their immutable UUID values independently of mutable registry rows. Re-enrollment uses a new immutable Agent UUID and credentials, with no automatic rebinding of old queues. For an explicit organization erasure, fence ingestion and drain/cancel in-flight transactions first, permanently revoke its keys/agents, then delete its events, receipts and nonces as a coordinated operation. That namespace must never become admissible again. A recreated organization gets new UUIDs and credentials. Retain the minimal deletion/revocation record outside restorable application backups so a restore cannot silently reactivate erased identities; backups follow the operator's documented expiry/erasure schedule. No deletion job is authorized by this design revision.

**Backup / restore:** Back up event/snapshot data, receipts, nonce ledger and organization/agent identity state to one consistent recovery point, including required WAL; protect credential-encryption material separately. PostgreSQL [PITR restores a database to a selected earlier state](https://www.postgresql.org/docs/16/continuous-archiving.html), which can lose previously acknowledged receipts and outputs. Close ingress and fence the old primary before any restore. Verify schema/constraints, trusted time, revoked/deleted identities and the recovery point before readiness; a restored ready flag is not authorization to reopen.

If all acknowledged state is recovered consistently, preserve the original namespaces and receipts. After suspected nonce loss, hold admission closed for 660 seconds of stable trusted time after fencing. **That wait repairs only the captured-request freshness risk; it cannot recover missing receipts or acknowledged data.** If receipt completeness cannot be established, keep affected enrollments closed: reconcile receipts and outputs from trusted recovery records, or permanently retire their UUIDs/credentials and quarantine old queues for manual reconciliation before new enrollment. Never automatically assign uncertain old deliveries new IDs or replay them into a new namespace. State the backup's actual recovery-point/data-loss limits; ordinary backups alone do not promise zero loss of acknowledged ingestion.

**Capacity:** Let `R_a` be peak admitted attempts/second including retries, `R_d` average new committed deliveries/second, `C` cleanup lag in seconds and `D` retained days. Budget approximately `(660 + C) * R_a` live nonce rows, plus cleanup backlog, and `86400 * R_d * D` receipt rows; receipts have no steady-state cap under indefinite retention. For illustration, `R_a=10`, `C=60` needs about 7,200 nonce rows, while `R_d=1` adds 31,536,000 receipts/year. At an illustrative 512 bytes per compact receipt including indexes, that is about 15 GiB/year **before** WAL, backups, replicas, bloat and large partial-batch acknowledgments. These are sizing examples, not measured workload or row sizes.

Measure actual relation/index bytes and worst-case acknowledgments, sustained/burst admission latency, durable-commit I/O, connection use, WAL volume, autovacuum and cleanup lag on deployment hardware. Reserve at least 2× measured working-storage headroom plus WAL/backup budgets and project receipt growth over the installation's lifetime. Approve rate/latency budgets using fleet and retry-storm evidence before activation. Alert on projected disk exhaustion and backlog; apply bounded 429 throttling before saturation and 503 on storage failure. Never regain capacity by deleting live nonces or admissible receipts.

**Data minimization:** Store binary nonce/digest values and immutable UUIDs rather than full headers or payload copies. Retain only method, allowlisted path, digest, times and bounded acknowledgment fields required by the two ledgers. Do not retain API-key hashes, raw API keys, secrets, signatures, raw bodies, source addresses or source log text in them. The API-key hash remains part of the per-request signature, not the long-lived receipt. Limit access to tenant-scoped application paths and maintenance roles; reserve nonce pruning and deliberate receipt erasure for controlled maintenance, with sanitized counts/auditing rather than credential or payload logging. A body digest remains sensitive metadata; protect backups and access accordingly.

### 2.5 Redis alternative — deferred, not required

B is viable only with a dedicated bounded `noeviction` primary, persistent volume, explicit AOF/fsync policy, restricted ACLs and generation-aware fencing. It is not selected for this self-hosted deployment. No change to the existing Celery Redis is required by A.

If capacity evidence later favors B, its design must demonstrate on the pinned Redis 7 release one atomic operation checking **actual current process generation**, authorized readiness, eviction state and Redis `TIME`, then reserving the scoped nonce with `SET ... NX EX 660`. An external `INFO`/health probe followed by `SET`, or comparison only with a restored/client-supplied generation value, is insufficient. All keys must be explicit script inputs; validate before the final reservation and treat script/ACL/OOM/timeout errors as unadmitted 503s. Redis 7 uses [script-effects replication](https://redis.io/docs/latest/develop/programmability/lua-api/); do not assume older nondeterministic-command restrictions apply unchanged. [`CONFIG GET` is explicitly `NOSCRIPT` in Redis 7](https://github.com/redis/redis/blob/7.0/src/commands/config-get.json), so configuration checks must run in a privileged controller while admission is fenced. Exact permitted commands, numeric bounds, script reload and runtime-error behavior require real-version tests before B can be approved. [Redis scripting documentation covers atomic execution, explicit key inputs and volatile script caches](https://redis.io/docs/latest/develop/programmability/eval-intro/).

Restart, restore, flush, eviction, replacement or failover must close admission and fence the old primary. After verifying configuration, persistence and trusted time, wait 660 seconds, then authorize only the new actual generation; worker startup or restored readiness markers cannot do so. AOF and replication improve recovery but [do not eliminate persistence loss scenarios](https://redis.io/docs/latest/management/persistence/). Database receipt recovery still follows §2.4. This additional proof and operating burden, without a measured workload benefit, is why B is deferred.

## 3. Legacy migration strategies

Storage A/B in §2 and migration A/B below are independent choices. **Migration A (v2-only) is the default for a verified empty or fully upgraded fleet.** Legacy scripts in the repository are not evidence of deployed legacy agents. Before rollout, record an operator-attested fleet inventory covering organization/agent UUIDs, hosts, enabled collectors/routes, installed protocol versions, offline machines and custom/copy-paste clients. Confirm upgrades with installed-version evidence or observed v2 traffic; recent `last_seen` alone proves neither version nor absence of offline agents.

| Fleet evidence | Migration decision |
| --- | --- |
| Verified empty, or every deployed collector verified upgraded/retired | A: v2-only; compatibility remains disabled. |
| Identified deployed v1 collectors requiring a transition | B may be selected explicitly for those agents/routes with deadlines and residual-risk acceptance. |
| Fleet unknown or incomplete | Keep the proposed default v2-only; resolve rollout readiness before activation. Do not infer emptiness or enable B automatically. |

**A — Direct migration, recommended when evidence permits.** For an empty fleet, deploy v2-only and enroll only v2 agents. For an existing fleet, release v2-capable durable agents and server during a coordinated cutover; drain/preserve pending old work. Require `X-HMAC-Version: 2` everywhere at activation. Reject missing/1/unknown versions; no negotiation or API-key-only route. Existing `/api/v1/` URL names remain. Update all clients/examples in §0, including tests and installer paths.

**B — Controlled compatibility, only if deployed v1 agents require it.** Proposed configuration defaults to `INGEST_ALLOW_HMAC_V1=False`. An operator-maintained allowlist maps immutable organization/agent UUIDs to exact legacy routes and absolute UTC sunset deadlines; a global deadline also applies. Missing version (current agents) or explicit `1` is accepted only when the flag, matching allowlist entry, routes and both deadlines permit it. Empty/malformed configuration fails closed. All ordinary key, agent and source permissions remain mandatory.

Version selection happens once. An explicit v2 failure never invokes the v1 verifier; unknown versions never invoke either legacy fallback. Agents must never retry v1 after a v2 rejection. New agents are v2-only; on confirmed upgrade, remove that agent from the v1 allowlist and pin its minimum version to 2 in operator-controlled policy. Rollback cannot silently lower that floor. Configuration is sufficient for this proposal; a persisted version-floor registry would be a separately approved model change.

Compatibility deliberately retains v1's unsigned timestamp/route and replay weakness; a body-hash nonce synthesized server-side would either discard legitimate equal logs or fail to provide reliable delivery. TLS, network restrictions and a short approved deadline reduce exposure but do not fix it. Existing v1 agents have no stable delivery IDs, so no v2 idempotency guarantee applies to their traffic. Record that residual risk before selecting B.

To disable v1 completely: confirm every registered deployed collector is upgraded or intentionally retired (including offline machines); remove all allowlist entries, set the global flag false on every worker, expire compatibility deadlines, and verify missing/1 requests fail on every route. Then delete the legacy verification branch and its enablement settings/examples in a separate reviewed change, retain negative downgrade tests, and alert on later legacy attempts. Preserve queued work during upgrades; its old signing format must not be interpreted as proof of previous persistence.

## 4. Failure-handling and deployment policy

| Situation | Server/agent behavior |
| --- | --- |
| Timeout before SIEM receives the request | Delivery remains queued. Retry the identical delivery/body/route with current credentials, fresh timestamp and fresh nonce. |
| SIEM commits but response is lost | Retry as above; the receipt returns the committed outcome without another insert. A bare TCP success or replay 409 is not an acknowledgment. |
| Identical requests arrive concurrently | Same nonce: one admission, others replay 409. Different nonces, same delivery: one database transaction creates records; others return its result. If winner rolls back, a waiter may persist. |
| Agent/worker crashes before database commit | PostgreSQL rolls back; spent nonce remains. Agent retries the saved delivery using fresh authentication. |
| Agent restarts with pending events | Recover the durable spool and original IDs/bytes before collecting more. Restore source offsets or journald cursors without reassigning IDs to captured events. |
| Pending event outlives ±300 seconds | Preserve event occurrence/snapshot time and body; only regenerate authentication timestamp, nonce and MAC. Authentication freshness is not an event-age limit. |
| Credentials rotate or are temporarily invalid | Retain the queue, alert and reload provisioned credentials; re-sign the same delivery. Revoked credentials cannot retrieve old receipts. |
| PostgreSQL nonce admission unavailable, unready, exhausted or commit uncertain | 503 with bounded `Retry-After`; no unadmitted persistence, local-memory/Redis substitute or v1 fallback. Use §2.2 and the restore gate in §2.4. Existing Celery Redis failure is not a nonce-store failure under storage A. |
| Database fails or commit result is uncertain | 503; retry with a fresh nonce. The receipt resolves whether commit occurred. Never release a nonce to make a failed request reusable. |

**Durable agent queue:** Persist delivery ID, exact body, route, source cursor and terminal/quarantine state before advancing the capture cursor. Use standard-library SQLite transactions as the initial spool proposal; this is an agent-side storage change, not an application model migration. On acknowledgment, atomically record completion/cursor progress before deleting queued bytes. A crash before or after either transaction must recover without recreating an ID for the same captured occurrence. For file rotation, retain source generation/inode plus offset; for journald retain its cursor. Preserve an inventory snapshot until acknowledgment instead of collecting a replacement on retry. Use exponential backoff with jitter (1 second to 60 seconds) for timeouts, 429 and retryable 5xx; honor a larger `Retry-After`. No fixed retry-count deletion. At a proposed 256 MiB spool cap per agent, stop advancing capture, alert and require operator action; never silently drop oldest entries. Source rotation/deletion while capture is blocked remains a documented loss risk.

**HTTPS:** Require validated HTTPS with TLS 1.2 or later for agents and all externally reachable ingestion; verify certificates/hostnames and disallow insecure curl flags and redirects. Reject cleartext requests before credentials are processed; redirects cannot secure credentials already transmitted. Termination may be at a trusted proxy, with a private restricted proxy-to-app hop. Strip incoming forwarding headers and trust only that proxy. A named development-only flag may permit HTTP solely on loopback (`127.0.0.1`/`::1`), never arbitrary LAN hosts; automated in-process tests may explicitly opt in. Do not derive the exception solely from `DEBUG` or a spoofable Host header. Private network encryption requirements beyond this hop remain a deployment decision.

**Rotation and secrets:** Keep separate API keys and per-agent CSPRNG secrets; use distinct credentials per agent where practical. Initially retain the existing immediate single-secret replacement: pause sender, preserve queue, rotate, securely update/reload its 0600 environment file, resume and re-sign. Never reset nonce/receipt namespaces during rotation. In-flight old-signed requests may fail; a request already admitted may commit. Zero-downtime old/new secret overlap requires key IDs, signed key-version binding, bounded overlap storage and separate schema/protocol approval. Do not attempt both HMAC versions or a list of historical secrets. Protect `SECRET_KEY`, encrypted credential backups and spool files; changing that encryption root needs a separate re-encryption plan. Never put production keys in source, shell history, argv, tracing, request logs or error responses. Future agents must remove both current OpenSSL HMAC-secret and curl API-key-header argv exposure; Python's existing standard-library HMAC/HTTP support can read protected credentials without passing them as command arguments. Redact API-key carriers, secrets, signatures, raw bodies and nonces in proxy/application/exception logging.

**Errors:** Return bounded JSON `{ "error": "<code>" }` with a correlation ID, no echoed credentials or raw log content. Use 400 for malformed/duplicate/missing fields or unsupported version, 401 for bad credentials/MAC or well-formed stale timestamp, 403 for current authorization denial, 405 for wrong method, 409 for replay or delivery conflict (distinct codes), 413 for size limits, 415 for unsupported content type/encoding, 429 for admission quotas, and 503 for unavailable replay/database services. Externally collapse unknown agents and authorization details to `not_allowed`; keep sanitized internal reasons. Only `replay_detected` 409 is automatically retryable with fresh authentication; `delivery_conflict` requires investigation. Permanent 4xx retains/quarantines the delivery and alerts; repeated 401 refreshes time/credentials with backoff, never downgrades. Only a matching committed delivery result permits queue acknowledgment.

**Bounds and monitoring:** Propose retaining the 1 MiB actual/declared request limit at ingress and Django, 1000 logical events per log batch, and 8 KiB aggregate request headers with at most 1 KiB per authentication header. Nonces have a 660-second minimum retention plus cleanup lag; receipts follow §2.4. Reject conflicting lengths/transfer framing at ingress; no compressed-body expansion. Apply read/connection timeouts. Monitor PostgreSQL nonce admission latency/errors/counts, replay rejection rate, row/index growth, cleanup lag, transaction/lock timeouts, connections, WAL/fsync health, disk forecasts, autovacuum, receipt conflicts and clock trust. Alert on a closed admission gate, oldest pending agent delivery/spool usage, v1 traffic and deadline breaches. Use bounded labels, never delivery IDs/nonces as metric labels. Storage B would additionally need memory/OOM, zero-eviction, AOF and generation/readiness monitoring. Fault tests use isolated stores. Future settings belong in `.env`/`.env.example`, with no live secrets or deployment changes in this phase.

## 5. Implementation phases — after design approval only

| Phase | Small, reviewable scope | Exit check |
| --- | --- | --- |
| 1. Resolve policy and capacity | Confirm storage A unless measurements justify revisiting B; record fleet evidence and migration A/B independently, identifier compatibility, lifecycle, spool/admission budgets and proxy path contract. Obtain explicit implementation/schema approval. | Capacity evidence and recovery/deletion procedure reviewed; no implicit permission to alter models or add Redis. |
| 2. Specify executable vectors and v2 verification | Extend `apps/ingest/authentication.py` and `apps/ingest/tests.py` for canonicalization/strict versioning while preserving authorization tests. Plan `config/settings.py`/`.env.example` and ingress validation together. | Shared Python/Bash-client vectors and substitution/ambiguity tests pass; v1 policy cannot broaden accidentally. |
| 3. Add approved PostgreSQL nonce ledger | Add logged `IngestNonce`, unique/expiry indexes and a separate durable admission transaction; specify bounded cleanup, clock checks, readiness and restore fencing. Review database durability/capacity settings without adding a replay service. | Real PostgreSQL concurrency, separate-commit/rollback, restart, clock, cleanup and outage tests pass. Do not enable v2 ingestion without receipts and agents ready. |
| 4. Add approved receipt transaction | Add `IngestReceipt` in `apps/ingest/models.py`, explicit migration/uniqueness and tests; wrap the seven `apps/ingest/views.py` persistence paths. Adjust `apps/logs/signals.py`/`tasks.py` only as needed for post-commit publication. | Lost acknowledgments, rollback, uncertain commit and concurrent requests persist once for logs and both snapshot models. Apply migrations as an explicit deployment step, never automatically at dev startup. |
| 5. Update every sender and guide | Update all four scripts in `scripts/agent/`, installer/units, embedded Python/curl agents, development clients and docs in §0. Add spool/cursor and receipt acknowledgment handling; no new external dependency by default. | Agent kill/restart, queue exhaustion, expired timestamp and rotation tests preserve pending data and identities. |
| 6. Controlled rollout and removal | Canary v2, monitor queues/errors and execute migration A by default for a verified empty/upgraded fleet; use time-bounded B only for evidenced legacy agents. Remove any legacy verification after the audited cutoff. | Fleet completion evidence, v1 rejection on every worker/route, and consistent restore/deletion rehearsal. Rollback preserves receipts/spools and never silently re-enables v1. |

These are proposed future changes, not execution instructions for this documentation task. Keep authentication, persistence, infrastructure and client changes independently reviewable; gate activation until their integration tests pass.

## 6. Security regression tests

Add tests during approved implementation; the matrix below is a specification, not a claim that these tests exist or pass now. Retain and parameterize `AgentSignatureTests`, inventory tests and `IngestionAuthorizationTests` for v2 and, only if migration B is selected, narrowly enabled v1. Use frozen authoritative time for unit tests and real PostgreSQL 16 with separate connections/processes for race/crash tests; SQLite cannot prove production atomicity. Real Redis 7 tests are conditional on a future decision to select storage B, not a prerequisite for storage A.

| Test group | Required assertions |
| --- | --- |
| Canonical vectors and ambiguity | Match §1.2's exact 377-byte fixture/MAC across clients; reject CRLF, missing final LF, alternate field order, injected delimiters, header duplicates/case variants, NUL, Unicode IDs, whitespace, padded/uppercase/truncated MACs and mixed key carriers. Body whitespace/newline changes require a different signature. |
| Timestamp substitution and boundaries | Change only the timestamp to current time on a captured old request: MAC fails. Accept freshly signed exact ±300 boundaries; reject ±301, signs/leading zeros/fractions/overflow. Delay between MAC check and PostgreSQL admission, including unique-index waits, cannot bypass freshness. Clock steps close admission/cleanup and trigger recovery. |
| Route/method/identity substitution | Replay a valid signature across every route pair, slash/encoding/query variant or method: reject without writes. Change agent, delivery ID, version or same-organization API key: signature fails. Foreign organization, disabled/deleted agent/key/org and disallowed source still fail before any receipt disclosure. |
| Nonce validation and scope | Reject missing, short, oversized, non-hex and uppercase nonces. Same valid request twice: first admission only. Same agent reusing a nonce with a newly valid signature on another route/key/secret still fails; another agent's independently signed nonce succeeds. Invalid signatures do not allocate ledger rows. |
| Replay concurrency and retention | Race independent workers/connections with one nonce: exactly one committed reservation. Assert expiry is first admission +660 seconds, duplicates do not renew it, and delayed cleanup never deletes a live row. First admission at timestamp-minus-300 remains blocked at plus-300; after pruning the old signed timestamp is rejected. |
| Delivery concurrency/conflicts | Different nonces, same delivery: one receipt and expected record count in each output model, same stored outcome for waiters, one set of ingestion side effects. Same ID with changed body or route: 409 conflict. Different delivery IDs with identical legitimate text both persist. Repeat after credential rotation. |
| Crash/commit boundaries and lost ACK | Drop request before ingress; kill after nonce reservation, after receipt insert, after event insert, immediately before commit and after commit before response. Fresh-auth retry persists once after rollback or returns the original receipt after commit; no nonce implies success. Include database connection loss during commit and lock timeouts. |
| Partial batches and post-commit work | Mixed accepted/rejected records return durable original-index outcomes on retry, no reinsertion or silently discarded failures. Rolled-back transactions publish no enrichment. Post-commit broker failure does not alter committed outcomes; periodic recovery handles missed enrichment. Bookkeeping failure cannot duplicate logs. |
| Agent durability | Kill around spool enqueue, cursor advancement, HTTP response and acknowledgment deletion. Restart preserves original IDs/bytes and source positions, including file rotation/journald cursors and inventory. Retry beyond the auth window re-signs without changing event time. Disk-full/cap retains work and alerts rather than dropping it. |
| PostgreSQL admission failure and crash recovery | Refuse connections, exhaust disk/WAL in isolation, use a read-only target, timeout/disconnect before and during nonce commit: 503 and no unadmitted ingestion/activity writes or local/v1 fallback. Ingestion rollback must leave a committed nonce; an outer request transaction must not roll it back. Normal WAL restart preserves admitted nonces/receipts without a cooldown. |
| Lifecycle, restore and capacity | Prune event/snapshot data then retry: original receipt outcome, no reinsertion. Rotate/deactivate/delete an agent: receipt values survive. Organization erasure fences in-flight work and revokes credentials before purge; restore cannot reactivate deleted identities. Restore before an acknowledged commit: missing receipts block affected namespaces, even after 660 seconds; old queues are quarantined. Test cleanup backlog, receipt growth and retry bursts against approved budgets. |
| Redis alternative, only if selected later | On real pinned Redis 7 prove atomic current-generation/readiness/time/nonce admission and command/ACL restrictions; stale markers, SCRIPT FLUSH, restart, eviction, OOM and uncertain reservation fail closed. Fence after state loss for 660 seconds. Shared Celery Redis outage must not affect storage A's nonce admission. |
| Legacy migration | Verified empty/upgraded fleet selects v2-only and rejects absent/1/unknown versions. Unknown fleet does not enable compatibility. Only evidenced legacy agents can select B; it accepts only allowlisted agent+route before both deadlines. Expiry/removal/version-floor pin rejects v1 on all routes/workers; malformed v2 never retries v1. Test offline-agent inventory/cutoff and negative downgrade behavior after legacy code removal. |
| Transport, sizes and secrets | Real proxy tests reject cleartext outside explicit loopback development, forged forwarding headers, normalized alternate paths, redirects, duplicate/ambiguous headers/lengths, compressed bodies and 1 MiB+1 requests. Test exact limits and log redaction, certificate failures, local-exception spoofing and immediate rotation/revocation with queued retries. |

During implementation, run `python manage.py test apps.ingest apps.organizations apps.logs config` in the project's documented isolated environment, plus agent/proxy fault suites above. Do not point fault tests at existing services or automatically run migrations against them. For this document, review source claims, recompute the signing vector and inspect the diff/status; application tests are not needed for a documentation-only change.

## 7. Final recommendations and approval checkpoint

1. **Select PostgreSQL-only storage A:** durable nonce reservation in its own committed transaction, followed by transactional `IngestReceipt` and outputs. It satisfies the required guarantees without a dedicated Redis dependency under the stated durability/clock assumptions. Confirm workload and headroom before rollout; storage B requires measured justification and a separately proven Redis 7 admission/recovery design.
2. **Adopt §2.4's lifecycle:** nonce cleanup only after 660 seconds; no automatic expiry of admissible receipt identities or required acknowledgments. Agent changes preserve deduplication. Organization erasure permanently closes its namespace. Backups restore consistent outputs/receipts/identity state; missing receipts require reconciliation or retirement, not merely a cooldown. Approve lifetime receipt capacity and recovery-point limits explicitly.
3. **Default to migration A for a verified empty/upgraded fleet:** keep migration B available only for identified deployed v1 agents, with a narrow allowlist, deadlines and explicit residual-risk acceptance. An unknown fleet delays rollout readiness; it does not select compatibility. No automatic downgrade under either option.

The approved-in-principle canonical HMAC v2 binding, stable delivery IDs, transactional immutable receipts, durable agent queues, fail-closed admission and remote HTTPS requirement remain the design basis. Implementation approval must explicitly cover the proposed nonce/receipt schema, lifecycle procedures and measured request/spool budgets. Resolve incompatible agent identifiers and the TLS/proxy trust boundary before activation; key overlap/encryption-root changes remain separate scope. Finite agent disk/upstream retention, stale backups and post-commit external side effects retain the limits described above.

**Review checkpoint:** Revised design only. Wait for explicit approval before implementation; no code, models, migrations, infrastructure or agents are changed, and no commit, push, merge or deployment is authorized or performed.
