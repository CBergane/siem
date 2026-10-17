# Phase 1B.3b — PostgreSQL replay and receipt design

**Status:** Proposed for review; design only. No implementation or migration approval.
**Baseline:** `CBergane/siem`, `refactor/siem-modernization`, `8075c45`, verified locally with a clean starting worktree.

Specify single-use HMAC v2 transmissions and durable delivery deduplication using the existing PostgreSQL service. This document refines §2 of [the earlier design](../plans/2026-10-17-hmac-v2-replay-protection.md); its exact schemas and transaction sequence are proposed here. **The current operational v1 path must remain available until a separately approved migration.** The earlier empty-fleet/v2-only recommendation does not authorize a cutover: the reported production fleet includes active legacy FRC agents.

Only this document changes. No application code, models, migrations, dependencies, configuration, commits, pushes, merges or deployment. No access to production, existing databases, agents, systemd, Nginx, Gunicorn or other Podman projects.

## 1. Reviewed baseline and preserved contract

Reviewed the earlier design and foundation plan, `apps/ingest/{hmac_v2,authentication,models,views,urls}.py`, `test_hmac_v2.py`, ingestion authorization/inventory tests, core/organization/log models, organization migrations `0001`–`0004`, log migrations `0001`–`0006`, discovery/enrichment/pruning code and relevant tests, and repository database/dependency declarations.

- `hmac_v2.py` contains stateless primitives only. The HTTP guard rejects v2 before database access; absent version and literal `1` use existing v1 authentication. No replay or receipt table exists; ingestion has no encompassing receipt/output transaction.
- Organization and Agent primary keys are UUIDs. The wire `agent_id` is a mutable registry label, not the ledger identity. Existing records inherit UUIDs, timestamps and soft deletion from `BaseModel`; the two proposed ledgers deliberately do not inherit its soft-delete/filtering behavior.
- `SecurityLog`, `ServiceSnapshot` and `InventorySnapshot` have no delivery identity. Dedicated log routes use `bulk_create`; the generic route uses `create` and a save signal. Log routes also write `ServerAlias`. Both views and the signal can publish GeoIP work before commit. Inventory pruning deletes old snapshots independently.
- Repository compose specifies PostgreSQL 16; Django is pinned to 5.2.8 and psycopg2 is installed. Settings also permit SQLite locally. These are repository facts, not verification of production settings or capacity.

**Preserve the verified signing format byte for byte:** the ten lines are `SIEM-AGENT-HMAC`, `version:2`, then `method`, `path`, `agent`, `timestamp`, `nonce`, `delivery`, `api-key-sha256`, `body-sha256`, with existing labels, order, ASCII encoding and a final LF on every line. Keep exact raw-body hashing, full-token API-key hashing, strict header grammars, the seven exact POST paths and constant-time MAC comparison. Decode the already validated nonce hex to 32 bytes for storage; this does not change signed bytes. The public fixture remains 377 bytes with MAC `96db01f08609689ef24abfcf83a8cf3508abd74f66125151554acd0e0ce285de`. No new signed field, route version or credential normalization is proposed.

**Choice:** use two ordinary logged PostgreSQL tables. A single transaction for nonce plus outputs would release the nonce on rollback; reject it. A separate Redis ledger adds persistence/recovery boundaries without measured need; defer it. No new dependency, event-model field, per-event receipt, outbox or partitioning is required for this design.

## 2. Exact proposed models, constraints and indexes

Future location: `apps/ingest/models.py`. Both inherit `models.Model`, use the default unfiltered manager and have no default ordering. All fields below are `NOT NULL`, with no implicit extra fields or indexes. Binary length limits need explicit database checks: `BinaryField(max_length=...)` alone is insufficient.

### IngestNonce — table `ingest_ingestnonce`

| Field | Django / PostgreSQL definition | Meaning |
| --- | --- | --- |
| `id` | `BigAutoField(primary_key=True)` / bigint identity PK | Internal identifier; gaps are harmless. |
| `organization_uuid` | `UUIDField` / uuid | Verified Organization PK. |
| `agent_uuid` | `UUIDField` / uuid | Verified Agent PK belonging to that organization. |
| `nonce` | `BinaryField(max_length=32)` / bytea | Exact decoded 256-bit wire nonce. |
| `admitted_at` | `DateTimeField` / timestamptz | Primary `clock_timestamp()` sampled once for the conditional reservation. |
| `expires_at` | `DateTimeField` / timestamptz | That same sample plus exactly 660 seconds. |

Database objects:

- Immediate, non-deferrable `UNIQUE (organization_uuid, agent_uuid, nonce)`, named `ing_nonce_scope_uq`.
- `CHECK (octet_length(nonce) = 32)`, named `ing_nonce_bytes_ck`.
- `CHECK (expires_at = admitted_at + interval '660 seconds')`, named `ing_nonce_expiry_ck`; `ing_nonce_time_ck` checks `isfinite(admitted_at) AND isfinite(expires_at)`.
- B-tree expiry index `(expires_at, id)`, named `ing_nonce_expiry_idx`.
- Exactly three indexes: the PK, the uniqueness backing index and the expiry index. No separate organization/agent/nonce indexes, route column or live-row partial uniqueness condition.

The nonce scope spans **all seven routes, API keys and secret versions**. A newly signed request reusing a retained nonce on another route is still replay. Another immutable agent may independently use the same nonce. Expiration permits cleanup; an existing expired row still conflicts, and duplicate attempts never extend its lifetime. A sender must always generate a fresh random nonce, including after retention has elapsed.

### IngestReceipt — table `ingest_ingestreceipt`

| Field | Django / PostgreSQL definition | Meaning |
| --- | --- | --- |
| `id` | `BigAutoField(primary_key=True)` / bigint identity PK | Internal identifier. |
| `organization_uuid` | `UUIDField` / uuid | Verified Organization PK. |
| `agent_uuid` | `UUIDField` / uuid | Stable enrollment/Agent PK. |
| `delivery_uuid` | `UUIDField` / uuid | Validated `X-Delivery-Id`, generated once when queued. |
| `method` | `CharField(max_length=4)` / varchar(4) | Literal `POST`. |
| `canonical_path` | `CharField(max_length=64)` / varchar(64) | Exact signed public route. |
| `body_sha256` | `BinaryField(max_length=32)` / bytea | Server-computed SHA-256 of exact request bytes. |
| `recorded_at` | `DateTimeField` / timestamptz | Primary clock sampled at receipt insertion; **not** a claimed exact COMMIT timestamp. |
| `http_status` | `PositiveSmallIntegerField` / smallint | Original successful terminal response status, 201 or 202. |
| `response_body` | `BinaryField` / bytea | Exact rendered UTF-8 JSON acknowledgment, at most 65,536 bytes. |

Database objects:

- Immediate, non-deferrable `UNIQUE (organization_uuid, agent_uuid, delivery_uuid)`, named `ing_receipt_scope_uq`. **Do not include path, body hash or credentials:** those would allow changed deliveries to evade conflict detection.
- `ing_receipt_method_ck`: `method = 'POST'`; `ing_receipt_path_ck`: path belongs to the seven-entry allowlist in §3.3, with no alternative spelling.
- `ing_receipt_hash_ck`: `octet_length(body_sha256) = 32`; `ing_receipt_time_ck`: `isfinite(recorded_at)`.
- `ing_receipt_v4_ck`: UUID text has version character `4` at position 15 and variant character in `8,9,a,b` at position 20. Wire parsing still requires canonical lowercase UUIDv4 text.
- `ing_receipt_status_ck`: `http_status = 201` for `/api/v1/ingest/log/`, otherwise `202`.
- `ing_receipt_body_ck`: `1 <= octet_length(response_body) <= 65536`. UTF-8/JSON shape and matching delivery ID/counts are validated before insertion; no JSONB/GIN index is needed to replay opaque response bytes.
- Exactly two indexes: the PK and uniqueness backing index. The latter supports tenant/enrollment lookups and controlled erasure; no receipt-expiry, digest or response index.

Receipts are immutable after commit. They contain complete outcomes when inserted: no nullable acknowledgment, pending state, lease or finalization update. §3.2 prepares a candidate outcome in memory before attempting the receipt insert, then commits it together with its outputs. No receipt/output foreign key is necessary for this atomicity guarantee; event models stay unchanged. This does not provide arbitrary rebatching or per-event deduplication.

**Identity and isolation:** UUID columns intentionally store values, not cascading registry FKs. Routine deletion, deactivation, rename or credential rotation cannot remove security history. Every read/insert derives both UUIDs from current authenticated registry objects, never body fields or caller-supplied UUIDs. A plain UUID column does not itself enforce that relationship: mandatory tenant-scoped access and regression tests do. Keep the existing application isolation model; database RLS is separate scope. No receipt lookup or result disclosure before current key, organization, agent and source authorization succeeds.

Organization/Agent UUIDs and an agent's owning organization must remain fixed for an enrollment. Reparenting or replacing an enrollment requires a new Agent UUID and credentials, and manual disposition of its old queue. Reusing an old wire label does not transfer its old UUID or receipt rights. Future registry/admin mutation paths must enforce these invariants; changing API keys or the secret on the same enrollment must preserve them. No API-key UUID/hash, secret, signature, nonce, raw payload, log text or client IP is stored in receipts; body hashes remain sensitive metadata.

## 3. Transactions, concurrency and endpoint coverage

### 3.1 Authenticate and commit nonce reservation independently

These are future **v2-only** steps; the v1 branch retains its approved behavior.

1. Enforce the existing v2 transport/path/header/body-size contract, resolve the current authorized API key and organization, locate the active non-deleted agent in that organization, and verify the unchanged MAC, supplying `verify_v2(now=...)` with trusted primary time floored to integer Unix seconds. Check route/source permission before receipt disclosure. For the generic route, minimal read-only JSON decoding may be needed to authorize `source_type`; no output/activity writes occur here. Invalid credentials/MACs, stale timestamps or early authorization/shape failures create no ledger records and have no ingestion effects.
2. Use the configured writable PostgreSQL primary at `READ COMMITTED`; start a standalone outermost `transaction.atomic(durable=True)`. In one conditional insertion statement, sample `t = clock_timestamp()` once, set `n = floor(extract(epoch from t))`, and require `n - 300 <= signed_timestamp::numeric <= n + 300`. Set both nonce times from `t`; attempt `INSERT ... ON CONFLICT (organization_uuid, agent_uuid, nonce) DO NOTHING RETURNING id`. Use bound parameters. Numeric comparison avoids overflow or converting an arbitrary signed 64-bit timestamp into a PostgreSQL timestamp.
3. No returned row means no admission: a confirmed fresh uniqueness conflict is `409 replay_detected`; expiration is `401`. Other errors/ambiguous results are `503`. Only the named scope conflict is replay; do not classify every integrity error as duplication. PostgreSQL's [unique checks wait for conflicting transactions](https://www.postgresql.org/docs/16/index-unique-checks.html).
4. Exit the nonce block and require a **definite durable commit** before proceeding. After any insert/commit wait, sample trusted primary time again and require freshness/readiness before opening the delivery transaction. A nonce inserted while fresh but stale after the wait stays spent; return `401` without ingestion. An uncertain check or clock gate returns `503`. [Primary `clock_timestamp()` advances within a transaction; `now()` does not](https://www.postgresql.org/docs/16/functions-datetime.html).
5. A successful nonce commit is permanent until safe pruning. Payload errors after this point, receipt conflicts, parse failures, output rollback, worker death and response loss never release or renew it. A database failure may prevent reservation entirely; it must also prevent all ingestion. The sender must not infer an unused nonce from a rejection or retry an uncertain transmission's authentication.

Both transactions run on the same database/connection sequentially in ordinary autocommit mode. Current settings do not enable `ATOMIC_REQUESTS`; future integration must mark the actual seven views `non_atomic_requests` and reject an unexpected outer transaction before reservation. A nested savepoint is not an independent commit. Django's [`durable=True` enforces an outermost atomic block](https://docs.djangoproject.com/en/5.2/topics/db/transactions/); it does not replace PostgreSQL durability settings. No second database alias or independent replay service is needed.

**Trusted clock:** keep the inclusive ±300 whole-second rule from `verify_v2`; its initial check is only preliminary. Admission and pruning use the same synchronized primary UTC clock. Retain the earlier 10-second offset warning, closure above 30 seconds, and closure on detected clock steps or uncertain synchronization. Propose a default-closed readiness gate using clock-synchronization, durability and primary-identity evidence valid for at most 10 seconds, expiring against a monotonic timer. Compare each sampled primary time with the trusted UTC sample advanced by monotonic elapsed time to catch jumps before insertion or pruning; reject uncertain/stepped time even if its last synchronization report was healthy. A restored database flag or worker wall clock alone is insufficient. Missing/stale evidence closes both admission and cleanup. Before activation, explicitly approve the host time-evidence provider and its delivery to every worker/job; this is an operational prerequisite, not an assumed PostgreSQL feature. After an incident, fence admission, restore time trust, wait 660 seconds measured with a monotonic timer while trusted UTC remains stable, and reset the wait on further uncertainty.

The retention proof is independent of event age: at first acceptance time `a`, the largest permitted timestamp is `floor(a) + 300`; it stays fresh until primary time reaches roughly `a + 601`. Keeping the reservation until `a + 660` covers both sides of the accepted timestamp window, integer rounding and the margin. Authenticated retries can carry old events, but must have current timestamps and new nonces.

### 3.2 Commit receipt and outputs together

After the definite nonce commit and final freshness check:

1. Start a second outermost atomic transaction on the same primary. A tenant/enrollment/delivery-scoped `SELECT` may return an already committed receipt immediately. Compare method, exact path and body digest; return its stored status/body after leaving the block if equal, or `409 delivery_conflict` if different. Never rebuild the response using current organization names, event contents, parser defaults or current time.
2. If absent, validate/parse into an **in-memory** candidate plan: unsaved log/snapshot instances, predetermined output UUIDs where needed, accepted count, rejected original indices/codes, and final rendered acknowledgment. No `.save`, discovery, publication or activity mutation yet. This preparation refines the earlier parse-after-insert outline so every receipt field is non-null at insertion. A racing duplicate can repeat pure parsing; only the insert winner may write outputs. Already committed retries take step 1 even if parser behavior has subsequently changed.
3. Attempt the complete receipt insert with `ON CONFLICT (organization_uuid, agent_uuid, delivery_uuid) DO NOTHING RETURNING id` **before output writes**. The preliminary SELECT does not establish uniqueness. If another transaction commits first, a new SELECT statement reads its outcome and applies the same fingerprint comparison; never use an insert-and-select CTE sharing the old snapshot. At PostgreSQL [READ COMMITTED, a conflicting insert can be invisible to the original statement snapshot](https://www.postgresql.org/docs/16/transaction-iso.html). If the other transaction rolls back, this insertion can win and proceed. An unexpectedly missing receipt after a reported conflict is `503`, not permission to bypass arbitration.
4. Only the winning transaction writes all planned `SecurityLog`/snapshot records and its existing `ServerAlias` discovery updates. Check inserted counts and response consistency. Any validation/persistence/discovery failure escapes the atomic block and rolls back the receipt and every output. Structural/whole-request `400` errors have no receipt; for validation errors during candidate preparation, recheck for a newly committed receipt before returning an error. A committed receipt always takes precedence over reparsing its identical delivery.
5. Return the winning stored response only after the atomic block commits successfully. A timeout, deadlock, aborted transaction or connection loss with uncertain COMMIT is `503`, never success and never proof that nothing committed. The retry uses the same delivery/body/path and current credentials, with a fresh nonce/timestamp/MAC. It either finds the committed receipt or becomes the single new writer after rollback.

Use the explicit [PostgreSQL conflict target and RETURNING behavior](https://www.postgresql.org/docs/16/sql-insert.html), with small parameterized SQL through Django's existing connection. Do not use `ignore_conflicts` as an acknowledgment or catch arbitrary database errors and continue. If ORM insertion is used instead, catch only the expected uniqueness violation outside an inner savepoint, then issue the new SELECT. No process mutex, `SELECT FOR UPDATE` on a nonexistent receipt, global advisory lock or tenant-row serialization is needed.

Proposed v2 acknowledgment: `delivery_id`, `result` (`accepted`, `partial`, `rejected`), `accepted_count`, and `rejected` containing **all** `{index, code}` pairs, with zero-based original indices; the generic route also retains the winning `log_id`. Keep current 201/202 conventions. Propose at most 1,000 logical batch members and the existing 1 MiB request cap, making the minimal 64 KiB acknowledgment budget practical. Reject oversized structure before writes. Dedicated batches with parse failures, including zero accepted members, commit their existing 202-style terminal outcome and any accepted records. Generic parse failure remains whole-request 400 with no receipt. Never store raw error excerpts. These v2 response/validation bounds require approval; v1 response shapes and parser behavior stay unchanged.

The agent must durably queue one delivery ID, route, exact body and batch membership/order before sending. It acknowledges only the matching committed outcome; it quarantines rejected members rather than dropping them. Corrected rejections can form a new delivery, but already accepted members must not be repackaged. Different delivery IDs containing identical legitimate log text are distinct deliveries. Rotating credentials re-signs the same queued identity; it does not reset either ledger scope.

### 3.3 All seven endpoints use the same two-transaction sequence

| Signed POST path | Existing writes inside the winning receipt transaction | Durable outcome |
| --- | --- | --- |
| `/api/v1/ingest/haproxy/` | Parsed `SecurityLog` batch and discovery | 202, counts and original rejected indices. |
| `/api/v1/ingest/nginx/` | Parsed `SecurityLog` batch and discovery | 202, counts and original rejected indices. |
| `/api/v1/ingest/crowdsec/` | Parsed decision `SecurityLog` batch and discovery | 202, counts and original rejected indices. |
| `/api/v1/ingest/fail2ban/` | Parsed `SecurityLog` batch and discovery | 202, counts and original rejected indices. |
| `/api/v1/ingest/log/` | One `SecurityLog` and discovery | 201, accepted count 1 and original `log_id`. |
| `/api/v1/ingest/inventory/services/` | One `ServiceSnapshot` | 202, accepted count 1. |
| `/api/v1/ingest/inventory/` | One `InventorySnapshot` | 202, accepted count 1. |

Dedicated log sources remain determined by their route; generic log authorization uses body `source_type`; inventory retains its exemption from log-source restrictions. Missing snapshot capture times are selected once for the winning plan and persisted; a duplicate must not create a newer snapshot. Every route admits a fresh nonce even when returning an existing receipt.

Future integration must move both dedicated-view GeoIP publication and the generic `post_save` publication to `on_commit(..., robust=True)` callbacks. Rollback publishes nothing; receipt hits do not publish/discover again. Keep network calls and synchronous enrichment fallback outside both transactions. Retain existing periodic enrichment recovery for the crash gap after commit/before callback. This guarantees database effects per delivery, not exactly-once external task execution. API-key counters and agent activity are post-outcome bookkeeping; failures must not replace committed acknowledgments or trigger reinsertion. The generic view's broad exception handler must not swallow a failure inside the transaction and accidentally commit partial work. Shared changes must preserve v1 behavior and receive regression coverage.

## 4. Failure, retention and recovery policy

**Durability:** require logged tables, primary-only ledger reads/writes, `fsync=on`, `full_page_writes=on`, `synchronous_commit=on` and crash-safe storage. Future v2 write transactions explicitly set local `synchronous_commit=on`; readiness also verifies server durability. Verify these before enablement; do not change them in this phase. [PostgreSQL WAL settings define the durability of acknowledged commits](https://www.postgresql.org/docs/16/runtime-config-wal.html). No stale-replica promotion or multi-primary admission is approved. Lossless failover requires a separately verified replication/fencing policy.

| Failure point | Required behavior |
| --- | --- |
| MAC/authorization fails before reservation | No ingestion, activity or ledger mutation; no receipt disclosure. |
| Reservation unavailable, read-only, timed out or COMMIT uncertain | 503; no delivery transaction, local-cache substitute or v1 fallback. Never acknowledge based on a nonce row. |
| Crash/rejection after nonce commit, before receipt commit | Nonce stays spent; receipt/outputs are absent or roll back together. Fresh-auth retry remains possible. |
| Receipt COMMIT uncertain | 503 or dropped connection; fresh-auth retry resolves committed receipt versus rolled-back delivery. |
| Commit succeeds, HTTP acknowledgment is lost | Retry returns the original stored status/body and no new records, even after credential rotation or output pruning. |
| Changed body byte or route with reused delivery ID | 409 conflict; original receipt/output untouched; the new transmission's nonce is spent. |
| Database recovers normally from WAL | Preserve both ledgers; reopen after health/time/durability validation, without clearing state or an automatic nonce cooldown. |

Use bounded errors and retry backoff; distinguish `replay_detected` from `delivery_conflict`. A replay response is not a successful delivery acknowledgment. Proposed initial v2 bounds are transaction-local `lock_timeout='2s'` and `statement_timeout='10s'`, with an overall bounded request budget; timeouts return 503 and leave the client queue intact. Do not change global timeout settings for other workloads. Validate these budgets under isolated load before approval. Never log credentials, signatures, raw bodies or nonce values in failures.

**Nonce pruning:** propose a maintenance job every 60 seconds. Under a healthy trusted clock, select at most 5,000 rows with `expires_at < trusted_cutoff`, ordered by `(expires_at, id)`, using `FOR UPDATE SKIP LOCKED`; physically delete those IDs in the same short transaction and commit each batch. Use a fixed trusted cutoff per batch and recheck readiness between batches. Run enough batches within a bounded job budget to exceed the admitted-attempt rate; 5,000 rows once per minute cannot keep up with 120 admissions/second. Late cleanup is safe and consumes disk; early cleanup is unsafe. Pause on uncertainty, alert on backlog, and resume bounded catch-up after recovery. Never truncate, delete live rows to free capacity, or prune through a soft-delete manager.

**Receipt retention:** no automatic TTL, age-based partition deletion, cascade or deletion after an agent reports an empty queue. Retain identity, fingerprint and original terminal acknowledgment as long as that enrollment can submit deliveries, including after log/snapshot retention, soft deletion or credential rotation. V2 authenticates transmission time, not delivery creation/expiry; fresh signatures can retry arbitrarily old UUIDv4 deliveries. Finite receipt expiry would permit duplicate ingestion. A future bounded policy needs a non-renewable authenticated delivery expiry or permanent enrollment retirement, with separate protocol/lifecycle approval. Pruning output data must never recreate it on a receipt-backed retry.

**Deletion:** routine agent/credential removal leaves receipts and unexpired nonces intact. Explicit organization erasure requires an ingestion fence, draining/cancelling in-flight work, permanent identity/credential revocation, then coordinated physical deletion of outputs and ledgers. Never reactivate that namespace. Retired namespaces can be purged only after the same permanent-admission prohibition. Keep minimal retirement/erasure evidence outside restorable application backups; reapply it before reopening a restore. This document authorizes no deletion job or restoration of retired identities.

**Backup/restore:** back up outputs, receipts, nonces and registry state to one consistent PostgreSQL recovery point, including required WAL; restore identity values and constraints, not only event tables. Protect encrypted credentials and their encryption root separately. Include indefinitely growing receipts in backup capacity and restore-time estimates. PostgreSQL [PITR can restore an earlier recovery point](https://www.postgresql.org/docs/16/continuous-archiving.html), potentially omitting acknowledged deliveries.

Fence ingress and the old primary before restore; do not trust a restored ready flag. Verify clock, durability, constraints, revocations and recovery completeness before authorizing admission. If only nonce history is lost, wait 660 seconds of stable trusted time after fencing before reopening. **A cooldown cannot repair missing receipts.** If receipt/output completeness through the last acknowledged commit cannot be established, affected enrollments stay closed until trusted records reconcile both receipts and outputs, or their UUIDs/credentials are permanently retired and old queues quarantined for manual reconciliation. Never automatically replay uncertain old queues under new IDs/enrollments. State actual recovery-point/data-loss limits; ordinary asynchronous backups do not guarantee recovery of every acknowledgment.

## 5. Capacity and operations

The displayed **approximately 1.36 million historical log records is a stock, not a rate**. Its accumulation period, retention, batch sizes, inventory traffic and retry volume are unknown. It cannot establish either ledger's live size or growth, and historical records cannot be backfilled with trustworthy client delivery IDs.

Let `E` be submitted logical log events/second (including members later rejected by parsing), `B` the average immutable events/delivery, `I` new inventory deliveries/second, `R_d = E/B + I` new terminal deliveries/second, and `R_a` distinct authenticated nonce reservations/second including fresh-auth retries and later-failing requests. Count any zero-member terminal deliveries separately in measured `R_d`. Repeated identical nonces add probes, not retained rows. Use peak/burst `R_a` for nonce capacity and average `R_d` for receipt growth:

- Live nonce rows: approximately `R_a × (660 + cleanup_lag_seconds)`, plus unvacuumed dead tuples and outage backlog.
- Receipt rows added over `D` days: `R_d × 86400 × D`; indefinite retention has no steady-state maximum.
- Planning assumptions, **not measured row sizes**: 384 bytes/live nonce including its three indexes; 1 KiB/compact receipt including its two indexes. Large acknowledgments can add up to 64 KiB/receipt before TOAST/compression effects. Measure actual relation/TOAST/index bytes; do not assume compression savings.

Illustrations assume constant rates, no inventory, 20% additional fresh-nonce attempts (`R_a = 1.2 R_d`), cleanup lag ≤60 seconds and a 365-day year. These are scenarios, not assertions about the fleet:

| Events/s | Events/delivery | Deliveries/s | Nonce reservations/s | Live nonce rows / MiB | Receipts/year | Compact receipt GiB/year |
| --- | --- | --- | --- | --- | --- | --- |
| 0.1 | 1 | 0.1 | 0.12 | 87 / 0.032 | 3,153,600 | 3.01 |
| 1 | 1 | 1 | 1.2 | 864 / 0.316 | 31,536,000 | 30.08 |
| 10 | 1 | 10 | 12 | 8,640 / 3.164 | 315,360,000 | 300.75 |
| 100 | 1 | 100 | 120 | 86,400 / 31.641 | 3,153,600,000 | 3,007.51 |
| 100 | 100 | 1 | 1.2 | 864 / 0.316 | 31,536,000 | 30.08 |

Round fractional row counts up. As an independent inventory illustration, 1,000 agents each sending one service snapshot and one inventory snapshot hourly add 0.556 deliveries/second, 17,520,000 receipts/year and about 16.71 GiB/year under the compact assumption. Add this to the log scenario. A one-day cleanup outage at 120 reservations/second adds roughly 3.71 GiB of nonce rows/indexes under the nonce assumption, before bloat/WAL.

| Operational concern | Design consequence / required measurement |
| --- | --- |
| Index growth | Nonce indexes follow the short retention window only if cleanup/vacuum keep up. Receipt uniqueness grows for the enrollment lifetime. As a sizing allowance, 128–192 bytes/receipt for both B-trees means roughly 3.76–5.64 GiB of indexes/year at 1 delivery/second, already included in the 1 KiB estimate. Measure tree height, cache hit rate and lookup latency rather than adding speculative indexes. |
| Write amplification | Each new successful delivery adds one nonce insert with three index entries and one receipt insert with two entries, plus normal output/discovery writes; two separate durable commits are mandatory. Each fresh-nonce duplicate still incurs the nonce commit and receipt probe. Nonce deletion, dead tuples, index cleanup, full-page WAL and backups add I/O; transaction group commit may help but is not a benchmark. Receipt preparation avoids a finalization UPDATE. |
| Cleanup and autovacuum | Nonce churn needs frequent bounded cleanup and ordinary autovacuum. Receipt insert-only growth still needs analyze/freeze and cleanup of aborted race inserts. Measure dead tuples, last vacuum/analyze, long transactions/replication slots and WAL retention. Tune per-table vacuum thresholds/cost limits after measurement; no global tuning of unrelated workloads. Ordinary vacuum makes space reusable; [VACUUM FULL rewrites and exclusively locks tables](https://www.postgresql.org/docs/16/routine-vacuuming.html), so it is not routine cleanup. |
| Lock contention | Unique conflicts serialize only the same nonce/delivery; a retry storm can make many waiters. Discovery's same-host updates and shared API-key counters are additional hot rows. Keep parsing bounded, network work outside transactions, waits bounded and activity updates out of admission. Do not lock an Organization/Agent row for every delivery. Measure p95/p99 latency, lock waits, connections and fsync latency under retry bursts. |
| Backup and restore | Nonce rows are temporary but their insert/delete WAL is continuous. Receipts, unique indexes and backups grow indefinitely. Budget WAL archives, backup generations, replicas, restore duration and catch-up I/O separately from live relation sizes. Restoring faster by excluding receipts breaks the delivery guarantee. |
| Partitioning | Start unpartitioned. Time partitioning would require the partition key in PostgreSQL's [parent-level uniqueness constraint](https://www.postgresql.org/docs/16/ddl-partitioning.html), weakening cross-time delivery/nonce scope if added naively. Receipt age is also not deletion permission. Revisit only after measured need and a design preserving global uniqueness. |

Before enablement, measure rates, batch sizes, retry/parse-failure bursts and acknowledgment sizes in an approved environment. On an isolated PostgreSQL 16 instance, use `pg_total_relation_size`/`pg_indexes_size`, `pg_stat_user_tables`, `pg_stat_wal`, and lock/activity statistics to replace these assumptions with measurements; [PostgreSQL documents the statistics](https://www.postgresql.org/docs/16/monitoring-stats.html) and [size functions](https://www.postgresql.org/docs/16/functions-admin.html). Do not collect them from production in this task. Reserve at least 2× measured ledger working storage plus separate event, WAL, backup and maintenance budgets; forecast lifetime receipt growth. Throttle authenticated traffic before saturation and return 503 on storage uncertainty; never regain capacity by forgetting admissible identities.

## 6. Future migration requirements and regression plan

**Migration requirements, only after explicit approval:** create the two empty logged tables and all constraints/indexes in a new ingestion migration. No existing output-model alteration, historical-table rewrite or synthetic receipt backfill. Review generated SQL and database grants; do not add ledgers to a deletion cascade or editable admin UI. Apply migrations explicitly in an approved maintenance workflow, never on container startup. Schema deployment alone must not enable v2. Rollback disables the v2 admission path while retaining ledgers; dropping their state would require fencing/recovery, not an ordinary downgrade.

Future implementation reaches the seven views/decorators, their URL-level transaction wrapper, receipt/nonce persistence and pruning, the generic save signal and dedicated GeoIP publication, discovery transaction handling, activity bookkeeping, registry identity mutation guards, and relevant tests. Document readiness/clock/retention/restore procedures and any later settings in `.env.example` without secrets. Agent spool/protocol changes, proxy contracts and fleet rollout remain separate approvals; no client or infrastructure action follows automatically from this design.

Use **PostgreSQL 16 `TransactionTestCase` with separate connections/processes and synchronization barriers** for uniqueness, visibility, waits, real commits/rollbacks and fault recovery. Ordinary Django `TestCase` wraps transactions and can mask these boundaries; SQLite does not reproduce PostgreSQL MVCC/conflict/wait behavior. Pure canonical-format tests remain database-free. Run faults only against disposable isolated databases/services, never existing ones.

| Integration/regression case | Required assertions |
| --- | --- |
| Identical signed requests, all seven routes | First request reserves once; later identical authentication is replay (or expired after the window), never a receipt acknowledgment. No extra records, discovery/publication or activity on rejection. |
| Concurrent nonce admission | Many independent connections race one scoped nonce: exactly one reservation/admission. Winner rollback before reservation commit allows another reservation, with no first-request ingestion; winner commit followed by event rollback leaves the nonce spent. Re-sign the same nonce for another route/API key/secret: still replay; another agent's independently signed nonce may succeed. |
| Duplicate delivery with fresh nonces | Race identical delivery IDs with different nonces: one committed receipt and expected output count, all successful contenders return the winning status/body. Winner rollback permits a new winner. Test conflict-insert followed by a new SELECT snapshot and lock timeout behavior. |
| Delivery conflicts and legitimate repetition | Reuse ID with changed route, whitespace/body byte or member order: 409, original data unchanged. Different IDs with identical logs both persist. Same UUID in another tenant/enrollment is independent and cannot disclose the first result. |
| Receipt atomicity, all seven routes | Inject failures at receipt insert, after an output, during discovery and before commit: no partial receipt/output state. No incomplete receipt can be committed through any supported path. Dedicated mixed/all-failed parse batches preserve full original rejection indices; generic parse/structural 400 has no receipt. |
| Uncertain commits | Terminate the connection around both COMMIT boundaries and test both durable and rolled-back outcomes. No known nonce commit means no output attempt. An uncertain receipt commit resolves via fresh-auth retry; never interpret an exception as proof of rollback. |
| Lost HTTP acknowledgments | Commit then drop response/kill worker; retry returns byte-identical stored JSON and original 201/202, including `log_id`, without another write. Repeat after output pruning, parser/default-time changes, rename and secret/API-key rotation. |
| Timestamp and wait boundaries | Freeze authoritative time: exact ±300 accepted, ±301 rejected, including fractional-second flooring; extreme timestamp remains bounded numeric input. Delay insert/commit past freshness and assert spent nonce but no ingestion. Test initial verification using a different worker clock, timestamp substitution, and closure/recovery on loss of clock trust. |
| Cleanup | At `expires_at` keep row (strict `<`); just after, delete only eligible rows in bounded batches. Earliest future timestamp remains protected through its last accepted second. After pruning, the old signed request is stale. Delayed/parallel cleanup, skipped locks, job interruption, clock steps and backlog never delete live rows or receipts. |
| Authorization/tenant isolation | Retain `IngestionAuthorizationTests`: disabled/deleted/expired key, organization and agent; `can_ingest`; dedicated/generic source rules; inventory exemption; cross-tenant agent and payload spoofing. Test failures even when a receipt exists, before any result disclosure. Guard against enrollment reparent/UUID reuse; rotation must retain deduplication. |
| Database outage/recovery | Refuse connections, use read-only primary, exhaust disk/WAL in isolation, exceed lock/statement budgets and restart with WAL intact. Fail 503 with no unadmitted ingestion or v1 fallback; fresh-auth retries recover. Stale/missing readiness evidence fails closed. |
| Restore and lifecycle | Consistent restore retains deduplication; nonce-only loss requires the fenced cooldown. Missing receipt history blocks affected enrollments even after 660 seconds. Agent deletion does not cascade ledger rows; organization erasure drains work and permanently retires its namespace; restored backups cannot revoke that retirement. |
| Side effects/bookkeeping | Rollbacks enqueue no enrichment; duplicates enqueue/discover nothing. Broker/bookkeeping failure after commit does not alter the durable response; periodic recovery handles missed enrichment. No broad exception handler can commit a partial delivery. |
| HMAC/v1 regression and bounds | Preserve all `HMACV2Tests` vectors, signed-field/body binding, strict formats and duplicate-header tests. Preserve current absent/explicit-1 behavior, source/tenant rules and 201/202 responses across seven routes. V2 stays disabled until approved activation, with no automatic downgrade. Test 1 MiB/1,000-member/64 KiB limits and complete bounded rejection acknowledgments during future v2 integration. |

During implementation, run the existing ingestion, organization, log and configuration suites plus the PostgreSQL fault/concurrency cases above in the documented isolated environment. For this documentation-only task, validate source references, signing fixture, sizing arithmetic and whitespace/diff scope; no application tests or database operations are required or claimed.

## 7. Explicit approval decisions

1. Approve the exact two-table schema, independent durable nonce commit and transactional receipt/output contract; authorize models/migrations separately before implementation.
2. Approve lifetime receipt retention and capacity funding, permanent-enrollment retirement/organization erasure, external revocation evidence and the incomplete-backup recovery gate. Finite TTL is not compatible with the current retry contract.
3. Approve the clock/readiness evidence mechanism, incident cooldown and initial lock/statement/cleanup budgets, after isolated workload and recovery measurements. Actual production rate, durability settings, headroom and recovery-point guarantees remain unverified.
4. Approve the proposed v2 acknowledgment envelope and batch/response bounds, plus required post-commit side-effect/bookkeeping integration. Existing v1 behavior remains operational; its replay weakness is not repaired by these v2 tables.
5. Separately approve any fleet/agent queue migration, proxy/transport change, v2 activation, v1 allowlist/deadline or eventual v1 retirement. No production or other-project action is included here.

**Review checkpoint:** stop at this design. No implementation plan execution, migration creation, commit, push, merge or deployment is authorized.
