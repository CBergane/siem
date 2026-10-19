# Phase 1B.3f.4e.2 — Ingress trust boundary and contract decisions

**Status: PROPOSED; stop for independent review.** This record recommends decisions for Phase 0 of the [ingress/orchestration audit](2026-10-19-hmac-v2-http-ingress-orchestration-audit.md). It does not approve them, amend the [authoritative HTTP contract](../specs/2026-10-18-hmac-v2-http-adapter-contract.md), or authorize implementation or activation.

**VERIFIED baseline:** `CBergane/siem`, `refactor/siem-modernization`, `c381d544f8ec1014f46c65e781ecad63f5d32955`, inspected 2026-10-19; initially clean worktree. Scope is this one new Markdown record. No runtime, model, migration, endpoint, middleware, proxy, configuration or dependency changes; no database/container/production/customer access, activation, commit, push, merge or deployment.

Status vocabulary:

- **VERIFIED:** directly inspected repository fact, or explicitly identified upstream-source fact; not deployment evidence.
- **PROPOSED:** concrete recommendation awaiting review and separate implementation authorization.
- **NEEDS APPROVAL:** user/security decision or authoritative-contract clarification/amendment required before dependent work.
- **UNVERIFIED:** operational or implementation evidence is absent; the required evidence is named below.
- **BLOCKED:** dependent implementation/activation cannot proceed until its stated gate is cleared.

The HTTP contract is authoritative for this task, despite its historical “Specification for review” heading. Its existing requirements are documented design decisions, not proof that the deployment implements them. This record uses **NEEDS APPROVAL** for new choices, never to imply that mandatory security properties are optional.

## 1. Verified starting point and decision summary

| Evidence | VERIFIED repository fact / implication |
| --- | --- |
| [Views](../../../apps/ingest/views.py), [ingest URLs](../../../apps/ingest/urls.py), [root URLs](../../../config/urls.py) | Seven function views under `/api/v1/ingest/`; each has CSRF exemption, outer POST restriction, API-key decorator, then agent-signature decorator. No HTTP v2 coordinator exists. |
| [Authentication](../../../apps/ingest/authentication.py) | On existing POST routes, absent/exact `1` uses v1; any other observable version returns existing 400 `Unsupported HMAC version` before registry queries. The outer method decorator can return legacy non-JSON 405 before the version guard. V1 strips credential values, prefers nonempty `X-API-Key`, falls back to Bearer, and checks body-only HMAC using worker time. |
| [Registry](../../../apps/organizations/models.py) and authentication | `expires_at` is nullable. V1 rejects when `expires_at < timezone.now()`; equality is valid at that comparison. There is no model-level expiration comparison to replace globally. |
| [V2 primitives](../../../apps/ingest/hmac_v2.py) | Exact method/path, duplicate-preserving pairs, complete-token/body hashes and inclusive ±300-second verification already exist. They do not authenticate ingress provenance, implement HTTP framing, authorize registry objects or spend nonces. |
| [Nonce service](../../../apps/ingest/nonce_reservation.py) | `NonceReadiness.clock_bounds(using=...) -> ClockBounds`; aware ordered bounds of width ≤60s. Its protocol requires primary identity/durability/recovery and synchronization evidence ≤10s old against monotonic time, rejection of steps/uncertainty and offsets >30s. No production provider exists. SQL samples `clock_timestamp()` once per check, including primary/durability flags; admission and post-commit checks are separate. |
| [Receipt service](../../../apps/ingest/receipt_service.py) | Own independent outermost durable transaction; exact method/path/body fingerprint, lookup before preparation, complete receipt before outputs, racing receipt precedence and acknowledged-commit outcomes. It does not obtain preliminary authentication time or replace readiness. |
| [Settings](../../../config/settings.py), [WSGI](../../../config/wsgi.py), [ASGI](../../../config/asgi.py), [requirements](../../../requirements.txt) | Configured WSGI, Django 5.2.8, Gunicorn 21.2.0, psycopg2 2.9.11; one alias `default`, environment URL or SQLite default. No configured `ATOMIC_REQUESTS`, ingress evidence verifier, trusted SSL proxy setting or production readiness provider. Ordinary ASGI entry point is not raw-ingress proof. |
| [Dockerfile](../../../Dockerfile), [Compose](../../../podman-compose.yaml) | Gunicorn listens on container HTTP `0.0.0.0:8000`; web host port is loopback-bound. Shared container networking and loopback alone do not authenticate a caller or prevent bypass. No public TLS parser configuration is established. |
| [Environment](../../ENV.md), [local development](../../LOCAL_DEVELOPMENT.md), [agent guide](../../AGENT_INSTALL.md), [production forwarder guide](../../../PRODUCTION_SETUP.md) | Local documentation says nginx is disabled. HTTPS URLs and references to tunnels/CDNs are guidance, not a checked-in public reverse-proxy configuration or proof of its preservation behavior. |

**VERIFIED upstream-source limits:** [Gunicorn 21.2.0 parsing](https://github.com/benoitc/gunicorn/blob/21.2.0/gunicorn/http/message.py) uppercases methods and trims/processes header continuations; [its WSGI mapping](https://github.com/benoitc/gunicorn/blob/21.2.0/gunicorn/http/wsgi.py) exposes its received `RAW_URI` and combines repeated ordinary headers. These are last-hop properties. [Django 5.2.8 WSGIRequest](https://github.com/django/django/blob/5.2.8/django/core/handlers/wsgi.py) bounds its stream by backend Content-Length. None proves the original public bytes or HTTPS. Source inspection is not a running-stack test.

| Decision | Recommendation | Disposition |
| --- | --- | --- |
| D1 | A dedicated first public HTTP parser/checker, before any HTTP-normalizing hop; protected forwarding to existing WSGI | PROPOSED / NEEDS APPROVAL; real boundary UNVERIFIED |
| D2 | One authenticated, body-bound ingress envelope over a restricted same-host Unix socket; verifier creates server-owned context | PROPOSED / NEEDS APPROVAL; not an existing deployment interface |
| D3 | V2 expires only when `expires_at <` a trusted primary sample inside the registry read; equality remains valid | PROPOSED / NEEDS APPROVAL for explicit contract wording; v1 untouched |
| D4 | Parser/transport failures remain at the edge; safely parsed v2 failures use existing codes and explicit precedence | PROPOSED / NEEDS APPROVAL for previously unspecified ownership/precedence |
| D5 | Later, one preliminary UTC sample on the same primary under the existing readiness contract, outside both durable services | PROPOSED / NEEDS APPROVAL; production provider remains BLOCKED |

## 2. D1 — architecture recommendation and alternatives

**PROPOSED: choose A.** Place a small, purpose-specific checking service at the first public HTTP parsing point. It terminates TLS itself; any earlier load balancer must pass TLS bytes at layer 4. No CDN, tunnel, HTTP terminator or normalizing proxy may precede it without an equally strong original-wire evidence design and a new review. A checker after an unproven HTTP proxy cannot satisfy this recommendation.

For a concrete feasibility target, use Python's TLS/async socket facilities and a separately pinned `h11==0.16.0` Sans-I/O framing parser, with a bounded raw-head policy gate **before** feeding that head to h11. This is a proposed dependency for an isolated proof, not a production package approval or a claim that h11 alone meets the contract. It is absent from current requirements. Reassess maintained versions/advisories and pin an artifact hash before future dependency adoption.

**VERIFIED upstream candidate facts:** [h11 request events](https://github.com/python-hyper/h11/blob/v0.16.0/h11/_events.py) retain byte-string method/target; [header normalization](https://github.com/python-hyper/h11/blob/v0.16.0/h11/_headers.py) can collapse equal Content-Length fields; [readers](https://github.com/python-hyper/h11/blob/v0.16.0/h11/_readers.py) unfold headers. Thus a high-level h11 `Request` or `raw_items()` is insufficient evidence of original value whitespace, folding or all framing occurrences. The retained pre-parser bytes are mandatory. [Sans-I/O events](https://h11.readthedocs.io/en/stable/api.html) permit transport-independent framing integration; integration correctness remains UNVERIFIED.

The raw gate records the bounded request line and header lines without rewriting them, rejects forbidden syntax/occurrences, and cross-checks the accepted method/target/header interpretation against the parser's event. It does not implement a second body-framing decoder. The one framing parser consumes the **same untouched bytes** and supplies entity chunks. A disagreement is a rejection, never a fallback. Do not use private parser hooks or silently accept its more permissive normalization. Failure of this feasibility proof blocks the candidate; it does not justify weakening the contract.

**PROPOSED initial operational profile, NEEDS APPROVAL:** HTTP/1.1 only on the new checked v2 boundary, with no advertised HTTP/2/3, upgrades or CONNECT tunneling. This is not permission to remove existing fleet protocol support. Prove compatibility or review another raw-capable protocol implementation before rollout. Use one request per backend socket, no backend pipelining, bounded public keep-alive, and no authentication/framing fields in trailers. Initially reject all nonempty trailers; this additional profile restriction needs explicit agreement. Valid chunked requests without trailers must work, including valid bounded chunk extensions.

### Coverage comparison

All entries below are **PROPOSED obligations**, not demonstrated capabilities. C would require a new approved contract; it is not a compliant shortcut under the current one.

| Required property | A — hardened first hop (recommended) | B — custom pre-normalization server integration | C — explicit contract revision |
| --- | --- | --- | --- |
| Original method | Raw request-line token before case conversion; exact `POST` required | Capture before Gunicorn parser normalization; stock view/hooks are too late | Must identify any lost method distinction; no change authorized |
| Exact public target, bare `?` | Capture full origin-form bytes, compare literal allowlist before URL parsing | Equivalent early capture; direct TLS or proven entire proxy chain required | Rewriting/canonicalization would require explicit security review |
| Duplicate auth fields | Preserve ordered occurrences; reject equal and unequal duplicates | Parser integration must run before combining/dropping fields | Cannot silently rely on normalized headers |
| Case/underscore aliases | ASCII case-insensitive comparison; reject names whose `_`→`-` form aliases a security field | Same policy on original names before WSGI | Any relaxed alias rule is a contract change, not proposed here |
| Whitespace/folding/controls | Raw policy before parser strips/unfolds; §3 exact delimiter rule | Must intercept original lines, not just parsed pairs | Must document any loss; no relaxation recommended |
| CL/TE ambiguity | Reject CL+TE, repeated CL even equal, comma lists, repeated/unsupported TE and malformed chunks before forwarding | Equivalent framing checks inside server parser/body reader | Same mandatory rejection remains unless explicitly amended |
| Framing removal/entity | One parser de-chunks; buffer/hash exact resulting bytes; backend gets one correct CL and no TE | Server must expose de-framed bytes and correct WSGI length together | Cannot silently decompress/reserialize under current MAC |
| Exactly 1 MiB | Cap declared and streamed entity at 1,048,576 inclusive; count before forwarding | Cap reader before Django buffers; prove exact boundaries | No increased limit proposed |
| HTTPS | Actual TLS on checking service; no trust in forwarded scheme headers | Direct TLS on custom server, or equivalent authenticated first-boundary attestation | Must identify changed transport guarantees; no plaintext proposal |
| Metadata spoofing | Reserved-name stripping, independent envelope MAC, restricted socket, local verification | In-process immutable context; reject HTTP substitutes | Normal client headers do not become evidence through revision |
| Checker bypass | No network listener for v2 backend; restricted socket plus closed evidence verification | All relevant sockets/workers must use custom parser; no stock listener bypass | Any bypass remains unacceptable |
| WSGI/Gunicorn/Django | Keep Django/WSGI; normalize only backend framing after validation; verifier before middleware; raise trusted backend envelope-field limit explicitly | Custom server/worker/parser lifecycle and WSGI context integration; likely maintained fork or supported extension | Django-only version cannot recover discarded bytes |
| Failure/DoS | Reject before backend work; bounded buffers/deadlines/queues; edge outage closes v2 | Invalid traffic consumes application-server resources; needs equivalent pre-body limits and isolation | Simpler deployment may remain possible, with explicitly changed guarantees |
| Dependencies/operations | One new checked service/parser, TLS lifecycle, restricted socket, envelope keys, patching/resource budgets | Server integration/fork, TLS handling, upgrades/rebases, worker compatibility and parser security maintenance | No parser implementation, but costly contract/client/security re-review; activation stays closed |
| Actual-boundary tests | Raw TLS/socket corpus against exact checker build and downstream stack, §7 | Same corpus against custom server before any normalization, including all worker variants | New approved contract first, then tests against its explicit changes |

A separates rejection of hostile wire traffic from Django and permits retaining the existing receipt/nonce/WSGI architecture. B is realistic only with ownership of the parser integration and its upgrade/security lifecycle; ordinary middleware or Gunicorn `pre_request` does not supply pre-normalization evidence. Its tighter coupling is not justified merely because Gunicorn is installed. A still introduces a security-critical service and custom policy gate; maintenance ownership and parser testing are approval prerequisites.

**BLOCKED fallback:** if A's raw gate/parser agreement, first-hop placement or protected socket is impractical, evaluate B with the same fixtures. If neither is practical, keep v2 closed and request C with an explicit list of properties that would change. This record proposes no relaxation of a mandatory property.

### Trust-boundary diagram

```mermaid
flowchart TD
    agent["Untrusted agent / attacker"] --> tls["TLS bytes; optional L4 pass-through only"]
    subgraph edge["PROPOSED trusted public boundary — deployment UNVERIFIED"]
        raw["Raw request head: method, target, occurrences, whitespace"]
        parse["One framing parser; ≤1 MiB unchanged entity; bounded reads"]
        mint["Validate v2 policy; mint authenticated body-bound envelope"]
        raw --> parse --> mint
    end
    tls --> raw
    mint --> uds["Restricted same-host Unix socket; one backend request"]
    uds --> server["Gunicorn / WSGI: exact backend CL; no TE"]
    server --> verifier["Outer evidence verifier; immutable request context"]
    verifier --> coordinator["Future v2 coordinator before redirects / normalization decisions"]
    readiness["Approved readiness / primary identity / recovery evidence — UNVERIFIED"] --> registry
    readiness --> preliminary
    readiness --> nonce
    subgraph primary["One selected PostgreSQL primary alias"]
        registry["Registry authorization; internal trusted expiry comparison"]
        preliminary["One preliminary UTC sample for MAC and content defaults"]
        nonce["reserve_nonce: independent durable transaction + final check"]
        receipt["deliver: independent durable receipt/output transaction"]
        registry --> preliminary --> nonce --> receipt
    end
    coordinator --> registry
    receipt --> response["Exact stored response; existing post-commit obligations"]
    inactive["Current production: unchanged v1 / inactive-v2 guard"]
    verifier -. "Future design only; no replacement authorized" .-> inactive
```

The edge may return contract-defined semantic errors itself (§6); malformed connections never reach the diagram's backend path. The coordinator is not wrapped around both durable services by a transaction. All proposed components are absent today.

## 3. D2 — concrete trusted-ingress evidence interface

**PROPOSED, NEEDS APPROVAL:** backend HTTP carries exactly one `X-SIEM-Ingress-Evidence` and one `X-SIEM-Ingress-MAC`. These are private transport carriers, not public authority. Parse and validate the untouched public bytes first, retaining every original occurrence in evidence. When constructing the backend request, remove every client occurrence under the reserved `X-SIEM-Ingress-` prefix, comparing ASCII case-insensitively and treating underscores as hyphens, then emit only the server-created carriers. Embedded original client fields in `fields` remain untrusted input descriptions, never envelope authority. Also reject any `Connection` nomination that could remove authentication, content/framing or reserved evidence fields. Never strip/replace/synthesize authentication fields. `X-Forwarded-*`, `Forwarded` and `X-Original-URI` supply no authority, even when present; strip them from this v2 forwarding path after original validation.

Wire encoding: evidence is unpadded base64url of compact ASCII JSON, no duplicate object keys, no floats/bools in integer fields, no unknown/missing fields. Byte fields use unpadded canonical base64url internally. Verify the MAC over the **received encoded evidence bytes**, not reserialized JSON:

```text
HMAC-SHA256(K_ingress, b"SIEM-INGRESS-EVIDENCE\nversion:1\n" + encoded_evidence_ascii)
```

The MAC carrier is exactly 64 lowercase hex characters; compare in constant time. This is a new private evidence protocol, independent of the unchanged agent HMAC v2 canonical format and registry secrets. Use a dedicated random 32-byte server key, delivered outside the repository; no client chooses the key or algorithm. A bounded configured key-id map supports deliberate rotation; unknown/retired keys close admission. The schema is version 1 of **ingress evidence**, not a new public HMAC version.

### Exact payload fields

All payload fields below are supplied by the checking service after raw validation and complete framing removal, immediately before forwarding. The receiver verifies every type/bound; a claimed field is not accepted without valid envelope authentication.

| JSON field | Type and meaning |
| --- | --- |
| `schema` | Integer literal `1` |
| `issuer` | ASCII string, 1–32 characters `[A-Za-z0-9._-]`, exactly an approved local issuer identifier |
| `key_id` | Same string grammar/length; identifies a configured ingress key, not an arbitrary secret path |
| `boot_id` | Canonical lowercase UUID string for the shared Linux host boot; matched to receiver's server-read boot identity |
| `request_id` | Fresh canonical lowercase UUIDv4; correlation only, never registry identity, delivery ID or replay authorization |
| `issued_mono_ns` | Integer in `[0, 2^63-1]`, same-host monotonic nanoseconds sampled after complete body validation |
| `http_version` | String literal `1.1` for this proposed profile |
| `tls` | Boolean literal `true`, attesting TLS terminated at this checker, not an incoming header |
| `method_b64` | Exact original method token bytes; valid forwarded v2 is `POST` |
| `target_b64` | Exact original ASCII request-target bytes, including any query delimiter; valid forwarded v2 equals one literal allowed path |
| `fields` | Ordered JSON array of two-string arrays `[name_b64, after_colon_b64]` for **every original header occurrence**, before name/value normalization. Name excludes colon; second byte string includes all bytes after colon before CRLF, including delimiter whitespace. No dict/deduplication. |
| `framing` | String enum `content-length`, `chunked`, `none`; original validated framing |
| `declared_length` | JSON null unless `content-length`; otherwise nonnegative integer ≤1,048,576 matching the original sole CL |
| `entity_length` | Integer in `[0, 1048576]`, measured after framing removal; equal to declared length when supplied |
| `entity_sha256` | Exactly 64 lowercase hex characters, SHA-256 of unchanged de-framed entity bytes |
| `trailers_empty` | Boolean literal `true` under the initial profile; false is never accepted or converted into a claim of absent authentication fields |

**PROPOSED raw interpretation:** for an accepted security field, zero or one ASCII SP immediately after the colon is framing delimiter whitespace. Remove at most that one SP to obtain the interpreted value; no `.strip()`/`.lstrip()`. Any remaining leading/trailing SP or HTAB is observable value whitespace and fails. Reject tabs as delimiters, whitespace before the colon, folding/continuation lines, bare CR/LF, NUL, DEL and other controls. Interior `Bearer ` has its one grammar-defined SP; all other authentication value rules remain exactly those of `hmac_v2.py`, including its comma prohibition and 1,024-character maximum. An empty value is still an occurrence. This resolves the contract's “agreed HTTP parser” whitespace allowance; **NEEDS APPROVAL** for this precise profile, not permission for unrestricted trimming.

Only lowercasing header **names** for comparison is allowed. After interpreting delimiter whitespace, retain ordered name/value strings for unchanged `verify_v2`. Detect `_` aliases against all eight authentication names before comparison/deduplication. Content type must have one exact interpreted `application/json` value; reject content-type duplicates/aliases and any Content-Encoding occurrence. Framing, Host and Connection aliases/duplicates that make interpretation unsafe are rejected before the general parser can normalize them.

**PROPOSED bounds:** public head ≤16,384 bytes including request line/CRLF, ≤64 fields; full decoded evidence JSON ≤32,768 bytes; encoded evidence ≤43,691 bytes. These are operational profile proposals requiring review against fleet headers. Set a future **backend-only** Gunicorn field limit of at least 49,152 bytes and verify total-field/count limits; stock defaults must not be assumed to carry the envelope. Cap the verifier before JSON decoding, and cap the backend body read at 1 MiB + 1 detection byte. No client-controlled unlimited body/head buffer or temporary disk spool. Oversized private evidence is 503, not public body-size 413.

### Authentication, same-request binding and fail-closed consumption

1. **PROPOSED protected transport:** use a same-host Unix stream socket in a private, non-client-writable directory, with deliberate issuer/backend UID/GID and mode ownership. No TCP fallback or shared-network backend port for v2. Verify mount/namespace/permission isolation, including unrelated services. Private IP/loopback alone is insufficient. The envelope MAC authenticates the issuer and binds all fields; socket controls prevent bypass and limit access to the verifier. Cross-host deployment instead requires a separately reviewed authenticated transport (for example mutually authenticated TLS) and a different freshness binding; it is not approved by this same-host proposal.
2. Buffer the bounded complete entity once. Construct backend HTTP using exact original `POST` and literal canonical path, the same authentication occurrences/values, one server-owned `Content-Length: entity_length`, and no Transfer-Encoding/Content-Encoding. Removal of valid chunking is the only body transformation. Reject hop-by-hop removal requests involving protected fields rather than silently modifying authentication. Do not append client metadata to the envelope.
3. A future outer WSGI verifier runs before Django middleware can redirect or make routing decisions. It verifies MAC, issuer/key/boot, canonical encoding/types, complete original occurrence list and policy invariants, body length/hash, backend method/target and synthesized framing. Compare every backend security/content field's presence and interpreted value to evidence; unexpected extra fields or altered values fail. Original occurrence counts still come exclusively from evidence. It creates a frozen request-local context in `environ["siem.ingress.v1"]`; a future Django adapter consumes that object. HTTP `HTTP_*` keys cannot populate that namespace. Consume one cached immutable body for verification, MAC and receipt fingerprint; provide that same body to Django. No second mutable stream or TOCTOU re-read. Verifier integration must preserve the inactive/legacy lane in §6; it cannot impose evidence errors before the current production guard.
4. For freshness require `0 <= receiver_monotonic_ns - issued_mono_ns <= 5_000_000_000`, with identical host boot and demonstrated shared monotonic clock domain. Check at verifier admission and coordinator entry; expired queued evidence fails. Five seconds is a proposed transport deadline, **not** a signed timestamp/freshness source. Worker wall time is never used for evidence freshness or database authorization. Containers/time namespaces with unequal clocks invalidate this profile. An envelope is per request, never cached across requests; request IDs are not a substitute for nonce admission. Replaying an intact envelope cannot bypass current registry/MAC/nonce checks, even within five seconds.
5. Missing, malformed, unauthenticated, contradictory, stale or unknown-version evidence closes a future selected-v2 path with existing **503 `ingest_unavailable`**, before registry/nonce/receipt access. Mismatched method/path/header interpretation, body hash/length, or impossible framing claims are server-evidence faults, not client 400. A header that merely says `checked=true` is never sufficient. No production readiness/ingress bypass flag or test-context constructor is exposed at runtime.

Django must **never reconstruct** original method casing, public target/bare `?`, query absence, field occurrences, alias absence, original whitespace/folding, original CL/TE interpretation, original HTTPS or issuer provenance from `request.META`, `request.headers`, `request.path`, `request.get_full_path()`, `RAW_URI` or forwarded headers. Normalized backend fields can be compared against authenticated evidence to detect a contradiction; they cannot repair missing evidence. Backend Content-Length is the checked entity length, not evidence of original public framing.

## 4. Threat model and mitigations

**PROPOSED threat model:** a remote attacker controls all HTTP bytes, order, carriers, timing and concurrent requests; may know valid credentials, replay captured requests, or reach mistakenly exposed internal TCP listeners. Treat unrelated local/container processes as untrusted for socket/key access. Trust the reviewed checker, verifier, host isolation and approved primary/readiness authority. Host root or checker/key compromise defeats attestation; an agent MAC alone cannot restore original-wire evidence. That compromise requires closure/key rotation and investigation, not fallback.

| Threat | Required mitigation / proof |
| --- | --- |
| Forged headers or proxy metadata | Strip reserved names including case/underscore variants; MAC-authenticate a newly created complete envelope; ignore forwarded claims. Test forged valid-looking fields alongside a genuine accepted request. |
| Request smuggling / parser differential | Raw CL+TE/duplicate/alias gate before normalization; one framing decoder; strict CRLF; no protected Connection nominations; bounded chunks/extensions; no trailers initially; one backend request/connection; never forward partially parsed input or resynchronize an ambiguous connection. Test fragmented and concatenated attack bytes, and upstream/backend interpretations. |
| Path confusion / redirects | Compare original target bytes against seven exact strings before URL processing; reject bare `?`, escapes, dot/repeated slashes, backslashes, fragments, absolute form and alternate prefixes. Reject noncanonical method; no redirects/rewrite into acceptance. Compare authenticated target to backend/resolved route. |
| Direct backend bypass | Eliminate backend TCP access for this path, protect socket directory/mounts/identity, require envelope even after transport checks. Prove denial from host/container/network positions, not just an external firewall scan. |
| Mismatched evidence/body or swapped requests | MAC covers target/method/occurrences/entity hash and length; verifier hashes actual bounded cached body and checks backend target/framing. Swapping envelopes for different body/path fails 503. Exact replay still requires current registry and a fresh authentication nonce. |
| Downgrade / removed version | No checker changes or drops authentication fields; exact `2` never enters v1; invalid version never becomes `1`. Genuine v2 MAC cannot become a valid body-only v1 MAC by removing version. Existing authorized v1 remains possible; no v2-only enrollment policy is claimed. |
| Slow clients / memory or CPU exhaustion | Head/body/extension/count and time budgets, bounded in-flight buffers/connections, backpressure and admission before allocating a backend slot. Do not drain unlimited invalid bodies, buffer until EOF, loop on parser exceptions, log credentials, or put rejected body excerpts in responses. |
| Evidence/service outage | Fail closed; no direct-backend fallback. Sanitized diagnostics/correlation only, no tokens/raw evidence. On timeout after forwarding, do not assume rollback or resend internally; fresh-auth client retry settles the same delivery through existing services. |

**UNVERIFIED:** no socket permissions, key distribution, shared clock domain, public TLS chain, firewall rule or process identity has been inspected on a deployment. This interface proposal proves none of them.

## 5. D3 and D5 — primary time and registry expiration

### Expiration decision

**PROPOSED / NEEDS APPROVAL:** in v2 only, the key is expired iff non-null `expires_at < registry_sampled_at`. Therefore null has no expiry, equality is valid, and a timestamp one PostgreSQL microsecond before the trusted sample is expired. Use full timestamptz precision; do not floor either side or add ±300 seconds/clock uncertainty as an expiration grace period. This preserves v1's comparison boundary while changing the v2 clock source to the primary. V1 continues executing its unchanged worker-time decorator.

Keep registry authorization in HTTP contract §2 step 2. In the API-key registry read, a materialized one-row CTE samples `clock_timestamp()` **once**, checks that sample against current approved ClockBounds and primary/durability conditions, and evaluates expiration using that same sample on the selected primary alias. Credential verification and current organization/agent/source rules remain unchanged. Return trust status even when the key lookup has no match (for example, start from the sample and left-join the scoped key); filtering away an untrusted sample must not accidentally report 401. Readiness/database uncertainty is 503, never “expired key.”

Obtain/validate readiness immediately before the registry statement and revalidate its generation/freshness after the read before accepting its result. No durable transaction, write, other alias/connection, registry lock across services, or worker-clock comparison is introduced. An autocommit SELECT has an implicit statement transaction; it is **not** another explicit durable admission transaction. The internal registry sample is used only for that expiration decision, not for HMAC or content defaults. A later expiry/revocation racing after authorization is not serialized with both durable commits under the approved contract; this proposal does not claim an authorization lease or silently add a second expiry gate after nonce admission.

**NEEDS APPROVAL — authoritative-contract clarification/amendment:** explicitly pin the above v2 expiration clock/equality and allow the internal trusted registry comparison in step 2. The contract currently leaves these unspecified and locates the *preliminary HMAC/default* sample in step 3. This record does not move that sample, modify the authoritative specification or claim approval. Reusing one earlier registry sample as the step-3 preliminary sample, moving expiry after step 3, or changing equality to `<=` would be different proposals requiring explicit ordering/semantics amendments; none is recommended here.

### Preliminary trusted-time interface

**PROPOSED signature (not implemented):** `sample_primary_utc(*, using: str, readiness: NonceReadiness) -> datetime`. Return one timezone-aware UTC datetime at PostgreSQL precision or a private bounded unavailable result/exception mapped to **503 `ingest_unavailable`**. No nullable fallback or caller-supplied wall time. The function lives with the future coordinator; it does not import tests or modify either durable service.

1. Select the one configured PostgreSQL primary alias (currently `default`), require Django autocommit, no outer atomic/manual transaction, native driver autocommit and idle transaction status. No forcing autocommit, closing connections or committing/rolling back caller work. The actual resolved views must eventually carry `non_atomic_requests` for that alias.
2. Call the **same approved readiness provider** used by `reserve_nonce`, with that exact alias. Validate the existing ClockBounds type, aware endpoints, ordered range and width ≤60s. Provider responsibility remains authenticated evidence of selected primary identity, durability, recovery fencing/completeness, offset ≤30s, no steps/uncertainty, and evidence age ≤10s against monotonic time. Bounds are expected synchronized primary time at the imminent SQL sample, not permission to use their midpoint.
3. Execute one autocommit, read-only-in-effect SELECT on that primary connection: materialized `clock_timestamp()` once; require the sample inclusively within those bounds, `NOT pg_is_in_recovery()`, `transaction_read_only='off'`, `fsync='on'`, `full_page_writes='on'`, and `synchronous_commit='on'`. Return that one sample only if checks pass. These SQL flags supplement, never establish, trusted primary identity/UTC/recovery evidence.
4. Revalidate provider evidence freshness and unchanged primary/fence/clock generation after the query. A failover, stale evidence or clock step while waiting invalidates the result even if its returned timestamp was inside old bounds. **PROPOSED additive interface, NEEDS APPROVAL:** the same provider additionally supplies `begin_primary_sample(*, using: str, native_connection) -> PrimarySampleGuard`. The guard has immutable `bounds: ClockBounds`, opaque `epoch: bytes` (32 bytes identifying the attested primary/fence/clock generation), and `validate_after(*, using: str, native_connection) -> None`, which raises on uncertainty, expiration, changed generation or connection identity. Begin binds the actual native connection to the attested primary, not merely an alias string; finish must prove uninterrupted validity through query completion. Use this guard around both the registry comparison and preliminary SELECT. Missing capability closes these reads. Existing `NonceReadiness.clock_bounds()` remains unchanged for nonce-service callers; its current Protocol has no generation token. Actual identity attestation and uninterrupted-generation detection/delivery are UNVERIFIED provider obligations, not invented SQL guarantees. Until this extension is approved, implemented and proved, trusted sampling is BLOCKED.
5. Keep the full UTC value once for all candidate content defaults. Supply exactly `floor(epoch(sample))` to unchanged `verify_v2(now=...)`; use inclusive ±300 seconds. [PostgreSQL's documented clock functions](https://www.postgresql.org/docs/16/functions-datetime.html#FUNCTIONS-DATETIME-CURRENT) distinguish current `clock_timestamp()` from transaction-start `now()`; do not substitute `now()`, signed time, worker time or receipt time.
6. Call `reserve_nonce` with the approved readiness provider; it obtains its **own** bounds/samples, independent durable commit and final freshness check. Only RESERVED permits `deliver`, whose **own** independent durable transaction remains unchanged. The preliminary sample cannot stand in for either service's checks or keep evidence alive. Use the same primary alias throughout; primary identity/fencing must prevent a role/identity transition from being hidden behind an unchanged alias.

There are two distinct coordinator read purposes: an internal registry-expiry SQL comparison, then **one** returned preliminary HMAC/default sample after registry authorization. Neither adds an explicit durable transaction. Services retain their own time observations. Registry reads/time samples do not grant admission before nonce commitment. No sampling SQL, production provider, runtime test seam or readiness bypass is added here; [IsolatedReadiness](../../../apps/ingest/test_nonce_reservation.py) remains test-only.

**PROPOSED failure/DoS requirement:** bounded connection setup, autocommit query duration and total sampling deadline must be independently configured/approved; service-local 2s lock/10s statement budgets do not govern these autocommit reads or connection/COMMIT waits. Use driver/server cancellation/deadlines without an extra explicit durable transaction or session leakage. Concrete workload/deadline settings and generation-protection mechanism remain UNVERIFIED activation dependencies, not guessed production evidence.

## 6. D4 — HTTP failure ownership and precedence

**PROPOSED / NEEDS APPROVAL:** distinguish a connection the parser cannot trust from a safely parsed request with invalid v2 semantics. [RFC 9112 framing/error requirements](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3) support closing malformed/ambiguous/incomplete connections. They do not prescribe this application's JSON vocabulary. No new public code for framing, TLS, evidence or overload is invented here.

The table applies to a **future explicitly selected v2 path**. For safely parsed semantic failures the edge can render the existing §5 JSON response itself; forwarding invalid bytes to Django is unnecessary. An application-supplied negative fixture may test the same policy, but is not parser evidence. Validated requests alone receive an ingress envelope.

| Failure | Owning layer | Observable result / precedence |
| --- | --- | --- |
| TLS handshake failure or plaintext at TLS-only boundary | TLS/first hop | TLS alert/connection close; no HTTP JSON or redirect promise, no backend/DB. No HTTPS claim derived from headers. |
| Unparseable request line, illegal method token, invalid field syntax, bare line breaks, folding or controls affecting HTTP syntax | First-hop raw gate/parser | Bounded HTTP 400 then close if a safe response can be formed; otherwise close. No application JSON code; no resynchronization/forwarding. |
| CL+TE, conflicting/equal duplicate CL, comma-list CL, invalid/repeated TE, malformed/truncated chunks/body or forbidden trailers | First-hop raw gate/framing parser | HTTP 400 + close when safe; truncation/disconnect may yield only closure. No Django JSON promise; no backend/DB. Never de-chunk ambiguous input. |
| Syntactically valid original method other than exact `POST`, including `post`, `PoSt`, GET, HEAD | First-hop v2 policy; defensive coordinator equivalent | 405 `method_not_allowed`, `Allow: POST`. For HEAD, transport suppresses body as required by HTTP, while retaining status/headers; do not treat that as a new error code. Exact JSON-body expectations for HEAD need this explicit contract clarification. |
| Noncanonical but syntactically parseable public target, including bare `?` | First-hop v2 policy | 400 `invalid_target`; no redirect. No backend/DB. |
| Unknown/empty/malformed/duplicate HMAC version | Version dispatch, edge only with preserved legacy precedence | Existing 400 `{"error": "Unsupported HMAC version"}` guard response for existing POST paths; retain its rendering. Non-POST/unselected branch still uses existing method wrapper first. Never retry v1. |
| Invalid/missing/duplicate other auth fields, aliases, comma joins, observable value whitespace, both carriers even if second empty | First-hop v2 policy | 400 `invalid_authentication`. Syntax-level folding/controls instead belong to parser row above. |
| Missing/wrong/duplicate Content-Type, parameters, any Content-Encoding | First-hop v2 policy | 415 `unsupported_media_type`; no registry/nonce/receipt. |
| Declared or actual de-framed body >1,048,576 bytes | First-hop bounded reader | 413 `payload_too_large`, close without draining unbounded input; no backend/DB. Exactly 1 MiB is allowed. |
| Missing/untrusted/malformed/stale/contradictory private evidence, altered backend body/framing | Outer verifier / coordinator | 503 `ingest_unavailable` before registry. No client-metadata fallback; inactive branch still uses its existing guard, not this future code. |
| Registry/MAC/source failure after trusted ingress | Coordinator | Existing contract 401/403 (or 400 for generic authorization-subset payload); readiness/DB uncertainty 503. No nonce/receipt until required preceding steps pass. |
| Readiness absent/stale/uncertain or preliminary primary sample invalid | Time interface/coordinator | 503 `ingest_unavailable`; no worker-clock fallback or nonce/receipt call. |
| Connection/read deadline, resource admission exhaustion or checker failure | Edge | Close when no safe request exists; for a safely parsed selected-v2 request use existing 503 `ingest_unavailable` if a response is possible. No new public overload code or automatic resend. If forwarding occurred, outcome may be uncertain. |

**NEEDS APPROVAL:** framing's edge 400/close ownership, unsupported framing/profile rejection behavior, precise whitespace/profile restrictions, HEAD body handling, and mixed-fault order must be recorded in the authoritative contract before implementation relies on them. Existing mandatory rejections and existing public codes are preserved; this file makes no silent amendment.

### Mixed-fault order

**PROPOSED:** transport/parser safety always overrides semantic selection. Fully inspect the bounded head for framing/syntax contradictions before emitting a semantic v2 error; actual body framing errors override later semantic errors if discovered while a body is being consumed. Never read an unlimited body merely to choose a more specific error. Once an early response closes the connection, faults in unread bytes have no promised precedence.

After safely parsed head/framing metadata, preserve two lanes:

- **VERIFIED current behavior to preserve:** inactive production and absent/exact `1` retain the complete legacy decorated path. Its non-POST method rejection precedes the unsupported-version guard; on POST the guard precedes DB/auth/body/media checks. Do not add strict v2 target, header, media, evidence or body policy in front of this lane. In particular valid inactive `2` on canonical POST remains existing 400 with zero DB access, and inactive `2` on GET remains legacy 405. Actual unknown-path/middleware behavior is not replaced by invented ingress JSON. Any new parser deployment affecting legacy traffic requires explicit compatibility review; it is not authorized here.
- **PROPOSED future active-v2 lane:** only exact single original version `2` selects it. First validate private evidence at the backend; evidence failure is 503 even if normalized fields suggest a client error. For evidenced/raw input order semantic decisions as method → target → other authentication structure → media → declared size → streamed size/framing; then registry → preliminary trusted time/MAC → source authorization → nonce → receipt. Invalid/duplicate version uses the unchanged unselected guard/method lane. Wrong method plus bad target yields 405; bad target plus duplicate non-version authentication yields 400 `invalid_target`; duplicate version plus bad media on POST yields the existing guard; a declared oversize body plus malformed signature yields 400 `invalid_authentication` without draining the body. CL+TE overrides all of these with parser 400/close. A streaming overflow wins when it is the first remaining detected failure.

After admission, preserve contract/service precedence unchanged: nonce failure forbids receipt access; receipt REPLAY/CONFLICT overrides a captured preparation rejection; only typed REJECTED permits client payload 400/413; uncertainty is 503, never proof of rollback. This document does not change payload, publication or bookkeeping rules.

## 7. Acceptance fixtures for the recommended architecture

**PROPOSED fixtures, not executed results.** Use a newly authorized disposable checker → Unix socket → exact pinned Gunicorn/Django stack and independent backend/DB observers. Raw standard-library socket/TLS probes must write specified bytes, including fragmentation and concatenation; no HTTP library may sanitize the fixture. Django client/RequestFactory/context fixtures prove only consumer behavior. Run the same suite with future v2 test selection and inactive/v1 lanes; synthetic trusted contexts never enable production.

Let `P` be each of the seven exact paths from contract §2; `B` is a route-valid compact UTF-8 JSON entity signed with fresh v2 headers and current disposable credentials. All other bytes/permissions/readiness are valid unless a fixture changes them. For rejected ingress/evidence cases assert no registry query, nonce, receipt, outputs or activity writes. Registry/time cases may read the primary, but must have no nonce/receipt/output/activity writes. Edge cases also assert zero backend forwards. No fixture result is presently VERIFIED.

| ID | Concrete bytes / change | Required layer and observable result |
| --- | --- | --- |
| F01 | `POST P HTTP/1.1\r\n`, exact `Host`, one version `2`, one API carrier, valid fields/type/CL and `B`; repeat all seven paths | Edge accepts; verifier proves matching immutable bytes/evidence. Future selected v2 reaches normal 201 generic / 202 others. Inactive canonical POST remains existing 400, zero DB. |
| F02 | Independently case-change each header name, with only one occurrence; use `X-API-Key` or exact `Authorization: Bearer <token>` separately | Accept under same conditions as F01; name case does not change signed interpretation. |
| F03 | `POST P? HTTP/1.1`, then `P?x=1`, `%6e` path spelling, `%2f`, `%2F`, `%252f`, UTF-8 percent escapes | V2 edge 400 `invalid_target`; bare `?` cannot disappear. No redirect/backend. |
| F04 | Repeated slash, `/./`, `/../`, backslash, `#fragment`, absolute `https://host/P`, missing final slash, extra prefix | V2 edge 400 `invalid_target` if request line parseable; syntactically illegal target gets parser 400/close. Never normalize into F01. |
| F05 | `post`, `PoSt`, GET, HEAD with otherwise valid v2 head; separately method token containing a control/space | Valid token: edge 405 `method_not_allowed`, Allow POST (HEAD has no entity response). Illegal token/request line: parser 400/close. No case conversion into POST. |
| F06 | Duplicate each non-version security field twice with **equal** values; repeat with mixed-case names and unequal values | Edge 400 `invalid_authentication`; one retained equal value is a failure. Includes repeated Authorization and API-key occurrences. |
| F07 | Two `X-HMAC-Version: 2`, `2`/`1`, case-variant duplicate versions, empty/`02`/unknown version | Existing POST unsupported-version 400, no DB; non-POST remains legacy method-wrapper 405 while unselected/inactive. No v1 retry. |
| F08 | Canonical version `2` plus `X_Agent_Id`, `x_nonce`, `X_API_Key`, `X_HMAC_Version`; each alone and alongside canonical counterpart | V2 edge 400 `invalid_authentication` for non-version aliases; version alias/ambiguity uses unsupported-version guard. No alias becomes authoritative or silently disappears. |
| F09 | Valid `X-API-Key`, plus `Authorization:\r\n` or `Authorization: \r\n`; reverse carriers with empty `X-API-Key` | Edge 400 `invalid_authentication` by occurrence presence. Empty second carrier cannot trigger v1 fallback. |
| F10 | `X-Agent-Id: agent-1` and `X-Agent-Id:agent-1`; then two leading SPs, HTAB after colon, trailing SP/HTAB, comma-joined auth | First two use the approved delimiter rule and pass; value whitespace/comma variants get 400 `invalid_authentication`. Whitespace before colon is parser 400/close. |
| F11 | `X-Agent-Id: agent\r\n -1`, HTAB continuation, embedded NUL/DEL/CR/bare LF in security lines | Raw gate/parser 400/close, no forwarded normalized value. Fragment CRLF across writes as well as sending in one buffer. |
| F12 | `Content-Length: 2` plus `Transfer-Encoding: chunked`, even with otherwise valid terminal chunks | Raw framing gate 400/close; never strip CL to make it acceptable. Reuse with bad version/method to verify parser precedence. |
| F13 | CL `2` and `3`; also two equal CL `2`, one comma-list `2, 2`, underscore CL alias, repeated TE | Raw gate/parser 400/close before parser coalescing. An appended apparent request on the same connection never reaches backend. |
| F14 | For inventory B=`{"payload":{"x":1}}` (19 bytes), `Transfer-Encoding: chunked` with `13\r\n{"payload":{"x":1}}\r\n0\r\n\r\n`, no CL | Edge accepts; body/hash at verifier and coordinator equal the exact 19-byte B. Backend has CL 19, no TE; future 202. Repeat fragmented and with a valid bounded chunk extension. |
| F15 | Missing chunk CRLF, invalid chunk size, premature EOF, security field in trailer, any nonempty trailer under initial profile, unsupported TE, gzip Content-Encoding | Invalid framing/trailers: parser 400/close. Content-Encoding on otherwise safe request: 415 `unsupported_media_type`. No decompress/repair/forward. |
| F16 | CL and actual B exactly 1,048,576; use valid inventory JSON padded with JSON whitespace to size and sign exact bytes; repeat chunked | Edge/verifier accept size; future 202. Prove actual entity count, not wire/chunk overhead count. |
| F17 | CL 1,048,577, then legal chunked stream crossing 1,048,576 by one byte | Edge 413 `payload_too_large` with otherwise valid head; stop bounded reading and close; zero forwards. Also test huge CL digits without allocating that length. |
| F18 | Valid v2 plus forged `X-SIEM-Ingress-Evidence`/MAC, case/underscore prefix variants, `X-Forwarded-Proto: https`, `X-Original-URI: P`; send over plaintext separately | Client reserved fields stripped; genuine fresh checker envelope alone reaches verifier and valid TLS request may succeed. Plaintext cannot obtain TLS evidence: close, no backend. Forwarded claims never fix a bad target/transport. |
| F19 | Connect directly to backend from public, host and unrelated container positions; then inject missing/forged evidence through an explicitly authorized test channel | Deployment proof must show connection denied/no accessible backend TCP route. Verifier defense test returns 503 `ingest_unavailable`, no registry. A reachable socket/TCP bypass fails architecture acceptance even if MAC rejection works. |
| F20 | Swap envelopes between distinct bodies or paths; flip one body byte, length/hash, target, issuer or MAC; omit evidence | Verifier/coordinator 503 `ingest_unavailable`; never use META to repair it. No DB. Exact intact replay still cannot bypass current authorization/nonce. |
| F21 | Valid-MAC evidence with unknown schema/key, duplicate JSON key, noncanonical base64, bool length, false TLS, contradictory framing, wrong boot or issue time in future | Verifier 503 before DB. Test issuance age exactly 5s accepted at check and 5s + 1ns rejected, including delayed coordinator entry. |
| F22 | Valid ingress/current credentials; absent provider, evidence age 10s + ε, offset >30s, bounds >60s, naive/reversed bounds, clock step, changed primary/fence generation during SELECT | Trusted-time/registry layer 503, no worker fallback, nonce or receipt. Include ≤10s, ≤30s, ≤60s inclusive valid boundaries and out-of-bounds SQL sample. |
| F23 | Fix trusted registry sample T; expiry null, T+1µs, **T**, T−1µs; repeat with an existing receipt | First three pass expiry gate; T−1µs is 401 `authentication_failed` before nonce/receipt lookup. Untrusted primary time is 503 even if a key looks expired. No ±300s expiry grace. |
| F24 | Absent/exact `1`, both legacy carriers/precedence/whitespace; valid inactive `2`; GET plus malformed version; POST invalid version plus bad media/oversize declaration | Exact legacy behavior/bytes and method-wrapper precedence; inactive canonical POST `2` remains existing 400 with zero DB. Do not run new v2 media/evidence gates in this lane. Freeze observed configured-stack behavior before replacing any parser. |
| F25 | Active `2`: bad method+target, bad target+duplicate agent field, duplicate version+bad media, malformed signature+oversize declaration; CL+TE over each | Results respectively 405, 400 `invalid_target`, existing guard 400, 400 `invalid_authentication`; framing ambiguity always parser 400/close when present in parsed head. No unlimited drain to discover later faults. |
| F26 | Slow partial head/body, many small chunks/extensions, header-count/size overflow, saturated queue, unavailable checker/backend, response lost after forwarding | Enforce separately approved resource/deadline bounds; close or safe 503 without new codes. No forwarding before complete validation; after possible forwarding do not assert rollback or internally resend. Measure memory/connection/CPU bounds, not only status. |

Acceptance also requires independent observers proving no failed ingress reaches service admission, complete request/entity byte agreement across the boundary, no middleware/proxy acknowledgment transformation, and unchanged legacy handling. The seven-route PostgreSQL commit/race/receipt tests remain future audit phases; they are not replaced by this parser corpus and are not run in this documentation phase.

## 8. Operational evidence required before activation

All rows are **UNVERIFIED**; dependent activation is **BLOCKED**. A design approval or successful local parser proof alone clears none of these deployment claims.

| Area / audit blocker | Required evidence |
| --- | --- |
| B1 public ingress | Actual listener/TLS termination and all hops/protocols/versions/configuration, whether any tunnel/CDN/HTTP proxy precedes checker, no rewrites/redirects, complete raw corpus results on matching isolated topology. Actual environment must be supplied through separately authorized review. |
| B1 backend/evidence | Socket ownership, mounts/namespaces, permitted process identities, no alternative TCP/listener path, backend envelope limits, key generation/distribution/rotation/access, host boot/monotonic equivalence and queue-age checks. Probe host and adjacent container positions, not merely public ports. |
| B2 primary/readiness | Approved issuer/authenticated delivery to every worker; synchronization/offset/step monitoring; monotonic evidence aging; selected-primary identity/epoch, generation-safe read bracketing, primary durability and lossless recovery attestation. SQL liveness/flags are insufficient. |
| B4 recovery/fencing | Single writable primary fencing, coordinated registry/nonce/receipt/output restore/promote gates, permanent enrollment identity controls, 660s stable-monotonic cooldown for nonce-only loss; lost receipt history keeps affected enrollments closed. |
| B5 retention/capacity | Receipt retention for entire admissible enrollment lifetime, no TTL; safe nonce cleanup and monitored storage/WAL/capacity/backup guarantees. Never delete live security history to reopen admission. |
| B6 workload/DoS | Measured TLS/head/body/extension/queue/concurrency/backend/connection/query/commit budgets, memory limits and timeout/cancellation behavior. Approve concrete values; neither 1 MiB nor service 2s/10s budgets bounds all work. |
| B7 integration / rollout | All seven real handlers, primary alias/transactions, callback/race/failure/middleware/response-byte regressions, legacy fleet protocol/header compatibility, enrichment recovery decision and rollout/rollback retaining ledgers without v1 downgrade. Separate activation approval remains mandatory. |

No `.env` contents or deployment configuration outside checked-in files were used as evidence. No claims about actual Linode, customer, CDN, firewall, TLS, NTP or PostgreSQL settings are made.

## 9. Exact dependencies for a separately authorized next phase

These are **PROPOSED dependencies and gates**, not instructions to implement now. Keep the audit's small phase boundaries; no enabling configuration or activation flag follows from approval of this document.

| Dependency | Required before dependent implementation |
| --- | --- |
| D1–D5 independent review | Approve architecture/evidence, exact raw whitespace/profile limits, edge error ownership/order and expiry wording. Amend authoritative contract separately where §5/§6 identifies gaps. Preserve its canonical bytes, paths, limits and transaction rules. |
| Checker feasibility scope | Separately authorize a disposable raw-boundary proof with Python TLS/socket I/O + `h11==0.16.0` as the reviewed candidate. Pin/hash the selected supported parser artifact after security review; add it only to checker requirements/lock/docs if accepted. A different version/parser requires source/corpus re-review; no generic proxy adoption by familiarity. No new Django/receipt dependency is needed merely to design the interface. |
| Checker acceptance | Implement the bounded pre-normalization raw gate and **one** body parser in that proof; prove all F01–F26 relevant parser/evidence cases, fragmentation and no normalization fallback. If header/raw/parser agreement cannot be demonstrated, stop A-dependent work and revisit B/C. |
| Evidence consumer seam | Future `apps/ingest/http_v2.py` and focused tests; an outer WSGI verifier placement, eventual `config/wsgi.py` integration and backend-only socket/header-limit configuration each need scoped authorization. Use stdlib JSON/base64/SHA-256/HMAC, strict schema, frozen context and same cached body. New evidence crypto must have positive/negative tests before integration. Do not modify current auth decorators, public routes or models. |
| Clock/provider contract | Define a production evidence issuer and primary/fence/clock-generation-safe sampling operation compatible with existing NonceReadiness; review any required additive interface extension. Default closed until that exists. Synthetic test providers stay in tests; no runtime imports of `IsolatedReadiness`, environment flag or wall-clock readiness substitute. |
| Registry/time coordinator | Once expiry clarification is approved, implement alias-explicit registry read with trusted internal comparison, then the separate preliminary sample/HMAC/source step. Add expiry equality/precision/readiness/failover tests. Reuse unchanged `verify_v2`, `reserve_nonce` and `deliver`; no enclosing transaction or extra durable security transaction. |
| Legacy/default-closed integration | Future small wrappers/tests in `apps/ingest/views.py`, `apps/ingest/tests.py` and new HTTP test modules; resolved non-atomic/CSRF metadata and unselected method/guard behavior must be proved. All production paths retain current v2 rejection until separately authorized activation. Existing audit phases for publication/bookkeeping remain required. |
| Disposable real-stack proof | Future `scripts/check_hmac_v2_ingress.py` and its focused checks, isolated approved checker/backend/PostgreSQL stack, then later operations evidence documentation. No reuse of unrelated containers or production endpoints. Exact service/config file names for deploying a checker await scoped implementation review; no guessed existing proxy file is assumed. |

**BLOCKED implementation boundaries:** no next-phase HTTP wiring depends on an unapproved reinterpretation of expiration/errors; no production sampling depends on a missing generation/readiness guarantee; no ingress activation depends solely on synthetic envelopes. An implementation plan may first authorize a closed feasibility seam, but cannot represent outstanding evidence as supplied.

## 10. Decisions requiring explicit user/security approval

1. **NEEDS APPROVAL:** A as the trust boundary, the raw-policy gate plus single framing parser, initial HTTP/1.1/trailer/whitespace/head limits, dependency/security maintenance owner and an isolated candidate proof. The choice is recommended, not approved here.
2. **NEEDS APPROVAL:** exact envelope schema/MAC/keys, same-host restricted socket, reserved-header treatment, 5s transport age, backend envelope-field limits and trusted verifier placement. Prove provenance and no bypass independently before activation.
3. **NEEDS APPROVAL:** authoritative v2 expiry clarification: strict `<`, equality valid, trusted internal registry sample while leaving step-3 preliminary sampling and v1 unchanged. No modification to the authoritative contract in this phase.
4. **NEEDS APPROVAL:** authoritative edge framing/transport ownership, no-JSON cases, HEAD response handling, profile restrictions and mixed-fault ordering. No new public error codes are proposed.
5. **NEEDS APPROVAL:** preliminary primary sampling/provider contract and generation-safe validation, evidence issuance/delivery/fencing, budgets and deployment-specific operational evidence. No production provider implementation is authorized here.

**Disposition: stop for independent review.** Approval of a design choice is not implementation or deployment authorization. UNVERIFIED deployment requirements remain BLOCKED even after a reviewer accepts the proposal. If evidence disproves feasibility, return to the documented alternatives instead of reconstructing or relaxing mandatory evidence.

## 11. What changed and how to review

**What changed:** this single decision record; authoritative specification and all runtime/deployment files remain untouched.

**How to review:** compare the proposal and F01–F26 against HTTP contract §§1–2, 5, 8–9 and audit Phase 0/B1–B3. Check exact original-input provenance, entity/metadata binding, legacy/inactive precedence, separate registry/preliminary/service clock purposes, and each approval/evidence gate. Validate local Markdown links, whitespace, fenced blocks and the documentation-only Git diff, including the new untracked file. No runtime, PostgreSQL or production tests are required or claimed for this phase.
