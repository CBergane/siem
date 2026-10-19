# Phase 1B.3f.4e.5 — Isolated local HTTP observation harness

**Disposition: stop for independent review. LOCAL-ONLY testing infrastructure.**
Baseline: `CBergane/siem`, `refactor/siem-modernization`, `127acbf`; initially clean.
The selected direction remains A+B (retain Tunnel, evaluate supplemental WAF).
The transport amendment remains **PROPOSED / NEEDS APPROVAL**. This work approves
no exception, ingress architecture, HTTP orchestration or HMAC v2 activation.

## Audit and implementation boundary

Read before implementation:

- [Authoritative HTTP adapter contract](../specs/2026-10-18-hmac-v2-http-adapter-contract.md): exact original method/target, occurrence-preserving authentication fields, unchanged de-framed entity and inclusive 1 MiB limit remain authoritative.
- [Ingress/orchestration audit](2026-10-19-hmac-v2-http-ingress-orchestration-audit.md): normalized Django/WSGI properties cannot supply lost wire evidence; B1–B7 and the seven-route coordinator remain separate work.
- [Trust-boundary decisions](2026-10-19-hmac-v2-ingress-trust-boundary-decisions.md): D1–D5, raw-envelope design, parser/profile restrictions, expiry and primary-time proposals remain unapproved. This receiver implements none of their trust claims.
- [Tunnel compatibility review](2026-10-19-hmac-v2-cloudflare-tunnel-compatibility-review.md): a post-Tunnel observation describes connector output, never original visitor bytes; retain independent observations at each hop.
- [Transport amendment proposal](2026-10-19-hmac-v2-cloudflare-transport-contract-amendment-proposal.md): V/E/C/O/D representations, A0–A8 and CF01–CF07 guide the future measurement matrix below. No proposed exception becomes approved through a local test.

Existing [HMAC fixture](../../../apps/ingest/test_hmac_v2.py) and dedicated log
fixtures informed synthetic values and payload shapes. The harness imports only
the standard library. One test loads the existing pure `hmac_v2.py` directly to
cross-check canonical signatures at its fixed test time; it loads no settings,
Django bootstrap, database, application handler or `.env`.

**What changed:** exactly three new files:

- [scripts/local_http_observation.py](../../../scripts/local_http_observation.py): deterministic byte generators, bounded single-connection loopback observation, metadata CLI and disposable export.
- [scripts/test_local_http_observation.py](../../../scripts/test_local_http_observation.py): focused stdlib unittest regressions.
- This verification report. No existing caller, fixture, export, dependency, config, application or authoritative-specification file needs modification.

## Reproduction and artifact identity

From the repository root, without loading `.env`:

```bash
rtk python3 -B -m unittest discover -s scripts -p test_local_http_observation.py -v
rtk python3 -B scripts/local_http_observation.py
rtk python3 -B scripts/local_http_observation.py --probe CF06.fragmented
rtk python3 -B scripts/local_http_observation.py --probe all
rtk python3 -B scripts/local_http_observation.py --export-dir /tmp/siem-http-observation-review
```

The default command lists fixture manifests without opening a socket. `--probe`
starts and closes its own `127.0.0.1` receiver, default port 0; `--port` accepts
only 0 or 1024–65535. There is no host, URL, DNS, external destination or input-file
option. `Host: fixture.invalid` and the absolute-form control are literal bytes;
they are never resolved. No external endpoint was contacted.

Exports require a **new** directory resolving under `/tmp`, created mode 0700;
existing directories are never overwritten. They contain synthetic `.http`
bytes and `manifest.json`, including wire/entity lengths, SHA-256 and write sizes.
Treat these as disposable artifacts and remove the directory after review.
Automated export tests use `TemporaryDirectory` and remove their artifacts.
No raw wire/payload dump is tracked. The CLI prints metadata, never raw heads,
payloads or credential values; observations retain raw bytes only in memory.

There are **110 fixtures**, totaling **5,312,340 wire bytes**. Corpus identity is
SHA-256 of ASCII `json.dumps([manifest(f) for f in fixtures()], sort_keys=True,
separators=(",", ":"))`:

```text
373fc3a17ef9dc717745a7edc8c4f97f8a1361dc42a5c76266d79170bc508c3a
```

The regression pins this digest as well as independently checking critical byte
spellings. Exported JSON has pretty-print whitespace; its file hash therefore
differs from the canonical corpus-identity serialization above.

Every fixture uses CRLF framing, HTTP/1.1 and synthetic public test material:
agent `local-fixture`, token `frc_test_only_api_key`, secret
`test-only-agent-secret`, timestamp `1792238400`, nonce hex `00` through `1f`,
delivery `123e4567-e89b-42d3-a456-426614174000`. These are deterministic examples,
not provisioned credentials or current-time authentication. Base entity B is the
19 bytes `{"payload":{"x":1}}`; base target P is `/api/v1/ingest/inventory/`.
Negative method/target/header fixtures preserve the canonical base signature;
they do not sign a repaired spelling. The one-byte mutation deliberately keeps
the original signature. Other positive entity variants are signed separately.

### Exact generated inventory

Names below are complete suffixes of their CF group prefix. The generator and
exported manifest specify every byte and write boundary, including malformed
requests; no HTTP client library constructs these negatives.

| Group | Count | IDs / exact distinguishing construction | Local complete / invalid / incomplete |
| --- | ---: | --- | --- |
| CF01 | 14 | `{haproxy,nginx,crowdsec,fail2ban,log,inventory-services,inventory}.{api-key,bearer}`. Literal `/api/v1/ingest/` routes, including `inventory/services/`; route-shaped compact JSON, correct synthetic MAC. | 14 / 0 / 0 |
| CF02 | 13 | `bare-query` P`?`; `query` P`?x=1`; `percent` `/%61pi/v1/ingest/inventory/`; `percent-slash` `/api%2fv1/ingest/inventory/`; `percent-double` `/api%252fv1/ingest/inventory/`; `slashes` `/api//v1/ingest/inventory/`; `dot` `/api/v1/./ingest/inventory/`; `parent` `/api/v1/ingest/../ingest/inventory/`; `backslash` `/api\v1/ingest/inventory/` (one backslash byte); `no-slash`; `absolute` `http://fixture.invalid` + P; `fragment` P`#synthetic`; `prefix` `/extra` + P. | 13 / 0 / 0 |
| CF03 | 6 | `POST`, `post`, `PoSt`, `GET`, `HEAD`, `malformed` (method bytes `PO\x01ST`). | 5 / 1 / 0 |
| CF04 | 25 | `{X-HMAC-Version,X-Agent-Id,X-Timestamp,X-Nonce,X-Delivery-Id,X-API-Key,X-Signature,Authorization}.{equal,unequal,mixed-case}`: second line identical, value + `x`, or lowercased name respectively. Authorization cases use Bearer alone before duplication. `literal-comma`: one `X-Agent-Id: local-fixture,local-fixture` line. Repeated version included. | 25 / 0 / 0 |
| CF05 | 28 | Seven hyphenated auth names above, excluding Authorization: `{name}.{alias-alone,alias-with-canonical}` replaces every `-` with `_`. `empty-authorization`, `empty-api-key` retain a second carrier with zero bytes after `:`. `no-space`, `two-spaces`, `tab`, `trailing-space`, `fold`, `fold-tab`, `nul`, `del`, `control`, `bare-lf`, `oversized-value` (1025 `a` bytes), `oversized-head` (16384-byte padding value plus normal head). | 21 / 7 / 0 |
| CF06 | 14 | `fixed` CL 19; `cl-conflict` 19/20; `cl-equal` 19/19; `cl-comma` `19, 19`; `cl-te`; `te-repeat`; `te-unsupported` gzip; `chunked` (`13\r\n` + B + `\r\n0\r\n\r\n`); `bad-chunk` zz size; `bad-chunk-crlf` xx terminator; `truncated-chunk`, `truncated-fixed` (only first five entity bytes); `trailers` (`X-Observation: synthetic`); `fragmented` same bytes as `chunked`, eight writes. | 4 / 8 / 2 |
| CF07 | 10 | `under-fixed`, `exact-fixed`, `over-fixed`: B + ASCII spaces to 1048575/1048576/1048577 bytes. `exact-chunked`, `over-chunked` same padded entities. `utf8`, `escaped`, `whitespace` represent JSON text café with UTF-8, literal `\u00e9`, or CRLF/spaces/final LF. `utf8-chunked` same bytes as `utf8`. `one-byte-mutation` changes `caf` to `cat` in the UTF-8 entity and retains the original MAC. | 8 / 2 / 0 |

`Fixture.entity` / manifest `entity_*` describe the intended entity, including
for intentionally truncated/invalid wires; only an observation's `body_bytes`
and `body_sha256` measure what the receiver extracted. Do not report expected
entity lengths as measured complete lengths for rejected fixtures.

Selected byte identities:

| Fixture | Wire bytes / SHA-256 | Entity bytes / SHA-256 |
| --- | --- | --- |
| CF06.fixed | 449 / `6284470afb51ea14dc810710f87c1d37b9805e7094049570804d3044e1160e7e` | 19 / `614a87d533c4fdd760acdd1d93d7c3b8a73022c480abfe8c2109d8d7821f3662` |
| CF06.fragmented | 468 / `904caf546140cad7094047e94e4d3be949650d8e2a9000ccf3cd27ee8a1f8153` | Same 19-byte B |
| CF07.exact-fixed | 1049011 / `1de57011ddf880ab567b34ec9a1aee763859ffd541b58da8ff647996804aaea7` | 1048576 / `4b643dd62f4a0f3b4a43026f33ecee7a11b83e43994b762509f012ef7fe50623` |
| CF07.over-fixed | 1049012 / `d9092effbdf29caf8680be9f63bd937c294c4a67c592c48a8dba0f73190dc561` | 1048577 / `e476b49be64965eaa444f187e03cf4449ba57c427fc684970c1db0339195262b` |
| CF07.utf8 | 458 / `53e2b4d96844cc7a1c74f6a39e15f586f5365c421177e1424da7031185f62e3c` | 28 / `6b5caaf63a3ed31d2c4d581093701c2e0fb65a322ac7c216d044922901faa88a` |
| CF07.one-byte-mutation | 458 / `f2a4bc7894bca8abc95dfb2eab89fa40b9a9d5ae42216d4f23071e4e4991f38e` | 28 / `5be0d24129f21e1b722165744ff86f9c50495b595662a34e56aab7e1053b49e5` |

Fragmented write lengths are `[1,2,14,1,443,4,2,1]`. They split request/chunk
bytes across calls; TCP may coalesce or split them again. Complete observations
verify the entire received wire hash against the fixture, independently of recv
boundaries. Early rejection can interrupt sending: the fixture manifest is the
intended wire, while observed wire length/hash cover only bytes actually read,
possibly including bounded read-ahead. No assertion says an unread suffix was
transmitted or harmless.

## Receiver behavior and limits

`listen()` binds only IPv4 `127.0.0.1`, backlog 1. `observe_once()` accepts one
connection, closes that accepted socket, returns memory measurements and never
forwards or executes content. The caller owns/closes the listener; `probe()`
does so in a context manager and joins its single worker thread. This is a
disposable observation sink, **not a production HTTP server or ingress checker**.

- Request head: at most **16384 bytes**, including request line and final CRLF.
  Exact raw head is saved before syntax/framing interpretation; partial heads
  survive EOF, timeout or overflow. Raw bytes retain request-line spelling,
  repeated lines, underscores, whitespace, folding and controls even on failure.
- Entity: **1048576 bytes** inclusive; at most one extra extracted detection byte.
  Oversized CL rejects before entity extraction; chunked overflow records
  **1048577** bytes then rejects. Head read-ahead may already include body bytes.
- Wire budget: `head_limit + 2 * entity_limit + 16384`, default **2129920 bytes**.
  Maximum 4096 nonzero chunks; chunk-size lines at most 128 bytes including CRLF,
  1–16 hex digits; cumulative trailer bytes at most the configured head limit.
- Idle accept/read timeout **0.25 s**, total accept-plus-read deadline **2 s**;
  sender connection/write timeout **2 s**, worker result bound **3 s**.
  Programmatic test limits can be smaller; hard maxima are 16384 head bytes,
  1 MiB entity, 5 s idle timeout and 10 s total deadline. No concurrent server loop.
- Framing labels: `content-length`, `chunked`, `none`, `ambiguous`, `unsupported`
  or `unknown` before safe identification. Result is `complete`, `invalid` or
  `incomplete`, with bounded reason codes. SHA-256 on an incomplete body is only
  the measured prefix hash. Raw bytes and metadata are untrusted observations.

The parser recognizes only this HTTP/1.1 subset: strict request-line separators,
token method/name syntax, printable ASCII target, CRLF headers, decimal CL or a
single chunked TE. It rejects CL duplicates even equal, CL+TE, unsupported or
repeated TE, folds/controls, malformed/truncated chunks and resource overruns.
Framing-only lookup trims SP/HTAB; original header bytes remain untouched.
It does **not** validate auth grammars, canonical targets, Host semantics, media,
version selection, signatures, freshness, registry, provenance or application JSON.
Thus `post`, `P?`, equal auth duplicates and aliases can be **complete** here.
That means syntactically observed, never authorized or contract compliant.

Limitations: no TLS, HTTP/2/3, chunk extensions, upgrades, keepalive, pipelining,
backend request counting, HTTP response generation or parser-differential proof.
Nonempty syntactically valid trailers are recorded separately, never promoted to
auth fields; this does not approve trailers for ingress. Buffered extra bytes
reject, but bytes arriving after framed completion are not investigated. No
smuggling-safety claim follows. A syntactically invalid head may leave method/
target properties unset; `raw_head` still retains its spelling. Defaults are
local test budgets, not approved deployment resource settings.

## Future Cloudflare measurements — ALL UNVERIFIED

Only a separately authorized, disposable Cloudflare environment may use this
corpus externally. No account, hostname, DNS record, Tunnel, Worker, WAF rule or
existing service was accessed or configured here. Do not assume a Worker or WAF
rule exists. An unavailable observation is **UNVERIFIED**, never inferred from
status, a Ray ID, a successful MAC, a normalized URL or nominal configuration.

After separate approval, an independently reviewed raw TLS sender could import
`fixtures()` and write the byte fragments without an HTTP library repairing them.
Negotiate/record HTTP/1.1 and retain fixture hash, successful writes, send failures
and response bytes; raw fixtures do not test public HTTP/2/3. Any replacement of
literal Host/absolute authority or synthetic timestamp is a new named, hashed
fixture variant, never a silent edit. The current CLI intentionally has no
external transport. This sink's lack of responses and limited parser mean it
must not simply be installed behind a Tunnel as a production-like origin.
Any future recording-origin adaptation/capture must be separately reviewed and
authorized, with no HMAC coordinator or activation implied.

V denotes independently recorded client wire; E available Cloudflare observation;
C the request emitted by cloudflared; O the first approved origin observation;
D the later normalized application view, if separately authorized. Record actual
hops, protocols, versions/settings/revisions, timestamps, forward counts and
capture completeness, with only synthetic data in disposable artifacts. This
phase records local O-like traffic only; it establishes none of E/C/O deployment
provenance, public HTTPS, WAF execution, bypass closure or drift response.

The table separates **original-contract expectations** from **PROPOSED-profile
expectations / NEEDS APPROVAL**. Positive outcomes are conditional transport
eligibility, never present ingestion success: the inactive v2 application guard
remains unchanged, and no Django requests were sent in this phase.

| Group | 1. Client bytes / representation | 2. Cloudflare observation needed | 3. cloudflared/origin observation needed | 4. Rejection/normalization sought | 5. Original-contract expected result | 6. Proposed-profile expected result — unapproved | 7. Security consequence of difference |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CF01 | All 14 exact canonical POST wires, two carriers separately, seven route-shaped entities; fixed test signature/time. | E method, complete URI/query, observable fields, protocol/HTTPS, decision and forwarding evidence where available. | C/O full request line/occurrences, framing, entity length/hash; if later approved, D body equality and inactive guard response. | Changed signing inputs, lost carrier, dropped/short body, rewrite/redirect or unexpected extra forward. | Canonical transport eligible only with public evidence and all other controls; current canonical inactive POST retains unsupported-version 400 before DB. | Same canonical inputs/body at O plus independently approved provenance; no activation or default-open substitution. | An unexplained byte/route difference blocks compatibility; a local fixture cannot establish public HTTPS or end-to-end admission. |
| CF02 | Thirteen exact alternate targets, including bare `?`, escape/slash/dot/backslash forms and absolute form. Signature remains for P. | Available complete raw-URI/path/query representations plus routed values, decision and evidence completeness. | C/O literal complete target before decoding/routing; compare with V and separately with D only if authorized. | Delimiter erasure, decoding, slash/dot merging, authority removal, rewrite, redirect or parser rejection; identify owner. | Every forbidden V target rejects before normalization can turn it canonical. An admitted alternate is an original-contract failure. | Reject every nonliteral O target. Earlier erased V distinctions could yield eligible canonical O under A1 only if independently approved; optional W2 gets credit only for demonstrated E rejection. | Valid MAC on canonical O cannot reveal forbidden V spelling; approving that loss reduces original-path protection. |
| CF03 | Exact `POST`, `post`, `PoSt`, `GET`, `HEAD`, illegal `PO` + 0x01 + `ST`. | Available method representation and parser/security decision; do not mistake an uppercase parsed field for original casing. | Exact C/O token/raw request line and whether any request reached origin. | Case normalization, non-POST forwarding, malformed-token rejection; separate HEAD response semantics. | Only original uppercase POST eligible; other safe tokens reject, illegal syntax rejects/closes. | Only exact O POST eligible; upstream casing loss under A1 remains a proposed exception. GET/HEAD never authorize ingestion; illegal syntax must not become admission. | Upstream case conversion can erase a mandatory original-token rejection; no local result proves Cloudflare's behavior. |
| CF04 | Equal/unequal/mixed-case duplicates for all eight names, repeated version and one literal comma control. | Complete available E field arrays/names, duplicate counts and truncation; action and rule evidence only if a separately approved rule exists. | C/O ordered raw occurrences and values before combining; optional later D comparison. | Collapse, selection, comma joining, removal, case merge, edge rejection. A comma value is not occurrence-count proof. | All original duplicates reject even equal; observable repeated version stays in the unsupported-version lane. | Reject O repeats/comma forms; optional W3/W5 can reject complete observed E duplicates. A prior removed duplicate could pass only under separately approved A2 loss. | Lost equal duplicates defeat proof of singleton original auth fields; no splitting combined values into invented pairs. |
| CF05 | Alias-alone/alongside wires, both empty-second-carrier directions, raw spacing/folds/control bytes, 1025-byte auth value and overflowing head. | Observable names/value/presence, inspection completeness/truncation and early parser/security decisions; no presumed W4/W5. | Exact C/O raw lines, absent versus empty occurrence, spelling/value lengths; bounded parsing result. | Alias discard/mapping, empty removal, trimming/unfolding, controls rejection, size rejection or incomplete inspection. | Forbidden original aliases/values and second carriers reject; empty presence counts. Ordinary delimiter handling requires its agreed interpretation. | Strict observable O rules; A2's precise delimiter and earlier-loss exceptions remain unapproved. Any credited E check needs complete inspection and separately approved scope. | Erased aliases, empties or whitespace hide forbidden inputs. Truncated evidence cannot be reported as a pass; a local complete result makes no auth decision. |
| CF06 | Exact CL, duplicate CL, CL+TE, repeated/unsupported TE, fixed/chunked B, malformed/truncated chunks, trailers and eight fragmented writes. | Parser rejection/closure/forwarding evidence and any available framing view; do not infer original CL from a later field. | Actual C/O framing, complete de-framed entity/hash, trailers, origin request count and every unexpected extra request. | Ambiguity rejection, re-framing, truncation, trailer handling, body differential or extra request. | Invalid/ambiguous original framing rejects; legitimate chunked/fixed entities agree. Original trailer/profile decisions remain separate, unapproved matters. | Strict safe O framing and identical signed entity remain required; A3's original framing-history loss is unapproved. Any smuggling, extra request or unexplained entity interpretation blocks the profile. | Re-emitted CL/chunks do not prove V framing; accepting a parser differential is not a permitted normalization exception. This minimal sink cannot prove differential safety. |
| CF07 | Exact 1 MiB−1/exact/+1 padded entities, UTF-8/escaped/whitespace variants, unchanged-MAC one-byte mutation, fixed/chunked identical entities. | Forward/reject decision, observable content/framing/limits and any independently available complete entity observation; inspection truncation distinguished. | Complete C/O bounded entity bytes, length/hash and content fields; if later authorized, equality with D/MAC/fingerprint inputs. | Size-based rejection, decompression/transcoding/JSON/newline transformation, incomplete dechunking or lost byte. | Exact 1 MiB is within cap, +1 rejects; signed-byte mutation fails the same MAC; JSON equivalence never rescues different bytes. | Same actual size, signed-byte integrity and O media rules. A3's unavailable V framing/content history remains unapproved; no body transformation is authorized. | Equal hashes on canonical transport support only observed byte agreement; changed bytes or acceptance of an unchanged MAC on changed body blocks compatibility. No live MAC verification is exercised here. |

CF08–CF10 provenance, coverage/bypass/drift and error/response measurements are
also required to interpret any future CF01–CF07 result. CF11 ledger/authorization
and CF12 actual legacy/inactive integration remain later phases. These gates
remain **UNVERIFIED / BLOCKED for activation**, regardless of local test success.

## Executed verification and skipped checks

**Local regression:** 26 tests, zero skips; all 110 fixtures independently sent
to and classified by the loopback sink: **90 complete, 18 invalid, 2 incomplete**.
The full-corpus test guards every bind/connect against non-loopback addresses,
forbids DNS, checks complete wire/entity hashes, joins workers and checks all 110
listener descriptors are closed. CLI subprocess/export lifecycle is also tested.
The initial sandbox denied socket creation; the local socket regressions ran
outside that sandbox with explicit tool approval. No external traffic was needed.

Measured local outcomes: raw method/target/header bytes survive unchanged;
equal duplicate lines and underscore aliases remain distinct. Fixed/chunked B,
UTF-8 and exact 1 MiB entities match byte-for-byte and by hash. CL overflow is
invalid with zero extracted body bytes; chunked overflow records exactly
1048577 before invalidity. Both truncated fixtures record five bytes and their
prefix hash before `incomplete/eof`. Header overflow with a test limit of 64
records exactly 64 bytes. Reduced-budget wire overhead hits its exact configured
wire cap; the 4097th nonzero chunk is rejected. Read/accept 50 ms timeout tests
finish within a 1 s assertion bound; a 160 ms total deadline terminates a slow
trickle that keeps satisfying the 100 ms idle timeout. These are local budgets,
not Cloudflare measurements or production performance guarantees.

Syntax, final newlines, trailing whitespace (including untracked files), local
Markdown targets/fences, exact Git scope, unchanged tracked files and corpus
identity are checked. No requirements/lockfile/config changes, tracked secrets
or payload dumps are present. Post-test `/proc/net/tcp` and `tcp6` checks show
zero listeners in this namespace; the process check finds no harness/test child
process. No containers or volumes were touched. HEAD stays `127acbf`; no commit,
push, merge, deploy or activation occurred.

**Skipped:** full Django/PostgreSQL suite, migrations, application/system checks,
real seven-route admission and nonce/receipt/persistence tests: no application or
runtime code changed, and bootstrap could access forbidden local configuration.
Cloudflare/account/Tunnel/DNS/WAF/Worker/production/Linode/customer tests and
external HTTP/TLS traffic: unauthorized in this phase, **UNVERIFIED**. Public
HTTP/2/3, complete HTTP conformance, request-smuggling and deployment workload
proofs: outside this deliberately minimal HTTP/1.1 fixture sink. No production
or security-readiness conclusion follows; stop for independent review.
