# Phase 1B.3f.4b.2: pure CrowdSec and Fail2ban v2 preparation

Baseline: `329a057` on `refactor/siem-modernization`. The user authorized
implementation of the approved [adapter contract](../specs/2026-10-18-hmac-v2-http-adapter-contract.md),
disposable PostgreSQL 16 verification, and a stop for code review without commits.
Work stays in the requested checkout and branch.

## Scope and audit

- Extend `apps/ingest/logs_v2.py` with `prepare_crowdsec_v2` and
  `prepare_fail2ban_v2`, retaining the existing keyword arguments and
  `PreparedLogs` result. Reuse the ordered validation/acknowledgment pipeline.
- Give `inventory_v2._load_json` an opt-in top-level array mode for CrowdSec;
  its default object requirement and all strict decoding checks stay intact.
- Add `apps/ingest/test_security_logs_v2.py` and this verification record.
  Existing callers, fixtures, exports, configuration and dependencies need no
  changes. All four dedicated preparation routes get regression coverage.
- Leave views, URLs, authentication, parsers, signals, models, migrations,
  nonce/receipt services and settings unchanged. No persistence callback.

CrowdSec v1 maps case-insensitive ban/captcha/throttle to ban/challenge/rate_limit,
unknown types to deny, and scenario substrings exploit/cve, attack/scan, other
to critical, high, medium respectively. Reason defaults to `Unknown scenario`;
metadata preserves decision_id, duration, scope, scenario and origin. The view
overrides parser source_host with shared server_name. Its array path is currently
broken by an earlier `.get`; v2 follows the approved array contract. Supplied
CrowdSec timestamp fields are unrecognized metadata in v1 and the contract does
not define a CrowdSec timestamp format: event time uses the trusted sample.

Fail2ban v1 recognizes full date/time plus logger prefix/jail/action/IP and short
`[jail] Ban|Unban IP`, case insensitive. Ban is ban/high; Unban is allow/low.
Preserve the six existing jail descriptions, fallback `Fail2ban: <jail>`, trimmed
raw text and metadata jail/fail2ban_action/duration_seconds. V1 discards fractions
and offsets, permits partial IPs/trailing garbage, and falls back to worker time
on invalid dates. V2 validates the complete line, honors offsets, rejects bad
explicit dates, and defaults only short logs. These differences are required by
the approved contract; shared v1 code remains unchanged.

Model limits: host 255, source_type 50, IP 39, action/severity 20, reason 255;
raw_log and JSON metadata have no character limit. Required fields are ownership,
source, timestamp, source IP, action/severity and raw text. Finalize IDs and
created_at/updated_at in memory. Never call full_clean or relation validation.

## Execution and review focus

1. Write failing tests for shapes, real mappings, strict JSON, original indices,
   precedence, IP/time/numeric/model limits, exact bytes, receipt compatibility,
   trusted ownership/defaults and side-effect traps. Include adversarial lines
   with repeated brackets/whitespace and long malformed duration/IP tokens.
2. Implement isolated v2 parsing with bounded token splitting and anchored
   patterns. Fail2ban fractions accept 1–6 decimal digits (comma or dot), offsets
   accept Z or signed HHMM/HH:MM; storage retains whole seconds. Offset-free
   full times use TIME_ZONE and reject DST folds/gaps. Duration syntax is an
   optional `(duration: <integer>s)` suffix: validate nonnegative signed-64-bit
   seconds, never drop malformed explicit durations. CrowdSec duration remains
   an opaque string as specified. Keep timestamp-before-length-before-value
   rejection precedence, including malformed numeric duration values.
3. Run targeted preparations, inventory and v1 regressions plus the full Django
   suite against newly created PostgreSQL 16 containers, no ports or persistent
   mounts. Disable checkout .env loading and external integrations in a
   test-only bootstrap. Run checks, migration drift, syntax and whitespace checks.
4. Review changes, record exact files/counts/decisions/risks here, retain the
   isolated phase-owned containers for review as requested on continuation,
   and stop for user review. No commit/push/deploy.

## Verification record

The 2026-10-19 continuation inspected and reused both existing phase-owned
containers and the baseline archive. Only the draft tests and this document
existed at continuation; implementation had not begun. No resource was recreated
or deleted during resumption.

What changed (exactly four files):

- `apps/ingest/logs_v2.py`: the two entry points, isolated CrowdSec/Fail2ban
  parsing, and narrow extensions to the existing shared validation pipeline.
- `apps/ingest/inventory_v2.py`: optional array root decoding; object-only
  behavior remains the default for existing consumers.
- `apps/ingest/test_security_logs_v2.py`: dedicated pure preparation regressions,
  including comparisons against real legacy parser field mappings.
- This implementation/audit/verification record.

Before implementation, the two core regressions failed with the expected missing
preparation entry points. The first combined run exposed bracketed invalid IPs
being classified as parse_error because the parser split on the last `]` in the
line. Matching the final event using a bracket-excluding jail pattern lets the
whole IP reach field validation. The regression then passed. Bracket-excluding
matching also bounds malformed repeated brackets without a scanning `.*?` loop.

### Disposable environment and commands

Only `siem-phase1b3f4b2-security-pg` and `siem-phase1b3f4b2-security-app` were
created/used for this phase, from cached `docker.io/library/postgres:16-alpine`
and `localhost/siem_web:latest`. PostgreSQL reports **16.15**, primary mode,
fsync/full_page_writes/synchronous_commit all **on**. Database data uses a 512 MiB
tmpfs; both containers use disabled cgroups. The database has `--network none`;
the app shares only that network namespace. Inspection confirmed no persistent
mounts or published ports. No production, Linode or unrelated containers were
accessed.

The existing `/tmp/siem-phase1b3f4b2-source.tar`, created using
`git archive HEAD apps config templates static manage.py requirements.txt`, was
extracted into a fresh `/tmp/siem-v2-securitysrc` in the app container. Only the
three changed Python files were copied over it. The phase-owned public bootstrap
`/tmp/siem-phase1b3f4b2-run-django.py` (container `/tmp/run_django.py`) disables
.env loading, supplies disposable credentials, a 3s connection timeout, and
in-memory Celery/email backends. Settings files stay unchanged. Django creates
and migrates only its disposable test database.

The Django command prefix is:

```bash
rtk podman exec siem-phase1b3f4b2-security-app python -B /tmp/run_django.py
```

| Arguments/check | Result |
| --- | --- |
| Baseline `test apps.ingest.test_logs_v2 apps.ingest.test_inventory_v2 apps.ingest.tests --noinput` | 81 passed in 1.513s |
| Two new core tests before implementation | Expected missing-entry-point failures |
| Combined security, Nginx/HAProxy, inventory and v1 tests after bracket fix | 109 passed in 1.483s |
| Strengthened `test apps.ingest.test_security_logs_v2 --noinput` | 30 passed in 0.123s |
| Initial complete `test --noinput` | 367 passed in 55.669s |
| Final targeted security, Nginx/HAProxy, inventory and v1 tests | 112 passed in 1.564s (31 new tests) |
| Final complete `test --noinput` after review fix | 368 passed in 55.562s |
| `check` | No issues |
| `makemigrations --check --dry-run --noinput` | No changes detected |
| AST parsing of repository Python files | 139 passed |
| Container Python 3.12 AST parsing of changed files | Passed |
| Tracked and explicit new-file whitespace checks | Clean |
| SHA-256 comparison of all three Python files | Checkout and tested files match |

The source-copy staticfiles directory warning is test-environment-only. The
existing GeoIP fallback regression intentionally logs `no celery`; tests pass.
No live parser smoke script was run because it contacts an HTTP service.

### Review decisions and remaining risks

An independent read-only reviewer found one P2 issue: the initial Fail2ban
prefix parser discarded extra explicit timestamp tokens before the logger.
For example, `2026-10-18 12:34:56 +0200 -0500 fail2ban.actions: [sshd] Ban
192.0.2.1` was accepted with only the first offset. A dedicated regression
failed for all five malformed prefixes (duplicate offsets, UTC text, separated
fractions and Z plus another offset). The fix captures all timestamp tokens
before the `fail2ban.<logger>` token and permits only the documented single
optional offset separation. All five cases now return invalid_timestamp; the
targeted suite passes. A bare date/time prefix is also supported. Other logger
text is not silently dropped as part of timestamp parsing. The complete numeric
PID/logger prefix is checked separately so a second event cannot hide in it.

The reviewer found no other actionable issues. Additional read-only Python 3.12
probes tested standalone/array/enveloped CrowdSec decision metadata around the
decoder's actual nesting boundary (about 9,994–9,996 levels). Accepted inputs
serialized without leaking exceptions; excess depth produced typed validation
errors. Adversarial malformed bracket, whitespace, IP and duration regressions
all pass a generous 2s budget per preparation; this is a resource-exhaustion
regression check, not a deployment throughput guarantee. The revised timestamp
fix is covered by RED-to-GREEN tests and was not independently re-reviewed.

No unresolved conflict with the approved contract was found. The v1 array bug,
permissive text parsing and worker-clock fallbacks were explicitly identified
above and remain unchanged in v1. CrowdSec has no mapped timestamp field or
specified explicit timestamp grammar, so unrecognized timestamp keys remain
unknown fields and the trusted UTC sample supplies event time. Supporting an
explicit CrowdSec timestamp requires a separately specified grammar. Fail2ban
duration uses nonnegative signed-64-bit seconds as the chosen bounded numeric
policy; the contract asks for numeric validation without specifying a duration
maximum. CrowdSec duration is still an opaque string, and decision_id retains
arbitrary valid JSON rather than acquiring an undocumented integer restriction.

Accepted model IDs/ownership/times are finalized in memory, never saved. Purity
tests prohibit SQL via SimpleTestCase and trap model saves, transaction/hook
calls, sockets, discovery, enrichment/Celery, legacy parser use and worker time,
with GeoIP enabled. Accepted, mixed and zero-output plans pass
`receipt_service._validate_plan` using test-only persistence stubs. The longest
possible acknowledgment (1,000 invalid_timestamp rejections) remains 40,996
bytes, below 65,536, with all original indices retained.

The reviewer explicitly set aside persistence, HTTP activation and operational
guarantees because the user excluded them. These remain future integration
risks: real persistence must preserve prepared IDs/fields/timestamps without
signals or clock overwrite, and actual HTTP/receipt/discovery/enrichment and
bookkeeping integration needs separate implementation and verification. This
phase does not claim atomic persistence, ingress correctness or rollout readiness.

Both phase-owned containers and the public source archive/bootstrap are retained
for code review, following the continuation instruction to avoid unnecessary
resource deletion. No commit, push, merge, deployment or HMAC v2 activation.
