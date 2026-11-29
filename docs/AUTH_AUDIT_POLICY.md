# Password authentication audit

Owner-approved local development policy O1–O10 (2026-11-19), based on the B2A checkpoint `siem-r6b9b-b2a-auth-audit-design-20261119T202924Z-5ba2413f`. Production activation and deployment are not approved.

`AUTH_AUDIT_ENABLED` defaults to false. Disabled mode retains the existing custom-login audit producer and all original authentication behavior. Explicit local activation installs independent request observations for the resolved custom login, allauth LoginView and Django Admin login POST callbacks. Routes, backends, eligibility, CSRF, sessions, redirects and allauth protections are unchanged. Auditing does not require shared Redis admission to be enabled or available.

## Selected events

The canonical logger is `siem.auth_audit`, explicitly INFO-enabled with a JSON stream handler to existing stderr, with propagation disabled. One server UUIDv4 identifies a selected request; observers only collect facts, and one finalizer attempts at most one canonical emission. Core records are always organization-unscoped and are emitted before optional database attribution.

- `authn.password/authenticated`: an actual Django login observation and successful completion at the coordinator boundary.
- `authn.password/rejected`: generic rejected password submissions, including unknown/custom dummy, inactive and custom colliding identities; no actor or tenant is inferred.
- `authn.password/eligibility_rejected`: Admin rejects otherwise valid credentials under its existing eligibility gate. This does not grant Admin access.
- `authn.password/policy_rejected`: password flow was entered but no login was observed and the available facts support a policy/incomplete-flow rejection rather than a backend password failure.
- `authn.error/error`: observed exception/server error, including after login. An observed login followed by an error response, including SessionInterrupted400, retains that identity observation without claiming a persisted session.

429/503 admission denials, invalid peer, CSRF and invalid-form rejections remain controls, not failed-password canonical events. Existing bounded throttle operational warnings remain. Existing authenticated redirects and GET/HEAD create no password event. Logout, signup, reset, confirmation, OAuth/social, MFA/code and unrelated routes are excluded. Duplicate Django/allauth notifications never become separate writers. Existing custom producers are suppressed only when the enabled coordinator owns the request.

## Privacy and tenant projection

Canonical records contain only bounded JSON schema fields: UUID, UTC timestamp, fixed category/outcome/reason, route label, observed credential phase, authentication-observed flag, verified actor PK or null, organization_id=null, validated direct peer or null, and HTTP status. They never contain submitted identifiers, passwords, paths, queries, arbitrary headers, Referer, User-Agent, Host, cookies, session/CSRF/reset/confirmation tokens, Redis/HMAC identifiers or exception text. External correlation headers are ignored. Django's cleaned credential dictionary and allauth session authentication history are never copied.

An optional SecurityLog projection is attempted only for authenticated outcomes with a captured actor and valid peer. Exactly one fresh active, nondeleted membership in an active, nondeleted organization is required. No membership, multiple memberships or invalid peer means canonical-only. Staff/superuser status, email, request org selectors and next URLs cannot establish tenant context. Projection uses the existing `auth/login_success` values, fixed `siem-auth` host label and non-identifying reason/raw text; metadata links the logical event by UUID and actor PK. Existing tenant authorization still controls reads.

Attribution timestamps describe a lookup snapshot, not future membership validity or a serialized membership history. Canonical records are for a restricted platform/security audience; production collector access controls have not been verified. Existing SecurityLog is mutable and is not an immutable ledger.

## Failure and completion boundaries

The coordinator runs outside SessionMiddleware and can observe errors returned from its session-response processing. Canonical delivery failure produces only a sanitized operational category; it is not retried and never reverses authentication. Optional membership reads and projection INSERT use an inner atomic block; the catch is outside it, preserving A3T savepoint isolation for recoverable SQL errors. No fake row or fallback datastore is created. The stream and projection are not an atomic transaction, and failed/indeterminate writes are not retried blindly.

The throttle guard still settles earlier than SessionMiddleware. Auditing does not revise its accepted reservation rules. Neither a login signal nor an audit event proves an enclosing transaction committed, the browser received a response/cookie, or a later outer middleware succeeded. Earlier signal receivers and swallowed exceptions may limit available observations. Dead database connections/session-backend outages cannot be repaired by savepoints. Standard stderr may block or lose delivery; the guarantee is at-most-one application emission attempt, not durable exactly-once storage.

## Retention, enrichment and release gates

Approved provisional design targets are30 days for the canonical stream and90 days for tenant projections. No retention enforcement or purge job is implemented. Collection, restricted access, retention/deletion, backups, legal holds, monitoring, backpressure, recovery and delivery guarantees require separate operational work and approval.

Isolated verification uses `ENABLE_GEO_LOOKUP=False` and no external enrichment. The projector skips projection and emits a fixed warning if enrichment is enabled, preserving the canonical event and authentication. It does not alter existing enrichment signals/tasks, falsify GeoIP state or bypass their callbacks. Such environments require separate assessment/authorization.

Local checks use the approved isolated PostgreSQL/Redis runtime: `apps.core.test_auth_audit`, the affected shared-throttle/login/allauth regressions, and a bounded four-worker HTTP selection. Apply only existing migrations through siem_migrator, execute tests as siem_app_runtime, keep DEBUG=False and approved frozen assets, and do not use real accounts, mail providers or existing service stores. See the B2B checkpoint for exact commands, role/resource attestations and results. No production readiness is implied.
