# Backlog

Checkboxes below describe source milestones, not production deployment or security approval.

## P0 - Security baseline (Done)
- [x] Add `.env.example` + `docs/ENV.md`
- [x] Add `scripts/env_audit.py`
  - [x] Validates `.env` vs `.env.example`
  - [x] Detects unsafe placeholder values
  - [x] Checks `.env` permissions (600 recommended)
- [x] Ensure `.env` is ignored by git
- [x] Ensure compose requires POSTGRES_PASSWORD (no `changeme` default)

## P1 - Agent ingest security
- [x] Define ingest auth headers:
  - X-Agent-Id, X-Timestamp, X-Signature (HMAC-SHA256)
- [x] Backend verifies signature + timestamp skew
- [x] Add request size limit + rate limiting plan (doc)
- [x] Verify ingest HMAC startup & basic behavior
- [x] Add `/health/` endpoint
- [x] Align app healthcheck config with `/health/`
- [x] Avoid auto-migrate race on startup; migrations and static collection remain explicit
- [ ] Tenant/agent registry docs-first; prefer master-secret derivation for agent secrets

## P2 - Service inventory
- [x] Agent modules collect systemd service and inventory snapshots (basic)
- [x] Persist service/inventory snapshots in `ServiceSnapshot` and `InventorySnapshot`
- [x] UI page lists inventory and services per host (basic)

## P3 - Ops / reliability
- [ ] Agent retry + exponential backoff
- [ ] Optional spool queue on disk

## P4 - Incident workflow source and accepted verification
- [x] Incident creation from alerts, assignment, investigation notes and lifecycle actions
- [x] Controlled authenticated HTTP lifecycle transitions persisted in isolated PostgreSQL 16.15
- [x] Independent database reads verified status/version, audit actors and required explanations; fresh authenticated GETs confirmed state

These checks used a separate restricted runtime role. The historical browser-session
discrepancy remains unexplained, and the full historical suite was not rerun by
the controlled lifecycle verification or C1 cleanup.

## P5 - Separate release approval gates (not completed by C1)
- [ ] Owner-controlled triage and retirement of the two exposed historical credentials, with sanitized closure receipts and safe webhook-data re-encryption where required
- [x] R2: separate Compose bootstrap, non-superuser migrator and restricted runtime logins; verified only in disposable PostgreSQL 16, with existing-volume adoption still requiring separate approval
- [ ] Configure Django 5.2 static storage through supported `STORAGES` settings
- [ ] Approve reproducible staged CSS generation or a reviewed frozen-artifact packaging policy
- [ ] Validate login redirect destinations and add authentication regression tests
- [ ] Review production secrets, TLS/cookies/headers, trusted-admin policy, dependency security patches, consistent backup/restore and CI/regression gates
- [ ] Keep HMAC v2 HTTP activation subject to separate architecture, operational and implementation approval

Credential, runtime, authentication, build and production work remain separate from
the approved C1 hygiene/documentation changes. Source presence does not establish
production deployment, recovery or security readiness.
