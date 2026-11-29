# UI-3B.2D-A Incident Assignment Implementation Plan

> **For agentic workers:** Use the native task-by-task workflow in this session. Do not commit.

**Goal:** Add authorized, revision-safe assignment and unassignment to existing incidents, with exactly one immutable activity for each real change.

**Architecture:** Extend the existing incident service and server-rendered detail/list views. Keep assignment eligibility and permission checks in the transactional service; rely on the already-reviewed PostgreSQL scope, immutable-history and deferred-ledger guards for database integrity.

**Tech Stack:** Existing Django 5.2.8, PostgreSQL 16, Django forms/CSRF, current incident templates and local CSS.

**Baseline:** `docs/superpowers/specs/2026-10-30-siem-incidents-foundation-design.md`, `docs/superpowers/plans/2026-10-30-siem-incidents-foundation.md`, and the accepted Slice B implementation.

## Global Constraints

- Preserve membership-derived organization access; assignment never grants access.
- Owner/Admin may assign or unassign any eligible same-organization member.
- Analysts may claim an unassigned incident or keep their own assignment; they cannot take another member's assignment. Analysts may unassign only themselves.
- Readonly users cannot mutate assignments. Role flags do not grant incident-write access.
- Reuse the approved User → OrganizationMember → Incident lock order, locking users and memberships with PostgreSQL `FOR NO KEY UPDATE` and each base row explicitly.
- Require `expected_version`; stale writes return a controlled conflict. A no-op appends no activity and changes no revision.
- Existing approved policy forbids assignment changes after resolution until the incident is reopened.
- Do not edit models, migrations, PostgreSQL guards, authorization scope helpers, alert acknowledgment or lifecycle behavior.
- Use only an isolated, disposable PostgreSQL 16 test database; preserve preview data and all prior review artifacts.

## Approaches

1. **Extend the incident command service (selected):** keeps actor/target validation, transaction, revision and audit append together; fits the existing `create_from_alert` pattern and the approved assignment command contract.
2. **Add database assignment commands/triggers:** unnecessary because the existing trigger already validates eligible new assignees, exact version steps and ledger agreement; it cannot replace request-role authorization.
3. **Mutate in the view/model save:** rejected because it would split authorization and audit integrity across layers and invite unlogged or concurrent state changes.

## Review Focus

1. Candidate deactivation, membership revocation or role change while assigning: lock and revalidate the user/member before the incident; assert denial leaves state/history unchanged.
2. Analyst self-claim when unassigned versus an attempt to take another member's incident: cover both service and HTTP paths.
3. Two writes with the same version: one succeeds, the other conflicts, with one revision/activity only.
4. Same-assignee request and stale no-op request: valid no-op preserves version/history; stale expected version still conflicts.
5. Assignment on resolved/closed incidents: reject without changing the state or audit ledger.

---

### Task 1: Assignment service

**Files:**
- Modify: `apps/incidents/services.py`
- Test: `apps/incidents/tests/test_assignment_services.py`

**Interface:**
- Produce `assign_incident(*, actor_user_id, org_id, incident_id, assignee_member_id, expected_version) -> Incident`, where `assignee_member_id=None` unassigns.
- Translate stale revisions and PostgreSQL serialization/deadlock/lock-timeout outcomes to the existing `IncidentConflict`.
- Keep target identity scoped to `org_id`; use a generic validation error for foreign/ineligible targets.

- [x] Add focused tests for manager assign/reassign/unassign, analyst self-claim/self-unassign, analyst cannot take/reassign another's work, readonly denial, foreign/inactive/deleted target rejection, no-op and stale version.
- [x] Implement the command in one atomic transaction: lock actor/target Users sorted by PK; lock actor/target memberships sorted by UUID; lock the scoped Incident; check expected version and open status; authorize; then either return unchanged or update assignee/version/updated_at and append one `assignment_changed` activity at the new sequence.
- [x] Verify all service tests pass and failed operations leave incident/activity rows unchanged.

### Task 2: HTTP and templates

**Files:**
- Modify: `apps/incidents/views.py`, `apps/incidents/urls.py`
- Modify: `templates/incidents/detail.html`, `templates/incidents/list.html`
- Modify only if required: `static/css/incidents.css`
- Test: `apps/incidents/tests/test_views.py`

**Interface:**
- Produce a POST-only assignment route under the incident detail URL.
- Require one validated organization context; use the session user ID and current membership, never actor/organization IDs from form data.
- Redirect to the scoped incident detail with success feedback; render 403/400/409 failures without database detail leakage.

- [x] Add CSRF-enabled client tests for role-aware controls, target validation, org context, stale version and denial responses.
- [x] Add eligible member choices only for Owner/Admin; provide self-claim for writers and self-unassign only where authorized; include the current incident version in each POST.
- [x] Make the current assignee explicit in detail and list pages; keep assignment controls separate from alert acknowledgment and lifecycle labels.
- [x] Verify role controls, forms, organization context and response codes.

### Task 3: PostgreSQL concurrency and regression verification

**Files:**
- Test: `apps/incidents/tests/test_assignment_services.py`
- Review: existing `apps/incidents/tests/test_integrity.py`, `test_services.py`, `test_views.py`

- [x] Use two independent PostgreSQL connections to submit assignments with one expected version; assert exactly one commit and one `IncidentConflict`.
- [x] Assert final version equals activity count, activity sequences are continuous, the latest activity matches `assignee_member`, and prior activities are unchanged.
- [x] Run focused incident service/view/concurrency/integrity tests and the relevant existing Django regressions; report PostgreSQL skips separately.
- [x] Confirm no migration is generated and the approved models/guard manifest/migrations remain unchanged.

### Task 4: Review evidence

**Files:**
- Create: uniquely named review archive under `/tmp`

- [x] Capture the incremental diff, exact file hashes, authorization matrix, database/migration status, test output and exit codes, audit/concurrency results, and known limitations.
- [x] Exclude database credentials, private account files, cookies and session material; preserve existing previews and review archives.
- [x] Verify archive checksums and report its path and SHA-256. Stop for independent review.

## Execution result

- PostgreSQL 16 focused run: 65 tests passed; assignment-only rerun: 8 tests passed; Django system check clean.
- Frontend incident contract: 3 Node tests passed.
- `makemigrations --check --dry-run`: no changes detected.
- Disposable test database was removed; read-only check confirmed the seeded `siem_preview` remains valid with continuous incident ledgers.
- No application server or browser was started. Manual visual verification is not claimed.
