# Organization settings authorization plan

**Goal:** Audit and fix confirmed settings authorization gaps from `005ecd9`
on `refactor/siem-modernization`, following Phase 1A.4.

**Scope:** Existing HTTP settings views and helpers, their regression tests,
and `docs/TENANCY.md`. Preserve models, migrations, Django admin, credential
generation/encryption, ingestion, `.env`, and the existing notification plan.
No commits, pushes, deployment, or changes to other container projects.

## Implementation and verification

- [x] Inspect routes, forms, models, helpers, templates and existing tests.
- [x] Add HTTP regression tests in `apps/organizations/tests.py` and observe
  confirmed failures against local PostgreSQL before changing views.
- [x] Reuse `_can_manage()` for owner/admin role checks; additionally require
  `can_manage_api_keys` for key writes. Preserve the existing superuser bypass.
- [x] Exclude deleted membership rows in `_allowed_orgs()` and prevent pending
  session credentials from being displayed after management rights are lost.
- [x] Document the endpoint matrix, confirmed findings and policy boundaries
  in `docs/TENANCY.md`. Agent management remains owner/admin only; mapping an
  individual flag to agent management requires approval and is not implemented.
- [x] Run targeted regressions, the complete Django suite using PostgreSQL,
  migration drift and whitespace checks; inspect the final diff.

## Review focus

Revoked flags for owner/admin; stale flags after demotion; deleted membership
joins with another active tenant; foreign object IDs through an allowed tenant;
pending secrets and forbidden requests causing database/session side effects.
Cover self/other-member privilege injection and the global superuser boundary.

Tenant member/role/retention editing and API key rotation/deletion endpoints do
not exist. Do not invent policies or implement new management functionality.

## Verification evidence

All Django commands used disposable `siem` Compose web containers with
`--rm --no-deps -T`, the existing local SIEM PostgreSQL service and Django's
temporary test database. The backend was explicitly checked as `postgresql`,
server version **16.15**. No development database migrations or worker startup
were performed.

| Check | Result |
| --- | --- |
| Unchanged baseline: `python manage.py test --noinput` | 66 passed |
| New authorization class before production changes | 19 tests; 17 expected failing subtests in 5 methods, 14 methods passed; no setup/errors |
| Targeted: `python manage.py test apps.organizations --noinput` | 30 passed, including all 19 new tests |
| Full: `python manage.py test --noinput` | 85 passed |
| `python manage.py makemigrations --check --dry-run --noinput` | No changes detected; exit 0 |
| `git diff --check` | Clean; exit 0 |
| `.env` and original notification plan fingerprints | Unchanged |

Django system checks reported no issues. The full suite emits the existing
simulated GeoIP queue failure (`no celery`) and passes. Image builds emit the
existing outdated Browserslist dataset warning; dependencies were not changed.

An independent read-only review of the connected routes, templates, models,
helpers, tests and documentation found no critical or important issues. Its
minor plan-checklist housekeeping note was resolved before handoff.

The production change only adds membership filtering, the key flag predicate
and current management checks on pending credential display. No approved policy
or schema change was needed. See `docs/TENANCY.md` for the full matrix and
deferred decisions, including agent flags, disabled-organization access and
Phase 1A.5 Django admin authorization.
