# Notification and alert history authorization plan

**Goal:** Fix confirmed authorization gaps from baseline `2385ce7` on
`refactor/siem-modernization`, following the Phase 1A.3 request.

**Approach:** Keep the existing membership queries, response conventions and
tenant boundaries. No model, role, dependency or encryption changes.

## Confirmed findings before implementation

- Channel creation, toggle, deletion and test delivery check active membership
  only. They allow the documented `readonly` role to write and send messages.
- Alert acknowledgement has the same missing role check and allows a read-only
  member to change history, acknowledgement identity and timestamp.
- Lists already restrict results to active memberships. Tenant channel editing
  and history editing/deletion endpoints do not exist; Django admin uses
  independent Django model permissions, as documented in `docs/TENANCY.md`.
- `_can_manage()` is for organization settings: owner/admin only with a
  superuser bypass. It is not an equivalent alert authorization helper.
- Applying `can_create_alerts` beyond rule management needs a policy decision;
  the user has been asked before making that change.

## Implementation and verification

- [x] Add regression tests in `apps/alerts/tests.py` for read-only writes,
  including stale permission flags. Observe failures before changing views.
- [x] Cover inactive/deleted memberships, anonymous requests, cross-tenant
  identifiers, per-tenant grants, permitted role operations, POST requirements,
  filtered reads and notification side effects using the local mail backend.
- [x] Add only the confirmed authorization predicates to `add_channel`,
  `delete_channel`, `test_channel`, `toggle_channel` and `acknowledge_alert` in
  `apps/alerts/views.py`. Preserve current redirect/404 behavior.
- [x] Preserve the flag's existing rule-only scope without approval to extend
  it. Test revoked flags with each writer role to preserve current behavior;
  the question about extending enforcement remains pending with the user.
- [x] Document the resulting boundaries in `docs/TENANCY.md`.
- [x] Run targeted alert/membership tests and the full Django suite against
  local PostgreSQL through disposable Compose web containers; inspect the diff.

## Review focus

Read-only roles with stale flags; grants in another tenant; inactive or deleted
memberships; denied requests causing mail delivery or database changes; active
read-only users retaining read access. Test these at the HTTP boundary.

No deployment, startup migrations, global container cleanup or admin policy
changes are part of this phase.

## Evidence

Before changing views, the new 8-test class ran against local PostgreSQL and
produced 36 expected failures across read-only GET/POST creation, test delivery,
toggle, delete and acknowledgement with both false and stale true flags. The
other seven tests passed. No import, database or setup errors occurred.

Final verification used Python 3.12/Django 5.2.8 in a freshly built disposable
`siem` Compose web container against the existing local PostgreSQL 16 service:

- `python manage.py test apps.alerts apps.organizations --noinput`: 33 passed.
- `python manage.py test --noinput`: 66 passed, including the 10 new tests.
- Django system checks reported no issues. The full suite emitted the existing
  intentionally simulated GeoIP queue failure (`no celery`) and still passed.
- `git diff --check`: clean.
- Independent read-only review found no critical or important issues. The
  pre-existing visible write controls for read-only members are a deferred UI
  follow-up; enforcement is at the server boundary.

Policy boundary: `can_create_alerts` still controls rule management only.
Writer roles retain channel/acknowledgement access when that flag is revoked;
the regression coverage records existing behavior without extending its meaning.
The pending user question must be resolved before changing this policy.

Organization settings, Django admin policy and background notification hardening
remain separate tasks. Existing tenant rule creation already rejects foreign
channel references; this audit found no tenant route that could inject one.
