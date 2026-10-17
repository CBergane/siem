# Django Admin Security Audit Plan and Report

> **For agentic workers:** Use the supplied Phase 1A.5 audit requirements. This
> is an audit of existing authorization, not approval to implement a new policy.

**Goal:** Verify Django Admin authorization and tenant isolation at baseline
`0aacdd3` on `refactor/siem-modernization`, fixing only reproduced vulnerabilities.

**Architecture:** Keep Django's existing admin site and model permissions.
Exercise the real HTTP routes against PostgreSQL, inspect all local admin
registrations and their relationships, and document any policy-dependent risks.

**Tech stack:** Django 5.2.8, PostgreSQL, existing Podman SIEM project.

**Spec:** User's “SIEM – Phase 1A.5: Django Admin Security Audit” request.

## Constraints

- No new authorization policy without approval; no models or migrations.
- No ingestion, alert evaluation, notification delivery, UI or secret changes.
- Preserve existing Superpowers plans; no commits, pushes, merges or deployment.
- Use only SIEM's existing PostgreSQL service and disposable test containers.

## Work plan

- [x] Inspect all nine local `admin.py` modules, user/membership models, routes,
  settings, callers and installed Django authorization code.
- [x] Run the unchanged 85-test baseline on local PostgreSQL.
- [x] Add focused HTTP boundary tests in `apps/core/test_admin.py`, covering
  anonymous/regular users, non-staff organization owners/admins, insufficient
  staff permissions, platform superusers, foreign records and credentials.
- [x] Test GET/POST, forged privileges/organization IDs, relationships, object
  deletion and bulk deletion; assert denied requests leave records unchanged.
- [x] Investigate candidate vulnerabilities before fixing them. No independent
  authorization bypass was confirmed; retain the approved trusted-staff policy.
- [x] Run targeted tests, full PostgreSQL suite, system checks, migration drift
  checks and `git diff --check`; record findings and policy decisions below.

## Review focus

- Organization permissions must never set Django staff/superuser/model rights.
- Direct URLs and popup/relationship requests must enforce the same gate.
- Denied POSTs must leave records, privilege assignments and admin logs unchanged.
- Existing global staff grants must be distinguished from tenant membership.
- Authorized superusers must retain global reads, writes and deletion actions.

## Baseline

The original 85 tests pass against local PostgreSQL. Django system checks report
no issues. The suite emits the existing mocked `no celery` GeoIP warning.

## Authorization model and inspection results

The installation exposes the default `admin.site` at `/secure-admin-panel/` in
`config/urls.py`. The public login form is expected. `AdminSite.has_permission()`
requires both `is_active` and `is_staff`; Django model permissions then govern
model access. `view` or `change` permits reading, while writes require their
corresponding permission. Active staff with no model permissions can open an
empty admin index but cannot access model pages. Active staff superusers bypass
model permission checks and administer all registered models.

The custom user extends `AbstractUser` and uses the standard Django permission
backend. Organization membership roles and all four membership flags are
separate from staff status, superuser status, groups and Django model grants.
Creating or updating a membership does not grant platform privileges.

All nine `apps/*/admin.py` modules were inspected:

| Module | Registered models |
| --- | --- |
| `core` | `JoinRequest` |
| `organizations` | `Organization`, `APIKey`, `OrganizationMember` |
| `alerts` | `AlertRule`, `AlertHistory`, `NotificationChannel` |
| `users` | `User`, using Django's `UserAdmin` |
| `logs` | `SecurityLog`, `InventorySnapshot` |
| `dashboard`, `ingest`, `intelligence`, `notifications` | None |

There are no local custom permission/queryset overrides, admin URLs, actions,
inlines, autocomplete fields or raw-ID fields. Ordinary relationship selects
are global. The installed third-party registrations also share this admin site
(groups, sites, tokens, allauth/social accounts, TOTP devices and Celery models).
Agent, service snapshot and server alias models have no local registration.
Session authentication and CSRF middleware are configured; no custom admin login
or authentication backend replaces Django's gate.

## Confirmed security vulnerabilities

**No authorization bypass of the approved trusted-staff policy was confirmed.
No production fix was made.** Anonymous users, regular users and
non-staff organization owners/admins are redirected to admin login. This remains
true even if a non-staff user has Django model permissions. Inactive staff
superusers are denied. Staff without sufficient model permissions receive 403
on model routes. Membership alone cannot read another tenant's data, select its
relationships, alter/delete/reassign its records, obtain credentials or grant
platform privileges through admin.

Tests exercise GET and POST on all ten local registered models, including list,
add, change, delete and history URLs, popup requests, forged organization and
privilege fields, confirmed bulk-delete POSTs, autocomplete and inherited user
password-change URLs. Database snapshots include all local registered models,
password hashes, user groups/permissions and admin logs. Denied requests leave
these unchanged. Read-only staff cannot edit, delete, bulk-delete, elevate their
privileges or reset passwords.

The new tests characterize existing boundaries and delegated capabilities; there
is no failing-exploit/fixed-exploit pair because no production vulnerability was
established.

## Intentional platform behavior and policy-dependent risks

1. **Superuser global administration:** Without any membership, an active staff
   superuser can read all tested models, inspect credential fields, choose any
   organization, reassign an API key, delete it and bulk-delete keys across
   organizations. This is intended platform administration.
2. **Explicit staff grants are also global:** A staff member with `view_apikey`
   can read another organization's key record. The displayed `key_hash` is
   encrypted ciphertext, not the plaintext API key. A staff member with only
   `change_apikey` can read/edit/reassign that key and see both organizations in
   the relationship select, but cannot delete it without `delete_apikey`.
   Organization membership does not constrain these grants, and revoking a
   membership does not revoke them. Related selects can expose global labels
   without a separate grant to view the related model.
3. **User administration is an effective platform privilege:** Staff with
   `users.change_user` can submit `is_superuser` on their own user form and gain
   superuser privileges. This was reproduced in the test database. Django
   explicitly documents this consequence of delegating user editing; it is not
   a membership-based escalation or a permission-check bypass.
4. **Credential visibility follows model access:** Organization forms expose
   `slack_webhook_url`; API-key forms expose encrypted `key_hash`; channel/rule
   forms expose stored configuration, including encrypted webhook values when
   present. Inventory/raw-log JSON is also visible to authorized operators.
   These forms are not tenant credential-redaction interfaces.
5. **Existing deletion semantics:** Individual deletion of a `BaseModel` uses
   its soft-delete method; Django's bulk action calls `QuerySet.delete()` and
   permanently deletes the selected rows. The authorized test demonstrates
   this existing difference. No retention/deletion behavior was changed.

The global staff model is already documented in `docs/TENANCY.md`. These findings
are safe only for deliberately trusted platform delegates. They would violate a
policy that treats such staff accounts as tenant administrators.

## Approved policy — Phase 1A.5

The user approved retaining the existing trusted-staff delegation model. No
superuser-only gate will be implemented in Phase 1A.5, and production
authorization remains unchanged because no membership-based bypass was confirmed.

1. Organization owner/admin roles must never automatically grant Django Admin
   access. Organization management continues through SIEM's organization interface.
2. Django Admin is reserved for trusted platform administrators, including active
   staff with deliberately delegated Django model permissions and superusers.
3. Django model permissions, whether assigned directly or through groups, are
   global and are not tenant-scoped. Membership changes do not revoke them.
4. Treat `users.change_user` as highly privileged because it permits privilege
   escalation, including self-elevation under the current user admin.
5. Retain all ten new regression/characterization tests.

## Future hardening requirements — not implemented in Phase 1A.5

- Inventory staff/superuser accounts, direct model permissions and group grants;
  review which accounts are authorized platform delegates.
- Define and enforce MFA for Django Admin access; installed OTP support or a
  user's 2FA flag alone is not evidence of enforced MFA.
- Design protection against self-elevation and unauthorized privilege grants,
  including review of `change_user` delegation and editable privilege fields.

These are documented future requirements. They do not change the approved
authorization policy or expand this phase's implementation.

## Files changed

- `apps/core/test_admin.py`: ten focused HTTP authorization/characterization tests.
- `docs/TENANCY.md`: approved admin boundary and future hardening requirements.
- This new plan/report: scope, evidence, current policy, consequences and commands.

Other Superpowers plans, production code, schema, dependencies and `.env`
remain unchanged. Nothing was committed, pushed, merged or deployed.

## How to test and verification results

Use the SIEM `pc` function from `docs/LOCAL_DEVELOPMENT.md`; it pins the Compose
project to `siem`. Because the image has no source bind mount, rebuild first:

```bash
pc build web
pc run --rm --no-deps -T web python manage.py test apps.core.test_admin --noinput
pc run --rm --no-deps -T web python manage.py test --noinput
pc run --rm --no-deps -T web python manage.py check
pc run --rm --no-deps -T web python manage.py makemigrations --check --dry-run --noinput
git diff --check
```

Tests use local SIEM PostgreSQL and Django's temporary `test_firewall_db`, which
is created and destroyed by the runner. No migrations were applied to the
development database, no workers were started, and other projects' containers
and volumes were not changed.

| Check | Result |
| --- | --- |
| Unchanged PostgreSQL baseline | 85 passed |
| Targeted admin tests, including password routes | 10 passed (3.130 seconds) |
| Full PostgreSQL suite after policy finalization | 95 passed (9.681 seconds) |
| Django system checks | No issues |
| Migration drift | No changes detected |
| Whitespace checks | `git diff --check` clean; new files also checked with `--no-index --check` |

An independent read-only review found no independent authorization bypass and
identified the inherited password route coverage gap; the tests now cover it.
The build reports an existing outdated Browserslist dataset notice, and the full
suite emits its existing mocked `no celery` GeoIP warning. Neither failed a check.

Production account/group assignments, deployment security, MFA enforcement and
dependency vulnerability scanning were not audited. No conclusion is made that
existing non-superuser staff accounts are appropriate platform delegates.

## Primary references

- [Django 5.2 admin permission gate](https://docs.djangoproject.com/en/5.2/ref/contrib/admin/#django.contrib.admin.AdminSite.has_permission)
- [Django model authorization hooks and foreign keys](https://docs.djangoproject.com/en/5.2/ref/contrib/admin/#django.contrib.admin.ModelAdmin.formfield_for_foreignkey)
- [Django warning about delegated user editing](https://docs.djangoproject.com/en/5.2/topics/auth/default/#creating-users)
