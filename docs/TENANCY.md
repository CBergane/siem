# Multi-Tenancy

This app is multi-tenant. Data is scoped to an `Organization` and access is granted via memberships.

## Organization
- Top-level tenant boundary for data and access control.
- API keys are tied to an organization and used for ingest endpoints.

## Membership roles
- `owner`: full access; can manage users and API keys.
- `admin`: same as owner for day-to-day management.
- `analyst`: can create alerts and export data.
- `readonly`: view-only access.

## Membership permission persistence

Role defaults are applied only when a membership is first saved: `owner` and
`admin` receive all four permission flags, `analyst` receives alert creation and
data export, and `readonly` receives none. Initial role grants retain the existing
behavior, including overriding false values supplied on creation.

Subsequent saves preserve explicitly configured permission flags, including
revocations, unrelated updates and `update_fields` saves. Changing a role does
not reset, grant or revoke flags automatically; change flags explicitly when
needed. Demoting to `readonly` can leave stored flags true, but alert rule writes
remain denied by the endpoint's role check. Inactive and deleted memberships
remain denied by the existing alert authorization checks.

The fix prevents future permission resets; it cannot reconstruct restrictions
already overwritten by earlier saves. Review affected memberships separately.

## Alert rule management
- Creating, enabling, disabling and deleting rules requires an active membership
  in the rule's organization, role `owner`, `admin` or `analyst`, and
  `can_create_alerts=True`. A false permission denies writes for all roles.
- `readonly` cannot manage rules, even if `can_create_alerts` is still true
  after a role change. Inactive or deleted memberships grant no access.
- Rule lists and history remain readable by all active organization members.
- Creation is scoped by the organization in the URL; notification channels must
  belong to that organization. Toggle and delete lookups are scoped to the
  user's memberships with alert management permission and require POST.
- Denied creation requests redirect to the rule list; denied toggle and delete
  requests return 404. Unauthenticated requests redirect to login.
- There is no tenant UI endpoint for editing rule configuration. Django admin
  uses separate Django model permissions; it is not scoped by these memberships.

## Notification channels and alert history

- Channel creation, test delivery, enable/disable, deletion and alert
  acknowledgement require an active membership in the target organization with
  role `owner`, `admin` or `analyst`. A `readonly` role cannot write, including
  after a demotion that leaves permission flags true.
- `can_create_alerts` retains its existing scope: alert rule writes. This phase
  does not make revoking that flag deny channel management or acknowledgement;
  extending its meaning requires a separate policy decision.
- Channel lists, history, history rule filters and recent alerts remain readable
  by every active member, including read-only members and members whose
  `can_create_alerts` flag was revoked. Inactive or deleted memberships grant no
  read or write access, even when the user has access to another organization.
- Creation uses the organization in the URL. Denied creation requests redirect
  to integrations; other denied writes return 404. Mutations require POST and
  unauthenticated requests redirect to login. Authorization precedes notification
  delivery and database changes.
- There is no tenant endpoint to edit channel configuration or to edit/delete
  history. Acknowledgement is the supported history mutation. Django admin
  continues to use separate Django model permissions, as described below.

To verify locally, use the `pc` function from
[local development setup](LOCAL_DEVELOPMENT.md#projects-ports-and-exact-local-commands):

```bash
pc build web
pc run --rm --no-deps -T web python manage.py test apps.alerts apps.organizations --noinput
pc run --rm --no-deps -T web python manage.py test --noinput
```

## Org scoping
- Requests that use API keys are scoped to the API key's organization.
- UI actions are scoped to the organization linked to the authenticated user.
- Cross-org access is not allowed.

## Ingestion authorization (Phase 1B.2)

All seven ingestion routes require an active, unexpired API key with
`can_ingest=True`, an active and non-deleted organization, and valid agent
authentication within that organization. Revoked ingestion permission and
inactive or soft-deleted organizations return 403. Existing key/agent
deactivation and soft-deletion checks remain in force.

The dedicated HAProxy, Nginx, CrowdSec and Fail2ban routes and generic `/log/`
route enforce the same `allowed_sources` policy: an empty list is unrestricted;
a nonempty list must contain the actual source. Dedicated routes use their
fixed source, regardless of any `source_type` supplied in the body. Both
inventory routes require ingestion permission and agent authentication without
applying the log-source list or introducing inventory permissions.

Rejected requests do not update API-key usage or agent `last_seen_at`.
Accepted responses update usage and retain the existing five-minute interval
for agent activity writes. HMAC construction, timestamp checks and agent
scripts are unchanged; replay resistance and rate limiting remain unresolved.

Using the `pc` function linked above, rebuild the image before checking the
current source against local PostgreSQL:

```bash
pc build web
pc run --rm --no-deps -T web python manage.py test apps.ingest --noinput
pc run --rm --no-deps -T web python manage.py test --noinput
pc run --rm --no-deps -T web python manage.py check
pc run --rm --no-deps -T web python manage.py makemigrations --check --dry-run --noinput
git diff --check
```

## Organization settings authorization (Phase 1A.4)

Audited baseline: `005ecd9`, branch `refactor/siem-modernization`.
The routes are registered in `config/urls.py`, `apps/core/urls.py` and
`apps/dashboard/urls.py`; `apps/organizations/urls.py` contains only a public
placeholder. Organization settings use raw POST fields, with no organization
management forms, serializers or additional permission helpers.

In the matrix, **member** means an authenticated user with an active,
non-deleted membership in the selected organization. **Manager** additionally
requires role `owner` or `admin`, using the existing `_can_manage()` helper.
Settings retain their existing global superuser bypass, including access
without a membership. The `/super/` routes require an authenticated global
superuser independently of tenant roles or flags.

| Endpoint / method / operation | Baseline access requirements | Intended policy supported by existing code/docs | Individual flag enforcement, baseline → fixed | Confirmed bypass at baseline |
| --- | --- | --- | --- | --- |
| GET `/org/settings/{keys,agents,install}/` without `org`: resolve tenant or select among tenants | Membership join checks user and `is_active`; omits membership deletion | Only active, non-deleted memberships grant tenant visibility | None; membership filtering corrected | Deleted memberships reveal tenant name/slug in the selector when another membership exists |
| GET `/org/settings/keys/?org=…`: key metadata | Member | All active members retain metadata read access | None → none | None |
| GET same: pending one-time plaintext key | Member plus matching session organization | Only a current key manager may receive a pending credential | None → `can_manage_api_keys` plus manager role | Pending key remains visible after explicit revocation or demotion |
| POST same, `action=create` | Manager | Manager plus `can_manage_api_keys=True`; explicit revocations override role defaults | No → yes | Owner/admin with a false flag can still issue keys |
| POST same, `action=toggle`: activate/deactivate key | Manager; key lookup scoped to selected organization | Same key-management policy | No → yes | Owner/admin with a false flag can revoke/reactivate keys |
| GET `/org/settings/agents/?org=…`: agent metadata | Member | All active members retain metadata read access | None → none | None |
| GET same: pending one-time agent secret | Member plus matching session organization | Only a current agent manager may receive a pending credential | No individual flag; manager role now enforced for display | Pending secret remains visible after demotion to analyst/readonly |
| POST same, `action=create`: register agent, initial metadata/status | Manager | Existing owner/admin policy | None → none; mapping a flag to agents is undecided | None |
| POST same, `action=toggle`: activate/deactivate agent | Manager; agent lookup scoped to selected organization | Existing owner/admin policy | None → none | None |
| POST same, `action=rotate`: replace agent secret | Manager; agent lookup scoped to selected organization | Existing owner/admin policy | None → none | None |
| GET `/org/settings/install/?org=…`: installation instructions | Member | All active members; snippets use credential placeholders | None → none | None |
| GET `/dashboard/agents/install/`: general installation guide | Active, non-deleted membership in any tenant, or global superuser | Existing guide access; no management operations or plaintext credentials | None → none | None |
| GET `/super/tenants/`: tenant overview | Global superuser | Existing global operator policy | Tenant flags do not apply | None |
| POST `/super/tenants/`: change subscription tier and organization active status | Global superuser; tier must exist in configured tier limits | Existing global operator policy | Tenant flags do not apply | None |
| GET `/super/tenants/<slug>/`: tenant/member overview | Global superuser | Existing global operator policy | Tenant flags do not apply | None |
| GET `/organizations/`: placeholder | Public | Static placeholder, no tenant data or writes | Not applicable | None |

Unsupported POST actions in the key and agent views do nothing after the normal
management check and redirect. Other methods render the existing read view;
GET query parameters cannot trigger management actions. POST on the install
guide or super tenant detail also only renders the read view. Normal CSRF
middleware remains in force. Denied settings requests return 403, and anonymous
settings requests redirect to login. Existing foreign key/agent IDs posted
through an allowed tenant are ignored, with the existing redirect and no
changes; selecting a foreign tenant returns 403. Authorization runs before
credential generation, database writes and session credential creation.

There are no tenant HTTP endpoints for organization creation/general settings,
member creation/invitation/update/removal, role/permission changes, retention,
API key rotation/deletion or agent metadata editing after registration.
`can_manage_users` therefore has no tenant management endpoint to enforce it.
The public `/request-join/` form creates a review request and can notify the
operator; it grants no membership or privileges. The superuser review endpoint
only changes request status. Submitted role/flag/user/organization fields on
settings forms cannot edit memberships, grant global privileges, change
retention, or override the tenant selected by the URL.

### Confirmed findings and minimal fixes

1. **Revoked key-management rights ignored.** Owner/admin POSTs with
   `can_manage_api_keys=False` created keys and changed active status. The key
   view now combines the existing role helper with that stored flag, preserving
   the superuser bypass. The same result controls the existing template forms.
2. **Deleted membership tenant disclosure.** `_get_membership()` already uses
   the soft-delete manager and denied direct access, but `_allowed_orgs()` joins
   memberships without applying that manager's filter. Add an explicit
   `members__deleted_at__isnull=True` predicate to exclude deleted tenants from
   the selector. No deleted-membership write bypass was reproduced.
3. **Pending credential disclosure after revocation/demotion.** Creating a key
   or creating/rotating an agent leaves plaintext in the caller's session for
   the next GET. Previously that GET checked membership but not current
   management rights. Both display paths now require their existing management
   authorization. A read consumes/discards the pending value as before, but
   cannot reveal it after rights are lost. Metadata remains readable.

No model, schema, migration, Django admin, credential encryption/generation,
alert evaluation, ingestion or HMAC changes are included. Membership saves
continue to preserve stored revocations. Unrelated flags do not deny key
management, and a grant in another tenant cannot satisfy a local denial.

### Verification

Use the `pc` function linked above, rebuilding because the image has no source
bind mount. Tests use PostgreSQL in a disposable web container and Django's
temporary test database, without starting workers or applying migrations to
the development database:

```bash
pc build web
pc run --rm --no-deps -T web python manage.py test apps.organizations.tests.OrganizationSettingsAuthorizationTests --noinput
pc run --rm --no-deps -T web python manage.py test --noinput
pc run --rm --no-deps -T web python manage.py makemigrations --check --dry-run --noinput
git diff --check
```

Before production changes, the 19 new HTTP tests produced 17 expected failing
subtests across revoked key writes, per-tenant permissions, deleted-membership
selection and pending credentials; 14 test methods passed. The original
66-test baseline passed against local PostgreSQL before these changes.
Final verification results are recorded in the phase's
[execution plan](superpowers/plans/2026-10-16-organization-settings-authorization.md).

### Remaining policy decisions (not implemented)

- Agent management has no individual permission flag in the current model or
  documented mapping to an existing flag. Revoking `can_manage_api_keys` or
  `can_manage_users` continues to allow owner/admin agent management. Applying
  either flag, or adding `can_manage_agents`, requires approval; adding a field
  also requires an explicitly approved model/schema change and migration.
- Any new tenant settings, membership/role-management, retention, or key
  rotation/deletion endpoint needs its own permission policy before creation.
- Settings currently check membership status, not `Organization.is_active`.
  Defining whether disabled organizations should lose settings/guide access
  requires a policy decision; this phase preserves existing behavior.

## Django Admin authorization (Phase 1A.5 — approved policy)

- Retain the existing trusted-staff delegation model. Django Admin is reserved
  for trusted platform administrators: active staff with deliberately granted
  Django model permissions, and active staff superusers.
- Organization owner/admin roles must never automatically grant Django Admin
  access. Organization administrators use SIEM's organization interface.
- Django model permissions, including group grants, are global and are not
  tenant-scoped. Membership demotion or revocation does not revoke these grants.
- Treat `users.change_user` as highly privileged: the current user admin allows
  privilege escalation, including self-elevation, through this permission.
- Future hardening requirements are a staff/group permission inventory, MFA
  enforcement for admin access, and protection against self-elevation and
  unauthorized privilege grants. These are not implemented in Phase 1A.5.

No membership-based admin bypass was confirmed. Production authorization remains
unchanged; Phase 1A.5 does not introduce superuser-only admin access. All ten new
admin regression/characterization tests are retained. See the
[audit report](superpowers/plans/2026-10-17-django-admin-security-audit.md) for
the tested boundaries, verification commands and results.


## Security-data reads (Backend-3A approved policy)

Dashboard views/APIs and the event list require active, non-deleted organization
memberships, including for Django superusers. No superuser flag grants global
security-data reads. An explicit `org` UUID/slug is validated against those
memberships; unauthorized, empty or duplicate selections return 403. A superuser
with multiple memberships must select one organization; no implicit aggregation
is permitted. Ordinary users retain their existing membership-scoped reads.
Django Admin, approved server mutation permissions and separate existing
organization settings/platform administration policies are unchanged.

See [Backend-3A scope and counting rules](backend-3a-investigation.md) for exact
context propagation, time bounds, severity behavior, regression tests and limits.
