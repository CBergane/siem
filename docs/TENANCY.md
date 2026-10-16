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

## Separate security task: settings and Django admin authorization

- Organization settings use `_can_manage()` in `apps/organizations/views.py`,
  which checks owner/admin roles without consulting individual permission flags.
  A revoked `can_manage_api_keys` flag therefore does not deny key management for
  those roles. Review per-action permission enforcement and soft-deleted
  membership filtering, with tests for inactive/deleted memberships, demotions,
  explicit denials and cross-tenant access.
- Django admin uses staff status and Django model permissions, independently of
  organization memberships. The organization and alert admin registrations do
  not add tenant scoping; demotion or revocation of a membership does not revoke
  separately granted admin access. Decide whether admin is restricted to global
  operators or needs tenant-scoped authorization, and test that policy.

These are follow-up authorization concerns; Phase 1A.2 changes only membership
permission persistence and its tests.
