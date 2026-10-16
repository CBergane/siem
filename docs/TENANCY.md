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

## Org scoping
- Requests that use API keys are scoped to the API key's organization.
- UI actions are scoped to the organization linked to the authenticated user.
- Cross-org access is not allowed.
