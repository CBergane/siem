# PostgreSQL identities and explicit migrations (R2)

## Decision and scope

Use the previously verified three-login model on PostgreSQL 16. The bootstrap
login provisions a fresh cluster; a non-superuser migrator owns the application
database/schema; web, worker and beat use a separate non-owner runtime login.
The runtime never inherits an owner role. Incident readiness and integrity guards
remain authoritative and unchanged. Existing populated volumes are not adopted
automatically. No credentials belong in this document or source control.

Implementation order: isolate Compose environments; provision fresh roles;
provide explicit migration/grant commands; gate runtime startup; verify against
a new disposable PostgreSQL 16 cluster and record sanitized results.

Using the bootstrap login in application services, using SET ROLE under an owner
login, and granting schema ownership to runtime are rejected: each defeats the
existing incident readiness contract. Local .env configuration stays private;
Compose passes only explicitly listed application settings to application
containers. Component database settings take precedence over DATABASE_URL.

## Privileges and credentials

| Login | Purpose | Credential reaches |
| --- | --- | --- |
| `siem_bootstrap` | Superuser for initial provisioning only | PostgreSQL only |
| `siem_migrator` | Own dedicated database, public schema and application objects | Explicit `migrate` service only |
| `siem_app_runtime` | Non-owner application DML | web, worker and beat only |

Migrator/runtime have NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOREPLICATION and
NOBYPASSRLS with no role memberships. The initialization hook requires three
different private passwords. Runtime receives CONNECT and schema USAGE, without
database TEMP, schema CREATE, ownership, TRUNCATE, TRIGGER, REFERENCES or sequence
UPDATE. Do not mount `.env` or inject privileged credentials through overrides.

Managed legacy/admin and Celery scheduler/result tables retain required CRUD.
The three immutable incident-history tables receive SELECT/INSERT only;
`django_migrations` is SELECT only. Sequences receive USAGE/SELECT. Reconciliation
revokes direct table/sequence grants, then applies this list atomically. New
migrator-created tables default to SELECT/INSERT and sequences to USAGE/SELECT;
reconciliation supplies reviewed model CRUD after migrations. Future sensitive
models must review this classification. No blanket GRANT ALL or DDL is granted.

## Explicit startup and future migrations

Keep existing private `.env` files intact. Provision independent secrets using
`.env.example` and [local setup](LOCAL_DEVELOPMENT.md). Changing variables does
not rotate passwords in an existing database. These commands assume a **new,
approved empty volume**, with one consistent project name:

```bash
make config                         # quiet; do not print resolved config
make build                          # existing CSS caveat below applies
podman-compose -p siem -f podman-compose.yaml up -d postgres redis
make migrate                        # non-superuser migration followed by grants
make db-ready                       # restricted runtime and integrity readiness
podman-compose -p siem -f podman-compose.yaml run -T --rm --no-deps web python manage.py collectstatic --noinput
make up                             # each application process gates before exec
```

Use the documented host-specific Compose wrapper where necessary. For subsequent
schema changes, back up through a reviewed operator procedure, quiesce writers
as needed, run `make migrate`, `make db-ready`, and recreate application services
from the reviewed image. `make db-grants` explicitly reconciles privileges without
schema migrations. Neither command provisions credentials or adopts an old DB.
Web/worker/beat startup commands never run migrations.

`pg_isready` proves server availability only. `database_access check` verifies
the direct runtime identity, flags/memberships, pending migrations, unchanged
incident readiness, model table privileges and sequence grants. Startup fails
closed. Web/worker health checks repeat this database gate; `/health/` alone is
liveness. Beat's startup gate does not replace scheduler/task-delivery monitoring.
R2 does not fix static storage or verify the Dockerfile's existing CSS rebuild.

## Existing volumes: inspect first, adopt only after separate approval

The official image runs initialization hooks only for empty PGDATA. The hook also
refuses existing roles or public objects if invoked manually. Never erase
PG_VERSION, reset volumes, run `down -v`, or replay provisioning to adopt data.
Recreating a container does not rotate existing credentials or ownership.

An authorized operator must first record the exact cluster, database name/OID/
version, volume identity, current/session login, role flags/memberships, all
database/schema/table/sequence/function owners, ACLs/default ACLs, migration
records and incident guard definitions. Use `pg_database`, `pg_roles`,
`pg_auth_members`, `pg_namespace`, `pg_class`, `pg_proc`, `pg_default_acl` and
`django_migrations`; never collect password/verifier columns. Inventory other
applications sharing roles/cluster and preserve sanitized results privately.

The proposed adoption sequence is **unexecuted and requires separate approval**:

1. Provision replacements privately and inventory exact SIEM-owned objects and
   dependencies, excluding every other project.
2. Take a consistent encrypted backup/snapshot, restrict access and rehearse
   restoration in isolation. Record backup identity, old image, owners and ACLs.
3. Agree downtime; stop web/worker/beat writers and drain active transactions.
4. Review explicit object-by-object ownership and grant statements for the model
   above, including extensions/dependencies. Do not blanket REASSIGN OWNED.
5. Apply approved statements, migrate as migrator, reconcile grants, verify runtime
   readiness, audit integrity and HTTP/independent SQL persistence before restart.
6. On failure, keep writers stopped and restore the verified snapshot or reverse
   reviewed ACL/ownership statements using the inventory. Reconcile any writes
   since backup explicitly; never silently discard them.

R2 performs no adoption, backup, restore or rotation. Legacy Makefile backup/
restore shortcuts now refuse to assume an operational identity; a reviewed
backup/restore procedure remains a release requirement.

## Focused verification

```bash
python3 scripts/test_compose_roles.py   # uses Compose's existing PyYAML dependency
python -m unittest config.test_database_configuration
# Disposable migrated R2 database and runtime credentials only:
python manage.py shell -c "exec(open('scripts/test_runtime_privileges.py').read())"
```

Ordinary `make test` cannot create databases/roles using runtime credentials.
Adversarial Django tests require a separately provisioned disposable PostgreSQL
16 test owner. Never grant CREATEDB/CREATEROLE to normal application roles.
For PostgreSQL 16 fixture cleanup, only that test owner can use
`createrole_self_grant='inherit,set'` for roles it creates, without runtime
membership in the owner. See [PostgreSQL role membership](https://www.postgresql.org/docs/16/role-membership.html).
The deployment does not provision or use this adversarial-test owner.
