# Phase 1B.3f.4a: database-alias-safe server discovery

Baseline: `e2731b2` on `refactor/siem-modernization`. This implements only
discovery compatibility for the [HTTP adapter contract](../specs/2026-10-18-hmac-v2-http-adapter-contract.md#callback-obligations).
There is no receipt callback, log persistence or HTTP integration in this phase.

## What changed

Exact repository files:

- `apps/logs/services/server_discovery.py`: optional `using=None` on
  `discover_or_update_server`; pass it to the queryset and timestamp helper.
- `apps/logs/models_server_alias.py`: optional `using=None` on the specifically
  requested `update_last_seen` method; forward it to `save`. No model fields,
  metadata, constraints or schema change.
- `apps/logs/test_server_discovery.py`: PostgreSQL `TransactionTestCase`
  regressions for discovery, aliases, transactions, race recovery and failures.
- `docs/superpowers/plans/2026-10-18-database-alias-safe-server-discovery.md`:
  this audit and verification record.

No callers, settings, exports, migrations or dependencies need changes. The five
existing discovery calls in `apps/ingest/views.py` still omit `using`; the only
existing caller of `update_last_seen` is discovery. `get_server_stats` is a
separate read-only display path and is outside this change.

## Database and transaction audit

| Operation | Previous alias choice | Explicit-alias behavior |
| --- | --- | --- |
| `get_or_create` initial lookup | Django write router | Queryset `.using(using)` |
| Missing-row insert | Queryset database, passed to model save | Same supplied alias |
| Conflict recovery lookup | Same queryset database | Same supplied alias |
| Existing-row `update_last_seen` | `save` chooses write router, then instance database, then default | `save(using=using, update_fields=['last_seen'])` |

`None` deliberately preserves Django routing rather than forcing `default`.
This retains existing no-argument behavior, including routers and instance
database fallback. An explicit alias overrides routing for every discovery
query and write. Organization assignment uses the supplied object; it does not
load another organization or change the lookup's tenant scope.

Neither helper opens a custom atomic block, owns a commit or rolls back caller
work. Django 5.2.8 `get_or_create` uses its existing internal
`transaction.atomic(using=self.db)` around a missing-row insert. Inside a caller's
outer atomic block this is a savepoint; outside one it is the existing short
insert transaction. A real uniqueness collision rolls back only that failed
candidate insert, then reads the winning row with a fresh statement. The
existing `(organization, original_hostname)` uniqueness constraint remains the
arbiter. The winning row's `last_seen` update belongs to the caller's transaction.
Unrelated completed writes are never rolled back during successful recovery.

Single-table model `save` retains Django's
`mark_for_rollback_on_error(using=using)` behavior, without another savepoint.
There is no new exception handler: unexpected database failures escape to the
caller, which must abort its outer transaction. A caller-owned rollback removes
new discovery rows and undoes timestamp changes; committed-state assertions use
new physical observer connections. Autocommit callers keep their existing
transaction boundaries.

Exclusions remain exact matches for false/empty hostnames and `unknown`, `nginx`,
`haproxy`, `fail2ban`, `crowdsec`. Creation defaults, custom names/descriptions,
archived status, environment, `updated_at` behavior and organization isolation
remain unchanged. Discovery continues to use normal model save behavior.
The repository's GeoIP receiver is scoped to `SecurityLog`, not `ServerAlias`.
No network calls, task publications or commit hooks are added.

## How to test

Only new disposable containers `siem-phase1b3f4a-discovery-pg` and
`siem-phase1b3f4a-discovery-app` are used, from cached
`docker.io/library/postgres:16-alpine` and `localhost/siem_web:latest` images.
PostgreSQL reports **16.15**, primary mode, `fsync=on`, `full_page_writes=on`
and `synchronous_commit=on`. Database storage is a 512 MiB tmpfs; application
source is a 128 MiB tmpfs. There are no published ports or persistent volumes.
The database has `--network none`; the application shares only that container's
network namespace. This host requires `--cgroups disabled` for both containers.

Source transfer starts with `git archive HEAD apps config templates static
manage.py requirements.txt`, then copies only the three changed Python files.
It never includes checkout `.env`, git metadata or credentials. The disposable
bootstrap `/tmp/siem-phase1b3f4a-run-django.py` is copied to `/app/run_django.py`;
it disables `environ.Env.read_env` before loading settings, uses public test
keys, a local test database with a 3-second connect timeout, an in-memory Celery
broker/result backend and an in-memory email backend. Existing migrations run
only when Django creates its disposable test database.

Commands used in those containers:

```bash
rtk podman exec siem-phase1b3f4a-discovery-app python /app/run_django.py test apps.logs.test_server_discovery --noinput
rtk podman exec siem-phase1b3f4a-discovery-app python /app/run_django.py test apps.logs apps.ingest --noinput
rtk podman exec siem-phase1b3f4a-discovery-app python /app/run_django.py test --noinput
rtk podman exec siem-phase1b3f4a-discovery-app python /app/run_django.py check
rtk podman exec siem-phase1b3f4a-discovery-app python /app/run_django.py makemigrations --check --dry-run --noinput
rtk git diff --check
```

The tests register a temporary alias backed by a separate physical connection
to the disposable test database, matching the existing inventory test pattern.
During explicit-alias calls any SQL on the default connection fails the test;
an adversarial router also tries to select default. This checks every read and
write, rather than inferring alias correctness from rows in a shared database.
The temporary alias is closed and removed after each use. No deployment database
configuration is changed.

The uniqueness-race test lets an independent writer commit after discovery's
initial miss and before its insert. It verifies a real PostgreSQL `23505`,
savepoint rollback, the winner's preserved name, uncommitted timestamp isolation
and successful writes before and after recovery in the caller's outer block.
Failure tests cause real PostgreSQL read/insert/update errors (`22012`) and an
unrelated not-null violation (`23502`). Side-effect guards reject socket calls,
Celery publication and both Django commit-hook registration paths.

## Verification results

Before implementation the new alias tests rejected the missing `using` API on
both helpers. Existing default discovery, router selection and unrelated
integrity-error propagation were separately confirmed against the baseline.

| Check | Result |
| --- | --- |
| Discovery regressions | 12 passed in 2.341s |
| Logs and ingestion regressions | 229 passed in 50.833s |
| Full PostgreSQL Django suite | 310 passed in 64.486s |
| Django system checks | No issues |
| Migration drift | No changes detected |
| Tracked and new-file whitespace | Clean |

The existing GeoIP fallback regression intentionally logs `no celery`; both
suites complete successfully. Read-only review found no actionable issues.
The three tested Python files have matching SHA-256 hashes in the checkout and
the disposable application copy. Installed Django source confirms the audited
`get_or_create` savepoint and single-table `save` transaction paths.

After verification, only these two newly created containers are removed.
The commands above record the verified runs; recreate the isolated setup before
rerunning them. The source archive and bootstrap remain under `/tmp`, outside
the repository.

## Remaining risks and scope

Future receipt callbacks must pass the receipt alias explicitly and let
unexpected failures escape; this phase does not add or exercise such callbacks.
The PostgreSQL race contract assumes the receipt service's existing
`READ COMMITTED` isolation. Test connections share one disposable PostgreSQL
database; this is not a production multi-database routing deployment test.
Future `ServerAlias` signal receivers must also obey the no-side-effects
contract; this change neither suppresses nor disconnects signals.

No production, Linode or unrelated Podman project is accessed. HMAC v1,
authentication, nonce reservation, receipt APIs, GeoIP and agents are unchanged;
HMAC v2 remains inactive. No commit, push, merge or deployment is performed.
