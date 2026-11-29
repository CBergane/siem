# Local development baseline

Phase 0 uses WSL2 Ubuntu, Podman 6.0.2, podman-compose 1.6.0,
Python 3.12, PostgreSQL 16 and Redis 7. Run commands from the repository root.

## Environment setup

Keep an existing `.env` unchanged. For a fresh checkout, this creates one with
private permissions and newly generated local secrets, without printing them:

```bash
python3 - <<'PY'
import base64
import os
import secrets
from pathlib import Path

if Path('.env').exists():
    print('Keeping existing .env; review .env.example privately for required keys.')
else:
    text = Path('.env.example').read_text()
    values = {
        'SECRET_KEY': secrets.token_hex(32),
        'WEBHOOK_ENCRYPTION_KEY': base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
        'POSTGRES_PASSWORD': secrets.token_hex(24),
        'POSTGRES_MIGRATOR_PASSWORD': secrets.token_hex(24),
        'POSTGRES_RUNTIME_PASSWORD': secrets.token_hex(24),
    }
    for key, value in values.items():
        text = text.replace(f'{key}=\n', f'{key}={value}\n')
    with os.fdopen(os.open('.env', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as handle:
        handle.write(text)
PY
```

Required secrets are `SECRET_KEY`, `WEBHOOK_ENCRYPTION_KEY` (a Fernet key),
`POSTGRES_PASSWORD` (bootstrap), `POSTGRES_MIGRATOR_PASSWORD` and
`POSTGRES_RUNTIME_PASSWORD`. Generate independent values. Compose passes explicit
`DB_HOST`, `DB_NAME`, `DB_USER` and `DB_PASSWORD` components; those override any
`DATABASE_URL`. Passwords need no URL encoding in this path. There is no shared
application `env_file`: only the listed application settings reach web, worker
and beat. Compose sets the broker to
`redis://redis:6379/0`; a host Python process can override `CELERY_BROKER_URL`.
PostgreSQL and Redis have no published host ports.

Changing `.env` credentials does not update an existing PostgreSQL volume.
Fresh initialization provisions the roles once. Existing populated volumes need
separate adoption approval; follow [the PostgreSQL role procedure](POSTGRES_ROLES.md).
Preserve existing Django and webhook keys to keep encrypted data readable.
The `.env` file is excluded from image builds; configuration enters containers
through Compose environment variables. Do not print resolved Compose config;
use `config -q`.

## Projects, ports and exact local commands

Port 18080 belongs to the isolated verification stack; 8000 is the repository's
normal local development port. Both forward to Django's port 8000 inside its
container. These are independent Compose projects with independent data:

| Environment | Compose project | Configuration directory | Host URL |
| --- | --- | --- | --- |
| Repository development | `siem` | `/home/chris/projects/siem` | `http://localhost:8000` |
| Isolated Phase 0 verification | `siem-phase0` | `/tmp/siem-phase0-1a2qd58a` | `http://localhost:18080` |

The verification directory has its own generated `.env`; it never uses the
repository's existing `.env`. Changing project names selects different volumes;
it does not move or delete existing data. The temporary directory may disappear
after reboot, so use the repository environment for ongoing development.

These commands match this host's remote Podman/cgroup requirements. On a host
with working rootless cgroups, omit `--in-pod false` and
`--podman-run-args=--cgroups=disabled` from the function. `WEB_PORT` is set only
for the command, without editing `.env`.

```bash
cd /home/chris/projects/siem
pc() {
  WEB_PORT=8000 podman-compose --in-pod false \
    --podman-run-args=--cgroups=disabled \
    -p siem -f podman-compose.yaml "$@"
}

# First start (initialize a new .env above only if none exists).
pc config -q
pc build
pc up -d postgres redis
pc --profile tools run -T --rm migrate
pc run -T --rm --no-deps web python manage.py database_access check
pc run -T --rm web python manage.py collectstatic --noinput
pc up -d

# Test.
pc exec -T web python manage.py check
# Database-creating/adversarial Django tests need a separately provisioned disposable
# test database/owner. Do not grant CREATEDB or CREATEROLE to application roles.
python3 scripts/test_compose_roles.py
curl --fail --silent --show-error http://127.0.0.1:8000/health/

# Stop this project, retaining its containers and named volumes.
pc stop

# Start it again.
pc up -d
```

Visit `http://localhost:8000`; create an account for local administration with
`make superuser`. Migrations and static collection are explicit commands, never
startup side effects. Named volumes persist PostgreSQL, Redis, media and static
files across container recreation. Web binds only to loopback; `WEB_PORT` selects
another host port when needed.

The stack runs the built application without source bind mounts, including with
a remote Podman machine. After code or environment changes, use:

```bash
pc build
pc up -d --force-recreate --no-deps web celery-worker celery-beat
pc exec -T web python manage.py collectstatic --noinput
```

A plain `podman-compose restart` does not reload environment or image changes.
Podman-compose 1.6.0 can reuse old containers after a build when using `up -d`;
recreation is required to use the newly built image.

Every `pc` command pins `-p siem`; Compose scopes containers, network and all four
named volumes to that project. There are no fixed container names or external
volumes. `pc stop` retains data; do not use global Podman cleanup, `make clean`
or `down -v`. Keep the same project name when reusing development data.

For the already-running verification stack, use this separate function and
these exact commands. The absolute Compose path selects its disposable `.env`:

```bash
phase0() {
  WEB_PORT=18080 podman-compose --in-pod false \
    --podman-run-args=--cgroups=disabled \
    -p siem-phase0 -f /tmp/siem-phase0-1a2qd58a/podman-compose.yaml "$@"
}
phase0 up -d
phase0 exec -T web python manage.py check
# Historical Phase 0 commands describe an earlier environment, not R2 role adoption.
curl --fail --silent --show-error http://127.0.0.1:18080/health/
phase0 stop
# Restart only this verification stack when needed:
phase0 up -d
```

The Makefile pins the repository project to `siem`; on this affected host its
equivalent override is:

```bash
WEB_PORT=8000 make COMPOSE='podman-compose --in-pod false --podman-run-args=--cgroups=disabled -p siem -f podman-compose.yaml' check db-ready
```

## Cgroup workaround implications

This remote Podman machine rejected ordinary starts because rootless cgroup
setup failed (including an unavailable `pids` controller). The per-command
workaround creates only this project's containers without new cgroups; it does
not reconfigure the machine or existing containers. See
[Podman's `--cgroups` documentation](https://docs.podman.io/en/stable/markdown/podman-run.1.html#cgroups-how).

Without per-container cgroups, CPU, memory, PID and I/O limits/accounting cannot
be relied on. Processes can compete for the Podman machine's resources and
affect other projects' availability; machine/parent limits still apply. Redis's
own `--maxmemory` remains an application setting, not a container memory cap.
This option does not grant privileged mode or remove the usual rootless,
filesystem and network isolation. It is a local workaround, not evidence of
production resource isolation. Repair rootless cgroup delegation separately and
recreate SIEM containers without these flags before relying on cgroup limits.

## Health and scheduled tasks

PostgreSQL checks the configured database with `pg_isready`; Redis uses `PING`.
Web checks `/health/`, and the worker checks Celery responsiveness through Redis.
The existing HTTP endpoint reports application liveness, not dependency health.
Beat uses `django_celery_beat`'s database scheduler; its process status and stored
schedule are checked separately from HTTP health.

`config/settings.py` is the only schedule source:

| Entry | Registered task | Schedule |
| --- | --- | --- |
| `evaluate-alert-rules` | `alerts.evaluate_alert_rules` | Every 120 seconds; expires after 60 seconds |
| `prune-inventory-snapshots` | `logs.prune_inventory_snapshots` | Daily at 03:30 in `TIME_ZONE`; retains 30 days |

Existing database-managed Beat entries survive configuration changes. Review
legacy `check-alert-rules` entries privately before starting Beat against an old
database; this phase does not delete or rewrite existing scheduled tasks.
See [Celery's scheduling documentation](https://docs.celeryq.dev/en/v5.3.6/userguide/periodic-tasks.html)
for registered task names and database scheduler timezone handling.

## CSS inspection and isolated reproduction (UI-2b)

The approved target is **one shared Tailwind foundation with independently
generated, scoped public/auth overlays**. That reconciliation has not happened:
landing currently loads `output.css` then another full bundle,
`public-landing.css`; login/request access load `output.css` then the scoped
`public-auth.css`. Other application pages normally load only `output.css`.
Current `input.css` does not reproduce the checked-in shared asset.

Run from the repository root with Node 20 or newer. No package installation,
network, running Django service or database is needed by this tooling:

```bash
rtk node scripts/build_css.js                # default: read-only inspection
rtk node scripts/build_css.js environment    # fail if the full locked tree is unavailable
rtk node --test scripts/build_css.test.js
```

Select an **already provisioned** module tree explicitly; no automatic compiler
fallback, package manager, image pull or download is performed:

```bash
export CSS_NODE_MODULES=/absolute/path/to/existing/node_modules
export CSS_BUILD_IDENTITY='reviewed offline builder identity or immutable image digest'
rtk node scripts/build_css.js inspect
rtk node scripts/build_css.js environment
```

`inspect` exits 0 when parser/hash/scope/template checks pass, 1 for unexpected
changes/invalid CSS, and 2 when parser validation is unavailable. It still
reports file/hash checks without a parser; it never labels a regex scan as
CSS parsing. PostCSS and selector-parser versions are reported. A newer parser
can inspect syntax/scope, but that result does **not** verify locked compilation.
Compiler absence/mismatch is visible in inspection metadata without preventing
static checks. `environment` and `reproduce` fail on that absence/mismatch.

The lock currently requires Tailwind **3.4.18**, PostCSS **8.5.6** and
postcss-selector-parser **6.1.2**. Exact reproduction also checks all installed
lock entries, nested dependencies, package versions and installed
`.package-lock.json` version/resolved/integrity metadata. It rejects extraneous
packages and symlinks escaping the selected tree. Only optional dependencies
excluded by their locked OS constraint may be absent. The report records the
full version inventory, payload-tree SHA-256, lock SHA-256, Node/npm versions,
OS/architecture and builder identity. npm is not used to compile; its version
is read from metadata beside Node where available.

Installed integrity metadata is an installation provenance record, not an
independent authentication of unpacked package bytes. Trust and record the
provisioned builder's immutable identity and payload fingerprint as well.
Matching Tailwind alone, or a version banner inside CSS, proves neither
dependency equivalence nor reproducibility. The repository has no exact Node
runtime pin; record the actual Node version for every reproduction.

### Historical reproduction, without replacing assets

In a compatible offline environment containing this checkout, Git and the
required historical Git objects:

```bash
rtk node scripts/build_css.js reproduce output.css
rtk node scripts/build_css.js reproduce public-landing.css
rtk node scripts/build_css.js reproduce public-auth.css
```

Each command selects its fixed historical reconstruction candidate: `36653b0`
for shared output, `1f0db09` for landing, and the approved `31901b3` baseline
for auth. It reads only Git-tracked manifests/config, input CSS, scanned HTML,
forms and static JavaScript from that revision. Auth uses exactly the final
`/* UI-1b public forms */` section. These snapshots are forensic inputs, never
permanent release inputs. The historical lock must also match the builder.

Two fresh source directories/processes receive identical snapshot bytes.
The CLI uses explicit config/input/output arguments, minification, a fixed
working directory, UTC and `C.UTF-8`, with browser overrides and Node injection
options excluded from the child environment. Outputs are exclusively
`<OS temporary directory>/frc-css-reproduce-*/{first,second}/generated.css`.
The temporary directory must resolve outside the checkout. There is no output
path override. Evidence remains in that disposable directory for review.
The tool parses each result, compares both byte sequences and SHA-256 values,
then compares the reviewed asset bytes. A compiler error, nondeterminism or
artifact mismatch stops that attempt; no result is applied.

Full CLI/snapshot integration and exact artifact reproduction remain
**UNVERIFIED** until a compatible builder is available. Tests use synthetic
generation to exercise temporary placement, nondeterminism and mismatch
handling; those tests are not real Tailwind reproductions. Parser-dependent
and compiler-dependent tests report missing capabilities as skips with
`BLOCKED` reasons. Keep passed, failed, skipped and blocked counts separate.

### Baseline drift and future release gate

The UI-2a SHA-256 inventory is frozen in `scripts/build_css.js` and checked
against all three assets plus authored input. Hash equality protects baseline
bytes; it does not certify freshness. The report preserves declaration lists
with at-rule context for gradients, card hover, fade/pulse/slide animations,
delays, `[x-cloak]`, Leaflet/map rules, typography, form errors and representative
utilities. Known historical differences and the duplicated landing foundation
are visible information. Missing/changed files, parser failures, unexpanded
directives and auth scope violations fail verification.

Scope checks use selector ASTs, including every comma-separated branch.
They reject lookalike prefixes, root sibling escapes, global utilities,
keyframes and other unapproved auth at-rules. Reset detection reports Tailwind
Preflight **signatures**, not browser cascade equivalence. Global selectors,
globally named classes, keyframes and template asset order are reported.
Template checks inspect source inheritance, not rendered/computed styles.
No new CI gate is enabled. This frozen baseline must be replaced under separate
review after reconciliation, rather than exempting shared output forever.

`rtk node scripts/build_css.js release` intentionally fails as unimplemented.
The intended later interface is `release --out-dir <staging directory>` from
maintained foundation/public/auth entry points. A later strict check should
build those sources twice and compare all reviewed outputs; only after browser
and static-manifest validation should an approved release replace the complete
source/generated set atomically.

**Do not run the existing `npm run build` or `watch` in this checkpoint:** both
overwrite tracked shared CSS. Neither existing command was changed. The
first-release Docker assets stage now validates and packages the frozen reviewed
bundles without running Tailwind. Current source does not regenerate the approved
shared CSS; reconciliation remains a separate reviewed task. See the
[frozen CSS release policy](FROZEN_CSS_RELEASE.md) for checksums, staged comparisons
and intentional artifact updates. Do not run collection against shared volumes
or use old report recipes that overwrite CSS merely to validate UI-2b.

For read-only inspection in an existing cached parser container, stream only
the tool, manifests, CSS and templates into disposable storage; select the
image and its module path explicitly. Use `--pull=never --network=none
--read-only --cap-drop=all --security-opt=no-new-privileges`, a temporary writable
directory, and no host/runtime/data mounts. This checkpoint's concrete offline
execution recipe, results, limitations and next reconciliation proposal are in
[the UI-2b report](superpowers/plans/2026-10-21-siem-ui-2b-css-build-isolation-implementation.md).

## npm risk review

A fresh `npm audit --json` against the locked asset-build tree on 2026-10-16
reports **12 vulnerable package entries: 11 high, 1 moderate, 0 critical**.
This is a count of packages, including inherited findings, not 12 distinct
advisories. Tailwind is the only direct dependency and is a `devDependency`;
all 111 dependency entries in `package-lock.json` are marked development-only.

Every row below affects development/build tooling; none of these npm packages
is deployed as executable code in the Python image or browser assets:

| Locked package | Version | npm severity | Finding / dependency path |
| --- | --- | --- | --- |
| `brace-expansion` | 2.0.2 | High | Expansion/recursion CPU or memory denial of service ([advisory](https://github.com/advisories/GHSA-mh99-v99m-4gvg)) |
| `braces` | 3.0.3 | High | Nested-pattern stack exhaustion ([advisory](https://github.com/advisories/GHSA-vfj7-8cjw-p6xm)) |
| `chokidar` | 3.6.0 | High | Inherits `braces` finding through its watcher dependency tree |
| `fast-glob` | 3.3.3 | High | Inherits the `micromatch` / `braces` finding |
| `micromatch` | 4.0.8 | High | Inherits `braces` finding |
| `minimatch` | 9.0.5 | High | Regular-expression denial of service ([advisory](https://github.com/advisories/GHSA-7r86-cg39-jmmj)) |
| `nanoid` | 3.3.11 | High | Invalid-size generator loops and integer overflow ([advisory](https://github.com/advisories/GHSA-xwg4-73v4-xw9w)) |
| `picomatch` | 2.3.1 | High | Regular-expression denial of service; also glob method injection ([advisory](https://github.com/advisories/GHSA-c2c7-rcm5-vvqj)) |
| `postcss` | 8.5.6 | High | Source-map file disclosure; also conditional inline-CSS XSS ([file-read advisory](https://github.com/advisories/GHSA-6g55-p6wh-862q), [XSS advisory](https://github.com/advisories/GHSA-qx2v-qp2m-jg93)) |
| `postcss-selector-parser` | 6.1.2 | Moderate | Selector parsing CPU/stack exhaustion ([advisory](https://github.com/advisories/GHSA-rj75-hqrm-r3gf)) |
| `source-map-js` | 1.2.1 | High | Indexed source-map processing denial of service ([advisory](https://github.com/advisories/GHSA-68fv-2mgg-jv7q)) |
| `tailwindcss` | 3.4.18 | High | Direct build dependency; inherits watcher/glob dependency findings |

`npm audit --omit=dev --json` reports **0 findings**. The multi-stage Dockerfile
copies only generated static assets from the Node stage. Inspection confirmed
the Python runtime has no Node executable, npm executable or `/app/node_modules`;
the Tailwind result is an external stylesheet, not bundled npm JavaScript.
The PostCSS XSS condition involves untrusted CSS embedded into an HTML style
element; the checked-in stylesheet uses a separate `<link>` element.

Build risk remains: malicious CSS, patterns, source maps or repository inputs
can expose vulnerable tooling to denial of service or file disclosure. Keeping
these packages out of runtime does not make untrusted builds safe. The original
`.env` is excluded from the build context. Existing browser scripts loaded from
CDNs (Alpine, HTMX, Chart.js, Lucide), Python packages and base-image OS packages
are outside this npm audit; zero production npm findings is not an audit of all
runtime dependencies.

No dependency upgrades or lockfile changes were made. Some fixes fit existing
dependency ranges; npm proposes a major Tailwind 4 upgrade for other affected
chains. Dependency remediation remains a separate, reviewed follow-up.

## Audit findings and validation

The original configuration referenced absent PostgreSQL initialization SQL and
PostCSS files, lacked `.env.example`, ignored every `.env.*` file, and included
local secrets in the image build context. It exposed database/broker ports,
used fixed container names, hardcoded a localhost broker, and defined competing
Beat schedules with inconsistent alert task names, intervals and timezones.
Build-time static collection suppressed errors and required runtime secrets.
The image HTTP health check also applied to non-HTTP services under Docker image
format and was ignored by Podman's default OCI build format. Health checks now
live in Compose. No initialization SQL or PostCSS file was needed.

The Makefile now supports an overridable Compose command, quiet configuration
validation, Django checks, and Ubuntu's `python3` for environment auditing.
`requirements.txt` installs successfully without changes or new dependencies.

Files changed:

| Files | Reason |
| --- | --- |
| `.env.example`, `.gitignore`, `.dockerignore` | Document required settings, track the example, keep secrets out of builds |
| `Dockerfile` | Remove obsolete PostCSS reference, suppressed static collection and image-wide HTTP check |
| `podman-compose.yaml` | Remove absent SQL mount, fixed names, source mounts and database/broker port publishing; align service connections and health checks |
| `config/settings.py`, `config/celery.py` | Read the broker from configuration; keep both periodic tasks and timezone in one place |
| `config/tests.py` | Regress registered scheduled tasks, intervals, retention and timezone |
| `apps/ingest/tests.py` | Replace the stale mock with Celery publication mocking, verify real signed ingestion and rejected-signature side effects |
| `Makefile` | Support Compose overrides, quiet validation and noninteractive checks |
| `readme.md`, `docs/ENV.md`, this document | Make first startup explicit and document observed limitations |

Validation on 2026-10-16 used an isolated temporary checkout, generated disposable
secrets, project `siem-phase0`, fresh named volumes, and HTTP port 18080. The
repository's existing `.env` was not read, changed or included in images.

| Check | Result |
| --- | --- |
| Compose `config -q`, including Makefile target | Passed |
| All three application image builds and locked dependency installation | Passed |
| Django system checks, including Makefile target | Passed: no issues |
| Existing migrations against PostgreSQL 16.15 | All applied successfully |
| `collectstatic --noinput` | Passed: 171 files collected |
| Affected `AgentSignatureTests.test_valid_request` | Passed after reproducing the stale-target error |
| Full Django suite | All 38 tests passed |
| New Celery configuration regression tests | 3 passed; previously reproduced the missing retention schedule |
| PostgreSQL, Redis, web and worker health checks | Healthy; Beat running |
| HTTP `/health/`, `/landing/`, `/static/css/output.css` | All 200; health JSON is `{"status": "ok"}` |
| Worker ping, alert task through Redis, Django database result backend | Passed |
| Beat database schedule and scheduled alert dispatch | Both task entries enabled; alert dispatched |
| Persistence and networking | Four project-specific named volumes; only loopback HTTP published |
| Documented `siem-phase0 stop` / `up -d` | Passed; same named volumes retained, service health and HTTP recovered |
| Environment initialization example | Valid generated keys, mode 0600, existing temporary `.env` preserved |
| npm audit | 11 high + 1 moderate, all build/dev; omit-dev audit has 0 findings |

The signature test previously patched `apps.ingest.views.enrich_log_with_geoip`,
which the view no longer imports. The real path is API-key and HMAC validation,
then `ingest_fail2ban`, then the imported `enqueue_geoip_enrichment`, then
`apps.logs.tasks.enrich_log_with_geoip.delay` when GeoIP is enabled. The corrected
test enables GeoIP explicitly and mocks only task publication, so the authentic
decorators, parser, database insert and shared enrichment helper all execute.
It checks the created log and published log ID. Invalid-signature coverage also
checks that rejection creates no log and does not update the agent's last-seen
timestamp. No signature or authentication code was changed.

Remaining issues outside Phase 0 configuration repairs:

- The 12 build dependency findings above and the outdated Browserslist dataset
  remain. No dependency upgrades were attempted.
- Legacy `make seed` references an absent `seed_data` command. `make lint` and
  `make format` require Ruff/Black, which are absent from `requirements.txt`.
  The README's production `DEPLOYMENT.md` reference also points to a missing
  file. These are outside the local startup path.
- The remote machine still requires the documented cgroup workaround. No host
  settings or containers/volumes from other projects were changed.

No production models, migrations, authentication, crypto semantics or ingestion APIs were
modified. No automatic migrations, production deployment, commits or pushes
were performed. Existing development data and production behavior were not
tested; validation used only fresh SIEM data.
