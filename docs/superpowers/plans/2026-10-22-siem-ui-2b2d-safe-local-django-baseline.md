# UI-2b.2d: Safe local Django visual baseline

Date: 2026-10-22. Status: **BLOCKED: exact Python 3.12.15 acquisition unavailable**.
No Django environment or visual baseline has been created.

Preflight confirmed branch `refactor/siem-modernization`, HEAD
`70e8bcab1db8c8b687dd631dff0b7362ba2967aa`, and an initially clean working tree.
Correction preflight matched the same branch/HEAD, with only this explicitly
permitted untracked report present; tracked and staged diffs were empty.
Read root/docs AGENTS instructions, RTK instructions,
[local development](../../LOCAL_DEVELOPMENT.md), settings/database/initialization
and routes, representative core/dashboard/organization/alert security tests,
the UI-2b.2a/2b.2b reports and UI-2b.2c baseline requirements. No Podman or
cgroup investigation was resumed.

## What changed and actual verification

Only this report is added. No settings, fixtures, application code, models,
CSS, dependency manifests or runtime files were changed. The complete patch is
`/tmp/siem-ui2b2d-review.patch`; it contains this report only.

| Check executed | Result |
| --- | --- |
| Git branch/HEAD/initial status | Matched the approved baseline; clean. |
| Earlier standard-library runtime metadata probe (`python3 -I -B`) | `/usr/bin/python3` was **3.10.12**, without Django; no Python 3.12 in the checked PATH/project/active environments. Not a whole-machine inventory. |
| Current installed uv | **0.12.15**, Linux x86_64; offline bundled catalog has 3.12 releases through **3.12.14**, with no **3.12.15** entry. |
| Current Bubblewrap capability probe | **0.6.1**; synthetic standard-library probe passed outside the outer execution sandbox; details below. No package code ran. |
| Requirements and original served CSS SHA-256 | Recorded below; CSS matches the earlier frozen hashes. |

The project documents Python **3.12** and pins Django **5.2.8**. The available
system interpreter does not match that baseline. This is a targeted availability
result. No alternative Python installations, package caches, container runtimes
or unrelated software were investigated.

**No Django checks/tests, migrations, fixture setup/teardown, database-path or
external-configuration rejection tests ran. No CSS suite was rerun after the
stop gate. No browser inspection, screenshots or automated coverage exists.**
Dependency compatibility/closure has not been established; no PASS is claimed.

## Corrected Python acquisition gate

Required proposal: **CPython 3.12.15**, exact managed target
`cpython-3.12.15-linux-x86_64-gnu`. The earlier 3.12.12 proposal is withdrawn.
The project specifies Python 3.12 rather than that older patch release.
The installed uv supports exact requests and custom download catalogs, but its
bundled catalog cannot currently supply this target. No uv upgrade, alternate
runtime or version fallback is authorized. This local-only check establishes
neither upstream release availability nor its security/provenance claims.

Exact read-only command executed, exit 0 with **`[]`**:

```bash
rtk env -i PATH=/usr/bin:/bin LANG=C.UTF-8 /home/chris/.local/bin/uv --no-config --offline --no-cache python list --only-downloads --all-versions --show-urls --output-format json cpython-3.12.15-linux-x86_64-gnu
```

A second offline query for `3.12` confirmed the catalog's latest patch is
3.12.14. uv executable SHA-256:
`5d59bc45431db192c0a49a01c517041c3bd8778adb3fbc5195aaa025eec19e23`.
**STOP at this acquisition gate.** A separately reviewed exact 3.12.15 managed
archive URL, externally supplied SHA-256/provenance and compatible acquisition
recipe are still needed. No custom catalog was created or fetched.

## Dependency plan, pending separate approval

Proposed destination: a newly created, private
`/tmp/siem-ui2b2d-provision.XXXXXXXX/` directory. No existing environment is reused.
Use all **73 exact pins** from [requirements.txt](../../../requirements.txt),
SHA-256 `4f98eb184c5aa61254d54a82ff8bb048a5b91460cf21cb6932d24b7a89078e40`.
Build-tool proposal remains pip **25.3**, setuptools **80.9.0**, wheel **0.45.1**;
packaging **25.0** is already an application pin. No build tools are installed
globally and no dependency is resolved or added automatically.

1. **Acquire published artifacts without executing them.** After the Python
   blocker and approval, obtain release metadata and exact artifact files from
   their publisher endpoints. Record origin URL, filename, version, wheel tags/
   Requires-Python, externally supplied SHA-256 and metadata provenance. Verify
   every file against that external hash before use. Select compatible prebuilt
   CPython 3.12/Linux x86_64 wheels for the unchanged pins and build tools.
   Binary-only download (`--only-binary=:all: --no-deps`) may select wheels;
   acquire sdists as raw files, never through host-side pip metadata/build hooks.
   **django-allauth 0.60.1 requires an sdist build**; it is not a wheel download.
2. **Build only unavoidable, reviewed sdists inside the sandbox below.** Inspect
   their build requirements there. Use only the pinned, hash-verified build tools;
   missing requirements, native compilers or incompatible artifacts are blockers.
   No host `pip wheel`, automatic build isolation dependency install, compiler
   installation or opportunistic dependency resolution is permitted.
3. **Install wheels offline into the disposable runtime venv.** Use only approved
   compatible published wheels plus explicitly reviewed locally built wheels,
   with `--no-index --only-binary=:all: --no-deps --require-hashes` and a derived
   lock retaining all 73 exact pins. No sdist enters this installation step.
   Run dependency checks and compare installed versions with the pins; stop on
   missing/incompatible dependencies. Neither compatibility nor closure is proven.

Keep **published-artifacts.sha256** and publisher metadata separate from
**built-wheels.sha256**. A local wheel receipt must link its generated hash to
the published sdist hash, runtime identity, build-tool hashes, sandbox command
and build log. Locally computed wheel hashes are not publisher-supplied hashes.
Retain approved inputs/outputs for offline reuse; no artifacts or locks were
generated at this correction checkpoint.

## Source-build isolation: verified mechanism, future runtime still gated

A venv, `pip --isolated`, temporary cwd and `env -i` do **not** provide OS
isolation. Bubblewrap **0.6.1** is already available. Its initial probe failed
inside the outer sandbox with `NETLINK_ROUTE ... Operation not permitted`.
The same synthetic probe passed with execution permission outside that outer
sandbox. It executed only host Python 3.10 standard-library assertions:

- Explicit user/PID/network/IPC/UTS namespaces; **UID 1000 / GID 1000**,
  capabilities zero and `NoNewPrivs=1`; parent-death cleanup and a new session.
- Different network namespace inode, only interface `lo`; connection to reserved
  documentation address `192.0.2.1` failed with **ENETUNREACH (101)**.
- Synthetic input and root writes rejected with EROFS; `/home`, `/etc`, `/run`
  and `/mnt` absent. Only synthetic output and disposable scratch writes succeeded.

No source distribution, pip, application settings or database was executed.
This proves a usable mechanism, **not** an already verified 3.12.15 build layout.
Before any build, repeat those assertions with the exact reviewed mount set:

| Sandbox access | Minimum planned contents |
| --- | --- |
| Read-only `/runtime` | Verified managed CPython 3.12.15 and its standard library. |
| Read-only loader/libraries | Only required host ELF loader/shared libraries, resolved and reviewed before launch; no host Python package tree. |
| Read-only `/inputs` | One verified `django-allauth-0.60.1` sdist and pinned, hash-bearing build-tool lock. |
| Read-only `/build-tools` | Only verified wheels for the four explicit build-tool pins. |
| Writable tmpfs `/work`, `/tmp` | Fresh build venv, extracted source and scratch; discarded afterwards. |
| Writable `/out` | New private mode-0700 host output directory; expected single `django_allauth-0.60.1-py3-none-any.whl`. Reject unexpected outputs. |
| Private `/proc`, `/dev` | PID-namespace proc mounted read-only; minimal synthetic devices, no host device tree or sockets. |

Use `--unshare-user --unshare-pid --unshare-net --unshare-ipc --unshare-uts`,
`--uid 1000 --gid 1000 --cap-drop ALL --clearenv --new-session --die-with-parent`,
read-only binds and a read-only root. No host home, checkout, `/etc`, credentials,
environment secrets, existing venv/site-packages, caches, sockets, volumes or
databases are mounted. Do not enable host networking or optional namespace
fallbacks. The offline build runs from `/work` with fixed PATH/locale and no
inherited configuration. These are **inner sandbox commands only**, not host
commands or an approved runnable launcher:

```bash
/runtime/bin/python3.12 -I -m venv /work/build-env
/work/build-env/bin/python -I -m pip --isolated install --no-index --only-binary=:all: --no-deps --require-hashes --find-links /build-tools -r /inputs/build-tools.lock
/work/build-env/bin/python -I -m pip --isolated wheel --no-index --no-deps --no-build-isolation --wheel-dir /out /inputs/django-allauth-0.60.1.tar.gz
```

`--no-build-isolation` here selects explicit preinstalled build tools **inside
the OS sandbox**. It does not establish that sandbox. A reviewed launcher and
the exact 3.12.15 runtime/library closure remain unavailable. **STOP** on failed
namespace/filesystem/egress assertions or missing artifacts/build requirements;
do not build on the normal host. No cgroup/system/container changes are needed
or authorized by this strategy.

## Next runtime gate, after provisioning and review

Prepare an allowlisted copy from the approved Git commit, outside the checkout:
only required Python modules/migrations, templates and original static assets.
Exclude `.env`, databases, uploads/media, logs, collected static, Git metadata,
credentials, sockets and volumes. Normal `config.settings` reads `.env`;
`config.__init__` also initializes Celery. Standalone settings must avoid the
normal settings import, reject inherited external configuration, preserve
authentication/session/CSRF/permission middleware and mock task publication,
notifications, request-access Discord delivery and enrichment before setup.
Use locmem email/cache, no workers/Beat/Redis, and fail unexpected outbound I/O.

Generate synthetic Django/Fernet keys and passwords only inside the disposable
environment. Validate database paths under a fresh private run directory and
reject existing files before any migration. Test path escape/symlink/existing-DB
rejection, external configuration rejection, fixture setup/teardown, Django
system checks and the compatible existing security tests before any launch.
This configuration and its controls are **not implemented or verified**.

Fixture plan: two organizations; anonymous visitor, ordinary authenticated user,
owner, analyst, readonly member and superuser; empty/populated logs, alerts,
agents and inventory; long valid names and invalid forms. Reuse Django in-code
`TestCase` patterns, including `Client(enforce_csrf_checks=True)` and mocks.
Use only `example.com`, `.invalid` names and documentation IP ranges. No exports,
real agent installation, ingestion or permission changes.

Intended listener: **127.0.0.1:18080 only**, with local ALLOWED_HOSTS. Windows
browser target: `http://127.0.0.1:18080/landing/`. WSL localhost forwarding,
reachable clients and exposure are **UNVERIFIED**; do not assume loopback alone
proves isolation. Verify them before requesting separate launch approval. Stop
if reaching Windows requires a broader bind, firewall change or port exposure.
No server, host listener or Windows connectivity probe was started. The sandbox
negative egress assertion above did not create an external connection.

## Manual baseline after the launch gate

Before navigation, enforce denial of external browser resources (for example,
a test-only CSP response header), retain inline/local behavior, and verify the
browser request log. Do not rely on the Django server's network controls to
block requests made by the Windows browser. This policy is still unimplemented.

External resources found in current source: Alpine **3.x.x**, HTMX **1.9.10**,
Chart.js **4.4.1**, Lucide **latest**, Leaflet **1.9.4** CSS/JS, Carto tiles and
flagcdn images. CDN Tailwind is commented out. Blocking these leaves Alpine
dropdowns/cloak, HTMX updates, chart rendering, icons, map rendering/tiles and
flags **UNVERIFIED**. Preserve server-rendered forms/content and native public
`details` controls for inspection; no replacement libraries or redesign.

Inspect at **320, 375, 768, 1024, 1440px**, recording role, fixture state, browser
version, viewport/zoom, commit and CSS hashes beside manual screenshots:

| Actual route | States |
| --- | --- |
| `/landing/` | Anonymous, member and superuser. |
| `/login/`, `/request-join/` | Initial/invalid; authenticated request access too. |
| `/dashboard/`, `/logs/`, `/dashboard/inventory/` | Empty/populated and long content. |
| `/alerts/rules/`, `/alerts/history/` | Authorized roles, empty/populated; existing invalid rule form. |
| `/org/settings/keys/`, `/org/settings/agents/` | Permitted manager and readonly, empty/populated. |

Check navigation, overflow, typography, buttons, cards, forms, keyboard focus and
responsive behavior. Do not execute displayed installation commands. Treat
library-dependent behavior separately; manual screenshots are not automated
coverage. Serve the original assets without a CSS build or shared static collection.

| Original served asset | SHA-256 at approved HEAD and current checkout |
| --- | --- |
| `static/css/output.css` | `dacc111d9b695b9e0083061a6b568a3ac5ee454d3a3c7719f695eccd640aa3cf` |
| `static/css/public-landing.css` | `dee1228e64907673e12ffc5ed663a65054b4da4e4ac071389d1221801ec49f99` |
| `static/css/public-auth.css` | `c6622c3ca4c6ea1804bbb033166d68a3536c9860d2332e49074f26e9ed7f92f6` |

How to review now: inspect the patch, repeat `rtk git diff --check` and the
requirements/CSS hashes. Document/patch verification is separate from Django
tests. What is now possible: review a dependency-only provisioning step and the
concrete Windows-browser route checklist. **The application is not ready to run.**

No installation/download, existing DB access, normal settings import, migrations,
server startup, CSS reconciliation, staging, commit, push, merge or deployment
occurred. **STOP for independent review; provisioning and server launch require
separate approval.**
