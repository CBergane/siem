# SIEM UI-2b.2c: Isolated browser and Django visual baseline infrastructure

Investigation date: **2026-10-22**; filename retains the requested checkpoint date.
Repository: `CBergane/siem`. Branch: `refactor/siem-modernization`.
Approved and unchanged HEAD: `8a190038339912ed2b826201d36aaba443c2aad9`.

**Current status: BLOCKED after explicit provisioning approval.** The mandatory
resource-limit preflight failed before acquisition. The approved commands remain
unexecuted: no image pull, PyPI download, virtualenv, package installation or
Chromium launch. See section 15 for the exact failure and separate remedy proposal.
Django visual checks, screenshots and computed styles remain **UNVERIFIED**.
No application started or database was opened. This report does not establish a
visual baseline or authorize CSS reconciliation.

## 1. Preflight, reading and scope

The original investigation's preflight passed before any repository write:

```text
rtk git branch --show-current
refactor/siem-modernization
rtk git rev-parse HEAD
8a190038339912ed2b826201d36aaba443c2aad9
rtk git status --porcelain=v1 --untracked-files=all
<empty>
```

The investigation covered the [UI-2a architecture audit](2026-10-21-siem-ui-2a-css-architecture-build-audit.md),
[UI-2b tooling report](2026-10-21-siem-ui-2b-css-build-isolation-implementation.md),
[UI-2b.1 inventory](2026-10-21-siem-ui-2b1-locked-builder-reproduction.md),
[UI-2b.1b provisioning evidence](2026-10-21-siem-ui-2b1b-locked-builder-provisioning-verification.md),
[UI-2b.2a authentication isolation and browser procedure](2026-10-21-siem-ui-2b2a-source-isolation-visual-baseline.md),
and [UI-2b.2b landing parity and dependency matrix](2026-10-21-siem-ui-2b2b-landing-source-projection-parity.md).
Also inspected: root/docs working agreements, RTK instructions,
`docs/LOCAL_DEVELOPMENT.md`, Django settings/initialization/URLs, representative
core/dashboard/organization/alert tests and model fields, enrichment signals,
notification code, base/dashboard templates, Dockerfile, Compose, `.dockerignore`,
and Python/npm dependency manifests. Existing `.env` contents were not read.

The source findings governing this checkpoint are:

- Application pages use the historical `output.css`; landing adds a second full
  bundle, including another reset, globals and 77 additional utility classes.
  Auth pages add a scoped component overlay. Current whole-input compilation
  would change that effective contract.
- Authentication source reproduces its served bytes. Landing source reproduces
  only the scoped component projection; it cannot replace the full landing asset.
  Those earlier passing checks are historical evidence, not fresh browser tests.
- Landing contributes body typography, transitions, cloak behavior, gradients,
  animations and utilities affecting inherited authenticated navigation.
  Shared output currently omits several authored application styles. Preserve
  both the effective declarations and their current absence during comparison.
- Normal settings read `.env`, select a database from `DATABASE_URL`, configure
  a Redis broker and require webhook encryption configuration. They are unsuitable
  as the test entry point. Normal Docker builds also rebuild tracked shared CSS.

Scope reaches this report only. No callers, application tests, fixtures, exports,
settings, manifests, templates, navigation or build wiring need edits at this gate.
No reset, clean, restore, stash, staging, commit, push, merge or deployment ran.

## 2. Available local runtime/browser inventory

This was a targeted inventory, not a whole-machine absence claim. Checks used
PATH, conventional environment/browser-cache locations, relevant uv cache names,
native local image metadata and three offline image metadata probes. No other
project source, running service, container volume, database or remote engine was
inspected. No package-cache installation or extraction occurred.

| Resource | Fresh observation |
| --- | --- |
| Host | Ubuntu 22.04.5 LTS; Linux x86_64; WSL2 kernel `6.18.54.1-microsoft-standard-WSL2`; glibc 2.35. |
| System Python | `/usr/bin/python3`, 3.10.12; no Django, Playwright or Selenium module. |
| Existing uv Python | 3.11.16 and 3.13.15; neither has Django, Playwright or Selenium. No active virtualenv/Conda environment. |
| Conventional virtualenvs | Checkout `.venv`, `venv`, `env`, and user `.venvs`/`.virtualenvs` absent. |
| Relevant uv cache | Django **5.2.17**, different from required **5.2.8**; Playwright **1.63.0**, pyee **13.0.1**, and greenlet **3.5.6** for CPython 3.13. Cached distributions are not a prepared application environment. |
| Browser executables | Chromium, chromium-browser, Google Chrome, Firefox and Playwright absent from PATH. No browser connector tool exposed. |
| Browser locations | User `ms-playwright` and Puppeteer caches, `/opt/google/chrome`, `/opt/microsoft/msedge`, `/usr/lib/chromium` and `/usr/lib/firefox` absent; no browser-path environment overrides. |
| Node/CSS resources | Node v24.21.0; retained `/tmp/siem-ui2b1b-locked-builder/builder/node_modules` exists. It supplies CSS tools, not a Django/browser runtime. Its full fingerprint was not revalidated or compiler invoked here. |
| Host fonts | Fontconfig 2.13.1-4.2ubuntu5; DejaVu core 2.37-2build1; Ubuntu/DejaVu families listed by `fc-list`. Liberation has no installed version and Noto Color Emoji is absent. No browser font selection was measured. |
| Engines | No Docker executable. Native `/usr/bin/podman --remote=false` reads the local store; alternate PATH Podman client was not used. |
| Cached images | Eleven entries: two application images, a Python dependency layer, two Node dependency layers, and Python/Node/Redis/PostgreSQL/Alpine/nginx bases. No prepared Playwright/browser image listed. |
| Repository test infrastructure | Django `TestCase` suites with in-code synthetic setup and mocks; Node built-in CSS suites. No browser test framework/configuration, isolated Django settings module, or standalone fixture file found in the inspected repository paths. |

Three image probes ran with `--pull=never --network=none --read-only
--image-volume=ignore --cap-drop=all --security-opt=no-new-privileges`, a 32 MiB
temporary filesystem, 256 MiB memory, one CPU and 64 PID limits. The entry point
was `/usr/bin/env -i ... python -I -c <metadata-only probe>`; no host files,
source, home, secrets, sockets or volumes were mounted. No application module
was imported or application entry point run.

| Probed immutable local image ID | Result |
| --- | --- |
| `632276396f33eb1b2936f698860a9abe0f10a4826c9699a883f305aefb4e464e` | Python 3.11.16; only packaging 26.3, pip 24.0, setuptools 79.0.1 and wheel 0.46.3; no Django/automation/browser found. |
| `8df500b154240ccab3b3534b6dc15579f3637e04b553c69f0ff1a6dbe1db4cef` | Same package/module result; no accessible conventional browser cache. |
| `4d541209077417258c29ce424a3443f51830ace87db52823eb8b78aae39126c3` | Same package/module result; no accessible conventional browser cache. |

The first native image-list attempt failed because the outer sandbox made
`/run/user/1000/libpod` read-only. The same local read succeeded with execution
permission outside that sandbox. Podman reported its cgroupfs fallback; no engine
configuration was changed. One final-image probe failed on permission to stat
`/root/.cache/ms-playwright`; the corrected probe records **INACCESSIBLE**, not
absent. That inaccessible cache is not evidence of a usable browser. These setup
errors are distinct from browser test failures: no browser test ran.

Retained evidence: [/tmp/siem-ui2b2c-evidence/inventory-summary.json](/tmp/siem-ui2b2c-evidence/inventory-summary.json),
[baseline file inventory](/tmp/siem-ui2b2c-evidence/baseline-files.json) and
[cached Playwright browser manifest](/tmp/siem-ui2b2c-evidence/playwright-browsers.json).
Image-probe output is in the session tool transcript; the JSON contains a summary,
not a claim to be its raw stdout. Temporary evidence can disappear after cleanup.

## 3. Provisioning decision and exact package contract

**The proposal below received explicit user approval after independent review.**
Its acquisition/install/browser commands have not executed: the newly required
resource preflight blocked execution first. The following plan is retained for
review and remains subject to its exact pins and safeguards.
An offline assembly cannot supply both the repository-pinned Django environment
and a browser from the inspected resources. Installing cached packages also needs
approval under this checkpoint; the different cached Django version is rejected.

Proposed installation: a dedicated temporary virtualenv inside the official
Playwright Python **`v1.63.0-noble`**, Linux/amd64, image. This avoids host apt,
host Python changes, production Docker builds and repairs to existing environments.
Only Chromium will execute; the upstream image may bundle other browser binaries.

Exact application package set: **all 73 `name==version` lines in the unchanged
[requirements.txt](../../../requirements.txt)** at the approved commit, SHA-256
`4f98eb184c5aa61254d54a82ff8bb048a5b91460cf21cb6932d24b7a89078e40`.
This defines every application version, including Django **5.2.8**, allauth
**0.60.1**, Celery **5.3.6** and WhiteNoise **6.6.0**; none will be upgraded.
Exact extra pins, in the disposable environment only:

| Package | Version | Purpose |
| --- | --- | --- |
| playwright | 1.63.0 | Browser automation; Django's existing test runner remains the framework. |
| pyee | 13.0.1 | Explicit Playwright dependency. |
| greenlet | 3.5.6 | Explicit Playwright dependency; select a wheel for the container interpreter. |
| pip | 25.3 | Pinned disposable installer. |
| setuptools | 80.9.0 | Pinned offline build backend for the existing allauth source distribution if needed. |
| wheel | 0.45.1 | Pinned disposable wheel builder. |

Expected Chromium and headless-shell version: **153.0.8010.12**, Playwright
revision **1243**. These values were read from the locally cached 1.63.0 manifest,
whose SHA-256 is `545d52f8382c391e605562c330e9c1c534a16045898203037a49bb8bd769a946`.
They are an acquisition constraint, not a publisher-authenticated browser result.

Remote image/tag existence, its digest, its Python patch version and release
availability of these package pins have **not** been checked: the failed resource
preflight prevented the approved network activity. Acquisition must stop on any missing
release, incompatible wheel, different browser manifest/version or incomplete
dependency set. Do not substitute another version, resolve extra dependencies,
upgrade Django, use host packages or run `install-deps` as a fallback.

## 4. Reviewed provisioning commands — approved, execution blocked

The user's explicit provisioning approval covers the following preparation,
official image acquisition, exact-version artifact acquisition and offline
installation. The mandatory resource preflight blocked all of these commands.
The authorization does not cover
any other endpoint, package, source build, apt action, image build or service.
Run from this repository. A fixed new directory deliberately fails if it exists.
No repository dependency file is written. Execute the Bash blocks in order in
one fail-fast Bash session, started with `rtk bash --noprofile --norc -euo pipefail`.
Create the downloader between preparation and acquisition as specified below;
any failed command terminates the sequence.

```bash
rtk mkdir -m 700 /tmp/siem-ui2b2c-provision
rtk git show 8a190038339912ed2b826201d36aaba443c2aad9:requirements.txt > /tmp/siem-ui2b2c-provision/application.txt
rtk python3 - <<'PY'
import hashlib, pathlib
p = pathlib.Path('/tmp/siem-ui2b2c-provision')
data = (p / 'application.txt').read_bytes()
assert hashlib.sha256(data).hexdigest() == '4f98eb184c5aa61254d54a82ff8bb048a5b91460cf21cb6932d24b7a89078e40'
extra = 'playwright==1.63.0\npyee==13.0.1\ngreenlet==3.5.6\npip==25.3\nsetuptools==80.9.0\nwheel==0.45.1\n'
(p / 'pins.txt').write_text(data.decode() + extra)
(p / 'auth.json').write_text('{}\n')
PY
rtk /usr/bin/podman --remote=false pull --platform=linux/amd64 --tls-verify=true --authfile=/tmp/siem-ui2b2c-provision/auth.json mcr.microsoft.com/playwright/python:v1.63.0-noble
rtk /usr/bin/podman --remote=false image inspect --format '{{.Id}}' mcr.microsoft.com/playwright/python:v1.63.0-noble > /tmp/siem-ui2b2c-provision/image-id.txt
rtk /usr/bin/podman --remote=false image inspect --format '{{json .RepoDigests}}' mcr.microsoft.com/playwright/python:v1.63.0-noble > /tmp/siem-ui2b2c-provision/image-digests.json
```

The image is version-tagged at acquisition because an authenticated immutable
digest is unavailable offline. Podman verifies the OCI content digests over TLS;
record the resolved ID/digests and use **only that local ID** below and for later
runs. Do not repeatedly resolve the tag. Tag mutability remains a provenance
limitation; digest recording does not provide an independent publisher signature.

Save this exact proposed artifact downloader as
`/tmp/siem-ui2b2c-provision/download.py` after approval. It only reads the pins and
writes that directory. Network access is through its two exact HTTPS hostnames;
proxies and redirects are disabled. Every selected artifact must match the
SHA-256 supplied by its version-specific PyPI JSON response. Wheels are selected
for the actual container interpreter. Only the already pinned allauth may use
a source distribution; its build occurs later without network.

```python
import hashlib, json, pathlib, re, urllib.parse, urllib.request
from pip._vendor.packaging.tags import sys_tags
from pip._vendor.packaging.utils import parse_wheel_filename

root = pathlib.Path('/work')
wheels = root / 'wheels'
wheels.mkdir()
tags = set(sys_tags())
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise RuntimeError('Unapproved redirect')
client = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
def fetch(url):
    u = urllib.parse.urlsplit(url)
    assert u.scheme == 'https' and u.hostname in {'pypi.org', 'files.pythonhosted.org'}
    assert not u.username and not u.password and u.port in (None, 443)
    with client.open(url, timeout=90) as response:
        body = response.read(128 * 1024 * 1024 + 1)
    assert len(body) <= 128 * 1024 * 1024
    return body
locked, receipt = [], []
for pin in (root / 'pins.txt').read_text().splitlines():
    assert re.fullmatch(r'[A-Za-z0-9_.-]+==[A-Za-z0-9_.+-]+', pin), pin
    name, version = pin.split('==')
    metadata_bytes = fetch(f'https://pypi.org/pypi/{name}/{version}/json')
    metadata = json.loads(metadata_bytes)
    assert metadata['info']['version'] == version
    (root / f'{name}-{version}.pypi.json').write_bytes(metadata_bytes)
    choices = []
    for item in metadata['urls']:
        if item.get('yanked'):
            continue
        filename = item['filename']
        assert pathlib.Path(filename).name == filename
        if filename.endswith('.whl'):
            if parse_wheel_filename(filename)[3] & tags:
                choices.append((0, filename, item))
        elif name.lower() == 'django-allauth' and item['packagetype'] == 'sdist':
            choices.append((1, filename, item))
    assert choices, f'No approved compatible artifact: {pin}'
    _, filename, item = sorted(choices, key=lambda x: x[:2])[0]
    body = fetch(item['url'])
    digest = hashlib.sha256(body).hexdigest()
    assert digest == item['digests']['sha256'], filename
    (wheels / filename).write_bytes(body)
    locked.append(f'{pin} --hash=sha256:{digest}')
    receipt.append({'pin': pin, 'url': item['url'], 'file': filename,
                    'bytes': len(body), 'sha256': digest})
(root / 'locked.txt').write_text('\n'.join(locked) + '\n')
(root / 'bootstrap.txt').write_text('\n'.join(
    line for line in locked if line.split('==')[0] in {'pip', 'setuptools', 'wheel'}
) + '\n')
(root / 'downloads.json').write_text(json.dumps(receipt, indent=2) + '\n')
```

Execute acquisition and installation with the following exact command shapes.
The helper merely supplies repeated sandbox flags; no Compose or application
entry point is invoked. The first run's network is used only by `download.py`.
All installation runs have `--network=none`. Set no inherited credential,
proxy, Python-path, pip-index or project environment variables inside the image.

```bash
UI2C_IMAGE=$(rtk proxy cat /tmp/siem-ui2b2c-provision/image-id.txt)
UI2C_UID=$(rtk proxy id -u)
UI2C_GID=$(rtk proxy id -g)
rtk test "$UI2C_UID" -ne 0
ui2c_provision_run() {
  rtk /usr/bin/podman --remote=false run --rm --interactive --pull=never \
    --network="$1" --read-only --image-volume=ignore --cap-drop=all \
    --userns=keep-id --user="$UI2C_UID:$UI2C_GID" \
    --security-opt=no-new-privileges --pids-limit=256 --memory=2g --cpus=2 \
    --tmpfs=/tmp:rw,nosuid,nodev,size=1g \
    --volume=/tmp/siem-ui2b2c-provision:/work:rw --workdir=/work \
    --entrypoint=/usr/bin/env "$UI2C_IMAGE" -i \
    PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 TZ=UTC \
    PYTHONDONTWRITEBYTECODE=1 PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    XDG_CACHE_HOME=/tmp/ui2c-cache XDG_CONFIG_HOME=/tmp/ui2c-config "${@:2}"
}
ui2c_provision_run slirp4netns python3 /work/download.py
ui2c_provision_run none python3 -c 'import hashlib,json,pathlib; p=pathlib.Path("/work"); rows=json.loads((p/"downloads.json").read_text()); assert {r["file"] for r in rows} == {f.name for f in (p/"wheels").iterdir()}; assert all(hashlib.sha256((p/"wheels"/r["file"]).read_bytes()).hexdigest() == r["sha256"] for r in rows)'
ui2c_provision_run none python3 -m venv /work/venv
ui2c_provision_run none /work/venv/bin/python -m pip --isolated install --no-index --find-links=/work/wheels --require-hashes --no-deps -r /work/bootstrap.txt
ui2c_provision_run none /work/venv/bin/python -m pip --isolated install --no-index --find-links=/work/wheels --require-hashes --no-deps --no-build-isolation -r /work/locked.txt
ui2c_provision_run none /work/venv/bin/python -m pip --isolated check
```

Before bootstrap installation, verify the wheel directory against every
`downloads.json` entry and reject extra files; install only from this freshly
created directory. Preserve the downloader, pins, lock, receipts, command logs
and hashes. Bootstrap artifacts use a hash-locked subset of the same acquisition
receipt. No package-manager dependency resolution,
build isolation, update check, shared cache or implicit download is allowed.
`pip check` failure requires a revised exact proposal and approval, not another
installation command. Do not execute project setup, migrations or tests during
provisioning.

After offline installation, verify actual Python/package versions and installed
Playwright browser-manifest bytes against the acquisition constraints:

```bash
ui2c_provision_run none /work/venv/bin/python - <<'PY'
import hashlib, importlib.metadata, json, pathlib, sys
import playwright
p = pathlib.Path('/work')
assert sys.version_info[:2] == (3, 12), sys.version
versions = {}
for pin in (p / 'pins.txt').read_text().splitlines():
    name, expected = pin.split('==')
    actual = importlib.metadata.version(name)
    assert actual == expected, (name, actual, expected)
    versions[name] = actual
manifest = pathlib.Path(playwright.__file__).parent / 'driver/package/browsers.json'
assert hashlib.sha256(manifest.read_bytes()).hexdigest() == '545d52f8382c391e605562c330e9c1c534a16045898203037a49bb8bd769a946'
(p / 'environment.json').write_text(json.dumps({
    'python': sys.version, 'packages': versions,
    'python_executable_sha256': hashlib.sha256(pathlib.Path(sys.executable).read_bytes()).hexdigest(),
    'browser_manifest_sha256': hashlib.sha256(manifest.read_bytes()).hexdigest(),
}, indent=2) + '\n')
PY
```

Record
image OS/package inventory, browser executable hashes and `--version`, font
package versions and font-file hashes. Perform one isolated `about:blank` launch
with service workers blocked and Chromium sandboxing enabled, without application
source or any URL navigation. A missing browser, manifest mismatch, host-library
failure or sandbox restriction stops preparation. Do not disable sandboxing,
add privileges or install more dependencies as a fallback. Browser-launch command:

```bash
ui2c_provision_run none /work/venv/bin/python -c 'from playwright.sync_api import sync_playwright; p=sync_playwright().start(); b=p.chromium.launch(headless=True, chromium_sandbox=True); assert b.version == "153.0.8010.12", b.version; c=b.new_context(service_workers="block"); c.new_page().goto("about:blank"); print(b.version); b.close(); p.stop()'
```

The helper runs every command under the explicit non-root UID/GID, including the
browser probe. Require `UI2C_UID` to be nonzero before using it. The rootless Podman
engine alone does not make the image's root UID an unprivileged Chromium user.

## 5. Network, provenance, resources and disposable locations

Approved-source proposal: official Microsoft image at
`mcr.microsoft.com/playwright/python:v1.63.0-noble` and its Microsoft registry
blob-delivery endpoints; exact PyPI release metadata at
`https://pypi.org/pypi/<pin-name>/<pin-version>/json`; selected artifact URLs on
`https://files.pythonhosted.org/` recorded in those responses. No CDN frontend
libraries, map tiles, flags, production URLs or advisory feeds are included.

PyPI transfers enforce hostname/scheme restrictions in the client and reject
redirects. Image transfer uses Podman's registry/TLS verification and an explicit
empty authentication file, with no login. **No firewall destination allowlist is
currently established for image acquisition.** The user's explicit approval accepts
that limitation for the documented acquisition endpoints. No DNS/CDN IP pinning,
publisher signature or independent supply-chain
attestation is claimed. TLS plus registry digests and PyPI release hashes establish
transport/content integrity relative to those publishers' services, not separate
release authentication. Local cached package metadata is only a planning input.

All installation, validation and future browser execution will be network-disabled
at the container boundary. No host ports, host network, container-engine socket,
host home, registry credentials, `.env`, customer files or application database
mounts are allowed. Source and artifacts will be the only later mounts, using
separate read-only source/runtime and writable evidence/data paths.

Disposable installation root: `/tmp/siem-ui2b2c-provision/`; `/work/venv` inside
the pinned image. Future separate runs: fresh `/tmp/siem-ui2b2c-run-*` directories.
For browser execution select numeric host UID/GID with `--userns=keep-id --user
<uid>:<gid>`, giving access only to the dedicated owned directories; record the
expanded numbers. If this host/image cannot support the sandbox under that user,
stop for a revised proposal. Do not change host/engine security configuration.

Resource estimates, **not measured downloads or guarantees**: reserve 12 GiB
disk for the multi-browser upstream image, package artifacts, virtualenv and
review evidence; image transfer may be 2–4 GiB and package transfer 150–400 MiB.
Allow a further 1 GiB per complete screenshot run, depending on fixture matrix.
Provisioning cap: 2 CPU, 2 GiB RAM, 256 PIDs, 1 GiB temporary filesystem per
container. Future single-worker browser run: 2 CPU, 4 GiB RAM, 512 PIDs,
512 MiB shared memory. Expect minutes for acquisition and tens of minutes for
the full capture matrix. Fail if enforced limits cannot be provided; no automatic
`--cgroups=disabled` fallback. No existing container/environment is modified.

## 6. Planned isolated Django architecture

**PROPOSED, not implemented at this approval gate.** Once a compatible approved
runtime exists, the smallest harness is one focused Django `StaticLiveServerTestCase`
module using Python Playwright, plus standalone test settings and in-code fixtures
under `scripts/`. Use Django's existing runner rather than adding pytest or a
separate test platform. No production module/settings edit is needed.

Prepare an allowlisted copy of committed Python app/config modules, migrations,
templates and static files. Exclude `.env`, databases, media, collected static,
Git configuration/remotes, credential files and ignored content. Mount that copy
read-only, not the actual checkout. Standalone test settings must not import
`config.settings` or read dotenv files. Preserve the relevant installed-app,
middleware, template, authentication and URL contracts from inspected source.

Before `django.setup()` assert the settings identity and sanitized source path;
reject inherited database/broker/webhook variables. Set a synthetic Django key
and synthetic Fernet key generated for this run. Explicit database and `TEST.NAME`
must resolve beneath a new mode-0700 run directory and must not exist before
creation. Use SQLite only, no `--keepdb`, and let the test runner migrate only
that new test database. This says nothing about PostgreSQL-specific correctness.

Use locmem caches/email, `memory://` broker, in-memory Celery results, empty Beat
schedule, disabled IP/Geo enrichment and notifications, local-only allowed hosts,
and disposable media/static roots. Memory transport/eager settings alone are
insufficient: patch task publication, enrichment, notification service calls and
the request-access Discord helper before fixture creation, and fail unexpected
server-side outbound attempts. Keep the private network namespace as a second
barrier. Do not run workers, Beat, Redis, Cloudflare, GeoIP lookups or external
APIs. Keep CSRF/session/authentication behavior enabled; do not relax application
permission checks to reach pages.

Bind the test server to loopback only inside the same private network namespace
as the browser, with no published ports. Use staticfiles finders to serve the
unchanged assets; do not collect into an existing static root or run a Tailwind
build. Assert requested CSS response bytes/hashes, as well as source hashes.

## 7. Synthetic fixture strategy

Reuse setup patterns, not database exports, from `PublicLandingPageTests`,
`PublicAccessPresentationTests`, `PublicLoginBehaviorTests`,
`PublicRequestAccessBehaviorTests`, dashboard inventory tests, organization settings
authorization tests and alert authorization tests. Some existing tests use public
IPs or notification strings unsuitable for this fixture; do not copy them.

Fixture ID proposal: `ui2b2c-synthetic-v1`, with a serialized fixture manifest and
SHA-256. Fixed UUIDs/IDs where supported, fixed ordering, fixed seeded timestamps
around `2026-10-21T12:00:00Z`, and deterministic post-creation timestamp updates
for `auto_now_add` fields. Freeze Django's observed clock and browser Date at the
same instant while allowing startup timers to work; document any timer controls.

Create two synthetic organizations, owner/analyst/readonly members, an ordinary
member and a superuser, plus long but field-valid account/organization labels.
Use `example.com`/`.invalid` domains and RFC 5737 address ranges `192.0.2.0/24`,
`198.51.100.0/24`, `203.0.113.0/24`; no customer identifiers. Seed logs, aliases,
inventory snapshots, agents, rules, history and disabled notification channels.
All keys/passwords must be disposable synthetic values; mask one-time agent/key
values in published evidence. Do not invoke an agent installer or send ingest data.

Provide explicit empty, populated and long-content cases, field/non-field errors,
request-access success/duplicate/rate-limit messages, denied role states and
representative table pagination. Authenticate via existing Django test-client
sessions for ordinary page captures; exercise real synthetic login submissions
separately. No production session cookies. Report which state transition created
each screenshot; client-side injected loading/errors must be labelled simulated.

## 8. Route and responsive coverage — no browser execution

Routes below are read from `config/urls.py` and app URLconfs. Organization settings
has individual keys/agents/install routes; do not invent `/org/settings/`.
`/organizations/` and `/agents/` are placeholders and do not substitute for settings
or agent management.

Every row is **UNVERIFIED at all five widths: 320, 375, 768, 1024, 1440 px**.
Use height 900, DPR 1 and the same recorded browser/fonts for each later run.

| Route / URL name | Required role and representative states | Executed |
| --- | --- | --- |
| `/landing/` — `landing` | Anonymous, member, superuser; short/long account text; native public disclosure and inherited application navigation. | 0 |
| `/login/` — `login` | Anonymous initial, required-field errors, invalid synthetic credentials, focus/remember-me; authenticated redirect separately. | 0 |
| `/request-join/` — `request_join` | Anonymous and member; initial, invalid, success, duplicate pending, rate limited; inherited navigation when authenticated. | 0 |
| `/dashboard/` — `dashboard:overview` | Member; empty/populated/long content; loading/error variants only where existing behavior supports them. | 0 |
| `/logs/` — `logs:list` | Member; empty/populated, filters, long hosts/reasons, table scrolling/pagination. | 0 |
| `/dashboard/inventory/` — `dashboard:inventory_overview` | Member; empty/populated/long inventory values, raw sanitized JSON, filters/history. | 0 |
| `/alerts/history/` — `alerts:alert_history` | Member/readonly; empty/populated history and acknowledgement states. | 0 |
| `/alerts/rules/` — `alerts:alert_rules_list` | Owner/analyst/readonly as permitted; empty/populated/long descriptions. | 0 |
| `/alerts/rules/create/<synthetic-org-uuid>/` — `alerts:create_alert_rule` | Authorized member; initial/invalid rule form; existing denied responses separately. | 0 |
| `/org/settings/keys/` — `org_settings_keys` | Owner/permitted manager and readonly; empty/populated, masked synthetic key state. | 0 |
| `/org/settings/install/` — `org_settings_install` | Authorized member; installation instructions displayed only. | 0 |
| `/org/settings/agents/` — `org_settings_agents` | Owner/permitted manager and readonly; empty/populated/long labels, masked synthetic secret state. | 0 |

No screenshot or computed-style evidence exists for this checkpoint. The required
additional preferences/interactions are also wholly **UNVERIFIED**: light/dark,
normal/reduced motion, Tab/Shift-Tab/Enter/Space/Escape, focus visibility/return,
dropdowns, Alpine initialization and cloak, map/chart bounds, loading/error states,
200% zoom and reflow. No current UI defect is declared observed without execution.

## 9. Browser controls, evidence schema and functionality boundary

For each future run create a fresh nonpersistent browser context/profile with
service workers blocked, timezone UTC, locale en-US, DPR 1 and fixed viewport.
Install routing/listeners before the first page: allow the exact test-server
scheme/host/port only, reject other origins, WebSockets and third-party requests,
and record URL, resource type, reason and outcome. A private `--network=none`
container prevents browser background traffic from reaching external services;
browser routing alone is insufficient. Retain console, page errors, failed requests
and relevant server errors. Never capture request cookies or secret headers.

Current external dependencies include Alpine `3.x.x`, HTMX 1.9.10, Chart.js 4.4.1,
Lucide `latest`, Leaflet 1.9.4 CSS/JS, Carto map tiles and flagcdn images. They are
not local assets. Block them by default. CDN Tailwind in `base.html` is commented
out, not an active dependency. No CDN acquisition is proposed in section 4.

First capture the real **blocked-library** behavior. Native public `<details>`
and server-rendered controls can be tested without pretending Alpine initialized.
Absent Chart/Leaflet means container/fallback evidence only, not working charts or
maps. If reviewed local real libraries are later supplied, label that execution
mode and record their version/hashes. Locally fulfilled mocks are a separate
**stubbed** mode; never report them as real Alpine/chart/map/integration behavior.
Unpinned Alpine/Lucide remote URLs cannot define a deterministic live-CDN baseline.

Artifact name contract, outside served directories:

```text
<run>/artifacts/<page>__<role>__<fixture-state>__w<width>__<scheme>__<motion>__<library-mode>__<interaction>/viewport.png
<same-directory>/full-page.png
<same-directory>/computed.json
<same-directory>/events.json
<run>/manifest.json
<run>/results.json
<run>/existing-defects.json
```

Each completed check must contain route/URL name, expected/actual response,
state, role, viewport/height/DPR, fixture ID/hash, source commit, immutable runtime
identity, Python/Django/automation/browser versions, browser executable hash,
font inventory/hash, CSS hashes and response hashes, preferences/clock, capture
paths/hashes, console/network findings and **PASS/FAIL/UNVERIFIED** plus reason.
Record actual rendered font via browser font inspection where supported; a
computed font-family stack alone does not identify the chosen font file.

`computed.json` must retain selector/node identity, visibility, bounding boxes,
scroll/client widths, font family/size/weight/line height, foreground/background,
borders, outline/offset/shadow, padding/margins/gap, display/position/z-index,
transform, transition/animation properties and relevant custom properties.
Sample body, navigation/menus/account label, headings, form labels/controls/errors,
buttons, cards, tables and map/canvas containers; take focused and hovered samples
as separate states. Record active element and keyboard order. Save both viewport
and full-page PNGs. A missing element must not silently disappear from comparison.

Measure document overflow and distinguish local table/code scrolling. Existing
overflow, hidden navigation, console failures or poor focus become baseline defect
records with evidence, never UI fixes or assertions weakened to make the run pass.
Separate capture/infrastructure success from behavior failures; a screenshot of a
known defect can be a valid capture while its behavior check is FAIL. Missing
libraries/unsupported states remain UNVERIFIED. Settle fonts/layout with bounded
waits; label animation freezing or stubbed response timing explicitly.

## 10. Future candidate-comparison contract

Do not activate candidate CSS until the baseline is executable, retained,
repeatable across two original-asset runs and independently reviewed. A blocked-CDN
capture alone cannot approve behavior needing the missing real libraries.

Run baseline and candidate in separate temporary source/static sets with identical
fixture manifests, test/browser code, runtime ID, fonts, preferences, clock and
network policy. Change only the candidate CSS served from the second set. Keep
templates/navigation/URLs untouched. Before comparing, prove each run received
the intended CSS bytes; preserve every candidate hash. Never overwrite served
checkout paths. No comparison was run at this checkpoint.

| Acceptance criterion | Required evidence and failure rule |
| --- | --- |
| No unexplained pixel changes | Two baseline runs must first produce identical stable captures. Compare candidate pixels at every matrix key; zero unexplained changed pixels. Any animation/font mask must be narrow, justified and reviewed; do not add broad tolerance to hide a delta. |
| No missing shared utilities | Compare the frozen utility inventory plus consumer computed properties, including all 77 landing-only class dependencies. Selector presence alone is insufficient. Missing required utility or accidental shared promotion fails. |
| No unexpected computed changes | Exact normalized property/value and media-context comparisons, with stable geometry at the same DPR; every difference explained and approved. Missing nodes or properties fail. |
| No altered focus styles | Focused outlines, offsets, borders/shadows/colors, clipping and keyboard order equal on public/auth/app forms and menus. Screenshots plus computed samples required. |
| No broken responsive navigation | Link sets, visibility, reachable controls, disclosure/keyboard behavior and long-account bounds equal at all five widths. Test real-library and blocked modes separately. |
| No altered authenticated public navigation | Compare member and superuser landing plus authenticated request-access inheritance, dropdowns, brand/font/gradient, cloak, Super visibility and POST/CSRF logout. Preserve the distinct cascades. |
| No map/chart sizing regressions | Equal container/canvas bounds, stacking, overflow and fallback appearance; actual map/chart behavior requires matching reviewed real libraries. Stubbed output cannot clear this gate. |
| No duplicate reset effects | Parse ordered reset/initializer/global declarations and asset order; preserve effective computed reset behavior when intentionally removing a duplicate. Baseline already has two landing resets; do not demand it has one or silently change globals. |
| No accidental activation of missing legacy styles | Watch currently absent gradients/card hover, fades/pulses/delays, transitions, cloak, map stacking/sizing, generic help/error/HTMX and legacy login styles against the UI-2b.2b matrix. New effective properties fail unless separately authorized. |
| No new horizontal overflow | Document and relevant region scroll/client widths plus screenshots equal or improve only with separate authorization. Any newly introduced page-wide overflow fails; retain existing defect records. |

Unexpected deltas stop promotion. Visual equality does not verify auth/crypto,
real notifications, production CDN delivery, PostgreSQL, static manifests or Docker
deployment behavior. Those require their own appropriate checks/authorization.

## 11. Protected CSS evidence

All six files were hashed before changes and compared directly with approved Git
blobs. Final verification rechecks them and every baseline tracked file.

| Path under `static/css/` | SHA-256, unchanged |
| --- | --- |
| `input.css` | `bfc8f995d77ad767c512d14f4cd0f690b41056e2cf194f7fb69ad1fec4894076` |
| `output.css` | `dacc111d9b695b9e0083061a6b568a3ac5ee454d3a3c7719f695eccd640aa3cf` |
| `public-landing.css` | `dee1228e64907673e12ffc5ed663a65054b4da4e4ac071389d1221801ec49f99` |
| `public-auth.css` | `c6622c3ca4c6ea1804bbb033166d68a3536c9860d2332e49074f26e9ed7f92f6` |
| `public-auth.input.css` | `5b1e751edab22fea30a1724b21967e657dbe51d988fa12c5850c8f6a6d3229e1` |
| `public-landing.input.css` | `0b10d6a233ca4d9cb7718e6b0247c75fade2c02c1709e36db9c5a5abf3349594` |

## 12. Exact changed-file list, review patch and verification results

Exactly one new repository file:

```text
docs/superpowers/plans/2026-10-21-siem-ui-2b2c-visual-baseline-infrastructure.md
```

All **252** pre-existing tracked files remain byte-identical to HEAD. Tracked and
staged diffs remain empty. No harness/settings/fixture code was added; the current
execution authorization explicitly ends before the Django visual harness.
Temporary evidence/patch files are outside the repository and served directories.

Complete full-index review patch, including this untracked report:
[/tmp/siem-ui2b2c-review.patch](/tmp/siem-ui2b2c-review.patch).
It lives outside the report to avoid a self-referential embedded patch. Final
verification applies it in a fresh disposable directory, byte-compares the report,
and reverse-checks against the working file without staging or changing Git.

| Check | Result / limit |
| --- | --- |
| Branch, approved HEAD, initial clean tree | PASS. |
| Targeted runtime and local image metadata probes | Completed; no compatible prepared pair. One sandbox image-list failure and one cache-permission probe failure are recorded in section 2. |
| All baseline file bytes / six CSS hashes | PASS; 252 tracked files unchanged. |
| New-document whitespace, UTF-8, final newline, fences, local links | PASS, checked with existing standard-library/Git tools; no Markdown linter installed. |
| Embedded Python/shell syntax and pinned-set assertions | PASS offline syntax/static checks only; proposed acquisition/install/browser commands **NOT EXECUTED**. |
| Approved provisioning resource preflight | **FAIL**, exit 1; enforcement not established. Overall provisioning **BLOCKED**, section 15. |
| Complete review patch, apply/byte/reverse checks | PASS. |
| Browser checks / screenshots / computed-style records | **UNVERIFIED: 0 executed, 0 screenshots, 0 computed records.** No browser PASS or FAIL result claimed. |
| Django tests, migrations, collection, runtime/font integration | **UNVERIFIED: not run; provisioning gate.** |
| CSS suites / historical reproduction | Not rerun for a report-only change. Prior reports' 36 passing tests are historical, not this checkpoint's results. |

Fresh document/preservation/patch check results are retained in
[/tmp/siem-ui2b2c-provisioning-evidence/final-checks.json](/tmp/siem-ui2b2c-provisioning-evidence/final-checks.json).
The [original investigation checks](/tmp/siem-ui2b2c-evidence/final-checks.json)
are retained as historical evidence for the earlier approved report bytes.
How to review now: read the report/patch, inspect that JSON, and repeat
`rtk git status --porcelain=v1 --untracked-files=all`, `rtk git diff --check`
and `rtk sha256sum static/css/*.css`. The original provisioning commands are approved;
resuming requires a separately reviewed solution to the resource blocker and a
successful resource preflight. No browser or environment success is implied.

## 13. Risks, cleanup and rollback

The material blocker is absent executable browser/Django coverage. Source/hash
evidence cannot justify CSS activation. Even after provisioning, blocked external
libraries limit real dropdown/map/chart/icon behavior; record those gaps rather
than treating mocks as verified integrations. Remote release existence/digests,
dependency closure, Python patch identity, sandbox compatibility and actual resource
usage remain acquisition-time checks, with no automatic fallback authorization.

This documentation-only change cannot alter application behavior/data. Rollback
is removal of this single new report after review rejection; no application,
stylesheet, template, database, settings or manifest restoration is needed.
Do not remove unrelated work or prior builders/evidence.

If provisioning later proceeds, preserve its receipts and screenshots through
review. Stop only its explicitly recorded disposable container IDs if interrupted;
all proposed normal runs use `--rm`. After verifying no capture process uses the
directories, cleanup commands are:

```bash
rtk rm -rf -- /tmp/siem-ui2b2c-provision
```

Remove future run directories individually by their recorded exact paths after
review; never glob-delete other `/tmp/siem-*` work. Remove the newly acquired
image by its recorded ID with native `podman rmi` only if it was absent before
this provisioning and no other container/project uses it; no force, prune or
volume cleanup. No host package rollback or project lockfile change is needed.
Nothing in this cleanup paragraph was executed.

## 14. Handoff and stop

What changed: this report freezes the approved bytes, records the narrow local
availability result, supplies a concrete disposable provisioning proposal and
defines the future baseline/evidence/comparison contract.

How to test: preservation and patch checks are available now. The mandatory
resource preflight failed after explicit provisioning approval. Section 15 records
the observed failure, unexecuted operations and proposed separate review boundary.

**STOP for independent review of the resource blocker.** Do not run acquisition,
installation, Chromium or the Django harness while the required controls are
unverified. No host/engine change, CSS reconciliation, redesign, normal application
startup, production/customer access, existing database access, HMAC activation,
commit or release follows. No browser baseline is claimed complete.

## 15. Approved provisioning attempt: resource preflight failed

The user's **UI-2b.2c – Explicit Provisioning Approval** authorizes only the exact
section 4/5 image, 73 application pins, six extra pins, integrity checks, offline
installation and one sandbox-enabled Chromium `about:blank` launch. It expressly
requires resource limits to be enforceable before provisioning and forbids
weakening isolation, privileges or the browser sandbox. No new installation
permission is being inferred from the earlier npm approval.

The reviewed report was SHA-256
`548be71e937282448e2017a3fd8a35adb512ea4d49f1dcd6f5cba6089cd61265`;
the exact downloader block was SHA-256
`8ef5995a4851c691f95c2848f3615e471f4c12da6b95156288ce65f27c16127a`.
Both are preserved under
[/tmp/siem-ui2b2c-provisioning-evidence/](/tmp/siem-ui2b2c-provisioning-evidence/)
as `approved-report.md`, `approved-review.patch` and `approved-download.py`.
The downloader was copied for evidence only, not executed. None of its approved
executable blocks were changed during this follow-up.

### Preflight and exact executed commands

Branch/HEAD matched; the only working-tree entry was this already approved,
untracked report. All 252 tracked files matched the previous baseline inventory.
`/tmp/siem-ui2b2c-provision` did not exist, including as a symlink. It was not
created. Free disk was **1,001,493,725,184 bytes (932.714 GiB)** before the probe,
above the **12,884,901,888 bytes (12 GiB)** requirement. This was a free-space
check, not a physical disk reservation. Host UID/GID are `1000:1000`.

| Executed command / evidence | Exit | Finding |
| --- | --- | --- |
| `rtk git branch --show-current` | 0 | `refactor/siem-modernization`. |
| `rtk git rev-parse HEAD` | 0 | `8a190038339912ed2b826201d36aaba443c2aad9`. |
| `rtk git status --porcelain=v1 --untracked-files=all` | 0 | Only this report, as expected; no unrelated changes. |
| [Exact preflight assertion command](/tmp/siem-ui2b2c-provisioning-evidence/preflight-command.sh), results in [preflight.json](/tmp/siem-ui2b2c-provisioning-evidence/preflight.json) | 0 | Identity, destination, free space and all tracked bytes passed. |
| [Exact executed resource probe, including inline Python](/tmp/siem-ui2b2c-provisioning-evidence/resource-preflight-command.sh) | **1** | `AssertionError` at the expected memory-limit assertion; provisioning stopped. |
| `rtk /usr/bin/podman --remote=false info --format '{{json .Host}}'` | 0 | Local rootless engine, cgroup v2, cgroupfs manager, only memory/pids controllers reported; no CPU controller. |

The [executed command ledger](/tmp/siem-ui2b2c-provisioning-evidence/executed-commands.json)
retains provisioning-related commands and exit statuses. Routine source/report/skill
reads are not provisioning actions. Final read-only document/preservation checks
run as `rtk python3 /tmp/siem-ui2b2c-provisioning-evidence/verify-final.py`;
their exact assertion source is retained beside the result JSON.

The resource probe used the already cached Python dependency image
`632276396f33eb1b2936f698860a9abe0f10a4826c9699a883f305aefb4e464e`,
not a substitute provisioning image. Its sole purpose was to validate the
mandatory controls before downloading anything. Its exact flags included
`--pull=never --network=none --read-only --image-volume=ignore --cap-drop=all
--userns=keep-id --user=1000:1000 --security-opt=no-new-privileges
--pids-limit=256 --memory=2g --cpus=2
--tmpfs=/tmp:rw,nosuid,nodev,size=1g`. It mounted no host directories, source,
home, credentials, database, sockets or service volumes and replaced the entry
point with a sterile `env -i` Python metadata/assertion command. No application
module was imported. This was a preflight probe, not package installation or
the approved Chromium smoke test.

The local probe/metadata reads required execution permission outside the outer
filesystem sandbox; their `--network=none`/read-only constraints were retained.
No automatic approval rejection occurred and no fallback flags were introduced.
The native runtime warned that no systemd user session was available and it fell
back to cgroupfs. Read-only host metadata inspection after the failed probe was
the only additional runtime diagnostic; no second container or repair was tried.

### Observed enforcement failure and isolation evidence

| Property | Required | Observed |
| --- | --- | --- |
| Memory quota | `memory.max=2147483648` | `max`; first resource assertion failed. |
| PID limit | `pids.max=256` | `max`; value recorded, assertion not reached after memory failure. |
| CPU quota | `cpu.max` quota/period ratio 2 | File absent in the visible cgroup mount; assertion not reached. |
| Process cgroup | A verifiable constrained test cgroup | `/proc/self/cgroup` was `0::/`. |
| CPU delegation | Available to rootless test runtime | Native Podman reported only `memory,pids`; root `cgroup.subtree_control` also contained only memory/pids. |
| Process user | Non-root | UID/GID 1000; namespace PID 1. |
| Capabilities | Dropped | Inheritable, permitted, effective, bounding and ambient sets all zero. |
| Privilege escalation | Disabled | `NoNewPrivs: 1`. |
| Seccomp | Enabled | `Seccomp: 2`, one filter; Chromium compatibility remains untested. |
| Network/read-only filesystem/tmpfs size | Required command restrictions | Requested in the exact command; not independently exercised by this resource-only probe. No network calls were made by its Python code. |

The proven blocker is that the required resource enforcement could not be
established; **successful Podman startup did not prove the quotas**. CPU delegation
is missing from the reported rootless controllers. The visible cgroup files also
failed the memory/PID checks. A read-only follow-up did not prove whether those
files expose a parent cgroup or why memory/PID quotas were not visible; no specific
crun defect or host repair is claimed. The missing CPU delegation and failed
enforcement assertions are sufficient to stop under the mandatory safeguard.

Native host metadata reports rootless cgroup v2/cgroupfs, crun **0.17**, seccomp
enabled with `/usr/share/containers/seccomp.json`, Ubuntu 22.04 and the recorded
WSL2 kernel. The preflight image's Python was **3.11.16** from the earlier metadata
inventory; it is not the proposed Python 3.12 environment. No proposed interpreter,
package or browser version has been verified.

Evidence: [resource-preflight.json](/tmp/siem-ui2b2c-provisioning-evidence/resource-preflight.json)
and [native-host-summary.json](/tmp/siem-ui2b2c-provisioning-evidence/native-host-summary.json)
transcribe selected fields from the session tool output; they are explicitly
labelled summaries, not raw captured stdout. The exact probe command and exit
status are retained. The first assertion failure is recorded rather than claiming
all three assertions executed.

### Actual usage and unexecuted operations

The resource-probe tool reported **3.764 seconds** process wall time. Its Python
process reported **14,644 KiB peak RSS**. The visible cgroup's `memory.current`
was 2,516,971,520 bytes, `pids.current` 252 and accumulated CPU usage 711,027,524
microseconds; these refer to the visible cgroup subtree and **must not be
attributed to this probe**. Per-container quota/accounting validation failed.

An evidence-storage snapshot counted **95,829 regular-file bytes**, **114,688
allocated file bytes**, eight files before writing the snapshot itself or final
checks. It includes the saved reviewed report/patch. That snapshot is retained in
[evidence-storage-snapshot.json](/tmp/siem-ui2b2c-provisioning-evidence/evidence-storage-snapshot.json).
Free space after the probe was 1,001,112,354,816 bytes (932.359 GiB); the filesystem
is shared with other activity, so its free-space delta is not task disk usage.
Installation/image/package disk usage for this attempt is **zero**.

| Approved operation | Result |
| --- | --- |
| Official Playwright image pull; resolved ID/digests | **BLOCKED / NOT EXECUTED**; no new ID/digests to report. |
| Exact 79 package artifact downloads and release-hash checks | **BLOCKED / NOT EXECUTED**; zero downloaded artifacts, no integrity PASS claimed. |
| Dedicated virtualenv and offline installs | **BLOCKED / NOT EXECUTED**; destination remains absent. |
| Installed version/manifest verification and `pip check` | **UNVERIFIED / NOT EXECUTED**; no installed environment. |
| One sandbox-enabled Chromium `about:blank` launch | **BLOCKED / NOT ATTEMPTED**; no Chromium failure or success claimed. |
| Django visual harness or application/database access | **NOT EXECUTED**, outside the current execution scope. |

See [execution-summary.json](/tmp/siem-ui2b2c-provisioning-evidence/execution-summary.json).
No image substitution, extra dependency, apt, install-deps, migration, host/engine
configuration change, sandbox weakening, source mount or application endpoint
request occurred. The approved acquisition commands remain authorized subject to
their safeguards; this failure does not authorize changing those commands/pins.

### Separate reviewed solution proposal — not executed

Preferred solution: use a dedicated, already prepared Linux test host/VM with a
functional rootless cgroup-v2 delegation that exposes **cpu, memory and pids** to
the test account. Carry over the approved source hashes, exact image/package pins,
resource budgets and browser sandbox; do not reuse its application credentials or
databases. Provisioning on another host needs its own concrete reviewed location,
runtime identity, transfer commands, storage check and rollback instructions.

If this WSL2 host must be retained, request a separate administrator-reviewed
cgroup/session setup proposal. It must first trace the actual test process's host
cgroup leaf and controller delegation, then specify any user-session/delegation
changes and rollback before applying them. The current evidence does not justify
blindly enabling lingering, changing engine defaults or editing cgroup files.
No such host changes are authorized or performed in this checkpoint.

Acceptance before resuming: rerun the same offline preflight, correlate the
process cgroup with its actual leaf, and record enforced `memory.max=2147483648`,
`pids.max=256`, `cpu.max` ratio 2 and the approved tmpfs/isolation settings. Only
after those pass may the previously approved exact acquisition/install/version
sequence resume. Chromium still gets only its one approved sandbox-enabled
`about:blank` attempt; any sandbox/library/privilege failure stops separately.
No `--cgroups=disabled`, privileged/rootful run, unconfined seccomp or disabled
Chromium sandbox is proposed.

**STOP for independent review. Resource preflight FAIL; provisioning and Chromium
smoke test BLOCKED; Django/rendered baseline UNVERIFIED.** All 252 original tracked
files and six protected CSS files remain unchanged. Only this report is updated;
the complete updated patch is linked in section 12. No automatic next phase follows.
