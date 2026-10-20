# UI-1b login and request-access implementation

Verification date: 2026-10-21 (requested phase/report filename: 2026-10-20).
Repository: CBergane/siem. Branch: `refactor/siem-modernization`.
Baseline and unchanged HEAD: `1f0db09b55390988da43a6c67425ff2c3e2cb47a`.
Status: implemented locally; **stop for independent review**. No commit, push, merge or deployment.

## What changed

Both public forms now use the landing page’s Firewall Report Center / FRC identity, inline shield, system typography, dark slate surfaces, restrained blue actions and static, scrollable layout. The login terminal, matrix/grid/particle effects, clock, fake connection text, encryption assurance and decorative ipify request are removed. No page-specific JavaScript is needed.

| Exact changed path | Change |
| --- | --- |
| [templates/registration/login.html](../../../templates/registration/login.html) | The actual resolved login template; public header/footer, one H1/main, accessible fields/errors/messages, remember-me control, existing reset/access links. |
| [templates/core/request_join.html](../../../templates/core/request_join.html) | Matching public presentation; explicit labels, help/error associations, optional-field descriptions, review/non-provisioning explanation, responsive fields and accessible messages. Authenticated requests retain the inherited navigation. |
| [static/css/input.css](../../../static/css/input.css) | Appended `/* UI-1b public forms */` section containing only `.frc-auth` rules. Earlier authored source is unchanged. |
| [static/css/public-auth.css](../../../static/css/public-auth.css) | Generated auth-only component stylesheet, 7,840 bytes; no additional Tailwind reset or utilities bundle. |
| [apps/core/tests.py](../../../apps/core/tests.py) | Fifteen focused regression tests, including two explicitly expected failures for the existing backend defect. All previous tests retained. |
| This report | Scope, exact build reproduction, results, limitations and review handoff. |

No base-template change was needed. `templates/base.html`, `templates/core/landing.html`, `static/css/output.css` and `static/css/public-landing.css` match baseline bytes. Views, forms, URLconfs, models, migrations, permissions, application templates, settings, package manifests, lockfile and Tailwind configuration are unchanged.

## Review and scope checks

Before editing, confirmed the requested branch, exact baseline HEAD above and an empty `git status --short`. Read both required UI audit/UI-1a reports, root/documentation working agreements, resolved templates/base, current forms/views/routes/tests, authored/shared/generated CSS and package/Tailwind configuration. Searched the affected routes, templates and remember-me callers.

The change reaches only the two templates, their isolated styles, core regression tests and this report. It adds no account/allauth redesign, authenticated application redesign, endpoint, framework, dependency, configuration change or backend fix. Existing legacy effect rules remain in the shared source/bundle because removing them or reconciling source/output drift is separate work.

## Preserved behavior

- Login still POSTs `username`, `password`, optional `remember_me` and `csrfmiddlewaretoken` to the current URL. Its empty form action preserves the query string. The displayed identifier label comes from `AuthenticationForm` (`Email` for the existing email-primary user model); the POST name remains `username`, and autocomplete is `username` / `current-password`.
- Remember-me keeps the existing session-expiry behavior. Query-string `next`, default dashboard redirect, ignoring POST-only `next`, authenticated-user redirect, invalid/inactive-user handling and server-side IP/security logging remain in the unchanged view. The password is never echoed; submitted nonsensitive values are escaped and retained. Automatic input focus was removed so the page does not force focus past its heading/navigation.
- Password reset still resolves `account_reset_password` to `/accounts/password/reset/`. Landing, sign-in and request-access links use the existing named routes. Auxiliary allauth templates and password-reset delivery are outside scope.
- Request access still submits `email`, `full_name`, `company`, `message` and CSRF. Email remains required; the other fields remain optional. Widget input types, autocomplete and maximum lengths are read from the existing form. Name/company retain their 120-character limits, and the message retains five rows. Server validation, normalization, stored IP/user agent, pending status, notification and 60-second per-IP cache behavior are unchanged.
- The page explicitly says: **Submitting a request does not automatically create an account or grant organization membership.** Synthetic submission tests confirm no user, organization or membership is created.
- Authenticated request-page navigation uses `block.super`; tests compare its destinations with the dashboard and retain POST/CSRF logout. Existing member/superuser landing navigation and permission/isolation tests run in the full suite.
- No production host, public CDN, customer database or external notification service was contacted. No existing services were started, stopped or changed. HMAC v2 remains inactive and untouched.

## CSS isolation and offline build

UI-1a uses a second full generated bundle on the landing page because the shared authored source and checked-in output have pre-existing drift. Loading that bundle on these forms would also introduce its global base rules/reset, unrelated components and utilities. This phase does **not** load it or rebuild either existing asset.

The new build extracts only the marked final section of `input.css`, then runs the already cached Tailwind **3.4.18**, matching the lockfile. The section has no `@tailwind` directives or global reset. All 49 parsed output rules start with `.frc-auth`, including responsive/reduced-motion selectors. `output.css` remains the sole full bundle on each form page; `public-auth.css` loads afterward through the existing `extra_head` block.

The actual shared bundle contains the global neon `input:not([type=checkbox]):not([type=radio]):not([type=file])` selector and its focus rule. The local `.frc-auth .auth-form input:not([type=checkbox])` selector has equal specificity and comes later; its focus rule explicitly restores a visible blue outline and removes the neon box shadow. Scoped textarea and error-list rules override their shared equivalents. The local font rule supplies the intended system stack without rebuilding global typography. The shared reset still provides box sizing and control inheritance; the auth asset adds no second reset. This establishes source/cascade isolation, not rendered-browser verification.

The build passed repeatedly and reproduced identical bytes, including the standalone recipe below. SHA-256:

`c6622c3ca4c6ea1804bbb033166d68a3536c9860d2332e49074f26e9ed7f92f6`

No minified CSS was hand-edited. No npm installation, package update or Tailwind/npm configuration change occurred. The existing Browserslist/caniuse-lite outdated-data warning appeared; no update was run.

### Reproduce the generated asset offline

Run from the repository root using the **already cached** build image `f4257165c4b1`. This complete recipe needs host Python/RTK/Podman, streams selected source files without `.env` or runtime data, uses temporary container storage, verifies the compiler version and every CSS selector, and writes only the generated auth asset. `--pull=never --network=none` prevents image downloads and external traffic. If that image is unavailable elsewhere, use an already provisioned offline environment with the lockfile’s Tailwind version; do not install dependencies as part of this phase.

```bash
rtk proxy python3 - <<'PYBUILD'
import io, json, subprocess, tarfile
from pathlib import Path

root = Path.cwd()
names = subprocess.check_output(['rtk', 'proxy', 'git', 'ls-files', '--cached', '--others', '--exclude-standard', '-z']).decode().split('\0')
archive = io.BytesIO()
with tarfile.open(fileobj=archive, mode='w') as bundle:
    for name in names:
        if name and (name.split('/')[0] in {'apps', 'templates', 'static'} or name in {'tailwind.config.js', 'package.json', 'package-lock.json'}):
            bundle.add(root / name, arcname=name, recursive=False)
worker = r"""
const fs = require('fs');
const cp = require('child_process');
fs.mkdirSync('/tmp/source');
cp.execFileSync('tar', ['-xf', '-', '-C', '/tmp/source'], {stdio: ['inherit', 'inherit', 'inherit']});
fs.symlinkSync('/app/node_modules', '/tmp/source/node_modules');
process.chdir('/tmp/source');
const version = require('/app/node_modules/tailwindcss/package.json').version;
const lock = JSON.parse(fs.readFileSync('package-lock.json'));
if (version !== lock.packages['node_modules/tailwindcss'].version) throw Error('Tailwind lock mismatch');
const marker = '/* UI-1b public forms */';
const source = fs.readFileSync('static/css/input.css', 'utf8');
if (source.split(marker).length !== 2) throw Error('Expected one public form style marker');
fs.writeFileSync('/tmp/public-auth-input.css', source.split(marker)[1]);
const result = cp.spawnSync('/app/node_modules/.bin/tailwindcss', ['-i', '/tmp/public-auth-input.css', '-o', 'static/css/public-auth.css', '--minify'], {encoding: 'utf8', env: {...process.env, npm_config_offline: 'true', npm_config_cache: '/tmp/npm-cache'}});
process.stderr.write(result.stdout || '');
process.stderr.write(result.stderr || '');
if (result.status !== 0) process.exit(result.status || 1);
const css = fs.readFileSync('static/css/public-auth.css', 'utf8');
let rules = 0;
require('/app/node_modules/postcss').parse(css).walkRules(rule => {
  rules++;
  if (rule.selectors.some(selector => !selector.startsWith('.frc-auth'))) throw Error('Unscoped selector: ' + rule.selector);
});
if (/@(?:apply|tailwind)/.test(css)) throw Error('Unexpanded CSS directive');
process.stderr.write('Verified ' + rules + ' scoped CSS rules; no reset or utilities bundle.\n');
process.stdout.write(JSON.stringify({version, css}));
"""
command = ['rtk', 'podman', 'run', '--rm', '-i', '--pull=never', '--network=none', '--read-only', '--cgroups=disabled',
           '--tmpfs', '/tmp:rw,noexec,nosuid,size=512m', '--entrypoint', 'node', 'f4257165c4b1', '-e', worker]
result = subprocess.run(command, input=archive.getvalue(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
print(result.stderr.decode())
built = json.loads(result.stdout)
asset = root / 'static/css/public-auth.css'
if asset.exists():
    print('Matches current asset:', asset.read_text() == built['css'])
asset.write_text(built['css'])
print('Offline build:', built['version'], len(built['css'].encode()), 'bytes')
PYBUILD
```

Do not use `npm run build` to refresh the shared `output.css` for this change. Shared source/output reconciliation and UI-1a’s existing duplicate full bundle require their own review.

## Tests and results

Tests/builds used cached images only: `localhost/siem-phase0_web:latest` (`a289c9cca1c0`) for Django and `f4257165c4b1` for Tailwind. Containers used `--pull=never`, `--network=none`, read-only root filesystems and temporary writable directories. Source was streamed into `/tmp/source`; no runtime `.env` or existing database was mounted. The Python bootstrap blocks `environ.Env.read_env`, supplies disposable test secrets, an **in-memory SQLite** database, local-memory cache/email and memory-only Celery settings. PostgreSQL/Redis/customer services were not used. HTTP notification calls are mocked in the new request tests, including the enabled-notification path.

| Check | Observed result |
| --- | --- |
| Before template implementation | New presentation tests failed for the old identity, effects/IP lookup, inaccessible fields/messages and missing styling. Existing session/redirect/security-log checks passed. Both request recovery defects reproduced. An initial test-fixture omission of the required username was corrected. |
| Initial full-suite run | One unexpected error: an older notification test’s default-IP rate-limit cache entry leaked into a new invalid-form test. The new presentation class now uses its own cache location; no production change. A temporary reporting-runner option error was also corrected before final execution. |
| **Final full Django discovery** | **601 tests: 269 passed, 330 PostgreSQL-only skips, 2 expected failures; zero unexpected failures/errors.** 11.987 seconds; exit 0. Expected failures are detailed below and are not counted as passing. |
| Django system check | No issues. |
| New regression coverage | Anonymous pages, existing names/CSRF, real CSRF-protected login/submission, login success/failure/inactive user, remember-me expiry, query/default redirects, reset destination, request required/optional fields/validation, escaped retained values, associated errors, accessible information/error/success messages, mocked notification, no automatic provisioning, stylesheet isolation, inherited navigation/logout and removed claims/IP lookup. |
| Offline asset build/reproduction | Tailwind 3.4.18; 7,840 identical bytes; 49 scoped rules; no unexpanded `@apply`/`@tailwind`. Standalone recipe also reproduced identical bytes. |
| Protected baseline paths | Shared/landing assets, base/landing templates, views/forms, URLconfs, manifests/lockfile and Tailwind config match baseline bytes. All other tracked paths outside the six-file scope remain unchanged. |
| Diff/whitespace | Complete patch includes the new generated CSS and this report. `git diff --check` and untracked-file whitespace checks pass; no staged changes. |
| Rendered checks | **UNVERIFIED**, as detailed below. |

The 330 skips are the existing PostgreSQL-required groups: four `*GenericPersistenceTests` classes (22 each), `InventoryPersistenceTests` and `ServiceInventoryPersistenceTests` (22 each), `LedgerSchemaTests` (19), four `*LogPersistenceTests` classes (24 each), `NonceReservationTests` (33), `ReceiptServiceTests` (38) and `ServerDiscoveryTests` (12). The four source-specific classes are CrowdSec, Fail2ban, HAProxy and Nginx. Skip reasons total 278 requiring PostgreSQL transactions, 19 requiring PostgreSQL constraints/concurrency and 33 requiring PostgreSQL transactions/clock. This run does not verify those PostgreSQL behaviors.

Session-local reproduction commands and evidence (temporary files may be cleaned up):

```bash
rtk proxy python3 /tmp/siem-ui1b-tools.py red
rtk proxy python3 /tmp/siem-ui1b-tools.py core
rtk proxy python3 /tmp/siem-ui1b-tools.py full
rtk proxy python3 /tmp/siem-ui1b-tools.py build
rtk git diff --check
```

`red` selects the three new public-access test classes; `core` selects `apps.core`; `full` performs unfiltered discovery. The helper’s build mode uses the same recipe above. Final evidence is `/tmp/siem-ui1b-full.log` and `/tmp/siem-ui1b-build.log`; intermediate cache-leak and runner diagnostics are preserved in `/tmp/siem-ui1b-full-initial.log` and `/tmp/siem-ui1b-runner-error.log`. In another prepared disposable environment, the equivalent commands are `python manage.py test apps.core --noinput` and `python manage.py test --noinput`, with `.env` loading blocked and the disposable settings described above; never run against unknown shared configuration.

## Existing backend defect: separate follow-up

The unchanged `apps/core/views.py` duplicate-pending and rate-limit branches redirect to **`core:request_join`**, but `apps/core/urls.py` / `config/urls.py` register no `core` namespace. Both branches raise:

`django.urls.exceptions.NoReverseMatch: 'core' is not a registered namespace`

The normal success branch still redirects to `request_join` and works in the synthetic submission test. No redirect, route or backend logic was corrected here.

Two tests intentionally continue to expect a return to `/request-join/` and are marked `@expectedFailure`:

- `PublicRequestAccessBehaviorTests.test_known_backend_defect_duplicate_request_cannot_redirect_to_form`
- `PublicRequestAccessBehaviorTests.test_known_backend_defect_rate_limited_request_cannot_redirect_to_form`

The temporary runner prints each actual `NoReverseMatch` traceback conclusion. These are visible known failures, not passing assertions that redefine HTTP 500 as correct. A separately approved backend fix must repair both branches, remove the expected-failure markers and verify duplicate/rate-limit side effects/messages. **Do not claim reliable duplicate/rate-limited request recovery from this UI change.**

## Accessibility and visual review

Source provisions: one meaningful H1 and focusable main per page, skip link, semantic labelled public navigation, explicit label/ID associations, username/password autofill, native password/checkbox/submit controls, field help/error IDs with `aria-describedby` / `aria-invalid`, escaped messages with status/alert semantics, visible focus, 44px primary-control/label targets, a resizable message field, wrapping header/actions, a single-column narrow form and reduced-motion overrides. Forms and inline branding do not depend on page JavaScript or remote icon rendering. No fixed full-screen form or body overflow lock remains.

No host Chromium/Chrome/Firefox, Playwright/Selenium runtime, browser tool or standard Playwright/Puppeteer browser cache was available. No browser/dependency was installed and no live page was opened.

| Requested rendered check | Status |
| --- | --- |
| Login desktop and mobile | **UNVERIFIED** |
| Request access desktop and mobile | **UNVERIFIED** |
| Keyboard traversal, focus and password interaction | **UNVERIFIED** |
| Rendered validation, success and informational states | **UNVERIFIED**; HTTP/HTML assertions passed |
| 320px and 375px widths; short/narrow viewport scrolling | **UNVERIFIED** |
| 200% zoom and narrow-screen reflow | **UNVERIFIED** |
| Reduced motion and JavaScript/CDNs blocked | **UNVERIFIED**; source has no page-JS dependency |
| Visual consistency with the landing page | **UNVERIFIED** in a browser; matching identity/palette/type/card treatment reviewed in source |
| Computed contrast and assistive-technology behavior | **UNVERIFIED**; no WCAG conformance claim |

The unchanged shared base still references its existing external application libraries and invokes Lucide initialization. This phase adds no remote asset and makes neither form depend on those scripts; their broader loading/error policy remains separate work. None was contacted during verification.

## Exact diff and independent-review handoff

Complete unstaged patch, including both new files and the generated CSS: `/tmp/siem-ui1b-review.diff`. It contains all six paths listed above, using full-index binary-capable Git diff output. No file was staged to generate it. The patch can be inspected alongside this report; `git diff` alone omits the untracked generated asset/report until they are added by a later authorized workflow.

Review the templates, source/generated CSS, regression evidence and explicit limitations before accepting UI-1b. Rendered review remains outstanding, the duplicate/rate-limit backend defect remains, and PostgreSQL-only suites remain unverified. No commit, push, merge, deployment, production access or follow-on implementation is authorized or performed.
