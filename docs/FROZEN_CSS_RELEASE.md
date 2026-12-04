# Frozen reviewed CSS release policy

For the first release, the shared, authentication and landing bundles in
`static/css/` are version-controlled release artifacts. The owner approved this
policy after R4 reproduced deterministic shared CSS that differs materially from
the reviewed UI. Current Tailwind input does **not** regenerate the approved
shared bundle. Source reconciliation remains deferred.

Podman uses the existing `Dockerfile` as its OCI image build recipe. Its `assets`
stage copies static files, validates the manifest with
`python3 scripts/validate_css_manifest.py`, then runs the existing
`sha256sum --check scripts/reviewed-css.sha256`. Invalid manifest coverage or
missing/changed bundles fail the build (see Task 2C below). It does not run npm
or Tailwind. The runtime stage uses `COPY --from=assets` to copy that verified
static tree; R3's WhiteNoise manifest backend performs production collection
explicitly afterward. Media storage and R2 admission stay unchanged.

The approved shared bundle is `static/css/output.css`, 30,157 bytes, SHA-256
`dacc111d9b695b9e0083061a6b568a3ac5ee454d3a3c7719f695eccd640aa3cf`.
The checksum file also protects the existing reviewed auth, landing and
production compatibility bundles.
Maintained UI CSS, vendor assets, licenses and provenance are copied unchanged.

## Staged comparisons and intentional updates

Keep `input.css`, both overlay input files, Tailwind configuration, package/lock
files and `scripts/build_css.js`. The existing npm build/watch commands remain
comparison tools and overwrite their output path: **never run them in the
reviewed working tree**. Use a disposable source snapshot with the locked module
tree. After a reviewed source commit, for example:

```sh
comparison_dir=$(mktemp -d)
git archive HEAD | tar -x -C "$comparison_dir"
(cd "$comparison_dir" && npm ci && npm run build)
```

For uncommitted work, prepare an explicit public-input snapshot instead; HEAD
does not contain untracked/uncommitted inputs. Record Node/npm versions, lock and
dependency identities, input hashes and repeated output hashes. Existing
`build_css.js inspect/environment/reproduce` remain available; historical
reproduction is forensic evidence, not the normal image build. The inactive
landing input is not the full reviewed landing bundle.

An intentional frozen-artifact update requires separate review: stage source
reconciliation outside the working tree, compare every CSS and dependency change,
obtain real browser evidence against the reviewed layout/navigation/responsive
baseline, and approve the exact new artifact bytes. Only then update the artifact
and its checksum together in a reviewed change. Never relax checksum verification
or automatically accept the current 43,125-byte shared candidate. Re-run guard
positive/negative tests, the full image build, context privacy canaries,
collectstatic, static HTTP checks and relevant frontend tests before acceptance.

Run coverage/format and checksum regression tests with
`python3 -B scripts/test_css_manifest.py`; the existing checksum tests remain
available with `node --test scripts/frozen_assets.test.js`.
Build-time verification uses Python's standard library and SHA-256 tooling,
with no Node packages.

## Task 2B: minimal production compatibility (2026-11-30)

**What changed:** `static/css/production-compat.css` supplies only the approved,
currently consumed gaps. `base.html` loads it once directly after `output.css`,
before navigation and page CSS. Its checksum is appended to the release manifest;
the three existing entries and all frozen CSS bytes stay unchanged. The existing
guard fixtures also check missing and tampered compatibility files.

The production reference was read locally, without contacting production:
SHA-256 `d2fb01d54e4615ea8803f33c71e5cb6097eb7cdfa95eed6af7192ffc28a9db78`.
Only these declarations were selected: `[x-cloak]`, purple `.gradient-bg`,
`.card-hover`/hover, `fadeIn`/`.animate-fade-in`, delays 100/200ms, `h-20`, `w-56`,
`min-w-full`, `max-w-5xl`, `max-w-6xl`, `text-slate-200/300/400`,
`whitespace-pre-wrap`, `break-words`, and `flex-row`/`items-center`/`justify-between`
at sm (640px) and lg (1024px), with escaped class-name colons.

Targeted reduced-motion rules disable the added fade and card transition/movement,
including hover. The ordinary fade has no `!important`; the more specific, later
`.frc-siem > main { animation: none; }` still wins. Auth and landing overlays load
later; no body/font/reset/form/map rules or slide-timing changes are introduced.

**How to test** (use an existing Django 5.2.19 Python interpreter):

```sh
node --test --test-isolation=none scripts/*.test.js
python -I -B scripts/test_production_compat_templates.py
sha256sum --check scripts/reviewed-css.sha256
git diff --check
```

The Node isolation flag ensures individual tests execute in this restricted
environment. The new CSS contract tests use only Node's standard library and a
narrow structure reader, not a general CSS parser. Django renders the actual
base/public/API Keys templates for anonymous and authenticated contexts, using
synthetic URL fixtures, no installed apps and no database or project settings.

Test-first baseline: seven new CSS tests failed (file/reference/hash absent),
while the protected-file hash test and three existing guard tests passed. All
three new Django test methods failed with 19 expected assertion failures.
After implementation: 11 focused Node tests and three Django methods passed;
the full Node suite reported 108 passed, zero failed, **15 BLOCKED**. An initial
sandbox run had three process-launch `EPERM` failures; the authorized rerun
outside the sandbox resolved all three. No dependencies were installed.

**BLOCKED:** ten existing parser checks need PostCSS 8.5.6 and
postcss-selector-parser 6.1.2; five existing reproduction/projection builds also
need the locked Tailwind 3.4.18 dependency tree. Real-browser cascade, hover and
reduced-motion checks remain BLOCKED: no Chromium/Firefox or Playwright/Puppeteer
is available. Static contracts and rendered link order do not establish visual
parity. No image build, database tests, migrations or deployment were performed.
Stop here for Christian's and ChatGPT's joint code review before any next step.

## Task 2B-R1: limited review corrections (2026-12-01)

**What changed:** Only the compatibility CSS, its two contract test files, the
compatibility manifest entry and this document changed from the existing Task 2B
working copy. HEAD remains `152f272072f4d02a8c2ae79ac61dd83328631d4c`.
The seven original Task 2B changes were preserved. `templates/base.html`,
`scripts/frozen_assets.test.js` and Dockerfile were not changed by R1.

Both omitted rules are still necessary:

- `gap-1` is used by the Active checkbox label in `templates/core/super_tenants.html`.
- `hover:text-blue-200` is used by `templates/core/agents_placeholder.html`,
  `templates/core/super_tenants.html`, `templates/core/super_tenant_detail.html`,
  `templates/organizations/org_agents.html` and `templates/organizations/org_install.html`.
- No JavaScript consumers were found. These pages extend base and load shared,
  compatibility and (for authenticated users) navigation CSS. Neither rule was
  supplied there. The landing bundle contains both but is not loaded on these
  pages; the scoped auth-footer hover rule does not supply these consumers either.
- The frozen shared bundle lacks both exact selectors. The local production
  reference was rehashed to the previously verified
  `d2fb01d54e4615ea8803f33c71e5cb6097eb7cdfa95eed6af7192ffc28a9db78`.
  It contains exactly the following declarations, now added without a rebuild:

```css
.gap-1 { gap: .25rem; }
.hover\:text-blue-200:hover { --tw-text-opacity: 1; color: rgb(191 219 254 / var(--tw-text-opacity, 1)); }
```

The first colon in the hover selector is escaped as part of the class name;
the final `:hover` remains the pseudo-class. No unused utility was added.

**Reduced motion:** `templates/logs/log_list.html` combines the two delay classes
with the frozen `.animate-slide-in`. That page has no SIEM/auth/landing overlay;
shared and navigation CSS do not disable its slides for reduced motion. The
existing SIEM, auth and landing motion rules are scoped to their respective
pages; dashboard CSS only adjusts scroll behavior. The compatibility media rule
now groups `.anim-delay-100` and `.anim-delay-200` with `.animate-fade-in` under
`animation: none !important`. This stops the newly delayed elements only when
`prefers-reduced-motion: reduce` matches. Normal 100/200ms delays, the original
slide animation, its keyframes and its 300ms timing are unchanged. Existing
undelayed slides on legacy pages remain outside this correction.

**Regression tests:** Node checks every expected selector/context/declaration
against a literal approved inventory, including the two missing rules. Consumer
and single-load checks now also scan app-owned template directories. Exact
declarations, the selector allowlist, link order, protected hashes and manifest
checksum checks remain. The reduced-motion regression checks both delayed slide
combinations and preserves ordinary delays and the frozen slide/keyframes.

Django uses an independent literal list of required classes, discovers consumers
in root and app template directories, renders their real stylesheet links for
anonymous/authenticated contexts and verifies the exact escaped selectors exist
in those loaded files. Source-class inventory includes conditional/loop bodies;
synthetic tenant rows also render the checkbox consumer. The app log modal is
rendered separately and checked against its legacy app template host's CSS;
this does not establish that the legacy modal route is active. Tests use synthetic
URL reversal only, no views, database, app startup or project settings.

Tests were updated **before** CSS. The red run produced seven expected Node
failures, identifying both missing selectors and both missing motion overrides;
Django produced 12 expected missing-rule assertion failures. After the CSS and
checksum correction, all 44 focused Node tests and all five Django methods pass.

**Integrity review at R1 (historical proposal; implemented in Task 2C below):**
Removing the compatibility entry from a temporary manifest let the then-current
Podman checksum command exit successfully, checking only the remaining three files.
In an isolated copy, all three existing `frozen_assets.test.js` tests fail with
that truncated manifest; the CSS contract also explicitly requires four entries.
The image build does not run those Node tests, so they cannot close its coverage gap.

One proposed solution is an independent manifest-coverage check in the assets
stage immediately before the existing `sha256sum --check` command. Use the Python
standard library already in that stage to validate exactly these four paths,
once each, with valid checksum fields, and exit nonzero otherwise:

```python
from pathlib import Path
import re

expected = {
    'static/css/output.css', 'static/css/public-auth.css',
    'static/css/public-landing.css', 'static/css/production-compat.css',
}
entries = [line.split() for line in Path('scripts/reviewed-css.sha256').read_text().splitlines()]
valid = (len(entries) == len(expected)
         and all(len(fields) == 2 and re.fullmatch(r'[0-9a-f]{64}', fields[0]) for fields in entries)
         and {fields[1] for fields in entries} == expected)
raise SystemExit(0 if valid else 'Invalid reviewed CSS manifest coverage')
```

Chain this check and the existing checksum command with `&&` in that assets
stage. The isolated proposal self-check accepts the full manifest and rejects
all four entry deletions, replacement/extra duplicates, a malformed hash and an
extra blank entry (eight negative cases). No Dockerfile change or container
build was made. This check only validates release inputs: it does not invoke or
modify historical CSS reproduction, Tailwind, its inputs, packages or outputs.

**How to test:** run from the repository root, with an existing Django 5.2.19
environment activated so `python` selects that interpreter. No dependency
installation is part of these checks.

```sh
node --test --test-isolation=none scripts/production_compat_css.test.js scripts/frozen_assets.test.js
python -I -B scripts/test_production_compat_templates.py
node --test --test-isolation=none scripts/*.test.js
sha256sum --check scripts/reviewed-css.sha256
git diff --check
```

**R1 verification results** (historical, before Task 2C):

| Check | Result |
| --- | --- |
| Focused Node CSS/guard tests | **PASS**, 44/44 |
| Django template contracts | **PASS**, five methods |
| Manifest SHA-256 verification | **PASS**, four files |
| Original protected-file hashes | **PASS**, values below unchanged |
| `git diff --check` | **PASS** |
| Isolated manifest-removal demonstration and proposed coverage self-check | **PASS**, current hole reproduced, Node rejection observed, eight negative coverage cases rejected |
| Complete Node suite | **FAIL**, 156 total: 138 PASS, three process-launch failures, 15 BLOCKED |
| Real-browser cascade/hover/reduced-motion verification | **BLOCKED**, no browser or Playwright/Puppeteer available |

The three full-suite failures all report `spawnSync ... EPERM`:
`release generation and output overrides fail without writing`,
`inspection reports missing parser capability without compiling or writing`
and `candidate remains outside templates and existing production build inputs`.
No escalation or retry outside the sandbox was attempted. Ten further tests
remain BLOCKED by missing PostCSS/selector-parser dependencies; five remain
BLOCKED by the missing locked Tailwind build tree. No dependency was installed
and no Tailwind build was run. Blocked tests are not counted as passed.

| Asset | SHA-256 after R1 |
| --- | --- |
| `static/css/production-compat.css` (updated) | `3e459d6ca4631e963ff63ef73bb7c51098900367a98b952f0727555c6504cdf7` |
| `static/css/output.css` (unchanged) | `dacc111d9b695b9e0083061a6b568a3ac5ee454d3a3c7719f695eccd640aa3cf` |
| `static/css/public-auth.css` (unchanged) | `c6622c3ca4c6ea1804bbb033166d68a3536c9860d2332e49074f26e9ed7f92f6` |
| `static/css/public-landing.css` (unchanged) | `dee1228e64907673e12ffc5ed663a65054b4da4e4ac071389d1221801ec49f99` |
| `static/css/input.css` (unchanged) | `bfc8f995d77ad767c512d14f4cd0f690b41056e2cf194f7fb69ad1fec4894076` |
| `package.json` (unchanged) | `59e54b8ae2a47c9b6a69721a1a10efb45f778d11cefaa316d7517107a98e559b` |
| `package-lock.json` (unchanged) | `43994dc99e9e3d4881befab5c3a189263a325d8f526d6e917fa36f82d4a904d1` |

Residual limitations at R1: browser behavior was unverified, the image-build
coverage gap awaited separate approval (now addressed by Task 2C), and
pre-existing undelayed legacy animations were unchanged. No production connection,
migration, database change, branch,
commit, push or deployment was made. **STOP for new independent code review.**

## Task 2C: Podman OCI image build manifest hardening (2026-12-01)

**What changed:** `scripts/validate_css_manifest.py` validates manifest syntax
and coverage using only Python's standard library. The manifest must contain
exactly these four paths, once each, in any order:

- `static/css/output.css`
- `static/css/public-auth.css`
- `static/css/public-landing.css`
- `static/css/production-compat.css`

Every entry requires a 64-digit hexadecimal SHA-256 digest, a space, the standard
text/binary marker (space or `*`), and the exact relative path. Uppercase and
lowercase hexadecimal are accepted. Empty manifests, blank lines, malformed
entries, duplicates, omissions and extra/unexpected paths are rejected. Paths
are checked literally; absolute paths, `./` and traversal aliases are not
normalized into accepted paths. Read/encoding errors also exit nonzero.

The existing `Dockerfile` filename is retained. Podman's application build
definitions use it; the final runtime stage depends on `assets` through
`COPY --from=assets /app/static /app/static`. The assets stage copies the
validator alongside the manifest and runs:

```dockerfile
RUN python3 scripts/validate_css_manifest.py && \
    sha256sum --check scripts/reviewed-css.sha256
```

The validator runs first. On failure it writes `Invalid reviewed CSS manifest`
with a reason to stderr and exits nonzero; `&&` prevents the checksum command
from running. A valid manifest proceeds to the unchanged checksum verification,
which rejects missing or modified CSS bytes. Failure of either command makes
the assets `RUN` fail, stopping the image build before the verified tree can be
copied into the runtime image. No Node installation or CSS compilation is added.

**How to test:** from the repository root, use an existing Python 3 interpreter
and `sha256sum` (GNU coreutils), plus a POSIX `sh` for the regression tests:

```sh
python3 -B scripts/test_css_manifest.py
python3 scripts/validate_css_manifest.py && sha256sum --check scripts/reviewed-css.sha256
node --test --test-isolation=none scripts/frozen_assets.test.js scripts/production_compat_css.test.js
git diff --check
```

The first command runs both positive and negative cases without Node or third
party Python packages. It executes the actual assets verification `RUN` command
locally in disposable directories containing copies of the manifest and four
CSS files. Each required entry is removed and duplicated in turn; equal-length
duplicate/omission replacements, a checksum-valid extra entry, malformed hashes,
unexpected paths, blank/malformed entries, encoding errors and a missing manifest
are also rejected. Invalid manifests must fail before any checksum output. Each
CSS file is separately tampered with in a disposable copy and must produce a
`sha256sum` failure. The original manifest and CSS are never edited by the tests.

Test-first evidence: against the original assets command, the 13 test methods
produced 37 expected negative-case assertion failures, while positive manifests
and checksum tampering checks passed. After implementation all 13 methods pass
(43 positive/negative checks including subcases).

**Task 2C verification results:**

| Check | Result |
| --- | --- |
| Python manifest/build-command regression tests | **PASS**, 13 methods, all positive/negative cases |
| Original manifest validator + SHA-256 verification | **PASS**, all four files |
| Complete existing Node suite | 141 **PASS**, zero failures, 15 **BLOCKED** |
| CSS and manifest bytes compared with Task 2C starting copy | **PASS**, all 14 CSS/manifest files unchanged |
| Historical reproduction script, tests, configuration and package/lock bytes | **PASS**, unchanged |
| `git diff --check` | **PASS** |
| Real Podman OCI image build | **NOT RUN**, separate approval required |

The initial Node run inside the sandbox had three process-launch `EPERM`
failures, matching the R1 failures listed above. The approved rerun outside the
sandbox resolved all three. The 15 blocked checks comprise ten parser tests
requiring PostCSS/selector-parser and five reproduction/projection builds
requiring the locked Tailwind dependency tree. Blocked tests are not passes.

Historical CSS reproduction is separate from this input validation. No changes
are made to `scripts/build_css.js`, its tests, Tailwind configuration, input CSS,
package/lock files or frozen CSS. Existing reproduction tests still need the
locked dependency tree; no dependency installation or CSS compilation is
authorized for Task 2C. Byte identity and the available non-compiling regression
checks establish that those inputs and the reproduction implementation are
unchanged; exact historical output reproduction is not reverified here.

No Podman image build is run for this task. A real build remains a separate
approval point after Christian's and ChatGPT's joint code review. No containers,
images, databases, volumes, commits, pushes or deployments are changed.
