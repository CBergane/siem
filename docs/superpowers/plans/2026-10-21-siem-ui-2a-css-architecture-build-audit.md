# SIEM UI-2a: CSS architecture and build audit

Date: 2026-10-21. Repository: CBergane/siem.
Branch: `refactor/siem-modernization`.
Baseline and inspected HEAD: `53702ae03b8bccdfeb8a000c269e1d7e9ca30078` (`53702ae`).
Status: documentation only; **stop for independent review before implementation**.

**Goal:** Establish a reproducible CSS build and a small shared presentation system without surprising public, authentication or authenticated application users.

**Recommendation:** Approach B: one shared Tailwind foundation, followed by independently generated, scoped public/authentication styles. First establish provenance and reconcile the existing source/output differences under review. Rebuilding today's `input.css` and replacing `output.css` is not a safe cleanup operation.

The branch, full HEAD and empty worktree were confirmed before source inspection. Required reading: [approved UI audit][ui-audit], [UI-1a implementation report][ui1a] and [UI-1b implementation report][ui1b]. These reports describe earlier revisions, not necessarily this baseline. In particular, `53702ae` already corrects both request-join redirects and removes their expected-failure decorators; the old unresolved-defect descriptions must not be carried forward. [core-views] [core-tests]

Evidence labels:

- **VERIFIED:** Direct source/history inspection or the fresh, offline CSS parsing described in §5. This does not establish deployed or rendered behavior.
- **HISTORICAL:** Results recorded by UI-1a/UI-1b; not rerun here.
- **PROPOSED:** Architecture, design values, files, commands and acceptance gates for later approved work.
- **UNVERIFIED:** Exact CSS regeneration, browser appearance, computed styles, accessibility measurements and deployment state where no fresh evidence exists.

Only this document is created in the repository. No CSS generation, package installation, dependency upgrade, application test, Django server, migration, production access or external network request was performed. No infrastructure, HMAC, commit, push, merge or deployment action is included.

## 1. CSS/build inventory

### Authored and generated files

Sizes and SHA-256 values below are **VERIFIED** baseline bytes, not regeneration results.

| Path | Ownership and role | Baseline evidence |
| --- | --- | --- |
| [static/css/input.css][css-input] | Authored source, 405 lines. Three `@tailwind` directives; public components inside `@layer components`; global base rules; shared/legacy effects; final unlayered `/* UI-1b public forms */` section. | 15,258 bytes; SHA-256 `bfc8f995d77ad767c512d14f4cd0f690b41056e2cf194f7fb69ad1fec4894076`. |
| [static/css/output.css][css-output] | Checked-in generated shared bundle. Contains Tailwind 3.4.18 banner, preflight, utilities, global neon form styles, old slide animation and some legacy login components. | 30,157 bytes; 414 parsed rules; SHA-256 `dacc111d9b695b9e0083061a6b568a3ac5ee454d3a3c7719f695eccd640aa3cf`. |
| [static/css/public-landing.css][css-landing] | Checked-in generated **full bundle**, not just landing components. UI-1a compiled all of its then-current `input.css` and content. | 41,075 bytes; 572 parsed rules, including 29 rules beginning `.frc-landing`; SHA-256 `dee1228e64907673e12ffc5ed663a65054b4da4e4ac071389d1221801ec49f99`. |
| [static/css/public-auth.css][css-auth] | Checked-in generated component-only overlay. UI-1b extracted the final marked source section before compilation. | 7,840 bytes; all 49 rules / 62 selector-list members begin `.frc-auth`; no keyframes, preflight or utility bundle; SHA-256 `c6622c3ca4c6ea1804bbb033166d68a3536c9860d2332e49074f26e9ed7f92f6`. |
| [tailwind.config.js][tw-config] | Authored configuration. Scans `./templates/**/*.html`, `./apps/**/templates/**/*.html`, `./apps/**/forms.py`, `./static/**/*.js`. Extends slate 50–950 with the conventional values; `plugins: []`. | No separate page configuration, safelist, prefix, `important`, `darkMode` or preflight override. No declared PostCSS/Browserslist configuration found. |
| [package.json][package] / [package-lock.json][lock] | Authored npm manifest and generated dependency lock. Only direct frontend dependency is dev dependency `tailwindcss: ^3.4.0`. | Lockfile v3 resolves Tailwind **3.4.18**, PostCSS **8.5.6**, selector parser **6.1.2**, with resolved URLs/integrities. No root Node/npm engine pin. |
| [templates/base.html][base] | Authored asset/shell owner. Unconditionally loads `output.css`, then child `extra_head`. Provides navigation, main/messages/footer and JavaScript initialization. | Existing blocks support separate shells without a framework change. No stylesheet-choice block surrounds `output.css`. |

Rule counts include keyframe steps and rules inside media queries. They are parser counts, not counts of components or measurements of transfer cost. All generated assets contain expanded CSS; no `@apply`, `@tailwind` or runtime `@layer` directives remain. Tailwind's authored layers do not provide browser cascade-layer isolation in these files.

### Existing build and delivery path

| Source | VERIFIED behavior | Consequence |
| --- | --- | --- |
| [package.json][package] | `build`: `tailwindcss -i static/css/input.css -o static/css/output.css --minify`; `watch`: same input/output with `--watch`, without minification. | Both write the tracked shared asset. Neither builds `public-auth.css`; no first-class landing build target exists. Do not run either in this checkout for UI-2a. |
| [Dockerfile][dockerfile] | Node `20-slim` assets stage: copies manifests, runs `npm ci`, copies config/templates/apps/static, runs `npm run build`. Python runtime copies the built static tree after `COPY . .`. | A fresh image build replaces checked-in `output.css` from current source but merely carries forward checked-in public assets. It can ship a different shared bundle from direct checkout serving. This is a source-based deployment risk, not an observed production incident. |
| [Dockerfile][dockerfile] / [.dockerignore][dockerignore] | Floating Node/Python base tags; Node tree stays in the assets stage. `.dockerignore` excludes `.env`, `.env.*` except the example, local environments, `node_modules`, staticfiles and runtime files. | The Dockerfile itself is not a clean offline recipe: npm, apt and pip installation require separately provisioned caches/artifacts. Do not invoke an image build for this audit. |
| [Makefile][makefile] | `build` invokes Compose image builds. `collectstatic` is explicit; `lint` runs Python Ruff/Black. | No CSS consistency check or documentation linter is supplied by these targets. No `.github` workflow directory was found. |
| [settings][settings] / [Compose][compose] | WhiteNoise middleware, `CompressedManifestStaticFilesStorage`, `STATICFILES_DIRS=[BASE_DIR/'static']`, `STATIC_ROOT=BASE_DIR/'staticfiles'`; web mounts a named staticfiles volume. | CSS compilation and Django collection are separate operations. Later deployment must reconcile generated files, manifest and volume contents explicitly. No automatic startup migrations/collection should be added. Actual manifest contents were not inspected. |
| Repository-root `tailwindcss`, `firewall-report-center@1.0.0` | Both tracked files are empty. | Neither is an executable cached compiler or build script. |

## 2. Source/output differences

The following table compares actual authored rules and checked-in assets. **Presence or absence is VERIFIED; resulting browser differences remain UNVERIFIED.**

| Selector/dependency | Current authored source | `output.css` | `public-landing.css` / implication |
| --- | --- | --- | --- |
| `body` font family | Explicit expanded system stack in `@layer base`. | Only preflight `body{margin:0;line-height:inherit}`; font inherited from preflight `:host,html`. | Adds the explicit body stack. Removing the second landing bundle changes the font source unless preserved intentionally. |
| `.leaflet-container`, `.leaflet-popup-content`, `.leaflet-tooltip`, `#topCountries` | Explicit system font with `!important`. | Absent. | Combined font rule present. It is not landing-scoped, though map elements are absent from the public preview. |
| `.animate-slide-in` | `slideInUp .5s ease-out`, starting at `translateY(20px)`. | `slide-in .3s ease-out`, starting at `translateY(1rem)`. | Uses the current `.5s` version. The second bundle can restyle inherited authenticated landing navigation/messages. |
| `.animate-fade-in`, `.animate-pulse-soft`, `.anim-delay-100` and other used delays | Defined as components. | These components are absent despite template references. | Present. A shared rebuild can activate previously ineffective application classes. |
| `.gradient-bg` and green/red/yellow variants; `.card-hover` / `:hover` | Defined as shared components. | Absent. | Present. Consumers include base branding, stats cards, overview, inventory and installation panels. Do not call activation of hover transforms a build-only fix. |
| `[x-cloak]`; global `*` transition | Authored in the global base layer. | Absent. | Present, including `[x-cloak]{display:none!important}`. Adding/removing these affects menus and transitions beyond public content. |
| `.frc-landing …` | Present in a Tailwind component layer. | Absent. | Scoped public rules present, alongside unscoped reset/components/utilities. |
| `.frc-auth …` | Final unlayered section, appended after UI-1a. | Absent. | Absent from the old landing bundle; present in `public-auth.css`. Compiling the entire current input would also emit the auth rules into the shared bundle. |
| `#worldMap`; `#worldMap .leaflet-pane`, `.leaflet-top`, `.leaflet-bottom`, `.leaflet-control` | Position/z-index rules in components. | All absent. | `#worldMap` exists, but the nested Leaflet z-index rules are absent. Authored declarations are not proof that JIT emitted them. |
| `.helptext`, `ul.errorlist`, `ul.errorlist > li` | Defined in base with `@apply`. | Absent. | Also absent. The auth overlay has its own `.frc-auth … .errorlist` rules; older reports' general references to shared error styling do not establish emitted rules. |
| Representative utilities | Current templates use `h-96`, `text-slate-300`, `bg-slate-950` and other newer classes. | Those three utility selectors are absent. | Present. Fresh content scanning can change application dimensions/colors even without changing component definitions. |

History provides useful provenance, **not proof of a successful rebuild**:

- `output.css` last changed when added in `36653b0a929d9f67584a14ac9c352a2b562355cb`. That revision has an older, 3,563-byte input containing `slide-in .3s`, its configuration/content and a Tailwind 3.4.18 lock. It is the first historical reconstruction candidate.
- UI-1a commit `1f0db09b55390988da43a6c67425ff2c3e2cb47a` contains the current landing asset and its then-current 10,770-byte input. Current login/request templates and input differ from that snapshot; its package/lock/config and shared/landing output bytes match this baseline.
- Current auth output comes from the marked section, not the whole input. UI-1b records repeated identical builds with locked 3.4.18; this audit confirms its recorded hash and selector scope, not a fresh regeneration. [ui1b]

Therefore a current-tree full build is not an exact reproduction recipe for either historical full bundle. Recovering an old asset and generating an approved new asset are separate tasks. Do not reconstruct source by editing minified output or assume removing only the UI-1b section restores the complete UI-1a build inputs.

### Unused and legacy candidates

No current literal class consumers were found for `.login-body`, `.cyber-grid`, `.particle` and its position/delay family, `.terminal-cursor`, `.neon-border`, `.cyber-input`, `.cyber-button`, `.logo-glow`, `.matrix-bg` or `.alert` in inspected templates/forms/static JS. A text search for `alert` also matches Django variables, icon names and `role="alert"`; those are not `.alert` class consumers. Several old effects remain in the generated landing bundle and neon components remain in the shared bundle. These are **cleanup candidates**, not a claim of runtime CSS coverage.

`.htmx-indicator` source rules likewise have no literal current consumer and are absent from both full outputs. Conversely, gradients, card hover, animations, `[x-cloak]`, map sizing, global inputs and scrollbar rules have active consumers or global reach; they must not be deleted as unused merely because some are currently missing from output.

[templates/logs/logs_list.html][legacy-logs], [apps/logs/templates/logs/logs_list.html][app-legacy-logs] and their alternate fragments are scanned despite being dormant for the current URLconf. The active view renders `templates/logs/log_list.html`; alternate templates reference absent detail/export/partial URL names. [log-views] [log-urls] They can retain utilities in new output. Keep their deletion and changes to scan globs outside automatic UI-2 cleanup. Widget classes in [apps/core/forms.py][core-forms] are also scanned even though the current public form manually renders controls without those widget class attributes.

## 3. Current page asset matrix

Order is the order of active stylesheet links in inherited source. Byte totals are uncompressed local CSS, excluding any external asset and browser caching. These are **VERIFIED template relationships**, not observed HTTP responses.

| Page / state | Body and navigation boundary | Stylesheets in order | Local CSS bytes |
| --- | --- | --- | --- |
| `/landing/`, anonymous | `.frc-landing`; custom public header and native `<details>` mobile menu. | `output.css` → `public-landing.css` | 71,232 |
| `/landing/`, authenticated member/superuser | Still `.frc-landing`; `nav` uses `block.super`, so application navigation remains. | Same two full bundles. | 71,232 |
| `/login/`, anonymous/error | `.frc-auth`; custom public header/main/footer. Authenticated requests redirect in the view. | `output.css` → `public-auth.css` | 37,997 |
| `/request-join/`, anonymous | `.frc-auth`; custom public header/main/footer. | `output.css` → `public-auth.css` | 37,997 |
| `/request-join/`, authenticated | Still `.frc-auth`; application navigation inherited with `block.super`. | Same shared bundle and scoped overlay. | 37,997 |
| `/dashboard/` overview | Base body `bg-slate-900 text-gray-100 min-h-screen`; authenticated navigation. | `output.css` → external Leaflet **1.9.4** CSS in `extra_head`. | 30,157 + unmeasured external CSS |
| Logs, Servers, Inventory, agent installation, alert rules/history/channels/forms, organization keys/agents/install/selection, Super pages | Base body and navigation; no page stylesheet override in inspected full-page templates. | `output.css` only. | 30,157 |
| Public `/organizations/` placeholder; login-gated `/agents/` placeholder | Same base; navigation chosen by `user.is_authenticated`. | `output.css` only. | 30,157 |
| Active HTMX stats/recent-event fragments | No document/head; consume parent utilities/components and JS/icon initialization. | No links of their own. | Parent-dependent |
| `/accounts/…` allauth auxiliary pages; Django admin | No project-owned `account/` or admin template overrides found. Installed template inheritance/assets were not rendered or inspected in a matching runtime here. | **UNVERIFIED; do not assume project `base.html` coverage.** | Unmeasured |

Source anchors: [base], [landing], [login], [join], [overview], [inventory], [log-list], [history], [rule-form], [keys], [agents], [stats], [recent]. The commented Tailwind CDN script in `base.html` is inactive. The active base does still reference Alpine, HTMX, Chart.js and Lucide CDNs; overview adds Leaflet JS, and flags/maps use external resources. CSS/npm reproducibility does not make those browser resources offline or pinned. None was contacted.

## 4. Global selector, duplication and cascade risks

1. **Duplicate full foundations on landing.** Both full bundles include identical reset patterns such as `*,:after,:before{box-sizing:border-box;border:0 solid #e5e7eb}`, `:host,html`, `body`, control normalization and Tailwind custom-property initialization. Their resets generally repeat the same values; duplication alone does not prove a visible defect. Later differing components/utilities and global rules create the substantive cascade risk. Auth has only one preflight, because its overlay has no reset.
2. **Global form specificity overrides ordinary utilities.** `input:not([type=checkbox]):not([type=radio]):not([type=file])` has specificity `(0,3,1)`; a normal utility has `(0,1,0)`. Background/border/padding and `outline:none` can beat template utilities even when the utility is later. Focus adds another pseudo-class. `select`/`textarea` have lower-specificity branches of the same rule. Inspect all three separately.
3. **Auth intentionally depends on load order.** `.frc-auth .auth-form input:not([type=checkbox])` also has specificity `(0,3,1)` and loads later. Its focus counterpart ties the global input focus selector and replaces neon shadow with the blue outline. Reversing order or increasing global specificity breaks this contract. The overlay also relies on shared box sizing/control normalization and Tailwind custom properties from `output.css`.
4. **Global versus opt-in is currently mixed.** `:root` neon variables, `body`, universal transitions, scrollbar pseudo-elements, bare form selectors, `[x-cloak]`, help/error classes and Leaflet font/ID rules are not page-scoped. `.gradient-bg`, `.card-hover` and animation classes are globally named opt-in components. Only `.frc-landing …` and `.frc-auth …` selectors establish page boundaries. Scoping additions does not scope the rest of a generated bundle.
5. **Conditional template inheritance crosses shells.** Authenticated landing/request visitors use application navigation inside public body scopes. Narrowing the landing bundle must preserve the navigation's effective font, gradients, transitions, cloak behavior and utilities on those pages until intentional changes are approved. Anonymous-only screenshots are insufficient.
6. **Unlayered auth and JIT pruning need deliberate treatment.** The final auth source is outside `@layer`; a full build emits it, while component-layer selectors depend on detected candidates. Static scanning includes inline scripts/comments and dormant templates, not just visible HTML classes. Neither an authored selector nor a broad text hit proves runtime use. Keep complete literal class alternatives; avoid dynamic constructions such as `text-{{ color }}-400`.
7. **Dark/reduced-motion behavior is not implied by the shell.** Both full assets contain `@media (prefers-color-scheme:dark)` for their five `dark:` variants; `<html class="dark">` does not make those emitted media rules class-driven. `output.css` has no reduced-motion override. The overlays limit overrides to their respective body scopes. No global theme-mode or motion change belongs in build cleanup.
8. **External/inline visualization styles remain consumers.** Leaflet CSS loads after shared CSS; generated `!important` font declarations, IDs, inline style changes and canvas/chart colors need separate observation. Preserve map dimensions, stacking and dashboard DOM/IDs when testing a foundation change. Do not redesign dashboard panels, alter polling or modify their data contracts during UI-2.

## 5. Offline build reproducibility

### What was verified in this environment

There is no project `node_modules`. Host Node is available, but Tailwind/PostCSS are not resolvable from the project. The configured `podman` executable points at an unavailable remote socket. Native `/usr/bin/podman --remote=false` can inspect the existing local cache; the UI-1a/UI-1b image `f4257165c4b1` is not listed there.

An existing native cached image `6088e44726fe5c5a6b66608628c710fd8c07e3cbaf5933dac996ad970eb2a4d3` has tools under `/src/node_modules`, but they differ from this repository:

| Tool | Repository lock | Cached parser environment |
| --- | --- | --- |
| Node | Dockerfile requests floating `20-slim`; no exact runtime pin | `v24.21.0` |
| Tailwind | 3.4.18 | 3.4.19 |
| PostCSS | 8.5.6 | 8.5.29 |
| postcss-selector-parser | 6.1.2 | 6.1.4 |

That image was used **only to parse existing CSS**, not to compile it. An allowlisted JSON stream of static CSS/JS, templates, forms and manifests was passed to a disposable Node container: `--pull=never --network=none --read-only --cgroups=disabled --cap-drop=all --security-opt=no-new-privileges --tmpfs /tmp:rw,noexec,nosuid,size=64m`. No host directory, runtime `.env`, database or credentials were mounted. PostCSS parsed the assets and walked rules/selectors; Node/Python calculated byte hashes. An initial invocation combined a PID limit with disabled cgroups and was rejected before execution; removing that incompatible limit allowed the inspection to finish with exit 0. No service or host configuration was changed.

Session-local evidence: `/tmp/siem-ui2a-inspect.py` and `/tmp/siem-ui2a-css-inspection.json`. These may be cleaned up; the source facts, hashes and results are recorded above. The different parser version is suitable for syntax/scope inspection here, not evidence of locked compiler equivalence. No CSS build was attempted with 3.4.19.

### Reproduction status by generated asset

| Asset | Exact source/command candidate in an already provisioned locked environment | Current status |
| --- | --- | --- |
| `output.css` | Snapshot `36653b0a929d9f67584a14ac9c352a2b562355cb`; compile its complete input/config/content using its lock, writing to temporary output. | Provenance candidate only; **byte reproduction UNVERIFIED**. Current source is demonstrably different. If historic output does not match, stop and investigate; do not silently bless new bytes. |
| `public-landing.css` | Snapshot `1f0db09b55390988da43a6c67425ff2c3e2cb47a`; complete input/config/content. UI-1a used `npm run build -- --output static/css/public-landing.css`. Prefer one explicit temporary `-o` for audit reproduction. | Historical successful build; current asset matches that revision. **Fresh byte reproduction UNVERIFIED.** Rebuilding with today's templates/input is a new artifact. |
| `public-auth.css` | Current baseline; extract exactly the text after the single `/* UI-1b public forms */` marker; compile without adding `@tailwind` directives, using current config and temporary `-o`. | Historical repeated identical build/hash; fresh scope/hash confirmed. **Fresh byte reproduction UNVERIFIED.** |

There is currently **no verified, clean, offline end-to-end regeneration of all three assets**. The missing matching build environment is an explicit UI-2b prerequisite. Do not install packages, extract a replacement dependency tree, use `npx` to fetch a compiler, update Browserslist or accept the cached newer versions to fill that gap in UI-2a.

### Safe reproduction recipe for a later matching offline environment

The following is a **PROPOSED verification recipe, not executed here**. It needs an already provisioned immutable Node image whose `/app/node_modules` corresponds to the repository lock. Set `SIEM_TAILWIND_IMAGE` to its local immutable ID; absence or version mismatch must fail. It uses three complete Git source snapshots, two fresh containers per asset, no package manager, no network and no tracked output writes. The native Podman path is specific to this host; another environment must explicitly select its existing local engine.

```bash
rtk proxy python3 - <<'PY'
import hashlib, json, os, subprocess, tempfile
from pathlib import Path

image = os.environ['SIEM_TAILWIND_IMAGE']
root = Path.cwd()
evidence = Path(tempfile.mkdtemp(prefix='siem-ui2a-repro-'))
cases = [
    ('output.css', '36653b0a929d9f67584a14ac9c352a2b562355cb', 'full'),
    ('public-landing.css', '1f0db09b55390988da43a6c67425ff2c3e2cb47a', 'full'),
    ('public-auth.css', '53702ae03b8bccdfeb8a000c269e1d7e9ca30078', 'auth'),
]
worker = r'''
const fs = require('fs'), cp = require('child_process');
fs.mkdirSync('/tmp/source');
cp.execFileSync('tar', ['-xf', '-', '-C', '/tmp/source'],
  {stdio: ['inherit', 'inherit', 'inherit']});
fs.symlinkSync('/app/node_modules', '/tmp/source/node_modules');
process.chdir('/tmp/source');
const lock = JSON.parse(fs.readFileSync('package-lock.json'));
for (const name of ['tailwindcss', 'postcss', 'postcss-selector-parser']) {
  if (require('/app/node_modules/' + name + '/package.json').version !==
      lock.packages['node_modules/' + name].version) throw Error('Lock mismatch: ' + name);
}
let input = 'static/css/input.css';
if (process.argv[1] === 'auth') {
  const parts = fs.readFileSync(input, 'utf8').split('/* UI-1b public forms */');
  if (parts.length !== 2) throw Error('Expected exactly one auth marker');
  input = '/tmp/auth-input.css';
  fs.writeFileSync(input, parts[1]);
}
cp.execFileSync(process.execPath, ['/app/node_modules/tailwindcss/lib/cli.js',
  '-c', 'tailwind.config.js', '-i', input, '-o', '/tmp/generated.css', '--minify'],
  {stdio: ['ignore', 'inherit', 'inherit'], env: {...process.env, npm_config_offline: 'true'}});
const css = fs.readFileSync('/tmp/generated.css');
const ast = require('/app/node_modules/postcss').parse(css.toString());
ast.walkAtRules(rule => {
  if (['apply', 'tailwind'].includes(rule.name)) throw Error('Unexpanded directive');
});
if (process.argv[1] === 'auth') ast.walkRules(rule => {
  if (rule.selectors.some(s => !s.startsWith('.frc-auth'))) throw Error('Unscoped auth');
});
process.stdout.write(css);
'''
all_match = True
for name, revision, mode in cases:
    archive = subprocess.check_output(['rtk', 'proxy', 'git', 'archive', '--format=tar',
        revision, 'package.json', 'package-lock.json', 'tailwind.config.js',
        'templates', 'apps', 'static'], cwd=root)
    command = ['rtk', 'proxy', '/usr/bin/podman', '--remote=false', 'run', '--rm', '-i',
        '--pull=never', '--network=none', '--read-only', '--cgroups=disabled',
        '--cap-drop=all', '--security-opt=no-new-privileges',
        '--tmpfs', '/tmp:rw,noexec,nosuid,size=512m', '--entrypoint', 'node', image, '-e', worker, mode]
    first = subprocess.check_output(command, input=archive)
    second = subprocess.check_output(command, input=archive)
    assert first == second, 'Nondeterministic generation: ' + name
    (evidence / name).write_bytes(first)
    matches = first == (root / 'static/css' / name).read_bytes()
    all_match = all_match and matches
    print(name, len(first), hashlib.sha256(first).hexdigest(), 'MATCH' if matches else 'DIFF')
print('Temporary generated evidence:', evidence)
raise SystemExit(0 if all_match else 1)
PY
```

Version checks above catch obvious mismatch; they do not authenticate an arbitrary cached dependency tree. Before accepting UI-2b, establish the builder's full locked dependency inventory/provenance, exact Node/npm versions, image ID/digest, architecture and default browser-target/minifier environment. Matching Tailwind alone is insufficient. Historical snapshots are forensic inputs, not a proposed permanent dependency on old templates to build future releases.

### Determinism and required future CI checks

- Pin the prepared build environment and complete lock tree; keep compiler/minifier data and browser targets constant. The old reports record an outdated-data warning, not an update instruction to execute. Do not infer fresh reproducibility from a version banner, byte count or one successful invocation.
- Use explicit config, repository-relative content globs, fixed working directory and a clean allowlisted source snapshot. Include forms, inline-template scripts and active HTMX fragments. No ignored local templates, generated `staticfiles`, runtime data or network resources should affect scanning.
- Compile each declared asset to a fresh temporary directory twice, in fresh processes/containers; compare bytes, then compare with reviewed checked-in assets. Record commands, complete versions, source revision and SHA-256. Deterministic minified CSS does not by itself prove deterministic compressed WhiteNoise artifacts; validate those separately if required.
- Parse output to reject unexpanded directives, additional full resets, unscoped overlay selectors and unexpected keyframes/global rules. Add explicit guard assertions for the global form selector, animation duration, body typography, `[x-cloak]`, required utilities and page-specific asset order. Compare contextual rule/declaration lists without collapsing repeated selectors such as `body` or `*,:after,:before`.
- Fail CI on missing/stale declared assets and unauthorized changes to compiler/lock/config/content inputs. A deliberately frozen compatibility asset needs an explicit provenance/hash exception with a removal gate; silently exempting `output.css` forever is not success.
- In a later disposable Django environment, run explicit collection/manifest validation and retrieve each page's referenced asset through the supported static serving path. Verify that an image build and a checkout use the same approved CSS bytes. Do not run migrations or use the shared static volume as a test workspace.

## 6. Architecture options

All options retain Django templates and current frontend libraries. Risk estimates are **PROPOSED judgments** grounded in §§1–5; none has been implemented or visually evaluated.

| Criterion | A. One shared full Tailwind bundle | B. Shared foundation + scoped page styles | C. Separate complete public/application bundles |
| --- | --- | --- | --- |
| Visual regression risk | Broadest immediate blast radius: reconciling reset, missing utilities and global forms affects every base consumer at once. Scoped custom classes can still be used. | Lowest staged adoption risk if the foundation is reconciled first and overlays preserve existing effective styles. Current landing duplicate cannot simply be deleted. | Stronger isolation only if each document receives exactly one full bundle. Authenticated landing/request navigation crosses the proposed boundary. |
| Maintainability | One source/output path; easiest global changes but page rules share one lifecycle. | Small source ownership boundaries; shared utilities/tokens plus a few explicit overlays, following the existing auth precedent. | Shared tokens/components can drift between builds unless configs and inputs stay shared. Greater cognitive cost deciding which shell owns each page. |
| Build complexity | One compiler invocation; easiest freshness checks. | Three explicit outputs from common locked tooling; scope and order checks required. Avoid ad hoc marker extraction as the permanent interface. | At least two full entry points and content sets, plus auth ownership rules and per-template bundle selection. |
| Duplication/cache | One reset/utility set per page and across navigation; all page components downloaded everywhere. | One reset/utility set per page; small repeated declarations in overlays are acceptable. Shared foundation remains cached across page types. | Repeats resets/utilities across separate assets and page transitions even if not simultaneously loaded. Loading both recreates today's risk. |
| Scope/cascade | Global reset/utilities and any bare selectors share one cascade. Namespaced components remain possible. | Explicit foundation → scoped overlay contract. Prefixing custom rules does not automatically scope generated utilities or `:root`/keyframes. | Full bundle selection becomes a template contract. Scoped custom CSS is still necessary within each application. |
| Deployment | One build/collect path; a stale file affects every page. | Build all declared assets atomically, then collect; preserve filenames/static manifest behavior. Missing/stale overlay is a release failure. | Build/collect complete sets atomically; mixed old/new templates can select the wrong reset. More rollback combinations. |
| Testing | Full public/auth/app regression suite for every shared change. | Full coverage for foundation changes; focused shell/state checks for scoped overlay edits, plus cross-shell inherited navigation checks. | Public/auth and app suites plus bundle exclusivity and authenticated-public navigation tests; shared token changes still require both. |
| Migration effort | Small configuration change, substantial shared-style reconciliation/review. | Moderate, incremental extraction and build changes; closest to UI-1b and current `extra_head` extension points. | Largest shell/config/content partitioning effort; no product separation requirement currently justifies it. |

A is a reasonable later simplification after style drift and page scopes are controlled. C may fit independently released applications, which this repository does not presently establish. Neither smaller byte size nor stronger conceptual separation outweighs regression risk for this phase.

## 7. Recommended target architecture and shared design system

### 7.1 Target ownership and transition rules

**PROPOSED B:** Keep `output.css` as the single foundation link in `base.html`, then load `public-landing.css` or `public-auth.css` only through the existing page `extra_head` blocks. Keep current asset URLs. The foundation eventually contains one preflight, the shared utility set and deliberately adopted shared components; each page overlay contains only scoped authored rules expanded with `@apply`, with no `@tailwind base/components/utilities` bundle of its own.

Proposed source boundaries, created only in later approved work:

- `static/css/input.css`: foundation entry point; baseline-compatible global rules first, then approved foundational components. Do not silently turn every currently authored component on.
- `static/css/public-landing.input.css`: authored `.frc-landing` rules and any explicitly reviewed landing compatibility rules.
- `static/css/public-auth.input.css`: authored `.frc-auth` rules, replacing the fragile end-of-file marker interface.
- `scripts/build_css.js`: a small Node standard-library orchestrator using the installed locked CLI, explicit input/output mapping and temporary check outputs. `package.json` exposes build/check targets; Docker invokes the same build path. Do not add a bundler or dependency.
- `templates/includes/`: only repeated presentation, with explicit include arguments. Existing URL names, permissions, form names/actions, contexts and fragment contracts remain authoritative.

The transition has a hard constraint: **new foundation bytes and removal of the landing full bundle must be reviewed together against each page's previously effective cascade**. The current landing relies on utilities/global components absent from `output.css`. A narrower sidecar alone cannot replace those dependencies. Scope any necessary compatibility rules to `.frc-landing` while preserving the authenticated navigation inside it; inspect specificity rather than relying on selector prefixing alone.

UI-2b first reproduces/proves the baseline, then proposes a declaration/utility diff. Keep the served baseline frozen if equivalent foundation/scoped assets cannot yet be established. Missing legacy classes must not be activated incidentally. Any intended font, gradient, hover, animation, input or spacing change moves to UI-2c with explicit visual approval. A temporary historic-source/hash exception is safer than an unreviewed global rebuild, but must be recorded as incomplete reconciliation, not claimed as the final build architecture.

Avoid a second full application bundle, new shell framework, global tenant selector, blanket `!important` or blanket resets. Tailwind's `important` selector configuration is not a substitute for inspecting raw authored CSS, keyframes or variable initializers. Page overlays must pass actual selector inspection after generation.

### 7.2 Small proposed design system

These values develop §7 of the approved UI audit and the existing public/auth implementation. They are **PROPOSED defaults awaiting computed contrast and visual review**, not instructions to change all pages at once. Prefer standard Tailwind utilities; add semantic aliases only for repeated intent that is otherwise difficult to maintain. Preserve public canvas slate-950 and application slate-900 initially.

| Area | Proposed convention | Adoption boundary |
| --- | --- | --- |
| Color/surfaces | App canvas `slate-900` `#0f172a`; public/auth canvas `slate-950` `#020617`; current public panels slate-900, application panels slate-800 `#1e293b`; control border slate-600 `#475569`; text slate-100 `#f1f5f9`, secondary slate-300 `#cbd5e1`, muted slate-400 `#94a3b8`. Primary blue-600 `#2563eb`, hover blue-700, focus blue-300 `#93c5fd`. | Explicitly scoped/opt-in components. No global input or body palette replacement in UI-2b. Validate final combinations, especially opacity utilities and borders. |
| Semantic states | Error/critical red-400, high orange-400, medium amber-400, low blue-400; successful result green-400, warning amber-400, information blue-300, inactive neutral slate. Always include text. | Preserve existing severity/status values and meanings. Enabled, last received, acknowledged and delivery result remain separate states; do not invent health thresholds. |
| Typography | Existing system sans; monospace for IP/host/ID/commands. Body `text-base` with roughly 1.5 line height; dense tables `text-sm`; metadata `text-xs` or `text-sm`; section `text-xl`; app title `text-3xl`; preserve public responsive hero scale. | No new webfont. Public/auth explicit font stacks remain until observed parity permits consolidation. |
| Spacing/shape | Tailwind 4px scale: 2/3/4/6/8/12/16 for 8/12/16/24/32/48/64px. Mobile gutters 4, desktop 6/8; panels p-4/p-6, public/auth retain p-6/sm:p-8; control radius rounded-lg, panel rounded-xl. | Adopt where touched; do not resize/reorder dashboard panels. No new spacing engine. |
| Buttons/links | Blue primary, neutral bordered secondary, explicit destructive label/treatment; native button versus link semantics; visible hover/focus/disabled states. Underline inline text links. Aim for `min-h-11` / 44px primary targets and wrapped action rows. | Keep POST/CSRF and existing actions; no generic include accepting unsafe HTML or arbitrary permission logic. |
| Cards/panels | Quiet bordered surfaces, consistent title/body/action spacing; hover movement only if explicitly approved for an interactive item. | New opt-in component styles must not activate old `.card-hover` consumers across the dashboard. |
| Forms/validation | Explicit labels, help/error associations, `aria-invalid`, native control behavior/autofill; retain nonsensitive values, never passwords/secrets. Keep visible blue focus and meaningful text errors; no new blanket form selector. | Existing public forms are the starting precedent. A shared field include is optional only where bound/manual field contracts actually match. |
| Tables/pagination | Semantic headers and accessible names; readable dense text; contained horizontal scrolling; wrapping long labels/identifiers where useful. Pagination uses a labelled navigation, current-page text/`aria-current`, reachable disabled states. | Styling may be shared. Fixing duplicate/encoded query parameters, filter values or redirect retention belongs to later behavior work, not UI-2. |
| Severity/status badges | Small text badge plus consistent semantic color; unknown values display escaped text in a neutral style. Proposed `templates/includes/status_badge.html` takes an already-known value/label and contains a fixed class mapping. | No dynamic Tailwind string concatenation, model changes or changed status calculations. |
| Navigation/mobile | One reused application navigation with current location, existing destinations, wrapping account actions and a keyboard-operable mobile disclosure. Prefer the existing native details pattern where practical. | Preserve anonymous/authenticated branches and Super visibility. No dashboard/sidebar redesign is needed; choose compact header first. |
| Focus/accessibility | Visible `focus-visible` outline/ring, offset and unclipped target; skip link to focusable main; meaningful heading/landmark labels; text alongside icons/color. | Add application scope deliberately; do not weaken current public/auth focus selectors. Test sticky-header obstruction and mobile menu focus. |
| Reduced motion | Scoped suppression of decorative animation/transitions; preserve loading text and usability when spinners stop. | Extend to touched application shell/components in UI-2c/d. Pausing or changing polling requires its own behavior decision. |
| Loading/error/empty | Consistent presentation for loading, valid empty, filtered empty, denied, error and stale content; no error-to-zero substitution. Proposed `templates/includes/empty_state.html` and message treatment accept existing safe text/URLs only. | UI-2 can define presentation and synthetic examples. Dashboard fetch/retry/session/polling behavior and new data alternatives stay outside this phase. |

Potential includes are `templates/includes/page_header.html`, `status_badge.html`, `empty_state.html` and `app_navigation.html`; create each only when two real compatible consumers justify it. Do not make a general component framework, move permissions into includes, introduce React/Vue or rewrite existing forms for reuse.

## 8. UI-2b through UI-2e implementation roadmap

Everything below is **PROPOSED**. Each checkpoint needs separate authorization and independent review of its concrete diff and evidence before the next begins. None authorizes commit/push/deploy. Shared invariants apply at every gate: no models, APIs, view behavior, permission policy, authentication/session/crypto changes, HMAC v2 activation, external service calls or dashboard panel/data-contract redesign. Keep all navigation boundaries, organization access, CSRF and POST logout.

### UI-2b — Reproducible CSS build and scoped asset cleanup

**Exact candidate files:** `scripts/build_css.js` (new); `package.json`; `Dockerfile`; `tailwind.config.js` only if a minimal explicit entry/scope setting is required; `static/css/input.css`; new `static/css/public-landing.input.css`, `static/css/public-auth.input.css`; generated `static/css/output.css`, `static/css/public-landing.css`, `static/css/public-auth.css`; `apps/core/tests.py` for asset-order/isolation assertions; `docs/LOCAL_DEVELOPMENT.md` for the reviewed build procedure. `package-lock.json` is a protected input, not a planned dependency-change target. Template changes are not needed to preserve existing URLs/order.

**Allowed changes:** Explicitly declare all three asset builds and a check mode that writes only temporary outputs. Extract page sources without changing their meaning. Remove only proven obsolete selectors after matching-output and cascade review. Scope the landing overlay and eliminate its second full reset only once its missing utility/component dependencies are safely supplied. Do not replace the shared bundle with a fresh build merely to make a freshness check green.

**Dependencies:** A preprovisioned immutable 3.4.18/full-lock builder; the forensic checks in §5; a baseline synthetic browser capture before served CSS changes. Reconcile differences in small steps: (1) baseline provenance/build evidence, (2) source extraction/build entry points, (3) equivalent scoped-asset/foundation replacement. Each step has its own reviewable diff. If equivalence is not established, keep existing served bytes and report scoped cleanup blocked; submit intentional presentation differences for UI-2c approval.

**Tests:** Two fresh offline compilations per declared output; byte/hash comparisons; PostCSS rule/selector/global-reset checks; global input specificity and animation/body/utility diff; focused `apps.core` asset-order/isolation assertions; the representative public/auth/application browser matrix in §9. Test the generated image static tree and explicit disposable `collectstatic` manifest against the approved generated assets.

**Acceptance:** One documented build path covers all three assets; same complete inputs produce identical bytes; CI detects stale output without overwriting tracked files; no undeclared dependency/version changes; one full foundation per page after cleanup; no unscoped page overlay rules or unexplained presentation differences. If the temporary compatibility exception remains, the checkpoint must explicitly record its incomplete cleanup and require another independent gate before replacement.

**Rollback:** Restore the entire corresponding source/config/generated-asset set and build references together. Preserve recorded baseline CSS hashes and screenshots. In a later deployment, revert templates/assets/manifest as one release and explicitly recollect into the intended static destination; do not delete or rewrite shared volumes during audit/testing.

**Independent review:** A reviewer checks compiler provenance, source/output changes and parsed cascade evidence, plus public and authenticated-public screenshots. Hash equality establishes reproduction only; it cannot approve a deliberately different cascade.

### UI-2c — Shared design tokens and foundational components

**Exact candidate files:** `static/css/input.css`; `static/css/public-landing.input.css`; `static/css/public-auth.input.css`; their three generated counterparts; `tailwind.config.js` only for approved semantic aliases; new `templates/includes/page_header.html`, `status_badge.html`, `empty_state.html` where warranted; `templates/base.html` messages; `templates/core/landing.html`, `templates/registration/login.html`, `templates/core/request_join.html` only for reviewed token/component parity; `templates/logs/log_list.html` and `templates/organizations/org_keys.html` as small application pilots; `apps/core/tests.py`, `apps/logs/tests.py`, `apps/organizations/tests.py` for the touched presentation contracts; `docs/LOCAL_DEVELOPMENT.md` for component/build guidance.

**Allowed changes:** Approve the small palette/type/spacing/focus/state conventions in §7.2, introduce opt-in components and adopt them in the limited pilots. Preserve existing public/auth visual treatment unless a specific difference is approved. Use the build from UI-2b. No broad rewrite of utility classes across every template, new component dependency, filter/query/pagination behavior fix or credential display change.

**Dependencies:** UI-2b reproduction and safe asset boundaries; approved token values and explicit decision about global form/font/animation legacy behavior. Components consume existing strings, states, counts and already-authorized destinations; they produce markup/styles only, with no new context/API requirement.

**Tests:** Fresh build check; focused template/HTTP assertions for existing forms/messages/pilot labels, escaping, accessible state text and one-time key-display boundaries; computed color contrast and typography, keyboard focus, narrow/zoomed layout and reduced motion for each adopted component. Retain current login/session/CSRF/request recovery regression tests.

**Acceptance:** Component class mappings survive scanning; errors/statuses remain textual; focus is visible; no unintended global cascade delta or changed form/query/authorization contract. Dashboard panels and their data/DOM contracts are untouched. Pilot scope must stay small enough to review each visual change.

**Rollback:** Revert each include plus all consumers and generated CSS in its checkpoint; avoid leaving a template referencing a removed component or a token absent from its stylesheet.

**Independent review:** Review token/state samples, public/auth parity and the two synthetic pilot pages, including long values, errors and empty data. Verify no generic color/status mapping changes operational meaning.

### UI-2d — Authenticated navigation, responsive menu and active-page indicators

**Exact candidate files:** `templates/base.html`; new `templates/includes/app_navigation.html`; `static/css/input.css` and generated `static/css/output.css`; scoped public/auth input/output files only if inherited-navigation compatibility requires them; `apps/core/tests.py`, `apps/dashboard/tests.py`, `apps/organizations/tests.py` for navigation visibility, destinations and active markers. Current public templates are contract references; they should retain `block.super` on authenticated landing/request pages. No new JavaScript file is planned if native disclosure suffices.

**Allowed changes:** Extract the authenticated navigation without altering its link set/visibility, add one responsive disclosure for narrow widths, active-page markers using `request.resolver_match` namespace/URL name, current-location semantics, labelled controls and wrapping user/logout actions. A group may show active styling while only the matching destination has `aria-current="page"`. Prefer exact existing named routes; use the existing `org_settings_keys`, `org_settings_agents`, `org_settings_install` names where applicable. Do not add a global organization selector or new permission context.

**Dependencies:** UI-2c shell styles and reviewed navigation choice. Use one destination/visibility definition for desktop/mobile; preserve ordinary member versus global-superuser link boundaries and existing no-membership behavior. Settings' selected organization remains local to its current workflows; do not imply it filters every page.

**Tests:** Anonymous, active member, read-only, no-membership, inactive/deleted membership where existing access applies, staff and superuser fixtures. Check dashboard, Logs, Inventory, Alerts, organization settings, Super pages and authenticated landing/request navigation at desktop/mobile widths. Match existing destinations, verify exact active marker, no ordinary-user Super links, POST/CSRF `account_logout`, no mutation via GET, keyboard/disclosure/escape/focus behavior and no-JS reachability. Preserve existing operation-specific authorization tests; navigation is not authorization.

**Acceptance:** All previously available destinations remain reachable at 320px and desktop; active location is accurate; only permitted platform links appear; long email/name values wrap; logout remains POST; focus is visible/unobscured. Disclosure is usable without a CDN; if an overlay or Alpine dependency is chosen instead, its focus restoration, Escape and blocked-library fallback need separate explicit evidence. No dashboard content/polling/API change.

**Rollback:** Revert the navigation include, base caller, related CSS/generated assets and navigation assertions together. Recheck inherited navigation on both public body scopes; do not leave different desktop/mobile permission branches.

**Independent review:** Compare anonymous/member/no-membership/staff/superuser navigation before and after, including authenticated public pages. Review link-set/visibility diffs and keyboard/mobile recordings separately from styling preference.

### UI-2e — Representative-page regression and accessibility verification

**Exact candidate files:** `apps/core/tests.py`, `apps/core/test_admin.py`, `apps/dashboard/tests.py`, `apps/alerts/tests.py`, `apps/organizations/tests.py`, `apps/logs/tests.py`; `docs/LOCAL_DEVELOPMENT.md` for reproducible evidence/instructions; the exact approved/touched templates, includes, authored sources and their generated outputs from UI-2b/c/d only if an observed regression needs correction. No general expansion into untouched feature templates or new browser dependency is authorized by this list.

**Allowed changes:** Complete the evidence matrix and fix demonstrated foundation/navigation/pilot regressions. Record untouched known defects and gaps explicitly. Do not repair dashboard filters, polling/fetch states, panel layouts, chart contracts, pagination algorithms, permissions or backend defects under an accessibility verification label.

**Dependencies:** All earlier diffs independently accepted; matching offline builder and an already available isolated browser/runtime with synthetic fixtures, third-party resources blocked or locally stubbed. No live delivery, tiles, flags, CDNs or production credentials. If tooling is unavailable, report the verification gap and withhold affected acceptance claims.

**Tests:** Execute §9; run focused suites for every touched surface, then existing full Django discovery once after integration in disposable settings with notifications mocked. Report skips/expected failures from that run rather than repeating old counts. Run build freshness/scope/manifest checks and whitespace checks. PostgreSQL-specific behaviors need their own prepared disposable environment when relevant; SQLite success is not evidence for them.

**Acceptance:** Every required matrix cell has fresh evidence or a specifically approved exception; no unexplained visual delta; public/auth/app boundaries and original data/form/security contracts remain; no app-wide horizontal scrolling, lost navigation or invisible focus. Do not claim all product accessibility issues are resolved: chart alternatives, polling controls and other UI-3+ behavior work remain outside UI-2.

**Rollback:** Revert the smallest responsible earlier checkpoint and repeat affected checks. Keep the previous coherent template/assets/manifest set available; a verification-only documentation update needs no product rollback.

**Independent review:** Review exact file diffs, baseline/comparison screenshots, keyboard/accessibility findings, fresh test summaries and explicit exceptions. Stop for integration approval; no automatic commit, merge or release follows.

## 9. Regression and accessibility requirements

### Representative coverage

| Surface | Required synthetic states / assertions |
| --- | --- |
| Public landing | Anonymous, member and superuser; header/anchors/mobile disclosure/skip link; static synthetic preview; same real CTAs; inherited nav and POST logout for authenticated visitors. |
| Login | Initial, invalid credentials, field/non-field errors and flash messages; remember-me; reset link; query `next` behavior; autofill/password keyboard access and scrolling. Keep current POST names and empty action/query handling. |
| Request access | Anonymous/authenticated, invalid values, success, duplicate pending request and rate limit; labels/help/errors, escaped retained values, no automatic account/membership creation. Current corrected redirect behavior is the baseline. Mock notifications. |
| Dashboard | Before/after base/navigation/CSS only: map dimensions and stacking, chart canvases, range controls, existing loading/error/empty/populated presentation, HTMX stats/recent fragments and icon initialization. Freeze synthetic input/time and compare identical states; preserve polling intervals, URLs, selectors and response contracts. |
| Logs/Servers/Inventory | Existing filter forms, dates/selects, long IP/host/organization values, table scroll/pagination, existing dialogs/disclosures, empty/populated and large synthetic lists. Do not fix query/value/identity defects incidentally. |
| Alerts and organization tools | Rule/channel forms and history badges, readonly/allowed/denied users, key/agent tables, one-time secret/key states using synthetic placeholders only, install content and settings organization selection. Preserve field/action/visibility contracts and masking. |
| Platform/auxiliary pages | Super join/tenant pages for superuser versus ordinary users; admin staff/model permissions remain global. Separately determine installed allauth/admin asset inheritance before claiming their coverage or changing it. |

Existing regression anchors include `PublicLandingPageTests`, `PublicAccessPresentationTests`, `PublicLoginBehaviorTests`, `PublicRequestAccessBehaviorTests`, `SuperuserNavLinkTests` in [core-tests]; [dashboard-tests]; `AlertRuleAuthorizationTests` and `NotificationAndHistoryAuthorizationTests` in [alert-tests]; `OrganizationSettingsAuthorizationTests` in [org-tests]; [log-tests] and [admin-tests]. Read/extend the actual tests; they were not executed during UI-2a. The two tests still named `test_known_backend_defect_…` now have ordinary assertions, not expected-failure decorators.

**Permission invariants:** Preserve the approved audit's operation-specific matrix: key writes require the existing manager role plus `can_manage_api_keys`; agent writes use their existing manager rule; rule writes also depend on `can_create_alerts`, while channel/acknowledgement rights do not; server actions retain their existing membership rule. Keep the existing settings/superuser exceptions and dashboard-versus-other-page scope differences. No CSS hiding, navigation label or shared include substitutes for a server-side check. Preserve selected organization handling, inventory sanitization, escaping, secret masking/one-time display, denial responses, CSRF and POST mutations/logout. [ui-audit] [org-tests] [alert-tests] [admin-tests]

### Rendered checks and review evidence

- Capture and compare 320, 375, 768, 1024 and 1440px widths; include short landscape/on-screen-keyboard conditions for forms, 200% zoom and 400% reflow. No page-wide horizontal scroll; labelled table/code/map regions can scroll locally. Include long email/hostname/organization labels and both system color-scheme preferences because existing `dark:` variants use media queries.
- Use the same browser build, platform fonts, fixture data, viewport, motion preference and captured loading phase for comparisons. Record intentional differences individually. Screenshots alone cannot verify field semantics, CSRF, permissions, keyboard navigation or dynamic fragments.
- Target the approved audit's WCAG 2.2 AA review criteria: measure 4.5:1 normal-text and 3:1 large-text contrast; evaluate essential control/focus graphics at 3:1; check visible, unobscured focus, keyboard operation and target size/spacing. The 44px design target is not a claim about the standard's AA minimum. No external standard lookup or conformance assessment was performed here.
- Test Tab/Shift-Tab, Enter/Space disclosure activation, Escape where the chosen menu behavior requires it, focus order/return, skip links, labels/autocomplete, native checkbox/select/date/password behavior and associated error announcements. Inspect screen-reader landmarks/headings/current-page/state text; icons/color cannot be the sole cue.
- Test reduced motion, stopped spinners with readable loading text, missing/blocked libraries, failed image/tile resources, slow requests and existing error/session states through local stubs. Block external traffic before browser startup. Observe/report existing defects outside UI-2 instead of changing refresh/data behavior to make a visual check pass.
- Preserve chart/map content and accessible alternatives already present; record outstanding alternatives/pause needs for later UI-3 work. Do not use UI-2e to redesign dashboard panels. Accessibility applies to every changed component from its first checkpoint, not only at the end.

## 10. Open decisions, documentation checks and independent handoff

### Decisions requiring approval before implementation

| Decision | Proposed default / concrete approval boundary |
| --- | --- |
| Architecture | Approve B with one foundation and two scoped overlays, existing filenames/template blocks and no framework migration. Do not treat this report as implementation authorization. |
| Matching offline builder | Supply/identify a preprovisioned immutable full-lock 3.4.18 builder and exact Node/npm/platform inventory. The current 3.4.19 cache is not an approved replacement. No installation or upgrade in UI-2a. |
| Legacy foundation reconciliation | First try historical provenance reproduction. Approve each generated declaration/utility delta before replacement. If visual equivalence cannot be demonstrated, keep a documented temporary compatibility exception and return for review; do not force a global rebuild. |
| Landing cleanup | Approve the exact scoped compatibility treatment for its font, utilities, reset-dependent controls and inherited authenticated navigation before removing the second full bundle. Small repeated declarations are acceptable if they preserve behavior. |
| Global forms/motion/theme | Keep current effective behavior through UI-2b; approve opt-in blue form/focus treatment, restrained motion and token changes in UI-2c. No implicit dark-mode strategy change or activation of absent legacy components. |
| Navigation | Prefer one compact responsive header/disclosure and exact existing destinations. Confirm this choice and active-route mapping before UI-2d; no permission redesign, global tenant context or dashboard sidebar/panel redesign. |
| Verification environment/support | Confirm available offline browser/screen-reader support and synthetic baseline evidence. Rendered verification remains a release gate for served-CSS changes; explicitly approve any exception. Installed allauth/admin inheritance remains an evidence gap. |
| Deployment/static artifacts | Approve later build/collection/manifest and rollback procedure with coherent asset sets. Runtime/static-volume and external-resource state are not verified here; no production/infrastructure action follows this audit. |

No decision above requires stopping this documentation-only task early. These are approvals for future concrete implementation proposals, independent review and release work.

### What changed and how to verify this deliverable

**What changed:** Only `docs/superpowers/plans/2026-10-21-siem-ui-2a-css-architecture-build-audit.md`. It records source/build inventory, asset relationships, drift/global risks, limited offline evidence, conditional reproduction commands, A/B/C comparison, proposed design conventions and UI-2b–UI-2e review gates.

**Documentation/whitespace checks:** Inspect `rtk git status --short --untracked-files=all`, `rtk git diff --name-only`, `rtk git diff --cached --name-only` and `rtk git diff --check`. Since the document is new/untracked, also check its complete no-index addition with `rtk git diff --no-index --check /dev/null docs/superpowers/plans/2026-10-21-siem-ui-2a-css-architecture-build-audit.md`. Validate UTF-8, final newline, no trailing whitespace/conflict markers, balanced code fences/table columns, section coverage and every reference target. No Markdown linter is configured/available; do not install one to claim a tool-based lint run.

**Verification result:** Documentation structure/reference/whitespace and exact single-file scope checks passed. Tracked/staged files remain unchanged; branch and HEAD still match the requested baseline. These checks and offline selector parsing establish no rendered visual or application-test result. Exact CSS regeneration remains unverified for the reasons in §5.

**Independent-review handoff:** Review the single new-file diff and this report, especially the missing matching builder, historical provenance versus current build distinction, absent-but-used shared styles, duplicate landing foundation, auth specificity/load order and conditional UI-2b transition. Stop here. No implementation, commit, push, merge, deployment, production/infrastructure access or HMAC v2 activation is authorized by completion of UI-2a.

<!-- Existing-source references, relative to this document. Proposed files above do not exist yet. -->
[ui-audit]: 2026-10-20-siem-public-site-dashboard-ui-ux-audit.md
[ui1a]: 2026-10-20-siem-ui-1a-public-landing-page-implementation.md
[ui1b]: 2026-10-20-siem-ui-1b-login-request-access-implementation.md
[css-input]: ../../../static/css/input.css
[css-output]: ../../../static/css/output.css
[css-landing]: ../../../static/css/public-landing.css
[css-auth]: ../../../static/css/public-auth.css
[tw-config]: ../../../tailwind.config.js
[package]: ../../../package.json
[lock]: ../../../package-lock.json
[dockerfile]: ../../../Dockerfile
[dockerignore]: ../../../.dockerignore
[makefile]: ../../../Makefile
[compose]: ../../../podman-compose.yaml
[settings]: ../../../config/settings.py
[base]: ../../../templates/base.html
[landing]: ../../../templates/core/landing.html
[login]: ../../../templates/registration/login.html
[join]: ../../../templates/core/request_join.html
[overview]: ../../../templates/dashboard/overview.html
[inventory]: ../../../templates/dashboard/inventory.html
[log-list]: ../../../templates/logs/log_list.html
[legacy-logs]: ../../../templates/logs/logs_list.html
[app-legacy-logs]: ../../../apps/logs/templates/logs/logs_list.html
[log-views]: ../../../apps/logs/views.py
[log-urls]: ../../../apps/logs/urls.py
[history]: ../../../templates/alerts/alert_history.html
[rule-form]: ../../../templates/alerts/create_alert_rule.html
[keys]: ../../../templates/organizations/org_keys.html
[agents]: ../../../templates/organizations/org_agents.html
[stats]: ../../../templates/dashboard/partials/stats.html
[recent]: ../../../templates/dashboard/partials/recent_logs.html
[core-forms]: ../../../apps/core/forms.py
[core-views]: ../../../apps/core/views.py
[core-tests]: ../../../apps/core/tests.py
[dashboard-tests]: ../../../apps/dashboard/tests.py
[alert-tests]: ../../../apps/alerts/tests.py
[org-tests]: ../../../apps/organizations/tests.py
[log-tests]: ../../../apps/logs/tests.py
[admin-tests]: ../../../apps/core/test_admin.py
