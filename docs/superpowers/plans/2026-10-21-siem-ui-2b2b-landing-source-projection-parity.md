# SIEM UI-2b.2b: Landing source isolation and component projection parity

Date: 2026-10-21. Repository: CBergane/siem.
Branch: `refactor/siem-modernization`.
Approved baseline and unchanged HEAD: `d0a896ff189e19182047845a61f7703347e1e4a4`.
Status: **scoped component projection parity PASS; candidate INACTIVE**.
Fresh CSS suite: **36 passed, 0 failed, 0 skipped, 0 blocked**.
Rendered/computed-style verification: **UNVERIFIED**.
**STOP for independent review and approval before committing.**

## 1. Preflight, authorization and changed-file inventory

Before any repository write, the branch and HEAD matched the requested baseline
and `git status --porcelain=v1` was empty. No reset, restore, stash or clean ran.
Read completely: all four required architecture/build/provisioning/source-isolation
reports, `docs/LOCAL_DEVELOPMENT.md`, the three existing CSS scripts/tests,
`input.css`, `public-auth.input.css`, `output.css`, `public-landing.css`, Tailwind
configuration, npm manifest and complete lockfile. Root/documentation working
agreements and `/home/chris/.codex/RTK.md` were also read.

Exactly three new repository files; no existing tracked file is edited:

| Path | What changed |
| --- | --- |
| `static/css/public-landing.input.css` | Independent, inactive authored landing component candidate. |
| `scripts/public_landing_css.test.js` | Seven focused Node built-in tests, using the existing verifier and locked parsers/compiler. |
| `docs/superpowers/plans/2026-10-21-siem-ui-2b2b-landing-source-projection-parity.md` | This evidence, dependency classification and UI-2b.2c proposal. |

Scope reaches those three files only. Existing callers, fixtures, exports,
templates, build tooling, configuration and application code need no edits.
All **249 baseline tracked files** were byte-compared with Git before work and
again at handoff. All remain unchanged; tracked and staged diffs are empty.

No served CSS was replaced. No production build input or template references
the candidate. npm build/watch, Docker and forensic reproduction retain their
existing sources. Source ownership is intentionally duplicated until a later
approved migration. There is no application behavior change.

## 2. Locked builder verification

The retained `/tmp/siem-ui2b1b-locked-builder/builder/node_modules` was verified
using the unchanged `scripts/build_css.js environment` **before compilation**.
Its complete payload fingerprint was compared with the approved value. Mere
directory presence was not accepted. The verifier ran again inside the offline
namespace before tests and after tests; the payload fingerprint remained equal.

| Field | Fresh result |
| --- | --- |
| Dependency payload SHA-256 | `1ca8626e6d6d847f339c1537924c9f4559c458d0c3d3e5c6ce464a6bfa03deb8` — exact match |
| Tailwind / PostCSS / selector parser | **3.4.18 / 8.5.6 / 6.1.2** |
| Required installed entries | 110 paths, versions and resolved/integrity records accepted; no extras or escaping symlinks |
| Permitted omission | Optional macOS-only `fsevents@2.3.3` on Linux |
| Lock SHA-256 | `43994dc99e9e3d4881befab5c3a189263a325d8f526d6e917fa36f82d4a904d1` |
| Builder evidence-manifest SHA-256 / supplied identity | `47476675b9b347d087305eb19b295aca25bc4acac673d96aded4abde8c282c17` — manifest freshly hashed |
| Node executable SHA-256 | `7fde7b8afa198da66257f42ee2001d874c7355631e6d1579a5fb5ef1f246df4c` — freshly checked by runner |
| Node / npm | v24.21.0 / 12.0.2; npm metadata only, no npm execution |
| Platform | Linux x64; kernel `6.18.54.1-microsoft-standard-WSL2` |
| Compiler status | `LOCK INVENTORY VERIFIED (compilation not requested)` before real CLI invocations |

The builder identity is a hash of retained evidence, not a new publisher
attestation or OCI digest. Installed bytes preserve previously reviewed
provenance; no security-advisory refresh or independent publisher verification
is claimed. No installation, download, cache repair or newer compiler ran.

## 3. Protected baseline CSS hashes

Before/after SHA-256 values and direct baseline Git-blob comparisons agree for
all five protected CSS files. These freeze served compatibility, not freshness
of the current whole-input shared build.

| Path under `static/css/` | Bytes | Before SHA-256 = after SHA-256 |
| --- | --- | --- |
| `input.css` | 15258 | `bfc8f995d77ad767c512d14f4cd0f690b41056e2cf194f7fb69ad1fec4894076` |
| `output.css` | 30157 | `dacc111d9b695b9e0083061a6b568a3ac5ee454d3a3c7719f695eccd640aa3cf` |
| `public-landing.css` | 41075 | `dee1228e64907673e12ffc5ed663a65054b4da4e4ac071389d1221801ec49f99` |
| `public-auth.css` | 7840 | `c6622c3ca4c6ea1804bbb033166d68a3536c9860d2332e49074f26e9ed7f92f6` |
| `public-auth.input.css` | 4463 | `5b1e751edab22fea30a1724b21967e657dbe51d988fa12c5850c8f6a6d3229e1` |

Tailwind config remains SHA-256
`1b02558aa4c6409242841eaaf5f93c7e804f6c3072ce2e52d49aa5b8286d9983`.
Every template, existing test/tool, manifest, Dockerfile, dashboard JavaScript
and backend file remains byte-identical to the baseline.

## 4. Extracted source ownership and compilation strategy

The candidate is **2436 bytes**, SHA-256
`0b10d6a233ca4d9cb7718e6b0247c75fade2c02c1709e36db9c5a5abf3349594`.
It contains the complete body of the **first** `@layer components` section in
`input.css`, with its existing indentation, plus one inactivity/build comment.
Only the enclosing layer wrapper is omitted. The original source is untouched.

Its **23 authored rules / 26 selector branches** retain every authored
`@apply`, explicit declaration, responsive variant, hover/focus rule, mobile
marker rule, wrapping rule and reduced-motion override. A source-ownership test
compares every non-comment node with that original section, in order. It never
copies the later shared/legacy component layer or the auth suffix.

Compile this unlayered entry directly with the existing Tailwind CLI and current
config. Do not add any `@tailwind base/components/utilities` directive or prepend
another source. `@apply` still expands its utilities and variants without an
emitted utility bundle or Preflight. No source shim, added foundation context,
configuration change or extra dependency is required for component parity.

Layer processing/content boundaries were checked through the actual output:
the current unlayered source produces the exact scoped projection of the served
historically layered bundle. There is **no unresolved layer/extraction delta**.
This is specific to the present source/config/scan. Unlayered authored rules
remain emitted independently of future JIT component pruning; the ownership
and projection checks must accompany any later source/content change.

## 5. Temporary builds and execution isolation

Tests use two fresh source directories and two independent real CLI processes.
Each snapshot contains **35 files**: the candidate, three manifests/config
inputs and all **31 tracked content-scan inputs** (29 HTML templates including
dormant alternatives, `apps/core/forms.py`, `static/js/flags.js`). All four
current config globs are covered. Inputs are read from current working bytes;
no historical landing-source substitution or narrowed public-only scan is used.

Command in each fresh source working directory:

```text
/node/bin/node /builder/node_modules/tailwindcss/lib/cli.js
  -c <source>/tailwind.config.js
  -i <source>/static/css/public-landing.input.css
  -o <temporary run>/generated.css --minify
```

Compiler child environment is limited to PATH, `LANG=C.UTF-8`, `TZ=UTC` and
`npm_config_offline=true`. No inherited Node injection/browser-target override.
The unchanged Tailwind CLI uses its bundled minifier/default browser targets.
Both stderr logs contain the existing outdated Browserslist warning; no update
command ran.

| Build | Bytes | SHA-256 | Comparison |
| --- | --- | --- | --- |
| First | 4585 | `b872ad4053fe6776550a912f1546581e8ee82d25245f2e36d21bef4cee708d61` | Parsed; exact component projection match |
| Second | 4585 | `b872ad4053fe6776550a912f1546581e8ee82d25245f2e36d21bef4cee708d61` | Parsed; byte-identical to first; exact projection match |

These bytes are intentionally different from the full 41075-byte landing
bundle. No generated CSS path is inside the actual repository.

Execution used Bubblewrap `--unshare-all --clearenv --die-with-parent
--new-session`, private network/process views, read-only system/Node/module
mounts and read-only allowlisted source. Only evidence/temp storage was writable.
Only loopback was observed; no external traffic occurred. No actual checkout,
home, `.env`, database, credential, socket or runtime volume was mounted. The
existing sanitized historical Git-object copy and current index path inventory
support real Git enumeration and the existing historical reproduction tests;
no source file was staged.

The outer sandbox initially denied creation of Bubblewrap's NETLINK_ROUTE
socket. The same offline namespace command ran with execution permission
outside that outer sandbox. This is an environment setup failure, separate
from CSS test counts.

Retained local evidence:

- `/tmp/siem-ui2b2b-before.json`: every baseline tracked file's hash/size.
- `/tmp/siem-ui2b2b-environment-before.json`: host verifier before compilation.
- `/tmp/siem-ui2b2b-run.py`: disposable allowlist/namespace runner.
- `/tmp/siem-ui2b2b-evidence/full-y_s9w15e/`: final suite, exact namespace argv,
  before/after environments, inspect output, source inventory and logs.
- Under that run's `evidence/tmp/frc-landing-source-1kXJTY/`:
  `{first,second}/generated.css`, complete sources, source inventories, compiler
  logs and complete expected/actual structured `projection.json` files.
- `/tmp/siem-ui2b2b-evidence/analysis-6jza43jv/evidence/`: independent parser
  analysis, `landing-dependencies.json`, complete `ordered-rules.json` and copied
  first/second outputs. Analysis compares both outputs with served components.

These are disposable evidence paths, not permanent project build dependencies.

## 6. Exact component projection comparison

PostCSS parses both outputs and the served asset; selector-parser parses every
selector-list branch. The test projects only the corresponding landing rules
from the served bundle, retaining ordered wrapper trees, media parameters,
rule grouping, branch names/order, declaration names/values/order, duplicates
and boolean important flags. It compares that complete structure with each
generated candidate. No string-prefix-only or selector-presence equivalence
test substitutes for declaration comparison.

**29 matching rules, 32 selector-list members, 29 distinct selector strings,
142 ordered declaration entries.** Missing rules: **0**. Additional rules:
**0**. Different declarations: **0**. Context/order/grouping differences: **0**.

All selectors below have the `.frc-landing ` prefix. Each row is one exact
matching rule, in projection order; declaration counts include repeated names.

| Selector suffix / branches | Context | Declarations |
| --- | --- | --- |
| `.public-container` | Root | 6 |
| `.public-container` | min-width:1024px | 2 |
| `.public-section` | Root | 2 |
| `.public-section` | min-width:768px | 2 |
| `.public-kicker` | Root | 7 |
| `.public-heading` | Root | 5 |
| `.public-heading` | min-width:640px | 2 |
| `.public-copy` | Root | 3 |
| `.public-panel` | Root | 6 |
| `.public-source` | Root | 7 |
| `.public-nav-link` | Root | 11 |
| `.public-nav-link:hover` | Root | 4 |
| `.public-button` | Root | 10 |
| `.public-button-primary` | Root | 4 |
| `.public-button-primary:hover` | Root | 2 |
| `.public-button-secondary` | Root | 7 |
| `.public-button-secondary:hover` | Root | 2 |
| `.public-badge` | Root | 6 |
| `.public-step` | Root | 16 |
| `.public-mobile-menu nav` | Root | 1 |
| `.public-mobile-menu summary::marker` | Root | 1 |
| `.public-mobile-menu summary::-webkit-details-marker` | Root | 1 |
| `.public-mobile-menu[open] summary` | Root | 2 |
| `.public-skip` | Root | 9 |
| `.public-skip:focus` | Root | 17 |
| `a:focus-visible`, `summary:focus-visible` | Root | 2 |
| `section[id]` | Root | 1 |
| `:where(h1,h2,h3,p,a,dt,dd)` | Root | 1 |
| `*`, `:after`, `:before` | prefers-reduced-motion:reduce | 3 |

The duplicate `line-height` in the heading and duplicate `position` in focused
skip-link declarations are preserved. Hover colors, 640/768/1024px behavior,
outline/offset, mobile disclosure width and `animation:none!important`,
`transition:none!important`, `scroll-behavior:auto!important` all match.

## 7. Scope, reset and component dependency results

Both generated files contain only scoped landing rules and four media wrappers,
in order: 1024px, 768px, 640px, reduced motion. Every selector branch remains
inside `.frc-landing`. No unexpanded directive, unexpected global selector,
global form rule, HTML/body reset, Tailwind initializer bundle, font face,
keyframe or unrelated utility bundle is emitted. Preflight signatures: **0**.
The source contains only scoped rules, `@apply` and reduced-motion media.

The only component `var()` references are `--tw-text-opacity`,
`--tw-border-opacity`, `--tw-bg-opacity`. Their definitions are preserved in
the corresponding component rules, with the existing fallbacks. No missing
external custom-property dependency was found in the component projection.
The only component animation declaration is reduced-motion `none!important`;
there is no referenced animation name requiring candidate keyframes.

This is still an overlay. Border styles/box sizing, inherited typography,
control/list normalization, body utility classes, layout utilities and global
cascade effects come from elsewhere. **Component projection parity does not
establish that shared CSS plus this candidate replaces the full landing page.**

## 8. Non-component dependency classification

Starting point: the [UI-2b.2a matrix](2026-10-21-siem-ui-2b2a-source-isolation-visual-baseline.md).
Fresh locked-parser analysis still finds shared **414 rules / 479 members / one
Preflight signature / three keyframes** and landing **572 rules / 648 members /
one Preflight signature / ten keyframes**. The full ordered declaration records
are retained rather than collapsing repeated universal/body/keyframe selectors.

Categories: **A** isolated components; **B** supplied by shared output;
**C** additionally supplied only by the full landing bundle; **D** no confirmed
active consumer; **E** browser evidence needed before changing availability or
cascade. E can apply to B/C/D; static token hits do not establish rendered use.

| Dependency | Category and current effective contract | Treatment required before migration |
| --- | --- | --- |
| Landing components | A; all rules listed in section 6 isolated exactly. | Keep candidate inactive until full dependency/cascade evidence is accepted. |
| Preflight and `--tw-*` initialization | B; both full bundles repeat common box sizing, margins, border/control/type/list resets, pseudo-element content and Tailwind variable initialization. | Retain shared's complete foundation; remove landing's duplicate only after order-sensitive declaration/computed-style checks. No reset removal here. |
| Neon variables, global input/select/textarea, placeholder/focus/disabled rules, scrollbars | B/E; supplied by both assets with the existing specificity and values. | Preserve global form semantics and auth's later local overrides. Input specificity remains (0,3,1), focus (0,4,1). Do not globally recolor controls. |
| Explicit body typography | C/E; landing adds its expanded system stack; shared body inherits Preflight's different stack. | Preserve effective landing body and inherited-nav font using reviewed compatibility treatment; compare font fallback/rendering. |
| Universal transitions | C/E; landing adds `background-color .2s ease,border-color .2s ease,color .2s ease` on `*`. | Preserve landing cascade locally, including navigation, without enabling it on app/auth pages; check reduced motion and utility overrides. |
| `[x-cloak]` | C/E; `display:none!important` absent from shared; three base dropdowns bear the attribute. | Preserve authenticated landing's Alpine initializing/ready/blocked behavior without changing application/request-access behavior. |
| Gradients | C/E; purple `#667eea/#764ba2`, green `#10b981/#059669`, red `#ef4444/#dc2626`, yellow `#f59e0b/#d97706`. | Base logo uses purple on authenticated landing. Other app consumers currently lack these declarations. Prevent incidental shared activation. |
| Card hover | C/E; transform/shadow transition; hover translateY(-4px), shadow `0 20px 25px -5px rgba(0,0,0,.3)`. | App dashboard/inventory/install cards have literal consumers but shared lacks the component. Do not activate their movement during reconciliation. Base anonymous request CTA is overridden by landing's own nav. |
| Animation timing and delays | B/C/E; shared slide is `slide-in .3s ease-out`; landing overrides it with `slideInUp .5s ease-out`. Landing adds fade `.3s`, pulse `2s`, delays 100/150/200/300/400/500ms. | Preserve availability/timing per page, including any inherited shell consumers. Authored 50ms delay is absent from both bundles; keep absent unless separately approved. |
| Keyframes | Shared: neon-pulse, spin, slide-in. Landing: slideInUp, fadeIn, pulse-soft, grid-move, float-particle, blink, neon-pulse, pulse-logo, matrix-rain, spin. C/D/E for additions. | Candidate needs none. Later compatibility must retain referenced definitions and explicitly resolve global naming; selector prefixes cannot scope keyframe names. Legacy animation references do not prove active consumers. |
| Additional utilities | C/E; the same 77 missing classes and all contextual declarations were freshly confirmed. | Classify by consumer before scoped compatibility or deliberately approved shared promotion; see section 9. |
| Dark mode | B/E; both full bundles contain the same five media-driven dark selector branches. | Preserve `prefers-color-scheme:dark` and order. `<html class="dark">` does not make current output class-driven. Candidate adds no dark bundle. |
| Inherited navigation | C/E dependencies inside the public body: base nav, dropdowns, long account text, Super branch and POST/CSRF logout. | Preserve landing's `block.super` boundary and utility/global effects for members/superusers. Authenticated request access remains a separate shared-plus-auth cascade. |
| Leaflet and map | C/D/E; landing adds `#worldMap{position:relative;z-index:0}` and Leaflet/topCountries `font-family!important`; shared lacks them. | No landing map consumer found. Dashboard consumes map sizing classes absent from shared. Nested Leaflet stacking declarations remain absent from both generated bundles. Avoid activating them through a whole-input rebuild; obtain map/canvas browser bounds/stacking evidence. |
| Legacy login styles | D; full landing includes login-body, cyber-grid, particles/positions/delays, cursor, alert, logo-glow, matrix-bg. Common neon components also exist in shared. No literal current template/form/JS class consumers found for these legacy families. | Keep outside candidate; no deletion or activation based solely on static usage. Do not copy the whole later component layer. |
| Help/error and HTMX indicator styles | D; authored generic helptext/errorlist and indicator rules are absent from both full bundles; auth has its own scoped errors. | Preserve current absence unless separately adopted. Generic `alert` variable/role hits are not legacy `.alert` consumers. |

## 9. All 77 utility classes and consumer boundary

Fresh analysis retains each missing selector, declaration order/values,
important flag and media context in `landing-dependencies.json`. The list is
unchanged from UI-2b.2a. Counts below are distinct class names, not generated
rule occurrences (`!container` has multiple responsive rules).

| Source-consumer group | Count | Complete class list |
| --- | --- | --- |
| Literal landing template classes | 56 | `sr-only`, `right-6`, `top-full`, `my-6`, `mt-10`, `mt-5`, `mt-7`, `h-auto`, `h-px`, `min-h-11`, `min-h-20`, `max-w-sm`, `max-w-xl`, `gap-10`, `gap-12`, `gap-8`, `gap-x-4`, `gap-y-1`, `border-y`, `border-l`, `border-blue-400/30`, `border-slate-800`, `bg-amber-400/10`, `bg-blue-400/10`, `bg-orange-400/10`, `bg-slate-950`, `py-10`, `py-16`, `pl-3`, `pr-3`, `pt-5`, `text-4xl`, `leading-relaxed`, `leading-tight`, `tracking-tight`, `text-amber-300`, `text-slate-200`, `text-slate-300`, `text-slate-400`, `underline-offset-4`, `sm:grid-cols-2`, `sm:flex-row`, `sm:p-6`, `sm:p-8`, `sm:text-5xl`, `md:flex-row`, `md:items-start`, `md:gap-10`, `md:py-24`, `lg:col-span-3`, `lg:flex`, `lg:hidden`, `lg:grid-cols-5`, `lg:gap-16`, `lg:text-6xl`, `xl:block` |
| Inherited base navigation | 1 | `w-56` (Agents dropdown) |
| Other template/JavaScript consumers; no literal landing/base token | 19 | `h-20`, `h-72`, `h-96`, `max-h-96`, `w-64`, `min-w-full`, `max-w-5xl`, `max-w-6xl`, `gap-1`, `whitespace-pre-wrap`, `break-words`, `rounded-sm`, `align-middle`, `hover:text-blue-200`, `sm:items-center`, `sm:justify-between`, `lg:flex-row`, `lg:items-center`, `lg:justify-between` |
| Scan artifact; no confirmed class consumer | 1 | `!container`: `if (!container)` in dashboard inline JavaScript, not an HTML class |

The literal landing group also has overlapping app consumers for
`text-slate-200`, `text-slate-300`, `text-slate-400`, `sm:flex-row`; shared
promotion can newly affect those pages. Other-template hits include dashboard
map/chart dimensions, inventory/install layout and wrapping, organization
tables, platform lists and placeholder links. `rounded-sm`/`align-middle` are
created by `static/js/flags.js`; inheritance makes actual use conditional on
rendered flag data. No flags or external images were requested.

These are source-token classifications, not browser coverage. The complete
content scan still includes dormant log templates and form widget strings.
They were retained unchanged; narrowing scan globs is outside this checkpoint.
Do not promote all missing utilities to shared simply because the compiler
currently discovers them. Validate class consumers and computed effects first.

## 10. Fresh tests, negative evidence and how to rerun

| Check | Passed | Failed | Skipped | Blocked |
| --- | --- | --- | --- | --- |
| Existing `scripts/build_css.test.js` | 25 | 0 | 0 | 0 |
| Existing `scripts/public_auth_css.test.js` | 4 | 0 | 0 | 0 |
| New `scripts/public_landing_css.test.js` | 7 | 0 | 0 | 0 |
| Combined final CSS suite | **36** | **0** | **0** | **0** |
| Existing read-only `inspect` and environment before/after | PASS | 0 | 0 | 0 |
| Node syntax / preservation / whitespace / patch checks | PASS | 0 | 0 | 0 |
| Browser/rendered/computed checks | No execution; UNVERIFIED | No result | No test skip asserted | Suitable browser/Django pair unavailable |
| Django tests / collectstatic / manifest checks | Not executed | No result | No test skip asserted | Outside source-only verification; no prepared Django runtime |

No cancelled or todo tests. The final suite performs **ten real compiler runs**:
six historical baseline reproductions, two auth candidate builds and two landing
candidate builds. Historical assets and auth bytes match exactly. The landing
test compares only its complete component projection, not the full bundle.

New tests cover candidate existence/inactivity, precise source ownership,
scoping, global/reset/keyframe/directive rejection, deterministic real builds,
structured projection parity and unchanged protected CSS. Disposable synthetic
negative fixtures cover 16 scope/directive violations, 12 selector/declaration/
important/media/order/dependency mutations and incompatible Tailwind/PostCSS/
selector-parser versions. No framework or dependency was added.

Expected initial red evidence: `red-2uqh7s4e` contains the one failing test for
the missing candidate. An intermediate run `full-z4bm_s82` passed compilation
parity but failed source-ownership equality because dedenting changed the raw
multiline node text. The candidate now retains the original indentation; no
equality assertion was relaxed. That temporary runner also omitted copying
the auth suite. Its allowlist and explicit suite-presence assertion were fixed;
the final run visibly executes all four auth tests. An analysis-runner local
variable collision was corrected before successful analysis. These preparation
failures are separate from the final green suite, not hidden final failures.
The initial packaging assertion also treated a no-index new-file diff's exit 1
as failure despite empty diagnostics. The final check accepts exit 0/1 only
with no whitespace diagnostics, then proves patch completeness by apply/byte
comparison and reverse-check. No repository content was changed for that fix.

Rerun only with an already available verified tree, in an equivalent offline
namespace/read-only source snapshot:

```bash
export CSS_NODE_MODULES=/absolute/path/to/verified/node_modules
export CSS_BUILD_IDENTITY=sha256:47476675b9b347d087305eb19b295aca25bc4acac673d96aded4abde8c282c17
rtk node scripts/build_css.js environment
rtk node --test scripts/build_css.test.js scripts/public_auth_css.test.js scripts/public_landing_css.test.js
rtk node scripts/build_css.js inspect
```

Compare the complete tree fingerprint before compiling. The landing test rejects
a different reviewed payload and does not fall back to another compiler. Missing
tools produce explicit BLOCKED skips; none occurred here. Environment variables
alone do not disable networking. The retained runner records the actual private
network namespace used on this host. Do not run npm build/watch for this test.

## 11. Browser verification boundary

**UNVERIFIED: no screenshots, rendered comparisons or computed-style checks.**
The narrowly targeted availability check found no Chromium/Chrome/Firefox/
Playwright executable in PATH, no conventional Playwright/Puppeteer browser
cache, no project `.venv`, and no host Django module. Its result is retained in
`/tmp/siem-ui2b2b-browser-availability.json`. No broad host/container inventory,
browser installation, dependency installation or application startup followed.
This is a targeted availability result, not a whole-machine absence proof.

The prior [browser baseline procedure](2026-10-21-siem-ui-2b2a-source-isolation-visual-baseline.md#8-visual-baseline-status-and-reproducible-future-procedure)
remains applicable. Anonymous/member/superuser landing, login errors, anonymous/
authenticated request access, dashboard, logs, inventory, alerts and organization
tools all still need identical-fixture before/after evidence. Typography,
focus/hover, mobile menus, Alpine/cloak, overflow/zoom, both color schemes,
reduced motion and map/chart/library behavior remain UNVERIFIED. AST/hash
comparisons establish none of those rendered outcomes.

## 12. Proposed UI-2b.2c controlled reconciliation checkpoint

Proposal only; **no migration below is implemented or activated**.

1. **Freeze the effective shared foundation contract.** Use the reproduced
   `output.css` declarations/utilities/ordering as the compatibility baseline:
   one Preflight/initializer set, neon control/focus globals, scrollbars, current
   utility inventory, neon components and `slide-in .3s`. Current whole
   `input.css` is not an equivalent maintained entry point. Specify a small
   authored foundation that reproduces that effective contract before choosing
   any intentional presentation change. Keep auth overrides and load order.
2. **Review landing-only contributions individually.** Account for body font,
   transitions, cloak, all relevant missing utility branches, gradients/card
   hover, animation timing/delays/keyframes and map/font remnants. Initially
   prefer landing-local compatibility treatment where it preserves the cascade.
   Compare specificity when adding a body prefix; consider a zero-specificity
   scope only after verifying its complete selector behavior. Do not silently
   discard legacy effects based on static search or add global keyframes.
3. **Remove the duplicate landing foundation safely.** In temporary staging,
   keep one shared reset/initializer block before all overlays and preserve the
   landing component projection and reviewed compatibility rules. Compare
   ordered reset/global declarations and their position relative to components.
   Require full-page browser evidence before approving removal. Never replace
   the current 41 KB bundle with this 4585-byte candidate alone.
4. **Prevent new app/auth style activation.** Explicitly list what shared output
   currently omits. Keep missing gradients, card motion, fade/pulse/delays,
   universal transitions, cloak, map sizing/stacking and additional utilities
   out of shared until each application's computed effects are reviewed.
   Preserve help/error/indicator absence. No blanket whole-input regeneration
   or blanket utility promotion. Discard the `!container` scan artifact only
   after checking for actual runtime consumers; do not change scan globs here.
5. **Preserve both public navigation states.** Keep existing body scopes, links,
   template URLs/order and `block.super`. Compare member/superuser dropdowns,
   brand gradient/fonts, `w-56`, Alpine initializing/ready/blocked states,
   long account text and POST/CSRF logout. Test authenticated request access
   separately; landing compatibility must not leak into its auth overlay.
6. **Obtain the missing browser baseline first.** In a separately prepared,
   already provisioned browser/Django environment, use sanitized source,
   synthetic fixtures, a new disposable database, mocked notifications/tasks
   and a private network namespace. Route before navigation; block external
   CDNs/tiles/flags or fulfill only reviewed local stubs. Capture the current
   assets before candidate assets at 320/375/768/1024/1440px, zoom/reflow,
   both color schemes, motion preferences and identical fonts/browser/clock.
   Do not use normal settings against any existing database.
7. **Gate on declaration and computed-style parity.** Expand section 6 to the
   entire effective shared-plus-overlay cascade, preserving rule/wrapper order,
   selector branches/specificity, duplicate declarations, important flags,
   custom-property definitions and animation names. Compare screenshots plus
   computed font/control/focus/hover colors, borders, transforms, spacing,
   visibility, bounds, overflow and map/canvas stacking. Explain every delta;
   unresolved differences block equivalence and asset promotion.
8. **Build authored/generated assets together.** In a separately approved
   tooling change, declare maintained foundation/landing/auth entry points,
   use the verified full-lock builder, complete current content scan, two
   temporary builds and strict freshness/scope checks. Stage all three assets
   together with their sources/build references for review. Retain the existing
   CSS URLs. Unify npm/Docker generation only in its authorized checkpoint;
   current Docker whole-input divergence remains unresolved here.
9. **Check Django static manifests later.** Explicitly collect the approved
   staging set into a new disposable STATIC_ROOT with isolated settings.
   Check all three manifest keys, hashed target content, rewritten URLs,
   compressed artifacts and supported static responses. Compare checkout and
   image outputs in the separately authorized image-build checkpoint. No shared
   static volume access or automatic startup collection/migration.
10. **Require coherent rollback.** Preserve prior source/config/generated/build
    references, template references, builder identity, screenshots and manifest
    as one set. Roll back that entire approved set/release and explicitly
    recollect only into the intended destination. Do not revert one minified
    file alone or delete runtime volumes. Independent review and approval remain
    mandatory before any activation, commit or later release action.

## 13. Review patch, risks, rollback and stop

The complete full-index patch, including **all three untracked files and this
final report**, is [/tmp/siem-ui2b2b-review.patch](/tmp/siem-ui2b2b-review.patch).
It is kept outside the repository to avoid a self-referential embedded diff.
It combines the unstaged tracked diff with full no-index additions, without
staging. Its exact path inventory must equal section 1. A disposable apply and
byte comparison plus working-tree reverse-check verify completeness.

Final checks cover branch/HEAD, all 249 baseline file byte/hash comparisons,
empty staged/tracked diffs, the exact three-file untracked inventory, Node
syntax, tracked/new-file whitespace, UTF-8/final newlines, trailing whitespace,
conflict markers, Markdown fences/tables/local links and the review patch.
No Markdown linter was installed. Final results are retained in
`/tmp/siem-ui2b2b-final-checks.json`.

A fresh-context, read-only reviewer inspected all three additions, surrounding
source/build/template contracts and retained verification evidence. Findings:
**0 critical, 0 important, 0 minor**; no corrective change required. The reviewer
independently hashed both candidate outputs and checked the parity/test records;
it did not rerun the suite. Rendered/computed/accessibility checks, Django/static/
Docker/map integration and future activation choices were explicitly left
unjudged because tooling or this source-only authorization does not cover them.
Those remain the documented migration gates, not implied approvals. This review
does not replace the user's independent review and approval before committing.

Rollback for this inactive checkpoint is removal of only the three additions
after review rejection. No served CSS, template, database or manifest requires
restoration. Future activated rollback follows section 12's coherent-set rule.

Remaining migration blockers: browser baseline/computed-style evidence; reviewed
treatment of landing-only globals/utilities/animations and inherited navigation;
a maintained shared source matching the current effective contract; unified
source/generated builds; isolated static-manifest verification. None blocks
keeping this source candidate inactive. The duplicate reset and whole-input
Docker build discrepancy remain. Loss of the disposable locked builder would
block future compilation until a reviewed environment is available again.

Still unverified: rendered appearance/behavior/accessibility, actual browser
fonts, real map/chart/library integration, Django application tests, static
collection/manifests/compression/serving, image/current-source Docker output,
other runtime/platform reproducibility and refreshed security advisories.

No external network traffic, installation, production/customer/credential or
existing database access, service startup, infrastructure/Docker modification,
served CSS replacement, auth/permission/HMAC change, navigation/dashboard
redesign, staging, commit, push, merge or deployment occurred.

**STOP here. UI-2b.2c has not started. Wait for independent review and approval
before committing.**
