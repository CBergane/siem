# SIEM UI-2b.2a: CSS source isolation and visual baseline

Date: 2026-10-21. Repository: CBergane/siem.
Branch: `refactor/siem-modernization`.
Approved baseline and unchanged HEAD: `7d7da1b1afaa5d8609f11382015a7c3eb04ce2b2`.
Status: **authentication source parity PASS; rendered baseline UNVERIFIED**.
**STOP for independent review. No served CSS or production build changed.**

## 1. Preflight, scope and exact changed-file inventory

Before any repository write, branch/HEAD matched the request and
`git status --porcelain=v1` was empty. No reset, clean, restore or stash ran.
Read completely: the four required UI-2a/UI-2b/UI-2b.1/UI-2b.1b reports,
`docs/LOCAL_DEVELOPMENT.md`, both existing CSS scripts, `input.css`, Tailwind
config, npm manifest and entire lockfile. Read root/documentation working
agreements and `/home/chris/.codex/RTK.md`.

Exactly three new, untracked repository files:

| Path | What changed |
| --- | --- |
| `static/css/public-auth.input.css` | Exact authored authentication suffix, inactive candidate. |
| `scripts/public_auth_css.test.js` | Four focused tests using existing Node tests, verifier, parsers and temporary comparison helper. |
| `docs/superpowers/plans/2026-10-21-siem-ui-2b2a-source-isolation-visual-baseline.md` | This evidence, dependency matrix and next-step report. |

Scope reaches only the candidate, its checks and this report. Existing build
callers, fixtures, configuration, exports, templates, routes and application
code need no edits. All **246 previously tracked files** remain byte-identical
to baseline, including every template, script, CSS asset, manifest, Dockerfile
and deployment file. The index is unchanged. No application data was read.

No source is activated. The existing npm build/watch, Docker path and
`build_css.js` still use their previous inputs; forensic auth reproduction
still extracts the old marker. The new test is explicitly invoked and is not
production build wiring. Do not run npm build/watch to test this checkpoint.

## 2. Locked builder: freshly verified, without provisioning

The existing `/tmp/siem-ui2b1b-locked-builder/` and its installed tree remain
available. The unchanged `build_css.js environment` was run before compilation,
both on the host and inside the offline namespace. Both accepted the complete
inventory. The fingerprint was compared with the reviewed UI-2b.1b evidence,
not inferred from the directory name or Tailwind banner.

| Evidence | Fresh value / result |
| --- | --- |
| Installed dependency payload-tree SHA-256 | `1ca8626e6d6d847f339c1537924c9f4559c458d0c3d3e5c6ce464a6bfa03deb8` — exact reviewed match, before and after tests |
| Builder evidence-manifest SHA-256 / identity | `47476675b9b347d087305eb19b295aca25bc4acac673d96aded4abde8c282c17` — exact reviewed match |
| Lock SHA-256 | `43994dc99e9e3d4881befab5c3a189263a325d8f526d6e917fa36f82d4a904d1` |
| Required installed inventory | 110 exact paths, versions, resolved/integrity records; no extras or escaping symlinks |
| Permitted omission | Only optional macOS `fsevents@2.3.3` on Linux |
| Tailwind / PostCSS / selector parser | **3.4.18 / 8.5.6 / 6.1.2** |
| Node / npm | **v24.21.0 / 12.0.2**; npm metadata read only, no npm execution |
| Node executable SHA-256 | `7fde7b8afa198da66257f42ee2001d874c7355631e6d1579a5fb5ef1f246df4c` — exact reviewed match |
| OS / architecture / kernel | Ubuntu 22.04.5 LTS userspace; Linux x64; `6.18.54.1-microsoft-standard-WSL2` |

There was no fingerprint difference to investigate. No dependency installation,
download, image build/pull, cache export, repair or 3.4.19 substitution occurred.
The identity is a content-addressed evidence manifest, not an OCI digest or
new publisher attestation. Matching installed bytes preserves the previously
reviewed provenance; it does not refresh security advisories.

## 3. Isolation and retained execution evidence

Fresh evidence root: `/tmp/siem-ui2b2a-evidence/`.
The preparation/runner is `/tmp/siem-ui2b2a-run.py`; the deliberate negative
probe is `/tmp/siem-ui2b2a-mutant.py`. Neither is project tooling or a build
dependency. The original provisioned builder and its evidence were not edited.

Tests and parsing ran under Bubblewrap with `--unshare-all --clearenv`, a
private network namespace containing only loopback, read-only system/Node,
read-only allowlisted source and read-only locked modules. Only evidence/temp
storage was writable. No actual checkout, home, `.env`, application database,
credential, socket or service volume was mounted. A copied sanitized Git
repository supplies the existing historical objects; the current index copy
supplies tracked path enumeration, without staging anything. Its path list
does not copy unselected file contents. Real Git and real Tailwind were used.

The initial sandboxed namespace attempts failed with
`Failed to create NETLINK_ROUTE socket: Operation not permitted`. Execution
permission then allowed the same network-disabled commands outside that
outer sandbox. These setup failures are recorded separately from test results.
The first sandboxed negative probe consequently also failed its expected-output
assertion; its permitted rerun verified the intended rejection.

| Run | Evidence directory below the evidence root |
| --- | --- |
| Expected initial missing-source test failure | `red-aqcvn900/` |
| Fresh complete suite, inspection and before/after environment | `full-dnnadula/evidence/` |
| Full CSS/landing analysis | `analysis-dab8ko7u/evidence/` |
| Expected source/output mutation rejections | `rejection-g9gvrwgb/evidence/` |

Each run retains its exact namespace argument array and stdout/stderr. The
successful full run contains `environment.json`, `environment-after.json`,
`namespace.json`, `source-inventory.json`, `result.stdout`, `result.json` and
`inspect.json`. Additional root records include `before.json`,
`auth-parity.json`, `browser-availability.json` and `final-checks.json`.
Evidence and the builder are disposable; preserve them for independent review.

## 4. Protected CSS hashes before and after

All four files were hashed before any CSS write and again after verification.
Direct comparison with baseline Git blobs also passes. These are preserved
bytes, not a claim that current whole-input source reproduces shared output.

| Path | Bytes | Before SHA-256 = after SHA-256 |
| --- | --- | --- |
| `static/css/output.css` | 30157 | `dacc111d9b695b9e0083061a6b568a3ac5ee454d3a3c7719f695eccd640aa3cf` |
| `static/css/public-landing.css` | 41075 | `dee1228e64907673e12ffc5ed663a65054b4da4e4ac071389d1221801ec49f99` |
| `static/css/public-auth.css` | 7840 | `c6622c3ca4c6ea1804bbb033166d68a3536c9860d2332e49074f26e9ed7f92f6` |
| `static/css/input.css` | 15258 | `bfc8f995d77ad767c512d14f4cd0f690b41056e2cf194f7fb69ad1fec4894076` |

## 5. Authored authentication source extraction

`public-auth.input.css` is exactly the bytes **after** the sole
`/* UI-1b public forms */` marker in current `input.css`: **4463 bytes**, SHA-256
`5b1e751edab22fea30a1724b21967e657dbe51d988fa12c5850c8f6a6d3229e1`.
Its leading newline and existing comments are intentionally preserved for
literal extraction equality. The original source and generated asset are
untouched. The candidate is not referenced by any existing production input.

The source has 41 rules / 51 selector members, all `.frc-auth` scoped. It uses
existing `@apply` expansion and one reduced-motion media wrapper. It adds no
`@tailwind` directives, reset, global utilities, font face or keyframes. The
test keeps the duplicated authored suffix synchronized until a separately
reviewed build migration can make the dedicated source authoritative.

## 6. Exact temporary compilation and deterministic parity

The focused test compiles the dedicated candidate itself, not a historical
suffix substitute. Both fresh source directories contain the **actual current
config**, manifests, candidate and **all 31 tracked scan inputs**: 29 HTML
templates (including dormant alternatives), `apps/core/forms.py` and
`static/js/flags.js`. This covers every current content glob without narrowing
it to login/request pages. Each source tree contains 35 regular source files
plus a symlink to the verified read-only module tree. Their bytes/path inventories
are retained. No ignored local input, static collection or database enters scanning.

Actual command shape, executed once in each independent source directory:

```text
/node/bin/node /builder/node_modules/tailwindcss/lib/cli.js
  -c <temporary source>/tailwind.config.js
  -i <temporary source>/static/css/public-auth.input.css
  -o <temporary run>/generated.css --minify
```

Working directory is that temporary source. Child environment is restricted to
PATH, `LANG=C.UTF-8`, `TZ=UTC`, `npm_config_offline=true`; no inherited Node
injection or browser-target override. The isolated network namespace enforces
offline execution. Both compiler stderr logs contain the existing outdated
Browserslist warning; no update command was executed.

| Input/output | Bytes | SHA-256 | Direct byte comparison |
| --- | --- | --- | --- |
| First generated auth | 7840 | `c6622c3ca4c6ea1804bbb033166d68a3536c9860d2332e49074f26e9ed7f92f6` | Equal to served asset |
| Second generated auth | 7840 | `c6622c3ca4c6ea1804bbb033166d68a3536c9860d2332e49074f26e9ed7f92f6` | Equal to first and served asset |

Retained generated files are under
`full-dnnadula/evidence/tmp/frc-auth-source-uR1c8m/{first,second}/generated.css`,
relative to the evidence root. Each run retains its complete source tree and
compiler stdout/stderr. **No generated path was inside the checkout.**

## 7. Parsed scope, Preflight and media structure

Both generated AST analyses exactly equal the served auth AST analysis,
including contextual declaration arrays, selector branches, `!important`,
media contexts and counts. There are **zero selector/declaration differences**.
Raw byte equality additionally preserves rule order, grouping and media layout.

| Check | Fresh result for each auth build and served asset |
| --- | --- |
| Rules / selector-list members | 49 / 62; all 49 rules and every selector scoped to `.frc-auth` |
| Preflight signatures | 0; no universal/HTML/body reset or global utility rules |
| Keyframes / font faces | 0 / 0 |
| Unexpanded directives / parser/scope errors | 0 |
| Media structure, in order | Four separate `(min-width:640px)` wrappers, then `(prefers-reduced-motion:reduce)`; each contains one rule |
| Responsive declarations | Auth main `padding-top`, card `padding`, field grid `grid-template-columns`, wide field `grid-column` preserved |
| Reduced motion | Scoped animation/transition suppression and scroll behavior preserved |

The shared reset and Tailwind variable initialization still come from
`output.css`. This extraction does not make auth a standalone full stylesheet.
Global input and auth input selectors tie at specificity `(0,3,1)`; focus
counterparts tie at `(0,4,1)`. The existing later auth link supplies its blue
focus outline and removes neon shadow. The order is source-verified and
unchanged; browser computed focus/rendering remains UNVERIFIED.

## 8. Visual baseline status and reproducible future procedure

**No screenshots were captured. All rendered checks below are UNVERIFIED.**
Targeted availability checks found no Chromium/Chrome/Firefox/Playwright
executable, no conventional Playwright/Puppeteer browser cache, no project
virtualenv and no host Django/Playwright/Selenium Python modules. No available
browser connector was identified. No suitable prepared browser/Django pair was
found; no browser or dependency was installed. Existing stacks/databases were
not contacted. This targeted inventory is not a whole-machine absence proof.

`U` below means **UNVERIFIED**, with no rendered parity or screenshot claim:

| Representative page/state | 320px | 375px | 768px | 1440px |
| --- | --- | --- | --- | --- |
| Anonymous `/landing/` | U | U | U | U |
| Authenticated `/landing/` (member and superuser) | U | U | U | U |
| `/login/` initial | U | U | U | U |
| `/login/` invalid-credential/field-error presentation | U | U | U | U |
| Anonymous `/request-join/` | U | U | U | U |
| Authenticated `/request-join/` | U | U | U | U |
| `/dashboard/` overview | U | U | U | U |
| `/logs/` | U | U | U | U |
| `/dashboard/inventory/` | U | U | U | U |
| `/alerts/rules/` (plus representative alert form/history state) | U | U | U | U |
| `/org/settings/agents/` | U | U | U | U |

Horizontal scrolling, header/mobile navigation, actual font rendering,
gradients/hover, controls/focus, dashboard cards, map/chart dimensions and
stacking, Alpine initialization/`x-cloak`, reduced motion and practical
loading/empty/error states are all **UNVERIFIED at every width**. Static rules
and byte hashes establish none of these browser outcomes.

Future procedure, conditional on an already provisioned isolated runtime:

1. Use a fresh allowlisted source copy of this exact baseline with the three
   preserved served assets. Exclude `.env`, existing databases, media, Git
   configuration/remotes and runtime volumes. Mount it read-only. Record source,
   CSS, browser, OS/font and fixture fingerprints. Keep a fixed clock/timezone.
2. In disposable settings outside the repository, set `DATABASES` explicitly to
   a newly created SQLite path under the capture directory (and an equally new
   test DB), local-memory cache, locmem email, disabled GeoIP, disabled outbound
   notifications and memory-only Celery broker/eager behavior. Use synthetic
   settings secrets only. Import settings only from the sanitized copy because
   the normal settings module reads `.env`. Never use normal `manage.py` against
   this checkout or any existing Compose project/database.
3. Run a temporary `LiveServerTestCase` browser harness in that runtime, using
   the already installed dependencies and a private network namespace. Only its
   temporary test server is reachable. Migrate only the new disposable test DB.
   Reuse fixture patterns from `PublicLandingPageTests`,
   `PublicLoginBehaviorTests` and organization/dashboard tests: synthetic org,
   member, readonly user, superuser, long `example.com` labels, reserved example
   IPs, sample logs, inventory snapshots, agents and alerts. Mock notifications,
   enrichment and task publication. Do not load fixture exports from any database.
4. Route browser requests before visiting any page: allow only the local test
   origin and local static assets; abort all other requests, including CDNs,
   flag images, map tiles and service calls. Use a fresh browser profile with
   service workers disabled. A second run may fulfill CDN/library URLs from
   already available reviewed local fixtures. Label blocked-library and stubbed
   states separately; never present stubbed charts/maps as full integration.
5. Capture every table row at widths `[320,375,768,1440]`, fixed height 900 and
   DPR 1, with both normal/reduced motion and relevant color schemes. Use separate
   anonymous/member/superuser sessions. Obtain login-error state by submitting
   deliberately invalid synthetic credentials. Add request errors/messages,
   table empty/populated/long-content cases, frozen loading and stubbed 500 states.
6. For each capture, assert document `scrollWidth <= clientWidth`; record local
   table/code scrolling separately. Save full-page PNG, viewport PNG, console/
   blocked-request log and JSON computed styles/bounding boxes. Record body
   font family and available font faces; control/placeholder/focus/border/shadow,
   gradients, card transforms, breakpoints, map/canvas dimensions and stacking.
   Exercise Tab/Shift-Tab, skip links, native public `<details>` and inherited
   application dropdowns, including Alpine blocked/initializing/ready states.
7. Run the exact same fixtures/browser/font/preferences against candidate assets
   in a second temporary source/static set. Compare pixels, contextual CSS and
   computed properties/bounds element by element. Document existing defects
   separately; no navigation or dashboard fixes are authorized by this procedure.

The harness/settings/fixtures in this procedure are future work, not installed
or executed here. Browser evidence is a gate before any served-CSS replacement.

## 9. Landing dependencies and source-isolation matrix

The entire current authored input and both full generated bundles were parsed
with the locked parsers. Full ordered rules/declarations and media/keyframe
contexts are retained in `analysis-dab8ko7u/evidence/landing-dependencies.json`;
`css-summary.json` and `auth-structure.json` accompany it. Context is never
discarded by collapsing repeated `body`, universal or keyframe-step selectors.

Shared: **414 rules / 479 selector members / one Preflight signature / three
keyframes**. Landing: **572 rules / 648 selector members / one Preflight
signature / ten keyframes**, including **29 distinct scoped landing selectors**.
Comparing contextual selector indexes yields 147 selectors absent from shared:
29 scoped and **118 unscoped** (including three keyframe-step selectors).
Six existing selector indexes differ: `*`, `body`, `.animate-slide-in` and
the context-bearing keyframe steps `0%`, `to`, `50%`. These are structural
counts, not CSS coverage or computed-style measurements.

| Dependency / declarations that must remain available | Current source and served behavior | Requirement before scoped replacement |
| --- | --- | --- |
| Box sizing, margins, borders, heading/list/control normalization; `--tw-*` initialization and pseudo-element content | Both full assets repeat the Tailwind foundation. Shared already supplies the common reset/initializers. | Retain one equivalent foundation before overlays; compare later reset ordering against components. Do not remove landing's copy yet. |
| `:root` neon/cyber variables, global inputs/textarea/select, placeholder/focus/disabled rules and scrollbar rules | Shared and landing provide these common declarations. Auth locally overrides its controls later. | Preserve declarations, specificity and link order; do not replace neon globals as incidental cleanup. |
| Body `font-family` | Landing adds the explicit system stack after reset; shared only inherits the Preflight stack. Emoji/fallback ordering differs from the auth stack. | Preserve effective landing body/nav typography in a reviewed body-scoped compatibility rule before removing the global body contribution. |
| `.leaflet-container`, popup, tooltip, `#topCountries` font family `!important` | Authored and landing-present; absent from shared. | Account for these explicitly; retain landing-context equivalence, keep application absence until separately approved. Map/font promotion into shared requires browser review. |
| Universal `transition: background-color .2s ease,border-color .2s ease,color .2s ease` | Landing adds it globally; absent from shared. | Preserve landing descendants' cascade only, including inherited navigation; do not activate this globally on app/auth pages. Test hover/focus/reduced motion. |
| `[x-cloak]{display:none!important}` | Landing-present/shared-absent; base nav has three cloak-bearing dropdowns. | Preserve authenticated landing initialization and blocked-Alpine behavior within its body scope. Promoting cloak globally changes current app behavior and requires separate review. |
| `.frc-landing` public components | Authored in `@layer components`; compiled responsive and focus/hover branches total 29 distinct selectors. | Dedicated unlayered authored overlay with existing `@apply`, responsive declarations and scoped reduced motion; no full Tailwind directives. Compare all declarations/contexts, not just class names. |
| 77 additional utility selectors | Landing supplies dimensions, layout, spacing, colors, responsive/hover and screen-reader rules missing from shared. | Preserve every relevant declaration/variant and its order for public content and inherited nav. Initially retain the served full bundle; later explicitly reviewed scoped compatibility or shared promotion per utility, never a blanket global rebuild. |
| Purple/green/red/yellow gradients | `.gradient-bg` is `linear-gradient(135deg,#667eea,#764ba2)`; variants use `#10b981/#059669`, `#ef4444/#dc2626`, `#f59e0b/#d97706`. Absent from shared, including base logo consumers. | Keep landing nav's current purple gradient; app/auth currently lack these classes' declarations. Do not activate dashboard gradients globally. |
| `.card-hover` and hover movement/shadow | Landing-only: transform/shadow transitions; hover `translateY(-4px)` and `0 20px 25px -5px rgba(0,0,0,.3)`. | Retain any landing-context consumers; do not activate app card movement. No global component import from current whole input. |
| Slide/fade/pulse and delays | Landing slide `slideInUp .5s ease-out` vs shared `slide-in .3s ease-out`; fade `.3s`, pulse `2s`, delays 100/150/200/300/400/500ms exist only in landing. Authored 50ms delay is absent from both assets. | Keep page-specific animation names/timing and all referenced keyframes. Decide keyframe ownership explicitly; selector prefixing cannot scope a keyframe. Do not activate app fade/pulse/delays. |
| Animation definitions | Landing: `slideInUp`, `fadeIn`, `pulse-soft`, `grid-move`, `float-particle`, `blink`, `neon-pulse`, `pulse-logo`, `matrix-rain`, `spin`; shared: `neon-pulse`, `spin`, `slide-in`. | Preserve referenced definitions before deleting any bundle contribution; quarantine unneeded legacy definitions. Any future shared keyframe addition needs reference/activation review, or explicitly reviewed namespaced compatibility. |
| Legacy login effects | Landing includes `.login-body`, `.cyber-grid`, particle position/delay rules, cursor, alert, logo and matrix; common neon components also exist in shared. No literal current template consumers were found in the prior audit; current template search agrees for these legacy names. | Do not import the whole component layer into the new foundation. No removal based solely on static usage; no new opt-in component activation in this checkpoint. |
| `#worldMap{position:relative;z-index:0}` | Landing-present/shared-absent; nested Leaflet z-index rules authored but absent from both full outputs. Dashboard uses `h-96`/chart sizes also absent from shared. | Preserve current presence/absence per page; do not make dashboard maps/cards change via source cleanup. Verify map/canvas bounds before any shared utility promotion. |
| `.helptext`, generic `ul.errorlist`, HTMX indicators | Authored but absent from both full bundles; auth has its own scoped error styling. | Keep absent unless separately adopted. Whole-input compilation would activate/change more than a source extraction. |
| Responsive, dark and reduced motion | Landing includes more sm/md/lg/xl rules; both full bundles have five dark media utility rules. Landing reduced-motion override covers its body descendants/pseudos; shared has none. | Preserve media-driven dark behavior, breakpoint/declaration order and body-local motion. `<html class="dark">` is not a change to class-based dark configuration. |
| Authenticated application nav inside landing/request | Both public templates use `block.super` for authenticated visitors; logout remains POST/CSRF and Super visibility is unchanged. Landing sees both full bundles; request access sees shared plus auth. | Include actual nav descendants, dropdowns and account text in comparisons. Do not scope only the anonymous header or make landing compatibility affect authenticated request access. |

The complete list of 77 missing utility selectors follows in readable class
notation; responsive/hover entries retain those contexts in the JSON evidence.
This is the full generated delta, not a claim every utility is used by landing:

| Group | Utility classes absent from shared output |
| --- | --- |
| Container/position/visibility | `!container`, `sr-only`, `right-6`, `top-full` |
| Spacing | `my-6`, `mt-10`, `mt-5`, `mt-7`, `gap-1`, `gap-10`, `gap-12`, `gap-8`, `gap-x-4`, `gap-y-1`, `py-10`, `py-16`, `pl-3`, `pr-3`, `pt-5` |
| Dimensions | `h-20`, `h-72`, `h-96`, `h-auto`, `h-px`, `max-h-96`, `min-h-11`, `min-h-20`, `w-56`, `w-64`, `min-w-full`, `max-w-5xl`, `max-w-6xl`, `max-w-sm`, `max-w-xl` |
| Text/shape | `whitespace-pre-wrap`, `break-words`, `rounded-sm`, `border-y`, `border-l`, `align-middle`, `text-4xl`, `leading-relaxed`, `leading-tight`, `tracking-tight`, `underline-offset-4` |
| Colors | `border-blue-400/30`, `border-slate-800`, `bg-amber-400/10`, `bg-blue-400/10`, `bg-orange-400/10`, `bg-slate-950`, `text-amber-300`, `text-slate-200`, `text-slate-300`, `text-slate-400`, `hover:text-blue-200` |
| sm | `sm:grid-cols-2`, `sm:flex-row`, `sm:items-center`, `sm:justify-between`, `sm:p-6`, `sm:p-8`, `sm:text-5xl` |
| md | `md:flex-row`, `md:items-start`, `md:gap-10`, `md:py-24` |
| lg/xl | `lg:col-span-3`, `lg:flex`, `lg:hidden`, `lg:grid-cols-5`, `lg:flex-row`, `lg:items-center`, `lg:justify-between`, `lg:gap-16`, `lg:text-6xl`, `xl:block` |

Specificity/load order is part of this matrix: base loads `output.css` before
`extra_head`; landing adds its full bundle there, while login/request add auth.
Landing components precede its later utilities; scoped focus rules and
`!important` reduced-motion rules have additional precedence. Adding a body
prefix changes specificity, so a future scoped compatibility rule must be
compared against utility/inline/important declarations in the browser. No
replacement stylesheet was created or activated here.

## 10. Smallest recommended UI-2b.2b and later reconciliation gates

**Next independently reviewable change: an inactive landing source candidate
and its projection-parity tests, with served bytes still frozen.** First obtain
the missing browser baseline in an already prepared safe runtime, or retain
the explicit browser blocker and prohibit served-asset activation. No shared
foundation or reset removal belongs in that source-only change.

1. Create `static/css/public-landing.input.css` from the authored scoped public
   component section, without a full Tailwind directive/reset/utility bundle.
   Leave it unreferenced. Compile twice to temporary outputs with the current
   config and complete scan. Compare its ordered scoped declarations, responsive
   branches, focus, wrapping and reduced motion with the scoped projection of
   existing landing CSS. This proves only component projection parity, not
   equivalence of replacing the full bundle. Investigate every difference.
2. Maintain auth in its new dedicated file, retaining this checkpoint's exact
   suffix equality check until the approved migration removes duplication.
   Later replace marker extraction only as an explicitly reviewed tooling
   change. Build neither overlay through a full Tailwind entry point.
3. Prepare a separate, declaration-by-declaration foundation/landing proposal.
   One shared reset/variable foundation remains the target. Keep the current
   app-effective globals and utilities as its initial compatibility contract;
   current `input.css` cannot simply become that contract. Keep legacy components
   out through an explicit inclusion list. Review absent styles individually.
4. Classify each of the 77 utilities by public content, inherited nav, active app
   and dormant scan consumers. Preserve landing-only effects in reviewed
   body-scoped compatibility rules first where possible. Promote a utility to
   shared only with deliberate app impact approval, including map/chart sizing.
   Preserve exact declarations/variants, not merely a superset of class names.
5. Organize the future landing source into public components and an explicit
   reviewed compatibility section for body typography, universal transitions,
   cloak, missing utilities/components and necessary animation references.
   Shared-only resets/global variable definitions stay in the foundation.
   Resolve keyframes separately; no unexpected global overlay rules. Test
   authenticated landing and authenticated request access as distinct cascades.
6. Compare complete ordered selector/declaration/at-rule sequences, including
   missing and repeated rules, specificity, custom-property initialization,
   `!important` and animation references. Run the section 8 browser procedure on
   identical data before/after; require no unexplained computed-style, pixel,
   focus, overflow, navigation, map or chart delta before served replacement.
7. Only in a later approved build checkpoint, implement explicit maintained
   entry points and temporary check/staging output for all three assets. Keep
   URLs `css/output.css`, `css/public-landing.css`, `css/public-auth.css` and the
   existing template link order. No template/nav redesign is needed.
8. Later, in disposable Django settings, explicitly collect the approved staging
   set to a fresh `STATIC_ROOT`. Check all three manifest keys, hashed target
   existence/content, rewritten URLs, compressed artifacts and supported static
   responses against approved bytes. Compare checkout and image output only in
   its separately authorized build checkpoint. Do not touch shared static volumes
   or add collection/migrations to startup; Docker remains unchanged here.
9. Review source, generated assets and build references as one coherent set.
   Preserve the previous complete set, builder identity and manifest. Roll back
   that whole set/release together and explicitly recollect only to the intended
   destination. Never roll back one minified file or delete runtime volumes.

## 11. Focused and existing checks: fresh results

| Check | Passed | Failed | Skipped / blocked |
| --- | --- | --- | --- |
| Existing `scripts/build_css.test.js` | 25 | 0 | 0 |
| New `scripts/public_auth_css.test.js` | 4 | 0 | 0 |
| Combined fresh suite | **29** | **0** | **0**; also 0 cancelled/todo |
| Existing `inspect` with locked parsers | PASS, exit 0 | 0 | None |
| Existing environment, before/after | PASS, same complete fingerprint | 0 | None |
| Node syntax checks, both existing scripts and new test | 3 | 0 | None |
| Protected bytes, scope, whitespace and complete patch verification | PASS | 0 | None |
| Rendered/browser/computed-style checks | 0 executed | No result claimed | All section 8 cells UNVERIFIED; unavailable tooling |
| Django application tests | Not executed | No result claimed | No prepared host Django environment; application unchanged |
| Manifest/collectstatic/image/deployed serving | Not executed | No result claimed | Deferred outside this checkpoint |

The suite independently reproduced the three historical assets twice each,
then compiled the new current auth source twice: **eight real compiler runs**.
All six historical outputs matched their frozen assets. New tests cover source
existence/exact suffix, lack of production references, authored scope/directives,
two real temporary builds, full contextual parsed parity and unchanged protected
CSS. Existing tests cover reset/scope escapes, changed artifact rejection,
nondeterminism, temp containment, disabled release/output overrides and missing
capabilities. No dependency, test framework or existing test was changed.

Expected negative evidence is separate: before extraction, one test failed for
the missing source. In a disposable copied source tree only, changing the first
`bg-slate-950` to `bg-red-950` caused two deliberate failures: exact extraction
rejection and actual compiled declaration rejection. The latter stopped after
the first differing output and retained evidence. This confirms rejection,
not a failure of the final 29-test suite. No real candidate parity mismatch
occurred, and no generated tracked bytes were edited to make a test pass.

How to rerun with the **already available, validated** tree in an equivalent
offline namespace/read-only snapshot:

```bash
export CSS_NODE_MODULES=/absolute/path/to/verified/node_modules
export CSS_BUILD_IDENTITY=sha256:47476675b9b347d087305eb19b295aca25bc4acac673d96aded4abde8c282c17
rtk node scripts/build_css.js environment
rtk node --test scripts/build_css.test.js scripts/public_auth_css.test.js
rtk node scripts/build_css.js inspect
```

Compare the complete tree fingerprint before compilation. The new compiler test
rejects a differing reviewed payload rather than compiling under an unnoticed
change. The recorded namespace command/runner supplies isolation for this host;
the environment variables alone do not disable networking. No installation or
automatic provisioning is part of this procedure.

## 12. Complete review diff, preservation and rollback

The complete full-index patch, including **all three new/untracked files and
this final report**, is [/tmp/siem-ui2b2a-review.patch](/tmp/siem-ui2b2a-review.patch).
It is kept separate to avoid self-reference. It is generated from the unstaged
tracked diff plus full no-index new-file additions, without staging files.
Its path inventory must exactly equal section 1. A disposable apply/byte
comparison and working-tree reverse-check verify the patch's completeness.

Final checks compare every previously tracked file with the approved HEAD and
the recorded before-hash inventory. They also check branch/HEAD, empty staged
and tracked diffs, exactly three untracked files, unchanged Git index, the four
CSS hashes, `git diff --check`, each new file's no-index whitespace check,
UTF-8/final newline, trailing whitespace, conflict markers, Markdown fences,
table structure and local links. No Markdown linter was installed.

Rollback for this inactive checkpoint is removal of only the three new files
if review rejects them; there is no served CSS, data, manifest or production
state to restore. Future activated rollback must preserve the complete coherent
source/generated/config/build-reference/template/manifest set from section 10.

## 13. Risks, remaining unverified items and review stop

No CSS builder or auth parity blocker remains. **Browser/runtime availability
blocks the rendered baseline**, so this checkpoint does not authorize served
CSS changes. The duplicate landing reset, missing shared utilities, latent
legacy components and current whole-input Docker build discrepancy remain.
Auth source is deliberately duplicated/inactive with an equality guard; it is
not yet the production source of truth. Disposable builder/evidence loss would
block a later compilation until a reviewed environment is available again.

Still UNVERIFIED: all rendered/computed/focus/motion/scroll/navigation states,
real chart/map/library integration, Django tests, static manifests/collection,
runtime/static-volume state, current-source Docker output, other platforms and
browser fonts, and refreshed dependency security advisories. No source, hash
or parser result is presented as visual parity or deployment validation.

No external traffic, production access, customer data/credentials, existing
database access, dependency/browser installation, production service startup,
CSS replacement, template/route/model change, auth/permission/HMAC change,
Docker/runtime configuration change, dashboard/navigation redesign, commit,
push, merge or deployment occurred.

**STOP for independent review and approval before committing. UI-2b.2b has
not started.** Review the exact patch, auth parity evidence, browser limitations
and landing dependency matrix before authorizing the next checkpoint.
