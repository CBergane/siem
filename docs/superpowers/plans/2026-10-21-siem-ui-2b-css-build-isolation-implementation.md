# SIEM UI-2b: CSS build isolation implementation

Date: 2026-10-21. Repository: CBergane/siem.
Branch: `refactor/siem-modernization`.
Approved baseline and unchanged HEAD: `31901b367cc48c5f095ff9f318d064752e55c7b4`.
Status: local tooling implementation; **STOP for independent review before commit**.

## 1. Baseline and scope

Mandatory preflight confirmed the exact branch/HEAD and a clean worktree before
any modification. All four requested audit/implementation documents were read
completely, together with the root/documentation working agreements. The
[UI-2a audit](2026-10-21-siem-ui-2a-css-architecture-build-audit.md) governs the
architecture. This narrower checkpoint deliberately defers its proposed CSS
extraction/cleanup and deployment changes. The request-join correction already
committed in `53702ae` was not revisited.

Exact changed-file inventory:

| Path | Change |
| --- | --- |
| `scripts/build_css.js` | New Node standard-library orchestrator, using existing parsers/compiler only when explicitly available. |
| `scripts/build_css.test.js` | New focused Node built-in tests with disposable fixtures. |
| `docs/LOCAL_DEVELOPMENT.md` | CSS command, safety, provenance, drift and future release documentation. |
| `docs/superpowers/plans/2026-10-21-siem-ui-2b-css-build-isolation-implementation.md` | This implementation/evidence/review report. |

No dependency, npm command, CI configuration, served asset, authored CSS,
Tailwind/Docker/Compose configuration, template or application code was changed.
There is no schema, authentication, permissions, HMAC, navigation or dashboard
change. No stage, commit, push, merge or deployment is included.

## 2. Architecture and inspected build relationships

The target remains one shared foundation followed by independent, narrowly
scoped landing/auth overlays. The present assets have **not** been reconciled.
Inspection of every requested build/configuration/CSS/template file agrees
with UI-2a; no repository architecture discrepancy was found:

- `output.css` is the older full Tailwind bundle. Application pages normally
  use it; base loads it before child `extra_head`.
- Landing appends another full bundle, `public-landing.css`, including global
  rules/utilities and `.frc-landing` components. Authenticated landing visitors
  still inherit application navigation through `block.super`.
- Login/request access append the component-only `.frc-auth` overlay. Request
  access retains inherited navigation for authenticated visitors.
- `input.css` is ahead of shared output. Tailwind scans project/app templates,
  forms and static JS; changing scan inputs can change emitted utilities.
- Existing npm `build`/`watch` overwrite tracked shared output. They were not
  run. The unchanged Dockerfile uses floating `node:20-slim`, `npm ci` and that
  build command, then copies its static tree into the Python image. A fresh
  image can therefore ship different shared CSS from checkout serving.
- `.dockerignore` excludes runtime secrets/modules/static collection; Makefile
  image builds and explicit collection remain separate. Compose's shared
  static volume and Django's manifest were not accessed.

The new script has three distinct interfaces: read-only inspection;
conditional historical reproduction entirely in temporary directories; and
an unimplemented future release command. There is no framework, dependency,
background watcher, automatic asset application or CI gate.

## 3. Commands and output boundaries

```bash
rtk node scripts/build_css.js
rtk node scripts/build_css.js inspect
rtk node scripts/build_css.js environment
rtk node --test scripts/build_css.test.js

# Only select an already provisioned offline dependency tree:
export CSS_NODE_MODULES=/absolute/path/to/existing/node_modules
export CSS_BUILD_IDENTITY='immutable builder identity recorded for review'
rtk node scripts/build_css.js reproduce output.css
rtk node scripts/build_css.js reproduce public-landing.css
rtk node scripts/build_css.js reproduce public-auth.css

# Deliberately fails; generates nothing:
rtk node scripts/build_css.js release
```

Default/`inspect` never compiles or writes. Exit 0 means available static checks
passed; 1 means unexpected bytes/missing files/parse/scope/template errors;
2 means parser validation is unavailable. Without parsers, only hashes, file
presence and source-template contracts are checked. Missing compilation is
separately reported; newer parsing does not certify locked compilation.

`environment` exits 1 without a compatible full dependency inventory.
`reproduce` also refuses to compile in that condition. It reads fixed Git
snapshots of manifests/config/input and exactly the relevant HTML/forms/JS
file classes; no `.env`, ignored local content, runtime data or database enters
the source snapshot. Only regular Git blobs are accepted.

With a compatible builder, each asset gets two fresh source directories and
two fresh CLI processes. Explicit config/input/output paths, UTC, `C.UTF-8`
and an allowlisted child environment exclude inherited browser overrides and
Node injection settings. The command is equivalent to:

```text
node <locked modules>/tailwindcss/lib/cli.js -c <snapshot>/tailwind.config.js -i <snapshot input> -o <temporary>/generated.css --minify
```

Only `<OS temp>/frc-css-reproduce-*/first/generated.css` and
`.../second/generated.css` receive generated bytes. The resolved temp directory
must be outside the repository. No user-supplied output path is supported.
Generated CSS is parsed and both byte sequences/hashes compared, then compared
with the frozen reviewed asset. Nondeterminism, mismatch or compiler error
stops that attempt. Temporary evidence is retained for review. Nothing copies
it back. Release generation is explicitly unimplemented; the later proposed
interface is `release --out-dir <staging directory>` using maintained entry
points after a separate review.

## 4. Compiler, dependency and environment provenance

Current and all three candidate historical locks have SHA-256:

`43994dc99e9e3d4881befab5c3a189263a325d8f526d6e917fa36f82d4a904d1`

The lock has 111 dependency entries. Exact validation checks each installed
package version and installed `.package-lock.json` version/resolved/integrity
record, including nested/aliased packages, and rejects unreviewed package
directories. Only optional entries whose locked OS excludes this platform can
be absent (`fsevents` on Linux). Linked package directories and payload symlinks
escaping the selected tree are rejected. A SHA-256 fingerprint records the
entire installed payload tree, including Tailwind's bundled code/minifier,
when the inventory passes. This is more than a Tailwind version comparison.

Installed integrity records do not authenticate unpacked payloads; the tree
fingerprint is evidence to compare with a trusted provisioned builder, not a
registry-signature check. No tarballs were fetched or independently authenticated.
No exact Node/npm runtime is pinned by the current repository. Full successful
compiler provenance therefore remains **UNVERIFIED**, rather than assumed.

| Item | Repository requirement / host | Cached parser environment |
| --- | --- | --- |
| Node | Host `v24.21.0`; Docker requests floating Node 20 | `v24.21.0`, `/usr/local/bin/node` |
| npm | Host metadata/`--version`: `12.0.2`; not used by new builds | `11.19.0`; not used to compile |
| Tailwind | Locked `3.4.18`; absent on host | `3.4.19`: rejected for compilation |
| PostCSS | Locked `8.5.6`; absent on host | `8.5.29`: read-only parsing only |
| selector parser | Locked `6.1.2`; absent on host | `6.1.4`: read-only parsing only |
| Platform | Ubuntu 22.04.5 LTS host, Linux x64 | Linux x64; kernel `6.18.54.1-microsoft-standard-WSL2` |
| Builder identity | Host `local:Christian`, no project `node_modules` | Existing local image `sha256:6088e44726fe5c5a6b66608628c710fd8c07e3cbaf5933dac996ad970eb2a4d3`, modules `/src/node_modules` |

The old `f4257165c4b1` builder is absent from the inspected native image cache.
The available tree also has other mismatches (for example brace-expansion
2.1.7 versus locked 2.0.2). No attempt was made to repair/extract a replacement
tree. The current script prioritizes the primary compiler mismatch in its
failure message and reports the three detected versions. It accepts neither
the newer compiler nor parser validation as full compilation evidence.

## 5. Offline execution procedure

Normal operation uses the commands above and an existing dependency path;
it does not depend on session files in `/tmp` or any historical image ID.
For parser-only container execution, choose an existing local image and its
module location explicitly. This reusable recipe streams allowlisted sources,
including the two presently untracked scripts, without any host/data mount:

```bash
export CSS_PARSER_IMAGE='immutable ID of an already cached Node/parser image'
export CSS_PARSER_MODULES='/absolute/node_modules/path/in/that/image'
rtk proxy python3 - <<'PY'
import base64, json, os, subprocess
from pathlib import Path

root = Path.cwd()
names = subprocess.check_output(['git', 'ls-files', '-z']).decode().split('\0')
names += ['scripts/build_css.js', 'scripts/build_css.test.js']
allowed = [n for n in names if n and (
    n in {'package.json', 'package-lock.json', 'tailwind.config.js',
          'scripts/build_css.js', 'scripts/build_css.test.js'}
    or n.startswith('static/css/')
    or n.startswith('templates/') and n.endswith('.html'))]
worker = r'''
const fs=require('node:fs'), path=require('node:path'), cp=require('node:child_process');
const root='/tmp/source'; fs.mkdirSync(root);
for(const [name,text] of Object.entries(JSON.parse(fs.readFileSync(0,'utf8')))) {
  const dest=path.join(root,name); fs.mkdirSync(path.dirname(dest),{recursive:true});
  fs.writeFileSync(dest,Buffer.from(text,'base64'));
}
for(const args of [['--test','scripts/build_css.test.js'],['scripts/build_css.js','inspect']]) {
  const result=cp.spawnSync(process.execPath,args,{cwd:root,stdio:'inherit'});
  if(result.error) throw result.error;
  if(result.status) process.exitCode=result.status;
}
'''
image = os.environ['CSS_PARSER_IMAGE']
command = ['/usr/bin/podman', '--remote=false', 'run', '--rm', '-i',
    '--pull=never', '--network=none', '--read-only', '--cgroups=disabled',
    '--cap-drop=all', '--security-opt=no-new-privileges',
    '--tmpfs', '/tmp:rw,noexec,nosuid,size=128m',
    '--env', 'CSS_NODE_MODULES=' + os.environ['CSS_PARSER_MODULES'],
    '--env', 'CSS_BUILD_IDENTITY=' + image, '--entrypoint', 'node', image, '-e', worker]
result = subprocess.run(command, input=json.dumps({n:base64.b64encode((root/n).read_bytes()).decode() for n in allowed}).encode())
raise SystemExit(result.returncode)
PY
```

The native Podman path/cgroup flag reflect this host; use the existing local
engine/path appropriate to another host without reconfiguring it. The stream
does not contain Git objects, so it is an inspection/test recipe, not a
historical compilation environment. Reproduction needs the prepared checkout
and historical Git objects described in the development guide.

## 6. Scope, duplication and cascade checks

Fresh PostCSS/selector-AST inspection, using the newer parser explicitly:

| Asset | Rules | Selector-list members | Reset signatures | Result |
| --- | --- | --- | --- | --- |
| `output.css` | 414 | 479 | 1 | Full foundation; global form/type rules, utilities/components and keyframes reported. |
| `public-landing.css` | 572 | 648 | 1 | Another full foundation; global rules/classes plus landing components. |
| `public-auth.css` | 49 | 62 | 0 | Every selector remains `.frc-auth` scoped; no global utilities or keyframes. |
| `input.css` | 147 | 180 | 0 | Authored directives/layers parsed without expanding them. |

Generated assets have no unexpanded Tailwind directives. Selector checks walk
every comma branch and reject lookalike scope names, root sibling escapes,
unscoped rules/keyframes and unapproved auth at-rules. Media/supports wrappers
are permitted only around scoped rules. Preflight signature counting identifies
the existing landing duplication; it is not a browser equivalence proof.
Reports retain declaration/at-rule context rather than collapsing repeated
`body` or universal rules. Global selectors, classes and animation names are
reported. The template source contract verifies foundation-before-extra-head,
the expected overlay inside each child's extra-head, body scope and inherited
authenticated public navigation. It is not Django rendering.

The existing shared global input selector and auth input selector both have
specificity `(0,3,1)`; the latter wins through its later stylesheet, including
its focus override. No selector, load order, global typography, dark-media
variant, reduced-motion behavior, map stacking or Alpine cloak/init behavior
was altered. Browser/computed cascade verification remains outside this result.

## 7. Tests and exact verification status

Final focused run in the disposable cached parser environment:
**25 tests: 22 passed, 0 failed, 3 skipped; all 3 skips are blocked by missing
locked build dependencies.** No cancellation/expected failure. This is not
25 passing tests or three successful CSS reproductions.

| Check | Fresh result |
| --- | --- |
| Correct locked versions, wrong compiler, wrong transitive version, missing compiler | Passed with disposable package-metadata fixtures; no real compiler acceptance claimed. |
| Installed provenance, extraneous packages, payload fingerprints, escaped symlinks | Passed. |
| Static-only inspection, missing files/parser, baseline-byte changes and unchanged originals | Passed. |
| Invalid CSS, unexpanded directives, auth scope escapes/utilities/keyframes, responsive rules | Passed using actual cached parsers. |
| Reset duplication, known historical drift, auth counts and asset load order | Passed. |
| Temporary placement, synthetic nondeterminism and artifact mismatch detection | Passed; synthetic output only, not compiler-dependent evidence. |
| All three real historical reproduction tests | **SKIPPED/BLOCKED**: Tailwind 3.4.19 differs from 3.4.18. |
| `inspect` in cached environment | Exit 0, no static errors; all baseline hashes match. |
| Host `inspect` with no modules | Exit 2 with explicit missing parser/compiler; hashes/template source checks completed. |
| Cached `environment` and three `reproduce` invocations | Exit 1 as intended; clear version mismatch; no compiler invocation. |
| Exact offline recipe in section 5 | Executed from the report: exit 0; 22 passed / 3 blocked skips, followed by successful read-only inspection. |
| Node syntax checks | Both new scripts pass. |
| Protected bytes, changed-file inventory, tracked/untracked whitespace | Checked separately as described in sections 8 and 13. |
| Exact compilation / snapshot-to-CLI integration | **UNVERIFIED**; no fully locked compiler is available. |
| Django/browser/collectstatic/manifest/deployment checks | Not run; application is unchanged and no prepared isolated SIEM runtime/browser was used. No existing DB/service was contacted. |

The host sandbox prevents Node test-worker/CLI child processes (`EPERM`);
the approved direct host runner and the disposable offline container were used
to distinguish environment failures from tooling failures. Early tests exposed
a reused temporary fixture directory, then an untracked-installed-package gap
and an overly permissive template-link-location check. The fixture was isolated
per attempt; the latter two have failing-before/passing-after regressions.
No tests were weakened to count missing tools as compilation success.

Session evidence (disposable, not normal-operation dependencies):
`/tmp/siem-ui2b-tests.log`, `/tmp/siem-ui2b-inspect.log`,
`/tmp/siem-ui2b-environment.log`, and
`/tmp/siem-ui2b-reproduce-{output.css,public-landing.css,public-auth.css}.log`.
The section 5 command's full output is `/tmp/siem-ui2b-documented-recipe.log`.
The final session helper was `rtk proxy python3 /tmp/siem-ui2b-run.py`; it uses
the same allowlist/isolation as section 5 and also records expected version
rejections. These files may disappear; the results are recorded here.

## 8. Frozen baseline hashes

These SHA-256 values match both the reviewed UI-2a inventory and current Git
baseline blobs/current working bytes. They are not regeneration results.

| Path | SHA-256 | Comparison |
| --- | --- | --- |
| `static/css/output.css` | `dacc111d9b695b9e0083061a6b568a3ac5ee454d3a3c7719f695eccd640aa3cf` | Unchanged |
| `static/css/public-landing.css` | `dee1228e64907673e12ffc5ed663a65054b4da4e4ac071389d1221801ec49f99` | Unchanged |
| `static/css/public-auth.css` | `c6622c3ca4c6ea1804bbb033166d68a3536c9860d2332e49074f26e9ed7f92f6` | Unchanged |
| `static/css/input.css` | `bfc8f995d77ad767c512d14f4cd0f690b41056e2cf194f7fb69ad1fec4894076` | Unchanged |

Tailwind config remains SHA-256
`1b02558aa4c6409242841eaaf5f93c7e804f6c3072ce2e52d49aa5b8286d9983`.
The lock fingerprint is in section 4. All protected templates and build/runtime
configuration remain byte-identical to baseline. No generated CSS was rewritten.

## 9. Known source/output compatibility baseline

Fresh structural evidence confirms UI-2a's findings; no new drift was introduced:

- Shared output lacks the current explicit body system-font rule and Leaflet
  font rules. Landing supplies those global rules after shared output.
- `.gradient-bg` and green/red/yellow variants, `.card-hover`, fade/pulse
  components and `[x-cloak]` are authored but absent from shared output; landing
  includes them. Rebuilding shared CSS could activate existing consumers.
- Shared slide is `slide-in .3s ease-out`; authored/landing slide is
  `slideInUp .5s ease-out`. This is a real declaration difference.
- Authored delays 50/100/150/200/300/400/500 are absent from shared output.
  Landing emits 100 through 500, but not 50.
- `#worldMap` is absent from shared and present in landing. Nested Leaflet
  stacking rules are authored but absent from both full outputs.
- Shared `.helptext` / `ul.errorlist` authored rules are absent from both full
  outputs. The auth overlay supplies its scoped error styling separately.
- Representative `h-96`, `text-slate-300`, `bg-slate-950` utilities are absent
  from shared but present in landing. Template usage/content scanning matters.
- Auth source is a final unlayered section. A current whole-input build would
  emit it into shared output too; present shared/landing assets lack that scope.

Hashes freeze this explicit temporary compatibility state. They do not approve
its source freshness or establish a permanent exception for `output.css`.
Known drift is informational; newly changed asset bytes or scope violations
fail. A future reconciled baseline must replace these forensic assumptions
with strict maintained-source-to-generated-output checks for all three assets.

## 10. Historical candidates and reproducibility limitations

| Asset | Reconstruction candidate | Fresh history evidence |
| --- | --- | --- |
| Shared | `36653b0a929d9f67584a14ac9c352a2b562355cb`, full then-current input/config/content | Asset hash matches current; input 3,563 bytes, SHA-256 `e2d51516e92b5bda07865f18554387f65823601f33e91a731785e57331391c48`. |
| Landing | `1f0db09b55390988da43a6c67425ff2c3e2cb47a`, full then-current input/config/content | Asset hash matches current; input 10,770 bytes, SHA-256 `0240fc306c04643ff2949717352332796481fad255d48eacd1295e4395912753`. |
| Auth | `31901b3`, extract exactly one final UI-1b marker section | Asset hash matches current; complete input hash is in section 8. |

All candidate locks match the current lock bytes. These observations validate
provenance candidates only. None was freshly compiled. Historical JIT inputs,
Node/platform, bundled minifier and dependency payloads can still prevent byte
reproduction. Installed metadata is not package-byte authentication. Static
parsing, selector counts and byte sizes do not replace locked compilation or
browser testing. Exact snapshot/CLI integration is gated behind the unavailable
builder and remains unverified. A shallow checkout missing these Git objects
will fail rather than fetch them. Old sources must not become release inputs.

## 11. Next independently reviewed CSS reconciliation checkpoint

This is a proposal only; no reconciliation is executed:

1. Establish a trusted, already provisioned full-lock 3.4.18 builder. Record
   immutable identity, Node/npm/platform, full package inventory, payload-tree
   fingerprint, browser targets/minifier data and lock hash. Any provisioning
   or dependency-remediation work needs its own authorization; no 3.4.19 fallback.
2. Run each historical candidate twice with the new tool. Stop on the first
   mismatch per attempt; investigate source history/environment before accepting
   anything different. Preserve generated evidence and the original reviewed set.
3. Capture the existing effective browser baseline with synthetic fixtures and
   third-party traffic blocked: anonymous/member/superuser landing, login error
   and success-related states, anonymous/authenticated request access, dashboard,
   logs/inventory, alerts and organization tools.
4. Extract stable authored `public-landing.input.css` and
   `public-auth.input.css`; replace marker extraction only after parity checks.
   Keep shared `input.css` as the maintained foundation. Generate narrow overlays
   without their own reset/utilities/global keyframes. Review source extraction
   and generated changes together.
5. Produce contextual declaration and utility diffs for every foundation
   consumer, including dormant scan inputs. Explicitly preserve shared controls,
   fonts, animation timing, map rules and dark-media behavior. Decide the fate
   of absent legacy selectors individually; prevent accidental activation of
   gradients/card movement/fade/pulse, `[x-cloak]` and map stacking changes.
6. Remove landing's duplicate foundation only after its missing utilities and
   global contributions have equivalent approved treatment. Preserve inherited
   authenticated public navigation, messages and POST logout on landing/request
   pages. Do not assume anonymous screenshots prove that boundary.
7. Run representative before/after browser checks at 320/375/768/1024/1440px,
   zoom/reflow, both color schemes, reduced motion, keyboard/focus and blocked
   libraries. Inspect input/focus specificity, Alpine initialization/cloak,
   scrolling, chart/map dimensions/stacking and inherited menus. No redesign.
8. In a disposable Django environment, explicitly collect to isolated static
   storage and validate manifest URLs/hashes for all three assets. Compare the
   checkout/static tree with a later approved image build. Update Docker to the
   common approved build path only in that separately reviewed checkpoint;
   never use the shared static volume or automatic startup collection/migrations.
9. Enable strict freshness checks from maintained entry points only once the
   whole source/generated set is approved: two builds, byte comparisons, scope,
   asset order and manifest validation. Remove the temporary historical hash
   freeze; fail stale or independently edited generated assets, including shared.
10. Review and approve the complete replacement atomically before release.
    Roll back the entire authored/config/generated/template/build-reference set
    if needed, with its prior builder and static manifest; recollect explicitly
    into the intended isolated/release destination. Never roll back one minified
    asset alone or delete shared volumes. Preserve the prior hashes/screenshots.

## 12. Risks and rollback

The main unresolved blocker is the missing compatible compiler. New tooling's
conditional snapshot-to-CLI path has not run end to end. Static checks establish
source/byte/scope facts, not rendered equivalence, conformance or deployment
correctness. The duplicate landing reset, historic drift and Docker build
discrepancy remain visible risks. The existing npm vulnerability review remains
unchanged; there was no dependency audit/update/network request in this phase.

This checkpoint has no product rollback: remove the two new scripts and this
report and revert only the added guide section if rejected. Existing CSS,
templates and runtime data need no restoration because they were never changed.
Future CSS rollback must use the coherent set described in section 11.

## 13. Final preservation and whitespace verification

Final checks compare protected working bytes with `git show 31901b3:<path>`,
and inspect the complete tracked/staged/untracked file inventory. They cover
all four CSS files, `package.json`, lock, Tailwind config, Dockerfile,
`.dockerignore`, Makefile, Compose and every tracked Django template.
`git diff --check` covers tracked edits; each new file also gets a separate
`git diff --no-index --check /dev/null <file>` check. UTF-8, final newlines,
trailing whitespace, balanced Markdown fences and local links are checked.
No staged change or tracked generated-asset modification is present.

Only offline local filesystem/Git inspection, synthetic fixtures and disposable
network-disabled cached containers were used. No external traffic, installation,
image pull/build, production/customer/credential/DB access, live-service change,
migration or infrastructure action was performed. Host Podman access needed
approval because the sandbox blocks its local runtime directory; the command
used existing images only, without changing engine configuration.

## 14. Exact complete review diff and stop

The complete, full-index review patch, including all three new/untracked files
(this report included), is **`/tmp/siem-ui2b-review.patch`**. It is produced
from the unstaged tracked diff plus each untracked file's complete no-index
addition. No file was staged to create it. The patch is separate to avoid a
self-referential embedded report diff; its four paths must exactly match
section 1. It can be reviewed/applied as a normal Git patch, with the full new
files present. This temporary artifact may be cleaned up; preserve it for review.

**Stop here for independent review.** No automatic UI-2c/reconciliation work,
commit, push, merge or deployment follows this tooling handoff. Exact compilation
and browser/manifest checks remain unverified as stated above.
