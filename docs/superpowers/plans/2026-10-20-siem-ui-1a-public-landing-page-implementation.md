# UI-1a public landing page implementation

Date: 2026-10-20. Repository: CBergane/siem.
Branch: `refactor/siem-modernization`. Baseline: `aa3d8e27ecfd6781511f445c171d48fc52814acd`.
Status: implemented locally; stop for independent review. No commit, push, merge or deployment.

## What changed

The public landing page now explains Firewall Report Center with a dark slate/blue identity, a shield motif, a clear hero, Collect → Investigate → Review workflow, four supported capabilities, a static synthetic dashboard illustration, setup sequence, factual access/security concepts and repeated access/sign-in actions.

All operational counts, fixed uptime/response-time cards and the unused landing clock script were removed from presentation. No backend queries were removed. The preview uses static HTML, an inline SVG timeline with a text description, a semantic event table and documentation-range example IPs; it does not read tenant records or call dashboard APIs.

Exact changed files:

| File | Change |
| --- | --- |
| [templates/core/landing.html](../../../templates/core/landing.html) | New public content/header/footer; landing-only stylesheet link; authenticated visitors retain the inherited application navigation with `block.super`. |
| [templates/base.html](../../../templates/base.html) | Two template tags wrap the existing footer in an overridable block. All existing markup, navigation branches, script loading and default footer content remain unchanged. |
| [static/css/input.css](../../../static/css/input.css) | New `.frc-landing`-scoped presentation components, focus/skip-link rules and reduced-motion override. Existing authored rules remain unchanged. |
| [static/css/public-landing.css](../../../static/css/public-landing.css) | New generated landing-only stylesheet, built through the existing npm/Tailwind command with an output-path argument. See the isolation decision below. |
| [apps/core/tests.py](../../../apps/core/tests.py) | Eight focused tests with synthetic organization/server/log fixtures and GeoIP disabled for these fixtures. Existing tests retained. |
| This report | Scope, design decisions, verification, limitations and follow-up work. |

`static/css/output.css` is **unchanged** from the baseline. No include, JavaScript file, image/font dependency, package, lockfile, URL, application configuration, view, model or migration was added or changed.

## Design and scope decisions

- Keep FRC / Firewall Report Center, restrained blue actions, dark slate surfaces and system typography. No stock images, decorative animation, fake terminal, testimonials, compliance badges or invented performance claims.
- Use the approved hero and supported filters rather than advertising full-text search. Describe count thresholds/time windows/cooldowns and email/Slack/Discord channels; do not advertise unfinished detection modes, generic webhook delivery or incident management.
- Keep navigation at real `#platform`, `#features`, `#how` anchors and existing `landing`, `login`, `request_join` named routes. Hero and final actions repeat the same destinations. The footer contains only real section/access destinations.
- Use a native `<details>/<summary>` mobile disclosure and labelled navigation. No new JavaScript is needed. Native disclosure semantics provide open/closed state and keyboard activation; this is not a modal or application-menu widget. Rendered keyboard behavior still needs review.
- Provide one H1, ordered section headings, a skip link to a focusable main landmark, visible focus styles, minimum 44px control heights, wrapping/stacking layouts, preview caption/table/description and a landing-scoped reduced-motion override. These are source-level provisions, not a WCAG conformance claim.
- Override navigation only in the landing template, leaving the base anonymous navigation on other pages unchanged. Add the inert footer extension point so login, request-access and application pages continue using their original default footer.

### Why a separate generated stylesheet is required in this phase

The host has no project `node_modules`. An already cached Node build-stage image (`f4257165c4b1`) contains Tailwind **3.4.18**, matching the current lockfile, so no installation or upgrade was necessary.

Running the existing build exposed pre-existing source/output drift: the baseline shared CSS lacks the authored system-font rule, and its `.animate-slide-in` uses `slide-in .3s` while the current source generates `slideInUp .5s`. Rebuilding also emits existing login effects and other global rules that were absent from the checked-in bundle. Shipping that rebuilt shared file would change unrelated forms/application presentation.

The shared output was therefore restored exactly to baseline. The existing build command generated **`static/css/public-landing.css`**, loaded only by the landing template. This adds one file outside the preferred filename list to satisfy the stronger requirement that dashboard/forms keep their existing styling. No build script/configuration was changed and no generated CSS was hand-edited. The new authored rules remain scoped to `.frc-landing`; existing source styles in the generated bundle are confined by which page loads that bundle.

Command used inside the cached build image:

```bash
npm run build -- --output static/css/public-landing.css
```

This runs the existing `tailwindcss -i static/css/input.css -o static/css/output.css --minify` script with the final output argument selecting the landing asset. For later edits, rebuild the landing asset with that command. Reconciliation of the stale shared source/output belongs in an independently reviewed shared-design/build phase. Do not overwrite the protected shared bundle as incidental UI-1a cleanup.

## Preserved routes and security boundaries

- `/` still redirects to `/landing/`; no route was renamed or introduced.
- Sign in remains `/login/`; Request access remains `/request-join/`. The page explicitly says requests are reviewed and do not create accounts.
- `LandingPageView.get_context_data()` and its organization/server/blocked-event database queries remain unchanged. Values are no longer presented. This is not a query-performance improvement.
- Login/request-access templates and backend behavior remain unchanged, including the separately identified `core:request_join` duplicate/rate-limit redirect namespace defect.
- Authenticated landing navigation inherits the existing member/superuser links and POST/CSRF logout form. Both member and superuser navigation are compared with the dashboard in tests.
- No organization scope, role/permission policy, CSRF middleware, authentication, HMAC, ingestion, alert evaluation, credential handling, dashboard API or admin behavior was changed. HMAC v2 remains inactive.
- No production site, customer records, existing database contents or public CDN was accessed. Test/build containers use `--pull=never`, `--network=none`, read-only image filesystems and temporary writable directories. Existing PostgreSQL/Redis/application services were not changed.

## Verification results

The host Python has no Django installed. Verification used the already cached `localhost/siem-phase0_web:latest` image, with the current source streamed into a disposable directory. The test bootstrap prevents `.env` loading, uses disposable test values, an **in-memory SQLite database**, local-memory cache/email and memory-only Celery configuration. No repository runtime configuration was changed and no dependencies were installed. Django creates its temporary test schema; no existing PostgreSQL database or migration state is touched.

| Check | Observed result |
| --- | --- |
| Initial tests before implementation | Seven new tests executed; four presentation tests failed with 13 assertions/subtest failures for missing content/preview/anchors and exposed statistics. Existing-boundary checks passed. |
| Stylesheet-isolation test before asset link | Eight focused tests executed: one expected failure for the missing landing-only stylesheet; seven passed. |
| Core suite after initial implementation | 25 tests passed, including the first seven landing tests and existing admin/access/root tests. |
| Final full Django suite | **586 discovered; 256 passed; 330 PostgreSQL-only tests skipped; zero failures/errors**, 8.994s. Includes all eight landing tests and the existing core/admin, dashboard, alerts, organization and ingestion tests applicable to SQLite. |
| Django system check during final test run | No issues. |
| Tailwind landing build | Passed offline with Tailwind 3.4.18, 340ms reported by the compiler; generated asset 41,075 bytes. No install/upgrade. |
| Build warning | Existing `caniuse-lite` / Browserslist dataset is outdated. The tool suggests an update; none was run. |
| Generated asset/source checks | Public component/responsive/reduced-motion rules present; no unexpanded `@apply`/`@tailwind` directives. |
| Scope checks | Shared `output.css`, access forms, core backend, URLconfs, package manifests and Tailwind configuration match baseline bytes. Removing only the two footer block tags from base reproduces its baseline exactly. |
| Diff/whitespace | Changed-path allowlist and source/generated diffs reviewed; `git diff --check` clean. No staged changes. |
| Rendered visual/keyboard/screen-reader checks | **UNVERIFIED**; no available host browser, Playwright/Selenium runtime or browser tool was found. No browser tooling was installed, no site opened and no screenshots produced. |

The 330 skips are the existing PostgreSQL-required groups: the four `*GenericPersistenceTests` classes (22 each), `InventoryPersistenceTests` and `ServiceInventoryPersistenceTests` (22 each), `LedgerSchemaTests` (19), the four `*LogPersistenceTests` classes (24 each), `NonceReservationTests` (33), `ReceiptServiceTests` (38) and `ServerDiscoveryTests` (12). The source-specific classes are CrowdSec, Fail2ban, HAProxy and Nginx in each group. The full-run summary is a SQLite result, not verification of PostgreSQL transaction/concurrency/ledger behavior. These unrelated paths were not changed. The final run includes **26 passing core tests, eight of them landing tests**.

Session-local reproduction helpers and logs (not repository deliverables):

```bash
rtk proxy python3 /tmp/siem-ui1a-tools.py red
rtk proxy python3 /tmp/siem-ui1a-tools.py core
rtk proxy python3 /tmp/siem-ui1a-tools.py full
rtk proxy python3 /tmp/siem-ui1a-tools.py build
rtk git diff --check
```

The helper names `red`, `core` and `full` select `apps.core.tests.PublicLandingPageTests`, `apps.core` and full Django discovery respectively. Running `red` against the completed change now passes; the expected failures above were observed before implementation. Full log: `/tmp/siem-ui1a-full.log`; build log: `/tmp/siem-ui1a-build.log`; complete review patch including new files: `/tmp/siem-ui1a-review.diff`. These temporary files may not survive environment cleanup. For another prepared isolated environment, use the existing `python manage.py test apps.core --noinput` / `python manage.py test --noinput` commands with disposable settings; never point them at unknown shared configuration.

## Known limitations and follow-ups

1. **Visual review is required.** Desktop/mobile layout, small-screen menu opening, focus traversal, zoom/reflow, actual contrast, SVG assistive-technology output and reduced-motion behavior are **UNVERIFIED**. Review in an already available isolated offline browser with synthetic fixtures before accepting UI-1a. No certification or screenshot-based approval is claimed.
2. **Shared source/output drift remains.** The landing asset is intentionally separate; UI-2 must decide how to reconcile the shared bundle without surprising application/form users. Two stylesheets load on the landing page; other pages retain their existing asset. Future standard shared builds still need that independent review.
3. **Public database queries remain unnecessary.** Separately review removal of the global organization/server/blocked-event queries and fixed performance context from `LandingPageView`; add focused HTTP/context tests. No query or endpoint behavior was changed here.
4. **The request-join namespace defect remains.** Duplicate/rate-limited submissions can reach the existing unregistered `core:request_join` name. Fix and test it in a separate backend change; UI-1a does not claim to resolve request recovery.
5. **Existing base CDN scripts remain.** The landing page itself requires no new script, external image, map, font or dashboard API. The unchanged base still references Alpine, HTMX, Chart.js and Lucide CDNs and initializes Lucide. No CDN was contacted in verification; library blocking/failure behavior needs offline browser review. Resource-loading changes remain separate scope.
6. **PostgreSQL-specific coverage was skipped.** No database service was modified to broaden this presentation-only verification. Run that existing coverage in a separately authorized disposable PostgreSQL environment when required.

## Remaining UI-1b login/request-access work

The login and request-access forms were deliberately left unchanged. A later approved UI-1b should address their inconsistent SecLog/FRC identity, terminal/matrix/particle effects, unsupported login encryption/connection text, third-party IP lookup, labels/autofill/errors, mobile scrolling and spacing. Review allauth auxiliary flows separately. Preserve authentication/session/CSRF behavior and keep the request-join redirect defect in its own backend fix with regression tests.

## Independent review handoff

Review the six-file diff, generated landing asset and recorded results against the approved audit and the narrower UI-1a request. Confirm the separate-asset decision, public capability/security copy, synthetic-only preview and unchanged shared/navigation/access boundaries. Rendered verification remains a required review item; implementation stops here with no commit or deployment.
