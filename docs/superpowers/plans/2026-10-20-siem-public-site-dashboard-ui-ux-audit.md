# SIEM public website and dashboard UI/UX audit

Date: 2026-10-20. Repository: CBergane/siem. Branch: `refactor/siem-modernization`.
Inspected baseline: `ce5c5fd0f3772d42861db3a2bad268ef1cd0df8e` (`ce5c5fd`).
Status: documentation-only proposal; stop for independent review before implementation.

**Goal:** Make the public product understandable and the authenticated application easier to operate, while preserving existing security and tenancy behavior.

**Architecture:** Retain Django templates, the existing Tailwind build, HTMX, Alpine, Chart.js and Leaflet. Separate public and application presentation through the existing base-template blocks and small shared includes. No frontend framework migration is justified by this audit.

**Review brief:** This is a source-based audit and phased design proposal, not an approved implementation plan. The intended users are prospective operators, tenant analysts/managers and platform administrators; these personas are assumptions, not user-research findings. The ten sections below form the single requested deliverable.

Evidence labels used throughout:

- **VERIFIED:** Directly supported by the inspected repository. A route, template or test existing does not prove deployment, successful delivery or a passing test run.
- **PROPOSED:** A recommendation or future acceptance requirement, awaiting review.
- **UNVERIFIED:** Rendered appearance, browser behavior, accessibility measurements, performance or deployment state that source inspection cannot establish.

No browser or Django server was launched. No external requests, production inspection, customer-data access, dependency installation, builds, migrations or application tests were performed. Existing tests were read as evidence of intended contracts, not reported as passing. No application code, configuration, HMAC activation or infrastructure changes are part of this document.

## 1. Current frontend inventory

### 1.1 Rendering, styling, dependencies and assets

All entries in this inventory are **VERIFIED** source facts unless explicitly qualified.

| Area | Implemented structure and evidence | Architectural implication |
| --- | --- | --- |
| Template loading | Django templates use project `templates/` first, then application template directories through `APP_DIRS=True`. Auth, request and message context processors are configured. [settings] | Project templates can shadow app templates with the same name. Read the view's render target before choosing a file to modernize. |
| Inheritance | All inspected full-page project templates extend [base]. Its extension points are `title`, `extra_head`, `body_class`, `nav`, `main`, `content`, `extra_js`. Login replaces `nav` and `main`; most pages replace `content`. | Keep one asset foundation; give public, authentication and application pages deliberate shells within this architecture. |
| Styling framework | Tailwind is the only frontend package declared in [package]. The lock resolves Tailwind 3.4.18. `build` and `watch` compile [css-input] to [css-output]; [tailwind-config] scans project/app templates, forms and static JavaScript. [package-lock] | Tailwind is confirmed, not inferred from class names. No Bootstrap or React dependency/entry point was found in the inspected frontend manifests, templates or static source. |
| Styling conventions | Slate/dark utilities, local neon variables, global input rules, gradients, card hover transforms, multiple animation classes and map z-index rules coexist. System fonts are defined globally; login asks for Space Grotesk without a matching font asset/import in the inspected sources. [css-input] [base] | Visual conventions exist but are not a documented component/token system. Computed font and cascade effects are **UNVERIFIED**. |
| JavaScript | [base] loads Alpine `3.x.x`, HTMX 1.9.10, Chart.js 4.4.1 and Lucide `latest` from CDNs. [overview] adds Leaflet 1.9.4. Most page behavior is inline JavaScript; [flags] is the only standalone authored JavaScript asset. | These CDN runtime dependencies are separate from the npm lock. Alpine/Lucide references float; no integrity attributes appear on the inspected script tags. Availability/version drift needs later controlled testing. |
| Reusable pieces | [base] supplies navigation, messages, footer and icon/flag initialization. [stats-partial] and [recent-partial] are active HTMX fragments. Forms, badges, cards, filters and pagination are otherwise largely repeated. [log-list] [rules] [channels] [keys] | Extract only repeated presentation during modernization; do not create a new component framework. |
| Static assets | Authored static tree contains `static/css/input.css`, generated `static/css/output.css` and `static/js/flags.js`. No local logo image, screenshot, font or illustration asset was found there. [css-input] [css-output] [flags] | Lucide shield branding and CSS decoration currently substitute for a brand asset set. Any public preview must be newly prepared from synthetic content. |
| External resources in page source | CDNs above; CARTO/OSM map tiles in [overview]; flag images from flagcdn in [flags]; public-IP lookup through ipify in [login]. None was contacted for this audit. | Public/auth pages inherit application libraries they do not need. Review page-specific loading and unnecessary third-party calls separately from appearance. |
| Build/serving | [dockerfile] builds Tailwind in a Node stage and copies static output to the Python stage. [settings] configures static directories and WhiteNoise middleware/storage. | Keep the existing build path. Whether a deployed manifest/output matches source is **UNVERIFIED**; do not edit generated CSS alone. |
| Frontend verification | Django HTTP/template tests exist in [core-tests], [dashboard-tests], [alert-tests], [org-tests] and [admin-tests]. No browser/accessibility test runner is declared in [package]. | Source tests do not cover rendered layout, keyboard focus, refresh failures or small-screen usability. |

### 1.2 Public routes and authentication entry points

Paths below come from [root-urls], [core-urls] and their views, not README endpoint claims.

| Route | Actual implementation / scope | Template or limitation |
| --- | --- | --- |
| `/` | `home()` redirects to named `landing`, including for authenticated visitors. [core-views] [core-tests] | Retain this redirect contract unless separately authorized. |
| `/landing/` | Public `LandingPageView` queries organization/server/global blocked-event counts and supplies fixed uptime/latency values. [core-views] | [landing], using the public branch of [base]. |
| `/login/` | Custom Django `AuthenticationForm`, session login, remember-me handling and redirect logic. [core-views] | [login]. UI modernization must preserve form fields, CSRF and existing authentication behavior. |
| `/accounts/…` | Includes allauth URLs; allauth 0.60.1 is pinned. Settings select email authentication and optional verification. [root-urls] [requirements] [settings] | Password reset is linked from custom login. No project-owned `account/` template overrides were found. Actual allauth screens/signup provisioning were not rendered or verified. |
| `/request-join/` | Public request form with duplicate-pending-request and IP-rate-limit paths; optional Discord operator notification. Creates a request, not an account/membership. [core-views] [join-form] [join-doc] | [join-page]. |
| `/organizations/` | Public `TemplateView`, static placeholder. [org-urls] | [org-placeholder]; not an organization directory. |
| `/health/` | Public status JSON. [root-urls] [core-views] | No frontend page. |

### 1.3 Authenticated routes, visualizations and administration

| Interface | Routed/implemented behavior | Evidence / boundary |
| --- | --- | --- |
| `/dashboard/` | Security overview, server filter, statistics, geographic panel, ISP bar chart, severity timeline, source doughnut chart, action bar chart, top source IPs and recent events. | [dashboard-urls] [dashboard-views] [overview] |
| Dashboard fragments/APIs | `/dashboard/partials/stats/`, `partials/recent-logs/`, `api/timeline/`, `api/geographic/`, `api/isp-stats/`; each requires login and scopes data through `_get_user_org_ids`. | [dashboard-urls] [dashboard-views]; stats 10s, recent events 5s, map/ISP 30s, timeline 15s in [overview]. |
| `/logs/` | Full-page GET filtering by date, source, server, action, severity and partial IP; 50 rows/page. No general log-text search or active detail/export route. | [logs-urls] [log-views] [log-list] |
| `/logs/servers/` | Organization-grouped aliases, activity, edit/archive/delete interfaces; POST routes also include hostname migration. | [logs-urls] [server-views] [servers]. Migration route exists, but no migration control was found in this template. |
| `/dashboard/inventory/` | Latest `InventorySnapshot` summaries within the lookback window, or paginated history when a server is selected; OS/hardware/services/ports/containers/updates where supplied; sanitized raw JSON. | [dashboard-views] [inventory] [dashboard-tests]. Not a full service-management console. |
| `/alerts/rules/` and create/toggle/delete | Read list for active members; writes require permitted membership and `can_create_alerts`. No tenant edit-rule endpoint. | [alerts-urls] [alert-views] [rules] [create-rule] |
| `/alerts/history/` and acknowledge | Rule/severity/acknowledgement filters, 50 rows/page, details and acknowledgement. No incident ownership, case lifecycle or investigation workspace. | [alerts-urls] [alert-views] [history] [alert-models] |
| `/alerts/integrations/` and add/test/toggle/delete | Organization-grouped notification channels, masked webhook URLs, enabled/tested status and counters. | [alert-views] [channels] [add-channel]. Delivery support caveat in §4. |
| `/org/settings/keys/` | Tenant selector when needed; metadata, one-time new key, creation and activation toggle. | [root-urls] [org-views] [org-select] [keys] |
| `/org/settings/agents/` | Registration, optional metadata JSON, activate/deactivate, one-time initial/rotated secret, last-seen timestamp and install snippet. | [org-views] [agents] |
| Installation | `/dashboard/agents/install/` general guide; `/org/settings/install/?org=…` tenant-scoped service-inventory example. | [dashboard-views] [org-views] [install-guide] [org-install] |
| `/agents/` | Login-gated placeholder still says agent management is coming soon. | [core-views] [agents-placeholder]; actual management exists elsewhere. |
| `/super/join-requests/` | Global superuser-only request-status review; does not provision users/tenants. | [core-views] [join-review] [join-doc] |
| `/super/tenants/`, `/super/tenants/<slug>/` | Global superuser-only tier/active-status update and tenant/member/count inspection. | [core-views] [tenants] [tenant-detail] |
| `/secure-admin-panel/` | Django admin with separate staff/model permissions. Registered project models include User, Organization, APIKey, OrganizationMember, SecurityLog, InventorySnapshot, AlertRule, AlertHistory, NotificationChannel and JoinRequest. | [root-urls] [user-admin] [org-admin] [log-admin] [alert-admin] [core-admin]. Agent is not registered in [org-admin]. Admin is not tenant-scoped by application memberships; [admin-tests] explicitly document global staff capabilities. |

### 1.4 Implemented versus placeholder, incomplete or planned

| Status | Capability | Source basis |
| --- | --- | --- |
| VERIFIED implemented in source | Dedicated HAProxy/Nginx/CrowdSec/Fail2ban ingestion plus generic log ingestion; API-key and per-agent body-HMAC authentication. | [ingest-urls] [ingest-views] [ingest-auth]. Availability in a deployed environment is **UNVERIFIED**. |
| VERIFIED implemented in source | Inventory collection scripts, both service/full inventory persistence, full inventory summary/history, agent registry, health JSON, rule/history/channel interfaces. | [installer] [inventory-script] [services-script] [ingest-views] [dashboard-views] [org-views] [alert-views] [core-views]. Several unchecked entries in [backlog] are therefore stale. |
| VERIFIED incomplete | Service-inventory endpoint writes `ServiceSnapshot`; the inventory page reads `InventorySnapshot`, not `ServiceSnapshot`. | [ingest-views] [log-models] [dashboard-views] [org-install]. Do not promise a visible service page for the service-only installation path. |
| VERIFIED incomplete | Generic webhook can be selected/stored, but `send_test_notification()` and `send_alert()` only dispatch email, Slack and Discord and otherwise return false. | [add-channel] [alert-views] [notifiers]. Generic webhook delivery is unfinished, not an available capability. |
| VERIFIED incomplete | Rule selector/summary offers threshold, spike and pattern modes; the scheduled task calls `AlertChecker`, whose evaluation counts matching events without branching on `condition_type`. | [create-rule] [alert-tasks] [alert-checker]. Distinct spike/pattern/value-threshold detection is unfinished; only count-based behavior is evidenced. |
| VERIFIED dormant/unrouted | Project `logs/logs_list.html`, app `logs/logs_list.html`, table fragment and detail modal refer to names such as `logs:table_partial`, `logs:detail_modal`, `logs:export_csv` absent from current URLconf. | [alternate-logs] [app-alternate-logs] [alternate-table] [detail-modal] [logs-urls] [log-views]. Files are not proof that these features work. |
| VERIFIED placeholder / no tenant endpoint found | Organization home, agent placeholder, tenant member invitation/role editing, general organization preferences, rule/channel editing, exports and incident management. | [org-urls] [agents-placeholder] [core-urls] [alerts-urls] [logs-urls] [org-views] [tenancy-doc]. New member/settings/incident features require separate backend scope. |
| VERIFIED prepared but inactive | HMAC v2 helper/persistence modules and tests exist, while live ingest authentication rejects `X-HMAC-Version` other than `1`. | [ingest-auth] [ingest-tests] [hmac-v2]. No v2 activation or replay-resistance claim belongs in UI copy. |
| UNVERIFIED claims in existing documentation | README lists dashboard attacks/geo/export pages, signup organization creation, 2FA and subdomain tenancy. Current project routes do not establish these workflows; installed OTP/allauth packages alone do not prove them. | [readme] [root-urls] [dashboard-urls] [settings] [requirements]. Do not reuse these claims without separate evidence. |

## 2. Public landing page findings

**VERIFIED strengths to retain:** A clear product name, short ingestion/rules/organization capability cards, an ordered ingest → normalize → alert explanation, public login/access-request links and responsive content grids already exist. [landing] [base]

The first-impression judgment below is **PROPOSED**, based on source hierarchy: the page reads like an internal metrics screen before it explains the product. Its actual rendered polish, line lengths, contrast and fold position are **UNVERIFIED**.

Severity describes likely task impact, not a reproduced browser incident. Major means misleading information or a blocked/confusing core journey; minor means clarity/consistency debt. Effort S = localized presentation, M = several connected files, B = separate behavior/backend review.

| ID / severity / effort | VERIFIED source finding | PROPOSED disposition and rationale |
| --- | --- | --- |
| PUB-1 / Major / S | Organization/server/blocked cards precede feature explanation. There is no product-oriented hero or anonymous CTA within the page content; actions are in the shared header. [landing] [base] | **Redesign:** lead with the user job, short explanation and Request access / Sign in. Keep feature/how-it-works content below it. |
| PUB-2 / Major / S+B | `uptime=99.9` and `response_time=50` are fixed values. Anonymous statistics aggregate platform data; blocked count uses `action="blocked"`, while declared log actions use deny/ban/rate_limit and dashboard counts those actions. [core-views] [landing] [log-models] [dashboard-views] | **Remove** public metric cards and unsupported performance claims. Hiding them in the template is UI work; removing public database queries or redefining metrics is a separately reviewed backend change. Do not relabel the count as measured protection. |
| PUB-3 / Minor / S | Header says FRC, page says Firewall Report Center, footer says Firewall & Intrusion Report Center, login says SecLog. [base] [landing] [login] | **Redesign:** use Firewall Report Center / FRC provisionally across the journey; product owner confirms the name before UI-1. Retain the shield motif without inventing a new logo asset. |
| PUB-4 / Minor / S | Public header has Login and Request to join, but no feature/how-it-works links despite existing `features` and `how` section IDs. [base] [landing] | **Retain** destinations; **redesign** labels to Sign in / Request access and add section anchors. Avoid links to unbuilt pricing, customer or product pages. |
| PUB-5 / Major / S | “Multi-tenant” card says customers are cleanly separated; login asserts “Enterprise-grade Encryption” and displays scripted “Connection established” text independent of actual connection verification. [landing] [login] | **Redesign** trust copy around concrete organization membership, ingest authentication and credential handling. **Remove** blanket encryption/assurance language; source controls are not certification or end-to-end guarantees. |
| PUB-6 / Minor / M | Landing uses slate panels/purple gradients; login uses neon green/blue, terminal text, matrix/grid/particle animation and different icons. Global input styling adds neon focus and transitions. [landing] [login] [css-input] | **Retain** dark slate and a restrained accent. **Remove** decorative terminal/matrix/particle effects and card movement on noninteractive content; unify typography, spacing and focus styling. |
| PUB-7 / Major / M | Landing content grids adapt, but its header row and public navigation use nonwrapping horizontal flex. Login is fixed to the viewport and `.login-body` hides overflow. [landing] [base] [login] [css-input] | **Redesign** header/hero for stacked narrow layouts; allow authentication content to scroll. Actual clipping, keyboard/zoom effects and touch sizes are **UNVERIFIED** until tested. |
| PUB-8 / Major / M | No skip link is present; request-access labels lack explicit `for` associations; extensive authored motion has no reduced-motion rule. Login labels are associated correctly but no explicit autocomplete tokens are supplied. [base] [join-page] [login] [css-input] | **Retain** semantic forms and CSRF; **redesign** labels, landmarks, error associations, visible focus, autofill and reduced-motion behavior. Do not claim WCAG conformance from code review. |
| PUB-9 / Minor / S | Shared footer describes implementation libraries, with no product/help/context information. There is no dashboard preview or architecture section on the landing page. [base] [landing] | **Redesign** footer as product/navigation context. Add a synthetic preview and a short factual architecture section. Publish privacy/contact/security-policy links only after owners and real destinations exist. |
| PUB-10 / Major / M+B | Custom login fetches public IP from a third party and rotates terminal commands; Font Awesome classes have no corresponding asset in the inspected base. Landing clock script targets nonexistent `landing-time`. [login] [base] [landing] | **Remove** the IP lookup, rotating terminal text and unused landing clock when authorized. Reuse Lucide and native system fonts. External-call removal changes page behavior and must be an explicit review item; actual icon failures are **UNVERIFIED**. |
| PUB-11 / Major / B | Duplicate/rate-limit request paths redirect to `core:request_join`, but the inspected core URLconf has no `app_name` or enclosing `core` namespace. Normal success uses `request_join`. [core-views] [core-urls] [root-urls] | Record a **separate backend defect**: verify those branches in isolated HTTP tests and fix name resolution independently. A visual redesign cannot promise reliable duplicate submission recovery until this is addressed. No failing request was executed here. |

## 3. Authenticated UI findings

**VERIFIED strengths to retain:** GET-based log filtering, paginated tables, textual severity badges, explicit acknowledgement, organization-grouped management screens, native inventory disclosure, and existing map/chart libraries are useful foundations. [log-list] [history] [servers] [channels] [inventory] [overview]

| ID / severity / effort | VERIFIED source finding | PROPOSED improvement / limit |
| --- | --- | --- |
| APP-1 / Major / M | Application links live inside `hidden md:flex`; there is no mobile navigation alternative or current-page marker. Email/logout remain in a separate horizontal row. [base] | Provide responsive task navigation, active location and wrapping user controls. Keyboard/viewport usability is **UNVERIFIED**, but the missing mobile navigation branch is source-confirmed. |
| APP-2 / Major / M+B | Dashboard aggregates accessible organizations; global superusers get all organizations. Logs/alerts/servers use active memberships without the same superuser expansion. Settings choose one organization via `?org=`. There is no global organization selector. [dashboard-views] [log-views] [alert-views] [server-views] [org-views] | Show truthful scope on every page, including “All organizations you can access” where applicable. Retain per-page scoping. A cross-application selector requires a separate contract/policy decision; do not imply that changing settings' organization filters the dashboard. |
| APP-3 / Major / M | Dashboard's server select changes the page query, but stats/recent-event HTMX URLs include no server parameter or `hx-include`/`hx-vals`. Their views accept `server`; chart fetches pass it, but map/ISP interpolate it without URL encoding while timeline encodes it. [overview] [dashboard-views] | Carry the validated selected server into both fragment requests, encode query values consistently and test that panels agree. The request-construction mismatch is verified; the rendered discrepancy is **UNVERIFIED**. Preserve server validation. |
| APP-4 / Major / S+B | Page subtitle/stats/source/action/top-IP datasets use 24h; recent partial has no time cutoff; map/ISP/timeline have independent time controls. “Live” indicators are unconditional. [overview] [dashboard-views] [stats-partial] | First label each panel's range and freshness accurately. Keep independent controls until a shared time-range contract is explicitly approved. A true global range, pause/resume scheduler and common API validation are behavior work, not a color/layout change. |
| APP-5 / Major / S | “Critical Threats” includes high and critical logs; “Blocked Requests” counts deny/ban/rate_limit log events. “Global Attack Map”, “Attack Timeline”, ISP “attacks” and “Top Attackers” are based on event counts, not confirmed attacks. [dashboard-views] [overview] [stats-partial] | Rename to high/critical events, blocked-action events, geographic event activity, event timeline and top source IPs. State that this application reports received decisions; it does not itself block traffic. Preserve count formulas. |
| APP-6 / Major / M | Geographic markers are country aggregates positioned at average coordinates. Color thresholds depend on relative country count but legend says Low/Medium/High/Critical, resembling severity. Enrichment excludes LAN/XX and rows without coordinates. [dashboard-views] [overview] | Use a volume legend and disclose approximate geography/eligible data. Keep country table alongside map; never imply precise attacker location or confirmed threat severity. No new backend total/coverage percentage without a reviewed data contract. |
| APP-7 / Minor / M | Geographic panel and ISP chart precede the timeline; dashboard has no alert-history summary or agent-status panel in its context. Source/action charts repeat event-count breakdowns lower on the page. [overview] [dashboard-views] | Put event metrics, event timeline and recent activity first; move map/ISP to secondary analysis. Add links to unacknowledged history and agents now. Aggregated alert/agent widgets need separately scoped data work. |
| APP-8 / Major / M | Fetch handlers parse JSON without checking HTTP status. Chart/map catches show short errors; country loading can remain after map failure. HTMX handlers in base log to console but do not present request failures. Missing Lucide can throw at unconditional initialization. [overview] [base] | Add visible retry/stale/session-expired states, preserve last successful content, and keep unaffected panels usable. Test blocked libraries/tiles/flags and non-JSON login responses in an offline fixture environment. Do not show zero as an error fallback. |
| APP-9 / Major / M | Charts use canvases with no equivalent data tables/accessible descriptions. Map controls and tiny range buttons lack complete state semantics; timeline refresh is icon-only. Recent event severity may be icon/color-only. [overview] [recent-partial] | Give charts named summaries and text/table alternatives, labelled controls and selected-state semantics; expose severity in text. Avoid announcing every auto-refresh to screen readers or moving keyboard focus during swaps. |
| APP-10 / Major / S | Logs view supplies `ServerAlias` objects, but option values interpolate `{{ server }}` and compare an object with a string; filtering expects `original_hostname`. Alias `__str__` produces `display_name (original_hostname)`. [log-views] [log-list] [server-model] | Use original hostname as value and display name as label, keeping the existing query parameter contract. Pin both submitted value and selected state with a template/HTTP test. |
| APP-11 / Minor / M | Logs have source/action/severity/IP/date controls, no free-text search, and truncate reason/path without a routed detail view. Some source/action branches have no fallback (including auth source or unfamiliar actions). Labels are not explicitly associated. [log-list] [log-views] [core-views] | Keep the existing filters and add a clear summary/reset link. Show safe text fallbacks and an accessible disclosure for already-authorized displayed content. General search, raw-log detail, export and saved searches remain separate backend features. |
| APP-12 / Major / S | Alert history pagination prepends `page=…` then appends the entire query, potentially repeating the old `page` parameter. Log pagination interpolates values without URL encoding. Acknowledgement redirects to unfiltered history. [history] [log-list] [alert-views] | Replace `page` instead of appending it and encode values. Filter-preserving acknowledgement requires a reviewed redirect change; never add an unrestricted return URL. |
| APP-13 / Major / S+B | Rule cards label all rules “Active Rules” and latest ten alerts “Alerts Today”; channel count uses first membership while list queries span active organizations. [rules] [alert-views] | Immediately use honest labels (“Rules”, “Recent alerts”, scoped channel explanation) or omit misleading cards. Accurate daily/enabled/scoped totals require explicit context/query work. |
| APP-14 / Major / M | Read-only users can see channel/rule mutation buttons and acknowledgement forms because templates mostly check existence/status, while views deny their writes. Creation links select first membership rather than a deliberate permitted organization. [rules] [channels] [history] [alert-views] [alert-tests] | Match controls to the exact existing per-organization operation permissions. Explain read-only status. Presentation permission context may be added later; server checks and denial behavior remain authoritative. |
| APP-15 / Major / M+B | Inventory latest mode caps at 200 and correlates latest snapshot by hostname across authorized organizations; server filters also use hostname. Organization labels show only for superusers. [dashboard-views] [inventory] | Label lookback/limits and organization context. Same hostname in two accessible organizations needs a fixture-backed backend identity review; do not claim unauthorized disclosure or silently introduce a new tenant selector. |
| APP-16 / Minor / M | Empty states exist but often only say “No logs/alerts/snapshots”; some suggest generating logs instead of setting up a source. Overview replaces initially available stats/events with loading fragments and does not offer a pause control. [log-list] [history] [inventory] [overview] | Distinguish first use, filtered zero results, no permission, missing enrichment and request failure. Link to permitted setup/reset actions. Keep initial authorized content available if progressive enhancement fails. |
| APP-17 / Minor / M | Shared input selectors/animations span all pages; buttons, badges, headings and card spacing are repeated with different accents. Alerts/Super menus lack the Agents menu's Escape/expanded-state attributes. [css-input] [base] [rules] [keys] | Normalize presentation through a few includes/classes, consistent focus/menu semantics and restrained motion. Measure contrast and computed dimensions later; current contrast violations are **UNVERIFIED**. |

## 4. Agent and administrator usability findings

| ID / severity / effort | VERIFIED source finding | PROPOSED improvement / authorization constraint |
| --- | --- | --- |
| OPS-1 / Major / M | General install guide, organization install page, registry snippet, service-only guide and agent docs differ in scope/environment names. Navigation points at the general guide; `/agents/` claims no management exists. [install-guide] [org-install] [agents] [agent-install-doc] [agents-doc] [agents-placeholder] | Establish one visible onboarding journey with clear full-inventory versus service-only choices. Keep old routes functioning until reviewed routing changes; do not delete alternate templates merely because they look old. |
| OPS-2 / Major / S | Registry's install snippet uses the first active agent for `FRC_AGENT_ID`, but may show the newly created/rotated secret for another agent. The one-time secret object already carries its own agent ID. [org-views] [agents] | Pair the displayed secret with `created_agent_secret.agent_id`; add a two-agent regression fixture. Never recover or redisplay a stored secret, place credentials in URLs, or weaken one-time display/current-manager checks. |
| OPS-3 / Major / M | Agent creation uses placeholder-only ID/JSON controls and redisplays generic messages after redirect. IDs are globally unique, not just tenant-local. [agents] [org-views] [org-models] | Add visible labels/help, “Optional advanced metadata” disclosure and explain the identifier requirement without revealing another tenant's IDs. Duplicate-ID and metadata validation/recovery require a separate server-validation change and tests; browser validation is insufficient. |
| OPS-4 / Major / M | Agent table shows active boolean, secret age and last seen. `last_seen_at` updates only after accepted ingestion and at most once per five minutes; no independent heartbeat/version/queue/error telemetry exists in the inspected interface. Server “healthy” means active plus at least one log in 24h. [agents] [ingest-auth] [server-discovery] [servers] | Label “Enabled” separately from “Last accepted ingestion”; use “Never received” for null. Do not equate enabled/recent traffic with healthy service. Heartbeat/SLA/offline thresholds need backend/cadence design, particularly for hourly inventory. |
| OPS-5 / Major / M+B | Organization installation example posts `ServiceSnapshot`, while the visible summary consumes `InventorySnapshot`. Its curl Python reads `BODY`/secret from environment though the snippet does not explicitly export `BODY`. [org-install] [ingest-views] [dashboard-views] | Explain which records each agent produces and which UI can show them. Verify examples with local stubs before publishing; do not run them against a live ingest URL. A service-only explorer is separate backend/UI work. |
| OPS-6 / Minor / M | Installer supports Nginx/Fail2ban/full inventory flags; generic page lists verification commands. HAProxy/CrowdSec have ingest routes but no matching installer choices in this guide. [installer] [install-guide] [ingest-urls] | Show a capability matrix: installer-managed collectors versus API-fed sources, prerequisites, log paths and verification steps. Do not imply turnkey collectors for every supported ingest format. |
| OPS-7 / Major / S+B | Rule form presents spike/pattern/threshold summaries unsupported by scheduled count evaluator; summary/list says “more than”/`>` while evaluator triggers at `>=`. No tenant rule editor exists. [create-rule] [rules] [alert-tasks] [alert-checker] [alerts-urls] | Describe count semantics precisely as “at least N matching events in M minutes.” Label distinct detection modes as planned; do not silently rewrite existing stored rules/evaluator behavior. Review how existing non-count configurations should be displayed before restricting UI choices. |
| OPS-8 / Major / M+B | Generic webhook is offered but not dispatched. Channel radio inputs are `hidden`, removing native keyboard interaction; form sections depend on JavaScript. Test action actually sends an external message. [add-channel] [channels] [notifiers] [alert-views] | Clearly label generic delivery unfinished; preserve data pending review. Use keyboard-operable radios/fieldsets, “Send test notification” wording and distinguish Enabled, Not tested, Test succeeded and failed sends. All audit/future regression tests must mock external delivery. |
| OPS-9 / Major / S | Scheduled checker writes top IPs as `{ip,count}` objects, but history reads `item.0`/`item.1`; notifications display list length as “sent” although entries include `success=False`. [alert-checker] [history] | Render `item.ip`/`item.count` for the active writer and show attempts versus successful/failed outcomes from existing fields. Review legacy data shape before a presentation change; historical data compatibility is **UNVERIFIED**, not permission to migrate records. |
| OPS-10 / Major / M | Rotation/deactivation controls sit next to routine metadata; key/agent tables use booleans and wide unscrollable wrappers, and the agent empty-row colspan is four for five columns. Install/settings pages do not share local tabs. [agents] [keys] [org-install] | Add contextual explanations/confirmation for disruptive actions, readable status labels, responsive table containers and local tabs carrying the selected `org`. Preserve POST/CSRF and existing operation semantics. |
| OPS-11 / Major / M+B | “Org Settings” leads only to keys; tenant settings/member editing are absent. Super tenant detail lists member roles without editing; join review changes status only and omits the submitted message/full name. [base] [org-views] [tenant-detail] [join-review] [core-views] | Group existing key/agent/install tools under Organization. Label platform administration explicitly. Explain that approving a request does not grant access. A richer request-detail view or tenant membership editor is separate authorized backend work. |
| OPS-12 / Major / M | Default Django admin uses staff/model permissions across tenants; base only shows its link to superusers. Server edit/delete modals lack dialog/focus/Escape behavior, and server writes currently require active membership rather than an owner/admin role. [root-urls] [admin-tests] [org-admin] [alert-admin] [base] [servers] [server-views] | Keep platform admin distinct from tenant controls. Retain link visibility and global admin semantics. Improve modal accessibility and preserve the exact server permissions; an audit must not silently “standardize” all write roles. |

### Permission contracts the redesign must preserve

These are **VERIFIED**, operation-specific contracts, not a new role policy. Existing authorization tests and [tenancy-doc] take precedence over generic “admin” UI labels.

| Operation | Current required authority | Source / regression anchor |
| --- | --- | --- |
| Dashboard data | Active membership organization IDs; dashboard explicitly expands global superusers to all organizations. | [dashboard-views] [dashboard-tests] |
| Tenant key/agent/install metadata | Active non-deleted membership, or settings' existing global superuser bypass. Organization resolved from allowed set. | [org-views] [org-tests] |
| Key create/toggle and pending plaintext display | Owner/admin **and** `can_manage_api_keys`, or settings' global superuser bypass. | [org-views] [org-tests] |
| Agent create/toggle/rotate and pending plaintext display | Owner/admin, or settings' global superuser bypass; key flag does not control agents. | [org-views] [org-tests] |
| Rule create/toggle/delete | Active owner/admin/analyst membership **and** `can_create_alerts` for that organization; no automatic global superuser bypass in these views. | [alert-views] [alert-tests] |
| Channel management and acknowledgement | Active owner/admin/analyst membership; **not** controlled by `can_create_alerts`. | [alert-views] [alert-tests] |
| Server mutations | Active organization membership checks as currently implemented; no additional manager-role predicate. | [server-views] |
| Super workflows | Authenticated global superuser. | [core-views] [core-tests] [org-tests] |
| Django admin | Active staff plus Django model permissions, with global scope; application roles are not substitutes. | [admin-tests] [org-admin] [user-admin] |

Preserve CSRF middleware, form tokens, mutation methods, scoped lookups, output escaping, inventory sanitization, secret masking, one-time credential display and existing status/redirect denial behavior. A visually hidden control never replaces a server check. [settings] [base] [alert-views] [org-views] [dashboard-views]

## 5. Proposed navigation and sitemap

Everything in this section is **PROPOSED** organization of existing destinations unless marked planned. Navigation labels do not authorize route renaming or changes to URL behavior. Use Django named URLs where already available.

### A. Public website

```text
/ → /landing/                  Product homepage
  #platform                    Platform overview (new section)
  #features                    Capabilities
  #preview                     Synthetic dashboard preview (new section)
  #how                         How it works
  #architecture                Architecture and access (new section)
/request-join/                 Request access
/login/                        Sign in
  /accounts/password/reset/    Password reset via existing named allauth link
```

Keep the public site one page plus existing authentication/request flows. The reset path above describes the intended allauth destination; use `account_reset_password` and verify the resolved route in future local tests, since allauth internals were not inspected. A public docs/help/security-policy page is **planned only if separately approved content and routing are supplied**. Do not link `/docs/AGENTS.md` as though Markdown were already served by Django. Existing project routes are the authority. [root-urls] [core-urls] [login] [agents-placeholder]

### B. Authenticated SIEM application

| Navigation group | Destination and purpose | Current source mapping |
| --- | --- | --- |
| Overview | Security event overview; visible scope; links to alerts and setup. | `/dashboard/` [dashboard-urls] [overview] |
| Investigate | Logs first; geographic/ISP analysis remains within Overview initially. | `/logs/` [logs-urls] [log-list]. A separate analysis route is **planned**, not required for the first refresh. |
| Alerts | Default to Alert history, with local links to Rules and Notification channels. | `/alerts/history/`, `/alerts/rules/`, `/alerts/integrations/` [alerts-urls]. Default nav destination changes only; existing endpoints remain. |
| Assets | Servers, Inventory, Agents and Install agents as plainly labelled child links. | `/logs/servers/`, `/dashboard/inventory/`, `/org/settings/agents/`, `/dashboard/agents/install/` [logs-urls] [dashboard-urls] [root-urls] |
| Organization | Existing API keys, Agents and tenant install guidance, using the existing allowed-organization selection flow. | `/org/settings/keys/`, `agents/`, `install/` [root-urls] [org-views]. A new organization-settings index is unnecessary initially. |
| Account | Existing email identity and POST Sign out. Password/account-management screens require route/runtime review before adding links. | [base] [settings] |
| Platform administration | Superuser-visible Join requests, Tenants, Django admin. | [base] [core-urls] [root-urls]. Preserve current visibility; no new staff link grant. |

The desktop shell should expose a small persistent navigation list and local subnavigation, replacing crowded hover menus. Use the same links in an accessible mobile disclosure. If a sidebar adds too much width at tablet sizes, use the compact header/menu version there; do not introduce a second navigation model. Existing small-screen navigation is missing (APP-1), not evidence that a full application shell rewrite is needed. [base]

### C. Organization and administration workflows

```text
Organization tools (selected org; existing ?org= semantics)
  API keys                    Metadata; permitted create/toggle
  Agents                      Metadata; permitted register/toggle/rotate
  Install instructions        Tenant context; placeholder credentials
  Members / permissions       PLANNED tenant feature; no new link in phase 1
  General settings            PLANNED tenant feature; no new link in phase 1

Platform administration (current global permissions)
  Join requests               Status review; manual provisioning remains separate
  Tenants                     Tier/active status; tenant detail/member read view
  Django admin                Existing global staff/model-permission console
```

Keys/agents/install tabs should preserve `org` only within these already-scoped workflows and offer Change organization. Do not make this a global tenant context accidentally. Admin pages must explicitly identify their global scope; do not imply organization isolation inside Django admin. [org-views] [org-select] [keys] [agents] [org-install] [admin-tests]

Important journeys:

1. **Prospective user:** homepage → capabilities/illustrative preview → Request access → clear submission/review message → Sign in when separately provisioned. Never imply automatic account creation or that approved request status grants membership. PUB-11 must be resolved separately for duplicate/rate-limit recovery. [core-views] [join-doc]
2. **Analyst:** Sign in → scope-labelled Overview → existing unacknowledged-history filter → read alert evidence → acknowledge if authorized → Logs using supported filters. There is no exact alert-event join/detail endpoint; links must not imply that a copied IP filter reproduces the full alert match. [alert-views] [history] [log-views]
3. **Organization manager:** allowed-organization selection → create API key if permitted → register agent → securely retain one-time secret → install using the matching ID/secret → verify collector locally → inspect last accepted ingestion, Logs and Inventory. Keep placeholders in reusable instructions. [org-views] [agents] [install-guide]
4. **Notification/rule operator:** select an allowed organization → add supported channel → deliberately send test → create count rule → inspect history/outcomes → acknowledge. Channels and rules have different permission requirements; preserve them. [alert-views] [notifiers] [alert-checker]
5. **Platform operator:** explicit Platform administration → review request status or tenant status → use existing Django admin only with its global permissions. Tenant/member provisioning remains manual; no UI shortcut may grant extra authority. [core-views] [admin-tests]

## 6. Public landing page redesign specification

**PROPOSED direction:** Quiet dark slate surfaces, crisp system typography, a single blue action color, a small shield mark and real interface concepts. No particle field, fake terminal, glowing border animation, decorative graph of invented activity or invented trust badges. This develops the existing visual foundation rather than migrating frameworks. [base] [landing] [css-input]

| Section | Concrete structure and example copy | Capability evidence / restriction |
| --- | --- | --- |
| Header/navigation | Shield + **Firewall Report Center**; links **Platform**, **Capabilities**, **How it works**; **Sign in**; primary **Request access**. Compact disclosure on narrow screens with the same destinations. | Retain existing `login`, `request_join`, `landing` named routes and anchors. [base] [core-urls] |
| Hero | Eyebrow: **Security event visibility**. H1: **Bring your security logs into one place.** Copy: “Collect logs from HAProxy, Nginx, CrowdSec and Fail2ban. Explore events, review alert history and inspect host inventory in an organization-based workspace.” | Four dedicated ingest handlers, logs, history and full inventory exist. Do not suggest every source has an installer-managed collector. [ingest-urls] [log-views] [alert-views] [dashboard-views] |
| Hero actions | Primary **Request access** → `request_join`. Secondary **Explore the platform** → `#platform`. Persistent **Sign in** for existing users. Supporting text: “Access requests are reviewed. Submitting a request does not create an account.” | No free-trial, instant signup or booked-demo promise. [core-views] [join-doc] |
| Platform overview | H2: **From incoming events to useful context.** Copy: “Filter received logs by source, server, action, severity, IP address and date. Use event trends and available geographic enrichment to guide investigation.” Three concise panes: collect, investigate, review. | Grounded in [log-views] [dashboard-views]; no general full-text query language or attack attribution claim. |
| Key capabilities | Four cards: **Explore security events**, **Configure count-based alerts**, **Inspect host inventory**, **Manage organization ingestion**. Brief copy: “Review filtered event tables”; “Set event thresholds and cooldowns”; “View reported host summaries and snapshot history”; “Register agents and manage ingestion credentials with existing organization permissions.” | [log-views] [alert-checker] [dashboard-views] [org-views]. Inventory fields depend on supplied payloads; do not promise vulnerability scanning or remote remediation. |
| Dashboard preview | H2: **See the workspace before you sign in.** One static, responsive illustration of existing metrics/timeline/event table with obvious **Illustrative preview — synthetic data** caption and meaningful alternative text. No embedded application, live query or tenant data. | No approved screenshot asset exists under `static/`. Create a small local HTML/CSS depiction or approved synthetic static image during UI-1; do not fetch production screenshots. Layout content maps to [overview] [stats-partial] [recent-partial]. |
| How it works | H2: **Connect a source. Review its events. Configure alerts.** Steps: “1. An authorized manager prepares ingestion credentials”; “2. Configure a supported collector or send logs to the ingest API”; “3. Explore events and configure count rules with supported notification channels.” | [org-views] [installer] [ingest-urls] [alert-checker] [notifiers]. Keep installation commands behind existing authenticated routes. |
| Security/architecture | H2: **Designed around organization access.** Copy: “Application views scope event data through organization access checks. Ingestion uses organization API keys and registered agent signatures. Credential-management actions follow existing role and permission checks.” Secondary copy: “The application uses Django templates, PostgreSQL storage and Celery tasks.” | [dashboard-views] [alert-views] [org-views] [ingest-auth] [settings] [alert-tasks]. Explain controls, not universal guarantees. Do not extend tenant UI claims to global Django admin. |
| Closing action | **Ready to connect your environment?** Copy: “Request access for review, or sign in to your existing workspace.” Repeat the same CTA destinations. | Existing request/login flow only. [core-views] |
| Footer | Product name and short description; Platform / Capabilities / How it works anchors; Sign in / Request access. Add maintained documentation, contact or policy links only after verified destinations and approved copy exist. | Current footer is framework credit; no public documentation/policy route was found. [base] [root-urls] |

Use one H1 and ordered H2 sections, a readable copy width around 60–70 characters, content container near the existing `max-w-7xl`, generous section spacing and a nonsticky or compact header that does not obscure anchors/focus. At narrow widths stack hero/actions/preview; preserve all content without horizontal page scroll. Typography, dimensions and colors are proposed starting values in §7, not measured properties of the existing site.

Do not add a public roadmap merely to advertise unfinished capabilities. If they must be mentioned in approved supporting copy, label them **Planned / unavailable**: distinct spike/pattern detection, generic webhook delivery, incident workflows, tenant member/settings management and service-only snapshot explorer. HMAC v2 remains inactive and outside this UI roadmap. No testimonials, customer logos, certifications, uptime figures, autonomous blocking, 2FA guarantee or replay-protection guarantee are supported by this audit. [alert-checker] [notifiers] [org-views] [dashboard-views] [ingest-auth]

## 7. Dashboard redesign specification

Everything below is **PROPOSED**. Preserve existing query/permission contracts unless the roadmap explicitly identifies an independently approved behavior follow-up.

### Layout, hierarchy and behavior

Use a shared application shell with visible current location, scope text, user identity and POST Sign out. Page header contains title, concise scope/range description and one primary action where appropriate. Local navigation connects related alert and organization tools. Content uses the existing bounded width with consistent 16px mobile / 24–32px desktop gutters. [base]

Recommended Overview order using existing data:

1. Page title, truthful organization scope, selected server and refresh explanation.
2. Four metrics: Total events (24h), High/critical events (24h), Blocked-action events (24h), Unique source IPs (24h). Define blocked actions in help text; never turn them into proof the SIEM prevented an attack. [stats-partial] [dashboard-views]
3. Event timeline with its own selected range, timestamp and accessible summary; adjacent links **View unacknowledged alerts** and **Review agents**. Do not fabricate alert/agent counts absent from context. [overview] [dashboard-views] [alert-views]
4. Recent events and top source IPs, each with its own time-scope description. **View logs** carries only supported, correctly encoded filters. [recent-partial] [log-views]
5. Geographic event activity and country list, followed by ISP/ASN and source/action breakdowns in secondary panels. Keep initial server-rendered distribution data explicitly labelled as page-load/24h data until refreshed behavior is separately approved. [overview] [dashboard-views]

An “attention needed” aggregate combining open alerts and stale agents is **planned backend/data work**. Initial redesign uses destination links, not a made-up risk score. No incidents tab with an empty invented workflow.

### Typography, spacing and color/status system

| Token family | Proposed starting rule | Existing basis / verification needed |
| --- | --- | --- |
| Typeface | System sans stack; monospace only for IPs, hostnames, identifiers and commands. | Reuse [css-input]; avoid a new remote font. Confirm final product name and font rendering locally. |
| Type scale | Body 16px; dense table text 14px; metadata 12–14px; section title 20px; page title 28–32px; public H1 36–48px responsive. Line height around 1.5 for body. | Reconcile repeated utilities in [base] [overview] [log-list]; no shrinking whole screens to fit. |
| Spacing | 4px base unit with 8/12/16/24/32/48/64px steps. Cards 16px narrow / 24px wide padding; 16–24px content gaps. | Reuse Tailwind scale in [tailwind-config], replace inconsistent repetition only where touched. |
| Surfaces | Background `#0f172a`, panel `#1e293b`, borders `#475569`, primary text `#f1f5f9`, secondary text `#cbd5e1`, muted text `#94a3b8`. | Builds on [css-input] / [tailwind-config]. Contrast on final backgrounds, controls and disabled states must be measured; these are not certified combinations for every use. |
| Actions | Blue `#2563eb` primary fill, pale text; secondary neutral outline; clear underline/focus treatment for text links. Critical action controls use an explicit destructive treatment and words. | Replace unrelated purple/orange/neon primary actions across [rules] [channels] [keys] [agents]. Verify button/text/nontext contrast before acceptance. |
| Severity | Critical red `#f87171`; high orange `#fb923c`; medium amber `#fbbf24`; low blue `#60a5fa`, always paired with severity text/icon. | Match existing severity values in [log-models] [alert-models]. Never reuse severity labels for map volume or production environment tags. |
| Operational status | Enabled/disabled, never seen, received at, test status, acknowledgement and request freshness are independent textual states. Green indicates an evidenced successful state, not a blanket “protected” claim. | Current booleans/counters/timestamps in [agents] [keys] [channels] [history] [ingest-auth]. Offline thresholds remain undecided. |
| Shape/motion | One 8px control radius, 12px panel radius; restrained shadows only for overlays. Remove hover lift on static panels; support reduced motion and pause requirements for auto-updating content. | [css-input] [overview]. No animated background required. |

### Reusable components and page-specific contracts

Use small Django includes and existing CSS layers only where a repeated pattern needs consistency. Suggested new files, all **proposed and not created by this audit**: `templates/includes/public_header.html`, `app_navigation.html`, `page_header.html`, `status_badge.html`, `empty_state.html` and `pagination.html`. Add a form-field include only if it fits the project's existing bound/manual form patterns; do not replace forms to achieve reuse. [base] [join-page] [create-rule] [keys]

| Component | Required behavior / states | Existing consumers |
| --- | --- | --- |
| Navigation/disclosure | Current page, labelled toggle, expanded state, Escape, normal Tab order, focus restoration if an overlay is used; all destinations usable on mobile. | [base] |
| Metric card | Name, value, scope/range, last success or stale state; no invented trend arrow/percentage. Label unavailable distinctly from zero. | [stats-partial] [rules] |
| Status/severity badge | Text plus consistent color/icon; render unknown values safely as text instead of disappearing or silently showing Low. | [log-list] [recent-partial] [history] [agents] |
| Filters | Explicit labels, GET parameters, Apply/reset, visible active values, correct URL encoding, page reset on filter changes. Preserve original-hostname values. | [log-list] [history] [inventory] |
| Data table/list | Clear headers, scope/caption or accessible name, stable row reading order, readable dates/timezone, text fallbacks, safe expansion of truncated already-visible content. Scroll wide tables inside their region. | [log-list] [keys] [agents] [tenants] |
| Pagination | Replace existing page parameter; preserve supported filters once; current page and count; meaningful navigation label. | [history] [log-list] [inventory] |
| Async panel | Initial loading, populated, valid empty, permission/session failure, network/server error, stale-last-success and retry. Avoid racing old responses overwriting a newer selected range. | [overview] [base] |
| Feedback/form errors | Preserve submitted nonsensitive values, linked field errors, one clear success/failure message; do not dump secrets or raw server exceptions. Do not make every flash message blue regardless of type. | [base] [join-page] [alert-views] [org-views] |
| Destructive action/dialog | Name affected object/organization and actual consequence; cancel, safe focus handling, POST/CSRF; no destructive GETs. Key/secret copy confirmation is local and never persists a new credential copy. | [servers] [keys] [agents] [rules] [channels] |

**Alert prioritization:** Keep the existing newest-first history and the existing severity/acknowledgement filters. Provide an obvious “Unacknowledged” shortcut and textual status; group actions away from destructive operations. Explain the current generated history severity as threshold-multiple classification, distinct from a rule's log-severity filter. Do not add ownership, resolution, SLA timers or a new severity sorting query without backend approval. [alert-views] [alert-checker] [history]

**Charts/metrics:** Keep Chart.js; give each chart a concise description, units, range and text/table alternative using authorized data. Use low/medium/high/critical series consistently, avoid smoothing that suggests greater time precision than returned buckets, and keep accessible legends. Separate page-load datasets from refreshed ones. Any counts, API range changes or query optimizations beyond the current response contracts need tests and their own review. [overview] [dashboard-views]

**Map:** Keep Leaflet and attribution. Make the country count/list the primary accessible equivalent, with approximate position, relative-volume legend, missing-enrichment explanation and graceful missing-tile behavior. Reduce visual priority and height on narrow screens. Map size/color must not encode alert severity. Review external tile/flag hosting/privacy policy before changing resource delivery; this audit makes no infrastructure changes. [overview] [dashboard-views] [flags]

### Responsive and accessibility acceptance targets

These are future verification requirements, **not VERIFIED observations or a conformance assessment**:

- Check public/auth/application/management screens at 320, 375, 768, 1024 and 1440px, plus 200% zoom and 400% reflow. No page-wide horizontal scroll; tables/code/maps may use explicitly labelled contained regions. Long email, hostname, organization name, IP and translation-length labels must fit.
- Keep mobile navigation, filter actions, logout and row actions reachable. Stack form actions and dense card rows rather than compress text; target 44×44px touch areas where practical. Test short landscape viewports and on-screen keyboard access on login/forms.
- Target WCAG 2.2 AA: measured 4.5:1 normal text / 3:1 large text contrast, 3:1 essential control/focus graphics, visible unobscured focus, keyboard operation and semantic structure. Minimum target-size evaluation must consider the standard's exceptions; 44px is the design target, not a claim about its AA minimum.
- Supply one H1, logical headings, skip navigation, labelled landmarks and controls, `for`/`id`, help/error associations, appropriate autocomplete and fieldsets. Preserve Django escaping and sanitize any values entering JavaScript/HTML contexts.
- Use text alongside color for severity, health/activity, enablement and delivery status. Provide chart/map alternatives with equivalent available information; flags/icons must not carry sole meaning.
- Honour reduced motion; no decorative movement or flashing. Provide a reviewed way to pause auto-updating information where required while keeping explicit manual refresh. Do not announce every polling update or move focus when HTMX swaps content.
- Exercise keyboard-only and screen-reader journeys, error recovery, blocked JS/CDNs, slow/offline/API failures and expired sessions with synthetic fixtures. No live notification tests, production map requests or customer data are required.

The relevant source surfaces are [base], [css-input], [login], [join-page], [overview], [log-list], [history], [add-channel], [servers], [agents], [keys] and [inventory]. Accessibility findings in §§2–4 identify source gaps; only later rendered testing can establish their full impact.

## 8. Prioritized improvements

All entries are **PROPOSED** priorities. Finding IDs carry their source references and verified basis in §§2–4. Priorities do not authorize fixes during this audit.

| Priority | Improvement / findings | Work class | Review point |
| --- | --- | --- | --- |
| P1: trust and core access | Remove unsupported public metrics/assurances; unify identity and CTAs (PUB-1–5). Make mobile navigation/forms reachable (APP-1, PUB-7–8). | Presentation; backend query removal kept separate. | UI-1, UI-2 |
| P1: misleading workflow/data | Match agent ID/secret (OPS-2), dashboard fragment filter (APP-3), log server option value (APP-10), history notification outcomes/IP details (OPS-9), pagination (APP-12). | Small presentation/request-construction fixes with focused regression tests; preserve authorization. | UI-3–5, each fix reviewed independently |
| P1: unsupported capabilities | Label unfinished rule modes/webhook delivery; truthful event/map/metric labels (APP-5–6, APP-13, OPS-7–8). | Copy/UI; detection/delivery implementation excluded. | UI-1 copy gate, UI-4 workflow gate |
| P1: safe recovery | Request-join namespace defect (PUB-11), server input validation and onboarding duplicate recovery (OPS-3), hostname identity ambiguity (APP-15). | Separate backend validation/data-contract work. | Separate approval before promising behavior |
| P2: operational clarity | Scope banners and authorized control visibility (APP-2, APP-14); permission-preserving onboarding/local tabs (OPS-1, OPS-4–6, OPS-10–12). | Presentation plus minimal reviewed context; no role-policy redesign. | UI-2, UI-5 |
| P2: resilient analysis | Async freshness/failure/retry, chart/map alternatives, accurate empty states (APP-4, APP-8–9, APP-16). | Frontend behavior within reviewed contracts. Global time/pause semantics require explicit decisions. | UI-3, UI-4, UI-6 |
| P3: maintainability/polish | Shared tokens/components, typography/rhythm, restrained motion, resource loading review (PUB-6, PUB-9–10, APP-17). | Presentation; resource policy reviewed separately. | UI-1–2, UI-6 |
| Deferred product scope | Incident management, full-text/raw-log investigation, export/saved searches, true agent health telemetry, tenant member/general settings UI, service-only explorer and distinct detection modes. | New backend/features; not prerequisites for a visual refresh. | Separate specifications/authorization |

Five small early wins after approval: remove the public performance cards; standardize Sign in / Request access; rename count-based “attack” metrics; expose current page/scope; correct the existing log option and agent snippet values with fixture-based checks. These are not permission to bundle unrelated backend work.

## 9. Phased implementation roadmap

**PROPOSED only.** No phase is authorized by this document. Each phase produces a small reviewable diff and stops at its independent review checkpoint. UI-1 may proceed without a global application redesign once approved. UI-3, UI-4 and UI-5 can be reviewed independently after the shared foundation; they do not require unfinished product features to be built first. UI-6 verifies the integrated result but does not defer baseline accessibility until the end.

Global constraints for every future phase:

- No model/schema/migration changes, endpoint renaming, auth/crypto changes, HMAC v2 activation, infrastructure changes or new framework/dependency unless separately requested and approved.
- Preserve the operation-specific permission matrix in §4, CSRF, POST mutation methods, denial/redirect behavior, organization filters, secret handling and inventory sanitization. Do not route around a denied operation from a new UI.
- Keep presentation fixes distinct from endpoint/data behavior changes. If a proposed page needs data absent from current context, use a truthful link/label or defer the widget; do not invent a backend contract inside a visual change.
- New includes live under `templates/includes/`; authored styling stays in `static/css/input.css`, with generated `output.css` produced by the existing build. Any new page JavaScript stays narrowly scoped under `static/js/`, using current libraries.
- Use synthetic fixtures and mocked external services. A browser verification environment must block external network requests or supply local stubs, including libraries, tiles, flags and ipify; do not open live pages for convenience.

### UI-1: Public landing page implementation

**Target files/components:** [landing]; only public `nav`/footer extension points in [base]; [css-input] and generated [css-output]; [login] and [join-page] for consistent entry-point labels, accessible form presentation and related trust copy. Tests in [core-tests]. Proposed `templates/includes/public_header.html` if it reduces duplication; proposed local synthetic preview under `static/` only if HTML/CSS is insufficient.

**Dependencies:** Independent review of §6, product name, final CTA wording, preview approach and factual claims. UI-2 is not a prerequisite: keep public styling scoped so global inputs/navigation are not inadvertently changed.

**Expected changes:** Implement the concrete section order/copy in §6; remove unsupported metric cards and decorative login claims/effects; improve narrow-layout/scroll behavior and labels. Keep `/` redirect and request/login destinations. Treat removal of ipify and decorative scripts as explicit frontend behavior changes with review. Do not remove public-stat queries in `LandingPageView` as an incidental cleanup.

**Risks:** Global CSS bleed; accidentally changing login POST names/session/redirect behavior; allauth pages retaining a different appearance; synthetic preview mistaken for a real tenant; public stats queries continuing after cards are hidden. Request-join duplicate/rate-limit defect remains separate.

**Tests required:** Add anonymous landing render assertions for primary/secondary CTAs, heading hierarchy and absence of hardcoded uptime/latency/security-guarantee copy. Reuse root redirect tests. Add presentation/CSRF assertions for login/request form without altering authentication semantics; mock optional Discord notifications. Offline manual browser checks for public/login/request pages, failed form presentation, 320px and zoom/keyboard use. No screenshot from production.

**Acceptance criteria:** All §6 sections exist with supported copy; CTAs resolve to current named routes; preview says synthetic and contains no real data; no invented performance/security/social-proof claims; public/auth forms remain navigable and scrollable; no application route or authorization diff. Record unresolved request recovery separately.

**Independent checkpoint:** Review copy/evidence, public/auth screenshots with synthetic data and exact diff. Stop before UI-2. Optional removal of anonymous statistics queries is a separate backend change with its own HTTP/context test and explicit behavior approval.

### UI-2: Shared design system/navigation

**Target files/components:** [base], [css-input], [css-output], scoped adoption in already touched pages; proposed `templates/includes/app_navigation.html`, `page_header.html`, `status_badge.html`, `empty_state.html`. Existing [core-tests] and appropriate template tests in [dashboard-tests], [alert-tests], [org-tests]. [tailwind-config] only if required for an approved token missing from the current scale.

**Dependencies:** Review §5 hierarchy and §7 foundations. Reconcile any public-shell work from UI-1; UI-1 can otherwise be reviewed/released independently. Resolve whether desktop uses a compact header or bounded sidebar before implementation; recommendation is one navigation include with responsive presentation.

**Expected changes:** Active page markers, accessible mobile navigation, consistent local links, spacing/status/action hierarchy and semantic message variants. Page-specific library loading through existing template blocks; no npm/runtime-library migration or version update bundled with design. Retain current Super/admin link visibility. Scope banners describe the existing per-page behavior; no global selector.

**Risks:** Hiding a destination from a permitted user; exposing a misleading management control; menu focus loss; HTMX icon initialization regressions; removing a library still used by an inline script; visual input cascade affecting every form. Operation permission flags may need small presentation-context additions, reviewed separately from query behavior.

**Tests required:** Retain superuser nav assertions; add named-destination/active-location tests for representative pages. Check anonymous/member/no-membership/superuser menus; operation-specific control visibility tests must agree with §4. Offline keyboard Tab/Escape/disclosure testing, mobile navigation and non-JS fallback. Build existing Tailwind assets only in the future implementation environment with already available dependencies; inspect output for needed classes.

**Acceptance criteria:** All current destinations reachable on supported widths; active location and scope clear; ordinary members never see platform controls; permitted content stays reachable; menus expose expanded state and return focus correctly; no permission/query semantics change or dependency addition; no broken icon initialization after fragment swaps.

**Independent checkpoint:** Review shell/tokens once with representative public, dashboard, alert and organization pages. Record library-load changes and network-blocked behavior before adopting components broadly.

### UI-3: Authenticated dashboard

**Target files/components:** [overview], [stats-partial], [recent-partial], [dashboard-tests], shared includes from UI-2 and [css-input]/[css-output]. Optional new `static/js/dashboard.js` to move only the touched inline behavior if it simplifies the diff; no general frontend abstraction. [dashboard-views] is a contract reference, not permission to revise aggregation.

**Dependencies:** UI-2 foundation; approval of existing-range labels, refresh/retry behavior and server-filter request construction. A global time selector or new alert/agent summary must be deferred unless separately specified.

**Expected changes:** Reorder panels as §7; accurate event/count labels; pass the existing selected server to HTMX fragments; retain initial authorized content while enhancing; visible updated/stale/retry/session states and no-data text. Preserve separate panel ranges with explicit labels. Provide existing destination links for alerts/agents.

**Risks:** Filter mismatch, stale request race, unauthorized scope expansion, unintentional count redefinition, excessive polling, lost focus during swaps and chart recreation overhead. Source/action datasets remain page-load values unless refresh behavior is explicitly implemented and tested.

**Tests required:** Extend [dashboard-tests] with two organizations/two servers, checking unauthorized records absent from overview/fragments/APIs and selected server present in generated fragment requests. Include a hostname containing query-sensitive characters to verify encoded map/ISP/timeline requests. Test zero data versus failed fetch, 401/403/500/non-JSON response and missing libraries using local stubs. Verify range labels and formula-preserving metric labels. Keep inventory sanitizer tests. Browser checks include update without focus movement and retry without clearing last successful data.

**Acceptance criteria:** Selected-server panels agree; each panel communicates its actual range/refresh state; no false “Live” success after failures; no invented attack/risk score; existing organization filters and superuser behavior unchanged; initial useful content survives blocked enhancement. No new aggregate backend contract is required.

**Independent checkpoint:** Review source contracts and synthetic screenshots for populated, empty, loading, stale and session-expired states. Separately reject/approve any requested global time/scope change before UI-4.

### UI-4: Alerts, logs and visualization

**Target files/components:** [rules], [create-rule], [history], [channels], [add-channel], active [log-list], [overview] visualization sections and shared pagination/status components. Tests in [alert-tests], [dashboard-tests] and [log-tests]. [alert-views], [log-views], [alert-checker], [notifiers] are behavior references; any new presentation permission context must preserve their decisions. Leave alternate unrouted log templates dormant unless cleanup is independently approved.

**Dependencies:** UI-2; UI-3 if modifying the same dashboard visualization file. Review unsupported rule/channel modes, existing-data compatibility and outcome terminology. Acknowledgement filter-preserving redirects, arbitrary range validation, full-text/detail/export APIs and new alert ordering require separate behavior approval.

**Expected changes:** Fix server option value/selection, pagination encoding/replacement, text fallbacks, filter labels, operation-aware controls, count semantics and honest rule/channel metrics. Show history IPs/outcomes from the active writer's shape, with an approved legacy-shape strategy. Add accessible chart/country summaries, volume-based map legend and precise enrichment/range labels. Mark generic delivery and distinct detection modes unfinished; never mutate stored rules to fit the new form.

**Risks:** Appearing to fix alert evaluation by changing only labels; breaking historic detail shapes; deleting a rule also affects history through existing model relationships; leaking raw webhook/record values via new displays; lost filters; treating attempts as delivered. Preserve masked webhook display, existing confirmations and server authorization.

**Tests required:** Keep both authorization suites in [alert-tests], with role/flag/inactive/deleted/foreign-tenant matrices and no external delivery. Add focused template tests for original-hostname values, pagination without duplicate page and encoded filters, unfamiliar source/action text, denied controls, IP object details and success/failure attempts. Test count boundary labels against `>=` contract without changing evaluator. Verify chart/map alternatives and failures with local fixture JSON, missing enrichment and blocked tiles/flags. Server validation changes need their own tests before implementation, outside a visual-only diff.

**Acceptance criteria:** Filters/pagination preserve current parameter meaning; viewers cannot be invited into denied mutations; outcome and condition labels match source behavior; no unsupported delivery/detection/export claim; map indicates volume/approximation and has an equivalent list; data is escaped in every newly touched text/JS context.

**Independent checkpoint:** Review alert creation → mocked test delivery → history → acknowledgement and Logs filtering end to end with permitted/denied users. Review visualization semantics independently of color preference. Unsupported features remain deferred.

### UI-5: Agents and administration

**Target files/components:** [agents], [keys], [org-select], [org-install], [install-guide], [servers], [tenants], [tenant-detail], [join-review], [agents-placeholder]; presentation alignment in [agents-doc] / [agent-install-doc] only in a separately approved future diff. Tests in [org-tests], [dashboard-tests], [core-tests], [admin-tests] and [log-tests]. [org-views], [core-views] and [server-views] remain permission/behavior references. No admin model registration or permissions change is needed for visual work.

**Dependencies:** UI-2; review onboarding terminology, canonical guide choice, full versus service-only visibility, globally unique agent identifiers and the exact manager/one-time-secret matrix. No dependency on heartbeat, member management or service explorer implementation.

**Expected changes:** Matching ID/secret snippet, clear onboarding steps/local tabs/organization context, visible form labels, optional metadata disclosure, truthful enabled/last-ingestion status, long-table responsiveness and accessible edit/delete dialogs. Explain rotation/deactivation consequences and approval-versus-provisioning. Preserve selected organization in links among current tools; keep globally scoped operator pages distinct.

**Risks:** Redisplaying credentials after permission loss, pairing wrong credentials, accidental copy/telemetry storage, wrong organization in snippets, confusing no ingestion with outage, changed server-write role semantics or unintentional staff access changes. Do not issue real credentials or execute installer snippets during browser checks.

**Tests required:** Reuse key/agent one-time display and authorization tests in [org-tests], installation access tests in [dashboard-tests], global-admin tests in [admin-tests]. Add multiple-agent create/rotate snippet assertions, revoked/demoted pending-secret checks, selected-org local-link checks, null/old last-seen states and readable boolean labels. Verify examples only with stubbed commands/network in an approved later test; never run the installer on this host to verify copy. Add server read/write scoping tests if touching its forms, preserving today's permissions. Test modal keyboard focus/escape/return and narrow tables.

**Acceptance criteria:** One understandable setup journey reaches existing instructions; every displayed one-time credential pairs with its actual ID and obeys current rights; no stored secret is newly disclosed; enabled and activity are separate; server actions retain semantics; tenant UI never becomes a global admin shortcut; no tenant membership editor or telemetry claim appears as available.

**Independent checkpoint:** Review manager, analyst, read-only, no-membership and superuser paths, including after key permission revocation and role demotion. Separately review any documentation/example correction that changes command behavior. Agent telemetry/member/settings/service-explorer work remains a new specification.

### UI-6: Accessibility, responsive polish and regression verification

**Target files/components:** Previously approved/touched templates and authored static files only, [core-tests], [dashboard-tests], [alert-tests], [org-tests], [log-tests], [admin-tests]. Record later review evidence in the implementation review; this audit creates no extra file or dependency. [local-dev] describes existing development/test setup, not authorization to start it now.

**Dependencies:** Each implemented phase has passed its own checkpoint. A new isolated verification environment with synthetic data and external network blocked/stubbed must be approved/prepared before browser observation. Use existing tools first; a new browser-test dependency needs separate justification.

**Expected changes:** Resolve observed reflow/contrast/focus/semantics gaps; verify chart/map alternatives, reduced motion and reviewed update controls; finalize consistent errors/empty states. Correct small integration regressions without introducing deferred features.

**Risks:** Mistaking synthetic screenshots for production verification, overstating accessibility conformance, unintentional API changes while polishing, running tests against the normal development/customer database, external calls from test-channel buttons/CDNs/maps, or regenerating unrelated CSS churn.

**Tests required:** Apply §7 viewport/zoom/keyboard/screen-reader/state matrix to public/auth, Overview, Logs, Alerts/Rules/Channels, Inventory, Agents/Keys/Install and Super pages. Add long strings and empty/large synthetic datasets. In the later isolated local environment, rebuild through the existing asset path and run focused suites, then the full Django suite once after integration. Reuse [local-dev] setup guidance, with no production credentials or workers delivering notifications. Inspect manifest/static output and exact source/generated diff; no automatic startup migrations or infrastructure activity.

Suggested commands for that **future prepared isolated environment only**, not executed in this audit:

```bash
rtk npm run build
rtk python manage.py test apps.core apps.dashboard apps.alerts apps.organizations apps.logs --noinput
rtk python manage.py test --noinput
rtk git diff --check
```

The Python commands require that `DATABASE_URL`, secrets and external-service mocks point to disposable test infrastructure; do not run them against the shared checkout's unknown runtime environment. Follow the repository's container/image-copy constraints when choosing the actual invocation. [dockerfile] [local-dev]

**Acceptance criteria:** Every §7 requirement has measured/reproducible evidence or an explicitly reviewed exception; all relevant permission/isolation/CSRF/secret-handling regression checks pass with no external sends; required functions remain usable at narrow widths and by keyboard; no new framework, endpoint behavior, schema, authentication or HMAC change is hidden in the visual diff. Report residual limitations rather than asserting universal conformance.

**Independent checkpoint:** Review final screenshots/accessibility evidence, focused/full-suite outputs and exact diff. Stop for independent integration approval; no commit/push/merge/deploy is part of this audit or implicitly authorized by this roadmap.

## 10. Missing evidence and decisions requiring review

### 10.1 Evidence deliberately not collected

| UNVERIFIED area | What is missing / why | Later review evidence needed |
| --- | --- | --- |
| Actual appearance | No live or local browser rendering/screenshot observation. Source-class layouts are not measured outcomes. | Authorized isolated render with synthetic fixtures at §7 viewports; contrast, computed font/spacing, scroll and focus evidence. [base] [css-input] |
| Runtime correctness/performance | No Django/JS execution, CDN checks, load test or notification delivery. Source mismatches above are not reproduced runtime incidents. | Controlled HTTP/browser tests and stubbed service responses; measure request count/refresh cost before performance claims. [overview] [alert-views] [notifiers] |
| Deployed resources/policy | No deployed CSS/manifest, CSP, font/icon/CDN availability or external-provider policy inspection. | Review approved deployment/resource policy separately; local blocked-resource checks. [settings] [base] [flags] |
| Authentication auxiliary flows | allauth templates/URLs, signup provisioning, password-reset delivery and OTP/2FA enforcement were not executed; project configuration/packages do not establish complete user flows. | Review actual installed allauth routes/templates and synthetic reset/signup policy tests before linking/marketing them. [root-urls] [settings] [requirements] |
| Existing records/shapes | No customer snapshots, historic alert details, membership configuration or tenant identifiers accessed. | Synthetic compatibility fixtures for both relevant history shapes and duplicate-hostname organizations; migration is not assumed. [alert-checker] [history] [dashboard-views] |
| Operator expectations | No interviews, analytics, mobile usage data or tested task completion. | Independent operator review of §5 journeys and priority order; distinguish proposed personas from research. [log-list] [agents] [tenants] |
| Passing regression evidence | Existing tests read, not run. No baseline suite result is asserted. | Fresh results in an approved isolated environment before any implementation completion claim. [core-tests] [dashboard-tests] [alert-tests] [org-tests] [admin-tests] |

### 10.2 Decisions for independent review

| Decision | Proposed default | Scope boundary / source |
| --- | --- | --- |
| Product identity and public access model | Firewall Report Center (FRC); Request access + Sign in; manually reviewed access. | Confirm owner preference; no signup/provisioning change. [landing] [login] [join-doc] |
| Public statistics/trust claims | Omit operational counts, hardcoded SLA/latency and blanket encryption language. | Decide separately whether anonymous global queries should be removed. [core-views] [landing] |
| Preview content | Small synthetic depiction, clearly labelled, no customer screenshot/live embed. | No existing preview asset. [overview] [css-input] |
| Navigation shape | One reusable responsive navigation; small desktop list/sidebar if it fits; existing route names. | No global tenant selector; no route migration. [base] [root-urls] |
| Organization scope | Label each existing scope honestly; carry `org` only among settings tools. | A common organization selector requires explicit backend policy and identity design; review same-hostname behavior separately. [org-views] [dashboard-views] [log-views] |
| Range/refresh policy | Keep current per-panel ranges with truthful labels initially. | Global range, pause/resume behavior and bounded API range validation need explicit behavior decisions. [overview] [dashboard-views] |
| Unfinished rule/channel choices | Label distinct detection modes and generic webhook delivery unavailable/planned, with existing stored configurations visible honestly. | Decide how to present existing non-count/generic configurations before disabling creation; do not modify stored data/evaluator. [create-rule] [alert-checker] [notifiers] |
| Agent setup and health wording | One clear full-inventory journey; label alternate service-only path and last accepted ingestion. | Heartbeat cadence/offline thresholds and service-only explorer are separate work; no HMAC v2 activation. [installer] [org-install] [ingest-auth] |
| Backend defects found during UI audit | Small separately reviewed fixes with failing regression tests first. | PUB-11, APP-15 and OPS-3/5 are not authorized implementation here. Rule validation and redirect/filter retention also need explicit scope. [core-views] [dashboard-views] [org-views] [alert-views] |
| Administration boundaries | Preserve current global staff/model permissions and superuser navigation visibility. | No “tenant admin” wrapper around Django admin, role remapping or new member editor. [admin-tests] [base] [org-admin] |
| External assets/data calls | Remove decorative IP lookup when authorized; scope application libraries to consumers. | Pinning/vendor hosting/CSP/provider changes require separate resource/security review and are not infrastructure tasks in this roadmap. [login] [base] [overview] [flags] |
| Supported browser/a11y review | §7 synthetic browser matrix and WCAG 2.2 AA target. | Confirm browser/screen-reader support and provide runtime evidence; no conformance or certification claim from this document. [package] [css-input] |

### 10.3 Documentation-only verification and handoff

**What changed:** One new Markdown audit containing source inventory, findings, proposed sitemaps/copy/design specifications, priorities and independent UI-1–UI-6 checkpoints. No application artifact is part of this deliverable.

**How to verify:** Inspect `git status --short --untracked-files=all`, tracked/staged diffs and the new file's full addition diff against `/dev/null`. Confirm the only changed path is this document; validate every reference-style link resolves to an existing repository file; check UTF-8, a final newline, no trailing whitespace and no conflict markers. Run `rtk git diff --check` and an untracked-file-aware whitespace check. Documentation validation does not establish rendered or application correctness.

**Verification performed for this deliverable:** The checkout matches the requested branch/baseline. The entire new-file addition diff was checked against the document contents; no tracked/staged changes or other untracked files were present. All 85 source-link targets resolve, all 40 finding rows include source references, all ten sections and six phase checklists are present, and UTF-8/newline/whitespace/conflict-marker checks pass. The no-index diff reports one added Markdown file; its exit status of 1 denotes the addition, with no whitespace diagnostics. No application or visual verification is claimed.

**Handoff:** Stop for independent review of this audit and its scope/claims before implementing any phase. Reviewers should first assess the source-backed trust issues, organization-scope distinctions, credential pairing, unsupported alert/channel modes and the separation of presentation from backend work. No commit, push, merge or deployment is authorized.

<!-- Existing-source references; all paths are relative to this document. -->
[settings]: ../../../config/settings.py
[root-urls]: ../../../config/urls.py
[core-urls]: ../../../apps/core/urls.py
[core-views]: ../../../apps/core/views.py
[core-tests]: ../../../apps/core/tests.py
[admin-tests]: ../../../apps/core/test_admin.py
[base]: ../../../templates/base.html
[landing]: ../../../templates/core/landing.html
[login]: ../../../templates/registration/login.html
[join-page]: ../../../templates/core/request_join.html
[join-form]: ../../../apps/core/forms.py
[join-review]: ../../../templates/core/super_join_requests.html
[tenants]: ../../../templates/core/super_tenants.html
[tenant-detail]: ../../../templates/core/super_tenant_detail.html
[agents-placeholder]: ../../../templates/core/agents_placeholder.html
[core-admin]: ../../../apps/core/admin.py
[package]: ../../../package.json
[package-lock]: ../../../package-lock.json
[tailwind-config]: ../../../tailwind.config.js
[css-input]: ../../../static/css/input.css
[css-output]: ../../../static/css/output.css
[flags]: ../../../static/js/flags.js
[dockerfile]: ../../../Dockerfile
[requirements]: ../../../requirements.txt
[dashboard-urls]: ../../../apps/dashboard/urls.py
[dashboard-views]: ../../../apps/dashboard/views.py
[dashboard-tests]: ../../../apps/dashboard/tests.py
[overview]: ../../../templates/dashboard/overview.html
[stats-partial]: ../../../templates/dashboard/partials/stats.html
[recent-partial]: ../../../templates/dashboard/partials/recent_logs.html
[inventory]: ../../../templates/dashboard/inventory.html
[install-guide]: ../../../templates/dashboard/agents_install.html
[logs-urls]: ../../../apps/logs/urls.py
[log-views]: ../../../apps/logs/views.py
[server-views]: ../../../apps/logs/views_servers.py
[log-models]: ../../../apps/logs/models.py
[server-model]: ../../../apps/logs/models_server_alias.py
[server-discovery]: ../../../apps/logs/services/server_discovery.py
[log-tests]: ../../../apps/logs/tests.py
[log-admin]: ../../../apps/logs/admin.py
[log-list]: ../../../templates/logs/log_list.html
[servers]: ../../../templates/logs/servers_list.html
[alternate-logs]: ../../../templates/logs/logs_list.html
[app-alternate-logs]: ../../../apps/logs/templates/logs/logs_list.html
[alternate-table]: ../../../templates/logs/partials/logs_table.html
[detail-modal]: ../../../apps/logs/templates/logs/partials/log_detail_modal.html
[alerts-urls]: ../../../apps/alerts/urls.py
[alert-views]: ../../../apps/alerts/views.py
[alert-models]: ../../../apps/alerts/models.py
[alert-tests]: ../../../apps/alerts/tests.py
[alert-admin]: ../../../apps/alerts/admin.py
[alert-tasks]: ../../../apps/alerts/tasks.py
[alert-checker]: ../../../apps/alerts/services/alert_checker.py
[notifiers]: ../../../apps/alerts/services/notifiers.py
[rules]: ../../../templates/alerts/alert_rules_list.html
[create-rule]: ../../../templates/alerts/create_alert_rule.html
[history]: ../../../templates/alerts/alert_history.html
[channels]: ../../../templates/alerts/integrations_list.html
[add-channel]: ../../../templates/alerts/add_channel.html
[org-urls]: ../../../apps/organizations/urls.py
[org-views]: ../../../apps/organizations/views.py
[org-models]: ../../../apps/organizations/models.py
[org-tests]: ../../../apps/organizations/tests.py
[org-admin]: ../../../apps/organizations/admin.py
[user-admin]: ../../../apps/users/admin.py
[org-select]: ../../../templates/organizations/org_select.html
[keys]: ../../../templates/organizations/org_keys.html
[agents]: ../../../templates/organizations/org_agents.html
[org-install]: ../../../templates/organizations/org_install.html
[org-placeholder]: ../../../templates/organizations/placeholder.html
[ingest-urls]: ../../../apps/ingest/urls.py
[ingest-views]: ../../../apps/ingest/views.py
[ingest-auth]: ../../../apps/ingest/authentication.py
[ingest-tests]: ../../../apps/ingest/tests.py
[hmac-v2]: ../../../apps/ingest/hmac_v2.py
[installer]: ../../../scripts/install_agent.sh
[services-script]: ../../../scripts/agent/frc-agent-services
[inventory-script]: ../../../scripts/agent/frc-agent-inventory
[tenancy-doc]: ../../TENANCY.md
[join-doc]: ../../JOIN_REQUESTS.md
[agents-doc]: ../../AGENTS.md
[agent-install-doc]: ../../AGENT_INSTALL.md
[local-dev]: ../../LOCAL_DEVELOPMENT.md
[readme]: ../../../readme.md
[backlog]: ../../../BACKLOG.md
