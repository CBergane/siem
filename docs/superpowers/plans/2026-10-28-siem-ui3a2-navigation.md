# UI-3A.2 mobile navigation

The user supplied the complete drawer requirements and authorized implementation inline. Use the current FRC dark theme and local code, preserve desktop navigation at 1440/1920px, and stop for independent review without starting a preview.

Root cause: `.hidden.md:flex` hides the existing links below 768px without an alternative, while the full desktop menu also exceeds tablet width. Show a compact menu button and native left modal dialog below 1280px; retain existing desktop markup/destinations above that breakpoint. Native modality provides background inertness; local CSP-compatible JavaScript handles open/close, focus, Escape, backdrop/link/logout selection, resize and scroll restoration. No Alpine expression evaluation or dependency is needed.

Use a presentation-only template tag to match a single requested org UUID/slug against active, non-deleted memberships, with UUID precedence; never select an organization implicitly or trust an unvalidated query value. Security/context links use the matched UUID and Organization Settings/Agents use its slug. Passing context to existing servers/alerts pages carries navigation state and does not add queryset filtering or change their authorization policies.

Runtime files: `templates/base.html`, `templates/partials/mobile_navigation.html`, `static/css/mobile-navigation.css`, `static/js/mobile-navigation.js`, `apps/core/templatetags/mobile_navigation.py` and its package initializer. No models, views, endpoints, CSP, logout/authentication, GeoIP, Celery, heatmap or classification changes. All current desktop destinations and superuser visibility rules are retained; logout remains POST with CSRF.

- [x] Add frontend and Django tests for actual menu behavior, focus/scroll, all routes, roles, org UUID/slug handling and native logout; observe failures before runtime edits.
- [x] Implement scoped mobile CSS, local dialog behavior and server-rendered navigation partial; preserve the desktop menu.
- [x] Run authored frontend/UI-3A.1 regressions, focused authorization/Django and the compatible full Django suite in the existing offline runtime. Report PostgreSQL-only skips separately; no dependencies or previews.
- [x] Obtain a focused read-only review, check protected source/preview seals, export exact incremental diff/file/hash manifests and a private review archive. Document browser checks at 390/768/1440/1920px without claiming rendered verification.

Native dialog was selected over a custom overlay to reuse browser modality and accessibility; a custom Alpine modal would duplicate focus/inert handling. Existing desktop dropdowns continue to use Alpine unchanged. Browser dialog focus containment, platform scrolling and visual rendering remain explicit browser checks after review.
