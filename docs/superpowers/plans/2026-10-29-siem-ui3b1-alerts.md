# UI-3B.1 implementation scope

Preserve the dirty, approved UI-3A/Backend-3A baseline and all sealed previews.
Use the existing offline Python runtime, assets, membership scope and role policy.

1. Inventory local rules, histories, acknowledgment and delivery producers.
2. Reproduce organization-context bypasses with a two-organization mutation matrix.
3. Apply the existing security_org_ids helper to Alerts reads and writes; capture a
   separate authorization patch before presentation work.
4. Add Alert Center filters, UTC windows, full-result KPIs and stable pagination.
5. Present only typed, allowlisted snapshot fields and delivery outcomes. Preserve
   raw JSON; do not expose configuration, URLs, arbitrary errors or credentials.
6. Make acknowledgment idempotent; preserve the first actor/time. Use native
   confirmation disclosures and POST/CSRF forms with progressive double-submit protection.
7. Modernize Rules with accurate enabled counts and capability-aware actions.
   Keep evaluator semantics, schedules and schema unchanged.
8. Verify focused frontend and Django tests, existing authorization regressions
   and the compatible suite. Record PostgreSQL-only skips separately.
9. Capture complete incremental patches, source hashes, test evidence, inventory,
   limitations and responsive browser checklist in a private review archive.

No incident lifecycle, new API, dependency, migration, preview or server is in scope.
The UI uses scoped FRC primitives; it must not change the shared navigation/design.
