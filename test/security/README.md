# Gateway security regression tests

Run all seven suites from the repository root:

```sh
node test/security/run.mjs
```

The runner starts a separate Node process for each suite, runs them serially, and returns a nonzero status if any suite fails. The suites read `src/worker.js` directly; there is no pinned vulnerable Worker copy or duplicate production Worker in this directory.

The suites cover:

- Non-navigation challenge enforcement, signed clearance, crawler/operator policy, and asset requests, including active automatic blocks. Identified automation is denied before clearance endpoints and detector pauses; exact ACME validation routes and explicit operator allowances remain supported.
- Runtime client identity validation, canonical IP identities, spoofed headers, early verification routes, and dashboard identity inputs.
- Public block/challenge page privacy, support references, form behavior, and escaping.
- Dummy page hostname escaping, ordinary content, method/status behavior and security headers.
- Exact dashboard-fragment integrity, safe cache expiry and authenticated fallback behavior.
- Cookie secret validation, invalid-key clearance rejection, controlled verification failures and valid existing cookie flows.
- Handler and origin failures, complete request inspection, legitimate request bodies, incident telemetry, privacy, detector self-tests, and dashboard script rendering. Trap login probes are denied before decoy selection; explicitly allowed local decoys remain covered. Detector pauses reject normalized discovery probes while ordinary human content routes remain available.

The current bot-policy expectations follow the independently deployed v142 policy. A crawler's verified operator or published IP range is no longer permission to crawl, and both verified and spoofed crawlers must return 403 without origin access unless an operator explicitly allows them. Unapproved trap login GET/POST requests now return 403 and record a block instead of serving a successful-looking fake login. These are intentional changes from the older policy, not relaxed assertions. Normal browsing, signed human clearance, and request-body preservation remain covered. Asset requests now receive a fresh policy decision rather than reusing a cached origin permit.

All Worker `fetch` calls are intercepted. In-memory bindings stand in for KV, D1, analytics, and rate state. No live requests or storage changes are made. Generated Worker test modules, JSON reports, and rendered dashboard output go into operating-system temporary directories and are removed when their suite exits. The transformed test copy replaces the Cloudflare `DurableObject` base class and exposes selected existing helpers; production files are never written. Tests that exercise dashboard rendering or authenticated input handlers replace the authentication result only in this temporary copy.

The eight HTML files in `fixtures/` are pinned dashboard KV chunks used for the dashboard rendering regression. They are read as inert text. Each includes one transport newline, which the harness removes before assembling the dashboard, matching the original snapshot format. External scripts referenced in those fixtures are never fetched or executed. Inline scripts are compiled for syntax checks only.
