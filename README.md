# Threat gateway

A Cloudflare Worker that sits in front of agentictrader.org, scotthome.xyz, tansbylyla.com and remoteconnect-chrome.dev.
Every request is scored on threat intelligence, automation signals and behaviour, then allowed, challenged with
Turnstile, or blocked. The dashboard is at https://gw.scotthome.xyz (behind Cloudflare Access).

## Security controls from the Daybreak review

Automatic AbuseIPDB reporting requires both `ABUSEIPDB_REPORT_ENABLED` set to `true` and the `ABUSEIPDB_KEY` secret. The flag is `true` following reporting privilege approval. It submits web app attack category 21 only for a public IP absent from the available local threat index and confirmed unlisted by an AbuseIPDB check, after two distinct blocked web probes from that exact IP in five minutes and strong direct evidence. Verified crawlers are excluded; stored evidence must show HTTP 403 and no verified-bot marker. The report includes the observed time, target host, method, port, outcome, and number of confirmed distinct probes without sharing raw paths, queries, headers, or bodies. It only records success when the API confirms the submitted IP. A Durable Object caps submissions at 100/day, five per network/day, and deduplicates each IP daily. Set the flag to `false` to stop new reports. The IP detail panel displays the result for 48 hours.

AbuseIPDB checks reserve a separate durable 900/day budget, with at most ten unique IPs per network/day. Costly dashboard endpoints use durable per-subject and account-wide quotas; AI analysis requires the operator account and a same-origin request. They return 503 if quota storage is unavailable. Feed promotion quarantines oversized, broad or abruptly changed supplier data and keeps a recent validated copy. `autonet:` records are observe-only; automatic blocks apply to the actual offending IP.

The IP panel fills missing location/network fields from IPWho.is and shows RDAP network registration separately, including the source of each field. RDAP registration country is never treated as a physical location.

## Layout

| Path | What it is |
| --- | --- |
| `src/worker.js` | The Worker: scoring, decisions, dashboard, scheduled jobs, `RateLimiter` Durable Object |
| `wrangler.jsonc` | Routes, cron, bindings and non-secret settings |
| `migrations/` | D1 schema, applied in order by `wrangler d1 migrations apply` |
| `test/` | Unit tests (`npm test`), run under Node with a stub for `cloudflare:workers` |
| `tools/replay.mjs` | Re-scores logged traffic with the current code to show what a rule change would move |
| `tools/apply-patch.mjs` | Applies a list of exact find/replace edits (used for hot fixes made outside the repo) |
| `docs/RUNBOOK.md` | What to do when something goes wrong |

## Everyday workflow

```sh
npm ci
npm test            # unit tests + the built-in adversarial self-test
npm run check       # bundles the Worker exactly as a deploy would, without deploying
```

1. Open a pull request. **CI** runs the tests and the bundle check.
2. Before merging a scoring change, replay last week's traffic (see below) and look at what moves.
3. Merge, then run the **Release** workflow at 10%. Watch the dashboard's solve rate and the **Health** workflow.
4. Run **Release** again at 100%. If anything looks wrong, run **Rollback**.

### Replaying traffic

```sh
npx wrangler d1 execute threat-gateway --remote --json \
  --command "SELECT ts,ip,host,path,ua,asorg,country,tls_version,score,action,hdrs,weight FROM events WHERE ts > (strftime('%s','now')-7*86400)*1000" > events.json
npm run replay -- events.json
```

It prints how many requests change band (allow / challenge / block) and exits non-zero if any allowed request
would now be blocked outright. Only rows logged after 2026-12-03 carry the header snapshot it needs.

## Settings

Non-secret settings are `vars` in `wrangler.jsonc` (account, zone IDs, the hostnames that get the professional
block page, the Access issuer and audience, Turnstile site keys). Secrets are set once per Worker:

| Secret | Used for |
| --- | --- |
| `OPERATOR_EMAIL` | The one Access identity allowed to change settings from the dashboard, and the identity whose signed Access session skips visitor scoring on the protected apps. Unset = read-only for everyone and no operator pass |
| `COOKIE_SECRET` | Signs the clearance, device and human cookies |
| `TURNSTILE_SECRET`, `TURNSTILE_INVISIBLE_SECRET` | Turnstile verification |
| `CF_API_TOKEN` | Read-only Cloudflare analytics for the dashboard and learning |
| `CF_OPS_TOKEN` | Analytics Engine SQL and the WAF list sync |
| `THREATFOX_AUTH_KEY` | ThreatFox feed and lookups |
| `SENDBLUE_API_KEY_ID`, `SENDBLUE_API_SECRET`, `SENDBLUE_FROM_NUMBER`, `SENDBLUE_ALERT_TO` | Text alerts |
| `ABUSEIPDB_KEY` (optional) | Live reputation for borderline visitors |

`npx wrangler secret put NAME` sets one. Secrets survive deploys.

Cookie signing requires a nonempty string `COOKIE_SECRET`. Missing, blank or non-string values cannot validate or
issue clearance. Verification endpoints fail locally before contacting Turnstile when their signing or verification
configuration is invalid. Optional device cookies and invisible verification injection remain off until configured.

## GitHub setup

Add a repository secret `CLOUDFLARE_API_TOKEN` (Settings → Secrets and variables → Actions) with an API token that has:

- Account: Workers Scripts Edit, D1 Edit, Workers KV Storage Read, Account Settings Read
- Zone (the four zones): Workers Routes Edit

Create an environment named `production` (Settings → Environments) and, if you want, require your approval on it so
nothing deploys without a click.

Optional: add `CLOUDFLARE_HEALTH_READ_TOKEN`, a token with only Workers KV Storage Read. The hourly Health workflow
uses it instead of the deploy token when it exists.

### Checks on every pull request

- **CI:** `npm ci`, `npm audit --audit-level=high`, the full test suite and a Wrangler bundle dry run.
- **Secret scan:** the gitleaks CLI reads the whole git history and fails on any committed secret.
- **CodeQL:** security-and-quality queries for the Worker and for these workflows. The SARIF report is kept as a
  build artifact, every finding is listed in the check, and a finding rated high or critical fails it. Results are
  not uploaded, so it runs alongside GitHub's default code scanning setup.
- **Dependabot** proposes npm and action updates weekly. Every action is pinned to a full commit SHA, every workflow
  starts with read-only permissions, Release and Rollback run only from `main`, and the deploy token is given only to
  the steps that deploy.

## Monitoring

- The Access-protected main dashboard includes a compact **Attack analyst · observe only** panel. It groups the latest 24 hours of Worker-recorded suspicious requests by host and technique, with 30 minutes of quiet separating episodes. The panel starts with three groups and a focused summary; View all exposes the rest in a scrollable list. It shows distinct IPs, distinct paths, timing, local blocks/challenges and known origin contact. Recorded paths and related patterns are in the evidence disclosure. An authenticated viewer can request an on-demand Workers AI interpretation built from fixed target labels and bounded counts; the next check is deterministic, and a signal-based summary is used when AI is unavailable. `/api/incidents` and `/api/incident-analysis` have the same durable dashboard quota as other costly endpoints.
- Attack intelligence does not change scores, route policy, WAF lists, automatic blocks or attack mode. Its latest 3,000 matching records and 40 latest groups are bounded; the dashboard labels partial coverage. Cloudflare edge events stopped before the Worker and sampled routine traffic are outside this incident view. An origin response, including HTTP 200, is not proof of a successful exploit or a vulnerable route. A trained neural model is deferred until reviewed labels and reliable evaluation data exist.

- **Threat memory** (`/api/threat-memory`, observe only) keeps campaigns beyond the 7-day event log. Each scheduled run reads up to 1,000 new events and links sources by device key or IP, by client fingerprint plus two shared paths, or by network plus a shared fingerprint or path. IP and network evidence expires after 7 days, fingerprint and device evidence after 30 (7 on the public app), paths and campaigns after 90. Confidence halves for every 7 quiet days. It never changes scores, blocks or WAF lists. Apply migration `0004_threat_memory.sql` before releasing.
- Every 30 minutes the Worker writes a heartbeat (`health:cron` in KV) with the gateway error count and a 24-hour
  accuracy summary, and texts you if 5 or more handler errors occurred in 30 minutes. Failed checks return local
  errors; this counter no longer means traffic was passed through.
- The **Health** workflow reads that heartbeat hourly and fails, which makes GitHub email you, if it is missing, more
  than 75 minutes old, or reports gateway errors.
- Routine allowed traffic in D1 remains a weighted sample. Security incidents, including blocks, challenges,
  rejections, rate limits, errors and suspicious requests, retain an individual record. The recorded decision,
  delivery and origin-contact fields distinguish a local response from an origin request.
- **Solve rate** (solved challenges ÷ challenges) is the false-positive signal: each solve is a real person who was
  stopped. It is on the dashboard and in the heartbeat.

## Request verification and client identity

When a request requires a challenge, a navigation GET can receive the Turnstile page. Equivalent unverified
non-navigation traffic receives a local 403 instead of being allowed through. Changing `Accept` or `Sec-Fetch-Mode`
does not remove that verification requirement. Existing signed clearance and explicit override policies still apply.

The deployed site policy also prohibits identified automated clients, including verified search crawlers. That
decision runs before clearance endpoints, detector pauses, cached assets and decoy selection. Explicit operator
allow overrides and the narrowly scoped certificate-validation path retain their defined exceptions. Verification
identifies a crawler; it does not grant permission to crawl these sites. Machine-discovery and trap probe routes
remain checked when behavioral scoring is paused.

Client identity is resolved before IP-based policy, rate state, clearance verification or origin forwarding. The
Worker validates Cloudflare runtime `request.cf` metadata and a single canonical `CF-Connecting-IP` address. It rejects
missing or malformed identities and Cloudflare's shared cross-zone Worker address; IPv6 aliases and IPv4-mapped IPv6
use consistent policy keys. Dashboard IP inputs use the same canonical form.

`request.cf` is runtime context, not cryptographic attestation. A local adapter or Miniflare setup can synthesize it.
Such an adapter must derive client identity from its trusted socket or authenticated proxy context, overwrite incoming
client-IP headers, and create runtime metadata itself. Copying caller-supplied headers into a synthetic trusted request
is unsafe. There is no HTTP-header development bypass. Same-zone Worker scripts remain inside the operator-controlled
trust boundary; cross-zone service callers need an explicit authenticated integration.

## Operator, country and overnight rules

- **Operator session.** A request carrying a valid Cloudflare Access token (RS256, signed by the team issuer, not
  expired) whose email is `OPERATOR_EMAIL` goes straight to the origin without scoring, body inspection or the
  country rule. The token must be for the Access application that protects that hostname (its audience tag): a
  token from another app, or one added to a request to a public site, earns nothing. The built-in map is
  `ACCESS_APPS` in `src/worker.js`; a new Access app can be added without a deploy in KV `config:access-apps` as
  `{ "host.example": ["<audience tag>"] }`. Trap hosts and manual block overrides still apply. A verified
  session also marks the address as the operator's and lifts an automatic block on it, and automatic blocks are
  never learned for an operator address. Before this, the gateway blocked the operator's own editor, websocket and
  upload traffic as "unverified non-navigation" requests and then spread an automatic block across every site.
- **Access guests and app files.** Anyone else signed in through Cloudflare Access (a verified token with an email)
  counts as a checked person, so background app requests are not blocked as "unverified non-navigation". One odd
  path from a checked person is still blocked on that request but no longer becomes an automatic block on the
  address across every site. Static files under an app's own dot-folder (for example copyparty's `/.cpr/`) are not
  treated as probes; secret folders such as `.git`, `.env`, `.aws` and `.ssh` still are.
  Uploads and app calls from a checked person that the text inspector cannot read (protobuf or gRPC calls such as
  Memos makes, raw file chunks, compressed bodies, or bodies over 256 KB) reach the app unread; readable JSON, form and
  text bodies from them are still inspected, and strangers sending the same bodies are still rejected.
- **US-only.** Normal hosts serve only visitors whose Cloudflare country is in `cfg.allowCountries` (default `US`).
  Trap hosts stay open to everyone, and certificate validation is exempt. Set `cfg.countryPolicy` to `"off"` to
  disable it. Country blocks are logged as policy blocks, so clean foreign visitors do not trigger attack mode.
- **VPN, proxy and Tor.** A hit on any anonymizer feed adds 25 threat points (enough for a check on its own), 35
  with a probe or a write request. It is counted once, however many anonymizer lists carry the address, and those
  lists do not also count towards the general reputation hint. A browser on a datacenter network adds 15
  automation points on page views.
- **Overnight strict mode.** From 00:00 to 07:00 operator time, visitors without clearance are handled at attack
  mode level 0: anything worth a check is blocked and borderline page views are checked. A page view whose score
  rests only on where it connects from (VPN, iCloud Private Relay, datacenter, listed network) gets a check rather
  than a block. `cfg.night` takes `{ "off": true }` or whole-hour `start` and `end` values.
- **No false positives on ordinary traffic.** `test/legit-traffic-day.test.mjs` and
  `test/legit-traffic-night.test.mjs` replay real browser sessions (Chrome, Safari on iPhone over cellular, a school
  Chromebook, Firefox, Edge, Brave, in-app browsers, SPA chunks, media ranges, forms, JSON APIs, refreshes, typos,
  websockets). Any of them being blocked fails CI.

## Attack mode, firewall list and telemetry limits

- **Attack mode** counts attacking networks (an IPv4 address or an IPv6 /64), each worth at most 10 requests, over
  30 minutes. Level 1 needs 20 networks or 120 weighted requests; level 2 (every site, all cloud clients blocked)
  needs 45 networks or 300 weighted requests from at least five different providers.
- **Firewall list sync** (`WAF_LIST_ID`) only changes the Cloudflare list when the feeds are fresh, the change is
  within its budget and adds no broad range. A feed address is added only after two consecutive runs propose it and
  removed only after two consecutive runs drop it. A backlog larger than the per-run budget is worked off within the
  budget each run. A new broad range (wider than IPv4 /24 or IPv6 /64, for example a Spamhaus DROP network) is never
  added automatically: it waits for review and the dashboard health card lists it, while the rest of the list keeps
  moving. The operator can approve a waiting range on the dashboard (`POST /api/waf/approve-wide`, stored in KV
  `waf_sync:approved_wide`); an approved range goes first at the next list update. Only a range the last update held
  for review can be approved. The gateway itself still scores those ranges from the feed. Before each change, the previous list is saved
  in KV `waf_sync:rollback` (see the runbook).
  ThreatFox is fetched for the last two days of indicators, which keeps the download inside its size limit.
- **Feed shrinkage.** A feed that suddenly loses more than 60% of its addresses (85% for lists that swing a lot) is
  held and its last good copy is used, for up to four runs (two hours). If the smaller list keeps coming back, it is
  accepted.
- **D1 telemetry** keeps every row up to 30 per network and 400 overall per minute in each Worker instance. Beyond
  that it keeps a weighted sample (1 in 10, then 1 in 100) whose `weight` column stands for the dropped rows. Analytics
  Engine still records every request.
- **Storage errors.** If a KV read fails, automatic blocks, block overrides and confirmed bad reputation that the
  instance already knew about stay in force. Nothing new is blocked because of an error.

## Behaviour on failure

If the handler throws before contacting the origin, public requests receive a local 503 and dashboard requests receive
500. Error responses use `Cache-Control: no-store` and `Retry-After: 30`. The Worker does not enable platform
pass-through or make an automatic origin fallback request, so failed security checks cannot silently forward traffic.

A failure after an origin request has already started still returns a local error without retrying the origin. Its
telemetry preserves that origin contact; an error response alone does not prove the origin was never reached.

## Dashboard fragment integrity

The custom dashboard loads eight executable HTML fragments from KV. Their exact SHA-256 digests are pinned in
`DASH_FRAGMENT_SHA256` in Worker source. All eight must match their assigned keys before they are joined, transformed,
cached or served. Missing or changed fragments use the trusted built-in dashboard; Cloudflare Access authentication
still applies. An already verified page may remain in the in-memory cache for up to 60 seconds.

An intentional dashboard update must review the fragment bytes and update the corresponding Worker digests in the
same release. Do not normalize whitespace before hashing. During a mixed or incomplete rollout the built-in page is
expected; never disable the integrity check to make an unreviewed KV update appear.

## Adaptive intelligence

Runs on the 30-minute schedule after threat memory, outside request handling. Tables are in `migrations/0005_intelligence.sql`. View and control it under the Protection tab of the dashboard or through `GET`/`POST /api/intel`.

| Part | What it does |
| --- | --- |
| Baselines | Hourly per-host counts, median/MAD anomaly score after 48 clean hours, separate exploit score. Anomalous hours are excluded from later baselines. |
| Patterns | Distributed, low-and-slow, probe-then-attack sequences, suspicious requests that got an origin success, unexpected methods. |
| AI | Campaign summaries try OpenRouter (free models only), Groq and Google with the keys stored on the `default` AI Gateway, then Workers AI, then recorded facts. Protection → Technical details has a key check that tries each configured key. Only categories, counts and technology names are sent. The model writes the plain-English meaning only; answers with numbers, claimed intent or claimed installed software are discarded and the next provider is tried. Exact counts are appended from current data every run. |
| Hunting | Campaign objective, heuristic risk and confidence, reinvestigation only on material change, optional text alerts. Activity that reached no real app is capped below the alert line (45 when it only touched decoy hosts, 65 otherwise), so blocked scans never send a text. |
| Defenses | Temporary per-host rate limit or block of one address or path, replayed against 7 days of events, then shadow. No rule is proposed for decoy hosts, or for traffic the gateway already blocked every time (recorded as "already stopped", with no AI review spent). |
| Intelligence | Observed endpoints, CISA KEV and EPSS for technologies the operator lists. |
| Learning | Operator labels, false positive/negative counts, a small logistic model (advisory only) with rollback. |

### Defaults and safety

- Enforcement is `off`. Auto-activation and campaign alerts are off. Nothing changes real traffic until the operator turns it on.
- Policies only tighten a decision. Manual overrides, solved challenges and verified crawlers are never affected.
- Every adaptive rule must pass historical replay, JEV AI's narrowness/safety review, and shadow testing before an operator can activate it. JEV AI can only veto a candidate; it cannot create, broaden, activate, or renew a rule. Policies expire (rate limit 1 hour, block 6 hours) and roll back if legitimate traffic matches.
- The kill switch empties the live policy list. KV propagation and caching mean it can take about 90 seconds.

### Limits

- Allowed traffic is sampled 1 in 10, so replay can miss legitimate visitors. Review proposals before enabling auto-activation.
- Request bodies and query strings are not logged, so API schemas are not learned.
- Neuron figures are fixed over-estimates (100 per call) for this Worker only. Other Workers AI use on the account is not counted.
- Escalation risk and objectives are heuristics, not forecasts.

### Learned bot score (watch-only)

Learns what bot clients look like compared with people, from outcomes the gateway is sure of: probe or trap blocks (bot) and solved Turnstile checks (person). Each example is guessed before it is learned, so the dashboard shows an honest hit rate under Protection → More. It stores counts of client traits plus a keyed hash per source for at most two days. It blocks nothing, and testing starts after 50 examples of each kind.
