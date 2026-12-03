# Threat gateway

A Cloudflare Worker that sits in front of agentictrader.org, scotthome.xyz, tansbylyla.com and remoteconnect-chrome.dev.
Every request is scored on threat intelligence, automation signals and behaviour, then allowed, challenged with
Turnstile, or blocked. The dashboard is at https://gw.scotthome.xyz (behind Cloudflare Access).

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
| `OPERATOR_EMAIL` | The one Access identity allowed to change settings from the dashboard. Unset = read-only for everyone |
| `COOKIE_SECRET` | Signs the clearance, device and human cookies |
| `TURNSTILE_SECRET`, `TURNSTILE_INVISIBLE_SECRET` | Turnstile verification |
| `CF_API_TOKEN` | Read-only Cloudflare analytics for the dashboard and learning |
| `CF_OPS_TOKEN` | Analytics Engine SQL and the WAF list sync |
| `THREATFOX_AUTH_KEY` | ThreatFox feed and lookups |
| `SENDBLUE_API_KEY_ID`, `SENDBLUE_API_SECRET`, `SENDBLUE_FROM_NUMBER`, `SENDBLUE_ALERT_TO` | Text alerts |
| `ABUSEIPDB_KEY` (optional) | Live reputation for borderline visitors |

`npx wrangler secret put NAME` sets one. Secrets survive deploys.

## GitHub setup

Add a repository secret `CLOUDFLARE_API_TOKEN` (Settings → Secrets and variables → Actions) with an API token that has:

- Account: Workers Scripts Edit, D1 Edit, Workers KV Storage Read, Account Settings Read
- Zone (the four zones): Workers Routes Edit

Create an environment named `production` (Settings → Environments) and, if you want, require your approval on it so
nothing deploys without a click.

## Monitoring

- Every 30 minutes the Worker writes a heartbeat (`health:cron` in KV) with the fail-open error count and a 24-hour
  accuracy summary, and texts you if 5 or more requests failed open in 30 minutes.
- The **Health** workflow reads that heartbeat hourly and fails, which makes GitHub email you, if it is missing, more
  than 75 minutes old, or reports fail-open errors.
- **Solve rate** (solved challenges ÷ challenges) is the false-positive signal: each solve is a real person who was
  stopped. It is on the dashboard and in the heartbeat.

## Behaviour on failure

If the Worker throws, the request is passed to the site unscored (fail open) and the error is counted. The dashboard
host returns a 500 instead, since it has no site behind it. This keeps an outage in the gateway from taking the four
domains down, at the cost of letting traffic through unscored while it lasts.
