# Runbook

## A real person is being blocked or challenged

1. Find them on the dashboard (search the IP or open **Recent requests**) and read the reasons on the row.
2. Click the IP → **Allow 1 hour** to unblock them right away. Overrides expire on their own.
3. If the reason is a rule, not their IP, fix the rule in a pull request and replay traffic before releasing.

## The sites are down or slow

1. Check Workers → threat-gateway → Logs for `gateway error, request failed closed`. Public handler failures return a local
   503; dashboard failures return 500. A local error after an origin attempt does not retry that request.
2. If a new release caused the problem, choose a reviewed rollback version. Version 143, deployed on 2026-12-03,
   contains the cookie-secret, dashboard-integrity and hostname-escaping fixes as well as v142's bot/probe policy.
   Version 141 first fixed non-navigation and client identity but lacks the later hardening and stricter bot policy;
   earlier releases also restore those original gaps. Reverting below v143 requires accepting those regressions.
3. Check the reported dependency or configuration failure and restore it. Keep the Worker in the request path while
   diagnosing; removing its route lets requests bypass these checks entirely.

## Text: "THREAT GATEWAY ERRORS"

Gateway handlers are failing. Check the Worker logs for the error, fix it, and release. These errors no longer trigger
uninspected origin forwarding. If a recent release caused it, restore a known safe version first.

## Health workflow failed

- *No heartbeat / heartbeat old*: the scheduled job is not running. Check Workers → threat-gateway → Triggers and the
  logs. Feeds go stale after about 2 hours without it, which switches on attack mode's stricter thresholds.
- *Gateway errors*: same as the text above.

## Applying the outcome migration

`0003_gateway_outcomes.sql` adds the seven nullable outcome columns used by the deployed Worker. Fresh databases apply
it normally after migrations 0001 and 0002. The production database received these exact columns during the 2026-12-03
security fix; its migration ledger is reconciled after checking every column's type and nullability. Do not run the
ALTER statements again against a database where they already exist, and do not mark a migration applied before
checking its schema. Existing event rows are retained and historical origin contact remains unknown.

## Attack mode is on and you want it off

Dashboard → attack mode → off. It stays off for 2 hours, then can switch back on if the attack continues.

## Rotating a secret

`npx wrangler secret put NAME`, paste the new value. Takes effect within seconds; no redeploy needed.
Rotating `COOKIE_SECRET` signs everyone out of their clearance cookies, so expect a round of challenges.

If verification returns a local 503, confirm that `COOKIE_SECRET` and the relevant Turnstile secret are nonempty string
bindings. Missing or invalid values cannot issue signed clearance. Restore the intended binding; do not add a default
key or bypass the verification check. The signing format for existing valid cookies is unchanged.

## The custom dashboard falls back to the built-in page

Look for `dashboard fragments unavailable or failed integrity validation` in Worker logs. Compare all eight KV chunks
with the reviewed `DASH_FRAGMENT_SHA256` manifest in the deployed Worker. A missing, modified or unreadable chunk makes
the full custom bundle unavailable. Restoring the approved bytes recovers it on the next uncached load; a previously
verified cached page may remain visible for up to 60 seconds.

For an intended UI change, review the new fragments and deploy their matching digests in Worker source. Access checks
also protect the built-in fallback. Do not move the trusted manifest into KV or accept a mismatch automatically.

## Putting the firewall list back

Each change the gateway makes to the Cloudflare IP list first saves the previous list in KV `waf_sync:rollback`
as `{ at, items: [{ ip, comment }] }`. To restore it, read that value and send `items` unchanged to
`PUT /accounts/<account>/rules/lists/<WAF_LIST_ID>/items` with an API token that can edit account lists. The next
sync run then stages any feed changes again from that list.

## A broad range waits for review

The dashboard health card lists each broad feed range (wider than IPv4 /24 or IPv6 /64) that the firewall list update
held back, with its feed and size. Check that none of your own traffic or services fall inside it, then press
**Approve**; it is added at the next list update (every 30 minutes). **Withdraw** removes the approval before it is
added. A range already on the list stays there while its feed still lists it; to remove it at once, put the list back as in
"Putting the firewall list back", or delete the entry in Cloudflare.

## A new Cloudflare Access app is not recognised

The operator and signed-in-guest paths only trust an Access token on the hostname of the app it was issued for.
After adding an Access app, add its hostname and audience tag (Zero Trust > Access > Applications > the app's
overview) to KV `config:access-apps`, for example `{ "new.example.com": ["<audience tag>"] }`, or to `ACCESS_APPS`
in `src/worker.js` with the next change.
