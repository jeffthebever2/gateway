# Runbook

## A real person is being blocked or challenged

1. Find them on the dashboard (search the IP or open **Recent requests**) and read the reasons on the row.
2. Click the IP → **Allow 1 hour** to unblock them right away. Overrides expire on their own.
3. If the reason is a rule, not their IP, fix the rule in a pull request and replay traffic before releasing.

## The sites are down or slow

1. Run the **Rollback** workflow. It restores the previous version in seconds.
2. If that does not help, remove the Worker from the path: Cloudflare dashboard → the zone → Workers Routes → delete the
   `threat-gateway` route. Traffic then goes straight to the site with only Cloudflare's own protection.
3. Check Workers → threat-gateway → Logs for `gateway error, failing open`.

## Text: "THREAT GATEWAY ERRORS"

Requests are failing open (getting through unscored). Check the Worker logs for the error, fix it, release.
If a recent release caused it, run **Rollback** first.

## Health workflow failed

- *No heartbeat / heartbeat old*: the scheduled job is not running. Check Workers → threat-gateway → Triggers and the
  logs. Feeds go stale after about 2 hours without it, which switches on attack mode's stricter thresholds.
- *Fail-open errors*: same as the text above.

## Attack mode is on and you want it off

Dashboard → attack mode → off. It stays off for 2 hours, then can switch back on if the attack continues.

## Rotating a secret

`npx wrangler secret put NAME`, paste the new value. Takes effect within seconds; no redeploy needed.
Rotating `COOKIE_SECRET` signs everyone out of their clearance cookies, so expect a round of challenges.
