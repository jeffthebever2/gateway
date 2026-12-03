// Production-readiness changes, as exact find/replace pairs. Each `find` must occur exactly once.
// Applied to the repo with tools/apply-patch.mjs and to the live Worker with the same list.
export default [
  // Settings come from wrangler vars, with the old values as fallbacks.
  [`const PRO_HOSTS = new Set(["play.scotthome.xyz"]);
const ACCOUNT_ID = "a0c01e7692d33cb4602f72fd4f974c5a";`,
`let PRO_HOSTS = new Set(["play.scotthome.xyz"]);
let ACCOUNT_ID = "a0c01e7692d33cb4602f72fd4f974c5a";
// Deployment settings come from wrangler vars (see wrangler.jsonc); the values in the code are fallbacks.
let configApplied = false;
function applyConfig(env) {
  if (configApplied || !env) return;
  configApplied = true;
  const list = (v) => String(v || "").split(",").map((x) => x.trim()).filter(Boolean);
  if (env.ACCOUNT_ID) ACCOUNT_ID = String(env.ACCOUNT_ID);
  if (env.PRO_HOSTS) PRO_HOSTS = new Set(list(env.PRO_HOSTS).map((h) => h.toLowerCase()));
  if (env.ZONE_IDS) CF_ZONE_IDS = list(env.ZONE_IDS);
  if (env.ACCESS_ISSUER) ACCESS_ISSUER = String(env.ACCESS_ISSUER);
  if (env.ACCESS_AUD) ACCESS_AUD = String(env.ACCESS_AUD);
}`],
  [`const CF_ZONE_IDS = [`, `let CF_ZONE_IDS = [`],
  [`const ACCESS_ISSUER = "`, `let ACCESS_ISSUER = "`],
  [`const ACCESS_AUD = "`, `let ACCESS_AUD = "`],

  // The dashboard admin comes only from the OPERATOR_EMAIL secret. No secret means nobody can make changes.
  [`String(env.OPERATOR_EMAIL || "__OPERATOR_EMAIL__").trim().toLowerCase();`, `String(env.OPERATOR_EMAIL || "").trim().toLowerCase();`],
  [`if (String(actor.email || "").trim().toLowerCase() !== expectedAdmin) return`, `if (!expectedAdmin || String(actor.email || "").trim().toLowerCase() !== expectedAdmin) return`],
  [`canOperate: String(actor.email || "").trim().toLowerCase() === expectedAdmin,`, `canOperate: !!expectedAdmin && String(actor.email || "").trim().toLowerCase() === expectedAdmin,`],

  // Fail open: an exception lets the visitor through to the site instead of taking all four domains down.
  [`export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);`,
`const gateway = {
  async fetch(request, env, ctx) {
    applyConfig(env);
    // If anything below throws, the request goes through to the site instead of showing visitors an error.
    if (typeof ctx.passThroughOnException === "function") ctx.passThroughOnException();
    try {
      return await gateway.handle(request, env, ctx);
    } catch (e) {
      console.error("gateway error, failing open", e && (e.stack || e.message));
      try { if (env.REQ) env.REQ.writeDataPoint({ indexes: ["gateway-error"], blobs: [new URL(request.url).hostname, String((e && e.message) || e).slice(0, 200), "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "gateway-error-v1"], doubles: [1] }); } catch {}
      if (new URL(request.url).hostname === env.DASH_HOST) return new Response("Dashboard error", { status: 500, headers: { "cache-control": "no-store" } });
      return fetch(request);
    }
  },
  async handle(request, env, ctx) {
    const url = new URL(request.url);`],
  [`};

export class RateLimiter extends DurableObject {`,
`};
export default gateway;
export { score, runSecuritySelfTest, requestEvidence, headerSnapshot, tzOffsetMin, tlsFp, normUa, disguiseSignals, d1Weight, sha256Short };

export class RateLimiter extends DurableObject {`],
  [`AND blob19 != 'shadow-policy-v1'"`, `AND blob19 NOT IN ('shadow-policy-v1','gateway-error-v1')"`],

  // Heartbeat + error alert every 30 minutes.
  [`  async scheduled(event, env, ctx) {
    ctx.waitUntil(learnCampaigns(env)`,
`  async scheduled(event, env, ctx) {
    applyConfig(env);
    ctx.waitUntil(healthCheck(env).catch((e) => console.error("health check failed", e && e.message)));
    ctx.waitUntil(learnCampaigns(env)`],
  [`/* ---------- Main ---------- */`,
`/* ---------- Health and accuracy ---------- */
// Every 30 minutes: write a heartbeat that the GitHub health check reads, and text you if the gateway is failing open.
async function healthCheck(env) {
  const now = Date.now();
  let errors30m = null;
  if (env.CF_OPS_TOKEN && env.REQ) {
    try { const r = await aeSql(env, "SELECT SUM(_sample_interval) AS n FROM " + AE_DATASET + " WHERE timestamp > NOW() - INTERVAL '30' MINUTE AND blob19 = 'gateway-error-v1'"); errors30m = Number(r[0] && r[0].n) || 0; } catch {}
  }
  let accuracy = null;
  if (env.DB) {
    const rows = (await env.DB.prepare("SELECT action, SUM(weight) n FROM events WHERE ts > ? GROUP BY action").bind(now - 86400e3).all().catch(() => ({ results: [] }))).results || [];
    const by = Object.fromEntries(rows.map((r) => [r.action, Number(r.n) || 0]));
    const challenged = by.challenge || 0, solved = by.verified || 0;
    // Every solved challenge is a real person who was stopped: the solve rate is the false-positive signal.
    accuracy = { allowedEstimate: by.allow || 0, challenged, solved, solveRatePct: challenged ? Math.round(1000 * solved / challenged) / 10 : null, blocked: by.block || 0, flagged: by.flag || 0 };
  }
  const meta = await kvJson(env, "meta", null);
  const health = { at: now, errors30m, accuracy, feeds: meta ? { live: meta.live, total: meta.feeds, builtAt: meta.builtAt } : null };
  await env.INTEL.put("health:cron", JSON.stringify(health), { expirationTtl: 7 * 86400 });
  if (errors30m >= 5) {
    const last = Number(await env.INTEL.get("health:alerted")) || 0;
    if (now - last > 6 * 3600e3) {
      await env.INTEL.put("health:alerted", String(now), { expirationTtl: 86400 });
      try { await sendSendblue(env, "THREAT GATEWAY ERRORS: " + errors30m + " requests failed open in the last 30 min, so those visitors got through unscored. Check the threat-gateway Worker logs."); } catch {}
    }
  }
  return health;
}

/* ---------- Main ---------- */`],

  // Fewer KV reads per request: short per-isolate caches for overrides and config.
  [`async function getOverride(env, ip) {
  const o = await env.INTEL.get("override:" + ip, "json").catch(() => null);
  return o && Number(o.expiresAt) > Date.now() ? o : null;
}`,
`const overrideCache = new Map();
async function getOverride(env, ip) {
  const now = Date.now(), c = overrideCache.get(ip);
  if (c && now - c.at < 10000) return c.v && Number(c.v.expiresAt) > now ? c.v : null;
  const o = await env.INTEL.get("override:" + ip, "json").catch(() => null);
  if (overrideCache.size > 5000) overrideCache.clear();
  overrideCache.set(ip, { at: now, v: o });
  return o && Number(o.expiresAt) > now ? o : null;
}`],
  [`    const cfg = await kvJson(env, "cfg", {});
    const disabledUntil`, `    const cfg = await cfgCached(env);
    const disabledUntil`],
  [`const verdictCache = new Map();`, `let cfgCache = { at: 0, v: {} };
async function cfgCached(env) {
  const now = Date.now();
  if (now - cfgCache.at < 30000) return cfgCache.v;
  const v = await kvJson(env, "cfg", {});
  cfgCache = { at: now, v };
  return v;
}
const verdictCache = new Map();`],

  // Event log: sample allowed requests (to measure accuracy), thin repeated blocks, keep a header snapshot for replay.
  [`function logEvent(ctx, env, ev) {`,
`const ALLOW_SAMPLE_EVERY = 10;
const logThin = new Map();
// Weight for the D1 row (0 = skip). Totals stay right because SUM(weight) is what the dashboard counts.
function d1Weight(ev) {
  if (ev.action === "allow") return Math.random() < 1 / ALLOW_SAMPLE_EVERY ? ALLOW_SAMPLE_EVERY : 0;
  if (ev.action !== "block") return 1;
  const k = ev.ip + "|" + ev.host, now = Date.now();
  let s = logThin.get(k);
  if (!s || now - s.at > 600000) { if (logThin.size > 5000) logThin.clear(); s = { at: now, n: 0 }; logThin.set(k, s); }
  s.n++;
  if (s.n <= 5) return 1;
  return s.n % 10 === 0 ? 10 : 0;
}
function logEvent(ctx, env, ev) {`],
  [`  if (!env.DB || ev.action === "allow") return;`,
`  if (!env.DB) return;
  const w = d1Weight(ev);
  if (!w) return;
  ev = { ...ev, weight: w * (Number(ev.weight) || 1) };`],
  [`timezone: "", ua: "", fingerprint: "", ja4: "", detection_ids: "" };`, `timezone: "", ua: "", fingerprint: "", ja4: "", detection_ids: "", hdrs: "" };`],
  [`js_detection_passed,bot_tags) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")`,
   `js_detection_passed,bot_tags,hdrs) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")`],
  [`ev.verified_bot, ev.js_detection_passed, ev.bot_tags).run()`, `ev.verified_bot, ev.js_detection_passed, ev.bot_tags, ev.hdrs || "").run()`],
  [`fingerprint: identity.key || "", coverageCode:`, `fingerprint: identity.key || "", hdrs: headerSnapshot(request), coverageCode:`],
  [`function cfIntel(request) {`,
`// Compact copy of the headers the scorer reads, so logged traffic can be replayed against new rules (tools/replay.mjs).
function headerSnapshot(request) {
  const h = request.headers, cf = request.cf || {}, o = {};
  for (const k of ["accept", "accept-language", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-site", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"]) { const v = h.get(k); if (v) o[k] = v.slice(0, 160); }
  if (h.get("x-forwarded-for") || h.get("via")) o.proxy = 1;
  if (cf.httpProtocol) o.proto = String(cf.httpProtocol);
  return JSON.stringify(o).slice(0, 900);
}
function cfIntel(request) {`],

  // Fake login page: keep usernames, never store the passwords attackers type (they are real stolen credentials).
  [`async function honeypot(request, env, ctx, url, ip, ua, cf, record) {`,
`async function sha256Short(s) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(s)));
  return [...new Uint8Array(d)].slice(0, 8).map((x) => x.toString(16).padStart(2, "0")).join("");
}
async function honeypot(request, env, ctx, url, ip, ua, cf, record) {`],
  [`ua: ua.slice(0, 120), user, pwd }), { expirationTtl: 14 * 86400 })`, `ua: ua.slice(0, 120), user, pwdHash: pwd ? await sha256Short(pwd) : "", pwdLen: pwd.length }), { expirationTtl: 14 * 86400 })`],
  // Self-test expectation catches up with the stricter posture: a self-declared bot on a cloud host is challenged.
  [`{ id: "hosting-bot", label: "Hosting with automation hints only", ip: "203.0.113.88", path: "/robots.txt", expected: "allow",`, `{ id: "hosting-bot", label: "Self-declared bot on a cloud host", ip: "203.0.113.88", path: "/robots.txt", expected: "challenge",`],
];
