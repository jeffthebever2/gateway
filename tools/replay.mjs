// Replay logged traffic through the current scorer and report decisions that would change.
//
//   npx wrangler d1 execute threat-gateway --remote --json \
//     --command "SELECT ts,ip,host,path,ua,asorg,country,tls_version,score,action,hdrs,weight FROM events WHERE ts > (strftime('%s','now')-7*86400)*1000" > events.json
//   node --import ./test/register.mjs tools/replay.mjs events.json
//
// Only the scorer is replayed. Decisions made outside it (campaigns, auto-blocks, overrides, trap hosts, attack mode)
// and per-IP behaviour counters are not, so this answers "did my scoring change move anyone across a threshold?".
// Rows logged before header snapshots existed (no hdrs) are skipped.
import { readFileSync } from "node:fs";
import { score } from "../src/worker.js";

const file = process.argv[2];
if (!file) { console.error("usage: node --import ./test/register.mjs tools/replay.mjs events.json"); process.exit(2); }
const raw = JSON.parse(readFileSync(file, "utf8"));
const rows = Array.isArray(raw) ? (raw[0] && raw[0].results ? raw[0].results : raw) : raw.results || [];
const band = (s) => (s >= 70 ? "block" : s >= 25 ? "challenge" : "allow");
const moves = new Map();
let replayed = 0, skipped = 0, weightAll = 0;
const examples = [];
for (const r of rows) {
  if (!r.hdrs) { skipped++; continue; }
  let h;
  try { h = JSON.parse(r.hdrs); } catch { skipped++; continue; }
  const [method, ...rest] = String(r.path || "GET /").split(" ");
  const path = rest.join(" ") || "/";
  const headers = new Headers();
  for (const [k, v] of Object.entries(h)) if (k !== "proto" && k !== "proxy") headers.set(k, String(v));
  if (h.proxy) headers.set("via", "1.1 replay");
  if (r.ua) headers.set("user-agent", r.ua);
  const req = { method: method || "GET", url: "https://" + (r.host || "replay.invalid") + (path.startsWith("/") ? path : "/" + path), headers, cf: { country: r.country, asOrganization: r.asorg, tlsVersion: r.tls_version, httpProtocol: h.proto } };
  let now;
  try { now = score(req, r.ip || "192.0.2.1", null, /\.(js|css|png|jpe?g|gif|svg|webp|ico|woff2?)$/i.test(path), {}); } catch (e) { skipped++; continue; }
  replayed++;
  const w = Number(r.weight) || 1;
  weightAll += w;
  const before = band(Number(r.score) || 0), after = band(now.score);
  if (before !== after) {
    const k = before + " -> " + after;
    moves.set(k, (moves.get(k) || 0) + w);
    if (examples.length < 15) examples.push({ ip: r.ip, host: r.host, path: r.path, logged: r.score, now: now.score, reasons: now.reasons.join(", ").slice(0, 200) });
  }
}
console.log(`replayed ${replayed} rows (${weightAll} weighted requests), skipped ${skipped} without header snapshots`);
if (!moves.size) console.log("no requests changed score band");
for (const [k, n] of [...moves].sort((a, b) => b[1] - a[1])) console.log(`  ${k}: ${n}`);
if (examples.length) console.table(examples);
// Exit non-zero if any previously allowed request would now be blocked outright: that needs a human look.
process.exit(moves.get("allow -> block") ? 1 : 0);
