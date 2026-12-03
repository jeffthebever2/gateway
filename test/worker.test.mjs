import { test } from "node:test";
import assert from "node:assert/strict";
import gateway, { score, runSecuritySelfTest, headerSnapshot, d1Weight, tzOffsetMin, normUa, sha256Short, tlsFp } from "../src/worker.js";

const action = (sc) => (sc.hardBlock || sc.score >= 70 ? "block" : sc.score >= 25 ? "challenge" : "allow");
const req = (headers, cf, path = "/") => ({ method: "GET", url: "https://scotthome.xyz" + path, headers: new Headers(headers), cf });
const page = (ua, extra = {}) => ({ "user-agent": ua, accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", "accept-language": "en-US,en;q=0.9", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document", "sec-fetch-site": "none", ...extra });
const hints = (v, mobile, platform) => ({ "sec-ch-ua": `"Chromium";v="${v}", "Google Chrome";v="${v}", "Not.A/Brand";v="99"`, "sec-ch-ua-mobile": mobile, "sec-ch-ua-platform": `"${platform}"` });
const home = { country: "US", asOrganization: "Charter Communications Inc", tlsVersion: "TLSv1.3", httpProtocol: "HTTP/2" };
const cloud = { ...home, asOrganization: "Vultr Holdings, LLC" };

test("built-in self-test passes every case", () => {
  const r = runSecuritySelfTest();
  const failed = r.results.filter((x) => !x.passed).map((x) => `${x.id}: expected ${x.expected}, got ${x.actual} (${x.score})`);
  assert.deepEqual(failed, []);
});

test("real browsers are allowed", () => {
  const browsers = [
    ["Chrome 158 Windows", page("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36", hints(158, "?0", "Windows"))],
    ["Chrome Android phone", page("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Mobile Safari/537.36", hints(157, "?1", "Android"))],
    ["Chrome Android tablet", page("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36", hints(157, "?0", "Android"))],
    ["Edge 158", page("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0", { "sec-ch-ua": '"Microsoft Edge";v="158", "Chromium";v="158"', "sec-ch-ua-mobile": "?0", "sec-ch-ua-platform": '"Windows"' })],
    ["Firefox 157", page("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:157.0) Gecko/20100101 Firefox/157.0")],
    ["Firefox ESR 140", page("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0")],
    ["Safari iPhone", page("Mozilla/5.0 (iPhone; CPU iPhone OS 18_3_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3.1 Mobile/15E148 Safari/604.1")],
    ["Chrome on iPhone", page("Mozilla/5.0 (iPhone; CPU iPhone OS 18_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/157.0.0.0 Mobile/15E148 Safari/604.1")],
    ["School Chromebook (Chrome 150)", page("Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36", hints(150, "?0", "Chrome OS"))],
    ["Samsung Internet", page("Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/28.0 Chrome/130.0.0.0 Mobile Safari/537.36", { "sec-ch-ua": '"Chromium";v="130", "Samsung Internet";v="28.0"', "sec-ch-ua-mobile": "?1", "sec-ch-ua-platform": '"Android"' })],
  ];
  for (const [name, headers] of browsers) assert.equal(action(score(req(headers, home), "198.51.100.1", null, false, {})), "allow", name);
  assert.equal(action(score(req(browsers[0][1], cloud), "198.51.100.1", null, false, {})), "allow", "real Chrome on a cloud VPN");
});

test("fake browsers are challenged", () => {
  const staleHints = page("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36", hints(120, "?0", "Windows"));
  assert.equal(action(score(req(staleHints, cloud), "203.0.113.5", null, false, {})), "challenge");
  const drill = { "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36", accept: "text/html", "accept-language": "en-US", "sec-fetch-mode": "navigate", ...hints(124, "?0", "Windows") };
  assert.equal(action(score(req(drill, cloud), "203.0.113.6", null, false, {})), "challenge");
});

test("TLS 1.2 from a modern browser name adds points", () => {
  const h = page("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36", hints(158, "?0", "Windows"));
  const a = score(req(h, home), "198.51.100.1", null, false, {});
  const b = score(req(h, { ...home, tlsVersion: "TLSv1.2" }), "198.51.100.1", null, false, {});
  assert.equal(b.score - a.score, 10);
});

test("allowed requests are sampled and repeated blocks are thinned, keeping totals", () => {
  let allowWeight = 0;
  for (let i = 0; i < 20000; i++) allowWeight += d1Weight({ action: "allow", ip: "1.2.3.4", host: "x" });
  assert.ok(Math.abs(allowWeight - 20000) < 2000, "sampled allow total within 10%: " + allowWeight);
  let rows = 0, blockWeight = 0;
  for (let i = 0; i < 105; i++) { const w = d1Weight({ action: "block", ip: "5.6.7.8", host: "y" }); if (w) rows++; blockWeight += w; }
  assert.equal(rows, 15);
  assert.equal(blockWeight, 105);
  assert.equal(d1Weight({ action: "challenge", ip: "5.6.7.8", host: "y" }), 1);
});

test("header snapshot keeps only what the scorer reads", () => {
  const snap = JSON.parse(headerSnapshot(req({ ...page("UA"), cookie: "secret=1", authorization: "Bearer x", via: "1.1 proxy" }, { httpProtocol: "HTTP/2" })));
  assert.equal(snap["sec-fetch-mode"], "navigate");
  assert.equal(snap.proto, "HTTP/2");
  assert.equal(snap.proxy, 1);
  assert.equal(snap.cookie, undefined);
  assert.equal(snap.authorization, undefined);
});

test("worker fails open when the handler throws", async () => {
  const realFetch = globalThis.fetch, realHandle = gateway.handle;
  let passed = false;
  globalThis.fetch = async () => new Response("origin");
  gateway.handle = async () => { throw new Error("boom"); };
  try {
    const res = await gateway.fetch(new Request("https://scotthome.xyz/"), { DASH_HOST: "gw.example" }, { passThroughOnException() { passed = true; }, waitUntil() {} });
    assert.equal(await res.text(), "origin");
    assert.ok(passed, "passThroughOnException was set");
    const dash = await gateway.fetch(new Request("https://gw.example/"), { DASH_HOST: "gw.example" }, { passThroughOnException() {}, waitUntil() {} });
    assert.equal(dash.status, 500);
  } finally { globalThis.fetch = realFetch; gateway.handle = realHandle; }
});

test("helpers", async () => {
  assert.equal(normUa('"Mozilla/5.0 (iPhone)"'), "Mozilla/5.0 (iPhone)");
  assert.equal(tzOffsetMin("UTC"), 0);
  assert.equal(tzOffsetMin("Asia/Kolkata"), 330);
  assert.equal(tzOffsetMin("Not/AZone"), null);
  assert.match(await sha256Short("hunter2"), /^[0-9a-f]{16}$/);
  assert.equal(tlsFp({}), "");
  assert.match(tlsFp({ tlsClientCiphersSha1: "abcdefghijklmnop", tlsClientExtensionsSha1: "qrstuvwxyz012345", tlsClientHelloLength: "512" }), /^tls:abcdefghijkl\.qrstuvwxyz01\.512$/);
});
