import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { updateThreatMemory, runIntelligence, readIntelligence, intelligenceAction, scoreHour, detectPatterns, matchAdaptivePolicy,
  redactForInference, investigateWithAI, jevCheck, testKeys, trainModel, normalizeSettings, RateLimiter,
  learnVisitor, readLearned, visitorTokens } from '../src/worker.js';

const HOUR = 3600e3, DAY = 86400e3, now = Math.floor(Date.now() / HOUR) * HOUR + 60000;

function d1() {
  const db = new DatabaseSync(':memory:');
  const dir = new URL('../migrations/', import.meta.url);
  for (const f of readdirSync(dir).sort()) db.exec(readFileSync(new URL(f, dir), 'utf8'));
  const prepare = (sql, args = []) => ({
    bind: (...a) => prepare(sql, a),
    all: async () => ({ results: db.prepare(sql).all(...args) }),
    first: async () => db.prepare(sql).get(...args) ?? null,
    run: async () => db.prepare(sql).run(...args),
  });
  const DB = { prepare, async batch(list) {
    db.exec('BEGIN');
    try { const out = []; for (const s of list) out.push(await s.all()); db.exec('COMMIT'); return out; }
    catch (e) { db.exec('ROLLBACK'); throw e; }
  } };
  const kv = new Map();
  const INTEL = { get: async (k, type) => kv.has(k) ? (type === 'json' ? JSON.parse(kv.get(k)) : kv.get(k)) : null, put: async (k, v) => void kv.set(k, v) };
  const add = (ts, ip, path, extra = {}) => {
    const row = { ts, ip, path, host:'audit.example', action:'block', status:403, reasons:'threat:probe path +45', suspicious:1, origin_contacted:0, weight:1, ja4:'', fingerprint:'', ...extra };
    db.prepare(`INSERT INTO events (${Object.keys(row)}) VALUES (${Object.keys(row).map(() => '?')})`).run(...Object.values(row));
  };
  const one = (sql) => db.prepare(sql).get();
  return { db, env:{ DB, INTEL }, kv, add, one };
}
function limiter() {
  const store = new Map();
  const storage = { get: async (k) => structuredClone(store.get(k)), put: async (k, v) => void store.set(k, structuredClone(v)), transaction: (fn) => fn(storage) };
  const gate = Object.assign(Object.create(RateLimiter.prototype), { ctx:{ storage } });
  return { gate, RATE:{ idFromName: (n) => n, get: () => gate } };
}
function jevRuleReviewEnv(env, RATE) {
  return { ...env, RATE, AI:{ run: async (model) => model === 'typesafe/jev' ? { answers:{ malicious:{ noul:0.95 }, safe:{ noul:0.98 } } } : { response:'' } } };
}
const hour = (extra) => ({ requests:100, suspicious:2, sources:10, paths:8, origin_4xx:1, origin_5xx:0, exploit:0, anomalous:0, ...extra });

test('baseline learns first, then flags a spike and ignores earlier anomalies', () => {
  const history = Array.from({ length:60 }, (_, i) => hour({ requests:90 + i % 20 }));
  assert.equal(scoreHour(hour({ requests:5000 }), history.slice(0, 10)).anomalous, 0);
  assert.equal(scoreHour(hour(), history).anomalous, 0);
  assert.equal(scoreHour(hour({ requests:5000 }), history).anomalous, 1);
  const poisoned = [...history, ...Array.from({ length:200 }, () => hour({ requests:5000, anomalous:1 }))];
  assert.equal(scoreHour(hour({ requests:5000 }), poisoned).anomalous, 1);
  assert.equal(scoreHour(hour({ exploit:0 }), history).exploit_score, 0);
  assert.ok(scoreHour(hour({ exploit:20 }), history).exploit_score > 30);
});

test('finds distributed, low-and-slow and escalating activity', () => {
  const row = (ts, ip, path, extra) => ({ ts, ip, path:'GET ' + path, host:'a.example', suspicious:1, reasons:'', origin_contacted:0, status:403, ...extra });
  const kinds = detectPatterns([
    ...Array.from({ length:6 }, (_, i) => row(now - i, '203.0.113.' + i, '/.env')),
    ...Array.from({ length:5 }, (_, i) => row(now - i * HOUR, '198.51.100.1', '/odd')),
    row(now - 1000, '198.51.100.2', '/wp-admin'), row(now - 500, '198.51.100.2', '/a/../etc/passwd', { origin_contacted:1, status:200 }),
  ]).map((f) => f.kind);
  for (const k of ['distributed','low-and-slow','escalating-sequence','origin-success']) assert.ok(kinds.includes(k), k);
});

test('redacts before inference and keeps budgets with a reserve for critical work', async () => {
  const out = redactForInference('a@b.com 203.0.113.9 2001:db8::1 password=hunter2 ' + 'x'.repeat(40));
  for (const secret of ['a@b.com', '203.0.113.9', '2001:db8', 'hunter2', 'xxxxxxxx']) assert.ok(!out.includes(secret), secret);
  const { gate } = limiter();
  let ok = 0; while (await gate.reserveInference('dashboard', 100)) ok++;
  assert.equal(ok, 10);
  ok = 0; while (await gate.reserveInference('critical', 100)) ok++;
  assert.equal(ok, 70); // 5,000 plus the 2,000 reserve
  assert.equal(await gate.reserveInference('reserve', 100), false);
});

test('tries stored-key providers in order, then Workers AI, then recorded facts', async () => {
  const { RATE } = limiter();
  const asked = [];
  let working = 'google-ai-studio';
  const env = { RATE, AI:{
    run: async () => ({ response:'from workers' }),
    gateway: (id) => ({ run: async ({ provider, headers }) => {
      asked.push(provider);
      assert.equal(id, 'default');
      assert.deepEqual(Object.keys(headers), ['content-type']);
      return provider === working ? Response.json({ choices:[{ message:{ content:'from stored' } }] }) : new Response('no', { status:404 });
    } }) } };
  assert.deepEqual(await investigateWithAI(env, 'emerging', {}, 'plain'), { text:'from stored', source:'Google' });
  assert.deepEqual(asked, ['openrouter', 'groq', 'google-ai-studio']);
  working = '';
  assert.deepEqual(await investigateWithAI(env, 'emerging', {}, 'plain'), { text:'from workers', source:'Workers AI' });
  env.AI.run = async () => { throw new Error('down'); };
  assert.deepEqual(await investigateWithAI(env, 'emerging', {}, 'plain'), { text:'plain', source:'recorded signals' });
});

test('key check reports status and limits without ever returning a key', async (t) => {
  const { RATE } = limiter();
  t.mock.method(globalThis, 'fetch', async () => new Response('{"errors":[{"message":"bad"}]}', { status:401 }));
  const env = { RATE, ABUSEIPDB_KEY:'super-secret-value', AI:{ run: async () => ({ response:'OK' }),
    gateway: () => ({ run: async ({ provider }) => provider === 'groq'
      ? new Response('{}', { headers:{ 'x-ratelimit-limit-requests':'1000' } })
      : new Response('Incorrect API key provided: sk-abc123456789', { status:401 }) }) } };
  const { results } = await testKeys(env);
  const by = Object.fromEntries(results.map((r) => [r.name, r]));
  assert.deepEqual([by.Groq.ok, by.Groq.limits], [true, ['ratelimit-limit-requests: 1000']]);
  assert.equal(by['Google'].ok, false);
  assert.equal(by.AbuseIPDB.ok, false);
  assert.equal(by.ThreatFox.detail, 'not set up');
  assert.ok(!/super-secret|sk-abc/.test(JSON.stringify(results)));
});

test('Jev second opinion labels a group and replaces an unsupported summary', async () => {
  const { RATE } = limiter();
  const ask = (noul) => ({ run: async (model) => model === 'typesafe/jev' ? { answers:{ attack:{ type:'noul', noul:0.9 }, faithful:{ type:'noul', noul } } } : { response:'x' } });
  assert.deepEqual(await jevCheck({ RATE, AI:ask(0.8) }, { a:1 }, 'ok'), { attack:0.9, faithful:0.8 });
  assert.equal(await jevCheck({ RATE, AI:{ run: async () => { throw new Error('down'); } } }, {}, 'ok'), null);
  assert.equal(await jevCheck({ RATE }, {}, 'ok'), null);
});

test('settings default to safe values', () => {
  const s = normalizeSettings({ adaptiveMode:'yes', autoActivate:'true', alerts:1 });
  assert.deepEqual([s.adaptiveMode, s.autoActivate, s.alerts, s.killSwitch], ['off', false, false, false]);
});

test('policy lifecycle: propose, shadow, activate, enforce scope, roll back, kill switch', async () => {
  const { env:base, add, one } = d1(); const { RATE } = limiter(), env = jevRuleReviewEnv(base, RATE);
  for (let i = 0; i < 30; i++) add(now - 2 * HOUR + i, '45.83.64.10', 'GET /' + ['.env', '.git/config', 'vendor/phpunit/x', 'wp-admin', 'a/../etc/passwd'][i % 5], { action:'challenge' });
  await updateThreatMemory(env, now);
  assert.deepEqual((await runIntelligence(env, now)).failed, []);
  assert.equal(one('SELECT COUNT(*) AS n FROM it_policies').n, 0, 'nothing is proposed while mode is off');
  await intelligenceAction(env, { op:'settings', settings:{ adaptiveMode:'enforce' } }, now);
  const firstRun = await runIntelligence(env, now); assert.deepEqual(firstRun.failed, []);
  const reviewUsage = (await readIntelligence(env, now)).ai.usage.providers['jev-rule-review'];
  assert.equal(reviewUsage.lastOk, true);
  assert.equal(reviewUsage.failures, 0);
  const policy = one("SELECT * FROM it_policies WHERE kind='ip' AND state='shadow'");
  assert.ok(policy, 'replayed proposal starts in shadow');
  assert.deepEqual(await env.INTEL.get('intel:policies', 'json') ?? [], [], 'shadow does not enforce');

  assert.deepEqual(await intelligenceAction(env, { op:'policy', id:policy.id, decision:'activate' }, now), { ok:true });
  const live = await env.INTEL.get('intel:policies', 'json');
  const hit = { ip:'45.83.64.10', host:'audit.example', path:'/anything' };
  assert.ok(matchAdaptivePolicy(live, hit, now));
  assert.equal(matchAdaptivePolicy(live, { ...hit, ip:'45.83.64.11' }, now), null);
  assert.equal(matchAdaptivePolicy(live, { ...hit, host:'other.example' }, now), null);
  assert.equal(matchAdaptivePolicy(live, hit, now + DAY), null, 'expires');

  await intelligenceAction(env, { op:'settings', settings:{ killSwitch:true } }, now);
  assert.deepEqual(await env.INTEL.get('intel:policies', 'json'), []);
  await intelligenceAction(env, { op:'settings', settings:{ killSwitch:false } }, now);
  add(now + 1000, '45.83.64.10', 'GET /', { action:'verified', suspicious:0, status:200, reasons:'' });
  await runIntelligence(env, now + 2000);
  assert.equal(one(`SELECT state FROM it_policies WHERE id='${policy.id}'`).state, 'rolled_back');
  assert.deepEqual((await env.INTEL.get('intel:policies', 'json')).filter((p) => p.id === policy.id), []);

  const seen = await readIntelligence(env, now + 2000);
  assert.ok(seen.available && seen.investigations[0].objective);
  assert.deepEqual(await intelligenceAction(env, { op:'label', id:seen.investigations[0].id, verdict:'malicious' }, now), { ok:true });
  assert.equal((await readIntelligence(env, now + 2000)).accuracy.reviewed, 1);
});

test('replay rejects a source that also has legitimate traffic', async () => {
  const { env:base, add, one } = d1(); const { RATE } = limiter(), env = jevRuleReviewEnv(base, RATE);
  add(now - 3 * HOUR, '45.83.64.20', 'GET /', { action:'allow', suspicious:0, status:200, origin_contacted:1, reasons:'' });
  for (let i = 0; i < 30; i++) add(now - 2 * HOUR + i, '45.83.64.20', 'GET /' + ['.env', '.git/config', 'vendor/phpunit/x', 'wp-admin', 'a/../etc/passwd'][i % 5]);
  await updateThreatMemory(env, now);
  await intelligenceAction(env, { op:'settings', settings:{ adaptiveMode:'shadow' } }, now);
  const reviewRun = await runIntelligence(env, now); assert.deepEqual(reviewRun.failed, []);
  assert.equal(one("SELECT state FROM it_policies WHERE kind='ip'").state, 'rejected');
});

test('JEV AI review is mandatory and can only veto a proposed enforcement rule', async () => {
  const { env, add, one } = d1();
  for (let i = 0; i < 30; i++) add(now - HOUR + i, '45.83.64.55', 'GET /' + ['.env', '.git/config', 'vendor/phpunit/x', 'wp-admin', 'a/../etc/passwd'][i % 5], { action:'challenge' });
  await updateThreatMemory(env, now);
  await intelligenceAction(env, { op:'settings', settings:{ adaptiveMode:'enforce' } }, now);
  await runIntelligence(env, now);
  const p = one("SELECT state,ai_review,ai_review_detail FROM it_policies WHERE kind='ip'"); assert.ok(p);
  assert.deepEqual([p.state, p.ai_review], ['rejected', 'unavailable']);
  assert.match(p.ai_review_detail, /not approved/);
});

test('model trains only with enough labels of both kinds and is judged on held-out data', () => {
  const sample = (y, i) => ({ x:[y ? 0.9 : 0.1, i % 5 / 10], y });
  assert.equal(trainModel(Array.from({ length:30 }, (_, i) => sample(1, i))), null);
  const result = trainModel([1, 0].flatMap((y) => Array.from({ length:24 }, (_, i) => sample(y, i))));
  assert.equal(result.metrics.samples, 12);
  assert.ok(result.metrics.accuracy > 0.9);
});

test('request path: an active policy blocks its own target and leaves other paths alone', async (t) => {
  const { default: gateway } = await import('../src/worker.js');
  t.mock.method(globalThis, 'fetch', async () => new Response('origin', { status:200 }));
  const policies = [{ id:'pol-test', host:'scotthome.xyz', kind:'path', value:'/targeted', action:'block', expires:Date.now() + HOUR }];
  const store = { 'config:trap-hosts':[], 'intel:policies':policies };
  const INTEL = { get: async (k) => store[k] ?? null, put: async () => {}, list: async () => ({ keys:[] }), delete: async () => {} };
  const REQ = { writeDataPoint: (p) => process.env.DBG && console.log(JSON.stringify(p.blobs)) };
  const ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36';
  const visit = async (path) => {
    const request = new Request('https://scotthome.xyz' + path, { headers:{ 'user-agent':ua, 'cf-connecting-ip':'73.10.20.30', accept:'text/html,application/xhtml+xml,*/*;q=0.8', 'accept-language':'en-US,en;q=0.9', 'accept-encoding':'gzip, br', 'sec-fetch-mode':'navigate', 'sec-fetch-dest':'document', 'sec-fetch-site':'none', 'sec-ch-ua':'"Chromium";v="158", "Google Chrome";v="158"', 'sec-ch-ua-mobile':'?0', 'sec-ch-ua-platform':'"Windows"' } });
    Object.defineProperty(request, 'cf', { value:{ colo:'ORD', asn:7922, country:'US', asOrganization:'Comcast Cable', tlsVersion:'TLSv1.3', httpProtocol:'HTTP/2' } });
    const waiting = [];
    const response = await gateway.fetch(request, { INTEL, REQ, DASH_HOST:'gw.example' }, { waitUntil:(p) => waiting.push(p), passThroughOnException() {} });
    await Promise.allSettled(waiting);
    return response.status;
  };
  const untouched = await visit('/other');
  assert.notEqual(untouched, 403);
  assert.equal(await visit('/targeted'), 403);
});

const client = (cf, headers, host = 'audit.example') => Object.assign(new Request('https://' + host + '/', { headers }), { cf });
const browser = () => client({ asn:7922, httpProtocol:'HTTP/2', tlsVersion:'TLSv1.3' }, { 'user-agent':'Mozilla/5.0 Chrome/140.0', 'accept-language':'en', 'sec-fetch-site':'same-origin', 'sec-ch-ua':'x' });
const scanner = () => client({ asn:64500, httpProtocol:'HTTP/1.1', tlsVersion:'TLSv1.2' }, { 'user-agent':'curl/8' });

test('learned score guesses before learning, counts a source once and keeps no identities', async () => {
  const { env, db, one } = d1();
  env.COOKIE_SECRET = 'k'.repeat(40);
  for (let i = 0; i < 55; i++) {
    assert.equal(await learnVisitor(env, scanner(), '203.0.113.' + i, 1, now), true);
    await learnVisitor(env, browser(), '198.51.100.' + i, 0, now);
  }
  assert.equal(await learnVisitor(env, scanner(), '203.0.113.1', 1, now), false);
  const r = await readLearned(env);
  assert.deepEqual([r.bots, r.people, r.botsMissed, r.peopleFlagged], [55, 55, 0, 0]);
  assert.ok(r.botsTested > 0 && r.peopleTested > 0);
  assert.doesNotMatch(JSON.stringify([db.prepare('SELECT * FROM ls_seen').all(), db.prepare('SELECT * FROM ls_counts').all()]), /203\.0\.113|198\.51\.100|Mozilla/);
  assert.equal(one('SELECT COUNT(*) AS n FROM ls_seen').n, 110);
});

test('learned score skips verified crawlers, public-app visitors and runs without a secret', async () => {
  const { env } = d1();
  assert.equal(await learnVisitor(env, scanner(), '203.0.113.9', 1, now), false);
  env.COOKIE_SECRET = 'k'.repeat(40);
  assert.equal(await learnVisitor(env, client({ verifiedBotCategory:'Search' }, {}), '203.0.113.9', 1, now), false);
  assert.equal(await learnVisitor(env, client({}, {}, 'play.scotthome.xyz'), '203.0.113.9', 0, now), false);
  assert.ok(!visitorTokens(client({}, {})).some((t) => t.startsWith('path')));
});

test('request path: a blocked probe becomes one bot example', async (t) => {
  const { default: gateway } = await import('../src/worker.js');
  t.mock.method(globalThis, 'fetch', async () => new Response('origin'));
  const { env } = d1();
  const INTEL = { get: async (k) => k === 'config:trap-hosts' ? [] : null, put: async () => {}, list: async () => ({ keys:[] }), delete: async () => {} };
  const request = new Request('https://scotthome.xyz/.env', { headers:{ 'user-agent':'curl/8', 'cf-connecting-ip':'203.0.113.50' } });
  Object.defineProperty(request, 'cf', { value:{ colo:'ORD', asn:64500, httpProtocol:'HTTP/1.1' } });
  const waiting = [];
  const response = await gateway.fetch(request, { DB:env.DB, INTEL, REQ:{ writeDataPoint: (p) => process.env.DBG && console.log(JSON.stringify(p.blobs)) }, COOKIE_SECRET:'k'.repeat(40), DASH_HOST:'gw.example' }, { waitUntil:(p) => waiting.push(p), passThroughOnException() {} });
  await Promise.allSettled(waiting);
  assert.equal(response.status, 403);
  assert.equal((await readLearned(env)).bots, 1);
});
