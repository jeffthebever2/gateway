import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { assessCampaign, acceptableSummary, investigateWithAI, updateThreatMemory, runIntelligence, intelligenceAction, RateLimiter } from '../src/worker.js';

const HOUR = 3600e3, now = Math.floor(Date.now() / HOUR) * HOUR + 60000;
const PROBES = ['.env', '.git/config', 'vendor/phpunit/x', 'wp-admin', 'a/../etc/passwd'];

function d1(trapHosts = []) {
  const db = new DatabaseSync(':memory:');
  const dir = new URL('../migrations/', import.meta.url);
  for (const f of readdirSync(dir).sort()) db.exec(readFileSync(new URL(f, dir), 'utf8'));
  const prepare = (sql, args = []) => ({
    bind: (...a) => prepare(sql, a),
    all: async () => ({ results: db.prepare(sql).all(...args) }),
    first: async () => db.prepare(sql).get(...args) ?? null,
    run: async () => db.prepare(sql).run(...args),
  });
  const DB = { prepare, async batch(list) { const out = []; for (const s of list) out.push(await s.all()); return out; } };
  const kv = new Map([['config:trap-hosts', JSON.stringify(trapHosts)]]);
  const INTEL = { get: async (k, type) => kv.has(k) ? (type === 'json' ? JSON.parse(kv.get(k)) : kv.get(k)) : null, put: async (k, v) => void kv.set(k, v) };
  const add = (ts, ip, path, extra = {}) => {
    const row = { ts, ip, path, host:'audit.example', action:'block', status:403, reasons:'threat:probe path +45', suspicious:1, origin_contacted:0, weight:1, ja4:'', fingerprint:'', ...extra };
    db.prepare(`INSERT INTO events (${Object.keys(row)}) VALUES (${Object.keys(row).map(() => '?')})`).run(...Object.values(row));
  };
  return { env:{ DB, INTEL }, add, one:(sql) => db.prepare(sql).get(), all:(sql) => db.prepare(sql).all() };
}
function limiter() {
  const store = new Map();
  const storage = { get: async (k) => structuredClone(store.get(k)), put: async (k, v) => void store.set(k, structuredClone(v)), transaction: (fn) => fn(storage) };
  const gate = Object.assign(Object.create(RateLimiter.prototype), { ctx:{ storage } });
  return { RATE:{ idFromName: (n) => n, get: () => gate } };
}

const campaign = { requests:400, sources:12, episodes:6, last_seen:now };
const stage = (type, host, extra = {}) => ({ type, host, blocked:50, challenged:0, origin_contacted:0, ...extra });
const stages = (host, extra) => ['secret-file probe', 'software probing', 'traversal attempt', 'login probing'].map((t) => stage(t, host, extra));

test('blocked scans stay below the text-alert line; anything that reached a real app does not', () => {
  const decoy = assessCampaign(campaign, stages('trap.example'), ['wordpress'], now, new Set(['trap.example']));
  assert.ok(decoy.risk <= 45, `decoy-only risk ${decoy.risk}`);
  assert.equal(decoy.facts.decoyOnly, true);
  assert.equal(decoy.facts.contained, true);
  const blocked = assessCampaign(campaign, stages('app.example'), ['wordpress'], now, new Set(['trap.example']));
  assert.ok(blocked.risk < 70 && blocked.risk > decoy.risk, `blocked real-host risk ${blocked.risk}`);
  const reached = assessCampaign(campaign, stages('app.example', { origin_contacted:1 }), [], now, new Set());
  assert.ok(reached.risk >= 70, `origin-contacted risk ${reached.risk}`);
  assert.notEqual(decoy.signature, blocked.signature);
});

test('analyst text that invents numbers, intent or installed software is refused', () => {
  assert.equal(acceptableSummary('Automated scanners looked for leftover config files and admin pages. Everything was stopped before it reached a real site.'), true);
  for (const bad of ['About 269 attempts were blocked.', 'Its goal was to steal credentials.', 'Someone tried to gain account access.',
    'Bots probed your WordPress sites.', 'This exploited a vulnerability.', '',
    // Seen live: a model's working notes, and an answer cut off mid-sentence.
    'Put anything real at risk? "...your actual websites were never put at risk."\n        *   No numbers/digits',
    'These requests were looking for login pages. Since they only interacted with decoy pages that run no software, nothing real was',
    'Scanners looked for admin pages. No numbers are given here.']) assert.equal(acceptableSummary(bad), false, bad);
});

test('a refused answer moves on to the next provider instead of being shown', async () => {
  const { RATE } = limiter();
  const answers = { openrouter:'Its goal was to steal 40 passwords.', groq:'Scanners looked for secret files and were stopped.' };
  const env = { RATE, AI:{ run: async () => ({ response:'unused' }), gateway: () => ({ run: async ({ provider }) =>
    answers[provider] ? Response.json({ choices:[{ message:{ content:answers[provider] } }] }) : new Response('no', { status:404 }) }) } };
  assert.deepEqual(await investigateWithAI(env, 'emerging', {}, '', acceptableSummary), { text:answers.groq, source:'Groq' });
});

// Runs before the other end-to-end tests because the gateway caches the decoy host list for a minute.
test('decoy hosts never get rules', async () => {
  const { env:base, add, one } = d1(['trap.example']);
  const { RATE } = limiter();
  const env = { ...base, RATE, AI:{ run: async () => ({ answers:{ malicious:{ noul:0.95 }, safe:{ noul:0.98 } } }) } };
  for (let i = 0; i < 30; i++) add(now - 2 * HOUR + i, '45.83.64.10', 'GET /' + PROBES[i % 5], { action:'challenge', host:'trap.example' });
  await updateThreatMemory(env, now);
  await intelligenceAction(env, { op:'settings', settings:{ adaptiveMode:'enforce' } }, now);
  await runIntelligence(env, now);
  assert.equal(one('SELECT COUNT(*) AS n FROM it_policies').n, 0);
});

test('summary counts are rebuilt every run while the analyst sentence is kept', async () => {
  const { env:base, add, one } = d1();
  const { RATE } = limiter();
  let calls = 0;
  const env = { ...base, RATE, AI:{ run: async (model) => { calls++; return model === 'typesafe/jev' ? { answers:{ attack:{ noul:0.9 }, faithful:{ noul:0.9 } } } : { response:'Scanners looked for secret files and admin pages, and nothing reached a real app.' }; } } };
  for (let i = 0; i < 40; i++) add(now - 2 * HOUR + i, '45.83.64.' + (i % 4), 'GET /' + PROBES[i % 5]);
  await updateThreatMemory(env, now);
  await intelligenceAction(env, { op:'settings', settings:{ aiEnabled:true } }, now);
  await runIntelligence(env, now);
  const first = one('SELECT summary,signature FROM it_investigations');
  assert.match(first.summary, /^Scanners looked for secret files/);
  assert.match(first.summary, /40 suspicious requests/);
  const asked = calls;
  for (let i = 0; i < 6; i++) add(now - HOUR + i, '45.83.64.1', 'GET /' + PROBES[i % 5]);
  await updateThreatMemory(env, now + 1000);
  await runIntelligence(env, now + 1000);
  const second = one('SELECT summary,signature FROM it_investigations');
  assert.equal(second.signature, first.signature, 'same log2 bucket, so no new AI call');
  assert.equal(calls, asked);
  assert.match(second.summary, /^Scanners looked for secret files/);
  assert.match(second.summary, /46 suspicious requests/);
});

test('no rule is proposed for traffic the gateway already stops, and no AI review is spent on it', async () => {
  const { env:base, add, one } = d1();
  const { RATE } = limiter();
  let reviews = 0;
  const env = { ...base, RATE, AI:{ run: async (model) => { if (model === 'typesafe/jev') reviews++; return { answers:{ malicious:{ noul:0.95 }, safe:{ noul:0.98 }, attack:{ noul:0.9 }, faithful:{ noul:0.9 } } }; } } };
  for (let i = 0; i < 30; i++) add(now - 2 * HOUR + i, '45.83.64.10', 'GET /' + PROBES[i % 5]);
  await updateThreatMemory(env, now);
  await intelligenceAction(env, { op:'settings', settings:{ adaptiveMode:'enforce' } }, now);
  await runIntelligence(env, now);
  const p = one("SELECT state,reason,ai_review FROM it_policies WHERE kind='ip'");
  assert.deepEqual([p.state, p.reason, p.ai_review], ['rejected', 'already stopped by the gateway', 'not-needed']);
  assert.equal(one("SELECT COUNT(*) AS n FROM it_policies WHERE ai_review NOT IN ('not-needed')").n, 0);
});
