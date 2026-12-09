import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { updateThreatMemory, readThreatMemory, campaignConfidence } from '../src/worker.js';

const DAY = 86400e3, now = Date.now();

// Just enough of the D1 API over real SQLite, with the real migrations.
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
  const add = (ts, ip, path, extra = {}) => {
    const row = { ts, ip, path, host:'audit.example', action:'block', reasons:'threat:probe path +45', suspicious:1, origin_contacted:0, ja4:'', fingerprint:'', ...extra };
    db.prepare(`INSERT INTO events (${Object.keys(row)}) VALUES (${Object.keys(row).map(() => '?')})`).run(...Object.values(row));
  };
  return { db, env:{ DB }, add };
}
const read = async (env, at = now) => (await readThreatMemory(env, at)).campaigns;

test('does not count the same events twice', async () => {
  const { env, add } = d1();
  add(now - 1000, '203.0.113.1', 'GET /.env');
  assert.equal((await updateThreatMemory(env, now)).processed, 1);
  assert.equal((await updateThreatMemory(env, now)).processed, 0);
  assert.equal((await read(env))[0].requests, 1);
});

test('recognizes a returning fingerprint on new addresses and tracks progression across sites', async () => {
  const { db, env, add } = d1();
  for (const p of ['/.env', '/.git/config']) add(now - 20 * DAY, '203.0.113.1', 'GET ' + p, { ja4:'tool-a' });
  await updateThreatMemory(env, now - 20 * DAY);
  db.exec('DELETE FROM events WHERE 0'); // raw log retention is independent of memory
  for (const p of ['/.env', '/.git/config']) add(now - 1000, '198.51.100.9', 'GET ' + p, { ja4:'tool-a', host:'other.example' });
  await updateThreatMemory(env, now);
  const [c, ...rest] = await read(env);
  assert.equal(rest.length, 0);
  assert.equal(c.episodes, 2);
  assert.equal(c.recurring, true);
  assert.deepEqual(c.hosts, ['audit.example', 'other.example']);
});

test('a common fingerprint, path or network alone does not merge sources', async () => {
  const { env, add } = d1();
  add(now - 3000, '203.0.113.1', 'GET /.env', { ja4:'curl' });
  add(now - 2000, '198.51.100.2', 'GET /.env', { ja4:'curl' });
  add(now - 1000, '203.0.113.77', 'GET /wp-admin/', { ja4:'other' });
  await updateThreatMemory(env, now);
  assert.equal((await read(env)).length, 3);
});

test('links addresses by network plus path, and by device key', async () => {
  const { env, add } = d1();
  add(now - 4000, '203.0.113.1', 'GET /.env');
  add(now - 3000, '203.0.113.2', 'GET /.env');
  add(now - 2000, '192.0.2.5', 'GET /wp-admin/', { fingerprint:'device-1' });
  add(now - 1000, '198.18.0.5', 'GET /actuator/env', { fingerprint:'device-1' });
  await updateThreatMemory(env, now);
  assert.deepEqual((await read(env)).map(c => c.sources), [2, 2]);
});

test('expires address evidence, ignores benign traffic and drills, and forgets after 90 days', async () => {
  const { db, env, add } = d1();
  add(now - 10 * DAY, '203.0.113.1', 'GET /.env');
  add(now - 10 * DAY, '203.0.113.9', 'GET /', { suspicious:0, reasons:'automation:cloud +10', action:'allow' });
  add(now - 10 * DAY, '203.0.113.8', 'GET /.env', { fingerprint:'drill:x' });
  await updateThreatMemory(env, now - 10 * DAY);
  add(now, '203.0.113.1', 'GET /.env');
  await updateThreatMemory(env, now);
  assert.equal((await read(env)).length, 2);
  await updateThreatMemory(env, now + 100 * DAY);
  for (const t of ['tm_campaigns', 'tm_indicators', 'tm_stages']) assert.equal(db.prepare(`SELECT COUNT(*) n FROM ${t}`).get().n, 0);
});

test('confidence halves after seven quiet days', () => {
  const c = { sources:3, episodes:2, techniques:2, requests:16, last_seen:now };
  assert.equal(campaignConfidence(c, now + 7 * DAY), Math.round(campaignConfidence(c, now) / 2));
});

test('a failed write leaves the cursor so the run is retried', async () => {
  const { db, env, add } = d1();
  add(now - 1000, '203.0.113.1', 'GET /.env');
  db.exec("CREATE TRIGGER fail BEFORE INSERT ON tm_stages BEGIN SELECT RAISE(ABORT,'nope'); END");
  await assert.rejects(updateThreatMemory(env, now));
  db.exec('DROP TRIGGER fail');
  await updateThreatMemory(env, now);
  assert.equal((await read(env))[0].requests, 1);
});
