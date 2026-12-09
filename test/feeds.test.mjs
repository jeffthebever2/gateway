import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const copy = join(mkdtempSync(join(tmpdir(), 'feeds-')), 'worker.mjs');
writeFileSync(copy, readFileSync(new URL('../src/worker.js', import.meta.url), 'utf8') + '\nexport { updateFeeds, updateAsnDrop, FEEDS };\n');
const { updateFeeds, updateAsnDrop, score, FEEDS } = await import(pathToFileURL(copy));

test('network lists accept /12 blocks, others still reject them, and unchanged lists are not rewritten', async (t) => {
  t.mock.method(globalThis, 'fetch', async (url) => {
    url = String(url);
    if (url.includes('drop_v6')) return new Response('{"cidr":"2a0e:b200::/29"}');
    if (url.includes('threatfox')) return new Response(JSON.stringify({ pad:'x'.repeat(5 * 1024 * 1024), data:[{ ioc:'8.8.4.4:80' }] }));
    return new Response('42.0.0.0/12');
  });
  const store = new Map(), writes = [];
  const INTEL = { get: async (k, type) => !store.has(k) ? null : type === 'json' ? JSON.parse(store.get(k)) : store.get(k), put: async (k, v) => { writes.push(k); store.set(k, v); } };
  const env = { INTEL, THREATFOX_AUTH_KEY:'test' };
  const { status } = await updateFeeds(env);
  for (const id of ['spamhaus_drop', 'firehol_l1', 'et_block', 'spamhaus_drop_v6', 'threatfox']) assert.equal(status[id].ok, true, id + ' ' + status[id].error);
  assert.equal(status.cins.ok, false);
  assert.match(status.cins.error, /broad/);
  assert.ok(FEEDS.length < 32);
  writes.length = 0;
  await updateFeeds(env);
  assert.deepEqual(writes.filter((k) => k.startsWith('feed')), []);
});

test('bad-network list is fetched daily, survives a bad download and only hints on its own', async (t) => {
  let body = '{"asn":64500,"asname":"BAD"}\n{"type":"metadata"}', calls = 0;
  t.mock.method(globalThis, 'fetch', async () => { calls++; return new Response(body); });
  const store = new Map();
  const INTEL = { get: async (k) => store.has(k) ? JSON.parse(store.get(k)) : null, put: async (k, v) => void store.set(k, v) };
  const now = Date.now();
  assert.deepEqual((await updateAsnDrop({ INTEL }, now - 90e6)).asns, [64500]);
  await updateAsnDrop({ INTEL }, now - 89e6);
  assert.equal(calls, 1);
  body = '<html>error</html>';
  await assert.rejects(updateAsnDrop({ INTEL }, now), /unexpected/);
  assert.deepEqual(JSON.parse(store.get('asndrop')).asns, [64500]);
  const request = Object.assign(new Request('https://scotthome.xyz/', { headers:{ 'user-agent':'Mozilla/5.0' } }), { cf:{ asn:64500 } });
  const hit = score(request, '8.8.4.4', { asns:new Set([64500]) }, false, {}, null, {}, {});
  const clean = score(request, '8.8.4.4', { asns:new Set() }, false, {}, null, {}, {});
  assert.ok(hit.reasons.includes('feed:spamhaus_asn_drop'));
  assert.equal(hit.threatScore - clean.threatScore, 10);
});
