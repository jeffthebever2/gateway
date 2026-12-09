import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const copy = join(mkdtempSync(join(tmpdir(), 'ai-')), 'worker.mjs');
const source = readFileSync(new URL('../src/worker.js', import.meta.url), 'utf8').replace(/^import \{ DurableObject \} from "cloudflare:workers";/m, 'class DurableObject {}');
writeFileSync(copy, source + '\nexport { meteredAI };\n');
const { meteredAI, RateLimiter } = await import(pathToFileURL(copy));

test('AI stops before the included daily allowance and never runs without a counter', async () => {
  const store = new Map();
  const storage = { get: async (k) => structuredClone(store.get(k)), put: async (k, v) => void store.set(k, structuredClone(v)), transaction: (fn) => fn(storage) };
  const gate = Object.assign(Object.create(RateLimiter.prototype), { ctx:{ storage } });
  const calls = [];
  const env = { AI:{ run: async (model, args) => calls.push(args) }, RATE:{ idFromName: (n) => n, get: () => gate } };
  const args = { max_tokens:5000, messages:[{ role:'user', content:'x'.repeat(9000) }] };
  for (const category of ['critical', 'emerging', 'dashboard'])
    for (let i = 0; i < 100; i++) await meteredAI(env, category, args).catch(() => {});
  assert.equal(calls.length, 90);
  assert.equal(calls[0].max_tokens, 200);
  assert.equal(calls[0].messages[0].content.length, 4000);
  await assert.rejects(meteredAI({ AI:env.AI }, 'dashboard', args), /unavailable/);
});
