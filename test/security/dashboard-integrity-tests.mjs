import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createHash, webcrypto } from 'node:crypto';

// Offline regression harness. No fixture HTML or scripts are executed.
// Only copies of Worker modules are transformed to replace the platform base class,
// expose the loader, and (in rendering-only tests) substitute an authenticated actor.
const here = path.dirname(fileURLToPath(import.meta.url));
const input = path.resolve(process.argv[2] || path.join(here, '../../src/worker.js'));
const fixtureDir = path.resolve(process.argv[3] || path.join(here, 'fixtures'));
const reportPath = process.argv[4] ? path.resolve(process.argv[4]) : null;
const candidateSource = await fs.readFile(input, 'utf8');
const digest = value => createHash('sha256').update(value).digest('hex');
const expected = new Map();
for (const [prefix, count] of [['dashcc', 5], ['daship', 3]]) {
  for (let i = 0; i < count; i++) {
    const value = await fs.readFile(path.join(fixtureDir, `${prefix}-${i}.html`), 'utf8');
    assert.ok(value.endsWith('\n'), 'Fixture must have its documented transport newline');
    expected.set(`${prefix}:${i}`, value.slice(0, -1));
  }
}
const keys = [...expected.keys()];
const mainKeys = keys.slice(0, 5), overlayKeys = keys.slice(5);
const originalFetch = globalThis.fetch, originalError = console.error, originalNow = Date.now;
const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'gateway-dashboard-integrity-'));
const results = [], logs = [], attemptedFetches = [];
let moduleCounter = 0, now = originalNow();
if (!globalThis.crypto) globalThis.crypto = webcrypto;
Date.now = () => now;
console.error = (...args) => logs.push(args.map(String).join(' '));
globalThis.fetch = async (value) => {
  attemptedFetches.push(String(value instanceof Request ? value.url : value));
  throw new Error('Network disabled by dashboard-integrity regression harness');
};

async function loadModule({ renderAuth = false } = {}) {
  let source = candidateSource.replace(
    /import\s*\{\s*DurableObject\s*\}\s*from\s*["']cloudflare:workers["'];?/,
    'class DurableObject {}',
  );
  if (renderAuth) {
    const target = 'const actor = await verifyAccessJWT(request);';
    assert.equal(source.split(target).length, 2, 'Render fixture must alter exactly one auth call');
    source = source.replace(target, 'const actor = {email:"operator@example.invalid"};');
  }
  source += '\nexport { loadDashCC, dashboard, DASH, DASH_FRAGMENT_SHA256 };\n';
  const generated = path.join(tempDir, `worker-${++moduleCounter}.mjs`);
  await fs.writeFile(generated, source);
  return import(pathToFileURL(generated).href);
}

function fixture(values = expected, { throwsFor } = {}) {
  const storage = new Map(values), reads = [], writes = [], pending = [];
  return {
    storage, reads, writes, pending,
    env: {
      DASH_HOST: 'dashboard.example', OPERATOR_EMAIL: 'operator@example.invalid',
      INTEL: {
        async get(key) {
          reads.push(key);
          if (key === throwsFor) throw new Error('INERT_UNTRUSTED_KV_ERROR_DETAIL');
          return storage.has(key) ? storage.get(key) : null;
        },
        async put(key, value, opts) { writes.push({ key, value, opts }); },
      },
    },
    ctx: { waitUntil(promise) { pending.push(Promise.resolve(promise)); } },
    async drain() { await Promise.all(pending); },
  };
}

function request(route = '/') {
  const req = new Request(`https://dashboard.example${route}`, {
    headers: { 'cf-connecting-ip': '198.51.100.10', 'cf-ray': 'offline-dashboard-test', 'user-agent': 'AuditBrowser/1.0' },
  });
  Object.defineProperty(req, 'cf', { value: { colo: 'IAD', asn: 64501, httpProtocol: 'HTTP/2', country: 'US' } });
  return req;
}

function compileScriptsOnly(html) {
  const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\b[^>]*>/gi)]
    .filter(m => !/\bsrc=/.test(m[1]) && !/application\/ld\+json|application\/json/.test(m[1]));
  assert.ok(scripts.length > 0, 'Rendered dashboard should contain scripts');
  scripts.forEach((m, i) => new vm.Script(m[2], { filename: `dashboard-script-${i}.js` }));
  return scripts.length;
}

async function render(mod, f, route = '/') {
  const response = await mod.dashboard(request(route), f.env, f.ctx);
  const html = await response.text();
  await f.drain();
  return { response, html };
}

async function test(name, run) {
  try {
    const details = await run();
    results.push({ name, passed: true, details });
  } catch (error) {
    results.push({ name, passed: false, error: error.message, stack: error.stack });
  }
}

try {
  await test('manifest matches each exact approved fixture fragment', async () => {
    const mod = await loadModule();
    assert.ok(Object.isFrozen(mod.DASH_FRAGMENT_SHA256));
    assert.deepEqual(Object.keys(mod.DASH_FRAGMENT_SHA256), keys);
    for (const [key, value] of expected) assert.equal(mod.DASH_FRAGMENT_SHA256[key], digest(value));
    return { fragments: keys.length };
  });

  await test('complete approved dashboard loads and compiles its scripts', async () => {
    const mod = await loadModule(), f = fixture();
    const html = await mod.loadDashCC(f.env);
    assert.equal(typeof html, 'string');
    assert.deepEqual(f.reads, keys);
    assert.ok(html.startsWith('<!doctype') && html.trimEnd().endsWith('</html>'));
    return { bytes: Buffer.byteLength(html), sha256: digest(html), scriptsCompiled: compileScriptsOnly(html) };
  });

  await test('single-byte mutations in every main and overlay fragment are rejected', async () => {
    for (const key of keys) {
      const mod = await loadModule(), f = fixture();
      const value = f.storage.get(key), at = Math.floor(value.length / 2);
      f.storage.set(key, value.slice(0, at) + (value[at] === 'A' ? 'B' : 'A') + value.slice(at + 1));
      assert.equal(await mod.loadDashCC(f.env), null, key);
    }
    return { mainFragments: mainKeys.length, overlayFragments: overlayKeys.length };
  });

  await test('every missing fragment causes fallback without partial custom HTML', async () => {
    for (const key of keys) {
      const mod = await loadModule(), f = fixture();
      f.storage.delete(key);
      assert.equal(await mod.loadDashCC(f.env), null, key);
    }
    return { missingCases: keys.length };
  });

  await test('non-string values cannot be coerced into trusted HTML', async () => {
    let coercions = 0;
    for (const invalid of [undefined, 42, {}, { toString() { coercions++; return expected.get('dashcc:0'); } }]) {
      const mod = await loadModule(), f = fixture();
      f.storage.set('dashcc:0', invalid);
      assert.equal(await mod.loadDashCC(f.env), null);
    }
    assert.equal(coercions, 0);
    return { invalidTypesRejected: 4, attackerCoercionsExecuted: coercions };
  });

  await test('reordered main and overlay chunks fail their key-specific hashes', async () => {
    for (const [a, b] of [['dashcc:1', 'dashcc:2'], ['daship:0', 'daship:1'], ['dashcc:1', 'daship:1']]) {
      const mod = await loadModule(), f = fixture();
      [f.storage.get(a), f.storage.get(b)].forEach((value, i) => f.storage.set([b, a][i], value));
      assert.equal(await mod.loadDashCC(f.env), null);
    }
    return { reorderedPairsRejected: 3 };
  });

  await test('changed fragment boundaries fail even when concatenated bytes are identical', async () => {
    for (const group of [mainKeys, overlayKeys]) {
      const mod = await loadModule(), f = fixture(), [a, b] = group;
      const before = group.map(key => f.storage.get(key)).join('');
      const aValue = f.storage.get(a), bValue = f.storage.get(b);
      f.storage.set(a, aValue.slice(0, -1));
      f.storage.set(b, aValue.slice(-1) + bValue);
      assert.equal(group.map(key => f.storage.get(key)).join(''), before);
      assert.equal(await mod.loadDashCC(f.env), null);
    }
    return { unchangedConcatenationsRejected: 2 };
  });

  await test('unexpected newlines or whitespace are hashed without trimming', async () => {
    for (const key of ['dashcc:4', 'daship:2']) {
      for (const suffix of ['\n', ' ']) {
        const mod = await loadModule(), f = fixture();
        f.storage.set(key, f.storage.get(key) + suffix);
        assert.equal(await mod.loadDashCC(f.env), null);
      }
    }
    return { whitespaceChangesRejected: 4 };
  });

  await test('KV read failure returns trusted built-in dashboard and generic diagnostic', async () => {
    const mod = await loadModule({ renderAuth: true });
    const expectedFallback = await render(mod, fixture(), '/classic');
    const beforeLogs = logs.length;
    const f = fixture(expected, { throwsFor: 'daship:1' });
    const actual = await render(mod, f);
    assert.equal(actual.response.status, 200);
    assert.equal(actual.html, expectedFallback.html);
    assert.ok(!actual.html.includes('INERT_UNTRUSTED_KV_ERROR_DETAIL'));
    assert.deepEqual(logs.slice(beforeLogs), ['dashboard fragments unavailable or failed integrity validation']);
    assert.equal(actual.response.headers.get('cache-control'), 'no-store');
    return { status: actual.response.status, scriptsCompiled: compileScriptsOnly(actual.html), untrustedErrorReflected: false };
  });

  await test('tamper falls back through the authenticated route without serving marker bytes', async () => {
    const mod = await loadModule({ renderAuth: true });
    const trustedFallback = await render(mod, fixture(), '/classic');
    const f = fixture(), marker = '<script>/* INERT_ROUTE_TAMPER_MARKER */</script>';
    f.storage.set('daship:2', f.storage.get('daship:2') + marker);
    const actual = await render(mod, f);
    assert.equal(actual.response.status, 200);
    assert.equal(actual.html, trustedFallback.html);
    assert.ok(!actual.html.includes(marker));
    return { status: actual.response.status, markerServed: false, scriptsCompiled: compileScriptsOnly(actual.html) };
  });

  await test('verified warm cache is safe; expired corrupt reload clears it and can recover', async () => {
    const mod = await loadModule(), f = fixture();
    const approved = await mod.loadDashCC(f.env);
    assert.equal(f.reads.length, 8);
    f.storage.set('daship:2', f.storage.get('daship:2') + 'INERT_CACHE_TAMPER');
    now += 59000;
    assert.equal(await mod.loadDashCC(f.env), approved);
    assert.equal(f.reads.length, 8, 'Warm response must use only already-verified bytes');
    now += 1001;
    assert.equal(await mod.loadDashCC(f.env), null);
    assert.equal(f.reads.length, 16);
    assert.equal(await mod.loadDashCC(f.env), null);
    assert.equal(f.reads.length, 24, 'Failed reload must not renew or retain expired custom cache');
    f.storage.set('daship:2', expected.get('daship:2'));
    assert.equal(await mod.loadDashCC(f.env), approved);
    assert.equal(f.reads.length, 32);
    return { warmCacheVerified: true, expiredTamperRejected: true, recovery: true };
  });

  await test('cold failed load does not poison recovery or trust a KV-supplied manifest', async () => {
    const mod = await loadModule(), f = fixture();
    const tampered = expected.get('dashcc:1') + 'INERT_WRITER_CONTROLLED_MANIFEST';
    f.storage.set('dashcc:1', tampered);
    f.storage.set('dash:manifest', JSON.stringify({ 'dashcc:1': digest(tampered) }));
    assert.equal(await mod.loadDashCC(f.env), null);
    assert.ok(!f.reads.includes('dash:manifest'));
    f.storage.set('dashcc:1', expected.get('dashcc:1'));
    assert.equal(typeof await mod.loadDashCC(f.env), 'string');
    return { mutableManifestIgnored: true, validRecovery: true };
  });

  await test('authenticated legitimate dashboard includes custom HTML and working script syntax', async () => {
    const mod = await loadModule({ renderAuth: true });
    const after = await render(mod, fixture());
    const fallback = await render(mod, fixture(), '/classic');
    assert.equal(after.response.status, 200);
    assert.notEqual(after.html, fallback.html);
    for (const marker of ['Threat Gateway health', 'Public app protection controls', 'Shadow policy comparison']) {
      assert.ok(after.html.includes(marker), marker);
    }
    assert.equal(after.response.headers.get('cache-control'), 'no-store');
    return { bytes: Buffer.byteLength(after.html), scriptsCompiled: compileScriptsOnly(after.html) };
  });

  await test('classic dashboard never reads executable KV fragments', async () => {
    const mod = await loadModule({ renderAuth: true }), f = fixture(new Map());
    const result = await render(mod, f, '/classic');
    assert.equal(result.response.status, 200);
    assert.equal(f.reads.length, 0);
    return { status: result.response.status, fragmentReads: 0, scriptsCompiled: compileScriptsOnly(result.html) };
  });

  await test('unauthenticated route remains forbidden before any dashboard fragment read', async () => {
    const mod = await loadModule(), f = fixture();
    const result = await render(mod, f);
    assert.equal(result.response.status, 403);
    assert.equal(result.html, 'Forbidden');
    assert.equal(f.reads.length, 0);
    assert.equal(f.writes.length, 0);
    return { status: result.response.status, fragmentReads: 0, writes: 0 };
  });

  await test('all scenarios made zero network attempts', async () => {
    assert.deepEqual(attemptedFetches, []);
    return { networkAttempts: 0, fixtureScriptsExecuted: 0 };
  });
} finally {
  globalThis.fetch = originalFetch;
  console.error = originalError;
  Date.now = originalNow;
  await fs.rm(tempDir, { recursive: true, force: true });
}

const report = {
  source: input, sourceSha256: digest(candidateSource), checkedAt: new Date().toISOString(),
  passed: results.filter(result => result.passed).length,
  failed: results.filter(result => !result.passed).length,
  tests: results,
  limits: ['All KV, auth-rendering actors and background writes are mocked.', 'HTML scripts are syntax-compiled only, never executed.', 'No anonymous KV-write path is claimed.'],
};
if (reportPath) await fs.writeFile(reportPath, JSON.stringify(report, null, 2) + '\n');
for (const test of results) console.log((test.passed ? 'PASS ' : 'FAIL ') + test.name + (test.passed ? '' : ': ' + test.error));
console.log(JSON.stringify({ suite: 'dashboard-integrity', total: results.length, passed: report.passed, failed: report.failed }));
if (report.failed) process.exitCode = 1;
