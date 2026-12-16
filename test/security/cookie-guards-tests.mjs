import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { webcrypto, createHmac } from 'node:crypto';

// The harness makes no network requests. Every Worker fetch is intercepted below.
// It runs a transformed *copy* only to replace the platform base class and expose helpers.
const here = path.dirname(fileURLToPath(import.meta.url));
const input = path.resolve(process.argv[2] || path.join(here, '../../src/worker.js'));
const reportPath = process.argv[3] ? path.resolve(process.argv[3]) : null;
const src = await fs.readFile(input, 'utf8');
const originalFetch = globalThis.fetch;
const originalRandom = Math.random;
const originalError = console.error;
if (!globalThis.crypto) globalThis.crypto = webcrypto;
const temporary = await fs.mkdtemp(path.join(os.tmpdir(), 'gateway-cookie-guards-'));
let moduleCounter = 0;
let active = null;
const testResults = [];

globalThis.fetch = async (value, init) => {
  if (!active) throw new Error('Fetch outside a test fixture');
  const req = value instanceof Request && !init ? value : new Request(value, init);
  const url = new URL(req.url);
  if (url.origin === 'https://challenges.cloudflare.com' && url.pathname === '/turnstile/v0/siteverify') {
    active.turnstile.push({ method:req.method, body:Object.fromEntries(await req.formData()) });
    if (active.turnstileFailure) throw new Error('Controlled siteverify failure');
    return Response.json(active.turnstileResult);
  }
  if (!['audit.example', 'trap.example', 'play.scotthome.xyz'].includes(url.hostname)) {
    active.unexpected.push({ url: req.url, method: req.method });
    throw new Error('Outbound network request prevented by regression harness');
  }
  const body = req.body ? Buffer.from(await req.arrayBuffer()) : Buffer.alloc(0);
  active.origin.push({ url: req.url, method: req.method, body, headers: Object.fromEntries(req.headers) });
  if (active.originFailure) throw new Error('Controlled origin failure');
  return new Response('LOCAL_ORIGIN_SENTINEL', { status: 200, headers: { 'content-type': 'text/plain' } });
};

function expose(source, names) {
  const exported = new Set();
  for (const match of source.matchAll(/export\s*\{([^}]+)\}/g)) {
    for (const chunk of match[1].split(',')) exported.add(chunk.trim().split(/\s+as\s+/)[0]);
  }
  const available = names.filter(name => new RegExp('(?:function|const|let|class)\\s+' + name + '\\b').test(source));
  const extra = available.filter(name => !exported.has(name));
  return source + (extra.length ? '\nexport { ' + extra.join(', ') + ' };\n' : '');
}

async function loadModule() {
  let source = src.replace(/import\s*\{\s*DurableObject\s*\}\s*from\s*["']cloudflare:workers["'];?/, 'class DurableObject {}');
  source = expose(source, ['makePass', 'checkPass', 'hmac', 'makeDeviceCookie', 'readDeviceCookie', 'checkHuman', 'getIdentity', 'maybeSetDeviceCookie', 'maybeInjectHuman']);
  const generated = path.join(temporary, 'worker-' + (++moduleCounter) + '.mjs');
  await fs.writeFile(generated, source);
  return import(pathToFileURL(generated).href + '?fixture=' + moduleCounter);
}

function fixture({ trap = false, originFailure = false, values = {} } = {}) {
  const f = { ae: [], d1: [], d1Reads: [], kvWrites: [], kvReads: [], rateKeys: [], origin: [], unexpected: [], logs: [], pending: [], passThrough: 0, originFailure, turnstile:[], turnstileFailure:false, turnstileResult:{success:true,hostname:'audit.example',action:'gw_challenge'} };
  active = f;
  console.error = (...args) => f.logs.push(args.map(String).join(' '));
  const storage = new Map(Object.entries({ 'config:trap-hosts': trap ? ['trap.example'] : [], ...values }));
  f.env = {
    DASH_HOST: 'dashboard.example', PRO_HOSTS: 'audit.example,trap.example,play.scotthome.xyz',
    COOKIE_SECRET: 'offline-regression-secret-not-used-in-production', TURNSTILE_SECRET:'offline-turnstile-secret', OPERATOR_EMAIL: 'operator@example.invalid',
    INTEL: {
      async get(key, type) { f.kvReads.push(key); const value = storage.has(key) ? storage.get(key) : null; return type === 'json' && typeof value === 'string' ? JSON.parse(value) : value; },
      async getWithMetadata() { return { value: new Uint32Array(0).buffer, metadata: { builtAt: Date.now() } }; },
      async put(key, value) { f.kvWrites.push({ key, value }); storage.set(key, value); }, async delete(key) { storage.delete(key); },
      async list() { return { keys: [], list_complete: true }; },
    },
    REQ: { writeDataPoint(point) { f.ae.push(point); } },
    DB: {
      prepare(sql) {
        let params = [];
        return {
          bind(...args) { assert.ok(args.every(value => value !== undefined), 'D1 bind cannot accept undefined'); params = args; return this; },
          async run() {
            const match = /INSERT\s+INTO\s+events\s*\(([^)]+)\)/i.exec(sql);
            if (match) {
              const cols = match[1].split(',').map(x => x.trim());
              assert.equal(params.length, cols.length, 'INSERT values and columns must match');
              f.d1.push(Object.fromEntries(cols.map((col, i) => [col, params[i]])));
            }
            return { success: true };
          },
          async all() { f.d1Reads.push({ sql, params }); return { results: [] }; }, async first() { return null; },
        };
      },
    },
  };
  f.ctx = { passThroughOnException() { f.passThrough++; }, waitUntil(p) { f.pending.push(Promise.resolve(p)); } };
  f.drain = async () => {
    let count = -1;
    for (let i = 0; i < 8 && count !== f.pending.length; i++) {
      count = f.pending.length;
      const results = await Promise.allSettled(f.pending);
      f.backgroundErrors = results.filter(r => r.status === 'rejected').map(r => String(r.reason));
    }
    assert.equal(f.unexpected.length, 0, 'No nonlocal fetch may be attempted');
  };
  return f;
}

function request(url = 'https://audit.example/', { method = 'GET', headers = {}, body, cf = {} } = {}) {
  const init = {
    method,
    headers: {
      'cf-connecting-ip': '198.51.100.10', 'cf-ray': 'offline-regression',
      'user-agent': 'AuditBrowser/1.0', accept: 'text/html', 'accept-language': 'en-US',
      'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document', 'sec-fetch-site': 'none', ...headers,
    },
  };
  if (body !== undefined) { init.body = body; if (body instanceof ReadableStream) init.duplex = 'half'; }
  const req = new Request(url, init);
  if (cf !== null) Object.defineProperty(req, 'cf', { value: { colo: 'IAD', country: 'US', asOrganization: 'Residential Broadband', asn: 64500, tlsVersion: 'TLSv1.3', httpProtocol: 'HTTP/2', ...cf } });
  return req;
}

function requestEvents(f) { return f.ae.filter(p => !['shadow-policy-v1', 'gateway-error-v1'].includes(p.blobs?.[18])); }
async function invoke(mod, f, req) { const res = await mod.default.fetch(req, f.env, f.ctx); await f.drain(); return res; }
async function test(name, fn) {
  try { const details = await fn(); testResults.push({ name, passed: true, details }); }
  catch (error) { testResults.push({ name, passed: false, error: error.message, stack: String(error.stack).split('\n').slice(0, 4).join('\n'), diagnostics: active ? { originCalls: active.origin.length, events: requestEvents(active).map(p => ({ path: p.blobs?.[1], action: p.blobs?.[2], ip: p.blobs?.[5] })), d1: active.d1.map(row => ({ action: row.action, detector_decision: row.detector_decision, suspicious: row.suspicious, path: row.path, ip: row.ip, origin_contacted: row.origin_contacted })) } : null }); }
  finally { Math.random = originalRandom; }
}

const clientIp = '198.51.100.10';
const invalidSecrets = [
  ['undefined', undefined], ['null', null], ['empty', ''], ['whitespace', ' \t\r\n'],
  ['false', false], ['zero', 0], ['number', 42], ['object', {}], ['array', []],
  ['boxed string', new String('offline-regression-secret-not-used-in-production')],
  ['coercion trap', { toString() { throw new Error('Secret coercion must never run'); } }],
];
const sig = (secret, message) => createHmac('sha256', secret).update(message).digest('base64url');
const future = () => Date.now() + 3600e3;
function passCookie(secret, ip = clientIp, expiry = future()) { return expiry + '.' + sig(secret, expiry + '|' + ip); }
function elevatedRequest(cookie) {
  return request('https://audit.example/', {
    headers: { accept: '*/*', 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty', ...(cookie ? { cookie } : {}) },
    cf: { botManagement: { score: 5, verifiedBot: false } },
  });
}
function verifyRequest({ body, token = 'offline-token', returnTo = '/protected?ok=1' } = {}) {
  return request('https://audit.example/__gw/verify', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: body === undefined ? new URLSearchParams({ 'cf-turnstile-response': token, return: returnTo }) : body,
  });
}
function humanRequest(body = 'offline-human-token', headers = {}) {
  return request('https://audit.example/__gw/human', { method: 'POST', headers, body });
}
function cookieValue(response, name) {
  const match = (response.headers.get('set-cookie') || '').match(new RegExp('(?:^|,\\s*)' + name + '=([^;]+)'));
  assert.ok(match, name + ' must be set');
  return match[1];
}
function assertLocalFailure(f, response, expectedStatus = 503) {
  assert.equal(response.status, expectedStatus);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal(response.headers.get('set-cookie'), null);
  assert.equal(f.turnstile.length, 0);
  assert.equal(f.origin.length, 0);
  assert.equal(f.passThrough, 0);
  assert.ok(f.ae.some(p => p.blobs?.[18] === 'gateway-error-v1'), 'Configuration failures retain error counters');
  assert.ok(f.d1.some(row => row.action === 'error' && row.origin_contacted === 0), 'Configuration failures retain local incident events');
}

try {
  await test('missing-key fabricated cookie is denied without exception or origin contact', async () => {
    const mod = await loadModule();
    const f = fixture(); delete f.env.COOKIE_SECRET;
    const res = await invoke(mod, f, elevatedRequest('gw_pass=' + future() + '.fabricated'));
    assert.equal(res.status, 403); assert.equal(f.origin.length, 0);
    assert.equal(f.ae.filter(p => p.blobs?.[18] === 'gateway-error-v1').length, 0);
  });

  await test('a non-string null key never accepts a cookie signed with literal null', async () => {
    const mod = await loadModule(); const f = fixture(); f.env.COOKIE_SECRET = null;
    const res = await invoke(mod, f, elevatedRequest('gw_pass=' + passCookie('null')));
    assert.equal(res.status, 403); assert.equal(f.origin.length, 0);
  });

  await test('all cookie readers reject every missing, blank and non-string secret without coercion', async () => {
    const mod = await loadModule(); const f = fixture();
    const exp = future();
    const cookie = 'gw_pass=' + exp + '.fabricated; gw_device=' + exp + '.nonce.fabricated; gw_human=' + exp + '.fabricated';
    for (const [label, secret] of invalidSecrets) {
      f.env.COOKIE_SECRET = secret;
      const req = request(undefined, { headers: { cookie } });
      assert.equal(await mod.checkPass(f.env, req, clientIp), false, label);
      assert.equal(await mod.checkHuman(f.env, req, clientIp), false, label);
      assert.equal(await mod.readDeviceCookie(f.env, req), '', label);
      assert.deepEqual(await mod.getIdentity(f.env, req), { key: '', confidence: 0, source: '', device: '' }, label);
    }
    assert.equal(f.origin.length + f.turnstile.length, 0);
    return { invalidSecretClasses: invalidSecrets.map(([label]) => label) };
  });

  await test('shared HMAC boundary and both cookie issuers refuse invalid secrets', async () => {
    const mod = await loadModule(); const f = fixture();
    for (const [label, secret] of invalidSecrets) {
      f.env.COOKIE_SECRET = secret;
      await assert.rejects(mod.hmac(secret, 'message'), /Cookie signing secret unavailable/, label);
      await assert.rejects(mod.makePass(f.env, clientIp), /Cookie signing secret unavailable/, label);
      await assert.rejects(mod.makeDeviceCookie(f.env), /Cookie signing secret unavailable/, label);
    }
    assert.equal(f.origin.length + f.turnstile.length, 0);
  });

  await test('invalid optional cookie binding does not interrupt ordinary low-risk origin requests', async () => {
    for (const [, secret] of invalidSecrets) {
      const mod = await loadModule(); const f = fixture(); f.env.COOKIE_SECRET = secret;
      const res = await invoke(mod, f, request(undefined, { cf: { botManagement: { score: 99, verifiedBot: false } } }));
      assert.equal(res.status, 200);
      assert.equal(await res.text(), 'LOCAL_ORIGIN_SENTINEL');
      assert.equal(f.origin.length, 1);
      assert.equal(res.headers.get('set-cookie'), null);
      assert.equal(f.turnstile.length, 0);
      assert.equal(f.ae.filter(p => p.blobs?.[18] === 'gateway-error-v1').length, 0);
    }
  });

  await test('valid clearance remains byte-compatible and IP-bound; expired and forged cookies fail', async () => {
    const mod = await loadModule(); const f = fixture();
    for (const key of [f.env.COOKIE_SECRET, '  nonblank-signing-key-with-preserved-spaces  ']) {
      f.env.COOKIE_SECRET = key;
      const old = passCookie(key);
      const fresh = await mod.makePass(f.env, clientIp);
      assert.equal(await mod.checkPass(f.env, request(undefined, { headers: { cookie: 'gw_pass=' + old } }), clientIp), true);
      const [exp, signature] = fresh.split('.');
      assert.equal(signature, sig(key, exp + '|' + clientIp));
      for (const [value, ip] of [[fresh, '198.51.100.11'], [passCookie(key, clientIp, Date.now() - 1000), clientIp], [exp + '.fabricated', clientIp]]) {
        assert.equal(await mod.checkPass(f.env, request(undefined, { headers: { cookie: 'gw_pass=' + value } }), ip), false);
      }
    }
  });

  await test('valid clearance still permits elevated non-navigation request through normal policy', async () => {
    const mod = await loadModule(); const f = fixture();
    const res = await invoke(mod, f, elevatedRequest('gw_pass=' + passCookie(f.env.COOKIE_SECRET)));
    assert.equal(res.status, 200); assert.equal(f.origin.length, 1);
    assert.equal(requestEvents(f).at(-1).blobs[2], 'pass');
  });

  await test('configured verification rejects every invalid cookie secret before Turnstile or origin', async () => {
    for (const [, secret] of invalidSecrets) {
      const mod = await loadModule(); const f = fixture(); f.env.COOKIE_SECRET = secret;
      const res = await invoke(mod, f, verifyRequest());
      assertLocalFailure(f, res);
    }
  });

  await test('configured verification rejects missing or invalid Turnstile secret before external verification', async () => {
    for (const [, secret] of invalidSecrets) {
      const mod = await loadModule(); const f = fixture(); f.env.TURNSTILE_SECRET = secret;
      assertLocalFailure(f, await invoke(mod, f, verifyRequest()));
    }
  });

  await test('valid verification issues usable protected clearance and logs verified only after signing', async () => {
    const mod = await loadModule(); const f = fixture();
    const res = await invoke(mod, f, verifyRequest());
    assert.equal(res.status, 303); assert.equal(res.headers.get('location'), '/protected?ok=1');
    assert.equal(res.headers.get('cache-control'), 'no-store');
    assert.match(res.headers.get('set-cookie'), /; Path=\/; Max-Age=21600; Secure; HttpOnly; SameSite=Lax$/);
    const pass = cookieValue(res, 'gw_pass');
    assert.equal(await mod.checkPass(f.env, request(undefined, { headers: { cookie: 'gw_pass=' + pass } }), clientIp), true);
    assert.equal(f.turnstile.length, 1); assert.equal(f.origin.length, 0);
    assert.deepEqual(f.turnstile[0], { method: 'POST', body: { secret: f.env.TURNSTILE_SECRET, response: 'offline-token', remoteip: clientIp } });
    assert.deepEqual(requestEvents(f).filter(p => p.blobs[2] === 'verified').map(p => p.blobs[1]), ['/protected']);
    assert.deepEqual(f.d1.filter(event => event.action === 'verified').map(event => event.path), ['/protected']);
  });

  await test('verification keeps hostname/action checks and safe redirect behavior', async () => {
    for (const result of [{ success: false }, { success: true, hostname: 'other.example', action: 'gw_challenge' }, { success: true, hostname: 'audit.example', action: 'gw_human' }]) {
      const mod = await loadModule(); const f = fixture(); f.turnstileResult = result;
      const res = await invoke(mod, f, verifyRequest({ returnTo: 'https://attacker.example/' }));
      assert.equal(res.status, 303); assert.equal(res.headers.get('location'), '/');
      assert.equal(res.headers.get('set-cookie'), null); assert.equal(f.origin.length, 0);
      assert.equal(requestEvents(f).filter(p => p.blobs[2] === 'verified').length, 0);
    }
  });

  await test('verification retains token/body bounds and unavailable-service rejection', async () => {
    for (const [options, expected] of [[{ token: '' }, 400], [{ token: 'x'.repeat(2049) }, 400], [{ body: 'x'.repeat(8193) }, 413]]) {
      const mod = await loadModule(); const f = fixture();
      const res = await invoke(mod, f, verifyRequest(options));
      assert.equal(res.status, expected); assert.equal(f.turnstile.length, 0); assert.equal(f.origin.length, 0);
      assert.equal(res.headers.get('set-cookie'), null);
    }
    const mod = await loadModule(); const f = fixture(); f.turnstileFailure = true;
    const res = await invoke(mod, f, verifyRequest());
    assert.equal(res.status, 503); assert.equal(f.turnstile.length, 1); assert.equal(f.origin.length, 0);
    assert.equal(res.headers.get('set-cookie'), null);
  });

  await test('signing failure after valid Turnstile never records solved clearance or reaches origin', async () => {
    const mod = await loadModule(); const f = fixture();
    const originalSign = crypto.subtle.sign;
    crypto.subtle.sign = async () => { throw new Error('Controlled signing failure'); };
    let res;
    try { res = await invoke(mod, f, verifyRequest()); } finally { crypto.subtle.sign = originalSign; }
    assert.equal(res.status, 503); assert.equal(f.turnstile.length, 1); assert.equal(f.origin.length, 0);
    assert.equal(res.headers.get('set-cookie'), null);
    assert.equal(requestEvents(f).filter(p => p.blobs[2] === 'verified').length, 0);
    assert.ok(f.ae.some(p => p.blobs?.[18] === 'gateway-error-v1'));
  });

  await test('disabled optional human verification remains a local 204 without cookie secret', async () => {
    for (const secret of [undefined, null, '', false, 0]) {
      const mod = await loadModule(); const f = fixture();
      delete f.env.COOKIE_SECRET; f.env.TURNSTILE_INVISIBLE_SECRET = secret;
      const res = await invoke(mod, f, humanRequest());
      assert.equal(res.status, 204); assert.equal(res.headers.get('set-cookie'), null);
      assert.equal(f.turnstile.length + f.origin.length, 0);
      assert.equal(f.ae.filter(p => p.blobs?.[18] === 'gateway-error-v1').length, 0);
    }
  });

  await test('enabled optional human verification rejects invalid cookie and invisible secrets before Turnstile', async () => {
    for (const [, secret] of invalidSecrets) {
      const mod = await loadModule(); const f = fixture();
      f.env.TURNSTILE_INVISIBLE_SECRET = 'offline-invisible-secret'; f.env.COOKIE_SECRET = secret;
      assertLocalFailure(f, await invoke(mod, f, humanRequest()));
    }
    for (const [, secret] of invalidSecrets.filter(([, value]) => Boolean(value))) {
      const mod = await loadModule(); const f = fixture(); f.env.TURNSTILE_INVISIBLE_SECRET = secret;
      assertLocalFailure(f, await invoke(mod, f, humanRequest()));
    }
  });

  await test('valid invisible verification issues IP-bound human cookie; action mismatch remains rejected', async () => {
    const mod = await loadModule(); const f = fixture();
    f.env.TURNSTILE_INVISIBLE_SECRET = 'offline-invisible-secret'; f.turnstileResult.action = 'gw_human';
    const res = await invoke(mod, f, humanRequest());
    assert.equal(res.status, 204); assert.equal(res.headers.get('cache-control'), 'no-store');
    assert.match(res.headers.get('set-cookie'), /; Path=\/; Max-Age=86400; Secure; HttpOnly; SameSite=Lax$/);
    const human = cookieValue(res, 'gw_human');
    const req = request(undefined, { headers: { cookie: 'gw_human=' + human } });
    assert.equal(await mod.checkHuman(f.env, req, clientIp), true);
    assert.equal(await mod.checkHuman(f.env, req, '198.51.100.11'), false);
    assert.equal(f.turnstile.length, 1); assert.equal(f.origin.length, 0);
    const bad = fixture(); bad.env.TURNSTILE_INVISIBLE_SECRET = 'offline-invisible-secret';
    const rejected = await invoke(mod, bad, humanRequest());
    assert.equal(rejected.status, 403); assert.equal(rejected.headers.get('set-cookie'), null);
    assert.equal(bad.origin.length, 0);
  });

  await test('device issuance and identity preserve valid behavior and reject invalid secrets', async () => {
    const mod = await loadModule(); const f = fixture(); const req = request();
    for (const [, secret] of invalidSecrets) {
      f.env.COOKIE_SECRET = secret;
      const response = new Response('ok', { status: 200 });
      assert.equal(await mod.maybeSetDeviceCookie(f.env, req, response, 'allow', true, ''), response);
      assert.equal(response.headers.get('set-cookie'), null);
    }
    f.env.COOKIE_SECRET = 'offline-device-secret';
    const response = await mod.maybeSetDeviceCookie(f.env, req, new Response('ok', { status: 200, headers: { 'x-test': 'preserved' } }), 'allow', true, '');
    assert.equal(response.status, 200); assert.equal(await response.text(), 'ok');
    assert.equal(response.headers.get('x-test'), 'preserved');
    const device = cookieValue(response, 'gw_device');
    const withDevice = request(undefined, { headers: { cookie: 'gw_device=' + device } });
    assert.equal(await mod.readDeviceCookie(f.env, withDevice), device);
    const identity = await mod.getIdentity(f.env, withDevice);
    assert.equal(identity.confidence, 85); assert.equal(identity.key.length, 32); assert.equal(identity.device, device);
    assert.equal(identity.key, sig(f.env.COOKIE_SECRET, 'site-device|audit.example|' + device.split('.')[1]).slice(0, 32));
    assert.equal(f.turnstile.length + f.origin.length, 0);
  });

  await test('device cookies remain compatible and expired/forged devices do not bind identity', async () => {
    const mod = await loadModule(); const f = fixture();
    const expiry = future(); const nonce = 'signed-device-control';
    const device = expiry + '.' + nonce + '.' + sig(f.env.COOKIE_SECRET, expiry + '|' + nonce);
    assert.equal(await mod.readDeviceCookie(f.env, request(undefined, { headers: { cookie: 'gw_device=' + device } })), device);
    const fresh = await mod.makeDeviceCookie(f.env);
    const parts = fresh.split('.');
    assert.equal(parts[2], sig(f.env.COOKIE_SECRET, parts[0] + '|' + parts[1]));
    const old = Date.now() - 1000;
    for (const value of [future() + '.nonce.fabricated', old + '.nonce.' + sig(f.env.COOKIE_SECRET, old + '|nonce')]) {
      const req = request(undefined, { headers: { cookie: 'gw_device=' + value } });
      assert.equal(await mod.readDeviceCookie(f.env, req), '');
      assert.equal((await mod.getIdentity(f.env, req)).key, '');
    }
  });

  await test('human cookies retain device binding and reject forged/expired signatures', async () => {
    const mod = await loadModule(); const f = fixture();
    f.env.TURNSTILE_INVISIBLE_SECRET = 'offline-invisible-secret'; f.turnstileResult.action = 'gw_human';
    const device = await mod.makeDeviceCookie(f.env);
    const res = await invoke(mod, f, humanRequest('offline-human-token', { cookie: 'gw_device=' + device }));
    const human = cookieValue(res, 'gw_human');
    const req = request(undefined, { headers: { cookie: 'gw_device=' + device + '; gw_human=' + human } });
    assert.equal(await mod.checkHuman(f.env, req, clientIp), true);
    assert.equal(await mod.checkHuman(f.env, request(undefined, { headers: { cookie: 'gw_human=' + human } }), clientIp), false);
    const old = Date.now() - 1000;
    for (const value of [future() + '.fabricated', old + '.' + sig(f.env.COOKIE_SECRET, 'human|' + old + '|ip:' + clientIp)]) {
      assert.equal(await mod.checkHuman(f.env, request(undefined, { headers: { cookie: 'gw_human=' + value } }), clientIp), false);
    }
  });

  await test('human script injection skips unavailable optional configuration and preserves valid setup', async () => {
    const mod = await loadModule(); const f = fixture(); const req = request();
    f.env.TURNSTILE_INVISIBLE_SITEKEY = 'offline-sitekey'; f.env.TURNSTILE_INVISIBLE_SECRET = 'offline-invisible-secret';
    for (const [, secret] of invalidSecrets) {
      f.env.COOKIE_SECRET = secret;
      const response = new Response('<body>ok</body>', { headers: { 'content-type': 'text/html' } });
      assert.equal(mod.maybeInjectHuman(f.env, req, response, true, false), response);
    }
    f.env.COOKIE_SECRET = 'offline-cookie-secret';
    for (const [, secret] of invalidSecrets) {
      f.env.TURNSTILE_INVISIBLE_SECRET = secret;
      const response = new Response('<body>ok</body>', { headers: { 'content-type': 'text/html' } });
      assert.equal(mod.maybeInjectHuman(f.env, req, response, true, false), response);
    }
    const originalRewriter = globalThis.HTMLRewriter; const appended = [];
    globalThis.HTMLRewriter = class {
      on(selector, handlers) { assert.equal(selector, 'body'); handlers.element({ append(text, options) { appended.push({ text, options }); } }); return this; }
      transform(response) { return response; }
    };
    try {
      f.env.TURNSTILE_INVISIBLE_SECRET = 'offline-invisible-secret';
      const response = new Response('<body>ok</body>', { headers: { 'content-type': 'text/html' } });
      assert.equal(mod.maybeInjectHuman(f.env, req, response, true, false), response);
      assert.equal(appended.length, 1); assert.match(appended[0].text, /gw_human/); assert.equal(appended[0].options.html, true);
    } finally {
      if (originalRewriter === undefined) delete globalThis.HTMLRewriter; else globalThis.HTMLRewriter = originalRewriter;
    }
  });
} finally {
  globalThis.fetch = originalFetch; Math.random = originalRandom; console.error = originalError;
  await fs.rm(temporary, { recursive: true, force: true });
}
const report = { input, offlineOnly: true, passed: testResults.filter(t => t.passed).length, failed: testResults.filter(t => !t.passed).length, tests: testResults };
if (reportPath) await fs.writeFile(reportPath, JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify(report, null, 2));
if (report.failed) process.exitCode = 1;

