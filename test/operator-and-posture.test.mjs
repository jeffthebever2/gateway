import { test } from 'node:test';
import assert from 'node:assert/strict';
import gateway, { overnightMode, allowedCountrySet, score, runSecuritySelfTest, buildIndex } from '../src/worker.js';
import { readFileSync } from 'node:fs';

const ISSUER = 'https://team.example.cloudflareaccess.com';
const OPERATOR = 'owner@example.com';
const TRAP = 'trap.example';
const keys = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
const otherKeys = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
const jwk = { ...(await crypto.subtle.exportKey('jwk', keys.publicKey)), kid: 'k1' };
const b64 = (v) => Buffer.from(typeof v === 'string' ? v : JSON.stringify(v)).toString('base64url');
async function token({ email = OPERATOR, aud = 'a'.repeat(64), iss = ISSUER, exp = Math.floor(Date.now() / 1000) + 600, key = keys.privateKey } = {}) {
  const head = b64({ alg: 'RS256', kid: 'k1', typ: 'JWT' }), body = b64({ email, aud: [aud], iss, exp });
  const sig = await crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, key, new TextEncoder().encode(head + '.' + body));
  return head + '.' + body + '.' + Buffer.from(sig).toString('base64url');
}

function harness() {
  const kv = new Map([['config:trap-hosts', JSON.stringify([TRAP])]]);
  const deleted = [], origin = [];
  const INTEL = {
    get: async (k, t) => kv.has(k) ? (t === 'json' ? JSON.parse(kv.get(k)) : kv.get(k)) : null,
    put: async (k, v) => void kv.set(k, v), delete: async (k) => { deleted.push(k); kv.delete(k); }, list: async () => ({ keys: [] }),
  };
  globalThis.fetch = async (input, init) => {
    const r = input instanceof Request && !init ? input : new Request(input, init);
    if (r.url === ISSUER + '/cdn-cgi/access/certs') return Response.json({ keys: [jwk] });
    origin.push(r.method + ' ' + r.url);
    return new Response('origin', { status: 200 });
  };
  const env = { INTEL, COOKIE_SECRET: 'k'.repeat(40), DASH_HOST: 'gw.example', OPERATOR_EMAIL: OPERATOR, ACCESS_ISSUER: ISSUER };
  const send = async (url, { country = 'US', headers = {}, method = 'GET', body, ip = '203.0.113.60' } = {}) => {
    const request = new Request(url, { method, body, headers: { 'cf-connecting-ip': ip, ...headers } });
    Object.defineProperty(request, 'cf', { value: { country, colo: 'ORD', asn: 64500, httpProtocol: 'HTTP/2', tlsVersion: 'TLSv1.3' } });
    const waiting = [];
    const response = await gateway.fetch(request, env, { waitUntil: (p) => waiting.push(p), passThroughOnException() {} });
    await Promise.allSettled(waiting);
    return response;
  };
  return { kv, deleted, origin, send };
}
const browser = { 'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36', accept: 'text/html', 'accept-language': 'en-US', 'sec-fetch-mode': 'navigate' };

test('normal sites are US-only, trap hosts stay open to everyone', async () => {
  const h = harness();
  const abroad = await h.send('https://app.example/', { country: 'DE', headers: browser });
  assert.equal(abroad.status, 403);
  assert.deepEqual(h.origin, []);
  const torUnknown = await h.send('https://app.example/', { country: 'T1', headers: browser });
  assert.equal(torUnknown.status, 403);
  const trap = await h.send('https://' + TRAP + '/', { country: 'DE', headers: browser });
  assert.notEqual(trap.status, 403, 'a trap host is not closed by country');
  assert.deepEqual(h.origin, [], 'trap hosts never reach an origin');
});

test('a signed Access session for the operator reaches their own app, even where strangers are blocked', async () => {
  const h = harness();
  h.kv.set('auto:203.0.113.60', JSON.stringify({ until: Date.now() + 3600e3, why: 'false positive' }));
  const jwt = await token();
  // An editor saving a file: a JSON POST from abroad that would be blocked for anyone else.
  const r = await h.send('https://code.example/api/save', { method: 'POST', country: 'DE', body: '{"a":1}',
    headers: { 'user-agent': 'Mozilla/5.0', 'content-type': 'application/json', 'cf-access-jwt-assertion': jwt } });
  assert.equal(r.status, 200);
  assert.deepEqual(h.origin, ['POST https://code.example/api/save']);
  assert.ok(h.deleted.includes('auto:203.0.113.60'), 'the automatic block on the operator address is lifted');
});

test('other people, forged or expired tokens get no operator pass', async () => {
  const h = harness();
  const cases = [
    await token({ email: 'someone@example.com' }),
    await token({ key: otherKeys.privateKey }),
    await token({ exp: Math.floor(Date.now() / 1000) - 5 }),
    await token({ iss: 'https://evil.example' }),
    'not.a.token-but-long-enough-to-look-like-one-xxxxxxxx',
  ];
  for (const jwt of cases) {
    const r = await h.send('https://code.example/api/save', { method: 'POST', country: 'DE', body: '{"a":1}',
      headers: { 'user-agent': 'Mozilla/5.0', 'content-type': 'application/json', 'cf-access-jwt-assertion': jwt } });
    assert.equal(r.status, 403);
  }
  assert.deepEqual(h.origin, []);
});

test('overnight strict mode follows the operator clock and settings', () => {
  // 08:00 UTC is 03:00 in Louisville in December; 18:00 UTC is 13:00.
  assert.ok(overnightMode({}, new Date('2026-12-12T08:00:00Z')));
  assert.equal(overnightMode({}, new Date('2026-12-12T18:00:00Z')), null);
  assert.equal(overnightMode({ night: { off: true } }, new Date('2026-12-12T08:00:00Z')), null);
  assert.ok(overnightMode({ night: { start: 22, end: 6 } }, new Date('2026-12-12T04:00:00Z')), 'a window that wraps midnight');
  assert.equal(overnightMode({ night: { start: 22, end: 6 } }, new Date('2026-12-12T13:00:00Z')), null);
});

test('country policy defaults to US and can be adjusted or switched off', () => {
  assert.deepEqual([...allowedCountrySet({})], ['US']);
  assert.deepEqual([...allowedCountrySet({ allowCountries: ['us', 'ca', 'bad!'] })], ['US', 'CA']);
  assert.equal(allowedCountrySet({ countryPolicy: 'off' }), null);
});

test('a VPN, proxy or Tor feed hit is enough for a check', () => {
  const req = { method: 'GET', url: 'https://app.example/', headers: new Headers(browser), cf: { country: 'US', asOrganization: 'Charter Communications Inc', tlsVersion: 'TLSv1.3' } };
  // Find the Tor exit feed's bit the same way the worker orders its feeds.
  const src = readFileSync(new URL('../src/worker.js', import.meta.url), 'utf8');
  const feedIds = [...src.slice(src.indexOf('const FEEDS = ['), src.indexOf('];', src.indexOf('const FEEDS = ['))).matchAll(/\{ id: "([^"]+)"/g)].map((m) => m[1]);
  const bit = feedIds.indexOf('tor_exit');
  assert.ok(bit >= 0);
  const ipInt = (198 << 24 >>> 0) + (51 << 16) + (100 << 8) + 7;
  const perFeed = []; perFeed[bit] = [ipInt, ipInt];
  const index = { v4: buildIndex(perFeed).index };
  const plain = score(req, '198.51.100.7', null, false, {});
  assert.ok(plain.score < 25, 'a clean home browser is let in');
  const viaTor = score(req, '198.51.100.7', index, false, {});
  assert.ok(viaTor.score >= 25 && viaTor.score < 70, 'the same browser through Tor is checked: ' + viaTor.score);
  const self = runSecuritySelfTest();
  assert.equal(self.summary.passed, self.summary.total, JSON.stringify(self.results.filter((r) => !r.passed)));
});

test('app files in a dot folder are not probes, but secret dot folders still are', async () => {
  const { isDotFolderAsset, requestEvidence } = await import('../src/worker.js');
  const ok = (p, m = 'GET') => isDotFolderAsset([p], p, m);
  for (const p of ['/.cpr/w/util.js', '/.cpr/w/baguettebox.js', '/.cpr/w/browser.css', '/.static/img/logo.svg']) assert.equal(ok(p), true, p);
  for (const p of ['/.git/config', '/.git/assets/x.js', '/.env.js', '/.aws/credentials', '/.vscode/sftp.json', '/.cpr/w/util.php', '/.well-known/x.js']) assert.equal(ok(p), false, p);
  assert.equal(ok('/.cpr/w/util.js', 'POST'), false);
  assert.equal(isDotFolderAsset(['/.git/x.js'], '/%2egit/x.js', 'GET'), false);
  assert.equal(requestEvidence(new URL('https://files.example/.cpr/w/util.js'), 'GET').probe, false);
  assert.equal(requestEvidence(new URL('https://files.example/.git/HEAD'), 'GET').probe, true);
  assert.equal(requestEvidence(new URL('https://files.example/.env'), 'GET').probe, true);
});

// A background request with no browser fetch headers, sent through a proxy: enough to need a check.
const xhr = { 'user-agent': browser['user-agent'], accept: 'application/json', 'accept-language': 'en-US', via: '1.1 proxy' };

test('someone else signed in through Access is treated as a checked person, not a stranger', async () => {
  const stranger = harness();
  const blocked = await stranger.send('https://app.example/api/data', { headers: xhr });
  assert.equal(blocked.status, 403, 'an unverified background request from a stranger is still stopped');
  const h = harness();
  const jwt = await token({ email: 'guest@example.com' });
  const r = await h.send('https://app.example/api/data', { headers: { ...xhr, 'cf-access-jwt-assertion': jwt } });
  assert.equal(r.status, 200);
  assert.deepEqual(h.origin, ['GET https://app.example/api/data']);
  const forged = await harness().send('https://app.example/api/data', { headers: { ...xhr, 'cf-access-jwt-assertion': await token({ email: 'guest@example.com', key: otherKeys.privateKey }) } });
  assert.equal(forged.status, 403, 'a forged session gets nothing');
});

test('one odd path from a checked person is blocked but does not lock their address out everywhere', async () => {
  const h = harness();
  const jwt = await token({ email: 'guest@example.com' });
  const r = await h.send('https://app.example/.git/HEAD', { headers: { ...browser, 'cf-access-jwt-assertion': jwt } });
  assert.equal(r.status, 403);
  assert.deepEqual([...h.kv.keys()].filter((k) => k.startsWith('auto:')), []);
  const after = await h.send('https://app.example/', { headers: { ...browser, 'cf-access-jwt-assertion': jwt } });
  assert.equal(after.status, 200, 'their next normal visit still works');
});
