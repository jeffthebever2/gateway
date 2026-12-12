import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { webcrypto } from 'node:crypto';

// The harness makes no network requests. Every Worker fetch is intercepted below.
// It runs a transformed *copy* only to replace the platform base class and expose helpers.
const here = path.dirname(fileURLToPath(import.meta.url));
const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'gateway-security-integration-'));
process.once('exit', () => rmSync(tempDir, { recursive: true, force: true }));
const input = path.resolve(process.argv[2] || path.join(here, '../../src/worker.js'));
const reportPath = path.join(tempDir, 'results.json');
const src = await fs.readFile(input, 'utf8');
const originalFetch = globalThis.fetch;
const originalRandom = Math.random;
const originalError = console.error;
if (!globalThis.crypto) globalThis.crypto = webcrypto;
let moduleCounter = 0;
let active = null;
const testResults = [];

globalThis.fetch = async (value, init) => {
  if (!active) throw new Error('Fetch outside a test fixture');
  const req = value instanceof Request && !init ? value : new Request(value, init);
  const url = new URL(req.url);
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

async function loadModule({ renderAuth = false } = {}) {
  let source = src.replace(/import\s*\{\s*DurableObject\s*\}\s*from\s*["']cloudflare:workers["'];?/, 'class DurableObject {}');
  if (renderAuth) source = source.replace('const actor = await verifyAccessJWT(request);', 'const actor = {email:"operator@example.invalid"};');
  source = expose(source, ['makePass', 'checkPass', 'logEvent', 'dashboard', 'DASH', 'isNoiseTelemetry', 'inspectRequest', 'stats', 'isCloudflareMonitorEdge', 'MONITOR_D1', 'MONITOR_AE']);
  const generated = path.join(tempDir, 'worker-test-module.mjs');
  await fs.writeFile(generated, source);
  return import(pathToFileURL(generated).href + '?fixture=' + ++moduleCounter);
}

function fixture({ trap = false, originFailure = false, values = {} } = {}) {
  const f = { ae: [], d1: [], kvWrites: [], origin: [], unexpected: [], logs: [], pending: [], passThrough: 0, originFailure };
  active = f;
  console.error = (...args) => f.logs.push(args.map(String).join(' '));
  const storage = new Map(Object.entries({ 'config:trap-hosts': trap ? ['trap.example'] : [], ...values }));
  f.env = {
    DASH_HOST: 'dashboard.example', PRO_HOSTS: 'audit.example,trap.example,play.scotthome.xyz',
    COOKIE_SECRET: 'offline-regression-secret-not-used-in-production', OPERATOR_EMAIL: 'operator@example.invalid',
    INTEL: {
      async get(key) { return storage.has(key) ? storage.get(key) : null; },
      async getWithMetadata() { return { value: new Uint32Array(0).buffer, metadata: { builtAt: Date.now() } }; },
      async put(key, value) { f.kvWrites.push({ key, value }); }, async delete() {},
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
          async all() { return { results: [] }; }, async first() { return null; },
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
  Object.defineProperty(req, 'cf', { value: { colo: 'IAD', country: 'US', asOrganization: 'Residential Broadband', asn: 64500, tlsVersion: 'TLSv1.3', httpProtocol: 'HTTP/2', ...cf } });
  return req;
}

function requestEvents(f) { return f.ae.filter(p => !['shadow-policy-v1', 'gateway-error-v1'].includes(p.blobs?.[18])); }
async function invoke(mod, f, req) { const res = await mod.default.fetch(req, f.env, f.ctx); await f.drain(); return res; }
async function test(name, fn) {
  try { const details = await fn(); testResults.push({ name, passed: true, details }); }
  catch (error) { testResults.push({ name, passed: false, error: error.message, stack: String(error.stack).split('\n').slice(0, 4).join('\n'), diagnostics: active ? { originCalls: active.origin.length, events: requestEvents(active).map(p => ({ path: p.blobs?.[1], action: p.blobs?.[2], ip: p.blobs?.[5] })), d1: active.d1.map(row => ({ action: row.action, detector_decision: row.detector_decision, suspicious: row.suspicious, path: row.path, ip: row.ip, origin_contacted: row.origin_contacted })) } : null }); }
  finally { Math.random = originalRandom; }
}

try {
  await test('controlled handler failure never forwards to origin', async () => {
    const mod = await loadModule(), f = fixture();
    mod.default.handle = async () => { throw new Error('Controlled security-handler exception'); };
    const res = await invoke(mod, f, request());
    assert.ok(res.status >= 500 && res.status < 600, 'Failure must return a local server error');
    assert.equal(f.origin.length, 0); assert.equal(f.passThrough, 0, 'Runtime pass-through must not be enabled');
    return { status: res.status, originCalls: f.origin.length };
  });
  await test('origin error is not retried through an uninspected fallback', async () => {
    const mod = await loadModule(), f = fixture({ originFailure: true });
    const res = await invoke(mod, f, request());
    assert.ok(res.status >= 500); assert.equal(f.origin.length, 1, 'Only the inspected origin call is permitted');
    return { status: res.status, originCalls: f.origin.length };
  });
  for (const failure of ['throw', 'null', 'invalid']) await test('cold trap-host policy ' + failure + ' fails closed before origin access', async () => {
    const mod = await loadModule(), f = fixture(); const get = f.env.INTEL.get.bind(f.env.INTEL);
    f.env.INTEL.get = async (key, options) => {
      if (key === 'config:trap-hosts') {
        if (failure === 'throw') throw new Error('Controlled policy storage failure');
        return failure === 'null' ? null : { invalid: true };
      }
      return get(key, options);
    };
    const res = await invoke(mod, f, request('https://trap.example/'));
    assert.equal(res.status, 503); assert.equal(f.origin.length, 0);
    return { status: res.status, originCalls: 0 };
  });
  await test('ordinary clean GET still reaches origin', async () => {
    const mod = await loadModule(), f = fixture(); const res = await invoke(mod, f, request());
    assert.equal(res.status, 200); assert.equal(await res.text(), 'LOCAL_ORIGIN_SENTINEL'); assert.equal(f.origin.length, 1);
    return { status: res.status };
  });
  await test('health monitor reaches the play page without opening a bot bypass', async () => {
    const mod = await loadModule(), f = fixture();
    f.env.HEALTHCHECK_TOKEN = 'offline-healthcheck-token-at-least-32-chars';
    const cf = { botManagement: { verifiedBot: true } };
    const valid = await invoke(mod, f, request('https://play.scotthome.xyz/__gw/healthz', {
      headers: { 'x-gateway-healthcheck': f.env.HEALTHCHECK_TOKEN, 'user-agent': '' }, cf,
    }));
    assert.equal(valid.status, 200);
    assert.match(await valid.text(), /Temporary test page/);
    assert.equal(f.d1.length, 0, 'monitor requests should not enter the attack log');
    const wrongToken = await invoke(mod, f, request('https://play.scotthome.xyz/__gw/healthz', {
      headers: { 'x-gateway-healthcheck': 'wrong', 'user-agent': '' }, cf,
    }));
    assert.equal(wrongToken.status, 403);
    const otherRoute = await invoke(mod, f, request('https://play.scotthome.xyz/', {
      headers: { 'x-gateway-healthcheck': f.env.HEALTHCHECK_TOKEN, 'user-agent': '' }, cf,
    }));
    assert.equal(otherRoute.status, 403);
    assert.equal(f.origin.length, 0);
    return { valid: valid.status, wrongToken: wrongToken.status, otherRoute: otherRoute.status };
  });
  await test('monitor history is excluded from all D1 dashboard aggregates without hiding other bots', async () => {
    const mod = await loadModule(), f = fixture(), queries = [];
    const prepare = f.env.DB.prepare.bind(f.env.DB);
    f.env.DB.prepare = sql => { queries.push(sql); return prepare(sql); };
    f.env.DB.batch = async statements => statements.map(() => ({ results: [] }));
    await mod.stats(f.env, '24h');
    const eventQueries = queries.filter(sql => /FROM events WHERE/.test(sql));
    assert.equal(eventQueries.length, 11);
    assert.ok(eventQueries.every(sql => sql.includes(mod.MONITOR_D1)));
    assert.ok(mod.MONITOR_D1.includes("COALESCE(reasons,'')")); // Preserve rows with NULL metadata.
    assert.match(mod.MONITOR_AE, /double7=403/);
    const oldMonitor = { clientRequestHTTPHost:'play.scotthome.xyz', clientRequestPath:'/', clientAsn:13335, edgeResponseStatus:403 };
    assert.equal(mod.isCloudflareMonitorEdge(oldMonitor), true);
    assert.equal(mod.isCloudflareMonitorEdge({ ...oldMonitor, clientAsn:396982 }), false);
    assert.equal(mod.isCloudflareMonitorEdge({ ...oldMonitor, clientRequestPath:'/robots.txt' }), false);
    assert.equal(mod.isCloudflareMonitorEdge({ ...oldMonitor, clientRequestHTTPHost:'audit.example' }), false);
    assert.equal(mod.isCloudflareMonitorEdge({ clientRequestHTTPHost:'play.scotthome.xyz', clientRequestPath:'/__gw/healthz', clientAsn:13335, userAgent:'Cloudflare-Healthchecks/1.0' }), true);
    return { filteredAggregates:eventQueries.length, otherBotsRetained:true };
  });
  await test('ordinary cleared browsing still reaches origin', async () => {
    const mod = await loadModule(), f = fixture(); const cookie = await mod.makePass(f.env, '198.51.100.10');
    const res = await invoke(mod, f, request('https://audit.example/', { headers: { cookie: 'gw_pass=' + cookie } }));
    assert.equal(res.status, 200); assert.equal(f.origin.length, 1); return { status: res.status };
  });
  await test('clearance does not bypass an active cloud-client attack mode', async () => {
    const mod=await loadModule(),f=fixture({values:{'attack:mode':{until:Date.now()+3600000,level:2,reason:'offline fixture'}}});
    const cookie=await mod.makePass(f.env,'198.51.100.10');
    const res=await invoke(mod,f,request('https://audit.example/',{headers:{cookie:'gw_pass='+cookie},cf:{asOrganization:'Example Hosting LLC',botManagement:{score:25}}}));
    assert.equal(res.status,403);assert.equal(f.origin.length,0);
    return {status:res.status,originCalls:f.origin.length};
  });
  for (const cleared of [false, true]) await test('recognized harmless suspicious marker stays blocked ' + (cleared ? 'after clearance' : 'without clearance'), async () => {
    const mod = await loadModule(), f = fixture(); const cookie = cleared ? await mod.makePass(f.env, '198.51.100.10') : null;
    const res = await invoke(mod, f, request('https://audit.example/search?q=' + encodeURIComponent('<script>'), { headers: cookie ? { cookie: 'gw_pass=' + cookie } : {} }));
    assert.equal(res.status, 403); assert.equal(f.origin.length, 0); return { status: res.status, originCalls: 0 };
  });
  await test('verified human cookie cannot exempt the same suspicious marker', async () => {
    const mod = await loadModule(), f = fixture();
    const exp = Date.now() + 3600000;
    const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(f.env.COOKIE_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const signature = Buffer.from(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode('human|' + exp + '|ip:198.51.100.10'))).toString('base64url');
    const res = await invoke(mod, f, request('https://audit.example/search?q=' + encodeURIComponent('<script>'), { headers: { cookie: 'gw_human=' + exp + '.' + signature } }));
    assert.equal(res.status, 403); assert.equal(f.origin.length, 0); return { status: res.status };
  });
  for (const [header,value] of [['x-forwarded-for','127.0.0.1'],['forwarded','for="[::1]"']]) await test('forged internal identity in ' + header + ' stays blocked and recorded under the edge identity', async () => {
    const mod = await loadModule(), f = fixture();
    const req = request('https://audit.example/', { headers: { [header]:value, 'user-agent':'', 'accept-language':'', accept:'*/*', 'sec-fetch-mode':'cors' }, cf:{asOrganization:'Amazon.com, Inc.'} });
    const res = await invoke(mod,f,req);
    assert.equal(res.status,403); assert.equal(f.origin.length,0);
    const event=requestEvents(f).find(p=>p.blobs[2]==='block');
    assert.ok(event,'Tamper decision must be recorded');
    assert.equal(event.blobs[5],'198.51.100.10');
    assert.match(event.blobs[6],/spoofed internal client IP/);
    assert.ok(f.d1.some(row=>row.action==='block' && row.ip==='198.51.100.10'));
    return {status:res.status,originCalls:0,incidentRetained:true};
  });
  await test('late query marker is inspected beyond former 4096-character cutoff', async () => {
    const mod = await loadModule(), f = fixture();
    const res = await invoke(mod, f, request('https://audit.example/search?padding=' + 'a'.repeat(4200) + '&q=' + encodeURIComponent('<script>')));
    assert.ok([400, 403, 414].includes(res.status)); assert.equal(f.origin.length, 0);
    return { status: res.status };
  });
  await test('oversized URL is explicitly rejected without origin access', async () => {
    const mod = await loadModule(), f = fixture(); const res = await invoke(mod, f, request('https://audit.example/search?q=' + 'a'.repeat(17000)));
    assert.equal(res.status, 414); assert.equal(f.origin.length, 0); return { status: res.status };
  });
  for (const type of ['application/json', 'application/x-www-form-urlencoded']) await test('benign ' + type + ' body is preserved exactly', async () => {
    const mod = await loadModule(), f = fixture(); const body = type === 'application/json' ? '{"name":"Will","message":"ordinary request","count":2}' : 'name=Will&message=ordinary+request&count=2';
    const res = await invoke(mod, f, request('https://audit.example/submit', { method: 'POST', headers: { 'content-type': type, accept: 'application/json', 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty' }, body }));
    assert.equal(res.status, 200); assert.equal(f.origin.length, 1); assert.equal(f.origin[0].body.toString(), body);
    return { status: res.status, bytes: f.origin[0].body.length };
  });
  for (const type of ['application/json', 'application/x-www-form-urlencoded']) await test('recognized marker in ' + type + ' body is inspected', async () => {
    const mod = await loadModule(), f = fixture(); const body = type === 'application/json' ? JSON.stringify({ note: '<script>' }) : 'note=' + encodeURIComponent('<script>');
    const res = await invoke(mod, f, request('https://audit.example/submit', { method: 'POST', headers: { 'content-type': type }, body }));
    assert.equal(res.status, 403); assert.equal(f.origin.length, 0); return { status: res.status };
  });
  await test('JSON string escape representation is inspected after parsing', async () => {
    const mod = await loadModule(), f = fixture();
    const res = await invoke(mod, f, request('https://audit.example/submit', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"note":"\\u003cscript\\u003e"}' }));
    assert.equal(res.status, 403); assert.equal(f.origin.length, 0); return { status: res.status };
  });
  await test('ordinary multipart text fields remain supported and byte-exact', async () => {
    const mod = await loadModule(), f = fixture(); const form = new FormData(); form.append('name', 'Will'); form.append('message', 'ordinary request');
    const req = request('https://audit.example/submit', { method: 'POST', body: form });
    const expected = Buffer.from(await req.clone().arrayBuffer());
    const res = await invoke(mod, f, req); assert.equal(res.status, 200); assert.equal(f.origin.length, 1); assert.deepEqual(f.origin[0].body, expected);
    return { status: res.status, bytes: expected.length };
  });
  await test('oversized body is explicitly rejected without origin access', async () => {
    const mod = await loadModule(), f = fixture();
    const res = await invoke(mod, f, request('https://audit.example/submit', { method: 'POST', headers: { 'content-type': 'text/plain' }, body: 'a'.repeat(262145) }));
    assert.equal(res.status, 413); assert.equal(f.origin.length, 0); return { status: res.status };
  });
  await test('unsupported opaque body is not silently treated as inspected', async () => {
    const mod = await loadModule(), f = fixture();
    const res = await invoke(mod, f, request('https://audit.example/submit', { method: 'POST', headers: { 'content-type': 'application/octet-stream' }, body: new Uint8Array([0, 1, 2, 3]) }));
    assert.equal(res.status, 415); assert.equal(f.origin.length, 0); return { status: res.status };
  });
  await test('malformed JSON is explicitly rejected', async () => {
    const mod = await loadModule(), f = fixture(); const res = await invoke(mod, f, request('https://audit.example/submit', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"name":' }));
    assert.equal(res.status, 400); assert.equal(f.origin.length, 0); return { status: res.status };
  });
  for (const method of ['GET', 'POST']) await test('unapproved trap login ' + method + ' is denied before a fake-login decoy can be served', async () => {
    const mod = await loadModule(), f = fixture({ trap: true });
    const init = method === 'POST' ? { method, headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'log=audit-user&pwd=not-a-real-password' } : {};
    const res = await invoke(mod, f, request('https://trap.example/wp-login.php', init));
    assert.equal(res.status, 403); assert.doesNotMatch(await res.text(), /loginform/); assert.equal(f.origin.length, 0);
    const rows = requestEvents(f); assert.ok(rows.some(p => p.blobs?.[2] === 'block'), 'Denied trap login must be recorded as blocked');
    assert.ok(rows.every(p => p.blobs?.[2] !== 'decoy'), 'Decoy selection must not overwrite the denial');
    assert.ok(f.d1.some(row => row.action === 'block' && row.origin_contacted === 0), 'D1 block must explicitly identify zero origin contact');
    assert.ok(!f.kvWrites.some(row => row.key.startsWith('honey:')), 'Rejected POST must not run the honeypot login handler');
    return { status: res.status, originCalls: 0 };
  });
  for (const method of ['GET', 'POST']) await test('explicit operator allowance retains the local fake-login ' + method + ' decoy', async () => {
    const mod = await loadModule(), f = fixture({ trap: true, values: { 'override:198.51.100.10': { action: 'allow', expiresAt: Date.now() + 60000 } } });
    const init = method === 'POST' ? { method, headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'log=audit-user&pwd=not-a-real-password' } : {};
    const res = await invoke(mod, f, request('https://trap.example/wp-login.php', init));
    assert.equal(res.status, 200); assert.match(await res.text(), /loginform/); assert.equal(f.origin.length, 0);
    assert.ok(requestEvents(f).some(p => p.blobs?.[2] === 'decoy'));
    assert.ok(f.d1.some(row => row.action === 'decoy' && row.detector_decision === 'allow' && row.origin_contacted === 0));
    if (method === 'POST') assert.ok(f.kvWrites.some(row => row.key.startsWith('honey:')), 'Authorized local POST should still run the decoy handler');
    return { status: res.status, originCalls: 0 };
  });
  await test('normalized trap login and robots tripwire variants are denied before decoy selection', async () => {
    for (const pathname of ['/%77p-login.php', '/WP-LOGIN.PHP', '/%61dministrator/', '/%73taging-old/']) {
      const mod = await loadModule(), f = fixture({ trap: true });
      const res = await invoke(mod, f, request('https://trap.example' + pathname));
      assert.equal(res.status, 403, pathname); assert.equal(f.origin.length, 0);
      assert.doesNotMatch(await res.text(), /loginform/);
      assert.ok(requestEvents(f).some(p => p.blobs?.[2] === 'block'));
      assert.ok(requestEvents(f).every(p => p.blobs?.[2] !== 'decoy'));
    }
    return { variants: 4, status: 403, originCalls: 0 };
  });
  await test('detector pause does not authorize machine-discovery probe variants', async () => {
    const paths = ['/mcp', '/webmcp/', '/.well-known/mcp.json', '/.well-known/agent-card.json', '/%6dcp/', '/.well-known%2fwebmcp', '/%256dcp/'];
    for (const pathname of paths) {
      const mod = await loadModule(), f = fixture({ values: { cfg: { detectorOff: { 'audit.example': Date.now() + 60000 } } } });
      const cookie = await mod.makePass(f.env, '198.51.100.10');
      const res = await invoke(mod, f, request('https://audit.example' + pathname, { headers: { cookie: 'gw_pass=' + cookie } }));
      assert.equal(res.status, 403, pathname); assert.equal(f.origin.length, 0);
      assert.ok(f.d1.some(row => row.action === 'block' && row.origin_contacted === 0 && /unsafe request during detector pause/.test(row.reasons)));
    }
    return { variants: paths.length, status: 403, originCalls: 0 };
  });
  await test('paused ordinary human requests keep content routes containing mcp available', async () => {
    for (const pathname of ['/mcp-guide', '/assets/mcp-logo.svg']) {
      const mod = await loadModule(), f = fixture({ values: { cfg: { detectorOff: { 'audit.example': Date.now() + 60000 } } } });
      const res = await invoke(mod, f, request('https://audit.example' + pathname, { cf: { botManagement: { score: 5, verifiedBot: false } } }));
      assert.equal(res.status, 200, pathname); assert.equal(await res.text(), 'LOCAL_ORIGIN_SENTINEL'); assert.equal(f.origin.length, 1);
      assert.ok(requestEvents(f).some(p => p.blobs?.[2] === 'allow' && /operator detector pause/.test(p.blobs?.[6])));
    }
    return { controls: 2, status: 200 };
  });
  await test('operator allowance during a detector pause cannot exempt unsafe request content', async () => {
    const mod = await loadModule(), f = fixture({ values: {
      cfg: { detectorOff: { 'audit.example': Date.now() + 60000 } },
      'override:198.51.100.10': { action: 'allow', expiresAt: Date.now() + 60000 },
    } });
    const res = await invoke(mod, f, request('https://audit.example/search?q=' + encodeURIComponent('<script>')));
    assert.equal(res.status, 403); assert.equal(f.origin.length, 0);
    assert.ok(f.d1.some(row => row.action === 'block' && row.origin_contacted === 0));
    return { status: res.status, originCalls: 0 };
  });
  await test('spoofed healthcheck User-Agent cannot hide a suspicious event', async () => {
    const mod = await loadModule(), f = fixture();
    const res = await invoke(mod, f, request('https://audit.example/search?q=' + encodeURIComponent('<script>'), { headers: { 'user-agent': 'Cloudflare-Healthchecks/1.0' } }));
    assert.equal(res.status, 403); assert.equal(f.origin.length, 0);
    assert.ok(requestEvents(f).some(p => p.blobs?.[2] === 'block')); assert.ok(f.d1.some(row => row.action === 'block'));
    return { status: res.status, securityEvents: requestEvents(f).length };
  });
  await test('retired diagnostics path cannot hide a suspicious event', async () => {
    const mod = await loadModule(), f = fixture();
    const res = await invoke(mod, f, request('https://audit.example/__diag?q=' + encodeURIComponent('<script>')));
    assert.equal(res.status, 403); assert.equal(f.origin.length, 0); assert.ok(requestEvents(f).some(p => p.blobs?.[2] === 'block')); assert.ok(f.d1.some(row => row.action === 'block'));
    return { status: res.status, securityEvents: requestEvents(f).length };
  });
  await test('suspicious allowed event bypasses routine sampling', async () => {
    const mod = await loadModule(), f = fixture(); Math.random = () => 0.999;
    mod.logEvent(f.ctx, f.env, { ts: Date.now(), host: 'audit.example', ip: '198.51.100.10', path: 'GET /sensitive', method: 'GET', action: 'allow', status: 200, reasons: 'suspicious observation', suspicious: 1, detector_decision: 'allow', delivery: 'origin', origin_contacted: 1, score: 20, weight: 1 });
    await f.drain(); assert.equal(f.d1.length, 1); assert.equal(f.d1[0].weight, 1); assert.equal(f.d1[0].suspicious, 1);
    return { retainedRows: f.d1.length, weight: f.d1[0].weight };
  });
  await test('suspicious play permit retains incident evidence without routine visitor details', async () => {
    const mod = await loadModule(), f = fixture(); Math.random = () => 0.999;
    mod.logEvent(f.ctx, f.env, { ts: Date.now(), host: 'play.scotthome.xyz', ip: '198.51.100.10', path: 'GET /sensitive', ua: 'AuditBrowser', city: 'Private city', fingerprint: 'private-fingerprint', method: 'GET', action: 'allow', status: 200, reasons: 'suspicious observation', suspicious: 1, detector_decision: 'allow', delivery: 'origin', origin_contacted: 1, score: 20, weight: 1 });
    await f.drain(); assert.equal(f.d1.length, 1); assert.equal(f.d1[0].path, 'GET /sensitive'); assert.equal(f.d1[0].suspicious, 1);
    assert.ok(!f.d1[0].city && !f.d1[0].ua && !f.d1[0].fingerprint, 'Public-site incidents must still omit incidental visitor details');
    return { retainedRows: f.d1.length, visitorDetailMinimized: true };
  });
  await test('ordinary play traffic keeps visitor details out of telemetry', async () => {
    const mod = await loadModule(), f = fixture(); Math.random = () => 0;
    mod.logEvent(f.ctx, f.env, { ts: Date.now(), host: 'play.scotthome.xyz', ip: '198.51.100.10', path: 'GET /music', ua: 'AuditBrowser', method: 'GET', action: 'allow', status: 200, suspicious: 0, reasons: '', score: 0, weight: 1 });
    await f.drain(); assert.equal(f.d1.length, 0); const points = requestEvents(f); assert.equal(points.length, 1);
    assert.equal(points[0].blobs[1], ''); assert.equal(points[0].blobs[5], ''); return { ordinaryEventsAnonymous: true };
  });
  await test('actual benign play dummy route remains anonymous without D1 visitor retention', async () => {
    const mod = await loadModule(), f = fixture(); Math.random = () => 0;
    const res = await invoke(mod, f, request('https://play.scotthome.xyz/'));
    assert.equal(res.status, 200); assert.equal(f.origin.length, 0, 'Public test-page response must be local');
    const points = requestEvents(f); assert.equal(points.length, 1);
    assert.equal(points[0].blobs[2], 'decoy', 'Local dummy response must have honest delivery label');
    assert.equal(points[0].blobs[1], '', 'Ordinary play page path must remain anonymous');
    assert.equal(points[0].blobs[5], '', 'Ordinary play visitor IP must remain anonymous');
    assert.equal(f.d1.length, 0, 'Ordinary play dummy response is not a security incident requiring D1 visitor retention');
    return { status: res.status, originCalls: 0, d1Rows: 0, aggregateEvents: points.length };
  });
  for (const pathname of ['/typo3/', '/%74ypo3/']) await test('trap-only CMS probe is blocked for ' + pathname, async () => {
    const mod = await loadModule(), f = fixture({ values: { 'config:trap-hosts': ['agentictrader.org'] } });
    const res = await invoke(mod, f, request('https://agentictrader.org' + pathname));
    assert.equal(res.status, 403); assert.equal(f.origin.length, 0);
    assert.ok(requestEvents(f).some(p => p.blobs?.[2] === 'block'));
    return { status: res.status, originCalls: 0 };
  });
  await test('same CMS route on an ordinary host is not banned by trap-only policy', async () => {
    const mod = await loadModule(), f = fixture();
    const res = await invoke(mod, f, request('https://audit.example/typo3/'));
    assert.equal(res.status, 200); assert.equal(f.origin.length, 1);
    return { status: res.status, originCalls: 1 };
  });
  await test('existing detector self-test remains passing', async () => {
    const mod = await loadModule(); fixture(); const report = mod.runSecuritySelfTest();
    const failures = report.results.filter(r => !r.passed); assert.equal(failures.length, 0, JSON.stringify(failures.map(f => ({ id: f.id, expected: f.expected, actual: f.actual }))));
    return report.summary;
  });
  await test('fallback dashboard and injected widgets have valid JavaScript syntax', async () => {
    const mod = await loadModule({ renderAuth: true }), f = fixture();
    const response = await mod.dashboard(request('https://dashboard.example/classic'), f.env, f.ctx);
    assert.equal(response.status, 200); const html = await response.text();
    const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\b[^>]*>/gi)].filter(m => !/\bsrc=/.test(m[1]) && !/application\/ld\+json|application\/json/.test(m[1]));
    assert.ok(scripts.length > 0, 'Rendered dashboard should contain scripts');
    scripts.forEach((m, i) => new vm.Script(m[2], { filename: 'rendered-dashboard-script-' + i + '.js' }));
    await f.drain(); return { scriptsChecked: scripts.length, bytes: html.length, scope: 'fallback dashboard and generated widgets; no browser DOM execution' };
  });
  await test('actual default KV dashboard and detail overlay render valid JavaScript', async () => {
    const values = {};
    for (const [prefix, count] of [['dashcc', 5], ['daship', 3]]) {
      for (let i = 0; i < count; i++) {
        const value = await fs.readFile(path.join(here, 'fixtures', prefix + '-' + i + '.html'), 'utf8');
        assert.ok(value.endsWith('\n'), 'Snapshot should contain its transport newline');
        values[prefix + ':' + i] = value.slice(0, -1);
      }
    }
    const mod = await loadModule({ renderAuth: true }), f = fixture({ values });
    const response = await mod.dashboard(request('https://dashboard.example/'), f.env, f.ctx);
    assert.equal(response.status, 200); const html = await response.text();
    const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\b[^>]*>/gi)].filter(m => !/\bsrc=/.test(m[1]) && !/application\/ld\+json|application\/json/.test(m[1]));
    assert.ok(scripts.length >= 3, 'Default dashboard plus overlay and widgets should render');
    scripts.forEach((m, i) => new vm.Script(m[2], { filename: 'default-dashboard-script-' + i + '.js' }));
    await fs.writeFile(path.join(tempDir, 'rendered-default-dashboard.html'), html);
    await f.drain(); return { scriptsChecked: scripts.length, bytes: html.length, scope: 'actual KV dashboard, transformed overlay and widgets; no browser DOM execution' };
  });
} finally {
  globalThis.fetch = originalFetch; Math.random = originalRandom; console.error = originalError; active = null;
}

const summary = { source: input, checkedAt: new Date().toISOString(), network: 'all fetches and writes mocked; no live services', total: testResults.length, passed: testResults.filter(r => r.passed).length, failed: testResults.filter(r => !r.passed).length, tests: testResults };
await fs.writeFile(reportPath, JSON.stringify(summary, null, 2) + '\n');
for (const t of testResults) console.log((t.passed ? 'PASS ' : 'FAIL ') + t.name + (t.passed ? '' : ': ' + t.error));
console.log(JSON.stringify({ suite: 'integration', total: summary.total, passed: summary.passed, failed: summary.failed }));
if (summary.failed) process.exitCode = 1;
