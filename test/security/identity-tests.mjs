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
const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'gateway-security-identity-'));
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
  if (renderAuth) source = source.replace('const actor = await verifyAccessJWT(request);', renderAuth === 'viewer' ? 'const actor = {email:"viewer@example.invalid",sub:"viewer-id"};' : 'const actor = {email:"operator@example.invalid",sub:"operator-id"};');
  source = expose(source, ['makePass', 'checkPass', 'logEvent', 'dashboard', 'DASH', 'isNoiseTelemetry', 'inspectRequest', 'canonicalClientIp', 'resolveGatewayClient', 'recordGatewayControlEvent']);
  const generated = path.join(tempDir, 'worker-test-module.mjs');
  await fs.writeFile(generated, source);
  return import(pathToFileURL(generated).href + '?fixture=' + ++moduleCounter);
}

function fixture({ trap = false, originFailure = false, values = {} } = {}) {
  const f = { ae: [], d1: [], d1Reads: [], kvWrites: [], kvReads: [], rateKeys: [], origin: [], unexpected: [], logs: [], pending: [], passThrough: 0, originFailure };
  active = f;
  console.error = (...args) => f.logs.push(args.map(String).join(' '));
  const storage = new Map(Object.entries({ 'config:trap-hosts': trap ? ['trap.example'] : [], ...values }));
  f.env = {
    DASH_HOST: 'dashboard.example', PRO_HOSTS: 'audit.example,trap.example,play.scotthome.xyz',
    COOKIE_SECRET: 'offline-regression-secret-not-used-in-production', OPERATOR_EMAIL: 'operator@example.invalid',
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

function trackRate(f) {
  f.env.RATE = {
    idFromName(key) { f.rateKeys.push(key); return key; },
    get() { return { async observe() { return { eventId: '', minute: 1, probes: 0 }; }, async setOutcome() {}, async hit() { return 1; }, async reserveDashboard() { return true; } }; }
  };
}
function deniedWithoutIdentityState(f, response) {
  assert.equal(response.status, 403);
  assert.equal(f.origin.length, 0);
  assert.equal(f.rateKeys.length, 0);
  assert.equal(f.kvReads.length, 0);
  assert.equal(f.kvWrites.length, 0);
  assert.equal(response.headers.get('set-cookie'), null);
  for (const event of requestEvents(f)) assert.equal(event.blobs[5], '', 'Untrusted IP must not enter telemetry as identity');
  for (const row of f.d1) assert.equal(row.ip, '');
}

try {
  await test('plain-request client IP spoofing is rejected before identity state', async () => {
    const mod = await loadModule(), f = fixture(); trackRate(f);
    const response = await invoke(mod, f, request('https://audit.example/', { cf: null, headers: {'cf-connecting-ip':'1.2.3.4'} }));
    deniedWithoutIdentityState(f, response);
    return { status:response.status, originCalls:0 };
  });

  await test('HTTP headers cannot substitute for missing runtime metadata', async () => {
    for (const ip of ['8.8.8.8', '127.0.0.1', '198.51.100.10']) {
      const mod=await loadModule(), f=fixture(); trackRate(f);
      const response=await invoke(mod,f,request('https://audit.example/',{cf:null,headers:{'cf-connecting-ip':ip,'cf-ray':'1234567890abcdef-IAD','cf':'{"colo":"IAD","asn":13335,"httpProtocol":"HTTP/2"}','x-forwarded-for':ip}}));
      deniedWithoutIdentityState(f,response);
    }
  });

  await test('missing or incomplete runtime context fails closed', async () => {
    for (const cf of [{colo:''},{asn:'13335'},{asn:-1},{asn:4294967296},{httpProtocol:'spoofed'}]) {
      const mod=await loadModule(),f=fixture();trackRate(f);
      const response=await invoke(mod,f,request('https://audit.example/',{cf}));deniedWithoutIdentityState(f,response);
    }
  });

  await test('missing, ambiguous and malformed client IP values fail closed', async () => {
    const invalid=['','0.0.0.0','::','1.2.3','01.2.3.4','0x1.2.3.4','1.2.3.256','1..3.4','1.2.3.4, 8.8.8.8','[2606:4700::1111]','fe80::1%eth0','2606:::1111','::ffff:0.0.0.0'];
    for(const ip of invalid) {
      const mod=await loadModule(),f=fixture();trackRate(f);
      const response=await invoke(mod,f,request('https://audit.example/',{headers:{'cf-connecting-ip':ip}}));deniedWithoutIdentityState(f,response);
    }
    const mod=await loadModule(),f=fixture();trackRate(f);const req=request();req.headers.delete('cf-connecting-ip');
    deniedWithoutIdentityState(f,await invoke(mod,f,req));
  });

  await test('ordinary edge IPv4 browsing and rate identity remain intact', async () => {
    const mod=await loadModule(),f=fixture();trackRate(f);
    const response=await invoke(mod,f,request());assert.equal(response.status,200);assert.equal(f.origin.length,1);
    assert.equal(requestEvents(f)[0].blobs[5],'198.51.100.10');assert.ok(f.rateKeys.some(k=>k.startsWith('ip:audit.example|')));
  });

  await test('valid IPv6 representations use one canonical policy and cookie identity', async () => {
    for (const ip of ['2606:4700:4700::1111','2606:4700:4700:0:0:0:0:1111','2606:4700:4700:0000:0000:0000:0000:1111']) {
      const mod=await loadModule(),f=fixture();trackRate(f);
      const canonical=mod.canonicalClientIp(ip);assert.equal(canonical,'2606:4700:4700::1111');
      const pass=await mod.makePass(f.env,canonical);
      const req=request('https://audit.example/',{headers:{'cf-connecting-ip':ip,cookie:'gw_pass='+pass}});
      assert.equal(await mod.checkPass(f.env,req,mod.resolveGatewayClient(req).ip),true);
      const response=await invoke(mod,f,req);assert.equal(response.status,200);assert.equal(f.origin.length,1);
      assert.ok(f.kvReads.includes('override:2606:4700:4700::1111'));
      assert.equal(requestEvents(f)[0].blobs[5],canonical);
    }
  });

  await test('IPv4-mapped IPv6 cannot split an IPv4 identity', async () => {
    const mod=await loadModule();
    assert.equal(mod.canonicalClientIp('::ffff:198.51.100.10'),'198.51.100.10');
    assert.equal(mod.canonicalClientIp('0:0:0:0:0:FFFF:C633:640A'),'198.51.100.10');
    assert.equal(mod.canonicalClientIp('::ffff:198.051.100.10'),null);
  });

  await test('Pseudo IPv4 uses the validated real IPv6 and ignores secondary spoofing on ordinary clients', async () => {
    const mod=await loadModule();
    assert.equal(mod.resolveGatewayClient(request('https://audit.example/',{headers:{'cf-connecting-ip':'240.1.2.3','cf-connecting-ipv6':'2606:4700:4700:0:0:0:0:1111'}})).ip,'2606:4700:4700::1111');
    assert.equal(mod.resolveGatewayClient(request('https://audit.example/',{headers:{'cf-connecting-ip':'198.51.100.10','cf-connecting-ipv6':'2606:4700::9999'}})).ip,'198.51.100.10');
    for(const secondary of ['', 'garbage','8.8.8.8']) {
      const f=fixture();trackRate(f);const response=await invoke(mod,f,request('https://audit.example/',{headers:{'cf-connecting-ip':'240.1.2.3','cf-connecting-ipv6':secondary}}));
      deniedWithoutIdentityState(f,response);
    }
  });

  await test('shared cross-zone Worker address cannot own an override, clearance or rate identity', async () => {
    const mod=await loadModule(),f=fixture({values:{'override:2a06:98c0:3600::103':{action:'allow',expiresAt:Date.now()+60000}}});trackRate(f);
    const pass=await mod.makePass(f.env,'2a06:98c0:3600::103');
    const response=await invoke(mod,f,request('https://audit.example/',{headers:{'cf-connecting-ip':'2a06:98c0:3600:0:0:0:0:103','cf-worker':'untrusted.example',cookie:'gw_pass='+pass}}));
    deniedWithoutIdentityState(f,response);
    assert.equal(requestEvents(f)[0].blobs[2],'reject');
  });

  await test('CF-Worker alone does not reject an operator-trusted same-zone request', async () => {
    const mod=await loadModule(),f=fixture();
    const response=await invoke(mod,f,request('https://audit.example/',{headers:{'cf-worker':'audit.example'}}));
    assert.equal(response.status,200);assert.equal(f.origin.length,1);
  });

  await test('verification and human-beacon early routes cannot bypass identity validation', async () => {
    for(const path of ['/__gw/verify','/__gw/human']) {
      const mod=await loadModule(),f=fixture();trackRate(f);
      f.env.TURNSTILE_SECRET='offline-secret';f.env.TURNSTILE_INVISIBLE_SECRET='offline-secret';
      const response=await invoke(mod,f,request('https://audit.example'+path,{method:'POST',cf:null,headers:{'cf-connecting-ip':'8.8.8.8','content-type':'application/x-www-form-urlencoded'},body:'cf-turnstile-response=fixture-token'}));
      deniedWithoutIdentityState(f,response);
    }
  });

  await test('ordinary trusted human-beacon no-secret behavior remains intact', async () => {
    const mod=await loadModule(),f=fixture();
    const response=await invoke(mod,f,request('https://audit.example/__gw/human',{method:'POST',body:'fixture'}));
    assert.equal(response.status,204);assert.equal(f.origin.length,0);
  });

  await test('dashboard never marks or rate-limits an untrusted header identity', async () => {
    const mod=await loadModule({renderAuth:true}),f=fixture();trackRate(f);
    const response=await invoke(mod,f,request('https://dashboard.example/classic',{cf:null,headers:{'cf-connecting-ip':'8.8.8.8'}}));
    deniedWithoutIdentityState(f,response);
    const direct=await mod.dashboard(request('https://dashboard.example/classic',{cf:null}),f.env,f.ctx);
    assert.equal(direct.status,403);assert.equal(f.kvReads.length,0);assert.equal(f.kvWrites.length,0);
  });

  await test('authenticated dashboard keeps its ordinary runtime identity', async () => {
    const mod=await loadModule({renderAuth:true}),f=fixture();
    const response=await invoke(mod,f,request('https://dashboard.example/classic'));
    assert.equal(response.status,200);assert.ok((await response.text()).includes('Threat Gateway'));
    assert.ok(f.kvWrites.every(x=>!String(x.value).includes('0.0.0.0')));
  });

  await test('operator IPv6 aliases save and update the same enforced override immediately', async () => {
    const mod=await loadModule({renderAuth:true}),f=fixture();
    const canonical='2606:4700:abcd::1111';
    const aliases=['2606:4700:ABCD:0000:0000:0000:0000:1111',canonical];
    const visitor=()=>request('https://audit.example/',{headers:{'cf-connecting-ip':canonical}});
    assert.equal((await invoke(mod,f,visitor())).status,200); // Cache an absent override first.
    for(const [i,ip] of aliases.entries()) {
      const action=i===0?'block':'allow';
      const saved=await invoke(mod,f,request('https://dashboard.example/api/override',{
        method:'POST',headers:{origin:'https://dashboard.example','content-type':'application/json'},
        body:JSON.stringify({ip,action,ttl:900})
      }));
      assert.equal(saved.status,200);const override=await saved.json();
      assert.equal(override.ip,canonical);assert.equal(override.action,action);
      const writes=f.kvWrites.filter(w=>w.key.startsWith('override:'));
      assert.equal(writes.at(-1).key,'override:'+canonical);
      assert.equal(JSON.parse(writes.at(-1).value).ip,canonical);
      const originBefore=f.origin.length;
      const response=await invoke(mod,f,visitor());
      assert.equal(response.status,action==='block'?403:200);
      assert.equal(f.origin.length-originBefore,action==='block'?0:1);
    }
    assert.equal(new Set(f.kvWrites.filter(w=>w.key.startsWith('override:')).map(w=>w.key)).size,1);
  });

  await test('operator mapped IPv4 saves under the same identity as an ordinary IPv4 visitor', async () => {
    const mod=await loadModule({renderAuth:true}),f=fixture();
    const response=await invoke(mod,f,request('https://dashboard.example/api/override',{
      method:'POST',headers:{origin:'https://dashboard.example','content-type':'application/json'},
      body:JSON.stringify({ip:'0:0:0:0:0:FFFF:0808:0808',action:'block',ttl:900})
    }));
    assert.equal(response.status,200);assert.equal((await response.json()).ip,'8.8.8.8');
    assert.ok(f.kvWrites.some(w=>w.key==='override:8.8.8.8'));
    const visitor=await invoke(mod,f,request('https://audit.example/',{headers:{'cf-connecting-ip':'8.8.8.8'}}));
    assert.equal(visitor.status,403);assert.equal(f.origin.length,0);
  });

  await test('IP detail lookups use canonical IPv6 and mapped IPv4 cache and event keys', async () => {
    for(const [ip,canonical] of [
      ['2606:4700:ABCD:0000:0000:0000:0000:1111','2606:4700:abcd::1111'],
      ['2606:4700:abcd::1111','2606:4700:abcd::1111'],
      ['::ffff:8.8.8.8','8.8.8.8']
    ]) {
      const mod=await loadModule({renderAuth:true});
      const f=fixture({values:{['ipintel:v3:'+canonical]:{lookedAt:Date.now()}}});
      const response=await invoke(mod,f,request('https://dashboard.example/api/ip?ip='+encodeURIComponent(ip)));
      assert.equal(response.status,200);assert.equal((await response.json()).ip,canonical);
      assert.ok(f.kvReads.includes('ipintel:v3:'+canonical));
      const eventQueries=f.d1Reads.filter(r=>r.sql.includes('FROM events WHERE ip=?'));
      assert.equal(eventQueries.length,3);assert.ok(eventQueries.every(r=>r.params[0]===canonical));
      assert.equal(f.unexpected.length,0);
    }
  });

  await test('dashboard IP input boundaries reject malformed and nonpublic aliases before using them', async () => {
    for(const ip of ['2606:::1111','8.8.8.008','8.8.8.8, 1.1.1.1','fe80::1%eth0','::ffff:127.0.0.1','::',null,['8.8.8.8'],{ip:'8.8.8.8'}]) {
      const mod=await loadModule({renderAuth:true}),f=fixture();
      for(const endpoint of ['/api/override','/api/ip-analysis']) {
        const response=await invoke(mod,f,request('https://dashboard.example'+endpoint,{
          method:'POST',headers:{origin:'https://dashboard.example','content-type':'application/json'},
          body:JSON.stringify({ip,action:'block',ttl:900})
        }));
        assert.equal(response.status,400,endpoint+' should reject '+JSON.stringify(ip));
      }
      if(typeof ip==='string') {
        const response=await invoke(mod,f,request('https://dashboard.example/api/ip?ip='+encodeURIComponent(ip)));
        assert.equal(response.status,400);
      }
      assert.equal(f.kvWrites.filter(w=>w.key.startsWith('override:')).length,0);
      assert.equal(f.kvReads.filter(k=>k.startsWith('ipintel:')).length,0);
      assert.equal(f.origin.length,0);assert.equal(f.unexpected.length,0);
    }
    for(const ip of ['2606:4700:ABCD:0000:0000:0000:0000:1111','2606:4700:abcd::1111','::ffff:8.8.8.8']) {
      const mod=await loadModule({renderAuth:true}),canonical=mod.canonicalClientIp(ip),f=fixture({values:{['ipintel:v3:'+canonical]:{lookedAt:Date.now()}}});
      trackRate(f);
      const response=await invoke(mod,f,request('https://dashboard.example/api/ip-analysis',{
        method:'POST',headers:{origin:'https://dashboard.example','content-type':'application/json'},body:JSON.stringify({ip})
      }));
      assert.equal(response.status,200);assert.equal((await response.json()).source,'signal summary');
    }
  });

  await test('authenticated viewer can request an IP explanation but cannot change protection', async () => {
    const mod=await loadModule({renderAuth:'viewer'}),f=fixture({values:{'ipintel:v3:8.8.8.8':{lookedAt:Date.now()}}});
    trackRate(f);
    const headers={origin:'https://dashboard.example','content-type':'application/json'};
    const explanation=await invoke(mod,f,request('https://dashboard.example/api/ip-analysis',{
      method:'POST',headers,body:JSON.stringify({ip:'8.8.8.8'})
    }));
    assert.equal(explanation.status,200);
    assert.equal((await explanation.json()).source,'signal summary');
    const override=await invoke(mod,f,request('https://dashboard.example/api/override',{
      method:'POST',headers,body:JSON.stringify({ip:'8.8.8.8',action:'allow',ttl:900})
    }));
    assert.equal(override.status,403);
    const crossOrigin=await invoke(mod,f,request('https://dashboard.example/api/ip-analysis',{
      method:'POST',headers:{...headers,origin:'https://other.example'},body:JSON.stringify({ip:'8.8.8.8'})
    }));
    assert.equal(crossOrigin.status,403);
    assert.equal(f.kvWrites.filter(w=>w.key.startsWith('override:')).length,0);
  });

  await test('control-event logging cannot retain a spoofed untrusted address', async () => {
    const mod=await loadModule(),f=fixture();
    mod.recordGatewayControlEvent(request('https://audit.example/',{cf:null,headers:{'cf-connecting-ip':'8.8.8.8'}}),f.env,f.ctx,'error',503,'offline fixture');
    await f.drain();assert.equal(requestEvents(f)[0].blobs[5],'');assert.equal(f.d1[0].ip,'');
  });
} finally {
  globalThis.fetch=originalFetch;Math.random=originalRandom;console.error=originalError;
}
const report={checkedAt:new Date().toISOString(),scope:'Offline full gateway entrypoint with Cloudflare runtime metadata fixtures; all network/storage effects mocked',source:input,total:testResults.length,passed:testResults.filter(t=>t.passed).length,failed:testResults.filter(t=>!t.passed).length,tests:testResults};
await fs.writeFile(reportPath,JSON.stringify(report,null,2)+'\n');
for(const t of testResults)console.log((t.passed?'PASS ':'FAIL ')+t.name+(t.error?' — '+t.error:''));
console.log(JSON.stringify({suite:'identity',total:report.total,passed:report.passed,failed:report.failed}));
if(report.failed)process.exitCode=1;

