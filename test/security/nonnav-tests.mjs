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
const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'gateway-security-nonnav-'));
process.once('exit', () => rmSync(tempDir, { recursive: true, force: true }));
const input = path.resolve(process.argv[2] || path.join(here, '../../src/worker.js'));
const reportPath = path.join(tempDir, 'results.json');
const src = await fs.readFile(input, 'utf8');
const originalNow = Date.now;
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
  source = expose(source, ['makePass', 'checkPass', 'hmac']);
  const generated = path.join(tempDir, 'worker-test-module.mjs');
  await fs.writeFile(generated, source);
  return import(pathToFileURL(generated).href + '?fixture=' + ++moduleCounter);
}

function fixture({ trap = false, originFailure = false, values = {} } = {}) {
  const f = { ae: [], d1: [], kvWrites: [], origin: [], unexpected: [], logs: [], pending: [], passThrough: 0, originFailure };
  active = f;
  console.error = (...args) => f.logs.push(args.map(String).join(' '));
  const storage = new Map(Object.entries({ 'config:trap-hosts': trap ? ['trap.example'] : [], ...values }));
  f.storage = storage;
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
      'cf-connecting-ip': '198.51.100.10', 'cf-ray': 'a644feed12345678-ORD',
      'user-agent': 'AuditBrowser/1.0', accept: 'text/html', 'accept-language': 'en-US',
      'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document', 'sec-fetch-site': 'none', ...headers,
    },
  };
  if (body !== undefined) { init.body = body; if (body instanceof ReadableStream) init.duplex = 'half'; }
  const req = new Request(url, init);
  Object.defineProperty(req, 'cf', { value: { country: 'US', colo: 'ORD', asOrganization: 'Residential Broadband', asn: 64500, tlsVersion: 'TLSv1.3', httpProtocol: 'HTTP/2', ...cf } });
  return req;
}

function requestEvents(f) { return f.ae.filter(p => !['shadow-policy-v1', 'gateway-error-v1'].includes(p.blobs?.[18])); }
async function invoke(mod, f, req) { const res = await mod.default.fetch(req, f.env, f.ctx); await f.drain(); return res; }
async function test(name, fn) {
  try { const details = await fn(); testResults.push({ name, passed: true, details }); }
  catch (error) { testResults.push({ name, passed: false, error: error.message, stack: String(error.stack).split('\n').slice(0, 4).join('\n'), diagnostics: active ? { originCalls: active.origin.length, events: requestEvents(active).map(p => ({ path: p.blobs?.[1], action: p.blobs?.[2], ip: p.blobs?.[5] })), d1: active.d1.map(row => ({ action: row.action, detector_decision: row.detector_decision, suspicious: row.suspicious, path: row.path, ip: row.ip, origin_contacted: row.origin_contacted })) } : null }); }
  finally { Math.random = originalRandom; Date.now = originalNow; }
}
const highRiskCf = { botManagement: { score: 5, verifiedBot: false } };
function nonnavRequest(url='https://audit.example/', extra={}) {
  const req = request(url, { ...extra, headers: { accept:'*/*', 'sec-fetch-mode':'cors', 'sec-fetch-dest':'empty', ...extra.headers }, cf:{ ...highRiskCf, ...extra.cf } });
  if (extra.noFetchMode) req.headers.delete('sec-fetch-mode');
  return req;
}
function outcome(f) {
  const rows=requestEvents(f), last=rows.at(-1);
  return last ? { action:last.blobs[2], score:last.doubles[0], threat:last.doubles[1], origin:last.doubles[9], reason:last.blobs[6] } : null;
}
async function humanCookie(mod,f,ip='198.51.100.10') {
  const exp=Date.now()+3600000;
  return 'gw_human='+exp+'.'+await mod.hmac(f.env.COOKIE_SECRET,'human|'+exp+'|ip:'+ip);
}
async function shortPassCookie(mod,f,exp) {
  return 'gw_pass='+exp+'.'+await mod.hmac(f.env.COOKIE_SECRET,exp+'|198.51.100.10');
}
try {
  await test('unverified navigation still receives the interactive challenge',async()=>{
    const mod=await loadModule(),f=fixture();const res=await invoke(mod,f,request('https://audit.example/',{cf:highRiskCf}));
    assert.equal(res.status,403);assert.equal(outcome(f).action,'challenge');assert.equal(f.origin.length,0);
    assert.match(await res.text(),/cf-turnstile/);return {status:res.status,...outcome(f)};
  });
  const variants=[
    ['wildcard Accept without navigation metadata','/',{noFetchMode:true}],
    ['CORS JSON Accept','/',{headers:{accept:'application/json'}}],
    ['no-cors fetch metadata','/',{headers:{'sec-fetch-mode':'no-cors'}}],
    ['HEAD method','/',{method:'HEAD'}],
    ['JSON POST','/submit',{method:'POST',headers:{'content-type':'application/json'},body:'{"message":"ordinary fixture"}'}],
    ['machine API route','/api/status',{}],
    ['webhook route','/webhooks/receive',{method:'POST',headers:{'content-type':'application/json'},body:'{"event":"fixture"}'}],
    ['uncached static asset','/static/app.js',{}],
  ];
  for(const [name,url,init] of variants) await test('elevated unverified '+name+' is denied before origin',async()=>{
    const mod=await loadModule(),f=fixture();const res=await invoke(mod,f,nonnavRequest('https://audit.example'+url,init));
    assert.equal(res.status,403);assert.equal(f.origin.length,0);assert.equal(outcome(f).action,'block');
    assert.equal(outcome(f).origin,0);assert.doesNotMatch(await res.text(),/class="cf-turnstile"/);
    return {status:res.status,...outcome(f)};
  });
  for(const name of ['api','asset']) await test('ordinary below-threshold '+name+' traffic still succeeds',async()=>{
    const mod=await loadModule(),f=fixture();const url=name==='api'?'/api/status':'/static/app.js';
    const res=await invoke(mod,f,nonnavRequest('https://audit.example'+url,{cf:{botManagement:{score:99}},headers:{'user-agent':'AuditBrowser/1.0'}}));
    assert.equal(res.status,200);assert.equal(await res.text(),'LOCAL_ORIGIN_SENTINEL');assert.equal(f.origin.length,1);
    return {status:res.status,...outcome(f)};
  });
  await test('ordinary JSON API submission preserves its exact request body',async()=>{
    const mod=await loadModule(),f=fixture();const body='{"name":"ordinary request","count":2}';
    const res=await invoke(mod,f,nonnavRequest('https://audit.example/api/submit',{method:'POST',cf:{botManagement:{score:99}},headers:{'content-type':'application/json'},body}));
    assert.equal(res.status,200);assert.equal(f.origin[0].body.toString(),body);return {status:res.status};
  });
  for(const kind of ['pass','human']) await test('valid signed '+kind+' permits elevated non-navigation traffic',async()=>{
    const mod=await loadModule(),f=fixture();const cookie=kind==='pass'?'gw_pass='+await mod.makePass(f.env,'198.51.100.10'):await humanCookie(mod,f);
    const res=await invoke(mod,f,nonnavRequest('https://audit.example/api/status',{headers:{cookie}}));
    assert.equal(res.status,200);assert.equal(f.origin.length,1);assert.equal(outcome(f).action,'pass');
    return {status:res.status,...outcome(f)};
  });
  for(const kind of ['forged','wrong-ip','expired']) await test(kind+' clearance cannot exempt elevated non-navigation traffic',async()=>{
    const mod=await loadModule(),f=fixture();let cookie;
    if(kind==='forged')cookie='gw_pass='+(Date.now()+10000)+'.notavalidsignature';
    else if(kind==='wrong-ip')cookie='gw_pass='+await mod.makePass(f.env,'198.51.100.11');
    else cookie=await shortPassCookie(mod,f,Date.now()-1000);
    const res=await invoke(mod,f,nonnavRequest('https://audit.example/',{headers:{cookie}}));
    assert.equal(res.status,403);assert.equal(f.origin.length,0);return {status:res.status,...outcome(f)};
  });
  for(const kind of ['pass','human']) await test('signed '+kind+' never exempts recognized unsafe request content',async()=>{
    const mod=await loadModule(),f=fixture();const cookie=kind==='pass'?'gw_pass='+await mod.makePass(f.env,'198.51.100.10'):await humanCookie(mod,f);
    const res=await invoke(mod,f,nonnavRequest('https://audit.example/search?q='+encodeURIComponent('<script>'),{headers:{cookie}}));
    assert.equal(res.status,403);assert.equal(f.origin.length,0);return {status:res.status,...outcome(f)};
  });
  for(const verified of [true,false]) await test((verified?'published-IP verified':'spoofed')+' search crawler is denied by site bot policy',async()=>{
    const mod=await loadModule(),f=fixture({values:{'crawler:ranges':{google:[verified?'198.51.100.0/24':'203.0.113.0/24']}}});
    const res=await invoke(mod,f,nonnavRequest('https://audit.example/robots.txt',{headers:{'user-agent':'Googlebot/2.1; +http://www.google.com/bot.html'}}));
    assert.equal(res.status,403);assert.equal(f.origin.length,0);
    assert.equal(outcome(f).action,'block');assert.equal(outcome(f).origin,0);
    assert.match(outcome(f).reason,/automated client prohibited by site policy/);return {status:res.status,...outcome(f)};
  });
  for(const [name,cf] of [
    ['verified-bot flag',{botManagement:{score:99,verifiedBot:true}}],
    ['verified-bot category',{verifiedBotCategory:'Search Engine Optimization',botManagement:{score:99,verifiedBot:false}}],
    ['signed-agent flag',{botManagement:{score:99,signedAgent:true}}],
  ]) await test(name+' cannot be authorized by browser UA or signed human clearance',async()=>{
    const mod=await loadModule(),f=fixture();
    const cookie='gw_pass='+await mod.makePass(f.env,'198.51.100.10')+'; '+await humanCookie(mod,f);
    const res=await invoke(mod,f,nonnavRequest('https://audit.example/api/status',{headers:{cookie},cf}));
    assert.equal(res.status,403);assert.equal(f.origin.length,0);assert.equal(outcome(f).action,'block');
    assert.equal(outcome(f).origin,0);assert.match(outcome(f).reason,/prohibited by site policy/);
    return {status:res.status,...outcome(f)};
  });
  for(const endpoint of ['verify','human']) await test('identified bot is denied before the '+endpoint+' clearance endpoint',async()=>{
    const mod=await loadModule(),f=fixture();
    f.env.TURNSTILE_SECRET='offline-verify-secret';f.env.TURNSTILE_INVISIBLE_SECRET='offline-human-secret';
    const res=await invoke(mod,f,nonnavRequest('https://audit.example/__gw/'+endpoint,{
      method:'POST',headers:{'user-agent':'mcp/1.0.0','content-type':'application/x-www-form-urlencoded'},
      body:endpoint==='verify'?'cf-turnstile-response=offline-token&return=%2F':'offline-token',
    }));
    assert.equal(res.status,403);assert.equal(res.headers.get('set-cookie'),null);
    assert.equal(f.origin.length,0);assert.equal(f.unexpected.length,0,'Clearance endpoints must not contact Turnstile for a prohibited bot');
    assert.equal(outcome(f).action,'block');assert.match(outcome(f).reason,/automated client prohibited by site policy/);
    return {status:res.status,...outcome(f)};
  });
  for(const action of ['allow','block']) await test('explicit operator '+action+' override remains authoritative',async()=>{
    const mod=await loadModule(),f=fixture({values:{'override:198.51.100.10':{action,expiresAt:Date.now()+60000}}});
    const res=await invoke(mod,f,nonnavRequest('https://audit.example/',{headers:{'user-agent':'mcp/1.0.0'}}));
    assert.equal(res.status,action==='allow'?200:403);assert.equal(f.origin.length,action==='allow'?1:0);return {status:res.status,...outcome(f)};
  });
  await test('detector pause cannot permit an identified automated client',async()=>{
    const mod=await loadModule(),f=fixture({values:{cfg:{detectorOff:{'audit.example':Date.now()+60000}}}});
    const res=await invoke(mod,f,nonnavRequest('https://audit.example/',{headers:{'user-agent':'mcp/1.0.0'}}));
    assert.equal(res.status,403);assert.equal(f.origin.length,0);assert.equal(outcome(f).action,'block');
    assert.match(outcome(f).reason,/automated client prohibited by site policy/);return {status:res.status,...outcome(f)};
  });
  for(const kind of ['auto','reputation']) await test('detector pause retains active '+kind+' deny',async()=>{
    const mod=await loadModule(),f=fixture({values:{cfg:{detectorOff:{'audit.example':Date.now()+60000}},
      ...(kind==='auto'?{'auto:198.51.100.10':{until:Date.now()+60000,hits:1}}:{'rep:198.51.100.10':{score:75,reports:3}})}});
    const cookie='gw_pass='+await mod.makePass(f.env,'198.51.100.10');
    const res=await invoke(mod,f,nonnavRequest('https://audit.example/static/app.js',{headers:{cookie},cf:{botManagement:{score:99}}}));
    assert.equal(res.status,403);assert.equal(f.origin.length,0);return {status:res.status};
  });
  for(const method of ['GET','HEAD']) await test('narrow ACME '+method+' validation exception remains available to automation',async()=>{
    const mod=await loadModule(),f=fixture();
    const res=await invoke(mod,f,nonnavRequest('https://audit.example/.well-known/acme-challenge/offline_token-123',{method,headers:{'user-agent':'curl/8.0'}}));
    assert.equal(res.status,200);assert.equal(f.origin.length,1);assert.equal(outcome(f).action,'allow');
    assert.match(outcome(f).reason,/ACME validation route/);return {status:res.status,...outcome(f)};
  });
  await test('an ordinary request cannot exempt a later elevated asset request',async()=>{
    const mod=await loadModule(),f=fixture();
    const first=await invoke(mod,f,request());assert.equal(first.status,200);
    const next=await invoke(mod,f,nonnavRequest('https://audit.example/static/app.js'));
    assert.equal(next.status,403);assert.equal(f.origin.length,1);
    return {status:next.status,originCalls:f.origin.length,...outcome(f)};
  });
  await test('valid clearance permits repeat clean asset requests',async()=>{
    const mod=await loadModule(),f=fixture();const cookie='gw_pass='+await mod.makePass(f.env,'198.51.100.10');
    await invoke(mod,f,request('https://audit.example/static/app.js',{headers:{cookie},cf:{botManagement:{score:99}}}));
    const res=await invoke(mod,f,nonnavRequest('https://audit.example/static/app.js',{headers:{cookie},cf:{botManagement:{score:99}}}));
    assert.equal(res.status,200);assert.equal(f.origin.length,2);assert.doesNotMatch(requestEvents(f).at(-1).blobs[16],/cached verdict/);
    return {status:res.status,originCalls:f.origin.length};
  });
  await test('a later asset request cannot bypass newly confirmed reputation',async()=>{
    const mod=await loadModule(),f=fixture();const cookie='gw_pass='+await mod.makePass(f.env,'198.51.100.10');
    const url='https://audit.example/static/app.js';
    assert.equal((await invoke(mod,f,nonnavRequest(url,{headers:{cookie},cf:{botManagement:{score:99}}}))).status,200);
    f.storage.set('rep:198.51.100.10',{score:75,reports:5});
    const res=await invoke(mod,f,nonnavRequest(url,{headers:{cookie},cf:{botManagement:{score:99}}}));
    assert.equal(res.status,403);assert.equal(f.origin.length,1);assert.match(outcome(f).reason,/confirmed reputation/);
    return {status:res.status,originCalls:f.origin.length};
  });
  for(const key of ['override:','auto:','rep:']) await test('deny-state read error at '+key+' fails before origin',async()=>{
    const mod=await loadModule(),f=fixture();const originalGet=f.env.INTEL.get;
    f.env.INTEL.get=(name,...args)=>name===key+'198.51.100.10'?Promise.reject(Error('KV unavailable')):originalGet(name,...args);
    const cookie='gw_pass='+await mod.makePass(f.env,'198.51.100.10');
    const res=await invoke(mod,f,nonnavRequest('https://audit.example/static/app.js',{headers:{cookie},cf:{botManagement:{score:99}}}));
    assert.equal(res.status,503);assert.equal(f.origin.length,0);return {status:res.status};
  });
  await test('verified bot cannot reuse a human cleared asset decision',async()=>{
    const mod=await loadModule(),f=fixture();const cookie='gw_pass='+await mod.makePass(f.env,'198.51.100.10');
    const warm=await invoke(mod,f,request('https://audit.example/',{headers:{cookie}}));assert.equal(warm.status,200);
    const res=await invoke(mod,f,nonnavRequest('https://audit.example/static/app.js',{headers:{cookie},cf:{botManagement:{score:99,verifiedBot:true}}}));
    assert.equal(res.status,403);assert.equal(f.origin.length,1,'Only the human cache-warming request may reach origin');
    assert.equal(outcome(f).action,'block');assert.equal(outcome(f).origin,0);assert.match(outcome(f).reason,/verified bot prohibited/);
    return {status:res.status,originCalls:f.origin.length,...outcome(f)};
  });
  await test('asset request cannot bypass an existing automatic block',async()=>{
    let now=originalNow();Date.now=()=>now;
    const mod=await loadModule(),f=fixture();const cookie='gw_pass='+await mod.makePass(f.env,'198.51.100.10');
    await invoke(mod,f,request('https://audit.example/',{headers:{cookie}}));
    f.storage.set('auto:198.51.100.10',{until:now+3600000,hits:1,reason:'fixture active automatic block'});
    now+=31000;
    const res=await invoke(mod,f,nonnavRequest('https://audit.example/static/app.js',{headers:{cookie},cf:{botManagement:{score:99}}}));
    assert.equal(res.status,403);assert.equal(f.origin.length,1);
    return {status:res.status,originCalls:f.origin.length,...outcome(f)};
  });
  await test('expired clearance cannot permit an elevated asset request',async()=>{
    let now=originalNow();Date.now=()=>now;
    const mod=await loadModule(),f=fixture();const cookie=await shortPassCookie(mod,f,now+1000);
    await invoke(mod,f,request('https://audit.example/',{headers:{cookie}}));now+=2000;
    const res=await invoke(mod,f,nonnavRequest('https://audit.example/static/app.js',{headers:{cookie}}));
    assert.equal(res.status,403);assert.equal(f.origin.length,1);return {status:res.status,...outcome(f)};
  });
  await test('cleared asset requests still undergo complete unsafe-content inspection',async()=>{
    const mod=await loadModule(),f=fixture();const cookie='gw_pass='+await mod.makePass(f.env,'198.51.100.10');
    await invoke(mod,f,request('https://audit.example/',{headers:{cookie}}));
    const res=await invoke(mod,f,nonnavRequest('https://audit.example/static/app.js?q='+encodeURIComponent('<script>'),{headers:{cookie},cf:{botManagement:{score:99}}}));
    assert.equal(res.status,403);assert.equal(f.origin.length,1);return {status:res.status,...outcome(f)};
  });
} finally {
  globalThis.fetch=originalFetch;Math.random=originalRandom;console.error=originalError;Date.now=originalNow;
}
const result={source:input,checkedAt:new Date().toISOString(),scope:'Full Worker handler with in-memory bindings and intercepted origin fetches; no live services or network',total:testResults.length,passed:testResults.filter(x=>x.passed).length,failed:testResults.filter(x=>!x.passed).length,tests:testResults};
await fs.writeFile(reportPath,JSON.stringify(result,null,2)+'\n');
for(const row of testResults)console.log((row.passed?'PASS ':'FAIL ')+row.name+(row.passed?'':'\n'+row.error));
console.log(JSON.stringify({suite:'nonnav',passed:result.passed,total:result.total,failed:result.failed}));
if(result.failed)process.exitCode=1;
