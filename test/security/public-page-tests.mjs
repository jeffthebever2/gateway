import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';

const dir = path.dirname(fileURLToPath(import.meta.url));
const target = path.resolve(process.argv[2] || path.join(dir, '../../src/worker.js'));
const source = fs.readFileSync(target, 'utf8');
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-security-public-pages-'));
process.once('exit', () => fs.rmSync(tempDir, { recursive: true, force: true }));
const rows = [];
function load(text) {
  const a = text.indexOf('const esc ='), b = text.indexOf('async function verify(', a);
  assert(a >= 0 && b > a);
  const code = text.slice(a, b).replaceAll('export function ', 'function ');
  return new Function('Response', 'PRO_HOSTS', code + '\nreturn {hackerBlock,hackerChallenge,proBlock,proChallenge,blockResponse,challengeResponse};')(Response, new Set(['play.scotthome.xyz']));
}
const fixed = load(source);
const input = {site:'example.com',ip:'203.0.113.47',country:'ZZ',ray:'fixture-ray-917',score:97,sitekey:'public-site-key',ret:'/account?a=1&b=2'};
async function test(name, fn) { await fn(); rows.push({name,passed:true}); }
function privateDetailsAbsent(html, ip=input.ip) {
  assert(!html.includes(ip), 'Client address must not be in the page source');
  assert(!html.includes('97/100'), 'Exact score must not be in the page source');
  assert(!/threat score|whoami|Your IP/i.test(html), 'Public diagnostic details must not remain');
}

await test('standard block page removes diagnostic details and retains its support reference', () => {
  const html=fixed.hackerBlock(input); privateDetailsAbsent(html);
  assert(html.includes(input.ray)); assert(html.includes('ACCESS<br>DENIED'));
});
await test('standard challenge removes score without breaking the verification form', () => {
  const html=fixed.hackerChallenge(input); privateDetailsAbsent(html);
  assert(html.includes('method="POST" action="/__gw/verify"'));
  assert(html.includes('data-action="gw_challenge"'));
  assert(html.includes(input.sitekey)); assert(html.includes('/account?a=1&amp;b=2'));
});
await test('professional block pages remove IPv4, IPv6 and location details', () => {
  for(const ip of [input.ip,'2001:db8::cafe']){
    const html=fixed.proBlock({...input,ip}); privateDetailsAbsent(html,ip);
    assert(html.includes(input.ray)); assert(!html.includes(' · ZZ'));
  }
});
await test('both block response themes preserve local403 and no-store behavior', async () => {
  for(const host of ['example.com','play.scotthome.xyz']){
    const r=fixed.blockResponse(host,input.ip,input.ray,{score:97},input.country);
    assert.equal(r.status,403); assert.equal(r.headers.get('cache-control'),'no-store');
    privateDetailsAbsent(await r.text());
  }
});
await test('both challenge response themes preserve Turnstile action, return path and support reference', async () => {
  for(const host of ['example.com','play.scotthome.xyz']){
    const r=fixed.challengeResponse({TURNSTILE_SITEKEY:input.sitekey},host,input.ret,input.ray,{score:97});
    assert.equal(r.status,403); assert.equal(r.headers.get('cache-control'),'no-store');
    const html=await r.text(); privateDetailsAbsent(html);
    assert(html.includes('data-action="gw_challenge"')); assert(html.includes(input.ray));
    assert(html.includes('/account?a=1&amp;b=2'));
  }
});
await test('return URL and public reference escaping remain intact', async () => {
  const r=fixed.challengeResponse({TURNSTILE_SITEKEY:'key"<tag>'},'example.com','/safe?x="<tag>','trace"<tag>',{score:97});
  const html=await r.text(); assert(!html.includes('<tag>')); assert(html.includes('&lt;tag&gt;'));
});
const report={source:target,scope:'Actual public template and response functions; no network requests',passed:rows.length,total:rows.length,failed:0,tests:rows};
fs.writeFileSync(path.join(tempDir,'results.json'),JSON.stringify(report,null,2)+'\n');
process.stdout.write(JSON.stringify({suite:'public-pages',passed:rows.length,total:rows.length,failed:0})+'\n');
