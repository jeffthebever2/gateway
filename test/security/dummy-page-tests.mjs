import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const target = path.resolve(process.argv[2] || path.join(here, '../../src/worker.js'));
const source = fs.readFileSync(target, 'utf8');
const esc = source.split('\n').find(line => line.startsWith('const esc ='));
const robots = source.split('\n').find(line => line.startsWith('const ROBOTS_TXT ='));
const start = source.indexOf('function playDummyResponse(');
const end = source.indexOf('\n}', start) + 2;
assert(esc && robots && start >= 0 && end > start);
const render = new Function('Response', esc + '\n' + robots + '\n' + source.slice(start, end) + '\nreturn playDummyResponse;')(Response);
const rows = [];
async function test(name, fn) { await fn(); rows.push({ name, passed: true }); }
function request(method = 'GET') { return new Request('https://example.com/', { method }); }

await test('a URL-valid hostname containing an entity displays as literal text', async () => {
  const response = render(request(), new URL('https://www.&copy;.example/'));
  const html = await response.text();
  assert.equal(response.status, 200);
  assert(html.includes('<title>&amp;copy;.example</title>'));
  assert(html.includes('<h1>&amp;copy;.example</h1>'));
  assert(!html.includes('<title>&copy;.example</title>'));
});
await test('the renderer escapes HTML metacharacters defensively', async () => {
  // A synthetic renderer input tests the boundary; this is not a claim that a
  // browser URL parser accepts angle brackets in an HTTP hostname.
  const response = render(request(), { hostname: 'www.<tag>"\'&.example', pathname: '/' });
  const html = await response.text();
  assert(html.includes('&lt;tag&gt;&quot;&#39;&amp;.example'));
  assert(!html.includes('<tag>'));
});
await test('ordinary domains and the play page keep their existing content and security headers', async () => {
  for (const [host, title] of [['www.example.com', 'example.com'], ['play.scotthome.xyz', 'Temporary test page']]) {
    const response = render(request(), new URL('https://' + host + '/'));
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(response.headers.get('content-security-policy'), "default-src 'none'; frame-ancestors 'none'");
    assert((await response.text()).includes('<h1>' + title + '</h1>'));
  }
});
await test('HEAD has no body, unknown paths remain404 and unsupported methods remain405', async () => {
  const head = render(request('HEAD'), new URL('https://example.com/'));
  assert.equal(head.status, 200); assert.equal(await head.text(), '');
  const missing = render(request(), new URL('https://example.com/unknown'));
  assert.equal(missing.status, 404); assert((await missing.text()).includes('<h1>Not found</h1>'));
  const post = render(request('POST'), new URL('https://example.com/'));
  assert.equal(post.status, 405); assert.equal(post.headers.get('allow'), 'GET, HEAD');
});
await test('non-play robots stays plain text and play robots stays404', async () => {
  const robots = render(request(), new URL('https://example.com/robots.txt'));
  assert.equal(robots.status, 200); assert(robots.headers.get('content-type').startsWith('text/plain'));
  assert((await robots.text()).startsWith('User-agent: *\n'));
  assert.equal(render(request(), new URL('https://play.scotthome.xyz/robots.txt')).status, 404);
});

process.stdout.write(JSON.stringify({ suite: 'dummy-pages', source: target, passed: rows.length, total: rows.length, failed: 0, tests: rows }) + '\n');
