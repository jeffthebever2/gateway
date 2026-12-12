// Replays ordinary visitor sessions (real browsers, phones, school Chromebooks, app pages, forms, media) through the
// gateway and reports where each request ended up. Used by the day and night legitimate-traffic tests: none of
// these may ever be blocked.
import gateway from '../../src/worker.js';

export function makeVisitorHarness({ night = false } = {}) {
  const kv = new Map([['config:trap-hosts', JSON.stringify(['trap.example'])], ['cfg', JSON.stringify({ night: night ? { start: 0, end: 24 } : { off: true } })]]);
  const INTEL = { get: async (k, t) => kv.has(k) ? (t === 'json' || t?.type === 'json' ? JSON.parse(kv.get(k)) : kv.get(k)) : null, getWithMetadata: async () => ({ value: null, metadata: null }), put: async (k, v) => void kv.set(k, v), delete: async (k) => void kv.delete(k), list: async () => ({ keys: [], list_complete: true }) };
  const origin = [];
  globalThis.fetch = async (input, init) => { const r = input instanceof Request && !init ? input : new Request(input, init); origin.push(r.method + ' ' + r.url); return new Response('origin', { status: 200, headers: { 'content-type': 'text/html' } }); };
  const env = { INTEL, COOKIE_SECRET: 'k'.repeat(40), DASH_HOST: 'gw.example', OPERATOR_EMAIL: 'owner@example.com', TURNSTILE_SITEKEY: 'x', TURNSTILE_INVISIBLE_SITEKEY: 'y', TURNSTILE_SECRET: 'z' };
  const jar = new Map();
  async function send(host, path, { ip, country = 'US', org = 'Comcast Cable Communications, LLC', asn = 7922, headers = {}, method = 'GET', body, proto = 'HTTP/2', cf = {} } = {}) {
    const ck = jar.get(ip); const h = { 'cf-connecting-ip': ip, ...headers }; if (ck) h.cookie = ck;
    for (const [k, v] of Object.entries(h)) if (v === '') delete h[k];
    const request = new Request('https://' + host + path, { method, body, headers: h });
    Object.defineProperty(request, 'cf', { value: { country, colo: 'ORD', asn, asOrganization: org, httpProtocol: proto, tlsVersion: 'TLSv1.3', clientTcpRtt: 30, ...cf } });
    const waiting = []; const before = origin.length;
    const res = await gateway.fetch(request, env, { waitUntil: (p) => waiting.push(p), passThroughOnException() {} });
    await Promise.allSettled(waiting);
    const sc = res.headers.get('set-cookie'); if (sc) jar.set(ip, sc.split(/,(?=\s*gw_)/).map((s) => s.split(';')[0].trim()).join('; '));
    const txt = method === 'HEAD' ? '' : await res.text();
    const kind = origin.length > before ? 'origin' : /turnstile|challenge|Checking|verify/i.test(txt) ? 'challenge' : res.status === 403 ? 'block' : 'other';
    return { status: res.status, kind };
  }
  return { send };
}

export const chrome = (v = 150) => ({ 'user-agent': `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${v}.0.0.0 Safari/537.36`, 'accept-language': 'en-US,en;q=0.9', 'sec-ch-ua': `"Chromium";v="${v}", "Google Chrome";v="${v}", "Not;A=Brand";v="99"`, 'sec-ch-ua-mobile': '?0', 'sec-ch-ua-platform': '"Windows"', 'accept-encoding': 'gzip, deflate, br, zstd' });
export const safariIOS = { 'user-agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 26_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Mobile/15E148 Safari/604.1', 'accept-language': 'en-US,en;q=0.9', 'accept-encoding': 'gzip, deflate, br' };
export const firefox = { 'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0', 'accept-language': 'en-US,en;q=0.5', 'accept-encoding': 'gzip, deflate, br, zstd' };
export const nav = { accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document', 'sec-fetch-site': 'none', 'sec-fetch-user': '?1', 'upgrade-insecure-requests': '1' };
export const sub = (dest, accept = '*/*', mode = 'no-cors') => ({ accept, 'sec-fetch-mode': mode, 'sec-fetch-dest': dest, 'sec-fetch-site': 'same-origin' });
export const sessions = {
  'chrome home visit': async (ip, b = chrome()) => [
    ['/', { ...b, ...nav }], ['/assets/index-abc123.js', { ...b, ...sub('script') }], ['/assets/index-abc123.css', { ...b, ...sub('style', 'text/css,*/*;q=0.1') }],
    ['/favicon.ico', { ...b, ...sub('image', 'image/avif,image/webp,*/*') }], ['/manifest.webmanifest', { ...b, ...sub('manifest', '*/*', 'cors') }], ['/sw.js', { ...b, ...sub('serviceworker'), 'service-worker': 'script' }],
    ['/fonts/inter.woff2', { ...b, ...sub('font', '*/*', 'cors'), origin: 'https://site.example' }], ['/api/posts?page=1', { ...b, ...sub('empty', 'application/json', 'cors') }],
    ['/about', { ...b, ...nav, 'sec-fetch-site': 'same-origin', referer: 'https://site.example/' }], ['/apple-touch-icon.png', { ...b, ...sub('image', 'image/*') }],
  ],
};

export const corpus = [
  ['Chrome Windows Comcast', '73.15.20.1', chrome(), {}],
  ['Chrome old school Chromebook', '64.113.185.81', { ...chrome(138), 'user-agent': 'Mozilla/5.0 (X11; CrOS x86_64 16181.61.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36', 'sec-ch-ua-platform': '"Chrome OS"' }, { org: 'Metropolitan Educational Council', asn: 11975 }],
  ['Safari iPhone T-Mobile', '2607:fb91:1690:8faa::1', safariIOS, { org: 'T-Mobile USA, Inc.', asn: 21928, proto: 'HTTP/3' }],
  ['Safari iPhone Verizon', '174.200.1.5', safariIOS, { org: 'Verizon Business', asn: 6167, proto: 'HTTP/3' }],
  ['Firefox Charter', '24.30.1.2', firefox, { org: 'Charter Communications Inc', asn: 20115 }],
  ['Chrome Android AT&T', '107.77.1.9', { ...chrome(), 'user-agent': 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Mobile Safari/537.36', 'sec-ch-ua-mobile': '?1', 'sec-ch-ua-platform': '"Android"' }, { org: 'AT&T Mobility LLC', asn: 20057 }],
  ['Edge Windows Spectrum', '75.180.2.3', { ...chrome(), 'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36 Edg/150.0.0.0' }, { org: 'Charter Communications', asn: 11426 }],
  ['Safari Mac Comcast HTTP/1.1?', '73.15.22.9', { 'user-agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Safari/605.1.15', 'accept-language': 'en-US,en;q=0.9' }, {}],
  ['iOS Instagram in-app', '174.200.9.9', { ...safariIOS, 'user-agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 26_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Instagram 400.0.0.0 (iPhone16,2; iOS 26_1; en_US)' }, { org: 'Verizon Business', asn: 6167 }],
  ['Brave Windows Cox', '68.100.1.1', { ...chrome(), 'sec-ch-ua': '"Brave";v="150", "Chromium";v="150", "Not;A=Brand";v="99"' }, { org: 'Cox Communications Inc.', asn: 22773 }],
];
// Each entry: [label, outcome]. Outcome is the kind recorded for that request.
export async function runExtras(send) {

  const ip0 = '73.15.30.4', b = { ...chrome() };
  const res = [];
  const run = async (label, p, h, o = {}) => { const r = await send('site.example', p, { ip: o.ip || ip0, headers: o.bare ? h : { ...b, ...h }, ...o }); res.push([label, r.kind, r.status]); };
  await run('nav', '/', nav);
  for (let i = 0; i < 60; i++) await run('spa chunk', '/assets/chunk-' + i + '.js', sub('script'));
  for (let i = 0; i < 40; i++) await run('gallery img', '/images/photo-' + i + '.webp', sub('image', 'image/avif,image/webp,*/*'));
  await run('video range', '/media/intro.mp4', { ...sub('video'), range: 'bytes=0-' });
  await run('preflight', '/api/contact', { 'access-control-request-method': 'POST', origin: 'https://site.example', ...sub('empty', '*/*', 'cors') }, { method: 'OPTIONS' });
  await run('contact form', '/contact', { ...nav, 'sec-fetch-site': 'same-origin', 'content-type': 'application/x-www-form-urlencoded', origin: 'https://site.example', referer: 'https://site.example/contact' }, { method: 'POST', body: 'name=Jane+Doe&email=jane%40example.com&message=Hi%2C+do+you+do+weekend+appointments%3F' });
  await run('json api post', '/api/cart', { ...sub('empty', 'application/json', 'cors'), 'content-type': 'application/json', origin: 'https://site.example' }, { method: 'POST', body: JSON.stringify({ item: 'sku-12', qty: 2 }) });
  await run('head', '/', {}, { method: 'HEAD' });
  for (let i = 0; i < 8; i++) await run('refresh', '/', { ...nav, 'cache-control': 'max-age=0' });
  for (let i = 0; i < 3; i++) await run('typo 404', '/abuot' + i, { ...nav, 'sec-fetch-site': 'same-origin' });
  await run('websocket', '/ws', { upgrade: 'websocket', connection: 'Upgrade', 'sec-websocket-version': '13', 'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==', origin: 'https://site.example' });
  await run('private relay', '/', { ...safariIOS, ...nav }, { ip: '172.225.10.1', org: 'Akamai Technologies, Inc.', asn: 36183, proto: 'HTTP/3', bare: true });
  await run('private relay cf', '/', { ...safariIOS, ...nav }, { ip: '104.28.1.2', org: 'Cloudflare, Inc.', asn: 13335, proto: 'HTTP/3', bare: true });
  await run('no accept-language', '/', { ...nav, 'accept-language': '' }, { ip: '73.15.30.9' });
  await run('google translate proxy', '/', { ...nav }, { ip: '66.249.80.1', org: 'Google LLC', asn: 15169 });
  await run('query utm', '/?utm_source=facebook&utm_medium=social&fbclid=IwAR0abc', { ...nav, 'sec-fetch-site': 'cross-site', referer: 'https://l.facebook.com/' }, { ip: '73.15.30.10' });
  await run('search with quotes', '/search?q=%22hair+salon%22+near+me+%26+prices', { ...nav, 'sec-fetch-site': 'same-origin' }, { ip: '73.15.30.11' });
  await run('blog slug sql words', '/blog/how-to-select-the-best-union-for-your-team', { ...nav }, { ip: '73.15.30.12' });
  await run('path with admin word', '/administration-services', { ...nav }, { ip: '73.15.30.13' });
  await run('wellknown security', '/.well-known/security.txt', {}, { ip: '73.15.30.14' });
  await run('wellknown aasa', '/.well-known/apple-app-site-association', { 'user-agent': 'AASA-Bot/1.0.0' }, { ip: '17.1.1.1', org: 'Apple Inc.', asn: 714 });
  await run('next data', '/_next/data/build123/index.json', sub('empty', '*/*', 'cors'), { ip: '73.15.30.15' });
  await run('rss reader', '/feed.xml', { 'user-agent': 'Feedly/1.0 (+http://www.feedly.com/fetcher.html; 3 subscribers)', accept: 'application/rss+xml' }, { ip: '52.1.1.1', org: 'Amazon.com, Inc.', asn: 16509 });
  return res;
}
