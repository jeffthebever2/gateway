// Ordinary visitors must reach the site during overnight strict mode. A false positive here is a release blocker.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeVisitorHarness, sessions, corpus, runExtras } from './helpers/legit-traffic.mjs';

// Decided by documented site policy rather than by scoring: verified and declared bots are blocked on normal sites.
const POLICY = new Set(['google translate proxy', 'wellknown aasa']);
// Connections through iCloud Private Relay or a VPN may be asked for a check, but are never blocked outright.
const CHECK_OK = new Set(['private relay', 'private relay cf']);

test('every ordinary browser session reaches the site (night)', async () => {
  const { send } = makeVisitorHarness({ night: true });
  for (const [name, ip, b, opts] of corpus) {
    const bad = [];
    for (const [p, h] of await sessions['chrome home visit'](ip, b)) {
      const r = await send('site.example', p, { ip, headers: h, ...opts });
      if (r.kind !== 'origin') bad.push(p + ' ' + r.kind + ' ' + r.status);
    }
    assert.deepEqual(bad, [], name);
  }
});

test('ordinary site use (assets, media, forms, APIs, refreshes, typos) is never blocked (night)', async () => {
  const { send } = makeVisitorHarness({ night: true });
  for (const [label, kind, status] of await runExtras(send)) {
    if (POLICY.has(label)) continue;
    if (CHECK_OK.has(label)) assert.notEqual(kind, 'block', label + ' ' + status);
    else assert.equal(kind, 'origin', label + ' ' + kind + ' ' + status);
  }
});
