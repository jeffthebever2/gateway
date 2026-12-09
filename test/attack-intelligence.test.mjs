import { test } from 'node:test';
import assert from 'node:assert/strict';
import { classifyAttackEvent, summarizeAttackIncidents, explainAttackIncident } from '../src/worker.js';

const now = Date.now();
const event = (offset, path, extra = {}) => ({
  ts: now + offset, host: 'audit.example', ip: '203.0.113.1', path,
  action: 'block', status: 403, suspicious: 1, origin_contacted: 0,
  reasons: 'threat:probe path +45', ...extra,
});

// AI calls need a budget counter; this one always has room.
const RATE = { idFromName: (n) => n, get: () => ({ reserveInference: async () => true }) };

test('classifies evidence without calling a generic probe a known vulnerability', () => {
  assert.equal(classifyAttackEvent(event(0, 'GET /.env')).type, 'secret-file probe');
  assert.equal(classifyAttackEvent(event(0, 'GET /wp-admin/')).type, 'software probing');
  assert.equal(classifyAttackEvent(event(0, 'GET /?id=1', { reasons:'threat:exploit-like path +45' })).type, 'possible exploit');
  assert.equal(classifyAttackEvent(event(0, 'GET /.well-known/mcp.json')), null);
  assert.equal(classifyAttackEvent(event(0, 'GET /robots.txt', { suspicious:0, reasons:'verified bot prohibited by site policy' })), null);
  assert.equal(classifyAttackEvent(event(0, 'GET /.env', { fingerprint:'drill:fake' })), null);
});

test('groups a campaign, starts a new episode after quiet, and retains unknown origin outcomes', () => {
  const rows = [
    event(-65*60000, 'GET /.env'),
    event(-12*60000, 'GET /.env'),
    event(-10*60000, 'GET /.git/config', { ip:'203.0.113.2', action:'allow', status:200, origin_contacted:1 }),
    event(-9*60000, 'GET /.git/config', { ip:'203.0.113.3', origin_contacted:null }),
    event(-8*60000, 'GET /wp-admin/', { origin_contacted:0 }),
  ];
  const out = summarizeAttackIncidents(rows, { now, capped:true });
  assert.equal(out.incidents.length, 3);
  const recent = out.incidents.find(x => x.type === 'secret-file probe' && x.requests === 3);
  assert.equal(recent.distinctIps, 3);
  assert.equal(recent.distinctPaths, 2);
  assert.equal(recent.durationMs, 3*60000);
  assert.deepEqual(recent.targetHints, [{ name:'repository metadata paths', count:2 }, { name:'environment or credential file names', count:1 }]);
  assert.equal(recent.originContacted, 1);
  assert.equal(recent.originNotContacted, 1);
  assert.equal(recent.originUnknown, 1);
  assert.deepEqual(recent.originStatuses, { 200:1 });
  assert.equal(recent.priority, 'review origin');
  assert.equal(recent.partial, true);
  assert.deepEqual(recent.relatedTechniques, ['software probing']);
  assert.equal(out.capped, true);
  assert.match(out.note, /does not prove/);
  assert.notEqual(recent.id, out.incidents.find(x => x.type === 'secret-file probe' && x.requests === 1).id);
});

test('does not infer attempts from benign traffic or count a weighted sample as separate requests', () => {
  const out = summarizeAttackIncidents([
    event(-1000, 'GET /', { suspicious:0, reasons:'automation:cloud hosting +10', action:'allow', weight:100 }),
    event(-2000, 'GET /', { suspicious:0, reasons:'verified bot prohibited by site policy' }),
    event(-3000, 'GET /.env', { weight:100 }),
  ], { now });
  assert.equal(out.incidents.length, 1);
  assert.equal(out.incidents[0].requests, 1);
});

test('AI receives bounded incident facts without attacker paths, IPs or request text', async () => {
  const incident = summarizeAttackIncidents([event(-1000,'GET /.env', { ip:'203.0.113.7' })], { now }).incidents[0];
  let input;
  const env = { RATE, AI:{ async run(_model, args) { input = JSON.stringify(args); return {response:'A secret-file probe was blocked.'}; } } };
  const answer = await explainAttackIncident(env,incident);
  assert.equal(answer.source,'Workers AI');
  assert.doesNotMatch(input,/\.env|203\.0\.113\.7|samplePaths/);
  assert.match(input,/secret-file probe/);
  assert.match(input,/environment or credential file names/);
});

test('incident analyst rejects a claim that local blocks received no HTTP response', async () => {
  const incident = summarizeAttackIncidents([event(-1000,'GET /.env')], { now }).incidents[0];
  const env = { RATE, AI:{ async run() { return {response:'The blocked request did not receive an HTTP response.'}; } } };
  const answer = await explainAttackIncident(env,incident);
  assert.equal(answer.source,'recorded signals');
  assert.match(answer.text,/do not establish intent or a successful exploit/);
});
