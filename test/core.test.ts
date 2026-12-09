import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { compare, parseRun, toJSON, toMarkdown } from '../src/core.js';
import { judgeHttps } from '../src/https-check.js';
import { lookup, type Lookup } from '../src/resolve.js';

// npm scripts run from the repo root; compiled tests live in dist/, fixtures stay in the source tree.
const root = process.cwd();
const fixture = (name: string) => parseRun(readFileSync(join(root, name), 'utf8'));

test('agreement: authoritative matches plan, recursive matches authoritative', () => {
  const r = compare(fixture('test/fixtures/agreement.json'));
  assert.equal(r.readiness, 'ready');
  assert.equal(r.results[0].verdict, 'agree');
  assert.deepEqual(r.counts, { ok: 1, wait: 0, fail: 0 });
});

test('stale record: recursive still serves the snapshot value, with remaining TTL', () => {
  const r = compare(fixture('test/fixtures/stale.json'));
  assert.equal(r.readiness, 'waiting');
  assert.equal(r.results[0].verdict, 'stale');
  assert.match(r.results[0].note, /192\.0\.2\.10/);
  assert.match(r.results[0].note, /Clears within 28m 32s/);
});

test('NXDOMAIN at the authoritative source blocks the cutover, whatever recursive says', () => {
  const r = compare(fixture('test/fixtures/nxdomain.json'));
  assert.equal(r.readiness, 'blocked');
  assert.equal(r.results[0].verdict, 'authoritative-nxdomain');
  assert.equal(r.results[0].recursive[0].verdict, 'stale');
});

test('timeout: a recursive resolver that did not answer is a wait, not a pass', () => {
  const r = compare(fixture('test/fixtures/timeout.json'));
  assert.equal(r.readiness, 'waiting');
  assert.equal(r.results[0].verdict, 'timeout');
});

test('sample cutover covers every verdict the demo shows', () => {
  const r = compare(fixture('fixtures/sample-cutover.json'));
  assert.deepEqual(
    r.results.map((x) => `${x.name} ${x.type} ${x.verdict}`),
    [
      'example.com A agree',
      'example.com AAAA agree',
      'www.example.com CNAME agree',
      'shop.example.com A stale',
      'api.example.com A timeout',
      'beta.example.com A negative-cached',
      'app.example.com A disagree',
      'cdn.example.com CNAME authoritative-nxdomain',
      'dev.example.com A servfail',
    ],
  );
  assert.equal(r.readiness, 'blocked');
});

test('value comparison ignores case, order and trailing dots', () => {
  const run = fixture('test/fixtures/agreement.json');
  run.records[0].expected = ['203.0.113.20', '203.0.113.21'];
  run.observations[0].answer.values = ['203.0.113.21', '203.0.113.20'];
  run.observations[1].answer.values = ['203.0.113.20', '203.0.113.21'];
  assert.equal(compare(run).results[0].verdict, 'agree');
});

test('parseRun rejects bad input with an actionable message', () => {
  assert.throws(() => parseRun('{'), /not valid JSON/);
  assert.throws(() => parseRun('{"title":"x"}'), /"records" array/);
  assert.throws(() => parseRun('{"title":"x","records":[{"name":"a.example","type":"MX"}],"snapshot":[],"resolvers":[],"observations":[]}'), /Unsupported record type "MX"/);
});

function fake(err?: string, rows = [{ address: '203.0.113.20', ttl: 300 }]): Lookup {
  const fail = () => Promise.reject(Object.assign(new Error(err), { code: err }));
  return {
    resolve4: () => (err ? fail() : Promise.resolve(rows)),
    resolve6: () => (err ? fail() : Promise.resolve([])),
    resolveCname: () => (err ? fail() : Promise.resolve(['target.example.com'])),
  };
}

test('lookup maps node:dns error codes to DNS status', async () => {
  assert.deepEqual(await lookup(fake(), 'a.example', 'A'), { status: 'NOERROR', values: ['203.0.113.20'], ttl: 300 });
  assert.deepEqual(await lookup(fake(), 'a.example', 'CNAME'), { status: 'NOERROR', values: ['target.example.com'] });
  assert.equal((await lookup(fake('ENOTFOUND'), 'a.example', 'A')).status, 'NXDOMAIN');
  assert.equal((await lookup(fake('ESERVFAIL'), 'a.example', 'A')).status, 'SERVFAIL');
  assert.equal((await lookup(fake('ETIMEOUT'), 'a.example', 'A')).status, 'TIMEOUT');
  assert.equal((await lookup(fake('EREFUSED'), 'a.example', 'A')).status, 'REFUSED');
  assert.deepEqual(await lookup(fake('ENODATA'), 'a.example', 'AAAA'), { status: 'NOERROR', values: [] });
  assert.deepEqual(await lookup(fake('EBADRESP'), 'a.example', 'A'), { status: 'ERROR', values: [], error: 'EBADRESP' });
});

// Snapshot tests. Regenerate after an intended change with: UPDATE_SNAPSHOTS=1 npm test
for (const [file, render] of [
  ['sample-report.md', toMarkdown],
  ['sample-report.json', toJSON],
] as const) {
  test(`report snapshot: ${file}`, () => {
    const actual = render(compare(fixture('fixtures/sample-cutover.json')));
    const path = join(root, 'test/snapshots', file);
    if (process.env.UPDATE_SNAPSHOTS) writeFileSync(path, actual);
    assert.equal(actual, readFileSync(path, 'utf8'));
  });
}

test('HTTPS check judges certificate name, trust, expiry and server errors', () => {
  const now = Date.parse('2026-01-15T00:00:00Z');
  const cert = { subject: { CN: 'www.example.com' }, subjectaltname: 'DNS:www.example.com, DNS:example.com', issuer: { O: 'Example CA' }, valid_from: 'Jan  1 00:00:00 2026 GMT', valid_to: 'Apr  1 00:00:00 2026 GMT' } as never;
  assert.deepEqual(judgeHttps('www.example.com', cert, null, 200, now), { daysLeft: 76, problems: [] });
  assert.match(judgeHttps('shop.example.com', cert, null, 200, now).problems[0], /does not cover shop\.example\.com/);
  assert.match(judgeHttps('example.com', cert, 'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 200, now).problems[0], /not trusted/);
  assert.match(judgeHttps('example.com', cert, null, 200, Date.parse('2026-03-25T00:00:00Z')).problems[0], /expires in 7 days/);
  assert.match(judgeHttps('example.com', cert, null, 502, now).problems[0], /HTTP 502/);
});
