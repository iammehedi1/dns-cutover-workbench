import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import {
  analyze,
  matrix,
  parsePlan,
  parseRun,
  parseSnapshot,
  planCutover,
  prepare,
  propagationCurve,
  recursiveAnswer,
  runAt,
  SCENARIOS,
  scenarioById,
  scenarioPlan,
  serialCompare,
  spfCovers,
  toJSON,
  toMarkdown,
  zoneChecks,
  type Answer,
  type CutoverRun,
  type Observation,
  type RecordType,
} from '../src/core/index.js';

// npm scripts run from the repo root; compiled tests live in dist/, fixtures stay in the source tree.
const root = process.cwd();
const fixture = (name: string) => parseRun(readFileSync(join(root, name), 'utf8'));
const ok = (values: string[], ttl?: number, extra: Partial<Answer> = {}): Answer => ({ status: 'NOERROR', values, ...(ttl !== undefined ? { ttl } : {}), ...extra });

// ---------- propagation matrix (v1 fixtures still load) ----------

test('agreement: authoritative matches plan, recursive matches authoritative', () => {
  const r = matrix(fixture('test/fixtures/agreement.json'));
  assert.equal(r[0]!.verdict, 'agree');
});

test('stale record: recursive still serves the snapshot value, with remaining TTL', () => {
  const r = matrix(fixture('test/fixtures/stale.json'))[0]!;
  assert.equal(r.verdict, 'stale');
  assert.match(r.note, /192\.0\.2\.10.*Clears within 28m 32s/);
  assert.equal(r.clearsIn, 1712);
});

test('NXDOMAIN at the authoritative source blocks the cutover, whatever recursive says', async () => {
  const rep = await analyze(fixture('test/fixtures/nxdomain.json'));
  assert.equal(rep.readiness, 'blocked');
  assert.equal(rep.results[0]!.verdict, 'authoritative-nxdomain');
  assert.equal(rep.results[0]!.recursive[0]!.verdict, 'stale');
});

test('timeout: a recursive resolver that did not answer is a wait, not a pass', async () => {
  const rep = await analyze(fixture('test/fixtures/timeout.json'));
  assert.equal(rep.readiness, 'waiting');
  assert.equal(rep.results[0]!.verdict, 'timeout');
});

test('v1 sample run still covers every verdict and renders the same report', async () => {
  const rep = await analyze(fixture('fixtures/sample-cutover.json'));
  assert.deepEqual(
    rep.results.map((x) => `${x.name} ${x.type} ${x.verdict}`),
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
  assert.equal(rep.readiness, 'blocked');
});

function run1(type: RecordType, expected: string[], auth: Answer, rec: Answer, snap?: Answer): CutoverRun {
  const obs: Observation[] = [
    { name: 'x.example', type, resolver: 'a', answer: auth },
    { name: 'x.example', type, resolver: 'r', answer: rec },
  ];
  return {
    title: 't',
    sample: true,
    capturedAt: '2026-01-01T00:00:00Z',
    records: [{ name: 'x.example', type, expected }],
    snapshot: snap ? [{ name: 'x.example', type, answer: snap }] : [],
    resolvers: [
      { id: 'a', label: 'A', address: '192.0.2.1', role: 'authoritative' },
      { id: 'r', label: 'R', address: '192.0.2.2', role: 'recursive' },
    ],
    observations: obs,
  };
}

test('comparison is type-aware: names ignore case and dots, TXT and CAA values do not', () => {
  assert.equal(matrix(run1('MX', ['10 MX1.Example.com.'], ok(['10 mx1.example.com']), ok(['10 mx1.example.com'])))[0]!.verdict, 'agree');
  assert.equal(matrix(run1('TXT', ['"v=spf1 " "-all"'], ok(['v=spf1 -all']), ok(['v=spf1 -all'])))[0]!.verdict, 'agree');
  assert.equal(matrix(run1('TXT', ['token=AbC'], ok(['token=abc']), ok(['token=abc'])))[0]!.verdict, 'not-applied');
  assert.equal(matrix(run1('AAAA', ['2001:0db8::0001'], ok(['2001:db8::1']), ok(['2001:db8:0:0:0:0:0:1'])))[0]!.verdict, 'agree');
  assert.equal(matrix(run1('CAA', ['0 ISSUE "letsencrypt.org"'], ok(['0 issue "letsencrypt.org"']), ok(['0 issue "letsencrypt.org"'])))[0]!.verdict, 'agree');
});

test('a nameserver that answers without AA is reported as not authoritative', () => {
  const r = matrix(run1('A', ['192.0.2.9'], ok(['192.0.2.9'], 300, { aa: false }), ok(['192.0.2.9'])))[0]!;
  assert.equal(r.verdict, 'lame');
  assert.equal(r.severity, 'fail');
});

test('a planned removal (expected []) agrees with NXDOMAIN', () => {
  const nx: Answer = { status: 'NXDOMAIN', values: [] };
  assert.equal(matrix(run1('A', [], nx, nx))[0]!.verdict, 'agree');
});

test('NXDOMAIN cached at a resolver reports the negative TTL it carries', () => {
  const r = matrix(run1('A', ['192.0.2.9'], ok(['192.0.2.9'], 300), { status: 'NXDOMAIN', values: [], negTtl: 840 }))[0]!;
  assert.equal(r.verdict, 'negative-cached');
  assert.match(r.note, /14m/);
  assert.equal(r.clearsIn, 840);
});

test('a timed-out resolver prevents claiming that all caches clear', () => {
  const run = run1('A', ['203.0.113.20'], ok(['203.0.113.20'], 300), ok(['192.0.2.10'], 120), ok(['192.0.2.10'], 3600));
  run.resolvers.push({ id: 'r2', label: 'R2', address: '192.0.2.3', role: 'recursive' });
  run.observations.push({ name: 'x.example', type: 'A', resolver: 'r2', answer: { status: 'TIMEOUT', values: [] } });
  const r = matrix(run)[0]!;
  assert.equal(r.verdict, 'stale');
  assert.equal(r.clearsIn, undefined);
});

// ---------- zone checks ----------

function zoneRun(auth: [string, RecordType, Answer][], snap: [string, RecordType, Answer][] = [], rec: [string, RecordType, Answer][] = [], options = {}): CutoverRun {
  return {
    title: 'z',
    zone: 'example.com',
    sample: true,
    capturedAt: '2026-01-01T00:00:00Z',
    records: [{ name: 'example.com', type: 'A', expected: ['203.0.113.20'] }],
    options,
    snapshot: snap.map(([name, type, answer]) => ({ name, type, answer })),
    resolvers: [
      { id: 'a1', label: 'ns1', address: '192.0.2.1', role: 'authoritative' },
      { id: 'a2', label: 'ns2', address: '192.0.2.2', role: 'authoritative' },
      { id: 'r', label: 'R', address: '192.0.2.3', role: 'recursive' },
    ],
    observations: [
      ...auth.map(([name, type, answer]) => ({ name, type, resolver: 'a1', answer })),
      ...rec.map(([name, type, answer]) => ({ name, type, resolver: 'r', answer })),
    ],
  };
}
const check = async (run: CutoverRun, id: string) => (await zoneChecks(run)).find((c) => c.id === id)!;

test('RFC 1982 serial arithmetic, including wrap-around', () => {
  assert.equal(serialCompare(1, 2), -1);
  assert.equal(serialCompare(2, 1), 1);
  assert.equal(serialCompare(4294967295, 0), -1); // 0 is after 2^32-1
  assert.equal(serialCompare(0, 2147483648), undefined);
  assert.equal(serialCompare(2026031001, 2026031001), 0);
});

test('SOA check: a lagging secondary is a wait, a non-authoritative answer is a fail', async () => {
  const soa = (serial: number, aa = true) => ok([`ns1.example.com hostmaster.example.com ${serial} 7200 3600 1209600 900`], 3600, { aa });
  const run = zoneRun([['example.com', 'SOA', soa(2026031002)]]);
  run.observations.push({ name: 'example.com', type: 'SOA', resolver: 'a2', answer: soa(2026031001) });
  const c = await check(run, 'soa');
  assert.equal(c.severity, 'wait');
  assert.match(c.findings[0]!.text, /ns2 serves serial 2026031001, behind 2026031002/);
  assert.match(c.findings.at(-1)!.text, /Negative-cache TTL is 15m/);
  run.observations[1]!.answer = soa(2026031002, false);
  assert.equal((await check(run, 'soa')).severity, 'fail');
  assert.equal((await analyze(run)).readiness, 'blocked');
});

test('SOA check: a malformed SOA value is a fail, not NaN output', async () => {
  const run = zoneRun([['example.com', 'SOA', ok(['not a soa'], 3600, { aa: true })]]);
  const c = await check(run, 'soa');
  assert.equal(c.severity, 'fail');
  assert.match(c.findings[0]!.text, /SOA answer is malformed/);
  assert.doesNotMatch(c.findings.map((f) => f.text).join(' '), /NaN/);
});

const KSK = '257 3 13 6KMxXgj/KgLqOyfbTU5yXlOluZNxL+US3awDeZ2CA0z1g7CfjBgYkX+Z2gGlz6i76bQlezfufT67R6VH2NIDWA==';
const DS = '64591 13 2 0055892EF417FFBD0A9D2228DF10FA817B278162313EA189156A0F4CED2AFB0F';
const OTHER_KSK = '257 3 13 7qY24Fsjtu0YBIWM9E40MaI9VS+Mf533X2O0plcOYpEz4lQl/40KLhVc8hp04IDOAz/A1/rlO1zL8VUt3xoRng==';

test('DNSSEC check: the four states a move can be in', async () => {
  const nodata: Answer = { status: 'NOERROR', values: [] };
  const sev = async (dnskey: Answer, ds: Answer, snapKeys?: Answer) =>
    (await check(zoneRun([['example.com', 'DNSKEY', dnskey]], snapKeys ? [['example.com', 'DNSKEY', snapKeys]] : [], [['example.com', 'DS', ds]]), 'dnssec')).severity;
  assert.equal(await sev(nodata, nodata), 'ok'); // unsigned
  assert.equal(await sev(ok([KSK]), nodata), 'warn'); // signed, no DS yet
  assert.equal(await sev(ok([KSK]), ok([DS], 3600)), 'ok'); // DS matches the new key
  assert.equal(await sev(nodata, ok([DS], 3600), ok([KSK])), 'fail'); // DS for the old provider, new is unsigned
  const c = await check(zoneRun([['example.com', 'DNSKEY', ok([OTHER_KSK])]], [['example.com', 'DNSKEY', ok([KSK])]], [['example.com', 'DS', ok([DS], 3600)]]), 'dnssec');
  assert.equal(c.severity, 'fail');
  assert.match(c.findings[0]!.text, /matches none of the new provider's keys \(KSK 35935/);
  assert.match(c.findings.find((f) => f.text.startsWith('DS 64591'))!.text, /authenticates the old provider's key/);
});

test('SPF coverage: ip4/ip6 CIDR, a, include and the all qualifier', () => {
  const spf = 'v=spf1 ip4:203.0.113.0/28 ip6:2001:db8:20::/48 a -all';
  assert.deepEqual(spfCovers(spf, '203.0.113.9', []), { result: 'pass', via: 'ip4:203.0.113.0/28' });
  assert.equal(spfCovers(spf, '203.0.113.17', []).result, 'fail');
  assert.equal(spfCovers(spf, '2001:db8:20:1::5', []).result, 'pass');
  assert.equal(spfCovers(spf, '198.51.100.7', ['198.51.100.7']).via, 'a');
  assert.deepEqual(spfCovers('v=spf1 include:_spf.mail.example ~all', '192.0.2.1', []), { result: 'unknown', via: 'include:_spf.mail.example' });
  assert.equal(spfCovers('v=spf1 -ip4:192.0.2.1 +all', '192.0.2.1', []).result, 'fail');
});

test('SPF coverage: malformed CIDRs and wrong address families never authorize an IP', () => {
  assert.equal(spfCovers('v=spf1 ip4:203.0.113.9/33 -all', '203.0.113.9', []).result, 'fail');
  assert.equal(spfCovers('v=spf1 ip4:203.0.113.0/abc -all', '203.0.113.9', []).result, 'fail');
  assert.equal(spfCovers('v=spf1 ip4:2001:db8::/32 -all', '2001:db8::5', []).result, 'fail');
  assert.equal(spfCovers('v=spf1 ip6:203.0.113.0/24 -all', '203.0.113.9', []).result, 'fail');
});

test('mail check: lost MX, duplicate SPF, lookup limit, missing DMARC and DKIM', async () => {
  const before: [string, RecordType, Answer][] = [
    ['example.com', 'MX', ok(['10 mx1.example.net'], 3600)],
    ['example.com', 'TXT', ok(['v=spf1 include:a.example -all'])],
    ['_dmarc.example.com', 'TXT', ok(['v=DMARC1; p=reject'])],
    ['s1._domainkey.example.com', 'TXT', ok(['v=DKIM1; p=abc'])],
  ];
  const lookups = Array.from({ length: 11 }, (_, i) => `include:s${i}.example`).join(' ');
  const after: [string, RecordType, Answer][] = [
    ['example.com', 'MX', { status: 'NOERROR', values: [] }],
    ['example.com', 'TXT', ok([`v=spf1 ${lookups} -all`, 'v=spf1 -all'])],
    ['_dmarc.example.com', 'TXT', { status: 'NXDOMAIN', values: [] }],
    ['s1._domainkey.example.com', 'TXT', { status: 'NXDOMAIN', values: [] }],
  ];
  const c = await check(zoneRun(after, before, [], { dkimSelectors: ['s1'] }), 'mail');
  assert.equal(c.severity, 'fail');
  const text = c.findings.map((f) => `${f.severity}: ${f.text}`).join('\n');
  for (const re of [/fail: MX records are missing/, /fail: 2 SPF records/, /fail: SPF uses 11 DNS-lookup terms/, /fail: The DMARC record is missing/, /fail: DKIM selector "s1" is missing/]) assert.match(text, re);
});

test('mail check: unchanged mail records are ok, a changed MX is a warning with the old TTL', async () => {
  const same: [string, RecordType, Answer][] = [
    ['example.com', 'MX', ok(['10 mx1.example.net'], 3600)],
    ['example.com', 'TXT', ok(['v=spf1 ip4:203.0.113.20 -all'])],
    ['_dmarc.example.com', 'TXT', ok(['v=DMARC1; p=reject'])],
  ];
  assert.equal((await check(zoneRun(same, same, [], { mailSenders: ['203.0.113.20'] }), 'mail')).severity, 'ok');
  const moved = same.map((x): [string, RecordType, Answer] => (x[1] === 'MX' ? [x[0], 'MX', ok(['10 mx.new.example'])] : x));
  const c = await check(zoneRun(moved, same), 'mail');
  assert.equal(c.severity, 'warn');
  assert.match(c.findings[0]!.text, /at least 1h after the switch/);
});

test('CAA check: blocks a CA that is not listed, honours critical flags', async () => {
  const caa = (v: string[]) => zoneRun([['example.com', 'CAA', ok(v)]], [], [], { caIssuers: ['letsencrypt.org'] });
  assert.equal((await check(caa(['0 issue "digicert.com"']), 'caa')).severity, 'fail');
  assert.equal((await check(caa(['0 issue "letsencrypt.org; validationmethods=dns-01"']), 'caa')).severity, 'ok');
  assert.equal((await check(caa([]), 'caa')).severity, 'ok');
  assert.equal((await check(caa(['0 issue ";"']), 'caa')).severity, 'fail'); // no CA may issue
  assert.equal((await check(caa(['0 issue "letsencrypt.org"', '128 tbs "x"']), 'caa')).severity, 'fail');
});

test('capture warnings (DNS interception) show as a zone-independent check', async () => {
  const run = fixture('test/fixtures/agreement.json');
  run.warnings = ['intercepted'];
  const rep = await analyze(run);
  assert.equal(rep.checks[0]!.id, 'capture');
  assert.equal(rep.readiness, 'ready'); // a warning does not change readiness on its own
});

// ---------- planner ----------

const change = (name: string, oldTtl: number, extra = {}) => ({ name, type: 'A' as const, oldTtl, isNew: false, changed: true, ...extra });

test('planner: earliest safe switch is lowering time plus the longest old TTL', () => {
  const p = planCutover({ changes: [change('a.example', 3600), change('b.example', 86400), { ...change('c.example', 86400), changed: false }], now: '2026-03-01T00:00:00Z' });
  assert.equal(p.earliestSafe, '2026-03-02T00:00:00Z');
  assert.equal(p.switchAt, p.earliestSafe);
  assert.equal(p.safe, true);
  assert.equal(p.convergedBy, '2026-03-02T00:05:00Z');
  assert.deepEqual(p.steps.map((s) => s.kind), ['prepare', 'prepare', 'wait', 'switch', 'verify', 'verify', 'cleanup']);
});

test('planner: a switch requested too early is flagged with how much too early', () => {
  const p = planCutover({ changes: [change('a.example', 3600)], now: '2026-03-01T00:00:00Z', loweredAt: '2026-03-01T00:00:00Z', switchAt: '2026-03-01T00:20:00Z' });
  assert.equal(p.safe, false);
  assert.match(p.warnings[0]!, /40m before the earliest safe time/);
  assert.equal(p.convergedBy, '2026-03-01T01:00:00Z'); // entries cached just before lowering
});

test('planner: TTLs already low need no lowering; resolver floors stretch convergence', () => {
  const p = planCutover({ changes: [change('a.example', 300)], now: '2026-03-01T00:00:00Z', resolverMinTtl: 600 });
  assert.equal(p.earliestSafe, '2026-03-01T00:00:00Z');
  assert.equal(p.convergedBy, '2026-03-01T00:10:00Z');
  assert.ok(!p.steps.some((s) => s.title.startsWith('Lower')));
});

test('planner: NS move with a breaking DS waits for the DS to expire and keeps the old provider for the parent TTL', () => {
  const p = planCutover({ changes: [{ name: 'example.org', type: 'NS', oldTtl: 86400, isNew: false, changed: true }], now: '2026-03-01T00:00:00Z', nsChange: { parentTtl: 172800 }, dsBreaks: { dsTtl: 3600 } });
  assert.equal(p.earliestSafe, '2026-03-01T02:00:00Z'); // DS TTL + 1 h publish delay
  assert.equal(p.convergedBy, '2026-03-03T02:00:00Z');
  assert.equal(p.decommissionAfter, '2026-03-03T02:05:00Z');
  assert.ok(p.steps.some((s) => /Remove the DS/.test(s.title)) && p.steps.some((s) => /publish its DS/.test(s.title)));
  const early = planCutover({
    changes: [{ name: 'example.org', type: 'NS', oldTtl: 86400, isNew: false, changed: true }],
    now: '2026-03-01T00:00:00Z',
    switchAt: '2026-03-01T00:00:00Z',
    nsChange: { parentTtl: 172800 },
    dsBreaks: { dsTtl: 3600 },
  });
  assert.match(early.warnings[0]!, /old answer for up to 2d after the switch/);
});

test('planner: keeping TTLs is allowed but costs the full old TTL, and says so', () => {
  const p = planCutover({ changes: [change('a.example', 86400)], now: '2026-03-01T00:00:00Z', switchAt: '2026-03-01T01:00:00Z', keepTtls: true });
  assert.equal(p.convergedBy, '2026-03-02T01:00:00Z');
  assert.match(p.warnings.join(' '), /old answer that long/);
});

test('plan files are validated with actionable errors', () => {
  assert.throws(() => parsePlan('{'), /not valid JSON/);
  assert.throws(() => parsePlan('{"records":[]}'), /non-empty array/);
  assert.throws(() => parsePlan('{"records":[{"name":"a.example","type":"PTR","expected":[]}]}'), /unsupported type "PTR"/);
  assert.throws(() => parsePlan(`{"records":[{"name":"${'a'.repeat(64)}.example","type":"A","expected":[]}]}`), /longer than 63/);
  assert.throws(() => parsePlan('{"records":[{"name":"a\\nb.example","type":"A","expected":[]}]}'), /control characters/);
  assert.throws(() => parsePlan('{"records":[{"name":"a.example","type":"A","expected":"203.0.113.1"}]}'), /array of strings/);
  assert.equal(parsePlan(readFileSync(join(root, 'examples/plan.example.json'), 'utf8')).zone, 'example.com');
});

test('run and snapshot files reject malformed fields instead of crashing later', () => {
  const base = { title: 't', records: [{ name: 'a.example', type: 'A', expected: [] }], snapshot: [], resolvers: [], observations: [] };
  assert.throws(() => parseRun(JSON.stringify({ ...base, zone: 123 })), /zone: "name" must be a non-empty string/);
  assert.throws(() => parseRun(JSON.stringify({ ...base, capturedAt: 123 })), /"capturedAt" must be a string/);
  assert.throws(() => parseRun(JSON.stringify({ ...base, capturedAt: 'not a time' })), /"capturedAt" must be a parseable time/);
  assert.throws(() => parseRun(JSON.stringify({ ...base, sample: 'yes' })), /"sample" must be a boolean/);
  assert.throws(() => parseRun(JSON.stringify({ ...base, observations: [{ name: 'a.example', type: 'A', resolver: 'r', answer: { status: 'WHAT', values: [] } }] })), /status must be one of/);
  assert.throws(() => parseRun(JSON.stringify({ ...base, snapshot: [{ name: 'a.example', type: 'A', answer: { status: 'NOERROR', values: [], ttl: '300' } }] })), /ttl must be a non-negative number/);
  assert.throws(() => parseSnapshot('[1]'), /snapshot\[0\] needs a non-empty "name" string/);
  assert.throws(() => parseSnapshot('{"a":1}'), /snapshot must be a JSON array/);
});

// ---------- simulator ----------

test('simulator is deterministic and its remaining TTLs never exceed the clamped TTL', async () => {
  for (const s of SCENARIOS) {
    const [a, b] = [await prepare(s), await prepare(s)];
    for (const t of [s.from, -1, 0, 1, s.at, s.to]) assert.deepEqual(runAt(a, t), runAt(b, t));
  }
  const p = await prepare(scenarioById('planned-move')!);
  for (let t = -3600; t <= 3600; t += 97)
    for (const r of p.scenario.resolvers) {
      const a = recursiveAnswer(p, r, 'example.com', 'A', t);
      assert.ok((a.ttl ?? 0) <= Math.max(3600, r.minTtl ?? 0) && (a.ttl ?? 1) >= 1);
    }
});

test('simulator agrees with the planner: no stale cache after the planned convergence time', async () => {
  for (const id of ['planned-move', 'ttl-not-lowered', 'zone-import-mail']) {
    const p = await prepare(scenarioById(id)!);
    const plan = await scenarioPlan(p);
    const t = (Date.parse(plan.convergedBy) - Date.parse(p.scenario.switchAt)) / 1000 + 1;
    for (const r of matrix(runAt(p, t, true))) {
      const isNew = !p.scenario.oldZone.some((z) => z.name === r.name && z.type === r.type);
      if (!isNew) assert.ok(r.recursive.every((c) => c.verdict !== 'stale'), `${id}: ${r.name} ${r.type} still stale at T+${t}s`);
    }
  }
});

test('simulator: validating resolvers SERVFAIL after following a delegation the DS cannot validate; the ISP resolver does not', async () => {
  const p = await prepare(scenarioById('ns-move-dnssec')!);
  assert.equal(p.chainOk.new, false);
  const at = (t: number) => matrix(runAt(p, t, true)).find((r) => r.type === 'A')!.recursive.map((c) => c.verdict);
  assert.deepEqual(at(-60), ['agree', 'agree', 'agree', 'agree']);
  assert.deepEqual(at(48 * 3600), ['servfail', 'servfail', 'servfail', 'agree']);
});

test('propagation curve ends fully converged for the planned move', async () => {
  const curve = propagationCurve(await prepare(scenarioById('planned-move')!), 40);
  assert.equal(curve.length, 41);
  assert.deepEqual({ ...curve.at(-1)!, t: 0 }, { t: 0, ok: 20, wait: 0, fail: 0 });
  assert.ok(curve[0]!.wait > 0, 'before the switch, resolvers hold the old answer');
});

// ---------- golden reports ----------
// Regenerate after an intended change with: UPDATE_SNAPSHOTS=1 npm test

function golden(file: string, actual: string) {
  const path = join(root, 'test/snapshots', file);
  if (process.env.UPDATE_SNAPSHOTS) writeFileSync(path, actual);
  assert.equal(actual, readFileSync(path, 'utf8'), `${file} differs; run UPDATE_SNAPSHOTS=1 npm test if the change is intended`);
}

for (const s of SCENARIOS) {
  test(`golden report: scenario ${s.id}`, async () => {
    const p = await prepare(s);
    const rep = await analyze(runAt(p, s.at), await scenarioPlan(p));
    golden(`${s.id}.md`, toMarkdown(rep));
    if (s.id === 'planned-move') golden(`${s.id}.json`, toJSON(rep));
  });
}

test('golden report: v1 sample run', async () => golden('sample-report.md', toMarkdown(await analyze(fixture('fixtures/sample-cutover.json')))));
