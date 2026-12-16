// The compiled CLI, run as a user would: exit codes, usage errors and byte-identical reports.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { SCENARIOS } from '../src/core/index.js';

const root = process.cwd();
const cli = (...args: string[]) => {
  const r = spawnSync(process.execPath, [join(root, 'dist/src/cli.js'), ...args], { cwd: root, encoding: 'utf8' });
  return { code: r.status, out: r.stdout, err: r.stderr };
};

test('--help exits 0 and documents commands and exit codes', () => {
  const r = cli('--help');
  assert.equal(r.code, 0);
  for (const word of ['report', 'plan', 'simulate', 'snapshot', 'compare', 'https', 'discover', 'Exit codes']) assert.match(r.out, new RegExp(word));
  assert.equal(cli().code, 1);
});

test('usage errors exit 1 with a message, and live commands refuse to run without --live', () => {
  for (const [args, msg] of [
    [['compare', '--plan', 'examples/plan.example.json', '--auth', '192.0.2.1'], /Add --live/],
    [['https', '--plan', 'examples/plan.example.json', '--host', 'example.com'], /Add --live/],
    [['snapshot', '--live', '--plan', 'examples/plan.example.json', '--auth', 'ns1.example.com'], /not an IP address/],
    [['https', '--live', '--plan', 'examples/plan.example.json', '--host', 'evil.example'], /must be a record name/],
    [['compare', '--live', '--plan', 'examples/plan.example.json', '--auth', '192.0.2.1', '--doh', 'http://198.51.100.9/q'], /must be https/],
    [['report', '--run', 'nope.json'], /Cannot read nope\.json/],
    [['report', '--run', 'examples/plan.example.json'], /needs a "snapshot" array/],
    [['plan', '--run', 'examples/plan.example.json'], /The run file needs a "snapshot" array/],
    [['simulate', '--scenario', 'nope'], /Unknown scenario/],
    [['simulate', '--scenario', 'planned-move', '--at', 'soon'], /--at must look like/],
    [['plan', '--plan', 'examples/plan.example.json', '--snapshot', 'examples/snapshot.example.json', '--low-ttl', '0'], /--low-ttl must be an integer/],
    [['discover', '--live', '--zone', 'example.com', '--doh', ','], /at least one/],
    [['snapshot', '--live', '--no-canary', '--plan', 'examples/plan.example.json', '--auth', ','], /at least one/],
    [['compare', '--live', '--no-canary', '--plan', 'examples/plan.example.json', '--auth', ',', '--recursive', '192.0.2.1'], /at least one/],
    [['compare', '--live', '--no-canary', '--plan', 'examples/plan.example.json', '--auth', '192.0.2.1', '--doh', 'constructor'], /valid https/],
    [['compare', '--live', '--no-canary', '--plan', 'examples/plan.example.json', '--auth', '192.0.2.1', '--doh', 'https://'], /valid https/],
    [['https', '--live', '--plan', 'examples/plan.example.json', '--host', 'example.com', '--connect', '192.0.2.1', '--path', '/\r\nX: y'], /control characters/],
    [['report', '--bogus'], /Unknown option/],
  ] as const) {
    const r = cli(...args);
    assert.equal(r.code, 1, `${args.join(' ')}: ${r.err}`);
    assert.match(r.err, msg);
    assert.doesNotMatch(r.err, /Unexpected error/);
  }
});

test('report re-renders a saved run byte for byte and exits 3 when blocked', () => {
  const r = cli('report', '--run', 'fixtures/sample-cutover.json');
  assert.equal(r.code, 3);
  assert.equal(r.out, readFileSync(join(root, 'test/snapshots/sample-report.md'), 'utf8'));
  assert.equal(JSON.parse(cli('report', '--run', 'fixtures/sample-cutover.json', '--json').out).readiness, 'blocked');
});

test('simulate produces the golden report for every scenario, with readiness as the exit code', () => {
  const exits: Record<string, number> = { ready: 0, waiting: 2, blocked: 3 };
  for (const s of SCENARIOS) {
    const r = cli('simulate', '--scenario', s.id);
    assert.equal(r.out, readFileSync(join(root, 'test/snapshots', `${s.id}.md`), 'utf8'), s.id);
    const readiness = /Readiness: \*\*(\w+)\*\*/.exec(r.out)![1]!.toLowerCase();
    assert.equal(r.code, exits[readiness], s.id);
  }
  assert.match(cli('simulate', '--list').out, /planned-move/);
  assert.equal(cli('simulate', '--scenario', 'ttl-not-lowered', '--at', '+25h').code, 0); // converged a day later
});

test('plan reads TTLs from a snapshot and exits 3 when the requested switch is too early', () => {
  const late = cli('plan', '--plan', 'examples/plan.example.json', '--snapshot', 'examples/snapshot.example.json', '--json');
  assert.equal(late.code, 0);
  const p = JSON.parse(late.out);
  assert.equal(p.maxOldTtl, 3600);
  assert.equal(Date.parse(p.earliestSafe) - Date.parse(p.now), 3600_000);
  const early = cli('plan', '--plan', 'examples/plan.example.json', '--snapshot', 'examples/snapshot.example.json', '--switch-at', new Date(Date.now() + 60_000).toISOString());
  assert.equal(early.code, 3);
  assert.match(early.out, /BEFORE the earliest safe time/);
});

test('plan rejects a malformed snapshot file as a usage error', () => {
  const dir = mkdtempSync(join(tmpdir(), 'dcw-snapshot-'));
  try {
    const path = join(dir, 'bad-snapshot.json');
    writeFileSync(path, JSON.stringify([{ name: 123, type: 'A', answer: { status: 'NOERROR', values: [] } }]));
    const r = cli('plan', '--plan', 'examples/plan.example.json', '--snapshot', path);
    assert.equal(r.code, 1);
    assert.match(r.err, /snapshot\[0\]/);
    assert.doesNotMatch(r.err, /Unexpected error/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('large reports to stdout are not truncated when piped', () => {
  const dir = mkdtempSync(join(tmpdir(), 'dcw-big-'));
  try {
    const records: unknown[] = [];
    const snapshot: unknown[] = [];
    const observations: unknown[] = [];
    for (let i = 0; i < 1000; i++) {
      const name = `r${i}.example.com`;
      records.push({ name, type: 'A', expected: ['203.0.113.20'] });
      snapshot.push({ name, type: 'A', answer: { status: 'NOERROR', values: ['192.0.2.10'], ttl: 3600 } });
      observations.push({ name, type: 'A', resolver: 'a', answer: { status: 'NOERROR', values: ['203.0.113.20'], ttl: 300, aa: true } });
      observations.push({ name, type: 'A', resolver: 'r', answer: { status: 'NOERROR', values: ['203.0.113.20'], ttl: 300 } });
    }
    const path = join(dir, 'big-run.json');
    writeFileSync(
      path,
      JSON.stringify({
        title: 'big',
        sample: false,
        capturedAt: '2026-01-01T00:00:00Z',
        records,
        snapshot,
        resolvers: [
          { id: 'a', label: 'A', address: '192.0.2.1', role: 'authoritative' },
          { id: 'r', label: 'R', address: '192.0.2.2', role: 'recursive' },
        ],
        observations,
      }),
    );
    const r = spawnSync(process.execPath, [join(root, 'dist/src/cli.js'), 'report', '--run', path], { cwd: root, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
    assert.equal(r.status, 0, r.stderr);
    assert.ok(r.stdout.length > 65536, `stdout was ${r.stdout.length} bytes`);
    assert.ok(r.stdout.trimEnd().endsWith('No findings. All records agree.'), 'stdout was truncated before the end of the report');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
