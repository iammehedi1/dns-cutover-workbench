#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { parseArgs } from 'node:util';
import { compare, parseRun, toJSON, toMarkdown, type Answer, type CutoverRun, type PlannedRecord, type RecordType, type Resolver } from './core.js';

const USAGE = `dns-cutover: snapshot, compare and report on a DNS cutover.

Offline (no network):
  dns-cutover report  --run <run.json> [--format md|json] [--out <file>]

Live lookups (opt-in, sends real DNS queries to the IPs you pass):
  dns-cutover snapshot --live --plan <plan.json> --auth <ip>[,<ip>] [--out <snapshot.json>]
  dns-cutover compare  --live --plan <plan.json> --auth <ip>[,<ip>] --recursive <ip>[,<ip>]
                       [--snapshot <snapshot.json>] [--save-run <run.json>] [--format md|json] [--out <file>]

Read-only HTTPS destination check (opt-in, one HEAD request; the host must be a record in the plan):
  dns-cutover https --live --plan <plan.json> --host <name> [--connect <ip>] [--path /] [--format md|json]
                    (--connect defaults to the plan's expected A/AAAA value for that host)

Options:
  --timeout <ms>   Per-query timeout for live lookups (default 3000)
Exit codes: 0 ready or pass, 2 waiting, 3 blocked or fail, 1 usage or input error.`;

class UsageError extends Error {}

function readJSON<T>(path: string): T {
  try {
    return JSON.parse(readFileSync(path, 'utf8')) as T;
  } catch (e) {
    throw new UsageError(`Cannot read ${path}: ${(e as Error).message}`);
  }
}

function readPlan(path: string | undefined): { title: string; records: PlannedRecord[] } {
  if (!path) throw new UsageError('--plan <plan.json> is required.');
  const plan = readJSON<{ title?: string; records?: PlannedRecord[] }>(path);
  if (!Array.isArray(plan.records) || !plan.records.length) throw new UsageError(`${path} needs a non-empty "records" array.`);
  for (const r of plan.records) {
    if (typeof r.name !== 'string' || !['A', 'AAAA', 'CNAME'].includes(r.type) || !Array.isArray(r.expected))
      throw new UsageError(`Each record needs name, type (A, AAAA or CNAME) and an expected array. Bad entry: ${JSON.stringify(r)}`);
  }
  return { title: plan.title ?? path, records: plan.records };
}

function ips(flag: string, value: string | undefined, role: Resolver['role']): Resolver[] {
  if (!value) throw new UsageError(`${flag} <ip>[,<ip>] is required.`);
  const list = value.split(',').map((a) => a.trim());
  const bad = list.find((a) => !isIP(a));
  if (bad) throw new UsageError(`${flag}: "${bad}" is not an IP address. Pass resolver and nameserver IPs, not hostnames.`);
  return list.map((address, i) => ({
    id: `${role === 'authoritative' ? 'auth' : 'rec'}-${i + 1}`,
    label: `${role === 'authoritative' ? 'Authoritative' : 'Recursive'} ${address}`,
    address,
    role,
  }));
}

function emit(text: string, out: string | undefined) {
  if (out) {
    writeFileSync(out, text);
    process.stderr.write(`Wrote ${out}\n`);
  } else process.stdout.write(text);
}

async function main(argv: string[]): Promise<number> {
  const { positionals, values: o } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      live: { type: 'boolean', default: false },
      plan: { type: 'string' },
      run: { type: 'string' },
      snapshot: { type: 'string' },
      auth: { type: 'string' },
      recursive: { type: 'string' },
      format: { type: 'string', default: 'md' },
      out: { type: 'string' },
      'save-run': { type: 'string' },
      timeout: { type: 'string', default: '3000' },
      host: { type: 'string' },
      connect: { type: 'string' },
      path: { type: 'string', default: '/' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  const cmd = positionals[0];
  if (o.help || !cmd) {
    process.stdout.write(USAGE + '\n');
    return o.help ? 0 : 1;
  }
  if (o.format !== 'md' && o.format !== 'json') throw new UsageError('--format must be md or json.');
  const timeout = Number(o.timeout);
  if (!Number.isInteger(timeout) || timeout < 100 || timeout > 30000) throw new UsageError('--timeout must be 100-30000 ms.');

  let run: CutoverRun;
  if (cmd === 'report') {
    if (!o.run) throw new UsageError('--run <run.json> is required.');
    try {
      run = parseRun(readFileSync(o.run, 'utf8'));
    } catch (e) {
      throw new UsageError(`${o.run}: ${(e as Error).message}`);
    }
  } else if (cmd === 'https') {
    if (!o.live) throw new UsageError('"https" sends a real HTTPS request. Add --live to confirm.');
    const plan = readPlan(o.plan);
    // Only hosts listed in the plan are approved targets.
    const recs = plan.records.filter((r) => r.name.toLowerCase() === o.host?.toLowerCase());
    if (!o.host || !recs.length) throw new UsageError(`--host must be a record name in ${o.plan}. Approved: ${[...new Set(plan.records.map((r) => r.name))].join(', ')}`);
    const address = o.connect ?? recs.find((r) => r.type !== 'CNAME' && r.expected.length)?.expected[0];
    if (!address || !isIP(address)) throw new UsageError('Pass --connect <ip>, or give the host an A or AAAA record with an expected value in the plan.');
    if (!o.path.startsWith('/')) throw new UsageError('--path must start with "/".');
    const { checkHttps, httpsMarkdown } = await import('./https-check.js');
    const result = await checkHttps(recs[0].name, address, o.path, timeout);
    emit(o.format === 'json' ? JSON.stringify(result, null, 2) + '\n' : httpsMarkdown(result), o.out);
    return result.ok ? 0 : 3;
  } else if (cmd === 'snapshot' || cmd === 'compare') {
    if (!o.live) throw new UsageError(`"${cmd}" sends real DNS queries. Add --live to confirm, or use "report --run" for recorded data.`);
    const plan = readPlan(o.plan);
    const auth = ips('--auth', o.auth, 'authoritative');
    const { observe } = await import('./resolve.js');
    if (cmd === 'snapshot') {
      const obs = await observe(plan.records, auth.slice(0, 1), timeout);
      emit(JSON.stringify(obs.map(({ name, type, answer }) => ({ name, type, answer })), null, 2) + '\n', o.out);
      return 0;
    }
    const resolvers = [...auth, ...ips('--recursive', o.recursive, 'recursive')];
    const snapshot = o.snapshot ? readJSON<{ name: string; type: RecordType; answer: Answer }[]>(o.snapshot) : [];
    run = {
      title: plan.title,
      sample: false,
      capturedAt: new Date().toISOString(),
      records: plan.records,
      snapshot,
      resolvers,
      observations: await observe(plan.records, resolvers, timeout),
    };
    if (o['save-run']) {
      writeFileSync(o['save-run'], JSON.stringify(run, null, 2) + '\n');
      process.stderr.write(`Wrote ${o['save-run']}\n`);
    }
  } else throw new UsageError(`Unknown command "${cmd}".`);

  const report = compare(run);
  emit(o.format === 'json' ? toJSON(report) : toMarkdown(report), o.out);
  return { ready: 0, waiting: 2, blocked: 3 }[report.readiness];
}

main(process.argv.slice(2)).then(
  (code) => process.exit(code),
  (e) => {
    const usage = e instanceof UsageError || String(e?.code).startsWith('ERR_PARSE_ARGS');
    process.stderr.write(`${usage ? '' : 'Unexpected error: '}${(e as Error).message}\n${usage ? 'Run with --help for usage.\n' : ''}`);
    process.exit(1);
  },
);
