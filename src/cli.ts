#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { parseArgs } from 'node:util';
import {
  analyze,
  EXIT_CODE,
  formatSeconds,
  parsePlan,
  parseRun,
  parseSnapshot,
  planCutover,
  planMarkdown,
  plannerInputFromRun,
  prepare,
  runAt,
  SCENARIOS,
  scenarioById,
  scenarioPlan,
  toJSON,
  toMarkdown,
  zoneQueries,
  type CutoverRun,
  type Plan,
  type PlanOptions,
  type Resolver,
  type SnapshotEntry,
} from './core/index.js';

const USAGE = `dns-cutover: plan, check and report on a DNS cutover.

Offline (no network):
  report    --run <run.json>                       Re-render a saved run
  plan      --plan <plan.json> --snapshot <snap.json> | --run <run.json>
            [--switch-at <iso>] [--lowered-at <iso>] [--low-ttl 300]
            [--parent-ns-ttl 172800] [--ds-ttl 86400] [--resolver-min-ttl <s>]
                                                   TTL-aware schedule: when it is safe to switch
  simulate  --scenario <id> [--at <offset>] [--save-run <file>]
            simulate --list                        Synthetic scenario through the same analysis

Live (opt-in with --live; queries only the servers you name):
  snapshot  --live --plan <plan.json> --auth <ip>[,<ip>]|auto [--out <snap.json>]
  compare   --live --plan <plan.json> --auth <ip>[,<ip>]|auto
            [--doh cloudflare,google,quad9,<https-url>] [--recursive <ip>[,<ip>]]
            [--snapshot <snap.json>] [--save-run <run.json>]
  https     --live --plan <plan.json> --host <name> [--connect <ip>[,<ip>]] [--path /] [--port 443]
  discover  --live --zone <zone> [--doh <provider>]  Nameservers of a zone and their IPs, over DoH

Options:
  --format md|json   Report format (default md); --json is the same as --format json
  --out <file>       Write the report to a file instead of stdout
  --timeout <ms>     Per-query timeout (default 3000, range 100-30000)
  --no-canary        Skip the DNS interception check before UDP queries
  -h, --help         This help

--auth auto discovers the zone's current nameservers over DoH (the plan needs "zone").
UDP queries go only to the IPs given; recursion is off for authoritative servers.

Exit codes: 0 ready / pass, 2 waiting (caches still draining), 3 blocked / fail, 1 usage or input error.`;

class UsageError extends Error {}

function readText(path: string): string {
  try {
    return readFileSync(path, 'utf8');
  } catch (e) {
    throw new UsageError(`Cannot read ${path}: ${(e as Error).message}`);
  }
}

function readPlan(path: string | undefined): Plan {
  if (!path) throw new UsageError('--plan <plan.json> is required.');
  try {
    return parsePlan(readText(path), path);
  } catch (e) {
    throw e instanceof UsageError ? e : new UsageError(`${path}: ${(e as Error).message}`);
  }
}

function readSnapshot(path: string): SnapshotEntry[] {
  try {
    return parseSnapshot(readText(path));
  } catch (e) {
    throw e instanceof UsageError ? e : new UsageError(`${path}: ${(e as Error).message}`);
  }
}

function ipList(flag: string, value: string, role: Resolver['role']): Resolver[] {
  const list = value.split(',').map((a) => a.trim()).filter(Boolean);
  if (!list.length) throw new UsageError(`${flag} needs at least one IP address.`);
  const bad = list.find((a) => !isIP(a));
  if (bad) throw new UsageError(`${flag}: "${bad}" is not an IP address. Pass server IPs, not hostnames (or --auth auto).`);
  const prefix = role === 'authoritative' ? 'auth' : 'rec';
  return list.map((address, i) => ({ id: `${prefix}-${i + 1}`, label: `${role === 'authoritative' ? 'Auth' : 'Recursive'} ${address}`, address, role, transport: 'udp' }));
}

async function dohList(value: string): Promise<Resolver[]> {
  const { DOH_PROVIDERS, checkDohUrl } = await import('./net/dns.js');
  const values = value
    .split(',')
    .map((v) => v.trim())
    .filter(Boolean);
  if (!values.length) throw new UsageError('--doh needs at least one provider or URL.');
  return values.map((v, i): Resolver => {
    const key = v.toLowerCase();
    const known = Object.hasOwn(DOH_PROVIDERS, key) ? DOH_PROVIDERS[key] : undefined;
    const url = known ?? v;
    try {
      checkDohUrl(url);
    } catch (e) {
      throw new UsageError(`--doh: ${(e as Error).message} Known providers: ${Object.keys(DOH_PROVIDERS).join(', ')}.`);
    }
    const label = known ? `${v[0]!.toUpperCase()}${v.slice(1).toLowerCase()} (DoH)` : `DoH ${new URL(url).host}`;
    return { id: `doh-${i + 1}`, label, address: url, role: 'recursive', transport: 'doh' };
  });
}

async function discover(zone: string, doh: Resolver, timeoutMs: number): Promise<Resolver[]> {
  const { lookup } = await import('./net/dns.js');
  const ns = await lookup(doh, zone, 'NS', { timeoutMs });
  if (ns.status !== 'NOERROR' || !ns.values.length) throw new UsageError(`Could not discover nameservers for ${zone} via ${doh.label}: ${ns.status}${ns.error ? ` (${ns.error})` : ''}.`);
  const out: Resolver[] = [];
  for (const host of [...ns.values].sort()) {
    for (const t of ['A', 'AAAA'] as const) {
      const a = await lookup(doh, host, t, { timeoutMs });
      for (const ip of a.status === 'NOERROR' ? a.values : []) out.push({ id: `auth-${out.length + 1}`, label: `${host} (${ip})`, address: ip, role: 'authoritative', transport: 'udp' });
    }
  }
  if (!out.length) throw new UsageError(`Found nameservers for ${zone} but none of them resolved to an address.`);
  return out;
}

function emit(text: string, out: string | undefined) {
  if (out) {
    writeFileSync(out, text);
    process.stderr.write(`Wrote ${out}\n`);
  } else process.stdout.write(text);
}

function parseOffset(s: string): number {
  const m = /^([+-]?)(\d+)(s|m|h|d)?$/.exec(s.trim());
  if (!m) throw new UsageError(`--at must look like +4m, -2h, 90s or 3600 (got "${s}").`);
  const unit = { s: 1, m: 60, h: 3600, d: 86400 }[(m[3] ?? 's') as 's'];
  return (m[1] === '-' ? -1 : 1) * Number(m[2]) * unit;
}

function intOpt(name: string, v: string | undefined, min: number, max: number): number | undefined {
  if (v === undefined) return undefined;
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > max) throw new UsageError(`--${name} must be an integer from ${min} to ${max}.`);
  return n;
}

function isoOpt(name: string, v: string | undefined): string | undefined {
  if (v === undefined) return undefined;
  if (Number.isNaN(Date.parse(v))) throw new UsageError(`--${name} must be an ISO 8601 time, e.g. 2026-03-10T14:00:00Z.`);
  return new Date(v).toISOString();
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
      doh: { type: 'string' },
      zone: { type: 'string' },
      format: { type: 'string', default: 'md' },
      json: { type: 'boolean', default: false },
      out: { type: 'string' },
      'save-run': { type: 'string' },
      timeout: { type: 'string', default: '3000' },
      host: { type: 'string' },
      connect: { type: 'string' },
      path: { type: 'string', default: '/' },
      port: { type: 'string' },
      scenario: { type: 'string' },
      at: { type: 'string' },
      list: { type: 'boolean', default: false },
      'switch-at': { type: 'string' },
      'lowered-at': { type: 'string' },
      'low-ttl': { type: 'string' },
      'parent-ns-ttl': { type: 'string' },
      'ds-ttl': { type: 'string' },
      'resolver-min-ttl': { type: 'string' },
      'no-canary': { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h' },
    },
  });
  const cmd = positionals[0];
  if (o.help || !cmd) {
    process.stdout.write(USAGE + '\n');
    return o.help ? 0 : 1;
  }
  const format = o.json ? 'json' : o.format;
  if (format !== 'md' && format !== 'json') throw new UsageError('--format must be md or json.');
  const timeoutMs = intOpt('timeout', o.timeout, 100, 30000)!;
  const planOpts: PlanOptions = {
    ...(o['switch-at'] ? { switchAt: isoOpt('switch-at', o['switch-at'])! } : {}),
    ...(o['lowered-at'] ? { loweredAt: isoOpt('lowered-at', o['lowered-at'])! } : {}),
  };
  for (const [flag, key, max] of [
    ['low-ttl', 'lowTtl', 86400],
    ['parent-ns-ttl', 'parentNsTtl', 604800],
    ['ds-ttl', 'dsTtl', 604800],
    ['resolver-min-ttl', 'resolverMinTtl', 86400],
  ] as const) {
    const v = intOpt(flag, o[flag], 1, max);
    if (v !== undefined) planOpts[key] = v;
  }
  const live = ['snapshot', 'compare', 'https', 'discover'];
  if (live.includes(cmd) && !o.live) throw new UsageError(`"${cmd}" sends real network queries. Add --live to confirm${cmd === 'compare' ? ', or use "report --run" for recorded data' : ''}.`);

  if (cmd === 'report') {
    if (!o.run) throw new UsageError('--run <run.json> is required.');
    let run: CutoverRun;
    try {
      run = parseRun(readText(o.run));
    } catch (e) {
      throw e instanceof UsageError ? e : new UsageError(`${o.run}: ${(e as Error).message}`);
    }
    const report = await analyze(run);
    emit(format === 'json' ? toJSON(report) : toMarkdown(report), o.out);
    return EXIT_CODE[report.readiness];
  }

  if (cmd === 'plan') {
    let run: CutoverRun;
    if (o.run) {
      try {
        run = parseRun(readText(o.run));
      } catch (e) {
        throw e instanceof UsageError ? e : new UsageError(`${o.run}: ${(e as Error).message}`);
      }
    } else {
      const plan = readPlan(o.plan);
      if (!o.snapshot) throw new UsageError('plan needs --snapshot <snap.json> (or --run <run.json>), to read the current TTLs.');
      const snapshot = readSnapshot(o.snapshot);
      run = { title: plan.title, ...(plan.zone ? { zone: plan.zone } : {}), sample: false, capturedAt: new Date().toISOString(), records: plan.records, snapshot, resolvers: [], observations: [] };
    }
    const report = await analyze(run);
    const cutover = planCutover(plannerInputFromRun(run, report.checks, { now: o.run ? run.capturedAt : new Date().toISOString(), ...planOpts }));
    emit(format === 'json' ? JSON.stringify(cutover, null, 2) + '\n' : `# Cutover plan: ${run.title}\n\n${planMarkdown(cutover).replace(/^## Cutover plan\n\n/, '')}`, o.out);
    return cutover.safe ? 0 : 3;
  }

  if (cmd === 'simulate') {
    if (o.list || !o.scenario) {
      process.stdout.write(SCENARIOS.map((s) => `${s.id.padEnd(18)} ${s.title}`).join('\n') + '\n');
      return o.list ? 0 : 1;
    }
    const s = scenarioById(o.scenario);
    if (!s) throw new UsageError(`Unknown scenario "${o.scenario}". Known: ${SCENARIOS.map((x) => x.id).join(', ')}.`);
    const t = o.at ? parseOffset(o.at) : s.at;
    if (t < s.from || t > s.to) throw new UsageError(`--at must be within ${formatSeconds(-s.from)} before and ${formatSeconds(s.to)} after the switch for this scenario.`);
    const p = await prepare(s);
    const run = runAt(p, t);
    if (o['save-run']) emit(JSON.stringify(run, null, 2) + '\n', o['save-run']);
    const cutover = await scenarioPlan(p);
    const report = await analyze(run, cutover);
    emit(format === 'json' ? toJSON(report) : toMarkdown(report), o.out);
    return EXIT_CODE[report.readiness];
  }

  const net = await import('./net/dns.js');

  if (cmd === 'discover') {
    if (!o.zone) throw new UsageError('--zone <zone> is required.');
    const [doh] = await dohList(o.doh ?? 'cloudflare');
    const found = await discover(o.zone, doh!, timeoutMs);
    emit(format === 'json' ? JSON.stringify(found, null, 2) + '\n' : found.map((r) => `${r.label}`).join('\n') + `\n\nUse: --auth ${found.map((r) => r.address).join(',')}\n`, o.out);
    return 0;
  }

  if (cmd === 'https') {
    const plan = readPlan(o.plan);
    const host = o.host?.toLowerCase().replace(/\.$/, '');
    const names = plan.records.map((r) => r.name.toLowerCase().replace(/\.$/, ''));
    // Only hosts listed in the plan are approved targets.
    if (!host || !names.includes(host)) throw new UsageError(`--host must be a record name in ${o.plan}. Approved: ${[...new Set(names)].join(', ')}`);
    let addresses = o.connect?.split(',').map((a) => a.trim()) ?? [];
    if (!addresses.length) {
      // Follow a planned CNAME inside the plan, so www -> apex tests the apex's new IPs.
      let target = host;
      for (let i = 0; i < 8; i++) {
        const c = plan.records.find((r) => r.type === 'CNAME' && r.name.toLowerCase().replace(/\.$/, '') === target);
        if (!c?.expected[0]) break;
        target = c.expected[0].toLowerCase().replace(/\.$/, '');
      }
      addresses = plan.records.filter((r) => (r.type === 'A' || r.type === 'AAAA') && r.name.toLowerCase().replace(/\.$/, '') === target).flatMap((r) => r.expected);
    }
    const bad = addresses.find((a) => !isIP(a));
    if (!addresses.length || bad) throw new UsageError(bad ? `--connect: "${bad}" is not an IP address.` : 'Pass --connect <ip>, or give the host (or its CNAME target) A/AAAA records with expected values in the plan.');
    if (!o.path.startsWith('/')) throw new UsageError('--path must start with "/".');
    if (/[\u0000-\u0020\u007f]/.test(o.path)) throw new UsageError('--path must not contain spaces or control characters (percent-encode them).');
    const { checkHttpsAll, httpsMarkdown } = await import('./net/https.js');
    const port = intOpt('port', o.port, 1, 65535);
    const result = await checkHttpsAll(host, addresses, o.path, { timeoutMs, ...(port ? { port } : {}) });
    emit(format === 'json' ? JSON.stringify(result, null, 2) + '\n' : httpsMarkdown(result), o.out);
    return result.ok ? 0 : 3;
  }

  if (cmd !== 'snapshot' && cmd !== 'compare') throw new UsageError(`Unknown command "${cmd}".`);
  const plan = readPlan(o.plan);
  if (!o.auth) throw new UsageError('--auth <ip>[,<ip>] or --auth auto is required.');
  const doh = o.doh ? await dohList(o.doh) : [];
  let auth: Resolver[];
  if (o.auth === 'auto') {
    if (!plan.zone) throw new UsageError('--auth auto needs "zone" in the plan.');
    auth = await discover(plan.zone, doh[0] ?? (await dohList('cloudflare'))[0]!, timeoutMs);
    process.stderr.write(`Discovered ${auth.length} authoritative address${auth.length === 1 ? '' : 'es'}: ${auth.map((a) => a.label).join(', ')}\n`);
  } else auth = ipList('--auth', o.auth, 'authoritative');
  const recursive = [...(o.recursive ? ipList('--recursive', o.recursive, 'recursive') : []), ...doh];
  const zq = plan.zone ? zoneQueries(plan.zone, plan.options?.dkimSelectors) : [];
  const warnings: string[] = [];
  if (!o['no-canary']) {
    const w = await net.interceptionCanary();
    if (w) {
      warnings.push(w);
      process.stderr.write(`Warning: ${w}\n`);
    }
  }
  const opts = { timeoutMs };

  if (cmd === 'snapshot') {
    // The old provider's first server is the reference; the snapshot is what it served before the change.
    const server = auth[0]!;
    const qs = [...plan.records.map((r) => ({ name: r.name, type: r.type })), ...zq.filter((q) => q.at === 'auth')].map((q) => ({ ...q, resolver: server }));
    const obs = await net.observe(qs, opts);
    emit(JSON.stringify(obs.map(({ name, type, answer }) => ({ name, type, answer })), null, 2) + '\n', o.out);
    return 0;
  }

  if (!recursive.length) process.stderr.write('Note: no --doh or --recursive resolvers given; only authoritative answers are compared.\n');
  const queries = [
    ...[...auth, ...recursive].flatMap((r) => plan.records.map((p) => ({ name: p.name, type: p.type, resolver: r }))),
    ...auth.flatMap((r) => zq.filter((q) => q.at === 'auth').map((q) => ({ name: q.name, type: q.type, resolver: r }))),
    ...recursive.flatMap((r) => zq.filter((q) => q.at === 'recursive').map((q) => ({ name: q.name, type: q.type, resolver: r }))),
  ];
  const run: CutoverRun = {
    version: 2,
    title: plan.title,
    ...(plan.zone ? { zone: plan.zone } : {}),
    sample: false,
    capturedAt: new Date().toISOString(),
    records: plan.records,
    ...(plan.options ? { options: plan.options } : {}),
    snapshot: o.snapshot ? readSnapshot(o.snapshot) : [],
    resolvers: [...auth, ...recursive],
    observations: await net.observe(queries, opts),
    ...(warnings.length ? { warnings } : {}),
  };
  if (o['save-run']) {
    writeFileSync(o['save-run'], JSON.stringify(run, null, 2) + '\n');
    process.stderr.write(`Wrote ${o['save-run']}\n`);
  }
  const report = await analyze(run);
  emit(format === 'json' ? toJSON(report) : toMarkdown(report), o.out);
  return EXIT_CODE[report.readiness];
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (e) => {
    const usage = e instanceof UsageError || String(e?.code).startsWith('ERR_PARSE_ARGS');
    process.stderr.write(`${usage ? '' : 'Unexpected error: '}${(e as Error).message}\n${usage ? 'Run with --help for usage.\n' : ''}`);
    process.exitCode = 1;
  },
);
