// Analysis entry point and the Markdown / JSON renderers. Deterministic: the same run renders the same bytes.
import { CHECK_RANK, zoneChecks, type Check, type CheckSeverity } from './checks.js';
import { formatSeconds, matrix, VERDICTS, type RecordResult, type Severity } from './compare.js';
import { offsetLabel, type CutoverPlan } from './planner.js';
import type { Answer, CutoverRun, Resolver } from './types.js';

export type Readiness = 'ready' | 'waiting' | 'blocked';

export interface Report {
  title: string;
  zone?: string;
  sample: boolean;
  generatedAt: string;
  readiness: Readiness;
  counts: Record<Severity, number>;
  resolvers: Resolver[];
  results: RecordResult[];
  checks: Check[];
  plan?: CutoverPlan;
}

export const READINESS_TEXT: Record<Readiness, string> = {
  ready: 'Ready: every record agrees across authoritative and recursive resolvers, and no zone check fails.',
  waiting: 'Waiting: no hard failures, but some resolvers still hold cached answers, timed out, or a secondary is behind.',
  blocked: 'Blocked: a record is wrong at the source, a resolver disagrees, or a zone check fails. Fix before announcing the cutover.',
};

export function readinessOf(results: RecordResult[], checks: Check[]): { readiness: Readiness; counts: Record<Severity, number> } {
  const counts: Record<Severity, number> = { ok: 0, wait: 0, fail: 0 };
  for (const r of results) counts[r.severity]++;
  const worstCheck = checks.reduce<CheckSeverity>((w, c) => (CHECK_RANK[c.severity] > CHECK_RANK[w] ? c.severity : w), 'ok');
  const readiness: Readiness = counts.fail || worstCheck === 'fail' ? 'blocked' : counts.wait || worstCheck === 'wait' ? 'waiting' : 'ready';
  return { readiness, counts };
}

export async function analyze(run: CutoverRun, plan?: CutoverPlan): Promise<Report> {
  const results = matrix(run);
  const checks = await zoneChecks(run);
  return {
    title: run.title,
    ...(run.zone ? { zone: run.zone } : {}),
    sample: run.sample,
    generatedAt: run.capturedAt,
    ...readinessOf(results, checks),
    resolvers: run.resolvers,
    results,
    checks,
    ...(plan ? { plan } : {}),
  };
}

export const EXIT_CODE: Record<Readiness, number> = { ready: 0, waiting: 2, blocked: 3 };

const MAX_CELL = 48;
const clip = (s: string) => (s.length > MAX_CELL ? s.slice(0, MAX_CELL - 3) + '...' : s);
const esc = (s: string) => s.replace(/\|/g, '\\|').replace(/\n/g, ' ');

export function answerText(a: Answer | undefined, max = true): string {
  if (!a) return 'no data';
  if (a.status !== 'NOERROR') return a.status + (a.status === 'NXDOMAIN' && a.negTtl !== undefined ? ` (neg TTL ${a.negTtl})` : '');
  const vals = a.values.length ? a.values.map((v) => (max ? clip(v) : v)).join(', ') : '(empty)';
  return vals + (a.ttl !== undefined ? ` (TTL ${a.ttl})` : '');
}

const MARK: Record<CheckSeverity, string> = { ok: 'ok', info: 'info', warn: 'WARN', wait: 'WAIT', fail: 'FAIL' };

export function toMarkdown(report: Report): string {
  const auth = report.resolvers.filter((r) => r.role === 'authoritative');
  const rec = report.resolvers.filter((r) => r.role === 'recursive');
  const out: string[] = [];
  out.push(`# DNS cutover report: ${report.title}`, '');
  if (report.sample) out.push('> Sample data. Every name and address below is a reserved example value (RFC 2606, RFC 5737, RFC 3849).', '');
  out.push(`- Captured: ${report.generatedAt || 'not recorded'}`);
  if (report.zone) out.push(`- Zone: ${report.zone}`);
  out.push(`- Readiness: **${report.readiness.toUpperCase()}**. ${READINESS_TEXT[report.readiness]}`);
  out.push(`- Records: ${report.results.length} (ok ${report.counts.ok}, waiting ${report.counts.wait}, failing ${report.counts.fail})`);
  if (report.checks.length) out.push(`- Zone checks: ${report.checks.map((c) => `${c.title} ${MARK[c.severity]}`).join(', ')}`);
  out.push('', '## Resolvers', '');
  for (const r of report.resolvers) out.push(`- ${r.label}: ${r.role}${r.transport ? `, ${r.transport}` : ''}${r.address && r.address !== r.transport ? `, ${r.address}` : ''}`);
  out.push('', '## Propagation matrix', '');
  const head = ['Record', 'Snapshot', ...auth.map((r) => r.label), ...rec.map((r) => r.label), 'Verdict'];
  out.push(`| ${head.map(esc).join(' | ')} |`, `|${head.map(() => ' --- ').join('|')}|`);
  for (const r of report.results) {
    const row = [`${r.name} ${r.type}`, answerText(r.snapshot), ...r.authoritative.map((c) => answerText(c.answer)), ...r.recursive.map((c) => answerText(c.answer)), VERDICTS[r.verdict].label];
    out.push(`| ${row.map(esc).join(' | ')} |`);
  }
  const issues = report.results.filter((r) => r.severity !== 'ok');
  out.push('', '## Record findings', '');
  if (!issues.length) out.push('No findings. All records agree.');
  for (const r of issues) out.push(`- **${r.name} ${r.type}**: ${VERDICTS[r.verdict].label} (${r.severity}). ${r.note}${r.clearsIn !== undefined ? ` All caches clear within ${formatSeconds(r.clearsIn)}.` : ''}`);
  for (const c of report.checks) {
    out.push('', `## ${c.title}: ${MARK[c.severity]}`, '', c.summary, '');
    for (const f of c.findings) out.push(`- ${MARK[f.severity]}: ${f.text}`);
  }
  if (report.plan) out.push('', ...planMarkdown(report.plan).split('\n').slice(0, -1));
  out.push('');
  return out.join('\n');
}

export function planMarkdown(p: CutoverPlan): string {
  const out = ['## Cutover plan', ''];
  out.push(`- Switch at: ${p.switchAt}${p.safe ? '' : ' (BEFORE the earliest safe time)'}`);
  out.push(`- Earliest safe switch: ${p.earliestSafe}`);
  out.push(`- Caches converged by: ${p.convergedBy}`);
  if (p.decommissionAfter) out.push(`- Old provider can stop serving after: ${p.decommissionAfter}`);
  out.push(`- Longest old TTL of a changed record: ${formatSeconds(p.maxOldTtl)}; low TTL: ${formatSeconds(p.lowTtl)}`);
  for (const w of p.warnings) out.push(`- Warning: ${w}`);
  out.push('', '| When | UTC | Step | Detail |', '| --- | --- | --- | --- |');
  for (const s of p.steps) out.push(`| ${offsetLabel(s.offset)} | ${s.at} | ${esc(s.title)} | ${esc(s.detail)}${s.command ? ` \`${esc(s.command)}\`` : ''} |`);
  out.push('');
  return out.join('\n');
}

export function toJSON(report: Report): string {
  return JSON.stringify(report, null, 2) + '\n';
}
