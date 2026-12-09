// Pure comparison and report logic. Shared by the CLI and the browser demo, so no Node imports here.

export type RecordType = 'A' | 'AAAA' | 'CNAME';
export type Status = 'NOERROR' | 'NXDOMAIN' | 'SERVFAIL' | 'TIMEOUT' | 'REFUSED' | 'ERROR';
export type Role = 'authoritative' | 'recursive';

export interface Answer {
  status: Status;
  values: string[];
  /** Seconds. Authoritative: configured TTL. Recursive: remaining cache time. CNAME lookups carry none. */
  ttl?: number;
  error?: string;
}

export interface Resolver {
  id: string;
  label: string;
  address: string;
  role: Role;
}

export interface PlannedRecord {
  name: string;
  type: RecordType;
  /** Values the authoritative servers should serve after the cutover. */
  expected: string[];
}

export interface Observation {
  name: string;
  type: RecordType;
  resolver: string; // Resolver.id
  answer: Answer;
}

export interface CutoverRun {
  title: string;
  /** True for synthetic fixtures. Reports carry the label through. */
  sample: boolean;
  capturedAt: string;
  records: PlannedRecord[];
  /** Pre-cutover answers, recorded from the old authoritative servers. */
  snapshot: { name: string; type: RecordType; answer: Answer }[];
  resolvers: Resolver[];
  observations: Observation[];
}

export type Verdict =
  | 'agree'
  | 'stale'
  | 'negative-cached'
  | 'timeout'
  | 'servfail'
  | 'refused'
  | 'error'
  | 'disagree'
  | 'not-applied'
  | 'authoritative-nxdomain'
  | 'authoritative-error'
  | 'missing';

export type Severity = 'ok' | 'wait' | 'fail';

export const VERDICTS: Record<Verdict, { severity: Severity; label: string }> = {
  agree: { severity: 'ok', label: 'Agrees' },
  stale: { severity: 'wait', label: 'Stale cache' },
  'negative-cached': { severity: 'wait', label: 'NXDOMAIN cached' },
  timeout: { severity: 'wait', label: 'Timed out' },
  servfail: { severity: 'fail', label: 'SERVFAIL' },
  refused: { severity: 'fail', label: 'Refused' },
  error: { severity: 'fail', label: 'Lookup error' },
  disagree: { severity: 'fail', label: 'Disagrees' },
  'not-applied': { severity: 'fail', label: 'Change not live' },
  'authoritative-nxdomain': { severity: 'fail', label: 'Missing at source' },
  'authoritative-error': { severity: 'fail', label: 'Source unreachable' },
  missing: { severity: 'fail', label: 'No data' },
};

const RANK: Record<Severity, number> = { ok: 0, wait: 1, fail: 2 };

export interface Cell {
  resolver: Resolver;
  answer?: Answer;
  verdict: Verdict;
  note: string;
}

export interface RecordResult {
  name: string;
  type: RecordType;
  expected: string[];
  snapshot?: Answer;
  authoritative: Cell[];
  recursive: Cell[];
  verdict: Verdict;
  severity: Severity;
  note: string;
}

export type Readiness = 'ready' | 'waiting' | 'blocked';

export interface Report {
  title: string;
  sample: boolean;
  generatedAt: string;
  readiness: Readiness;
  counts: Record<Severity, number>;
  resolvers: Resolver[];
  results: RecordResult[];
}

/** Lowercase, drop the trailing root dot, sort. */
export function normalize(values: string[]): string[] {
  // shortcut: IPv6 compared as text, so "2001:db8::1" and "2001:0db8::1" differ; canonicalize if real inputs vary.
  return [...new Set(values.map((v) => v.trim().toLowerCase().replace(/\.$/, '')))].sort();
}

export function sameSet(a: string[], b: string[]): boolean {
  const x = normalize(a);
  const y = normalize(b);
  return x.length === y.length && x.every((v, i) => v === y[i]);
}

function list(values: string[]): string {
  return values.length ? values.join(', ') : '(empty)';
}

function judgeAuthoritative(rec: PlannedRecord, answer: Answer | undefined): { verdict: Verdict; note: string } {
  if (!answer) return { verdict: 'missing', note: 'No authoritative answer was recorded.' };
  if (answer.status === 'NXDOMAIN')
    return { verdict: 'authoritative-nxdomain', note: 'The authoritative server says the name does not exist. Create it before cutover.' };
  if (answer.status !== 'NOERROR')
    return { verdict: 'authoritative-error', note: `Authoritative lookup failed (${answer.status}${answer.error ? `: ${answer.error}` : ''}).` };
  if (!sameSet(answer.values, rec.expected))
    return { verdict: 'not-applied', note: `Authoritative serves ${list(answer.values)}; the plan expects ${list(rec.expected)}.` };
  return { verdict: 'agree', note: 'Matches the plan.' };
}

function judgeRecursive(answer: Answer | undefined, authValues: string[], snapshot: Answer | undefined): { verdict: Verdict; note: string } {
  if (!answer) return { verdict: 'missing', note: 'No answer was recorded for this resolver.' };
  switch (answer.status) {
    case 'TIMEOUT':
      return { verdict: 'timeout', note: 'No reply before the timeout. Retry before deciding.' };
    case 'SERVFAIL':
      return { verdict: 'servfail', note: 'Resolver returned SERVFAIL. Check DNSSEC (DS at the registrar) and delegation.' };
    case 'REFUSED':
      return { verdict: 'refused', note: 'Resolver refused the query. Use a resolver that allows recursion from this network.' };
    case 'ERROR':
      return { verdict: 'error', note: answer.error ?? 'Lookup failed.' };
    case 'NXDOMAIN':
      return {
        verdict: 'negative-cached',
        note: 'Resolver still caches NXDOMAIN from before the name existed. It clears after the zone SOA negative TTL.',
      };
  }
  if (sameSet(answer.values, authValues)) return { verdict: 'agree', note: 'Matches authoritative.' };
  if (snapshot && snapshot.status === 'NOERROR' && sameSet(answer.values, snapshot.values)) {
    const left = answer.ttl !== undefined ? ` Clears within ${formatSeconds(answer.ttl)}.` : '';
    return { verdict: 'stale', note: `Still serves the pre-cutover value ${list(answer.values)}.${left}` };
  }
  return { verdict: 'disagree', note: `Serves ${list(answer.values)}, which is neither the new nor the pre-cutover value.` };
}

export function formatSeconds(s: number): string {
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  const r = s % 60;
  if (m < 60) return r ? `${m}m ${r}s` : `${m}m`;
  const h = Math.floor(m / 60);
  return m % 60 ? `${h}h ${m % 60}m` : `${h}h`;
}

function worst(cells: Cell[]): Cell | undefined {
  return cells.reduce<Cell | undefined>(
    (w, c) => (!w || RANK[VERDICTS[c.verdict].severity] > RANK[VERDICTS[w.verdict].severity] ? c : w),
    undefined,
  );
}

export function compare(run: CutoverRun): Report {
  const auth = run.resolvers.filter((r) => r.role === 'authoritative');
  const rec = run.resolvers.filter((r) => r.role === 'recursive');
  const find = (p: PlannedRecord, id: string) =>
    run.observations.find((o) => o.name === p.name && o.type === p.type && o.resolver === id)?.answer;

  const results = run.records.map((p): RecordResult => {
    const snapshot = run.snapshot.find((s) => s.name === p.name && s.type === p.type)?.answer;
    const authoritative = auth.map((r): Cell => ({ resolver: r, answer: find(p, r.id), ...judgeAuthoritative(p, find(p, r.id)) }));
    const authBad = worst(authoritative);
    // Recursive answers are judged against the plan; a broken source makes them meaningless, so the source verdict wins.
    const recursive = rec.map((r): Cell => ({ resolver: r, answer: find(p, r.id), ...judgeRecursive(find(p, r.id), p.expected, snapshot) }));
    const top = authBad && authBad.verdict !== 'agree' ? authBad : worst(recursive) ?? authBad;
    const verdict = top?.verdict ?? 'missing';
    const label = top && top.resolver.role === 'recursive' && verdict !== 'agree' ? `${top.resolver.label}: ` : '';
    const note = verdict === 'agree' ? 'Authoritative matches the plan and every recursive resolver agrees.' : label + (top?.note ?? 'No resolvers configured.');
    return { name: p.name, type: p.type, expected: p.expected, snapshot, authoritative, recursive, verdict, severity: VERDICTS[verdict].severity, note };
  });

  const counts: Record<Severity, number> = { ok: 0, wait: 0, fail: 0 };
  for (const r of results) counts[r.severity]++;
  const readiness: Readiness = counts.fail ? 'blocked' : counts.wait ? 'waiting' : 'ready';
  return { title: run.title, sample: run.sample, generatedAt: run.capturedAt, readiness, counts, resolvers: run.resolvers, results };
}

export const READINESS_TEXT: Record<Readiness, string> = {
  ready: 'Ready: every record agrees across authoritative and recursive resolvers.',
  waiting: 'Waiting: no hard failures, but some resolvers still hold cached answers or timed out.',
  blocked: 'Blocked: at least one record is wrong at the source or disagrees. Fix before announcing the cutover.',
};

function cellText(a: Answer | undefined): string {
  if (!a) return 'no data';
  if (a.status !== 'NOERROR') return a.status;
  const ttl = a.ttl !== undefined ? ` (TTL ${a.ttl})` : '';
  return list(a.values) + ttl;
}

const esc = (s: string) => s.replace(/\|/g, '\\|');

export function toMarkdown(report: Report): string {
  const recursive = report.resolvers.filter((r) => r.role === 'recursive');
  const auth = report.resolvers.filter((r) => r.role === 'authoritative');
  const out: string[] = [];
  out.push(`# DNS cutover report: ${report.title}`, '');
  if (report.sample) out.push('> Sample data. Every name and address below is a reserved example value (RFC 2606, RFC 5737, RFC 3849).', '');
  out.push(`- Generated: ${report.generatedAt}`);
  out.push(`- Readiness: **${report.readiness.toUpperCase()}**. ${READINESS_TEXT[report.readiness]}`);
  out.push(`- Records: ${report.results.length} (ok ${report.counts.ok}, waiting ${report.counts.wait}, failing ${report.counts.fail})`);
  out.push('', '## Resolvers', '');
  for (const r of report.resolvers) out.push(`- ${r.label} (${r.role}, ${r.address})`);
  out.push('', '## Comparison', '');
  const head = ['Record', 'Snapshot', ...auth.map((r) => r.label), ...recursive.map((r) => r.label), 'Verdict'];
  out.push(`| ${head.map(esc).join(' | ')} |`, `|${head.map(() => ' --- ').join('|')}|`);
  for (const r of report.results) {
    const row = [
      `${r.name} ${r.type}`,
      cellText(r.snapshot),
      ...r.authoritative.map((c) => cellText(c.answer)),
      ...r.recursive.map((c) => cellText(c.answer)),
      VERDICTS[r.verdict].label,
    ];
    out.push(`| ${row.map(esc).join(' | ')} |`);
  }
  const issues = report.results.filter((r) => r.severity !== 'ok');
  out.push('', '## Findings', '');
  if (!issues.length) out.push('No findings. All records agree.');
  for (const r of issues) out.push(`- **${r.name} ${r.type}**: ${VERDICTS[r.verdict].label} (${r.severity}). ${r.note}`);
  out.push('');
  return out.join('\n');
}

export function toJSON(report: Report): string {
  return JSON.stringify(report, null, 2) + '\n';
}

/** Validates a run file loaded from disk or the browser. Throws a message a person can act on. */
export function parseRun(text: string): CutoverRun {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error('The file is not valid JSON.');
  }
  const run = data as Partial<CutoverRun>;
  for (const key of ['records', 'snapshot', 'resolvers', 'observations'] as const) {
    if (!Array.isArray(run?.[key])) throw new Error(`The run file needs a "${key}" array.`);
  }
  if (typeof run.title !== 'string') throw new Error('The run file needs a "title" string.');
  for (const r of run.records!) {
    if (!['A', 'AAAA', 'CNAME'].includes(r?.type)) throw new Error(`Unsupported record type "${r?.type}" for ${r?.name}. Use A, AAAA or CNAME.`);
  }
  return { sample: false, capturedAt: '', ...run } as CutoverRun;
}
