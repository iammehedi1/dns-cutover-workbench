// Propagation matrix: one verdict per planned record, from the snapshot, the authoritative answers and each recursive resolver.
import { normalize, sameSet } from './records.js';
import type { Answer, CutoverRun, PlannedRecord, RecordType, Resolver } from './types.js';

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
  | 'lame'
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
  lame: { severity: 'fail', label: 'Not authoritative' },
  missing: { severity: 'fail', label: 'No data' },
};

export const RANK: Record<Severity, number> = { ok: 0, wait: 1, fail: 2 };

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
  /** Seconds until the slowest waiting resolver should have the new answer, when that is known from TTLs. */
  clearsIn?: number;
}

const list = (values: string[]) => (values.length ? values.join(', ') : '(empty)');

export function formatSeconds(s: number): string {
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  const r = s % 60;
  if (m < 60) return r ? `${m}m ${r}s` : `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 48) return m % 60 ? `${h}h ${m % 60}m` : `${h}h`;
  const d = Math.floor(h / 24);
  return h % 24 ? `${d}d ${h % 24}h` : `${d}d`;
}

function judgeAuthoritative(rec: PlannedRecord, a: Answer | undefined): { verdict: Verdict; note: string } {
  if (!a) return { verdict: 'missing', note: 'No authoritative answer was recorded.' };
  if (a.status === 'NXDOMAIN') {
    if (!rec.expected.length) return { verdict: 'agree', note: 'Removed, as planned.' };
    return { verdict: 'authoritative-nxdomain', note: 'The authoritative server says the name does not exist. Create it before cutover.' };
  }
  if (a.status !== 'NOERROR') return { verdict: 'authoritative-error', note: `Authoritative lookup failed (${a.status}${a.error ? `: ${a.error}` : ''}).` };
  if (a.aa === false) return { verdict: 'lame', note: 'The server answered without the AA flag, so it is not authoritative for this zone (lame delegation or wrong IP).' };
  if (!sameSet(rec.type, a.values, rec.expected))
    return { verdict: 'not-applied', note: `Authoritative serves ${list(a.values)}; the plan expects ${list(rec.expected)}.` };
  return { verdict: 'agree', note: 'Matches the plan.' };
}

function judgeRecursive(type: RecordType, a: Answer | undefined, expected: string[], snapshot: Answer | undefined): { verdict: Verdict; note: string } {
  if (!a) return { verdict: 'missing', note: 'No answer was recorded for this resolver.' };
  switch (a.status) {
    case 'TIMEOUT':
      return { verdict: 'timeout', note: 'No reply before the timeout. Retry before deciding.' };
    case 'SERVFAIL':
      return { verdict: 'servfail', note: 'Resolver returned SERVFAIL. After a nameserver move this usually means a DS record at the registrar that the new provider cannot satisfy.' };
    case 'REFUSED':
      return { verdict: 'refused', note: 'Resolver refused the query. Use a resolver that allows recursion from this network.' };
    case 'ERROR':
      return { verdict: 'error', note: a.error ?? 'Lookup failed.' };
    case 'NXDOMAIN': {
      if (!expected.length) return { verdict: 'agree', note: 'Removed, as planned.' };
      const left = a.negTtl !== undefined ? ` It clears within ${formatSeconds(a.negTtl)} (SOA negative TTL).` : ' It clears after the zone SOA negative TTL.';
      return { verdict: 'negative-cached', note: `Resolver still caches NXDOMAIN from before the name existed.${left}` };
    }
  }
  if (sameSet(type, a.values, expected)) return { verdict: 'agree', note: 'Matches the plan.' };
  if (snapshot && snapshot.status === 'NOERROR' && sameSet(type, a.values, snapshot.values)) {
    const left = a.ttl !== undefined ? ` Clears within ${formatSeconds(a.ttl)}.` : '';
    return { verdict: 'stale', note: `Still serves the pre-cutover value ${list(a.values)}.${left}` };
  }
  return { verdict: 'disagree', note: `Serves ${list(a.values)}, which is neither the planned nor the pre-cutover value.` };
}

function worst(cells: Cell[]): Cell | undefined {
  return cells.reduce<Cell | undefined>((w, c) => (!w || RANK[VERDICTS[c.verdict].severity] > RANK[VERDICTS[w.verdict].severity] ? c : w), undefined);
}

export function find<T extends { name: string; type: RecordType }>(list: T[], name: string, type: RecordType, extra?: (x: T) => boolean): T | undefined {
  const n = name.toLowerCase().replace(/\.$/, '');
  return list.find((o) => o.type === type && o.name.toLowerCase().replace(/\.$/, '') === n && (!extra || extra(o)));
}

export function matrix(run: CutoverRun): RecordResult[] {
  const auth = run.resolvers.filter((r) => r.role === 'authoritative');
  const rec = run.resolvers.filter((r) => r.role === 'recursive');
  const obs = (p: PlannedRecord, id: string) => find(run.observations, p.name, p.type, (o) => o.resolver === id)?.answer;

  return run.records.map((p): RecordResult => {
    const snapshot = find(run.snapshot, p.name, p.type)?.answer;
    const authoritative = auth.map((r): Cell => ({ resolver: r, answer: obs(p, r.id), ...judgeAuthoritative(p, obs(p, r.id)) }));
    const authBad = worst(authoritative);
    // Recursive answers are judged against the plan. A broken source makes them meaningless, so the source verdict wins.
    const recursive = rec.map((r): Cell => ({ resolver: r, answer: obs(p, r.id), ...judgeRecursive(p.type, obs(p, r.id), p.expected, snapshot) }));
    const top = authBad && authBad.verdict !== 'agree' ? authBad : (worst(recursive) ?? authBad);
    const verdict = top?.verdict ?? 'missing';
    const label = top && verdict !== 'agree' ? `${top.resolver.label}: ` : '';
    const note =
      verdict === 'agree'
        ? rec.length
          ? 'Authoritative matches the plan and every recursive resolver agrees.'
          : 'Authoritative matches the plan.'
        : label + (top?.note ?? 'No resolvers configured.');
    const waits = recursive.filter((c) => c.verdict === 'stale' || c.verdict === 'negative-cached');
    const settled = recursive.every((c) => c.verdict === 'agree' || c.verdict === 'stale' || c.verdict === 'negative-cached');
    const times = waits.map((c) => (c.verdict === 'stale' ? c.answer?.ttl : c.answer?.negTtl));
    const clearsIn =
      settled && times.length && times.every((t) => t !== undefined && Number.isFinite(t)) && verdict !== 'agree' && VERDICTS[verdict].severity === 'wait'
        ? Math.max(...(times as number[]))
        : undefined;
    return {
      name: p.name,
      type: p.type,
      expected: normalize(p.type, p.expected),
      snapshot,
      authoritative,
      recursive,
      verdict,
      severity: VERDICTS[verdict].severity,
      note,
      ...(clearsIn !== undefined ? { clearsIn } : {}),
    };
  });
}
