// Deterministic resolver-cache simulator for the workbench and the tests.
// Each simulated resolver caches each RRset for its TTL and refetches on expiry, with a per-resolver phase, so the
// propagation matrix at any time T+x is what real caches with those TTLs would show. Every simulated answer is
// encoded to DNS wire format and decoded again with the same decoder the live transports use.
import { zoneQueries } from './checks.js';
import { matrix, type RecordResult } from './compare.js';
import { matchDs } from './dnssec.js';
import { planCutover, plannerInputFromRun, type CutoverPlan } from './planner.js';
import { analyze } from './report.js';
import { answerFromMessage, sameSet } from './records.js';
import type { Answer, CutoverOptions, CutoverRun, Observation, PlannedRecord, RecordType, Resolver, SnapshotEntry } from './types.js';
import { canonicalName, decodeMessage, encodeMessage, typeCode, TYPE, type Message, type RR } from './wire.js';

export interface ZoneRR {
  name: string;
  type: RecordType;
  ttl: number;
  values: string[];
}

export interface SimResolver {
  id: string;
  label: string;
  /** TTL floor this resolver applies (some ISP resolvers raise low TTLs). */
  minTtl?: number;
  maxTtl?: number;
  /** DNSSEC-validating resolvers return SERVFAIL when the chain of trust is broken. */
  validating?: boolean;
}

export interface Scenario {
  id: string;
  title: string;
  summary: string;
  zone: string;
  /** The switch time T (ISO). Offsets below are seconds relative to T. */
  switchAt: string;
  from: number;
  to: number;
  /** Offset shown first. */
  at: number;
  /** When the pre-cutover snapshot was taken (offset). */
  snapshotAt: number;
  plan: { title: string; records: PlannedRecord[]; options?: CutoverOptions };
  oldZone: ZoneRR[];
  newZone: ZoneRR[];
  /** The old provider lowers the TTL of every record that changes, at this offset. */
  lowered?: { at: number; ttl: number };
  /** TTLs were deliberately not lowered; the planner shows what that costs. */
  keepTtls?: boolean;
  /** The delegation moves at T. Resolvers keep the old delegation until their cached parent NS expires. */
  nsChange?: { parentTtl: number; oldAfterSwitch: 'frozen' | 'synced' };
  /** DS at the parent. Absent: unsigned delegation. */
  ds?: { values: string[]; ttl: number };
  /** A new-provider secondary that serves an older copy of the zone until an offset. */
  lag?: { server: string; until: number; serial: number; missing: string[] };
  oldAuth: { label: string; address: string };
  auth: { id: string; label: string; address: string }[];
  resolvers: SimResolver[];
}

interface Lookup {
  rcode: number;
  answer: RR[];
  authority: RR[];
}

const key = (name: string, type: string) => `${canonicalName(name)} ${type}`;

/** FNV-1a to a number in [0, 1): stable per resolver and record across runs and platforms. */
export function unit(s: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h / 0x100000000;
}

function soaOf(zone: ZoneRR[], apex: string): ZoneRR {
  const soa = zone.find((r) => r.type === 'SOA' && canonicalName(r.name) === apex);
  if (!soa) throw new Error(`Scenario zone ${apex} has no SOA.`);
  return soa;
}

/** Authoritative lookup in a zone: answer, CNAME (one hop, in zone), NODATA or NXDOMAIN with the SOA for negative caching. */
function lookupZone(zone: ZoneRR[], apex: string, name: string, type: RecordType): Lookup {
  const n = canonicalName(name);
  const at = zone.filter((r) => canonicalName(r.name) === n);
  const soa = soaOf(zone, apex);
  const rr = (r: ZoneRR): RR[] => r.values.map((data) => ({ name: r.name, type: typeCode(r.type), class: 1, ttl: r.ttl, data }));
  const neg = { name: soa.name, type: TYPE.SOA, class: 1, ttl: soa.ttl, data: soa.values[0]! };
  const hit = at.find((r) => r.type === type);
  if (hit) return { rcode: 0, answer: rr(hit), authority: [] };
  const cname = at.find((r) => r.type === 'CNAME');
  if (cname && type !== 'CNAME') {
    const target = zone.find((r) => canonicalName(r.name) === canonicalName(cname.values[0]!) && r.type === type);
    return { rcode: 0, answer: [...rr(cname), ...(target ? rr(target) : [])], authority: [] };
  }
  // Empty non-terminals (a name with only descendants, like _domainkey) are NODATA, not NXDOMAIN.
  const exists = at.length > 0 || zone.some((r) => canonicalName(r.name).endsWith('.' + n));
  return { rcode: exists ? 0 : 3, answer: [], authority: [neg] };
}

function responseMessage(l: Lookup, name: string, type: RecordType, aa: boolean): Message {
  return {
    id: 0,
    flags: { qr: true, opcode: 0, aa, tc: false, rd: !aa, ra: !aa, ad: false, cd: false },
    rcode: l.rcode,
    question: [{ name, type: typeCode(type), class: 1 }],
    answer: l.answer,
    authority: l.authority,
    additional: [],
  };
}

/** The simulated answer goes through the same wire encoder and decoder the live transports use. */
function toAnswer(l: Lookup, name: string, type: RecordType, flags: { aa: boolean }): Answer {
  return answerFromMessage(decodeMessage(encodeMessage(responseMessage(l, name, type, flags.aa))), name, type);
}

interface Segment {
  f: number;
  ttl: number;
  look: Lookup;
}

export interface Prepared {
  scenario: Scenario;
  apex: string;
  chainOk: { old: boolean; new: boolean };
  changed: Set<string>;
  cache: Map<string, Segment[]>;
}

/** Precomputes the DNSSEC state of both providers (WebCrypto is async); everything after this is synchronous. */
export async function prepare(s: Scenario): Promise<Prepared> {
  const apex = canonicalName(s.zone);
  const keys = (z: ZoneRR[]) => z.find((r) => r.type === 'DNSKEY' && canonicalName(r.name) === apex)?.values ?? [];
  const ok = async (z: ZoneRR[]) => !s.ds || (await matchDs(apex, s.ds.values, keys(z))).some((m) => m.status === 'match');
  const changed = new Set<string>();
  for (const r of s.plan.records) {
    const old = s.oldZone.find((x) => key(x.name, x.type) === key(r.name, r.type));
    if (!old || !sameSet(r.type, old.values, r.expected)) changed.add(key(r.name, r.type));
  }
  return { scenario: s, apex, chainOk: { old: await ok(s.oldZone), new: await ok(s.newZone) }, changed, cache: new Map() };
}

function oldZoneAt(p: Prepared, t: number): ZoneRR[] {
  const low = p.scenario.lowered;
  if (!low || t < low.at) return p.scenario.oldZone;
  return p.scenario.oldZone.map((r) => (p.changed.has(key(r.name, r.type)) ? { ...r, ttl: Math.min(r.ttl, low.ttl) } : r));
}

/** What a resolver gets when it asks at time t (offset), before its own TTL clamping. */
function fetchAt(p: Prepared, r: SimResolver, name: string, type: RecordType, t: number): Lookup {
  const s = p.scenario;
  if (type === 'DS' && canonicalName(name) === p.apex) {
    // DS lives in the parent zone, which this simulation keeps static.
    if (s.ds) return { rcode: 0, answer: s.ds.values.map((data) => ({ name, type: TYPE.DS, class: 1, ttl: s.ds!.ttl, data })), authority: [] };
    return { rcode: 0, answer: [], authority: [{ name: 'example', type: TYPE.SOA, class: 1, ttl: 900, data: 'a.root-servers.example nstld.example 1 1800 900 604800 900' }] };
  }
  let provider: 'old' | 'new' = t < 0 ? 'old' : 'new';
  let data = provider === 'old' ? oldZoneAt(p, t) : s.newZone;
  if (s.nsChange) {
    // The resolver follows the new delegation from its first parent-NS refetch after T.
    const movesAt = unit(`${r.id}|ns`) * s.nsChange.parentTtl;
    provider = t >= movesAt ? 'new' : 'old';
    data = provider === 'new' ? s.newZone : t >= 0 && s.nsChange.oldAfterSwitch === 'synced' ? s.newZone : oldZoneAt(p, t);
  }
  if (r.validating && !p.chainOk[provider]) return { rcode: 2, answer: [], authority: [] };
  return lookupZone(data, p.apex, name, type);
}

function clampTtl(r: SimResolver, l: Lookup): number {
  const raw = l.rcode === 2 ? 30 : l.answer.length ? Math.min(...l.answer.map((x) => x.ttl)) : Math.min(...l.authority.map((x) => Math.min(x.ttl, Number(x.data.split(' ')[6]))), 3600);
  return Math.max(Math.min(raw, r.maxTtl ?? 86400 * 7), l.rcode === 2 ? 0 : (r.minTtl ?? 0), 1);
}

function segments(p: Prepared, r: SimResolver, name: string, type: RecordType): Segment[] {
  const k = `${r.id}|${key(name, type)}`;
  let segs = p.cache.get(k);
  if (segs) return segs;
  segs = [];
  const s = p.scenario;
  const warm = Math.max(...s.oldZone.map((x) => x.ttl), s.ds?.ttl ?? 0, 3600);
  let f = s.from - warm - Math.floor(unit(`${k}|phase`) * warm);
  while (f <= s.to) {
    const look = fetchAt(p, r, name, type, f);
    const ttl = clampTtl(r, look);
    segs.push({ f, ttl, look });
    f += ttl + Math.floor(unit(`${k}|${f}`) * 20); // idle gap until the next client query after expiry
  }
  p.cache.set(k, segs);
  return segs;
}

function recursiveLookup(p: Prepared, r: SimResolver, name: string, type: RecordType, t: number): Lookup {
  const segs = segments(p, r, name, type);
  let lo = 0;
  let hi = segs.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (segs[mid]!.f <= t) lo = mid;
    else hi = mid - 1;
  }
  const seg = segs[lo]!;
  let look = seg.look;
  let left = seg.ttl;
  if (seg.f <= t && t < seg.f + seg.ttl) left = Math.ceil(seg.f + seg.ttl - t);
  else {
    look = fetchAt(p, r, name, type, t); // cache empty: a fresh fetch
    left = clampTtl(r, look);
  }
  return { rcode: look.rcode, answer: look.answer.map((x) => ({ ...x, ttl: left })), authority: look.authority.map((x) => ({ ...x, ttl: Math.min(x.ttl, left) })) };
}

/** The answer a simulated recursive resolver gives at offset t, with the TTL left in its cache. */
export function recursiveAnswer(p: Prepared, r: SimResolver, name: string, type: RecordType, t: number): Answer {
  return toAnswer(recursiveLookup(p, r, name, type, t), name, type, { aa: false });
}

function authoritativeLookup(p: Prepared, serverId: string, name: string, type: RecordType, t: number): Lookup {
  const s = p.scenario;
  // Without a provider change, the same servers serve the old data until T.
  let zone = !s.nsChange && t < 0 ? oldZoneAt(p, t) : s.newZone;
  if (s.lag && s.lag.server === serverId && t < s.lag.until) {
    const missing = new Set(s.lag.missing.map((m) => m.toLowerCase()));
    zone = zone
      .filter((r) => !missing.has(key(r.name, r.type).toLowerCase()))
      .map((r) => (r.type === 'SOA' ? { ...r, values: r.values.map((v) => v.replace(/^(\S+ \S+ )\d+/, `$1${s.lag!.serial}`)) } : r));
  }
  return lookupZone(zone, p.apex, name, type);
}

export function authoritativeAnswer(p: Prepared, serverId: string, name: string, type: RecordType, t: number): Answer {
  return toAnswer(authoritativeLookup(p, serverId, name, type, t), name, type, { aa: true });
}

/** The exact response bytes behind one matrix cell at offset t, for the workbench's wire view. */
export function wireAt(p: Prepared, resolverId: string, name: string, type: RecordType, t: number): Uint8Array | undefined {
  const s = p.scenario;
  if (s.auth.some((a) => a.id === resolverId)) return encodeMessage(responseMessage(authoritativeLookup(p, resolverId, name, type, t), name, type, true));
  const r = s.resolvers.find((x) => x.id === resolverId);
  return r ? encodeMessage(responseMessage(recursiveLookup(p, r, name, type, t), name, type, false)) : undefined;
}

export function resolversOf(s: Scenario): Resolver[] {
  return [
    ...s.auth.map((a): Resolver => ({ id: a.id, label: a.label, address: a.address, role: 'authoritative', transport: 'simulated' })),
    ...s.resolvers.map((r): Resolver => ({ id: r.id, label: r.label, address: 'simulated', role: 'recursive', transport: 'simulated' })),
  ];
}

const iso = (ms: number) => new Date(ms).toISOString().replace('.000Z', 'Z');
export const timeAt = (s: Scenario, t: number) => iso(Date.parse(s.switchAt) + t * 1000);

/** Builds the CutoverRun a live capture would have produced at offset t. */
export function runAt(p: Prepared, t: number, recordsOnly = false): CutoverRun {
  const s = p.scenario;
  const queries = [
    ...s.plan.records.map((r) => ({ name: r.name, type: r.type, at: 'both' as const })),
    ...(recordsOnly ? [] : zoneQueries(s.zone, s.plan.options?.dkimSelectors)),
  ];
  const observations: Observation[] = [];
  for (const q of queries) {
    if (q.at !== 'recursive') for (const a of s.auth) observations.push({ name: q.name, type: q.type, resolver: a.id, answer: authoritativeAnswer(p, a.id, q.name, q.type, t) });
    if (q.at !== 'auth') for (const r of s.resolvers) observations.push({ name: q.name, type: q.type, resolver: r.id, answer: recursiveAnswer(p, r, q.name, q.type, t) });
  }
  const snapshot: SnapshotEntry[] = queries
    .filter((q) => q.at !== 'recursive')
    .map((q) => ({ name: q.name, type: q.type, answer: toAnswer(lookupZone(oldZoneAt(p, s.snapshotAt), p.apex, q.name, q.type), q.name, q.type, { aa: true }) }));
  return {
    version: 2,
    title: s.plan.title,
    zone: s.zone,
    sample: true,
    capturedAt: timeAt(s, t),
    records: s.plan.records,
    ...(s.plan.options ? { options: s.plan.options } : {}),
    snapshot,
    resolvers: resolversOf(s),
    observations,
  };
}

export interface CurvePoint {
  t: number;
  ok: number;
  wait: number;
  fail: number;
}

/** Count of (record, recursive resolver) cells per severity at each time: evenly spaced samples, or the given offsets. */
export function propagationCurve(p: Prepared, samples: number | number[] = 160): CurvePoint[] {
  const s = p.scenario;
  const times = Array.isArray(samples) ? samples : Array.from({ length: samples + 1 }, (_, i) => Math.round(s.from + ((s.to - s.from) * i) / samples));
  const out: CurvePoint[] = [];
  for (const t of times) {
    const res: RecordResult[] = matrix(runAt(p, t, true));
    const pt = { t, ok: 0, wait: 0, fail: 0 };
    for (const r of res) for (const c of r.recursive) pt[c.verdict === 'agree' ? 'ok' : ['stale', 'negative-cached', 'timeout'].includes(c.verdict) ? 'wait' : 'fail']++;
    out.push(pt);
  }
  return out;
}

/** The planner's schedule for a scenario, computed from its pre-cutover snapshot exactly as the `plan` command does. */
export async function scenarioPlan(p: Prepared): Promise<CutoverPlan> {
  const s = p.scenario;
  const run = runAt(p, s.snapshotAt);
  const { checks } = await analyze(run);
  return planCutover(
    plannerInputFromRun(run, checks, {
      now: timeAt(s, s.snapshotAt),
      switchAt: s.switchAt,
      ...(s.lowered ? { loweredAt: timeAt(s, s.lowered.at) } : {}),
      ...(s.keepTtls ? { keepTtls: true } : {}),
      ...(s.nsChange ? { parentNsTtl: s.nsChange.parentTtl } : {}),
      ...(s.ds ? { dsTtl: s.ds.ttl } : {}),
      resolverMinTtl: Math.max(0, ...s.resolvers.map((r) => r.minTtl ?? 0)),
    }),
  );
}
