// TTL-aware cutover planner: from the TTLs the old provider serves, when is it safe to switch, and what to do before and after.
import type { Check } from './checks.js';
import { find, formatSeconds } from './compare.js';
import { sameSet } from './records.js';
import type { CutoverRun, RecordType } from './types.js';
import { canonicalName } from './wire.js';

export interface PlannedChange {
  name: string;
  type: RecordType;
  /** TTL the old provider serves now; undefined when unknown. */
  oldTtl?: number;
  /** The name/type did not exist before (NXDOMAIN or empty). */
  isNew: boolean;
  /** The values change. False for records that carry over unchanged. */
  changed: boolean;
}

export interface PlannerInput {
  changes: PlannedChange[];
  /** Start of planning (ISO). */
  now: string;
  /** TTL to lower changed records to before the switch. Default 300. */
  lowTtl?: number;
  /** When TTLs were already lowered (ISO), if they were. */
  loweredAt?: string;
  /** Requested switch time (ISO). Default: the earliest safe time. */
  switchAt?: string;
  /** The delegation (NS at the parent) moves to a new provider. parentTtl is the NS TTL in the parent zone (172800 in .com). */
  nsChange?: { parentTtl: number };
  /** The DS at the parent will not validate the new provider's keys, so it must come off first. */
  dsBreaks?: { dsTtl: number };
  /** min(SOA TTL, SOA minimum) of the zone. */
  negTtl?: number;
  /** Some resolvers raise low TTLs to a floor. Budget for it. */
  resolverMinTtl?: number;
  /** Switch without lowering TTLs first (to show what that costs). */
  keepTtls?: boolean;
  /** How long to keep TTLs low after the switch, for a fast rollback. Default 24 h. */
  holdSeconds?: number;
}

export type StepKind = 'prepare' | 'wait' | 'switch' | 'verify' | 'cleanup';

export interface Step {
  at: string;
  /** Seconds relative to the switch. */
  offset: number;
  kind: StepKind;
  title: string;
  detail: string;
  command?: string;
}

export interface CutoverPlan {
  now: string;
  switchAt: string;
  earliestSafe: string;
  /** Switch is at or after the earliest safe time. */
  safe: boolean;
  convergedBy: string;
  /** NS moves only: when the old provider can stop serving the zone. */
  decommissionAfter?: string;
  maxOldTtl: number;
  lowTtl: number;
  steps: Step[];
  warnings: string[];
}

const iso = (ms: number) => new Date(ms).toISOString().replace('.000Z', 'Z');
const DS_PUBLISH_DELAY = 3600; // registry publish delay is not observable from DNS; assume up to 1 h

export function offsetLabel(seconds: number): string {
  if (seconds === 0) return 'T';
  return `T${seconds < 0 ? '-' : '+'}${formatSeconds(Math.abs(seconds))}`;
}

export function planCutover(input: PlannerInput): CutoverPlan {
  const now = Date.parse(input.now);
  if (Number.isNaN(now)) throw new Error(`Bad "now" time: ${input.now}`);
  const lowTtl = input.lowTtl ?? 300;
  const warnings: string[] = [];
  // NS changes are governed by the parent's NS TTL (nsChange), which the zone owner cannot lower.
  const changed = input.changes.filter((c) => c.changed && !c.isNew && c.type !== 'NS');
  const created = input.changes.filter((c) => c.isNew);
  const unknown = changed.filter((c) => c.oldTtl === undefined);
  if (unknown.length) warnings.push(`No TTL known for ${unknown.map((c) => `${c.name} ${c.type}`).join(', ')}; assumed 3600 s. Take a snapshot to read real TTLs.`);
  const maxOldTtl = Math.max(0, ...changed.map((c) => c.oldTtl ?? 3600));
  const floor = input.resolverMinTtl ?? 0;
  const effLow = Math.max(lowTtl, floor);
  if (lowTtl < 60) warnings.push(`A TTL under 60 s is raised by many resolvers and multiplies query load; 300 s is a common floor.`);

  const needsLower = maxOldTtl > lowTtl && !input.keepTtls;
  if (input.keepTtls && maxOldTtl > lowTtl)
    warnings.push(`TTLs stay at up to ${formatSeconds(maxOldTtl)}, so resolvers can serve the old answer that long after the switch. Lowering them to ${lowTtl} s at least ${formatSeconds(maxOldTtl)} before the switch would make it converge within ${formatSeconds(effLow)}.`);
  if (floor > lowTtl && needsLower) warnings.push(`Some resolvers raise TTLs below ${floor} s to ${floor} s, so a ${lowTtl} s TTL behaves like ${floor} s there.`);
  const loweredAt = input.loweredAt ? Date.parse(input.loweredAt) : undefined;
  const lowerAt = needsLower ? (loweredAt ?? now) : undefined;
  const constraints: { at: number; why: string }[] = [{ at: now, why: 'now' }];
  if (lowerAt !== undefined) constraints.push({ at: lowerAt + maxOldTtl * 1000, why: `the old ${formatSeconds(maxOldTtl)} TTL has expired everywhere` });
  if (input.dsBreaks) constraints.push({ at: now + (input.dsBreaks.dsTtl + DS_PUBLISH_DELAY) * 1000, why: 'the removed DS has expired from resolver caches' });
  const binding = constraints.reduce((a, b) => (b.at > a.at ? b : a));
  const earliest = binding.at;
  let switchAt = earliest;
  if (input.switchAt) {
    switchAt = Date.parse(input.switchAt);
    if (Number.isNaN(switchAt)) throw new Error(`Bad switch time: ${input.switchAt}`);
    if (switchAt < earliest) {
      const oldAnswerTtl = Math.max(maxOldTtl, input.nsChange?.parentTtl ?? 0);
      warnings.push(`The requested switch is ${formatSeconds(Math.round((earliest - switchAt) / 1000))} before the earliest safe time (${iso(earliest)}, when ${binding.why}). Resolvers can serve the old answer for up to ${formatSeconds(oldAnswerTtl)} after the switch.`);
    }
  }
  // Cache entries made before the TTL was lowered keep the old TTL; after that, entries live at most effLow.
  const ttlAtSwitch = !needsLower ? Math.max(maxOldTtl, floor) : lowerAt! <= switchAt - maxOldTtl * 1000 ? effLow : maxOldTtl;
  const recordsConverged = switchAt + (lowerAt !== undefined && lowerAt <= switchAt ? Math.max(effLow * 1000, lowerAt + maxOldTtl * 1000 - switchAt) : ttlAtSwitch * 1000);
  const nsConverged = input.nsChange ? switchAt + input.nsChange.parentTtl * 1000 : 0;
  const convergedBy = Math.max(recordsConverged, nsConverged);
  const off = (ms: number) => Math.round((ms - switchAt) / 1000);
  const steps: Step[] = [];
  const add = (ms: number, kind: StepKind, title: string, detail: string, command?: string) => steps.push({ at: iso(ms), offset: off(ms), kind, title, detail, ...(command ? { command } : {}) });

  add(now, 'prepare', 'Snapshot the current provider', 'Record every planned name from the old authoritative servers. Stale-cache detection and the mail diff compare against it.', 'dns-cutover snapshot --live --plan plan.json --auth <old-ns-ip> --out snapshot.json');
  if (lowerAt !== undefined) {
    const list = changed.filter((c) => (c.oldTtl ?? 3600) > lowTtl).map((c) => `${c.name} ${c.type} (${formatSeconds(c.oldTtl ?? 3600)})`);
    add(lowerAt, 'prepare', loweredAt !== undefined ? `TTLs lowered to ${lowTtl} s` : `Lower TTLs to ${lowTtl} s at the current provider`, `${list.length} record${list.length === 1 ? '' : 's'}: ${list.join(', ')}. Resolvers that cached them before this keep the old TTL for up to ${formatSeconds(maxOldTtl)}.`);
  }
  if (created.length) {
    const neg = input.negTtl;
    add(now, 'prepare', `Create ${created.length} new name${created.length === 1 ? '' : 's'} early`, `${created.map((c) => `${c.name} ${c.type}`).join(', ')}. A resolver that asked before the name existed caches NXDOMAIN for ${neg !== undefined ? formatSeconds(neg) : 'the SOA negative TTL'}. Creating them early (at the provider that is live now) avoids that.`);
  }
  if (input.dsBreaks) {
    add(now, 'prepare', 'Remove the DS record at the registrar', `The new provider cannot validate against the current DS. Remove it (or add the new provider's DS alongside it) before moving NS.`);
    add(now + (input.dsBreaks.dsTtl + DS_PUBLISH_DELAY) * 1000, 'wait', 'DS gone from caches', `DS TTL ${formatSeconds(input.dsBreaks.dsTtl)} plus up to 1 h for the registry to publish. Check that recursive resolvers return no DS before switching.`, 'dns-cutover compare --live --plan plan.json --auth <new-ns-ip> --doh cloudflare,google,quad9');
  }
  if (input.nsChange) add(now, 'prepare', 'Load the zone at the new provider and verify it', 'Every new nameserver must answer with the AA flag, the same SOA serial and the planned values before the registrar change.', 'dns-cutover compare --live --plan plan.json --auth <new-ns-ips> --snapshot snapshot.json');
  if (needsLower && earliest > now) add(earliest, 'wait', 'Earliest safe switch', `From here every resolver holds the record for at most ${formatSeconds(effLow)}, so the switch converges within that.`);
  add(switchAt, 'switch', input.nsChange ? 'Change the nameservers at the registrar' : 'Switch the records', input.nsChange ? `Resolvers keep using the old delegation for up to ${formatSeconds(input.nsChange.parentTtl)} (parent NS TTL). Until then the old provider must serve the same data.` : `Update ${changed.length} changed record${changed.length === 1 ? '' : 's'} at the provider.`);
  add(switchAt + 60_000, 'verify', 'First propagation check', 'Authoritative servers must already serve the plan. Recursive waits are expected until convergence; failures are not.', 'dns-cutover compare --live --plan plan.json --snapshot snapshot.json --auth <new-ns-ip> --doh cloudflare,google,quad9');
  add(convergedBy, 'verify', 'Caches converged', `Every cache that respects TTLs has the new answer. The compare run should exit 0 (ready).`);
  let decommissionAfter: number | undefined;
  if (input.nsChange) {
    decommissionAfter = switchAt + (input.nsChange.parentTtl + Math.max(maxOldTtl, effLow)) * 1000;
    add(decommissionAfter, 'cleanup', 'Old provider may stop serving the zone', `Until then, make every DNS edit at both providers. Parent NS TTL ${formatSeconds(input.nsChange.parentTtl)} plus the longest record TTL.`);
    if (input.dsBreaks) add(nsConverged, 'cleanup', 'Sign at the new provider and publish its DS', 'Once no resolver uses the old delegation, enable DNSSEC at the new provider and add its DS at the registrar.');
  }
  if (needsLower) add(convergedBy + (input.holdSeconds ?? 86400) * 1000, 'cleanup', `Raise TTLs back`, `Until now a rollback converges within ${formatSeconds(effLow)}. Raise TTLs once the new host is proven.`);
  const order: Record<StepKind, number> = { prepare: 0, wait: 1, switch: 2, verify: 3, cleanup: 4 };
  steps.sort((a, b) => a.offset - b.offset || order[a.kind] - order[b.kind]);
  return {
    now: iso(now),
    switchAt: iso(switchAt),
    earliestSafe: iso(earliest),
    safe: switchAt >= earliest,
    convergedBy: iso(convergedBy),
    ...(decommissionAfter !== undefined ? { decommissionAfter: iso(decommissionAfter) } : {}),
    maxOldTtl,
    lowTtl,
    steps,
    warnings,
  };
}

export interface PlanOptions {
  now?: string;
  lowTtl?: number;
  loweredAt?: string;
  switchAt?: string;
  /** Parent-zone NS TTL. Default 172800 (.com, .net, .org). */
  parentNsTtl?: number;
  resolverMinTtl?: number;
  holdSeconds?: number;
  keepTtls?: boolean;
  /** DS TTL in the parent zone. A resolver only shows the time left, so this is an input. Default 86400 (.com). */
  dsTtl?: number;
}

/** Derives planner input from a snapshot plus the plan, and the DNSSEC check result when there is one. */
export function plannerInputFromRun(run: CutoverRun, checks: Check[] = [], o: PlanOptions = {}): PlannerInput {
  const changes: PlannedChange[] = run.records.map((r) => {
    const snap = find(run.snapshot, r.name, r.type)?.answer;
    const isNew = !snap || snap.status === 'NXDOMAIN' || (snap.status === 'NOERROR' && !snap.values.length);
    return { name: r.name, type: r.type, ...(snap?.ttl !== undefined ? { oldTtl: snap.ttl } : {}), isNew, changed: isNew || !sameSet(r.type, snap.values, r.expected) };
  });
  const zone = run.zone ? canonicalName(run.zone) : undefined;
  const nsMove = zone ? changes.some((c) => c.type === 'NS' && canonicalName(c.name) === zone && c.changed) : false;
  const soa = zone ? find(run.snapshot, zone, 'SOA')?.answer : undefined;
  const negTtl = soa?.values[0] ? Math.min(Number(soa.values[0].split(/\s+/)[6]), soa.ttl ?? Infinity) : undefined;
  const dnssec = checks.find((c) => c.id === 'dnssec');
  const ds = zone ? run.observations.find((x) => x.type === 'DS' && canonicalName(x.name) === zone && x.answer.status === 'NOERROR' && x.answer.values.length) : undefined;
  return {
    changes,
    now: o.now ?? run.capturedAt,
    ...(o.lowTtl !== undefined ? { lowTtl: o.lowTtl } : {}),
    ...(o.loweredAt ? { loweredAt: o.loweredAt } : {}),
    ...(o.switchAt ? { switchAt: o.switchAt } : {}),
    ...(nsMove ? { nsChange: { parentTtl: o.parentNsTtl ?? 172800 } } : {}),
    ...(nsMove && dnssec?.severity === 'fail' && ds ? { dsBreaks: { dsTtl: o.dsTtl ?? 86400 } } : {}),
    ...(negTtl !== undefined && Number.isFinite(negTtl) ? { negTtl } : {}),
    ...(o.resolverMinTtl !== undefined ? { resolverMinTtl: o.resolverMinTtl } : {}),
    ...(o.holdSeconds !== undefined ? { holdSeconds: o.holdSeconds } : {}),
    ...(o.keepTtls ? { keepTtls: true } : {}),
  };
}
