// Validation for plan and run files loaded from disk or the browser. Errors are messages a person can act on.
import { RECORD_TYPES, type CutoverOptions, type CutoverRun, type PlannedRecord, type RecordType, type SnapshotEntry, type Status } from './types.js';
import { nameToLabels, WireError } from './wire.js';

export interface Plan {
  title: string;
  zone?: string;
  records: PlannedRecord[];
  options?: CutoverOptions;
}

const isObj = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null && !Array.isArray(x);
const strings = (x: unknown) => Array.isArray(x) && x.every((v) => typeof v === 'string');

function checkName(name: unknown, where: string): string {
  if (typeof name !== 'string' || !name.trim()) throw new Error(`${where}: "name" must be a non-empty string.`);
  const trimmed = name.trim();
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) throw new Error(`${where}: "name" must not contain control characters.`);
  try {
    nameToLabels(trimmed);
  } catch (e) {
    throw new Error(`${where}: ${(e as WireError).message}`);
  }
  return trimmed;
}

function checkRecords(records: unknown): PlannedRecord[] {
  if (!Array.isArray(records) || !records.length) throw new Error('"records" must be a non-empty array.');
  return records.map((r, i) => {
    const where = `records[${i}]`;
    if (!isObj(r)) throw new Error(`${where} must be an object.`);
    const name = checkName(r.name, where);
    if (!RECORD_TYPES.includes(r.type as RecordType)) throw new Error(`${where}: unsupported type "${String(r.type)}" for ${name}. Use one of ${RECORD_TYPES.join(', ')}.`);
    if (!strings(r.expected)) throw new Error(`${where}: "expected" must be an array of strings (empty means the record should not exist).`);
    return { name, type: r.type as RecordType, expected: r.expected as string[] };
  });
}

const STATUSES: readonly Status[] = ['NOERROR', 'NXDOMAIN', 'SERVFAIL', 'TIMEOUT', 'REFUSED', 'ERROR'];

function checkAnswer(a: unknown, where: string): void {
  if (!isObj(a)) throw new Error(`${where} must be an object.`);
  if (typeof a.status !== 'string' || !STATUSES.includes(a.status as Status)) throw new Error(`${where}.status must be one of ${STATUSES.join(', ')}.`);
  if (!strings(a.values)) throw new Error(`${where}.values must be an array of strings.`);
  for (const key of ['ttl', 'negTtl'] as const) {
    const v = a[key];
    if (v !== undefined && (typeof v !== 'number' || !Number.isFinite(v) || v < 0)) throw new Error(`${where}.${key} must be a non-negative number.`);
  }
  for (const key of ['aa', 'ad', 'signed'] as const) if (a[key] !== undefined && typeof a[key] !== 'boolean') throw new Error(`${where}.${key} must be a boolean.`);
  if (a.cname !== undefined && !strings(a.cname)) throw new Error(`${where}.cname must be an array of strings.`);
  if (a.error !== undefined && typeof a.error !== 'string') throw new Error(`${where}.error must be a string.`);
}

function checkEntryList(arr: unknown[], key: 'observations' | 'snapshot'): void {
  for (const [i, o] of arr.entries()) {
    const where = `${key}[${i}]`;
    if (!isObj(o) || typeof o.name !== 'string' || !o.name.trim()) throw new Error(`${where} needs a non-empty "name" string.`);
    if (typeof o.type !== 'string' || !RECORD_TYPES.includes(o.type as RecordType)) throw new Error(`${where}: unsupported type "${String(o.type)}".`);
    if (key === 'observations' && typeof o.resolver !== 'string') throw new Error(`${where} needs a "resolver" id string.`);
    checkAnswer(o.answer, `${where}.answer`);
  }
}

export function parseSnapshot(text: string): SnapshotEntry[] {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error('The snapshot is not valid JSON.');
  }
  if (!Array.isArray(data)) throw new Error('The snapshot must be a JSON array.');
  checkEntryList(data, 'snapshot');
  return data as SnapshotEntry[];
}

function checkOptions(o: unknown): CutoverOptions | undefined {
  if (o === undefined) return undefined;
  if (!isObj(o)) throw new Error('"options" must be an object.');
  for (const k of ['caIssuers', 'dkimSelectors', 'mailSenders'] as const) if (o[k] !== undefined && !strings(o[k])) throw new Error(`options.${k} must be an array of strings.`);
  return o as CutoverOptions;
}

export function parsePlan(text: string, fallbackTitle = 'DNS cutover'): Plan {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error('The plan is not valid JSON.');
  }
  if (!isObj(data)) throw new Error('The plan must be a JSON object.');
  const zone = data.zone === undefined ? undefined : checkName(data.zone, 'zone');
  const options = checkOptions(data.options);
  return {
    title: typeof data.title === 'string' ? data.title : fallbackTitle,
    ...(zone ? { zone } : {}),
    records: checkRecords(data.records),
    ...(options ? { options } : {}),
  };
}

export function parseRun(text: string): CutoverRun {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error('The file is not valid JSON.');
  }
  if (!isObj(data)) throw new Error('The run file must be a JSON object.');
  for (const key of ['records', 'snapshot', 'resolvers', 'observations'] as const) if (!Array.isArray(data[key])) throw new Error(`The run file needs a "${key}" array.`);
  if (typeof data.title !== 'string') throw new Error('The run file needs a "title" string.');
  if (data.zone !== undefined) checkName(data.zone, 'zone');
  if (data.capturedAt !== undefined) {
    if (typeof data.capturedAt !== 'string') throw new Error('"capturedAt" must be a string.');
    if (data.capturedAt && Number.isNaN(Date.parse(data.capturedAt))) throw new Error('"capturedAt" must be a parseable time string.');
  }
  if (data.sample !== undefined && typeof data.sample !== 'boolean') throw new Error('"sample" must be a boolean.');
  if (data.warnings !== undefined && !strings(data.warnings)) throw new Error('"warnings" must be an array of strings.');
  checkRecords(data.records);
  checkOptions(data.options);
  for (const [i, r] of (data.resolvers as unknown[]).entries()) {
    if (!isObj(r) || typeof r.id !== 'string' || typeof r.label !== 'string' || (r.role !== 'authoritative' && r.role !== 'recursive'))
      throw new Error(`resolvers[${i}] needs an id, a label and a role of "authoritative" or "recursive".`);
  }
  checkEntryList(data.observations as unknown[], 'observations');
  checkEntryList(data.snapshot as unknown[], 'snapshot');
  return { sample: false, capturedAt: '', ...data } as unknown as CutoverRun;
}
