// Validation for plan and run files loaded from disk or the browser. Errors are messages a person can act on.
import { RECORD_TYPES, type CutoverOptions, type CutoverRun, type PlannedRecord, type RecordType } from './types.js';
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
  try {
    nameToLabels(name.trim());
  } catch (e) {
    throw new Error(`${where}: ${(e as WireError).message}`);
  }
  return name.trim();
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
  checkRecords(data.records);
  checkOptions(data.options);
  for (const [i, r] of (data.resolvers as unknown[]).entries()) {
    if (!isObj(r) || typeof r.id !== 'string' || typeof r.label !== 'string' || (r.role !== 'authoritative' && r.role !== 'recursive'))
      throw new Error(`resolvers[${i}] needs an id, a label and a role of "authoritative" or "recursive".`);
  }
  for (const [key, arr] of [['observations', data.observations], ['snapshot', data.snapshot]] as const) {
    for (const [i, o] of (arr as unknown[]).entries()) {
      if (!isObj(o) || typeof o.name !== 'string' || !isObj(o.answer) || typeof o.answer.status !== 'string' || !strings(o.answer.values))
        throw new Error(`${key}[${i}] needs a name and an answer with a status and a values array.`);
    }
  }
  return { sample: false, capturedAt: '', ...data } as unknown as CutoverRun;
}
