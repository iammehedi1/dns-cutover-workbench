// Live lookups. Only the CLI imports this, and only after --live is passed.
import { Resolver as DnsResolver } from 'node:dns/promises';
import { isIP } from 'node:net';
import type { Answer, Observation, PlannedRecord, RecordType, Resolver, Status } from './core.js';

/** The subset of node:dns/promises Resolver we use, so tests can inject a fake. */
export interface Lookup {
  resolve4(name: string, opts: { ttl: true }): Promise<{ address: string; ttl: number }[]>;
  resolve6(name: string, opts: { ttl: true }): Promise<{ address: string; ttl: number }[]>;
  resolveCname(name: string): Promise<string[]>;
}

const CODES: Record<string, Status> = {
  ENOTFOUND: 'NXDOMAIN',
  ESERVFAIL: 'SERVFAIL',
  ETIMEOUT: 'TIMEOUT',
  ECONNREFUSED: 'REFUSED',
  EREFUSED: 'REFUSED',
};

export async function lookup(dns: Lookup, name: string, type: RecordType): Promise<Answer> {
  try {
    if (type === 'CNAME') return { status: 'NOERROR', values: await dns.resolveCname(name) };
    const rows = type === 'A' ? await dns.resolve4(name, { ttl: true }) : await dns.resolve6(name, { ttl: true });
    return { status: 'NOERROR', values: rows.map((r) => r.address), ttl: rows.length ? Math.min(...rows.map((r) => r.ttl)) : undefined };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? '';
    // ENODATA: the name exists but has no record of this type. That is NOERROR with an empty answer.
    if (code === 'ENODATA') return { status: 'NOERROR', values: [] };
    const status = CODES[code] ?? 'ERROR';
    return status === 'ERROR' ? { status, values: [], error: code || (err as Error).message } : { status, values: [] };
  }
}

export function makeResolver(address: string, timeoutMs: number): Lookup {
  if (!isIP(address)) throw new Error(`"${address}" is not an IP address. Pass resolver and nameserver IPs, not hostnames.`);
  const r = new DnsResolver({ timeout: timeoutMs, tries: 1 });
  r.setServers([address]);
  return r;
}

export async function observe(records: PlannedRecord[], resolvers: Resolver[], timeoutMs: number): Promise<Observation[]> {
  const jobs = resolvers.flatMap((res) => {
    const dns = makeResolver(res.address, timeoutMs);
    return records.map(async (rec) => ({ name: rec.name, type: rec.type, resolver: res.id, answer: await lookup(dns, rec.name, rec.type) }));
  });
  return Promise.all(jobs);
}
