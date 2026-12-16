// Per-type value canonicalization and turning a decoded DNS message into an Answer.
import type { Answer, RecordType, Status } from './types.js';
import { canonicalName, formatIPv6, parseIPv6, rcodeName, typeCode, TYPE, type Message } from './wire.js';

function unquote(v: string): string {
  // Accept TXT written as one or more quoted strings ("a" "b") and join them like the wire decoder does.
  if (!/^\s*".*"\s*$/s.test(v)) return v;
  return [...v.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1]!.replace(/\\(.)/g, '$1')).join('');
}

/** Canonical text for comparing one value of a given type. Names are case-insensitive; TXT and CAA values are not. */
export function canonicalValue(type: RecordType, value: string): string {
  const v = value.trim();
  switch (type) {
    case 'AAAA': {
      const b = parseIPv6(v);
      return b ? formatIPv6(b) : v.toLowerCase();
    }
    case 'CNAME':
    case 'NS':
      return canonicalName(v);
    case 'MX': {
      const [pref, host] = v.split(/\s+/);
      return `${Number(pref)} ${canonicalName(host ?? '')}`;
    }
    case 'SOA': {
      const [m, r, ...nums] = v.split(/\s+/);
      return [canonicalName(m ?? ''), canonicalName(r ?? ''), ...nums.map(Number)].join(' ');
    }
    case 'TXT':
      return unquote(v);
    case 'CAA': {
      const m = /^(\d+)\s+(\S+)\s+(.*)$/s.exec(v);
      return m ? `${Number(m[1])} ${m[2]!.toLowerCase()} "${unquote(m[3]!.trim())}"` : v;
    }
    case 'DS': {
      const [tag, alg, dt, ...digest] = v.split(/\s+/);
      return `${Number(tag)} ${Number(alg)} ${Number(dt)} ${digest.join('').toUpperCase()}`;
    }
    case 'DNSKEY': {
      const [flags, proto, alg, ...key] = v.split(/\s+/);
      return `${Number(flags)} ${Number(proto)} ${Number(alg)} ${key.join('')}`;
    }
    default:
      return v;
  }
}

export function normalize(type: RecordType, values: string[]): string[] {
  return [...new Set(values.map((v) => canonicalValue(type, v)))].sort();
}

export function sameSet(type: RecordType, a: string[], b: string[]): boolean {
  const x = normalize(type, a);
  const y = normalize(type, b);
  return x.length === y.length && x.every((v, i) => v === y[i]);
}

const STATUS: Record<string, Status> = { NOERROR: 'NOERROR', NXDOMAIN: 'NXDOMAIN', SERVFAIL: 'SERVFAIL', REFUSED: 'REFUSED' };

/**
 * Reads the answer to (name, type) out of a response. Follows a CNAME chain inside the answer section,
 * takes the smallest TTL along the chain (that is how long the whole answer can be cached), and reads
 * the negative-cache TTL from the SOA in the authority section for NXDOMAIN and NODATA.
 */
export function answerFromMessage(msg: Message, name: string, type: RecordType): Answer {
  const want = typeCode(type);
  const status = STATUS[rcodeName(msg.rcode)];
  const base: Pick<Answer, 'aa' | 'ad'> = { aa: msg.flags.aa, ad: msg.flags.ad };
  if (!status) return { status: 'ERROR', values: [], error: rcodeName(msg.rcode), ...base };
  if (status === 'SERVFAIL' || status === 'REFUSED') return { status, values: [], ...base };

  let owner = canonicalName(name);
  const chain: string[] = [];
  const ttls: number[] = [];
  const at = (n: string, t: number) => msg.answer.filter((rr) => rr.type === t && canonicalName(rr.name) === n);
  if (type !== 'CNAME') {
    for (let hops = 0; hops < 16; hops++) {
      if (at(owner, want).length) break;
      const c = at(owner, TYPE.CNAME)[0];
      if (!c) break;
      ttls.push(c.ttl);
      owner = canonicalName(c.data);
      if (chain.includes(owner)) return { status: 'ERROR', values: [], error: 'CNAME loop', ...base };
      chain.push(owner);
    }
  }
  const rrs = at(owner, want);
  ttls.push(...rrs.map((rr) => rr.ttl));
  const signed = msg.answer.some((rr) => rr.type === TYPE.RRSIG && rr.data.split(' ')[0] === type && canonicalName(rr.name) === owner);
  const soa = msg.authority.find((rr) => rr.type === TYPE.SOA);
  const negTtl = soa ? Math.min(soa.ttl, Number(soa.data.split(' ')[6])) : undefined;

  const out: Answer = { status, values: rrs.map((rr) => rr.data), ...base };
  if (ttls.length && (rrs.length || chain.length)) out.ttl = Math.min(...ttls);
  if (chain.length) out.cname = chain;
  if (signed) out.signed = true;
  if (!rrs.length && negTtl !== undefined && Number.isFinite(negTtl)) out.negTtl = negTtl;
  return out;
}
