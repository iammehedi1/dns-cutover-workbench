// DNSSEC chain-of-trust check across a host move: does a DS at the parent match a DNSKEY the new provider serves?
import { fromBase64, nameToLabels, toHex } from './wire.js';

export interface DnsKey {
  flags: number;
  protocol: number;
  algorithm: number;
  key: Uint8Array;
}
export interface Ds {
  keyTag: number;
  algorithm: number;
  digestType: number;
  digest: string; // uppercase hex
}

export const parseDnskey = (v: string): DnsKey => {
  const [flags, protocol, algorithm, ...key] = v.trim().split(/\s+/);
  return { flags: Number(flags), protocol: Number(protocol), algorithm: Number(algorithm), key: fromBase64(key.join('')) };
};
export const parseDs = (v: string): Ds => {
  const [tag, alg, dt, ...digest] = v.trim().split(/\s+/);
  return { keyTag: Number(tag), algorithm: Number(alg), digestType: Number(dt), digest: digest.join('').toUpperCase() };
};

function dnskeyRdata(k: DnsKey): Uint8Array {
  const out = new Uint8Array(4 + k.key.length);
  out[0] = k.flags >> 8;
  out[1] = k.flags & 0xff;
  out[2] = k.protocol;
  out[3] = k.algorithm;
  out.set(k.key, 4);
  return out;
}

/** RFC 4034 Appendix B key tag (algorithm 1 uses a different rule and is long deprecated; not handled). */
export function keyTag(k: DnsKey): number {
  const rd = dnskeyRdata(k);
  let ac = 0;
  for (let i = 0; i < rd.length; i++) ac += i & 1 ? rd[i]! : rd[i]! << 8;
  ac += (ac >> 16) & 0xffff;
  return ac & 0xffff;
}

/** Canonical (lowercase, uncompressed) wire form of an owner name, as DS digests use it (RFC 4034 5.1.4). */
export function canonicalWireName(name: string): Uint8Array {
  const labels = nameToLabels(name.toLowerCase());
  const out: number[] = [];
  for (const l of labels) out.push(l.length, ...l);
  out.push(0);
  return Uint8Array.from(out);
}

const DIGEST: Record<number, string> = { 1: 'SHA-1', 2: 'SHA-256', 4: 'SHA-384' };
export const ALGORITHMS: Record<number, string> = { 5: 'RSASHA1', 7: 'RSASHA1-NSEC3-SHA1', 8: 'RSASHA256', 10: 'RSASHA512', 13: 'ECDSAP256SHA256', 14: 'ECDSAP384SHA384', 15: 'ED25519', 16: 'ED448' };

/** DS digest of a DNSKEY: hash(owner name | DNSKEY RDATA). Uses WebCrypto, present in Node 22+ and browsers. */
export async function dsDigest(owner: string, k: DnsKey, digestType: number): Promise<string | null> {
  const algo = DIGEST[digestType];
  if (!algo) return null;
  const name = canonicalWireName(owner);
  const rd = dnskeyRdata(k);
  const data = new Uint8Array(name.length + rd.length);
  data.set(name);
  data.set(rd, name.length);
  return toHex(new Uint8Array(await crypto.subtle.digest(algo, data)));
}

export interface DsMatch {
  ds: Ds;
  /** The DNSKEY this DS authenticates, if any. */
  keyTag?: number;
  status: 'match' | 'digest-mismatch' | 'no-key' | 'unsupported-digest';
}

/** Matches every DS against the DNSKEY set by key tag and algorithm, then verifies the digest. */
export async function matchDs(owner: string, dsValues: string[], dnskeyValues: string[]): Promise<DsMatch[]> {
  const keys = dnskeyValues.map(parseDnskey).filter((k) => k.protocol === 3 && k.flags & 0x0100); // zone keys only
  const out: DsMatch[] = [];
  for (const v of dsValues) {
    const ds = parseDs(v);
    const candidates = keys.filter((k) => k.algorithm === ds.algorithm && keyTag(k) === ds.keyTag);
    if (!candidates.length) {
      out.push({ ds, status: 'no-key' });
      continue;
    }
    if (!DIGEST[ds.digestType]) {
      out.push({ ds, keyTag: ds.keyTag, status: 'unsupported-digest' });
      continue;
    }
    let ok = false;
    for (const k of candidates) if ((await dsDigest(owner, k, ds.digestType)) === ds.digest) ok = true;
    out.push({ ds, keyTag: ds.keyTag, status: ok ? 'match' : 'digest-mismatch' });
  }
  return out;
}
