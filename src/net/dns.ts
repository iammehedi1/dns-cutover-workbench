// Live DNS transports: UDP with TCP fallback to a named server IP, and DNS over HTTPS (RFC 8484).
// Only the CLI imports this, and only after --live. Both paths return a decoded Message; answerFromMessage does the rest.
import { createSocket } from 'node:dgram';
import { connect, isIP } from 'node:net';
import { answerFromMessage } from '../core/records.js';
import type { Answer, Observation, RecordType, Resolver } from '../core/types.js';
import { canonicalName, decodeMessage, encodeQuery, toBase64Url, typeCode, WireError, type Message } from '../core/wire.js';

export class TimeoutError extends Error {
  override name = 'TimeoutError';
}

export interface QueryOptions {
  timeoutMs: number;
  /** Recursion desired: false for authoritative servers. */
  rd: boolean;
  port?: number;
}

const randomId = () => crypto.getRandomValues(new Uint16Array(1))[0]!;

/** A reply only counts if its ID and question match what was asked (RFC 5452), so stray or spoofed packets are ignored. */
function matches(msg: Message, id: number, name: string, type: number): boolean {
  const q = msg.question[0];
  return msg.flags.qr && msg.id === id && !!q && q.type === type && canonicalName(q.name) === canonicalName(name);
}

export function queryTcp(server: string, name: string, type: number, o: QueryOptions): Promise<Message> {
  const id = randomId();
  const query = encodeQuery(name, type, { id, rd: o.rd });
  return new Promise((resolve, reject) => {
    const sock = connect({ host: server, port: o.port ?? 53 });
    let buf = new Uint8Array(0);
    const done = (fn: () => void) => {
      clearTimeout(timer);
      sock.destroy();
      fn();
    };
    const timer = setTimeout(() => done(() => reject(new TimeoutError(`No TCP answer from ${server} within ${o.timeoutMs} ms.`))), o.timeoutMs);
    sock.on('connect', () => {
      const framed = new Uint8Array(query.length + 2);
      framed[0] = query.length >> 8;
      framed[1] = query.length & 0xff;
      framed.set(query, 2);
      sock.write(framed);
    });
    sock.on('data', (chunk: Uint8Array) => {
      const next = new Uint8Array(buf.length + chunk.length);
      next.set(buf);
      next.set(chunk, buf.length);
      buf = next;
      if (buf.length < 2) return;
      const len = (buf[0]! << 8) | buf[1]!;
      if (buf.length < len + 2) return;
      try {
        const msg = decodeMessage(buf.subarray(2, len + 2));
        if (!matches(msg, id, name, type)) return done(() => reject(new WireError('TCP answer does not match the question.')));
        done(() => resolve(msg));
      } catch (e) {
        done(() => reject(e));
      }
    });
    sock.on('error', (e) => done(() => reject(e)));
    sock.on('end', () => done(() => reject(new WireError(`${server} closed the TCP connection before a full answer.`))));
  });
}

export function queryUdp(server: string, name: string, type: number, o: QueryOptions): Promise<Message> {
  if (!isIP(server)) return Promise.reject(new Error(`"${server}" is not an IP address.`));
  const id = randomId();
  const query = encodeQuery(name, type, { id, rd: o.rd });
  return new Promise<Message>((resolve, reject) => {
    const sock = createSocket(isIP(server) === 6 ? 'udp6' : 'udp4');
    const done = (fn: () => void) => {
      clearTimeout(timer);
      sock.close();
      fn();
    };
    const timer = setTimeout(() => done(() => reject(new TimeoutError(`No answer from ${server} within ${o.timeoutMs} ms.`))), o.timeoutMs);
    sock.on('message', (data, rinfo) => {
      // IPv6 text forms vary, so only IPv4 sources are compared literally; the ID and question check covers both.
      if (rinfo.port !== (o.port ?? 53) || (isIP(server) === 4 && rinfo.address !== server)) return;
      let msg: Message;
      try {
        msg = decodeMessage(new Uint8Array(data));
      } catch {
        return; // not a DNS answer to us; keep waiting until the timeout
      }
      if (!matches(msg, id, name, type)) return;
      done(() => resolve(msg));
    });
    sock.on('error', (e) => done(() => reject(e)));
    sock.send(query, o.port ?? 53, server);
  }).then((msg) => (msg.flags.tc ? queryTcp(server, name, type, o) : msg)); // truncated: retry over TCP (RFC 7766)
}

export const DOH_PROVIDERS: Record<string, string> = {
  cloudflare: 'https://cloudflare-dns.com/dns-query',
  google: 'https://dns.google/dns-query',
  quad9: 'https://dns.quad9.net/dns-query',
};

export function checkDohUrl(url: string): string {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error(`DoH endpoint must be a valid https:// URL (got "${url}").`);
  }
  const loopback = parsed.protocol === 'http:' && ['127.0.0.1', '[::1]', 'localhost'].includes(parsed.hostname);
  if (parsed.protocol !== 'https:' && !loopback) throw new Error(`DoH endpoint must be https:// (got "${url}").`);
  return url;
}

/** RFC 8484 GET with ID 0 (cache friendly). The resolver validates DNSSEC; the CD bit stays clear so a broken chain shows as SERVFAIL. */
export async function queryDoh(url: string, name: string, type: number, o: { timeoutMs: number; fetch?: typeof fetch }): Promise<Message> {
  const q = encodeQuery(name, type, { id: 0, rd: true });
  const endpoint = new URL(checkDohUrl(url));
  endpoint.searchParams.set('dns', toBase64Url(q));
  const res = await (o.fetch ?? fetch)(endpoint.toString(), {
    headers: { accept: 'application/dns-message' },
    signal: AbortSignal.timeout(o.timeoutMs),
  }).catch((e: Error) => {
    throw e.name === 'TimeoutError' || e.name === 'AbortError' ? new TimeoutError(`No DoH answer from ${url} within ${o.timeoutMs} ms.`) : e;
  });
  if (!res.ok) throw new WireError(`DoH endpoint returned HTTP ${res.status}.`);
  const ct = res.headers.get('content-type') ?? '';
  if (!ct.startsWith('application/dns-message')) throw new WireError(`DoH endpoint returned ${ct || 'no content type'}, not application/dns-message.`);
  const msg = decodeMessage(new Uint8Array(await res.arrayBuffer()));
  const question = msg.question[0];
  if (!msg.flags.qr || !question || canonicalName(question.name) !== canonicalName(name) || question.type !== type) throw new WireError('DoH answer does not match the question.');
  return msg;
}

export interface LiveOptions {
  timeoutMs: number;
  port?: number;
  fetch?: typeof fetch;
}

/** One query to one resolver, as an Answer. Transport errors become statuses instead of exceptions. */
export async function lookup(res: Resolver, name: string, type: RecordType, o: LiveOptions): Promise<Answer> {
  try {
    const code = typeCode(type);
    const msg =
      res.transport === 'doh'
        ? await queryDoh(res.address, name, code, o)
        : await queryUdp(res.address, name, code, { timeoutMs: o.timeoutMs, rd: res.role === 'recursive', ...(o.port ? { port: o.port } : {}) });
    return answerFromMessage(msg, name, type);
  } catch (e) {
    const err = e as NodeJS.ErrnoException;
    if (err instanceof TimeoutError) return { status: 'TIMEOUT', values: [], error: err.message };
    if (err.code === 'ECONNREFUSED') return { status: 'REFUSED', values: [], error: 'connection refused' };
    return { status: 'ERROR', values: [], error: err instanceof WireError ? `malformed answer: ${err.message}` : (err.code ?? err.message) };
  }
}

export interface Query {
  name: string;
  type: RecordType;
  resolver: Resolver;
}

/** Runs queries with a small concurrency limit, so a run never floods one server. Order of results follows the input. */
export async function observe(queries: Query[], o: LiveOptions & { concurrency?: number }): Promise<Observation[]> {
  const out = new Array<Observation>(queries.length);
  let next = 0;
  const worker = async () => {
    while (next < queries.length) {
      const i = next++;
      const q = queries[i]!;
      out[i] = { name: q.name, type: q.type, resolver: q.resolver.id, answer: await lookup(q.resolver, q.name, q.type, o) };
    }
  };
  await Promise.all(Array.from({ length: Math.min(o.concurrency ?? 8, queries.length) }, worker));
  return out;
}

/**
 * Sends one query to 192.0.2.1 (TEST-NET-1, RFC 5737), which never runs a DNS server. Any answer means something on
 * this network intercepts port 53, so per-server UDP results are not trustworthy here. DoH is not affected.
 */
export async function interceptionCanary(timeoutMs = 1500): Promise<string | undefined> {
  try {
    await queryUdp('192.0.2.1', 'example.com', typeCode('SOA'), { timeoutMs, rd: false });
    return 'A DNS query to 192.0.2.1 (a documentation address with no server) was answered. This network intercepts port 53, so UDP results show the interceptor, not the server you named. Use --doh or run from another network.';
  } catch {
    return undefined;
  }
}
