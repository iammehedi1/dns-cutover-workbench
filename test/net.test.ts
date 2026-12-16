// Transport tests against servers on 127.0.0.1 started by the test. No packet leaves the machine.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { mkdtempSync, readFileSync } from 'node:fs';
import { createServer as createHttp } from 'node:http';
import { createServer as createHttps } from 'node:https';
import { createServer as createTcp, type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { decodeMessage, encodeMessage, fromBase64, TYPE, type Message, type RR } from '../src/core/wire.js';
import { checkDohUrl, lookup, observe, queryDoh, queryUdp } from '../src/net/dns.js';
import { checkHttpsAll } from '../src/net/https.js';
import type { Resolver } from '../src/core/types.js';

const SOA: RR = { name: 'example.test', type: TYPE.SOA, class: 1, ttl: 900, data: 'ns1.example.test hostmaster.example.test 1 7200 3600 1209600 300' };

/** A tiny authoritative server: answers from a table, with a few misbehaving names for edge cases. */
function respond(q: Message, viaTcp: boolean): Message[] {
  const { name, type } = q.question[0]!;
  const reply = (over: Partial<Message>): Message => ({
    id: q.id,
    flags: { qr: true, opcode: 0, aa: true, tc: false, rd: q.flags.rd, ra: false, ad: false, cd: false },
    rcode: 0,
    question: q.question,
    answer: [],
    authority: [],
    additional: [],
    ...over,
  });
  const a = (n: string, ip: string, ttl = 300): RR => ({ name: n, type: TYPE.A, class: 1, ttl, data: ip });
  switch (name) {
    case 'www.example.test':
      return [reply({ answer: type === TYPE.A ? [a(name, '203.0.113.20')] : [], authority: type === TYPE.A ? [] : [SOA] })];
    case 'nx.example.test':
      return [reply({ rcode: 3, authority: [SOA] })];
    case 'spoof.example.test': // a forged reply with the wrong ID first, then the real one
      return [{ ...reply({ answer: [a(name, '192.0.2.66')] }), id: (q.id + 1) & 0xffff }, reply({ answer: [a(name, '203.0.113.21')] })];
    case 'big.example.test': // truncated over UDP, full answer over TCP
      return viaTcp ? [reply({ answer: Array.from({ length: 40 }, (_, i) => a(name, `203.0.113.${i + 1}`)) })] : [{ ...reply({}), flags: { ...reply({}).flags, tc: true } }];
    case 'lame.example.test':
      return [{ ...reply({ answer: [a(name, '203.0.113.22')] }), flags: { ...reply({}).flags, aa: false } }];
    case 'garbage.example.test':
      return [];
    case 'slow.example.test':
      return [];
    default:
      return [reply({ rcode: 5 })];
  }
}

let port = 0;
const udp = createSocket('udp4');
const tcp = createTcp((sock) => {
  let buf = Buffer.alloc(0);
  sock.on('data', (d) => {
    buf = Buffer.concat([buf, d as Buffer]);
    if (buf.length < 2 || buf.length < buf.readUInt16BE(0) + 2) return;
    const q = decodeMessage(new Uint8Array(buf.subarray(2, buf.readUInt16BE(0) + 2)));
    const out = encodeMessage(respond(q, true)[0]!);
    const len = Buffer.alloc(2);
    len.writeUInt16BE(out.length);
    sock.end(Buffer.concat([len, out]));
  });
});
udp.on('message', (data, rinfo) => {
  const q = decodeMessage(new Uint8Array(data));
  if (q.question[0]!.name === 'garbage.example.test') udp.send(Buffer.from('not dns'), rinfo.port, rinfo.address);
  for (const m of respond(q, false)) udp.send(encodeMessage(m), rinfo.port, rinfo.address);
});

const doh = createHttp((req, res) => {
  const url = new URL(req.url!, 'http://x');
  if (url.pathname === '/500') return res.writeHead(500).end();
  if (url.pathname === '/html') return res.writeHead(200, { 'content-type': 'text/html' }).end('<html>');
  const raw = url.searchParams.get('dns');
  if (!raw) return res.writeHead(400).end('missing dns');
  const b64 = raw.replace(/-/g, '+').replace(/_/g, '/');
  const q = decodeMessage(fromBase64(b64 + '='.repeat((4 - (b64.length % 4)) % 4)));
  const [m] = respond(q, false);
  if (url.pathname === '/wrongtype') {
    const wrong = { ...m!, question: [{ ...q.question[0]!, type: TYPE.AAAA }], answer: [] };
    return res.writeHead(200, { 'content-type': 'application/dns-message' }).end(encodeMessage(wrong));
  }
  res.writeHead(200, { 'content-type': 'application/dns-message' }).end(encodeMessage({ ...m!, flags: { ...m!.flags, aa: false, ra: true, ad: true } }));
});

before(async () => {
  // UDP and TCP on the same port, as a real DNS server would be.
  for (;;) {
    await new Promise<void>((r) => udp.bind(0, '127.0.0.1', r));
    port = (udp.address() as AddressInfo).port;
    const okTcp = await new Promise<boolean>((r) => {
      tcp.once('error', () => r(false));
      tcp.listen(port, '127.0.0.1', () => r(true));
    });
    if (okTcp) break;
  }
  await new Promise<void>((r) => doh.listen(0, '127.0.0.1', r));
});
after(() => {
  udp.close();
  tcp.close();
  doh.close();
});

const auth = (): Resolver => ({ id: 'a', label: 'local', address: '127.0.0.1', role: 'authoritative', transport: 'udp' });
const dohRes = (path = '/dns-query'): Resolver => ({ id: 'd', label: 'local DoH', address: `http://127.0.0.1:${(doh.address() as AddressInfo).port}${path}`, role: 'recursive', transport: 'doh' });
const o = () => ({ timeoutMs: 800, port });

test('UDP: answer, AA flag and TTL from a named server', async () => {
  assert.deepEqual(await lookup(auth(), 'www.example.test', 'A', o()), { status: 'NOERROR', values: ['203.0.113.20'], aa: true, ad: false, ttl: 300 });
  assert.deepEqual(await lookup(auth(), 'www.example.test', 'AAAA', o()), { status: 'NOERROR', values: [], aa: true, ad: false, negTtl: 300 });
  assert.deepEqual(await lookup(auth(), 'nx.example.test', 'A', o()), { status: 'NXDOMAIN', values: [], aa: true, ad: false, negTtl: 300 });
  assert.equal((await lookup(auth(), 'other.example.test', 'A', o())).status, 'REFUSED');
  assert.equal((await lookup(auth(), 'lame.example.test', 'A', o())).aa, false);
});

test('UDP: a reply with the wrong ID is ignored, and junk packets do not end the wait', async () => {
  assert.deepEqual((await lookup(auth(), 'spoof.example.test', 'A', o())).values, ['203.0.113.21']);
  const garbage = await lookup(auth(), 'garbage.example.test', 'A', o());
  assert.equal(garbage.status, 'TIMEOUT');
});

test('UDP: a truncated answer is retried over TCP', async () => {
  const m = await queryUdp('127.0.0.1', 'big.example.test', TYPE.A, { timeoutMs: 800, rd: false, port });
  assert.equal(m.answer.length, 40);
  assert.equal(m.flags.tc, false);
});

test('UDP: a server that never answers is a TIMEOUT, not a crash', async () => {
  const t0 = Date.now();
  const a = await lookup(auth(), 'slow.example.test', 'A', { timeoutMs: 300, port });
  assert.equal(a.status, 'TIMEOUT');
  assert.ok(Date.now() - t0 < 2000);
});

test('observe keeps input order under concurrency', async () => {
  const names = ['www.example.test', 'nx.example.test', 'slow.example.test', 'spoof.example.test'];
  const obs = await observe(names.map((name) => ({ name, type: 'A' as const, resolver: auth() })), { timeoutMs: 300, port, concurrency: 2 });
  assert.deepEqual(obs.map((x) => `${x.name} ${x.answer.status}`), ['www.example.test NOERROR', 'nx.example.test NXDOMAIN', 'slow.example.test TIMEOUT', 'spoof.example.test NOERROR']);
});

test('DoH (RFC 8484 GET): answer, AD flag, HTTP errors and wrong content types', async () => {
  assert.deepEqual(await lookup(dohRes(), 'www.example.test', 'A', o()), { status: 'NOERROR', values: ['203.0.113.20'], aa: false, ad: true, ttl: 300 });
  assert.match((await lookup(dohRes('/500'), 'www.example.test', 'A', o())).error!, /HTTP 500/);
  assert.match((await lookup(dohRes('/html'), 'www.example.test', 'A', o())).error!, /text\/html, not application\/dns-message/);
  await assert.rejects(queryDoh('http://198.51.100.1/dns-query', 'a.example', 1, { timeoutMs: 100 }), /must be https/);
  assert.throws(() => checkDohUrl('ftp://x'), /must be https/);
  assert.equal(checkDohUrl('https://dns.example/dns-query'), 'https://dns.example/dns-query');
});

test('DoH: rejects a mismatched question type, keeps query strings in custom URLs, and validates URLs', async () => {
  await assert.rejects(queryDoh(dohRes('/wrongtype').address, 'www.example.test', TYPE.A, { timeoutMs: 800 }), /does not match the question/);
  const withQuery = await lookup(dohRes('/dns-query?token=1'), 'www.example.test', 'A', o());
  assert.equal(withQuery.status, 'NOERROR');
  assert.equal(withQuery.values[0], '203.0.113.20');
  assert.throws(() => checkDohUrl('https://'), /valid https/);
  assert.equal(checkDohUrl('HTTPS://dns.example/dns-query'), 'HTTPS://dns.example/dns-query');
});

// ---------- HTTPS per-IP check against a local TLS server with a throwaway certificate ----------

let tls: { key: string; cert: string } | undefined;
try {
  const dir = mkdtempSync(join(tmpdir(), 'dcw-tls-'));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', join(dir, 'k.pem'), '-out', join(dir, 'c.pem'), '-days', '30', '-subj', '/CN=www.example.test', '-addext', 'subjectAltName=DNS:www.example.test,DNS:example.test'], { stdio: 'ignore' });
  tls = { key: readFileSync(join(dir, 'k.pem'), 'utf8'), cert: readFileSync(join(dir, 'c.pem'), 'utf8') };
} catch {
  tls = undefined;
}

test('HTTPS check: SNI, SANs, expiry, trust, chain and HTTP status per IP', { skip: !tls && 'openssl not available' }, async () => {
  const server = createHttps({ key: tls!.key, cert: tls!.cert }, (req, res) => res.writeHead(req.headers.host === 'www.example.test' ? 200 : 421).end());
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const p = (server.address() as AddressInfo).port;
  try {
    const trusted = await checkHttpsAll('www.example.test', ['127.0.0.1'], '/', { timeoutMs: 2000, port: p, ca: tls!.cert });
    const r = trusted.results[0]!;
    assert.equal(trusted.ok, true, r.problems.join('; '));
    assert.deepEqual(r.sans, ['www.example.test', 'example.test']);
    assert.equal(r.status, 200);
    assert.ok(r.daysLeft! >= 29 && r.daysLeft! <= 30);
    assert.equal(r.chain![0]!.subject, 'www.example.test');
    assert.match(r.protocol!, /TLSv1\.[23]/);

    const untrusted = await checkHttpsAll('www.example.test', ['127.0.0.1'], '/', { timeoutMs: 2000, port: p });
    assert.match(untrusted.results[0]!.problems[0]!, /self-signed/);

    const wrongName = await checkHttpsAll('shop.example.test', ['127.0.0.1'], '/', { timeoutMs: 2000, port: p, ca: tls!.cert });
    assert.match(wrongName.results[0]!.problems.join(' '), /does not cover shop\.example\.test.*HTTP 421/);

    const refused = await checkHttpsAll('www.example.test', ['127.0.0.1'], '/', { timeoutMs: 1000, port: 1, ca: tls!.cert });
    assert.equal(refused.ok, false);
    assert.match(refused.results[0]!.problems[0]!, /ECONNREFUSED/);
  } finally {
    server.close();
  }
});
