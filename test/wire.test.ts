import assert from 'node:assert/strict';
import { test } from 'node:test';
import { canonicalValue } from '../src/core/records.js';
import { dsDigest, keyTag, matchDs, parseDnskey } from '../src/core/dnssec.js';
import { answerFromMessage } from '../src/core/records.js';
import { decodeMessage, encodeMessage, encodeQuery, formatIPv6, fromHex, nameToLabels, parseIPv6, TYPE, WireError, type Message, type RR } from '../src/core/wire.js';

// mulberry32: small seeded PRNG so property and fuzz tests are reproducible. Override the seed with SEED=<n>.
function rng(seed: number) {
  return () => {
    seed |= 0;
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const SEED = Number(process.env.SEED ?? 20260310);

const hex = (s: string) => fromHex(s.replace(/[^0-9a-f]/gi, ''));

test('decodes a compressed A answer byte for byte', () => {
  const msg = decodeMessage(
    hex(`1234 8180 0001 0001 0000 0000
         07 6578616d706c65 03 636f6d 00 0001 0001
         c00c 0001 0001 00000e10 0004 c0000201`),
  );
  assert.equal(msg.id, 0x1234);
  assert.equal(msg.flags.qr && msg.flags.rd && msg.flags.ra, true);
  assert.equal(msg.flags.aa, false);
  assert.deepEqual(msg.question, [{ name: 'example.com', type: 1, class: 1 }]);
  assert.deepEqual(msg.answer, [{ name: 'example.com', type: 1, class: 1, ttl: 3600, data: '192.0.2.1' }]);
});

test('rejects compression loops, forward pointers, truncation and bad lengths with WireError', () => {
  const header = '0000 8000 0001 0000 0000 0000';
  assert.throws(() => decodeMessage(hex(`${header} c00c 0001 0001`)), /does not point backwards/); // points at itself
  assert.throws(() => decodeMessage(hex(`${header} c010 0001 0001 00`)), /does not point backwards/); // forward
  assert.throws(() => decodeMessage(hex(`${header} 07 6578616d`)), WireError); // label runs off the end
  assert.throws(() => decodeMessage(hex('1234 8180 0001')), /shorter than the 12-byte header/);
  assert.throws(() => decodeMessage(hex('0000 8000 0000 ffff 0000 0000')), /counts exceed/);
  assert.throws(
    () => decodeMessage(hex(`0000 8000 0000 0001 0000 0000 00 0001 0001 00000e10 0005 c000020100`)),
    /A RDATA must be 4 bytes/,
  );
  assert.throws(() => decodeMessage(hex(`0000 8000 0000 0000 0000 0000 00`)), /trailing bytes/);
  assert.throws(() => decodeMessage(hex(`${header} 80 00 0001 0001`)), /Unsupported label type/);
});

test('treats a TTL with the top bit set as zero (RFC 2181 8)', () => {
  const m = decodeMessage(hex('0000 8000 0000 0001 0000 0000 00 0001 0001 80000000 0004 c0000201'));
  assert.equal(m.answer[0]!.ttl, 0);
});

test('reads EDNS: UDP size, DO bit and the extended rcode', () => {
  const m = encodeMessage({ id: 1, flags: { qr: true, opcode: 0, aa: false, tc: false, rd: true, ra: true, ad: false, cd: false }, rcode: 16, question: [], answer: [], authority: [], additional: [], edns: { udpSize: 1232, version: 0, do: true } });
  const d = decodeMessage(m);
  assert.equal(d.rcode, 16); // BADVERS needs the OPT high bits
  assert.deepEqual(d.edns, { udpSize: 1232, version: 0, do: true });
  const q = decodeMessage(encodeQuery('www.example.com', TYPE.AAAA, { id: 7, rd: false }));
  assert.equal(q.flags.rd, false);
  assert.equal(q.edns?.do, true);
  assert.deepEqual(q.question[0], { name: 'www.example.com', type: 28, class: 1 });
});

test('round-trips every supported RDATA type in presentation form', () => {
  const rrs: RR[] = [
    ['A', '203.0.113.20'],
    ['AAAA', '2001:db8::20'],
    ['CNAME', 'example.com'],
    ['NS', 'ns1.dns-provider.example'],
    ['MX', '10 mx1.mail-provider.example'],
    ['TXT', 'v=spf1 ip4:203.0.113.20 include:_spf.mail-provider.example -all'],
    ['TXT', 'x'.repeat(600)], // split into 255-octet strings on the wire, joined on decode
    ['SOA', 'ns1.example.com hostmaster.example.com 2026031001 7200 3600 1209600 3600'],
    ['CAA', '0 issue "letsencrypt.org; validationmethods=dns-01"'],
    ['CAA', '128 tbs "Unknown"'],
    ['DS', '60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118'],
    ['DNSKEY', '257 3 13 6KMxXgj/KgLqOyfbTU5yXlOluZNxL+US3awDeZ2CA0z1g7CfjBgYkX+Z2gGlz6i76bQlezfufT67R6VH2NIDWA=='],
    ['RRSIG', 'A 13 2 300 20260401000000 20260301000000 64591 example.com AAECAwQ='],
    ['TYPE65', '\\# 3 010203'],
  ].map(([t, data], i) => ({ name: `r${i}.example.com`, type: t!.startsWith('TYPE') ? 65 : TYPE[t as keyof typeof TYPE], class: 1, ttl: 300 + i, data: data! }));
  const m: Message = { id: 9, flags: { qr: true, opcode: 0, aa: true, tc: false, rd: false, ra: false, ad: false, cd: false }, rcode: 0, question: [{ name: 'example.com', type: 255, class: 1 }], answer: rrs, authority: [], additional: [] };
  for (const compress of [true, false]) assert.deepEqual(decodeMessage(encodeMessage(m, { compress })), m);
  assert.ok(encodeMessage(m).length < encodeMessage(m, { compress: false }).length, 'compression saves bytes');
});

test('IPv6 text is canonical per RFC 5952, and invalid forms are rejected', () => {
  const c = (s: string) => formatIPv6(parseIPv6(s)!);
  assert.equal(c('2001:0DB8:0000:0000:0000:0000:0000:0001'), '2001:db8::1');
  assert.equal(c('2001:db8:0:0:1:0:0:1'), '2001:db8::1:0:0:1'); // leftmost of equal runs
  assert.equal(c('2001:db8:0:1:1:1:1:1'), '2001:db8:0:1:1:1:1:1'); // a single 0 group is not shortened
  assert.equal(c('::'), '::');
  assert.equal(c('::ffff:192.0.2.1'), '::ffff:c000:201');
  for (const bad of ['1::2::3', '12345::', ':::', '1:2:3:4:5:6:7', '1:2:3:4:5:6:7:8:9', 'g::1', '1:2:3:4:5:6:7::8']) assert.equal(parseIPv6(bad), null, bad);
  assert.equal(canonicalValue('AAAA', '2001:0db8::0001'), canonicalValue('AAAA', '2001:db8::1'));
});

test('names encode astral-plane characters as UTF-8, not replacement characters', () => {
  const labels = nameToLabels('a😀.example');
  assert.deepEqual(Array.from(labels[0]!), [0x61, 0xf0, 0x9f, 0x98, 0x80]);
  const msg: Message = {
    id: 1,
    flags: { qr: true, opcode: 0, aa: false, tc: false, rd: false, ra: false, ad: false, cd: false },
    rcode: 0,
    question: [{ name: 'a😀.example', type: TYPE.A, class: 1 }],
    answer: [],
    authority: [],
    additional: [],
  };
  assert.equal(decodeMessage(encodeMessage(msg)).question[0]!.name, 'a\\240\\159\\152\\128.example');
});

test('RFC 4034 5.4 and RFC 4509 2.3 DS test vectors: key tag and SHA-1 / SHA-256 digests', async () => {
  const key = parseDnskey(
    '256 3 5 AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw==',
  );
  assert.equal(keyTag(key), 60485);
  assert.equal(await dsDigest('dskey.example.com.', key, 1), '2BB183AF5F22588179A53B0A98631FAD1A292118');
  assert.equal(await dsDigest('DSKEY.example.com', key, 2), 'D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A');
  const dnskey = '256 3 5 AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw==';
  const m = await matchDs('dskey.example.com', ['60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118', '60485 5 1 0000000000000000000000000000000000000000', '1 5 2 AA'], [dnskey]);
  assert.deepEqual(m.map((x) => x.status), ['match', 'digest-mismatch', 'no-key']);
});

test('answerFromMessage follows CNAME chains and reads the negative TTL from the SOA', () => {
  const base = { id: 0, flags: { qr: true, opcode: 0, aa: false, tc: false, rd: true, ra: true, ad: true, cd: false }, question: [{ name: 'www.example.com', type: 1, class: 1 }], additional: [] };
  const chain = answerFromMessage(
    {
      ...base,
      rcode: 0,
      answer: [
        { name: 'www.example.com', type: TYPE.CNAME, class: 1, ttl: 3600, data: 'cdn.example.net' },
        { name: 'cdn.example.net', type: TYPE.CNAME, class: 1, ttl: 120, data: 'edge.example.org' },
        { name: 'edge.example.org', type: TYPE.A, class: 1, ttl: 60, data: '203.0.113.9' },
        { name: 'edge.example.org', type: TYPE.RRSIG, class: 1, ttl: 60, data: 'A 13 3 60 20260401000000 20260301000000 1 example.org AAAA' },
      ],
      authority: [],
    },
    'WWW.example.com.',
    'A',
  );
  assert.deepEqual(chain, { status: 'NOERROR', values: ['203.0.113.9'], aa: false, ad: true, ttl: 60, cname: ['cdn.example.net', 'edge.example.org'], signed: true });
  const soa = { name: 'example.com', type: TYPE.SOA, class: 1, ttl: 900, data: 'ns1.example.com hostmaster.example.com 1 7200 3600 1209600 3600' };
  assert.deepEqual(answerFromMessage({ ...base, rcode: 3, answer: [], authority: [soa] }, 'www.example.com', 'A'), { status: 'NXDOMAIN', values: [], aa: false, ad: true, negTtl: 900 });
  assert.deepEqual(answerFromMessage({ ...base, rcode: 0, answer: [], authority: [soa] }, 'www.example.com', 'A'), { status: 'NOERROR', values: [], aa: false, ad: true, negTtl: 900 });
  assert.equal(answerFromMessage({ ...base, rcode: 2, answer: [], authority: [] }, 'x.example', 'A').status, 'SERVFAIL');
  assert.deepEqual(answerFromMessage({ ...base, rcode: 4, answer: [], authority: [] }, 'x.example', 'A'), { status: 'ERROR', values: [], error: 'NOTIMP', aa: false, ad: true });
  const loop = answerFromMessage(
    { ...base, rcode: 0, answer: [{ name: 'a.example', type: TYPE.CNAME, class: 1, ttl: 1, data: 'b.example' }, { name: 'b.example', type: TYPE.CNAME, class: 1, ttl: 1, data: 'a.example' }], authority: [] },
    'a.example',
    'A',
  );
  assert.equal(loop.error, 'CNAME loop');
});

// ---------- property and fuzz tests ----------

function randomName(r: () => number): string {
  const labels = 1 + Math.floor(r() * 4);
  const alpha = 'abcdefghijklmnopqrstuvwxyz0123456789-_';
  return Array.from({ length: labels }, () => Array.from({ length: 1 + Math.floor(r() * 12) }, () => alpha[Math.floor(r() * alpha.length)]).join('')).join('.') + (r() < 0.5 ? '.example.com' : '');
}

function randomRR(r: () => number, pool: string[]): RR {
  const name = r() < 0.6 ? pool[Math.floor(r() * pool.length)]! : randomName(r);
  const pick = Math.floor(r() * 7);
  const ip4 = () => Array.from({ length: 4 }, () => Math.floor(r() * 256)).join('.');
  const data = [
    () => ({ type: TYPE.A, data: ip4() }),
    () => ({ type: TYPE.AAAA, data: formatIPv6(Uint8Array.from({ length: 16 }, () => (r() < 0.5 ? 0 : Math.floor(r() * 256)))) }),
    () => ({ type: TYPE.CNAME, data: pool[Math.floor(r() * pool.length)]! }),
    () => ({ type: TYPE.MX, data: `${Math.floor(r() * 65536)} ${randomName(r)}` }),
    () => ({ type: TYPE.TXT, data: Array.from({ length: Math.floor(r() * 400) }, () => String.fromCharCode(32 + Math.floor(r() * 95))).join('') }),
    () => ({ type: TYPE.SOA, data: `${randomName(r)} ${randomName(r)} ${Math.floor(r() * 2 ** 32)} 7200 3600 1209600 ${Math.floor(r() * 86400)}` }),
    () => ({ type: TYPE.DS, data: `${Math.floor(r() * 65536)} 13 2 ${Array.from({ length: 32 }, () => Math.floor(r() * 256).toString(16).padStart(2, '0')).join('').toUpperCase()}` }),
  ][pick]!();
  return { name, class: 1, ttl: Math.floor(r() * 2 ** 31), ...data };
}

function randomMessage(r: () => number): Message {
  const pool = Array.from({ length: 4 }, () => randomName(r));
  const n = () => Math.floor(r() * 5);
  return {
    id: Math.floor(r() * 65536),
    flags: { qr: r() < 0.5, opcode: 0, aa: r() < 0.5, tc: r() < 0.5, rd: r() < 0.5, ra: r() < 0.5, ad: r() < 0.5, cd: r() < 0.5 },
    rcode: Math.floor(r() * 6),
    question: [{ name: pool[0]!, type: TYPE.A, class: 1 }],
    answer: Array.from({ length: n() }, () => randomRR(r, pool)),
    authority: Array.from({ length: n() }, () => randomRR(r, pool)),
    additional: Array.from({ length: n() }, () => randomRR(r, pool)),
    ...(r() < 0.5 ? { edns: { udpSize: 512 + Math.floor(r() * 4000), version: 0, do: r() < 0.5 } } : {}),
  };
}

test('property: decode(encode(m)) == m for 500 random messages, with and without compression', () => {
  const r = rng(SEED);
  for (let i = 0; i < 500; i++) {
    const m = randomMessage(r);
    assert.deepEqual(decodeMessage(encodeMessage(m)), m, `seed ${SEED}, message ${i}`);
    assert.deepEqual(decodeMessage(encodeMessage(m, { compress: false })), m, `seed ${SEED}, message ${i} uncompressed`);
  }
});

test('fuzz: 20000 mutated messages either decode or throw WireError, never anything else', () => {
  const r = rng(SEED + 1);
  const seeds = Array.from({ length: 50 }, () => encodeMessage(randomMessage(r)));
  let decoded = 0;
  const start = performance.now();
  for (let i = 0; i < 20000; i++) {
    const buf = Uint8Array.from(seeds[i % seeds.length]!);
    const mode = i % 4;
    if (mode === 0)
      for (let k = 0; k < 1 + Math.floor(r() * 8); k++) {
        const j = Math.floor(r() * buf.length);
        buf[j] = buf[j]! ^ (1 << Math.floor(r() * 8));
      }
    if (mode === 1) for (let k = 0; k < 4; k++) buf[Math.floor(r() * buf.length)] = 0xc0 | Math.floor(r() * 64); // pointer bytes
    const input = mode === 2 ? buf.subarray(0, Math.floor(r() * buf.length)) : mode === 3 ? Uint8Array.from({ length: Math.floor(r() * 200) }, () => Math.floor(r() * 256)) : buf;
    try {
      decodeMessage(input);
      decoded++;
    } catch (e) {
      if (!(e instanceof WireError)) throw new Error(`seed ${SEED} case ${i}: ${(e as Error).stack}`);
    }
  }
  assert.ok(decoded > 0, 'some mutations still decode');
  assert.ok(performance.now() - start < 20000, 'no pathological slowdowns');
});
