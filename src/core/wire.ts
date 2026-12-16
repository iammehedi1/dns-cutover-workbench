// DNS wire format (RFC 1035, 3596, 4034, 6891, 8659): query encoder, message decoder and encoder.
// Pure TypeScript with no Node imports, so the CLI transports, the tests and the browser demo share it.

export class WireError extends Error {
  override name = 'WireError';
}

export const TYPE = {
  A: 1,
  NS: 2,
  CNAME: 5,
  SOA: 6,
  MX: 15,
  TXT: 16,
  AAAA: 28,
  OPT: 41,
  DS: 43,
  RRSIG: 46,
  DNSKEY: 48,
  CAA: 257,
} as const;
export type TypeName = keyof typeof TYPE;
const TYPE_NAME = new Map<number, string>(Object.entries(TYPE).map(([k, v]) => [v, k]));
export const typeName = (n: number): string => TYPE_NAME.get(n) ?? `TYPE${n}`;
export function typeCode(name: string): number {
  const known = (TYPE as Record<string, number>)[name.toUpperCase()];
  if (known !== undefined) return known;
  const m = /^TYPE(\d{1,5})$/i.exec(name);
  if (m && Number(m[1]) <= 0xffff) return Number(m[1]);
  throw new WireError(`Unknown record type "${name}".`);
}

export const RCODE = ['NOERROR', 'FORMERR', 'SERVFAIL', 'NXDOMAIN', 'NOTIMP', 'REFUSED'] as const;
export const rcodeName = (n: number): string => RCODE[n] ?? `RCODE${n}`;

export interface Flags {
  qr: boolean;
  opcode: number;
  aa: boolean;
  tc: boolean;
  rd: boolean;
  ra: boolean;
  ad: boolean;
  cd: boolean;
}

export interface Question {
  name: string;
  type: number;
  class: number;
}

export interface RR {
  name: string;
  type: number;
  class: number;
  ttl: number;
  /** Presentation form of the RDATA, e.g. "10 mx1.example.com" for MX. */
  data: string;
}

export interface Edns {
  udpSize: number;
  version: number;
  do: boolean;
}

export interface Message {
  id: number;
  flags: Flags;
  /** Full rcode, including the EDNS extended bits when an OPT record is present. */
  rcode: number;
  question: Question[];
  answer: RR[];
  authority: RR[];
  /** Additional records, without the OPT pseudo-record (see edns). */
  additional: RR[];
  edns?: Edns;
}

// ---------- small byte helpers (no Buffer, so this runs in the browser too) ----------

export function toHex(b: Uint8Array): string {
  let s = '';
  for (const x of b) s += x.toString(16).padStart(2, '0');
  return s.toUpperCase();
}

export function fromHex(s: string): Uint8Array {
  const clean = s.replace(/\s+/g, '');
  if (clean.length % 2 || /[^0-9a-f]/i.test(clean)) throw new WireError(`Invalid hex "${s.slice(0, 40)}".`);
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function toBase64(b: Uint8Array): string {
  let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s);
}

export function fromBase64(s: string): Uint8Array {
  let bin: string;
  try {
    bin = atob(s.replace(/\s+/g, ''));
  } catch {
    throw new WireError('Invalid base64.');
  }
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export const toBase64Url = (b: Uint8Array) => toBase64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

// ---------- addresses ----------

export function parseIPv4(s: string): Uint8Array | null {
  const parts = s.split('.');
  if (parts.length !== 4) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    if (!/^(0|[1-9]\d{0,2})$/.test(parts[i]!)) return null;
    const n = Number(parts[i]);
    if (n > 255) return null;
    out[i] = n;
  }
  return out;
}

export function parseIPv6(s: string): Uint8Array | null {
  if (!/^[0-9a-fA-F:.]+$/.test(s) || s.length < 2) return null;
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const groups = (part: string): number[] | null => {
    if (part === '') return [];
    const out: number[] = [];
    const items = part.split(':');
    for (let i = 0; i < items.length; i++) {
      const it = items[i]!;
      if (i === items.length - 1 && it.includes('.')) {
        const v4 = parseIPv4(it);
        if (!v4) return null;
        out.push((v4[0]! << 8) | v4[1]!, (v4[2]! << 8) | v4[3]!);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(it)) return null;
        out.push(parseInt(it, 16));
      }
    }
    return out;
  };
  const head = groups(halves[0]!);
  const tail = halves.length === 2 ? groups(halves[1]!) : [];
  if (!head || !tail) return null;
  const fill = 8 - head.length - tail.length;
  if (halves.length === 1 ? fill !== 0 : fill < 1) return null;
  const all = [...head, ...new Array<number>(halves.length === 2 ? fill : 0).fill(0), ...tail];
  const out = new Uint8Array(16);
  all.forEach((g, i) => {
    out[i * 2] = g >> 8;
    out[i * 2 + 1] = g & 0xff;
  });
  return out;
}

/** RFC 5952 canonical text: lowercase, no leading zeros, longest run (>= 2) of zero groups as "::", leftmost on ties. */
export function formatIPv6(b: Uint8Array): string {
  const g: number[] = [];
  for (let i = 0; i < 16; i += 2) g.push((b[i]! << 8) | b[i + 1]!);
  let best = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (g[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen && j - i >= 2) {
      best = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = g.map((x) => x.toString(16));
  if (best < 0) return hex.join(':');
  return `${hex.slice(0, best).join(':')}::${hex.slice(best + bestLen).join(':')}`;
}

// ---------- names ----------

/** Presentation name to labels. Accepts a trailing dot; "." and "" are the root. Supports \. and \DDD escapes. */
export function nameToLabels(name: string): Uint8Array[] {
  if (name === '.' || name === '') return [];
  const labels: Uint8Array[] = [];
  let cur: number[] = [];
  const enc = new TextEncoder();
  const push = (ch: string) => {
    for (const b of enc.encode(ch)) cur.push(b);
  };
  let i = 0;
  while (i < name.length) {
    const c = name[i]!;
    if (c === '\\') {
      const d = /^\d{3}/.exec(name.slice(i + 1));
      if (d) {
        const v = Number(d[0]);
        if (v > 255) throw new WireError(`Bad escape in name "${name}".`);
        cur.push(v);
        i += 4;
      } else if (i + 1 < name.length) {
        const ch = String.fromCodePoint(name.codePointAt(i + 1)!);
        push(ch);
        i += 1 + ch.length;
      } else throw new WireError(`Dangling escape in name "${name}".`);
    } else if (c === '.') {
      if (!cur.length) throw new WireError(`Empty label in name "${name}".`);
      labels.push(Uint8Array.from(cur));
      cur = [];
      i += 1;
    } else {
      const ch = String.fromCodePoint(name.codePointAt(i)!);
      push(ch);
      i += ch.length;
    }
  }
  if (cur.length) labels.push(Uint8Array.from(cur));
  let total = 1;
  for (const l of labels) {
    if (l.length > 63) throw new WireError(`Label longer than 63 octets in "${name}".`);
    total += l.length + 1;
  }
  if (total > 255) throw new WireError(`Name longer than 255 octets: "${name.slice(0, 40)}...".`);
  return labels;
}

function labelText(l: Uint8Array): string {
  let s = '';
  for (const c of l) {
    if (c === 0x2e || c === 0x5c) s += '\\' + String.fromCharCode(c);
    else if (c > 0x20 && c < 0x7f) s += String.fromCharCode(c);
    else s += '\\' + String(c).padStart(3, '0');
  }
  return s;
}

/** Lowercase, drop the trailing dot. The root stays ".". */
export function canonicalName(name: string): string {
  const n = name.trim().toLowerCase().replace(/\.$/, '');
  return n === '' ? '.' : n;
}

// ---------- reader ----------

const MAX_POINTER_JUMPS = 64;

class Reader {
  pos = 0;
  constructor(readonly buf: Uint8Array) {}
  need(n: number) {
    if (this.pos + n > this.buf.length) throw new WireError(`Message truncated at offset ${this.pos} (needed ${n} more bytes).`);
  }
  u8() {
    this.need(1);
    return this.buf[this.pos++]!;
  }
  u16() {
    this.need(2);
    const v = (this.buf[this.pos]! << 8) | this.buf[this.pos + 1]!;
    this.pos += 2;
    return v;
  }
  u32() {
    this.need(4);
    const v = ((this.buf[this.pos]! << 24) | (this.buf[this.pos + 1]! << 16) | (this.buf[this.pos + 2]! << 8) | this.buf[this.pos + 3]!) >>> 0;
    this.pos += 4;
    return v;
  }
  bytes(n: number) {
    this.need(n);
    const out = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }
  /** Reads a possibly compressed name. Pointers must point strictly backwards, which also rules out loops. */
  name(): string {
    const labels: string[] = [];
    let pos = this.pos;
    let jumped = false;
    let jumps = 0;
    let total = 1;
    let floor = pos; // a pointer must land before the start of the name or label that contains it
    for (;;) {
      if (pos >= this.buf.length) throw new WireError(`Name runs past the end of the message at offset ${pos}.`);
      const len = this.buf[pos]!;
      if (len === 0) {
        pos += 1;
        break;
      }
      const kind = len & 0xc0;
      if (kind === 0xc0) {
        if (pos + 1 >= this.buf.length) throw new WireError(`Truncated compression pointer at offset ${pos}.`);
        const target = ((len & 0x3f) << 8) | this.buf[pos + 1]!;
        if (target >= floor) throw new WireError(`Compression pointer at offset ${pos} does not point backwards (to ${target}).`);
        if (++jumps > MAX_POINTER_JUMPS) throw new WireError('Too many compression pointers.');
        if (!jumped) this.pos = pos + 2;
        jumped = true;
        pos = target;
        floor = target;
        continue;
      }
      if (kind !== 0) throw new WireError(`Unsupported label type 0x${kind.toString(16)} at offset ${pos}.`);
      if (pos + 1 + len > this.buf.length) throw new WireError(`Label runs past the end of the message at offset ${pos}.`);
      total += len + 1;
      if (total > 255) throw new WireError('Name longer than 255 octets.');
      labels.push(labelText(this.buf.subarray(pos + 1, pos + 1 + len)));
      pos += 1 + len;
    }
    if (!jumped) this.pos = pos;
    return labels.length ? labels.join('.') : '.';
  }
}

function characterStrings(r: Reader, end: number): string[] {
  const out: string[] = [];
  const dec = new TextDecoder('utf-8', { fatal: false });
  while (r.pos < end) {
    const len = r.u8();
    if (r.pos + len > end) throw new WireError('Character-string runs past the end of RDATA.');
    out.push(dec.decode(r.bytes(len)));
  }
  return out;
}

const quote = (s: string) => `"${s.replace(/["\\]/g, (c) => '\\' + c)}"`;

function timeText(t: number): string {
  // RRSIG times are serial-number arithmetic seconds since the epoch; shown as YYYYMMDDHHmmSS (RFC 4034 3.2).
  return new Date(t * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14);
}

function rdataText(r: Reader, type: number, len: number): string {
  const end = r.pos + len;
  r.need(len);
  let text: string;
  switch (type) {
    case TYPE.A:
      if (len !== 4) throw new WireError(`A RDATA must be 4 bytes, got ${len}.`);
      text = Array.from(r.bytes(4)).join('.');
      break;
    case TYPE.AAAA:
      if (len !== 16) throw new WireError(`AAAA RDATA must be 16 bytes, got ${len}.`);
      text = formatIPv6(r.bytes(16));
      break;
    case TYPE.NS:
    case TYPE.CNAME:
      text = r.name();
      break;
    case TYPE.MX:
      text = `${r.u16()} ${r.name()}`;
      break;
    case TYPE.SOA:
      text = [r.name(), r.name(), r.u32(), r.u32(), r.u32(), r.u32(), r.u32()].join(' ');
      break;
    case TYPE.TXT:
      // Strings are concatenated without separators, which is how SPF and DMARC read them (RFC 7208 3.3).
      text = characterStrings(r, end).join('');
      break;
    case TYPE.CAA: {
      const flags = r.u8();
      const tagLen = r.u8();
      if (tagLen < 1 || r.pos + tagLen > end) throw new WireError('Bad CAA tag length.');
      const tag = new TextDecoder().decode(r.bytes(tagLen));
      const value = new TextDecoder().decode(r.bytes(end - r.pos));
      text = `${flags} ${tag} ${quote(value)}`;
      break;
    }
    case TYPE.DS: {
      if (len < 5) throw new WireError('DS RDATA too short.');
      text = `${r.u16()} ${r.u8()} ${r.u8()} ${toHex(r.bytes(end - r.pos))}`;
      break;
    }
    case TYPE.DNSKEY: {
      if (len < 5) throw new WireError('DNSKEY RDATA too short.');
      text = `${r.u16()} ${r.u8()} ${r.u8()} ${toBase64(r.bytes(end - r.pos))}`;
      break;
    }
    case TYPE.RRSIG: {
      if (len < 19) throw new WireError('RRSIG RDATA too short.');
      const covered = typeName(r.u16());
      const head = [covered, r.u8(), r.u8(), r.u32(), timeText(r.u32()), timeText(r.u32()), r.u16()];
      const signer = r.name();
      if (r.pos > end) throw new WireError('RRSIG signer name runs past RDATA.');
      text = `${head.join(' ')} ${signer} ${toBase64(r.bytes(end - r.pos))}`;
      break;
    }
    default:
      text = `\\# ${len}${len ? ' ' + toHex(r.bytes(len)) : ''}`; // RFC 3597 unknown-type form
  }
  if (r.pos !== end) throw new WireError(`${typeName(type)} RDATA length mismatch (declared ${len}, parsed ${len - (end - r.pos)}).`);
  return text;
}

export function decodeMessage(buf: Uint8Array): Message {
  if (buf.length < 12) throw new WireError(`Message shorter than the 12-byte header (${buf.length} bytes).`);
  const r = new Reader(buf);
  const id = r.u16();
  const f = r.u16();
  const counts = [r.u16(), r.u16(), r.u16(), r.u16()] as const;
  // Each question takes at least 5 bytes and each RR at least 11; reject impossible counts before looping.
  if (counts[0] * 5 + (counts[1] + counts[2] + counts[3]) * 11 > buf.length - 12) throw new WireError('Section counts exceed the message size.');
  const flags: Flags = {
    qr: !!(f & 0x8000),
    opcode: (f >> 11) & 0xf,
    aa: !!(f & 0x0400),
    tc: !!(f & 0x0200),
    rd: !!(f & 0x0100),
    ra: !!(f & 0x0080),
    ad: !!(f & 0x0020),
    cd: !!(f & 0x0010),
  };
  let rcode = f & 0xf;
  const question: Question[] = [];
  for (let i = 0; i < counts[0]; i++) question.push({ name: r.name(), type: r.u16(), class: r.u16() });
  let edns: Edns | undefined;
  const section = (n: number, allowOpt: boolean): RR[] => {
    const out: RR[] = [];
    for (let i = 0; i < n; i++) {
      const name = r.name();
      const type = r.u16();
      const cls = r.u16();
      const ttl = r.u32();
      const len = r.u16();
      if (type === TYPE.OPT) {
        if (!allowOpt || edns || name !== '.') throw new WireError('Misplaced or duplicate OPT record.');
        r.bytes(len); // EDNS options are not used here
        rcode |= (ttl >>> 24) << 4;
        edns = { udpSize: cls, version: (ttl >>> 16) & 0xff, do: !!(ttl & 0x8000) };
        continue;
      }
      out.push({ name, type, class: cls, ttl: ttl > 0x7fffffff ? 0 : ttl, data: rdataText(r, type, len) }); // RFC 2181 8: top bit set means 0
    }
    return out;
  };
  const answer = section(counts[1], false);
  const authority = section(counts[2], false);
  const additional = section(counts[3], true);
  if (r.pos !== buf.length) throw new WireError(`${buf.length - r.pos} trailing bytes after the last record.`);
  return { id, flags, rcode, question, answer, authority, additional, ...(edns ? { edns } : {}) };
}

// ---------- writer ----------

class Writer {
  private chunks: number[] = [];
  private names = new Map<string, number>();
  constructor(private compress: boolean) {}
  get length() {
    return this.chunks.length;
  }
  u8(v: number) {
    this.chunks.push(v & 0xff);
  }
  u16(v: number) {
    this.chunks.push((v >> 8) & 0xff, v & 0xff);
  }
  u32(v: number) {
    this.chunks.push((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff);
  }
  bytes(b: Uint8Array | number[]) {
    for (const x of b) this.chunks.push(x);
  }
  name(name: string, compressible = true) {
    const labels = nameToLabels(name);
    for (let i = 0; i < labels.length; i++) {
      const key = labels
        .slice(i)
        .map(labelText)
        .join('.'); // case-sensitive key, so a decoded message keeps the exact case that was encoded
      const at = this.names.get(key);
      if (this.compress && compressible && at !== undefined) {
        this.u16(0xc000 | at);
        return;
      }
      if (this.length < 0x3fff) this.names.set(key, this.length);
      this.u8(labels[i]!.length);
      this.bytes(labels[i]!);
    }
    this.u8(0);
  }
  patch16(at: number, v: number) {
    this.chunks[at] = (v >> 8) & 0xff;
    this.chunks[at + 1] = v & 0xff;
  }
  done() {
    return Uint8Array.from(this.chunks);
  }
}

/** Splits presentation text on spaces, keeping quoted strings (with \" escapes) together. */
function tokens(s: string): string[] {
  const out: string[] = [];
  const re = /"((?:[^"\\]|\\.)*)"|(\S+)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(s))) out.push(m[1] !== undefined ? m[1].replace(/\\(.)/g, '$1') : m[2]!);
  return out;
}

function int(s: string | undefined, max: number, what: string): number {
  if (s === undefined || !/^\d+$/.test(s) || Number(s) > max) throw new WireError(`Bad ${what} "${s}".`);
  return Number(s);
}

function parseTime(s: string): number {
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})$/.exec(s);
  if (!m) return int(s, 0xffffffff, 'RRSIG time');
  return Date.UTC(+m[1]!, +m[2]! - 1, +m[3]!, +m[4]!, +m[5]!, +m[6]!) / 1000;
}

function writeRdata(w: Writer, type: number, data: string) {
  const t = tokens(data);
  const enc = new TextEncoder();
  if (t[0] === '\\#') {
    const raw = fromHex(t.slice(2).join(''));
    if (raw.length !== int(t[1], 0xffff, 'RFC 3597 length')) throw new WireError('RFC 3597 length does not match the data.');
    return w.bytes(raw);
  }
  switch (type) {
    case TYPE.A: {
      const b = parseIPv4(data.trim());
      if (!b) throw new WireError(`Bad IPv4 address "${data}".`);
      return w.bytes(b);
    }
    case TYPE.AAAA: {
      const b = parseIPv6(data.trim());
      if (!b) throw new WireError(`Bad IPv6 address "${data}".`);
      return w.bytes(b);
    }
    case TYPE.NS:
    case TYPE.CNAME:
      return w.name(data.trim());
    case TYPE.MX:
      w.u16(int(t[0], 0xffff, 'MX preference'));
      return w.name(t[1] ?? '', true);
    case TYPE.SOA:
      w.name(t[0] ?? '');
      w.name(t[1] ?? '');
      for (let i = 2; i < 7; i++) w.u32(int(t[i], 0xffffffff, 'SOA field'));
      return;
    case TYPE.TXT: {
      // Presentation here is the concatenated value (see decode); split back into 255-octet strings.
      const b = enc.encode(data);
      if (!b.length) return w.u8(0);
      for (let i = 0; i < b.length; i += 255) {
        const part = b.subarray(i, i + 255);
        w.u8(part.length);
        w.bytes(part);
      }
      return;
    }
    case TYPE.CAA: {
      const tag = enc.encode(t[1] ?? '');
      if (!tag.length || tag.length > 255) throw new WireError(`Bad CAA tag in "${data}".`);
      w.u8(int(t[0], 255, 'CAA flags'));
      w.u8(tag.length);
      w.bytes(tag);
      return w.bytes(enc.encode(t[2] ?? ''));
    }
    case TYPE.DS:
      w.u16(int(t[0], 0xffff, 'DS key tag'));
      w.u8(int(t[1], 255, 'DS algorithm'));
      w.u8(int(t[2], 255, 'DS digest type'));
      return w.bytes(fromHex(t.slice(3).join('')));
    case TYPE.DNSKEY:
      w.u16(int(t[0], 0xffff, 'DNSKEY flags'));
      w.u8(int(t[1], 255, 'DNSKEY protocol'));
      w.u8(int(t[2], 255, 'DNSKEY algorithm'));
      return w.bytes(fromBase64(t.slice(3).join('')));
    case TYPE.RRSIG:
      w.u16(typeCode(t[0] ?? ''));
      w.u8(int(t[1], 255, 'RRSIG algorithm'));
      w.u8(int(t[2], 255, 'RRSIG labels'));
      w.u32(int(t[3], 0xffffffff, 'RRSIG original TTL'));
      w.u32(parseTime(t[4] ?? ''));
      w.u32(parseTime(t[5] ?? ''));
      w.u16(int(t[6], 0xffff, 'RRSIG key tag'));
      w.name(t[7] ?? '', false); // RFC 4034 3.1.7: signer name is never compressed
      return w.bytes(fromBase64(t.slice(8).join('')));
    default:
      throw new WireError(`Cannot encode ${typeName(type)} from presentation form; use RFC 3597 "\\# len hex".`);
  }
}

export interface EncodeOptions {
  /** Use name compression (RFC 1035 4.1.4). Default true. */
  compress?: boolean;
}

export function encodeMessage(m: Message, opts: EncodeOptions = {}): Uint8Array {
  const w = new Writer(opts.compress ?? true);
  const f = m.flags;
  w.u16(m.id);
  w.u16(
    (f.qr ? 0x8000 : 0) |
      ((f.opcode & 0xf) << 11) |
      (f.aa ? 0x0400 : 0) |
      (f.tc ? 0x0200 : 0) |
      (f.rd ? 0x0100 : 0) |
      (f.ra ? 0x0080 : 0) |
      (f.ad ? 0x0020 : 0) |
      (f.cd ? 0x0010 : 0) |
      (m.rcode & 0xf),
  );
  if (m.rcode > 0xf && !m.edns) throw new WireError('Extended rcode needs an OPT record.');
  w.u16(m.question.length);
  w.u16(m.answer.length);
  w.u16(m.authority.length);
  w.u16(m.additional.length + (m.edns ? 1 : 0));
  for (const q of m.question) {
    w.name(q.name);
    w.u16(q.type);
    w.u16(q.class);
  }
  for (const rr of [...m.answer, ...m.authority, ...m.additional]) {
    w.name(rr.name);
    w.u16(rr.type);
    w.u16(rr.class);
    w.u32(rr.ttl);
    const lenAt = w.length;
    w.u16(0);
    writeRdata(w, rr.type, rr.data);
    const len = w.length - lenAt - 2;
    if (len > 0xffff) throw new WireError('RDATA longer than 65535 bytes.');
    w.patch16(lenAt, len);
  }
  if (m.edns) {
    w.u8(0);
    w.u16(TYPE.OPT);
    w.u16(m.edns.udpSize);
    w.u32((((m.rcode >> 4) & 0xff) << 24) | ((m.edns.version & 0xff) << 16) | (m.edns.do ? 0x8000 : 0));
    w.u16(0);
  }
  return w.done();
}

export interface QueryOptions {
  id?: number;
  /** Recursion desired. Off for authoritative servers, on for resolvers. */
  rd?: boolean;
  /** Ask for DNSSEC records (EDNS DO bit), so RRSIG presence and the AD flag can be read. Default true. */
  dnssec?: boolean;
  /** Checking disabled: get the data even if validation fails. */
  cd?: boolean;
}

export function encodeQuery(name: string, type: number, o: QueryOptions = {}): Uint8Array {
  return encodeMessage({
    id: o.id ?? 0,
    flags: { qr: false, opcode: 0, aa: false, tc: false, rd: o.rd ?? true, ra: false, ad: true, cd: o.cd ?? false },
    rcode: 0,
    question: [{ name, type, class: 1 }],
    answer: [],
    authority: [],
    additional: [],
    // 1232 bytes avoids IP fragmentation on most paths (DNS Flag Day 2020).
    edns: { udpSize: 1232, version: 0, do: o.dnssec ?? true },
  });
}
