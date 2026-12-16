// Zone-level checks: SOA serial consistency, DNSSEC chain, mail impact (MX, SPF, DMARC, DKIM) and CAA.
// They read the zone-apex observations a live capture adds when the plan names a zone.
import { find, formatSeconds } from './compare.js';
import { ALGORITHMS, keyTag, matchDs, parseDnskey } from './dnssec.js';
import { canonicalValue, normalize, sameSet } from './records.js';
import type { Answer, CutoverRun, RecordType } from './types.js';
import { canonicalName, parseIPv4, parseIPv6 } from './wire.js';

export type CheckSeverity = 'ok' | 'info' | 'warn' | 'wait' | 'fail';
export type CheckId = 'capture' | 'soa' | 'dnssec' | 'mail' | 'caa';

export interface Finding {
  severity: CheckSeverity;
  text: string;
}

export interface Check {
  id: CheckId;
  title: string;
  severity: CheckSeverity;
  summary: string;
  findings: Finding[];
}

export const CHECK_RANK: Record<CheckSeverity, number> = { ok: 0, info: 0, warn: 1, wait: 2, fail: 3 };
const worstOf = (f: Finding[], none: CheckSeverity = 'ok'): CheckSeverity =>
  f.reduce<CheckSeverity>((w, x) => (CHECK_RANK[x.severity] > CHECK_RANK[w] ? x.severity : w), none);

/** The queries a live capture adds for zone checks. "auth" also runs against the old servers for the snapshot. */
export function zoneQueries(zone: string, dkimSelectors: string[] = []): { name: string; type: RecordType; at: 'auth' | 'recursive' }[] {
  const z = canonicalName(zone);
  return [
    { name: z, type: 'SOA', at: 'auth' },
    { name: z, type: 'NS', at: 'auth' },
    { name: z, type: 'DNSKEY', at: 'auth' },
    { name: z, type: 'MX', at: 'auth' },
    { name: z, type: 'TXT', at: 'auth' },
    { name: z, type: 'CAA', at: 'auth' },
    { name: `_dmarc.${z}`, type: 'TXT', at: 'auth' },
    ...dkimSelectors.map((s) => ({ name: `${s}._domainkey.${z}`, type: 'TXT' as const, at: 'auth' as const })),
    { name: z, type: 'DS', at: 'recursive' },
  ];
}

// ---------- SOA ----------

/** RFC 1982 serial number comparison for 32-bit serials. Returns undefined when the order is undefined (distance 2^31). */
export function serialCompare(a: number, b: number): -1 | 0 | 1 | undefined {
  if (a === b) return 0;
  const d = (b - a) >>> 0;
  if (d === 0x80000000) return undefined;
  return d < 0x80000000 ? -1 : 1;
}

function soaValue(v: string): { serial: number; minimum: number } | undefined {
  const f = v.trim().split(/\s+/);
  if (f.length < 7) return undefined;
  const nums = f.slice(2, 7).map(Number);
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 0xffffffff)) return undefined;
  return { serial: nums[0]!, minimum: nums[4]! };
}

function soaCheck(run: CutoverRun, zone: string): Check {
  const auth = run.resolvers.filter((r) => r.role === 'authoritative');
  const rows = auth.map((r) => ({ r, a: find(run.observations, zone, 'SOA', (o) => o.resolver === r.id)?.answer }));
  const findings: Finding[] = [];
  const serials: { label: string; serial: number }[] = [];
  for (const { r, a } of rows) {
    if (!a) continue;
    if (a.status !== 'NOERROR' || !a.values.length) findings.push({ severity: 'fail', text: `${r.label}: SOA lookup returned ${a.status}${a.error ? ` (${a.error})` : ''}.` });
    else if (a.aa === false) findings.push({ severity: 'fail', text: `${r.label}: answered without the AA flag. It is not authoritative for ${zone}.` });
    else {
      const parsed = soaValue(a.values[0]!);
      if (!parsed) findings.push({ severity: 'fail', text: `${r.label}: SOA answer is malformed (expected mname rname serial refresh retry expire minimum).` });
      else serials.push({ label: r.label, serial: parsed.serial });
    }
  }
  if (!rows.some((x) => x.a)) return { id: 'soa', title: 'SOA serials', severity: 'info', summary: 'No SOA answers were captured.', findings };
  const newest = serials.reduce<number | undefined>((n, s) => (n === undefined || serialCompare(n, s.serial) === -1 ? s.serial : n), undefined);
  for (const s of serials) {
    if (s.serial === newest) continue;
    findings.push({ severity: 'wait', text: `${s.label} serves serial ${s.serial}, behind ${newest}. A secondary has not transferred the latest zone yet (or NOTIFY/AXFR is broken).` });
  }
  const soa = rows.find((x) => x.a?.status === 'NOERROR' && x.a.values.length)?.a;
  if (soa) {
    const parsed = soaValue(soa.values[0]!);
    if (parsed && Number.isFinite(parsed.minimum)) {
      const neg = Math.min(parsed.minimum, soa.ttl ?? Infinity);
      if (Number.isFinite(neg))
        findings.push({ severity: 'info', text: `Negative-cache TTL is ${formatSeconds(neg)} (min of SOA minimum ${parsed.minimum} and SOA TTL${soa.ttl !== undefined ? ` ${soa.ttl}` : ''}). A name created now may stay NXDOMAIN that long at resolvers that already asked.` });
    }
  }
  const sev = worstOf(findings);
  const summary =
    sev === 'ok' || sev === 'info'
      ? `All ${serials.length} authoritative server${serials.length === 1 ? '' : 's'} serve serial ${newest} with the AA flag.`
      : sev === 'wait'
        ? 'Authoritative servers disagree on the SOA serial.'
        : 'At least one nameserver is not answering authoritatively.';
  return { id: 'soa', title: 'SOA serials', severity: sev, summary, findings };
}

// ---------- DNSSEC ----------

async function dnssecCheck(run: CutoverRun, zone: string): Promise<Check> {
  const title = 'DNSSEC chain';
  const recIds = new Set(run.resolvers.filter((r) => r.role === 'recursive').map((r) => r.id));
  const authIds = new Set(run.resolvers.filter((r) => r.role === 'authoritative').map((r) => r.id));
  const ds = run.observations.find((o) => recIds.has(o.resolver) && o.type === 'DS' && canonicalName(o.name) === zone && o.answer.status === 'NOERROR')?.answer;
  const keys = run.observations.find((o) => authIds.has(o.resolver) && o.type === 'DNSKEY' && canonicalName(o.name) === zone && o.answer.status === 'NOERROR')?.answer;
  const oldKeys = find(run.snapshot, zone, 'DNSKEY')?.answer;
  const findings: Finding[] = [];
  if (!ds) return { id: 'dnssec', title, severity: 'info', summary: 'DS at the parent was not captured (it needs a recursive resolver in the run).', findings };
  const dsValues = ds.values;
  const keyValues = keys?.values ?? [];
  const kskTags = keyValues.map(parseDnskey).filter((k) => k.flags & 1).map((k) => `${keyTag(k)} (${ALGORITHMS[k.algorithm] ?? `alg ${k.algorithm}`})`);
  if (!dsValues.length) {
    if (keyValues.length) {
      findings.push({ severity: 'warn', text: `The new provider signs the zone (KSK ${kskTags.join(', ') || 'none flagged SEP'}), but the parent has no DS, so resolvers do not validate it. Add the DS at the registrar after the move settles.` });
      return { id: 'dnssec', title, severity: 'warn', summary: 'Signed at the new provider, no DS at the parent: unvalidated but not broken.', findings };
    }
    return { id: 'dnssec', title, severity: 'ok', summary: 'No DS at the parent and no DNSKEY at the new provider: unsigned, nothing to break.', findings };
  }
  const matches = await matchDs(zone, dsValues, keyValues);
  const oldMatches = oldKeys?.values.length ? await matchDs(zone, dsValues, oldKeys.values) : [];
  for (const m of matches) {
    const label = `DS ${m.ds.keyTag} (${ALGORITHMS[m.ds.algorithm] ?? `alg ${m.ds.algorithm}`}, digest type ${m.ds.digestType})`;
    if (m.status === 'match') findings.push({ severity: 'ok', text: `${label} matches a DNSKEY the new provider serves; digest verified.` });
    else if (m.status === 'digest-mismatch') findings.push({ severity: 'fail', text: `${label} has the key tag of a new DNSKEY, but the digest does not match.` });
    else if (m.status === 'unsupported-digest') findings.push({ severity: 'warn', text: `${label} uses a digest type this tool cannot verify.` });
    else {
      const old = oldMatches.find((o) => o.ds.keyTag === m.ds.keyTag && o.status === 'match');
      findings.push({ severity: 'info', text: `${label} matches no new DNSKEY${old ? '; it authenticates the old provider\'s key' : ''}.` });
    }
  }
  const valid = matches.some((m) => m.status === 'match');
  const ttl = ds.ttl !== undefined ? ` The DS answer had ${formatSeconds(ds.ttl)} left in cache.` : '';
  if (!valid) {
    findings.unshift({
      severity: 'fail',
      text: keyValues.length
        ? `The parent's DS set matches none of the new provider's keys (KSK ${kskTags.join(', ') || 'none'}). Validating resolvers will return SERVFAIL once they follow the new delegation.${ttl}`
        : `The parent publishes DS but the new provider serves no DNSKEY. Validating resolvers will return SERVFAIL for the whole zone once they follow the new delegation.${ttl}`,
    });
    findings.push({
      severity: 'info',
      text: 'Fix before changing NS: either add a DS for the new provider\'s KSK at the registrar and wait for the DS TTL (multi-signer, RFC 8901), or remove the DS, wait for its TTL to expire everywhere, move, then re-sign and add the new DS.',
    });
  }
  const sev = worstOf(findings);
  return { id: 'dnssec', title, severity: sev, summary: valid ? 'The parent DS authenticates a key the new provider serves. The chain survives the move.' : 'The chain of trust breaks at the new provider.', findings };
}

// ---------- mail ----------

const isSpf = (v: string) => /^v=spf1(\s|$)/i.test(v.trim());
const isDmarc = (v: string) => /^v=DMARC1\s*;/i.test(v.trim());
const LOOKUP_TERMS = /^[+~?-]?(include:|a$|a:|a\/|mx$|mx:|mx\/|ptr|exists:)|^redirect=/i;

export function spfTerms(spf: string): string[] {
  return spf.trim().split(/\s+/).slice(1);
}

function cidrMatch(ip: string, net: string, family: 4 | 6): boolean {
  const parts = net.split('/');
  if (parts.length > 2) return false;
  const [base, lenS] = parts;
  const a = family === 4 ? parseIPv4(ip) : parseIPv6(ip);
  const b = family === 4 ? parseIPv4(base ?? '') : parseIPv6(base ?? '');
  if (!a || !b) return false;
  const maxBits = family === 4 ? 32 : 128;
  let len = maxBits;
  if (lenS !== undefined) {
    if (!/^(0|[1-9]\d*)$/.test(lenS)) return false;
    len = Number(lenS);
    if (len > maxBits) return false;
  }
  for (let bit = 0; bit < len; bit++) {
    const byte = bit >> 3;
    const mask = 0x80 >> (bit & 7);
    if ((a[byte]! & mask) !== (b[byte]! & mask)) return false;
  }
  return true;
}

export type SpfCover = 'pass' | 'fail' | 'unknown';

/** Does this SPF record authorize the IP, using only what can be decided offline (ip4, ip6, a for the apex)? */
export function spfCovers(spf: string, ip: string, apexAddrs: string[]): { result: SpfCover; via?: string } {
  let unknown: string | undefined;
  for (const t of spfTerms(spf)) {
    const q = /^[+~?-]/.test(t) ? t[0] : '+';
    const m = t.replace(/^[+~?-]/, '');
    const lower = m.toLowerCase();
    let hit: boolean | undefined;
    if (lower.startsWith('ip4:') || lower.startsWith('ip6:')) hit = cidrMatch(ip, m.slice(4), lower.startsWith('ip4:') ? 4 : 6);
    else if (lower === 'a' || lower.startsWith('a/')) hit = apexAddrs.some((x) => x === ip);
    else if (lower === 'all') return { result: unknown ? 'unknown' : q === '+' ? 'pass' : 'fail', via: unknown ?? t };
    else if (/^(include:|mx|a:|exists:|ptr|redirect=)/.test(lower)) unknown ??= m;
    if (hit) return { result: q === '+' ? 'pass' : 'fail', via: t };
  }
  return { result: unknown ? 'unknown' : 'fail', via: unknown };
}

function txt(a: Answer | undefined): string[] {
  return a && a.status === 'NOERROR' ? a.values : [];
}

function mailCheck(run: CutoverRun, zone: string): Check | undefined {
  const authIds = new Set(run.resolvers.filter((r) => r.role === 'authoritative').map((r) => r.id));
  const now = (name: string, type: RecordType) => run.observations.find((o) => authIds.has(o.resolver) && o.type === type && canonicalName(o.name) === canonicalName(name))?.answer;
  const before = (name: string, type: RecordType) => find(run.snapshot, name, type)?.answer;
  if (!now(zone, 'MX') && !now(zone, 'TXT')) return undefined;
  const findings: Finding[] = [];

  // MX
  const mxOld = txt(before(zone, 'MX'));
  const mxNew = txt(now(zone, 'MX'));
  if (mxOld.length && !mxNew.length)
    findings.push({ severity: 'fail', text: `MX records are missing at the new provider (before: ${mxOld.join(', ')}). Senders fall back to the A record or bounce.` });
  else if (before(zone, 'MX') && !sameSet('MX', mxOld, mxNew)) {
    const ttl = before(zone, 'MX')?.ttl;
    findings.push({ severity: 'warn', text: `MX changes from ${mxOld.join(', ') || '(none)'} to ${mxNew.join(', ')}. Keep the old mail host accepting mail for at least ${ttl !== undefined ? formatSeconds(ttl) : 'the old MX TTL'} after the switch.` });
  }
  for (const mx of mxNew) {
    const host = mx.split(/\s+/)[1] ?? '';
    if (parseIPv4(host) || parseIPv6(host)) findings.push({ severity: 'fail', text: `MX ${mx} points at an IP address. MX targets must be hostnames (RFC 5321 5.1).` });
    if (mx.trim() === '0 .' && mxNew.length === 1) findings.push({ severity: 'info', text: 'Null MX (RFC 7505): the domain declares that it accepts no mail.' });
  }

  // SPF
  const spfOld = txt(before(zone, 'TXT')).filter(isSpf);
  const spfNew = txt(now(zone, 'TXT')).filter(isSpf);
  if (spfNew.length > 1) findings.push({ severity: 'fail', text: `${spfNew.length} SPF records at the apex. More than one is a permanent error (RFC 7208 4.5); receivers treat SPF as failed.` });
  if (spfOld.length && !spfNew.length) findings.push({ severity: 'fail', text: `The SPF record is missing at the new provider (before: "${spfOld[0]}").` });
  else if (spfOld.length === 1 && spfNew.length === 1 && spfOld[0] !== spfNew[0]) {
    const a = new Set(spfTerms(spfOld[0]!));
    const b = new Set(spfTerms(spfNew[0]!));
    const added = [...b].filter((t) => !a.has(t));
    const removed = [...a].filter((t) => !b.has(t));
    findings.push({ severity: 'warn', text: `SPF changes.${added.length ? ` Added: ${added.join(' ')}.` : ''}${removed.length ? ` Removed: ${removed.join(' ')}.` : ''}` });
  }
  const spf = spfNew[0];
  if (spf) {
    const lookups = spfTerms(spf).filter((t) => LOOKUP_TERMS.test(t)).length;
    if (lookups > 10) findings.push({ severity: 'fail', text: `SPF uses ${lookups} DNS-lookup terms at the top level alone; the limit is 10 (RFC 7208 4.6.4), so it fails with permerror.` });
    else if (lookups >= 8) findings.push({ severity: 'warn', text: `SPF uses ${lookups} DNS-lookup terms at the top level; nested includes count toward the limit of 10 too.` });
    if (/(^|\s)\+?all$/i.test(spf.trim())) findings.push({ severity: 'warn', text: 'SPF ends in "+all", which authorizes every server on the internet.' });
    const apex = run.records.filter((r) => canonicalName(r.name) === zone && (r.type === 'A' || r.type === 'AAAA')).flatMap((r) => r.expected.map((v) => canonicalValue(r.type, v)));
    for (const ip of run.options?.mailSenders ?? []) {
      const c = spfCovers(spf, canonicalValue(ip.includes(':') ? 'AAAA' : 'A', ip), apex);
      if (c.result === 'pass') findings.push({ severity: 'ok', text: `New sending IP ${ip} is authorized by SPF (${c.via}).` });
      else if (c.result === 'unknown') findings.push({ severity: 'warn', text: `New sending IP ${ip} is not in an ip4/ip6/a term. It may be covered by ${c.via}, which this tool does not expand.` });
      else findings.push({ severity: 'fail', text: `New sending IP ${ip} is not authorized by SPF${c.via ? ` (matches ${c.via})` : ''}. Mail the site sends from the new server (for example WordPress through PHP mail) will fail SPF.` });
    }
  } else if (!spfOld.length) findings.push({ severity: 'warn', text: 'No SPF record before or after the move.' });

  // DMARC
  const dmarcName = `_dmarc.${zone}`;
  const dOld = txt(before(dmarcName, 'TXT')).filter(isDmarc);
  const dNew = txt(now(dmarcName, 'TXT')).filter(isDmarc);
  const policy = (v?: string) => /;\s*p=(\w+)/i.exec(v ?? '')?.[1]?.toLowerCase();
  if (dOld.length && !dNew.length) findings.push({ severity: 'fail', text: `The DMARC record is missing at the new provider (before: p=${policy(dOld[0]) ?? '?'}).` });
  else if (dOld.length && dNew.length && policy(dOld[0]) !== policy(dNew[0])) findings.push({ severity: 'warn', text: `DMARC policy changes from p=${policy(dOld[0])} to p=${policy(dNew[0])}.` });
  else if (!dNew.length && now(dmarcName, 'TXT')) findings.push({ severity: 'warn', text: 'No DMARC record. Large mailbox providers require one for bulk senders.' });
  if (dNew.length > 1) findings.push({ severity: 'fail', text: 'More than one DMARC record; receivers ignore DMARC for the domain (RFC 7489 6.6.3).' });

  // DKIM
  for (const sel of run.options?.dkimSelectors ?? []) {
    const name = `${sel}._domainkey.${zone}`;
    const o = txt(before(name, 'TXT')).join('');
    const n = txt(now(name, 'TXT')).join('');
    if (o && !n) findings.push({ severity: 'fail', text: `DKIM selector "${sel}" is missing at the new provider. Signed mail will fail DKIM.` });
    else if (o && n && o !== n) findings.push({ severity: 'warn', text: `DKIM key for selector "${sel}" changes. Mail signed with the old key fails until the sender switches.` });
    else if (!o && !n) findings.push({ severity: 'warn', text: `DKIM selector "${sel}" was not found before or after.` });
  }

  const sev = worstOf(findings);
  const summary = sev === 'fail' ? 'Mail delivery or authentication breaks with this cutover.' : sev === 'warn' ? 'Mail records change; review before switching.' : 'MX, SPF, DMARC and DKIM carry over unchanged.';
  return { id: 'mail', title: 'Mail impact', severity: sev, summary, findings };
}

// ---------- CAA ----------

function caaCheck(run: CutoverRun, zone: string): Check | undefined {
  const authIds = new Set(run.resolvers.filter((r) => r.role === 'authoritative').map((r) => r.id));
  const a = run.observations.find((o) => authIds.has(o.resolver) && o.type === 'CAA' && canonicalName(o.name) === zone)?.answer;
  if (!a) return undefined;
  const findings: Finding[] = [];
  const vals = normalize('CAA', txt(a));
  const old = find(run.snapshot, zone, 'CAA')?.answer;
  if (old && !sameSet('CAA', txt(old), vals)) findings.push({ severity: 'warn', text: `CAA changes from ${txt(old).join(', ') || '(none)'} to ${vals.join(', ') || '(none)'}.` });
  const parsed = vals.map((v) => /^(\d+) (\S+) "(.*)"$/.exec(v)).filter((m): m is RegExpExecArray => !!m);
  for (const m of parsed) if (Number(m[1]) & 128 && !['issue', 'issuewild', 'iodef', 'issuemail'].includes(m[2]!)) findings.push({ severity: 'fail', text: `Critical CAA tag "${m[2]}" is unknown to CAs, so they must refuse to issue (RFC 8659 4.1).` });
  const issue = parsed.filter((m) => m[2] === 'issue').map((m) => m[3]!.split(';')[0]!.trim().toLowerCase());
  const want = (run.options?.caIssuers ?? []).map((x) => x.toLowerCase());
  if (!issue.length) findings.push({ severity: 'ok', text: vals.length ? 'No "issue" tag: any CA may issue for non-wildcard names.' : 'No CAA records: any CA may issue.' });
  else {
    findings.push({ severity: 'info', text: `CAs allowed to issue: ${issue.map((i) => i || '(none)').join(', ')}.` });
    for (const ca of want) {
      if (issue.includes(ca)) findings.push({ severity: 'ok', text: `${ca} may issue, so the new host can get a certificate.` });
      else findings.push({ severity: 'fail', text: `${ca} is not allowed by CAA. The new host cannot issue its certificate until CAA includes issue "${ca}".` });
    }
  }
  const sev = worstOf(findings);
  const summary = sev === 'fail' ? 'CAA blocks certificate issuance for the new host.' : want.length ? 'CAA allows the new host\'s CA.' : 'CAA checked at the zone apex.';
  return { id: 'caa', title: 'CAA (certificate issuance)', severity: sev, summary, findings };
}

export async function zoneChecks(run: CutoverRun): Promise<Check[]> {
  const out: Check[] = [];
  if (run.warnings?.length)
    out.push({ id: 'capture', title: 'Capture', severity: 'warn', summary: 'The capture reported problems that affect how far the results can be trusted.', findings: run.warnings.map((text) => ({ severity: 'warn', text })) });
  if (!run.zone) return out;
  const zone = canonicalName(run.zone);
  out.push(soaCheck(run, zone), await dnssecCheck(run, zone));
  const mail = mailCheck(run, zone);
  if (mail) out.push(mail);
  const caa = caaCheck(run, zone);
  if (caa) out.push(caa);
  return out;
}
