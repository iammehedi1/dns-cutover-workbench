// Read-only per-IP HTTPS check, like `curl --resolve host:443:ip -I`: one HEAD request per destination IP with the
// right SNI and Host, so the new servers can be checked before DNS points at them.
import { request, type RequestOptions } from 'node:https';
import { checkServerIdentity, type DetailedPeerCertificate, type PeerCertificate, type TLSSocket } from 'node:tls';

export interface ChainLink {
  subject: string;
  issuer: string;
  validTo: string;
}

export interface HttpsResult {
  host: string;
  address: string;
  path: string;
  ok: boolean;
  status?: number;
  location?: string;
  protocol?: string;
  certSubject?: string;
  sans?: string[];
  certIssuer?: string;
  validTo?: string;
  daysLeft?: number;
  fingerprint256?: string;
  /** Certificates the server sent, leaf first. */
  chain?: ChainLink[];
  problems: string[];
}

type CertLike = Pick<PeerCertificate, 'subject' | 'subjectaltname' | 'valid_from' | 'valid_to' | 'issuer'>;

const TRUST: Record<string, string> = {
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: 'the chain is incomplete: the server does not send the intermediate certificate',
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: 'the chain is incomplete or the issuer is not a trusted CA',
  DEPTH_ZERO_SELF_SIGNED_CERT: 'the certificate is self-signed',
  SELF_SIGNED_CERT_IN_CHAIN: 'the chain ends in a self-signed certificate that is not a trusted root',
  CERT_HAS_EXPIRED: 'a certificate in the chain has expired',
  CERT_NOT_YET_VALID: 'the certificate is not valid yet (check the server clock)',
};

/** Pure judgement, so tests can feed a fake certificate. */
export function judgeHttps(host: string, cert: CertLike, authError: string | null, status: number, now = Date.now()) {
  const problems: string[] = [];
  const nameErr = checkServerIdentity(host, cert as PeerCertificate);
  if (nameErr) problems.push(`Certificate does not cover ${host}.`);
  else if (authError) problems.push(`Certificate is not trusted: ${TRUST[authError] ?? authError}.`);
  const daysLeft = Math.floor((Date.parse(cert.valid_to) - now) / 86_400_000);
  if (daysLeft < 0) problems.push('Certificate has expired.');
  else if (daysLeft < 14) problems.push(`Certificate expires in ${daysLeft} days.`);
  if (status === 421) problems.push('HTTP 421: the server has no site configured for this host name on this IP.');
  else if (status >= 500) problems.push(`Server returned HTTP ${status}.`);
  return { daysLeft, problems };
}

const first = (v?: string | string[]) => (Array.isArray(v) ? v[0] : v);

export function sanList(cert: Pick<PeerCertificate, 'subjectaltname'>): string[] {
  return (cert.subjectaltname ?? '')
    .split(/,\s*/)
    .filter(Boolean)
    .map((s) => s.replace(/^(DNS|IP Address):/, ''));
}

function chainOf(cert: DetailedPeerCertificate): ChainLink[] {
  const out: ChainLink[] = [];
  const seen = new Set<string>();
  for (let c: DetailedPeerCertificate | undefined = cert; c && c.fingerprint256 && !seen.has(c.fingerprint256); c = c.issuerCertificate) {
    seen.add(c.fingerprint256);
    out.push({ subject: first(c.subject?.CN) ?? first(c.subject?.O) ?? '?', issuer: first(c.issuer?.CN) ?? first(c.issuer?.O) ?? '?', validTo: c.valid_to });
  }
  return out;
}

export interface HttpsOptions {
  timeoutMs: number;
  port?: number;
  /** Extra trusted CA (tests use a throwaway one). */
  ca?: string;
}

export function checkHttps(host: string, address: string, path: string, o: HttpsOptions): Promise<HttpsResult> {
  const base = { host, address, path };
  return new Promise((resolve) => {
    // rejectUnauthorized is off only so a bad certificate is reported instead of thrown; judgeHttps still checks it.
    const opts: RequestOptions = {
        host: address,
        port: o.port ?? 443,
        servername: host,
        path,
        method: 'HEAD',
        headers: { host, 'user-agent': 'dns-cutover-workbench' },
        rejectUnauthorized: false,
        timeout: o.timeoutMs,
        agent: false,
        ...(o.ca ? { ca: o.ca } : {}),
      };
    const req = request(
      opts,
      (res) => {
        const socket = res.socket as TLSSocket;
        const cert = socket.getPeerCertificate(true);
        const { daysLeft, problems } = judgeHttps(host, cert, socket.authorized ? null : String(socket.authorizationError), res.statusCode ?? 0);
        res.resume();
        resolve({
          ...base,
          ok: problems.length === 0,
          status: res.statusCode,
          ...(typeof res.headers.location === 'string' ? { location: res.headers.location } : {}),
          protocol: socket.getProtocol() ?? undefined,
          certSubject: first(cert.subject?.CN),
          sans: sanList(cert),
          certIssuer: first(cert.issuer?.O) ?? first(cert.issuer?.CN),
          validTo: cert.valid_to,
          daysLeft,
          fingerprint256: cert.fingerprint256,
          chain: chainOf(cert),
          problems,
        });
      },
    );
    req.on('timeout', () => req.destroy(new Error(`No response within ${o.timeoutMs} ms.`)));
    req.on('error', (e) => resolve({ ...base, ok: false, problems: [e.message] }));
    req.end();
  });
}

export interface HttpsReport {
  host: string;
  ok: boolean;
  results: HttpsResult[];
  /** Findings across IPs, e.g. different certificates behind one name. */
  notes: string[];
}

export async function checkHttpsAll(host: string, addresses: string[], path: string, o: HttpsOptions): Promise<HttpsReport> {
  const results = await Promise.all(addresses.map((a) => checkHttps(host, a, path, o)));
  const notes: string[] = [];
  const prints = new Set(results.map((r) => r.fingerprint256).filter(Boolean));
  if (prints.size > 1) notes.push(`The ${results.length} IPs serve ${prints.size} different certificates. Fine for per-node certificates, but check each one's expiry and names.`);
  const statuses = new Set(results.map((r) => r.status).filter((s) => s !== undefined));
  if (statuses.size > 1) notes.push(`The IPs answer with different HTTP statuses (${[...statuses].join(', ')}). One node may be misconfigured.`);
  return { host, ok: results.every((r) => r.ok), results, notes };
}

export function httpsMarkdown(r: HttpsReport): string {
  const lines = [`# HTTPS destination check: ${r.host}`, '', `- Result: **${r.ok ? 'PASS' : 'FAIL'}** (${r.results.length} IP${r.results.length === 1 ? '' : 's'})`];
  for (const n of r.notes) lines.push(`- Note: ${n}`);
  for (const x of r.results) {
    lines.push('', `## ${x.address}: ${x.ok ? 'pass' : 'FAIL'}`, '', `- Request: HEAD ${x.path} with SNI and Host ${x.host}`);
    if (x.status !== undefined) lines.push(`- HTTP ${x.status}${x.location ? ` (Location: ${x.location})` : ''}, ${x.protocol ?? 'TLS'}`);
    if (x.certSubject !== undefined) lines.push(`- Certificate: ${x.certSubject}, issued by ${x.certIssuer ?? 'unknown'}, valid to ${x.validTo} (${x.daysLeft} days left)`);
    if (x.sans?.length) lines.push(`- Names (SAN): ${x.sans.join(', ')}`);
    if (x.chain?.length) lines.push(`- Chain sent: ${x.chain.map((c) => c.subject).join(' > ')}`);
    if (x.fingerprint256) lines.push(`- SHA-256 fingerprint: ${x.fingerprint256}`);
    for (const p of x.problems) lines.push(`- Problem: ${p}`);
  }
  return lines.join('\n') + '\n';
}
