// Read-only HTTPS destination check: one HEAD request to a planned host, sent to a chosen IP with the right SNI.
import { request } from 'node:https';
import { checkServerIdentity, type PeerCertificate, type TLSSocket } from 'node:tls';

export interface HttpsResult {
  host: string;
  address: string;
  path: string;
  ok: boolean;
  status?: number;
  location?: string;
  certSubject?: string;
  certIssuer?: string;
  validTo?: string;
  daysLeft?: number;
  problems: string[];
}

/** Pure judgement, so tests can feed a fake certificate. */
export function judgeHttps(host: string, cert: Pick<PeerCertificate, 'subject' | 'subjectaltname' | 'valid_from' | 'valid_to' | 'issuer'>, authError: string | null, status: number, now = Date.now()) {
  const problems: string[] = [];
  const nameErr = checkServerIdentity(host, cert as PeerCertificate);
  if (nameErr) problems.push(`Certificate does not cover ${host}.`);
  else if (authError) problems.push(`Certificate is not trusted: ${authError}.`);
  const daysLeft = Math.floor((Date.parse(cert.valid_to) - now) / 86_400_000);
  if (daysLeft < 0) problems.push('Certificate has expired.');
  else if (daysLeft < 14) problems.push(`Certificate expires in ${daysLeft} days.`);
  if (status >= 500) problems.push(`Server returned HTTP ${status}.`);
  return { daysLeft, problems };
}

const first = (v?: string | string[]) => (Array.isArray(v) ? v[0] : v);

export function checkHttps(host: string, address: string, path: string, timeoutMs: number): Promise<HttpsResult> {
  const base = { host, address, path };
  return new Promise((resolve) => {
    // rejectUnauthorized is off only so a bad certificate is reported instead of thrown; judgeHttps still checks it.
    const req = request({ host: address, servername: host, path, method: 'HEAD', headers: { host, 'user-agent': 'dns-cutover-workbench' }, rejectUnauthorized: false, timeout: timeoutMs }, (res) => {
      const socket = res.socket as TLSSocket;
      const cert = socket.getPeerCertificate();
      const { daysLeft, problems } = judgeHttps(host, cert, socket.authorized ? null : String(socket.authorizationError), res.statusCode ?? 0);
      res.resume();
      resolve({
        ...base,
        ok: problems.length === 0,
        status: res.statusCode,
        location: typeof res.headers.location === 'string' ? res.headers.location : undefined,
        certSubject: first(cert.subject?.CN),
        certIssuer: first(cert.issuer?.O) ?? first(cert.issuer?.CN),
        validTo: cert.valid_to,
        daysLeft,
        problems,
      });
    });
    req.on('timeout', () => req.destroy(new Error(`No response within ${timeoutMs} ms.`)));
    req.on('error', (e) => resolve({ ...base, ok: false, problems: [e.message] }));
    req.end();
  });
}

export function httpsMarkdown(r: HttpsResult): string {
  const lines = [`# HTTPS destination check: ${r.host}`, '', `- Connected to: ${r.address} (SNI and Host: ${r.host}, HEAD ${r.path})`, `- Result: **${r.ok ? 'PASS' : 'FAIL'}**`];
  if (r.status !== undefined) lines.push(`- HTTP status: ${r.status}${r.location ? ` (Location: ${r.location})` : ''}`);
  if (r.certSubject !== undefined) lines.push(`- Certificate: ${r.certSubject}, issued by ${r.certIssuer ?? 'unknown'}, valid to ${r.validTo} (${r.daysLeft} days left)`);
  for (const p of r.problems) lines.push(`- Problem: ${p}`);
  return lines.join('\n') + '\n';
}
