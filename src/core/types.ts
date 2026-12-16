// Shared data model. A CutoverRun is the hand-off format between live capture, the report command and the browser.

export const RECORD_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SOA', 'CAA', 'DS', 'DNSKEY'] as const;
export type RecordType = (typeof RECORD_TYPES)[number];
export type Status = 'NOERROR' | 'NXDOMAIN' | 'SERVFAIL' | 'TIMEOUT' | 'REFUSED' | 'ERROR';
export type Role = 'authoritative' | 'recursive';
export type Transport = 'udp' | 'doh' | 'system' | 'simulated';

export interface Answer {
  status: Status;
  /** Presentation-form values of the RRset (after following any CNAME chain for non-CNAME queries). */
  values: string[];
  /** Seconds. Authoritative: configured TTL. Recursive: time left in that resolver's cache. */
  ttl?: number;
  /** NXDOMAIN / NODATA: how long a resolver may cache the negative answer, min(SOA TTL, SOA minimum) (RFC 2308). */
  negTtl?: number;
  /** CNAME chain followed from the queried name, in order. */
  cname?: string[];
  /** Authoritative Answer flag. A nameserver that should be authoritative but answers without AA is lame. */
  aa?: boolean;
  /** Authenticated Data flag from a validating resolver. */
  ad?: boolean;
  /** An RRSIG covering the answer was present. */
  signed?: boolean;
  error?: string;
}

export interface Resolver {
  id: string;
  label: string;
  /** IP address for udp, URL for doh. */
  address: string;
  role: Role;
  transport?: Transport;
}

export interface PlannedRecord {
  name: string;
  type: RecordType;
  /** Values the authoritative servers should serve after the cutover. */
  expected: string[];
}

export interface Observation {
  name: string;
  type: RecordType;
  resolver: string; // Resolver.id
  answer: Answer;
}

export interface SnapshotEntry {
  name: string;
  type: RecordType;
  answer: Answer;
}

export interface CutoverOptions {
  /** CA domains the new host will use to issue certificates, e.g. "letsencrypt.org". Enables the CAA check. */
  caIssuers?: string[];
  /** DKIM selectors to check at <selector>._domainkey.<zone>. */
  dkimSelectors?: string[];
  /** The new hosting IPs that will send mail (for example WordPress sending through PHP mail). Checked against SPF. */
  mailSenders?: string[];
}

export interface CutoverRun {
  version?: number;
  title: string;
  /** Zone apex. When set, zone checks (SOA serials, DNSSEC chain, mail impact, CAA) run on the zone-level observations. */
  zone?: string;
  /** True for synthetic fixtures. Reports carry the label through. */
  sample: boolean;
  capturedAt: string;
  records: PlannedRecord[];
  options?: CutoverOptions;
  /** Pre-cutover answers from the old authoritative servers. */
  snapshot: SnapshotEntry[];
  resolvers: Resolver[];
  observations: Observation[];
  /** Problems found while capturing, e.g. DNS interception on the local network. */
  warnings?: string[];
}
