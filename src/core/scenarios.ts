// Synthetic cutover scenarios for the workbench, the `simulate` command and the tests.
// Every name is under a reserved domain (RFC 2606/6761) and every address is a documentation address (RFC 5737/3849).
// The DNSSEC keys are freshly generated P-256 public keys with no private half kept; the DS digests are real SHA-256 over them.
import type { RecordType } from './types.js';
import type { Scenario, SimResolver, ZoneRR } from './simulate.js';

const z = (name: string, type: RecordType, ttl: number, ...values: string[]): ZoneRR => ({ name, type, ttl, values });
const H = 3600;
const D = 86400;

const RESOLVERS: SimResolver[] = [
  { id: 'pub-a', label: 'Public resolver A', validating: true },
  { id: 'pub-b', label: 'Public resolver B', validating: true },
  { id: 'pub-c', label: 'Public resolver C', validating: true },
  { id: 'isp', label: 'ISP resolver (600 s floor)', minTtl: 600 },
];

const COM_KSK = '257 3 13 6KMxXgj/KgLqOyfbTU5yXlOluZNxL+US3awDeZ2CA0z1g7CfjBgYkX+Z2gGlz6i76bQlezfufT67R6VH2NIDWA==';
const COM_ZSK = '256 3 13 CtFVBy5Fd7BgdF3le/ovpYIqVXIdBg5zft6Lnu0fG1dImnZGZ89UEQ+AcrK3qFdrJBIOAw7VRxD4hDlfDDuztw==';
const COM_DS = '64591 13 2 0055892EF417FFBD0A9D2228DF10FA817B278162313EA189156A0F4CED2AFB0F';
const ORG_KSK = '257 3 13 7qY24Fsjtu0YBIWM9E40MaI9VS+Mf533X2O0plcOYpEz4lQl/40KLhVc8hp04IDOAz/A1/rlO1zL8VUt3xoRng==';
const ORG_ZSK = '256 3 13 YdhXWnWJ1/3y8f+k2kha9eotzJ11cpWZV6i5m+Xqo8a4QIFjUPzHbev/3veRA22TgYax/x5lOx2YuIsaybCDjw==';
const ORG_DS = '35935 13 2 6146C02914E30754D4233FB47E712AE2EF9A1BA08374B7F84C798BD6E014ADD1';
const DKIM = 'v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=';

const SWITCH = '2026-03-10T14:00:00Z';

const comOld: ZoneRR[] = [
  z('example.com', 'SOA', H, 'ns1.dns-provider.example hostmaster.example.com 2026030901 7200 3600 1209600 3600'),
  z('example.com', 'NS', D, 'ns1.dns-provider.example', 'ns2.dns-provider.example'),
  z('example.com', 'A', H, '192.0.2.10'),
  z('example.com', 'AAAA', H, '2001:db8::10'),
  z('www.example.com', 'CNAME', H, 'example.com'),
  z('static.example.com', 'A', 1800, '192.0.2.11'),
  z('example.com', 'MX', H, '10 mx1.mail-provider.example', '20 mx2.mail-provider.example'),
  z('example.com', 'TXT', H, 'v=spf1 ip4:192.0.2.10 include:_spf.mail-provider.example -all', 'site-verification=3f9c1e0a'),
  z('_dmarc.example.com', 'TXT', H, 'v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com'),
  z('s1._domainkey.example.com', 'TXT', H, DKIM),
  z('example.com', 'CAA', H, '0 issue "letsencrypt.org"', '0 iodef "mailto:security@example.com"'),
  z('example.com', 'DNSKEY', H, COM_KSK, COM_ZSK),
];

const comNew: ZoneRR[] = comOld.map((r) => {
  const swap: Partial<Record<string, ZoneRR>> = {
    'example.com SOA': z('example.com', 'SOA', H, 'ns1.dns-provider.example hostmaster.example.com 2026031001 7200 3600 1209600 3600'),
    'example.com A': z('example.com', 'A', 300, '203.0.113.20'),
    'example.com AAAA': z('example.com', 'AAAA', 300, '2001:db8::20'),
    'static.example.com A': z('static.example.com', 'A', 300, '203.0.113.21'),
    'example.com TXT': z('example.com', 'TXT', H, 'v=spf1 ip4:203.0.113.20 include:_spf.mail-provider.example -all', 'site-verification=3f9c1e0a'),
  };
  return swap[`${r.name} ${r.type}`] ?? r;
});
comNew.push(z('staging.example.com', 'A', 300, '203.0.113.22'));

const net = (a: string, shop: string, serial: string, ttl: number): ZoneRR[] => [
  z('example.net', 'SOA', H, `ns1.dns-provider.example hostmaster.example.net ${serial} 7200 3600 1209600 3600`),
  z('example.net', 'NS', D, 'ns1.dns-provider.example', 'ns2.dns-provider.example'),
  z('example.net', 'A', ttl, a),
  z('www.example.net', 'CNAME', D, 'example.net'),
  z('shop.example.net', 'A', ttl, shop),
  z('example.net', 'MX', D, '10 mx1.mail-provider.example'),
  z('example.net', 'TXT', D, 'v=spf1 include:_spf.mail-provider.example -all'),
  z('_dmarc.example.net', 'TXT', D, 'v=DMARC1; p=none'),
];

const org = (ns: string[], soaNs: string, serial: string, signed: boolean): ZoneRR[] => [
  z('example.org', 'SOA', H, `${soaNs} hostmaster.example.org ${serial} 7200 3600 1209600 1800`),
  z('example.org', 'NS', D, ...ns),
  z('example.org', 'A', H, '192.0.2.40'),
  z('www.example.org', 'CNAME', H, 'example.org'),
  z('example.org', 'MX', H, '10 mx1.mail-provider.example'),
  z('example.org', 'TXT', H, 'v=spf1 include:_spf.mail-provider.example -all'),
  z('_dmarc.example.org', 'TXT', H, 'v=DMARC1; p=reject'),
  ...(signed ? [z('example.org', 'DNSKEY', H, ORG_KSK, ORG_ZSK)] : []),
];

const storeOld: ZoneRR[] = [
  z('store.example', 'SOA', H, 'ns1.old-dns.example hostmaster.store.example 2026030101 7200 3600 1209600 900'),
  z('store.example', 'NS', D, 'ns1.old-dns.example', 'ns2.old-dns.example'),
  z('store.example', 'A', 300, '192.0.2.50'),
  z('www.store.example', 'CNAME', 300, 'store.example'),
  z('store.example', 'MX', H, '10 mx1.mail-provider.example', '20 mx2.mail-provider.example'),
  z('store.example', 'TXT', H, 'v=spf1 ip4:192.0.2.50 -all'),
  z('_dmarc.store.example', 'TXT', H, 'v=DMARC1; p=reject; rua=mailto:dmarc@store.example'),
  z('s1._domainkey.store.example', 'TXT', H, DKIM),
];
const storeNew: ZoneRR[] = [
  z('store.example', 'SOA', H, 'ns1.new-dns.example hostmaster.store.example 2026031001 7200 3600 1209600 900'),
  z('store.example', 'NS', D, 'ns1.new-dns.example', 'ns2.new-dns.example'),
  z('store.example', 'A', 300, '203.0.113.50'),
  z('www.store.example', 'CNAME', 300, 'store.example'),
  z('store.example', 'MX', H, '10 mx1.mail-provider.example', '20 mx2.mail-provider.example'),
  z('store.example', 'TXT', H, 'v=spf1 ip4:192.0.2.50 -all'),
  z('store.example', 'CAA', H, '0 issue "digicert.com"'),
];

const SAME_PROVIDER = [
  { id: 'ns1', label: 'ns1 (authoritative)', address: '198.51.100.53' },
  { id: 'ns2', label: 'ns2 (authoritative)', address: '198.51.100.54' },
];
const NEW_PROVIDER = [
  { id: 'ns1', label: 'New ns1', address: '203.0.113.53' },
  { id: 'ns2', label: 'New ns2', address: '203.0.113.54' },
];

export const SCENARIOS: Scenario[] = [
  {
    id: 'planned-move',
    title: 'WordPress store moves servers, TTLs lowered 24 h ahead',
    summary:
      'Same DNS provider, new web server. The changed records were lowered from 1 h to 300 s a day before the switch, so caches drain within minutes. The ISP resolver raises TTLs to 600 s, and a new staging name is still cached as NXDOMAIN where it was asked for before it existed.',
    zone: 'example.com',
    switchAt: SWITCH,
    from: -26 * H,
    to: 3 * H,
    at: 240,
    snapshotAt: -26 * H,
    plan: {
      title: 'example.com web server move (sample)',
      records: [
        { name: 'example.com', type: 'A', expected: ['203.0.113.20'] },
        { name: 'example.com', type: 'AAAA', expected: ['2001:db8::20'] },
        { name: 'www.example.com', type: 'CNAME', expected: ['example.com'] },
        { name: 'static.example.com', type: 'A', expected: ['203.0.113.21'] },
        { name: 'staging.example.com', type: 'A', expected: ['203.0.113.22'] },
      ],
      options: { caIssuers: ['letsencrypt.org'], dkimSelectors: ['s1'], mailSenders: ['203.0.113.20'] },
    },
    oldZone: comOld,
    newZone: comNew,
    lowered: { at: -24 * H, ttl: 300 },
    ds: { values: [COM_DS], ttl: H },
    oldAuth: { label: 'ns1 (before)', address: '198.51.100.53' },
    auth: SAME_PROVIDER,
    resolvers: RESOLVERS,
  },
  {
    id: 'ttl-not-lowered',
    title: 'Same move, TTLs left at 24 h',
    summary:
      'Nobody lowered the 86400 s TTLs before switching. Each resolver keeps the old IP until its own cache entry expires, so the old server keeps receiving traffic for up to a day after the switch.',
    zone: 'example.net',
    switchAt: SWITCH,
    from: -2 * H,
    to: 26 * H,
    at: 2 * H,
    snapshotAt: -2 * H,
    plan: {
      title: 'example.net web server move without lowering TTLs (sample)',
      records: [
        { name: 'example.net', type: 'A', expected: ['203.0.113.30'] },
        { name: 'www.example.net', type: 'CNAME', expected: ['example.net'] },
        { name: 'shop.example.net', type: 'A', expected: ['203.0.113.31'] },
      ],
    },
    keepTtls: true,
    oldZone: net('192.0.2.30', '192.0.2.31', '2026030901', D),
    newZone: net('203.0.113.30', '203.0.113.31', '2026031001', D),
    oldAuth: { label: 'ns1 (before)', address: '198.51.100.53' },
    auth: SAME_PROVIDER,
    resolvers: RESOLVERS,
  },
  {
    id: 'ns-move-dnssec',
    title: 'DNS provider change with the old DS still at the registrar',
    summary:
      'The zone moves to a provider that does not sign it, but the DS for the old provider\'s key stays at the parent. Each validating resolver returns SERVFAIL for the whole zone once its cached delegation (48 h at the parent) expires. A new secondary is also 20 minutes behind on the zone transfer.',
    zone: 'example.org',
    switchAt: SWITCH,
    from: -1 * H,
    to: 50 * H,
    at: 24 * H,
    snapshotAt: -1 * H,
    plan: {
      title: 'example.org DNS provider move (sample)',
      records: [
        { name: 'example.org', type: 'NS', expected: ['ns1.new-dns.example', 'ns2.new-dns.example'] },
        { name: 'example.org', type: 'A', expected: ['192.0.2.40'] },
        { name: 'www.example.org', type: 'CNAME', expected: ['example.org'] },
      ],
    },
    oldZone: org(['ns1.old-dns.example', 'ns2.old-dns.example'], 'ns1.old-dns.example', '2026030901', true),
    newZone: org(['ns1.new-dns.example', 'ns2.new-dns.example'], 'ns1.new-dns.example', '2026031002', false),
    nsChange: { parentTtl: 2 * D, oldAfterSwitch: 'synced' },
    ds: { values: [ORG_DS], ttl: D },
    lag: { server: 'ns2', until: 20 * 60, serial: 2026031001, missing: [] },
    oldAuth: { label: 'Old ns1', address: '198.51.100.63' },
    auth: NEW_PROVIDER,
    resolvers: RESOLVERS,
  },
  {
    id: 'zone-import-mail',
    title: 'Zone import dropped mail and CAA records',
    summary:
      'The DNS moves with the site. The new provider\'s zone import lost the DMARC record and the DKIM selector, SPF still lists only the old server (WordPress on the new server sends through PHP mail), and a CAA record allows only a CA the new host does not use.',
    zone: 'store.example',
    switchAt: SWITCH,
    from: -1 * H,
    to: 6 * H,
    at: 1 * H,
    snapshotAt: -1 * H,
    plan: {
      title: 'store.example host and DNS move (sample)',
      records: [
        { name: 'store.example', type: 'NS', expected: ['ns1.new-dns.example', 'ns2.new-dns.example'] },
        { name: 'store.example', type: 'A', expected: ['203.0.113.50'] },
        { name: 'www.store.example', type: 'CNAME', expected: ['store.example'] },
      ],
      options: { caIssuers: ['letsencrypt.org'], dkimSelectors: ['s1'], mailSenders: ['203.0.113.50'] },
    },
    oldZone: storeOld,
    newZone: storeNew,
    nsChange: { parentTtl: 2 * D, oldAfterSwitch: 'synced' },
    oldAuth: { label: 'Old ns1', address: '198.51.100.63' },
    auth: NEW_PROVIDER,
    resolvers: RESOLVERS,
  },
];

export const scenarioById = (id: string) => SCENARIOS.find((s) => s.id === id);
