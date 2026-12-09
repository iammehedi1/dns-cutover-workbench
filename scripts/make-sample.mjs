// One-off generator for fixtures/sample-cutover.json. Kept so the sample can be regenerated or edited in one place.
import { writeFileSync } from 'node:fs';

const ok = (values, ttl) => ({ status: 'NOERROR', values, ...(ttl === undefined ? {} : { ttl }) });
const st = (status) => ({ status, values: [] });
// name, type, snapshot (old provider), expected, authoritative, recursive A, recursive B
const rows = [
  ['example.com', 'A', ok(['192.0.2.10'], 3600), ['203.0.113.20'], ok(['203.0.113.20'], 300), ok(['203.0.113.20'], 212), ok(['203.0.113.20'], 87)],
  ['example.com', 'AAAA', ok(['2001:db8::10'], 3600), ['2001:db8::20'], ok(['2001:db8::20'], 300), ok(['2001:db8::20'], 240), ok(['2001:db8::20'], 19)],
  ['www.example.com', 'CNAME', ok(['example.com']), ['example.com'], ok(['example.com']), ok(['example.com']), ok(['example.com'])],
  ['shop.example.com', 'A', ok(['192.0.2.11'], 1800), ['203.0.113.21'], ok(['203.0.113.21'], 300), ok(['192.0.2.11'], 1412), ok(['203.0.113.21'], 140)],
  ['api.example.com', 'A', ok(['192.0.2.12'], 300), ['203.0.113.22'], ok(['203.0.113.22'], 300), ok(['203.0.113.22'], 66), st('TIMEOUT')],
  ['beta.example.com', 'A', st('NXDOMAIN'), ['203.0.113.30'], ok(['203.0.113.30'], 300), st('NXDOMAIN'), ok(['203.0.113.30'], 300)],
  ['app.example.com', 'A', ok(['192.0.2.13'], 3600), ['203.0.113.23'], ok(['203.0.113.23'], 300), ok(['203.0.113.23'], 151), ok(['198.51.100.77'], 2900)],
  ['cdn.example.com', 'CNAME', ok(['cdn.old-host.example']), ['cdn.new-host.example'], st('NXDOMAIN'), ok(['cdn.old-host.example']), ok(['cdn.old-host.example'])],
  ['dev.example.com', 'A', ok(['192.0.2.14'], 600), ['203.0.113.24'], ok(['203.0.113.24'], 300), st('SERVFAIL'), ok(['203.0.113.24'], 300)],
];
const resolvers = [
  { id: 'auth-1', label: 'New authoritative', address: '192.0.2.53', role: 'authoritative' },
  { id: 'rec-1', label: 'Recursive A', address: '198.51.100.53', role: 'recursive' },
  { id: 'rec-2', label: 'Recursive B', address: '198.51.100.54', role: 'recursive' },
];
const run = {
  title: 'example.com move to new DNS host (sample)',
  sample: true,
  capturedAt: '2026-01-15T09:30:00Z',
  records: rows.map(([name, type, , expected]) => ({ name, type, expected })),
  snapshot: rows.map(([name, type, answer]) => ({ name, type, answer })),
  resolvers,
  observations: rows.flatMap(([name, type, , , ...answers]) => answers.map((answer, i) => ({ name, type, resolver: resolvers[i].id, answer }))),
};
writeFileSync(new URL('../fixtures/sample-cutover.json', import.meta.url), JSON.stringify(run, null, 2) + '\n');
