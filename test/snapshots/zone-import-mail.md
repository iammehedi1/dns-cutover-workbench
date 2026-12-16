# DNS cutover report: store.example host and DNS move (sample)

> Sample data. Every name and address below is a reserved example value (RFC 2606, RFC 5737, RFC 3849).

- Captured: 2026-03-10T15:00:00Z
- Zone: store.example
- Readiness: **BLOCKED**. Blocked: a record is wrong at the source, a resolver disagrees, or a zone check fails. Fix before announcing the cutover.
- Records: 3 (ok 2, waiting 1, failing 0)
- Zone checks: SOA serials ok, DNSSEC chain ok, Mail impact FAIL, CAA (certificate issuance) FAIL

## Resolvers

- New ns1: authoritative, simulated, 203.0.113.53
- New ns2: authoritative, simulated, 203.0.113.54
- Public resolver A: recursive, simulated
- Public resolver B: recursive, simulated
- Public resolver C: recursive, simulated
- ISP resolver (600 s floor): recursive, simulated

## Propagation matrix

| Record | Snapshot | New ns1 | New ns2 | Public resolver A | Public resolver B | Public resolver C | ISP resolver (600 s floor) | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| store.example NS | ns1.old-dns.example, ns2.old-dns.example (TTL 86400) | ns1.new-dns.example, ns2.new-dns.example (TTL 86400) | ns1.new-dns.example, ns2.new-dns.example (TTL 86400) | ns1.old-dns.example, ns2.old-dns.example (TTL 32344) | ns1.old-dns.example, ns2.old-dns.example (TTL 23210) | ns1.old-dns.example, ns2.old-dns.example (TTL 3325) | ns1.old-dns.example, ns2.old-dns.example (TTL 4042) | Stale cache |
| store.example A | 192.0.2.50 (TTL 300) | 203.0.113.50 (TTL 300) | 203.0.113.50 (TTL 300) | 203.0.113.50 (TTL 133) | 203.0.113.50 (TTL 83) | 203.0.113.50 (TTL 274) | 203.0.113.50 (TTL 229) | Agrees |
| www.store.example CNAME | store.example (TTL 300) | store.example (TTL 300) | store.example (TTL 300) | store.example (TTL 300) | store.example (TTL 108) | store.example (TTL 12) | store.example (TTL 350) | Agrees |

## Record findings

- **store.example NS**: Stale cache (wait). Public resolver A: Still serves the pre-cutover value ns1.old-dns.example, ns2.old-dns.example. Clears within 8h 59m. All caches clear within 8h 59m.

## SOA serials: ok

All 2 authoritative servers serve serial 2026031001 with the AA flag.

- info: Negative-cache TTL is 15m (min of SOA minimum 900 and SOA TTL 3600). A name created now may stay NXDOMAIN that long at resolvers that already asked.

## DNSSEC chain: ok

No DS at the parent and no DNSKEY at the new provider: unsigned, nothing to break.


## Mail impact: FAIL

Mail delivery or authentication breaks with this cutover.

- FAIL: New sending IP 203.0.113.50 is not authorized by SPF (matches -all). Mail the site sends from the new server (for example WordPress through PHP mail) will fail SPF.
- FAIL: The DMARC record is missing at the new provider (before: p=reject).
- FAIL: DKIM selector "s1" is missing at the new provider. Signed mail will fail DKIM.

## CAA (certificate issuance): FAIL

CAA blocks certificate issuance for the new host.

- WARN: CAA changes from (none) to 0 issue "digicert.com".
- info: CAs allowed to issue: digicert.com.
- FAIL: letsencrypt.org is not allowed by CAA. The new host cannot issue its certificate until CAA includes issue "letsencrypt.org".

## Cutover plan

- Switch at: 2026-03-10T14:00:00Z
- Earliest safe switch: 2026-03-10T13:00:00Z
- Caches converged by: 2026-03-12T14:00:00Z
- Old provider can stop serving after: 2026-03-12T14:10:00Z
- Longest old TTL of a changed record: 5m; low TTL: 5m

| When | UTC | Step | Detail |
| --- | --- | --- | --- |
| T-1h | 2026-03-10T13:00:00Z | Snapshot the current provider | Record every planned name from the old authoritative servers. Stale-cache detection and the mail diff compare against it. `dns-cutover snapshot --live --plan plan.json --auth <old-ns-ip> --out snapshot.json` |
| T-1h | 2026-03-10T13:00:00Z | Load the zone at the new provider and verify it | Every new nameserver must answer with the AA flag, the same SOA serial and the planned values before the registrar change. `dns-cutover compare --live --plan plan.json --auth <new-ns-ips> --snapshot snapshot.json` |
| T | 2026-03-10T14:00:00Z | Change the nameservers at the registrar | Resolvers keep using the old delegation for up to 2d (parent NS TTL). Until then the old provider must serve the same data. |
| T+1m | 2026-03-10T14:01:00Z | First propagation check | Authoritative servers must already serve the plan. Recursive waits are expected until convergence; failures are not. `dns-cutover compare --live --plan plan.json --snapshot snapshot.json --auth <new-ns-ip> --doh cloudflare,google,quad9` |
| T+2d | 2026-03-12T14:00:00Z | Caches converged | Every cache that respects TTLs has the new answer. The compare run should exit 0 (ready). |
| T+2d | 2026-03-12T14:10:00Z | Old provider may stop serving the zone | Until then, make every DNS edit at both providers. Parent NS TTL 2d plus the longest record TTL. |
