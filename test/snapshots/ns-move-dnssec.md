# DNS cutover report: example.org DNS provider move (sample)

> Sample data. Every name and address below is a reserved example value (RFC 2606, RFC 5737, RFC 3849).

- Captured: 2026-03-11T14:00:00Z
- Zone: example.org
- Readiness: **BLOCKED**. Blocked: a record is wrong at the source, a resolver disagrees, or a zone check fails. Fix before announcing the cutover.
- Records: 3 (ok 0, waiting 0, failing 3)
- Zone checks: SOA serials ok, DNSSEC chain FAIL, Mail impact ok, CAA (certificate issuance) ok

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
| example.org NS | ns1.old-dns.example, ns2.old-dns.example (TTL 86400) | ns1.new-dns.example, ns2.new-dns.example (TTL 86400) | ns1.new-dns.example, ns2.new-dns.example (TTL 86400) | SERVFAIL | ns1.new-dns.example, ns2.new-dns.example (TTL 56422) | SERVFAIL | ns1.new-dns.example, ns2.new-dns.example (TTL 63820) | SERVFAIL |
| example.org A | 192.0.2.40 (TTL 3600) | 192.0.2.40 (TTL 3600) | 192.0.2.40 (TTL 3600) | SERVFAIL | 192.0.2.40 (TTL 1989) | SERVFAIL | 192.0.2.40 (TTL 2966) | SERVFAIL |
| www.example.org CNAME | example.org (TTL 3600) | example.org (TTL 3600) | example.org (TTL 3600) | SERVFAIL | example.org (TTL 1165) | SERVFAIL | example.org (TTL 906) | SERVFAIL |

## Record findings

- **example.org NS**: SERVFAIL (fail). Public resolver A: Resolver returned SERVFAIL. After a nameserver move this usually means a DS record at the registrar that the new provider cannot satisfy.
- **example.org A**: SERVFAIL (fail). Public resolver A: Resolver returned SERVFAIL. After a nameserver move this usually means a DS record at the registrar that the new provider cannot satisfy.
- **www.example.org CNAME**: SERVFAIL (fail). Public resolver A: Resolver returned SERVFAIL. After a nameserver move this usually means a DS record at the registrar that the new provider cannot satisfy.

## SOA serials: ok

All 2 authoritative servers serve serial 2026031002 with the AA flag.

- info: Negative-cache TTL is 30m (min of SOA minimum 1800 and SOA TTL 3600). A name created now may stay NXDOMAIN that long at resolvers that already asked.

## DNSSEC chain: FAIL

The chain of trust breaks at the new provider.

- FAIL: The parent publishes DS but the new provider serves no DNSKEY. Validating resolvers will return SERVFAIL for the whole zone once they follow the new delegation. The DS answer had 7h 4m left in cache.
- info: DS 35935 (ECDSAP256SHA256, digest type 2) matches no new DNSKEY; it authenticates the old provider's key.
- info: Fix before changing NS: either add a DS for the new provider's KSK at the registrar and wait for the DS TTL (multi-signer, RFC 8901), or remove the DS, wait for its TTL to expire everywhere, move, then re-sign and add the new DS.

## Mail impact: ok

MX, SPF, DMARC and DKIM carry over unchanged.


## CAA (certificate issuance): ok

CAA checked at the zone apex.

- ok: No CAA records: any CA may issue.

## Cutover plan

- Switch at: 2026-03-10T14:00:00Z (BEFORE the earliest safe time)
- Earliest safe switch: 2026-03-11T14:00:00Z
- Caches converged by: 2026-03-12T14:00:00Z
- Old provider can stop serving after: 2026-03-12T14:10:00Z
- Longest old TTL of a changed record: 0s; low TTL: 5m
- Warning: The requested switch is 24h before the earliest safe time (2026-03-11T14:00:00Z, when the removed DS has expired from resolver caches). Resolvers can serve the old answer for up to 0s after the switch.

| When | UTC | Step | Detail |
| --- | --- | --- | --- |
| T-1h | 2026-03-10T13:00:00Z | Snapshot the current provider | Record every planned name from the old authoritative servers. Stale-cache detection and the mail diff compare against it. `dns-cutover snapshot --live --plan plan.json --auth <old-ns-ip> --out snapshot.json` |
| T-1h | 2026-03-10T13:00:00Z | Remove the DS record at the registrar | The new provider cannot validate against the current DS. Remove it (or add the new provider's DS alongside it) before moving NS. |
| T-1h | 2026-03-10T13:00:00Z | Load the zone at the new provider and verify it | Every new nameserver must answer with the AA flag, the same SOA serial and the planned values before the registrar change. `dns-cutover compare --live --plan plan.json --auth <new-ns-ips> --snapshot snapshot.json` |
| T | 2026-03-10T14:00:00Z | Change the nameservers at the registrar | Resolvers keep using the old delegation for up to 2d (parent NS TTL). Until then the old provider must serve the same data. |
| T+1m | 2026-03-10T14:01:00Z | First propagation check | Authoritative servers must already serve the plan. Recursive waits are expected until convergence; failures are not. `dns-cutover compare --live --plan plan.json --snapshot snapshot.json --auth <new-ns-ip> --doh cloudflare,google,quad9` |
| T+24h | 2026-03-11T14:00:00Z | DS gone from caches | DS TTL 24h plus up to 1 h for the registry to publish. Check that recursive resolvers return no DS before switching. `dns-cutover compare --live --plan plan.json --auth <new-ns-ip> --doh cloudflare,google,quad9` |
| T+2d | 2026-03-12T14:00:00Z | Caches converged | Every cache that respects TTLs has the new answer. The compare run should exit 0 (ready). |
| T+2d | 2026-03-12T14:00:00Z | Sign at the new provider and publish its DS | Once no resolver uses the old delegation, enable DNSSEC at the new provider and add its DS at the registrar. |
| T+2d | 2026-03-12T14:10:00Z | Old provider may stop serving the zone | Until then, make every DNS edit at both providers. Parent NS TTL 2d plus the longest record TTL. |
