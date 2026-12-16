# DNS cutover report: example.net web server move without lowering TTLs (sample)

> Sample data. Every name and address below is a reserved example value (RFC 2606, RFC 5737, RFC 3849).

- Captured: 2026-03-10T16:00:00Z
- Zone: example.net
- Readiness: **WAITING**. Waiting: no hard failures, but some resolvers still hold cached answers, timed out, or a secondary is behind.
- Records: 3 (ok 1, waiting 2, failing 0)
- Zone checks: SOA serials ok, DNSSEC chain ok, Mail impact ok, CAA (certificate issuance) ok

## Resolvers

- ns1 (authoritative): authoritative, simulated, 198.51.100.53
- ns2 (authoritative): authoritative, simulated, 198.51.100.54
- Public resolver A: recursive, simulated
- Public resolver B: recursive, simulated
- Public resolver C: recursive, simulated
- ISP resolver (600 s floor): recursive, simulated

## Propagation matrix

| Record | Snapshot | ns1 (authoritative) | ns2 (authoritative) | Public resolver A | Public resolver B | Public resolver C | ISP resolver (600 s floor) | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| example.net A | 192.0.2.30 (TTL 86400) | 203.0.113.30 (TTL 86400) | 203.0.113.30 (TTL 86400) | 192.0.2.30 (TTL 20374) | 192.0.2.30 (TTL 18006) | 192.0.2.30 (TTL 52678) | 192.0.2.30 (TTL 74590) | Stale cache |
| www.example.net CNAME | example.net (TTL 86400) | example.net (TTL 86400) | example.net (TTL 86400) | example.net (TTL 78754) | example.net (TTL 2386) | example.net (TTL 26345) | example.net (TTL 37534) | Agrees |
| shop.example.net A | 192.0.2.31 (TTL 86400) | 203.0.113.31 (TTL 86400) | 203.0.113.31 (TTL 86400) | 192.0.2.31 (TTL 56099) | 192.0.2.31 (TTL 3799) | 192.0.2.31 (TTL 12191) | 192.0.2.31 (TTL 14634) | Stale cache |

## Record findings

- **example.net A**: Stale cache (wait). Public resolver A: Still serves the pre-cutover value 192.0.2.30. Clears within 5h 39m. All caches clear within 20h 43m.
- **shop.example.net A**: Stale cache (wait). Public resolver A: Still serves the pre-cutover value 192.0.2.31. Clears within 15h 34m. All caches clear within 15h 34m.

## SOA serials: ok

All 2 authoritative servers serve serial 2026031001 with the AA flag.

- info: Negative-cache TTL is 1h (min of SOA minimum 3600 and SOA TTL 3600). A name created now may stay NXDOMAIN that long at resolvers that already asked.

## DNSSEC chain: ok

No DS at the parent and no DNSKEY at the new provider: unsigned, nothing to break.


## Mail impact: ok

MX, SPF, DMARC and DKIM carry over unchanged.


## CAA (certificate issuance): ok

CAA checked at the zone apex.

- ok: No CAA records: any CA may issue.

## Cutover plan

- Switch at: 2026-03-10T14:00:00Z
- Earliest safe switch: 2026-03-10T12:00:00Z
- Caches converged by: 2026-03-11T14:00:00Z
- Longest old TTL of a changed record: 24h; low TTL: 5m
- Warning: TTLs stay at up to 24h, so resolvers can serve the old answer that long after the switch. Lowering them to 300 s at least 24h before the switch would make it converge within 10m.

| When | UTC | Step | Detail |
| --- | --- | --- | --- |
| T-2h | 2026-03-10T12:00:00Z | Snapshot the current provider | Record every planned name from the old authoritative servers. Stale-cache detection and the mail diff compare against it. `dns-cutover snapshot --live --plan plan.json --auth <old-ns-ip> --out snapshot.json` |
| T | 2026-03-10T14:00:00Z | Switch the records | Update 2 changed records at the provider. |
| T+1m | 2026-03-10T14:01:00Z | First propagation check | Authoritative servers must already serve the plan. Recursive waits are expected until convergence; failures are not. `dns-cutover compare --live --plan plan.json --snapshot snapshot.json --auth <new-ns-ip> --doh cloudflare,google,quad9` |
| T+24h | 2026-03-11T14:00:00Z | Caches converged | Every cache that respects TTLs has the new answer. The compare run should exit 0 (ready). |
