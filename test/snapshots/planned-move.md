# DNS cutover report: example.com web server move (sample)

> Sample data. Every name and address below is a reserved example value (RFC 2606, RFC 5737, RFC 3849).

- Captured: 2026-03-10T14:04:00Z
- Zone: example.com
- Readiness: **WAITING**. Waiting: no hard failures, but some resolvers still hold cached answers, timed out, or a secondary is behind.
- Records: 5 (ok 1, waiting 4, failing 0)
- Zone checks: SOA serials ok, DNSSEC chain ok, Mail impact WARN, CAA (certificate issuance) ok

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
| example.com A | 192.0.2.10 (TTL 3600) | 203.0.113.20 (TTL 300) | 203.0.113.20 (TTL 300) | 203.0.113.20 (TTL 263) | 192.0.2.10 (TTL 4) | 192.0.2.10 (TTL 25) | 203.0.113.20 (TTL 379) | Stale cache |
| example.com AAAA | 2001:db8::10 (TTL 3600) | 2001:db8::20 (TTL 300) | 2001:db8::20 (TTL 300) | 2001:db8::20 (TTL 251) | 2001:db8::10 (TTL 29) | 2001:db8::20 (TTL 211) | 2001:db8::10 (TTL 50) | Stale cache |
| www.example.com CNAME | example.com (TTL 3600) | example.com (TTL 3600) | example.com (TTL 3600) | example.com (TTL 2113) | example.com (TTL 2739) | example.com (TTL 3494) | example.com (TTL 1922) | Agrees |
| static.example.com A | 192.0.2.11 (TTL 1800) | 203.0.113.21 (TTL 300) | 203.0.113.21 (TTL 300) | 203.0.113.21 (TTL 292) | 203.0.113.21 (TTL 65) | 203.0.113.21 (TTL 285) | 192.0.2.11 (TTL 1) | Stale cache |
| staging.example.com A | NXDOMAIN (neg TTL 3600) | 203.0.113.22 (TTL 300) | 203.0.113.22 (TTL 300) | NXDOMAIN (neg TTL 1676) | NXDOMAIN (neg TTL 1638) | NXDOMAIN (neg TTL 462) | NXDOMAIN (neg TTL 1900) | NXDOMAIN cached |

## Record findings

- **example.com A**: Stale cache (wait). Public resolver B: Still serves the pre-cutover value 192.0.2.10. Clears within 4s. All caches clear within 25s.
- **example.com AAAA**: Stale cache (wait). Public resolver B: Still serves the pre-cutover value 2001:db8::10. Clears within 29s. All caches clear within 50s.
- **static.example.com A**: Stale cache (wait). ISP resolver (600 s floor): Still serves the pre-cutover value 192.0.2.11. Clears within 1s. All caches clear within 1s.
- **staging.example.com A**: NXDOMAIN cached (wait). Public resolver A: Resolver still caches NXDOMAIN from before the name existed. It clears within 27m 56s (SOA negative TTL). All caches clear within 31m 40s.

## SOA serials: ok

All 2 authoritative servers serve serial 2026031001 with the AA flag.

- info: Negative-cache TTL is 1h (min of SOA minimum 3600 and SOA TTL 3600). A name created now may stay NXDOMAIN that long at resolvers that already asked.

## DNSSEC chain: ok

The parent DS authenticates a key the new provider serves. The chain survives the move.

- ok: DS 64591 (ECDSAP256SHA256, digest type 2) matches a DNSKEY the new provider serves; digest verified.

## Mail impact: WARN

Mail records change; review before switching.

- WARN: SPF changes. Added: ip4:203.0.113.20. Removed: ip4:192.0.2.10.
- ok: New sending IP 203.0.113.20 is authorized by SPF (ip4:203.0.113.20).

## CAA (certificate issuance): ok

CAA allows the new host's CA.

- info: CAs allowed to issue: letsencrypt.org.
- ok: letsencrypt.org may issue, so the new host can get a certificate.

## Cutover plan

- Switch at: 2026-03-10T14:00:00Z
- Earliest safe switch: 2026-03-09T15:00:00Z
- Caches converged by: 2026-03-10T14:10:00Z
- Longest old TTL of a changed record: 1h; low TTL: 5m
- Warning: Some resolvers raise TTLs below 600 s to 600 s, so a 300 s TTL behaves like 600 s there.

| When | UTC | Step | Detail |
| --- | --- | --- | --- |
| T-26h | 2026-03-09T12:00:00Z | Snapshot the current provider | Record every planned name from the old authoritative servers. Stale-cache detection and the mail diff compare against it. `dns-cutover snapshot --live --plan plan.json --auth <old-ns-ip> --out snapshot.json` |
| T-26h | 2026-03-09T12:00:00Z | Create 1 new name early | staging.example.com A. A resolver that asked before the name existed caches NXDOMAIN for 1h. Creating them early (at the provider that is live now) avoids that. |
| T-24h | 2026-03-09T14:00:00Z | TTLs lowered to 300 s | 3 records: example.com A (1h), example.com AAAA (1h), static.example.com A (30m). Resolvers that cached them before this keep the old TTL for up to 1h. |
| T-23h | 2026-03-09T15:00:00Z | Earliest safe switch | From here every resolver holds the record for at most 10m, so the switch converges within that. |
| T | 2026-03-10T14:00:00Z | Switch the records | Update 3 changed records at the provider. |
| T+1m | 2026-03-10T14:01:00Z | First propagation check | Authoritative servers must already serve the plan. Recursive waits are expected until convergence; failures are not. `dns-cutover compare --live --plan plan.json --snapshot snapshot.json --auth <new-ns-ip> --doh cloudflare,google,quad9` |
| T+10m | 2026-03-10T14:10:00Z | Caches converged | Every cache that respects TTLs has the new answer. The compare run should exit 0 (ready). |
| T+24h 10m | 2026-03-11T14:10:00Z | Raise TTLs back | Until now a rollback converges within 10m. Raise TTLs once the new host is proven. |
