# DNS cutover report: example.com move to new DNS host (sample)

> Sample data. Every name and address below is a reserved example value (RFC 2606, RFC 5737, RFC 3849).

- Captured: 2026-01-15T09:30:00Z
- Readiness: **BLOCKED**. Blocked: a record is wrong at the source, a resolver disagrees, or a zone check fails. Fix before announcing the cutover.
- Records: 9 (ok 3, waiting 3, failing 3)

## Resolvers

- New authoritative: authoritative, 192.0.2.53
- Recursive A: recursive, 198.51.100.53
- Recursive B: recursive, 198.51.100.54

## Propagation matrix

| Record | Snapshot | New authoritative | Recursive A | Recursive B | Verdict |
| --- | --- | --- | --- | --- | --- |
| example.com A | 192.0.2.10 (TTL 3600) | 203.0.113.20 (TTL 300) | 203.0.113.20 (TTL 212) | 203.0.113.20 (TTL 87) | Agrees |
| example.com AAAA | 2001:db8::10 (TTL 3600) | 2001:db8::20 (TTL 300) | 2001:db8::20 (TTL 240) | 2001:db8::20 (TTL 19) | Agrees |
| www.example.com CNAME | example.com | example.com | example.com | example.com | Agrees |
| shop.example.com A | 192.0.2.11 (TTL 1800) | 203.0.113.21 (TTL 300) | 192.0.2.11 (TTL 1412) | 203.0.113.21 (TTL 140) | Stale cache |
| api.example.com A | 192.0.2.12 (TTL 300) | 203.0.113.22 (TTL 300) | 203.0.113.22 (TTL 66) | TIMEOUT | Timed out |
| beta.example.com A | NXDOMAIN | 203.0.113.30 (TTL 300) | NXDOMAIN | 203.0.113.30 (TTL 300) | NXDOMAIN cached |
| app.example.com A | 192.0.2.13 (TTL 3600) | 203.0.113.23 (TTL 300) | 203.0.113.23 (TTL 151) | 198.51.100.77 (TTL 2900) | Disagrees |
| cdn.example.com CNAME | cdn.old-host.example | NXDOMAIN | cdn.old-host.example | cdn.old-host.example | Missing at source |
| dev.example.com A | 192.0.2.14 (TTL 600) | 203.0.113.24 (TTL 300) | SERVFAIL | 203.0.113.24 (TTL 300) | SERVFAIL |

## Record findings

- **shop.example.com A**: Stale cache (wait). Recursive A: Still serves the pre-cutover value 192.0.2.11. Clears within 23m 32s. All caches clear within 23m 32s.
- **api.example.com A**: Timed out (wait). Recursive B: No reply before the timeout. Retry before deciding.
- **beta.example.com A**: NXDOMAIN cached (wait). Recursive A: Resolver still caches NXDOMAIN from before the name existed. It clears after the zone SOA negative TTL.
- **app.example.com A**: Disagrees (fail). Recursive B: Serves 198.51.100.77, which is neither the planned nor the pre-cutover value.
- **cdn.example.com CNAME**: Missing at source (fail). New authoritative: The authoritative server says the name does not exist. Create it before cutover.
- **dev.example.com A**: SERVFAIL (fail). Recursive A: Resolver returned SERVFAIL. After a nameserver move this usually means a DS record at the registrar that the new provider cannot satisfy.
