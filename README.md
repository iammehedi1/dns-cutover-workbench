# DNS Cutover Workbench

A CLI and browser workbench that plans a DNS cutover around TTLs, checks the new zone before you switch, and tells you which resolvers still hold the old answer.

[![CI](https://github.com/iammehedi1/dns-cutover-workbench/actions/workflows/ci.yml/badge.svg)](https://github.com/iammehedi1/dns-cutover-workbench/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/iammehedi1/dns-cutover-workbench)](https://github.com/iammehedi1/dns-cutover-workbench/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

![Workbench: four synthetic scenarios, a log-scale cutover clock, the propagation matrix and an inspector with the decoded DNS message](docs/workbench.png)

Live workbench: <https://iammehedi1.github.io/dns-cutover-workbench/> (synthetic scenarios; the page sends no DNS queries).

## Why

A site move is mostly waiting. The hard questions are about time and about records nobody looked at:

- When is it safe to switch, given the TTLs that were live yesterday, not the ones set an hour ago?
- Which resolvers still serve the old IP, and for how long?
- Does the new zone still have the MX, SPF, DMARC, DKIM and CAA records? Will the new sending IP pass SPF?
- Moving DNS providers with DNSSEC on: does the DS at the registrar match a key the new provider serves, or will validating resolvers return SERVFAIL?

`dig` answers one of these per command. This tool answers all of them for a plan file, with exit codes a script or CI job can wait on.

## Quick start

Node.js 22 or newer. No runtime dependencies.

```sh
npm ci && npm run build
node dist/src/cli.js simulate --list                       # offline scenarios
node dist/src/cli.js simulate --scenario ns-move-dnssec    # exits 3: stale DS
node dist/src/cli.js plan --plan examples/plan.example.json --snapshot examples/snapshot.example.json
```

Against real servers (only with `--live`, only to the servers you name):

```sh
node dist/src/cli.js snapshot --live --plan plan.json --auth <old-ns-ip> --out snapshot.json
node dist/src/cli.js compare  --live --plan plan.json --snapshot snapshot.json \
  --auth auto --doh cloudflare,google,quad9 --save-run run.json
node dist/src/cli.js https    --live --plan plan.json --host www.example.com --connect 203.0.113.20
```

Open `run.json` in the workbench with "Open run file"; it stays in your browser.

## Example output

```text
# DNS cutover report: example.org DNS provider move (sample)
- Readiness: **BLOCKED**. Fix before announcing the cutover.
- Zone checks: SOA serials ok, DNSSEC chain FAIL, Mail impact ok, CAA ok

| Record        | Snapshot          | New ns1           | Public resolver A | Public resolver B         | Verdict  |
| example.org A | 192.0.2.40 (3600) | 192.0.2.40 (3600) | SERVFAIL          | 192.0.2.40 (TTL 1989)     | SERVFAIL |
```

Trimmed from `simulate --scenario ns-move-dnssec`; the full golden is in `test/snapshots/ns-move-dnssec.md`. Exit codes: `0` ready, `2` waiting for caches, `3` blocked, `1` usage error.

## How it works

```mermaid
flowchart LR
  plan[plan.json] --> q[Query layer]
  q -->|UDP, TC to TCP| auth[Authoritative servers]
  q -->|RFC 8484 DoH| doh[Cloudflare, Google, Quad9]
  auth --> wire[DNS wire codec]
  doh --> wire
  wire --> run[run.json]
  sim[Cache simulator] --> wire
  run --> analyze[Verdicts + zone checks]
  analyze --> planner[TTL planner]
  analyze --> out[Markdown / JSON / exit code]
  analyze --> web[Workbench, same code bundled]
```

- **Wire codec**: a TypeScript RFC 1035 encoder and decoder (name compression with loop protection, EDNS0 with the DO bit, RFC 3597 unknown types). UDP, TCP and DoH answers all go through it, and so do the simulator's answers.
- **Transports**: UDP with ID and question matching, retry over TCP on truncation, DoH GET with `application/dns-message`. A canary query to `192.0.2.1` detects networks that intercept port 53.
- **Analysis**: per-record verdicts (agrees, stale cache, NXDOMAIN cached, missing at source, SERVFAIL, timeout), then zone checks and the planner.
- **Simulator**: deterministic resolver caches with TTL floors, delegation switchover, validating resolvers and a lagging secondary. The workbench and the golden tests use it; nothing in it touches the network.

## Features

| Area | What it checks |
| --- | --- |
| Records | A, AAAA, CNAME, MX, TXT, NS, SOA, CAA, DS, DNSKEY (RRSIG decoded) |
| SOA | Serial on every authoritative server (RFC 1982 arithmetic), AA flag, lame servers, negative TTL |
| DNSSEC | DS at the parent vs DNSKEY at the child: key tag and digest (SHA-1/256/384); warns when the move breaks the chain |
| Mail | MX changes, SPF syntax, multiple SPF, 10-lookup limit, whether new sending IPs are covered, DMARC, DKIM selectors |
| CAA | Whether the new host's CA may issue; unknown critical tags |
| Planner | Lower-TTL schedule, earliest safe switch, resolver TTL floors, NS and parent TTLs, DS removal, decommission time |
| HTTPS | SNI connect to each new IP like `curl --resolve`: status, certificate SANs, expiry, chain validation |
| Output | Markdown, JSON, saved runs, CI exit codes |

## Test matrix

| Check | Where | Command |
| --- | --- | --- |
| Typecheck + 63 unit tests (codec vectors, 20k-case fuzz, loopback UDP/TCP/DoH/HTTPS servers) | local, CI | `npm test` |
| CLI goldens and exit codes | local, CI | see `.github/workflows/ci.yml` |
| Browser flow, 1440x900 and 390x844, keyboard | local, CI | `npm run test:e2e` |

Live resolver behaviour is tested against local mock servers. The CI runner does not query public resolvers yet.

## Compared with other tools

- **`dig` / `kdig`**: exact and scriptable, one query at a time. This tool runs the whole plan and keeps the before snapshot to compare against.
- **DNSViz**: far deeper DNSSEC analysis. This tool only checks the DS-to-DNSKEY link that a provider move breaks.
- **Web propagation checkers**: many vantage points, but you cannot pick the servers, save the run or use the result in CI.

## Limits and safety

- No network access unless you pass `--live`. Then it queries only the IPs and DoH providers you name.
- It reads; it never changes DNS or registrar settings.
- It checks the DS-to-DNSKEY link, not RRSIG validity over the whole zone.
- Resolver caches you cannot see (other ISPs, browsers, OS caches) are not covered. The simulator models them; it does not measure them.
- The workbench scenarios are synthetic and use reserved names (RFC 2606) and documentation addresses (RFC 5737, RFC 3849).

## Related tools

- [wp-migration-verify](https://github.com/iammehedi1/wp-migration-verify): Read-only comparison of WordPress source and target data before and after DNS moves; use it to prove a migrated site lost nothing before running the cutover plan.
- [request-path-inspector](https://github.com/iammehedi1/request-path-inspector): DevTools panel that names cache layers and redirect chains; use it after the DNS switch to see what each hop does to a request and why a cold load differs from a warm one.
- [nginx-wp-lint](https://github.com/iammehedi1/nginx-wp-lint): WordPress-aware nginx config linter; use it to validate the new origin's nginx config before pointing DNS at it.
- [edge-log-triage](https://github.com/iammehedi1/edge-log-triage): Turns edge and access logs into WordPress attack findings and reviewed rules; use it when traffic during or after cutover needs log triage.
- [incident-timeline](https://github.com/iammehedi1/incident-timeline): Builds a UTC incident timeline and exports status updates and postmortems; use it if a cutover goes wrong and needs a reviewable record.

## License

MIT. Fonts: Public Sans and JetBrains Mono, SIL OFL 1.1 (licences in `web/fonts/`).
