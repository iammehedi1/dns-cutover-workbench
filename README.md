# DNS Cutover Workbench

A small Node.js and TypeScript tool for one question during a DNS move: is the cutover done?

It records a pre-cutover snapshot from the old authoritative servers. After the change it asks the new authoritative servers and any recursive resolvers you name. Then it gives each A, AAAA or CNAME record a verdict and exports a Markdown or JSON report.

- Live demo (sample data): https://iammehedi1.github.io/dns-cutover-workbench/
- Release notes and verification: [docs/release-notes.md](docs/release-notes.md)

The demo sends no DNS queries. It loads a labeled, synthetic sample cutover, shows the comparison side by side, and downloads the report. Real lookups run only from the local CLI, and only when you pass `--live`.

## What it checks

For each planned record it compares four things: the snapshot (before), the authoritative answer (now), each recursive resolver's answer (now), and the value the plan expects.

| Verdict | Severity | Meaning |
| --- | --- | --- |
| Agrees | ok | Authoritative matches the plan, and every recursive resolver matches authoritative. |
| Stale cache | wait | A resolver still serves the snapshot value. The report says when it clears, from the resolver's remaining TTL. |
| NXDOMAIN cached | wait | A resolver still caches "does not exist" from before the name was created. |
| Timed out | wait | A resolver did not answer. Retry before deciding. |
| SERVFAIL / Refused / Lookup error | fail | The resolver could not answer. SERVFAIL after a move often means a stale DS record. |
| Disagrees | fail | A resolver serves a value that is neither the new nor the old one. |
| Change not live | fail | Authoritative does not serve the planned value yet. |
| Missing at source | fail | Authoritative returns NXDOMAIN for the name. |

The run is **ready** when every record agrees, **waiting** when the only issues are waits, and **blocked** when anything fails. A broken authoritative answer always wins over recursive answers, because recursive answers mean nothing until the source is right.

## Setup

Requires Node.js 22 or newer.

```sh
npm ci
npm run build      # compiles TypeScript to dist/ and builds the demo into site/
```

## Run real lookups locally

Write a plan with the records and the values they should have after the move. See [examples/plan.example.json](examples/plan.example.json):

```json
{ "title": "example.com move", "records": [{ "name": "www.example.com", "type": "A", "expected": ["203.0.113.20"] }] }
```

Before the change, record a snapshot from the old provider's nameserver:

```sh
node dist/src/cli.js snapshot --live --plan plan.json --auth <old-ns-ip> --out snapshot.json
```

After the change, compare the new nameserver with recursive resolvers:

```sh
node dist/src/cli.js compare --live --plan plan.json --snapshot snapshot.json \
  --auth <new-ns-ip> --recursive <resolver-ip>,<resolver-ip> \
  --save-run run.json --out report.md
```

- `--auth` and `--recursive` take IP addresses only. The tool queries exactly those servers through a `node:dns` `Resolver` with `setServers()`. It never uses the system resolver.
- Without `--live`, `snapshot` and `compare` refuse to run.
- `--format json` writes the JSON report. `--timeout <ms>` sets the per-query timeout (default 3000, one try).
- Exit codes: `0` ready, `2` waiting, `3` blocked, `1` usage or input error. So it can gate a script.
- Open `run.json` in the demo page ("Open run file") to review it side by side. The file stays in the browser.

### HTTPS destination check (read-only)

Before or after the flip, check that the new destination serves the host over HTTPS:

```sh
node dist/src/cli.js https --live --plan plan.json --host www.example.com [--connect <ip>] [--path /]
```

- It sends one `HEAD` request to the IP, with SNI and `Host` set to the host. Nothing is written.
- `--host` must be a record name in the plan. That list is the approved set; any other host is refused.
- `--connect` defaults to the plan's expected A or AAAA value for the host, so you test the new destination before DNS points there.
- It reports HTTP status, `Location`, certificate name match, trust, issuer and days to expiry. It fails on a name mismatch, an untrusted or expired certificate, under 14 days left, HTTP 5xx, or no response. Exit `0` pass, `3` fail.

Offline, a recorded run can be re-rendered any time:

```sh
node dist/src/cli.js report --run fixtures/sample-cutover.json --format md
```

## Tests

```sh
npm test            # typecheck + unit tests with deterministic fixtures + report snapshot tests
npm run test:e2e    # Playwright: sample-to-report flow under /dns-cutover-workbench/, desktop + mobile + keyboard
BASE_URL=https://iammehedi1.github.io/dns-cutover-workbench/ npm run test:e2e   # same flow against the published site
```

- Fixtures in `test/fixtures/` cover agreement, a stale record, NXDOMAIN at the source, and a recursive timeout.
- `fixtures/sample-cutover.json` is the demo run. It holds one record per verdict. `scripts/make-sample.mjs` regenerates it.
- The lookup layer is tested with a fake resolver that raises `node:dns` error codes (ENOTFOUND, ESERVFAIL, ETIMEOUT, EREFUSED, ENODATA). No test touches the network.
- Report snapshots live in `test/snapshots/`. After an intended change: `UPDATE_SNAPSHOTS=1 npm test`.
- `npm run serve` serves `site/` at `http://127.0.0.1:10200/dns-cutover-workbench/`, the same base path as Pages.

## Architecture decisions

- **One pure core.** `src/core.ts` holds the types, the verdict rules and both report renderers. It imports nothing from Node, so the CLI and the browser bundle share it. The demo cannot drift from the CLI.
- **The network sits behind a flag and a lazy import.** `src/resolve.ts` is loaded only after `--live` passes. A recorded run (`CutoverRun` JSON) is the hand-off format between live capture, the report command and the browser.
- **Explicit servers, IPs only.** Hostnames for nameservers would need the system resolver first. That hides which server answered, which is the thing being tested.
- **Opt-in network, everywhere.** `snapshot`, `compare` and `https` all refuse to run without `--live`. The browser demo has no network code at all.
- **Status comes from `node:dns` error codes.** ENOTFOUND is NXDOMAIN, ESERVFAIL is SERVFAIL, ETIMEOUT is a timeout, ENODATA is NOERROR with an empty answer.
- **Deterministic reports.** The report timestamp is the run's capture time, not the render time. The same run always renders the same bytes, which is what makes snapshot tests and the published `sample-report.md` possible.
- **Static demo, relative URLs.** esbuild bundles the browser code and the sample into one `app.js`. All asset paths are relative, so the site works under the `/dns-cutover-workbench/` subpath.

## Known limits

- Only A, AAAA and CNAME. No MX, TXT, NS or DS comparison yet.
- An A or AAAA query to an authoritative server for a name that is a CNAME returns no address. Plan alias names as `CNAME`.
- `node:dns` gives no TTL for CNAME answers, so CNAME cells show no TTL.
- IPv6 values are compared as text after lowercasing. `2001:db8::1` and `2001:0db8::1` count as different.
- The negative-cache time for NXDOMAIN is not read from the SOA. The report says it clears "after the SOA negative TTL" without a number.
- Some networks intercept all port 53 traffic (some VPNs and filtering DNS services). There, every server you name gets answered by the interceptor, and results look identical. The tool cannot detect this. On the build machine, `dig @192.0.2.1` (an address that should not answer) did answer, so live results there were not per-server. Run live checks from a network without DNS interception.
- One query per server and record, one try. A timeout is reported, not retried.
- The HTTPS check is CLI only and checks one host and IP per run. It does not follow redirects.

## Reused ideas

The owner's private DNS Checker and Domain Tools apps were read for ideas only. No code, hostnames or settings were copied.

- Fan out one lookup to several named resolvers and show the answers side by side (their propagation view).
- Use a short per-server timeout, and record a failed server as a result instead of failing the whole run.
- Report the TLS certificate's subject, issuer and expiry next to the DNS answers (their SSL check), here as the HTTPS destination check.

This repo does it differently on purpose: it uses `node:dns` `Resolver` objects instead of shelling out to `dig`. So no user input reaches a shell, and it gets real status codes and TTLs instead of `+short` text.

## License

MIT. See [LICENSE](LICENSE). Bundled fonts are Fira Sans and Fira Code under the SIL Open Font License 1.1 ([web/fonts/](web/fonts/)).
