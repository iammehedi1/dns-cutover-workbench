# Release notes

## 0.2.1 (2026-12-17)

Audit and hardening fixes. No new features or dependencies.

- Fix CLI stdout truncation: large reports were cut off at the pipe buffer because the process exited explicitly instead of setting the exit code.
- Fix SPF coverage: malformed CIDR prefixes, out-of-range prefix lengths and mismatched IPv4/IPv6 families no longer authorize a sending IP.
- Fix DoH response validation: reject answers whose question type does not match the query; keep query strings in custom DoH URLs; reject malformed `--doh` URLs and prototype-property names as usage errors.
- Fix CLI input handling: reject empty `--auth`/`--doh` lists, validate snapshot files before `plan`/`compare`, wrap `plan --run` read errors as usage errors, and reject spaces/control characters in `--path` and control characters in plan/run names.
- Fix run-file validation: reject non-string `zone`/`capturedAt`, invalid status/answer fields, malformed observation and snapshot entries, and non-parseable `capturedAt` values with actionable errors.
- Fix analysis output: malformed SOA values report a failure instead of `NaN`, and `clearsIn` is omitted when another recursive resolver timed out instead of claiming all caches clear.
- Fix planner warning: the early-switch warning for a nameserver move now uses the parent NS TTL instead of reporting `0s`. The `ns-move-dnssec` golden reflects this corrected warning.
- Fix DNS name encoding for astral-plane Unicode characters in `nameToLabels` (UTF-8 instead of replacement characters).
- Fix the local dev server: malformed percent-encoding returns HTTP 400 instead of crashing the process.
- Fix workbench time display: UTC timestamps keep seconds and convert timezone offsets; removed the claim that CI publishes a live run, and renamed the button to "Load live run".

### Checks run locally (macOS, Node 24)

| Check | Command | Result |
| --- | --- | --- |
| Typecheck | `npm run typecheck` | pass |
| Typecheck + unit tests | `npm test` | 63 pass, 0 fail |
| Site build | `npm run build` | Built site/ |
| Browser flow, 1440x900 and 390x844, keyboard on desktop | `npm run test:e2e` | 17 pass, 1 skipped |

No live DNS or HTTPS queries were run locally for this pass; transports are tested against loopback servers. The GitHub Actions workflows were not run from this working tree.

## 0.2.0 (2026-12-16)

Rebuilt core and a new workbench.

- DNS wire codec in TypeScript (RFC 1035 compression, EDNS0, RFC 3597), used by UDP, TCP fallback, DoH (RFC 8484) and the simulator.
- Records: A, AAAA, CNAME, MX, TXT, NS, SOA, CAA, DS, DNSKEY. Zone checks: SOA serials and AA flag, DNSSEC DS-to-DNSKEY (key tag and digest), mail impact (MX, SPF, DMARC, DKIM, new sending IPs), CAA.
- TTL-aware planner (`plan`): lowering schedule, earliest safe switch, resolver TTL floors, NS and DS steps.
- DoH propagation matrix (`compare --doh cloudflare,google,quad9`), `discover`, per-IP `https` check.
- Deterministic cache simulator with four synthetic scenarios (`simulate`).
- Workbench: log-scale cutover clock, propagation matrix with keyboard navigation, inspector with the decoded DNS message, zone checks, schedule, report downloads.

### Tested commit

The release tag's commit. CI run URL is on the release page.

### Checks run locally (macOS, Node 24)

| Check | Command | Result |
| --- | --- | --- |
| Typecheck + unit tests | `npm test` | 54 pass, 0 fail |
| Browser flow, 1440x900 and 390x844, keyboard on desktop | `npm run test:e2e` | 15 pass, 1 skipped |
| CLI goldens and exit codes | `simulate --scenario <id>` vs `test/snapshots/` | match |
| Design detector on the rendered page | `impeccable detect` | remaining: `--` CLI flags counted as dashes, small 4px gaps inside table cells |

### Checks run in CI

`npm test`, site build, CLI goldens (`report` exit 3, `simulate --scenario ns-move-dnssec` exit 3), Playwright flow. No live DNS queries run in CI in this release.

### Not verified

- Live UDP answers from this build machine: its network intercepts port 53. Transports are tested against local loopback servers.

## 0.1.0 (2026-12-09)

First public release.

- CLI: `snapshot`, `compare` and `report` for A, AAAA and CNAME, with per-record verdicts, TTLs and readiness (ready, waiting, blocked).
- CLI: read-only `https` destination check for hosts listed in the plan.
- Markdown and JSON report export, from the CLI and from the browser.
- Static demo on GitHub Pages with a labeled synthetic sample cutover, a side-by-side comparison, and report download.

### Tested commit

`c0d479b2ce68611b3cb980f6a7b50146776e718b`. It fixes the design-hook findings (CSS only) on top of `b7dac84`, which first passed every check. The commit that updates this file changes docs only. CI also runs on it.

### Checks run locally (macOS, Node 23.11)

| Check | Command | Result |
| --- | --- | --- |
| Typecheck + 11 unit tests (agreement, stale, NXDOMAIN, timeout, sample verdicts, value normalization, input validation, `node:dns` error mapping, HTTPS judgement, 2 report snapshots) | `npm test` | 11 pass, 0 fail |
| Site build | `npm run build` | ok |
| Browser flow under `/dns-cutover-workbench/` on 127.0.0.1:10200 (desktop 1440x900, mobile 390x844, keyboard on desktop) | `npm run test:e2e` | 5 pass, 1 skipped (keyboard test runs on desktop only) |
| CLI offline: sample report, missing `--live`, unknown flag, hostname instead of IP | `node dist/src/cli.js report --run fixtures/sample-cutover.json` and similar | expected output and exit codes |
| CLI live DNS (opt-in, real queries) | `snapshot --live` and `compare --live` against the reserved `example.com` | ran, but see note below |
| CLI live HTTPS (opt-in) | `https --live --host example.com --connect <its A record>`; then `--connect 192.0.2.1` | PASS with cert details; FAIL with "No response within 1500 ms", exit 3 |

Note on the live DNS run: the build machine's network intercepts port 53. `dig @192.0.2.1 example.com` got an answer from an address that should not reply. So the live run proved the code path (Resolver, `setServers`, TTLs, report), but not per-server answers. This is listed under known limits in the README.

### Checks run in CI (GitHub Actions, ubuntu-latest, Node 22)

- CI run for the tested commit: https://github.com/iammehedi1/dns-cutover-workbench/actions/runs/48336023983 (success). The earlier run for `b7dac84`: https://github.com/iammehedi1/dns-cutover-workbench/actions/runs/48335042914 (success)
- Steps: `npm ci`, `npm test` (11 pass), `npm run build`, offline CLI smoke test (exit code 3 and output equal to `test/snapshots/sample-report.md`), `npx playwright install --with-deps chromium`, `npm run test:e2e` (5 pass, 1 skipped).
- Pages deploy run: https://github.com/iammehedi1/dns-cutover-workbench/actions/runs/48336024387 (success)

No live DNS or HTTPS lookups run in CI, by design.

### Design review

- `impeccable detect` on the rendered page (local and published): 0 anti-patterns after the fixes.
- Fixed:
  - The skip link and the disabled Clear button lost contrast on hover (4.2:1). Both now stay above 4.5:1.
  - Header and mobile table cells have 12px padding.
  - Prose width is capped at 65ch.
- A script measured the contrast of every visible text element at 1440 and 390 wide. The lowest was 5.88:1.
- Static scan of `web/index.html:76` (`.table-box`) still reports cramped padding. This is a false positive. The table cells inside carry 12px padding, which the static scan cannot see; the rendered scan does not flag it.
- Advisory "em-dash overuse" counts the `--live`, `--save-run` and similar CLI flags in code blocks. These are not prose dashes.

### Publication result

- Repo: https://github.com/iammehedi1/dns-cutover-workbench (public, created from `iammehedi1` after `gh api user -q .login` check)
- Pages: https://iammehedi1.github.io/dns-cutover-workbench/ (build type: workflow)
- Pre-push scrub: the shared-brief `git grep` found only RFC 5737 addresses, `2001:db8::/32`, loopback `127.0.0.1`, and the `id-token: write` Pages permission.

### Verification result (published URL)

- `curl -sSfI` returned 200 for the page, `app.js`, `styles.css`, all four fonts, `sample-report.md` and `sample-report.json`.
- `BASE_URL=https://iammehedi1.github.io/dns-cutover-workbench/ npm run test:e2e` gave 5 pass, 1 skipped. Desktop and mobile: load sample, 9 rows, verdicts, filter, Markdown and JSON download with checked contents, published `sample-report.md` equal to the downloaded report, no horizontal scroll, no failed requests. Desktop keyboard: skip link, load sample with a visible focus ring, download by Enter.
- Screenshots at 1440x900 and 390x844 were reviewed by eye. They are not committed.

### Blockers

None.

### Not verified

- Per-server live DNS answers. The local network intercepts port 53; see the note above.
- Keyboard flow at the mobile size. Touch layout is checked; keyboard runs at desktop size.
- Screen reader output. Semantics were checked in code (table headers, live status region, alert, labels), not with a screen reader.
