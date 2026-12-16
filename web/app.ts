// The workbench drives the same core as the CLI: scenarios run through the cache simulator, wire codec, matrix,
// zone checks, planner and report renderer, all bundled into this page. Nothing here sends a DNS query.
import {
  analyze,
  decodeMessage,
  EXIT_CODE,
  formatSeconds,
  offsetLabel,
  parseRun,
  planCutover,
  plannerInputFromRun,
  prepare,
  propagationCurve,
  rcodeName,
  READINESS_TEXT,
  runAt,
  SCENARIOS,
  scenarioById,
  scenarioPlan,
  toJSON,
  toMarkdown,
  typeName,
  VERDICTS,
  wireAt,
  type Answer,
  type Cell,
  type Check,
  type CurvePoint,
  type CutoverPlan,
  type CutoverRun,
  type Prepared,
  type RecordResult,
  type Report,
  type Severity,
} from '../src/core/index.js';

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]!);

const PATHS: Record<string, string> = {
  ok: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
  wait: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
  warn: '<path d="M12 4l9 16H3z"/><path d="M12 10v4M12 17v.01"/>',
  fail: '<path d="M6.5 6.5l11 11M17.5 6.5l-11 11"/>',
  info: '<circle cx="12" cy="12" r="8.5"/><path d="M12 11v5M12 8v.01"/>',
};
const icon = (k: string) => `<svg aria-hidden="true" viewBox="0 0 24 24">${PATHS[k] ?? PATHS.info}</svg>`;
const badge = (k: string, label: string) => `<span class="badge ${k}">${icon(k)}${esc(label)}</span>`;
const SEV_LABEL: Record<string, string> = { ok: 'ok', info: 'info', warn: 'warning', wait: 'waiting', fail: 'failing' };

// ---------- time axis: log scale around T, so 5 minutes and 2 days both get room ----------

const toX = (t: number) => Math.sign(t) * Math.log10(1 + Math.abs(t) / 60);
const fromX = (x: number) => Math.sign(x) * (10 ** Math.abs(x) - 1) * 60;
function snap(t: number): number {
  const a = Math.abs(t);
  const step = a < 600 ? 5 : a < 3600 ? 10 : a < 86400 ? 60 : 300;
  return Math.round(t / step) * step;
}

// ---------- state ----------

type Source = { kind: 'scenario'; id: string } | { kind: 'run'; run: CutoverRun; name: string; live: boolean };

interface State {
  source: Source;
  prepared?: Prepared;
  plan?: CutoverPlan;
  curve: CurvePoint[];
  t: number;
  report?: Report;
  run?: CutoverRun;
  selected?: { row: string; col: string };
  prev: Map<string, string>;
  changed: Set<string>;
}

const state: State = { source: { kind: 'scenario', id: SCENARIOS[0]!.id }, curve: [], t: 0, prev: new Map(), changed: new Set() };
let renderToken = 0;

const range = () => {
  const s = state.prepared?.scenario;
  return s ? { from: s.from, to: s.to } : { from: -3600, to: 3600 };
};
const tToSlider = (t: number) => {
  const { from, to } = range();
  return Math.round(((toX(t) - toX(from)) / (toX(to) - toX(from))) * 1000);
};
const sliderToT = (v: number) => {
  const { from, to } = range();
  return Math.min(to, Math.max(from, snap(fromX(toX(from) + (v / 1000) * (toX(to) - toX(from))))));
};
const pct = (t: number) => (tToSlider(t) / 1000) * 100;

function utc(iso: string): string {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return iso;
  return new Date(ms).toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, '') + ' UTC';
}
function timeAtT(t: number): string {
  const s = state.prepared?.scenario;
  return s ? new Date(Date.parse(s.switchAt) + t * 1000).toISOString() : '';
}

// ---------- sources ----------

function renderSources() {
  const items = SCENARIOS.map((s) => ({ id: s.id, label: SHORT[s.id] ?? s.title }));
  const run = state.source.kind === 'run' ? state.source : undefined;
  if (run) items.push({ id: 'run', label: run.live ? 'Live run' : 'Run file' });
  const current = state.source.kind === 'scenario' ? state.source.id : 'run';
  $('sources').innerHTML = items
    .map((i) => `<label><input type="radio" name="source" value="${i.id}"${i.id === current ? ' checked' : ''}>${esc(i.label)}</label>`)
    .join('');
}
const SHORT: Record<string, string> = {
  'planned-move': 'Planned move',
  'ttl-not-lowered': 'TTLs not lowered',
  'ns-move-dnssec': 'NS move, stale DS',
  'zone-import-mail': 'Zone import gaps',
};

async function loadScenario(id: string, t?: number) {
  const s = scenarioById(id) ?? SCENARIOS[0]!;
  state.source = { kind: 'scenario', id: s.id };
  state.prepared = await prepare(s);
  state.plan = await scenarioPlan(state.prepared);
  const xs = Array.from({ length: 241 }, (_, i) => snap(fromX(toX(s.from) + (i / 240) * (toX(s.to) - toX(s.from)))));
  state.curve = propagationCurve(state.prepared, xs);
  state.t = t !== undefined && t >= s.from && t <= s.to ? t : s.at;
  state.prev = new Map();
  state.selected = undefined;
  $('clock').hidden = false;
  $('load-error').hidden = true;
  renderSources();
  drawChart();
  ($('scrubber') as HTMLInputElement).value = String(tToSlider(state.t));
  await update(true);
}

async function loadRun(run: CutoverRun, name: string, live: boolean) {
  state.source = { kind: 'run', run, name, live };
  state.prepared = undefined;
  state.curve = [];
  state.prev = new Map();
  state.selected = undefined;
  const pre = await analyze(run);
  state.plan = planCutover(plannerInputFromRun(run, pre.checks, { now: run.capturedAt || new Date().toISOString() }));
  state.t = run.capturedAt ? Math.round((Date.parse(run.capturedAt) - Date.parse(state.plan.switchAt)) / 1000) : 0;
  $('clock').hidden = true;
  $('load-error').hidden = true;
  renderSources();
  await update(true);
}

// ---------- update cycle ----------

async function update(full = false) {
  const token = ++renderToken;
  let run: CutoverRun;
  if (state.source.kind === 'scenario') run = runAt(state.prepared!, state.t);
  else run = state.source.run;
  const report = await analyze(run, state.plan);
  if (token !== renderToken) return; // a newer scrub position won
  state.run = run;
  state.report = report;
  // Cells whose verdict changed since the previous position stay outlined until the next move.
  const now = new Map<string, string>();
  for (const r of report.results) for (const c of [...r.authoritative, ...r.recursive]) now.set(`${key(r)}|${c.resolver.id}`, c.verdict);
  state.changed = new Set(full ? [] : [...now].filter(([k, v]) => state.prev.has(k) && state.prev.get(k) !== v).map(([k]) => k));
  state.prev = now;
  if (!state.selected) state.selected = defaultSelection(report);
  renderOverview();
  renderClockState();
  renderMatrix();
  renderInspector();
  renderChecks();
  renderPlan();
  renderExport();
  writeHash();
}

const key = (r: { name: string; type: string }) => `${r.name} ${r.type}`;

function defaultSelection(r: Report): { row: string; col: string } | undefined {
  for (const x of r.results) {
    const bad = [...x.authoritative, ...x.recursive].find((c) => VERDICTS[c.verdict].severity !== 'ok');
    if (bad) return { row: key(x), col: bad.resolver.id };
  }
  const first = r.results[0];
  const col = first?.recursive[0] ?? first?.authoritative[0];
  return first && col ? { row: key(first), col: col.resolver.id } : undefined;
}

// ---------- overview ----------

const SEV_OF: Record<string, Severity> = { ready: 'ok', waiting: 'wait', blocked: 'fail' };

function renderOverview() {
  const r = state.report!;
  const src = state.source;
  const s = state.prepared?.scenario;
  $('run-title').textContent = s ? s.title : r.title;
  $('run-summary').textContent = s
    ? s.summary
    : src.kind === 'run' && src.live
      ? 'Captured with real DNS over HTTPS queries to three public resolvers and UDP queries to the zone\'s own nameservers, for example.com (a domain IANA reserves for documentation).'
      : `Loaded from ${src.kind === 'run' ? src.name : 'a file'}. The analysis below re-runs on your machine; the file is not uploaded.`;
  const notice =
    src.kind === 'scenario'
      ? '<strong>Simulated resolver caches.</strong> Names and addresses are reserved examples, and this page sends no DNS queries. Every verdict, check and schedule comes from the CLI\'s own code, bundled into the page.'
      : src.live
        ? `<strong>Live data.</strong> Captured ${esc(utc(r.generatedAt))}.`
        : `<strong>Your run file.</strong> Captured ${esc(r.generatedAt ? utc(r.generatedAt) : 'at an unknown time')}. It stays in this browser tab.`;
  $('notice').innerHTML = `${icon('info')}<span>${notice}</span>`;
  const sev = SEV_OF[r.readiness]!;
  $('readiness').className = `readiness ${sev}`;
  $('readiness').innerHTML = `${icon(sev)}<span><strong>${r.readiness.toUpperCase()}</strong>${esc(READINESS_TEXT[r.readiness].replace(/^\w+: /, ''))}</span>`;
  const clears = r.results.map((x) => x.clearsIn).filter((x): x is number => x !== undefined);
  const fails = r.checks.filter((c) => c.severity === 'fail').length;
  const facts: [string, string][] = [
    ['Time', s ? `${offsetLabel(state.t)} · ${utc(timeAtT(state.t)).slice(11)}` : utc(r.generatedAt || '')],
    ['Records ok / wait / fail', `${r.counts.ok} / ${r.counts.wait} / ${r.counts.fail}`],
    ['Caches clear within', clears.length ? formatSeconds(Math.max(...clears)) : r.counts.wait ? 'unknown' : 'nothing cached'],
    ['Zone checks failing', `${fails} of ${r.checks.length}`],
    ['CLI exit code', `${EXIT_CODE[r.readiness]} (${r.readiness})`],
    ['Zone', r.zone ?? 'not set'],
  ];
  $('facts').innerHTML = facts.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`).join('');
}

// ---------- clock ----------

function drawChart() {
  const svg = $('chart') as unknown as SVGSVGElement;
  const s = state.prepared!.scenario;
  const W = 1000;
  const H = 220;
  const top = 8;
  const bottom = H - 4;
  const x = (t: number) => (pct(t) / 100) * W;
  const total = (p: CurvePoint) => p.ok + p.wait + p.fail || 1;
  const y = (v: number) => bottom - v * (bottom - top);
  const band = (lo: (p: CurvePoint) => number, hi: (p: CurvePoint) => number) => {
    const upper = state.curve.map((p) => `${x(p.t).toFixed(1)},${y(hi(p) / total(p)).toFixed(1)}`);
    const lower = state.curve.map((p) => `${x(p.t).toFixed(1)},${y(lo(p) / total(p)).toFixed(1)}`).reverse();
    return `M${upper.join('L')}L${lower.join('L')}Z`;
  };
  const ticks = tickSet(s.from, s.to);
  const grid = ticks.map((t) => `<line class="${t === 0 ? 't0' : 'grid'}" x1="${x(t)}" x2="${x(t)}" y1="${top}" y2="${bottom}"/>`).join('');
  const steps = (state.plan?.steps ?? []).filter((st) => st.offset >= s.from && st.offset <= s.to && st.offset !== 0).map((st) => `<line class="step" x1="${x(st.offset)}" x2="${x(st.offset)}" y1="${top}" y2="${bottom}"/>`).join('');
  const keep = svg.querySelectorAll('title, desc');
  svg.innerHTML = '';
  keep.forEach((n) => svg.append(n));
  svg.insertAdjacentHTML(
    'beforeend',
    `<path class="area-ok" d="${band(() => 0, (p) => p.ok)}"/>` +
      `<path class="area-wait" d="${band((p) => p.ok, (p) => p.ok + p.wait)}"/>` +
      `<path class="area-fail" d="${band((p) => p.ok + p.wait, (p) => p.ok + p.wait + p.fail)}"/>` +
      (s.from < 0 ? `<rect class="pre" x="0" y="${top}" width="${x(0)}" height="${bottom - top}"/>` : '') +
      grid +
      steps +
      `<line class="axis-line" x1="0" x2="${W}" y1="${bottom}" y2="${bottom}"/>` +
      `<line class="now" id="now-line" x1="0" x2="0" y1="${top - 6}" y2="${bottom}"/>`,
  );
  $('ticks').innerHTML = ticks.map((t) => `<span class="${t === 0 ? 't0' : ''}" style="left:${pct(t)}%">${t === 0 ? 'T' : offsetLabel(t)}</span>`).join('');
  $('legend').innerHTML = [
    ['ok', 'New answer', 'var(--ok-fill)'],
    ['wait', 'Old answer cached', 'var(--wait-fill)'],
    ['fail', 'Failing', 'var(--fail-fill)'],
  ]
    .map(([k, label, c]) => `<li><i style="background:${c}"></i>${label} <b id="lg-${k}"></b></li>`)
    .join('');
}

let lastTickWidth = 0;
new ResizeObserver(() => {
  const w = $('ticks').clientWidth;
  if (state.prepared && state.source.kind === 'scenario' && w && w !== lastTickWidth) {
    lastTickWidth = w;
    drawChart();
    renderClockState();
  }
}).observe($('ticks'));

function tickSet(from: number, to: number): number[] {
  // about 56 px between labels, whatever the chart width
  const gap = Math.max(7, (56 / Math.max($('ticks').clientWidth, 1)) * 100);
  const cands = [-172800, -86400, -21600, -3600, -600, -60, 0, 60, 600, 3600, 21600, 86400, 172800].filter((t) => t >= from && t <= to);
  // T always gets a tick; other ticks need clearance from every kept one
  const out: number[] = cands.includes(0) ? [0] : [];
  for (const t of cands) if (out.every((o) => Math.abs(pct(t) - pct(o)) >= gap)) out.push(t);
  return out.sort((a, b) => a - b);
}

function nearestCurve(t: number): CurvePoint | undefined {
  return state.curve.reduce<CurvePoint | undefined>((b, p) => (!b || Math.abs(p.t - t) < Math.abs(b.t - t) ? p : b), undefined);
}

function renderClockState() {
  if (state.source.kind !== 'scenario') return;
  const t = state.t;
  const line = $('now-line') as unknown as SVGLineElement | null;
  if (line) {
    const xv = (pct(t) / 100) * 1000;
    line.setAttribute('x1', String(xv));
    line.setAttribute('x2', String(xv));
  }
  const label = `${offsetLabel(t)} · ${utc(timeAtT(t))}`;
  $('scrub-out').textContent = label;
  ($('scrubber') as HTMLInputElement).setAttribute('aria-valuetext', label);
  const p = state.report!;
  let ok = 0;
  let wait = 0;
  let fail = 0;
  for (const r of p.results) for (const c of r.recursive) VERDICTS[c.verdict].severity === 'ok' ? ok++ : VERDICTS[c.verdict].severity === 'wait' ? wait++ : fail++;
  $('lg-ok').textContent = String(ok);
  $('lg-wait').textContent = String(wait);
  $('lg-fail').textContent = String(fail);
  const s = state.prepared!.scenario;
  $('clock-meta').textContent = `${offsetLabel(s.from)} to ${offsetLabel(s.to)} · T = ${utc(s.switchAt)}`;
  const c = nearestCurve(0);
  $('chart-desc').textContent = `Stacked share of record and resolver pairs. At ${offsetLabel(t)}: ${ok} new answer, ${wait} old answer cached, ${fail} failing.${c ? '' : ''}`;
  const steps = state.plan?.steps ?? [];
  const next = steps.find((st) => st.offset > t);
  $('next-step-text').innerHTML = next
    ? `Next scheduled step: <strong>${esc(next.title)}</strong> at <span class="mono">${esc(offsetLabel(next.offset))}</span> (in ${esc(formatSeconds(next.offset - t))}).`
    : 'Every scheduled step is behind this point.';
  ($('prev-step') as HTMLButtonElement).disabled = !steps.some((st) => st.offset < t && st.offset >= s.from);
  ($('next-step') as HTMLButtonElement).disabled = !steps.some((st) => st.offset > t && st.offset <= s.to);
}

// ---------- matrix ----------

function colHeads(r: Report) {
  return [
    { id: 'snapshot', label: 'Snapshot (before)' },
    ...r.resolvers.filter((x) => x.role === 'authoritative').map((x) => ({ id: x.id, label: x.label })),
    ...r.resolvers.filter((x) => x.role === 'recursive').map((x) => ({ id: x.id, label: x.label })),
  ];
}

function answerHTML(a: Answer | undefined): string {
  if (!a) return '<span class="muted">no data</span>';
  if (a.status !== 'NOERROR') {
    const neg = a.status === 'NXDOMAIN' && a.negTtl !== undefined ? `<span class="ttl">neg ${a.negTtl} s left</span>` : '';
    return `<span class="status">${esc(a.status)}</span>${neg}`;
  }
  const vals = a.values.length ? a.values.map((v) => `<span class="val">${esc(v.length > 60 ? v.slice(0, 57) + '...' : v)}</span>`).join('') : '<span class="muted">no records (NODATA)</span>';
  return vals + (a.ttl !== undefined ? `<span class="ttl">TTL ${a.ttl} s</span>` : '');
}

function cellHTML(rowKey: string, col: { id: string; label: string }, a: Answer | undefined, c?: Cell): string {
  const sev = c ? VERDICTS[c.verdict].severity : 'ok';
  const sel = state.selected?.row === rowKey && state.selected.col === col.id;
  const changed = state.changed.has(`${rowKey}|${col.id}`);
  const quiet = !c || sev === 'ok' || ['timeout', 'servfail', 'refused', 'error'].includes(c.verdict);
  const flag = quiet ? '' : `<span class="flag">${esc(VERDICTS[c!.verdict].label)}</span>`;
  const cls = ['cell', c ? sev : 'snap', sel ? 'selected' : '', changed ? 'changed' : ''].join(' ');
  const desc = `${col.label}${changed ? ', changed since the last position' : ''}`;
  return `<td class="${cls}"><button type="button" class="cell-btn" data-row="${esc(rowKey)}" data-col="${esc(col.id)}" tabindex="${sel ? 0 : -1}" aria-pressed="${sel}" aria-label="${esc(`${rowKey}, ${desc}`)}"><span class="cell-label">${esc(col.label)}</span><span>${answerHTML(a)}${flag}</span></button></td>`;
}

function renderMatrix() {
  const r = state.report!;
  const cols = colHeads(r);
  $('thead').innerHTML = ['Record', ...cols.map((c) => c.label)].map((h) => `<th scope="col">${esc(h)}</th>`).join('') + '<th scope="col" class="verdict-cell">Verdict</th>';
  const issuesOnly = (document.querySelector('input[name=filter]:checked') as HTMLInputElement).value === 'issues';
  const rows = r.results.filter((x) => !issuesOnly || x.severity !== 'ok');
  if (state.selected && !rows.some((x) => key(x) === state.selected!.row)) state.selected = rows[0] ? { row: key(rows[0]), col: (rows[0].recursive[0] ?? rows[0].authoritative[0])!.resolver.id } : state.selected;
  $('tbody').innerHTML = rows
    .map((x) => {
      const k = key(x);
      const cells = [cellHTML(k, cols[0]!, x.snapshot), ...[...x.authoritative, ...x.recursive].map((c, i) => cellHTML(k, cols[i + 1]!, c.answer, c))].join('');
      const clears = x.clearsIn !== undefined ? ` All caches clear within ${formatSeconds(x.clearsIn)}.` : '';
      return `<tr class="${x.severity}">
        <th scope="row"><span class="rec">${esc(x.name)}</span><span class="type">${x.type}</span><span class="plan-line">plan: ${esc(x.expected.join(', ') || 'remove')}</span><span class="row-verdict">${badge(x.severity, VERDICTS[x.verdict].label)}</span></th>
        ${cells}
        <td class="verdict-cell"><span class="cell-label">Verdict</span><span>${badge(x.severity, VERDICTS[x.verdict].label)}<span class="note">${esc(x.note + clears)}</span></span></td>
      </tr>`;
    })
    .join('');
  $('empty-filter').hidden = rows.length > 0;
  $('table-box').hidden = rows.length === 0;
  if (!document.querySelector('.cell-btn[tabindex="0"]')) document.querySelector<HTMLElement>('.cell-btn')?.setAttribute('tabindex', '0');
}

function moveFocus(from: HTMLElement, dRow: number, dCol: number) {
  const rows = [...document.querySelectorAll('#tbody tr')];
  const ri = rows.findIndex((tr) => tr.contains(from));
  const cells = (tr: Element) => [...tr.querySelectorAll<HTMLElement>('.cell-btn')];
  const ci = cells(rows[ri]!).indexOf(from);
  const tr = rows[Math.min(rows.length - 1, Math.max(0, ri + dRow))]!;
  const list = cells(tr);
  const target = list[Math.min(list.length - 1, Math.max(0, ci + dCol))];
  if (target) {
    from.setAttribute('tabindex', '-1');
    target.setAttribute('tabindex', '0');
    target.focus();
  }
}

// ---------- inspector ----------

function findCell(): { result: RecordResult; cell?: Cell; col: string; answer?: Answer } | undefined {
  const sel = state.selected;
  const r = state.report;
  if (!sel || !r) return undefined;
  const result = r.results.find((x) => key(x) === sel.row);
  if (!result) return undefined;
  if (sel.col === 'snapshot') return { result, col: 'Snapshot (before)', ...(result.snapshot ? { answer: result.snapshot } : {}) };
  const cell = [...result.authoritative, ...result.recursive].find((c) => c.resolver.id === sel.col);
  return cell ? { result, cell, col: cell.resolver.label, ...(cell.answer ? { answer: cell.answer } : {}) } : undefined;
}

function renderInspector() {
  const f = findCell();
  const body = $('inspector-body');
  if (!f) {
    $('inspector-meta').textContent = '';
    body.innerHTML = '<p class="hint">Select a cell in the matrix to see the answer, its flags and the DNS message behind it.</p>';
    return;
  }
  $('inspector-meta').textContent = `${f.result.name} ${f.result.type}`;
  const a = f.answer;
  const rows: [string, string][] = [];
  if (a) {
    rows.push(['Status', a.status]);
    rows.push(['Values', a.values.length ? a.values.join('\n') : '(none)']);
    if (a.ttl !== undefined) rows.push([f.cell?.resolver.role === 'recursive' ? 'TTL left' : 'TTL', `${a.ttl} s (${formatSeconds(a.ttl)})`]);
    if (a.negTtl !== undefined) rows.push(['Negative TTL', `${a.negTtl} s`]);
    if (a.cname) rows.push(['CNAME chain', a.cname.join(' > ')]);
    if (a.aa !== undefined) rows.push(['AA flag', a.aa ? 'set (authoritative)' : 'clear']);
    if (a.error) rows.push(['Error', a.error]);
  }
  const verdict = f.cell ? `<p class="verdict-note">${badge(VERDICTS[f.cell.verdict].severity, VERDICTS[f.cell.verdict].label)} ${esc(f.cell.note)}</p>` : '<p class="verdict-note muted">The pre-cutover answer, recorded from the old authoritative servers. Stale-cache detection compares against it.</p>';
  const clears = f.result.clearsIn !== undefined ? ` All caches clear within ${formatSeconds(f.result.clearsIn)}.` : '';
  const record = `<div class="row-note"><h3>Record verdict</h3><p class="verdict-note">${badge(f.result.severity, VERDICTS[f.result.verdict].label)} ${esc(f.result.note + clears)}</p></div>`;
  body.innerHTML = `<h3>${esc(f.col)}</h3>${verdict}<dl class="kv">${rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v).replace(/\n/g, '<br>')}</dd>`).join('')}</dl>${record}${wireHTML(f)}`;
}

function wireHTML(f: { result: RecordResult; cell?: Cell }): string {
  if (state.source.kind !== 'scenario' || !f.cell) {
    const why = state.source.kind !== 'scenario' ? 'Run files store decoded answers, not raw bytes.' : 'Select an authoritative or resolver cell to see its bytes.';
    return `<div class="wire"><div class="wire-head"><h3>Wire view</h3></div><p class="hint">${why}</p></div>`;
  }
  const bytes = wireAt(state.prepared!, f.cell.resolver.id, f.result.name, f.result.type, state.t);
  if (!bytes) return '';
  const m = decodeMessage(bytes);
  const fl = m.flags;
  const bit = (on: boolean, label: string) => `<span class="${on ? 'set' : ''}" title="${label} ${on ? 'set' : 'clear'}">${label}</span>`;
  const wide = (span: number, html: string, cls = 'wide') => `<span class="${cls}" style="grid-column: span ${span}">${html}</span>`;
  const nums = Array.from({ length: 16 }, (_, i) => `<span class="n">${i}</span>`).join('');
  const hdr = [
    nums,
    wide(16, `ID <b>0x${m.id.toString(16).padStart(4, '0')}</b>`),
    bit(fl.qr, 'QR'),
    wide(4, `Opcode <b>${fl.opcode}</b>`),
    bit(fl.aa, 'AA'),
    bit(fl.tc, 'TC'),
    bit(fl.rd, 'RD'),
    bit(fl.ra, 'RA'),
    `<span title="Z (reserved)">Z</span>`,
    bit(fl.ad, 'AD'),
    bit(fl.cd, 'CD'),
    wide(4, `RCODE <b>${m.rcode}</b>`, `wide${m.rcode ? ' set' : ''}`),
    wide(16, `QDCOUNT <b>${m.question.length}</b>`),
    wide(16, `ANCOUNT <b>${m.answer.length}</b>`),
    wide(16, `NSCOUNT <b>${m.authority.length}</b>`),
    wide(16, `ARCOUNT <b>${m.additional.length}</b>`),
  ].join('');
  const hex: string[] = [];
  // 8 bytes a row so the dump fits the narrow inspector without scrolling
  for (let i = 0; i < bytes.length; i += 8) {
    const row = Array.from(bytes.subarray(i, i + 8), (b, j) => {
      const h = b.toString(16).padStart(2, '0');
      return i + j < 12 ? `<span class="h">${h}</span>` : h;
    });
    hex.push(`<span class="off">${i.toString(16).padStart(4, '0')}</span>  ${row.join(' ')}`);
  }
  const rr = [
    ...m.question.map((q) => `<li><span class="sec">Q</span>${esc(q.name)} ${esc(typeName(q.type))}</li>`),
    ...m.answer.map((x) => `<li><span class="sec">AN</span>${esc(x.name)} ${x.ttl} ${esc(typeName(x.type))} ${esc(x.data.length > 80 ? x.data.slice(0, 77) + '...' : x.data)}</li>`),
    ...m.authority.map((x) => `<li><span class="sec">NS</span>${esc(x.name)} ${x.ttl} ${esc(typeName(x.type))} ${esc(x.data)}</li>`),
  ].join('');
  return `<div class="wire">
    <div class="wire-head"><h3>Wire view</h3><p class="meta">${bytes.length} bytes · ${esc(rcodeName(m.rcode))}</p></div>
    <p class="hint">The response the simulator encoded for this cell, decoded by the same parser the live UDP and DoH transports use. Header layout per RFC 1035 section 4.1.1; filled bits are set.</p>
    <div class="hdr" role="img" aria-label="${esc(`DNS header: QR ${+fl.qr}, AA ${+fl.aa}, TC ${+fl.tc}, RD ${+fl.rd}, RA ${+fl.ra}, AD ${+fl.ad}, RCODE ${rcodeName(m.rcode)}, ${m.answer.length} answer records, ${m.authority.length} authority records`)}">${hdr}</div>
    <pre class="hex" tabindex="0" aria-label="Hex dump of the response">${hex.join('\n')}</pre>
    <p class="wire-legend"><mark>Highlighted</mark> bytes are the 12-byte header.</p>
    <ul class="rr-list">${rr}</ul>
  </div>`;
}

// ---------- checks, plan, export ----------

function renderChecks() {
  const checks = state.report!.checks;
  $('checks-meta').textContent = checks.length ? `${checks.filter((c) => c.severity === 'fail').length} failing · ${checks.length} run` : '';
  if (!checks.length) {
    $('checks').innerHTML = '<p class="hint">This run has no zone set, so SOA, DNSSEC, mail and CAA checks did not run. Add "zone" to the plan to enable them.</p>';
    return;
  }
  const open = new Set([...document.querySelectorAll<HTMLDetailsElement>('#checks details')].filter((d) => d.open).map((d) => d.dataset.id));
  const first = !document.querySelector('#checks details');
  $('checks').innerHTML = `<div class="checks">${checks.map((c) => checkHTML(c, first ? !['ok', 'info'].includes(c.severity) : open.has(c.id))).join('')}</div>`;
}

function checkHTML(c: Check, open: boolean): string {
  return `<details class="check" data-id="${c.id}"${open ? ' open' : ''}>
    <summary>${badge(c.severity, SEV_LABEL[c.severity]!)}<span><span class="check-title">${esc(c.title)}</span></span><span class="visually-hidden">: </span><span class="check-sum">${esc(c.summary)}</span></summary>
    <ul class="findings">${c.findings.map((f) => `<li>${badge(f.severity, SEV_LABEL[f.severity]!)}<span>${esc(f.text)}</span></li>`).join('') || '<li><span></span><span class="muted">No findings.</span></li>'}</ul>
  </details>`;
}

function renderPlan() {
  const p = state.plan;
  if (!p) return;
  $('plan-meta').textContent = `safe from ${offsetLabel(Math.round((Date.parse(p.earliestSafe) - Date.parse(p.switchAt)) / 1000))} · converged ${offsetLabel(Math.round((Date.parse(p.convergedBy) - Date.parse(p.switchAt)) / 1000))}`;
  $('plan-warnings').innerHTML = p.warnings.map((w) => `<li>${icon('warn').replace('<svg', '<svg width="16" height="16" style="flex:none;margin-top:2px;fill:none;stroke:currentColor;stroke-width:2"')}<span>${esc(w)}</span></li>`).join('');
  const next = p.steps.find((s) => s.offset > state.t);
  $('plan-body').innerHTML = p.steps
    .map((s) => {
      const cls = s.offset <= state.t ? 'done' : s === next ? 'next' : '';
      const cmd = s.command ? `<div class="cmd"><code>${esc(s.command)}</code><button type="button" class="btn copy" data-copy="${esc(s.command)}">Copy</button></div>` : '';
      const tag = cls === 'done' ? '<span class="kind">done at this time</span>' : cls === 'next' ? '<span class="kind">next</span>' : '';
      return `<tr class="${cls}"><td>${esc(offsetLabel(s.offset))}</td><td>${esc(utc(s.at))}</td><td>${esc(s.title)}${tag}</td><td>${esc(s.detail)}${cmd}</td></tr>`;
    })
    .join('');
}

function renderExport() {
  const r = state.report!;
  $('export-meta').textContent = `exit ${EXIT_CODE[r.readiness]} · ${r.readiness}`;
  const details = document.querySelector<HTMLDetailsElement>('.preview')!;
  if (details.open) $('md-preview').textContent = toMarkdown(r);
}

function download(text: string, ext: 'md' | 'json', type: string) {
  const r = state.report!;
  const base = state.source.kind === 'scenario' ? `${state.source.id}-${offsetLabel(state.t).replace(/\s+/g, '')}` : r.title;
  const slug = base.toLowerCase().replace(/[^a-z0-9+-]+/g, '-').replace(/^-|-$/g, '').slice(0, 60) || 'run';
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = `cutover-report-${slug}.${ext}`;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  announce(`Downloaded ${a.download}.`);
}

const announce = (msg: string) => {
  $('status').textContent = msg;
};

// ---------- URL state: #scenario=<id>&t=<seconds> ----------

function writeHash() {
  if (state.source.kind !== 'scenario') return;
  const h = `#scenario=${state.source.id}&t=${state.t}`;
  if (location.hash !== h) history.replaceState(null, '', h);
}

function readHash(): { id?: string; t?: number } {
  const q = new URLSearchParams(location.hash.slice(1));
  const t = Number(q.get('t'));
  return { ...(q.get('scenario') ? { id: q.get('scenario')! } : {}), ...(q.has('t') && Number.isFinite(t) ? { t } : {}) };
}

// ---------- events ----------

function showError(msg: string) {
  $('load-error').textContent = msg;
  $('load-error').hidden = false;
}

$('sources').addEventListener('change', (e) => {
  const v = (e.target as HTMLInputElement).value;
  if (v !== 'run') void loadScenario(v).then(() => announce(`Loaded scenario: ${scenarioById(v)?.title}.`));
});

let pending = false;
$('scrubber').addEventListener('input', (e) => {
  state.t = sliderToT(Number((e.target as HTMLInputElement).value));
  if (pending) return;
  pending = true;
  requestAnimationFrame(() => {
    pending = false;
    void update();
  });
});

function jump(t: number) {
  state.t = t;
  ($('scrubber') as HTMLInputElement).value = String(tToSlider(t));
  void update().then(() => announce(`Time ${offsetLabel(t)}. ${state.report?.readiness}.`));
}
$('at-switch').addEventListener('click', () => jump(0));
$('prev-step').addEventListener('click', () => {
  const s = state.prepared!.scenario;
  const prev = [...(state.plan?.steps ?? [])].reverse().find((st) => st.offset < state.t && st.offset >= s.from);
  if (prev) jump(prev.offset);
});
$('next-step').addEventListener('click', () => {
  const s = state.prepared!.scenario;
  const next = (state.plan?.steps ?? []).find((st) => st.offset > state.t && st.offset <= s.to);
  if (next) jump(next.offset);
});

$('tbody').addEventListener('click', (e) => {
  const btn = (e.target as HTMLElement).closest<HTMLElement>('.cell-btn');
  if (!btn) return;
  state.selected = { row: btn.dataset.row!, col: btn.dataset.col! };
  renderMatrix();
  renderInspector();
  document.querySelector<HTMLElement>(`.cell-btn[data-row="${CSS.escape(btn.dataset.row!)}"][data-col="${CSS.escape(btn.dataset.col!)}"]`)?.focus();
});
$('tbody').addEventListener('keydown', (e) => {
  const btn = (e.target as HTMLElement).closest<HTMLElement>('.cell-btn');
  if (!btn) return;
  const d = ({ ArrowUp: [-1, 0], ArrowDown: [1, 0], ArrowLeft: [0, -1], ArrowRight: [0, 1] } as Record<string, [number, number]>)[e.key];
  if (d) {
    e.preventDefault();
    moveFocus(btn, d[0], d[1]);
  }
});
document.querySelectorAll('input[name=filter]').forEach((el) =>
  el.addEventListener('change', () => {
    renderMatrix();
    renderInspector();
  }),
);

$('plan-body').addEventListener('click', async (e) => {
  const b = (e.target as HTMLElement).closest<HTMLButtonElement>('[data-copy]');
  if (!b) return;
  try {
    await navigator.clipboard.writeText(b.dataset.copy!);
    b.textContent = 'Copied';
    announce('Command copied.');
  } catch {
    b.textContent = 'Copy failed';
    announce('Could not copy; select the command text instead.');
  }
  setTimeout(() => (b.textContent = 'Copy'), 1500);
});

document.querySelector('.preview')!.addEventListener('toggle', () => renderExport());
$('dl-md').addEventListener('click', () => download(toMarkdown(state.report!), 'md', 'text/markdown'));
$('dl-json').addEventListener('click', () => download(toJSON(state.report!), 'json', 'application/json'));

$('run-file').addEventListener('change', async (e) => {
  const input = e.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = '';
  if (!file) return;
  try {
    if (file.size > 20 * 1024 * 1024) throw new Error('The file is larger than 20 MB.');
    await loadRun(parseRun(await file.text()), file.name, false);
    announce(`Loaded ${file.name}.`);
  } catch (err) {
    showError(`Could not load ${file.name}: ${(err as Error).message} Use a run file written by the CLI with --save-run.`);
  }
});

$('load-live').addEventListener('click', async () => {
  const b = $('load-live') as HTMLButtonElement;
  b.setAttribute('aria-busy', 'true');
  b.disabled = true;
  b.textContent = 'Loading live run';
  try {
    const res = await fetch('live/example-com-run.json', { cache: 'no-cache' });
    if (!res.ok) throw new Error(res.status === 404 ? 'This build has no live run. Run the CLI with --live and open the saved run file instead.' : `HTTP ${res.status}.`);
    await loadRun(parseRun(await res.text()), 'Live run', true);
    announce('Loaded the live run for example.com.');
  } catch (err) {
    showError(`Could not load the live run: ${(err as Error).message}`);
  } finally {
    b.removeAttribute('aria-busy');
    b.disabled = false;
    b.textContent = 'Load live run';
  }
});

const start = readHash();
void loadScenario(start.id ?? SCENARIOS[0]!.id, start.t).catch((e: Error) => showError(`The workbench failed to start: ${e.message}`));
