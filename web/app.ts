import { compare, parseRun, READINESS_TEXT, toJSON, toMarkdown, VERDICTS, type Answer, type Cell, type Report, type Severity } from '../src/core.js';
import sample from '../fixtures/sample-cutover.json' with { type: 'json' };

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]!);

const ICONS: Record<Severity, string> = {
  ok: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
  wait: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
  fail: '<path d="M6.5 6.5l11 11M17.5 6.5l-11 11"/>',
};
const icon = (s: Severity) => `<svg aria-hidden="true" viewBox="0 0 24 24">${ICONS[s]}</svg>`;
const badge = (s: Severity, label: string) => `<span class="badge ${s}">${icon(s)}${esc(label)}</span>`;

let report: Report | null = null;

function answerHTML(a: Answer | undefined): string {
  if (!a) return '<span class="muted">no data</span>';
  if (a.status !== 'NOERROR') return `<span class="status">${esc(a.status)}</span>`;
  const values = a.values.length ? a.values.map((v) => `<span class="val">${esc(v)}</span>`).join('') : '<span class="muted">empty answer</span>';
  const ttl = a.ttl !== undefined ? `<span class="ttl">TTL ${a.ttl}</span>` : '';
  return values + ttl;
}

function cellHTML(c: Cell, head: string): string {
  const s = VERDICTS[c.verdict].severity;
  // A failed lookup already shows its status (TIMEOUT, SERVFAIL); repeat the verdict only when it adds meaning.
  const redundant = ['timeout', 'servfail', 'refused', 'error'].includes(c.verdict);
  const flag = s === 'ok' || redundant ? '' : `<span class="cell-flag">${esc(VERDICTS[c.verdict].label)}</span>`;
  return `<td class="cell ${s}" data-label="${esc(head)}">${answerHTML(c.answer)}${flag}</td>`;
}

function render() {
  const r = report!;
  const heads = ['Snapshot (before)', ...r.resolvers.filter((x) => x.role === 'authoritative').map((x) => x.label), ...r.resolvers.filter((x) => x.role === 'recursive').map((x) => x.label)];
  $('thead').innerHTML = ['Record', ...heads, 'Verdict'].map((h) => `<th scope="col">${esc(h)}</th>`).join('');
  const issuesOnly = (document.querySelector('input[name=filter]:checked') as HTMLInputElement).value === 'issues';
  const rows = r.results.filter((x) => !issuesOnly || x.severity !== 'ok');
  $('tbody').innerHTML = rows
    .map(
      (x) => `<tr class="${x.severity}">
      <th scope="row" data-label="Record"><span class="rec">${esc(x.name)}</span> <span class="type">${x.type}</span>
        <span class="expected">Plan: ${x.expected.map(esc).join(', ') || 'empty'}</span></th>
      <td class="cell snapshot" data-label="${esc(heads[0])}">${answerHTML(x.snapshot)}</td>
      ${[...x.authoritative, ...x.recursive].map((c, i) => cellHTML(c, heads[i + 1])).join('')}
      <td class="verdict" data-label="Verdict">${badge(x.severity, VERDICTS[x.verdict].label)}<span class="note">${esc(x.note)}</span></td>
    </tr>`,
    )
    .join('');
}

function show(r: Report, source: string) {
  report = r;
  $('load-error').hidden = true;
  $('empty').hidden = true;
  $('result').hidden = false;
  ($('clear') as HTMLButtonElement).disabled = false;
  $('sample-tag').hidden = !r.sample;
  const sev: Severity = { ready: 'ok', waiting: 'wait', blocked: 'fail' }[r.readiness] as Severity;
  $('readiness').className = `readiness ${sev}`;
  $('readiness').innerHTML = `${icon(sev)}<span><strong>${r.readiness.toUpperCase()}</strong> ${esc(READINESS_TEXT[r.readiness].replace(/^\w+: (\w)/, (_, c: string) => c.toUpperCase()))}</span>`;
  $('run-title').textContent = r.title;
  $('run-time').textContent = r.generatedAt || 'not recorded';
  $('count-ok').textContent = String(r.counts.ok);
  $('count-wait').textContent = String(r.counts.wait);
  $('count-fail').textContent = String(r.counts.fail);
  $('md-preview').textContent = toMarkdown(r);
  render();
  $('status').textContent = `Loaded ${source}: ${r.results.length} records, ${r.readiness}.`;
}

function download(text: string, ext: 'md' | 'json', type: string) {
  const slug = report!.title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 60) || 'run';
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = `cutover-report-${slug}.${ext}`;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  $('status').textContent = `Downloaded ${a.download}.`;
}

$('load-sample').addEventListener('click', () => show(compare(parseRun(JSON.stringify(sample))), 'sample cutover'));

$('run-file').addEventListener('change', async (e) => {
  const input = e.target as HTMLInputElement;
  const file = input.files?.[0];
  if (!file) return;
  try {
    show(compare(parseRun(await file.text())), file.name);
  } catch (err) {
    $('load-error').textContent = `Could not load ${file.name}: ${(err as Error).message} Use a run file written by the CLI with --save-run.`;
    $('load-error').hidden = false;
  }
  input.value = '';
});

$('clear').addEventListener('click', () => {
  report = null;
  $('result').hidden = true;
  $('empty').hidden = false;
  $('load-error').hidden = true;
  ($('clear') as HTMLButtonElement).disabled = true;
  $('status').textContent = 'Cleared the run.';
  $('load-sample').focus();
});

document.querySelectorAll('input[name=filter]').forEach((el) => el.addEventListener('change', render));
$('dl-md').addEventListener('click', () => download(toMarkdown(report!), 'md', 'text/markdown'));
$('dl-json').addEventListener('click', () => download(toJSON(report!), 'json', 'application/json'));
