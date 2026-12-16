import { expect, test, type Page } from '@playwright/test';
import { readFile } from 'node:fs/promises';

const readiness = (page: Page) => page.locator('#readiness strong');

async function open(page: Page, hash = '') {
  const failed: string[] = [];
  const errors: string[] = [];
  page.on('response', (r) => r.status() >= 400 && !r.url().endsWith('/live/example-com-run.json') && failed.push(`${r.status()} ${r.url()}`));
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('console', (m) => m.type() === 'error' && !m.text().includes('404') && errors.push(m.text()));
  await page.goto(`./${hash}`);
  await expect(page.locator('#tbody tr').first()).toBeVisible();
  return { failed, errors };
}

test('default scenario renders every section from the bundled CLI code', async ({ page }) => {
  const { failed, errors } = await open(page);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('WordPress store moves servers, TTLs lowered 24 h ahead');
  await expect(page.locator('#clock-meta')).toHaveText('T-26h to T+3h · T = 2026-03-10 14:00:00 UTC');
  await expect(page.locator('#notice')).toContainText('Simulated resolver caches');
  await expect(readiness(page)).toHaveText('WAITING');
  await expect(page.getByRole('radio', { name: 'Planned move' })).toBeChecked();
  await expect(page.locator('#tbody tr')).toHaveCount(5);
  await expect(page.locator('#checks .check')).toHaveCount(4);
  await expect(page.locator('#plan-body tr').first()).toContainText('Snapshot the current provider');
  await expect(page.locator('#chart path.area-ok')).toHaveCount(1);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
  expect(failed).toEqual([]);
  expect(errors).toEqual([]);
});

test('switching scenario changes the verdict and the URL', async ({ page }) => {
  await open(page);
  await page.getByText('NS move, stale DS').click();
  await expect(readiness(page)).toHaveText('BLOCKED');
  await expect(page).toHaveURL(/#scenario=ns-move-dnssec&t=86400$/);
  const dnssec = page.locator('#checks .check', { hasText: 'DNSSEC chain' });
  await expect(dnssec.locator('summary .badge')).toHaveText('failing');
  await expect(page.locator('#facts')).toContainText('3 (blocked)');
});

test('deep link restores scenario and time', async ({ page }) => {
  await open(page, '#scenario=zone-import-mail&t=3600');
  await expect(page.getByRole('radio', { name: 'Zone import gaps' })).toBeChecked();
  await expect(page.locator('#scrub-out')).toContainText('T+1h');
  await expect(readiness(page)).toHaveText('BLOCKED');
});

test('the clock moves by keyboard and by plan step', async ({ page }) => {
  await open(page);
  const slider = page.getByRole('slider', { name: 'Time' });
  await slider.focus();
  await page.keyboard.press('End');
  await expect(page.locator('#scrub-out')).toContainText('T+3h');
  await expect(readiness(page)).toHaveText('READY');
  await page.getByRole('button', { name: 'Go to T', exact: true }).click();
  await expect(page.locator('#scrub-out')).toHaveText(/^T · 2026-03-10 14:00:00 UTC$/);
  await page.getByRole('button', { name: 'Next step' }).click();
  await expect(page.locator('#scrub-out')).toContainText('T+1m');
  await page.getByRole('button', { name: 'Previous step' }).click();
  await expect(page.locator('#scrub-out')).toHaveText(/^T · /);
});

test('matrix cells move with arrow keys and open the wire view', async ({ page }) => {
  await open(page);
  const first = page.locator('#tbody .cell-btn').first();
  await first.click();
  await expect(page.locator('#inspector-body h3').first()).toHaveText('Snapshot (before)');
  await page.keyboard.press('ArrowRight');
  await page.keyboard.press('ArrowRight');
  await page.keyboard.press('Enter');
  await expect(page.locator('#inspector-body h3').first()).toHaveText('ns2 (authoritative)');
  await expect(page.locator('#inspector-body')).toContainText('AA flag');
  await expect(page.locator('.hdr .set', { hasText: 'AA' })).toHaveCount(1);
  await expect(page.locator('.hex')).toContainText('0000');
  await page.keyboard.press('ArrowDown');
  await expect(page.locator('#tbody .cell-btn:focus')).toHaveAttribute('aria-label', /example\.com\|AAAA|AAAA/);
});

test('downloads match the CLI report formats', async ({ page }) => {
  await open(page);
  const [md] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download Markdown' }).click()]);
  expect(md.suggestedFilename()).toBe('cutover-report-planned-move-t+4m.md');
  const text = await readFile((await md.path())!, 'utf8');
  expect(text).toMatch(/^# DNS cutover report/);
  const [js] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download JSON' }).click()]);
  const report = JSON.parse(await readFile((await js.path())!, 'utf8'));
  expect(report.readiness).toBe('waiting');
  expect(report.results).toHaveLength(5);
});

test('a saved run file opens, and a bad one shows an error', async ({ page }) => {
  await open(page);
  await page.locator('#run-file').setInputFiles('fixtures/sample-cutover.json');
  await expect(readiness(page)).toHaveText('BLOCKED');
  await expect(page.locator('#facts')).toContainText('2026-01-15 09:30:00 UTC');
  await expect(page.locator('#clock')).toBeHidden();
  const offsetRun = JSON.parse(await readFile('fixtures/sample-cutover.json', 'utf8'));
  offsetRun.capturedAt = '2026-01-15T09:30:00+02:00';
  await page.locator('#run-file').setInputFiles({ name: 'offset-run.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(offsetRun)) });
  await expect(page.locator('#facts')).toContainText('2026-01-15 07:30:00 UTC');
  await page.locator('#run-file').setInputFiles({ name: 'broken.json', mimeType: 'application/json', buffer: Buffer.from('{"nope":') });
  await expect(page.getByRole('alert')).toContainText('Could not load broken.json');
});

test('the live-run button reports the missing file without claiming a CI job exists', async ({ page }) => {
  await open(page);
  await page.getByRole('button', { name: 'Load live run' }).click();
  await expect(page.getByRole('alert')).toContainText('This build has no live run');
  await expect(page.getByRole('alert')).not.toContainText('CI publishes');
});

test('keyboard users reach main content through the skip link', async ({ page, isMobile }) => {
  test.skip(isMobile, 'Tab order is checked on desktop');
  await open(page);
  await page.keyboard.press('Tab');
  const skip = page.getByRole('link', { name: 'Skip to the workbench' });
  await expect(skip).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.locator('#main')).toBeFocused();
  await page.keyboard.press('Tab');
  const focused = await page.evaluate(() => {
    const el = document.activeElement as HTMLElement;
    const s = getComputedStyle(el);
    return { tag: el.tagName, outline: s.outlineStyle, w: s.outlineWidth };
  });
  expect(focused.outline).not.toBe('none');
});
