import { expect, test } from '@playwright/test';
import { readFile } from 'node:fs/promises';

test('sample cutover to downloaded report, under the Pages base path', async ({ page }, info) => {
  const failed: string[] = [];
  page.on('response', (r) => r.status() >= 400 && failed.push(`${r.status()} ${r.url()}`));
  await page.goto('./');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Is the DNS cutover done?');
  await expect(page.locator('#sample-notice')).toContainText('synthetic data');
  await expect(page.getByRole('heading', { name: 'No run loaded' })).toBeVisible();

  await page.getByRole('button', { name: 'Load sample cutover' }).click();
  await expect(page.locator('#readiness')).toContainText('BLOCKED');
  await expect(page.locator('#sample-tag')).toBeVisible();
  const rows = page.locator('#tbody tr');
  await expect(rows).toHaveCount(9);
  await expect(page.locator('#thead th')).toHaveText(['Record', 'Snapshot (before)', 'New authoritative', 'Recursive A', 'Recursive B', 'Verdict']);
  await expect(rows.filter({ hasText: 'shop.example.com' })).toContainText('Stale cache');
  await expect(rows.filter({ hasText: 'api.example.com' })).toContainText('Timed out');
  await expect(rows.filter({ hasText: 'cdn.example.com' })).toContainText('Missing at source');

  await page.getByLabel('Needs attention').check();
  await expect(rows).toHaveCount(6);
  await page.getByLabel('All records').check();
  await expect(rows).toHaveCount(9);

  const [md] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download Markdown' }).click()]);
  expect(md.suggestedFilename()).toBe('cutover-report-example-com-move-to-new-dns-host-sample.md');
  const mdText = await readFile((await md.path())!, 'utf8');
  expect(mdText).toContain('# DNS cutover report: example.com move to new DNS host (sample)');
  expect(mdText).toContain('Readiness: **BLOCKED**');
  expect(mdText).toContain('| shop.example.com A | 192.0.2.11 (TTL 1800) |');

  const [json] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download JSON' }).click()]);
  const report = JSON.parse(await readFile((await json.path())!, 'utf8'));
  expect(report.readiness).toBe('blocked');
  expect(report.results).toHaveLength(9);

  // The published static copy of the sample report matches what the page exports.
  const published = await page.request.get('sample-report.md');
  expect(published.ok()).toBe(true);
  expect(await published.text()).toBe(mdText);

  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  expect(overflow).toBeLessThanOrEqual(0);
  expect(failed).toEqual([]);
  await page.screenshot({ path: `.tmp/shots/${info.project.name}-loaded.png`, fullPage: true });
});

test('a bad run file shows an error that names the fix', async ({ page }) => {
  await page.goto('./');
  await page.locator('#run-file').setInputFiles({ name: 'broken.json', mimeType: 'application/json', buffer: Buffer.from('{not json') });
  await expect(page.getByRole('alert')).toContainText('Could not load broken.json: The file is not valid JSON.');
  await expect(page.getByRole('heading', { name: 'No run loaded' })).toBeVisible();
});

test('keyboard only: skip link, load sample, export', async ({ page }, info) => {
  test.skip(info.project.name === 'mobile', 'keyboard flow runs on desktop');
  await page.goto('./');
  await page.keyboard.press('Tab');
  await expect(page.getByRole('link', { name: 'Skip to main content' })).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.locator('#main')).toBeFocused();
  const focused = (name: string) => page.evaluate((n) => document.activeElement?.textContent?.trim() === n, name);
  for (let i = 0; i < 10 && !(await focused('Load sample cutover')); i++) await page.keyboard.press('Tab');
  const load = page.getByRole('button', { name: 'Load sample cutover' });
  await expect(load).toBeFocused();
  expect(await load.evaluate((el) => getComputedStyle(el).outlineStyle)).not.toBe('none');
  await page.keyboard.press('Enter');
  await expect(page.locator('#tbody tr')).toHaveCount(9);
  for (let i = 0; i < 20 && !(await focused('Download Markdown')); i++) await page.keyboard.press('Tab');
  await expect(page.getByRole('button', { name: 'Download Markdown' })).toBeFocused();
  const [md] = await Promise.all([page.waitForEvent('download'), page.keyboard.press('Enter')]);
  expect(md.suggestedFilename()).toMatch(/\.md$/);
});
