import { defineConfig } from '@playwright/test';

// Local runs serve site/ under the Pages base path on 127.0.0.1:10200.
// Set BASE_URL=https://iammehedi1.github.io/dns-cutover-workbench/ to run the same flow against the published site.
const remote = process.env.BASE_URL;
export default defineConfig({
  testDir: 'e2e',
  timeout: 30_000,
  reporter: process.env.CI ? 'list' : 'line',
  use: { baseURL: remote ?? 'http://127.0.0.1:10200/dns-cutover-workbench/', acceptDownloads: true },
  projects: [
    { name: 'desktop', use: { browserName: 'chromium', viewport: { width: 1440, height: 900 } } },
    { name: 'mobile', use: { browserName: 'chromium', viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true } },
  ],
  webServer: remote
    ? undefined
    : { command: 'node scripts/serve.mjs', url: 'http://127.0.0.1:10200/dns-cutover-workbench/', reuseExistingServer: !process.env.CI, env: { PORT: '10200' } },
});
