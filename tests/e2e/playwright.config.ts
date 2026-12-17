import { defineConfig } from '@playwright/test';

// One serial worker: the tests change the one running Aegis's config (the way an operator would).
// E2E_BROWSER_CHANNEL=chrome uses an installed Google Chrome instead of Playwright's Chromium download.
export default defineConfig({
  testDir: './tests',
  globalSetup: './lib/global-setup.ts',
  workers: 1,
  fullyParallel: false,
  retries: 0,
  timeout: 60_000,
  reporter: [['list']],
  use: {
    channel: process.env.E2E_BROWSER_CHANNEL || undefined,
    headless: true,
    // mysite.test and panels.test (the sites the tests visit) resolve to this machine; ports stay in the URL.
    launchOptions: { args: ['--host-resolver-rules=MAP mysite.test 127.0.0.1, MAP panels.test 127.0.0.1'] },
    trace: 'retain-on-failure',
  },
});
