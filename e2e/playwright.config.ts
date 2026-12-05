import { defineConfig, devices } from '@playwright/test';

// Chromium only. One worker: each spec file starts its own aio-ops server (see fixtures/server.ts),
// and files run one after another, so ports, temp dirs and agent sockets never collide.
export default defineConfig({
  testDir: './tests',
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  forbidOnly: !!process.env.CI,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  outputDir: './test-results',
  use: {
    trace: 'on-first-retry'
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }]
});
