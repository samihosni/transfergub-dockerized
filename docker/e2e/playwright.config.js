// TransferHUB e2e — drives real multi-user interaction through both portals against the running
// docker stack (internal :9443, external :9444). Serial (workers:1) because tests share backend state.
const { defineConfig } = require('@playwright/test');

module.exports = defineConfig({
  testDir: './tests',
  timeout: 90_000,
  expect: { timeout: 12_000 },
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: [['list'], ['html', { open: 'never', outputFolder: 'playwright-report' }]],
  use: {
    ignoreHTTPSErrors: true,     // self-signed CA in the demo stack
    channel: 'chrome',           // use installed Google Chrome (no browser download)
    headless: true,
    actionTimeout: 15_000,
    navigationTimeout: 30_000,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    video: 'off',
  },
});
