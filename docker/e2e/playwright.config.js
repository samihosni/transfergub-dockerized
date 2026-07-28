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
    // Video recording is opt-in: `E2E_VIDEO=1 npx playwright test` saves a .webm per user
    // (see the actor fixture — it wires recordVideo, since our contexts are created manually).
    // While recording, pace every action like a human (tune with E2E_SLOWMO, ms); 0 otherwise.
    launchOptions: { slowMo: process.env.E2E_VIDEO ? Number(process.env.E2E_SLOWMO || 1000) : 0 },
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    video: process.env.E2E_VIDEO ? 'on' : 'off',
  },
});
