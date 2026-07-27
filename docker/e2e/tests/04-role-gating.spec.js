const { test, expect } = require('../fixtures/auth');
const { PORTAL, PASSWORD } = require('../fixtures/users');

async function attempt(browser, base, username) {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await ctx.newPage();
  await page.goto(base + '/action/oauth/login', { waitUntil: 'domcontentloaded' });
  await page.waitForSelector('#username', { timeout: 20000 });
  await page.fill('#username', username);
  await page.fill('#password', PASSWORD);
  await Promise.all([page.waitForLoadState('networkidle').catch(() => {}), page.click('#kc-login')]);
  return { ctx, page };
}

test('a 3rd-party partner is refused on the internal curator portal', async ({ browser }) => {
  const { ctx, page } = await attempt(browser, PORTAL.internal, '3puser');
  await expect(page.locator('#nav-shares')).toHaveCount(0);
  await expect(page.locator('body')).toContainText(/must use the external portal/i);
  await ctx.close();
});

test('an internal curator is refused on the external partner portal', async ({ browser }) => {
  const { ctx, page } = await attempt(browser, PORTAL.external, 'bouchmel');
  await expect(page.locator('#nav-shared')).toHaveCount(0);
  await expect(page.locator('body')).toContainText(/must use the internal portal/i);
  await ctx.close();
});
