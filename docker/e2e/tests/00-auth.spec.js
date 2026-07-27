const { test, expect } = require('../fixtures/auth');

test('curator and partner can both sign in and reach their portals', async ({ actor }) => {
  const curator = await actor('bouchmel');   // internal VCC
  const partner = await actor('3puser');      // external 3P (thales)

  // Internal portal shell
  await expect(curator.page.locator('#nav-shares')).toBeVisible();
  await expect(curator.page.locator('.topbar')).toContainText('Transfer');

  // External portal shell
  await expect(partner.page.locator('#nav-shared')).toBeVisible();
  await expect(partner.page.locator('.topbar')).toContainText('Transfer');
});
