const { test, expect, seedShare } = require('../fixtures/auth');

// A curator unpublishes a share via the ⋯ menu; the partner loses it from My Shares.
test('unpublishing a share revokes the partner\'s access', async ({ actor }) => {
  const curator = await actor('bouchmel');
  const partner = await actor('3puser');

  const name = `E2E Unpublish ${Date.now()}`;
  await seedShare(curator.context, { name, group: 'grp-3pp-thales', https: 'sssd' });

  await partner.page.click('#nav-shared');
  await expect(partner.page.locator('.xs-card', { hasText: name })).toBeVisible({ timeout: 15000 });

  // Unpublish via the ⋯ menu (native confirm is auto-accepted by the fixture)
  await curator.page.click('#nav-shares');
  await curator.page.locator('.shl-row', { hasText: name }).locator('.shl-more').click();
  await curator.page.locator('.shl-menu-item[data-a="unpublish"]').click();
  await expect(curator.page.locator('#toast')).toBeVisible({ timeout: 10000 });

  // Partner no longer sees it
  await partner.page.evaluate(() => loadSharedLinks());
  await expect(partner.page.locator('.xs-card', { hasText: name })).toHaveCount(0, { timeout: 12000 });
});
