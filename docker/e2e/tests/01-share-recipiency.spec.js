const { test, expect, seedShare } = require('../fixtures/auth');

// A curator publishes a share to the Thales partner group. A Thales partner sees it and can open it
// (served setuid as themselves); a Saab partner — not on the share — never sees it.
test('a published share reaches its recipients only', async ({ actor }) => {
  const curator   = await actor('bouchmel');   // VCC
  const thales     = await actor('3puser');     // recipient (grp-3pp-thales)
  const saab       = await actor('saabuser');   // NOT a recipient (grp-3pp-saab)

  const name = `E2E Recipiency ${Date.now()}`;
  await seedShare(curator.context, { name, group: 'grp-3pp-thales', https: 'sssd' });

  // Recipient sees it in My Shares and can open the browser (setuid list of readable files)
  await thales.page.click('#nav-shared');
  const card = thales.page.locator('.xs-card', { hasText: name });
  await expect(card).toBeVisible({ timeout: 15000 });
  await card.getByRole('button', { name: /open/i }).first().click();
  await expect(thales.page.locator('.card.sh')).toBeVisible();
  await expect(thales.page.locator('#nb-list')).toContainText('readme.txt', { timeout: 15000 });

  // Non-recipient never sees the share
  await saab.page.click('#nav-shared');
  await saab.page.waitForTimeout(1500);
  await expect(saab.page.locator('.xs-card', { hasText: name })).toHaveCount(0);
});
