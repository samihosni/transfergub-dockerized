const { test, expect, seedShare } = require('../fixtures/auth');

// A partner connects to shares that use TransferHUB app-passwords: revealing a shared secret, and
// self-generating a per-user secret — through the Connect modal.
test('partner reveals a shared secret and generates a per-user secret via Connect', async ({ actor }) => {
  const curator = await actor('bouchmel');
  const partner = await actor('3puser');

  const sharedName  = `E2E Shared-key ${Date.now()}`;
  const peruserName = `E2E Per-user ${Date.now()}`;
  await seedShare(curator.context, { name: sharedName,  group: 'grp-3pp-thales', webdav: 'app_password', webdavScope: 'shared',        https: 'off' });
  await seedShare(curator.context, { name: peruserName, group: 'grp-3pp-thales', webdav: 'app_password', webdavScope: 'per_recipient', https: 'off' });

  await partner.page.click('#nav-shared');

  // ── Shared secret: reveal it ──
  const sharedCard = partner.page.locator('.xs-card', { hasText: sharedName });
  await expect(sharedCard).toBeVisible({ timeout: 15000 });
  await sharedCard.getByRole('button', { name: /connect/i }).click();
  await expect(partner.page.locator('#mh-pwcard')).toBeVisible();
  await partner.page.locator('#mh-shpw-eye').click();
  await expect(partner.page.locator('#mh-shpw-val')).toHaveValue(/\S{6,}/);
  await partner.page.locator('#mh-close').click();

  // ── Per-user secret: generate it ──
  const peruserCard = partner.page.locator('.xs-card', { hasText: peruserName });
  await peruserCard.getByRole('button', { name: /connect/i }).click();
  await expect(partner.page.locator('#mh-pwcard')).toBeVisible();
  await partner.page.locator('#mh-pw-gen').click();
  await expect(partner.page.locator('#mh-pw-val')).toHaveValue(/\S{6,}/, { timeout: 15000 });
  await expect(partner.page.locator('#mh-pw-reset')).toBeVisible();
});
