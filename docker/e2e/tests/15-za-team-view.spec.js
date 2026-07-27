const { test, expect, seedShare } = require('../fixtures/auth');

// Team view: a ZA user can see and manage a share another curator created (any internal VCC/ZA may
// manage any share).
test('a ZA user sees and can open a share created by another curator', async ({ actor }) => {
  const vcc = await actor('bouchmel');   // VCC creates
  const za  = await actor('elhosni');    // ZA manages

  const name = `E2E Team ${Date.now()}`;
  await seedShare(vcc.context, { name, group: 'grp-3pp-thales', https: 'sssd' });

  await za.page.click('#nav-shares');
  const row = za.page.locator('.shl-row', { hasText: name });
  await expect(row).toBeVisible({ timeout: 15000 });
  await row.getByRole('button', { name: /manage/i }).click();
  await expect(za.page.locator('#se-llist')).toBeVisible({ timeout: 10000 });
});
