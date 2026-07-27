const { test, expect, seedShare } = require('../fixtures/auth');

// A partner downloads a file (served setuid as themselves) and both portals' audit trails reflect the
// activity: the partner's My Activity lists their own events, the curator's Activity shows admin actions.
test('partner downloads a file and both audit trails reflect it', async ({ actor }) => {
  const curator = await actor('bouchmel');
  const partner = await actor('3puser');

  const name = `E2E Download ${Date.now()}`;
  await seedShare(curator.context, { name, group: 'grp-3pp-thales', https: 'sssd' });

  // ── Partner opens the share and downloads the file (setuid serve) ──
  await partner.page.click('#nav-shared');
  const card = partner.page.locator('.xs-card', { hasText: name });
  await expect(card).toBeVisible({ timeout: 15000 });
  await card.getByRole('button', { name: /open/i }).first().click();
  await expect(partner.page.locator('#nb-list')).toContainText('readme.txt', { timeout: 15000 });
  const [download] = await Promise.all([
    partner.page.waitForEvent('download', { timeout: 20000 }),
    partner.page.locator('.nb-dl-btn').first().click(),
  ]);
  expect(download.suggestedFilename()).toMatch(/readme\.txt/);
  await partner.page.locator('#nb-close').click();

  // ── Partner's own audit trail ──
  await partner.page.click('#nav-activity');
  await expect(partner.page.locator('.xa-row').first()).toBeVisible({ timeout: 15000 });

  // ── Curator's audit dashboard: stat tiles + event rows ──
  await curator.page.click('#nav-activity');
  await expect(curator.page.locator('.act-tile').first()).toBeVisible({ timeout: 15000 });
  await expect(curator.page.locator('.act-row').first()).toBeVisible({ timeout: 15000 });
});
