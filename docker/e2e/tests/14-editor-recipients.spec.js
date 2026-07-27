const { test, expect, seedShare } = require('../fixtures/auth');

// On a published share, the editor's Recipients tab warns that added recipients only take effect on
// re-publish; the curator adds one and saves.
test('curator adds a recipient in the editor and sees the re-publish warning', async ({ actor }) => {
  const curator = await actor('bouchmel');
  const name = `E2E Recip ${Date.now()}`;
  await seedShare(curator.context, { name, group: 'grp-3pp-thales', https: 'sssd' });  // published

  await curator.page.click('#nav-shares');
  await curator.page.locator('.shl-row', { hasText: name }).getByRole('button', { name: /manage/i }).click();
  await curator.page.locator('.sh-tab', { hasText: /recipients/i }).click();

  // Published share -> the "won't see it until you re-publish" banner is shown
  await expect(curator.page.locator('#se-recip-pub-banner')).toBeVisible({ timeout: 10000 });

  // Add a person via the shuttle, then Save recipients
  await curator.page.click('#se-recip [data-side="avail"][data-k="user"] .sh-shut-row[data-n="amayer"]');
  await expect(curator.page.locator('#se-recip [data-side="sel"][data-k="user"]')).toContainText('amayer');
  await curator.page.click('#se-recip-save');
  await expect(curator.page.locator('#toast')).toBeVisible({ timeout: 10000 });
});
