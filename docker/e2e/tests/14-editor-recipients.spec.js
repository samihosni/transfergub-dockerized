const { test, expect, seedShare } = require('../fixtures/auth');

// On a published share, the editor's Recipients tab warns that added recipients only take effect on
// re-publish; the curator adds an organisation and saves.
test('curator adds a recipient in the editor and sees the re-publish warning', async ({ actor }) => {
  const curator = await actor('bouchmel');
  const name = `E2E Recip ${Date.now()}`;
  await seedShare(curator.context, { name, group: 'grp-3pp-thales', https: 'sssd' });  // published

  await curator.page.click('#nav-shares');
  await curator.page.locator('.shl-row', { hasText: name }).getByRole('button', { name: /manage/i }).click();
  await curator.page.locator('.sh-tab', { hasText: /recipients/i }).click();

  // Published share -> the "won't see it until you re-publish" banner is shown
  await expect(curator.page.locator('#se-recip-pub-banner')).toBeVisible({ timeout: 10000 });

  // Add a second organisation (Saab) via the org list, then Save recipients
  await curator.page.locator('#se-recip [data-side="orglist"] .sh-shut-row', { hasText: 'Saab' }).click();
  await expect(curator.page.locator('#se-recip-count')).toHaveText('2');
  await curator.page.click('#se-recip-save');
  await expect(curator.page.locator('#se-recip-msg')).toContainText(/saved/i, { timeout: 10000 });
});
