const { test, expect, seedShare } = require('../fixtures/auth');

// A partner browses into a subfolder and downloads the whole share as an archive.
test('a partner navigates a subfolder and downloads the share as an archive', async ({ actor }) => {
  const curator = await actor('bouchmel');
  const partner = await actor('3puser');

  const name = `E2E Browse ${Date.now()}`;
  // add the public/ folder so the share has a navigable subfolder
  await seedShare(curator.context, { name, group: 'grp-3pp-thales', https: 'sssd', files: ['/mnt/remote_tmp/public'] });

  await partner.page.click('#nav-shared');
  await partner.page.locator('.xs-card', { hasText: name }).getByRole('button', { name: /open/i }).first().click();
  await expect(partner.page.locator('#nb-list')).toBeVisible();

  // Navigate into the "public" subfolder via its name, then confirm the breadcrumb + contents
  await partner.page.locator('#nb-list .nb-name.nav', { hasText: 'public' }).first().click();
  await expect(partner.page.locator('#nb-crumb')).toContainText('public', { timeout: 10000 });
  await expect(partner.page.locator('#nb-list')).toContainText('readme.txt', { timeout: 10000 });

  // Download the whole share as one archive
  const [dl] = await Promise.all([
    partner.page.waitForEvent('download', { timeout: 25000 }),
    partner.page.locator('#nb-dlall').click(),
  ]);
  expect(dl.suggestedFilename()).toMatch(/\.(zip|tar\.gz|tar\.xz)$/);
});
