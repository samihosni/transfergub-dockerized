const { test, expect, shareRequestsEnabled } = require('../fixtures/auth');

// A partner submits a full "new share" request: picks a file via the inline browse, asks for it to be
// read-write in Settings, and names the new share — exercising the whole request builder.
test('a partner requests a brand-new read-write share with a picked file', async ({ actor }) => {
  const partner = await actor('3puser');
  test.skip(!(await shareRequestsEnabled(partner.context)), 'share change-requests disabled (FEX_SHARE_REQUESTS_ENABLED=false)');
  const wanted = `E2E New Share ${Date.now()}`;

  await partner.page.click('#nav-files');
  await partner.page.click('#btn-new-request');
  await expect(partner.page.locator('#rq-submit')).toBeVisible();

  // Target = a new share
  await partner.page.click('#rq-target button[data-t="new"]');
  await partner.page.fill('#rq-name', wanted);

  // Files tab (default): drive the inline Browse & pick into a volume and tick a file
  const list = partner.page.locator('#rq-fp-list');
  await list.locator('.rq-fp-open').first().click();          // open a volume
  for (let i = 0; i < 5; i++) {
    if (await list.locator('.rq-fp-chk').count()) break;
    const nav = list.locator('.rq-fp-name.nav').first();
    if (!(await nav.count())) break;
    await nav.click();
    await partner.page.waitForTimeout(600);
  }
  await list.locator('.rq-fp-chk').first().check();
  await expect(partner.page.locator('#rq-picked')).not.toContainText(/no files/i);

  // Settings tab: ask for it to be read-write
  await partner.page.click('.sh-tab[data-tab="settings"]');
  await partner.page.locator('#rq-uploads').check();

  await partner.page.fill('#rq-just', 'New shared area for the joint program, please.');
  await partner.page.click('#rq-submit');
  await expect(partner.page.locator('#toast')).toContainText(/submitted/i);

  // It shows up as a "new share" request
  await expect(partner.page.locator('.xr-card', { hasText: wanted })).toBeVisible({ timeout: 12000 });
});
