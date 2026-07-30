const { test, expect, seedShare, shareRequestsEnabled } = require('../fixtures/auth');

// A curator denies a change request; the partner sees it denied.
test('a curator can deny a change request', async ({ actor }) => {
  const curator = await actor('bouchmel');
  test.skip(!(await shareRequestsEnabled(curator.context)), 'share change-requests disabled (FEX_SHARE_REQUESTS_ENABLED=false)');
  const partner = await actor('3puser');

  const name = `E2E Deny ${Date.now()}`;
  await seedShare(curator.context, { name, group: 'grp-3pp-thales', https: 'sssd' });

  await partner.page.click('#nav-files');
  await partner.page.click('#btn-new-request');
  await partner.page.selectOption('#rq-share', { label: name });
  await partner.page.click('.sh-tab[data-tab="recip"]');
  await partner.page.fill('#rq-add .sh-chipin', 'blindqvist');
  await partner.page.press('#rq-add .sh-chipin', 'Enter');
  await partner.page.fill('#rq-just', 'Requesting blindqvist be added.');
  await partner.page.click('#rq-submit');
  await expect(partner.page.locator('#toast')).toContainText(/submitted/i);

  // Curator denies it (native prompt for the reason is auto-accepted -> empty comment)
  await curator.page.click('#nav-shrequests');
  const reqCard = curator.page.locator('.req-card', { hasText: name });
  await expect(reqCard).toBeVisible({ timeout: 15000 });
  await reqCard.getByRole('button', { name: /deny/i }).click();
  await expect(curator.page.locator('#toast')).toContainText(/denied/i, { timeout: 10000 });

  await partner.page.evaluate(() => loadMyRequests());
  await expect(partner.page.locator('.xr-card', { hasText: name })).toContainText(/denied/i, { timeout: 12000 });
});

// A curator rejects a gated upload; it does not join the share.
test('a curator can reject a pending upload', async ({ actor }) => {
  const curator = await actor('bouchmel');
  const partner = await actor('3puser');

  const name = `E2E Reject ${Date.now()}`;
  const fname = `reject-me-${Date.now()}.txt`;
  await seedShare(curator.context, { name, group: 'grp-3pp-thales', accessMode: 'rw', webdav: 'sssd', https: 'sssd' });

  await partner.page.click('#nav-shared');
  await partner.page.locator('.xs-card', { hasText: name }).getByRole('button', { name: /open/i }).first().click();
  await expect(partner.page.locator('#nb-list')).toBeVisible();
  await partner.page.setInputFiles('#nb-file', { name: fname, mimeType: 'text/plain', buffer: Buffer.from('discard me') });
  await expect(partner.page.locator('#toast')).toContainText(/pending/i, { timeout: 20000 });

  // Curator rejects it in the approvals queue (confirm/prompt auto-accepted)
  await curator.page.click('#nav-approvals');
  const upRow = curator.page.locator('.ap-row', { hasText: fname });
  await expect(upRow).toBeVisible({ timeout: 15000 });
  await upRow.getByRole('button', { name: /reject/i }).click();
  await expect(curator.page.locator('#toast')).toBeVisible({ timeout: 10000 });

  // The file never joins the share
  await partner.page.locator('#nb-close').click();
  await partner.page.locator('.xs-card', { hasText: name }).getByRole('button', { name: /open/i }).first().click();
  await partner.page.waitForTimeout(1200);
  await expect(partner.page.locator('#nb-list')).not.toContainText(fname);
});
