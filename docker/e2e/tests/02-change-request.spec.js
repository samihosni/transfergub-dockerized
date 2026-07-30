const { test, expect, seedShare, shareRequestsEnabled } = require('../fixtures/auth');

// A Thales partner asks for a recipient to be added to a share; a VCC curator reviews the pre-filled
// editor and marks it approved; the partner sees the approved outcome.
test('partner submits a change request and a curator approves it', async ({ actor }) => {
  const owner    = await actor('bouchmel');  // seeds the share
  test.skip(!(await shareRequestsEnabled(owner.context)), 'share change-requests disabled (FEX_SHARE_REQUESTS_ENABLED=false)');
  const partner  = await actor('3puser');    // requester (thales)
  const reviewer = await actor('pieles');    // VCC reviewer

  const name = `E2E Request ${Date.now()}`;
  await seedShare(owner.context, { name, group: 'grp-3pp-thales', https: 'sssd' });

  // ── Partner submits a request against that share ──
  await partner.page.click('#nav-files');
  await partner.page.click('#btn-new-request');
  await expect(partner.page.locator('#rq-submit')).toBeVisible();
  await partner.page.selectOption('#rq-share', { label: name });
  await partner.page.click('.sh-tab[data-tab="recip"]');
  await partner.page.fill('#rq-add .sh-chipin', 'amayer');
  await partner.page.press('#rq-add .sh-chipin', 'Enter');
  await partner.page.fill('#rq-just', 'Please add amayer for the joint review.');
  await partner.page.click('#rq-submit');
  await expect(partner.page.locator('#toast')).toContainText(/submitted/i);

  // Partner sees it pending
  const partnerCard = partner.page.locator('.xr-card', { hasText: name });
  await expect(partnerCard).toBeVisible({ timeout: 12000 });
  await expect(partnerCard).toContainText(/pending/i);

  // ── Reviewer approves it via the pre-filled editor ──
  await reviewer.page.click('#nav-shrequests');
  const reqCard = reviewer.page.locator('.req-card', { hasText: name });
  await expect(reqCard).toBeVisible({ timeout: 15000 });
  await reqCard.getByRole('button', { name: /review/i }).click();
  await expect(reviewer.page.locator('#se-req-approve')).toBeVisible({ timeout: 10000 });
  await reviewer.page.click('#se-req-approve');
  await expect(reviewer.page.locator('#toast')).toContainText(/approved/i, { timeout: 10000 });

  // ── Partner now sees it approved (force a refresh of the requests list) ──
  await partner.page.evaluate(() => loadMyRequests());
  await expect(partner.page.locator('.xr-card', { hasText: name })).toContainText(/approved/i, { timeout: 12000 });
});
