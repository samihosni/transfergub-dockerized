const { test, expect, seedShare } = require('../fixtures/auth');

// A Thales partner uploads into a read-write share; it lands pending; a curator approves it in the
// upload-approvals queue; the partner then sees the promoted file in the share.
test('partner upload is gated, approved by a curator, then appears in the share', async ({ actor }) => {
  const curator = await actor('bouchmel');
  const partner = await actor('3puser');

  const name = `E2E Upload ${Date.now()}`;
  const fname = `telemetry-${Date.now()}.csv`;
  await seedShare(curator.context, { name, group: 'grp-3pp-thales', accessMode: 'rw', webdav: 'sssd', https: 'sssd' });

  // ── Partner opens the R/W share and uploads a clean file ──
  await partner.page.click('#nav-shared');
  const card = partner.page.locator('.xs-card', { hasText: name });
  await expect(card).toBeVisible({ timeout: 15000 });
  await card.getByRole('button', { name: /open/i }).first().click();
  await expect(partner.page.locator('#nb-list')).toBeVisible();
  await partner.page.setInputFiles('#nb-file', { name: fname, mimeType: 'text/csv', buffer: Buffer.from('rows,4821\nformat,csv\n') });
  await expect(partner.page.locator('#toast')).toContainText(/pending/i, { timeout: 20000 });
  await expect(partner.page.locator('#nb-uploads')).toContainText(fname);

  // ── Curator approves it in the upload-approvals queue ──
  await curator.page.click('#nav-approvals');
  const upRow = curator.page.locator('.ap-row', { hasText: fname });
  await expect(upRow).toBeVisible({ timeout: 15000 });
  await upRow.getByRole('button', { name: /approve/i }).click();
  await expect(curator.page.locator('#toast')).toContainText(/approved|promoted/i, { timeout: 15000 });

  // ── Partner re-opens the share; the promoted file now lives in the incoming/ folder ──
  await partner.page.locator('#nb-close').click();
  await partner.page.locator('.xs-card', { hasText: name }).getByRole('button', { name: /open/i }).first().click();
  await expect(partner.page.locator('#nb-list')).toContainText('incoming', { timeout: 15000 });
  await partner.page.locator('#nb-list .nb-name.nav', { hasText: 'incoming' }).click();
  await expect(partner.page.locator('#nb-list')).toContainText(fname, { timeout: 15000 });
});
